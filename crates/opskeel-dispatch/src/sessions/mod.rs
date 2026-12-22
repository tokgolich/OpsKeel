//! 双通道受控有状态会话管辖层 [`SessionManager`]（ADR-002 §2.1–§2.4）。
//!
//! 统一管辖 4 类有状态会话，所有会话均不得绕过凭据隔离、主体边界、策略引擎与只追加审计：
//! 1. **`DbSession`**（[`db`]）：SQL 事务会话，**仅限 `Principal::Human`**；会话内每条 SQL 均走完整
//!    风险 → 策略 → 预览（已开事务内非生产仅用 `SAVEPOINT`、生产仅用只读 `EXPLAIN`）→ 审批 → 双哈希复核 → 执行 → 审计；
//! 2. **`PtySession`**（[`pty`]）：SSH 交互式终端，**仅限 `Principal::Human`**；预发/生产/未标注强制准入确认、
//!    强制前置绑定脱敏 `asciicast` 录像与只追加 `session_started`/`session_closed` 审计、运行中录像故障立即冻结终止并全局告警，
//!    并提供单向脱敏截屏送 AI（绝无 AI → PTY 写通道）；
//! 3. **`TunnelSession`**（[`tunnel`]）：SSH 本地端口转发，**仅限 `Principal::Human`**（MCP 永不可见）；
//!    默认强制仅绑定 `127.0.0.1`，关闭或 `shutdown()` 确定性回收全部监听端口；
//! 4. **`StreamSession`**（[`stream`]）：单机日志流，支持人工持续跟踪与自动主体带强制超时/行数/字节上限及脱敏的有界受控流。

pub mod db;
pub mod pty;
pub mod stream;
pub mod tunnel;

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use opskeel_audit::{
    AuditDecision, AuditEvent, AuditRecord, AuditStore, SessionAuditRecord, SessionAuditStore,
    SessionClosedEvent, SessionStartedEvent, SessionType,
};
use opskeel_caps::{DbConnectionManager, SshConnectionManager};
use opskeel_core::{
    CapabilityId, ConnectionRef, Environment, InvokeCtx, InvokeRequest, Output, OutputBody,
    Principal, RiskCode, RiskLevel, RiskReason, Uuid, Value,
};
use opskeel_policy::{ApprovalQueue, PolicyEngine};
use opskeel_redact::{
    HARD_MAX_BYTES, HARD_MAX_ROWS, OutputContext, OutputLimits, RedactionStats, Redactor,
    TruncationSummary, redact_payload,
};
use opskeel_vault::{ConnectionRecord, VaultError};
use serde::{Deserialize, Serialize};
use tokio::sync::{OnceCell, broadcast};

use crate::canonical::{canonical_params_hash, format_redacted_audit_payload};
use crate::error::DispatchError;
use crate::grants::McpGrantStore;
use crate::vault_facade::VaultFacade;

pub use db::{
    DEFAULT_DB_SESSION_IDLE_TIMEOUT, DbSessionExecuteOutcome, DbSessionInfo, DbSessionOpenOptions,
    DbSessionPreview, DbSessionQueryOutcome,
};
pub use pty::{
    DEFAULT_TERMINAL_CAPTURE_MAX_BYTES, DEFAULT_TERMINAL_CAPTURE_MAX_LINES,
    PtyAdmissionConfirmation, PtySessionEvent, PtySessionInfo, PtySessionOpenOptions,
    PtySessionOpenResult, TerminalCaptureForAi,
};
pub use stream::{
    DEFAULT_AUTO_STREAM_MAX_BYTES, DEFAULT_AUTO_STREAM_MAX_DURATION, DEFAULT_AUTO_STREAM_MAX_LINES,
    DEFAULT_STREAM_POLL_INTERVAL, HARD_AUTO_STREAM_MAX_BYTES, HARD_AUTO_STREAM_MAX_DURATION,
    HARD_AUTO_STREAM_MAX_LINES, StreamEvent, StreamSessionInfo, StreamSessionOpenOptions,
    StreamSessionOpenResult,
};
pub use tunnel::{TUNNEL_LOOPBACK_SECURITY_NOTE, TunnelSessionInfo};

/// 受控会话管理器运行配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionConfig {
    /// `DbSession` 默认空闲超时（超时自动回滚未提交事务并关闭会话，默认 30 分钟）。
    pub db_idle_timeout: Duration,
    /// `capture_terminal_for_ai` 单次截屏最大行数上限（默认 200 行）。
    pub terminal_capture_max_lines: usize,
    /// `capture_terminal_for_ai` 单次截屏最大字节上限（默认 64 KiB）。
    pub terminal_capture_max_bytes: usize,
    /// 自动主体 `StreamSession` 默认持续超时上限（默认 30 秒，硬上限 60 秒）。
    pub auto_stream_default_duration: Duration,
    /// 自动主体 `StreamSession` 默认最大输出行数（默认 200 行，硬上限 500 行）。
    pub auto_stream_default_max_lines: usize,
    /// 自动主体 `StreamSession` 默认最大输出字节数（默认 64 KiB，硬上限 256 KiB）。
    pub auto_stream_default_max_bytes: usize,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            db_idle_timeout: DEFAULT_DB_SESSION_IDLE_TIMEOUT,
            terminal_capture_max_lines: DEFAULT_TERMINAL_CAPTURE_MAX_LINES,
            terminal_capture_max_bytes: DEFAULT_TERMINAL_CAPTURE_MAX_BYTES,
            auto_stream_default_duration: DEFAULT_AUTO_STREAM_MAX_DURATION,
            auto_stream_default_max_lines: DEFAULT_AUTO_STREAM_MAX_LINES,
            auto_stream_default_max_bytes: DEFAULT_AUTO_STREAM_MAX_BYTES,
        }
    }
}

/// 受控会话全局高优告警事件（供桌面端 UI 订阅并弹窗/横幅提示，ADR-002 §2.2）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SessionAlert {
    /// PTY 会话运行中发生录像写入或刷新故障，写入通道已立即冻结并强制终止远端 PTY 会话。
    PtyRecordingFrozen {
        /// 被冻结终止的 PTY 会话 ID。
        session_id: Uuid,
        /// 目标连接引用。
        connection_ref: ConnectionRef,
        /// 目标连接名。
        connection_name: String,
        /// 脱敏后的故障原因。
        reason: String,
    },
    /// PTY 会话关闭或故障收尾时写入 `session_closed` 审计失败（存在审计缺口）。
    SessionAuditWriteFailed {
        /// 会话 ID。
        session_id: Uuid,
        /// 会话类型。
        session_type: SessionType,
        /// 脱敏后的错误原因。
        detail: String,
    },
}

/// 构造 [`SessionManager`] 所需的内部共享依赖包。
pub(crate) struct SessionManagerDeps {
    pub(crate) vault: Arc<dyn VaultFacade>,
    pub(crate) db_manager: Option<Arc<DbConnectionManager>>,
    pub(crate) ssh_manager: Option<Arc<SshConnectionManager>>,
    pub(crate) policy: Arc<PolicyEngine>,
    pub(crate) approvals: ApprovalQueue,
    pub(crate) redactor: Redactor,
    pub(crate) audit: Arc<AuditStore>,
    pub(crate) session_audit: Option<Arc<SessionAuditStore>>,
    pub(crate) mcp_grants: Arc<McpGrantStore>,
    pub(crate) recordings_dir: PathBuf,
    pub(crate) config: SessionConfig,
    pub(crate) row_threshold: u64,
}

/// `SessionManager` 内部共享上下文（供 4 类会话模块共用，严禁暴露明文凭据）。
pub(crate) struct SessionContext {
    pub(crate) vault: Arc<dyn VaultFacade>,
    pub(crate) db_manager: Option<Arc<DbConnectionManager>>,
    pub(crate) ssh_manager: Option<Arc<SshConnectionManager>>,
    pub(crate) policy: Arc<PolicyEngine>,
    pub(crate) approvals: ApprovalQueue,
    pub(crate) redactor: Redactor,
    pub(crate) audit: Arc<AuditStore>,
    session_audit: OnceCell<Arc<SessionAuditStore>>,
    pub(crate) mcp_grants: Arc<McpGrantStore>,
    pub(crate) recordings_dir: PathBuf,
    pub(crate) config: SessionConfig,
    pub(crate) row_threshold: u64,
    alert_tx: broadcast::Sender<SessionAlert>,
}

impl SessionContext {
    pub(crate) fn new(deps: SessionManagerDeps) -> Self {
        let session_audit = match deps.session_audit {
            Some(store) => OnceCell::const_new_with(store),
            None => OnceCell::new(),
        };
        let (alert_tx, _) = broadcast::channel(64);
        Self {
            vault: deps.vault,
            db_manager: deps.db_manager,
            ssh_manager: deps.ssh_manager,
            policy: deps.policy,
            approvals: deps.approvals,
            redactor: deps.redactor,
            audit: deps.audit,
            session_audit,
            mcp_grants: deps.mcp_grants,
            recordings_dir: deps.recordings_dir,
            config: deps.config,
            row_threshold: deps.row_threshold,
            alert_tx,
        }
    }

    /// 获取已初始化的 [`SessionAuditStore`]（文件/内存一键装配均提前注入；兜底仅用于未注入的老同步测试）。
    pub(crate) async fn session_audit(&self) -> Result<Arc<SessionAuditStore>, DispatchError> {
        let store = self
            .session_audit
            .get_or_try_init(|| async {
                let s = SessionAuditStore::open_in_memory().await?;
                Ok::<_, opskeel_audit::AuditError>(Arc::new(s))
            })
            .await
            .map_err(|err| DispatchError::AuditFailure {
                stage: "session_audit_init",
                detail: self.redactor.redact_payload(&err.to_string()),
            })?;
        Ok(Arc::clone(store))
    }

    pub(crate) async fn close_session_audit(&self) {
        if let Some(store) = self.session_audit.get() {
            store.close().await;
        }
    }

    pub(crate) fn subscribe_alerts(&self) -> broadcast::Receiver<SessionAlert> {
        self.alert_tx.subscribe()
    }

    pub(crate) fn emit_alert(&self, alert: SessionAlert) {
        let _ = self.alert_tx.send(alert);
    }

    /// 校验调用主体必须为 `Principal::Human`；非人工主体一律写入拒绝审计并返回
    /// [`DispatchError::SessionPrincipalDenied`]。
    pub(crate) async fn ensure_human(
        &self,
        principal: &Principal,
        session_type: SessionType,
        capability: &'static str,
        target: Option<ConnectionRef>,
        session_id: Option<Uuid>,
        payload: &Value,
    ) -> Result<(), DispatchError> {
        if !principal.is_automated() {
            return Ok(());
        }
        let started = Instant::now();
        let env = self.best_effort_environment(target).await;
        let ctx = InvokeCtx::from_request(
            InvokeRequest {
                principal: principal.clone(),
                target,
                parent: session_id,
                timeout: Duration::from_secs(5),
            },
            env,
        );
        let reason = format!(
            "ADR-002 安全红线：{} 会话仅允许桌面端人工（Human）操作，严禁自动主体 `{}` 接入",
            session_type.as_str(),
            principal.kind()
        );
        let cap_id = CapabilityId::new(capability).expect("static session capability id is valid");
        let mut ev = AuditEvent::from_ctx(
            &ctx,
            cap_id,
            format_redacted_audit_payload(&self.redactor, payload),
            canonical_params_hash(payload),
            RiskLevel::L3,
            AuditDecision::Denied,
        );
        if ev.session_id.is_none() {
            ev.session_id = session_id;
        }
        ev.risk_reasons = vec![RiskReason::new(
            RiskCode::PrivilegeEscalation,
            reason.clone(),
        )];
        ev.duration_ms = Some(elapsed_ms(started));
        ev.error = Some(reason.clone());
        self.append_main_audit("session_principal_guard", &ev)
            .await?;

        Err(DispatchError::SessionPrincipalDenied {
            session_type,
            principal_kind: principal.kind().to_owned(),
            reason,
        })
    }

    pub(crate) async fn best_effort_environment(
        &self,
        target: Option<ConnectionRef>,
    ) -> Environment {
        match target {
            Some(conn_ref) => self
                .vault
                .resolve_environment(conn_ref)
                .await
                .unwrap_or(Environment::Unknown),
            None => Environment::Unknown,
        }
    }

    pub(crate) async fn resolve_connection(
        &self,
        conn_ref: ConnectionRef,
    ) -> Result<ConnectionRecord, DispatchError> {
        match self.vault.get_connection(conn_ref).await {
            Ok(rec) => Ok(rec),
            Err(VaultError::ConnectionNotFound { id }) => {
                Err(DispatchError::TargetNotFound { connection_id: id })
            }
            Err(err) => Err(DispatchError::TargetResolutionFailed {
                detail: self.redactor.redact_payload(&err.to_string()),
            }),
        }
    }

    pub(crate) async fn append_main_audit(
        &self,
        stage: &'static str,
        event: &AuditEvent,
    ) -> Result<AuditRecord, DispatchError> {
        self.audit
            .append(event)
            .await
            .map_err(|err| DispatchError::AuditFailure {
                stage,
                detail: self.redactor.redact_payload(&err.to_string()),
            })
    }

    pub(crate) async fn record_session_started(
        &self,
        event: &SessionStartedEvent,
    ) -> Result<SessionAuditRecord, DispatchError> {
        let store = self.session_audit().await?;
        store
            .record_session_started(event)
            .await
            .map_err(|err| DispatchError::AuditFailure {
                stage: "session_started",
                detail: self.redactor.redact_payload(&err.to_string()),
            })
    }

    pub(crate) async fn record_session_closed(
        &self,
        event: &SessionClosedEvent,
    ) -> Result<SessionAuditRecord, DispatchError> {
        let store = self.session_audit().await?;
        store
            .record_session_closed(event)
            .await
            .map_err(|err| DispatchError::AuditFailure {
                stage: "session_closed",
                detail: self.redactor.redact_payload(&err.to_string()),
            })
    }

    /// 面向 AI / 自动主体的强制文本脱敏与体量裁剪（同时覆盖值正则与 CLI 口令规则，
    /// 绝不受 `Principal::Human` 跳过脱敏影响）。
    pub(crate) fn redact_text_for_ai(
        &self,
        raw: &str,
        conn_ref: Option<ConnectionRef>,
        max_lines: usize,
        max_bytes: usize,
    ) -> (String, bool, Option<TruncationSummary>, RedactionStats) {
        let payload_redacted = redact_payload(raw);
        let payload_changed = payload_redacted != raw;

        let clamped_rows = max_lines.clamp(1, HARD_MAX_ROWS);
        let clamped_bytes = max_bytes.clamp(1, HARD_MAX_BYTES);
        let limits = OutputLimits::new(clamped_rows, clamped_bytes).unwrap_or_default();
        let ai_redactor = Redactor::new(limits, self.redactor.rules().to_vec());
        let sentinel_ai = Principal::BuiltinAgent {
            session: Uuid::nil(),
            model: "opskeel-redact-sentinel".into(),
        };
        let out_ctx = conn_ref.map_or_else(OutputContext::none, OutputContext::for_ref);
        let output = Output {
            body: OutputBody::Text {
                text: payload_redacted,
                truncated: false,
            },
            rows_affected: None,
        };
        let mut res = ai_redactor.redact_output(&output, &sentinel_ai, &out_ctx);
        let text = match res.output.body {
            OutputBody::Text { text, .. } => text,
            _ => String::new(),
        };
        if payload_changed {
            let tag_hits = count_redaction_markers(&text);
            res.stats.value_redactions = res.stats.value_redactions.max(tag_hits.max(1));
        }
        (text, res.truncated, res.truncation_summary, res.stats)
    }
}

pub(crate) fn count_redaction_markers(text: &str) -> usize {
    text.matches("[已脱敏:").count()
}

pub(crate) fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

pub(crate) mod utc_rfc3339 {
    use serde::{Deserialize, Deserializer, Serializer};
    use time::format_description::well_known::Rfc3339;
    use time::{OffsetDateTime, UtcOffset};

    pub(crate) fn serialize<S>(ts: &OffsetDateTime, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let formatted = opskeel_audit::format_ts(*ts).map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(&formatted)
    }

    pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<OffsetDateTime, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        OffsetDateTime::parse(&raw, &Rfc3339)
            .map(|ts| ts.to_offset(UtcOffset::UTC))
            .map_err(serde::de::Error::custom)
    }
}

/// OpsKeel 受控有状态会话统一管理器（通过 `dispatcher.sessions()` 访问）。
pub struct SessionManager {
    ctx: Arc<SessionContext>,
    db: Arc<db::DbSessionRegistry>,
    pty: Arc<pty::PtySessionRegistry>,
    tunnel: Arc<tunnel::TunnelSessionRegistry>,
    stream: Arc<stream::StreamSessionRegistry>,
}

impl fmt::Debug for SessionManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionManager")
            .field("recordings_dir", &self.ctx.recordings_dir)
            .field("config", &self.ctx.config)
            .finish()
    }
}

impl SessionManager {
    pub(crate) fn new(deps: SessionManagerDeps) -> Self {
        let ctx = Arc::new(SessionContext::new(deps));
        Self {
            db: Arc::new(db::DbSessionRegistry::new(Arc::clone(&ctx))),
            pty: Arc::new(pty::PtySessionRegistry::new(Arc::clone(&ctx))),
            tunnel: Arc::new(tunnel::TunnelSessionRegistry::new(Arc::clone(&ctx))),
            stream: Arc::new(stream::StreamSessionRegistry::new(Arc::clone(&ctx))),
            ctx,
        }
    }

    /// 订阅全局会话安全告警事件（如 PTY 录像故障冻结终止、审计写入失败）。
    pub fn subscribe_alerts(&self) -> broadcast::Receiver<SessionAlert> {
        self.ctx.subscribe_alerts()
    }

    /// 获取当前配置的终端录像存储目录。
    pub fn recordings_dir(&self) -> &Path {
        &self.ctx.recordings_dir
    }

    pub(crate) async fn session_audit(&self) -> Result<Arc<SessionAuditStore>, DispatchError> {
        self.ctx.session_audit().await
    }

    /// 当目标连接被更新、删除、凭据变更或环境标签变化时，自动回滚并关闭绑定到该连接的全部活跃会话。
    pub async fn close_sessions_for_connection(&self, conn: ConnectionRef, reason: &str) {
        self.db.close_for_connection(conn, reason).await;
        self.pty.close_for_connection(conn, reason).await;
        self.tunnel.close_for_connection(conn, reason).await;
        self.stream.close_for_connection(conn, reason).await;
    }

    /// 显式回收全部已空闲超时的 `DbSession`（自动回滚未提交事务并追加 `session_closed`）。
    pub async fn cleanup_expired_db_sessions(&self) -> usize {
        self.db.cleanup_expired().await
    }

    /// 确定性关闭全部受控会话：回滚所有未提交数据库事务、封口全部 PTY 录像、
    /// 回收全部端口转发监听端口并停止全部日志流，逐一追加 `session_closed` 审计。
    pub async fn shutdown(&self) {
        self.db.shutdown().await;
        self.pty.shutdown().await;
        self.tunnel.shutdown().await;
        self.stream.shutdown().await;
    }

    pub(crate) async fn close_stores(&self) {
        self.ctx.close_session_audit().await;
    }

    // ------------------------------------------------------------------ 1. DbSession（仅 Human）

    /// 打开独占单连接 SQL 事务会话（仅限 `Principal::Human`）。
    pub async fn open_db_session(
        &self,
        principal: &Principal,
        conn: ConnectionRef,
        options: DbSessionOpenOptions,
    ) -> Result<DbSessionInfo, DispatchError> {
        self.db.open_db_session(principal, conn, options).await
    }

    /// 列出当前活跃的 SQL 事务会话（仅限 `Principal::Human`）。
    pub async fn list_db_sessions(
        &self,
        principal: &Principal,
    ) -> Result<Vec<DbSessionInfo>, DispatchError> {
        self.db.list_db_sessions(principal).await
    }

    /// 在指定 SQL 会话中显式开启事务（`BEGIN` / `START TRANSACTION`）。
    pub async fn begin_tx(
        &self,
        principal: &Principal,
        session_id: Uuid,
    ) -> Result<DbSessionInfo, DispatchError> {
        self.db.begin_tx(principal, session_id).await
    }

    /// 在已开启事务的 SQL 会话中创建命名 `SAVEPOINT`。
    pub async fn savepoint(
        &self,
        principal: &Principal,
        session_id: Uuid,
        name: &str,
    ) -> Result<DbSessionInfo, DispatchError> {
        self.db.savepoint(principal, session_id, name).await
    }

    /// 在已开启事务的 SQL 会话中回滚到指定 `SAVEPOINT`（不影响之前未提交变更）。
    pub async fn rollback_to_savepoint(
        &self,
        principal: &Principal,
        session_id: Uuid,
        name: &str,
    ) -> Result<DbSessionInfo, DispatchError> {
        self.db
            .rollback_to_savepoint(principal, session_id, name)
            .await
    }

    /// 在已开启事务的 SQL 会话中释放指定 `SAVEPOINT`。
    pub async fn release_savepoint(
        &self,
        principal: &Principal,
        session_id: Uuid,
        name: &str,
    ) -> Result<DbSessionInfo, DispatchError> {
        self.db.release_savepoint(principal, session_id, name).await
    }

    /// 在 SQL 事务会话内执行无副作用 DML 写前预览：
    /// - 开发/测试/预发环境（已开事务内）严格仅用 `SAVEPOINT` → `ROLLBACK TO SAVEPOINT` → `RELEASE SAVEPOINT`；
    /// - 生产/未标注环境严格仅走只读 `EXPLAIN` 估算预览（绝不开启写事务）。
    pub async fn preview_db_session_dml(
        &self,
        principal: &Principal,
        session_id: Uuid,
        sql: &str,
    ) -> Result<DbSessionPreview, DispatchError> {
        self.db
            .preview_db_session_dml(principal, session_id, sql)
            .await
    }

    /// 在 SQL 事务会话内执行受控查询（完整风险 → 策略 → 预览 → 审批 → 双哈希复核 → 执行 → 审计）。
    pub async fn query(
        &self,
        principal: &Principal,
        session_id: Uuid,
        sql: &str,
        timeout: Option<Duration>,
        max_rows: Option<usize>,
    ) -> Result<DbSessionQueryOutcome, DispatchError> {
        self.db
            .query(principal, session_id, sql, timeout, max_rows)
            .await
    }

    /// 在 SQL 事务会话内执行受控写语句（完整风险 → 策略 → `SAVEPOINT`/只读 `EXPLAIN` 预览 → 审批 → 双哈希复核 → 执行 → 审计）。
    pub async fn execute(
        &self,
        principal: &Principal,
        session_id: Uuid,
        sql: &str,
        timeout: Option<Duration>,
    ) -> Result<DbSessionExecuteOutcome, DispatchError> {
        self.db.execute(principal, session_id, sql, timeout).await
    }

    /// 提交当前 SQL 会话的显式事务（`COMMIT`）。
    pub async fn commit_tx(
        &self,
        principal: &Principal,
        session_id: Uuid,
    ) -> Result<DbSessionInfo, DispatchError> {
        self.db.commit_tx(principal, session_id).await
    }

    /// 回滚当前 SQL 会话的显式事务（`ROLLBACK`）。
    pub async fn rollback_tx(
        &self,
        principal: &Principal,
        session_id: Uuid,
    ) -> Result<DbSessionInfo, DispatchError> {
        self.db.rollback_tx(principal, session_id).await
    }

    /// 中断 SQL 会话中正在执行的查询并安全清理会话（自动回滚未提交事务并写 `session_closed`）。
    pub async fn cancel_active_query(
        &self,
        principal: &Principal,
        session_id: Uuid,
    ) -> Result<(), DispatchError> {
        self.db.cancel_active_query(principal, session_id).await
    }

    /// 关闭 SQL 事务会话（自动回滚未提交事务、销毁物理连接并追加 `session_closed` 审计）。
    pub async fn close_db_session(
        &self,
        principal: &Principal,
        session_id: Uuid,
    ) -> Result<(), DispatchError> {
        self.db.close_db_session(principal, session_id).await
    }

    // ------------------------------------------------------------------ 2. PtySession（仅 Human）

    /// 打开受控 SSH 交互式终端会话（仅限 `Principal::Human`；预发/生产/未标注强制准入确认；
    /// 强制前置创建脱敏录像与 `session_started` 审计，任一失败直接拒绝建连）。
    pub async fn open_pty_session(
        &self,
        principal: &Principal,
        conn: ConnectionRef,
        options: PtySessionOpenOptions,
    ) -> Result<PtySessionOpenResult, DispatchError> {
        self.pty.open_pty_session(principal, conn, options).await
    }

    /// 使用自定义底层录像 [`std::io::Write`] 打开受控 PTY 会话（仅测试配置启用，
    /// 生产构建严格只暴露强制落盘 `0600` 的 [`Self::open_pty_session`]，杜绝绕过落盘录像）。
    #[cfg(test)]
    pub(crate) async fn open_pty_session_with_writer<W>(
        &self,
        principal: &Principal,
        conn: ConnectionRef,
        options: PtySessionOpenOptions,
        writer: W,
    ) -> Result<PtySessionOpenResult, DispatchError>
    where
        W: std::io::Write + Send + 'static,
    {
        self.pty
            .open_pty_session_with_writer(principal, conn, options, writer)
            .await
    }

    /// 列出当前活跃的 PTY 会话（仅限 `Principal::Human`）。
    pub async fn list_pty_sessions(
        &self,
        principal: &Principal,
    ) -> Result<Vec<PtySessionInfo>, DispatchError> {
        self.pty.list_pty_sessions(principal).await
    }

    /// 订阅指定 PTY 会话的实时输出/冻结/关闭事件流（仅限 `Principal::Human`）。
    pub async fn subscribe_pty_events(
        &self,
        principal: &Principal,
        session_id: Uuid,
    ) -> Result<broadcast::Receiver<PtySessionEvent>, DispatchError> {
        self.pty.subscribe_pty_events(principal, session_id).await
    }

    /// 向指定 PTY 交互终端写入人工键盘输入（仅限 `Principal::Human`；若录像已冻结立即拒绝）。
    pub async fn write_pty(
        &self,
        principal: &Principal,
        session_id: Uuid,
        data: &[u8],
    ) -> Result<(), DispatchError> {
        self.pty.write_pty(principal, session_id, data).await
    }

    /// 调整指定 PTY 交互终端窗口尺寸（仅限 `Principal::Human`）。
    pub async fn resize_pty(
        &self,
        principal: &Principal,
        session_id: Uuid,
        cols: u32,
        rows: u32,
    ) -> Result<(), DispatchError> {
        self.pty.resize_pty(principal, session_id, cols, rows).await
    }

    /// 主动关闭 PTY 交互终端：封口录像计算 SHA-256 并只追加 `session_closed` 审计。
    pub async fn close_pty_session(
        &self,
        principal: &Principal,
        session_id: Uuid,
    ) -> Result<Option<opskeel_audit::RecordingSummary>, DispatchError> {
        self.pty.close_pty_session(principal, session_id).await
    }

    /// 单向脱敏截屏送 AI（ADR-002 §2.2）：仅限人工对已有 PTY 会话发起，经 `opskeel-redact` 强制脱敏与体量裁剪，
    /// 写入主审计日志后返回只读安全文本与脱敏统计（绝不提供 AI 写 PTY 的反向通道）。
    pub async fn capture_terminal_for_ai(
        &self,
        principal: &Principal,
        session_id: Uuid,
        raw_snippet: &str,
    ) -> Result<TerminalCaptureForAi, DispatchError> {
        self.pty
            .capture_terminal_for_ai(principal, session_id, raw_snippet)
            .await
    }

    // ------------------------------------------------------------------ 3. TunnelSession（仅 Human）

    /// 建立托管 SSH 本地端口转发隧道（仅限 `Principal::Human`，默认强制绑定 `127.0.0.1`）。
    pub async fn open_tunnel(
        &self,
        principal: &Principal,
        conn: ConnectionRef,
        spec: opskeel_caps::LocalForwardSpec,
        connect_options: Option<opskeel_caps::SshConnectOptions>,
    ) -> Result<TunnelSessionInfo, DispatchError> {
        self.tunnel
            .open_tunnel(principal, conn, spec, connect_options)
            .await
    }

    /// 列出当前活跃的 SSH 端口转发隧道（仅限 `Principal::Human`，MCP 永不可见）。
    pub async fn list_tunnels(
        &self,
        principal: &Principal,
    ) -> Result<Vec<TunnelSessionInfo>, DispatchError> {
        self.tunnel.list_tunnels(principal).await
    }

    /// 关闭指定 SSH 端口转发隧道，确定性回收本地监听端口并追加 `session_closed` 审计。
    pub async fn close_tunnel(
        &self,
        principal: &Principal,
        session_id: Uuid,
    ) -> Result<(), DispatchError> {
        self.tunnel.close_tunnel(principal, session_id).await
    }

    /// 关闭全部活跃 SSH 端口转发隧道并确定性回收全部监听端口，返回关闭数量。
    pub async fn close_all_tunnels(&self, principal: &Principal) -> Result<usize, DispatchError> {
        self.tunnel.close_all_tunnels(principal).await
    }

    // ------------------------------------------------------------------ 4. StreamSession（人工持续 + 自动有界脱敏）

    /// 打开单机日志流会话（人工支持持续跟踪；自动主体强制带超时、行数与字节上限并经策略校验与 `opskeel-redact` 脱敏）。
    pub async fn open_stream(
        &self,
        principal: &Principal,
        conn: ConnectionRef,
        options: StreamSessionOpenOptions,
    ) -> Result<StreamSessionOpenResult, DispatchError> {
        self.stream.open_stream(principal, conn, options).await
    }

    /// 列出当前活跃日志流会话（自动主体仅可见自己发起的流，人工可见全部流）。
    pub async fn list_streams(
        &self,
        principal: &Principal,
    ) -> Result<Vec<StreamSessionInfo>, DispatchError> {
        self.stream.list_streams(principal).await
    }

    /// 关闭指定日志流会话并确定性释放后台任务与资源，追加 `session_closed` 审计。
    pub async fn close_stream(
        &self,
        principal: &Principal,
        session_id: Uuid,
    ) -> Result<(), DispatchError> {
        self.stream.close_stream(principal, session_id).await
    }
}
