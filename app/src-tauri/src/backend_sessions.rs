//! 受控有状态会话（`DbSession` / `PtySession` / `TunnelSession` / `StreamSession`）、
//! 录像安全回放、老工具导入、审计外部锚点、会话完整性与 MCP 精细授权适配实现。
//!
//! 架构与安全红线：
//! - 全部人工独占会话固定注入 `self.human_principal()`（`Principal::Human`），绝不暴露给 AI/Agent；
//! - `read_pty_recording` 严格仅接收 `session_id`（UUID），仅读取 `SessionAuditStore` 中已登记的
//!   `recording_path` 并校验 `canonicalize(path).starts_with(canonicalize(recordings_dir))`，彻底防路径穿越；
//! - 写操作预览与回滚 SQL 草稿明确标注「仅作草稿，绝不自动执行」；
//! - MCP 写授权必须绑定单一连接且由 `Dispatcher` / `opskeel-mcp` 严拒永久禁止项。

use std::collections::BTreeMap;
use std::fs::File;
use std::future::Future;
use std::io::Read;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use opskeel_core::{
    CapError, Capability, CapabilityId, CapabilitySpec, ConnectionRef, Domain, Effect, InvokeCtx,
    InvokeRequest, Output, OutputBody, ParseOutcome, Preview, PreviewDetail, Principal, ResultKind,
    RiskAssessment, RiskCode, RiskLevel, RiskReason, Schema, Value,
};
use opskeel_dispatch::{
    AnchorError, AnchorVerification, CAP_DB_SCHEMA, DEFAULT_TERMINAL_CAPTURE_MAX_BYTES,
    DEFAULT_TERMINAL_CAPTURE_MAX_LINES, DbEngine, DbSessionInfo, DbSessionMode,
    DbSessionOpenOptions, DispatchError, Dispatcher, LegacyImportPreview, LocalForwardSpec,
    McpGrantSummary, OffsetDateTime, OutputContext, OutputLimits, PtyAdmissionConfirmation,
    PtySessionEvent, PtySessionInfo, PtySessionOpenOptions, RecordingSummary, Redactor,
    RollbackSqlDraft, SessionFilter, SessionSummary, StdinRecordingPolicy,
    StdinRiskAcknowledgement, StreamSessionInfo, StreamSessionOpenOptions, TerminalCaptureForAi,
    TunnelSessionInfo, read_anchor_file, write_anchor_file,
};
use serde_json::json;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::backend::{
    DesktopBackend, PtyEventSink, parse_connection_ref, parse_uuid, trim_non_empty,
};
use crate::base64_util::{decode_base64, encode_base64};
use crate::dto::{
    ActiveWorkloadDto, AuditAnchorExportDto, AuditAnchorVerifyDto, AuditChainStatusDto,
    CaptureTerminalForAiInput, ConnectionDetailDto, DbSessionExecuteInput,
    DbSessionExecuteResponseDto, DbSessionPreviewInput, DbSessionPreviewResponseDto,
    DbSessionQueryInput, DbSessionQueryResponseDto, DbSessionSavepointInput,
    ExportAuditAnchorInput, GrantMcpCapabilityInput, ImportLegacyConnectionsInput,
    LegacyImportResponseDto, McpCapabilityCatalogItemDto, OpenDbSessionInput, OpenPtySessionInput,
    OpenStreamSessionInput, OpenTunnelSessionInput, PreviewLegacyImportInput, PtyEventPayloadDto,
    PtyRecordingContentDto, ResizePtySessionInput, SanitizeExcerptForAiInput,
    SanitizedExcerptForAiDto, SessionAuditSearchInput, SessionIntegrityReportDto,
    StreamEventPayloadDto, VerifyAuditAnchorInput, WritePtySessionInput,
};
use crate::error::AppError;

/// 桌面端人工专用脱敏摘录审计能力 ID（`session.*` 前缀，对 MCP 与内置 Agent 均永久不可见且严禁授权）。
pub(crate) const CAP_SESSION_SANITIZE_EXCERPT_AI: &str = "session.sanitize_excerpt_for_ai";

/// 回滚 SQL 草稿自动生成的最大行数上限（超过即要求分批或备份恢复，ADR-001 §2.3）。
const MAX_SESSION_ROLLBACK_ROWS: usize = 200;

/// 幂等向 [`Dispatcher`] 注册桌面端人工专用脱敏摘录审计能力。
pub(crate) fn register_desktop_sanitize_capability(dispatcher: &Dispatcher) {
    if dispatcher
        .get_capability_spec(CAP_SESSION_SANITIZE_EXCERPT_AI)
        .is_some()
    {
        return;
    }
    let _ = dispatcher.register_capability(Arc::new(DesktopExcerptSanitizeCap::new()));
}

struct DesktopExcerptSanitizeCap {
    spec: CapabilitySpec,
}

impl DesktopExcerptSanitizeCap {
    fn new() -> Self {
        let params_schema: Schema = serde_json::from_value(json!({
            "type": "object",
            "properties": {
                "source_kind": { "type": "string" },
                "raw_bytes": { "type": "integer", "minimum": 0 },
                "redacted_bytes": { "type": "integer", "minimum": 0 },
                "truncated": { "type": "boolean" },
                "value_redactions": { "type": "integer", "minimum": 0 },
                "snippet_preview": { "type": "string" }
            },
            "required": ["source_kind", "raw_bytes", "redacted_bytes", "truncated", "value_redactions"]
        }))
        .expect("static JSON schema for desktop sanitize audit capability must be valid");
        Self {
            spec: CapabilitySpec {
                id: CapabilityId::new(CAP_SESSION_SANITIZE_EXCERPT_AI)
                    .expect("static capability id is valid"),
                title: "桌面摘录脱敏送 AI 审计".into(),
                description:
                    "仅限桌面端人工触发：记录已脱敏并裁剪的服务日志/缓冲摘录送 AI 行为，不含原始明文。"
                        .into(),
                domain: Domain::Meta,
                effect: Effect::Read,
                params_schema,
                result_kind: ResultKind::Json,
                default_timeout: Duration::from_secs(5),
                supports_preview: false,
            },
        }
    }
}

impl Capability for DesktopExcerptSanitizeCap {
    fn spec(&self) -> &CapabilitySpec {
        &self.spec
    }

    fn assess<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        ctx: &'life1 InvokeCtx,
        _params: &'life2 Value,
    ) -> Pin<Box<dyn Future<Output = RiskAssessment> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        let is_human = matches!(ctx.principal(), Principal::Human { .. });
        Box::pin(async move {
            if !is_human {
                return RiskAssessment::new(
                    RiskLevel::L4,
                    vec![RiskReason::new(
                        RiskCode::PrivilegeEscalation,
                        "仅桌面端人工可发起摘录脱敏送 AI 审计记录",
                    )],
                    ParseOutcome::Parsed,
                    None,
                );
            }
            RiskAssessment::new(RiskLevel::L0, Vec::new(), ParseOutcome::Parsed, None)
        })
    }

    fn preview<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        _ctx: &'life1 InvokeCtx,
        _params: &'life2 Value,
    ) -> Pin<Box<dyn Future<Output = Option<Preview>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async { None })
    }

    fn execute<'life0, 'life1, 'async_trait>(
        &'life0 self,
        ctx: &'life1 InvokeCtx,
        params: Value,
    ) -> Pin<Box<dyn Future<Output = Result<Output, CapError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        let is_human = matches!(ctx.principal(), Principal::Human { .. });
        Box::pin(async move {
            if !is_human {
                return Err(CapError::Unsupported(
                    "仅桌面端人工可触发摘录脱敏送 AI 审计记录".into(),
                ));
            }
            Ok(Output {
                body: OutputBody::Json {
                    value: json!({
                        "recorded": true,
                        "source_kind": params.get("source_kind").cloned().unwrap_or(Value::Null),
                    }),
                },
                rows_affected: None,
            })
        })
    }
}

/// 独立可测的 PTY 实时事件转发循环：
/// 收到 `RecordingFrozen` 时绝不提前退出，确保紧随其后的 `Closed { reason, recording_summary }` 完整到达前端。
pub(crate) fn spawn_pty_event_forwarder(
    session_id: String,
    mut rx: tokio::sync::broadcast::Receiver<PtySessionEvent>,
    sink: Option<PtyEventSink>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    let is_closed = matches!(ev, PtySessionEvent::Closed { .. });
                    if let Some(ref emit) = sink {
                        emit(pty_event_to_dto(&session_id, ev));
                    }
                    if is_closed {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    })
}

/// 读取 PTY 录像文本的最大安全字节上限（16 MiB，防止畸形大文件造成 WebView OOM）。
const MAX_RECORDING_READ_BYTES: u64 = 16 * 1024 * 1024;

/// 回滚草稿统一安全警示语（ADR-001 §2.1）。
const ROLLBACK_DRAFT_NOTICE: &str =
    "仅作回滚 SQL 草稿，绝不自动执行；执行前须人工核对并发值与影响范围，并重新走策略审批与审计。";

/// 单次 SQL 会话操作允许的最大超时（10 分钟）。
const MAX_SESSION_SQL_TIMEOUT_MS: u64 = 10 * 60 * 1_000;

/// 永久禁止对外部 MCP 客户端暴露的能力补充清单（供 UI 明确告知用户）。
const MCP_FORBIDDEN_CATALOG: &[(&str, &str, &str)] = &[
    (
        "meta.audit_search",
        "审计日志检索",
        "永久禁止外部 MCP 访问审计库，防止外部 Agent 探测脱敏或安全策略记录",
    ),
    (
        "session.*",
        "受控有状态会话（DbSession / PtySession / StreamSession）",
        "仅限桌面端人工 GUI 使用，严禁外部 MCP 或 AI 接入",
    ),
    (
        "ssh.tunnel_*",
        "SSH 本地端口转发隧道",
        "永久禁止向 MCP 暴露，防止外部 Agent 借本地转发端口绕过策略引擎",
    ),
    (
        "pty.*",
        "SSH 交互式终端（PTY）",
        "ADR-002 不可妥协红线：AI/MCP 永不授予交互终端写权限",
    ),
];

impl DesktopBackend {
    // ------------------------------------------------------------------ 活跃工作负载汇总

    /// 权威汇总当前桌面端全部活跃工作负载（供 `useUpdater.canRestart` 防误重启与工作台状态概览）。
    pub async fn active_workload_status(&self) -> ActiveWorkloadDto {
        let principal = self.human_principal();
        let pending_approval_count = self.dispatcher.pending_approval_count();
        let db_sessions = self
            .dispatcher
            .sessions()
            .list_db_sessions(&principal)
            .await
            .unwrap_or_default();
        let active_db_session_count = db_sessions.len();
        let active_db_transaction_count = db_sessions.iter().filter(|s| s.in_transaction).count();
        let active_pty_session_count = self
            .dispatcher
            .sessions()
            .list_pty_sessions(&principal)
            .await
            .map(|v| v.len())
            .unwrap_or(0);
        let active_tunnel_count = self
            .dispatcher
            .sessions()
            .list_tunnels(&principal)
            .await
            .map(|v| v.len())
            .unwrap_or(0);
        let active_stream_count = self
            .dispatcher
            .sessions()
            .list_streams(&principal)
            .await
            .map(|v| v.len())
            .unwrap_or(0);
        let active_agent_run_count = self.agent_store.active_run_count();

        let mut blocking_reasons = Vec::new();
        if pending_approval_count > 0 {
            blocking_reasons.push(format!("有 {pending_approval_count} 条待处理操作审批"));
        }
        if active_db_transaction_count > 0 {
            blocking_reasons.push(format!(
                "有 {active_db_transaction_count} 个未提交的 SQL 事务会话"
            ));
        }
        if active_pty_session_count > 0 {
            blocking_reasons.push(format!(
                "有 {active_pty_session_count} 个正在录像的 SSH 交互终端会话"
            ));
        }
        if active_tunnel_count > 0 {
            blocking_reasons.push(format!(
                "有 {active_tunnel_count} 条活跃的 SSH 端口转发隧道"
            ));
        }
        if active_stream_count > 0 {
            blocking_reasons.push(format!("有 {active_stream_count} 条活跃的实时服务日志流"));
        }
        if active_agent_run_count > 0 {
            blocking_reasons.push(format!(
                "有 {active_agent_run_count} 个运行中的内置 Agent 任务"
            ));
        }

        let total_blocking_count = pending_approval_count
            + active_db_transaction_count
            + active_pty_session_count
            + active_tunnel_count
            + active_stream_count
            + active_agent_run_count;

        ActiveWorkloadDto {
            pending_approval_count,
            active_db_session_count,
            active_db_transaction_count,
            active_pty_session_count,
            active_tunnel_count,
            active_stream_count,
            active_agent_run_count,
            total_blocking_count,
            blocking_reasons,
        }
    }

    // ------------------------------------------------------------------ 1. DbSession（SQL 事务会话）

    /// 打开独占单连接 SQL 事务会话（仅限 `Principal::Human`）。
    pub async fn open_db_session(
        &self,
        input: OpenDbSessionInput,
    ) -> Result<DbSessionInfo, AppError> {
        let conn = parse_connection_ref(&input.connection_id)?;
        let mut opts = match input.mode.unwrap_or(DbSessionMode::ReadWrite) {
            DbSessionMode::ReadOnly => DbSessionOpenOptions::read_only(),
            DbSessionMode::ReadWrite => DbSessionOpenOptions::read_write(),
        };
        if let Some(ms) = input.idle_timeout_ms {
            if ms == 0 {
                return Err(AppError::invalid_input("idleTimeoutMs 必须大于 0"));
            }
            opts = opts.with_idle_timeout(Duration::from_millis(ms));
        }
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .open_db_session(&principal, conn, opts)
            .await?)
    }

    /// 列出当前活跃 SQL 事务会话。
    pub async fn list_db_sessions(&self) -> Result<Vec<DbSessionInfo>, AppError> {
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .list_db_sessions(&principal)
            .await?)
    }

    /// 显式开启事务（`BEGIN`）。
    pub async fn db_session_begin_tx(&self, session_id: &str) -> Result<DbSessionInfo, AppError> {
        let id = parse_uuid(session_id, "sessionId")?;
        let principal = self.human_principal();
        Ok(self.dispatcher.sessions().begin_tx(&principal, id).await?)
    }

    /// 创建命名保存点（`SAVEPOINT`）。
    pub async fn db_session_savepoint(
        &self,
        input: DbSessionSavepointInput,
    ) -> Result<DbSessionInfo, AppError> {
        let id = parse_uuid(&input.session_id, "sessionId")?;
        let name = input.name.trim();
        if name.is_empty() {
            return Err(AppError::invalid_input("savepoint 名称不能为空"));
        }
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .savepoint(&principal, id, name)
            .await?)
    }

    /// 回滚至指定保存点（`ROLLBACK TO SAVEPOINT`）。
    pub async fn db_session_rollback_to_savepoint(
        &self,
        input: DbSessionSavepointInput,
    ) -> Result<DbSessionInfo, AppError> {
        let id = parse_uuid(&input.session_id, "sessionId")?;
        let name = input.name.trim();
        if name.is_empty() {
            return Err(AppError::invalid_input("savepoint 名称不能为空"));
        }
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .rollback_to_savepoint(&principal, id, name)
            .await?)
    }

    /// 释放指定保存点（`RELEASE SAVEPOINT`）。
    pub async fn db_session_release_savepoint(
        &self,
        input: DbSessionSavepointInput,
    ) -> Result<DbSessionInfo, AppError> {
        let id = parse_uuid(&input.session_id, "sessionId")?;
        let name = input.name.trim();
        if name.is_empty() {
            return Err(AppError::invalid_input("savepoint 名称不能为空"));
        }
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .release_savepoint(&principal, id, name)
            .await?)
    }

    /// 无副作用写前预览（非生产 `SAVEPOINT` 试跑，生产只读 `EXPLAIN`）并生成 ADR-001 合规回滚 SQL 草稿。
    pub async fn db_session_preview_dml(
        &self,
        input: DbSessionPreviewInput,
    ) -> Result<DbSessionPreviewResponseDto, AppError> {
        let id = parse_uuid(&input.session_id, "sessionId")?;
        let sql = input.sql.trim();
        if sql.is_empty() {
            return Err(AppError::invalid_input("SQL 不能为空"));
        }
        let principal = self.human_principal();
        let session_info = self.find_db_session_info(&principal, id).await;
        let preview = self
            .dispatcher
            .sessions()
            .preview_db_session_dml(&principal, id, sql)
            .await?;
        let rollback_draft = self
            .build_verified_session_rollback_draft(
                &principal,
                session_info.as_ref(),
                sql,
                preview.preview.as_ref(),
                preview.readonly_explain_only,
                None,
            )
            .await;
        Ok(DbSessionPreviewResponseDto {
            session_id: preview.session_id.to_string(),
            risk_level: preview.assessment.level(),
            risk_reasons: preview.assessment.reasons().to_vec(),
            preview: preview.preview,
            used_savepoint: preview.used_savepoint,
            readonly_explain_only: preview.readonly_explain_only,
            rollback_draft,
        })
    }

    /// 在 SQL 事务会话内执行受控查询。
    pub async fn db_session_query(
        &self,
        input: DbSessionQueryInput,
    ) -> Result<DbSessionQueryResponseDto, AppError> {
        let id = parse_uuid(&input.session_id, "sessionId")?;
        let sql = input.sql.trim();
        if sql.is_empty() {
            return Err(AppError::invalid_input("SQL 不能为空"));
        }
        let timeout = parse_optional_timeout(input.timeout_ms)?;
        let principal = self.human_principal();
        let out = self
            .dispatcher
            .sessions()
            .query(&principal, id, sql, timeout, input.max_rows)
            .await?;
        Ok(DbSessionQueryResponseDto {
            invocation_id: out.invocation_id.to_string(),
            session_id: out.session_id.to_string(),
            result: out.result,
            audit_seq: out.audit_seq,
            notice: out.notice,
            decision: out.decision,
            risk_level: out.assessment.level(),
            risk_reasons: out.assessment.reasons().to_vec(),
        })
    }

    /// 在 SQL 事务会话内执行受控写语句，并透出执行前无副作用预览与回滚 SQL 草稿（绝不自动执行草稿）。
    pub async fn db_session_execute(
        &self,
        input: DbSessionExecuteInput,
    ) -> Result<DbSessionExecuteResponseDto, AppError> {
        let id = parse_uuid(&input.session_id, "sessionId")?;
        let sql = input.sql.trim();
        if sql.is_empty() {
            return Err(AppError::invalid_input("SQL 不能为空"));
        }
        let timeout = parse_optional_timeout(input.timeout_ms)?;
        let principal = self.human_principal();
        let session_info = self.find_db_session_info(&principal, id).await;

        // 先执行无副作用写前预览以采集变更前抽样与回滚草稿（非生产仅 SAVEPOINT、生产仅只读 EXPLAIN）
        let captured_preview = self
            .dispatcher
            .sessions()
            .preview_db_session_dml(&principal, id, sql)
            .await
            .ok();

        // 真正执行仍严格走 SessionManager 完整策略/审批/双哈希复核/先审计后返回流水线；
        // 若被拒绝、审批未过或审计写失败，立即返回 Err，绝不泄漏预览或结果。
        let out = self
            .dispatcher
            .sessions()
            .execute(&principal, id, sql, timeout)
            .await?;

        let (preview, used_savepoint, readonly_explain_only) = match captured_preview {
            Some(p) => (p.preview, p.used_savepoint, p.readonly_explain_only),
            None => (None, false, false),
        };
        let rollback_draft = self
            .build_verified_session_rollback_draft(
                &principal,
                session_info.as_ref(),
                sql,
                preview.as_ref(),
                readonly_explain_only,
                Some(out.result.rows_affected),
            )
            .await;

        Ok(DbSessionExecuteResponseDto {
            invocation_id: out.invocation_id.to_string(),
            session_id: out.session_id.to_string(),
            result: out.result,
            audit_seq: out.audit_seq,
            notice: out.notice,
            ddl_implicit_commit_notice: out.ddl_implicit_commit_notice,
            decision: out.decision,
            risk_level: out.assessment.level(),
            risk_reasons: out.assessment.reasons().to_vec(),
            preview,
            used_savepoint,
            readonly_explain_only,
            rollback_draft,
        })
    }

    /// 提交当前 SQL 事务（`COMMIT`）。
    pub async fn db_session_commit_tx(&self, session_id: &str) -> Result<DbSessionInfo, AppError> {
        let id = parse_uuid(session_id, "sessionId")?;
        let principal = self.human_principal();
        Ok(self.dispatcher.sessions().commit_tx(&principal, id).await?)
    }

    /// 回滚当前 SQL 事务（`ROLLBACK`）。
    pub async fn db_session_rollback_tx(
        &self,
        session_id: &str,
    ) -> Result<DbSessionInfo, AppError> {
        let id = parse_uuid(session_id, "sessionId")?;
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .rollback_tx(&principal, id)
            .await?)
    }

    /// 取消正在执行的 SQL 查询并安全清理会话。
    pub async fn db_session_cancel_query(&self, session_id: &str) -> Result<(), AppError> {
        let id = parse_uuid(session_id, "sessionId")?;
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .cancel_active_query(&principal, id)
            .await?)
    }

    /// 关闭 SQL 事务会话（自动回滚未提交事务并追加 `session_closed` 审计）。
    pub async fn close_db_session(&self, session_id: &str) -> Result<(), AppError> {
        let id = parse_uuid(session_id, "sessionId")?;
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .close_db_session(&principal, id)
            .await?)
    }

    // ------------------------------------------------------------------ 2. PtySession（受控交互终端）

    /// 打开受控 SSH PTY 交互终端（仅限人工 GUI；预发/生产/未标注强制校验准入确认与连接名核对）。
    pub async fn open_pty_session(
        &self,
        input: OpenPtySessionInput,
    ) -> Result<PtySessionInfo, AppError> {
        let conn = parse_connection_ref(&input.connection_id)?;
        let cols = input.cols.unwrap_or(100).clamp(20, 400);
        let rows = input.rows.unwrap_or(30).clamp(5, 200);

        let mut opts = PtySessionOpenOptions::new(cols, rows);
        if let Some(term) = trim_non_empty(input.term) {
            opts.term = term;
        }
        opts.admission = PtyAdmissionConfirmation {
            admission_confirmed: input.admission_confirmed,
            confirmed_connection_name: trim_non_empty(input.confirmed_connection_name),
        };
        if input.record_stdin {
            if !input.stdin_risk_acknowledged {
                return Err(AppError::invalid_input(
                    "开启 stdin 按键录制必须先勾选确认明文按键风险提示",
                ));
            }
            opts.stdin_policy = StdinRecordingPolicy::EnabledWithRiskAck(
                StdinRiskAcknowledgement::acknowledge_plaintext_keystroke_risk(),
            );
        } else {
            opts.stdin_policy = StdinRecordingPolicy::Disabled;
        }

        let principal = self.human_principal();
        let opened = self
            .dispatcher
            .sessions()
            .open_pty_session(&principal, conn, opts)
            .await?;

        let info = opened.info.clone();
        let session_id_str = info.session_id.to_string();
        let forward_task =
            spawn_pty_event_forwarder(session_id_str, opened.events, self.sinks.pty_event.clone());
        self.register_background_task(forward_task);

        Ok(info)
    }

    /// 向受控 PTY 终端写入人工键盘输入（固定 `Principal::Human`，严禁暴露给 AI/Agent）。
    pub async fn write_pty_session(&self, input: WritePtySessionInput) -> Result<(), AppError> {
        let id = parse_uuid(&input.session_id, "sessionId")?;
        let bytes = match (input.data_base64, input.text) {
            (Some(b64), _) => decode_base64(&b64)
                .map_err(|e| AppError::invalid_input(format!("dataBase64 解码失败：{e}")))?,
            (None, Some(text)) => text.into_bytes(),
            (None, None) => return Err(AppError::invalid_input("请提供 text 或 dataBase64 输入")),
        };
        if bytes.is_empty() {
            return Ok(());
        }
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .write_pty(&principal, id, &bytes)
            .await?)
    }

    /// 调整 PTY 终端行列尺寸。
    pub async fn resize_pty_session(&self, input: ResizePtySessionInput) -> Result<(), AppError> {
        let id = parse_uuid(&input.session_id, "sessionId")?;
        if input.cols == 0 || input.rows == 0 {
            return Err(AppError::invalid_input("终端行列尺寸必须大于 0"));
        }
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .resize_pty(&principal, id, input.cols, input.rows)
            .await?)
    }

    /// 主动关闭 PTY 会话并封口录像、追加 `session_closed` 审计。
    pub async fn close_pty_session(
        &self,
        session_id: &str,
    ) -> Result<Option<RecordingSummary>, AppError> {
        let id = parse_uuid(session_id, "sessionId")?;
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .close_pty_session(&principal, id)
            .await?)
    }

    /// 列出当前活跃 PTY 会话。
    pub async fn list_pty_sessions(&self) -> Result<Vec<PtySessionInfo>, AppError> {
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .list_pty_sessions(&principal)
            .await?)
    }

    /// 单向脱敏截屏送 AI（经 `opskeel-redact` 强制脱敏裁剪并写主审计）。
    pub async fn capture_terminal_for_ai(
        &self,
        input: CaptureTerminalForAiInput,
    ) -> Result<TerminalCaptureForAi, AppError> {
        let id = parse_uuid(&input.session_id, "sessionId")?;
        if input.raw_snippet.trim().is_empty() {
            return Err(AppError::invalid_input("截取的终端内容不能为空"));
        }
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .capture_terminal_for_ai(&principal, id, &input.raw_snippet)
            .await?)
    }

    /// 通用服务日志/非活跃终端摘录强脱敏并写主审计送 AI（绝不允许前端把未脱敏原文直传模型）。
    pub async fn sanitize_excerpt_for_ai(
        &self,
        input: SanitizeExcerptForAiInput,
    ) -> Result<SanitizedExcerptForAiDto, AppError> {
        if input.raw_excerpt.trim().is_empty() {
            return Err(AppError::invalid_input("待脱敏摘录内容不能为空"));
        }
        let source_kind = input.source_kind.trim();
        if source_kind.is_empty() {
            return Err(AppError::invalid_input("sourceKind 不能为空"));
        }
        let target: Option<ConnectionRef> = match trim_non_empty(input.connection_id) {
            Some(raw) => {
                let conn_ref = parse_connection_ref(&raw)?;
                let _ = self.dispatcher.get_connection(conn_ref).await?;
                Some(conn_ref)
            }
            None => None,
        };

        // 1. 强制经 `opskeel-redact` 按最严格自动主体标准脱敏与行数/字节上限裁剪
        let limits = OutputLimits::new(
            DEFAULT_TERMINAL_CAPTURE_MAX_LINES,
            DEFAULT_TERMINAL_CAPTURE_MAX_BYTES,
        )
        .unwrap_or_default();
        let redactor = Redactor::new(limits, Vec::new());
        let payload_redacted = redactor.redact_payload(&input.raw_excerpt);
        let payload_changed = payload_redacted != input.raw_excerpt;

        let sentinel_ai = Principal::BuiltinAgent {
            session: Uuid::nil(),
            model: "opskeel-redact-sentinel".into(),
        };
        let out_ctx = target.map_or_else(OutputContext::none, OutputContext::for_ref);
        let raw_output = Output {
            body: OutputBody::Text {
                text: payload_redacted,
                truncated: false,
            },
            rows_affected: None,
        };
        let mut redacted = redactor.redact_output(&raw_output, &sentinel_ai, &out_ctx);
        let redacted_text = match redacted.output.body {
            OutputBody::Text { text, .. } => text,
            _ => String::new(),
        };
        if payload_changed {
            let marker_hits = redacted_text.matches("[已脱敏:").count();
            redacted.stats.value_redactions =
                redacted.stats.value_redactions.max(marker_hits.max(1));
        }

        // 2. 经由 `Dispatcher::invoke` 写主审计哈希链（参数仅含脱敏后摘要与统计，严禁原文明文入审计）
        let preview_end = floor_utf8_boundary(&redacted_text, 256);
        let audit_params = json!({
            "source_kind": source_kind,
            "raw_bytes": input.raw_excerpt.len(),
            "redacted_bytes": redacted_text.len(),
            "truncated": redacted.truncated,
            "value_redactions": redacted.stats.value_redactions,
            "snippet_preview": &redacted_text[..preview_end],
        });
        let req = InvokeRequest {
            principal: self.human_principal(),
            target,
            parent: None,
            timeout: Duration::from_secs(5),
        };
        // 若主审计写入失败，`Dispatcher::invoke` 直接返回 AuditFailure，绝不返回摘录文本。
        let inv = self
            .dispatcher
            .invoke(CAP_SESSION_SANITIZE_EXCERPT_AI, audit_params, req)
            .await?;

        Ok(SanitizedExcerptForAiDto {
            redacted_text,
            truncated: redacted.truncated,
            truncation_summary: redacted.truncation_summary,
            redaction_stats: redacted.stats,
            audit_seq: inv.audit_seq,
            invocation_id: inv.invocation_id.to_string(),
        })
    }

    /// 安全读取指定会话已登记的 `asciicast` v2 录像文件：
    /// 1. 仅接受合法 UUID 格式的 `session_id`，绝不接受前端传入的任意文件路径；
    /// 2. 仅从权威 `SessionAuditStore` 读取该会话登记的 `recording_path`；
    /// 3. 双重 `canonicalize` 强校验目标文件必须位于受信任的 `recordings_dir()` 之内，彻底阻断路径穿越与符号链接逃逸。
    pub async fn read_pty_recording(
        &self,
        session_id: &str,
    ) -> Result<PtyRecordingContentDto, AppError> {
        let id = parse_uuid(session_id, "sessionId")?;
        let entry = self
            .dispatcher
            .check_single_session_integrity(id)
            .await?
            .ok_or_else(|| {
                AppError::new(
                    "RECORDING_NOT_FOUND",
                    format!("会话审计库中未找到会话 `{id}` 的记录"),
                    false,
                )
            })?;

        let registered_path = entry.summary.recording_path.clone().ok_or_else(|| {
            AppError::new("RECORDING_NOT_FOUND", "该会话未关联任何终端录像文件", false)
        })?;

        let base_dir = self.dispatcher.sessions().recordings_dir();
        let canonical_base = std::fs::canonicalize(base_dir).map_err(|_| {
            AppError::new(
                "RECORDING_DIR_UNAVAILABLE",
                "终端录像根目录不存在或不可访问",
                false,
            )
        })?;
        let canonical_file = std::fs::canonicalize(&registered_path).map_err(|_| {
            AppError::new(
                "RECORDING_FILE_MISSING",
                "审计库登记的录像文件在磁盘上不存在或已被移除（存在审计缺口）",
                false,
            )
        })?;

        if !canonical_file.starts_with(&canonical_base) || !canonical_file.is_file() {
            return Err(AppError::new(
                "PATH_TRAVERSAL_BLOCKED",
                "拒绝读取录像：登记路径不在受信任的录像目录内",
                false,
            ));
        }

        let file = File::open(&canonical_file).map_err(|err| {
            AppError::new(
                "RECORDING_READ_FAILED",
                format!("读取录像文件失败：{err}"),
                false,
            )
        })?;
        let mut buf = Vec::new();
        let mut reader = file.take(MAX_RECORDING_READ_BYTES + 1);
        reader.read_to_end(&mut buf).map_err(|err| {
            AppError::new(
                "RECORDING_READ_FAILED",
                format!("读取录像内容失败：{err}"),
                false,
            )
        })?;
        let truncated = (buf.len() as u64) > MAX_RECORDING_READ_BYTES;
        if truncated {
            buf.truncate(MAX_RECORDING_READ_BYTES as usize);
        }
        let content = String::from_utf8_lossy(&buf).into_owned();

        Ok(PtyRecordingContentDto {
            session_id: id.to_string(),
            recording_path: registered_path.to_string_lossy().into_owned(),
            content,
            recording_sha256: entry.summary.recording_sha256,
            integrity: entry.integrity,
            truncated,
        })
    }

    // ------------------------------------------------------------------ 3. TunnelSession（端口转发）

    /// 打开受控 SSH 本地端口转发隧道（默认强制 `127.0.0.1` 仅本机环回）。
    pub async fn open_tunnel_session(
        &self,
        input: OpenTunnelSessionInput,
    ) -> Result<TunnelSessionInfo, AppError> {
        let conn = parse_connection_ref(&input.connection_id)?;
        let remote_host = input.remote_host.trim().to_owned();
        if remote_host.is_empty() {
            return Err(AppError::invalid_input("远端目标主机 remoteHost 不能为空"));
        }
        if input.remote_port == 0 {
            return Err(AppError::invalid_input(
                "远端目标端口 remotePort 必须大于 0",
            ));
        }
        let bind_host = trim_non_empty(input.bind_host).or_else(|| Some("127.0.0.1".to_owned()));
        let spec = LocalForwardSpec {
            bind_host,
            local_port: input.local_port,
            remote_host,
            remote_port: input.remote_port,
            allow_non_loopback: input.allow_non_loopback,
        };
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .open_tunnel(&principal, conn, spec, None)
            .await?)
    }

    /// 列出当前活跃 SSH 端口转发隧道。
    pub async fn list_tunnel_sessions(&self) -> Result<Vec<TunnelSessionInfo>, AppError> {
        let principal = self.human_principal();
        Ok(self.dispatcher.sessions().list_tunnels(&principal).await?)
    }

    /// 关闭指定端口转发隧道。
    pub async fn close_tunnel_session(&self, session_id: &str) -> Result<(), AppError> {
        let id = parse_uuid(session_id, "sessionId")?;
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .close_tunnel(&principal, id)
            .await?)
    }

    /// 一键关闭全部活跃端口转发隧道。
    pub async fn close_all_tunnel_sessions(&self) -> Result<usize, AppError> {
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .close_all_tunnels(&principal)
            .await?)
    }

    // ------------------------------------------------------------------ 4. StreamSession（单机实时日志流）

    /// 打开人工实时日志流会话并经 Tauri Event 推送新增日志行。
    pub async fn open_stream_session(
        &self,
        input: OpenStreamSessionInput,
    ) -> Result<StreamSessionInfo, AppError> {
        let conn = parse_connection_ref(&input.connection_id)?;
        let path = input.path.trim();
        if path.is_empty() {
            return Err(AppError::invalid_input("远端日志文件路径不能为空"));
        }
        let mut opts = StreamSessionOpenOptions::new(path);
        opts.initial_lines = input.initial_lines;
        opts.grep = trim_non_empty(input.grep);
        opts.poll_interval = input.poll_interval_ms.map(Duration::from_millis);

        let principal = self.human_principal();
        let opened = self
            .dispatcher
            .sessions()
            .open_stream(&principal, conn, opts)
            .await?;

        let info = opened.info.clone();
        let session_id_str = info.session_id.to_string();
        let mut rx = opened.events;
        let sink = self.sinks.stream_event.clone();

        let forward_task = tokio::spawn(async move {
            while let Some(event) = rx.recv().await {
                if let Some(ref emit) = sink {
                    emit(StreamEventPayloadDto {
                        session_id: session_id_str.clone(),
                        event,
                    });
                }
            }
        });
        self.register_background_task(forward_task);

        Ok(info)
    }

    /// 列出当前活跃日志流会话。
    pub async fn list_stream_sessions(&self) -> Result<Vec<StreamSessionInfo>, AppError> {
        let principal = self.human_principal();
        Ok(self.dispatcher.sessions().list_streams(&principal).await?)
    }

    /// 关闭指定实时日志流会话。
    pub async fn close_stream_session(&self, session_id: &str) -> Result<(), AppError> {
        let id = parse_uuid(session_id, "sessionId")?;
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .close_stream(&principal, id)
            .await?)
    }

    // ------------------------------------------------------------------ 5. 老工具连接导入

    /// 只读解析并预演 5 类老工具导出配置（零凭据落盘、零凭据回显）。
    pub fn preview_legacy_import(
        &self,
        input: PreviewLegacyImportInput,
    ) -> Result<LegacyImportPreview, AppError> {
        if let Some(content) = trim_non_empty(input.content) {
            return Ok(self.dispatcher.parse_and_preview_legacy_import(
                input.format,
                &content,
                &input.rules,
            )?);
        }
        if let Some(file_path) = trim_non_empty(input.file_path) {
            return Ok(self.dispatcher.parse_and_preview_legacy_import_file(
                input.format,
                PathBuf::from(file_path),
                &input.rules,
            )?);
        }
        Err(AppError::invalid_input(
            "请提供老工具配置文件路径（filePath）或粘贴导出文本内容（content）",
        ))
    }

    /// 正式执行老工具连接导入（强制 `Principal::Human`，绝不回显或导入明文密码）。
    pub async fn import_legacy_connections(
        &self,
        input: ImportLegacyConnectionsInput,
    ) -> Result<LegacyImportResponseDto, AppError> {
        if input.selections.is_empty() {
            return Err(AppError::invalid_input("请至少勾选一条待导入的连接"));
        }
        let principal = self.human_principal();
        let report = self
            .dispatcher
            .import_legacy_connections(&principal, &input.selections)
            .await?;
        Ok(LegacyImportResponseDto {
            imported: report
                .imported
                .into_iter()
                .map(ConnectionDetailDto::from)
                .collect(),
            environment_changes: report.environment_changes,
            pending_secret_hints: report.pending_secret_hints,
        })
    }

    // ------------------------------------------------------------------ 6. 审计外部锚点与会话完整性

    /// 导出当前审计链头外部锚点（可选原子写入外部文件）。
    pub async fn export_audit_anchor(
        &self,
        input: ExportAuditAnchorInput,
    ) -> Result<AuditAnchorExportDto, AppError> {
        let anchor = self.dispatcher.export_audit_anchor().await?;
        let saved_path = if let Some(path_str) = trim_non_empty(input.path) {
            let path = PathBuf::from(&path_str);
            write_anchor_file(&path, &anchor).map_err(|err| {
                AppError::new(
                    "AUDIT_ANCHOR_IO",
                    format!("原子写入外部锚点文件失败：{err}"),
                    false,
                )
            })?;
            Some(path_str)
        } else {
            None
        };
        Ok(AuditAnchorExportDto { anchor, saved_path })
    }

    /// 对照外部锚点校验审计库是否存在链尾截断或篡改。
    pub async fn verify_audit_anchor(
        &self,
        input: VerifyAuditAnchorInput,
    ) -> Result<AuditAnchorVerifyDto, AppError> {
        let anchor = match (input.anchor, trim_non_empty(input.path)) {
            (Some(a), _) => a,
            (None, Some(path_str)) => {
                read_anchor_file(PathBuf::from(&path_str)).map_err(|err| {
                    AppError::new(
                        "AUDIT_ANCHOR_IO",
                        format!("读取外部锚点文件失败：{err}"),
                        false,
                    )
                })?
            }
            (None, None) => {
                return Err(AppError::invalid_input(
                    "请提供外部锚点 JSON（anchor）或锚点文件路径（path）",
                ));
            }
        };

        match self.dispatcher.verify_audit_anchor(&anchor).await {
            Ok(AnchorVerification {
                anchor_seq,
                current_seq,
                anchor_rows,
                current_rows,
                appended_rows,
                current_head_hash,
            }) => Ok(AuditAnchorVerifyDto::Intact {
                anchor_seq,
                current_seq,
                anchor_rows,
                current_rows,
                appended_rows,
                current_head_hash,
            }),
            Err(DispatchError::Anchor(AnchorError::Truncated {
                anchor_seq,
                actual_seq,
                missing_seq_range,
                ..
            })) => {
                let missing_start = *missing_seq_range.start();
                let missing_end = *missing_seq_range.end();
                Ok(AuditAnchorVerifyDto::Truncated {
                    anchor_seq,
                    actual_seq,
                    missing_start,
                    missing_end,
                    detail: format!(
                        "检测到链尾截断：锚点记录 seq={anchor_seq}，当前链头仅 seq={actual_seq}（缺失 seq #{missing_start}..=#{missing_end}）"
                    ),
                })
            }
            Err(DispatchError::Anchor(AnchorError::HashMismatch {
                seq,
                expected,
                actual,
            })) => Ok(AuditAnchorVerifyDto::HashMismatch {
                seq,
                expected: expected.clone(),
                actual: actual.clone(),
                detail: format!("seq=#{seq} 的哈希与外部锚点不一致（疑似截断重写或篡改）"),
            }),
            Err(DispatchError::Anchor(AnchorError::ChainBroken(brk))) => {
                Ok(AuditAnchorVerifyDto::ChainBroken {
                    seq: brk.seq,
                    detail: format!("审计哈希链自身已断裂（seq=#{}）", brk.seq),
                })
            }
            Err(DispatchError::Anchor(AnchorError::InvalidAnchor(detail))) => {
                Ok(AuditAnchorVerifyDto::Invalid { detail })
            }
            Err(other) => Err(AppError::from(other)),
        }
    }

    /// 检索有状态会话生命周期只追加审计摘要。
    pub async fn search_session_audit(
        &self,
        input: SessionAuditSearchInput,
    ) -> Result<Vec<SessionSummary>, AppError> {
        let session_id = input
            .session_id
            .as_deref()
            .map(|s| parse_uuid(s, "sessionId"))
            .transpose()?;
        let connection_id = input
            .connection_id
            .as_deref()
            .map(|s| parse_uuid(s, "connectionId"))
            .transpose()?;
        let filter = SessionFilter {
            session_id,
            session_type: input.session_type,
            principal_kind: trim_non_empty(input.principal_kind),
            connection_id,
            environment: input.environment,
            only_incomplete: input.only_incomplete,
            since: None,
            until: None,
            limit: input.limit.unwrap_or(100),
        };
        Ok(self.dispatcher.search_session_audit(&filter).await?)
    }

    /// 执行全库会话生命周期哈希链、缺失关闭缺口及录像 SHA-256 完整性校验。
    pub async fn check_session_integrity(&self) -> Result<SessionIntegrityReportDto, AppError> {
        let report = self.dispatcher.check_session_integrity().await?;
        let all_intact = report.is_all_intact();
        let incomplete_gap_count = report.incomplete_gaps().len();
        let tampered_count = report.tampered_recordings().len();
        Ok(SessionIntegrityReportDto {
            chain: AuditChainStatusDto::from(report.chain),
            sessions: report.sessions,
            all_intact,
            incomplete_gap_count,
            tampered_count,
        })
    }

    // ------------------------------------------------------------------ 7. MCP 全量能力与单连接写授权

    /// 按「客户端 × 单一连接 × 能力」显式授予 MCP 能力/写执行权限（`Dispatcher` 严拒永久禁止项与无连接写授权）。
    pub async fn grant_mcp_capability(
        &self,
        input: GrantMcpCapabilityInput,
    ) -> Result<McpGrantSummary, AppError> {
        let cap_id = input.capability_id.trim();
        if cap_id.is_empty() {
            return Err(AppError::invalid_input("capabilityId 不能为空"));
        }
        if opskeel_mcp::is_mcp_permanently_forbidden(cap_id) {
            return Err(AppError::new(
                "MCP_CAPABILITY_FORBIDDEN",
                format!(
                    "能力 `{cap_id}` 属于安全红线永久禁止项（meta.*/session.*/ssh.tunnel_*/pty.*），严禁授予外部 MCP 客户端"
                ),
                false,
            ));
        }

        let conn: Option<ConnectionRef> = match trim_non_empty(input.connection_id) {
            Some(raw_id) => {
                let conn_ref = parse_connection_ref(&raw_id)?;
                let _ = self.dispatcher.get_connection(conn_ref).await?;
                Some(conn_ref)
            }
            None => None,
        };

        let expires_at = match input.expires_in_minutes {
            Some(0) => return Err(AppError::invalid_input("有效期分钟数必须大于 0")),
            Some(mins) => {
                let secs = i64::try_from(mins.saturating_mul(60))
                    .map_err(|_| AppError::invalid_input("有效期超出允许范围"))?;
                Some(OffsetDateTime::now_utc() + time::Duration::seconds(secs))
            }
            None => None,
        };
        let note = trim_non_empty(input.note);

        if input.write_mode {
            let bound_conn = conn.ok_or_else(|| {
                AppError::invalid_input(
                    "写/高危执行 MCP 授权必须绑定单一目标连接，严禁跨连接通配授权",
                )
            })?;
            Ok(self.dispatcher.grant_mcp_write_capability(
                input.client,
                bound_conn,
                cap_id,
                expires_at,
                note,
            )?)
        } else {
            Ok(self.dispatcher.grant_mcp_capability(
                input.client,
                conn,
                cap_id,
                expires_at,
                note,
            )?)
        }
    }

    /// 构建完整的 MCP 能力目录（复用 `opskeel-mcp` 工具名与安全边界判定）。
    pub(crate) fn build_mcp_capability_catalog(&self) -> Vec<McpCapabilityCatalogItemDto> {
        let mut items: Vec<McpCapabilityCatalogItemDto> = self
            .dispatcher
            .list_capabilities()
            .into_iter()
            .filter(|spec| spec.id.as_str() != CAP_SESSION_SANITIZE_EXCERPT_AI)
            .map(|spec| {
                let id_str = spec.id.as_str().to_owned();
                let forbidden = opskeel_mcp::is_mcp_permanently_forbidden(&id_str);
                let tool_name = opskeel_mcp::capability_id_to_tool_name(&spec.id);
                let default_read_only = !forbidden && spec.effect == Effect::Read;
                let requires_write_grant = !forbidden
                    && (spec.effect != Effect::Read
                        || id_str == "db.query"
                        || id_str == "redis.command");
                McpCapabilityCatalogItemDto {
                    id: id_str,
                    tool_name,
                    title: spec.title,
                    description: spec.description,
                    domain: spec.domain,
                    effect: spec.effect,
                    default_read_only,
                    requires_write_grant,
                    permanently_forbidden: forbidden,
                    supports_preview: spec.supports_preview,
                }
            })
            .collect();

        for (id, title, desc) in MCP_FORBIDDEN_CATALOG {
            if !items.iter().any(|it| it.id == *id) {
                items.push(McpCapabilityCatalogItemDto {
                    id: (*id).to_owned(),
                    tool_name: id.replace('.', "_"),
                    title: (*title).to_owned(),
                    description: (*desc).to_owned(),
                    domain: opskeel_core::Domain::Meta,
                    effect: Effect::Admin,
                    default_read_only: false,
                    requires_write_grant: false,
                    permanently_forbidden: true,
                    supports_preview: false,
                });
            }
        }
        items
    }
}

fn parse_optional_timeout(timeout_ms: Option<u64>) -> Result<Option<Duration>, AppError> {
    match timeout_ms {
        Some(0) => Err(AppError::invalid_input("timeoutMs 必须大于 0")),
        Some(ms) => Ok(Some(Duration::from_millis(
            ms.min(MAX_SESSION_SQL_TIMEOUT_MS),
        ))),
        None => Ok(None),
    }
}

fn pty_event_to_dto(session_id: &str, event: PtySessionEvent) -> PtyEventPayloadDto {
    match event {
        PtySessionEvent::Output(bytes) => PtyEventPayloadDto {
            session_id: session_id.to_owned(),
            kind: "output".to_owned(),
            data_base64: Some(encode_base64(&bytes)),
            ext: None,
            exit_status: None,
            reason: None,
            recording_summary: None,
        },
        PtySessionEvent::ExtendedData { ext, data } => PtyEventPayloadDto {
            session_id: session_id.to_owned(),
            kind: "extended_data".to_owned(),
            data_base64: Some(encode_base64(&data)),
            ext: Some(ext),
            exit_status: None,
            reason: None,
            recording_summary: None,
        },
        PtySessionEvent::ExitStatus(code) => PtyEventPayloadDto {
            session_id: session_id.to_owned(),
            kind: "exit_status".to_owned(),
            data_base64: None,
            ext: None,
            exit_status: Some(code),
            reason: None,
            recording_summary: None,
        },
        PtySessionEvent::RecordingFrozen { reason } => PtyEventPayloadDto {
            session_id: session_id.to_owned(),
            kind: "recording_frozen".to_owned(),
            data_base64: None,
            ext: None,
            exit_status: None,
            reason: Some(reason),
            recording_summary: None,
        },
        PtySessionEvent::Closed {
            reason,
            recording_summary,
        } => PtyEventPayloadDto {
            session_id: session_id.to_owned(),
            kind: "closed".to_owned(),
            data_base64: None,
            ext: None,
            exit_status: None,
            reason: Some(reason),
            recording_summary,
        },
    }
}

impl DesktopBackend {
    /// 查找当前活跃 `DbSession` 元信息（提供权威 `DbEngine` 与 `ConnectionRef`）。
    async fn find_db_session_info(
        &self,
        principal: &Principal,
        session_id: Uuid,
    ) -> Option<DbSessionInfo> {
        self.dispatcher
            .sessions()
            .list_db_sessions(principal)
            .await
            .ok()?
            .into_iter()
            .find(|s| s.session_id == session_id)
    }

    /// 结合权威引擎方言、真实表主键元数据与执行前后影响行数校验生成 ADR-001 合规回滚 SQL 草稿。
    async fn build_verified_session_rollback_draft(
        &self,
        principal: &Principal,
        session_info: Option<&DbSessionInfo>,
        sql: &str,
        preview: Option<&Preview>,
        readonly_explain_only: bool,
        actual_rows_affected: Option<u64>,
    ) -> RollbackSqlDraft {
        let Some(info) = session_info else {
            return RollbackSqlDraft::unavailable("未找到对应 SQL 会话元数据，无法确认方言与主键");
        };

        let parsed_target = match parse_simple_dml_target(info.engine, sql) {
            Ok(target) => target,
            Err(reason) => return RollbackSqlDraft::unavailable(reason),
        };

        let table_pk = self
            .resolve_table_primary_key(
                principal,
                info.connection_ref,
                parsed_target.schema.as_deref(),
                &parsed_target.table,
            )
            .await;

        let pk_cols = match table_pk {
            Ok(cols) => cols,
            Err(reason) => return RollbackSqlDraft::unavailable(reason),
        };

        build_session_rollback_draft(
            info.engine,
            sql,
            &pk_cols,
            preview,
            readonly_explain_only,
            actual_rows_affected,
        )
    }

    /// 通过受控只读能力 `db.schema` 查询目标表的权威主键列表（非普通表或无主键表一律返回 Err）。
    async fn resolve_table_primary_key(
        &self,
        principal: &Principal,
        conn_ref: ConnectionRef,
        schema_name: Option<&str>,
        table_name: &str,
    ) -> Result<Vec<String>, String> {
        let req = InvokeRequest {
            principal: principal.clone(),
            target: Some(conn_ref),
            parent: None,
            timeout: Duration::from_secs(5),
        };
        let inv = self
            .dispatcher
            .invoke(CAP_DB_SCHEMA, json!({}), req)
            .await
            .map_err(|e| format!("查询目标表主键结构失败：{e}"))?;

        let OutputBody::Json { value } = inv.output.body else {
            return Err("表结构返回非 JSON 载荷，无法验证主键".into());
        };
        let databases = value
            .get("databases")
            .and_then(Value::as_array)
            .ok_or_else(|| "表结构缺少 databases 字段".to_owned())?;

        for db in databases {
            let db_name = db.get("name").and_then(Value::as_str).unwrap_or("");
            if let Some(target_schema) = schema_name
                && !db_name.eq_ignore_ascii_case(target_schema)
            {
                continue;
            }
            let Some(tables) = db.get("tables").and_then(Value::as_array) else {
                continue;
            };
            for tbl in tables {
                let name = tbl.get("name").and_then(Value::as_str).unwrap_or("");
                if !name.eq_ignore_ascii_case(table_name) {
                    continue;
                }
                let kind = tbl.get("kind").and_then(Value::as_str).unwrap_or("table");
                if kind != "table" {
                    return Err(format!("目标对象 '{table_name}' 为视图而非普通表"));
                }
                let pks: Vec<String> = tbl
                    .get("primary_key")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                if pks.is_empty() {
                    return Err(format!(
                        "目标表 '{table_name}' 无主键，无法唯一定位受影响行"
                    ));
                }
                return Ok(pks);
            }
        }
        Err(format!("表结构中未找到目标表 '{table_name}'，无法验证主键"))
    }
}

fn floor_utf8_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

/// 基于事务预览快照与真实主键/方言/影响行数校验推导 ADR-001 合规回滚 SQL 草稿（绝不自动执行）。
pub(crate) fn build_session_rollback_draft(
    engine: DbEngine,
    sql: &str,
    pk_cols: &[String],
    preview: Option<&Preview>,
    readonly_explain_only: bool,
    actual_rows_affected: Option<u64>,
) -> RollbackSqlDraft {
    if pk_cols.is_empty() {
        return RollbackSqlDraft::unavailable("目标表无主键，无法唯一定位受影响行");
    }

    if let Some(actual) = actual_rows_affected
        && actual == 0
    {
        return RollbackSqlDraft::unavailable("本次执行实际影响 0 行，无需生成回滚 SQL 草稿");
    }

    if readonly_explain_only {
        return RollbackSqlDraft::unavailable(
            "生产/未标注环境仅执行只读 EXPLAIN 预览，未采集写前完整行快照，请基于备份或人工编写补偿语句",
        );
    }

    let Some(prev) = preview else {
        return RollbackSqlDraft::unavailable(
            "未采集到写前影响行快照（如 DDL / 复杂多表写 / 引擎不支持），请人工核对并编写补偿 SQL",
        );
    };

    let PreviewDetail::RowSample {
        columns,
        before,
        after,
    } = &prev.detail
    else {
        return RollbackSqlDraft::unavailable(
            "当前预览未包含行级前后快照（如 DDL / 无行变更语句），无法自动生成补偿 SQL",
        );
    };

    if let Some(actual) = actual_rows_affected
        && (prev.affected != Some(actual) || before.len() as u64 != actual)
    {
        return RollbackSqlDraft::unavailable(format!(
            "执行前预览影响行数（{:?}，快照 {} 行）与实际影响行数（{actual} 行）不一致，可能存在并发修改，为防误覆盖已禁止自动生成回滚 SQL 草稿",
            prev.affected,
            before.len()
        ));
    }

    if before.is_empty() {
        return RollbackSqlDraft::unavailable("预计影响 0 行，无需生成回滚 SQL 草稿");
    }

    if before.len() > MAX_SESSION_ROLLBACK_ROWS {
        return RollbackSqlDraft::unavailable(format!(
            "受影响行数（{} 行）超过自动回滚 SQL 草稿上限（{MAX_SESSION_ROLLBACK_ROWS} 行）",
            before.len()
        ));
    }

    if let Some(affected) = prev.affected
        && affected as usize > before.len()
    {
        return RollbackSqlDraft::unavailable(format!(
            "本次预计影响 {affected} 行，超过写前完整快照上限（仅采集 {} 行），请分批或使用快照备份回滚",
            before.len()
        ));
    }

    let target = match parse_simple_dml_target(engine, sql) {
        Ok(t) => t,
        Err(reason) => return RollbackSqlDraft::unavailable(reason),
    };

    let pk_indices = match resolve_pk_indices(columns, pk_cols) {
        Ok(idx) => idx,
        Err(reason) => return RollbackSqlDraft::unavailable(reason),
    };

    let table_sql = quote_table_name(engine, target.schema.as_deref(), &target.table);
    let mut statements = Vec::with_capacity(before.len());

    match target.kind {
        SimpleDmlKind::Delete => {
            let col_list = columns
                .iter()
                .map(|c| quote_ident(engine, c))
                .collect::<Vec<_>>()
                .join(", ");
            let select_from = match engine {
                DbEngine::Mysql => " FROM DUAL",
                DbEngine::Sqlite | DbEngine::Postgres => "",
            };
            for row in before {
                if row.len() != columns.len() {
                    return RollbackSqlDraft::unavailable("快照列数与行数据长度不一致");
                }
                let vals = row
                    .iter()
                    .map(|v| format_sql_literal(engine, v))
                    .collect::<Vec<_>>()
                    .join(", ");
                let pk_preds: Vec<String> = pk_indices
                    .iter()
                    .map(|&pk_idx| format_eq_predicate(engine, &columns[pk_idx], &row[pk_idx]))
                    .collect();
                // ADR-001 §2.3 #2：DELETE 补偿附带主键 WHERE NOT EXISTS 并发防覆盖护栏（MySQL 带 FROM DUAL）
                statements.push(format!(
                    "INSERT INTO {table_sql} ({col_list}) SELECT {vals}{select_from} WHERE NOT EXISTS (SELECT 1 FROM {table_sql} WHERE {});",
                    pk_preds.join(" AND ")
                ));
            }
        }
        SimpleDmlKind::Update => {
            if before.len() != after.len() {
                return RollbackSqlDraft::unavailable(
                    "变更前后行快照数量不一致，无法安全构造并发校验条件",
                );
            }
            let mut after_by_pk: BTreeMap<String, &Vec<Value>> = BTreeMap::new();
            for row in after {
                if row.len() != columns.len() {
                    return RollbackSqlDraft::unavailable("快照列数与行数据长度不一致");
                }
                let key = pk_tuple_key(row, &pk_indices);
                if after_by_pk.insert(key, row).is_some() {
                    return RollbackSqlDraft::unavailable("检测到重复主键值，无法可靠生成回滚 SQL");
                }
            }

            for b_row in before {
                if b_row.len() != columns.len() {
                    return RollbackSqlDraft::unavailable("快照列数与行数据长度不一致");
                }
                let key = pk_tuple_key(b_row, &pk_indices);
                let Some(a_row) = after_by_pk.get(&key) else {
                    return RollbackSqlDraft::unavailable(
                        "修改前后行无法按主键值一一对齐（可能修改了主键列或存在并发删除）",
                    );
                };

                let mut sets = Vec::new();
                let mut wheres = Vec::new();
                for &pk_idx in &pk_indices {
                    wheres.push(format_eq_predicate(
                        engine,
                        &columns[pk_idx],
                        &a_row[pk_idx],
                    ));
                }
                for (col_idx, col_name) in columns.iter().enumerate() {
                    if pk_indices.contains(&col_idx) || b_row[col_idx] == a_row[col_idx] {
                        continue;
                    }
                    sets.push(format!(
                        "{} = {}",
                        quote_ident(engine, col_name),
                        format_sql_literal(engine, &b_row[col_idx])
                    ));
                    wheres.push(format_eq_predicate(engine, col_name, &a_row[col_idx]));
                }
                if sets.is_empty() {
                    continue;
                }
                statements.push(format!(
                    "UPDATE {table_sql} SET {} WHERE {};",
                    sets.join(", "),
                    wheres.join(" AND ")
                ));
            }
        }
    }

    if statements.is_empty() {
        return RollbackSqlDraft::unavailable("未检测到需要补偿的列值差异");
    }

    RollbackSqlDraft {
        available: true,
        message: format!(
            "已基于事务写前快照生成 {} 条带主键并发防覆盖校验的回滚 SQL 草稿（单表 {}）",
            statements.len(),
            target.table
        ),
        statements,
        notice: ROLLBACK_DRAFT_NOTICE.to_owned(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SimpleDmlKind {
    Update,
    Delete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SimpleDmlTarget {
    pub kind: SimpleDmlKind,
    pub schema: Option<String>,
    pub table: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SqlLexKind {
    Word(String),
    QuotedIdent(String),
    Dot,
    Comma,
    Semicolon,
    Other,
}

#[derive(Debug, Clone)]
struct SqlLexTok {
    kind: SqlLexKind,
    depth: usize,
}

/// 严格按方言校验单表有界 `UPDATE` / `DELETE` 并解析可选 `schema.table`：
/// 拒绝多语句、多表 `JOIN`、逗号多表、`UPDATE ... FROM`、`DELETE ... USING`、顶层 `LIMIT`/`OFFSET`/`FETCH`、`RETURNING` 与无 `WHERE` 全表写。
pub(crate) fn parse_simple_dml_target(
    engine: DbEngine,
    sql: &str,
) -> Result<SimpleDmlTarget, String> {
    let tokens = lex_top_level_sql(engine, sql)?;
    // 剥离尾部分号，若中间出现顶层分号则属于多语句，直接拒绝
    let mut trimmed = tokens.as_slice();
    while let Some(last) = trimmed.last() {
        if last.depth == 0 && last.kind == SqlLexKind::Semicolon {
            trimmed = &trimmed[..trimmed.len() - 1];
        } else {
            break;
        }
    }
    if trimmed.is_empty() {
        return Err("SQL 为空或仅包含注释".into());
    }
    if trimmed
        .iter()
        .any(|t| t.depth == 0 && t.kind == SqlLexKind::Semicolon)
    {
        return Err("多语句 SQL 不支持自动生成回滚草稿".into());
    }

    let first_word = match &trimmed[0].kind {
        SqlLexKind::Word(w) => w.as_str(),
        _ => return Err("仅支持单表有界 UPDATE / DELETE 回滚草稿推导".into()),
    };

    let (kind, target_start) = if first_word == "UPDATE" {
        (SimpleDmlKind::Update, 1usize)
    } else if first_word == "DELETE" {
        if matches!(trimmed.get(1).map(|t| &t.kind), Some(SqlLexKind::Word(w)) if w == "FROM") {
            (SimpleDmlKind::Delete, 2usize)
        } else {
            return Err("仅支持标准单表 DELETE FROM 语句（不支持多表 DELETE）".into());
        }
    } else {
        return Err(
            "仅支持单表有界 UPDATE / DELETE 回滚草稿推导（DDL/INSERT/CTE 请人工编写）".into(),
        );
    };

    let (schema, table, mut cursor) = parse_qualified_table_name(trimmed, target_start)?;

    // 检查 UPDATE 中是否紧跟逗号多表（如 `UPDATE a, b SET ...`）
    if kind == SimpleDmlKind::Update {
        while cursor < trimmed.len() {
            let tok = &trimmed[cursor];
            if tok.depth == 0 {
                match &tok.kind {
                    SqlLexKind::Word(w) if w == "SET" => break,
                    SqlLexKind::Comma => {
                        return Err("不支持多表逗号 UPDATE 回滚草稿推导".into());
                    }
                    SqlLexKind::Word(w)
                        if matches!(
                            w.as_str(),
                            "JOIN" | "INNER" | "LEFT" | "RIGHT" | "FULL" | "CROSS"
                        ) =>
                    {
                        return Err("不支持多表 JOIN 写操作自动生成回滚草稿".into());
                    }
                    _ => {}
                }
            }
            cursor += 1;
        }
    }

    let mut has_top_where = false;
    for tok in trimmed.iter().skip(target_start) {
        if tok.depth != 0 {
            continue;
        }
        if let SqlLexKind::Word(w) = &tok.kind {
            match w.as_str() {
                "WHERE" => has_top_where = true,
                "JOIN" | "INNER" | "LEFT" | "RIGHT" | "FULL" | "CROSS" => {
                    return Err("多表 JOIN 写操作不支持自动生成回滚草稿".into());
                }
                "FROM" if kind == SimpleDmlKind::Update => {
                    return Err("多表 UPDATE ... FROM 不支持自动生成回滚草稿".into());
                }
                "USING" if kind == SimpleDmlKind::Delete => {
                    return Err("多表 DELETE ... USING 不支持自动生成回滚草稿".into());
                }
                "LIMIT" | "OFFSET" | "FETCH" => {
                    return Err(
                        "带顶层 LIMIT/OFFSET/FETCH 的写操作顺序不确定，不支持自动生成回滚草稿"
                            .into(),
                    );
                }
                "RETURNING" => {
                    return Err("带 RETURNING 子句的写操作不支持自动生成回滚草稿".into());
                }
                _ => {}
            }
        }
    }

    if !has_top_where {
        return Err("缺少顶层 WHERE 条件的无界写操作不支持自动生成回滚草稿".into());
    }

    Ok(SimpleDmlTarget {
        kind,
        schema,
        table,
    })
}

fn parse_qualified_table_name(
    tokens: &[SqlLexTok],
    start: usize,
) -> Result<(Option<String>, String, usize), String> {
    let first = extract_ident(tokens.get(start)).ok_or_else(|| "无法解析目标表名".to_owned())?;
    if matches!(
        tokens.get(start + 1).map(|t| &t.kind),
        Some(SqlLexKind::Dot)
    ) {
        let second = extract_ident(tokens.get(start + 2))
            .ok_or_else(|| "schema.table 目标表名不完整".to_owned())?;
        // 拒绝三段式跨库名（如 catalog.schema.table）
        if matches!(
            tokens.get(start + 3).map(|t| &t.kind),
            Some(SqlLexKind::Dot)
        ) {
            return Err("暂不支持三段式跨库限定表名自动生成回滚草稿".into());
        }
        Ok((Some(first), second, start + 3))
    } else {
        Ok((None, first, start + 1))
    }
}

fn extract_ident(tok: Option<&SqlLexTok>) -> Option<String> {
    let tok = tok?;
    if tok.depth != 0 {
        return None;
    }
    match &tok.kind {
        SqlLexKind::Word(w) => Some(w.to_ascii_lowercase()),
        SqlLexKind::QuotedIdent(q) if !q.is_empty() => Some(q.clone()),
        _ => None,
    }
}

fn lex_top_level_sql(engine: DbEngine, sql: &str) -> Result<Vec<SqlLexTok>, String> {
    let bytes = sql.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut depth = 0usize;
    let allow_nested_block_comment = matches!(engine, DbEngine::Postgres);
    let allow_hash_comment = matches!(engine, DbEngine::Mysql);
    let allow_backslash_escape = matches!(engine, DbEngine::Mysql);

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // 单行注释 --
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // MySQL # 单行注释
        if allow_hash_comment && b == b'#' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // 块注释 /* ... */
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            let mut nest = 1usize;
            while i < bytes.len() && nest > 0 {
                if allow_nested_block_comment && bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*')
                {
                    nest += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    nest -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if nest > 0 {
                return Err("SQL 存在未闭合的块注释".into());
            }
            continue;
        }
        // 单引号字符串字面量
        if b == b'\'' {
            i += 1;
            let mut closed = false;
            while i < bytes.len() {
                if allow_backslash_escape && bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("SQL 存在未闭合的字符串引号".into());
            }
            out.push(SqlLexTok {
                kind: SqlLexKind::Other,
                depth,
            });
            continue;
        }
        // 双引号或反引号标识符
        if b == b'"' || b == b'`' {
            let quote = b;
            i += 1;
            let mut ident = String::new();
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == quote {
                    if bytes.get(i + 1) == Some(&quote) {
                        ident.push(quote as char);
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                let ch = sql[i..].chars().next().unwrap_or(' ');
                ident.push(ch);
                i += ch.len_utf8();
            }
            if !closed {
                return Err("SQL 存在未闭合的标识符引号".into());
            }
            out.push(SqlLexTok {
                kind: SqlLexKind::QuotedIdent(ident),
                depth,
            });
            continue;
        }
        if b == b'(' {
            depth += 1;
            i += 1;
            continue;
        }
        if b == b')' {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if b == b'.' {
            out.push(SqlLexTok {
                kind: SqlLexKind::Dot,
                depth,
            });
            i += 1;
            continue;
        }
        if b == b',' {
            out.push(SqlLexTok {
                kind: SqlLexKind::Comma,
                depth,
            });
            i += 1;
            continue;
        }
        if b == b';' {
            out.push(SqlLexTok {
                kind: SqlLexKind::Semicolon,
                depth,
            });
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
            {
                i += 1;
            }
            let word = sql[start..i].to_ascii_uppercase();
            out.push(SqlLexTok {
                kind: SqlLexKind::Word(word),
                depth,
            });
            continue;
        }
        out.push(SqlLexTok {
            kind: SqlLexKind::Other,
            depth,
        });
        let ch = sql[i..].chars().next().unwrap_or(' ');
        i += ch.len_utf8();
    }
    Ok(out)
}

fn resolve_pk_indices(columns: &[String], pk_cols: &[String]) -> Result<Vec<usize>, String> {
    let mut indices = Vec::with_capacity(pk_cols.len());
    for pk in pk_cols {
        let Some(pos) = columns.iter().position(|c| c.eq_ignore_ascii_case(pk)) else {
            return Err(format!("写前快照缺少主键列 '{pk}'"));
        };
        indices.push(pos);
    }
    Ok(indices)
}

fn pk_tuple_key(row: &[Value], pk_indices: &[usize]) -> String {
    let vals: Vec<&Value> = pk_indices.iter().map(|&idx| &row[idx]).collect();
    serde_json::to_string(&vals).unwrap_or_default()
}

pub(crate) fn quote_ident(engine: DbEngine, name: &str) -> String {
    match engine {
        DbEngine::Mysql => format!("`{}`", name.replace('`', "``")),
        DbEngine::Sqlite | DbEngine::Postgres => format!("\"{}\"", name.replace('"', "\"\"")),
    }
}

pub(crate) fn quote_table_name(engine: DbEngine, schema: Option<&str>, table: &str) -> String {
    match schema.filter(|s| !s.is_empty()) {
        Some(s) => format!("{}.{}", quote_ident(engine, s), quote_ident(engine, table)),
        None => quote_ident(engine, table),
    }
}

fn format_eq_predicate(engine: DbEngine, col: &str, val: &Value) -> String {
    let qcol = quote_ident(engine, col);
    if val.is_null() {
        format!("{qcol} IS NULL")
    } else {
        format!("{qcol} = {}", format_sql_literal(engine, val))
    }
}

fn format_sql_literal(engine: DbEngine, val: &Value) -> String {
    match val {
        Value::Null => "NULL".to_owned(),
        Value::Bool(b) => match engine {
            DbEngine::Sqlite => if *b { "1" } else { "0" }.to_owned(),
            DbEngine::Mysql | DbEngine::Postgres => if *b { "TRUE" } else { "FALSE" }.to_owned(),
        },
        Value::Number(n) => n.to_string(),
        Value::String(s) => match engine {
            DbEngine::Mysql => format!("'{}'", s.replace('\\', "\\\\").replace('\'', "''")),
            DbEngine::Sqlite | DbEngine::Postgres => format!("'{}'", s.replace('\'', "''")),
        },
        other => format!("'{}'", other.to_string().replace('\'', "''")),
    }
}
