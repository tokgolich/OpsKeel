//! 受控 SSH 交互式终端会话管辖（`PtySession`，ADR-002 §2.2 不可妥协红线）。
//!
//! 安全红线：
//! 1. **仅限 `Principal::Human`**：`BuiltinAgent` / `McpClient` / `AcpAgent` / `Cli` 一律硬拒并落审计；
//!    **绝不暴露任何 AI 或自动主体向 PTY 写入的接口**；
//! 2. **环境准入确认**：`Staging` 要求 `admission_confirmed == true`；`Prod` / `Unknown` 强制要求
//!    `admission_confirmed == true` **且** `confirmed_connection_name` 与目标连接名完全一致，否则硬拒并落审计；
//! 3. **强制录像与只追加审计前置绑定**：
//!    - 建连前必须成功创建 `AsciicastRecorder`（注入 `opskeel-redact` 滑动窗口脱敏回调、默认 `StdinRecordingPolicy::Disabled`、
//!      Unix `0600` / Windows 独占）并成功写入 `session_started` 审计；**任一失败直接拒绝建连**，绝不静默降级；
//!    - 运行中后台任务消费 `PtyChannel` 输出并实时写录像与转发事件流；**任一录像写入或刷新故障立即冻结 `write_pty`、
//!      强制终止远端 PTY 会话、记录故障状态、发出全局 `SessionAlert::PtyRecordingFrozen` 告警并落盘故障 `session_closed`**；
//!    - 正常关闭或远端 EOF 时完成录像封口计算 SHA-256，只追加 `session_closed` 关联 `recording_path` 与 `recording_sha256`；
//! 4. **单向脱敏截屏送 AI**：`capture_terminal_for_ai` 校验人工身份与已有 PTY 会话，经 `opskeel-redact` 强制脱敏与体量裁剪，
//!    先写入审计再返回只读文本与统计。

use std::collections::HashMap;
use std::fs;
#[cfg(test)]
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use opskeel_audit::{
    AsciicastRecorder, AuditDecision, AuditEvent, DEFAULT_OVERLAP_BYTES, Outcome, RecorderConfig,
    RecordingSummary, SessionClosedEvent, SessionStartedEvent, SessionType, StdinRecordingPolicy,
    StdinRiskAcknowledgement,
};
use opskeel_caps::{ConnectionKind, PtyChannel, PtyEvent, PtyOpenOptions, SshConnectOptions};
use opskeel_core::{
    CapabilityId, ConnectionRef, Environment, InvokeCtx, InvokeRequest, Principal, RiskCode,
    RiskLevel, RiskReason, Uuid,
};
use opskeel_redact::{RedactionStats, TruncationSummary};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use tokio::sync::{Mutex, broadcast};

use crate::canonical::{canonical_params_hash, format_redacted_audit_payload};
use crate::error::DispatchError;
use crate::meta::{
    CAP_SESSION_PTY_CAPTURE_AI, CAP_SESSION_PTY_CLOSE, CAP_SESSION_PTY_OPEN, CAP_SESSION_PTY_WRITE,
};
use crate::sessions::{SessionAlert, SessionContext, elapsed_ms};

/// `capture_terminal_for_ai` 默认最大行数上限。
pub const DEFAULT_TERMINAL_CAPTURE_MAX_LINES: usize = 200;

/// `capture_terminal_for_ai` 默认最大字节上限（64 KiB）。
pub const DEFAULT_TERMINAL_CAPTURE_MAX_BYTES: usize = 64 * 1024;

/// 预发 / 生产 / 未标注环境打开 PTY 交互终端的人工准入确认标识（ADR-002 §2.2）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtyAdmissionConfirmation {
    /// 人工是否已明确确认本次受控交互终端准入（`Staging` / `Prod` / `Unknown` 必填 `true`）。
    pub admission_confirmed: bool,
    /// 人工手动核对输入的连接名称（`Prod` / `Unknown` 必填且须与目标连接名完全一致）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_connection_name: Option<String>,
}

impl PtyAdmissionConfirmation {
    /// 构造预发环境准入确认。
    pub fn staging_confirmed() -> Self {
        Self {
            admission_confirmed: true,
            confirmed_connection_name: None,
        }
    }

    /// 构造生产/未标注环境准入确认（附带核对后的连接名）。
    pub fn prod_confirmed(connection_name: impl Into<String>) -> Self {
        Self {
            admission_confirmed: true,
            confirmed_connection_name: Some(connection_name.into()),
        }
    }
}

/// 打开受控 SSH PTY 交互终端会话的配置选项。
#[derive(Debug, Clone)]
pub struct PtySessionOpenOptions {
    /// 终端列数（默认 80）。
    pub cols: u32,
    /// 终端行数（默认 24）。
    pub rows: u32,
    /// `TERM` 环境变量（默认 `"xterm-256color"`）。
    pub term: String,
    /// 建连与打开 PTY 超时。
    pub open_timeout: Option<Duration>,
    /// 底层 SSH 连接与认证选项。
    pub connect: SshConnectOptions,
    /// 预发/生产/未标注环境人工准入确认标识。
    pub admission: PtyAdmissionConfirmation,
    /// stdin 录制策略（默认 [`StdinRecordingPolicy::Disabled`]，仅录 stdout）。
    pub stdin_policy: StdinRecordingPolicy,
    /// 可选录像滑动窗口重叠字节数（默认 [`DEFAULT_OVERLAP_BYTES`] = 512）。
    pub recording_overlap_bytes: Option<usize>,
}

impl Default for PtySessionOpenOptions {
    fn default() -> Self {
        Self {
            cols: 80,
            rows: 24,
            term: "xterm-256color".into(),
            open_timeout: None,
            connect: SshConnectOptions::default(),
            admission: PtyAdmissionConfirmation::default(),
            stdin_policy: StdinRecordingPolicy::Disabled,
            recording_overlap_bytes: None,
        }
    }
}

impl PtySessionOpenOptions {
    /// 以指定终端尺寸构造默认选项（`StdinRecordingPolicy::Disabled`）。
    pub fn new(cols: u32, rows: u32) -> Self {
        Self {
            cols,
            rows,
            ..Self::default()
        }
    }

    /// 设置环境准入确认标识。
    pub fn with_admission(mut self, admission: PtyAdmissionConfirmation) -> Self {
        self.admission = admission;
        self
    }

    /// 设置底层 SSH 连接选项。
    pub fn with_connect_options(mut self, connect: SshConnectOptions) -> Self {
        self.connect = connect;
        self
    }
}

/// PTY 会话实时推送事件（供桌面端终端视图订阅）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PtySessionEvent {
    /// 远端终端标准输出字节块。
    Output(Vec<u8>),
    /// 远端终端扩展数据块（如 stderr）。
    ExtendedData {
        /// SSH 扩展通道类型码。
        ext: u32,
        /// 字节数据。
        data: Vec<u8>,
    },
    /// 远端 Shell 退出码。
    ExitStatus(u32),
    /// 运行中录像写入或刷新失败，输入已冻结且远端会话已被强制终止。
    RecordingFrozen {
        /// 脱敏后的故障说明。
        reason: String,
    },
    /// PTY 会话已关闭（正常关闭、远端 EOF 或故障终止）。
    Closed {
        /// 关闭原因。
        reason: String,
        /// 正常封口后的录像摘要（故障冻结时为 `None`）。
        recording_summary: Option<RecordingSummary>,
    },
}

/// 活跃 PTY 会话摘要信息（绝不含凭据）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtySessionInfo {
    /// 会话 ID（与 `SessionAuditStore` 中 `session_id` 一致）。
    pub session_id: Uuid,
    /// 目标 SSH 连接引用。
    pub connection_ref: ConnectionRef,
    /// 目标 SSH 连接名称。
    pub connection_name: String,
    /// 目标连接环境标签。
    pub environment: Environment,
    /// 绑定的 `asciicast` v2 录像文件路径。
    pub recording_path: PathBuf,
    /// 是否开启了 stdin 录制（默认 `false`）。
    pub record_stdin: bool,
    /// 是否因录像故障进入冻结态。
    pub frozen: bool,
    /// 冻结故障说明（若已冻结）。
    pub frozen_reason: Option<String>,
    /// 会话是否已关闭。
    pub closed: bool,
    /// 创建时间（UTC）。
    #[serde(with = "crate::sessions::utc_rfc3339")]
    pub created_at: OffsetDateTime,
    /// ADR-002 §2.2 诚实安全边界说明。
    pub security_note: String,
}

/// 打开 PTY 会话的返回结构（含会话摘要与实时输出事件订阅）。
pub struct PtySessionOpenResult {
    /// 会话元信息。
    pub info: PtySessionInfo,
    /// 实时输出、冻结告警与关闭事件订阅端。
    pub events: broadcast::Receiver<PtySessionEvent>,
}

impl std::fmt::Debug for PtySessionOpenResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PtySessionOpenResult")
            .field("info", &self.info)
            .finish()
    }
}

/// 单向脱敏截屏送 AI 的只读返回结果（ADR-002 §2.2）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalCaptureForAi {
    /// 来源 PTY 会话 ID。
    pub session_id: Uuid,
    /// 来源 SSH 连接引用。
    pub connection_ref: ConnectionRef,
    /// 经 `opskeel-redact` 强制脱敏并裁剪后的只读文本（可安全送入模型上下文）。
    pub redacted_text: String,
    /// 是否因行数或字节上限被裁剪。
    pub truncated: bool,
    /// 体量裁剪统计摘要。
    pub truncation_summary: Option<TruncationSummary>,
    /// 脱敏命中统计。
    pub redaction_stats: RedactionStats,
    /// 已落盘的主审计记录行号（先审计后返回）。
    pub audit_seq: i64,
}

/// 仅记录人工 PTY 会话归属关系的只读元信息（供会话刚关闭后仍可识别归属或防止越权）。
#[derive(Clone)]
struct PtyOwnershipMeta {
    connection_ref: ConnectionRef,
    connection_name: String,
    environment: Environment,
}

struct PtySessionInner {
    session_id: Uuid,
    principal: Principal,
    connection_ref: ConnectionRef,
    connection_name: String,
    environment: Environment,
    recording_path: PathBuf,
    record_stdin: bool,
    created_at: OffsetDateTime,
    started_at: Instant,
    pty: Arc<PtyChannel>,
    recorder: Mutex<Option<AsciicastRecorder>>,
    frozen: AtomicBool,
    frozen_reason: std::sync::Mutex<Option<String>>,
    closing: AtomicBool,
    closed: AtomicBool,
    closed_audited: AtomicBool,
    finalize_lock: Mutex<()>,
    event_tx: broadcast::Sender<PtySessionEvent>,
}

impl PtySessionInner {
    fn is_frozen(&self) -> bool {
        self.frozen.load(Ordering::SeqCst)
    }

    fn frozen_reason(&self) -> Option<String> {
        self.frozen_reason
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn info(&self) -> PtySessionInfo {
        PtySessionInfo {
            session_id: self.session_id,
            connection_ref: self.connection_ref,
            connection_name: self.connection_name.clone(),
            environment: self.environment,
            recording_path: self.recording_path.clone(),
            record_stdin: self.record_stdin,
            frozen: self.is_frozen(),
            frozen_reason: self.frozen_reason(),
            closed: self.closed.load(Ordering::SeqCst),
            created_at: self.created_at,
            security_note: StdinRiskAcknowledgement::STDOUT_ONLY_BOUNDARY_NOTE.to_owned(),
        }
    }
}

enum RecorderFactory {
    Disk,
    #[cfg(test)]
    Custom(Box<dyn Write + Send>),
}

pub(crate) struct PtySessionRegistry {
    ctx: Arc<SessionContext>,
    sessions: Arc<Mutex<HashMap<Uuid, Arc<PtySessionInner>>>>,
    human_sessions_meta: Arc<Mutex<HashMap<Uuid, PtyOwnershipMeta>>>,
}

impl PtySessionRegistry {
    pub(crate) fn new(ctx: Arc<SessionContext>) -> Self {
        Self {
            ctx,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            human_sessions_meta: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub(crate) async fn open_pty_session(
        &self,
        principal: &Principal,
        conn: ConnectionRef,
        options: PtySessionOpenOptions,
    ) -> Result<PtySessionOpenResult, DispatchError> {
        self.open_pty_internal(principal, conn, options, RecorderFactory::Disk)
            .await
    }

    #[cfg(test)]
    pub(crate) async fn open_pty_session_with_writer<W>(
        &self,
        principal: &Principal,
        conn: ConnectionRef,
        options: PtySessionOpenOptions,
        writer: W,
    ) -> Result<PtySessionOpenResult, DispatchError>
    where
        W: Write + Send + 'static,
    {
        self.open_pty_internal(
            principal,
            conn,
            options,
            RecorderFactory::Custom(Box::new(writer)),
        )
        .await
    }

    async fn open_pty_internal(
        &self,
        principal: &Principal,
        conn: ConnectionRef,
        options: PtySessionOpenOptions,
        factory: RecorderFactory,
    ) -> Result<PtySessionOpenResult, DispatchError> {
        let started = Instant::now();
        let req_payload = json!({
            "connection_id": conn.id,
            "cols": options.cols,
            "rows": options.rows,
            "term": options.term,
            "admission_confirmed": options.admission.admission_confirmed,
            "record_stdin": options.stdin_policy.is_enabled(),
        });

        // 1. 仅限 Principal::Human（所有自动主体 100% 硬拒并落审计）
        self.ctx
            .ensure_human(
                principal,
                SessionType::Pty,
                CAP_SESSION_PTY_OPEN,
                Some(conn),
                None,
                &req_payload,
            )
            .await?;

        let Some(ref ssh_mgr) = self.ctx.ssh_manager else {
            return Err(DispatchError::SessionState {
                detail: "SSH 连接管理器未装配，无法打开 PTY 交互终端".into(),
            });
        };

        if options.cols == 0
            || options.rows == 0
            || u16::try_from(options.cols).is_err()
            || u16::try_from(options.rows).is_err()
        {
            return Err(DispatchError::InvalidParams {
                capability: CAP_SESSION_PTY_OPEN.into(),
                detail: format!(
                    "PTY 终端尺寸 cols/rows 必须在 1..=65535 之间（当前 {}x{}）",
                    options.cols, options.rows
                ),
            });
        }

        // 2. 查 Vault 解析真实连接与环境标签
        let record = self.ctx.resolve_connection(conn).await?;
        if record.kind != ConnectionKind::Ssh {
            return Err(DispatchError::SessionState {
                detail: format!(
                    "连接 `{}` 类型为 {}，PTY 交互终端仅支持 SSH 连接",
                    record.name, record.kind
                ),
            });
        }

        // 3. 严格执行 ADR-002 §2.2 环境准入确认（Staging / Prod / Unknown）
        if let Err(admission_reason) =
            validate_pty_admission(record.environment, &record.name, &options.admission)
        {
            let invoke_ctx = InvokeCtx::from_request(
                InvokeRequest {
                    principal: principal.clone(),
                    target: Some(conn),
                    parent: None,
                    timeout: Duration::from_secs(5),
                },
                record.environment,
            );
            let mut ev = AuditEvent::from_ctx(
                &invoke_ctx,
                CapabilityId::new(CAP_SESSION_PTY_OPEN).expect("valid static id"),
                format_redacted_audit_payload(&self.ctx.redactor, &req_payload),
                canonical_params_hash(&req_payload),
                RiskLevel::L3,
                AuditDecision::Denied,
            );
            ev.risk_reasons = vec![RiskReason::new(
                RiskCode::PrivilegeEscalation,
                admission_reason.clone(),
            )];
            ev.duration_ms = Some(elapsed_ms(started));
            ev.error = Some(admission_reason.clone());
            self.ctx
                .append_main_audit("pty_admission_denied", &ev)
                .await?;
            return Err(DispatchError::PtyAdmissionRequired {
                connection_name: record.name,
                environment: record.environment,
                reason: admission_reason,
            });
        }

        // 4. 强制前置初始化 AsciicastRecorder（注入 opskeel-redact 滑窗脱敏，默认仅录 stdout，0600/独占）
        //    任一失败立即拒绝建连，绝不静默降级为无录像终端！
        let session_id = Uuid::now_v7();
        let recording_path = self
            .ctx
            .recordings_dir
            .join(format!("pty-{session_id}.cast"));
        let width = u16::try_from(options.cols).unwrap_or(80);
        let height = u16::try_from(options.rows).unwrap_or(24);
        let overlap = options
            .recording_overlap_bytes
            .unwrap_or(DEFAULT_OVERLAP_BYTES);
        let record_stdin = options.stdin_policy.is_enabled();

        let redact_ctx = Arc::clone(&self.ctx);
        let rec_cfg = RecorderConfig::new(&recording_path)
            .with_size(width, height)
            .with_title(format!("{} ({:?})", record.name, record.environment))
            .with_env("TERM", options.term.clone())
            .with_stdin_policy(options.stdin_policy)
            .with_overlap_bytes(overlap)
            .with_redactor(Arc::new(move |chunk: &str| {
                redact_ctx.redactor.redact_payload(chunk)
            }));

        let recorder = match factory {
            RecorderFactory::Disk => {
                if let Err(dir_err) = fs::create_dir_all(&self.ctx.recordings_dir) {
                    let detail = self.ctx.redactor.redact_payload(&format!(
                        "无法创建录像目录 {}：{dir_err}",
                        self.ctx.recordings_dir.display()
                    ));
                    self.audit_pty_init_failure(PtyInitFailureAudit {
                        principal,
                        conn,
                        environment: record.environment,
                        session_id,
                        req_payload: &req_payload,
                        detail: &detail,
                        started,
                    })
                    .await;
                    return Err(DispatchError::PtyRecordingInitFailed { detail });
                }
                match AsciicastRecorder::create(rec_cfg) {
                    Ok(rec) => rec,
                    Err(rec_err) => {
                        let detail = self.ctx.redactor.redact_payload(&rec_err.to_string());
                        self.audit_pty_init_failure(PtyInitFailureAudit {
                            principal,
                            conn,
                            environment: record.environment,
                            session_id,
                            req_payload: &req_payload,
                            detail: &detail,
                            started,
                        })
                        .await;
                        return Err(DispatchError::PtyRecordingInitFailed { detail });
                    }
                }
            }
            #[cfg(test)]
            RecorderFactory::Custom(writer) => {
                match AsciicastRecorder::with_writer(rec_cfg, writer) {
                    Ok(rec) => rec,
                    Err(rec_err) => {
                        let detail = self.ctx.redactor.redact_payload(&rec_err.to_string());
                        self.audit_pty_init_failure(PtyInitFailureAudit {
                            principal,
                            conn,
                            environment: record.environment,
                            session_id,
                            req_payload: &req_payload,
                            detail: &detail,
                            started,
                        })
                        .await;
                        return Err(DispatchError::PtyRecordingInitFailed { detail });
                    }
                }
            }
        };

        // 5. 先追加 session_started 只追加审计记录；写失败则直接拒绝建连并清理空录像文件！
        let started_ev = SessionStartedEvent::new(
            session_id,
            SessionType::Pty,
            principal,
            Some(conn.id),
            record.environment,
        )
        .with_recording(recording_path.clone(), record_stdin);

        if let Err(audit_err) = self.ctx.record_session_started(&started_ev).await {
            drop(recorder);
            let _ = fs::remove_file(&recording_path);
            return Err(audit_err);
        }

        // 6. 建立底层远端 SSH PTY 通道
        let pty_opts = PtyOpenOptions {
            cols: options.cols,
            rows: options.rows,
            term: options.term,
            open_timeout: options.open_timeout,
            connect: options.connect,
        };
        let pty_channel = match ssh_mgr.open_pty(conn, pty_opts).await {
            Ok(ch) => Arc::new(ch),
            Err(conn_err) => {
                let mut rec = recorder;
                let summary_opt = rec.finish().ok();
                let reason = format!(
                    "ssh_connect_failed: {}",
                    self.ctx.redactor.redact_payload(&conn_err.to_string())
                );
                let mut closed_ev = SessionClosedEvent::new(
                    session_id,
                    SessionType::Pty,
                    principal,
                    Some(conn.id),
                    record.environment,
                    elapsed_ms(started),
                    reason,
                );
                if let Some(ref summary) = summary_opt {
                    closed_ev = closed_ev.with_recording_summary(summary);
                } else {
                    closed_ev.recording_path = Some(recording_path);
                    closed_ev.record_stdin = record_stdin;
                }
                let _ = self.ctx.record_session_closed(&closed_ev).await;
                return Err(conn_err.into());
            }
        };

        // 7. 写入主审计（先审计后返回）
        let invoke_ctx = InvokeCtx::from_request(
            InvokeRequest {
                principal: principal.clone(),
                target: Some(conn),
                parent: Some(session_id),
                timeout: Duration::from_secs(5),
            },
            record.environment,
        );
        let open_audit_payload = json!({
            "session_id": session_id,
            "connection_id": conn.id,
            "connection_name": record.name,
            "recording_path": recording_path.to_string_lossy(),
            "record_stdin": record_stdin,
            "admission_confirmed": options.admission.admission_confirmed,
        });
        let mut main_ev = AuditEvent::from_ctx(
            &invoke_ctx,
            CapabilityId::new(CAP_SESSION_PTY_OPEN).expect("valid static id"),
            format_redacted_audit_payload(&self.ctx.redactor, &open_audit_payload),
            canonical_params_hash(&open_audit_payload),
            if record.environment.is_prod_like() {
                RiskLevel::L3
            } else {
                RiskLevel::L1
            },
            AuditDecision::Allow,
        );
        main_ev.session_id = Some(session_id);
        main_ev.outcome = Some(Outcome::Ok);
        main_ev.duration_ms = Some(elapsed_ms(started));
        if let Err(audit_err) = self
            .ctx
            .append_main_audit("pty_session_open_ok", &main_ev)
            .await
        {
            let _ = pty_channel.close().await;
            let mut rec = recorder;
            let summary_opt = rec.finish().ok();
            let mut closed_ev = SessionClosedEvent::new(
                session_id,
                SessionType::Pty,
                principal,
                Some(conn.id),
                record.environment,
                elapsed_ms(started),
                "main_audit_failed",
            );
            if let Some(ref summary) = summary_opt {
                closed_ev = closed_ev.with_recording_summary(summary);
            } else {
                closed_ev.recording_path = Some(recording_path);
                closed_ev.record_stdin = record_stdin;
            }
            let _ = self.ctx.record_session_closed(&closed_ev).await;
            return Err(audit_err);
        }

        // 8. 注册活跃会话并启动后台输出录像与事件转发泵
        let (event_tx, event_rx) = broadcast::channel(256);
        let inner = Arc::new(PtySessionInner {
            session_id,
            principal: principal.clone(),
            connection_ref: conn,
            connection_name: record.name.clone(),
            environment: record.environment,
            recording_path,
            record_stdin,
            created_at: OffsetDateTime::now_utc(),
            started_at: Instant::now(),
            pty: pty_channel,
            recorder: Mutex::new(Some(recorder)),
            frozen: AtomicBool::new(false),
            frozen_reason: std::sync::Mutex::new(None),
            closing: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            closed_audited: AtomicBool::new(false),
            finalize_lock: Mutex::new(()),
            event_tx,
        });

        let info = inner.info();
        self.sessions
            .lock()
            .await
            .insert(session_id, Arc::clone(&inner));
        self.human_sessions_meta.lock().await.insert(
            session_id,
            PtyOwnershipMeta {
                connection_ref: conn,
                connection_name: record.name,
                environment: record.environment,
            },
        );

        let pump_ctx = Arc::clone(&self.ctx);
        let pump_sessions = Arc::clone(&self.sessions);
        let pump_inner = Arc::clone(&inner);
        tokio::spawn(run_pty_output_pump(pump_ctx, pump_sessions, pump_inner));

        Ok(PtySessionOpenResult {
            info,
            events: event_rx,
        })
    }

    pub(crate) async fn list_pty_sessions(
        &self,
        principal: &Principal,
    ) -> Result<Vec<PtySessionInfo>, DispatchError> {
        self.ctx
            .ensure_human(
                principal,
                SessionType::Pty,
                CAP_SESSION_PTY_OPEN,
                None,
                None,
                &json!({"action": "list_pty_sessions"}),
            )
            .await?;

        let guard = self.sessions.lock().await;
        let mut list: Vec<PtySessionInfo> = guard.values().map(|s| s.info()).collect();
        list.sort_by_key(|s| (s.created_at, s.session_id));
        Ok(list)
    }

    pub(crate) async fn subscribe_pty_events(
        &self,
        principal: &Principal,
        session_id: Uuid,
    ) -> Result<broadcast::Receiver<PtySessionEvent>, DispatchError> {
        self.ctx
            .ensure_human(
                principal,
                SessionType::Pty,
                CAP_SESSION_PTY_OPEN,
                None,
                Some(session_id),
                &json!({"action": "subscribe_pty_events", "session_id": session_id}),
            )
            .await?;

        let guard = self.sessions.lock().await;
        let Some(inner) = guard.get(&session_id) else {
            return Err(DispatchError::SessionNotFound { session_id });
        };
        Ok(inner.event_tx.subscribe())
    }

    pub(crate) async fn write_pty(
        &self,
        principal: &Principal,
        session_id: Uuid,
        data: &[u8],
    ) -> Result<(), DispatchError> {
        // 严禁任何自动主体向 PTY 写入！
        self.ctx
            .ensure_human(
                principal,
                SessionType::Pty,
                CAP_SESSION_PTY_WRITE,
                None,
                Some(session_id),
                &json!({"action": "write_pty", "session_id": session_id, "bytes": data.len()}),
            )
            .await?;

        let inner = {
            let guard = self.sessions.lock().await;
            guard.get(&session_id).cloned()
        };
        let Some(inner) = inner else {
            return Err(DispatchError::SessionNotFound { session_id });
        };

        if inner.is_frozen() {
            return Err(DispatchError::PtyRecordingFrozen {
                session_id,
                reason: inner
                    .frozen_reason()
                    .unwrap_or_else(|| "终端录像已冻结".into()),
            });
        }
        if inner.closing.load(Ordering::SeqCst) || inner.closed.load(Ordering::SeqCst) {
            return Err(DispatchError::SessionClosed {
                session_id,
                reason: "PTY 会话已关闭".into(),
            });
        }

        // 写入前校验录像器健康（若开启 stdin 录制同时写入脱敏 stdin 帧），任一失败立即冻结终止！
        let rec_failure: Option<String> = {
            let mut rec_guard = inner.recorder.lock().await;
            match rec_guard.as_mut() {
                None => Some("终端录像器句柄已不可用".into()),
                Some(rec) => {
                    if rec.is_frozen() {
                        Some("终端录像器已进入冻结态".into())
                    } else {
                        let stdin_res = if inner.record_stdin {
                            rec.record_stdin_bytes(data)
                        } else {
                            Ok(())
                        };
                        match stdin_res.and_then(|()| rec.flush()) {
                            Ok(()) => None,
                            Err(err) => Some(self.ctx.redactor.redact_payload(&err.to_string())),
                        }
                    }
                }
            }
        };

        if let Some(reason) = rec_failure {
            freeze_and_terminate_pty(&self.ctx, &self.sessions, &inner, reason.clone()).await;
            return Err(DispatchError::PtyRecordingFrozen { session_id, reason });
        }

        if inner.is_frozen() {
            return Err(DispatchError::PtyRecordingFrozen {
                session_id,
                reason: inner
                    .frozen_reason()
                    .unwrap_or_else(|| "终端录像已冻结".into()),
            });
        }

        inner.pty.write_input(data).await?;
        Ok(())
    }

    pub(crate) async fn resize_pty(
        &self,
        principal: &Principal,
        session_id: Uuid,
        cols: u32,
        rows: u32,
    ) -> Result<(), DispatchError> {
        self.ctx
            .ensure_human(
                principal,
                SessionType::Pty,
                CAP_SESSION_PTY_WRITE,
                None,
                Some(session_id),
                &json!({"action": "resize_pty", "session_id": session_id, "cols": cols, "rows": rows}),
            )
            .await?;

        let inner = {
            let guard = self.sessions.lock().await;
            guard.get(&session_id).cloned()
        };
        let Some(inner) = inner else {
            return Err(DispatchError::SessionNotFound { session_id });
        };
        if inner.is_frozen() {
            return Err(DispatchError::PtyRecordingFrozen {
                session_id,
                reason: inner
                    .frozen_reason()
                    .unwrap_or_else(|| "终端录像已冻结".into()),
            });
        }
        inner.pty.resize(cols, rows).await?;
        Ok(())
    }

    pub(crate) async fn close_pty_session(
        &self,
        principal: &Principal,
        session_id: Uuid,
    ) -> Result<Option<RecordingSummary>, DispatchError> {
        self.ctx
            .ensure_human(
                principal,
                SessionType::Pty,
                CAP_SESSION_PTY_CLOSE,
                None,
                Some(session_id),
                &json!({"action": "close_pty_session", "session_id": session_id}),
            )
            .await?;

        let inner = {
            let guard = self.sessions.lock().await;
            guard.get(&session_id).cloned()
        };
        let Some(inner) = inner else {
            return Err(DispatchError::SessionNotFound { session_id });
        };

        finalize_pty_normal(&self.ctx, &self.sessions, &inner, "user_closed").await
    }

    /// 单向脱敏截屏送 AI（ADR-002 §2.2）：仅限人工发起，强制脱敏 + 体量裁剪 + 写审计后返回只读文本。
    pub(crate) async fn capture_terminal_for_ai(
        &self,
        principal: &Principal,
        session_id: Uuid,
        raw_snippet: &str,
    ) -> Result<TerminalCaptureForAi, DispatchError> {
        let started = Instant::now();
        // 1. 仅限桌面端人工主动截取送 AI；禁止自动主体越权读取终端屏幕
        self.ctx
            .ensure_human(
                principal,
                SessionType::Pty,
                CAP_SESSION_PTY_CAPTURE_AI,
                None,
                Some(session_id),
                &json!({
                    "action": "capture_terminal_for_ai",
                    "session_id": session_id,
                    "raw_bytes": raw_snippet.len(),
                }),
            )
            .await?;

        // 2. 校验会话存在且属人工发起的 PTY 会话
        let meta = {
            let active = self.sessions.lock().await;
            if let Some(inner) = active.get(&session_id) {
                Some(PtyOwnershipMeta {
                    connection_ref: inner.connection_ref,
                    connection_name: inner.connection_name.clone(),
                    environment: inner.environment,
                })
            } else {
                drop(active);
                self.human_sessions_meta
                    .lock()
                    .await
                    .get(&session_id)
                    .cloned()
            }
        };
        let Some(meta) = meta else {
            return Err(DispatchError::SessionNotFound { session_id });
        };

        // 3. 强制执行 opskeel-redact 脱敏与体量上限裁剪（绝不因调用方是 Human 而跳过脱敏）
        let (redacted_text, truncated, truncation_summary, redaction_stats) =
            self.ctx.redact_text_for_ai(
                raw_snippet,
                Some(meta.connection_ref),
                self.ctx.config.terminal_capture_max_lines,
                self.ctx.config.terminal_capture_max_bytes,
            );

        // 4. 先写主审计（仅记录脱敏摘要与统计，绝不留任何原始明文凭据！）
        let preview_cut = opskeel_redact::floor_char_boundary(&redacted_text, 256);
        let audit_payload = json!({
            "session_id": session_id,
            "connection_id": meta.connection_ref.id,
            "connection_name": meta.connection_name,
            "raw_bytes": raw_snippet.len(),
            "redacted_bytes": redacted_text.len(),
            "truncated": truncated,
            "value_redactions": redaction_stats.value_redactions,
            "snippet_preview": &redacted_text[..preview_cut],
        });
        let invoke_ctx = InvokeCtx::from_request(
            InvokeRequest {
                principal: principal.clone(),
                target: Some(meta.connection_ref),
                parent: Some(session_id),
                timeout: Duration::from_secs(5),
            },
            meta.environment,
        );
        let mut ev = AuditEvent::from_ctx(
            &invoke_ctx,
            CapabilityId::new(CAP_SESSION_PTY_CAPTURE_AI).expect("valid static id"),
            format_redacted_audit_payload(&self.ctx.redactor, &audit_payload),
            canonical_params_hash(&audit_payload),
            RiskLevel::L1,
            AuditDecision::Allow,
        );
        ev.session_id = Some(session_id);
        ev.outcome = Some(Outcome::Ok);
        ev.duration_ms = Some(elapsed_ms(started));
        let audit_rec = self
            .ctx
            .append_main_audit("pty_capture_for_ai_ok", &ev)
            .await?;

        Ok(TerminalCaptureForAi {
            session_id,
            connection_ref: meta.connection_ref,
            redacted_text,
            truncated,
            truncation_summary,
            redaction_stats,
            audit_seq: audit_rec.seq,
        })
    }

    pub(crate) async fn close_for_connection(&self, conn: ConnectionRef, reason: &str) {
        let matched: Vec<Arc<PtySessionInner>> = {
            let guard = self.sessions.lock().await;
            guard
                .values()
                .filter(|s| s.connection_ref == conn)
                .cloned()
                .collect()
        };
        for inner in matched {
            let _ = finalize_pty_normal(&self.ctx, &self.sessions, &inner, reason).await;
        }
    }

    pub(crate) async fn shutdown(&self) {
        let all: Vec<Arc<PtySessionInner>> = {
            let guard = self.sessions.lock().await;
            guard.values().cloned().collect()
        };
        for inner in all {
            let _ = finalize_pty_normal(&self.ctx, &self.sessions, &inner, "shutdown").await;
        }
        self.human_sessions_meta.lock().await.clear();
    }

    async fn audit_pty_init_failure(&self, args: PtyInitFailureAudit<'_>) {
        let invoke_ctx = InvokeCtx::from_request(
            InvokeRequest {
                principal: args.principal.clone(),
                target: Some(args.conn),
                parent: Some(args.session_id),
                timeout: Duration::from_secs(5),
            },
            args.environment,
        );
        let mut ev = AuditEvent::from_ctx(
            &invoke_ctx,
            CapabilityId::new(CAP_SESSION_PTY_OPEN).expect("valid static id"),
            format_redacted_audit_payload(&self.ctx.redactor, args.req_payload),
            canonical_params_hash(args.req_payload),
            RiskLevel::L3,
            AuditDecision::Failed,
        );
        ev.session_id = Some(args.session_id);
        ev.outcome = Some(Outcome::Error);
        ev.duration_ms = Some(elapsed_ms(args.started));
        ev.error = Some(args.detail.to_owned());
        let _ = self
            .ctx
            .append_main_audit("pty_recording_init_failed", &ev)
            .await;
    }
}

struct PtyInitFailureAudit<'a> {
    principal: &'a Principal,
    conn: ConnectionRef,
    environment: Environment,
    session_id: Uuid,
    req_payload: &'a serde_json::Value,
    detail: &'a str,
    started: Instant,
}

fn validate_pty_admission(
    environment: Environment,
    connection_name: &str,
    admission: &PtyAdmissionConfirmation,
) -> Result<(), String> {
    match environment {
        Environment::Dev | Environment::Test => Ok(()),
        Environment::Staging => {
            if !admission.admission_confirmed {
                return Err(format!(
                    "预发环境连接 `{connection_name}` 打开 PTY 前须显式确认准入（admission_confirmed = true）"
                ));
            }
            Ok(())
        }
        Environment::Prod | Environment::Unknown => {
            if !admission.admission_confirmed {
                return Err(format!(
                    "生产/未标注环境连接 `{connection_name}` 打开 PTY 前须显式确认准入（admission_confirmed = true）并核对连接名"
                ));
            }
            let confirmed = admission
                .confirmed_connection_name
                .as_deref()
                .map(str::trim)
                .unwrap_or("");
            if confirmed != connection_name {
                return Err(format!(
                    "生产/未标注环境打开 PTY 须手动输入与目标完全一致的连接名 `{connection_name}` 完成二次确认"
                ));
            }
            Ok(())
        }
    }
}

/// 后台 PTY 输出消费泵：实时写脱敏录像并转发给订阅者；遇录像写/刷失败立即冻结终止会话并全局告警。
async fn run_pty_output_pump(
    ctx: Arc<SessionContext>,
    sessions: Arc<Mutex<HashMap<Uuid, Arc<PtySessionInner>>>>,
    inner: Arc<PtySessionInner>,
) {
    loop {
        if inner.is_frozen() || inner.closing.load(Ordering::SeqCst) {
            break;
        }
        match inner.pty.recv_event().await {
            Ok(PtyEvent::Output(bytes)) => {
                let rec_res = {
                    let mut guard = inner.recorder.lock().await;
                    match guard.as_mut() {
                        Some(rec) => rec.record_stdout_bytes(&bytes).and_then(|()| rec.flush()),
                        None => break,
                    }
                };
                if let Err(rec_err) = rec_res {
                    let reason = ctx.redactor.redact_payload(&rec_err.to_string());
                    freeze_and_terminate_pty(&ctx, &sessions, &inner, reason).await;
                    return;
                }
                let _ = inner.event_tx.send(PtySessionEvent::Output(bytes));
            }
            Ok(PtyEvent::ExtendedData { ext, data }) => {
                let rec_res = {
                    let mut guard = inner.recorder.lock().await;
                    match guard.as_mut() {
                        Some(rec) => rec.record_stdout_bytes(&data).and_then(|()| rec.flush()),
                        None => break,
                    }
                };
                if let Err(rec_err) = rec_res {
                    let reason = ctx.redactor.redact_payload(&rec_err.to_string());
                    freeze_and_terminate_pty(&ctx, &sessions, &inner, reason).await;
                    return;
                }
                let _ = inner
                    .event_tx
                    .send(PtySessionEvent::ExtendedData { ext, data });
            }
            Ok(PtyEvent::ExitStatus(code)) => {
                let _ = inner.event_tx.send(PtySessionEvent::ExitStatus(code));
            }
            Ok(PtyEvent::Closed) | Err(_) => {
                break;
            }
        }
    }

    if !inner.is_frozen() && !inner.closing.load(Ordering::SeqCst) {
        let _ = finalize_pty_normal(&ctx, &sessions, &inner, "remote_closed").await;
    }
}

/// 录像运行中故障紧急冻结与终止流程（ADR-002 §2.2 不可妥协红线）。
async fn freeze_and_terminate_pty(
    ctx: &Arc<SessionContext>,
    sessions: &Arc<Mutex<HashMap<Uuid, Arc<PtySessionInner>>>>,
    inner: &Arc<PtySessionInner>,
    reason: String,
) {
    let first_freeze = !inner.frozen.swap(true, Ordering::SeqCst);
    if first_freeze {
        let mut r_guard = inner
            .frozen_reason
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *r_guard = Some(reason.clone());
    }
    inner.closing.store(true, Ordering::SeqCst);
    inner.closed.store(true, Ordering::SeqCst);

    // 立即终止远端 PTY 会话，绝不放任无录像会话继续存活
    let _ = inner.pty.close().await;

    if first_freeze {
        let _ = inner.event_tx.send(PtySessionEvent::RecordingFrozen {
            reason: reason.clone(),
        });
        ctx.emit_alert(SessionAlert::PtyRecordingFrozen {
            session_id: inner.session_id,
            connection_ref: inner.connection_ref,
            connection_name: inner.connection_name.clone(),
            reason: reason.clone(),
        });
    }

    let _fin_guard = inner.finalize_lock.lock().await;
    // 丢弃已冻结的录像句柄
    let _ = inner.recorder.lock().await.take();

    if !inner.closed_audited.swap(true, Ordering::SeqCst) {
        let duration_ms = elapsed_ms(inner.started_at);
        let close_reason = format!("recording_write_failed: {reason}");
        let mut closed_ev = SessionClosedEvent::new(
            inner.session_id,
            SessionType::Pty,
            &inner.principal,
            Some(inner.connection_ref.id),
            inner.environment,
            duration_ms,
            close_reason.clone(),
        );
        // 故意保留 recording_path 但不填 recording_sha256，使完整性审计将其明确识别为 IncompleteGap
        closed_ev.recording_path = Some(inner.recording_path.clone());
        closed_ev.record_stdin = inner.record_stdin;
        if let Err(err) = ctx.record_session_closed(&closed_ev).await {
            ctx.emit_alert(SessionAlert::SessionAuditWriteFailed {
                session_id: inner.session_id,
                session_type: SessionType::Pty,
                detail: err.to_string(),
            });
        }
        let _ = inner.event_tx.send(PtySessionEvent::Closed {
            reason: close_reason,
            recording_summary: None,
        });
    }

    // 保留冻结态会话条目（`frozen == true, closed == true`），使紧随其后的 `write_pty` /
    // `resize_pty` 能收到明确的 `DispatchError::PtyRecordingFrozen` 而非模糊的 `SessionNotFound`，
    // 同时供桌面端观测冻结原因；最终在 `close_pty_session` 或 `shutdown()` 时彻底移除。
    let _ = sessions;
}

/// 正常关闭 PTY 会话（人工关闭 / 远端 EOF / 连接变更 / shutdown）：封口录像算 SHA-256 并只追加 `session_closed`。
async fn finalize_pty_normal(
    ctx: &Arc<SessionContext>,
    sessions: &Arc<Mutex<HashMap<Uuid, Arc<PtySessionInner>>>>,
    inner: &Arc<PtySessionInner>,
    reason: &str,
) -> Result<Option<RecordingSummary>, DispatchError> {
    inner.closing.store(true, Ordering::SeqCst);
    let _ = inner.pty.close().await;

    let _fin_guard = inner.finalize_lock.lock().await;
    inner.closed.store(true, Ordering::SeqCst);

    // 若已因录像故障冻结，直接移除并返回冻结态错误
    if inner.is_frozen() {
        sessions.lock().await.remove(&inner.session_id);
        return Ok(None);
    }

    let summary_res = {
        let mut rec_guard = inner.recorder.lock().await;
        rec_guard.take().map(|mut rec| rec.finish())
    };

    let summary = match summary_res {
        Some(Ok(summary)) => Some(summary),
        Some(Err(rec_err)) => {
            let err_reason = ctx.redactor.redact_payload(&rec_err.to_string());
            let first_freeze = !inner.frozen.swap(true, Ordering::SeqCst);
            if first_freeze {
                let mut r_guard = inner
                    .frozen_reason
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *r_guard = Some(err_reason.clone());
                let _ = inner.event_tx.send(PtySessionEvent::RecordingFrozen {
                    reason: err_reason.clone(),
                });
                ctx.emit_alert(SessionAlert::PtyRecordingFrozen {
                    session_id: inner.session_id,
                    connection_ref: inner.connection_ref,
                    connection_name: inner.connection_name.clone(),
                    reason: err_reason.clone(),
                });
            }
            if !inner.closed_audited.swap(true, Ordering::SeqCst) {
                let mut closed_ev = SessionClosedEvent::new(
                    inner.session_id,
                    SessionType::Pty,
                    &inner.principal,
                    Some(inner.connection_ref.id),
                    inner.environment,
                    elapsed_ms(inner.started_at),
                    format!("recording_finish_failed: {err_reason}"),
                );
                closed_ev.recording_path = Some(inner.recording_path.clone());
                closed_ev.record_stdin = inner.record_stdin;
                let _ = ctx.record_session_closed(&closed_ev).await;
            }
            sessions.lock().await.remove(&inner.session_id);
            return Err(DispatchError::PtyRecordingFrozen {
                session_id: inner.session_id,
                reason: err_reason,
            });
        }
        None => None,
    };

    if !inner.closed_audited.swap(true, Ordering::SeqCst) {
        let duration_ms = elapsed_ms(inner.started_at);
        let mut closed_ev = SessionClosedEvent::new(
            inner.session_id,
            SessionType::Pty,
            &inner.principal,
            Some(inner.connection_ref.id),
            inner.environment,
            duration_ms,
            reason,
        );
        if let Some(ref s) = summary {
            closed_ev = closed_ev.with_recording_summary(s);
        } else {
            closed_ev.recording_path = Some(inner.recording_path.clone());
            closed_ev.record_stdin = inner.record_stdin;
        }
        if let Err(err) = ctx.record_session_closed(&closed_ev).await {
            ctx.emit_alert(SessionAlert::SessionAuditWriteFailed {
                session_id: inner.session_id,
                session_type: SessionType::Pty,
                detail: err.to_string(),
            });
            sessions.lock().await.remove(&inner.session_id);
            return Err(err);
        }

        let close_payload = json!({
            "session_id": inner.session_id,
            "connection_id": inner.connection_ref.id,
            "reason": reason,
            "recording_path": inner.recording_path.to_string_lossy(),
            "recording_sha256": summary.as_ref().map(|s| s.sha256_hex.as_str()),
        });
        let invoke_ctx = InvokeCtx::from_request(
            InvokeRequest {
                principal: inner.principal.clone(),
                target: Some(inner.connection_ref),
                parent: Some(inner.session_id),
                timeout: Duration::from_secs(5),
            },
            inner.environment,
        );
        let mut ev = AuditEvent::from_ctx(
            &invoke_ctx,
            CapabilityId::new(CAP_SESSION_PTY_CLOSE).expect("valid static id"),
            format_redacted_audit_payload(&ctx.redactor, &close_payload),
            canonical_params_hash(&close_payload),
            RiskLevel::L0,
            AuditDecision::Allow,
        );
        ev.session_id = Some(inner.session_id);
        ev.outcome = Some(Outcome::Ok);
        ev.duration_ms = Some(duration_ms);
        let _ = ctx.append_main_audit("pty_session_close_ok", &ev).await;

        let _ = inner.event_tx.send(PtySessionEvent::Closed {
            reason: reason.to_owned(),
            recording_summary: summary.clone(),
        });
    }

    sessions.lock().await.remove(&inner.session_id);
    Ok(summary)
}

#[cfg(test)]
mod runtime_recording_tests {
    use std::io::{self, Write};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use opskeel_audit::{GapReason, SessionIntegrity};
    use opskeel_caps::{ConnectionKind, HostKeyPolicy, SshConfig, SshConnectOptions};
    use opskeel_core::{ConnectionRef, Environment, Principal, Uuid};
    use opskeel_vault::{NewConnection, SecretString};
    use russh::keys::PrivateKey;
    use russh::keys::ssh_key::private::Ed25519Keypair;
    use russh::server::{
        Auth, ChannelOpenHandle, Config as ServerConfig, Handler as ServerHandler, Msg, Session,
    };
    use russh::{Channel, ChannelId, Pty};
    use tokio::net::TcpListener;
    use tokio::task::AbortHandle;

    use crate::dispatcher::{Dispatcher, DispatcherConfig};
    use crate::error::DispatchError;
    use crate::sessions::{PtySessionEvent, PtySessionOpenOptions, SessionAlert};

    struct FaultyRecorderWriter {
        write_calls: Arc<AtomicUsize>,
        fail_on_write_call: usize,
    }

    impl FaultyRecorderWriter {
        fn fail_on_write(n: usize) -> Self {
            Self {
                write_calls: Arc::new(AtomicUsize::new(0)),
                fail_on_write_call: n,
            }
        }
    }

    impl Write for FaultyRecorderWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let call = self.write_calls.fetch_add(1, Ordering::SeqCst) + 1;
            if call >= self.fail_on_write_call {
                return Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    "simulated disk full during pty recording",
                ));
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct MiniPtyServerState {
        username: String,
        password: String,
        pty_closed_count: Arc<AtomicUsize>,
    }

    struct MiniPtyHandler {
        state: Arc<MiniPtyServerState>,
        pty_channels: std::collections::HashSet<ChannelId>,
    }

    impl ServerHandler for MiniPtyHandler {
        type Error = russh::Error;

        async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
            if user == self.state.username && password == self.state.password {
                Ok(Auth::Accept)
            } else {
                Ok(Auth::reject())
            }
        }

        async fn channel_open_session(
            &mut self,
            channel: Channel<Msg>,
            reply: ChannelOpenHandle,
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            self.pty_channels.insert(channel.id());
            reply.accept().await;
            Ok(())
        }

        async fn pty_request(
            &mut self,
            channel: ChannelId,
            _term: &str,
            _col_width: u32,
            _row_height: u32,
            _pix_width: u32,
            _pix_height: u32,
            _modes: &[(Pty, u32)],
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)?;
            Ok(())
        }

        async fn shell_request(
            &mut self,
            channel: ChannelId,
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)?;
            session.data(channel, b"PTY-WELCOME\r\n".as_slice())?;
            Ok(())
        }

        async fn data(
            &mut self,
            channel: ChannelId,
            data: &[u8],
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            if data.windows(5).any(|w| w == b"burst") {
                let burst = format!("BURST:{}\r\n", "X".repeat(1200));
                session.data(channel, burst.into_bytes())?;
            }
            Ok(())
        }

        async fn channel_eof(
            &mut self,
            channel: ChannelId,
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            if self.pty_channels.remove(&channel) {
                self.state.pty_closed_count.fetch_add(1, Ordering::SeqCst);
            }
            Ok(())
        }

        async fn channel_close(
            &mut self,
            channel: ChannelId,
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            if self.pty_channels.remove(&channel) {
                self.state.pty_closed_count.fetch_add(1, Ordering::SeqCst);
            }
            Ok(())
        }
    }

    async fn start_mini_pty_ssh(
        dir: &Path,
        user: &str,
        pwd: &str,
    ) -> (u16, PathBuf, Arc<AtomicUsize>, AbortHandle) {
        let keypair = Ed25519Keypair::from_seed(&[0x5A; 32]);
        let host_key = PrivateKey::from(keypair);
        let host_pub = host_key.public_key().to_openssh().unwrap();

        let mut cfg = ServerConfig::default();
        cfg.keys.push(host_key);
        let cfg = Arc::new(cfg);

        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();

        let known_hosts = dir.join("known_hosts");
        std::fs::write(&known_hosts, format!("[127.0.0.1]:{port} {host_pub}\n")).unwrap();

        let pty_closed_count = Arc::new(AtomicUsize::new(0));
        let state = Arc::new(MiniPtyServerState {
            username: user.to_owned(),
            password: pwd.to_owned(),
            pty_closed_count: Arc::clone(&pty_closed_count),
        });

        let join = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let cfg_c = Arc::clone(&cfg);
                let st_c = Arc::clone(&state);
                tokio::spawn(async move {
                    let handler = MiniPtyHandler {
                        state: st_c,
                        pty_channels: std::collections::HashSet::new(),
                    };
                    let _ = russh::server::run_stream(cfg_c, stream, handler).await;
                });
            }
        });

        (port, known_hosts, pty_closed_count, join.abort_handle())
    }

    /// ADR-002 §2.2 核心红线实测：运行中录像写入失败（如磁盘满）必须立即冻结 `write_pty`、
    /// 主动终止远端 PTY 会话、发出会话与全局冻结告警并落盘故障 `session_closed`（绝不降级为无录像终端）。
    #[tokio::test]
    async fn pty_session_freezes_write_terminates_and_emits_alert_on_runtime_recording_write_failure()
     {
        let root = std::env::temp_dir().join(format!("opskeel-pty-freeze-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&root).unwrap();
        let (port, known_hosts, pty_closed_count, server_abort) =
            start_mini_pty_ssh(&root, "ops", "Pass#Freeze99").await;

        let ssh_config = SshConfig {
            known_hosts_path: Some(known_hosts.clone()),
            enable_ssh_agent: false,
            connect_timeout: Duration::from_secs(5),
            default_op_timeout: Duration::from_secs(5),
            ..SshConfig::default()
        };
        let connect_opts = SshConnectOptions {
            host_key_policy: HostKeyPolicy::Strict {
                known_hosts_path: Some(known_hosts),
            },
            connect_timeout: Some(Duration::from_secs(5)),
            enable_ssh_agent: false,
            ..SshConnectOptions::default()
        };

        let config = DispatcherConfig {
            ssh_config,
            recordings_dir: Some(root.join("recordings")),
            ..DispatcherConfig::mvp()
        };
        let dispatcher = Dispatcher::open_in_memory(config).await.unwrap();
        let human = Principal::Human {
            device: "desktop-test".into(),
        };

        let mut new_conn =
            NewConnection::network("dev-freeze", ConnectionKind::Ssh, "127.0.0.1", Some(port));
        new_conn.username = Some("ops".into());
        let rec = dispatcher
            .create_connection(new_conn, Some(&SecretString::new("Pass#Freeze99")))
            .await
            .unwrap();
        let dev_conn = ConnectionRef::new(rec.id);
        dispatcher
            .set_connection_environment(&human, dev_conn, Environment::Dev)
            .await
            .unwrap();

        let mut alert_rx = dispatcher.sessions().subscribe_alerts();

        // 第 1 次 write 写 asciicast header 成功，第 2 次 write（首次事件帧落盘）确定性返回 StorageFull
        let faulty_writer = FaultyRecorderWriter::fail_on_write(2);
        let mut opts = PtySessionOpenOptions::new(80, 24).with_connect_options(connect_opts);
        opts.recording_overlap_bytes = Some(16);

        let mut opened = dispatcher
            .sessions()
            .open_pty_session_with_writer(&human, dev_conn, opts, faulty_writer)
            .await
            .expect("初始 header 写入成功应建连成功");
        let sid = opened.info.session_id;

        // 触发远端输出 > 16 字节 → 立即触发第 2 次录像 write 失败！
        let _ = dispatcher
            .sessions()
            .write_pty(&human, sid, b"burst\n")
            .await;

        // 1) 订阅者必须收到 RecordingFrozen 事件
        let mut saw_session_frozen = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(500), opened.events.recv()).await {
                Ok(Ok(PtySessionEvent::RecordingFrozen { .. })) => {
                    saw_session_frozen = true;
                    break;
                }
                Ok(Ok(_)) => continue,
                _ => break,
            }
        }
        assert!(saw_session_frozen, "会话事件流必须收到 RecordingFrozen");

        // 2) 全局告警通道必须收到 SessionAlert::PtyRecordingFrozen
        let alert = tokio::time::timeout(Duration::from_secs(2), alert_rx.recv())
            .await
            .expect("应在超时内收到全局冻结告警")
            .expect("全局告警通道有效");
        assert!(
            matches!(
                alert,
                SessionAlert::PtyRecordingFrozen { session_id, .. } if session_id == sid
            ),
            "期望 PtyRecordingFrozen 全局告警，实际：{alert:?}"
        );

        // 3) 写入通道必须已立即冻结，后续任何 write_pty 一律被硬拒！
        let write_err = dispatcher
            .sessions()
            .write_pty(&human, sid, b"whoami\n")
            .await
            .expect_err("录像故障冻结后必须拒绝一切后续 write_pty");
        assert!(
            matches!(
                write_err,
                DispatchError::PtyRecordingFrozen { session_id, .. } if session_id == sid
            ),
            "期望 PtyRecordingFrozen，实际：{write_err:?}"
        );

        // 4) 远端 PTY 通道已被主动终止
        let wait_close = tokio::time::Instant::now() + Duration::from_secs(2);
        while pty_closed_count.load(Ordering::SeqCst) == 0
            && tokio::time::Instant::now() < wait_close
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            pty_closed_count.load(Ordering::SeqCst) >= 1,
            "录像故障后必须主动终止远端 PTY 会话"
        );

        // 5) 审计库已落盘故障原因 session_closed，且完整性核验明确标为 IncompleteGap
        let entry = dispatcher
            .check_single_session_integrity(sid)
            .await
            .unwrap()
            .expect("应存在故障会话审计记录");
        assert!(
            entry
                .summary
                .close_reason
                .as_deref()
                .is_some_and(|r| r.contains("recording_write_failed")),
            "关闭原因应记录录像故障：{:?}",
            entry.summary.close_reason
        );
        assert!(
            matches!(
                entry.integrity,
                SessionIntegrity::IncompleteGap {
                    reason: GapReason::MissingRecordingMetadata,
                    ..
                }
            ),
            "录像故障终止的会话绝不可标为 Intact：{:?}",
            entry.integrity
        );

        server_abort.abort();
        let _ = std::fs::remove_dir_all(&root);
    }
}
