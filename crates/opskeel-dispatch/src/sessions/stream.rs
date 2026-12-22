//! 受控单机日志流会话管辖（`StreamSession`，ADR-002 §2.1）。
//!
//! 安全边界：
//! - **`Principal::Human`**：允许持续日志跟踪（保留原值，可手动 `close_stream` 或在退出时确定性清理）；
//! - **自动主体（`BuiltinAgent` / `McpClient` / `AcpAgent` / `Cli`）**：
//!   - `McpClient` 须通过 `McpGrantStore` 校验对目标连接的只读授权；
//!   - 全部请求均经路径敏感度与 `opskeel-risk::assess_shell` 风险评估 + `opskeel-policy` 策略引擎校验
//!     （需审批时走 `ApprovalQueue`，拒绝时立即拦截并落审计）；
//!   - 强制施加**持续超时上限**、**最大总行数上限**与**最大总字节数上限**（绝不允许无界流）；
//!   - 发给自动主体的每批日志行均强制经 `opskeel-redact` 脱敏；
//! - 开启与关闭均只追加写入 `session_started` / `session_closed` 审计，退出确定性释放后台任务。

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use opskeel_audit::{
    AuditDecision, AuditEvent, Outcome, SessionClosedEvent, SessionStartedEvent, SessionType,
};
use opskeel_caps::{
    CAP_SSH_TAIL_LOG, ConnectionKind, HARD_MAX_TAIL_LOG_LINES, SshConnectOptions,
    SshConnectionManager, SshTailLogRequest, build_tail_log_command,
};
use opskeel_core::{
    CapabilityId, CapabilitySpec, ConnectionRef, Domain, Effect, Environment, InvokeCtx,
    InvokeRequest, Preview, PreviewDetail, Principal, ResultKind, RiskAssessment, RiskCode,
    RiskLevel, RiskReason, Uuid,
};
use opskeel_policy::{ApprovalOutcome, DESKTOP_OFFLINE_REASON, PolicyInput, PolicyOutcome};
use opskeel_redact::RedactionStats;
use opskeel_risk::assess_shell;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use tokio::sync::{Mutex, mpsc, watch};
use tokio::task::JoinHandle;

use crate::canonical::{
    canonical_params_hash, compute_connection_target_hash, format_redacted_audit_payload,
};
use crate::error::DispatchError;
use crate::meta::{CAP_SESSION_STREAM_CLOSE, CAP_SESSION_STREAM_OPEN};
use crate::sessions::{SessionAlert, SessionContext, elapsed_ms};

/// 日志流默认轮询拉取间隔（300 ms）。
pub const DEFAULT_STREAM_POLL_INTERVAL: Duration = Duration::from_millis(300);

/// 日志流最小轮询拉取间隔（20 ms，防紧密自旋）。
const MIN_STREAM_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// 自动主体日志流默认最长持续时间（30 秒）。
pub const DEFAULT_AUTO_STREAM_MAX_DURATION: Duration = Duration::from_secs(30);

/// 自动主体日志流硬超时上限（60 秒，不可越过）。
pub const HARD_AUTO_STREAM_MAX_DURATION: Duration = Duration::from_secs(60);

/// 自动主体日志流默认最大输出行数（200 行）。
pub const DEFAULT_AUTO_STREAM_MAX_LINES: usize = 200;

/// 自动主体日志流硬行数上限（500 行，不可越过）。
pub const HARD_AUTO_STREAM_MAX_LINES: usize = 500;

/// 自动主体日志流默认最大输出字节数（64 KiB）。
pub const DEFAULT_AUTO_STREAM_MAX_BYTES: usize = 64 * 1024;

/// 自动主体日志流硬字节上限（256 KiB，不可越过）。
pub const HARD_AUTO_STREAM_MAX_BYTES: usize = 256 * 1024;

/// 打开单机日志流会话的配置参数。
#[derive(Debug, Clone)]
pub struct StreamSessionOpenOptions {
    /// 远端日志文件路径（必填，不得包含空字节或换行符）。
    pub path: String,
    /// 初始拉取尾部行数（默认 100；自动主体受 `max_lines` 上限钳制）。
    pub initial_lines: Option<usize>,
    /// 可选固定子串 `grep` 过滤（安全单引号转义）。
    pub grep: Option<String>,
    /// 轮询拉取间隔（默认 300 ms，最小 20 ms）。
    pub poll_interval: Option<Duration>,
    /// 最大持续时长（人工可选无界；自动主体强制钳制在硬上限以内）。
    pub max_duration: Option<Duration>,
    /// 最大累计输出行数（人工可选无界；自动主体强制钳制在硬上限以内）。
    pub max_lines: Option<usize>,
    /// 最大累计输出字节数（人工可选无界；自动主体强制钳制在硬上限以内）。
    pub max_bytes: Option<usize>,
    /// 可选底层 SSH 连接选项（默认继承管理器 `known_hosts` 配置）。
    pub connect_options: Option<SshConnectOptions>,
}

impl StreamSessionOpenOptions {
    /// 以目标日志路径构造默认流配置。
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            initial_lines: None,
            grep: None,
            poll_interval: None,
            max_duration: None,
            max_lines: None,
            max_bytes: None,
            connect_options: None,
        }
    }
}

/// 日志流会话摘要（不含凭据）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamSessionInfo {
    /// 会话 ID（与 `SessionAuditStore` 中 `session_id` 一致）。
    pub session_id: Uuid,
    /// 目标 SSH 连接引用。
    pub connection_ref: ConnectionRef,
    /// 目标连接名。
    pub connection_name: String,
    /// 目标连接环境标签。
    pub environment: Environment,
    /// 远端日志路径。
    pub path: String,
    /// 可选过滤关键字。
    pub grep: Option<String>,
    /// 发起主体类别。
    pub principal_kind: String,
    /// 发起主体标签。
    pub principal_label: String,
    /// 是否处于自动主体有界脱敏模式。
    pub bounded_automated: bool,
    /// 生效的最大持续时间上限（毫秒；`None` 表示人工持续跟踪）。
    pub max_duration_ms: Option<u64>,
    /// 生效的最大行数上限（`None` 表示人工无界）。
    pub max_lines: Option<usize>,
    /// 生效的最大字节上限（`None` 表示人工无界）。
    pub max_bytes: Option<usize>,
    /// 创建时间（UTC）。
    #[serde(with = "crate::sessions::utc_rfc3339")]
    pub created_at: OffsetDateTime,
}

/// 日志流实时事件。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StreamEvent {
    /// 新增日志行批次（自动主体已经过 `opskeel-redact` 脱敏）。
    Lines {
        /// 本批推送的日志行。
        lines: Vec<String>,
        /// 是否因达到行数/字节上限被截断。
        truncated: bool,
        /// 自动主体脱敏统计（人工流为空统计）。
        redaction_stats: RedactionStats,
    },
    /// 拉取过程中出现的脱敏错误提示（非致命或即将结束）。
    Error {
        /// 脱敏后的错误说明。
        detail: String,
    },
    /// 日志流已结束并释放后台资源。
    Closed {
        /// 结束原因（如 `user_closed` / `timeout` / `line_limit_reached` / `byte_limit_reached` / `shutdown`）。
        reason: String,
        /// 累计推送总行数。
        total_lines: usize,
        /// 累计推送总字节数。
        total_bytes: usize,
        /// 是否因有界限制截断结束。
        truncated: bool,
    },
}

/// 打开日志流会话的返回结构（含元信息与事件流接收端）。
pub struct StreamSessionOpenResult {
    /// 会话摘要信息。
    pub info: StreamSessionInfo,
    /// 实时日志事件流接收端（Drop 接收端也会促使后台任务自动结束回收）。
    pub events: mpsc::Receiver<StreamEvent>,
}

impl std::fmt::Debug for StreamSessionOpenResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamSessionOpenResult")
            .field("info", &self.info)
            .finish()
    }
}

struct ActiveStream {
    info: StreamSessionInfo,
    principal: Principal,
    started_at: Instant,
    stop_tx: watch::Sender<bool>,
    closed_audited: Arc<AtomicBool>,
    task: Mutex<Option<JoinHandle<()>>>,
}

pub(crate) struct StreamSessionRegistry {
    ctx: Arc<SessionContext>,
    streams: Arc<Mutex<HashMap<Uuid, Arc<ActiveStream>>>>,
}

impl StreamSessionRegistry {
    pub(crate) fn new(ctx: Arc<SessionContext>) -> Self {
        Self {
            ctx,
            streams: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub(crate) async fn open_stream(
        &self,
        principal: &Principal,
        conn: ConnectionRef,
        options: StreamSessionOpenOptions,
    ) -> Result<StreamSessionOpenResult, DispatchError> {
        let started = Instant::now();
        let trimmed_path = options.path.trim();
        if trimmed_path.is_empty() || trimmed_path.chars().any(char::is_control) {
            return Err(DispatchError::InvalidParams {
                capability: CAP_SESSION_STREAM_OPEN.into(),
                detail: "日志文件路径不能为空且不得包含控制字符或换行符".into(),
            });
        }
        if let Some(ref g) = options.grep
            && g.chars().any(char::is_control)
        {
            return Err(DispatchError::InvalidParams {
                capability: CAP_SESSION_STREAM_OPEN.into(),
                detail: "grep 过滤关键字不得包含控制字符或换行符".into(),
            });
        }

        let Some(ref ssh_mgr) = self.ctx.ssh_manager else {
            return Err(DispatchError::SessionState {
                detail: "SSH 连接管理器未装配，无法打开日志流会话".into(),
            });
        };

        let is_auto = principal.is_automated();
        let (max_duration, max_lines, max_bytes) = if is_auto {
            let dur = options
                .max_duration
                .unwrap_or(self.ctx.config.auto_stream_default_duration)
                .clamp(Duration::from_millis(50), HARD_AUTO_STREAM_MAX_DURATION);
            let lines = options
                .max_lines
                .unwrap_or(self.ctx.config.auto_stream_default_max_lines)
                .clamp(1, HARD_AUTO_STREAM_MAX_LINES);
            let bytes = options
                .max_bytes
                .unwrap_or(self.ctx.config.auto_stream_default_max_bytes)
                .clamp(64, HARD_AUTO_STREAM_MAX_BYTES);
            (Some(dur), Some(lines), Some(bytes))
        } else {
            (
                options.max_duration.filter(|d| !d.is_zero()),
                options.max_lines.filter(|n| *n > 0),
                options.max_bytes.filter(|n| *n > 0),
            )
        };

        let initial_lines = options
            .initial_lines
            .unwrap_or(100)
            .clamp(1, HARD_MAX_TAIL_LOG_LINES);
        let initial_lines = match max_lines {
            Some(cap) => initial_lines.min(cap),
            None => initial_lines,
        };
        let poll_interval = options
            .poll_interval
            .unwrap_or(DEFAULT_STREAM_POLL_INTERVAL)
            .max(MIN_STREAM_POLL_INTERVAL);

        let req_payload = json!({
            "connection_id": conn.id,
            "path": trimmed_path,
            "initial_lines": initial_lines,
            "grep": options.grep,
            "bounded_automated": is_auto,
            "max_duration_ms": max_duration.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
            "max_lines": max_lines,
            "max_bytes": max_bytes,
        });
        let params_hash = canonical_params_hash(&req_payload);

        // 1. 若为 MCP 客户端，严格校验其拥有目标连接的只读权限（以 ssh.tail_log 规格核验）
        let mcp_check_spec = stream_policy_spec(CAP_SSH_TAIL_LOG);
        if let Principal::McpClient { client, grant } = principal
            && let Err(denial) =
                self.ctx
                    .mcp_grants
                    .verify_invocation(client, *grant, &mcp_check_spec, Some(conn))
        {
            let env = self.ctx.best_effort_environment(Some(conn)).await;
            let invoke_ctx = InvokeCtx::from_request(
                InvokeRequest {
                    principal: principal.clone(),
                    target: Some(conn),
                    parent: None,
                    timeout: Duration::from_secs(5),
                },
                env,
            );
            let reason = denial.reason();
            let mut ev = AuditEvent::from_ctx(
                &invoke_ctx,
                CapabilityId::new(CAP_SESSION_STREAM_OPEN).expect("valid static id"),
                format_redacted_audit_payload(&self.ctx.redactor, &req_payload),
                params_hash,
                RiskLevel::L2,
                AuditDecision::Denied,
            );
            ev.duration_ms = Some(elapsed_ms(started));
            ev.error = Some(reason.clone());
            self.ctx.append_main_audit("stream_mcp_denied", &ev).await?;
            return Err(DispatchError::McpUnauthorized {
                client: client.clone(),
                grant_id: *grant,
                capability: CAP_SESSION_STREAM_OPEN.into(),
                reason,
            });
        }

        // 2. 解析连接并验证为 SSH
        let record = self.ctx.resolve_connection(conn).await?;
        if record.kind != ConnectionKind::Ssh {
            return Err(DispatchError::SessionState {
                detail: format!(
                    "连接 `{}` 类型为 {}，日志流仅支持 SSH 连接",
                    record.name, record.kind
                ),
            });
        }

        // 3. 风险评估（构造等价只读命令 + 敏感凭据路径强化）与 MCP 非只读边界复核 + 策略引擎判定
        let equiv_cmd =
            build_tail_log_command(trimmed_path, initial_lines, options.grep.as_deref())?;
        let mut assessment = assess_shell(&equiv_cmd);
        elevate_sensitive_log_path(&mut assessment, trimmed_path);

        // 若路径敏感度将风险升至 ≥ L2（例如读取凭据/私钥文件），严禁仅持有只读授权的 MCP 客户端绕过！
        if assessment.level() >= RiskLevel::L2
            && let Principal::McpClient { client, grant } = principal
            && let Err(denial) = self.ctx.mcp_grants.verify_invocation_effective(
                client,
                *grant,
                &mcp_check_spec,
                Some(conn),
                true,
            )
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
            let reason = denial.reason();
            let mut ev = AuditEvent::from_ctx(
                &invoke_ctx,
                CapabilityId::new(CAP_SESSION_STREAM_OPEN).expect("valid static id"),
                format_redacted_audit_payload(&self.ctx.redactor, &req_payload),
                params_hash,
                assessment.level(),
                AuditDecision::Denied,
            );
            ev.risk_reasons = assessment.reasons().to_vec();
            ev.duration_ms = Some(elapsed_ms(started));
            ev.error = Some(reason.clone());
            self.ctx
                .append_main_audit("stream_mcp_sensitive_denied", &ev)
                .await?;
            return Err(DispatchError::McpUnauthorized {
                client: client.clone(),
                grant_id: *grant,
                capability: CAP_SESSION_STREAM_OPEN.into(),
                reason,
            });
        }

        let stream_spec = stream_policy_spec(CAP_SESSION_STREAM_OPEN);
        let invoke_ctx = InvokeCtx::from_request(
            InvokeRequest {
                principal: principal.clone(),
                target: Some(conn),
                parent: None,
                timeout: Duration::from_secs(10),
            },
            record.environment,
        );
        let policy_input = PolicyInput::from_spec(&invoke_ctx, &stream_spec, &assessment)
            .with_connection_name(&record.name);
        let evaluation = self.ctx.policy.evaluate(&policy_input);

        let (audit_decision, approver) = match evaluation.outcome {
            PolicyOutcome::Allow | PolicyOutcome::AllowWithNotice { .. } => {
                (AuditDecision::Allow, None)
            }
            PolicyOutcome::AllowUnattended { .. } => (AuditDecision::Unattended, None),
            PolicyOutcome::Deny { reason } => {
                let redacted_reason = self.ctx.redactor.redact_payload(&reason);
                let mut ev = AuditEvent::from_ctx(
                    &invoke_ctx,
                    CapabilityId::new(CAP_SESSION_STREAM_OPEN).expect("valid static id"),
                    format_redacted_audit_payload(&self.ctx.redactor, &req_payload),
                    params_hash,
                    assessment.level(),
                    AuditDecision::Denied,
                );
                ev.risk_reasons = assessment.reasons().to_vec();
                ev.duration_ms = Some(elapsed_ms(started));
                ev.error = Some(redacted_reason.clone());
                self.ctx
                    .append_main_audit("stream_policy_deny", &ev)
                    .await?;
                return Err(DispatchError::Denied {
                    reason: redacted_reason,
                });
            }
            PolicyOutcome::RequireApproval { .. } => {
                let approved_target_hash =
                    compute_connection_target_hash(Some(&record), record.environment);
                let preview = Preview {
                    summary: format!("在 `{}` 打开受控日志流：{}", record.name, trimmed_path),
                    affected: None,
                    detail: PreviewDetail::Command {
                        command: equiv_cmd.clone(),
                        host: record.host.clone().unwrap_or_default(),
                        user: record.username.clone().unwrap_or_default(),
                        workdir: None,
                    },
                };
                let approval_req = self
                    .ctx
                    .approvals
                    .create_request(
                        &invoke_ctx,
                        CapabilityId::new(CAP_SESSION_STREAM_OPEN).expect("valid static id"),
                        &record.name,
                        equiv_cmd.clone(),
                        params_hash,
                        assessment.clone(),
                    )
                    .with_preview(preview);
                match self.ctx.approvals.request_approval(approval_req).await? {
                    ApprovalOutcome::Approved(receipt) => {
                        let live = self.ctx.resolve_connection(conn).await?;
                        let live_hash =
                            compute_connection_target_hash(Some(&live), live.environment);
                        if live_hash != approved_target_hash {
                            let reason =
                                "批准后目标连接元数据或环境发生变化，拒绝打开日志流".to_owned();
                            let mut ev = AuditEvent::from_ctx(
                                &invoke_ctx,
                                CapabilityId::new(CAP_SESSION_STREAM_OPEN)
                                    .expect("valid static id"),
                                format_redacted_audit_payload(&self.ctx.redactor, &req_payload),
                                params_hash,
                                assessment.level(),
                                AuditDecision::Denied,
                            );
                            ev.error = Some(reason.clone());
                            self.ctx
                                .append_main_audit("stream_target_mismatch", &ev)
                                .await?;
                            return Err(DispatchError::ApprovalVerificationFailed { reason });
                        }
                        // 契约 §12 / §17 #9：审批等待期间 MCP 授权可能已被撤销或过期，执行前强制 TOCTOU 复核！
                        if let Principal::McpClient { client, grant } = principal
                            && let Err(denial) = self.ctx.mcp_grants.verify_invocation_effective(
                                client,
                                *grant,
                                &mcp_check_spec,
                                Some(conn),
                                assessment.level() >= RiskLevel::L2,
                            )
                        {
                            let reason = denial.reason();
                            let mut ev = AuditEvent::from_ctx(
                                &invoke_ctx,
                                CapabilityId::new(CAP_SESSION_STREAM_OPEN)
                                    .expect("valid static id"),
                                format_redacted_audit_payload(&self.ctx.redactor, &req_payload),
                                params_hash,
                                assessment.level(),
                                AuditDecision::Denied,
                            );
                            ev.approver = Some(receipt.approver().to_owned());
                            ev.risk_reasons = assessment.reasons().to_vec();
                            ev.duration_ms = Some(elapsed_ms(started));
                            ev.error = Some(reason.clone());
                            self.ctx
                                .append_main_audit("stream_post_approval_mcp_denied", &ev)
                                .await?;
                            return Err(DispatchError::McpUnauthorized {
                                client: client.clone(),
                                grant_id: *grant,
                                capability: CAP_SESSION_STREAM_OPEN.into(),
                                reason,
                            });
                        }
                        let verified = receipt
                            .verify_and_consume(&params_hash, &live.name)
                            .map_err(|e| DispatchError::ApprovalVerificationFailed {
                                reason: self.ctx.redactor.redact_payload(&e.to_string()),
                            })?;
                        (AuditDecision::Approved, Some(verified.approver))
                    }
                    ApprovalOutcome::Denied { approver, reason } => {
                        let redacted = reason
                            .as_deref()
                            .map(|r| self.ctx.redactor.redact_payload(r));
                        let mut ev = AuditEvent::from_ctx(
                            &invoke_ctx,
                            CapabilityId::new(CAP_SESSION_STREAM_OPEN).expect("valid static id"),
                            format_redacted_audit_payload(&self.ctx.redactor, &req_payload),
                            params_hash,
                            assessment.level(),
                            AuditDecision::Denied,
                        );
                        ev.approver = Some(approver.clone());
                        ev.error = Some(redacted.clone().unwrap_or_else(|| "审批被拒绝".into()));
                        self.ctx
                            .append_main_audit("stream_approval_denied", &ev)
                            .await?;
                        return Err(DispatchError::ApprovalDenied {
                            approver,
                            reason: redacted,
                        });
                    }
                    ApprovalOutcome::Expired => {
                        let mut ev = AuditEvent::from_ctx(
                            &invoke_ctx,
                            CapabilityId::new(CAP_SESSION_STREAM_OPEN).expect("valid static id"),
                            format_redacted_audit_payload(&self.ctx.redactor, &req_payload),
                            params_hash,
                            assessment.level(),
                            AuditDecision::Expired,
                        );
                        ev.error = Some("日志流审批超时过期".into());
                        self.ctx
                            .append_main_audit("stream_approval_expired", &ev)
                            .await?;
                        return Err(DispatchError::ApprovalExpired {
                            invocation_id: invoke_ctx.invocation_id(),
                        });
                    }
                    ApprovalOutcome::DesktopOffline => {
                        let mut ev = AuditEvent::from_ctx(
                            &invoke_ctx,
                            CapabilityId::new(CAP_SESSION_STREAM_OPEN).expect("valid static id"),
                            format_redacted_audit_payload(&self.ctx.redactor, &req_payload),
                            params_hash,
                            assessment.level(),
                            AuditDecision::Denied,
                        );
                        ev.error = Some(DESKTOP_OFFLINE_REASON.into());
                        self.ctx
                            .append_main_audit("stream_desktop_offline", &ev)
                            .await?;
                        return Err(DispatchError::DesktopOffline {
                            reason: DESKTOP_OFFLINE_REASON.into(),
                        });
                    }
                }
            }
        };

        // 4. 先追加 session_started 审计（审计不可用则直接拒建连）
        let session_id = Uuid::now_v7();
        let started_ev = SessionStartedEvent::new(
            session_id,
            SessionType::Stream,
            principal,
            Some(conn.id),
            record.environment,
        );
        self.ctx.record_session_started(&started_ev).await?;

        // 5. 追加主审计事件
        let mut main_ev = AuditEvent::from_ctx(
            &invoke_ctx,
            CapabilityId::new(CAP_SESSION_STREAM_OPEN).expect("valid static id"),
            format_redacted_audit_payload(&self.ctx.redactor, &req_payload),
            params_hash,
            assessment.level(),
            audit_decision,
        );
        main_ev.session_id = Some(session_id);
        main_ev.approver = approver;
        main_ev.risk_reasons = assessment.reasons().to_vec();
        main_ev.outcome = Some(Outcome::Ok);
        main_ev.duration_ms = Some(elapsed_ms(started));
        if let Err(audit_err) = self.ctx.append_main_audit("stream_open_ok", &main_ev).await {
            let closed = SessionClosedEvent::new(
                session_id,
                SessionType::Stream,
                principal,
                Some(conn.id),
                record.environment,
                elapsed_ms(started),
                "main_audit_failed",
            );
            let _ = self.ctx.record_session_closed(&closed).await;
            return Err(audit_err);
        }

        // 6. 注册活跃流并启动后台受控拉取任务
        let info = StreamSessionInfo {
            session_id,
            connection_ref: conn,
            connection_name: record.name.clone(),
            environment: record.environment,
            path: trimmed_path.to_owned(),
            grep: options.grep.clone(),
            principal_kind: principal.kind().to_owned(),
            principal_label: principal.label(),
            bounded_automated: is_auto,
            max_duration_ms: max_duration.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
            max_lines,
            max_bytes,
            created_at: OffsetDateTime::now_utc(),
        };

        let (stop_tx, stop_rx) = watch::channel(false);
        let (event_tx, event_rx) = mpsc::channel(64);
        let closed_audited = Arc::new(AtomicBool::new(false));
        let active = Arc::new(ActiveStream {
            info: info.clone(),
            principal: principal.clone(),
            started_at: Instant::now(),
            stop_tx,
            closed_audited: Arc::clone(&closed_audited),
            task: Mutex::new(None),
        });
        self.streams
            .lock()
            .await
            .insert(session_id, Arc::clone(&active));

        let connect_opts = options
            .connect_options
            .unwrap_or_else(|| ssh_mgr.default_connect_options());
        let effective_non_read = assessment.level() >= RiskLevel::L2;
        let mcp_rev_rx = if matches!(principal, Principal::McpClient { .. }) {
            Some(self.ctx.mcp_grants.subscribe_revocations())
        } else {
            None
        };

        let pump = StreamPumpConfig {
            ctx: Arc::clone(&self.ctx),
            streams: Arc::clone(&self.streams),
            ssh_mgr: Arc::clone(ssh_mgr),
            session_id,
            principal: principal.clone(),
            conn,
            environment: record.environment,
            path: trimmed_path.to_owned(),
            grep: options.grep,
            initial_lines,
            poll_interval,
            max_duration,
            max_lines,
            max_bytes,
            is_auto,
            effective_non_read,
            connect_opts,
            stop_rx,
            mcp_rev_rx,
            event_tx,
            closed_audited,
            started_at: active.started_at,
        };
        let handle = tokio::spawn(run_stream_pump(pump));
        *active.task.lock().await = Some(handle);

        Ok(StreamSessionOpenResult {
            info,
            events: event_rx,
        })
    }

    pub(crate) async fn list_streams(
        &self,
        principal: &Principal,
    ) -> Result<Vec<StreamSessionInfo>, DispatchError> {
        let guard = self.streams.lock().await;
        let mut list: Vec<StreamSessionInfo> = guard
            .values()
            .filter(|s| !principal.is_automated() || s.principal == *principal)
            .map(|s| s.info.clone())
            .collect();
        list.sort_by_key(|s| (s.created_at, s.session_id));
        Ok(list)
    }

    pub(crate) async fn close_stream(
        &self,
        principal: &Principal,
        session_id: Uuid,
    ) -> Result<(), DispatchError> {
        let existing = self.streams.lock().await.get(&session_id).cloned();
        let Some(stream) = existing else {
            return Err(DispatchError::SessionNotFound { session_id });
        };

        // 自动主体仅允许关闭自己发起的流；人工可关闭任意流
        if principal.is_automated() && stream.principal != *principal {
            let reason = "自动主体只能关闭自己发起的日志流会话".to_owned();
            let payload = json!({
                "session_id": session_id,
                "connection_id": stream.info.connection_ref.id,
                "action": "close_stream",
            });
            let invoke_ctx = InvokeCtx::from_request(
                InvokeRequest {
                    principal: principal.clone(),
                    target: Some(stream.info.connection_ref),
                    parent: Some(session_id),
                    timeout: Duration::from_secs(5),
                },
                stream.info.environment,
            );
            let mut ev = AuditEvent::from_ctx(
                &invoke_ctx,
                CapabilityId::new(CAP_SESSION_STREAM_CLOSE).expect("valid static id"),
                format_redacted_audit_payload(&self.ctx.redactor, &payload),
                canonical_params_hash(&payload),
                RiskLevel::L2,
                AuditDecision::Denied,
            );
            ev.session_id = Some(session_id);
            ev.error = Some(reason.clone());
            self.ctx
                .append_main_audit("stream_close_unauthorized_denied", &ev)
                .await?;
            return Err(DispatchError::Denied { reason });
        }

        self.streams.lock().await.remove(&session_id);
        self.stop_stream_entry(stream, "user_closed").await
    }

    pub(crate) async fn close_for_connection(&self, conn: ConnectionRef, reason: &str) {
        let matched: Vec<Arc<ActiveStream>> = {
            let mut guard = self.streams.lock().await;
            let ids: Vec<Uuid> = guard
                .iter()
                .filter(|(_, s)| s.info.connection_ref == conn)
                .map(|(id, _)| *id)
                .collect();
            ids.into_iter().filter_map(|id| guard.remove(&id)).collect()
        };
        for stream in matched {
            let _ = self.stop_stream_entry(stream, reason).await;
        }
    }

    pub(crate) async fn shutdown(&self) {
        let drained: Vec<Arc<ActiveStream>> = {
            let mut guard = self.streams.lock().await;
            guard.drain().map(|(_, v)| v).collect()
        };
        for stream in drained {
            let _ = self.stop_stream_entry(stream, "shutdown").await;
        }
    }

    async fn stop_stream_entry(
        &self,
        stream: Arc<ActiveStream>,
        reason: &str,
    ) -> Result<(), DispatchError> {
        let _ = stream.stop_tx.send(true);
        let task = stream.task.lock().await.take();
        if let Some(handle) = task {
            let abort_h = handle.abort_handle();
            if tokio::time::timeout(Duration::from_secs(2), handle)
                .await
                .is_err()
            {
                abort_h.abort();
            }
        }
        finalize_stream_audit_inner(StreamCloseAudit {
            ctx: &self.ctx,
            closed_audited: &stream.closed_audited,
            session_id: stream.info.session_id,
            principal: &stream.principal,
            conn: stream.info.connection_ref,
            environment: stream.info.environment,
            duration_ms: elapsed_ms(stream.started_at),
            reason,
        })
        .await
    }
}

struct StreamPumpConfig {
    ctx: Arc<SessionContext>,
    streams: Arc<Mutex<HashMap<Uuid, Arc<ActiveStream>>>>,
    ssh_mgr: Arc<SshConnectionManager>,
    session_id: Uuid,
    principal: Principal,
    conn: ConnectionRef,
    environment: Environment,
    path: String,
    grep: Option<String>,
    initial_lines: usize,
    poll_interval: Duration,
    max_duration: Option<Duration>,
    max_lines: Option<usize>,
    max_bytes: Option<usize>,
    is_auto: bool,
    effective_non_read: bool,
    connect_opts: SshConnectOptions,
    stop_rx: watch::Receiver<bool>,
    mcp_rev_rx: Option<watch::Receiver<u64>>,
    event_tx: mpsc::Sender<StreamEvent>,
    closed_audited: Arc<AtomicBool>,
    started_at: Instant,
}

fn is_stream_mcp_grant_valid(
    ctx: &SessionContext,
    principal: &Principal,
    conn: ConnectionRef,
    effective_non_read: bool,
) -> bool {
    if let Principal::McpClient { client, grant } = principal {
        let spec = stream_policy_spec(CAP_SSH_TAIL_LOG);
        ctx.mcp_grants
            .verify_invocation_effective(client, *grant, &spec, Some(conn), effective_non_read)
            .is_ok()
    } else {
        true
    }
}

async fn wait_mcp_revocation_signal(rx: &mut Option<watch::Receiver<u64>>) {
    match rx {
        Some(r) => {
            let _ = r.changed().await;
        }
        None => std::future::pending::<()>().await,
    }
}

async fn run_stream_pump(mut cfg: StreamPumpConfig) {
    let deadline = cfg.max_duration.map(|d| Instant::now() + d);
    let mut prev_snapshot: Vec<String> = Vec::new();
    let mut first_poll = true;
    let mut total_lines: usize = 0;
    let mut total_bytes: usize = 0;
    let mut truncated = false;
    let mut pem_redactor = StreamPemRedactor::default();
    let close_reason: String;

    loop {
        if *cfg.stop_rx.borrow() || cfg.event_tx.is_closed() {
            close_reason = if *cfg.stop_rx.borrow() {
                "stopped".into()
            } else {
                "receiver_closed".into()
            };
            break;
        }
        // 运行中每轮拉取前强制复核 MCP 授权有效性（撤销零延迟生效，契约 §12 / §17 #9）
        if !is_stream_mcp_grant_valid(&cfg.ctx, &cfg.principal, cfg.conn, cfg.effective_non_read) {
            close_reason = "mcp_grant_revoked".into();
            break;
        }
        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            truncated = true;
            close_reason = "timeout".into();
            break;
        }

        let per_call_timeout = deadline
            .map(|dl| dl.saturating_duration_since(Instant::now()))
            .filter(|d| !d.is_zero())
            .map(|d| d.min(Duration::from_secs(5)))
            .or(Some(Duration::from_secs(5)));

        let fetch_lines = cfg.max_lines.map_or(cfg.initial_lines, |lim| {
            cfg.initial_lines.max(lim).min(HARD_MAX_TAIL_LOG_LINES)
        });
        let req = SshTailLogRequest {
            path: cfg.path.clone(),
            lines: Some(fetch_lines),
            grep: cfg.grep.clone(),
            timeout: per_call_timeout,
            max_bytes: cfg.max_bytes.map(|b| b.saturating_mul(2).max(4096)),
        };

        let fetch_res = tokio::select! {
            biased;
            changed = cfg.stop_rx.changed() => {
                if changed.is_err() || *cfg.stop_rx.borrow() {
                    close_reason = "stopped".into();
                    break;
                }
                continue;
            }
            () = wait_mcp_revocation_signal(&mut cfg.mcp_rev_rx) => {
                if !is_stream_mcp_grant_valid(&cfg.ctx, &cfg.principal, cfg.conn, cfg.effective_non_read) {
                    close_reason = "mcp_grant_revoked".into();
                    break;
                }
                continue;
            }
            () = async {
                match deadline {
                    Some(dl) => tokio::time::sleep_until(tokio::time::Instant::from_std(dl)).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                truncated = true;
                close_reason = "timeout".into();
                break;
            }
            res = cfg.ssh_mgr.ssh_tail_log_with_options(cfg.conn, &req, &cfg.connect_opts) => res,
        };

        // 推送任何刚拉取到的日志前再次核验 MCP 授权，杜绝拉取期间撤销仍漏推一批日志
        if !is_stream_mcp_grant_valid(&cfg.ctx, &cfg.principal, cfg.conn, cfg.effective_non_read) {
            close_reason = "mcp_grant_revoked".into();
            break;
        }

        match fetch_res {
            Ok(tail) => {
                let delta = if first_poll {
                    first_poll = false;
                    tail.lines.clone()
                } else {
                    compute_incremental_lines(&prev_snapshot, &tail.lines)
                };
                prev_snapshot = tail.lines;

                if !delta.is_empty() {
                    let mut batch_lines = Vec::new();
                    let mut batch_stats = RedactionStats::default();
                    let mut hit_limit_reason: Option<&'static str> = None;

                    let processed_lines: Vec<(String, usize)> = if cfg.is_auto {
                        redact_automated_stream_batch(
                            &cfg.ctx,
                            cfg.conn,
                            &delta,
                            &mut pem_redactor,
                            cfg.max_bytes.unwrap_or(HARD_AUTO_STREAM_MAX_BYTES),
                        )
                    } else {
                        delta.into_iter().map(|l| (l, 0usize)).collect()
                    };

                    for (line_text, line_redactions) in processed_lines {
                        if let Some(lim) = cfg.max_lines
                            && total_lines >= lim
                        {
                            truncated = true;
                            hit_limit_reason = Some("line_limit_reached");
                            break;
                        }

                        let line_bytes = line_text.len() + 1;
                        if let Some(byte_lim) = cfg.max_bytes
                            && total_bytes.saturating_add(line_bytes) > byte_lim
                        {
                            if total_bytes < byte_lim && batch_lines.is_empty() && total_lines == 0
                            {
                                let remain = byte_lim.saturating_sub(total_bytes);
                                let cut = opskeel_redact::floor_char_boundary(&line_text, remain);
                                if cut > 0 {
                                    batch_lines.push(line_text[..cut].to_owned());
                                    total_lines += 1;
                                    total_bytes += cut;
                                    batch_stats.value_redactions += line_redactions;
                                }
                            }
                            truncated = true;
                            hit_limit_reason = Some("byte_limit_reached");
                            break;
                        }

                        total_lines += 1;
                        total_bytes += line_bytes;
                        batch_stats.value_redactions += line_redactions;
                        batch_lines.push(line_text);
                    }

                    if !batch_lines.is_empty()
                        && cfg
                            .event_tx
                            .send(StreamEvent::Lines {
                                lines: batch_lines,
                                truncated: hit_limit_reason.is_some() || tail.truncated,
                                redaction_stats: batch_stats,
                            })
                            .await
                            .is_err()
                    {
                        close_reason = "receiver_closed".into();
                        break;
                    }

                    if let Some(limit_reason) = hit_limit_reason {
                        close_reason = limit_reason.into();
                        break;
                    }
                    if let Some(lim) = cfg.max_lines
                        && total_lines >= lim
                    {
                        truncated = true;
                        close_reason = "line_limit_reached".into();
                        break;
                    }
                }
            }
            Err(err) => {
                let detail = cfg.ctx.redactor.redact_payload(&err.to_string());
                let _ = cfg.event_tx.send(StreamEvent::Error { detail }).await;
                close_reason = "stream_error".into();
                break;
            }
        }

        // 等待下一轮轮询、取消、MCP 授权撤销或总超时
        tokio::select! {
            biased;
            changed = cfg.stop_rx.changed() => {
                if changed.is_err() || *cfg.stop_rx.borrow() {
                    close_reason = "stopped".into();
                    break;
                }
            }
            () = wait_mcp_revocation_signal(&mut cfg.mcp_rev_rx) => {
                if !is_stream_mcp_grant_valid(&cfg.ctx, &cfg.principal, cfg.conn, cfg.effective_non_read) {
                    close_reason = "mcp_grant_revoked".into();
                    break;
                }
            }
            () = async {
                match deadline {
                    Some(dl) => tokio::time::sleep_until(tokio::time::Instant::from_std(dl)).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                truncated = true;
                close_reason = "timeout".into();
                break;
            }
            () = tokio::time::sleep(cfg.poll_interval) => {}
        }
    }

    cfg.streams.lock().await.remove(&cfg.session_id);
    let _ = finalize_stream_audit_inner(StreamCloseAudit {
        ctx: &cfg.ctx,
        closed_audited: &cfg.closed_audited,
        session_id: cfg.session_id,
        principal: &cfg.principal,
        conn: cfg.conn,
        environment: cfg.environment,
        duration_ms: elapsed_ms(cfg.started_at),
        reason: &close_reason,
    })
    .await;

    let _ = cfg
        .event_tx
        .send(StreamEvent::Closed {
            reason: close_reason,
            total_lines,
            total_bytes,
            truncated,
        })
        .await;
}

/// 幂等追加流会话关闭的 `session_closed` 审计与主审计。
struct StreamCloseAudit<'a> {
    ctx: &'a SessionContext,
    closed_audited: &'a AtomicBool,
    session_id: Uuid,
    principal: &'a Principal,
    conn: ConnectionRef,
    environment: Environment,
    duration_ms: u64,
    reason: &'a str,
}

async fn finalize_stream_audit_inner(args: StreamCloseAudit<'_>) -> Result<(), DispatchError> {
    if args.closed_audited.swap(true, Ordering::SeqCst) {
        return Ok(());
    }
    let closed_ev = SessionClosedEvent::new(
        args.session_id,
        SessionType::Stream,
        args.principal,
        Some(args.conn.id),
        args.environment,
        args.duration_ms,
        args.reason,
    );
    if let Err(err) = args.ctx.record_session_closed(&closed_ev).await {
        args.ctx.emit_alert(SessionAlert::SessionAuditWriteFailed {
            session_id: args.session_id,
            session_type: SessionType::Stream,
            detail: err.to_string(),
        });
        return Err(err);
    }

    let close_payload = json!({
        "session_id": args.session_id,
        "connection_id": args.conn.id,
        "reason": args.reason,
    });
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
        CapabilityId::new(CAP_SESSION_STREAM_CLOSE).expect("valid static id"),
        format_redacted_audit_payload(&args.ctx.redactor, &close_payload),
        canonical_params_hash(&close_payload),
        RiskLevel::L0,
        AuditDecision::Allow,
    );
    ev.session_id = Some(args.session_id);
    ev.outcome = Some(Outcome::Ok);
    ev.duration_ms = Some(args.duration_ms);
    args.ctx.append_main_audit("stream_close_ok", &ev).await?;
    Ok(())
}

fn stream_policy_spec(id: &str) -> CapabilitySpec {
    CapabilitySpec {
        id: CapabilityId::new(id).expect("valid static stream capability id"),
        title: "受控单机日志流".into(),
        description: "只读流式跟踪远端单机日志；自动主体强制有界并脱敏。".into(),
        domain: Domain::Ssh,
        effect: Effect::Read,
        params_schema: CapabilitySpec::schema_of::<serde_json::Value>(),
        result_kind: ResultKind::Stream,
        default_timeout: DEFAULT_AUTO_STREAM_MAX_DURATION,
        supports_preview: true,
    }
}

/// 对明显属于凭据/系统敏感目录的日志路径执行风险保底升档（对齐 `opskeel-risk/src/paths.rs`，含相对路径）。
fn elevate_sensitive_log_path(assessment: &mut RiskAssessment, path: &str) {
    const SENSITIVE_DIRS: &[&str] = &[".ssh", ".aws", ".kube", ".gnupg", ".docker", ".azure"];
    const SENSITIVE_HISTORY_FILES: &[&str] = &[
        ".bash_history",
        ".zsh_history",
        ".mysql_history",
        ".psql_history",
    ];
    const CREDENTIAL_FILES: &[&str] = &[
        ".env",
        ".pgpass",
        ".my.cnf",
        ".netrc",
        ".git-credentials",
        ".npmrc",
        ".pypirc",
        ".htpasswd",
        "shadow",
        "shadow-",
        "gshadow",
        "gshadow-",
        "master.passwd",
        "opasswd",
        "credentials",
        "credentials.json",
        "master.key",
        "vault.key",
    ];
    const CREDENTIAL_EXTS: &[&str] = &[
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".kdbx",
        ".keystore",
        ".jks",
        ".keytab",
        ".ppk",
        ".pkcs12",
    ];

    let normalized = path.trim().replace('\\', "/");
    if normalized.is_empty() {
        return;
    }
    let raw_segs: Vec<String> = normalized
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(str::to_ascii_lowercase)
        .collect();
    let raw_last = raw_segs.last().map(String::as_str).unwrap_or("");
    let mut comps: Vec<String> = Vec::new();
    for seg in &raw_segs {
        if seg == ".." {
            comps.pop();
        } else {
            comps.push(seg.clone());
        }
    }
    let norm_last = comps.last().map(String::as_str).unwrap_or("");
    let last_candidates = [raw_last, norm_last];

    let is_shadow = last_candidates.iter().any(|last| {
        matches!(
            *last,
            "shadow" | "shadow-" | "gshadow" | "gshadow-" | "master.passwd" | "opasswd"
        ) || last.starts_with("shadow*")
            || last.starts_with("gshadow*")
    });
    let in_ssh_dir = raw_segs.iter().any(|c| c == ".ssh") || comps.iter().any(|c| c == ".ssh");
    let is_ssh_private_key = last_candidates.iter().any(|last| {
        !last.is_empty()
            && !last.ends_with(".pub")
            && (["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "id_xmss"]
                .iter()
                .any(|k| last.starts_with(k))
                || (in_ssh_dir
                    && (last.starts_with("id_")
                        || *last == "*"
                        || (last.contains("key")
                            && *last != "authorized_keys"
                            && *last != "known_hosts")))
                || (last.starts_with("ssh_host_")
                    && (last.ends_with("_key") || last.contains("_key*"))))
    });
    let is_key_ext = last_candidates
        .iter()
        .any(|last| CREDENTIAL_EXTS.iter().any(|e| last.ends_with(e)));
    let is_cred_file = last_candidates.iter().any(|last| {
        CREDENTIAL_FILES.contains(last) || last.starts_with(".env.") || last.starts_with(".env*")
    });
    let is_cred_dir_entry = (raw_segs.iter().any(|c| c == ".kube")
        && last_candidates.contains(&"config"))
        || (raw_segs.iter().any(|c| c == ".docker") && last_candidates.contains(&"config.json"))
        || (raw_segs.iter().any(|c| c == ".gnupg")
            && (raw_segs.iter().any(|c| c.starts_with("private-keys"))
                || last_candidates.contains(&"secring.gpg")))
        || (comps.len() >= 3 && comps[0] == "etc" && comps[1] == "ssl" && comps[2] == "private")
        || (comps.len() >= 3
            && comps[0] == "etc"
            && comps[1] == "letsencrypt"
            && matches!(comps[2].as_str(), "live" | "archive"));
    let is_proc_secret = normalized.starts_with('/')
        && comps.first().map(String::as_str) == Some("proc")
        && (raw_segs.iter().any(|c| c == "environ" || c == "mem")
            || comps.iter().any(|c| c == "environ" || c == "mem")
            || comps.get(1).map(String::as_str) == Some("kcore"));

    if is_shadow
        || is_ssh_private_key
        || is_key_ext
        || is_cred_file
        || is_cred_dir_entry
        || is_proc_secret
    {
        assessment.raise_to(
            RiskLevel::L2,
            RiskReason::new(
                RiskCode::SensitiveRead,
                format!("日志流路径 `{path}` 命中高敏感凭据路径"),
            ),
        );
        return;
    }

    const HARMLESS_DEV: &[&str] = &[
        "null", "zero", "stdout", "stderr", "stdin", "tty", "random", "urandom", "fd",
    ];
    let is_sensitive_device = normalized.starts_with('/')
        && comps.first().map(String::as_str) == Some("dev")
        && match comps.get(1).map(String::as_str) {
            None => true,
            Some(second) => !HARMLESS_DEV.contains(&second),
        };
    let is_sensitive_abs = normalized.starts_with('/')
        && (matches!(
            comps.first().map(String::as_str),
            None | Some("etc") | Some("root")
        ) || (comps.first().map(String::as_str) == Some("var")
            && comps.get(1).map(String::as_str) == Some("lib")
            && matches!(
                comps.get(2).map(String::as_str),
                Some("mysql" | "postgresql" | "pgsql" | "redis")
            )));
    let is_sensitive_dir_or_hist = raw_segs
        .iter()
        .any(|c| SENSITIVE_DIRS.contains(&c.as_str()))
        || comps.iter().any(|c| SENSITIVE_DIRS.contains(&c.as_str()))
        || last_candidates
            .iter()
            .any(|last| SENSITIVE_HISTORY_FILES.contains(last));

    if is_sensitive_device || is_sensitive_abs || is_sensitive_dir_or_hist {
        assessment.raise_to(
            RiskLevel::L1,
            RiskReason::new(
                RiskCode::SensitiveRead,
                format!("日志流路径 `{path}` 位于敏感系统、设备或凭据目录"),
            ),
        );
    }
}

const PEM_REDACTED_TAG: &str = "[已脱敏:private_key]";

/// 跨批次/跨行 PEM 私钥块状态机：防止多行 PEM（含 `Proc-Type`/`DEK-Info`、空行、短尾行或跨轮询切分）
/// 因逐行脱敏而泄露私钥正文给自动主体。
#[derive(Debug, Default)]
struct StreamPemRedactor {
    in_pem_block: bool,
}

impl StreamPemRedactor {
    /// 处理单行原始日志：
    /// - 返回 `None` 表示该行位于 PEM 私钥块内部（或纯 `-----END ... PRIVATE KEY-----` 结束行），直接折叠抑制；
    /// - 返回 `Some((text, pem_hits))` 表示应继续进入通用脱敏并输出的非密钥正文或折叠后的 `[已脱敏:private_key]` 行。
    fn process_line(&mut self, line: &str) -> Option<(String, usize)> {
        let started_in_pem = self.in_pem_block;
        let mut rest = line;
        let mut out = String::new();
        let mut pem_hits = 0usize;

        loop {
            if self.in_pem_block {
                if let Some((_, end_pos)) = find_pem_private_key_end(rest) {
                    self.in_pem_block = false;
                    rest = &rest[end_pos..];
                    continue;
                }
                // 整行剩余内容均处于 PEM 私钥正文内，严格抑制不透传任何字节
                break;
            }
            if let Some((begin_start, begin_end)) = find_pem_private_key_begin(rest) {
                out.push_str(&rest[..begin_start]);
                out.push_str(PEM_REDACTED_TAG);
                pem_hits += 1;
                self.in_pem_block = true;
                rest = &rest[begin_end..];
                continue;
            }
            out.push_str(rest);
            break;
        }

        if started_in_pem && pem_hits == 0 && out.trim().is_empty() {
            None
        } else {
            Some((out, pem_hits))
        }
    }
}

/// 对自动主体的一批增量日志行先执行跨行/跨批 PEM 块折叠脱敏，再整批应用 `opskeel-redact` 通用脱敏。
fn redact_automated_stream_batch(
    ctx: &SessionContext,
    conn: ConnectionRef,
    delta: &[String],
    pem_redactor: &mut StreamPemRedactor,
    byte_cap: usize,
) -> Vec<(String, usize)> {
    let mut staged: Vec<(String, usize)> = Vec::with_capacity(delta.len());
    for raw_line in delta {
        if let Some(processed) = pem_redactor.process_line(raw_line) {
            staged.push(processed);
        }
    }
    if staged.is_empty() {
        return Vec::new();
    }

    // 整批脱敏（保留按行映射，同时允许 `opskeel-redact` 在批次内识别跨行片段与各类内联凭据）
    let joined = staged
        .iter()
        .map(|(line, _)| line.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let max_batch_bytes = joined
        .len()
        .saturating_add(4096)
        .max(byte_cap)
        .min(opskeel_redact::HARD_MAX_BYTES);
    let max_batch_rows = staged.len().clamp(1, opskeel_redact::HARD_MAX_ROWS);
    let (batch_redacted, _, _, batch_stats) =
        ctx.redact_text_for_ai(&joined, Some(conn), max_batch_rows, max_batch_bytes);

    let redacted_lines: Vec<String> = batch_redacted.split('\n').map(str::to_owned).collect();
    let pem_total: usize = staged.iter().map(|(_, hits)| *hits).sum();
    let extra_redactions = batch_stats.value_redactions.saturating_sub(pem_total);

    let mut out = Vec::with_capacity(redacted_lines.len());
    for (idx, line) in redacted_lines.into_iter().enumerate() {
        let mut hits = staged.get(idx).map_or(0, |(_, h)| *h);
        if idx == 0 {
            hits = hits.saturating_add(extra_redactions);
        }
        out.push((line, hits));
    }
    out
}

fn find_ascii_ci(haystack: &[u8], needle_lower: &[u8], from: usize) -> Option<usize> {
    if needle_lower.is_empty() || from + needle_lower.len() > haystack.len() {
        return None;
    }
    for i in from..=(haystack.len() - needle_lower.len()) {
        if haystack[i..i + needle_lower.len()]
            .iter()
            .zip(needle_lower.iter())
            .all(|(h, n)| h.to_ascii_lowercase() == *n)
        {
            return Some(i);
        }
    }
    None
}

fn is_pem_label_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b' ' | b'_' | b'-')
}

fn find_pem_private_key_begin(s: &str) -> Option<(usize, usize)> {
    const PREFIX: &[u8] = b"-----begin ";
    const DASHES: &[u8] = b"-----";
    let bytes = s.as_bytes();
    let mut cursor = 0;
    while let Some(start) = find_ascii_ci(bytes, PREFIX, cursor) {
        let label_start = start + PREFIX.len();
        let search_limit = (label_start + 72).min(bytes.len());
        if let Some(close_pos) = find_ascii_ci(&bytes[..search_limit], DASHES, label_start) {
            let label = &bytes[label_start..close_pos];
            if label.iter().all(|b| is_pem_label_byte(*b))
                && find_ascii_ci(label, b"private key", 0).is_some()
            {
                return Some((start, close_pos + DASHES.len()));
            }
        } else {
            // 兼容日志行在 BEGIN 头部未闭合 `-----` 就被截断的情形
            let tail = &bytes[label_start..search_limit];
            if find_ascii_ci(tail, b"private key", 0).is_some() {
                return Some((start, bytes.len()));
            }
        }
        cursor = label_start;
    }
    None
}

fn find_pem_private_key_end(s: &str) -> Option<(usize, usize)> {
    const PREFIX: &[u8] = b"-----end ";
    const DASHES: &[u8] = b"-----";
    let bytes = s.as_bytes();
    let mut cursor = 0;
    while let Some(start) = find_ascii_ci(bytes, PREFIX, cursor) {
        let label_start = start + PREFIX.len();
        let search_limit = (label_start + 72).min(bytes.len());
        if let Some(close_pos) = find_ascii_ci(&bytes[..search_limit], DASHES, label_start) {
            let label = &bytes[label_start..close_pos];
            if label.iter().all(|b| is_pem_label_byte(*b))
                && find_ascii_ci(label, b"private key", 0).is_some()
            {
                return Some((start, close_pos + DASHES.len()));
            }
        }
        cursor = label_start;
    }
    None
}

/// 通过寻找旧快照后缀与新快照前缀的最大重叠，提取本轮新追加的增量日志行。
fn compute_incremental_lines(prev: &[String], next: &[String]) -> Vec<String> {
    if next.is_empty() {
        return Vec::new();
    }
    if prev.is_empty() {
        return next.to_vec();
    }
    if prev == next {
        return Vec::new();
    }
    let max_overlap = prev.len().min(next.len());
    for overlap in (1..=max_overlap).rev() {
        if prev[prev.len() - overlap..] == next[..overlap] {
            return next[overlap..].to_vec();
        }
    }
    next.to_vec()
}
