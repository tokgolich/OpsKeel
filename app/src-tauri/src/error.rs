//! 桌面端统一安全错误结构（绝不向 WebView 泄露明文凭据或未脱敏敏感载荷）。

use std::fmt;

use opskeel_agent::AgentError;
use opskeel_core::CapError;
use opskeel_dispatch::{ApprovalError, DispatchError};
use serde::{Deserialize, Serialize};

/// 审计写入失败时面向前端的固定全局阻断文案（docs/frontend-shell.md §5）。
pub const AUDIT_WRITE_FAILED_MESSAGE: &str = "审计写入失败，无法确认最终状态。请核对后再操作。";

/// 返回给前端 WebView 的结构化安全错误。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppError {
    /// 稳定机器可读错误码。
    pub code: String,
    /// 面向用户的安全中文提示（绝不含凭据）。
    pub message: String,
    /// 是否为审计写入失败触发的全局阻断态（前端必须隐藏结果并展示固定全局阻断横幅）。
    pub audit_blocked: bool,
    /// 是否允许用户手动重试（超时尚不明确是否执行或审计失败时一律为 `false`）。
    pub retryable: bool,
    /// 关联的调用编号（如审批过期等场景可直达审计）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invocation_id: Option<String>,
}

impl AppError {
    /// 构造一般输入校验错误。
    pub fn invalid_input(message: impl Into<String>) -> Self {
        Self {
            code: "INVALID_INPUT".to_owned(),
            message: message.into(),
            audit_blocked: false,
            retryable: false,
            invocation_id: None,
        }
    }

    /// 构造带自定义错误码的非阻断错误。
    pub fn new(code: impl Into<String>, message: impl Into<String>, retryable: bool) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            audit_blocked: false,
            retryable,
            invocation_id: None,
        }
    }

    /// 构造审计写入失败阻断错误。
    pub fn audit_blocked() -> Self {
        Self {
            code: "AUDIT_WRITE_FAILED".to_owned(),
            message: AUDIT_WRITE_FAILED_MESSAGE.to_owned(),
            audit_blocked: true,
            retryable: false,
            invocation_id: None,
        }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

impl std::error::Error for AppError {}

impl From<DispatchError> for AppError {
    fn from(err: DispatchError) -> Self {
        match err {
            DispatchError::AuditFailure { .. } => Self::audit_blocked(),
            DispatchError::UnknownCapability { capability } => Self::new(
                "UNKNOWN_CAPABILITY",
                format!("能力 `{capability}` 未注册，拒绝调用"),
                false,
            ),
            DispatchError::InvalidParams { capability, detail } => Self::new(
                "INVALID_PARAMS",
                format!("能力 `{capability}` 参数校验失败：{detail}"),
                false,
            ),
            DispatchError::TargetNotFound { connection_id } => Self::new(
                "TARGET_NOT_FOUND",
                format!("目标连接不存在：{connection_id}"),
                false,
            ),
            DispatchError::TargetResolutionFailed { detail } => Self::new(
                "TARGET_RESOLUTION_FAILED",
                format!("解析目标连接失败：{detail}"),
                true,
            ),
            DispatchError::McpUnauthorized { reason, .. } => {
                Self::new("MCP_UNAUTHORIZED", reason, false)
            }
            DispatchError::Denied { reason } => Self::new("POLICY_DENIED", reason, false),
            DispatchError::ApprovalDenied { approver, reason } => {
                let msg = match reason {
                    Some(r) => format!("操作已被 `{approver}` 拒绝：{r}"),
                    None => format!("操作已被 `{approver}` 拒绝"),
                };
                Self::new("APPROVAL_DENIED", msg, false)
            }
            DispatchError::ApprovalExpired { invocation_id } => Self {
                code: "APPROVAL_EXPIRED".to_owned(),
                message: "审批超时已过期，按拒绝处理。如需继续请重新发起操作。".to_owned(),
                audit_blocked: false,
                retryable: false,
                invocation_id: Some(invocation_id.to_string()),
            },
            DispatchError::DesktopOffline { reason } => Self::new("DESKTOP_OFFLINE", reason, false),
            DispatchError::ApprovalVerificationFailed { reason } => {
                Self::new("APPROVAL_VERIFICATION_FAILED", reason, false)
            }
            DispatchError::Execution(cap_err) => match cap_err {
                CapError::Timeout => Self::new(
                    "EXECUTION_TIMEOUT",
                    "请求已超时，无法确认后端是否已完成执行。请先前往审计日志核对，切勿盲目重试。",
                    false,
                ),
                CapError::Unsupported(msg) => Self::new("CAPABILITY_UNSUPPORTED", msg, false),
                CapError::InvalidParams(msg) => Self::new("INVALID_PARAMS", msg, false),
                CapError::Connection(msg) => Self::new("CONNECTION_FAILED", msg, true),
                CapError::Execution(msg) => Self::new("EXECUTION_FAILED", msg, false),
                CapError::Internal(msg) => Self::new("INTERNAL_ERROR", msg, false),
            },
            DispatchError::Approval(app_err) => match app_err {
                ApprovalError::ConnectionNameMismatch { expected, .. } => Self::new(
                    "CONNECTION_NAME_MISMATCH",
                    format!("手动输入的连接名与目标 `{expected}` 不一致，拒绝批准"),
                    false,
                ),
                ApprovalError::ParamsHashMismatch { invocation_id } => Self {
                    code: "PARAMS_HASH_MISMATCH".to_owned(),
                    message: "参数哈希不匹配，审批内容可能已变化，已阻止批准".to_owned(),
                    audit_blocked: false,
                    retryable: false,
                    invocation_id: Some(invocation_id.to_string()),
                },
                ApprovalError::Expired(invocation_id) => Self {
                    code: "APPROVAL_EXPIRED".to_owned(),
                    message: "该审批请求已超时过期，无法继续处理".to_owned(),
                    audit_blocked: false,
                    retryable: false,
                    invocation_id: Some(invocation_id.to_string()),
                },
                ApprovalError::AlreadyResolved(invocation_id) => Self {
                    code: "APPROVAL_ALREADY_RESOLVED".to_owned(),
                    message: "该审批请求已被处理，禁止重复审批".to_owned(),
                    audit_blocked: false,
                    retryable: false,
                    invocation_id: Some(invocation_id.to_string()),
                },
                ApprovalError::NotFound(invocation_id) => Self {
                    code: "APPROVAL_NOT_FOUND".to_owned(),
                    message: "未找到对应的待审批请求，可能已结束或过期".to_owned(),
                    audit_blocked: false,
                    retryable: false,
                    invocation_id: Some(invocation_id.to_string()),
                },
                other => Self::new("APPROVAL_ERROR", other.to_string(), false),
            },
            DispatchError::Vault(v_err) => Self::new("VAULT_ERROR", v_err.to_string(), false),
            DispatchError::Audit(a_err) => Self::new("AUDIT_UNAVAILABLE", a_err.to_string(), true),
            DispatchError::Anchor(a_err) => {
                Self::new("AUDIT_ANCHOR_ERROR", a_err.to_string(), false)
            }
            DispatchError::Grant(g_err) => Self::new("MCP_GRANT_ERROR", g_err.to_string(), false),
            DispatchError::Policy(p_err) => Self::new("POLICY_ERROR", p_err.to_string(), false),
            DispatchError::SessionPrincipalDenied { reason, .. } => {
                Self::new("SESSION_PRINCIPAL_DENIED", reason, false)
            }
            DispatchError::SessionNotFound { session_id } => Self::new(
                "SESSION_NOT_FOUND",
                format!("未找到对应的受控会话：{session_id}"),
                false,
            ),
            DispatchError::SessionClosed { reason, .. } => {
                Self::new("SESSION_CLOSED", format!("受控会话已关闭：{reason}"), false)
            }
            DispatchError::SessionState { detail } => {
                Self::new("SESSION_STATE_ERROR", detail, false)
            }
            DispatchError::PtyAdmissionRequired {
                connection_name,
                reason,
                ..
            } => Self::new(
                "PTY_ADMISSION_REQUIRED",
                format!("打开 `{connection_name}` 交互终端前须完成人工准入确认：{reason}"),
                false,
            ),
            DispatchError::PtyRecordingInitFailed { detail } => {
                Self::new("PTY_RECORDING_INIT_FAILED", detail, false)
            }
            DispatchError::PtyRecordingFrozen { reason, .. } => Self::new(
                "PTY_RECORDING_FROZEN",
                format!("终端录像写入故障，已冻结输入并终止会话：{reason}"),
                false,
            ),
            DispatchError::TunnelBindRejected { addr, reason } => Self::new(
                "TUNNEL_BIND_REJECTED",
                format!("端口转发本地绑定地址 `{addr}` 被拒绝：{reason}"),
                false,
            ),
            DispatchError::Connection(c_err) => {
                Self::new("CONNECTION_FAILED", c_err.to_string(), true)
            }
            other => Self::new("DISPATCH_ERROR", other.to_string(), false),
        }
    }
}

impl From<AgentError> for AppError {
    fn from(err: AgentError) -> Self {
        match err {
            AgentError::EmptyGoal => Self::invalid_input("Agent 任务目标不能为空"),
            AgentError::InvalidConfig(msg) => Self::invalid_input(msg),
            AgentError::InvalidTerminalSuggestion(msg) => Self::invalid_input(msg),
            AgentError::Provider(p_err) => {
                Self::new("AGENT_PROVIDER_ERROR", p_err.to_string(), true)
            }
            AgentError::Dispatch(d_err) => Self::from(d_err),
            other => Self::new("AGENT_ERROR", other.to_string(), false),
        }
    }
}
