//! CLI 错误类型、确定性退出码分类与结构化错误载荷。
//!
//! 退出码契约（任务卡 T030）：
//! - `0`：执行成功；
//! - `2`：参数错误、本地输入不合法或目标连接不存在；
//! - `3`：策略拒绝、无桌面审批在线拒绝、审批超时/被拒或策略越界阻断；
//! - `4`：能力执行失败、审计不可用/哈希链断裂或底层 I/O 故障。

use opskeel_core::Value;
use opskeel_dispatch::{AnchorError, BreakKind, ChainBreak, DispatchError, VaultError};
use serde::Serialize;
use thiserror::Error;

/// 成功退出码。
pub const EXIT_OK: u8 = 0;
/// 参数或连接错误退出码（与 `clap` 默认参数错误码一致）。
pub const EXIT_ARG_OR_CONN: u8 = 2;
/// 策略、审批或权限拒绝退出码。
pub const EXIT_POLICY_OR_APPROVAL: u8 = 3;
/// 执行、审计或运行故障退出码。
pub const EXIT_EXEC_OR_AUDIT: u8 = 4;

/// CLI 顶层错误。
#[derive(Debug, Error)]
pub enum CliError {
    /// 命令行参数语法或业务校验不合法。
    #[error("{0}")]
    InvalidArg(String),

    /// 按名称或 UUID 未找到目标连接。
    #[error(
        "未找到目标连接 `{selector}`（请先通过 `opskeel db list --include-non-db` 核对名称或连接 ID）"
    )]
    ConnectionNotFound {
        /// 用户输入的连接名或 UUID。
        selector: String,
    },

    /// 审计哈希链校验发现断裂。
    #[error("{}", format_chain_break(chain_break))]
    AuditChainBroken {
        /// 首个断裂点详情。
        chain_break: ChainBreak,
    },

    /// `Dispatcher` 统一流水线或门面返回的错误。
    #[error(transparent)]
    Dispatch(#[from] DispatchError),

    /// 本地文件读取或写出失败（如导入文件、输出文件或数据目录创建失败）。
    #[error("{context}：{source}")]
    Io {
        /// 操作说明（绝不含凭据）。
        context: String,
        /// 底层 IO 错误。
        #[source]
        source: std::io::Error,
    },
}

/// `--json` 模式下的统一结构化错误体。
#[derive(Debug, Clone, Serialize)]
pub struct StructuredErrorEnvelope {
    /// 固定为 `false`。
    pub ok: bool,
    /// 进程退出码（2 / 3 / 4）。
    pub exit_code: u8,
    /// 结构化错误详情。
    pub error: StructuredError,
}

/// 结构化错误详情（不含任何明文凭据）。
#[derive(Debug, Clone, Serialize)]
pub struct StructuredError {
    /// 机器可读错误码（snake_case）。
    pub code: &'static str,
    /// 与退出码对应的错误大类。
    pub category: &'static str,
    /// 面向人类与脚本的脱敏错误说明。
    pub message: String,
    /// 是否因审计不可用被系统阻断结果返回（契约 §4、用例 #8）。
    pub audit_blocked: bool,
    /// 可选结构化附加字段（如断裂位置、缺失序号范围等）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

impl CliError {
    /// 映射到确定的 CLI 退出码（2 / 3 / 4）。
    pub fn exit_code(&self) -> u8 {
        match self {
            CliError::InvalidArg(_) | CliError::ConnectionNotFound { .. } => EXIT_ARG_OR_CONN,
            CliError::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound => {
                EXIT_ARG_OR_CONN
            }
            CliError::AuditChainBroken { .. } | CliError::Io { .. } => EXIT_EXEC_OR_AUDIT,
            CliError::Dispatch(err) => dispatch_exit_code(err),
        }
    }

    /// 机器可读错误码。
    pub fn error_code(&self) -> &'static str {
        match self {
            CliError::InvalidArg(_) => "invalid_argument",
            CliError::ConnectionNotFound { .. } => "connection_not_found",
            CliError::AuditChainBroken { .. } => "audit_chain_broken",
            CliError::Io { .. } => "io_error",
            CliError::Dispatch(err) => dispatch_error_code(err),
        }
    }

    /// 是否为审计不可用阻断错误。
    pub fn is_audit_blocked(&self) -> bool {
        matches!(self, CliError::Dispatch(err) if err.is_audit_failure())
    }

    /// 转为 `--json` 模式下的稳定结构化错误封包。
    pub fn to_envelope(&self) -> StructuredErrorEnvelope {
        let exit_code = self.exit_code();
        let category = match exit_code {
            EXIT_ARG_OR_CONN => "argument_or_connection_error",
            EXIT_POLICY_OR_APPROVAL => "policy_or_approval_denied",
            _ => "execution_or_audit_error",
        };
        StructuredErrorEnvelope {
            ok: false,
            exit_code,
            error: StructuredError {
                code: self.error_code(),
                category,
                message: self.to_string(),
                audit_blocked: self.is_audit_blocked(),
                details: self.details(),
            },
        }
    }

    fn details(&self) -> Option<Value> {
        match self {
            CliError::ConnectionNotFound { selector } => {
                Some(serde_json::json!({ "selector": selector }))
            }
            CliError::AuditChainBroken { chain_break } => Some(chain_break_to_json(chain_break)),
            CliError::Dispatch(err) => dispatch_details(err),
            CliError::InvalidArg(_) | CliError::Io { .. } => None,
        }
    }
}

fn dispatch_exit_code(err: &DispatchError) -> u8 {
    match err {
        DispatchError::InvalidParams { .. } | DispatchError::TargetNotFound { .. } => {
            EXIT_ARG_OR_CONN
        }
        DispatchError::Vault(
            VaultError::ConnectionNotFound { .. } | VaultError::InvalidInput(_),
        ) => EXIT_ARG_OR_CONN,
        DispatchError::Anchor(AnchorError::InvalidAnchor(_) | AnchorError::Json(_)) => {
            EXIT_ARG_OR_CONN
        }
        DispatchError::Anchor(AnchorError::Io { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            EXIT_ARG_OR_CONN
        }
        DispatchError::Denied { .. }
        | DispatchError::ApprovalDenied { .. }
        | DispatchError::ApprovalExpired { .. }
        | DispatchError::DesktopOffline { .. }
        | DispatchError::ApprovalVerificationFailed { .. }
        | DispatchError::McpUnauthorized { .. }
        | DispatchError::Policy(_) => EXIT_POLICY_OR_APPROVAL,
        _ => EXIT_EXEC_OR_AUDIT,
    }
}

fn dispatch_error_code(err: &DispatchError) -> &'static str {
    match err {
        DispatchError::UnknownCapability { .. } => "unknown_capability",
        DispatchError::InvalidParams { .. } => "invalid_params",
        DispatchError::TargetNotFound { .. } => "target_not_found",
        DispatchError::TargetResolutionFailed { .. } => "target_resolution_failed",
        DispatchError::McpUnauthorized { .. } => "mcp_unauthorized",
        DispatchError::Denied { .. } => "policy_denied",
        DispatchError::ApprovalDenied { .. } => "approval_denied",
        DispatchError::ApprovalExpired { .. } => "approval_expired",
        DispatchError::DesktopOffline { .. } => "desktop_offline",
        DispatchError::ApprovalVerificationFailed { .. } => "approval_verification_failed",
        DispatchError::Execution(_) => "execution_failed",
        DispatchError::AuditFailure { .. } => "audit_failure",
        DispatchError::Registry(_) => "registry_error",
        DispatchError::Vault(VaultError::ConnectionNotFound { .. }) => "connection_not_found",
        DispatchError::Vault(VaultError::InvalidInput(_)) => "invalid_connection_input",
        DispatchError::Vault(_) => "vault_error",
        DispatchError::Policy(_) => "policy_config_error",
        DispatchError::Approval(_) => "approval_error",
        DispatchError::Audit(_) => "audit_error",
        DispatchError::Anchor(AnchorError::ChainBroken(_)) => "audit_chain_broken",
        DispatchError::Anchor(AnchorError::Truncated { .. }) => "audit_chain_truncated",
        DispatchError::Anchor(AnchorError::HashMismatch { .. }) => "audit_anchor_hash_mismatch",
        DispatchError::Anchor(AnchorError::InvalidAnchor(_)) => "invalid_anchor",
        DispatchError::Anchor(AnchorError::Json(_)) => "invalid_anchor_json",
        DispatchError::Anchor(_) => "anchor_error",
        DispatchError::Grant(_) => "mcp_grant_error",
        _ => "dispatch_error",
    }
}

fn dispatch_details(err: &DispatchError) -> Option<Value> {
    match err {
        DispatchError::UnknownCapability { capability } => {
            Some(serde_json::json!({ "capability": capability }))
        }
        DispatchError::InvalidParams { capability, detail } => Some(serde_json::json!({
            "capability": capability,
            "detail": detail,
        })),
        DispatchError::TargetNotFound { connection_id } => Some(serde_json::json!({
            "connection_id": connection_id,
        })),
        DispatchError::ApprovalExpired { invocation_id } => Some(serde_json::json!({
            "invocation_id": invocation_id,
        })),
        DispatchError::AuditFailure { stage, .. } => Some(serde_json::json!({
            "stage": stage,
        })),
        DispatchError::Anchor(AnchorError::ChainBroken(brk)) => Some(chain_break_to_json(brk)),
        DispatchError::Anchor(AnchorError::Truncated {
            anchor_seq,
            anchor_rows,
            actual_seq,
            actual_rows,
            missing_seq_range,
        }) => Some(serde_json::json!({
            "anchor_seq": anchor_seq,
            "anchor_rows": anchor_rows,
            "actual_seq": actual_seq,
            "actual_rows": actual_rows,
            "missing_seq_start": missing_seq_range.start(),
            "missing_seq_end": missing_seq_range.end(),
        })),
        DispatchError::Anchor(AnchorError::HashMismatch {
            seq,
            expected,
            actual,
        }) => Some(serde_json::json!({
            "seq": seq,
            "expected": expected,
            "actual": actual,
        })),
        _ => None,
    }
}

/// 将审计哈希链断裂信息格式化为中文可读说明。
pub fn format_chain_break(brk: &ChainBreak) -> String {
    let detail = match brk.kind {
        BreakKind::SeqGap { expected } => {
            format!(
                "行号不连续（期望 seq={expected}，实际出现 seq={}）",
                brk.seq
            )
        }
        BreakKind::PrevHashMismatch => "prev_hash 与上一行 hash 不一致".to_owned(),
        BreakKind::HashMismatch => "按本行规范化内容重算的 hash 不一致".to_owned(),
        BreakKind::Malformed { column } => format!("列 `{column}` 存储类型异常"),
    };
    format!("审计哈希链校验失败：seq={} 处断裂（{detail}）", brk.seq)
}

fn chain_break_to_json(brk: &ChainBreak) -> Value {
    match brk.kind {
        BreakKind::SeqGap { expected } => serde_json::json!({
            "seq": brk.seq,
            "kind": "seq_gap",
            "expected_seq": expected,
        }),
        BreakKind::PrevHashMismatch => serde_json::json!({
            "seq": brk.seq,
            "kind": "prev_hash_mismatch",
        }),
        BreakKind::HashMismatch => serde_json::json!({
            "seq": brk.seq,
            "kind": "hash_mismatch",
        }),
        BreakKind::Malformed { column } => serde_json::json!({
            "seq": brk.seq,
            "kind": "malformed",
            "column": column,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_match_contract() {
        assert_eq!(
            CliError::InvalidArg("bad".into()).exit_code(),
            EXIT_ARG_OR_CONN
        );
        assert_eq!(
            CliError::ConnectionNotFound {
                selector: "prod-db".into()
            }
            .exit_code(),
            EXIT_ARG_OR_CONN
        );
        assert_eq!(
            CliError::Dispatch(DispatchError::Denied {
                reason: "生产只读".into()
            })
            .exit_code(),
            EXIT_POLICY_OR_APPROVAL
        );
        assert_eq!(
            CliError::Dispatch(DispatchError::DesktopOffline {
                reason: "需要在 OpsKeel 桌面端批准".into()
            })
            .exit_code(),
            EXIT_POLICY_OR_APPROVAL
        );
        assert_eq!(
            CliError::Dispatch(DispatchError::AuditFailure {
                stage: "post_execute_ok",
                detail: "disk full".into()
            })
            .exit_code(),
            EXIT_EXEC_OR_AUDIT
        );
        assert!(
            CliError::Dispatch(DispatchError::AuditFailure {
                stage: "post_execute_ok",
                detail: "disk full".into()
            })
            .is_audit_blocked()
        );
    }
}
