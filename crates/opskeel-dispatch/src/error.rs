//! `opskeel-dispatch` 错误类型定义。
//!
//! 安全约束（契约 §4、§11、用例 #8/#11）：
//! - 任何错误变体的 `Display` 与 `Debug` 都**不得包含**连接密码、私钥或未脱敏敏感凭据；
//! - 审计写入失败时统一返回 [`DispatchError::AuditFailure`]，严禁同时携带或返回任何执行结果。

use opskeel_audit::{AnchorError, AuditError, SessionType};
use opskeel_caps::ConnError;
use opskeel_core::{CapError, Environment, Uuid};
use opskeel_policy::{ApprovalError, PolicyError};
use opskeel_vault::VaultError;
use thiserror::Error;

/// MCP 授权存储操作错误。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum McpGrantError {
    /// 客户端名称为空或非法。
    #[error("MCP 客户端名称不能为空")]
    EmptyClient,

    /// 授权范围不合法（例如空能力列表、尝试授权禁止对 MCP 暴露的能力、或非只读能力未绑定具体连接）。
    #[error("MCP 授权配置不合法：{0}")]
    InvalidGrant(String),

    /// 未找到目标授权记录。
    #[error("未找到 MCP 授权记录：{0}")]
    NotFound(Uuid),
}

/// Dispatcher 统一调用流水线与门面错误类型。
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DispatchError {
    /// 第 1 步：能力未注册（已按 `meta.unknown` 写入审计）。
    #[error("能力 `{capability}` 未注册，拒绝调用")]
    UnknownCapability {
        /// 经脱敏后的原始能力名。
        capability: String,
    },

    /// 第 2 步：参数不符合能力声明的 JSON Schema（已写入审计）。
    #[error("能力 `{capability}` 参数校验失败：{detail}")]
    InvalidParams {
        /// 能力 ID。
        capability: String,
        /// 经脱敏后的 Schema 校验失败说明。
        detail: String,
    },

    /// 第 3 步：指定的目标连接不存在（已写入审计）。
    #[error("目标连接不存在：{connection_id}")]
    TargetNotFound {
        /// 未找到的目标连接 ID。
        connection_id: Uuid,
    },

    /// 第 3 步：解析目标连接元数据失败（已写入审计）。
    #[error("解析目标连接元数据失败：{detail}")]
    TargetResolutionFailed {
        /// 经脱敏后的错误说明。
        detail: String,
    },

    /// 第 3 步：MCP 客户端未获授权或授权已撤销/不匹配（已写入审计，覆盖契约用例 #9）。
    #[error("MCP 客户端 `{client}` 使用授权 `{grant_id}` 调用 `{capability}` 被拒绝：{reason}")]
    McpUnauthorized {
        /// MCP 客户端名。
        client: String,
        /// 调用方提交的授权 ID。
        grant_id: Uuid,
        /// 目标能力 ID。
        capability: String,
        /// 拒绝原因。
        reason: String,
    },

    /// 第 3/5 步：策略引擎或主体边界拒绝调用（已写入审计）。
    #[error("操作被拒绝：{reason}")]
    Denied {
        /// 拒绝原因（不含凭据）。
        reason: String,
    },

    /// 第 6 步：审批被桌面端人工拒绝（已写入审计）。
    #[error("{}", format_approval_denied(approver, reason.as_deref()))]
    ApprovalDenied {
        /// 审批人标识。
        approver: String,
        /// 可选拒绝原因（用于反馈给 Agent）。
        reason: Option<String>,
    },

    /// 第 6 步：审批超时过期（按拒绝处理，已写入审计 `decision = expired`）。
    #[error("审批请求 `{invocation_id}` 超时已过期，按拒绝处理")]
    ApprovalExpired {
        /// 调用 ID。
        invocation_id: Uuid,
    },

    /// 第 6 步：桌面端未运行（或审批期间离线），直接拒绝（已写入审计）。
    #[error("{reason}")]
    DesktopOffline {
        /// 标准提示语（如“需要在 OpsKeel 桌面端批准”）。
        reason: String,
    },

    /// 第 6 步：批准后执行前参数哈希或目标复核失败，硬拒绝（已写入审计，覆盖契约用例 #7）。
    #[error("审批后执行前复核失败，拒绝执行：{reason}")]
    ApprovalVerificationFailed {
        /// 复核失败原因。
        reason: String,
    },

    /// 第 7 步：能力执行本身返回错误（已写入审计 `outcome = error`）。
    #[error("能力执行失败：{0}")]
    Execution(#[from] CapError),

    /// 第 9 步：审计日志写入失败——**绝不返回执行结果**（契约 §4、用例 #8）。
    #[error("审计写入失败（阶段：{stage}），系统已阻断结果返回：{detail}")]
    AuditFailure {
        /// 发生审计故障的流水线阶段。
        stage: &'static str,
        /// 脱敏后的底层审计错误说明。
        detail: String,
    },

    /// 注册中心错误（如重复注册、Schema 无法编译）。
    #[error("能力注册中心错误：{0}")]
    Registry(String),

    /// 连接元数据或钥匙串门面操作错误。
    #[error(transparent)]
    Vault(#[from] VaultError),

    /// 策略配置或无人值守模式错误（覆盖契约用例 #12）。
    #[error(transparent)]
    Policy(#[from] PolicyError),

    /// 审批队列交互错误（如批准时 `params_hash` 不匹配、连接名复核不匹配等）。
    #[error(transparent)]
    Approval(#[from] ApprovalError),

    /// 审计查询或链校验门面错误。
    #[error(transparent)]
    Audit(#[from] AuditError),

    /// 审计外部锚点导出或校验错误。
    #[error(transparent)]
    Anchor(#[from] AnchorError),

    /// MCP 授权管理错误。
    #[error(transparent)]
    Grant(#[from] McpGrantError),

    /// 受控会话主体隔离硬拒绝（非 `Principal::Human` 试图访问 `DbSession` / `PtySession` / `TunnelSession`，已写入审计）。
    #[error("会话类型 `{}` 仅允许桌面端人工（Human）使用，拒绝主体 `{principal_kind}`：{reason}", session_type.as_str())]
    SessionPrincipalDenied {
        /// 被拒绝的会话类型。
        session_type: SessionType,
        /// 被拒绝的调用主体类别。
        principal_kind: String,
        /// 拒绝原因。
        reason: String,
    },

    /// 未找到指定的受控会话。
    #[error("未找到受控会话：{session_id}")]
    SessionNotFound {
        /// 会话 ID。
        session_id: Uuid,
    },

    /// 受控会话已关闭或因超时/连接变更被回收。
    #[error("受控会话 `{session_id}` 已关闭：{reason}")]
    SessionClosed {
        /// 会话 ID。
        session_id: Uuid,
        /// 关闭原因。
        reason: String,
    },

    /// 受控会话状态不合法（如未开启事务时提交/回滚、参数非法或能力后端未装配）。
    #[error("会话状态不合法：{detail}")]
    SessionState {
        /// 详情说明（不含凭据）。
        detail: String,
    },

    /// PTY 交互终端在预发/生产/未标注环境缺少显式准入确认（或连接名确认不匹配，已写入审计）。
    #[error(
        "目标连接 `{connection_name}`（环境：{environment:?}）打开 PTY 交互终端前须完成人工准入确认：{reason}"
    )]
    PtyAdmissionRequired {
        /// 目标连接名。
        connection_name: String,
        /// 目标连接环境标签。
        environment: Environment,
        /// 缺失的准入项说明。
        reason: String,
    },

    /// PTY 录像文件初始化失败，严格拒绝建连（绝不静默降级为无录像终端，ADR-002 §2.2）。
    #[error("PTY 终端录像初始化失败，已拒绝建立会话：{detail}")]
    PtyRecordingInitFailed {
        /// 脱敏后的错误详情。
        detail: String,
    },

    /// PTY 录像运行中写入或刷新失败，写入通道已立即冻结并终止会话（ADR-002 §2.2）。
    #[error("PTY 会话 `{session_id}` 录像写入故障，已冻结输入并终止会话：{reason}")]
    PtyRecordingFrozen {
        /// 被冻结的 PTY 会话 ID。
        session_id: Uuid,
        /// 故障原因（已脱敏）。
        reason: String,
    },

    /// SSH 本地端口转发绑定地址违反默认环回安全红线（ADR-002 §2.1）。
    #[error("端口转发本地绑定地址 `{addr}` 被安全策略拒绝：{reason}")]
    TunnelBindRejected {
        /// 被拒绝的地址。
        addr: String,
        /// 拒绝原因。
        reason: String,
    },

    /// 底层连接层错误（已由 `opskeel-conn` 清洗凭据）。
    #[error("{0}")]
    Connection(Box<ConnError>),
}

impl From<ConnError> for DispatchError {
    fn from(err: ConnError) -> Self {
        match err {
            ConnError::TunnelBindRejected { addr, reason } => {
                DispatchError::TunnelBindRejected { addr, reason }
            }
            other => DispatchError::Connection(Box::new(other)),
        }
    }
}

impl DispatchError {
    /// 是否属于策略/权限/审批/校验/主体隔离层面的拒绝类结果。
    pub fn is_denied(&self) -> bool {
        matches!(
            self,
            DispatchError::UnknownCapability { .. }
                | DispatchError::InvalidParams { .. }
                | DispatchError::McpUnauthorized { .. }
                | DispatchError::Denied { .. }
                | DispatchError::ApprovalDenied { .. }
                | DispatchError::ApprovalExpired { .. }
                | DispatchError::DesktopOffline { .. }
                | DispatchError::ApprovalVerificationFailed { .. }
                | DispatchError::SessionPrincipalDenied { .. }
                | DispatchError::PtyAdmissionRequired { .. }
                | DispatchError::TunnelBindRejected { .. }
        )
    }

    /// 是否为审计不可用故障（契约用例 #8）。
    pub fn is_audit_failure(&self) -> bool {
        matches!(self, DispatchError::AuditFailure { .. })
    }
}

fn format_approval_denied(approver: &str, reason: Option<&str>) -> String {
    match reason {
        Some(r) => format!("审批被 `{approver}` 拒绝：{r}"),
        None => format!("审批被 `{approver}` 拒绝"),
    }
}
