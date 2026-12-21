//! 策略引擎与审批队列错误类型（thiserror）。
//!
//! 安全约束：错误信息会展示给操作者或进入日志，严禁包含任何凭据或未脱敏敏感数据。

use std::path::PathBuf;

use opskeel_core::Uuid;
use thiserror::Error;

/// 策略配置加载、校验与无人值守模式启用错误。
#[derive(Debug, Error)]
pub enum PolicyError {
    /// 读取 `policy.toml` 文件失败。
    #[error("读取策略配置文件 `{path}` 失败：{source}")]
    Io {
        /// 配置文件路径。
        path: PathBuf,
        /// 底层 I/O 错误。
        #[source]
        source: std::io::Error,
    },

    /// 解析 `policy.toml` 语法或字段失败。
    #[error("解析策略配置 TOML 失败：{0}")]
    ParseToml(#[from] toml::de::Error),

    /// 策略规则字段不合法（如规则名为空、空匹配列表、非法能力模式等）。
    #[error("策略规则 `{rule_name}` 不合法：{reason}")]
    InvalidRule {
        /// 规则名称（未填写时为占位描述）。
        rule_name: String,
        /// 具体错误原因。
        reason: String,
    },

    /// 策略规则越界放宽（契约 §5.2、用例 #12）：拒绝加载，不生效。
    #[error("策略规则 `{rule_name}` 越界放宽，拒绝加载：{reason}")]
    OutOfBoundsRelaxation {
        /// 越界规则名称。
        rule_name: String,
        /// 触犯的不可放宽红线说明。
        reason: String,
    },

    /// 非生产无人值守模式配置或启用越界（ADR-001 §2.2）：拒绝生效。
    #[error("无人值守模式拒绝启用：{reason}")]
    UnattendedForbidden {
        /// 拒绝原因（如目标为 Prod/Unknown、Staging 未获策略允许或风险上限为 L4）。
        reason: String,
    },
}

/// 审批队列与执行前参数复核错误（契约 §8、用例 #6/#7）。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ApprovalError {
    /// 重复提交了相同的 `invocation_id`。
    #[error("审批请求 `{0}` 已存在或已结束，拒绝重复提交")]
    DuplicateInvocation(Uuid),

    /// 未找到对应的待审批请求。
    #[error("未找到审批请求 `{0}`")]
    NotFound(Uuid),

    /// 该审批请求已经被处理过（原子消费一次，防止重复批准或拒绝）。
    #[error("审批请求 `{0}` 已处理，禁止重复审批")]
    AlreadyResolved(Uuid),

    /// 审批回执已被执行阶段消费过，禁止复用。
    #[error("审批回执 `{0}` 已被消费，禁止重复使用")]
    AlreadyConsumed(Uuid),

    /// 审批请求或审批回执已超时过期。
    #[error("审批请求 `{0}` 已超时过期，按拒绝处理")]
    Expired(Uuid),

    /// 参数哈希校验失败（批准时或执行前参数被篡改，契约用例 #7）。
    #[error("审批请求 `{invocation_id}` 参数哈希不匹配，拒绝继续执行")]
    ParamsHashMismatch {
        /// 调用 id。
        invocation_id: Uuid,
    },

    /// 执行前目标连接名与批准时不一致。
    #[error(
        "审批请求 `{invocation_id}` 目标连接不匹配：批准目标为 `{expected}`，实际目标为 `{actual}`"
    )]
    TargetMismatch {
        /// 调用 id。
        invocation_id: Uuid,
        /// 批准时绑定的连接名。
        expected: String,
        /// 执行前复核时的连接名。
        actual: String,
    },

    /// 需要二次手输连接名复核（生产/未标注 L3 或允许确认的 L4）时输入缺失或不匹配。
    #[error(
        "审批请求 `{invocation_id}` 需要手动输入目标连接名 `{expected}` 二次确认，当前输入不匹配"
    )]
    ConnectionNameMismatch {
        /// 调用 id。
        invocation_id: Uuid,
        /// 期望的连接名。
        expected: String,
        /// 实际输入的连接名。
        provided: Option<String>,
    },

    /// 输入参数不合法（如审批人为空、拒绝原因为空、连接名为空等）。
    #[error("审批参数不合法：{0}")]
    InvalidInput(String),
}
