//! 策略引擎：默认安全判定矩阵、`policy.toml` 规则加载与防越界校验、
//! 非生产「无人值守免审批模式」与内存审批队列。
//!
//! 依据已锁定契约 `docs/20261212-capability-policy-contract.md`（§5、§8、§17）
//! 与 `docs/20261216-adr-001-safety-rules-and-preview.md`（§2.2）实现。
//!
//! # 核心模块
//! - [`matrix`]：§5.1 默认判定矩阵（5 风险 × 5 环境 × 5 主体）、不可放宽红线与连接名复核判定；
//! - [`config`]：§5.2 `policy.toml` 解析与加载期静态越界校验（覆盖契约用例 #12）；
//! - [`unattended`]：ADR-001 §2.2 非生产显式无人值守模式（限 `Dev`/`Test` 及策略允许的 `Staging`、
//!   限 `L0`–`L3`、严禁 `Prod`/`Unknown`/`L4`、不跨连接继承、一键原子中止）；
//! - [`engine`]：[`PolicyEngine`] 统一判定入口（先收紧后放宽，区分 [`PolicyOutcome::AllowUnattended`]）；
//! - [`approval`]：§8 内存 [`ApprovalQueue`]（桌面端在线检测、默认 5 分钟超时落 `Expired`、
//!   `params_hash` 原子校验、生产 L3 手输连接名复核与一次性消费回执）。

pub mod approval;
pub mod config;
pub mod engine;
pub mod error;
pub mod matrix;
pub mod unattended;

pub use approval::{
    ApprovalAction, ApprovalOutcome, ApprovalQueue, ApprovalReceipt, ApprovalRequest,
    DEFAULT_APPROVAL_TIMEOUT, DESKTOP_OFFLINE_REASON, DesktopApproverHandle, PendingApproval,
    VerifiedApproval,
};
pub use config::{
    CapabilityMatcher, OneOrMany, PolicyConfig, PolicyRule, PrincipalMatcher, RuleMatch,
    UnattendedPolicy,
};
pub use engine::{DecisionSource, PolicyEngine, PolicyEvaluation, PolicyInput};
pub use error::{ApprovalError, PolicyError};
pub use matrix::{
    ApprovalKind, PolicyOutcome, PrincipalCategory, RuleDecision, default_matrix_outcome,
    max_allowed_decision, requires_connection_name_confirmation,
};
pub use unattended::{
    UnattendedAbortHandle, UnattendedGrant, UnattendedGrantSummary, UnattendedRegistry,
    UnattendedScope,
};

/// 本 crate 的包名，用于骨架冒烟测试与诊断输出。
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// 本 crate 直接依赖的内部 crate（与 Cargo.toml 一致，方向见契约第 2 节）。
pub const INTERNAL_DEPS: &[&str] = &[opskeel_core::CRATE_NAME];

#[cfg(test)]
mod tests {
    #[test]
    fn smoke_crate_identity() {
        assert_eq!(super::CRATE_NAME, "opskeel-policy");
        let expected: &[&str] = &["opskeel-core"];
        assert_eq!(super::INTERNAL_DEPS, expected);
    }
}
