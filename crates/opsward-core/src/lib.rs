//! 共享类型：Capability、Principal、ConnectionRef、RiskLevel、Decision 与错误类型（被其余所有 crate 依赖）。
//!
//! 本 crate 按已锁定契约 `docs/20261212-capability-policy-contract.md` 第 3 节实现，
//! 只定义类型与不带副作用的辅助方法；**不包含**策略矩阵、风险解析、审计存储或任何 I/O。
//!
//! 安全约束（契约第 1 节）：
//! - 所有入口只能经 Dispatcher 调用能力，本 crate 的 [`Capability`] 不得被入口直接执行；
//! - 默认安全侧：[`Environment::Unknown`] 按生产判定、[`ParseOutcome::Failed`] 至少 L3；
//! - 凭据不可见：[`ConnectionRef`]、[`InvokeCtx`]、[`Output`]、[`CapError`] 中都不得携带明文凭据。
//!
//! 全部 ID 使用 `uuid::Uuid` v7（按时间排序）。

mod capability;
mod ctx;
mod decision;
mod error;
mod output;
mod risk;

pub use capability::{Capability, CapabilityId, CapabilitySpec, Domain, Effect, ResultKind};
pub use ctx::{ConnectionRef, Environment, InvokeCtx, InvokeRequest, Principal};
pub use decision::Decision;
pub use error::{CapError, CapabilityIdError};
pub use output::{FileEntry, FileKind, Output, OutputBody, Preview, PreviewDetail};
pub use risk::{ParseOutcome, RiskAssessment, RiskCode, RiskLevel, RiskReason};

/// 再导出：能力参数 Schema 的类型（由 schemars 从参数结构体生成）。
pub use schemars::{JsonSchema, Schema};
/// 再导出：能力参数与 JSON 结果使用的值类型。
pub use serde_json::Value;
/// 再导出：全部 ID 使用的 UUID 类型（约定 v7）。
pub use uuid::Uuid;

/// 本 crate 的包名，用于骨架冒烟测试与诊断输出。
///
/// T003 骨架遗留常量：其他 crate 的 `INTERNAL_DEPS` 引用了它，T004 不改其他 crate，故保留。
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// 本 crate 直接依赖的内部 crate（与 Cargo.toml 一致，方向见契约第 2 节）。
///
/// T003 骨架遗留常量，与 [`CRATE_NAME`] 一并保留，保持各 crate 骨架形状一致。
pub const INTERNAL_DEPS: &[&str] = &[];

#[cfg(test)]
mod tests {
    #[test]
    fn smoke_crate_identity() {
        assert_eq!(super::CRATE_NAME, "opsward-core");
        let expected: &[&str] = &[];
        assert_eq!(super::INTERNAL_DEPS, expected);
    }
}
