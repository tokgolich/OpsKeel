//! Dispatcher：串起 校验→风险→策略→审批→预览→执行→脱敏→审计，是所有入口唯一的执行通道。
//!
//! 当前为 T003 工程骨架占位，业务类型与实现由后续任务按
//! `docs/20261212-capability-policy-contract.md` 补齐。

/// 本 crate 的包名，用于骨架冒烟测试与诊断输出。
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// 本 crate 直接依赖的内部 crate（与 Cargo.toml 一致，方向见契约第 2 节）。
pub const INTERNAL_DEPS: &[&str] = &[
    opskeel_core::CRATE_NAME,
    opskeel_vault::CRATE_NAME,
    opskeel_risk::CRATE_NAME,
    opskeel_policy::CRATE_NAME,
    opskeel_audit::CRATE_NAME,
    opskeel_redact::CRATE_NAME,
    opskeel_caps::CRATE_NAME,
];

#[cfg(test)]
mod tests {
    #[test]
    fn smoke_crate_identity() {
        assert_eq!(super::CRATE_NAME, "opskeel-dispatch");
        let expected: &[&str] = &[
            "opskeel-core",
            "opskeel-vault",
            "opskeel-risk",
            "opskeel-policy",
            "opskeel-audit",
            "opskeel-redact",
            "opskeel-caps",
        ];
        assert_eq!(super::INTERNAL_DEPS, expected);
    }
}
