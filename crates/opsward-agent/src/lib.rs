//! 内置 Agent 运行时：模型适配、工具循环、步数与预算上限；只经 Dispatcher 调用能力。
//!
//! 当前为 T003 工程骨架占位，业务类型与实现由后续任务按
//! `docs/20261212-capability-policy-contract.md` 补齐。

/// 本 crate 的包名，用于骨架冒烟测试与诊断输出。
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// 本 crate 直接依赖的内部 crate（与 Cargo.toml 一致，方向见契约第 2 节）。
pub const INTERNAL_DEPS: &[&str] = &[opsward_core::CRATE_NAME, opsward_dispatch::CRATE_NAME];

#[cfg(test)]
mod tests {
    #[test]
    fn smoke_crate_identity() {
        assert_eq!(super::CRATE_NAME, "opsward-agent");
        let expected: &[&str] = &["opsward-core", "opsward-dispatch"];
        assert_eq!(super::INTERNAL_DEPS, expected);
    }
}
