//! 能力实现：db.* / redis.* / ssh.* / sftp.* 注册到能力注册中心；入口不得直接依赖本 crate。
//!
//! 当前为 T003 工程骨架占位，业务类型与实现由后续任务按
//! `docs/20261212-capability-policy-contract.md` 补齐。

/// 本 crate 的包名，用于骨架冒烟测试与诊断输出。
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// 本 crate 直接依赖的内部 crate（与 Cargo.toml 一致，方向见契约第 2 节）。
pub const INTERNAL_DEPS: &[&str] = &[opskeel_core::CRATE_NAME, opskeel_conn::CRATE_NAME];

#[cfg(test)]
mod tests {
    #[test]
    fn smoke_crate_identity() {
        assert_eq!(super::CRATE_NAME, "opskeel-caps");
        let expected: &[&str] = &["opskeel-core", "opskeel-conn"];
        assert_eq!(super::INTERNAL_DEPS, expected);
    }
}
