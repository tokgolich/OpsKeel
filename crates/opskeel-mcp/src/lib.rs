//! `opskeel-mcp`：OpsKeel 对外 MCP Server 全量 MVP 能力适配与默认只读隔离入口实现。
//!
//! 依据已锁定[能力与策略契约](../../docs/20261212-capability-policy-contract.md)（§2、§8、§12、§14、§17 用例 #9）
//! 与 [ADR-002](../../docs/20261216-adr-002-session-model-and-terminal-boundary.md)（§2.1–§2.2）实现：
//! - 严格遵守依赖方向红线：仅直接依赖内部 crate `opskeel-core` 与 `opskeel-dispatch`，
//!   绝不绕过 [`opskeel_dispatch::Dispatcher`] 直接调用能力或连接层；
//! - 基于官方 Rust SDK `rmcp`（Apache-2.0）提供标准 stdio 与内存双工（`tokio::io::DuplexStream`）MCP 服务端；
//! - 自动由 `Dispatcher` 能力注册中心映射全部 15 项 MVP 能力工具名（`.` → `_`）、输入 JSON Schema 与 MCP 注解
//!   （`Effect::Read` → `readOnlyHint: true, destructiveHint: false`，`Effect::Admin` → `destructiveHint: true`）；
//! - 默认只暴露全部 10 项 `Effect::Read` 只读能力，5 项非只读能力仅在存在有效连接级 `McpGrant` 时可见、撤权即刻失效；
//! - 静态与动态永久禁止暴露 `meta.audit_search`、`session.*`（含下划线形态）、`ssh.tunnel_*` 与 `pty.*`，
//!   任何强调用均经 `Dispatcher` 硬拒并落审计。

mod error;
mod mapping;
mod server;

pub use error::McpServerError;
pub use mapping::{
    PARAM_CONNECTION_ID, annotations_for_spec, capability_id_to_tool_name,
    capability_requires_target, is_mcp_permanently_forbidden, resolve_capability_id,
    spec_to_mcp_tool,
};
pub use server::{McpGrantMode, McpServerConfig, OpskeelMcpServer, RunningMcpServer};

/// 本 crate 的包名，用于骨架冒烟测试与诊断输出。
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// 本 crate 直接依赖的内部 crate（与 Cargo.toml 一致，方向见契约第 2 节）。
pub const INTERNAL_DEPS: &[&str] = &[opskeel_core::CRATE_NAME, opskeel_dispatch::CRATE_NAME];

#[cfg(test)]
mod tests {
    #[test]
    fn smoke_crate_identity() {
        assert_eq!(super::CRATE_NAME, "opskeel-mcp");
        let expected: &[&str] = &["opskeel-core", "opskeel-dispatch"];
        assert_eq!(super::INTERNAL_DEPS, expected);
    }
}
