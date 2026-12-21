//! 连接层：SQLite / MySQL / PostgreSQL 只读优先数据库连接池与统一查询原语。
//!
//! 依据已锁定[能力与策略契约](../../docs/20261212-capability-policy-contract.md)（§2、§11）与
//! [ADR-001](../../docs/20261216-adr-001-safety-rules-and-preview.md)（§2.3、§2.4）：
//! - **凭据隔离与零泄露**：仅在建连最小作用域内通过 [`opskeel_vault::Vault::resolve_for_connect`]
//!   读取凭据并组装 `sqlx` 连接选项，随后立即丢弃明文变量；全部驱动错误统一经 [`sanitize_message`]
//!   清洗为安全 [`ConnError`]；
//! - **按引擎只读保护**：
//!   - SQLite 使用 `SQLITE_OPEN_READONLY` 硬只读打开（不可被后续 SQL 改回）；
//!   - MySQL 在每条新建会话上设置 `SET SESSION TRANSACTION READ ONLY`（辅助防护，第一道防线为只读账号）；
//!   - PostgreSQL 在连接选项中设置 `default_transaction_read_only=on`（且禁用 `.pgpass`）并在只读事务内执行；
//! - **统一数据库查询原语**（供 `opskeel-caps` 消费，绝不向上层暴露凭据）：
//!   - [`DbConnectionManager::list_connections`]
//!   - [`DbConnectionManager::query_readonly`]
//!   - [`DbConnectionManager::explain_readonly`]（强制超时 ≤ 5 秒，禁止 `EXPLAIN ANALYZE`）
//!   - [`DbConnectionManager::inspect_schema`]

mod decode;
mod error;
mod explain;
mod manager;
mod pool;
mod schema;
mod types;

pub use error::{ConnError, REDACTED, sanitize_message};
pub use manager::{DbConnectionManager, LocalSqliteEntry};
pub use types::{
    ColumnSchema, DatabaseSchema, DbEngine, DbPoolConfig, ExplainFormat, ExplainPlan, IndexSchema,
    MAX_EXPLAIN_TIMEOUT, QueryColumn, QueryResult, SchemaFilter, SchemaSnapshot, TableKind,
    TableSchema,
};

/// 再导出安全连接摘要类型，方便 `opskeel-caps` 在不直接依赖 `opskeel-vault` 的情况下消费连接列表。
pub use opskeel_vault::{ConnectionKind, ConnectionSummary};

/// 本 crate 的包名，用于骨架冒烟测试与诊断输出。
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// 本 crate 直接依赖的内部 crate（与 Cargo.toml 一致，方向见契约第 2 节）。
pub const INTERNAL_DEPS: &[&str] = &[opskeel_core::CRATE_NAME, opskeel_vault::CRATE_NAME];

#[cfg(test)]
mod tests {
    #[test]
    fn smoke_crate_identity() {
        assert_eq!(super::CRATE_NAME, "opskeel-conn");
        let expected: &[&str] = &["opskeel-core", "opskeel-vault"];
        assert_eq!(super::INTERNAL_DEPS, expected);
    }
}
