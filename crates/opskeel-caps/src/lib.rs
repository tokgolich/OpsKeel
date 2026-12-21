//! 能力实现：`v0.1-alpha` 数据库只读能力与最小估算预览，供 `opskeel-dispatch` 统一注册与调度。
//!
//! 依据已锁定[能力与策略契约](../../docs/20261212-capability-policy-contract.md)（§2、§3、§6.4、§7、§14）
//! 与 [ADR-001](../../docs/20261216-adr-001-safety-rules-and-preview.md)（§2.3）：
//! - **依赖方向红线**：仅直接依赖 `opskeel-core` 与 `opskeel-conn`，绝不依赖 `opskeel-vault`、
//!   `opskeel-risk` 或 `opskeel-audit`；SQL 风险评估经依赖倒置 [`SqlRiskAssessor`] trait 由
//!   `opskeel-dispatch` 注入；
//! - **首批 4 项 `v0.1-alpha` 数据库能力**：
//!   - `db.list_connections`（[`DbListConnectionsCapability`]）：列出连接安全摘要，不含凭据；
//!   - `db.schema`（[`DbSchemaCapability`]）：探测库/表/列/主键/索引元数据；
//!   - `db.explain`（[`DbExplainCapability`]）：强制 ≤ 5 秒超时的只读 `EXPLAIN` 计划与估算行数；
//!   - `db.query`（[`DbQueryCapability`]）：只读查库、自动主体 `LIMIT 500` 注入与截断标记、
//!     写语句只读 `EXPLAIN` 最小估算预览及 `v0.1-alpha` 写执行硬门控；
//! - **非凭据类型再导出**：再导出 `opskeel-conn` 的非凭据公开类型（含 [`DbConnectionManager`]、
//!   [`DbEngine`]、[`DbPoolConfig`]、[`ConnError`] 等），便于仅依赖 `opskeel-caps` + `opskeel-vault`
//!   的下游 `opskeel-dispatch` 组装能力而无需违反 `xtask check-deps`。

mod backend;
mod explain;
mod list_connections;
mod query;
mod risk;
mod schema;
mod sql_guard;

use std::sync::Arc;

use opskeel_core::Capability;

pub use backend::DbBackend;
pub use explain::{CAP_DB_EXPLAIN, DbExplainCapability, DbExplainParams};
pub use list_connections::{
    CAP_DB_LIST_CONNECTIONS, ConnectionEnvFilter, ConnectionKindFilter,
    DEFAULT_LIST_CONNECTIONS_TIMEOUT, DbListConnectionsCapability, ListConnectionsParams,
};
pub use query::{
    ALPHA_WRITE_DENIED_MESSAGE, CAP_DB_QUERY, DEFAULT_AUTO_LIMIT_ROWS, DEFAULT_QUERY_TIMEOUT,
    DbQueryCapability, DbQueryConfig, DbQueryParams, QueryPreviewOutcome,
};
pub use risk::SqlRiskAssessor;
pub use schema::{CAP_DB_SCHEMA, DEFAULT_SCHEMA_TIMEOUT, DbSchemaCapability, DbSchemaParams};

/// 再导出 `opskeel-conn` 的非凭据公开类型，方便下游 `opskeel-dispatch` 直接组装数据库连接管理器。
pub use opskeel_conn::{
    ColumnSchema, ConnError, ConnectionKind, ConnectionSummary, DatabaseSchema,
    DbConnectionManager, DbEngine, DbPoolConfig, ExplainFormat, ExplainPlan, IndexSchema,
    LocalSqliteEntry, MAX_EXPLAIN_TIMEOUT, QueryColumn, QueryResult, SchemaFilter, SchemaSnapshot,
    TableKind, TableSchema,
};

/// 批量构建 `v0.1-alpha` 数据库能力集合的配置。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DbCapabilitiesConfig {
    /// `db.query` 能力专属配置（自动 `LIMIT` 上限、查询与预览超时）。
    pub query: DbQueryConfig,
}

/// 使用 [`DbConnectionManager`] 与注入的 [`SqlRiskAssessor`] 构建 `v0.1-alpha` 全部 4 项数据库能力。
///
/// 返回顺序固定：`db.list_connections`、`db.schema`、`db.explain`、`db.query`。
pub fn db_alpha_capabilities(
    manager: Arc<DbConnectionManager>,
    assessor: Arc<dyn SqlRiskAssessor>,
    config: DbCapabilitiesConfig,
) -> Vec<Arc<dyn Capability>> {
    let backend: Arc<dyn DbBackend> = manager;
    db_alpha_capabilities_with_backend(backend, assessor, config)
}

/// 使用任意 [`DbBackend`] 实现与 [`SqlRiskAssessor`] 构建 `v0.1-alpha` 全部 4 项数据库能力。
///
/// 返回顺序固定：`db.list_connections`、`db.schema`、`db.explain`、`db.query`。
pub fn db_alpha_capabilities_with_backend(
    backend: Arc<dyn DbBackend>,
    assessor: Arc<dyn SqlRiskAssessor>,
    config: DbCapabilitiesConfig,
) -> Vec<Arc<dyn Capability>> {
    vec![
        Arc::new(DbListConnectionsCapability::new(Arc::clone(&backend))),
        Arc::new(DbSchemaCapability::new(Arc::clone(&backend))),
        Arc::new(DbExplainCapability::new(
            Arc::clone(&backend),
            Arc::clone(&assessor),
        )),
        Arc::new(DbQueryCapability::new(backend, assessor, config.query)),
    ]
}

/// 将 `v0.1-alpha` 全部 4 项数据库能力依次交给调用方的注册回调（便于 `opskeel-dispatch` 接入注册中心）。
pub fn register_db_alpha_capabilities<E, F>(
    manager: Arc<DbConnectionManager>,
    assessor: Arc<dyn SqlRiskAssessor>,
    config: DbCapabilitiesConfig,
    mut register: F,
) -> Result<(), E>
where
    F: FnMut(Arc<dyn Capability>) -> Result<(), E>,
{
    for cap in db_alpha_capabilities(manager, assessor, config) {
        register(cap)?;
    }
    Ok(())
}

/// 本 crate 的包名，用于骨架冒烟测试与诊断输出。
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// 本 crate 直接依赖的内部 crate（与 Cargo.toml 一致，方向见契约第 2 节）。
pub const INTERNAL_DEPS: &[&str] = &[opskeel_core::CRATE_NAME, opskeel_conn::CRATE_NAME];

#[cfg(test)]
mod tests;
