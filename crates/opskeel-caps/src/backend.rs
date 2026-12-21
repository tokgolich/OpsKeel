//! 数据库只读执行后端抽象 [`DbBackend`] 及 [`DbConnectionManager`] 标准实现。
//!
//! 职责：
//! - 生产路径直接注入 `Arc<opskeel_conn::DbConnectionManager>`；
//! - 单元测试与离线验证可注入可控后端，彻底覆盖三引擎方言、超时、错误清洗与 SQL 改写验证；
//! - 严禁在本 trait 中暴露任何凭据或底层连接句柄（契约 §2、§11）。

use std::time::Duration;

use async_trait::async_trait;
use opskeel_conn::{
    ConnError, ConnectionSummary, DbConnectionManager, DbEngine, ExplainPlan, QueryResult,
    SchemaFilter, SchemaSnapshot,
};
use opskeel_core::ConnectionRef;

/// 数据库能力依赖的只读连接后端抽象（绝不含凭据访问接口）。
#[async_trait]
pub trait DbBackend: Send + Sync {
    /// 列出全部已配置连接的安全摘要（不含凭据）。
    async fn list_connections(&self) -> Result<Vec<ConnectionSummary>, ConnError>;

    /// 仅列出关系型数据库连接（SQLite / MySQL / PostgreSQL）的安全摘要。
    async fn list_db_connections(&self) -> Result<Vec<ConnectionSummary>, ConnError>;

    /// 解析指定连接对应的关系型数据库引擎（供 SQL 风险分析与方言词法扫描使用）。
    async fn connection_engine(&self, conn_ref: ConnectionRef) -> Result<DbEngine, ConnError>;

    /// 在只读保护下执行单条 SQL 查询。
    async fn query_readonly(
        &self,
        conn_ref: ConnectionRef,
        sql: &str,
        timeout: Option<Duration>,
        max_rows: Option<usize>,
    ) -> Result<QueryResult, ConnError>;

    /// 在只读保护下执行 `EXPLAIN`（强制超时 ≤ 5 秒，严禁 `EXPLAIN ANALYZE`）。
    async fn explain_readonly(
        &self,
        conn_ref: ConnectionRef,
        sql: &str,
        timeout: Option<Duration>,
    ) -> Result<ExplainPlan, ConnError>;

    /// 探测数据库结构元数据（库/Schema、表/视图、列、主键与索引）。
    async fn inspect_schema(
        &self,
        conn_ref: ConnectionRef,
        filter: Option<&SchemaFilter>,
    ) -> Result<SchemaSnapshot, ConnError>;
}

#[async_trait]
impl DbBackend for DbConnectionManager {
    async fn list_connections(&self) -> Result<Vec<ConnectionSummary>, ConnError> {
        DbConnectionManager::list_connections(self).await
    }

    async fn list_db_connections(&self) -> Result<Vec<ConnectionSummary>, ConnError> {
        DbConnectionManager::list_db_connections(self).await
    }

    async fn connection_engine(&self, conn_ref: ConnectionRef) -> Result<DbEngine, ConnError> {
        DbConnectionManager::connection_engine(self, conn_ref).await
    }

    async fn query_readonly(
        &self,
        conn_ref: ConnectionRef,
        sql: &str,
        timeout: Option<Duration>,
        max_rows: Option<usize>,
    ) -> Result<QueryResult, ConnError> {
        DbConnectionManager::query_readonly(self, conn_ref, sql, timeout, max_rows).await
    }

    async fn explain_readonly(
        &self,
        conn_ref: ConnectionRef,
        sql: &str,
        timeout: Option<Duration>,
    ) -> Result<ExplainPlan, ConnError> {
        DbConnectionManager::explain_readonly(self, conn_ref, sql, timeout).await
    }

    async fn inspect_schema(
        &self,
        conn_ref: ConnectionRef,
        filter: Option<&SchemaFilter>,
    ) -> Result<SchemaSnapshot, ConnError> {
        DbConnectionManager::inspect_schema(self, conn_ref, filter).await
    }
}
