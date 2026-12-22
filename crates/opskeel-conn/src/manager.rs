//! 统一只读数据库连接管理器 [`DbConnectionManager`] 与核心数据库原语。
//!
//! 面向 `opskeel-caps` 提供：
//! - [`DbConnectionManager::list_connections`]：转发安全连接摘要（不含凭据）；
//! - [`DbConnectionManager::query_readonly`]：带流式行数早停与超时真中断的只读查询；
//! - [`DbConnectionManager::explain_readonly`]：强制 ≤ 5 秒超时的只读执行计划与可选估算行数；
//! - [`DbConnectionManager::inspect_schema`]：覆盖 SQLite / MySQL / PostgreSQL 的库、表、列、主键与索引探测。
//!
//! 安全边界（契约 §2、§11；ADR-001 §2.3、§2.4）：
//! - 内部对 `Vault<S>` 做私有类型擦除，[`DbConnectionManager`] 不暴露任何泛型凭据存储类型或底层 `sqlx` 连接；
//! - 每次建连从 `Vault` 临时读取凭据、组装选项后立即丢弃明文；
//! - 流式拉取达到 `max_rows + 1` 时立即返回内部哨兵错误中止行流并标 `truncated = true`，防止大结果集 OOM；
//! - 引擎级超时优先触发并完成清理（卸载 SQLite `progress_handler` / 回滚 MySQL & PG 事务），
//!   若外层宽限超时仍被强取消或清理失败，立即 `close_on_drop` + `close` 销毁脏连接，绝不污染连接池；
//! - 手动实现 `fmt::Debug`，确保任何调试日志都不包含凭据或底层连接选项。

use std::collections::HashMap;
use std::error::Error as StdError;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use opskeel_core::{ConnectionRef, Uuid};
use opskeel_vault::{ConnectionSummary, SecretStore, Vault};
use serde_json::Value;
use sqlx::mysql::MySqlPool;
use sqlx::postgres::PgPool;
use sqlx::sqlite::SqlitePool;
use sqlx::{AssertSqlSafe, Column, Executor, SqlSafeStr, Statement, TypeInfo};
use tokio::sync::RwLock;

use crate::db_session::DbSessionHandle;
use crate::db_write::{
    DbExportStream, execute_write_on_pool, preview_dml_on_pool, snapshot_rows_by_pk_on_pool,
    start_export_stream,
};
use crate::decode::{
    decode_mysql_row, decode_pg_row, decode_sqlite_row, mysql_columns, pg_columns, sqlite_columns,
};
use crate::error::{ConnError, duration_to_ms, map_sqlx_error};
use crate::explain::{
    build_explain_sql, build_mysql_fallback_explain_sql, ensure_single_statement,
    is_safe_mysql_text_protocol_fallback, parse_explain_output,
};
use crate::pool::{
    ConnectionFingerprint, ReadOnlyDbPool, WritableDbPool, connect_readonly_pool,
    connect_readonly_pool_with_override, connect_writable_pool,
};
use crate::schema::{inspect_mysql_schema, inspect_pg_schema, inspect_sqlite_schema};
use crate::types::{
    DbEndpointOverride, DbEngine, DbExportRequest, DbPoolConfig, DbSessionMode, DmlPreviewRequest,
    DmlPreviewResult, ExplainFormat, ExplainPlan, MAX_EXPLAIN_TIMEOUT, PkRowSnapshot,
    PkSnapshotRequest, QueryColumn, QueryResult, SchemaFilter, SchemaSnapshot, WriteResult,
};
use crate::vault_bridge::{StaticSqliteVaultBridge, VaultBridge};

pub use crate::vault_bridge::LocalSqliteEntry;

/// 给引擎级中断（SQLite `progress_handler` / PG `statement_timeout` / MySQL `max_execution_time`）
/// 预留的外层宽限窗口，优先让引擎完成干净中断与资源清理，再由外层强取消并销毁连接。
pub(crate) const ENGINE_CANCEL_GRACE: Duration = Duration::from_millis(150);

/// 强超时或清理失败后关闭脏连接的最长等待时长。
pub(crate) const CLOSE_GRACE: Duration = Duration::from_millis(200);

/// 单次底层引擎流式查询返回的列元数据、行数据与截断标记。
struct RawQueryRows {
    columns: Vec<QueryColumn>,
    rows: Vec<Vec<Value>>,
    truncated: bool,
}

/// 流式拉取命中 `max_rows + 1` 行早停的内部哨兵错误（通过 `sqlx::Error::Decode` 立即中断底层行流）。
#[derive(Debug)]
struct RowLimitReached;

impl fmt::Display for RowLimitReached {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("row limit reached")
    }
}

impl StdError for RowLimitReached {}

/// 流式拉取过程中发生行解码错误的内部哨兵（实际 [`ConnError`] 保存在外层 `Option<ConnError>`）。
#[derive(Debug)]
struct DecodeAborted;

impl fmt::Display for DecodeAborted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("decode aborted")
    }
}

impl StdError for DecodeAborted {}

fn is_row_limit_reached(err: &sqlx::Error) -> bool {
    matches!(err, sqlx::Error::Decode(inner) if inner.is::<RowLimitReached>())
}

fn is_decode_aborted(err: &sqlx::Error) -> bool {
    matches!(err, sqlx::Error::Decode(inner) if inner.is::<DecodeAborted>())
}

/// 缓存的单个只读连接池条目。
#[derive(Clone)]
struct CachedPool {
    fingerprint: ConnectionFingerprint,
    pool: ReadOnlyDbPool,
}

impl fmt::Debug for CachedPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedPool")
            .field("fingerprint", &self.fingerprint)
            .field("pool", &self.pool)
            .finish()
    }
}

/// 缓存的单个受控可写连接池条目（仅在写/事务路径按需构建，与只读连接池严格隔离）。
#[derive(Clone)]
struct CachedWritablePool {
    fingerprint: ConnectionFingerprint,
    pool: WritableDbPool,
}

impl fmt::Debug for CachedWritablePool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedWritablePool")
            .field("fingerprint", &self.fingerprint)
            .field("pool", &self.pool)
            .finish()
    }
}

/// 统一数据库连接池管理器与查询/受控写/事务会话原语入口。
///
/// 内部按 [`ConnectionRef`] 分别复用只读连接池与按需构建的可写连接池；若连接元数据发生更新则自动失效并重建，
/// 也可通过 [`DbConnectionManager::invalidate`] 显式清理缓存。
pub struct DbConnectionManager {
    vault: Arc<dyn VaultBridge>,
    config: DbPoolConfig,
    pools: RwLock<HashMap<Uuid, CachedPool>>,
    write_pools: RwLock<HashMap<Uuid, CachedWritablePool>>,
}

impl fmt::Debug for DbConnectionManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cached_count = self.pools.try_read().map(|g| g.len()).unwrap_or(0);
        let write_cached_count = self.write_pools.try_read().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("DbConnectionManager")
            .field("config", &self.config)
            .field("cached_pools", &cached_count)
            .field("cached_write_pools", &write_cached_count)
            .finish()
    }
}

impl DbConnectionManager {
    /// 使用默认只读连接池配置创建管理器（同时兼容系统钥匙串与测试内存 Vault）。
    pub fn new<S: SecretStore + 'static>(vault: Arc<Vault<S>>) -> Self {
        Self::with_config(vault, DbPoolConfig::default())
    }

    /// 使用自定义连接池与超时配置创建管理器。
    pub fn with_config<S: SecretStore + 'static>(
        vault: Arc<Vault<S>>,
        config: DbPoolConfig,
    ) -> Self {
        Self::from_bridge(vault, config)
    }

    /// 使用一组本地只读 SQLite 文件条目构建管理器（不含凭据、不暴露 `Vault` 类型）。
    ///
    /// 建连时仍严格执行 `SQLITE_OPEN_READONLY` 只读打开与既有路径安全校验。
    pub fn from_local_sqlite(
        entries: impl IntoIterator<Item = LocalSqliteEntry>,
        config: DbPoolConfig,
    ) -> Self {
        let bridge: Arc<dyn VaultBridge> = Arc::new(StaticSqliteVaultBridge::from_entries(entries));
        Self::from_bridge(bridge, config)
    }

    fn from_bridge(vault: Arc<dyn VaultBridge>, mut config: DbPoolConfig) -> Self {
        // 强制守住 ADR-001 §2.3 的 ≤ 5 秒 EXPLAIN 默认超时上限。
        if config.default_explain_timeout > MAX_EXPLAIN_TIMEOUT
            || config.default_explain_timeout.is_zero()
        {
            config.default_explain_timeout = MAX_EXPLAIN_TIMEOUT;
        }
        if config.hard_max_rows == 0 {
            config.hard_max_rows = 10_000;
        }
        if config.default_max_rows == 0 {
            config.default_max_rows = 500;
        }
        config.default_max_rows = config.default_max_rows.min(config.hard_max_rows);

        Self {
            vault,
            config,
            pools: RwLock::new(HashMap::new()),
            write_pools: RwLock::new(HashMap::new()),
        }
    }

    /// 获取当前连接池与默认超时配置。
    pub fn config(&self) -> &DbPoolConfig {
        &self.config
    }

    /// 转发 Vault 中的全部连接安全摘要（绝不含明文凭据）。
    pub async fn list_connections(&self) -> Result<Vec<ConnectionSummary>, ConnError> {
        Ok(self.vault.list_summaries().await?)
    }

    /// 仅列出关系型数据库连接（SQLite / MySQL / PostgreSQL）的安全摘要。
    pub async fn list_db_connections(&self) -> Result<Vec<ConnectionSummary>, ConnError> {
        let all = self.vault.list_summaries().await?;
        Ok(all
            .into_iter()
            .filter(|s| DbEngine::from_connection_kind(s.kind).is_some())
            .collect())
    }

    /// 获取指定连接的安全摘要（绝不含明文凭据）。
    pub async fn get_connection_summary(
        &self,
        conn_ref: ConnectionRef,
    ) -> Result<ConnectionSummary, ConnError> {
        Ok(self.vault.get_summary(conn_ref).await?)
    }

    /// 解析指定连接对应的关系型数据库引擎（供 `opskeel-caps` 选择 SQL 风险分析方言）。
    pub async fn connection_engine(&self, conn_ref: ConnectionRef) -> Result<DbEngine, ConnError> {
        let record = self.vault.get_connection(conn_ref).await?;
        DbEngine::from_connection_kind(record.kind).ok_or(ConnError::UnsupportedKind {
            connection_id: record.id,
            kind: record.kind,
            expected: "sqlite / mysql / postgres",
        })
    }

    /// 显式失效并关闭指定连接的缓存只读与可写连接池（例如用户在 Vault 更新密码后调用）。
    pub async fn invalidate(&self, conn_ref: ConnectionRef) {
        let removed_ro = {
            let mut guard = self.pools.write().await;
            guard.remove(&conn_ref.id)
        };
        let removed_rw = {
            let mut guard = self.write_pools.write().await;
            guard.remove(&conn_ref.id)
        };
        if let Some(entry) = removed_ro {
            entry.pool.close().await;
        }
        if let Some(entry) = removed_rw {
            entry.pool.close().await;
        }
    }

    /// 关闭所有已缓存的只读与可写连接池。
    pub async fn close(&self) {
        let ro_entries: Vec<CachedPool> = {
            let mut guard = self.pools.write().await;
            guard.drain().map(|(_, v)| v).collect()
        };
        let rw_entries: Vec<CachedWritablePool> = {
            let mut guard = self.write_pools.write().await;
            guard.drain().map(|(_, v)| v).collect()
        };
        for entry in ro_entries {
            entry.pool.close().await;
        }
        for entry in rw_entries {
            entry.pool.close().await;
        }
    }

    /// 在只读保护下执行单条 SQL 查询，流式拉取并在第 `max_rows + 1` 行早停，返回列元数据、行数据、耗时与截断标记。
    ///
    /// - `timeout`: 为 `None` 时使用 `config.default_query_timeout`；传 `Duration::ZERO` 报 `InvalidInput`。
    /// - `max_rows`: 为 `None` 时使用 `config.default_max_rows`；传 `0` 报 `InvalidInput`；超出 `hard_max_rows` 自动钳制。
    pub async fn query_readonly(
        &self,
        conn_ref: ConnectionRef,
        sql: &str,
        timeout: Option<Duration>,
        max_rows: Option<usize>,
    ) -> Result<QueryResult, ConnError> {
        if sql.trim().is_empty() {
            return Err(ConnError::InvalidInput {
                detail: "SQL 不能为空".into(),
            });
        }
        let effective_timeout = resolve_timeout(timeout, self.config.default_query_timeout)?;
        let effective_max_rows = resolve_max_rows(
            max_rows,
            self.config.default_max_rows,
            self.config.hard_max_rows,
        )?;

        let pool = self.get_or_connect(conn_ref).await?;
        let single_sql = ensure_single_statement(pool.engine(), sql)?;
        let started = Instant::now();

        let raw = match &pool {
            ReadOnlyDbPool::Sqlite(p) => {
                exec_sqlite_query(
                    p,
                    &single_sql,
                    "query_readonly",
                    effective_timeout,
                    effective_max_rows,
                )
                .await?
            }
            ReadOnlyDbPool::Mysql { pool: p, .. } => {
                exec_mysql_query(
                    p,
                    &single_sql,
                    "query_readonly",
                    effective_timeout,
                    effective_max_rows,
                )
                .await?
            }
            ReadOnlyDbPool::Postgres(p) => {
                exec_pg_query(
                    p,
                    &single_sql,
                    "query_readonly",
                    effective_timeout,
                    effective_max_rows,
                )
                .await?
            }
        };

        let row_count = raw.rows.len();

        Ok(QueryResult {
            engine: pool.engine(),
            columns: raw.columns,
            rows: raw.rows,
            row_count,
            truncated: raw.truncated,
            max_rows: effective_max_rows,
            duration_ms: duration_to_ms(started.elapsed()),
        })
    }

    /// 在只读保护下执行 `EXPLAIN`（强制超时 ≤ 5 秒，绝不执行 `EXPLAIN ANALYZE/ANALYSE`），返回执行计划与可选估算行数。
    pub async fn explain_readonly(
        &self,
        conn_ref: ConnectionRef,
        sql: &str,
        timeout: Option<Duration>,
    ) -> Result<ExplainPlan, ConnError> {
        if sql.trim().is_empty() {
            return Err(ConnError::InvalidInput {
                detail: "SQL 不能为空".into(),
            });
        }
        let effective_timeout =
            resolve_timeout(timeout, self.config.default_explain_timeout)?.min(MAX_EXPLAIN_TIMEOUT);

        let pool = self.get_or_connect(conn_ref).await?;
        let engine = pool.engine();
        let explain_sql = build_explain_sql(engine, sql)?;
        let explain_row_cap = self.config.hard_max_rows;
        let started = Instant::now();

        let (final_sql, format, columns, rows) = match &pool {
            ReadOnlyDbPool::Sqlite(p) => {
                let raw = exec_sqlite_query(
                    p,
                    &explain_sql,
                    "explain_readonly",
                    effective_timeout,
                    explain_row_cap,
                )
                .await?;
                (explain_sql, ExplainFormat::Table, raw.columns, raw.rows)
            }
            ReadOnlyDbPool::Mysql { pool: p, .. } => {
                match exec_mysql_query(
                    p,
                    &explain_sql,
                    "explain_readonly",
                    effective_timeout,
                    explain_row_cap,
                )
                .await
                {
                    Ok(raw) => (explain_sql, ExplainFormat::Json, raw.columns, raw.rows),
                    Err(ConnError::QueryFailed { .. }) => {
                        let fallback_sql = build_mysql_fallback_explain_sql(sql)?;
                        let raw = exec_mysql_query(
                            p,
                            &fallback_sql,
                            "explain_readonly",
                            effective_timeout,
                            explain_row_cap,
                        )
                        .await?;
                        (fallback_sql, ExplainFormat::Table, raw.columns, raw.rows)
                    }
                    Err(err) => return Err(err),
                }
            }
            ReadOnlyDbPool::Postgres(p) => {
                let raw = exec_pg_query(
                    p,
                    &explain_sql,
                    "explain_readonly",
                    effective_timeout,
                    explain_row_cap,
                )
                .await?;
                (explain_sql, ExplainFormat::Json, raw.columns, raw.rows)
            }
        };

        let (raw_text, estimated_rows) = parse_explain_output(engine, format, &columns, &rows);

        Ok(ExplainPlan {
            engine,
            explain_sql: final_sql,
            format,
            columns,
            rows,
            raw_text,
            estimated_rows,
            duration_ms: duration_to_ms(started.elapsed()),
        })
    }

    /// 探测数据库结构元数据（库/Schema、表/视图、列类型、可空性、主键与索引）。
    pub async fn inspect_schema(
        &self,
        conn_ref: ConnectionRef,
        filter: Option<&SchemaFilter>,
    ) -> Result<SchemaSnapshot, ConnError> {
        let default_filter = SchemaFilter::default();
        let effective_filter = filter.unwrap_or(&default_filter);
        let timeout = self.config.default_schema_timeout;

        let pool = self.get_or_connect(conn_ref).await?;
        match &pool {
            ReadOnlyDbPool::Sqlite(p) => inspect_sqlite_schema(p, effective_filter, timeout).await,
            ReadOnlyDbPool::Mysql {
                pool: p,
                default_database,
            } => {
                inspect_mysql_schema(p, default_database.as_deref(), effective_filter, timeout)
                    .await
            }
            ReadOnlyDbPool::Postgres(p) => inspect_pg_schema(p, effective_filter, timeout).await,
        }
    }

    /// 在受控可写连接池上执行单条写 SQL 语句（仅限经策略引擎放行/审批后由上层调用），返回受影响行数与耗时。
    pub async fn execute_write(
        &self,
        conn_ref: ConnectionRef,
        sql: &str,
        timeout: Option<Duration>,
    ) -> Result<WriteResult, ConnError> {
        if sql.trim().is_empty() {
            return Err(ConnError::InvalidInput {
                detail: "SQL 不能为空".into(),
            });
        }
        let effective_timeout = resolve_timeout(timeout, self.config.default_query_timeout)?;
        let pool = self.get_or_connect_writable(conn_ref).await?;
        execute_write_on_pool(&pool, sql, effective_timeout).await
    }

    /// 在非生产环境下开启独立事务试跑单条 DML 抽样前后行差异并强制 `ROLLBACK`（超时 ≤ 5 秒，零副作用）。
    ///
    /// - 对 `Environment::Prod` 与 `Environment::Unknown` 直接返回 [`ConnError::PreviewUnavailable`]；
    /// - 若处于已开启的 [`DbSessionHandle`] 事务中，请改调用 [`DbSessionHandle::preview_dml`]（严格使用 `SAVEPOINT`）。
    pub async fn preview_dml_in_tx(
        &self,
        conn_ref: ConnectionRef,
        request: &DmlPreviewRequest,
    ) -> Result<DmlPreviewResult, ConnError> {
        let record = self.vault.get_connection(conn_ref).await?;
        let env = record.effective_environment();
        if env.is_prod_like() {
            return Err(ConnError::PreviewUnavailable {
                detail:
                    "生产或未标注环境默认禁止在写事务内试跑 DML 预览，请改用只读 EXPLAIN 估算预览"
                        .into(),
            });
        }
        let pool = self.get_or_connect_writable(conn_ref).await?;
        preview_dml_on_pool(&pool, env, request).await
    }

    /// 打开独占单连接的有状态 SQL 会话 [`DbSessionHandle`]（支持手动事务、`SAVEPOINT`、取消与 Drop 自动回滚）。
    pub async fn open_session(
        &self,
        conn_ref: ConnectionRef,
        mode: DbSessionMode,
    ) -> Result<DbSessionHandle, ConnError> {
        let record = self.vault.get_connection(conn_ref).await?;
        let env = record.effective_environment();
        match mode {
            DbSessionMode::ReadOnly => {
                let pool = self.get_or_connect(conn_ref).await?;
                DbSessionHandle::open_readonly(conn_ref, env, &pool, self.config.clone()).await
            }
            DbSessionMode::ReadWrite => {
                let pool = self.get_or_connect_writable(conn_ref).await?;
                DbSessionHandle::open_readwrite(conn_ref, env, &pool, self.config.clone()).await
            }
        }
    }

    /// 单表主键有界行快照读取（供上层生成带并发值校验的回滚 SQL 草稿，运行于只读连接池）。
    pub async fn snapshot_rows_by_pk(
        &self,
        conn_ref: ConnectionRef,
        request: &PkSnapshotRequest,
    ) -> Result<PkRowSnapshot, ConnError> {
        let filter = SchemaFilter {
            database: request.schema.clone(),
            table_pattern: Some(request.table.clone()),
            include_views: false,
            include_system_schemas: false,
        };
        let schema_snapshot = self.inspect_schema(conn_ref, Some(&filter)).await?;
        let pool = self.get_or_connect(conn_ref).await?;
        snapshot_rows_by_pk_on_pool(&pool, &schema_snapshot, request).await
    }

    /// 在只读连接池上启动流式分批导出读取原语（支持消费者逐批拉取与提前 Drop 取消）。
    pub async fn export_query_stream(
        &self,
        conn_ref: ConnectionRef,
        request: &DbExportRequest,
    ) -> Result<DbExportStream, ConnError> {
        let pool = self.get_or_connect(conn_ref).await?;
        start_export_stream(pool, request)
    }

    /// 经由 DB-over-SSH 本地环回转发端点执行只读查询（保持 Vault 凭据与只读保护不变，不污染主连接池缓存）。
    pub async fn query_readonly_over_endpoint(
        &self,
        conn_ref: ConnectionRef,
        endpoint: &DbEndpointOverride,
        sql: &str,
        timeout: Option<Duration>,
        max_rows: Option<usize>,
    ) -> Result<QueryResult, ConnError> {
        if sql.trim().is_empty() {
            return Err(ConnError::InvalidInput {
                detail: "SQL 不能为空".into(),
            });
        }
        let effective_timeout = resolve_timeout(timeout, self.config.default_query_timeout)?;
        let effective_max_rows = resolve_max_rows(
            max_rows,
            self.config.default_max_rows,
            self.config.hard_max_rows,
        )?;
        let resolved = self.vault.resolve_for_connect(conn_ref).await?;
        let pool =
            connect_readonly_pool_with_override(resolved, &self.config, Some(endpoint)).await?;
        let single_sql = ensure_single_statement(pool.engine(), sql)?;
        let started = Instant::now();

        let raw_res = match &pool {
            ReadOnlyDbPool::Sqlite(p) => {
                exec_sqlite_query(
                    p,
                    &single_sql,
                    "query_readonly",
                    effective_timeout,
                    effective_max_rows,
                )
                .await
            }
            ReadOnlyDbPool::Mysql { pool: p, .. } => {
                exec_mysql_query(
                    p,
                    &single_sql,
                    "query_readonly",
                    effective_timeout,
                    effective_max_rows,
                )
                .await
            }
            ReadOnlyDbPool::Postgres(p) => {
                exec_pg_query(
                    p,
                    &single_sql,
                    "query_readonly",
                    effective_timeout,
                    effective_max_rows,
                )
                .await
            }
        };
        let engine = pool.engine();
        pool.close().await;
        let raw = raw_res?;
        let row_count = raw.rows.len();
        Ok(QueryResult {
            engine,
            columns: raw.columns,
            rows: raw.rows,
            row_count,
            truncated: raw.truncated,
            max_rows: effective_max_rows,
            duration_ms: duration_to_ms(started.elapsed()),
        })
    }

    /// 经由 DB-over-SSH 本地环回转发端点执行单条受控写语句。
    pub async fn execute_write_over_endpoint(
        &self,
        conn_ref: ConnectionRef,
        endpoint: &DbEndpointOverride,
        sql: &str,
        timeout: Option<Duration>,
    ) -> Result<WriteResult, ConnError> {
        if sql.trim().is_empty() {
            return Err(ConnError::InvalidInput {
                detail: "SQL 不能为空".into(),
            });
        }
        let effective_timeout = resolve_timeout(timeout, self.config.default_query_timeout)?;
        let resolved = self.vault.resolve_for_connect(conn_ref).await?;
        let pool = connect_writable_pool(resolved, &self.config, Some(endpoint)).await?;
        let res = execute_write_on_pool(&pool, sql, effective_timeout).await;
        pool.close().await;
        res
    }

    /// 经由 DB-over-SSH 本地环回转发端点打开独占事务会话。
    pub async fn open_session_over_endpoint(
        &self,
        conn_ref: ConnectionRef,
        endpoint: &DbEndpointOverride,
        mode: DbSessionMode,
    ) -> Result<DbSessionHandle, ConnError> {
        let resolved = self.vault.resolve_for_connect(conn_ref).await?;
        let env = resolved.record.effective_environment();
        match mode {
            DbSessionMode::ReadOnly => {
                let pool =
                    connect_readonly_pool_with_override(resolved, &self.config, Some(endpoint))
                        .await?;
                DbSessionHandle::open_readonly(conn_ref, env, &pool, self.config.clone()).await
            }
            DbSessionMode::ReadWrite => {
                let pool = connect_writable_pool(resolved, &self.config, Some(endpoint)).await?;
                DbSessionHandle::open_readwrite(conn_ref, env, &pool, self.config.clone()).await
            }
        }
    }

    /// 按 `ConnectionRef` 获取已缓存的可写连接池（仅在受控写/事务路径按需创建）。
    async fn get_or_connect_writable(
        &self,
        conn_ref: ConnectionRef,
    ) -> Result<WritableDbPool, ConnError> {
        let record = self.vault.get_connection(conn_ref).await?;
        let engine =
            DbEngine::from_connection_kind(record.kind).ok_or(ConnError::UnsupportedKind {
                connection_id: record.id,
                kind: record.kind,
                expected: "sqlite / mysql / postgres",
            })?;
        let fingerprint = ConnectionFingerprint::from_record(&record, engine);

        {
            let guard = self.write_pools.read().await;
            if let Some(cached) = guard.get(&conn_ref.id)
                && cached.fingerprint == fingerprint
            {
                return Ok(cached.pool.clone());
            }
        }

        let resolved = self.vault.resolve_for_connect(conn_ref).await?;
        let fresh_pool = connect_writable_pool(resolved, &self.config, None).await?;

        let old = {
            let mut guard = self.write_pools.write().await;
            guard.insert(
                conn_ref.id,
                CachedWritablePool {
                    fingerprint,
                    pool: fresh_pool.clone(),
                },
            )
        };
        if let Some(old_entry) = old {
            old_entry.pool.close().await;
        }

        Ok(fresh_pool)
    }

    /// 按 `ConnectionRef` 获取已缓存的只读连接池；若不存在或元数据已更新则从 Vault 取凭据重建后立即丢弃明文。
    async fn get_or_connect(&self, conn_ref: ConnectionRef) -> Result<ReadOnlyDbPool, ConnError> {
        let record = self.vault.get_connection(conn_ref).await?;
        let engine =
            DbEngine::from_connection_kind(record.kind).ok_or(ConnError::UnsupportedKind {
                connection_id: record.id,
                kind: record.kind,
                expected: "sqlite / mysql / postgres",
            })?;
        let fingerprint = ConnectionFingerprint::from_record(&record, engine);

        {
            let guard = self.pools.read().await;
            if let Some(cached) = guard.get(&conn_ref.id)
                && cached.fingerprint == fingerprint
            {
                return Ok(cached.pool.clone());
            }
        }

        // 未命中缓存或配置已更新：在无锁状态下通过 Vault 临时解析凭据并建连，避免阻塞其他连接。
        let resolved = self.vault.resolve_for_connect(conn_ref).await?;
        let fresh_pool = connect_readonly_pool(resolved, &self.config).await?;

        let old = {
            let mut guard = self.pools.write().await;
            guard.insert(
                conn_ref.id,
                CachedPool {
                    fingerprint,
                    pool: fresh_pool.clone(),
                },
            )
        };
        if let Some(old_entry) = old {
            old_entry.pool.close().await;
        }

        Ok(fresh_pool)
    }
}

fn resolve_timeout(timeout: Option<Duration>, default: Duration) -> Result<Duration, ConnError> {
    let dur = timeout.unwrap_or(default);
    if dur.is_zero() {
        return Err(ConnError::InvalidInput {
            detail: "timeout 必须大于 0".into(),
        });
    }
    Ok(dur)
}

fn resolve_max_rows(
    max_rows: Option<usize>,
    default: usize,
    hard_max: usize,
) -> Result<usize, ConnError> {
    let limit = max_rows.unwrap_or(default);
    if limit == 0 {
        return Err(ConnError::InvalidInput {
            detail: "max_rows 必须大于 0".into(),
        });
    }
    Ok(limit.min(hard_max))
}

/// 在 SQLite 只读连接上流式执行查询：
/// - 在读到第 `max_rows + 1` 行时立即早停中断行流，避免大查询或无限递归 CTE OOM；
/// - 挂载 `progress_handler` 优先触发引擎级 `SQLITE_INTERRUPT`，外层留宽限窗口；
/// - 若外层强超时或卸载 handler 失败，立刻销毁脏连接，绝不把残留 handler 的连接归还连接池。
async fn exec_sqlite_query(
    pool: &SqlitePool,
    sql: &str,
    operation: &'static str,
    timeout: Duration,
    max_rows: usize,
) -> Result<RawQueryRows, ConnError> {
    let deadline = Instant::now() + timeout;

    let mut conn = match tokio::time::timeout(timeout, pool.acquire()).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            return Err(map_sqlx_error(
                DbEngine::Sqlite,
                operation,
                timeout,
                Instant::now() >= deadline,
                &e,
                &[],
            ));
        }
        Err(_) => {
            return Err(ConnError::Timeout {
                operation,
                timeout_ms: duration_to_ms(timeout),
            });
        }
    };

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(ConnError::Timeout {
            operation,
            timeout_ms: duration_to_ms(timeout),
        });
    }

    let install_res = tokio::time::timeout(remaining, async {
        let mut handle = conn.lock_handle().await?;
        handle.set_progress_handler(1_000, move || Instant::now() < deadline);
        Ok::<(), sqlx::Error>(())
    })
    .await;
    match install_res {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            conn.close_on_drop();
            let _ = tokio::time::timeout(CLOSE_GRACE, conn.close()).await;
            return Err(map_sqlx_error(
                DbEngine::Sqlite,
                operation,
                timeout,
                Instant::now() >= deadline,
                &e,
                &[],
            ));
        }
        Err(_) => {
            conn.close_on_drop();
            let _ = tokio::time::timeout(CLOSE_GRACE, conn.close()).await;
            return Err(ConnError::Timeout {
                operation,
                timeout_ms: duration_to_ms(timeout),
            });
        }
    }

    let outer_limit = remaining.saturating_add(ENGINE_CANCEL_GRACE);
    let query_res = tokio::time::timeout(outer_limit, async {
        let mut columns: Option<Vec<QueryColumn>> = None;
        let mut decoded: Vec<Vec<Value>> = Vec::with_capacity(max_rows.min(64));
        let mut truncated = false;
        let mut decode_err: Option<ConnError> = None;

        let fetch_res = sqlx::query(AssertSqlSafe(sql))
            .try_map(|row| {
                if decoded.len() >= max_rows {
                    truncated = true;
                    return Err(sqlx::Error::Decode(Box::new(RowLimitReached)));
                }
                if columns.is_none() {
                    columns = Some(sqlite_columns(&row));
                }
                match decode_sqlite_row(&row) {
                    Ok(vals) => {
                        decoded.push(vals);
                        Ok(())
                    }
                    Err(err) => {
                        decode_err = Some(err);
                        Err(sqlx::Error::Decode(Box::new(DecodeAborted)))
                    }
                }
            })
            .fetch_all(&mut *conn)
            .await;

        match fetch_res {
            Ok(_) => {}
            Err(err) if is_row_limit_reached(&err) => {}
            Err(err) if is_decode_aborted(&err) => {
                if let Some(d_err) = decode_err {
                    return Err(d_err);
                }
                return Err(map_sqlx_error(
                    DbEngine::Sqlite,
                    operation,
                    timeout,
                    Instant::now() >= deadline,
                    &err,
                    &[],
                ));
            }
            Err(err) => {
                return Err(map_sqlx_error(
                    DbEngine::Sqlite,
                    operation,
                    timeout,
                    Instant::now() >= deadline,
                    &err,
                    &[],
                ));
            }
        }

        let cols = match columns {
            Some(c) => c,
            None => describe_sqlite_columns(&mut conn, sql).await,
        };
        Ok(RawQueryRows {
            columns: cols,
            rows: decoded,
            truncated,
        })
    })
    .await;

    match query_res {
        Ok(inner) => {
            let cleared = tokio::time::timeout(CLOSE_GRACE, async {
                let mut handle = conn.lock_handle().await?;
                handle.set_progress_handler(0, || true);
                Ok::<(), sqlx::Error>(())
            })
            .await;
            if !matches!(cleared, Ok(Ok(()))) {
                conn.close_on_drop();
                let _ = tokio::time::timeout(CLOSE_GRACE, conn.close()).await;
            }
            inner
        }
        Err(_) => {
            conn.close_on_drop();
            let _ = tokio::time::timeout(CLOSE_GRACE, conn.close()).await;
            Err(ConnError::Timeout {
                operation,
                timeout_ms: duration_to_ms(timeout),
            })
        }
    }
}

async fn describe_sqlite_columns(
    conn: &mut sqlx::pool::PoolConnection<sqlx::Sqlite>,
    sql: &str,
) -> Vec<QueryColumn> {
    match (&mut **conn)
        .prepare(AssertSqlSafe(sql.to_owned()).into_sql_str())
        .await
    {
        Ok(stmt) => stmt
            .columns()
            .iter()
            .map(|c| QueryColumn {
                name: c.name().to_owned(),
                type_name: c.type_info().name().to_owned(),
            })
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// 在 MySQL 只读会话与只读事务上流式执行查询：
/// - 预处理协议主路径通过 `try_map` 在第 `max_rows + 1` 行立即早停中断行流；
/// - 1295 白名单文本协议回退（`SHOW`/`DESCRIBE`/`DESC`/`EXPLAIN`）因 `RawSql` 不支持 `try_map`，
///   执行后按 `max_rows` 截断并标记 `truncated`；
/// - 强超时或清理（`ROLLBACK` / 恢复 `max_execution_time = 0`）失败时销毁脏连接，绝不污染连接池。
async fn exec_mysql_query(
    pool: &MySqlPool,
    sql: &str,
    operation: &'static str,
    timeout: Duration,
    max_rows: usize,
) -> Result<RawQueryRows, ConnError> {
    let deadline = Instant::now() + timeout;

    let mut conn = match tokio::time::timeout(timeout, pool.acquire()).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            return Err(map_sqlx_error(
                DbEngine::Mysql,
                operation,
                timeout,
                Instant::now() >= deadline,
                &e,
                &[],
            ));
        }
        Err(_) => {
            return Err(ConnError::Timeout {
                operation,
                timeout_ms: duration_to_ms(timeout),
            });
        }
    };

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(ConnError::Timeout {
            operation,
            timeout_ms: duration_to_ms(timeout),
        });
    }

    let outer_limit = remaining.saturating_add(ENGINE_CANCEL_GRACE);
    let query_res = tokio::time::timeout(outer_limit, async {
        // 会话级再次确保只读状态，并设置 MySQL 8+ 的服务端 SELECT 超时（旧版/MariaDB 优雅忽略）。
        sqlx::query("SET SESSION TRANSACTION READ ONLY")
            .execute(&mut *conn)
            .await
            .map_err(|e| {
                map_sqlx_error(
                    DbEngine::Mysql,
                    operation,
                    timeout,
                    Instant::now() >= deadline,
                    &e,
                    &[],
                )
            })?;

        let timeout_ms = duration_to_ms(remaining).max(1);
        let set_timeout_sql = format!("SET SESSION max_execution_time = {timeout_ms}");
        let set_timeout_ok = sqlx::query(AssertSqlSafe(set_timeout_sql))
            .execute(&mut *conn)
            .await
            .is_ok();

        sqlx::query("START TRANSACTION READ ONLY")
            .execute(&mut *conn)
            .await
            .map_err(|e| {
                map_sqlx_error(
                    DbEngine::Mysql,
                    operation,
                    timeout,
                    Instant::now() >= deadline,
                    &e,
                    &[],
                )
            })?;

        let mut columns: Option<Vec<QueryColumn>> = None;
        let mut decoded: Vec<Vec<Value>> = Vec::with_capacity(max_rows.min(64));
        let mut truncated = false;
        let mut decode_err: Option<ConnError> = None;

        let fetch_res = sqlx::query(AssertSqlSafe(sql))
            .try_map(|row| {
                if decoded.len() >= max_rows {
                    truncated = true;
                    return Err(sqlx::Error::Decode(Box::new(RowLimitReached)));
                }
                if columns.is_none() {
                    columns = Some(mysql_columns(&row));
                }
                match decode_mysql_row(&row) {
                    Ok(vals) => {
                        decoded.push(vals);
                        Ok(())
                    }
                    Err(err) => {
                        decode_err = Some(err);
                        Err(sqlx::Error::Decode(Box::new(DecodeAborted)))
                    }
                }
            })
            .fetch_all(&mut *conn)
            .await;

        let run_result: Result<RawQueryRows, ConnError> = match fetch_res {
            Ok(_) => {
                let cols = match columns {
                    Some(c) => c,
                    None => describe_mysql_columns(&mut conn, sql).await,
                };
                Ok(RawQueryRows {
                    columns: cols,
                    rows: decoded,
                    truncated,
                })
            }
            Err(err) if is_row_limit_reached(&err) => Ok(RawQueryRows {
                columns: columns.unwrap_or_default(),
                rows: decoded,
                truncated: true,
            }),
            Err(err) if is_decode_aborted(&err) => Err(decode_err.unwrap_or_else(|| {
                map_sqlx_error(
                    DbEngine::Mysql,
                    operation,
                    timeout,
                    Instant::now() >= deadline,
                    &err,
                    &[],
                )
            })),
            Err(err)
                if is_mysql_unsupported_ps(&err) && is_safe_mysql_text_protocol_fallback(sql) =>
            {
                // 白名单只读管理语句（SHOW / DESCRIBE / DESC / EXPLAIN，无分号且不含 `/*!`）在 1295 时回退文本协议；
                // `sqlx::RawSql` 不提供 `try_map` 流式回调，故先取回元数据集后按 `max_rows` 截断。
                match sqlx::raw_sql(AssertSqlSafe(sql))
                    .fetch_all(&mut *conn)
                    .await
                {
                    Ok(raw_rows) => {
                        let fallback_truncated = raw_rows.len() > max_rows;
                        let cols = raw_rows.first().map(mysql_columns).unwrap_or_default();
                        let mut rows_out = Vec::with_capacity(raw_rows.len().min(max_rows));
                        for row in raw_rows.iter().take(max_rows) {
                            rows_out.push(decode_mysql_row(row)?);
                        }
                        Ok(RawQueryRows {
                            columns: cols,
                            rows: rows_out,
                            truncated: fallback_truncated,
                        })
                    }
                    Err(raw_err) => Err(map_sqlx_error(
                        DbEngine::Mysql,
                        operation,
                        timeout,
                        Instant::now() >= deadline,
                        &raw_err,
                        &[],
                    )),
                }
            }
            Err(err) => Err(map_sqlx_error(
                DbEngine::Mysql,
                operation,
                timeout,
                Instant::now() >= deadline,
                &err,
                &[],
            )),
        };

        Ok::<_, ConnError>((run_result, set_timeout_ok))
    })
    .await;

    match query_res {
        Ok(Ok((inner, set_timeout_ok))) => {
            // 在独立短宽限内回滚并恢复会话超时；若大查询早停后服务端残余行流导致清理超期，
            // 直接销毁脏连接而不覆盖已成功拉取的截断结果。
            let clean_ok = tokio::time::timeout(CLOSE_GRACE, async {
                let rb_ok = sqlx::query("ROLLBACK").execute(&mut *conn).await.is_ok();
                let reset_ok = !set_timeout_ok
                    || sqlx::query("SET SESSION max_execution_time = 0")
                        .execute(&mut *conn)
                        .await
                        .is_ok();
                rb_ok && reset_ok
            })
            .await
            .unwrap_or(false);
            if !clean_ok {
                conn.close_on_drop();
                let _ = tokio::time::timeout(CLOSE_GRACE, conn.close()).await;
            }
            inner
        }
        Ok(Err(err)) => {
            conn.close_on_drop();
            let _ = tokio::time::timeout(CLOSE_GRACE, conn.close()).await;
            Err(err)
        }
        Err(_) => {
            conn.close_on_drop();
            let _ = tokio::time::timeout(CLOSE_GRACE, conn.close()).await;
            Err(ConnError::Timeout {
                operation,
                timeout_ms: duration_to_ms(timeout),
            })
        }
    }
}

fn is_mysql_unsupported_ps(err: &sqlx::Error) -> bool {
    matches!(
        err,
        sqlx::Error::Database(db_err) if db_err.code().as_deref() == Some("1295")
    )
}

async fn describe_mysql_columns(
    conn: &mut sqlx::pool::PoolConnection<sqlx::MySql>,
    sql: &str,
) -> Vec<QueryColumn> {
    match (&mut **conn)
        .prepare(AssertSqlSafe(sql.to_owned()).into_sql_str())
        .await
    {
        Ok(stmt) => stmt
            .columns()
            .iter()
            .map(|c| QueryColumn {
                name: c.name().to_owned(),
                type_name: c.type_info().name().to_owned(),
            })
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// 在 PostgreSQL 只读事务上流式执行查询（`BEGIN TRANSACTION READ ONLY` + `SET LOCAL statement_timeout`）：
/// - 通过 `try_map` 在第 `max_rows + 1` 行立即早停；
/// - 结束后回滚只读事务，若强超时或回滚失败则销毁脏连接，绝不污染连接池。
async fn exec_pg_query(
    pool: &PgPool,
    sql: &str,
    operation: &'static str,
    timeout: Duration,
    max_rows: usize,
) -> Result<RawQueryRows, ConnError> {
    let deadline = Instant::now() + timeout;

    let mut conn = match tokio::time::timeout(timeout, pool.acquire()).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            return Err(map_sqlx_error(
                DbEngine::Postgres,
                operation,
                timeout,
                Instant::now() >= deadline,
                &e,
                &[],
            ));
        }
        Err(_) => {
            return Err(ConnError::Timeout {
                operation,
                timeout_ms: duration_to_ms(timeout),
            });
        }
    };

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(ConnError::Timeout {
            operation,
            timeout_ms: duration_to_ms(timeout),
        });
    }

    let outer_limit = remaining.saturating_add(ENGINE_CANCEL_GRACE);
    let query_res = tokio::time::timeout(outer_limit, async {
        sqlx::query("BEGIN TRANSACTION READ ONLY")
            .execute(&mut *conn)
            .await
            .map_err(|e| {
                map_sqlx_error(
                    DbEngine::Postgres,
                    operation,
                    timeout,
                    Instant::now() >= deadline,
                    &e,
                    &[],
                )
            })?;

        let timeout_ms = duration_to_ms(remaining).max(1);
        let set_timeout_sql = format!("SET LOCAL statement_timeout = '{timeout_ms}ms'");
        if let Err(err) = sqlx::query(AssertSqlSafe(set_timeout_sql))
            .execute(&mut *conn)
            .await
        {
            let mapped = map_sqlx_error(
                DbEngine::Postgres,
                operation,
                timeout,
                Instant::now() >= deadline,
                &err,
                &[],
            );
            return Ok(Err(mapped));
        }

        let mut columns: Option<Vec<QueryColumn>> = None;
        let mut decoded: Vec<Vec<Value>> = Vec::with_capacity(max_rows.min(64));
        let mut truncated = false;
        let mut decode_err: Option<ConnError> = None;

        let fetch_res = sqlx::query(AssertSqlSafe(sql))
            .try_map(|row| {
                if decoded.len() >= max_rows {
                    truncated = true;
                    return Err(sqlx::Error::Decode(Box::new(RowLimitReached)));
                }
                if columns.is_none() {
                    columns = Some(pg_columns(&row));
                }
                match decode_pg_row(&row) {
                    Ok(vals) => {
                        decoded.push(vals);
                        Ok(())
                    }
                    Err(err) => {
                        decode_err = Some(err);
                        Err(sqlx::Error::Decode(Box::new(DecodeAborted)))
                    }
                }
            })
            .fetch_all(&mut *conn)
            .await;

        let run_result: Result<RawQueryRows, ConnError> = match fetch_res {
            Ok(_) => {
                let cols = match columns {
                    Some(c) => c,
                    None => describe_pg_columns(&mut conn, sql).await,
                };
                Ok(RawQueryRows {
                    columns: cols,
                    rows: decoded,
                    truncated,
                })
            }
            Err(err) if is_row_limit_reached(&err) => Ok(RawQueryRows {
                columns: columns.unwrap_or_default(),
                rows: decoded,
                truncated: true,
            }),
            Err(err) if is_decode_aborted(&err) => Err(decode_err.unwrap_or_else(|| {
                map_sqlx_error(
                    DbEngine::Postgres,
                    operation,
                    timeout,
                    Instant::now() >= deadline,
                    &err,
                    &[],
                )
            })),
            Err(err) => Err(map_sqlx_error(
                DbEngine::Postgres,
                operation,
                timeout,
                Instant::now() >= deadline,
                &err,
                &[],
            )),
        };

        Ok::<_, ConnError>(run_result)
    })
    .await;

    match query_res {
        Ok(Ok(inner)) => {
            // 在独立短宽限内回滚只读事务；若早停后残余流导致回滚超期，直接销毁脏连接并保留结果。
            let clean_ok = tokio::time::timeout(CLOSE_GRACE, async {
                sqlx::query("ROLLBACK").execute(&mut *conn).await.is_ok()
            })
            .await
            .unwrap_or(false);
            if !clean_ok {
                conn.close_on_drop();
                let _ = tokio::time::timeout(CLOSE_GRACE, conn.close()).await;
            }
            inner
        }
        Ok(Err(err)) => {
            conn.close_on_drop();
            let _ = tokio::time::timeout(CLOSE_GRACE, conn.close()).await;
            Err(err)
        }
        Err(_) => {
            conn.close_on_drop();
            let _ = tokio::time::timeout(CLOSE_GRACE, conn.close()).await;
            Err(ConnError::Timeout {
                operation,
                timeout_ms: duration_to_ms(timeout),
            })
        }
    }
}

async fn describe_pg_columns(
    conn: &mut sqlx::pool::PoolConnection<sqlx::Postgres>,
    sql: &str,
) -> Vec<QueryColumn> {
    match (&mut **conn)
        .prepare(AssertSqlSafe(sql.to_owned()).into_sql_str())
        .await
    {
        Ok(stmt) => stmt
            .columns()
            .iter()
            .map(|c| QueryColumn {
                name: c.name().to_owned(),
                type_name: c.type_info().name().to_owned(),
            })
            .collect(),
        Err(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opskeel_core::Environment;
    use opskeel_vault::ConnectionKind;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn manager_and_error_are_send_sync() {
        assert_send_sync::<DbConnectionManager>();
        assert_send_sync::<ConnError>();
    }

    #[tokio::test]
    async fn with_config_clamps_explain_timeout_to_five_seconds() {
        let vault = Arc::new(Vault::open_in_memory().await.unwrap());
        let cfg = DbPoolConfig {
            default_explain_timeout: Duration::from_secs(60),
            ..Default::default()
        };
        let mgr = DbConnectionManager::with_config(vault, cfg);
        assert_eq!(mgr.config().default_explain_timeout, MAX_EXPLAIN_TIMEOUT);
    }

    #[tokio::test]
    async fn from_local_sqlite_lists_summaries_clamps_timeout_and_rejects_missing_ref() {
        let ref_a = ConnectionRef::generate();
        let ref_b = ConnectionRef::generate();
        let mgr = DbConnectionManager::from_local_sqlite(
            [LocalSqliteEntry::new(
                ref_a,
                "local-ro",
                Environment::Unknown,
                "/tmp/nonexistent-opskeel-test.sqlite",
            )],
            DbPoolConfig {
                default_explain_timeout: Duration::from_secs(60),
                ..Default::default()
            },
        );
        assert_eq!(mgr.config().default_explain_timeout, MAX_EXPLAIN_TIMEOUT);

        let summaries = mgr.list_connections().await.unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].name, "local-ro");
        assert_eq!(summaries[0].kind, ConnectionKind::Sqlite);
        assert_eq!(summaries[0].environment, Environment::Unknown);
        assert_eq!(summaries[0].effective_environment, Environment::Prod);
        assert!(!summaries[0].has_secret);
        assert_eq!(
            mgr.connection_engine(ref_a).await.unwrap(),
            DbEngine::Sqlite
        );
        assert!(matches!(
            mgr.connection_engine(ref_b).await,
            Err(ConnError::ConnectionNotFound { id }) if id == ref_b.id
        ));
    }
}
