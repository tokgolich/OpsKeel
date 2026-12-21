//! 统一只读数据库连接管理器 [`DbConnectionManager`] 与核心数据库原语。
//!
//! 面向 `opskeel-caps` 提供：
//! - [`DbConnectionManager::list_connections`]：转发安全连接摘要（不含凭据）；
//! - [`DbConnectionManager::query_readonly`]：带超时中断与行数截断的只读查询；
//! - [`DbConnectionManager::explain_readonly`]：强制 ≤ 5 秒超时的只读执行计划与可选估算行数；
//! - [`DbConnectionManager::inspect_schema`]：覆盖 SQLite / MySQL / PostgreSQL 的库、表、列、主键与索引探测。
//!
//! 安全边界（契约 §2、§11；ADR-001 §2.3、§2.4）：
//! - 内部对 `Vault<S>` 做私有类型擦除，[`DbConnectionManager`] 不暴露任何泛型凭据存储类型或底层 `sqlx` 连接；
//! - 每次建连从 `Vault` 临时读取凭据、组装选项后立即丢弃明文；
//! - 手动实现 `fmt::Debug`，确保任何调试日志都不包含凭据或底层连接选项。

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use opskeel_core::{ConnectionRef, Uuid};
use opskeel_vault::{
    ConnectionRecord, ConnectionSummary, ResolvedConnection, SecretStore, Vault, VaultError,
};
use serde_json::Value;
use sqlx::mysql::MySqlPool;
use sqlx::postgres::PgPool;
use sqlx::sqlite::SqlitePool;
use sqlx::{AssertSqlSafe, Column, Executor, SqlSafeStr, Statement, TypeInfo};
use tokio::sync::RwLock;

use crate::decode::{
    decode_mysql_row, decode_pg_row, decode_sqlite_row, mysql_columns, pg_columns, sqlite_columns,
};
use crate::error::{ConnError, duration_to_ms, map_sqlx_error};
use crate::explain::{
    build_explain_sql, build_mysql_fallback_explain_sql, ensure_single_statement,
    is_safe_mysql_text_protocol_fallback, parse_explain_output,
};
use crate::pool::{ConnectionFingerprint, ReadOnlyDbPool, connect_readonly_pool};
use crate::schema::{inspect_mysql_schema, inspect_pg_schema, inspect_sqlite_schema};
use crate::types::{
    DbEngine, DbPoolConfig, ExplainFormat, ExplainPlan, MAX_EXPLAIN_TIMEOUT, QueryColumn,
    QueryResult, SchemaFilter, SchemaSnapshot,
};

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// 私有 Vault 桥接 trait：将 `Vault<S>` 类型擦除，使 `opskeel-caps` 无需依赖 `opskeel-vault` 即可持有
/// [`DbConnectionManager`]，同时彻底阻止上层访问凭据存储接口。
trait VaultBridge: Send + Sync {
    fn list_summaries(&self) -> BoxFuture<'_, Result<Vec<ConnectionSummary>, VaultError>>;
    fn get_summary(
        &self,
        conn: ConnectionRef,
    ) -> BoxFuture<'_, Result<ConnectionSummary, VaultError>>;
    fn get_connection(
        &self,
        conn: ConnectionRef,
    ) -> BoxFuture<'_, Result<ConnectionRecord, VaultError>>;
    fn resolve_for_connect(
        &self,
        conn: ConnectionRef,
    ) -> BoxFuture<'_, Result<ResolvedConnection, VaultError>>;
}

impl<S: SecretStore + 'static> VaultBridge for Vault<S> {
    fn list_summaries(&self) -> BoxFuture<'_, Result<Vec<ConnectionSummary>, VaultError>> {
        Box::pin(Vault::list_summaries(self))
    }

    fn get_summary(
        &self,
        conn: ConnectionRef,
    ) -> BoxFuture<'_, Result<ConnectionSummary, VaultError>> {
        Box::pin(Vault::get_summary(self, conn))
    }

    fn get_connection(
        &self,
        conn: ConnectionRef,
    ) -> BoxFuture<'_, Result<ConnectionRecord, VaultError>> {
        Box::pin(Vault::get_connection(self, conn))
    }

    fn resolve_for_connect(
        &self,
        conn: ConnectionRef,
    ) -> BoxFuture<'_, Result<ResolvedConnection, VaultError>> {
        Box::pin(Vault::resolve_for_connect(self, conn))
    }
}

/// 缓存的单个连接池条目。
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

/// 统一只读数据库连接池管理器与查询原语入口。
///
/// 内部按 [`ConnectionRef`] 复用只读连接池；若连接元数据发生更新则自动失效并重建，
/// 也可通过 [`DbConnectionManager::invalidate`] 显式清理缓存。
pub struct DbConnectionManager {
    vault: Arc<dyn VaultBridge>,
    config: DbPoolConfig,
    pools: RwLock<HashMap<Uuid, CachedPool>>,
}

impl fmt::Debug for DbConnectionManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cached_count = self.pools.try_read().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("DbConnectionManager")
            .field("config", &self.config)
            .field("cached_pools", &cached_count)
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
        mut config: DbPoolConfig,
    ) -> Self {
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

    /// 显式失效并关闭指定连接的缓存只读连接池（例如用户在 Vault 更新密码后调用）。
    pub async fn invalidate(&self, conn_ref: ConnectionRef) {
        let removed = {
            let mut guard = self.pools.write().await;
            guard.remove(&conn_ref.id)
        };
        if let Some(entry) = removed {
            entry.pool.close().await;
        }
    }

    /// 关闭所有已缓存的只读连接池。
    pub async fn close(&self) {
        let entries: Vec<CachedPool> = {
            let mut guard = self.pools.write().await;
            guard.drain().map(|(_, v)| v).collect()
        };
        for entry in entries {
            entry.pool.close().await;
        }
    }

    /// 在只读保护下执行单条 SQL 查询，返回列元数据、结构化行数据、耗时与截断标记。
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

        let (columns, mut rows) = match &pool {
            ReadOnlyDbPool::Sqlite(p) => {
                exec_sqlite_query(p, &single_sql, "query_readonly", effective_timeout).await?
            }
            ReadOnlyDbPool::Mysql { pool: p, .. } => {
                exec_mysql_query(p, &single_sql, "query_readonly", effective_timeout).await?
            }
            ReadOnlyDbPool::Postgres(p) => {
                exec_pg_query(p, &single_sql, "query_readonly", effective_timeout).await?
            }
        };

        let truncated = rows.len() > effective_max_rows;
        if truncated {
            rows.truncate(effective_max_rows);
        }
        let row_count = rows.len();

        Ok(QueryResult {
            engine: pool.engine(),
            columns,
            rows,
            row_count,
            truncated,
            max_rows: effective_max_rows,
            duration_ms: duration_to_ms(started.elapsed()),
        })
    }

    /// 在只读保护下执行 `EXPLAIN`（强制超时 ≤ 5 秒，绝不执行 `EXPLAIN ANALYZE`），返回执行计划与可选估算行数。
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
        let started = Instant::now();

        let (final_sql, format, columns, rows) = match &pool {
            ReadOnlyDbPool::Sqlite(p) => {
                let (cols, rows) =
                    exec_sqlite_query(p, &explain_sql, "explain_readonly", effective_timeout)
                        .await?;
                (explain_sql, ExplainFormat::Table, cols, rows)
            }
            ReadOnlyDbPool::Mysql { pool: p, .. } => {
                match exec_mysql_query(p, &explain_sql, "explain_readonly", effective_timeout).await
                {
                    Ok((cols, rows)) => (explain_sql, ExplainFormat::Json, cols, rows),
                    Err(ConnError::QueryFailed { .. }) => {
                        let fallback_sql = build_mysql_fallback_explain_sql(sql)?;
                        let (cols, rows) = exec_mysql_query(
                            p,
                            &fallback_sql,
                            "explain_readonly",
                            effective_timeout,
                        )
                        .await?;
                        (fallback_sql, ExplainFormat::Table, cols, rows)
                    }
                    Err(err) => return Err(err),
                }
            }
            ReadOnlyDbPool::Postgres(p) => {
                let (cols, rows) =
                    exec_pg_query(p, &explain_sql, "explain_readonly", effective_timeout).await?;
                (explain_sql, ExplainFormat::Json, cols, rows)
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

/// 在 SQLite 只读连接上执行查询，配合 `progress_handler` 与 `tokio::time::timeout` 实现真中断超时。
async fn exec_sqlite_query(
    pool: &SqlitePool,
    sql: &str,
    operation: &'static str,
    timeout: Duration,
) -> Result<(Vec<QueryColumn>, Vec<Vec<Value>>), ConnError> {
    let deadline = Instant::now() + timeout;

    let run = async {
        let mut conn = pool.acquire().await.map_err(|e| {
            map_sqlx_error(
                DbEngine::Sqlite,
                operation,
                timeout,
                Instant::now() >= deadline,
                &e,
                &[],
            )
        })?;

        // 挂载 SQLite 虚拟机 progress_handler：超时后引擎层立即返回 SQLITE_INTERRUPT 中断慢查询/递归 CTE。
        {
            let mut handle = conn.lock_handle().await.map_err(|e| {
                map_sqlx_error(
                    DbEngine::Sqlite,
                    operation,
                    timeout,
                    Instant::now() >= deadline,
                    &e,
                    &[],
                )
            })?;
            handle.set_progress_handler(1_000, move || Instant::now() < deadline);
        }

        let fetch_res = sqlx::query(AssertSqlSafe(sql)).fetch_all(&mut *conn).await;

        // 无论查询成功或失败，均尝试卸载 progress_handler，确保归还池的连接状态干净。
        if let Ok(mut handle) = conn.lock_handle().await {
            handle.set_progress_handler(0, || true);
        }

        let raw_rows = fetch_res.map_err(|e| {
            map_sqlx_error(
                DbEngine::Sqlite,
                operation,
                timeout,
                Instant::now() >= deadline,
                &e,
                &[],
            )
        })?;

        let columns = if let Some(first) = raw_rows.first() {
            sqlite_columns(first)
        } else {
            describe_sqlite_columns(&mut conn, sql).await
        };

        let mut decoded = Vec::with_capacity(raw_rows.len());
        for row in &raw_rows {
            decoded.push(decode_sqlite_row(row)?);
        }
        Ok((columns, decoded))
    };

    match tokio::time::timeout(timeout, run).await {
        Ok(inner) => inner,
        Err(_) => Err(ConnError::Timeout {
            operation,
            timeout_ms: duration_to_ms(timeout),
        }),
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

/// 在 MySQL 只读会话连接上执行查询（附带尽力而为的 `max_execution_time` 服务端超时保护）。
async fn exec_mysql_query(
    pool: &MySqlPool,
    sql: &str,
    operation: &'static str,
    timeout: Duration,
) -> Result<(Vec<QueryColumn>, Vec<Vec<Value>>), ConnError> {
    let deadline = Instant::now() + timeout;

    let run = async {
        let mut conn = pool.acquire().await.map_err(|e| {
            map_sqlx_error(
                DbEngine::Mysql,
                operation,
                timeout,
                Instant::now() >= deadline,
                &e,
                &[],
            )
        })?;

        // 会话级再次确保只读状态，并设置 MySQL 8+ 的服务端 SELECT 超时（不支持的旧版或 MariaDB 优雅忽略）。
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
        let timeout_ms = duration_to_ms(timeout).max(1);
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

        let fetch_res = match sqlx::query(AssertSqlSafe(sql)).fetch_all(&mut *conn).await {
            Ok(rows) => Ok(rows),
            Err(err)
                if is_mysql_unsupported_ps(&err) && is_safe_mysql_text_protocol_fallback(sql) =>
            {
                // 仅允许白名单只读管理语句（SHOW / DESCRIBE / EXPLAIN，不含分号与 ANALYZE）在 1295 时回退文本协议；
                // 且此时会话与事务均处于 READ ONLY。
                sqlx::raw_sql(AssertSqlSafe(sql))
                    .fetch_all(&mut *conn)
                    .await
            }
            Err(err) => Err(err),
        };

        let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
        if set_timeout_ok {
            let _ = sqlx::query("SET SESSION max_execution_time = 0")
                .execute(&mut *conn)
                .await;
        }

        let raw_rows = fetch_res.map_err(|e| {
            map_sqlx_error(
                DbEngine::Mysql,
                operation,
                timeout,
                Instant::now() >= deadline,
                &e,
                &[],
            )
        })?;

        let columns = if let Some(first) = raw_rows.first() {
            mysql_columns(first)
        } else {
            describe_mysql_columns(&mut conn, sql).await
        };

        let mut decoded = Vec::with_capacity(raw_rows.len());
        for row in &raw_rows {
            decoded.push(decode_mysql_row(row)?);
        }
        Ok((columns, decoded))
    };

    match tokio::time::timeout(timeout, run).await {
        Ok(inner) => inner,
        Err(_) => Err(ConnError::Timeout {
            operation,
            timeout_ms: duration_to_ms(timeout),
        }),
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

/// 在 PostgreSQL 只读连接上执行查询：显式开启只读事务并设置 `SET LOCAL statement_timeout`，结束后立即回滚。
async fn exec_pg_query(
    pool: &PgPool,
    sql: &str,
    operation: &'static str,
    timeout: Duration,
) -> Result<(Vec<QueryColumn>, Vec<Vec<Value>>), ConnError> {
    let deadline = Instant::now() + timeout;

    let run = async {
        let mut conn = pool.acquire().await.map_err(|e| {
            map_sqlx_error(
                DbEngine::Postgres,
                operation,
                timeout,
                Instant::now() >= deadline,
                &e,
                &[],
            )
        })?;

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

        let timeout_ms = duration_to_ms(timeout).max(1);
        let set_timeout_sql = format!("SET LOCAL statement_timeout = '{timeout_ms}ms'");
        if let Err(err) = sqlx::query(AssertSqlSafe(set_timeout_sql))
            .execute(&mut *conn)
            .await
        {
            let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
            return Err(map_sqlx_error(
                DbEngine::Postgres,
                operation,
                timeout,
                Instant::now() >= deadline,
                &err,
                &[],
            ));
        }

        let fetch_res = sqlx::query(AssertSqlSafe(sql)).fetch_all(&mut *conn).await;

        let columns = match &fetch_res {
            Ok(raw_rows) if !raw_rows.is_empty() => pg_columns(&raw_rows[0]),
            Ok(_) => describe_pg_columns(&mut conn, sql).await,
            Err(_) => Vec::new(),
        };

        // 无论成功或失败均回滚只读事务，确保零副作用且连接恢复干净状态。
        let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;

        let raw_rows = fetch_res.map_err(|e| {
            map_sqlx_error(
                DbEngine::Postgres,
                operation,
                timeout,
                Instant::now() >= deadline,
                &e,
                &[],
            )
        })?;

        let mut decoded = Vec::with_capacity(raw_rows.len());
        for row in &raw_rows {
            decoded.push(decode_pg_row(row)?);
        }
        Ok((columns, decoded))
    };

    match tokio::time::timeout(timeout, run).await {
        Ok(inner) => inner,
        Err(_) => Err(ConnError::Timeout {
            operation,
            timeout_ms: duration_to_ms(timeout),
        }),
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
}
