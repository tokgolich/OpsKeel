//! 只读数据库连接池构建与隔离包装。
//!
//! 安全约束（契约 §11、ADR-001 §2.4）：
//! - 建连时仅在最小局部作用域调用 `SecretString::expose_secret()` 组装 `sqlx` 选项对象，
//!   绝不拼装含密码的 DSN URL，建连或错误处理完成后立即 `drop(resolved)` 触发内存清零；
//! - 按引擎强制启用只读保护：
//!   - **SQLite**：`SqliteConnectOptions::read_only(true)`（`SQLITE_OPEN_READONLY` 硬只读，不可被 SQL 改回）；
//!   - **MySQL**：通过 `after_connect` 在每条新建会话上执行 `SET SESSION TRANSACTION READ ONLY`
//!     （辅助防护；生产仍须配合只读账号作为第一道防线）；
//!   - **PostgreSQL**：通过 `PgConnectOptions::new_without_pgpass()` 阻断宿主机 `.pgpass` 泄露，
//!     并设置连接级参数 `default_transaction_read_only=on`；
//! - 所有池封装均手动实现 `fmt::Debug`，绝不委托打印内部 `sqlx::Pool` 或 `ConnectOptions`。

use std::fmt;
use std::path::Path;
use std::time::Duration;

use opskeel_core::Uuid;
use opskeel_vault::{ConnectionRecord, ResolvedConnection};
use sqlx::mysql::{MySqlConnectOptions, MySqlPool, MySqlPoolOptions, MySqlSslMode};
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions, PgSslMode};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool, SqlitePoolOptions};

use crate::error::{ConnError, duration_to_ms, map_sqlx_error};
use crate::types::{DbEndpointOverride, DbEngine, DbPoolConfig};
use crate::vault_bridge::collect_secret_slices;

/// 内部只读数据库连接池枚举。
///
/// 刻意手动实现 [`fmt::Debug`]，绝不输出底层 `ConnectOptions` 或任何凭据信息。
#[derive(Clone)]
pub(crate) enum ReadOnlyDbPool {
    Sqlite(SqlitePool),
    Mysql {
        pool: MySqlPool,
        default_database: Option<String>,
    },
    Postgres(PgPool),
}

impl ReadOnlyDbPool {
    pub(crate) fn engine(&self) -> DbEngine {
        match self {
            ReadOnlyDbPool::Sqlite(_) => DbEngine::Sqlite,
            ReadOnlyDbPool::Mysql { .. } => DbEngine::Mysql,
            ReadOnlyDbPool::Postgres(_) => DbEngine::Postgres,
        }
    }

    pub(crate) async fn close(&self) {
        match self {
            ReadOnlyDbPool::Sqlite(p) => p.close().await,
            ReadOnlyDbPool::Mysql { pool, .. } => pool.close().await,
            ReadOnlyDbPool::Postgres(p) => p.close().await,
        }
    }
}

impl fmt::Debug for ReadOnlyDbPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadOnlyDbPool::Sqlite(p) => f
                .debug_struct("ReadOnlyDbPool::Sqlite")
                .field("size", &p.size())
                .field("idle", &p.num_idle())
                .finish(),
            ReadOnlyDbPool::Mysql {
                pool,
                default_database,
            } => f
                .debug_struct("ReadOnlyDbPool::Mysql")
                .field("default_database", default_database)
                .field("size", &pool.size())
                .field("idle", &pool.num_idle())
                .finish(),
            ReadOnlyDbPool::Postgres(p) => f
                .debug_struct("ReadOnlyDbPool::Postgres")
                .field("size", &p.size())
                .field("idle", &p.num_idle())
                .finish(),
        }
    }
}

/// 用于判断 Vault 连接元数据是否已变更、需要重建连接池的非敏感指纹。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConnectionFingerprint {
    pub(crate) id: Uuid,
    pub(crate) engine: DbEngine,
    pub(crate) updated_at_nanos: i128,
    pub(crate) has_secret: bool,
}

impl ConnectionFingerprint {
    pub(crate) fn from_record(record: &ConnectionRecord, engine: DbEngine) -> Self {
        Self {
            id: record.id,
            engine,
            updated_at_nanos: record.updated_at.unix_timestamp_nanos(),
            has_secret: record.has_secret,
        }
    }
}

/// 内部受控可写数据库连接池枚举（仅由经上层放行的写路径与事务会话按需构建）。
///
/// 刻意手动实现 [`fmt::Debug`]，绝不输出底层 `ConnectOptions` 或任何凭据信息。
#[derive(Clone)]
pub(crate) enum WritableDbPool {
    Sqlite(SqlitePool),
    Mysql {
        pool: MySqlPool,
        default_database: Option<String>,
    },
    Postgres(PgPool),
}

impl WritableDbPool {
    pub(crate) fn engine(&self) -> DbEngine {
        match self {
            WritableDbPool::Sqlite(_) => DbEngine::Sqlite,
            WritableDbPool::Mysql { .. } => DbEngine::Mysql,
            WritableDbPool::Postgres(_) => DbEngine::Postgres,
        }
    }

    pub(crate) async fn close(&self) {
        match self {
            WritableDbPool::Sqlite(p) => p.close().await,
            WritableDbPool::Mysql { pool, .. } => pool.close().await,
            WritableDbPool::Postgres(p) => p.close().await,
        }
    }
}

impl fmt::Debug for WritableDbPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WritableDbPool::Sqlite(p) => f
                .debug_struct("WritableDbPool::Sqlite")
                .field("size", &p.size())
                .field("idle", &p.num_idle())
                .finish(),
            WritableDbPool::Mysql {
                pool,
                default_database,
            } => f
                .debug_struct("WritableDbPool::Mysql")
                .field("default_database", default_database)
                .field("size", &pool.size())
                .field("idle", &pool.num_idle())
                .finish(),
            WritableDbPool::Postgres(p) => f
                .debug_struct("WritableDbPool::Postgres")
                .field("size", &p.size())
                .field("idle", &p.num_idle())
                .finish(),
        }
    }
}

/// 消费 [`ResolvedConnection`] 组装对应引擎的只读连接池，完成后立即丢弃全部明文凭据。
pub(crate) async fn connect_readonly_pool(
    resolved: ResolvedConnection,
    config: &DbPoolConfig,
) -> Result<ReadOnlyDbPool, ConnError> {
    connect_readonly_pool_with_override(resolved, config, None).await
}

/// 支持可选本地隧道端点覆写的只读连接池构建器（用于 DB-over-SSH 只读访问）。
pub(crate) async fn connect_readonly_pool_with_override(
    resolved: ResolvedConnection,
    config: &DbPoolConfig,
    endpoint_override: Option<&DbEndpointOverride>,
) -> Result<ReadOnlyDbPool, ConnError> {
    let engine =
        DbEngine::from_connection_kind(resolved.record.kind).ok_or(ConnError::UnsupportedKind {
            connection_id: resolved.record.id,
            kind: resolved.record.kind,
            expected: "sqlite / mysql / postgres",
        })?;

    // 收集本次涉及的全部非空明文切片，仅用于建连报错时的兜底清洗；函数返回前立即随 resolved 一同 drop 清零。
    let secrets = collect_secret_slices(&resolved);
    let connect_timeout = config.connect_timeout;
    let max_conns = config.max_connections.max(1);

    let outcome = match engine {
        DbEngine::Sqlite => {
            if endpoint_override.is_some() {
                Err(ConnError::InvalidConfig {
                    detail: "SQLite 为本地文件数据库，不支持 SSH TCP 隧道端点覆写".into(),
                })
            } else {
                connect_sqlite(
                    &resolved.record,
                    max_conns,
                    connect_timeout,
                    config.idle_timeout,
                    &secrets,
                )
                .await
            }
        }
        DbEngine::Mysql => {
            connect_mysql(
                &resolved,
                endpoint_override,
                max_conns,
                connect_timeout,
                config.idle_timeout,
                &secrets,
            )
            .await
        }
        DbEngine::Postgres => {
            connect_postgres(
                &resolved,
                endpoint_override,
                max_conns,
                connect_timeout,
                config.idle_timeout,
                &secrets,
            )
            .await
        }
    };

    // 显式立即丢弃全部明文凭据包装（触发 SecretString::drop 内存覆写）。
    drop(secrets);
    drop(resolved);
    outcome
}

/// 消费 [`ResolvedConnection`] 组装受控可写连接池（仅限经上层审批/放行的写与事务路径），完成后立即丢弃明文。
pub(crate) async fn connect_writable_pool(
    resolved: ResolvedConnection,
    config: &DbPoolConfig,
    endpoint_override: Option<&DbEndpointOverride>,
) -> Result<WritableDbPool, ConnError> {
    let engine =
        DbEngine::from_connection_kind(resolved.record.kind).ok_or(ConnError::UnsupportedKind {
            connection_id: resolved.record.id,
            kind: resolved.record.kind,
            expected: "sqlite / mysql / postgres",
        })?;

    let secrets = collect_secret_slices(&resolved);
    let connect_timeout = config.connect_timeout;
    let max_conns = config.max_connections.max(1);

    let outcome = match engine {
        DbEngine::Sqlite => {
            if endpoint_override.is_some() {
                Err(ConnError::InvalidConfig {
                    detail: "SQLite 为本地文件数据库，不支持 SSH TCP 隧道端点覆写".into(),
                })
            } else {
                connect_sqlite_writable(
                    &resolved.record,
                    max_conns,
                    connect_timeout,
                    config.idle_timeout,
                    &secrets,
                )
                .await
            }
        }
        DbEngine::Mysql => {
            connect_mysql_writable(
                &resolved,
                endpoint_override,
                max_conns,
                connect_timeout,
                config.idle_timeout,
                &secrets,
            )
            .await
        }
        DbEngine::Postgres => {
            connect_postgres_writable(
                &resolved,
                endpoint_override,
                max_conns,
                connect_timeout,
                config.idle_timeout,
                &secrets,
            )
            .await
        }
    };

    drop(secrets);
    drop(resolved);
    outcome
}

/// 组装 SQLite 只读选项：强制 `SQLITE_OPEN_READONLY`（不可被后续 SQL 改回），禁止创建新文件。
pub(crate) fn build_sqlite_readonly_options(
    file_path: &str,
    busy_timeout: Duration,
) -> Result<SqliteConnectOptions, ConnError> {
    build_sqlite_options_inner(file_path, busy_timeout, true)
}

/// 组装 SQLite 受控可写选项：同样禁止 `:memory:` 与 `file:` URI，要求既有普通文件存在。
pub(crate) fn build_sqlite_writable_options(
    file_path: &str,
    busy_timeout: Duration,
) -> Result<SqliteConnectOptions, ConnError> {
    build_sqlite_options_inner(file_path, busy_timeout, false)
}

fn build_sqlite_options_inner(
    file_path: &str,
    busy_timeout: Duration,
    read_only: bool,
) -> Result<SqliteConnectOptions, ConnError> {
    let trimmed = file_path.trim();
    if trimmed.is_empty() {
        return Err(ConnError::InvalidConfig {
            detail: "SQLite 连接缺少 file_path".into(),
        });
    }
    if trimmed.eq_ignore_ascii_case(":memory:") {
        return Err(ConnError::InvalidConfig {
            detail: "SQLite 连接不支持无文件的 :memory: 路径".into(),
        });
    }
    if trimmed.to_ascii_lowercase().starts_with("file:") {
        return Err(ConnError::InvalidConfig {
            detail: "SQLite 连接必须使用本地文件路径，不允许传入 file: URI 覆盖打开标志".into(),
        });
    }
    let path = Path::new(trimmed);
    if !path.is_file() {
        return Err(ConnError::ConnectFailed {
            engine: DbEngine::Sqlite,
            detail: format!("SQLite 数据库文件不存在或不是普通文件：{}", path.display()),
        });
    }
    Ok(SqliteConnectOptions::new()
        .filename(path)
        .read_only(read_only)
        .create_if_missing(false)
        .busy_timeout(busy_timeout))
}

async fn connect_sqlite(
    record: &ConnectionRecord,
    max_conns: u32,
    connect_timeout: Duration,
    idle_timeout: Duration,
    secrets: &[&str],
) -> Result<ReadOnlyDbPool, ConnError> {
    let file_path = record
        .file_path
        .as_deref()
        .ok_or_else(|| ConnError::InvalidConfig {
            detail: "SQLite 连接缺少 file_path".into(),
        })?;
    let opts = build_sqlite_readonly_options(file_path, connect_timeout)?;

    let pool_fut = SqlitePoolOptions::new()
        .max_connections(max_conns)
        .acquire_timeout(connect_timeout)
        .idle_timeout(Some(idle_timeout))
        .connect_with(opts);

    match tokio::time::timeout(connect_timeout, pool_fut).await {
        Ok(Ok(pool)) => Ok(ReadOnlyDbPool::Sqlite(pool)),
        Ok(Err(err)) => Err(map_sqlx_error(
            DbEngine::Sqlite,
            "connect",
            connect_timeout,
            false,
            &err,
            secrets,
        )),
        Err(_) => Err(ConnError::Timeout {
            operation: "connect",
            timeout_ms: duration_to_ms(connect_timeout),
        }),
    }
}

async fn connect_sqlite_writable(
    record: &ConnectionRecord,
    max_conns: u32,
    connect_timeout: Duration,
    idle_timeout: Duration,
    secrets: &[&str],
) -> Result<WritableDbPool, ConnError> {
    let file_path = record
        .file_path
        .as_deref()
        .ok_or_else(|| ConnError::InvalidConfig {
            detail: "SQLite 连接缺少 file_path".into(),
        })?;
    let opts = build_sqlite_writable_options(file_path, connect_timeout)?;

    let pool_fut = SqlitePoolOptions::new()
        .max_connections(max_conns)
        .acquire_timeout(connect_timeout)
        .idle_timeout(Some(idle_timeout))
        .connect_with(opts);

    match tokio::time::timeout(connect_timeout, pool_fut).await {
        Ok(Ok(pool)) => Ok(WritableDbPool::Sqlite(pool)),
        Ok(Err(err)) => Err(map_sqlx_error(
            DbEngine::Sqlite,
            "connect",
            connect_timeout,
            false,
            &err,
            secrets,
        )),
        Err(_) => Err(ConnError::Timeout {
            operation: "connect",
            timeout_ms: duration_to_ms(connect_timeout),
        }),
    }
}

/// 组装 MySQL 结构化连接选项（绝不拼装含明文密码的 DSN 字符串）。
pub(crate) fn build_mysql_connect_options(
    resolved: &ResolvedConnection,
    endpoint_override: Option<&DbEndpointOverride>,
) -> Result<MySqlConnectOptions, ConnError> {
    let (host, port) = match endpoint_override {
        Some(ov) => (ov.host.as_str(), ov.port),
        None => {
            let h = resolved
                .record
                .host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ConnError::InvalidConfig {
                    detail: "MySQL 连接缺少 host".into(),
                })?;
            (h, resolved.record.port.unwrap_or(3306))
        }
    };

    let mut opts = MySqlConnectOptions::new()
        .host(host)
        .port(port)
        .ssl_mode(MySqlSslMode::Preferred);

    if let Some(user) = resolved.record.username.as_deref() {
        opts = opts.username(user);
    }
    if let Some(pwd) = resolved.password.as_ref() {
        opts = opts.password(pwd.expose_secret());
    }
    if let Some(db) = resolved.record.database.as_deref() {
        opts = opts.database(db);
    }

    Ok(opts)
}

async fn connect_mysql(
    resolved: &ResolvedConnection,
    endpoint_override: Option<&DbEndpointOverride>,
    max_conns: u32,
    connect_timeout: Duration,
    idle_timeout: Duration,
    secrets: &[&str],
) -> Result<ReadOnlyDbPool, ConnError> {
    let opts = build_mysql_connect_options(resolved, endpoint_override)?;
    let default_database = resolved.record.database.clone();

    // ADR-001 §2.4：MySQL 每次建连后在会话层强制设置 `SET SESSION TRANSACTION READ ONLY`。
    // 注：MySQL 会话级只读属于辅助防护，生产环境仍应以数据库只读账号作为第一道硬防线。
    let pool_fut = MySqlPoolOptions::new()
        .max_connections(max_conns)
        .acquire_timeout(connect_timeout)
        .idle_timeout(Some(idle_timeout))
        .after_connect(|conn, _meta| {
            Box::pin(async move {
                sqlx::query("SET SESSION TRANSACTION READ ONLY")
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .connect_with(opts);

    match tokio::time::timeout(connect_timeout, pool_fut).await {
        Ok(Ok(pool)) => Ok(ReadOnlyDbPool::Mysql {
            pool,
            default_database,
        }),
        Ok(Err(err)) => Err(map_sqlx_error(
            DbEngine::Mysql,
            "connect",
            connect_timeout,
            false,
            &err,
            secrets,
        )),
        Err(_) => Err(ConnError::Timeout {
            operation: "connect",
            timeout_ms: duration_to_ms(connect_timeout),
        }),
    }
}

async fn connect_mysql_writable(
    resolved: &ResolvedConnection,
    endpoint_override: Option<&DbEndpointOverride>,
    max_conns: u32,
    connect_timeout: Duration,
    idle_timeout: Duration,
    secrets: &[&str],
) -> Result<WritableDbPool, ConnError> {
    let opts = build_mysql_connect_options(resolved, endpoint_override)?;
    let default_database = resolved.record.database.clone();

    let pool_fut = MySqlPoolOptions::new()
        .max_connections(max_conns)
        .acquire_timeout(connect_timeout)
        .idle_timeout(Some(idle_timeout))
        .connect_with(opts);

    match tokio::time::timeout(connect_timeout, pool_fut).await {
        Ok(Ok(pool)) => Ok(WritableDbPool::Mysql {
            pool,
            default_database,
        }),
        Ok(Err(err)) => Err(map_sqlx_error(
            DbEngine::Mysql,
            "connect",
            connect_timeout,
            false,
            &err,
            secrets,
        )),
        Err(_) => Err(ConnError::Timeout {
            operation: "connect",
            timeout_ms: duration_to_ms(connect_timeout),
        }),
    }
}

/// 组装 PostgreSQL 结构化只读连接选项：禁用 `.pgpass` 隐式凭据，并设置 `default_transaction_read_only=on`。
pub(crate) fn build_pg_connect_options(
    resolved: &ResolvedConnection,
    endpoint_override: Option<&DbEndpointOverride>,
    read_only: bool,
) -> Result<PgConnectOptions, ConnError> {
    let (host, port) = match endpoint_override {
        Some(ov) => (ov.host.as_str(), ov.port),
        None => {
            let h = resolved
                .record
                .host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ConnError::InvalidConfig {
                    detail: "PostgreSQL 连接缺少 host".into(),
                })?;
            (h, resolved.record.port.unwrap_or(5432))
        }
    };

    // 使用 new_without_pgpass() 确保凭据严格来自 Vault，不意外读取宿主机 ~/.pgpass。
    let mut opts = PgConnectOptions::new_without_pgpass()
        .host(host)
        .port(port)
        .application_name(if read_only {
            "opskeel-readonly"
        } else {
            "opskeel-write"
        })
        .ssl_mode(PgSslMode::Prefer);

    if read_only {
        opts = opts.options([("default_transaction_read_only", "on")]);
    }

    if let Some(user) = resolved.record.username.as_deref() {
        opts = opts.username(user);
    }
    if let Some(pwd) = resolved.password.as_ref() {
        opts = opts.password(pwd.expose_secret());
    }
    if let Some(db) = resolved.record.database.as_deref() {
        opts = opts.database(db);
    }

    Ok(opts)
}

async fn connect_postgres(
    resolved: &ResolvedConnection,
    endpoint_override: Option<&DbEndpointOverride>,
    max_conns: u32,
    connect_timeout: Duration,
    idle_timeout: Duration,
    secrets: &[&str],
) -> Result<ReadOnlyDbPool, ConnError> {
    let opts = build_pg_connect_options(resolved, endpoint_override, true)?;

    let pool_fut = PgPoolOptions::new()
        .max_connections(max_conns)
        .acquire_timeout(connect_timeout)
        .idle_timeout(Some(idle_timeout))
        .connect_with(opts);

    match tokio::time::timeout(connect_timeout, pool_fut).await {
        Ok(Ok(pool)) => Ok(ReadOnlyDbPool::Postgres(pool)),
        Ok(Err(err)) => Err(map_sqlx_error(
            DbEngine::Postgres,
            "connect",
            connect_timeout,
            false,
            &err,
            secrets,
        )),
        Err(_) => Err(ConnError::Timeout {
            operation: "connect",
            timeout_ms: duration_to_ms(connect_timeout),
        }),
    }
}

async fn connect_postgres_writable(
    resolved: &ResolvedConnection,
    endpoint_override: Option<&DbEndpointOverride>,
    max_conns: u32,
    connect_timeout: Duration,
    idle_timeout: Duration,
    secrets: &[&str],
) -> Result<WritableDbPool, ConnError> {
    let opts = build_pg_connect_options(resolved, endpoint_override, false)?;

    let pool_fut = PgPoolOptions::new()
        .max_connections(max_conns)
        .acquire_timeout(connect_timeout)
        .idle_timeout(Some(idle_timeout))
        .connect_with(opts);

    match tokio::time::timeout(connect_timeout, pool_fut).await {
        Ok(Ok(pool)) => Ok(WritableDbPool::Postgres(pool)),
        Ok(Err(err)) => Err(map_sqlx_error(
            DbEngine::Postgres,
            "connect",
            connect_timeout,
            false,
            &err,
            secrets,
        )),
        Err(_) => Err(ConnError::Timeout {
            operation: "connect",
            timeout_ms: duration_to_ms(connect_timeout),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opskeel_core::Environment;
    use opskeel_vault::{ConnectionKind, SecretString};
    use time::OffsetDateTime;

    fn dummy_record(kind: ConnectionKind) -> ConnectionRecord {
        let now = OffsetDateTime::now_utc();
        ConnectionRecord {
            id: Uuid::now_v7(),
            name: "unit-test".into(),
            kind,
            host: Some("127.0.0.1".into()),
            port: kind.default_port(),
            database: Some("opskeel_test".into()),
            username: Some("test".into()),
            file_path: None,
            ssh_options: None,
            environment: Environment::Test,
            has_secret: true,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn pg_connect_options_enables_default_transaction_read_only() {
        let resolved = ResolvedConnection {
            record: dummy_record(ConnectionKind::Postgres),
            password: Some(SecretString::new("unit-pass-placeholder")),
            ssh_passphrase: None,
            token: None,
        };
        let opts =
            build_pg_connect_options(&resolved, None, true).expect("pg options should build");
        assert_eq!(opts.get_host(), "127.0.0.1");
        assert_eq!(opts.get_port(), 5432);
        assert_eq!(opts.get_username(), "test");
        assert_eq!(opts.get_database(), Some("opskeel_test"));
        assert_eq!(opts.get_application_name(), Some("opskeel-readonly"));
        let pg_opts = opts.get_options().unwrap_or("");
        assert!(
            pg_opts.contains("default_transaction_read_only=on"),
            "PG 连接选项未启用只读：{pg_opts}"
        );
    }

    #[test]
    fn mysql_connect_options_sets_structured_fields() {
        let resolved = ResolvedConnection {
            record: dummy_record(ConnectionKind::Mysql),
            password: Some(SecretString::new("unit-pass-placeholder")),
            ssh_passphrase: None,
            token: None,
        };
        let opts =
            build_mysql_connect_options(&resolved, None).expect("mysql options should build");
        assert_eq!(opts.get_host(), "127.0.0.1");
        assert_eq!(opts.get_port(), 3306);
        assert_eq!(opts.get_username(), "test");
        assert_eq!(opts.get_database(), Some("opskeel_test"));
        assert!(matches!(opts.get_ssl_mode(), MySqlSslMode::Preferred));
    }

    #[test]
    fn sqlite_rejects_file_uri_and_memory_paths() {
        assert!(matches!(
            build_sqlite_readonly_options("file:/tmp/opskeel.db?mode=rwc", Duration::from_secs(1)),
            Err(ConnError::InvalidConfig { .. })
        ));
        assert!(matches!(
            build_sqlite_readonly_options(":memory:", Duration::from_secs(1)),
            Err(ConnError::InvalidConfig { .. })
        ));
    }
}
