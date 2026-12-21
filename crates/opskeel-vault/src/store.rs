//! 本地 SQLite 连接元数据存储与环境标签权限守卫（契约 §5.2、§11；ADR-001 §2.2）。
//!
//! 安全约束：
//! - SQLite 仅保存非敏感连接元数据与 `has_secret` 布尔标记，**严禁保存明文凭据**；
//! - 新建连接固定默认 `Environment::Unknown`（按生产判定）；
//! - 修改环境标签（`set_environment`、`batch_set_environment`、`batch_set_environment_uniform`
//!   及 `preview_environment_changes`）强制校验 `&Principal`，**仅允许 `Principal::Human`**，
//!   内置 Agent / ACP Agent / MCP Client / CLI（无论是否带 tty）一律硬拒绝；
//! - 批量标注与降级在事务内原子执行并返回完整受影响连接变更清单。

use std::borrow::Cow;
use std::collections::HashSet;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use opskeel_core::{ConnectionRef, Environment, Principal, Uuid};
use sqlx::migrate::{Migration, MigrationType, Migrator};
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteRow,
    SqliteSynchronous,
};
use sqlx::{Row, SqlSafeStr};
use tokio::sync::Mutex;

use crate::connection::{
    ConnectionKind, ConnectionRecord, ConnectionSummary, EnvironmentChangeItem,
    EnvironmentChangePlan, NewConnection, SshOptions, UpdateConnection, env_as_str, format_ts,
    normalize_required_name, now_utc_micros, parse_env, parse_ts, trim_opt, validate_kind_fields,
};
use crate::error::VaultError;

/// 嵌入的 SQLite 迁移脚本（不依赖外部 sqlx-cli）。
const MIGRATIONS: &[(i64, &str, &str)] = &[(
    20261221000001,
    "connections",
    include_str!("../migrations/20261221000001_connections.sql"),
)];

fn migrator() -> Migrator {
    Migrator::with_migrations(
        MIGRATIONS
            .iter()
            .map(|(version, desc, sql)| {
                Migration::new(
                    *version,
                    Cow::Borrowed(*desc),
                    MigrationType::Simple,
                    sql.into_sql_str(),
                    false,
                )
            })
            .collect(),
    )
}

const SELECT_COLUMNS: &str = "id, name, kind, host, port, database_name, username, file_path, \
    ssh_options_json, environment, has_secret, created_at, updated_at";

/// 打开本地连接元数据 SQLite 库的选项。
#[derive(Debug, Clone)]
pub struct ConnectionStoreOptions {
    /// 写锁等待超时，默认 5 秒。
    pub busy_timeout: Duration,
    /// 连接池上限，默认 4。
    pub max_connections: u32,
}

impl Default for ConnectionStoreOptions {
    fn default() -> Self {
        Self {
            busy_timeout: Duration::from_secs(5),
            max_connections: 4,
        }
    }
}

/// 权限守卫：仅允许桌面端人工主体（`Principal::Human`）修改连接环境标签（ADR-001 §2.2）。
///
/// 所有自动主体（`BuiltinAgent`、`AcpAgent`、`McpClient`、`Cli` 含 tty/notty）一律硬拒绝，
/// 防止自动主体将生产/未标注连接自降级为 dev/test 以绕过只读与审批保护。
pub fn ensure_human_for_environment_change(principal: &Principal) -> Result<(), VaultError> {
    if !principal.is_automated() {
        return Ok(());
    }
    Err(VaultError::PermissionDenied {
        principal_kind: principal.kind().to_owned(),
        reason: "仅允许桌面端人工主体（Principal::Human）修改连接环境标签，已拒绝自动主体操作"
            .into(),
    })
}

/// 本地 SQLite 连接元数据存储。
#[derive(Debug)]
pub struct ConnectionStore {
    pool: SqlitePool,
    write_lock: Mutex<()>,
}

impl ConnectionStore {
    /// 打开（不存在则创建）本地连接元数据 SQLite 库并执行嵌入迁移。
    pub async fn open(path: impl AsRef<Path>) -> Result<Self, VaultError> {
        Self::open_with(path, ConnectionStoreOptions::default()).await
    }

    /// 按自定义选项打开连接元数据 SQLite 库。
    pub async fn open_with(
        path: impl AsRef<Path>,
        options: ConnectionStoreOptions,
    ) -> Result<Self, VaultError> {
        let connect = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .foreign_keys(true)
            .busy_timeout(options.busy_timeout);
        let pool = SqlitePoolOptions::new()
            .max_connections(options.max_connections.max(1))
            .connect_with(connect)
            .await?;
        Self::init(pool).await
    }

    /// 打开内存 SQLite 库（用于测试与临时场景）。
    pub async fn open_in_memory() -> Result<Self, VaultError> {
        let connect = SqliteConnectOptions::from_str("sqlite::memory:")?.foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .min_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .connect_with(connect)
            .await?;
        Self::init(pool).await
    }

    async fn init(pool: SqlitePool) -> Result<Self, VaultError> {
        migrator().run(&pool).await?;
        Ok(Self {
            pool,
            write_lock: Mutex::new(()),
        })
    }

    /// 关闭数据库连接池。
    pub async fn close(&self) {
        self.pool.close().await;
    }

    /// 新建连接元数据记录：固定初始化 `environment = Environment::Unknown`、`has_secret = false`。
    pub async fn create_connection(
        &self,
        input: NewConnection,
    ) -> Result<ConnectionRecord, VaultError> {
        let normalized = input.validate_and_normalize()?;
        let record = build_new_record(normalized)?;
        let _guard = self.write_lock.lock().await;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        insert_record(&mut tx, &record).await?;
        tx.commit().await?;
        Ok(record)
    }

    /// 在单个原子事务内批量新建连接（均默认 `Environment::Unknown`、`has_secret = false`）。
    ///
    /// 若批次内存在重复名称或任意一条参数不合法 / 与库内名称冲突，整批回滚。
    pub async fn create_connections_batch(
        &self,
        inputs: Vec<NewConnection>,
    ) -> Result<Vec<ConnectionRecord>, VaultError> {
        if inputs.is_empty() {
            return Ok(Vec::new());
        }
        let mut seen_names = HashSet::with_capacity(inputs.len());
        let mut records = Vec::with_capacity(inputs.len());
        for input in inputs {
            let normalized = input.validate_and_normalize()?;
            if !seen_names.insert(normalized.name.clone()) {
                return Err(VaultError::DuplicateName {
                    name: normalized.name,
                });
            }
            records.push(build_new_record(normalized)?);
        }

        let _guard = self.write_lock.lock().await;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        for record in &records {
            insert_record(&mut tx, record).await?;
        }
        tx.commit().await?;
        Ok(records)
    }

    /// 按 [`ConnectionRef`] 读取完整非敏感连接记录。
    pub async fn get_connection(
        &self,
        conn: ConnectionRef,
    ) -> Result<ConnectionRecord, VaultError> {
        let sql = format!("SELECT {SELECT_COLUMNS} FROM connections WHERE id = ?");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(conn.id.to_string())
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(row) => decode_row(&row),
            None => Err(VaultError::ConnectionNotFound { id: conn.id }),
        }
    }

    /// 按连接名称查找记录。
    pub async fn find_by_name(&self, name: &str) -> Result<Option<ConnectionRecord>, VaultError> {
        let sql = format!("SELECT {SELECT_COLUMNS} FROM connections WHERE name = ?");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(name)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(decode_row).transpose()
    }

    /// 供 `opskeel-dispatch` 解析目标连接的真实环境标签（契约 §4 第 3 步）。
    pub async fn resolve_environment(
        &self,
        conn: ConnectionRef,
    ) -> Result<Environment, VaultError> {
        let row: Option<(String,)> =
            sqlx::query_as("SELECT environment FROM connections WHERE id = ?")
                .bind(conn.id.to_string())
                .fetch_optional(&self.pool)
                .await?;
        match row {
            Some((raw,)) => parse_env(&raw).ok_or_else(|| VaultError::CorruptRecord {
                id: conn.id.to_string(),
                detail: format!("非法的 environment 取值：{raw}"),
            }),
            None => Err(VaultError::ConnectionNotFound { id: conn.id }),
        }
    }

    /// 列出全部连接元数据（按名称升序）。
    pub async fn list_connections(&self) -> Result<Vec<ConnectionRecord>, VaultError> {
        let sql = format!("SELECT {SELECT_COLUMNS} FROM connections ORDER BY name ASC, id ASC");
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(decode_row).collect()
    }

    /// 列出全部连接的安全摘要视图（供 GUI / 内置 Agent / MCP / CLI 使用，不含凭据）。
    pub async fn list_summaries(&self) -> Result<Vec<ConnectionSummary>, VaultError> {
        Ok(self
            .list_connections()
            .await?
            .iter()
            .map(ConnectionRecord::to_summary)
            .collect())
    }

    /// 获取单个连接的安全摘要视图。
    pub async fn get_summary(&self, conn: ConnectionRef) -> Result<ConnectionSummary, VaultError> {
        Ok(self.get_connection(conn).await?.to_summary())
    }

    /// 更新非敏感连接参数（严禁经本接口修改 `environment` 或 `has_secret`）。
    pub async fn update_connection(
        &self,
        conn: ConnectionRef,
        patch: UpdateConnection,
    ) -> Result<ConnectionRecord, VaultError> {
        let _guard = self.write_lock.lock().await;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let mut record = fetch_in_tx(&mut tx, conn).await?;

        if let Some(new_name) = patch.name {
            record.name = normalize_required_name(&new_name)?;
        }
        if let Some(new_host) = patch.host {
            record.host = trim_opt(new_host);
        }
        if let Some(new_port) = patch.port {
            record.port = new_port;
        }
        if let Some(new_db) = patch.database {
            record.database = trim_opt(new_db);
        }
        if let Some(new_user) = patch.username {
            record.username = trim_opt(new_user);
        }
        if let Some(new_path) = patch.file_path {
            record.file_path = trim_opt(new_path);
        }
        if let Some(new_ssh) = patch.ssh_options {
            record.ssh_options = new_ssh;
        }

        validate_kind_fields(
            record.kind,
            record.host.as_deref(),
            record.port,
            record.database.as_deref(),
            record.username.as_deref(),
            record.file_path.as_deref(),
            record.ssh_options.as_ref(),
        )?;

        record.updated_at = now_utc_micros();
        let ssh_json = serialize_ssh_options(record.ssh_options.as_ref())?;
        let updated_ts = format_ts(record.updated_at)?;

        let res = sqlx::query(
            "UPDATE connections \
             SET name = ?, host = ?, port = ?, database_name = ?, username = ?, \
                 file_path = ?, ssh_options_json = ?, updated_at = ? \
             WHERE id = ?",
        )
        .bind(&record.name)
        .bind(&record.host)
        .bind(record.port.map(i64::from))
        .bind(&record.database)
        .bind(&record.username)
        .bind(&record.file_path)
        .bind(&ssh_json)
        .bind(&updated_ts)
        .bind(record.id.to_string())
        .execute(&mut *tx)
        .await;

        if let Err(err) = res {
            return Err(map_db_write_error(err, &record.name));
        }

        tx.commit().await?;
        Ok(record)
    }

    /// 同步连接是否已保存凭据的布尔状态（不接触明文凭据）。
    pub async fn set_has_secret(
        &self,
        conn: ConnectionRef,
        has_secret: bool,
    ) -> Result<ConnectionRecord, VaultError> {
        let _guard = self.write_lock.lock().await;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let mut record = fetch_in_tx(&mut tx, conn).await?;
        record.has_secret = has_secret;
        record.updated_at = now_utc_micros();
        let updated_ts = format_ts(record.updated_at)?;

        sqlx::query("UPDATE connections SET has_secret = ?, updated_at = ? WHERE id = ?")
            .bind(i64::from(has_secret))
            .bind(&updated_ts)
            .bind(record.id.to_string())
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;
        Ok(record)
    }

    /// 删除连接元数据记录；存在并删除返回 `Ok(true)`，不存在返回 `Ok(false)`。
    pub async fn delete_connection(&self, conn: ConnectionRef) -> Result<bool, VaultError> {
        let _guard = self.write_lock.lock().await;
        let result = sqlx::query("DELETE FROM connections WHERE id = ?")
            .bind(conn.id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// 预演环境标签变更清单（只读、不改库），供桌面端二次确认展示（ADR-001 §2.2）。
    ///
    /// 同样强制要求 `Principal::Human`。
    pub async fn preview_environment_changes(
        &self,
        principal: &Principal,
        updates: &[(ConnectionRef, Environment)],
    ) -> Result<EnvironmentChangePlan, VaultError> {
        ensure_human_for_environment_change(principal)?;
        validate_no_duplicate_targets(updates)?;
        let mut items = Vec::with_capacity(updates.len());
        for &(conn, target) in updates {
            let record = self.get_connection(conn).await?;
            items.push(EnvironmentChangeItem::from_record(&record, target));
        }
        Ok(EnvironmentChangePlan::from_items(items))
    }

    /// 修改单个连接的环境标签，返回变更明细供上层审计留痕（ADR-001 §2.2）。
    ///
    /// 强制权限守卫：**仅 `Principal::Human` 可调用**；所有自动主体一律硬拒绝且不触碰数据库。
    pub async fn set_environment(
        &self,
        principal: &Principal,
        conn: ConnectionRef,
        target: Environment,
    ) -> Result<EnvironmentChangeItem, VaultError> {
        ensure_human_for_environment_change(principal)?;
        let plan = self
            .batch_set_environment(principal, &[(conn, target)])
            .await?;
        plan.items
            .into_iter()
            .next()
            .ok_or(VaultError::ConnectionNotFound { id: conn.id })
    }

    /// 原子批量修改多个连接的环境标签，返回完整受影响连接变更清单（ADR-001 §2.2）。
    ///
    /// - 强制权限守卫：**仅 `Principal::Human` 可调用**；
    /// - 批次内禁止重复连接 id；
    /// - 任一连接不存在时整批回滚，不留半截状态；
    /// - 返回清单完整标注每条连接的 `from` → `to`、`changed`、`is_downgrade` 与 `leaves_prod_protection`。
    pub async fn batch_set_environment(
        &self,
        principal: &Principal,
        updates: &[(ConnectionRef, Environment)],
    ) -> Result<EnvironmentChangePlan, VaultError> {
        ensure_human_for_environment_change(principal)?;
        validate_no_duplicate_targets(updates)?;

        if updates.is_empty() {
            return Ok(EnvironmentChangePlan::from_items(Vec::new()));
        }

        let _guard = self.write_lock.lock().await;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let now = now_utc_micros();
        let updated_ts = format_ts(now)?;

        let mut items = Vec::with_capacity(updates.len());
        for &(conn, target) in updates {
            let record = fetch_in_tx(&mut tx, conn).await?;
            let item = EnvironmentChangeItem::from_record(&record, target);
            if item.changed {
                sqlx::query("UPDATE connections SET environment = ?, updated_at = ? WHERE id = ?")
                    .bind(env_as_str(target))
                    .bind(&updated_ts)
                    .bind(conn.id.to_string())
                    .execute(&mut *tx)
                    .await?;
            }
            items.push(item);
        }

        tx.commit().await?;
        Ok(EnvironmentChangePlan::from_items(items))
    }

    /// 便捷方法：将一组连接统一标注为同一目标环境，仍强制 `Principal::Human` 与原子事务。
    pub async fn batch_set_environment_uniform(
        &self,
        principal: &Principal,
        conns: &[ConnectionRef],
        target: Environment,
    ) -> Result<EnvironmentChangePlan, VaultError> {
        let updates: Vec<(ConnectionRef, Environment)> =
            conns.iter().map(|&c| (c, target)).collect();
        self.batch_set_environment(principal, &updates).await
    }
}

fn validate_no_duplicate_targets(
    updates: &[(ConnectionRef, Environment)],
) -> Result<(), VaultError> {
    let mut seen = HashSet::with_capacity(updates.len());
    for &(conn, _) in updates {
        if !seen.insert(conn.id) {
            return Err(VaultError::InvalidInput(format!(
                "批量环境变更包含重复的连接 id：{}",
                conn.id
            )));
        }
    }
    Ok(())
}

fn build_new_record(normalized: NewConnection) -> Result<ConnectionRecord, VaultError> {
    let now = now_utc_micros();
    // 校验时间戳可格式化
    let _ = format_ts(now)?;
    Ok(ConnectionRecord {
        id: Uuid::now_v7(),
        name: normalized.name,
        kind: normalized.kind,
        host: normalized.host,
        port: normalized.port,
        database: normalized.database,
        username: normalized.username,
        file_path: normalized.file_path,
        ssh_options: normalized.ssh_options,
        environment: Environment::Unknown,
        has_secret: false,
        created_at: now,
        updated_at: now,
    })
}

async fn insert_record(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    record: &ConnectionRecord,
) -> Result<(), VaultError> {
    let ssh_json = serialize_ssh_options(record.ssh_options.as_ref())?;
    let created_ts = format_ts(record.created_at)?;
    let updated_ts = format_ts(record.updated_at)?;

    let res = sqlx::query(
        "INSERT INTO connections ( \
            id, name, kind, host, port, database_name, username, file_path, \
            ssh_options_json, environment, has_secret, created_at, updated_at \
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(record.id.to_string())
    .bind(&record.name)
    .bind(record.kind.as_str())
    .bind(&record.host)
    .bind(record.port.map(i64::from))
    .bind(&record.database)
    .bind(&record.username)
    .bind(&record.file_path)
    .bind(&ssh_json)
    .bind(env_as_str(record.environment))
    .bind(i64::from(record.has_secret))
    .bind(&created_ts)
    .bind(&updated_ts)
    .execute(&mut **tx)
    .await;

    if let Err(err) = res {
        return Err(map_db_write_error(err, &record.name));
    }
    Ok(())
}

async fn fetch_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    conn: ConnectionRef,
) -> Result<ConnectionRecord, VaultError> {
    let sql = format!("SELECT {SELECT_COLUMNS} FROM connections WHERE id = ?");
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(conn.id.to_string())
        .fetch_optional(&mut **tx)
        .await?;
    match row {
        Some(row) => decode_row(&row),
        None => Err(VaultError::ConnectionNotFound { id: conn.id }),
    }
}

fn serialize_ssh_options(opts: Option<&SshOptions>) -> Result<Option<String>, VaultError> {
    match opts {
        None => Ok(None),
        Some(o) => serde_json::to_string(o)
            .map(Some)
            .map_err(|e| VaultError::InvalidInput(format!("ssh_options 序列化失败：{e}"))),
    }
}

fn map_db_write_error(err: sqlx::Error, name: &str) -> VaultError {
    if let sqlx::Error::Database(ref db_err) = err
        && db_err.is_unique_violation()
    {
        return VaultError::DuplicateName {
            name: name.to_owned(),
        };
    }
    VaultError::Database(err)
}

fn decode_row(row: &SqliteRow) -> Result<ConnectionRecord, VaultError> {
    let id_str: String = row.try_get("id")?;
    let id = Uuid::parse_str(&id_str).map_err(|e| VaultError::CorruptRecord {
        id: id_str.clone(),
        detail: format!("非法 UUID：{e}"),
    })?;
    let name: String = row.try_get("name")?;
    let kind_str: String = row.try_get("kind")?;
    let kind = ConnectionKind::parse(&kind_str).ok_or_else(|| VaultError::CorruptRecord {
        id: id_str.clone(),
        detail: format!("非法的 kind 取值：{kind_str}"),
    })?;
    let host: Option<String> = row.try_get("host")?;
    let port_i64: Option<i64> = row.try_get("port")?;
    let port = match port_i64 {
        None => None,
        Some(p) => {
            let p_u16 = u16::try_from(p).map_err(|_| VaultError::CorruptRecord {
                id: id_str.clone(),
                detail: format!("非法的端口数值：{p}"),
            })?;
            if p_u16 == 0 {
                return Err(VaultError::CorruptRecord {
                    id: id_str.clone(),
                    detail: "端口号不能为 0".into(),
                });
            }
            Some(p_u16)
        }
    };
    let database: Option<String> = row.try_get("database_name")?;
    let username: Option<String> = row.try_get("username")?;
    let file_path: Option<String> = row.try_get("file_path")?;
    let ssh_json: Option<String> = row.try_get("ssh_options_json")?;
    let ssh_options: Option<SshOptions> = match ssh_json {
        None => None,
        Some(text) => Some(
            serde_json::from_str(&text).map_err(|e| VaultError::CorruptRecord {
                id: id_str.clone(),
                detail: format!("ssh_options_json 解析失败：{e}"),
            })?,
        ),
    };
    let env_str: String = row.try_get("environment")?;
    let environment = parse_env(&env_str).ok_or_else(|| VaultError::CorruptRecord {
        id: id_str.clone(),
        detail: format!("非法的 environment 取值：{env_str}"),
    })?;
    let has_secret_int: i64 = row.try_get("has_secret")?;
    let has_secret = match has_secret_int {
        0 => false,
        1 => true,
        other => {
            return Err(VaultError::CorruptRecord {
                id: id_str.clone(),
                detail: format!("非法的 has_secret 取值：{other}"),
            });
        }
    };
    let created_str: String = row.try_get("created_at")?;
    let created_at = parse_ts(&created_str).ok_or_else(|| VaultError::CorruptRecord {
        id: id_str.clone(),
        detail: format!("非法的 created_at 时间戳：{created_str}"),
    })?;
    let updated_str: String = row.try_get("updated_at")?;
    let updated_at = parse_ts(&updated_str).ok_or_else(|| VaultError::CorruptRecord {
        id: id_str.clone(),
        detail: format!("非法的 updated_at 时间戳：{updated_str}"),
    })?;

    Ok(ConnectionRecord {
        id,
        name,
        kind,
        host,
        port,
        database,
        username,
        file_path,
        ssh_options,
        environment,
        has_secret,
        created_at,
        updated_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn human() -> Principal {
        Principal::Human {
            device: "macbook-pro".into(),
        }
    }

    #[tokio::test]
    async fn create_get_update_delete_connection_roundtrip() {
        let store = ConnectionStore::open_in_memory().await.unwrap();

        let mut pg = NewConnection::network(
            "orders-pg",
            ConnectionKind::Postgres,
            "127.0.0.1",
            Some(5432),
        );
        pg.database = Some("orders".into());
        pg.username = Some("readonly_user".into());

        let created = store.create_connection(pg).await.unwrap();
        assert_eq!(created.id.get_version_num(), 7);
        assert_eq!(created.environment, Environment::Unknown);
        assert_eq!(created.effective_environment(), Environment::Prod);
        assert!(!created.has_secret);

        let fetched = store
            .get_connection(created.connection_ref())
            .await
            .unwrap();
        assert_eq!(fetched, created);

        let summary = store.get_summary(created.connection_ref()).await.unwrap();
        assert_eq!(summary.connection_ref, created.connection_ref());
        assert_eq!(summary.environment, Environment::Unknown);
        assert_eq!(summary.effective_environment, Environment::Prod);
        assert_eq!(summary.target_hint.as_deref(), Some("127.0.0.1:5432"));

        let updated = store
            .update_connection(
                created.connection_ref(),
                UpdateConnection {
                    port: Some(Some(15432)),
                    database: Some(Some("orders_v2".into())),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(updated.port, Some(15432));
        assert_eq!(updated.database.as_deref(), Some("orders_v2"));
        assert_eq!(updated.environment, Environment::Unknown);

        assert!(
            store
                .delete_connection(created.connection_ref())
                .await
                .unwrap()
        );
        assert!(
            !store
                .delete_connection(created.connection_ref())
                .await
                .unwrap()
        );
        assert!(matches!(
            store.get_connection(created.connection_ref()).await,
            Err(VaultError::ConnectionNotFound { .. })
        ));
    }

    #[tokio::test]
    async fn duplicate_name_is_rejected() {
        let store = ConnectionStore::open_in_memory().await.unwrap();
        store
            .create_connection(NewConnection::sqlite("dup-db", "/tmp/a.db"))
            .await
            .unwrap();
        let err = store
            .create_connection(NewConnection::sqlite("dup-db", "/tmp/b.db"))
            .await
            .unwrap_err();
        assert!(matches!(err, VaultError::DuplicateName { name } if name == "dup-db"));
    }

    #[tokio::test]
    async fn batch_set_environment_is_atomic_on_missing_connection() {
        let store = ConnectionStore::open_in_memory().await.unwrap();
        let c1 = store
            .create_connection(NewConnection::sqlite("db-1", "/tmp/db1.sqlite"))
            .await
            .unwrap();
        let missing = ConnectionRef::generate();

        let err = store
            .batch_set_environment(
                &human(),
                &[
                    (c1.connection_ref(), Environment::Dev),
                    (missing, Environment::Test),
                ],
            )
            .await
            .unwrap_err();
        assert!(matches!(err, VaultError::ConnectionNotFound { id } if id == missing.id));
        // 回滚后 c1 仍保持 Unknown
        assert_eq!(
            store
                .resolve_environment(c1.connection_ref())
                .await
                .unwrap(),
            Environment::Unknown
        );
    }
}
