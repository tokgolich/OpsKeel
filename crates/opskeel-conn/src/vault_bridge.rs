//! 私有 Vault 桥接层：将 `Vault<S>` 类型擦除，使 `DbConnectionManager`、
//! `RedisConnectionManager` 与 `SshConnectionManager` 不向 `opskeel-caps` 暴露任何泛型凭据存储类型。
//!
//! 安全约束（契约 §2、§11）：
//! - 上层 crate 仅持有连接管理器实例，无法访问 `SecretStore` 或凭据查询接口；
//! - `resolve_for_connect` 仅在建连最小局部作用域内被连接层内部调用，随后立即丢弃明文。

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;

use opskeel_core::{ConnectionRef, Environment, Uuid};
use opskeel_vault::{
    ConnectionKind, ConnectionRecord, ConnectionSummary, ResolvedConnection, SecretStore, Vault,
    VaultError,
};
use time::OffsetDateTime;

/// 内部异步 trait 返回值类型别名（避免在连接层引入额外 proc-macro 依赖）。
pub(crate) type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// 私有 Vault 桥接 trait：供 DB / Redis / SSH 连接管理器共享。
pub(crate) trait VaultBridge: Send + Sync {
    fn list_summaries(&self) -> BoxFuture<'_, Result<Vec<ConnectionSummary>, VaultError>>;
    fn list_connections(&self) -> BoxFuture<'_, Result<Vec<ConnectionRecord>, VaultError>>;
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

    fn list_connections(&self) -> BoxFuture<'_, Result<Vec<ConnectionRecord>, VaultError>> {
        Box::pin(Vault::list_connections(self))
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

/// 收集 [`ResolvedConnection`] 中的全部非空明文切片，仅供建连报错时的兜底脱敏清洗；
/// 调用方必须在作用域结束前随 `resolved` 一并立即 `drop`。
pub(crate) fn collect_secret_slices(resolved: &ResolvedConnection) -> Vec<&str> {
    let mut out = Vec::new();
    if let Some(p) = resolved.password.as_ref()
        && !p.is_empty()
    {
        out.push(p.expose_secret());
    }
    if let Some(p) = resolved.ssh_passphrase.as_ref()
        && !p.is_empty()
    {
        out.push(p.expose_secret());
    }
    if let Some(t) = resolved.token.as_ref()
        && !t.is_empty()
    {
        out.push(t.expose_secret());
    }
    out
}

/// 本地 SQLite 连接条目（不含任何凭据，供无需直接依赖 `opskeel-vault` 的调用方或集成测试构造管理器）。
///
/// 建连时仍完全经过路径安全校验（禁止 `:memory:` 与 `file:` URI、要求普通文件存在）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSqliteEntry {
    /// 连接引用（UUID v7）。
    pub connection_ref: ConnectionRef,
    /// 连接名称。
    pub name: String,
    /// 环境标签。
    pub environment: Environment,
    /// 本地 SQLite 数据库文件路径。
    pub file_path: PathBuf,
}

impl LocalSqliteEntry {
    /// 构造本地 SQLite 连接条目。
    pub fn new(
        connection_ref: ConnectionRef,
        name: impl Into<String>,
        environment: Environment,
        file_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            connection_ref,
            name: name.into(),
            environment,
            file_path: file_path.into(),
        }
    }
}

/// 仅供 `DbConnectionManager::from_local_sqlite` 使用的静态本地 SQLite 桥接实现（绝不含凭据）。
pub(crate) struct StaticSqliteVaultBridge {
    ordered: Vec<ConnectionRecord>,
    by_id: HashMap<Uuid, ConnectionRecord>,
}

impl StaticSqliteVaultBridge {
    pub(crate) fn from_entries(entries: impl IntoIterator<Item = LocalSqliteEntry>) -> Self {
        let now = OffsetDateTime::now_utc();
        let mut ordered: Vec<ConnectionRecord> = Vec::new();
        let mut by_id = HashMap::new();
        for entry in entries {
            let file_path = entry.file_path.to_str().map(str::to_owned);
            let record = ConnectionRecord {
                id: entry.connection_ref.id,
                name: entry.name,
                kind: ConnectionKind::Sqlite,
                host: None,
                port: None,
                database: None,
                username: None,
                file_path,
                ssh_options: None,
                environment: entry.environment,
                has_secret: false,
                created_at: now,
                updated_at: now,
            };
            if let Some(existing) = ordered.iter_mut().find(|r| r.id == record.id) {
                *existing = record.clone();
            } else {
                ordered.push(record.clone());
            }
            by_id.insert(record.id, record);
        }
        Self { ordered, by_id }
    }
}

impl VaultBridge for StaticSqliteVaultBridge {
    fn list_summaries(&self) -> BoxFuture<'_, Result<Vec<ConnectionSummary>, VaultError>> {
        let summaries = self
            .ordered
            .iter()
            .map(ConnectionRecord::to_summary)
            .collect();
        Box::pin(async move { Ok(summaries) })
    }

    fn list_connections(&self) -> BoxFuture<'_, Result<Vec<ConnectionRecord>, VaultError>> {
        let all = self.ordered.clone();
        Box::pin(async move { Ok(all) })
    }

    fn get_summary(
        &self,
        conn: ConnectionRef,
    ) -> BoxFuture<'_, Result<ConnectionSummary, VaultError>> {
        let res = self
            .by_id
            .get(&conn.id)
            .map(ConnectionRecord::to_summary)
            .ok_or(VaultError::ConnectionNotFound { id: conn.id });
        Box::pin(async move { res })
    }

    fn get_connection(
        &self,
        conn: ConnectionRef,
    ) -> BoxFuture<'_, Result<ConnectionRecord, VaultError>> {
        let res = self
            .by_id
            .get(&conn.id)
            .cloned()
            .ok_or(VaultError::ConnectionNotFound { id: conn.id });
        Box::pin(async move { res })
    }

    fn resolve_for_connect(
        &self,
        conn: ConnectionRef,
    ) -> BoxFuture<'_, Result<ResolvedConnection, VaultError>> {
        let res = self
            .by_id
            .get(&conn.id)
            .cloned()
            .map(|record| ResolvedConnection {
                record,
                password: None,
                ssh_passphrase: None,
                token: None,
            })
            .ok_or(VaultError::ConnectionNotFound { id: conn.id });
        Box::pin(async move { res })
    }
}
