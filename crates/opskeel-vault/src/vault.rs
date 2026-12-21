//! 顶层 [`Vault`] 门面：协调连接元数据存储（SQLite）与凭据隔离存储（系统钥匙串或内存测试实现）。
//!
//! - 供 `opskeel-conn` 通过 [`Vault::resolve_for_connect`] 在建连瞬时取得元数据与 [`SecretString`]；
//! - 供 `opskeel-dispatch` 通过 [`Vault::resolve_environment`] 与 [`Vault::list_summaries`] 读取只读元数据与安全摘要；
//! - 写凭据、删凭据、删连接时自动维护 `has_secret` 标记并清理关联钥匙串条目，避免孤立凭据。

use std::path::Path;

use opskeel_core::{ConnectionRef, Environment, Principal};

use crate::connection::{
    ConnectionRecord, ConnectionSummary, EnvironmentChangeItem, EnvironmentChangePlan,
    NewConnection, ResolvedConnection, UpdateConnection,
};
use crate::error::VaultError;
use crate::secret::{
    InMemorySecretStore, KeyringSecretStore, SecretKind, SecretStore, SecretString,
};
use crate::ssh_config::SshConfigEntry;
use crate::store::{ConnectionStore, ConnectionStoreOptions};

/// 组合连接元数据存储与凭据隔离存储的统一入口。
#[derive(Debug)]
pub struct Vault<S: SecretStore = KeyringSecretStore> {
    connections: ConnectionStore,
    secrets: S,
}

impl Vault<KeyringSecretStore> {
    /// 打开本地连接元数据 SQLite 库并绑定操作系统钥匙串。
    pub async fn open(db_path: impl AsRef<Path>) -> Result<Self, VaultError> {
        let connections = ConnectionStore::open(db_path).await?;
        Ok(Self {
            connections,
            secrets: KeyringSecretStore::new(),
        })
    }

    /// 按自定义数据库选项与钥匙串服务名打开 Vault。
    pub async fn open_with_options(
        db_path: impl AsRef<Path>,
        store_options: ConnectionStoreOptions,
        keyring_service: impl Into<String>,
    ) -> Result<Self, VaultError> {
        let secrets = KeyringSecretStore::with_service(keyring_service)?;
        let connections = ConnectionStore::open_with(db_path, store_options).await?;
        Ok(Self {
            connections,
            secrets,
        })
    }
}

impl Vault<InMemorySecretStore> {
    /// 创建纯内存 Vault（内存 SQLite + 内存凭据存储），专用于测试与无头 CI。
    pub async fn open_in_memory() -> Result<Self, VaultError> {
        let connections = ConnectionStore::open_in_memory().await?;
        Ok(Self {
            connections,
            secrets: InMemorySecretStore::new(),
        })
    }
}

impl<S: SecretStore> Vault<S> {
    /// 由已打开的 [`ConnectionStore`] 与自定义 [`SecretStore`] 组装 Vault。
    pub fn new(connections: ConnectionStore, secrets: S) -> Self {
        Self {
            connections,
            secrets,
        }
    }

    /// 打开本地 SQLite 连接库并绑定指定 [`SecretStore`] 实现（例如持久化 SQLite + 内存凭据测试）。
    pub async fn open_with_secrets(
        db_path: impl AsRef<Path>,
        secrets: S,
    ) -> Result<Self, VaultError> {
        let connections = ConnectionStore::open(db_path).await?;
        Ok(Self {
            connections,
            secrets,
        })
    }

    /// 访问底层连接元数据存储。
    pub fn connections(&self) -> &ConnectionStore {
        &self.connections
    }

    /// 访问底层凭据隔离存储。
    pub fn secrets(&self) -> &S {
        &self.secrets
    }

    /// 关闭底层数据库连接池。
    pub async fn close(&self) {
        self.connections.close().await;
    }

    /// 创建连接并可选保存主登录密码到凭据存储。
    ///
    /// 若写入凭据失败，自动回滚删除新建的 SQLite 元数据记录，不留半截状态；
    /// 密码绝不会进入 SQLite。
    pub async fn create_connection(
        &self,
        input: NewConnection,
        password: Option<&SecretString>,
    ) -> Result<ConnectionRecord, VaultError> {
        let record = self.connections.create_connection(input).await?;
        if let Some(pwd) = password {
            let conn_ref = record.connection_ref();
            if let Err(err) = self.secrets.set_password(conn_ref, pwd) {
                let _ = self.connections.delete_connection(conn_ref).await;
                return Err(err);
            }
            return self.connections.set_has_secret(conn_ref, true).await;
        }
        Ok(record)
    }

    /// 为既有连接写入指定槽位的凭据并同步 `has_secret = true`。
    pub async fn set_secret(
        &self,
        conn: ConnectionRef,
        kind: SecretKind,
        secret: &SecretString,
    ) -> Result<ConnectionRecord, VaultError> {
        let _ = self.connections.get_connection(conn).await?;
        self.secrets.set_secret(conn, kind, secret)?;
        self.connections.set_has_secret(conn, true).await
    }

    /// 删除既有连接指定槽位的凭据并同步更新 `has_secret`。
    pub async fn delete_secret(
        &self,
        conn: ConnectionRef,
        kind: SecretKind,
    ) -> Result<ConnectionRecord, VaultError> {
        let _ = self.connections.get_connection(conn).await?;
        let _ = self.secrets.delete_secret(conn, kind)?;
        let still_has = self.secrets.has_any_secret(conn)?;
        self.connections.set_has_secret(conn, still_has).await
    }

    /// 删除连接：先清理关联凭据，再删除 SQLite 元数据记录。
    pub async fn delete_connection(&self, conn: ConnectionRef) -> Result<bool, VaultError> {
        let _ = self.secrets.delete_all_for(conn)?;
        self.connections.delete_connection(conn).await
    }

    /// 仅供连接层（`opskeel-conn`）建连瞬时读取：合并非敏感元数据与钥匙串凭据。
    pub async fn resolve_for_connect(
        &self,
        conn: ConnectionRef,
    ) -> Result<ResolvedConnection, VaultError> {
        let record = self.connections.get_connection(conn).await?;
        let password = self.secrets.get_secret(conn, SecretKind::Password)?;
        let ssh_passphrase = self.secrets.get_secret(conn, SecretKind::SshPassphrase)?;
        let token = self.secrets.get_secret(conn, SecretKind::Token)?;
        Ok(ResolvedConnection {
            record,
            password,
            ssh_passphrase,
            token,
        })
    }

    /// 读取非敏感连接元数据。
    pub async fn get_connection(
        &self,
        conn: ConnectionRef,
    ) -> Result<ConnectionRecord, VaultError> {
        self.connections.get_connection(conn).await
    }

    /// 按名称查找连接元数据。
    pub async fn find_by_name(&self, name: &str) -> Result<Option<ConnectionRecord>, VaultError> {
        self.connections.find_by_name(name).await
    }

    /// 供 `opskeel-dispatch` 解析目标连接真实环境标签。
    pub async fn resolve_environment(
        &self,
        conn: ConnectionRef,
    ) -> Result<Environment, VaultError> {
        self.connections.resolve_environment(conn).await
    }

    /// 列出全部连接元数据。
    pub async fn list_connections(&self) -> Result<Vec<ConnectionRecord>, VaultError> {
        self.connections.list_connections().await
    }

    /// 列出全部连接的安全摘要视图。
    pub async fn list_summaries(&self) -> Result<Vec<ConnectionSummary>, VaultError> {
        self.connections.list_summaries().await
    }

    /// 获取单个连接的安全摘要视图。
    pub async fn get_summary(&self, conn: ConnectionRef) -> Result<ConnectionSummary, VaultError> {
        self.connections.get_summary(conn).await
    }

    /// 更新非敏感连接参数（不含环境与凭据）。
    pub async fn update_connection(
        &self,
        conn: ConnectionRef,
        patch: UpdateConnection,
    ) -> Result<ConnectionRecord, VaultError> {
        self.connections.update_connection(conn, patch).await
    }

    /// 预演环境标签变更清单（仅 `Principal::Human`）。
    pub async fn preview_environment_changes(
        &self,
        principal: &Principal,
        updates: &[(ConnectionRef, Environment)],
    ) -> Result<EnvironmentChangePlan, VaultError> {
        self.connections
            .preview_environment_changes(principal, updates)
            .await
    }

    /// 修改单个连接环境标签（仅 `Principal::Human`）。
    pub async fn set_environment(
        &self,
        principal: &Principal,
        conn: ConnectionRef,
        target: Environment,
    ) -> Result<EnvironmentChangeItem, VaultError> {
        self.connections
            .set_environment(principal, conn, target)
            .await
    }

    /// 批量修改连接环境标签（仅 `Principal::Human`）。
    pub async fn batch_set_environment(
        &self,
        principal: &Principal,
        updates: &[(ConnectionRef, Environment)],
    ) -> Result<EnvironmentChangePlan, VaultError> {
        self.connections
            .batch_set_environment(principal, updates)
            .await
    }

    /// 统一批量修改一组连接为同一环境（仅 `Principal::Human`）。
    pub async fn batch_set_environment_uniform(
        &self,
        principal: &Principal,
        conns: &[ConnectionRef],
        target: Environment,
    ) -> Result<EnvironmentChangePlan, VaultError> {
        self.connections
            .batch_set_environment_uniform(principal, conns, target)
            .await
    }

    /// 批量导入已解析的 `~/.ssh/config` 条目（默认全部标记为 `Environment::Unknown`，不读取私钥正文）。
    pub async fn import_ssh_entries(
        &self,
        entries: &[SshConfigEntry],
    ) -> Result<Vec<ConnectionRecord>, VaultError> {
        let inputs: Vec<NewConnection> = entries
            .iter()
            .map(SshConfigEntry::to_new_connection)
            .collect();
        self.connections.create_connections_batch(inputs).await
    }
}
