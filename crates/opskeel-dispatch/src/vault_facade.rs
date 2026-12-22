//! 私有类型擦除 Vault 门面 trait：消除 `Dispatcher` 对 `SecretStore` 泛型的暴露，
//! 同时在类型边界上彻底封堵凭据读取（不提供 `get_secret` / `resolve_for_connect`）。

use std::future::Future;
use std::pin::Pin;

use opskeel_core::{ConnectionRef, Environment, Principal};
use opskeel_vault::{
    ConnectionRecord, ConnectionSummary, EnvironmentChangeItem, EnvironmentChangePlan,
    LegacyImportReport, LegacyImportSelection, NewConnection, SecretKind, SecretStore,
    SecretString, SshConfigEntry, UpdateConnection, Vault, VaultError,
};

pub(crate) type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// 仅供 `opskeel-dispatch` 内部使用的无凭据读取 Vault 桥接接口。
///
/// 安全约束：
/// - 凭据仅支持写入/删除到钥匙串，**不提供任何读取明文凭据的方法**；
/// - 明文凭据仅由 `opskeel-conn::DbConnectionManager` 在建连瞬时读取并立即丢弃。
pub(crate) trait VaultFacade: Send + Sync {
    fn get_connection(
        &self,
        conn: ConnectionRef,
    ) -> BoxFuture<'_, Result<ConnectionRecord, VaultError>>;

    fn find_by_name(
        &self,
        name: &str,
    ) -> BoxFuture<'_, Result<Option<ConnectionRecord>, VaultError>>;

    fn resolve_environment(
        &self,
        conn: ConnectionRef,
    ) -> BoxFuture<'_, Result<Environment, VaultError>>;

    fn list_connections(&self) -> BoxFuture<'_, Result<Vec<ConnectionRecord>, VaultError>>;

    fn list_summaries(&self) -> BoxFuture<'_, Result<Vec<ConnectionSummary>, VaultError>>;

    fn get_summary(
        &self,
        conn: ConnectionRef,
    ) -> BoxFuture<'_, Result<ConnectionSummary, VaultError>>;

    fn create_connection(
        &self,
        input: NewConnection,
        password: Option<SecretString>,
    ) -> BoxFuture<'_, Result<ConnectionRecord, VaultError>>;

    fn update_connection(
        &self,
        conn: ConnectionRef,
        patch: UpdateConnection,
    ) -> BoxFuture<'_, Result<ConnectionRecord, VaultError>>;

    fn delete_connection(&self, conn: ConnectionRef) -> BoxFuture<'_, Result<bool, VaultError>>;

    fn set_secret(
        &self,
        conn: ConnectionRef,
        kind: SecretKind,
        secret: SecretString,
    ) -> BoxFuture<'_, Result<ConnectionRecord, VaultError>>;

    fn delete_secret(
        &self,
        conn: ConnectionRef,
        kind: SecretKind,
    ) -> BoxFuture<'_, Result<ConnectionRecord, VaultError>>;

    fn preview_environment_changes(
        &self,
        principal: Principal,
        updates: Vec<(ConnectionRef, Environment)>,
    ) -> BoxFuture<'_, Result<EnvironmentChangePlan, VaultError>>;

    fn set_environment(
        &self,
        principal: Principal,
        conn: ConnectionRef,
        target: Environment,
    ) -> BoxFuture<'_, Result<EnvironmentChangeItem, VaultError>>;

    fn batch_set_environment(
        &self,
        principal: Principal,
        updates: Vec<(ConnectionRef, Environment)>,
    ) -> BoxFuture<'_, Result<EnvironmentChangePlan, VaultError>>;

    fn batch_set_environment_uniform(
        &self,
        principal: Principal,
        conns: Vec<ConnectionRef>,
        target: Environment,
    ) -> BoxFuture<'_, Result<EnvironmentChangePlan, VaultError>>;

    fn import_ssh_entries(
        &self,
        entries: Vec<SshConfigEntry>,
    ) -> BoxFuture<'_, Result<Vec<ConnectionRecord>, VaultError>>;

    fn import_legacy_connections(
        &self,
        principal: Principal,
        selections: Vec<LegacyImportSelection>,
    ) -> BoxFuture<'_, Result<LegacyImportReport, VaultError>>;

    fn close(&self) -> BoxFuture<'_, ()>;
}

impl<S: SecretStore + 'static> VaultFacade for Vault<S> {
    fn get_connection(
        &self,
        conn: ConnectionRef,
    ) -> BoxFuture<'_, Result<ConnectionRecord, VaultError>> {
        Box::pin(Vault::get_connection(self, conn))
    }

    fn find_by_name(
        &self,
        name: &str,
    ) -> BoxFuture<'_, Result<Option<ConnectionRecord>, VaultError>> {
        let name = name.to_owned();
        Box::pin(async move { Vault::find_by_name(self, &name).await })
    }

    fn resolve_environment(
        &self,
        conn: ConnectionRef,
    ) -> BoxFuture<'_, Result<Environment, VaultError>> {
        Box::pin(Vault::resolve_environment(self, conn))
    }

    fn list_connections(&self) -> BoxFuture<'_, Result<Vec<ConnectionRecord>, VaultError>> {
        Box::pin(Vault::list_connections(self))
    }

    fn list_summaries(&self) -> BoxFuture<'_, Result<Vec<ConnectionSummary>, VaultError>> {
        Box::pin(Vault::list_summaries(self))
    }

    fn get_summary(
        &self,
        conn: ConnectionRef,
    ) -> BoxFuture<'_, Result<ConnectionSummary, VaultError>> {
        Box::pin(Vault::get_summary(self, conn))
    }

    fn create_connection(
        &self,
        input: NewConnection,
        password: Option<SecretString>,
    ) -> BoxFuture<'_, Result<ConnectionRecord, VaultError>> {
        Box::pin(async move { Vault::create_connection(self, input, password.as_ref()).await })
    }

    fn update_connection(
        &self,
        conn: ConnectionRef,
        patch: UpdateConnection,
    ) -> BoxFuture<'_, Result<ConnectionRecord, VaultError>> {
        Box::pin(Vault::update_connection(self, conn, patch))
    }

    fn delete_connection(&self, conn: ConnectionRef) -> BoxFuture<'_, Result<bool, VaultError>> {
        Box::pin(Vault::delete_connection(self, conn))
    }

    fn set_secret(
        &self,
        conn: ConnectionRef,
        kind: SecretKind,
        secret: SecretString,
    ) -> BoxFuture<'_, Result<ConnectionRecord, VaultError>> {
        Box::pin(async move { Vault::set_secret(self, conn, kind, &secret).await })
    }

    fn delete_secret(
        &self,
        conn: ConnectionRef,
        kind: SecretKind,
    ) -> BoxFuture<'_, Result<ConnectionRecord, VaultError>> {
        Box::pin(Vault::delete_secret(self, conn, kind))
    }

    fn preview_environment_changes(
        &self,
        principal: Principal,
        updates: Vec<(ConnectionRef, Environment)>,
    ) -> BoxFuture<'_, Result<EnvironmentChangePlan, VaultError>> {
        Box::pin(
            async move { Vault::preview_environment_changes(self, &principal, &updates).await },
        )
    }

    fn set_environment(
        &self,
        principal: Principal,
        conn: ConnectionRef,
        target: Environment,
    ) -> BoxFuture<'_, Result<EnvironmentChangeItem, VaultError>> {
        Box::pin(async move { Vault::set_environment(self, &principal, conn, target).await })
    }

    fn batch_set_environment(
        &self,
        principal: Principal,
        updates: Vec<(ConnectionRef, Environment)>,
    ) -> BoxFuture<'_, Result<EnvironmentChangePlan, VaultError>> {
        Box::pin(async move { Vault::batch_set_environment(self, &principal, &updates).await })
    }

    fn batch_set_environment_uniform(
        &self,
        principal: Principal,
        conns: Vec<ConnectionRef>,
        target: Environment,
    ) -> BoxFuture<'_, Result<EnvironmentChangePlan, VaultError>> {
        Box::pin(async move {
            Vault::batch_set_environment_uniform(self, &principal, &conns, target).await
        })
    }

    fn import_ssh_entries(
        &self,
        entries: Vec<SshConfigEntry>,
    ) -> BoxFuture<'_, Result<Vec<ConnectionRecord>, VaultError>> {
        Box::pin(async move { Vault::import_ssh_entries(self, &entries).await })
    }

    fn import_legacy_connections(
        &self,
        principal: Principal,
        selections: Vec<LegacyImportSelection>,
    ) -> BoxFuture<'_, Result<LegacyImportReport, VaultError>> {
        Box::pin(
            async move { Vault::import_legacy_connections(self, &principal, &selections).await },
        )
    }

    fn close(&self) -> BoxFuture<'_, ()> {
        Box::pin(Vault::close(self))
    }
}
