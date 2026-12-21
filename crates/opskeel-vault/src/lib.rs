//! 凭据隔离与连接元数据管理（契约 `docs/20261212-capability-policy-contract.md` §2、§5.2、§11；
//! `docs/20261216-adr-001-safety-rules-and-preview.md` §2.2）。
//!
//! 职责划分：
//! - [`secret`]：敏感值防泄露包装 [`SecretString`]、[`SecretStore`] trait、基于 `keyring` 4.2.0 的
//!   [`KeyringSecretStore`] 与内存测试实现 [`InMemorySecretStore`]；
//! - [`connection`]：非敏感连接元数据 [`ConnectionRecord`]、安全摘要视图 [`ConnectionSummary`]、
//!   瞬时建连视图 [`ResolvedConnection`] 及环境标签变更清单；
//! - [`store`]：本地 SQLite 连接元数据存储 [`ConnectionStore`]（带嵌入 `migrations/`）与仅限
//!   `Principal::Human` 的环境标签修改权限守卫；
//! - [`ssh_config`]：`~/.ssh/config` 只读解析导入与按规则批量预标环境（绝不读取私钥正文）；
//! - [`importers`]：老工具（Navicat/DBeaver/Xshell/SecureCRT/Termius）非敏感连接配置解析、预演与受控导入；
//! - [`vault`]：协调元数据存储与凭据隔离存储的顶层 [`Vault`] 门面。

mod connection;
mod error;
mod importers;
mod secret;
mod ssh_config;
mod store;
mod vault;

pub use connection::{
    ConnectionKind, ConnectionRecord, ConnectionSummary, EnvironmentChangeItem,
    EnvironmentChangePlan, NewConnection, ResolvedConnection, SshOptions, UpdateConnection,
    environment_strictness_rank, format_ts, is_environment_downgrade, parse_ts,
};
pub use error::VaultError;
pub use importers::{
    EnvironmentTagRule, LegacyImportEntry, LegacyImportFormat, LegacyImportParseResult,
    LegacyImportPreview, LegacyImportPreviewItem, LegacyImportReport, LegacyImportSelection,
    LegacySecretHintItem, import_legacy_connections, import_legacy_connections_to_store,
    parse_and_preview_legacy_import, parse_legacy_import, parse_legacy_import_file,
    preview_legacy_import,
};
pub use secret::{
    DEFAULT_KEYRING_SERVICE, InMemorySecretStore, KeyringSecretStore, SecretKind, SecretStore,
    SecretString,
};
pub use ssh_config::{
    EnvironmentRule, EnvironmentRuleMatcher, SshConfigEntry, SshConfigParseResult,
    SshImportPreviewItem, default_ssh_config_path, parse_ssh_config, parse_ssh_config_file,
    preview_ssh_import_environments,
};
pub use store::{ConnectionStore, ConnectionStoreOptions, ensure_human_for_environment_change};
pub use vault::Vault;

/// 再导出：时间戳类型。
pub use time::OffsetDateTime;

/// 本 crate 的包名，用于骨架冒烟测试与诊断输出。
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// 本 crate 直接依赖的内部 crate（与 Cargo.toml 一致，方向见契约第 2 节）。
pub const INTERNAL_DEPS: &[&str] = &[opskeel_core::CRATE_NAME];

#[cfg(test)]
mod tests {
    #[test]
    fn smoke_crate_identity() {
        assert_eq!(super::CRATE_NAME, "opskeel-vault");
        let expected: &[&str] = &["opskeel-core"];
        assert_eq!(super::INTERNAL_DEPS, expected);
    }
}
