//! 能力实现：OpsKeel 开源完整 MVP 能力集（数据库读/写/回滚草稿/导入导出、Redis、SSH、SFTP），
//! 供 `opskeel-dispatch` 统一注册与调度。
//!
//! 依据已锁定[能力与策略契约](../../docs/20261212-capability-policy-contract.md)（§2、§3、§6、§7、§14）、
//! [ADR-001](../../docs/20261216-adr-001-safety-rules-and-preview.md)（§2.3）与
//! [ADR-002](../../docs/20261216-adr-002-session-model-and-terminal-boundary.md)（§2.4）：
//! - **依赖方向红线**：仅直接依赖 `opskeel-core` 与 `opskeel-conn`，绝不依赖 `opskeel-vault`、
//!   `opskeel-risk` 或 `opskeel-audit`；SQL / Shell / Redis 三域风险评估经依赖倒置
//!   [`SqlRiskAssessor`] / [`ShellRiskAssessor`] / [`RedisRiskAssessor`] 由 `opskeel-dispatch` 注入；
//! - **15 项 MVP 核心能力**：
//!   - 数据库（7 项）：`db.list_connections`、`db.schema`、`db.explain`、`db.query`（兼容 alpha 只读门控，
//!     经 `with_writes_enabled(true)` 或 [`mvp_capabilities`] 启用受控写执行、非生产事务试跑抽样与回滚 SQL 草稿）、
//!     `db.edit_rows`、`db.export`、`db.import`；
//!   - Redis（3 项）：`redis.scan`、`redis.get`（多类型+解码+慢查/大 Key 只读诊断）、`redis.command`（`KEYS *` 自动改写为受限 `SCAN`）；
//!   - SSH / SFTP（5 项）：`ssh.exec`、`ssh.tail_log`、`sftp.list`、`sftp.read`、`sftp.write`（统一差异预览）；
//! - **非凭据类型全量再导出**：再导出 `opskeel-conn` 全部非凭据连接/会话公开类型，便于不直接依赖
//!   `opskeel-conn` 的下游 `opskeel-dispatch` 无缝装配双通道能力与有状态会话而不违反 `xtask check-deps`。

mod backend;
mod diff;
mod edit_rows;
mod explain;
mod export;
mod import;
mod list_connections;
mod path_risk;
mod query;
mod redis_caps;
mod risk;
mod rollback;
mod schema;
mod sftp_caps;
mod sql_guard;
mod ssh_caps;

use std::sync::Arc;

use opskeel_core::Capability;

pub use backend::{DbBackend, ExportBatchReader, RedisBackend, SshBackend, SshTargetInfo};
pub use diff::{DEFAULT_DIFF_CONTEXT, UnifiedDiffOutput, unified_diff};
pub use edit_rows::{
    CAP_DB_EDIT_ROWS, DEFAULT_EDIT_ROWS_TIMEOUT, DEFAULT_MAX_EDIT_ROWS, DbEditRowsCapability,
    DbEditRowsConfig, DbEditRowsParams, EditRowsPreview, RowEditOp,
};
pub use explain::{CAP_DB_EXPLAIN, DbExplainCapability, DbExplainParams};
pub use export::{
    CAP_DB_EXPORT, DEFAULT_CAP_EXPORT_MAX_ROWS, DEFAULT_EXPORT_MAX_BYTES, DEFAULT_EXPORT_TIMEOUT,
    DbExportCapability, DbExportConfig, DbExportParams, ExportFormat, HARD_CAP_EXPORT_MAX_ROWS,
    HARD_EXPORT_MAX_BYTES,
};
pub use import::{
    CAP_DB_IMPORT, DEFAULT_IMPORT_MAX_STATEMENTS, DEFAULT_IMPORT_TIMEOUT, DbImportCapability,
    DbImportConfig, DbImportParams, HARD_IMPORT_MAX_BYTES, HARD_IMPORT_MAX_STATEMENTS,
    ImportFormat,
};
pub use list_connections::{
    CAP_DB_LIST_CONNECTIONS, ConnectionEnvFilter, ConnectionKindFilter,
    DEFAULT_LIST_CONNECTIONS_TIMEOUT, DbListConnectionsCapability, ListConnectionsParams,
};
pub use query::{
    ALPHA_WRITE_DENIED_MESSAGE, CAP_DB_QUERY, DEFAULT_AUTO_LIMIT_ROWS, DEFAULT_QUERY_TIMEOUT,
    DbQueryCapability, DbQueryConfig, DbQueryParams, QueryPreviewOutcome,
};
pub use redis_caps::{
    CAP_REDIS_COMMAND, CAP_REDIS_GET, CAP_REDIS_SCAN, DEFAULT_REDIS_TIMEOUT, KEYS_REWRITE_NOTICE,
    RedisCapabilitiesConfig, RedisCommandCapability, RedisCommandParams, RedisDecodeModeParam,
    RedisDiagnosticsParams, RedisGetCapability, RedisGetParams, RedisScanCapability,
    RedisScanParams,
};
pub use risk::{RedisRiskAssessor, RiskAssessors, ShellRiskAssessor, SqlRiskAssessor};
pub use rollback::{ROLLBACK_DRAFT_NOTICE, ROLLBACK_UNAVAILABLE_PREFIX, RollbackSqlDraft};
pub use schema::{CAP_DB_SCHEMA, DEFAULT_SCHEMA_TIMEOUT, DbSchemaCapability, DbSchemaParams};
pub use sftp_caps::{
    CAP_SFTP_LIST, CAP_SFTP_READ, CAP_SFTP_WRITE, DEFAULT_SFTP_DIFF_PREVIEW_MAX_BYTES,
    DEFAULT_SFTP_TIMEOUT, SftpCapabilitiesConfig, SftpListCapability, SftpListParams,
    SftpReadCapability, SftpReadParams, SftpWriteCapability, SftpWriteParams,
};
pub use ssh_caps::{
    CAP_SSH_EXEC, CAP_SSH_TAIL_LOG, DEFAULT_SSH_TIMEOUT, SshCapabilitiesConfig, SshExecCapability,
    SshExecParams, SshTailLogCapability, SshTailLogParams,
};

/// 全量再导出 `opskeel-conn` 的全部非凭据公开类型（含数据库、Redis、SSH/SFTP、PTY 与隧道会话句柄），
/// 方便下游 `opskeel-dispatch` 装配双通道能力与会话而严格遵守 `xtask check-deps`。
pub use opskeel_conn::{
    BigKeyEntry, ColumnSchema, ConnError, ConnectionKind, ConnectionSummary,
    DEFAULT_EXPORT_BATCH_SIZE, DEFAULT_EXPORT_MAX_ROWS, DEFAULT_PK_SNAPSHOT_MAX_ROWS,
    DEFAULT_PREVIEW_SAMPLE_LIMIT, DEFAULT_SFTP_READ_MAX_BYTES, DEFAULT_SSH_EXEC_MAX_BYTES,
    DEFAULT_TAIL_LOG_LINES, DatabaseSchema, DbConnectionManager, DbEndpointOverride, DbEngine,
    DbExportBatch, DbExportRequest, DbExportStream, DbPoolConfig, DbSessionCancelHandle,
    DbSessionHandle, DbSessionMode, DbTunnelHandle, DecodeStep, DecodedRedisValue,
    DmlPreviewRequest, DmlPreviewResult, ExplainFormat, ExplainPlan, HARD_MAX_DIAG_SAMPLE_KEYS,
    HARD_MAX_EXPORT_BATCH_SIZE, HARD_MAX_PK_SNAPSHOT_ROWS, HARD_MAX_PREVIEW_SAMPLE_LIMIT,
    HARD_MAX_REDIS_COLLECTION_ITEMS, HARD_MAX_REDIS_SCAN_COUNT, HARD_MAX_REDIS_SCAN_ITERATIONS,
    HARD_MAX_REDIS_SCAN_KEYS, HARD_MAX_SFTP_READ_BYTES, HARD_MAX_SLOWLOG_ENTRIES,
    HARD_MAX_SSH_EXEC_BYTES, HARD_MAX_TAIL_LOG_LINES, HostKeyInfo, HostKeyPolicy,
    HostKeyRejectReason, HostKeyVerifier, IndexSchema, LocalForwardSpec, LocalSqliteEntry,
    MAX_DECOMPRESSED_BYTES, MAX_EXPLAIN_TIMEOUT, MAX_PREVIEW_TIMEOUT, PkRowSnapshot,
    PkSnapshotRequest, PtyChannel, PtyEvent, PtyOpenOptions, QueryColumn, QueryResult, REDACTED,
    RedisCommandResult, RedisConnectionManager, RedisDiagnosticsRequest, RedisDiagnosticsResult,
    RedisFieldEntry, RedisGetRequest, RedisGetResult, RedisKeyPayload, RedisKeyType,
    RedisPoolConfig, RedisScanRequest, RedisScanResult, RedisStreamEntry, RedisZSetMember,
    SchemaFilter, SchemaSnapshot, SftpEntry, SftpListResult, SftpReadResult, SftpWriteResult,
    SlowlogEntry, SshAuthPrompt, SshConfig, SshConnectOptions, SshConnectionManager, SshExecResult,
    SshMfaCallback, SshMfaChallenge, SshTailLogRequest, SshTailLogResult, TableKind, TableSchema,
    TunnelHandle, ValueDecodeMode, WriteResult, build_tail_log_command, decode_value,
    default_known_hosts_path, posix_single_quote, public_key_fingerprint_sha256, record_known_host,
    resolve_tunnel_bind_addr, sanitize_message, verify_host_key, verify_known_hosts_file,
};

/// 批量构建 `v0.1-alpha` 数据库能力集合的配置（保持既有单字段形态 100% 向后兼容）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DbCapabilitiesConfig {
    /// `db.query` 能力专属配置（默认 `allow_writes = false` 保持 alpha 只读兼容）。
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

/// 全量开源 MVP 能力集（15 项能力）的统一装配配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MvpCapabilitiesConfig {
    /// `db.query` 配置（`MvpCapabilitiesConfig::default()` 默认开启受控写执行 `allow_writes = true`）。
    pub query: DbQueryConfig,
    /// `db.edit_rows` 配置。
    pub edit_rows: DbEditRowsConfig,
    /// `db.export` 配置。
    pub export: DbExportConfig,
    /// `db.import` 配置。
    pub import: DbImportConfig,
    /// `redis.*` 能力配置。
    pub redis: RedisCapabilitiesConfig,
    /// `ssh.*` 能力配置。
    pub ssh: SshCapabilitiesConfig,
    /// `sftp.*` 能力配置。
    pub sftp: SftpCapabilitiesConfig,
}

impl Default for MvpCapabilitiesConfig {
    fn default() -> Self {
        Self {
            query: DbQueryConfig::default().with_writes_enabled(true),
            edit_rows: DbEditRowsConfig::default(),
            export: DbExportConfig::default(),
            import: DbImportConfig::default(),
            redis: RedisCapabilitiesConfig::default(),
            ssh: SshCapabilitiesConfig::default(),
            sftp: SftpCapabilitiesConfig::default(),
        }
    }
}

/// 使用真实连接管理器与注入的三域风险评估器构建完整开源 MVP 全部 15 项能力。
///
/// 返回顺序固定：
/// `db.list_connections`、`db.schema`、`db.explain`、`db.query`、`db.edit_rows`、`db.export`、`db.import`、
/// `redis.scan`、`redis.get`、`redis.command`、
/// `ssh.exec`、`ssh.tail_log`、`sftp.list`、`sftp.read`、`sftp.write`。
pub fn mvp_capabilities(
    db: Arc<DbConnectionManager>,
    redis: Arc<RedisConnectionManager>,
    ssh: Arc<SshConnectionManager>,
    assessors: RiskAssessors,
    config: MvpCapabilitiesConfig,
) -> Vec<Arc<dyn Capability>> {
    let db_backend: Arc<dyn DbBackend> = db;
    let redis_backend: Arc<dyn RedisBackend> = redis;
    let ssh_backend: Arc<dyn SshBackend> = ssh;
    mvp_capabilities_with_backends(db_backend, redis_backend, ssh_backend, assessors, config)
}

/// 使用任意三域后端实现与风险评估器构建完整开源 MVP 全部 15 项能力（便于测试与自定义扩展）。
pub fn mvp_capabilities_with_backends(
    db: Arc<dyn DbBackend>,
    redis: Arc<dyn RedisBackend>,
    ssh: Arc<dyn SshBackend>,
    assessors: RiskAssessors,
    config: MvpCapabilitiesConfig,
) -> Vec<Arc<dyn Capability>> {
    vec![
        // 数据库能力（7 项）
        Arc::new(DbListConnectionsCapability::new(Arc::clone(&db))),
        Arc::new(DbSchemaCapability::new(Arc::clone(&db))),
        Arc::new(DbExplainCapability::new(
            Arc::clone(&db),
            Arc::clone(&assessors.sql),
        )),
        Arc::new(DbQueryCapability::new(
            Arc::clone(&db),
            Arc::clone(&assessors.sql),
            config.query,
        )),
        Arc::new(DbEditRowsCapability::new(
            Arc::clone(&db),
            Arc::clone(&assessors.sql),
            config.edit_rows,
        )),
        Arc::new(DbExportCapability::new(
            Arc::clone(&db),
            Arc::clone(&assessors.sql),
            config.export,
        )),
        Arc::new(DbImportCapability::new(db, assessors.sql, config.import)),
        // Redis 能力（3 项）
        Arc::new(RedisScanCapability::new(
            Arc::clone(&redis),
            config.redis.clone(),
        )),
        Arc::new(RedisGetCapability::new(
            Arc::clone(&redis),
            config.redis.clone(),
        )),
        Arc::new(RedisCommandCapability::new(
            redis,
            assessors.redis,
            config.redis,
        )),
        // SSH / SFTP 能力（5 项）
        Arc::new(SshExecCapability::new(
            Arc::clone(&ssh),
            Arc::clone(&assessors.shell),
            config.ssh.clone(),
        )),
        Arc::new(SshTailLogCapability::new(
            Arc::clone(&ssh),
            assessors.shell,
            config.ssh,
        )),
        Arc::new(SftpListCapability::new(
            Arc::clone(&ssh),
            config.sftp.clone(),
        )),
        Arc::new(SftpReadCapability::new(
            Arc::clone(&ssh),
            config.sftp.clone(),
        )),
        Arc::new(SftpWriteCapability::new(ssh, config.sftp)),
    ]
}

/// 将完整开源 MVP 全部 15 项能力依次交给调用方的注册回调（便于 `opskeel-dispatch` 一次性注册）。
pub fn register_mvp_capabilities<E, F>(
    db: Arc<DbConnectionManager>,
    redis: Arc<RedisConnectionManager>,
    ssh: Arc<SshConnectionManager>,
    assessors: RiskAssessors,
    config: MvpCapabilitiesConfig,
    mut register: F,
) -> Result<(), E>
where
    F: FnMut(Arc<dyn Capability>) -> Result<(), E>,
{
    for cap in mvp_capabilities(db, redis, ssh, assessors, config) {
        register(cap)?;
    }
    Ok(())
}

/// 本 crate 的包名，用于骨架冒烟测试与诊断输出。
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// 本 crate 直接依赖的内部 crate（与 Cargo.toml 一致，方向见契约第 2 节）。
pub const INTERNAL_DEPS: &[&str] = &[opskeel_core::CRATE_NAME, opskeel_conn::CRATE_NAME];

#[cfg(test)]
mod mvp_tests;
#[cfg(test)]
mod tests;
