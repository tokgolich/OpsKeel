//! 连接层：SQLite / MySQL / PostgreSQL 只读与受控写/事务会话、Redis 通道与值解码/诊断、
//! SSH/跳板/MFA/PTY/SFTP/端口转发/DB-over-SSH 统一传输原语。
//!
//! 依据已锁定[能力与策略契约](../../docs/20261212-capability-policy-contract.md)（§2、§6、§7、§11）、
//! [ADR-001](../../docs/20261216-adr-001-safety-rules-and-preview.md)（§2.3、§2.4）与
//! [ADR-002](../../docs/20261216-adr-002-session-model-and-terminal-boundary.md)（§2.1–§2.3）：
//! - **凭据隔离与零泄露**：仅在建连最小作用域内通过 [`opskeel_vault::Vault::resolve_for_connect`]
//!   读取凭据并结构化组装底层选项，随后立即丢弃明文变量；全部驱动错误统一经 [`sanitize_message`]
//!   清洗为安全 [`ConnError`]；
//! - **类型擦除对外边界**：[`DbConnectionManager`]、[`RedisConnectionManager`] 与
//!   [`SshConnectionManager`] 均对 `Vault<S>` 做私有类型擦除，供 `opskeel-caps` 消费且零 `Vault` 泛型依赖；
//! - **按引擎默认安全保护**：
//!   - 数据库只读与可写连接池严格隔离；非生产 `preview_dml_in_tx` 强制 ≤ 5 秒与回滚（已开事务内仅用 `SAVEPOINT`）；
//!   - Redis 强制有界分批 `SCAN`、`decode_value` 4 MiB Gzip 解压上限；
//!   - SSH 默认严格 `known_hosts` 校验并返回指纹，本地端口转发默认强制仅绑定 `127.0.0.1`。

mod db_session;
mod db_write;
mod decode;
mod error;
mod explain;
mod manager;
mod pool;
pub mod redis;
mod schema;
pub mod ssh;
mod types;
mod vault_bridge;

pub use db_session::{DbSessionCancelHandle, DbSessionHandle};
pub use db_write::DbExportStream;
pub use error::{ConnError, HostKeyRejectReason, REDACTED, sanitize_message};
pub use manager::{DbConnectionManager, LocalSqliteEntry};
pub use redis::{
    BigKeyEntry, DecodeStep, DecodedRedisValue, HARD_MAX_DIAG_SAMPLE_KEYS,
    HARD_MAX_REDIS_COLLECTION_ITEMS, HARD_MAX_REDIS_SCAN_COUNT, HARD_MAX_REDIS_SCAN_ITERATIONS,
    HARD_MAX_REDIS_SCAN_KEYS, HARD_MAX_SLOWLOG_ENTRIES, MAX_DECOMPRESSED_BYTES, RedisCommandResult,
    RedisConnectionManager, RedisDiagnosticsRequest, RedisDiagnosticsResult, RedisFieldEntry,
    RedisGetRequest, RedisGetResult, RedisKeyPayload, RedisKeyType, RedisPoolConfig,
    RedisScanRequest, RedisScanResult, RedisStreamEntry, RedisZSetMember, SlowlogEntry,
    ValueDecodeMode, decode_value,
};
pub use ssh::{
    DEFAULT_SFTP_READ_MAX_BYTES, DEFAULT_SSH_EXEC_MAX_BYTES, DEFAULT_TAIL_LOG_LINES,
    DbTunnelHandle, HARD_MAX_SFTP_READ_BYTES, HARD_MAX_SSH_EXEC_BYTES, HARD_MAX_TAIL_LOG_LINES,
    HostKeyInfo, HostKeyPolicy, HostKeyVerifier, LocalForwardSpec, PtyChannel, PtyEvent,
    PtyOpenOptions, SftpEntry, SftpListResult, SftpReadResult, SftpWriteResult, SshAuthPrompt,
    SshConfig, SshConnectOptions, SshConnectionManager, SshExecResult, SshMfaCallback,
    SshMfaChallenge, SshTailLogRequest, SshTailLogResult, TunnelHandle, build_tail_log_command,
    default_known_hosts_path, posix_single_quote, public_key_fingerprint_sha256, record_known_host,
    resolve_tunnel_bind_addr, verify_host_key, verify_known_hosts_file,
};
pub use types::{
    ColumnSchema, DEFAULT_EXPORT_BATCH_SIZE, DEFAULT_EXPORT_MAX_ROWS, DEFAULT_PK_SNAPSHOT_MAX_ROWS,
    DEFAULT_PREVIEW_SAMPLE_LIMIT, DatabaseSchema, DbEndpointOverride, DbEngine, DbExportBatch,
    DbExportRequest, DbPoolConfig, DbSessionMode, DmlPreviewRequest, DmlPreviewResult,
    ExplainFormat, ExplainPlan, HARD_MAX_EXPORT_BATCH_SIZE, HARD_MAX_PK_SNAPSHOT_ROWS,
    HARD_MAX_PREVIEW_SAMPLE_LIMIT, IndexSchema, MAX_EXPLAIN_TIMEOUT, MAX_PREVIEW_TIMEOUT,
    PkRowSnapshot, PkSnapshotRequest, QueryColumn, QueryResult, SchemaFilter, SchemaSnapshot,
    TableKind, TableSchema, WriteResult,
};

/// 再导出安全连接摘要类型，方便 `opskeel-caps` 在不直接依赖 `opskeel-vault` 的情况下消费连接列表。
pub use opskeel_vault::{ConnectionKind, ConnectionSummary};

/// 本 crate 的包名，用于骨架冒烟测试与诊断输出。
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// 本 crate 直接依赖的内部 crate（与 Cargo.toml 一致，方向见契约第 2 节）。
pub const INTERNAL_DEPS: &[&str] = &[opskeel_core::CRATE_NAME, opskeel_vault::CRATE_NAME];

#[cfg(test)]
mod tests {
    #[test]
    fn smoke_crate_identity() {
        assert_eq!(super::CRATE_NAME, "opskeel-conn");
        let expected: &[&str] = &["opskeel-core", "opskeel-vault"];
        assert_eq!(super::INTERNAL_DEPS, expected);
    }
}
