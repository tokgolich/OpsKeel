//! `opskeel-dispatch`：双通道统一调度枢纽（离散 `invoke` + 受控有状态会话 `SessionManager`）、
//! 无人值守审计与 MCP 授权管理。
//!
//! 依据已锁定[能力与策略契约](../../docs/20261212-capability-policy-contract.md)（§1、§2、§4、§5、§7、§8、§9、§12、§14、§17）、
//! [ADR-001](../../docs/20261216-adr-001-safety-rules-and-preview.md) 与
//! [ADR-002](../../docs/20261216-adr-002-session-model-and-terminal-boundary.md) 实现：
//! - 所有上游入口（`opskeel-app`、`opskeel-mcp`、`opskeel-cli`、`opskeel-agent`、`opskeel-acp`）
//!   按 `xtask check-deps` 仅依赖 `opskeel-core` 与本 crate，严禁直接依赖 `opskeel-caps` 或 `opskeel-conn`；
//! - 本 crate 串联 `vault`、`risk`、`policy`、`audit`、`redact`、`caps` 为单一不可绕过的 10 步离散调用流水线
//!   及 4 类受控有状态会话管辖层（`DbSession` / `PtySession` / `TunnelSession` / `StreamSession`），
//!   并提供老工具连接导入、审计锚点与会话完整性缺口查询等安全门面与非凭据类型再导出。

mod canonical;
mod dispatcher;
mod error;
mod grants;
mod meta;
mod registry;
mod risk_adapter;
pub mod sessions;
mod vault_facade;

pub use canonical::{
    canonical_json_bytes, canonical_params_hash, canonicalize_json, compute_connection_target_hash,
    compute_target_hash, encode_hex32, extract_exact_payload,
};
pub use dispatcher::{
    CapabilityBundle, Dispatcher, DispatcherComponents, DispatcherConfig, InvokeOutput,
};
pub use error::{DispatchError, McpGrantError};
pub use grants::{
    McpCapabilityScope, McpGrant, McpGrantDenial, McpGrantStore, McpGrantSummary,
    is_mcp_forbidden_capability,
};
pub use meta::{
    AuditDecisionFilter, AuditRecordView, CAP_META_AUDIT_SEARCH, CAP_META_IMPORT_LEGACY,
    CAP_META_SET_ENVIRONMENT, CAP_META_UNKNOWN, CAP_SESSION_DB_CLOSE, CAP_SESSION_DB_EXECUTE,
    CAP_SESSION_DB_OPEN, CAP_SESSION_DB_QUERY, CAP_SESSION_DB_TX, CAP_SESSION_PTY_CAPTURE_AI,
    CAP_SESSION_PTY_CLOSE, CAP_SESSION_PTY_OPEN, CAP_SESSION_PTY_WRITE, CAP_SESSION_STREAM_CLOSE,
    CAP_SESSION_STREAM_OPEN, CAP_SESSION_TUNNEL_CLOSE, CAP_SESSION_TUNNEL_OPEN,
    DEFAULT_AUDIT_SEARCH_TIMEOUT, MetaAuditSearchParams, is_audit_search_principal_allowed,
};
pub use risk_adapter::{
    OpskeelRedisRiskAssessor, OpskeelShellRiskAssessor, OpskeelSqlRiskAssessor,
    db_engine_to_sql_dialect, opskeel_risk_assessors,
};
pub use sessions::{
    DEFAULT_AUTO_STREAM_MAX_BYTES, DEFAULT_AUTO_STREAM_MAX_DURATION, DEFAULT_AUTO_STREAM_MAX_LINES,
    DEFAULT_DB_SESSION_IDLE_TIMEOUT, DEFAULT_STREAM_POLL_INTERVAL,
    DEFAULT_TERMINAL_CAPTURE_MAX_BYTES, DEFAULT_TERMINAL_CAPTURE_MAX_LINES,
    DbSessionExecuteOutcome, DbSessionInfo, DbSessionOpenOptions, DbSessionPreview,
    DbSessionQueryOutcome, HARD_AUTO_STREAM_MAX_BYTES, HARD_AUTO_STREAM_MAX_DURATION,
    HARD_AUTO_STREAM_MAX_LINES, PtyAdmissionConfirmation, PtySessionEvent, PtySessionInfo,
    PtySessionOpenOptions, PtySessionOpenResult, SessionAlert, SessionConfig, SessionManager,
    StreamEvent, StreamSessionInfo, StreamSessionOpenOptions, StreamSessionOpenResult,
    TUNNEL_LOOPBACK_SECURITY_NOTE, TerminalCaptureForAi, TunnelSessionInfo,
};

// ------------------------------------------------------------------ 面向下游入口的安全公开再导出
//
// 安全约束：绝不再导出 `opskeel_vault::ResolvedConnection`、`SecretStore` 读取接口、
// `opskeel_caps` 能力实现结构体或底层连接管理器，防止下游入口绕过 `Dispatcher` 或触及明文凭据。

pub use opskeel_audit::{
    Anchor, AnchorError, AnchorVerification, AuditDecision, AuditError, AuditEvent, AuditFilter,
    AuditPage, AuditRecord, AuditStore, AuditStoreOptions, BreakKind, ChainBreak,
    ChainVerification, GENESIS_HASH, GapReason, MAX_PAGE_SIZE, OffsetDateTime, Outcome,
    RecorderConfig, RecorderError, RecordingSummary, SessionAuditEvent, SessionAuditRecord,
    SessionAuditStore, SessionClosedEvent, SessionEventKind, SessionFilter, SessionIntegrity,
    SessionIntegrityEntry, SessionIntegrityReport, SessionStartedEvent, SessionSummary,
    SessionType, StdinRecordingPolicy, StdinRiskAcknowledgement, format_ts, read_anchor_file,
    write_anchor_file,
};
pub use opskeel_caps::{
    CAP_DB_EDIT_ROWS, CAP_DB_EXPLAIN, CAP_DB_EXPORT, CAP_DB_IMPORT, CAP_DB_LIST_CONNECTIONS,
    CAP_DB_QUERY, CAP_DB_SCHEMA, CAP_REDIS_COMMAND, CAP_REDIS_GET, CAP_REDIS_SCAN, CAP_SFTP_LIST,
    CAP_SFTP_READ, CAP_SFTP_WRITE, CAP_SSH_EXEC, CAP_SSH_TAIL_LOG, ConnError, DbCapabilitiesConfig,
    DbEditRowsConfig, DbEngine, DbExportConfig, DbImportConfig, DbPoolConfig, DbQueryConfig,
    DbSessionMode, DmlPreviewResult, HostKeyInfo, HostKeyPolicy, HostKeyRejectReason,
    LocalForwardSpec, MvpCapabilitiesConfig, PtyEvent, PtyOpenOptions, QueryColumn, QueryResult,
    RedisCapabilitiesConfig, RedisPoolConfig, RollbackSqlDraft, SftpCapabilitiesConfig,
    SshAuthPrompt, SshCapabilitiesConfig, SshConfig, SshConnectOptions, SshMfaCallback,
    SshMfaChallenge, WriteResult,
};
pub use opskeel_policy::{
    ApprovalAction, ApprovalError, ApprovalKind, ApprovalOutcome, ApprovalQueue, ApprovalRequest,
    CapabilityMatcher, DEFAULT_APPROVAL_TIMEOUT, DESKTOP_OFFLINE_REASON, DecisionSource,
    DesktopApproverHandle, OneOrMany, PolicyConfig, PolicyEngine, PolicyError, PolicyEvaluation,
    PolicyOutcome, PolicyRule, PrincipalCategory, PrincipalMatcher, RuleDecision, RuleMatch,
    UnattendedAbortHandle, UnattendedGrant, UnattendedGrantSummary, UnattendedPolicy,
    UnattendedScope,
};
pub use opskeel_redact::{
    ColumnAction, ConnectionColumnRule, ConnectionRules, DEFAULT_MAX_BYTES, DEFAULT_MAX_ROWS,
    OutputContext, OutputLimits, RedactedOutput, RedactionStats, Redactor, TruncationReason,
    TruncationSummary,
};
pub use opskeel_risk::DEFAULT_ROW_THRESHOLD;
pub use opskeel_vault::{
    ConnectionKind, ConnectionRecord, ConnectionSummary, EnvironmentChangeItem,
    EnvironmentChangePlan, EnvironmentRule, EnvironmentRuleMatcher, EnvironmentTagRule,
    LegacyImportEntry, LegacyImportFormat, LegacyImportParseResult, LegacyImportPreview,
    LegacyImportPreviewItem, LegacyImportReport, LegacyImportSelection, LegacySecretHintItem,
    NewConnection, SecretKind, SecretString, SshConfigEntry, SshConfigParseResult,
    SshImportPreviewItem, SshOptions, UpdateConnection, VaultError, default_ssh_config_path,
    environment_strictness_rank, is_environment_downgrade, parse_and_preview_legacy_import,
    parse_legacy_import, parse_legacy_import_file, parse_ssh_config, parse_ssh_config_file,
    preview_legacy_import, preview_ssh_import_environments,
};

/// 本 crate 的包名，用于骨架冒烟测试与诊断输出。
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// 本 crate 直接依赖的内部 crate（与 Cargo.toml 一致，方向见契约第 2 节）。
pub const INTERNAL_DEPS: &[&str] = &[
    opskeel_core::CRATE_NAME,
    opskeel_vault::CRATE_NAME,
    opskeel_risk::CRATE_NAME,
    opskeel_policy::CRATE_NAME,
    opskeel_audit::CRATE_NAME,
    opskeel_redact::CRATE_NAME,
    opskeel_caps::CRATE_NAME,
];

#[cfg(test)]
mod tests {
    #[test]
    fn smoke_crate_identity() {
        assert_eq!(super::CRATE_NAME, "opskeel-dispatch");
        let expected: &[&str] = &[
            "opskeel-core",
            "opskeel-vault",
            "opskeel-risk",
            "opskeel-policy",
            "opskeel-audit",
            "opskeel-redact",
            "opskeel-caps",
        ];
        assert_eq!(super::INTERNAL_DEPS, expected);
    }
}
