//! `opskeel-dispatch`：统一能力调度流水线、无人值守审计与 MCP 授权管理。
//!
//! 依据已锁定[能力与策略契约](../../docs/20261212-capability-policy-contract.md)（§2、§4、§5、§7、§8、§9、§12、§14、§17）
//! 与 [ADR-001](../../docs/20261216-adr-001-safety-rules-and-preview.md) 实现：
//! - 所有上游入口（`opskeel-app`、`opskeel-mcp`、`opskeel-cli`、`opskeel-agent`、`opskeel-acp`）
//!   按 `xtask check-deps` 仅依赖 `opskeel-core` 与本 crate，严禁直接依赖 `opskeel-caps` 或 `opskeel-conn`；
//! - 本 crate 串联 `vault`、`risk`、`policy`、`audit`、`redact`、`caps` 为单一不可绕过的 10 步调用流水线，
//!   内置注册 `meta.audit_search` 并提供无凭据读取泄露的上游安全门面与类型再导出。

mod canonical;
mod dispatcher;
mod error;
mod grants;
mod meta;
mod registry;
mod risk_adapter;
mod vault_facade;

pub use canonical::{
    canonical_json_bytes, canonical_params_hash, canonicalize_json, compute_connection_target_hash,
    compute_target_hash, encode_hex32, extract_exact_payload,
};
pub use dispatcher::{Dispatcher, DispatcherComponents, DispatcherConfig, InvokeOutput};
pub use error::{DispatchError, McpGrantError};
pub use grants::{
    McpCapabilityScope, McpGrant, McpGrantDenial, McpGrantStore, McpGrantSummary,
    is_mcp_forbidden_capability,
};
pub use meta::{
    AuditDecisionFilter, AuditRecordView, CAP_META_AUDIT_SEARCH, CAP_META_SET_ENVIRONMENT,
    CAP_META_UNKNOWN, DEFAULT_AUDIT_SEARCH_TIMEOUT, MetaAuditSearchParams,
    is_audit_search_principal_allowed,
};
pub use risk_adapter::{OpskeelSqlRiskAssessor, db_engine_to_sql_dialect};

// ------------------------------------------------------------------ 面向下游入口的安全公开再导出
//
// 安全约束：绝不再导出 `opskeel_vault::ResolvedConnection`、`SecretStore` 读取接口或 `opskeel_caps`
// 能力实现结构体，防止下游入口绕过 `Dispatcher` 或触及明文凭据。

pub use opskeel_audit::{
    Anchor, AnchorError, AnchorVerification, AuditDecision, AuditError, AuditEvent, AuditFilter,
    AuditPage, AuditRecord, AuditStore, AuditStoreOptions, BreakKind, ChainBreak,
    ChainVerification, GENESIS_HASH, MAX_PAGE_SIZE, OffsetDateTime, Outcome, format_ts,
    read_anchor_file, write_anchor_file,
};
pub use opskeel_caps::{
    CAP_DB_EXPLAIN, CAP_DB_LIST_CONNECTIONS, CAP_DB_QUERY, CAP_DB_SCHEMA, DbCapabilitiesConfig,
    DbEngine, DbPoolConfig, DbQueryConfig,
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
    EnvironmentChangePlan, EnvironmentRule, EnvironmentRuleMatcher, NewConnection, SecretKind,
    SecretString, SshConfigEntry, SshConfigParseResult, SshImportPreviewItem, SshOptions,
    UpdateConnection, VaultError, default_ssh_config_path, environment_strictness_rank,
    is_environment_downgrade, parse_ssh_config, parse_ssh_config_file,
    preview_ssh_import_environments,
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
