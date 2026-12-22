//! `Dispatcher`：所有入口（GUI / 内置 Agent / MCP / ACP / CLI）唯一的离散能力执行通道与安全门面。
//!
//! # 10 步统一调用流水线（契约 §4）
//! 1. 查能力注册中心：未注册 → `Deny`，审计 `capability` 记 `meta.unknown`，脱敏原始名称写入 `payload_redacted`；
//! 2. 用预编译 `jsonschema` 校验参数 Schema → 不合法直接 `Deny` 并落审计；
//! 3. 从 `opskeel-vault` 解析真实连接元数据与 `Environment`（入口无法指定环境；无目标 Meta 能力按 `Unknown` 安全默认），
//!    通过 `InvokeCtx::from_request` 构造只读上下文；同时校验主体专属边界（`meta.audit_search` 仅限人工与内置 Agent；
//!    `Principal::McpClient` 严格校验 `McpGrantStore` 有效授权，未授权或已撤销即刻 `Deny` 并落审计）；
//! 4. 执行 `capability.assess(&ctx, &params)`（数据库能力已注入 `opskeel-risk` 适配器）；
//! 5. 调用 `opskeel-policy` 判定（支持非生产 `unattended` 放行并标记审计 `AuditDecision::Unattended`）；
//! 6. `RequireApproval`：若 `spec.supports_preview` 先执行 `preview()`（不可预览/失败按契约 §7 等级 +1 并重新评估策略；
//!    若预估影响行数超阈值按 `opskeel-risk` 升档并重新评估策略），计算规范化 `params_hash` 与目标哈希进入 `ApprovalQueue`；
//!    批准后再次核对 `params_hash`、实时目标元数据哈希与一次性回执（任意不一致硬 `Deny`），拒绝/超时/桌面离线分别落审计；
//! 7. 同一 Agent `session` 串行互斥锁保护下，带 `deadline` 执行 `capability.execute(&ctx, params)`；
//! 8. 经 `opskeel-redact` 对非人工主体输出脱敏限行、对所有主体审计载荷与错误脱敏；
//! 9. **先审计后返回**：任意分支必调用 `AuditStore::append`；若审计写入失败，绝不返回执行结果，返回 [`DispatchError::AuditFailure`]；
//! 10. 返回最终 [`InvokeOutput`]。

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use opskeel_audit::{
    Anchor, AnchorVerification, AuditDecision, AuditEvent, AuditFilter, AuditPage, AuditRecord,
    AuditStore, ChainVerification, Outcome, SessionAuditStore, SessionFilter,
    SessionIntegrityEntry, SessionIntegrityReport, SessionSummary, export_anchor,
    verify_against_anchor,
};
use opskeel_caps::{
    DbCapabilitiesConfig, DbConnectionManager, DbPoolConfig, MvpCapabilitiesConfig,
    RedisConnectionManager, RedisPoolConfig, SqlRiskAssessor, SshConfig, SshConnectionManager,
    db_alpha_capabilities, mvp_capabilities,
};
use opskeel_core::{
    CapError, Capability, CapabilityId, CapabilitySpec, ConnectionRef, Effect, Environment,
    InvokeCtx, InvokeRequest, Output, Principal, RiskAssessment, RiskCode, RiskLevel, RiskReason,
    Uuid, Value,
};
use opskeel_policy::{
    ApprovalAction, ApprovalError, ApprovalOutcome, ApprovalQueue, ApprovalRequest,
    DEFAULT_APPROVAL_TIMEOUT, DESKTOP_OFFLINE_REASON, DesktopApproverHandle, PolicyConfig,
    PolicyEngine, PolicyInput, PolicyOutcome, UnattendedAbortHandle, UnattendedGrant,
    UnattendedGrantSummary,
};
use opskeel_redact::{OutputContext, RedactionStats, Redactor, TruncationSummary};
use opskeel_risk::DEFAULT_ROW_THRESHOLD;
use opskeel_vault::{
    ConnectionRecord, ConnectionSummary, EnvironmentChangeItem, EnvironmentChangePlan,
    EnvironmentTagRule, InMemorySecretStore, KeyringSecretStore, LegacyImportFormat,
    LegacyImportParseResult, LegacyImportPreview, LegacyImportReport, LegacyImportSelection,
    NewConnection, SecretKind, SecretStore, SecretString, SshConfigEntry, SshConfigParseResult,
    UpdateConnection, Vault, VaultError, parse_and_preview_legacy_import, parse_legacy_import,
    parse_legacy_import_file, parse_ssh_config_file, preview_legacy_import,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;

use crate::canonical::{
    canonical_params_hash, compute_connection_target_hash, extract_exact_payload,
    format_redacted_audit_payload, format_unknown_capability_payload,
};
use crate::error::DispatchError;
use crate::grants::{McpGrantStore, McpGrantSummary, is_mcp_forbidden_capability};
use crate::meta::{
    CAP_META_AUDIT_SEARCH, CAP_META_IMPORT_LEGACY, CAP_META_SET_ENVIRONMENT, CAP_META_UNKNOWN,
    MetaAuditSearchCapability, is_audit_search_principal_allowed,
};
use crate::registry::CapabilityRegistry;
use crate::risk_adapter::{OpskeelSqlRiskAssessor, opskeel_risk_assessors};
use crate::sessions::{SessionConfig, SessionManager, SessionManagerDeps};
use crate::vault_facade::VaultFacade;

/// `Dispatcher` 装配的能力集合档位（全入口默认 [`Self::MvpFull`]，同时保留 [`Self::AlphaReadOnly`] 供显式兼容）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityBundle {
    /// `v0.1-alpha` 数据库只读 4 项能力（`db.list_connections`/`db.schema`/`db.explain`/`db.query`）+ `meta.audit_search`。
    /// 保留供 alpha 专用测试经 [`DispatcherConfig::alpha_readonly`] 显式选用。
    AlphaReadOnly,
    /// 开源完整 MVP 全量 15 项能力（`db.*` 7 项、`redis.*` 3 项、`ssh.*` 2 项、`sftp.*` 3 项）+ `meta.audit_search`。
    #[default]
    MvpFull,
}

/// `Dispatcher` 组装配置。
#[derive(Debug, Clone)]
pub struct DispatcherConfig {
    /// 能力集合装配档位（默认 `MvpFull` 全量 15+ 能力；可经 [`Self::alpha_readonly`] 显式切换回 alpha 只读档位）。
    pub capability_bundle: CapabilityBundle,
    /// 数据库连接池配置（同时用于只读池与受控可写/事务池）。
    pub db_pool: DbPoolConfig,
    /// `v0.1-alpha` 数据库能力配置（含自动 `LIMIT` 上限与查询/预览超时）。
    pub db_caps: DbCapabilitiesConfig,
    /// 开源完整 MVP 全量 15 项能力配置（`MvpFull` 档位生效）。
    pub mvp_caps: MvpCapabilitiesConfig,
    /// Redis 连接池与命令配置。
    pub redis_pool: RedisPoolConfig,
    /// SSH / SFTP / PTY / 端口转发配置。
    pub ssh_config: SshConfig,
    /// PTY 终端录像输出目录；`None` 时文件模式自动使用审计库同级 `recordings/`，
    /// 内存模式自动使用隔离的临时目录并在 `Dispatcher` 销毁时清理。
    pub recordings_dir: Option<PathBuf>,
    /// 受控有状态会话管辖层配置。
    pub session_config: SessionConfig,
    /// 审批队列默认超时（契约 §8 默认 5 分钟）。
    pub approval_timeout: Duration,
    /// 预览预估影响行数升档阈值（契约 §6.1 默认 1000）。
    pub row_threshold: u64,
    /// 结果与审计载荷脱敏器（含连接级列覆盖规则与体量上限）。
    pub redactor: Redactor,
    /// 可选自定义策略配置（为空时使用默认安全矩阵）。
    pub policy_config: Option<PolicyConfig>,
}

impl DispatcherConfig {
    /// 显式构造 `v0.1-alpha` 只读 4 项数据库能力配置（供 alpha 专用测试显式选用，确保 T033 切换默认档位零回归）。
    pub fn alpha_readonly() -> Self {
        Self {
            capability_bundle: CapabilityBundle::AlphaReadOnly,
            db_pool: DbPoolConfig::default(),
            db_caps: DbCapabilitiesConfig::default(),
            mvp_caps: MvpCapabilitiesConfig::default(),
            redis_pool: RedisPoolConfig::default(),
            ssh_config: SshConfig::default(),
            recordings_dir: None,
            session_config: SessionConfig::default(),
            approval_timeout: DEFAULT_APPROVAL_TIMEOUT,
            row_threshold: DEFAULT_ROW_THRESHOLD,
            redactor: Redactor::default(),
            policy_config: None,
        }
    }

    /// 显式构造完整开源 MVP（15 项能力 + `meta.audit_search` + 三域风险适配器 + 全量会话管辖）配置。
    pub fn mvp() -> Self {
        Self {
            capability_bundle: CapabilityBundle::MvpFull,
            ..Self::alpha_readonly()
        }
    }
}

impl Default for DispatcherConfig {
    fn default() -> Self {
        Self::mvp()
    }
}

/// 组装 [`Dispatcher`] 所需的显式依赖集合（适合自定义策略引擎、审批队列、脱敏器与测试夹具注入）。
pub struct DispatcherComponents<S: SecretStore + 'static> {
    /// 凭据与连接元数据 Vault。
    pub vault: Arc<Vault<S>>,
    /// 审计存储（只追加哈希链）。
    pub audit: Arc<AuditStore>,
    /// 可选会话生命周期只追加审计存储（与审计库同库共存；未传入时仅在首次使用会话时惰性开启内存库）。
    pub session_audit: Option<Arc<SessionAuditStore>>,
    /// 策略引擎。
    pub policy: Arc<PolicyEngine>,
    /// 审批队列。
    pub approvals: ApprovalQueue,
    /// 脱敏引擎。
    pub redactor: Redactor,
    /// MCP 授权存储。
    pub mcp_grants: Arc<McpGrantStore>,
    /// 可选数据库连接池管理器（用于在更新/删除连接或凭据时自动失效缓存池）。
    pub db_manager: Option<Arc<DbConnectionManager>>,
    /// 可选 Redis 连接管理器。
    pub redis_manager: Option<Arc<RedisConnectionManager>>,
    /// 可选 SSH 连接管理器（供 PTY / 隧道 / 日志流使用）。
    pub ssh_manager: Option<Arc<SshConnectionManager>>,
    /// 可选终端录像目录。
    pub recordings_dir: Option<PathBuf>,
    /// 受控会话管辖配置。
    pub session_config: SessionConfig,
    /// 预览影响行数升档阈值（默认 1000）。
    pub row_threshold: u64,
}

/// 内存模式自动创建的隔离临时录像目录守卫（Drop 自动清理，绝不污染仓库）。
struct TempRecordingsDir(PathBuf);

impl Drop for TempRecordingsDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// 单次成功调用的返回结构（绝不含明文凭据；非人工主体输出已经过脱敏与体量裁剪）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InvokeOutput {
    /// 本次调用的唯一 ID（UUID v7，与审计记录 `invocation_id` 一致）。
    pub invocation_id: Uuid,
    /// 执行输出（`Principal::Human` 保持原值；自动主体已脱敏与限行）。
    pub output: Output,
    /// 是否因自动 `LIMIT` 或脱敏体量上限被截断。
    pub truncated: bool,
    /// 发生脱敏体量裁剪时的统计摘要。
    pub truncation_summary: Option<TruncationSummary>,
    /// 本次输出的脱敏统计。
    pub redaction_stats: RedactionStats,
    /// 已落盘审计记录的行号（先审计后返回）。
    pub audit_seq: i64,
    /// 策略附加提醒（如人工 · 生产 · L1 的 `AllowWithNotice`）。
    pub notice: Option<String>,
    /// 本次调用的最终审计判定（`Allow` / `Approved` / `Unattended`）。
    pub decision: AuditDecision,
    /// 最终生效的风险评估结论（含预览升档后的结果）。
    pub assessment: RiskAssessment,
}

/// 按 Agent `session_id` 维护的弱引用异步互斥锁表（同会话串行化，空闲后自动回收）。
#[derive(Default)]
struct SessionLocks {
    locks: Mutex<HashMap<Uuid, Weak<tokio::sync::Mutex<()>>>>,
}

impl SessionLocks {
    fn get_or_create(&self, session_id: Uuid) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = self
            .locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = guard.get(&session_id).and_then(Weak::upgrade) {
            return existing;
        }
        if guard.len() >= 128 {
            guard.retain(|_, weak| weak.strong_count() > 0);
        }
        let mutex = Arc::new(tokio::sync::Mutex::new(()));
        guard.insert(session_id, Arc::downgrade(&mutex));
        mutex
    }
}

/// OpsKeel 统一调度器与上游入口安全门面。
///
/// 下游入口（`opskeel-mcp`、`opskeel-app`、`opskeel-cli`、`opskeel-agent`、`opskeel-acp`）
/// 仅依赖 `opskeel-core` 与 `opskeel-dispatch`，通过本类型完成全部离散能力调用与管理操作。
pub struct Dispatcher {
    vault: Arc<dyn VaultFacade>,
    db_manager: Option<Arc<DbConnectionManager>>,
    redis_manager: Option<Arc<RedisConnectionManager>>,
    ssh_manager: Option<Arc<SshConnectionManager>>,
    registry: CapabilityRegistry,
    policy: Arc<PolicyEngine>,
    approvals: ApprovalQueue,
    redactor: Redactor,
    audit: Arc<AuditStore>,
    mcp_grants: Arc<McpGrantStore>,
    sessions: Arc<SessionManager>,
    session_locks: SessionLocks,
    row_threshold: u64,
    capability_bundle: CapabilityBundle,
    _temp_recordings_dir: Option<Arc<TempRecordingsDir>>,
}

impl fmt::Debug for Dispatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dispatcher")
            .field("capability_bundle", &self.capability_bundle)
            .field("registry", &self.registry)
            .field("row_threshold", &self.row_threshold)
            .field("desktop_online", &self.approvals.is_desktop_online())
            .finish()
    }
}

#[cfg(test)]
type PostApprovalHook = Box<dyn FnOnce(&mut Value) + Send>;

impl Dispatcher {
    /// 生产一键组装工厂：打开本地 SQLite 连接库（绑定系统钥匙串）与审计库（同库共建 `audit_events` 与
    /// `session_audit_events` 只追加表），按 `config.capability_bundle` 装配全量能力栈与受控会话管理器。
    pub async fn open(
        vault_db_path: impl AsRef<Path>,
        audit_db_path: impl AsRef<Path>,
        mut config: DispatcherConfig,
    ) -> Result<Self, DispatchError> {
        let audit_path = audit_db_path.as_ref();
        if config.recordings_dir.is_none() {
            config.recordings_dir = Some(
                audit_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."))
                    .join("recordings"),
            );
        }
        let vault = Arc::new(Vault::<KeyringSecretStore>::open(vault_db_path).await?);
        let audit = Arc::new(AuditStore::open(audit_path).await?);
        let session_audit = Arc::new(SessionAuditStore::open(audit_path).await?);
        Self::assemble_stack(vault, audit, Some(session_audit), config)
    }

    /// 持久化 SQLite 元数据/审计库 + 内存凭据存储工厂（适合无桌面钥匙串的开发环境与集成联调）。
    pub async fn open_with_memory_secrets(
        vault_db_path: impl AsRef<Path>,
        audit_db_path: impl AsRef<Path>,
        mut config: DispatcherConfig,
    ) -> Result<Self, DispatchError> {
        let audit_path = audit_db_path.as_ref();
        if config.recordings_dir.is_none() {
            config.recordings_dir = Some(
                audit_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."))
                    .join("recordings"),
            );
        }
        let vault =
            Arc::new(Vault::open_with_secrets(vault_db_path, InMemorySecretStore::new()).await?);
        let audit = Arc::new(AuditStore::open(audit_path).await?);
        let session_audit = Arc::new(SessionAuditStore::open(audit_path).await?);
        Self::assemble_stack(vault, audit, Some(session_audit), config)
    }

    /// 纯内存一键组装工厂（内存 Vault + 内存 AuditStore + 内存 SessionAuditStore + 隔离临时录像目录），
    /// 专用于单元测试、无头 CI 与下游 `opskeel-mcp` / `opskeel-agent` / `cli` 沙箱端到端测试。
    pub async fn open_in_memory(config: DispatcherConfig) -> Result<Self, DispatchError> {
        let vault = Arc::new(Vault::open_in_memory().await?);
        let audit = Arc::new(AuditStore::open_in_memory().await?);
        let session_audit = Arc::new(SessionAuditStore::open_in_memory().await?);
        Self::assemble_stack(vault, audit, Some(session_audit), config)
    }

    /// 基于外部已创建的 `Vault`、`AuditStore`、可选 `SessionAuditStore` 与 `DispatcherConfig`
    /// 按 `config.capability_bundle` 一键装配双通道调度栈。
    pub fn assemble_stack<S: SecretStore + 'static>(
        vault: Arc<Vault<S>>,
        audit: Arc<AuditStore>,
        session_audit: Option<Arc<SessionAuditStore>>,
        config: DispatcherConfig,
    ) -> Result<Self, DispatchError> {
        let policy = match config.policy_config.clone() {
            Some(cfg) => Arc::new(PolicyEngine::new(cfg)?),
            None => Arc::new(PolicyEngine::default_safe()),
        };
        let approvals = ApprovalQueue::with_default_timeout(config.approval_timeout);
        Self::with_configured_stack(vault, audit, session_audit, policy, approvals, config)
    }

    /// 基于外部已创建的 `Vault`、`AuditStore` 与 `DispatcherConfig` 一键装配 `v0.1-alpha` 调度栈（向后兼容）。
    pub fn assemble_alpha_stack<S: SecretStore + 'static>(
        vault: Arc<Vault<S>>,
        audit: Arc<AuditStore>,
        config: DispatcherConfig,
    ) -> Result<Self, DispatchError> {
        Self::assemble_stack(vault, audit, None, config)
    }

    /// 使用外部注入的 `Vault`、`AuditStore`、`PolicyEngine`、`ApprovalQueue` 装配调度栈（向后兼容）。
    pub fn with_alpha_db_stack<S: SecretStore + 'static>(
        vault: Arc<Vault<S>>,
        audit: Arc<AuditStore>,
        policy: Arc<PolicyEngine>,
        approvals: ApprovalQueue,
        config: DispatcherConfig,
    ) -> Result<Self, DispatchError> {
        Self::with_configured_stack(vault, audit, None, policy, approvals, config)
    }

    /// 使用外部注入组件与配置装配完整双通道调度栈（支持 `AlphaReadOnly` 与 `MvpFull` 两档能力集）。
    pub fn with_configured_stack<S: SecretStore + 'static>(
        vault: Arc<Vault<S>>,
        audit: Arc<AuditStore>,
        session_audit: Option<Arc<SessionAuditStore>>,
        policy: Arc<PolicyEngine>,
        approvals: ApprovalQueue,
        config: DispatcherConfig,
    ) -> Result<Self, DispatchError> {
        let bundle = config.capability_bundle;
        let db_manager = Arc::new(DbConnectionManager::with_config(
            Arc::clone(&vault),
            config.db_pool.clone(),
        ));
        let redis_manager = Arc::new(RedisConnectionManager::with_config(
            Arc::clone(&vault),
            config.redis_pool.clone(),
        ));
        let ssh_manager = Arc::new(SshConnectionManager::with_config(
            Arc::clone(&vault),
            config.ssh_config.clone(),
        ));

        let mut dispatcher = Self::from_components(DispatcherComponents {
            vault,
            audit,
            session_audit,
            policy,
            approvals,
            redactor: config.redactor,
            mcp_grants: Arc::new(McpGrantStore::new()),
            db_manager: Some(Arc::clone(&db_manager)),
            redis_manager: Some(Arc::clone(&redis_manager)),
            ssh_manager: Some(Arc::clone(&ssh_manager)),
            recordings_dir: config.recordings_dir,
            session_config: config.session_config,
            row_threshold: config.row_threshold,
        })?;
        dispatcher.capability_bundle = bundle;

        match bundle {
            CapabilityBundle::AlphaReadOnly => {
                let assessor: Arc<dyn SqlRiskAssessor> = Arc::new(OpskeelSqlRiskAssessor::new());
                for cap in db_alpha_capabilities(db_manager, assessor, config.db_caps) {
                    dispatcher.register_capability(cap)?;
                }
            }
            CapabilityBundle::MvpFull => {
                let assessors = opskeel_risk_assessors();
                let mut mvp_caps = config.mvp_caps;
                // 向后兼容：若调用方使用 `DispatcherConfig { db_caps: ..., ..Default::default() }`
                // 仅覆写了 `db_caps.query` 的限流/超时参数而未单独改动 `mvp_caps.query`，
                // 则自动同步非默认查询配置（保留 MvpFull 的受控写执行开关 `allow_writes`）。
                let default_alpha_query = DbCapabilitiesConfig::default().query;
                let default_mvp_query = MvpCapabilitiesConfig::default().query;
                if config.db_caps.query != default_alpha_query
                    && mvp_caps.query == default_mvp_query
                {
                    if config.db_caps.query.auto_limit_rows != default_alpha_query.auto_limit_rows {
                        mvp_caps.query.auto_limit_rows = config.db_caps.query.auto_limit_rows;
                    }
                    if config.db_caps.query.default_timeout != default_alpha_query.default_timeout {
                        mvp_caps.query.default_timeout = config.db_caps.query.default_timeout;
                    }
                    if config.db_caps.query.preview_timeout != default_alpha_query.preview_timeout {
                        mvp_caps.query.preview_timeout = config.db_caps.query.preview_timeout;
                    }
                    if config.db_caps.query.rollback_max_rows
                        != default_alpha_query.rollback_max_rows
                    {
                        mvp_caps.query.rollback_max_rows = config.db_caps.query.rollback_max_rows;
                    }
                    if config.db_caps.query.preview_sample_limit
                        != default_alpha_query.preview_sample_limit
                    {
                        mvp_caps.query.preview_sample_limit =
                            config.db_caps.query.preview_sample_limit;
                    }
                }
                for cap in
                    mvp_capabilities(db_manager, redis_manager, ssh_manager, assessors, mvp_caps)
                {
                    dispatcher.register_capability(cap)?;
                }
            }
        }
        Ok(dispatcher)
    }

    /// 由显式组件构造 [`Dispatcher`]，默认自动内置注册 `meta.audit_search` 与受控会话管理器。
    pub fn from_components<S: SecretStore + 'static>(
        components: DispatcherComponents<S>,
    ) -> Result<Self, DispatchError> {
        let (recordings_dir, temp_guard) = match components.recordings_dir {
            Some(dir) => (dir, None),
            None => {
                let dir =
                    std::env::temp_dir().join(format!("opskeel-recordings-{}", Uuid::now_v7()));
                (dir.clone(), Some(Arc::new(TempRecordingsDir(dir))))
            }
        };

        let vault_facade: Arc<dyn VaultFacade> = components.vault;
        let audit_cap = Arc::new(MetaAuditSearchCapability::new(Arc::clone(
            &components.audit,
        )));

        let sessions = Arc::new(SessionManager::new(SessionManagerDeps {
            vault: Arc::clone(&vault_facade),
            db_manager: components.db_manager.clone(),
            ssh_manager: components.ssh_manager.clone(),
            policy: Arc::clone(&components.policy),
            approvals: components.approvals.clone(),
            redactor: components.redactor.clone(),
            audit: Arc::clone(&components.audit),
            session_audit: components.session_audit,
            mcp_grants: Arc::clone(&components.mcp_grants),
            recordings_dir,
            config: components.session_config,
            row_threshold: components.row_threshold,
        }));

        let dispatcher = Self {
            vault: vault_facade,
            db_manager: components.db_manager,
            redis_manager: components.redis_manager,
            ssh_manager: components.ssh_manager,
            registry: CapabilityRegistry::new(),
            policy: components.policy,
            approvals: components.approvals,
            redactor: components.redactor,
            audit: components.audit,
            mcp_grants: components.mcp_grants,
            sessions,
            session_locks: SessionLocks::default(),
            row_threshold: components.row_threshold,
            capability_bundle: CapabilityBundle::AlphaReadOnly,
            _temp_recordings_dir: temp_guard,
        };
        dispatcher.register_capability(audit_cap)?;
        Ok(dispatcher)
    }

    /// 访问双通道受控有状态会话管辖层 [`SessionManager`]（`DbSession` / `PtySession` / `TunnelSession` / `StreamSession`）。
    pub fn sessions(&self) -> &Arc<SessionManager> {
        &self.sessions
    }

    /// 查询当前装配的能力集合档位（`AlphaReadOnly` 或 `MvpFull`）。
    pub fn capability_bundle(&self) -> CapabilityBundle {
        self.capability_bundle
    }

    /// 向注册中心注册一项能力（同时预编译 JSON Schema 校验器，拒绝重复 ID）。
    pub fn register_capability(
        &self,
        capability: Arc<dyn Capability>,
    ) -> Result<(), DispatchError> {
        self.registry.register(capability)
    }

    // ------------------------------------------------------------------ 能力目录与 MCP 可见性

    /// 列出已注册的全部能力静态描述（按 `CapabilityId` 升序排列）。
    pub fn list_capabilities(&self) -> Vec<CapabilitySpec> {
        self.registry.list_specs()
    }

    /// 按能力 ID 获取静态描述。
    pub fn get_capability_spec(&self, capability_id: impl AsRef<str>) -> Option<CapabilitySpec> {
        self.registry
            .get(capability_id.as_ref())
            .map(|e| e.capability.spec().clone())
    }

    /// 计算对指定 MCP 客户端（及可选目标连接）可见的能力列表（契约 §12、用例 #9、T023）。
    ///
    /// 规则：
    /// - 永远排除 `meta.audit_search`、`ssh.tunnel_*` 与 `session.*`；
    /// - 默认暴露 `Effect::Read` 只读能力；
    /// - 非只读能力（`Write` / `Exec` / `Admin`）仅在该客户端对目标连接存在有效显式 `McpGrant` 时可见。
    pub fn mcp_visible_capabilities(
        &self,
        client: &str,
        target: Option<ConnectionRef>,
    ) -> Vec<CapabilitySpec> {
        self.registry
            .list_specs()
            .into_iter()
            .filter(|spec| {
                if is_mcp_forbidden_capability(&spec.id) {
                    return false;
                }
                if spec.effect == Effect::Read {
                    return true;
                }
                self.mcp_grants
                    .has_active_explicit_grant(client, &spec.id, target)
            })
            .collect()
    }

    /// 为外部 MCP Server 查找匹配当前 `(client, capability_id, target)` 的有效 `grant_id`。
    pub fn mcp_find_grant_for(
        &self,
        client: &str,
        capability_id: impl AsRef<str>,
        target: Option<ConnectionRef>,
    ) -> Option<Uuid> {
        let entry = self.registry.get(capability_id.as_ref())?;
        self.mcp_grants
            .find_matching_grant(client, entry.capability.spec(), target)
    }

    /// 列出指定单条 `grant_id` 在给定 `(client, target)` 下实际有权调用的能力列表。
    pub fn mcp_visible_capabilities_for_grant(
        &self,
        client: &str,
        grant_id: Uuid,
        target: Option<ConnectionRef>,
    ) -> Vec<CapabilitySpec> {
        self.registry
            .list_specs()
            .into_iter()
            .filter(|spec| {
                self.mcp_grants
                    .verify_invocation(client, grant_id, spec, target)
                    .is_ok()
            })
            .collect()
    }

    // ------------------------------------------------------------------ 10 步统一调用流水线

    /// 统一能力调用入口（契约 §4 全部 10 步，任何入口均不得绕过）。
    pub async fn invoke(
        &self,
        capability_id: impl AsRef<str>,
        params: Value,
        request: InvokeRequest,
    ) -> Result<InvokeOutput, DispatchError> {
        self.invoke_internal(
            capability_id.as_ref(),
            params,
            request,
            #[cfg(test)]
            None,
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn invoke_with_post_approval_hook(
        &self,
        capability_id: &str,
        params: Value,
        request: InvokeRequest,
        hook: PostApprovalHook,
    ) -> Result<InvokeOutput, DispatchError> {
        self.invoke_internal(capability_id, params, request, Some(hook))
            .await
    }

    async fn invoke_internal(
        &self,
        raw_capability_id: &str,
        params: Value,
        request: InvokeRequest,
        #[cfg(test)] post_approval_tamper: Option<PostApprovalHook>,
    ) -> Result<InvokeOutput, DispatchError> {
        let started = Instant::now();
        let params_hash = canonical_params_hash(&params);

        // ===== 第 1 步：查能力注册中心 =====
        let Some(registered) = self.registry.get(raw_capability_id) else {
            let env = self.best_effort_environment(request.target).await;
            let ctx = InvokeCtx::from_request(request, env);
            let unknown_id =
                CapabilityId::new(CAP_META_UNKNOWN).expect("static capability id is valid");
            let redacted_cap = self.redactor.redact_payload(raw_capability_id);
            let payload_redacted =
                format_unknown_capability_payload(&self.redactor, raw_capability_id, &params);

            let mut ev = AuditEvent::from_ctx(
                &ctx,
                unknown_id,
                payload_redacted,
                params_hash,
                RiskLevel::L3,
                AuditDecision::Denied,
            );
            ev.risk_reasons = vec![RiskReason::new(
                RiskCode::UnknownCommand,
                format!("调用了未注册的能力 `{redacted_cap}`"),
            )];
            ev.duration_ms = Some(elapsed_ms(started));
            ev.error = Some(format!("能力 `{redacted_cap}` 未注册"));
            self.append_audit("unknown_capability", &ev).await?;

            return Err(DispatchError::UnknownCapability {
                capability: redacted_cap,
            });
        };

        let spec = registered.capability.spec();
        let cap_id = spec.id.clone();
        let payload_redacted = format_redacted_audit_payload(&self.redactor, &params);

        // ===== 第 2 步：JSON Schema 参数校验 =====
        if let Err(schema_detail) = registered.validate_params(&params, &self.redactor) {
            let env = self.best_effort_environment(request.target).await;
            let ctx = InvokeCtx::from_request(request, env);
            let mut ev = AuditEvent::from_ctx(
                &ctx,
                cap_id.clone(),
                payload_redacted,
                params_hash,
                RiskLevel::L3,
                AuditDecision::Denied,
            );
            ev.risk_reasons = vec![RiskReason::new(
                RiskCode::ParseFailed,
                format!("参数 Schema 校验失败：{schema_detail}"),
            )];
            ev.duration_ms = Some(elapsed_ms(started));
            ev.error = Some(schema_detail.clone());
            self.append_audit("schema_validation", &ev).await?;

            return Err(DispatchError::InvalidParams {
                capability: cap_id.as_str().to_owned(),
                detail: schema_detail,
            });
        }

        // ===== 第 3 步：主体专属授权边界校验 + 解析目标连接元数据 + 构造只读 InvokeCtx =====
        // 3a. 先校验内置 `meta.audit_search` 主体边界（契约 §14：仅人工与内置 Agent），
        //     防止未授权主体借目标解析探测连接 UUID 是否存在。
        if cap_id.as_str() == CAP_META_AUDIT_SEARCH
            && !is_audit_search_principal_allowed(&request.principal)
        {
            let env = self.best_effort_environment(request.target).await;
            let ctx = InvokeCtx::from_request(request, env);
            let reason = format!(
                "能力 `{CAP_META_AUDIT_SEARCH}` 仅允许桌面端人工与内置 Agent 调用，拒绝主体 `{}`",
                ctx.principal().kind()
            );
            let mut ev = AuditEvent::from_ctx(
                &ctx,
                cap_id,
                payload_redacted,
                params_hash,
                RiskLevel::L1,
                AuditDecision::Denied,
            );
            ev.duration_ms = Some(elapsed_ms(started));
            ev.error = Some(reason.clone());
            self.append_audit("meta_principal_guard", &ev).await?;
            return Err(DispatchError::Denied { reason });
        }

        // 3b. 先执行 MCP 客户端严格授权校验（契约 §12、用例 #9），避免未授权客户端探测连接存在性。
        if let Principal::McpClient { client, grant } = &request.principal
            && let Err(denial) =
                self.mcp_grants
                    .verify_invocation(client, *grant, spec, request.target)
        {
            let client_owned = client.clone();
            let grant_id = *grant;
            let env = self.best_effort_environment(request.target).await;
            let ctx = InvokeCtx::from_request(request, env);
            let reason = denial.reason();
            let mut ev = AuditEvent::from_ctx(
                &ctx,
                cap_id.clone(),
                payload_redacted,
                params_hash,
                RiskLevel::L2,
                AuditDecision::Denied,
            );
            ev.duration_ms = Some(elapsed_ms(started));
            ev.error = Some(reason.clone());
            self.append_audit("mcp_grant_denied", &ev).await?;

            return Err(DispatchError::McpUnauthorized {
                client: client_owned,
                grant_id,
                capability: cap_id.as_str().to_owned(),
                reason,
            });
        }

        // 3c. 解析目标连接元数据（真实 Environment 仅来自 Vault，入口无从指定）
        let request_timeout = request.timeout;
        let (env, target_record) = match request.target {
            Some(conn_ref) => match self.vault.get_connection(conn_ref).await {
                Ok(record) => (record.environment, Some(record)),
                Err(VaultError::ConnectionNotFound { id }) => {
                    let ctx = InvokeCtx::from_request(request, Environment::Unknown);
                    let mut ev = AuditEvent::from_ctx(
                        &ctx,
                        cap_id,
                        payload_redacted,
                        params_hash,
                        RiskLevel::L3,
                        AuditDecision::Failed,
                    );
                    ev.duration_ms = Some(elapsed_ms(started));
                    ev.error = Some(format!("目标连接不存在：{id}"));
                    self.append_audit("target_not_found", &ev).await?;
                    return Err(DispatchError::TargetNotFound { connection_id: id });
                }
                Err(err) => {
                    let detail = self.redactor.redact_payload(&err.to_string());
                    let ctx = InvokeCtx::from_request(request, Environment::Unknown);
                    let mut ev = AuditEvent::from_ctx(
                        &ctx,
                        cap_id,
                        payload_redacted,
                        params_hash,
                        RiskLevel::L3,
                        AuditDecision::Failed,
                    );
                    ev.duration_ms = Some(elapsed_ms(started));
                    ev.error = Some(detail.clone());
                    self.append_audit("target_resolution", &ev).await?;
                    return Err(DispatchError::TargetResolutionFailed { detail });
                }
            },
            // 无目标连接（如 Meta 能力或列连接）：按安全默认 Unknown（等效 Prod 判定，L0 放行，高危拦截）
            None => (Environment::Unknown, None),
        };
        let connection_name = target_record.as_ref().map(|r| r.name.clone());

        let ctx = InvokeCtx::from_request(request, env);

        // ===== 第 4 步：能力风险评估（经注入的 opskeel-risk 适配器或能力内置分析） =====
        let mut assessment = registered.capability.assess(&ctx, &params).await;

        // 4b. 动态风险升档复核：对于静态声明 Effect::Read 但实际评估 ≥ L2 的写/高危操作
        //     （如 db.query 执行 UPDATE / redis.command 执行 SET），强制按非只读标准复核 MCP 授权，
        //     严禁只读 MCP 授权跨过只读边界进入策略放行、预览或审批队列。
        let effective_non_read = spec.effect != Effect::Read || assessment.level() >= RiskLevel::L2;
        if effective_non_read
            && let Principal::McpClient { client, grant } = ctx.principal()
            && let Err(denial) = self.mcp_grants.verify_invocation_effective(
                client,
                *grant,
                spec,
                ctx.target(),
                true,
            )
        {
            let reason = denial.reason();
            let mut ev = AuditEvent::from_ctx(
                &ctx,
                cap_id.clone(),
                payload_redacted,
                params_hash,
                assessment.level(),
                AuditDecision::Denied,
            );
            ev.risk_reasons = assessment.reasons().to_vec();
            ev.duration_ms = Some(elapsed_ms(started));
            ev.error = Some(reason.clone());
            self.append_audit("mcp_dynamic_write_denied", &ev).await?;
            return Err(DispatchError::McpUnauthorized {
                client: client.clone(),
                grant_id: *grant,
                capability: cap_id.as_str().to_owned(),
                reason,
            });
        }

        // ===== 第 5 步：策略引擎判定 =====
        let evaluation = self.evaluate_policy(&ctx, spec, connection_name.as_deref(), &assessment);

        #[cfg(test)]
        let mut exec_params = params;
        #[cfg(not(test))]
        let exec_params = params;
        let (audit_decision, approver, notice, approved_exec_ctx): (
            AuditDecision,
            Option<String>,
            Option<String>,
            Option<InvokeCtx>,
        ) = match evaluation.outcome {
            PolicyOutcome::Allow => (AuditDecision::Allow, None, None, None),
            PolicyOutcome::AllowWithNotice { notice } => {
                (AuditDecision::Allow, None, Some(notice), None)
            }
            PolicyOutcome::AllowUnattended { .. } => (AuditDecision::Unattended, None, None, None),
            PolicyOutcome::Deny { reason } => {
                let redacted_reason = self.redactor.redact_payload(&reason);
                let mut ev = AuditEvent::from_ctx(
                    &ctx,
                    cap_id,
                    payload_redacted,
                    params_hash,
                    assessment.level(),
                    AuditDecision::Denied,
                );
                ev.risk_reasons = assessment.reasons().to_vec();
                ev.duration_ms = Some(elapsed_ms(started));
                ev.error = Some(redacted_reason.clone());
                self.append_audit("policy_deny", &ev).await?;
                return Err(DispatchError::Denied {
                    reason: redacted_reason,
                });
            }
            PolicyOutcome::RequireApproval { .. } => {
                // ===== 第 6 步：预览（不可预览升档并重评策略）→ 审批队列 → 执行前双哈希复核 =====
                let preview_opt = if spec.supports_preview {
                    let preview = run_preview_with_deadline(
                        registered.capability.as_ref(),
                        &ctx,
                        &exec_params,
                    )
                    .await;
                    match preview {
                        Some(p) => {
                            if let Some(rows) = p.affected {
                                opskeel_risk::apply_row_threshold(
                                    &mut assessment,
                                    rows,
                                    self.row_threshold,
                                );
                                let re_eval = self.evaluate_policy(
                                    &ctx,
                                    spec,
                                    connection_name.as_deref(),
                                    &assessment,
                                );
                                if let PolicyOutcome::Deny { reason } = re_eval.outcome {
                                    let redacted_reason = self.redactor.redact_payload(&reason);
                                    let mut ev = AuditEvent::from_ctx(
                                        &ctx,
                                        cap_id,
                                        payload_redacted,
                                        params_hash,
                                        assessment.level(),
                                        AuditDecision::Denied,
                                    );
                                    ev.risk_reasons = assessment.reasons().to_vec();
                                    ev.duration_ms = Some(elapsed_ms(started));
                                    ev.error = Some(redacted_reason.clone());
                                    self.append_audit("post_preview_threshold_deny", &ev)
                                        .await?;
                                    return Err(DispatchError::Denied {
                                        reason: redacted_reason,
                                    });
                                }
                            }
                            Some(p)
                        }
                        None => {
                            // 契约 §7、ADR-001 §2.3：无法预览则风险等级 +1（上限 L4），并重新评估策略！
                            assessment.escalate(RiskReason::new(
                                RiskCode::PreviewUnavailable,
                                "无法预览，风险等级 +1",
                            ));
                            let re_eval = self.evaluate_policy(
                                &ctx,
                                spec,
                                connection_name.as_deref(),
                                &assessment,
                            );
                            if let PolicyOutcome::Deny { reason } = re_eval.outcome {
                                let redacted_reason = self.redactor.redact_payload(&reason);
                                let mut ev = AuditEvent::from_ctx(
                                    &ctx,
                                    cap_id,
                                    payload_redacted,
                                    params_hash,
                                    assessment.level(),
                                    AuditDecision::Denied,
                                );
                                ev.risk_reasons = assessment.reasons().to_vec();
                                ev.duration_ms = Some(elapsed_ms(started));
                                ev.error = Some(redacted_reason.clone());
                                self.append_audit("preview_unavailable_deny", &ev).await?;
                                return Err(DispatchError::Denied {
                                    reason: redacted_reason,
                                });
                            }
                            None
                        }
                    }
                } else {
                    None
                };

                // 若预览升档使风险跨入 ≥ L2，入队审批前再次核验 MCP 授权非只读边界
                let post_preview_non_read =
                    spec.effect != Effect::Read || assessment.level() >= RiskLevel::L2;
                if post_preview_non_read
                    && let Principal::McpClient { client, grant } = ctx.principal()
                    && let Err(denial) = self.mcp_grants.verify_invocation_effective(
                        client,
                        *grant,
                        spec,
                        ctx.target(),
                        true,
                    )
                {
                    let reason = denial.reason();
                    let mut ev = AuditEvent::from_ctx(
                        &ctx,
                        cap_id.clone(),
                        payload_redacted,
                        params_hash,
                        assessment.level(),
                        AuditDecision::Denied,
                    );
                    ev.risk_reasons = assessment.reasons().to_vec();
                    ev.duration_ms = Some(elapsed_ms(started));
                    ev.error = Some(reason.clone());
                    self.append_audit("post_preview_mcp_write_denied", &ev)
                        .await?;
                    return Err(DispatchError::McpUnauthorized {
                        client: client.clone(),
                        grant_id: *grant,
                        capability: cap_id.as_str().to_owned(),
                        reason,
                    });
                }

                let approved_target_hash =
                    compute_connection_target_hash(target_record.as_ref(), ctx.environment());
                let mut approval_req = self.approvals.create_request(
                    &ctx,
                    cap_id.clone(),
                    connection_name.as_deref().unwrap_or(""),
                    extract_exact_payload(&exec_params),
                    params_hash,
                    assessment.clone(),
                );
                if let Some(preview) = preview_opt {
                    approval_req = approval_req.with_preview(preview);
                }

                let outcome = match self.approvals.request_approval(approval_req).await {
                    Ok(o) => o,
                    Err(app_err) => {
                        let mut ev = AuditEvent::from_ctx(
                            &ctx,
                            cap_id,
                            payload_redacted,
                            params_hash,
                            assessment.level(),
                            AuditDecision::Failed,
                        );
                        ev.risk_reasons = assessment.reasons().to_vec();
                        ev.duration_ms = Some(elapsed_ms(started));
                        ev.error = Some(self.redactor.redact_payload(&app_err.to_string()));
                        self.append_audit("approval_enqueue_error", &ev).await?;
                        return Err(DispatchError::Approval(app_err));
                    }
                };

                match outcome {
                    ApprovalOutcome::Denied { approver, reason } => {
                        let redacted_reason =
                            reason.as_deref().map(|r| self.redactor.redact_payload(r));
                        let mut ev = AuditEvent::from_ctx(
                            &ctx,
                            cap_id,
                            payload_redacted,
                            params_hash,
                            assessment.level(),
                            AuditDecision::Denied,
                        );
                        ev.risk_reasons = assessment.reasons().to_vec();
                        ev.approver = Some(approver.clone());
                        ev.duration_ms = Some(elapsed_ms(started));
                        ev.error = Some(
                            redacted_reason
                                .clone()
                                .unwrap_or_else(|| "审批被人工拒绝".into()),
                        );
                        self.append_audit("approval_denied", &ev).await?;
                        return Err(DispatchError::ApprovalDenied {
                            approver,
                            reason: redacted_reason,
                        });
                    }
                    ApprovalOutcome::Expired => {
                        let mut ev = AuditEvent::from_ctx(
                            &ctx,
                            cap_id,
                            payload_redacted,
                            params_hash,
                            assessment.level(),
                            AuditDecision::Expired,
                        );
                        ev.risk_reasons = assessment.reasons().to_vec();
                        ev.duration_ms = Some(elapsed_ms(started));
                        ev.error = Some("审批超时已过期，按拒绝处理".into());
                        self.append_audit("approval_expired", &ev).await?;
                        return Err(DispatchError::ApprovalExpired {
                            invocation_id: ctx.invocation_id(),
                        });
                    }
                    ApprovalOutcome::DesktopOffline => {
                        let mut ev = AuditEvent::from_ctx(
                            &ctx,
                            cap_id,
                            payload_redacted,
                            params_hash,
                            assessment.level(),
                            AuditDecision::Denied,
                        );
                        ev.risk_reasons = assessment.reasons().to_vec();
                        ev.duration_ms = Some(elapsed_ms(started));
                        ev.error = Some(DESKTOP_OFFLINE_REASON.into());
                        self.append_audit("desktop_offline", &ev).await?;
                        return Err(DispatchError::DesktopOffline {
                            reason: DESKTOP_OFFLINE_REASON.into(),
                        });
                    }
                    ApprovalOutcome::Approved(receipt) => {
                        let receipt_approver = receipt.approver().to_owned();

                        #[cfg(test)]
                        if let Some(tamper) = post_approval_tamper {
                            tamper(&mut exec_params);
                        }

                        // 6b. 批准后执行前严格复核：MCP 授权实时有效性（含动态非只读标志）+
                        //     参数规范化哈希 + 实时完整端点目标哈希 + 一次性回执消费（用例 #7/#9）
                        let post_approval_non_read =
                            spec.effect != Effect::Read || assessment.level() >= RiskLevel::L2;
                        if let Principal::McpClient { client, grant } = ctx.principal()
                            && let Err(denial) = self.mcp_grants.verify_invocation_effective(
                                client,
                                *grant,
                                spec,
                                ctx.target(),
                                post_approval_non_read,
                            )
                        {
                            let reason =
                                format!("批准后执行前 MCP 授权已失效：{}", denial.reason());
                            let mut ev = AuditEvent::from_ctx(
                                &ctx,
                                cap_id.clone(),
                                payload_redacted,
                                params_hash,
                                assessment.level(),
                                AuditDecision::Denied,
                            );
                            ev.risk_reasons = assessment.reasons().to_vec();
                            ev.approver = Some(receipt_approver);
                            ev.duration_ms = Some(elapsed_ms(started));
                            ev.error = Some(reason.clone());
                            self.append_audit("post_approval_mcp_revoked", &ev).await?;
                            return Err(DispatchError::McpUnauthorized {
                                client: client.clone(),
                                grant_id: *grant,
                                capability: cap_id.as_str().to_owned(),
                                reason,
                            });
                        }

                        let exec_params_hash = canonical_params_hash(&exec_params);
                        let exec_conn_name = match ctx.target() {
                            Some(conn_ref) => match self.vault.get_connection(conn_ref).await {
                                Ok(live) => {
                                    let live_target_hash = compute_connection_target_hash(
                                        Some(&live),
                                        live.environment,
                                    );
                                    if live_target_hash != approved_target_hash {
                                        let reason = "批准后目标连接端点元数据或环境标签发生变化，目标哈希不匹配，拒绝执行".to_owned();
                                        let mut ev = AuditEvent::from_ctx(
                                            &ctx,
                                            cap_id,
                                            payload_redacted,
                                            params_hash,
                                            assessment.level(),
                                            AuditDecision::Denied,
                                        );
                                        ev.risk_reasons = assessment.reasons().to_vec();
                                        ev.approver = Some(receipt_approver);
                                        ev.duration_ms = Some(elapsed_ms(started));
                                        ev.error = Some(reason.clone());
                                        self.append_audit("approval_target_mismatch", &ev).await?;
                                        return Err(DispatchError::ApprovalVerificationFailed {
                                            reason,
                                        });
                                    }
                                    live.name
                                }
                                Err(_) => {
                                    let reason =
                                        "批准后目标连接已不存在或无法读取，拒绝执行".to_owned();
                                    let mut ev = AuditEvent::from_ctx(
                                        &ctx,
                                        cap_id,
                                        payload_redacted,
                                        params_hash,
                                        assessment.level(),
                                        AuditDecision::Denied,
                                    );
                                    ev.risk_reasons = assessment.reasons().to_vec();
                                    ev.approver = Some(receipt_approver);
                                    ev.duration_ms = Some(elapsed_ms(started));
                                    ev.error = Some(reason.clone());
                                    self.append_audit("approval_target_unavailable", &ev)
                                        .await?;
                                    return Err(DispatchError::ApprovalVerificationFailed {
                                        reason,
                                    });
                                }
                            },
                            None => String::new(),
                        };

                        match receipt.verify_and_consume(&exec_params_hash, &exec_conn_name) {
                            Ok(verified) => {
                                // 审批获批后按原始 request_timeout 重新起算第 7 步执行截止时间，
                                // 防止人工阅读审批卡片耗时超过 request_timeout 导致批准后误报超时；
                                // 外层审计与 InvokeOutput 仍沿用原 ctx.invocation_id()。
                                let fresh_exec_ctx = InvokeCtx::from_request(
                                    InvokeRequest {
                                        principal: ctx.principal().clone(),
                                        target: ctx.target(),
                                        parent: Some(ctx.invocation_id()),
                                        timeout: request_timeout,
                                    },
                                    ctx.environment(),
                                );
                                (
                                    AuditDecision::Approved,
                                    Some(verified.approver),
                                    None,
                                    Some(fresh_exec_ctx),
                                )
                            }
                            Err(verify_err) => {
                                let dec = if matches!(verify_err, ApprovalError::Expired(_)) {
                                    AuditDecision::Expired
                                } else {
                                    AuditDecision::Denied
                                };
                                let reason = self.redactor.redact_payload(&verify_err.to_string());
                                let mut ev = AuditEvent::from_ctx(
                                    &ctx,
                                    cap_id,
                                    payload_redacted,
                                    params_hash,
                                    assessment.level(),
                                    dec,
                                );
                                ev.risk_reasons = assessment.reasons().to_vec();
                                ev.approver = Some(receipt_approver);
                                ev.duration_ms = Some(elapsed_ms(started));
                                ev.error = Some(reason.clone());
                                self.append_audit("approval_verify_failed", &ev).await?;
                                return Err(DispatchError::ApprovalVerificationFailed { reason });
                            }
                        }
                    }
                }
            }
        };

        // ===== 第 7 步：同 Agent 会话串行化 + 带 deadline 执行 =====
        let exec_ctx = approved_exec_ctx.as_ref().unwrap_or(&ctx);
        let table_hint = exec_params
            .as_object()
            .and_then(|m| m.get("table"))
            .and_then(Value::as_str)
            .map(str::to_owned);

        let exec_result: Result<Output, CapError> = {
            let _session_guard = if let Some(session_id) = exec_ctx.principal().session() {
                let lock = self.session_locks.get_or_create(session_id);
                let remaining = exec_ctx.remaining();
                if remaining.is_zero() {
                    None
                } else {
                    match tokio::time::timeout(remaining, lock.lock_owned()).await {
                        Ok(guard) => Some(guard),
                        Err(_) => {
                            let mut ev = AuditEvent::from_ctx(
                                &ctx,
                                cap_id,
                                payload_redacted,
                                params_hash,
                                assessment.level(),
                                audit_decision,
                            );
                            ev.risk_reasons = assessment.reasons().to_vec();
                            ev.approver = approver;
                            ev.outcome = Some(Outcome::Error);
                            ev.duration_ms = Some(elapsed_ms(started));
                            ev.error = Some("等待同会话串行执行锁超时".into());
                            self.append_audit("session_lock_timeout", &ev).await?;
                            return Err(DispatchError::Execution(CapError::Timeout));
                        }
                    }
                }
            } else {
                None
            };

            let remaining = exec_ctx.remaining();
            if remaining.is_zero() {
                Err(CapError::Timeout)
            } else {
                match tokio::time::timeout(
                    remaining,
                    registered.capability.execute(exec_ctx, exec_params),
                )
                .await
                {
                    Ok(res) => res,
                    Err(_) => Err(CapError::Timeout),
                }
            }
        };

        let duration_ms = elapsed_ms(started);

        // ===== 第 8 步：结果脱敏（非人工脱敏限行；人工保留原值） + 第 9 步：先审计后返回 =====
        match exec_result {
            Ok(raw_output) => {
                let mut output_ctx = ctx
                    .target()
                    .map_or_else(OutputContext::none, OutputContext::for_ref);
                if let Some(table) = table_hint {
                    output_ctx = output_ctx.with_table(table);
                }
                let redacted =
                    self.redactor
                        .redact_output(&raw_output, ctx.principal(), &output_ctx);

                let mut ev = AuditEvent::from_ctx(
                    &ctx,
                    cap_id,
                    payload_redacted,
                    params_hash,
                    assessment.level(),
                    audit_decision,
                );
                ev.risk_reasons = assessment.reasons().to_vec();
                ev.approver = approver;
                ev.outcome = Some(Outcome::Ok);
                ev.rows_affected = raw_output.rows_affected;
                ev.duration_ms = Some(duration_ms);

                // 先审计后返回：若审计写失败，绝不返回执行结果！（契约 §4、用例 #8）
                let audit_record = self.append_audit("post_execute_ok", &ev).await?;

                // ===== 第 10 步：返回结果 =====
                Ok(InvokeOutput {
                    invocation_id: ctx.invocation_id(),
                    output: redacted.output,
                    truncated: redacted.truncated,
                    truncation_summary: redacted.truncation_summary,
                    redaction_stats: redacted.stats,
                    audit_seq: audit_record.seq,
                    notice,
                    decision: audit_decision,
                    assessment,
                })
            }
            Err(cap_err) => {
                let sanitized = self.sanitize_cap_error(cap_err);
                let mut ev = AuditEvent::from_ctx(
                    &ctx,
                    cap_id,
                    payload_redacted,
                    params_hash,
                    assessment.level(),
                    audit_decision,
                );
                ev.risk_reasons = assessment.reasons().to_vec();
                ev.approver = approver;
                ev.outcome = Some(Outcome::Error);
                ev.duration_ms = Some(duration_ms);
                ev.error = Some(self.redactor.redact_payload(&sanitized.to_string()));

                self.append_audit("post_execute_error", &ev).await?;
                Err(DispatchError::Execution(sanitized))
            }
        }
    }

    fn evaluate_policy(
        &self,
        ctx: &InvokeCtx,
        spec: &CapabilitySpec,
        connection_name: Option<&str>,
        assessment: &RiskAssessment,
    ) -> opskeel_policy::PolicyEvaluation {
        let mut input = PolicyInput::from_spec(ctx, spec, assessment);
        if let Some(name) = connection_name {
            input = input.with_connection_name(name);
        }
        self.policy.evaluate(&input)
    }

    async fn best_effort_environment(&self, target: Option<ConnectionRef>) -> Environment {
        match target {
            Some(conn_ref) => self
                .vault
                .resolve_environment(conn_ref)
                .await
                .unwrap_or(Environment::Unknown),
            None => Environment::Unknown,
        }
    }

    async fn append_audit(
        &self,
        stage: &'static str,
        event: &AuditEvent,
    ) -> Result<AuditRecord, DispatchError> {
        self.audit
            .append(event)
            .await
            .map_err(|err| DispatchError::AuditFailure {
                stage,
                detail: self.redactor.redact_payload(&err.to_string()),
            })
    }

    fn sanitize_cap_error(&self, err: CapError) -> CapError {
        match err {
            CapError::InvalidParams(m) => CapError::InvalidParams(self.redactor.redact_payload(&m)),
            CapError::Timeout => CapError::Timeout,
            CapError::Connection(m) => CapError::Connection(self.redactor.redact_payload(&m)),
            CapError::Execution(m) => CapError::Execution(self.redactor.redact_payload(&m)),
            CapError::Unsupported(m) => CapError::Unsupported(self.redactor.redact_payload(&m)),
            CapError::Internal(m) => CapError::Internal(self.redactor.redact_payload(&m)),
        }
    }

    // ------------------------------------------------------------------ 连接与凭据安全门面（只写不读凭据）

    /// 列出全部连接元数据记录（不含任何明文凭据）。
    pub async fn list_connections(&self) -> Result<Vec<ConnectionRecord>, DispatchError> {
        Ok(self.vault.list_connections().await?)
    }

    /// 列出全部连接的安全摘要视图（不含任何明文凭据）。
    pub async fn list_connection_summaries(&self) -> Result<Vec<ConnectionSummary>, DispatchError> {
        Ok(self.vault.list_summaries().await?)
    }

    /// 获取单个连接元数据记录（不含任何明文凭据）。
    pub async fn get_connection(
        &self,
        conn: ConnectionRef,
    ) -> Result<ConnectionRecord, DispatchError> {
        Ok(self.vault.get_connection(conn).await?)
    }

    /// 获取单个连接的安全摘要视图（不含任何明文凭据）。
    pub async fn get_connection_summary(
        &self,
        conn: ConnectionRef,
    ) -> Result<ConnectionSummary, DispatchError> {
        Ok(self.vault.get_summary(conn).await?)
    }

    /// 按连接名查找连接元数据（不含任何明文凭据）。
    pub async fn find_connection_by_name(
        &self,
        name: &str,
    ) -> Result<Option<ConnectionRecord>, DispatchError> {
        Ok(self.vault.find_by_name(name).await?)
    }

    /// 新建连接并可选安全写入主登录密码至系统钥匙串（新建连接固定为 `Environment::Unknown`）。
    pub async fn create_connection(
        &self,
        input: NewConnection,
        password: Option<&SecretString>,
    ) -> Result<ConnectionRecord, DispatchError> {
        Ok(self
            .vault
            .create_connection(input, password.cloned())
            .await?)
    }

    /// 更新连接非敏感元数据（不含环境标签与凭据），同步失效已缓存连接池并关闭绑定该连接的活跃会话。
    pub async fn update_connection(
        &self,
        conn: ConnectionRef,
        patch: UpdateConnection,
    ) -> Result<ConnectionRecord, DispatchError> {
        let updated = self.vault.update_connection(conn, patch).await?;
        self.invalidate_connection_resources(conn, "connection_updated")
            .await;
        Ok(updated)
    }

    /// 删除连接：清理钥匙串凭据、失效连接池、回滚并关闭绑定该连接的全部活跃会话，并立即撤销 MCP 与无人值守授权。
    pub async fn delete_connection(&self, conn: ConnectionRef) -> Result<bool, DispatchError> {
        let deleted = self.vault.delete_connection(conn).await?;
        self.invalidate_connection_resources(conn, "connection_deleted")
            .await;
        self.mcp_grants.revoke_connection(conn);
        self.policy.revoke_connection_unattended(conn);
        Ok(deleted)
    }

    /// 为既有连接安全写入指定槽位凭据到系统钥匙串，同步失效缓存连接池与绑定该连接的活跃会话。
    pub async fn set_connection_secret(
        &self,
        conn: ConnectionRef,
        kind: SecretKind,
        secret: &SecretString,
    ) -> Result<ConnectionRecord, DispatchError> {
        let updated = self.vault.set_secret(conn, kind, secret.clone()).await?;
        self.invalidate_connection_resources(conn, "secret_updated")
            .await;
        Ok(updated)
    }

    /// 删除既有连接指定槽位的凭据并失效缓存连接池与绑定该连接的活跃会话。
    pub async fn delete_connection_secret(
        &self,
        conn: ConnectionRef,
        kind: SecretKind,
    ) -> Result<ConnectionRecord, DispatchError> {
        let updated = self.vault.delete_secret(conn, kind).await?;
        self.invalidate_connection_resources(conn, "secret_deleted")
            .await;
        Ok(updated)
    }

    async fn invalidate_connection_resources(&self, conn: ConnectionRef, reason: &str) {
        // 必须先关闭绑定该连接的全部活跃会话（特别是借用了连接池句柄的 DbSession），
        // 再关闭并失效底层连接池，否则 sqlx::Pool::close() 会等待独占会话归还连接造成死锁！
        self.sessions
            .close_sessions_for_connection(conn, reason)
            .await;
        if let Some(ref mgr) = self.db_manager {
            mgr.invalidate(conn).await;
        }
        let _ = (&self.redis_manager, &self.ssh_manager);
    }

    // ------------------------------------------------------------------ 人工修改环境标签（强制 Human + 记审计）

    /// 预演环境标签变更清单（仅 `Principal::Human`，ADR-001 §2.2）。
    pub async fn preview_environment_changes(
        &self,
        principal: &Principal,
        updates: &[(ConnectionRef, Environment)],
    ) -> Result<EnvironmentChangePlan, DispatchError> {
        Ok(self
            .vault
            .preview_environment_changes(principal.clone(), updates.to_vec())
            .await?)
    }

    /// 修改单个连接的环境标签：强制 `Principal::Human`、撤销该连接陈旧无人值守授权，并落审计日志。
    pub async fn set_connection_environment(
        &self,
        principal: &Principal,
        conn: ConnectionRef,
        target: Environment,
    ) -> Result<EnvironmentChangeItem, DispatchError> {
        let started = Instant::now();
        let req_payload = json!({
            "connection_id": conn.id,
            "target_environment": target,
        });
        let params_hash = canonical_params_hash(&req_payload);

        if principal.is_automated() {
            let env = self.best_effort_environment(Some(conn)).await;
            let ctx = InvokeCtx::from_request(
                InvokeRequest {
                    principal: principal.clone(),
                    target: Some(conn),
                    parent: None,
                    timeout: Duration::from_secs(5),
                },
                env,
            );
            let reason = format!(
                "仅允许桌面端人工修改连接环境标签，拒绝主体 `{}` 的变更请求",
                principal.kind()
            );
            let mut ev = AuditEvent::from_ctx(
                &ctx,
                CapabilityId::new(CAP_META_SET_ENVIRONMENT).expect("static capability id is valid"),
                format_redacted_audit_payload(&self.redactor, &req_payload),
                params_hash,
                RiskLevel::L3,
                AuditDecision::Denied,
            );
            ev.duration_ms = Some(elapsed_ms(started));
            ev.error = Some(reason.clone());
            self.append_audit("set_environment_denied", &ev).await?;
            return Err(DispatchError::Denied { reason });
        }

        let item = self
            .vault
            .set_environment(principal.clone(), conn, target)
            .await?;

        if item.changed {
            self.policy.revoke_connection_unattended(conn);
            self.invalidate_connection_resources(conn, "environment_changed")
                .await;
        }

        let risk_level = if item.leaves_prod_protection {
            RiskLevel::L3
        } else if item.is_downgrade {
            RiskLevel::L2
        } else {
            RiskLevel::L1
        };
        let audit_payload = serde_json::to_value(&item).unwrap_or(req_payload);
        let ctx = InvokeCtx::from_request(
            InvokeRequest {
                principal: principal.clone(),
                target: Some(conn),
                parent: None,
                timeout: Duration::from_secs(5),
            },
            item.to,
        );
        let mut ev = AuditEvent::from_ctx(
            &ctx,
            CapabilityId::new(CAP_META_SET_ENVIRONMENT).expect("static capability id is valid"),
            format_redacted_audit_payload(&self.redactor, &audit_payload),
            params_hash,
            risk_level,
            AuditDecision::Allow,
        );
        ev.outcome = Some(Outcome::Ok);
        ev.rows_affected = Some(u64::from(item.changed));
        ev.duration_ms = Some(elapsed_ms(started));
        self.append_audit("set_environment_ok", &ev).await?;

        Ok(item)
    }

    /// 批量修改连接环境标签：强制 `Principal::Human`、撤销受影响连接的无人值守授权并记审计。
    pub async fn batch_set_connection_environment(
        &self,
        principal: &Principal,
        updates: &[(ConnectionRef, Environment)],
    ) -> Result<EnvironmentChangePlan, DispatchError> {
        self.batch_set_env_inner(principal, updates, None).await
    }

    /// 批量将一组连接统一设为同一环境标签：强制 `Principal::Human`、撤销受影响连接的无人值守授权并记审计。
    pub async fn batch_set_connection_environment_uniform(
        &self,
        principal: &Principal,
        conns: &[ConnectionRef],
        target: Environment,
    ) -> Result<EnvironmentChangePlan, DispatchError> {
        let updates: Vec<(ConnectionRef, Environment)> =
            conns.iter().map(|c| (*c, target)).collect();
        self.batch_set_env_inner(principal, &updates, Some((conns, target)))
            .await
    }

    async fn batch_set_env_inner(
        &self,
        principal: &Principal,
        updates: &[(ConnectionRef, Environment)],
        uniform: Option<(&[ConnectionRef], Environment)>,
    ) -> Result<EnvironmentChangePlan, DispatchError> {
        let started = Instant::now();
        let req_payload = json!({
            "updates": updates
                .iter()
                .map(|(c, e)| json!({"connection_id": c.id, "target_environment": e}))
                .collect::<Vec<_>>()
        });
        let params_hash = canonical_params_hash(&req_payload);

        if principal.is_automated() {
            let ctx = InvokeCtx::from_request(
                InvokeRequest {
                    principal: principal.clone(),
                    target: None,
                    parent: None,
                    timeout: Duration::from_secs(5),
                },
                Environment::Unknown,
            );
            let reason = format!(
                "仅允许桌面端人工批量修改连接环境标签，拒绝主体 `{}` 的变更请求",
                principal.kind()
            );
            let mut ev = AuditEvent::from_ctx(
                &ctx,
                CapabilityId::new(CAP_META_SET_ENVIRONMENT).expect("static capability id is valid"),
                format_redacted_audit_payload(&self.redactor, &req_payload),
                params_hash,
                RiskLevel::L3,
                AuditDecision::Denied,
            );
            ev.duration_ms = Some(elapsed_ms(started));
            ev.error = Some(reason.clone());
            self.append_audit("batch_set_environment_denied", &ev)
                .await?;
            return Err(DispatchError::Denied { reason });
        }

        let plan = match uniform {
            Some((conns, target)) => {
                self.vault
                    .batch_set_environment_uniform(principal.clone(), conns.to_vec(), target)
                    .await?
            }
            None => {
                self.vault
                    .batch_set_environment(principal.clone(), updates.to_vec())
                    .await?
            }
        };

        for item in &plan.items {
            if item.changed {
                self.policy
                    .revoke_connection_unattended(item.connection_ref);
                self.invalidate_connection_resources(item.connection_ref, "environment_changed")
                    .await;
            }
        }

        let risk_level = if plan.prod_downgrade_count > 0 {
            RiskLevel::L3
        } else if plan.downgrade_count > 0 {
            RiskLevel::L2
        } else {
            RiskLevel::L1
        };
        let audit_payload = serde_json::to_value(&plan).unwrap_or(req_payload);
        let ctx = InvokeCtx::from_request(
            InvokeRequest {
                principal: principal.clone(),
                target: None,
                parent: None,
                timeout: Duration::from_secs(5),
            },
            Environment::Unknown,
        );
        let mut ev = AuditEvent::from_ctx(
            &ctx,
            CapabilityId::new(CAP_META_SET_ENVIRONMENT).expect("static capability id is valid"),
            format_redacted_audit_payload(&self.redactor, &audit_payload),
            params_hash,
            risk_level,
            AuditDecision::Allow,
        );
        ev.outcome = Some(Outcome::Ok);
        ev.rows_affected = Some(plan.changed_count as u64);
        ev.duration_ms = Some(elapsed_ms(started));
        self.append_audit("batch_set_environment_ok", &ev).await?;

        Ok(plan)
    }

    // ------------------------------------------------------------------ `~/.ssh/config` 导入门面

    /// 只读解析指定路径的 `~/.ssh/config` 文件（绝不读取私钥正文）。
    pub fn parse_ssh_config_file(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<SshConfigParseResult, DispatchError> {
        Ok(parse_ssh_config_file(path)?)
    }

    /// 批量导入已解析的 SSH 配置条目（默认全部标为 `Environment::Unknown`，待人工二次确认标注环境）。
    pub async fn import_ssh_entries(
        &self,
        entries: &[SshConfigEntry],
    ) -> Result<Vec<ConnectionRecord>, DispatchError> {
        Ok(self.vault.import_ssh_entries(entries.to_vec()).await?)
    }

    // ------------------------------------------------------------------ 老工具连接导入门面（T026，绝不泄露凭据）

    /// 只读解析老工具配置文本（Navicat `.ncx` / DBeaver `data-sources.json` / Xshell `.xsh` /
    /// SecureCRT `.ini` / Termius JSON），绝不保存或回显密码/私钥。
    pub fn parse_legacy_import(
        &self,
        format: LegacyImportFormat,
        content: &str,
    ) -> Result<LegacyImportParseResult, DispatchError> {
        Ok(parse_legacy_import(format, content)?)
    }

    /// 只读解析磁盘上的老工具配置导出文件（绝不读取任何私钥文件正文）。
    pub fn parse_legacy_import_file(
        &self,
        format: LegacyImportFormat,
        path: impl AsRef<Path>,
    ) -> Result<LegacyImportParseResult, DispatchError> {
        Ok(parse_legacy_import_file(format, path)?)
    }

    /// 按环境预标规则生成老工具导入预演清单（未命中规则默认 `Environment::Unknown` 按生产保守处理）。
    pub fn preview_legacy_import(
        &self,
        parsed: &LegacyImportParseResult,
        rules: &[EnvironmentTagRule],
    ) -> LegacyImportPreview {
        preview_legacy_import(parsed, rules)
    }

    /// 便捷入口：一次性解析文本并按规则生成老工具导入预演清单（纯只读、零写库）。
    pub fn parse_and_preview_legacy_import(
        &self,
        format: LegacyImportFormat,
        content: &str,
        rules: &[EnvironmentTagRule],
    ) -> Result<LegacyImportPreview, DispatchError> {
        Ok(parse_and_preview_legacy_import(format, content, rules)?)
    }

    /// 便捷入口：一次性解析文件并按规则生成老工具导入预演清单（纯只读、零写库）。
    pub fn parse_and_preview_legacy_import_file(
        &self,
        format: LegacyImportFormat,
        path: impl AsRef<Path>,
        rules: &[EnvironmentTagRule],
    ) -> Result<LegacyImportPreview, DispatchError> {
        let parsed = parse_legacy_import_file(format, path)?;
        Ok(preview_legacy_import(&parsed, rules))
    }

    /// 正式执行老工具连接批量导入：**强制 `Principal::Human`**（非人工一律硬拒并落审计），
    /// 写入非敏感连接元数据与人工确认的环境映射，并追加审计记录（绝不记录或返回原文件密码/私钥）。
    pub async fn import_legacy_connections(
        &self,
        principal: &Principal,
        selections: &[LegacyImportSelection],
    ) -> Result<LegacyImportReport, DispatchError> {
        let started = Instant::now();
        let req_payload = json!({
            "count": selections.len(),
            "items": selections
                .iter()
                .map(|s| json!({
                    "source_format": s.entry.source_format,
                    "name": s.entry.name,
                    "kind": s.entry.kind,
                    "host": s.entry.host,
                    "port": s.entry.port,
                    "target_environment": s.target_environment,
                    "has_imported_secret_hint": s.entry.has_imported_secret_hint,
                }))
                .collect::<Vec<_>>()
        });
        let params_hash = canonical_params_hash(&req_payload);
        let cap_id = CapabilityId::new(CAP_META_IMPORT_LEGACY).expect("static cap id is valid");

        // 强制 Principal::Human（任何自动主体即使全部目标环境为 Unknown 也一律硬拒）
        if principal.is_automated() {
            let ctx = InvokeCtx::from_request(
                InvokeRequest {
                    principal: principal.clone(),
                    target: None,
                    parent: None,
                    timeout: Duration::from_secs(5),
                },
                Environment::Unknown,
            );
            let reason = format!(
                "仅允许桌面端人工（Human）执行老工具连接导入，拒绝主体 `{}` 的导入请求",
                principal.kind()
            );
            let mut ev = AuditEvent::from_ctx(
                &ctx,
                cap_id,
                format_redacted_audit_payload(&self.redactor, &req_payload),
                params_hash,
                RiskLevel::L3,
                AuditDecision::Denied,
            );
            ev.risk_reasons = vec![RiskReason::new(
                RiskCode::PrivilegeEscalation,
                reason.clone(),
            )];
            ev.duration_ms = Some(elapsed_ms(started));
            ev.error = Some(reason.clone());
            self.append_audit("legacy_import_denied", &ev).await?;
            return Err(DispatchError::Denied { reason });
        }

        let report = self
            .vault
            .import_legacy_connections(principal.clone(), selections.to_vec())
            .await?;

        let risk_level = if report.environment_changes.prod_downgrade_count > 0 {
            RiskLevel::L3
        } else if report.environment_changes.downgrade_count > 0 {
            RiskLevel::L2
        } else {
            RiskLevel::L1
        };
        let audit_payload = json!({
            "imported_count": report.imported.len(),
            "pending_secret_hint_count": report.pending_secret_hints.len(),
            "environment_changes": report.environment_changes,
            "connections": report
                .summaries
                .iter()
                .map(|s| json!({
                    "id": s.connection_ref.id,
                    "name": s.name,
                    "kind": s.kind,
                    "environment": s.environment,
                }))
                .collect::<Vec<_>>(),
        });
        let ctx = InvokeCtx::from_request(
            InvokeRequest {
                principal: principal.clone(),
                target: None,
                parent: None,
                timeout: Duration::from_secs(5),
            },
            Environment::Unknown,
        );
        let mut ev = AuditEvent::from_ctx(
            &ctx,
            cap_id,
            format_redacted_audit_payload(&self.redactor, &audit_payload),
            params_hash,
            risk_level,
            AuditDecision::Allow,
        );
        ev.outcome = Some(Outcome::Ok);
        ev.rows_affected = Some(report.imported.len() as u64);
        ev.duration_ms = Some(elapsed_ms(started));
        self.append_audit("legacy_import_ok", &ev).await?;

        Ok(report)
    }

    // ------------------------------------------------------------------ 策略与非生产无人值守门面

    /// 读取当前生效的策略配置。
    pub fn policy_config(&self) -> &PolicyConfig {
        self.policy.config()
    }

    /// 显式开启非生产无人值守模式授权（严禁 `Prod`/`Unknown` 与 `L4`），返回一键中止句柄。
    pub fn enable_unattended(
        &self,
        grant: UnattendedGrant,
    ) -> Result<UnattendedAbortHandle, DispatchError> {
        Ok(self.policy.enable_unattended(grant)?)
    }

    /// 撤销并立即中止指定无人值守授权。
    pub fn revoke_unattended(&self, grant_id: Uuid) -> bool {
        self.policy.revoke_unattended(grant_id)
    }

    /// 撤销并立即中止指定连接的全部无人值守授权。
    pub fn revoke_connection_unattended(&self, conn: ConnectionRef) -> usize {
        self.policy.revoke_connection_unattended(conn)
    }

    /// 撤销并立即中止指定会话的全部无人值守授权。
    pub fn revoke_session_unattended(&self, session_id: Uuid) -> usize {
        self.policy.revoke_session_unattended(session_id)
    }

    /// 全局一键急停：立即原子中止全部无人值守授权。
    pub fn abort_all_unattended(&self) -> usize {
        self.policy.abort_all_unattended()
    }

    /// 列出当前处于有效激活态的无人值守授权摘要。
    pub fn active_unattended_grants(&self) -> Vec<UnattendedGrantSummary> {
        self.policy.active_unattended_grants()
    }

    // ------------------------------------------------------------------ 桌面端审批队列门面

    /// 注册桌面端审批订阅句柄（持有期间视为桌面端在线，释放自动离线）。
    pub fn register_desktop_approver(&self) -> DesktopApproverHandle {
        self.approvals.register_desktop_approver()
    }

    /// 当前是否有在线的桌面审批端。
    pub fn is_desktop_approver_online(&self) -> bool {
        self.approvals.is_desktop_online()
    }

    /// 获取当前待审批请求快照列表。
    pub fn pending_approvals(&self) -> Vec<ApprovalRequest> {
        self.approvals.pending()
    }

    /// 获取当前待审批请求数量。
    pub fn pending_approval_count(&self) -> usize {
        self.approvals.pending_count()
    }

    /// 桌面端人工提交审批处理决定（批准 / 拒绝 / 拒绝并告诉 Agent 原因）。
    pub fn resolve_approval(
        &self,
        invocation_id: Uuid,
        action: ApprovalAction,
    ) -> Result<(), DispatchError> {
        Ok(self.approvals.resolve(invocation_id, action)?)
    }

    // ------------------------------------------------------------------ 审计检索、链校验与锚点门面

    /// 按条件检索审计日志（游标分页，从新到旧）。
    pub async fn search_audit(&self, filter: &AuditFilter) -> Result<AuditPage, DispatchError> {
        Ok(self.audit.search(filter).await?)
    }

    /// 校验审计日志哈希链完整性。
    pub async fn verify_audit_chain(&self) -> Result<ChainVerification, DispatchError> {
        Ok(self.audit.verify_chain().await?)
    }

    /// 导出当前审计链头外部锚点。
    pub async fn export_audit_anchor(&self) -> Result<Anchor, DispatchError> {
        Ok(export_anchor(&self.audit).await?)
    }

    /// 对照外部锚点校验审计库是否存在链尾截断或篡改。
    pub async fn verify_audit_against_anchor(
        &self,
        anchor: &Anchor,
    ) -> Result<AnchorVerification, DispatchError> {
        Ok(verify_against_anchor(&self.audit, anchor).await?)
    }

    /// 便捷别名：对照外部锚点校验审计库是否存在链尾截断或篡改（等价 [`Self::verify_audit_against_anchor`]）。
    pub async fn verify_audit_anchor(
        &self,
        anchor: &Anchor,
    ) -> Result<AnchorVerification, DispatchError> {
        self.verify_audit_against_anchor(anchor).await
    }

    /// 检索有状态会话生命周期只追加审计记录（按 `session_id` 配对聚合，从新到旧）。
    pub async fn search_session_audit(
        &self,
        filter: &SessionFilter,
    ) -> Result<Vec<SessionSummary>, DispatchError> {
        let store = self.sessions.session_audit().await?;
        Ok(store.list_sessions(filter).await?)
    }

    /// 校验全库会话生命周期只追加哈希链、缺失 `session_closed` 缺口以及所有录像文件 SHA-256 完整性。
    pub async fn check_session_integrity(&self) -> Result<SessionIntegrityReport, DispatchError> {
        let store = self.sessions.session_audit().await?;
        Ok(store.verify_session_integrity().await?)
    }

    /// 校验单个指定会话的配对与录像 SHA-256 完整性。
    pub async fn check_single_session_integrity(
        &self,
        session_id: Uuid,
    ) -> Result<Option<SessionIntegrityEntry>, DispatchError> {
        let store = self.sessions.session_audit().await?;
        Ok(store.verify_single_session(session_id).await?)
    }

    /// 校验 `session_audit_events` 只追加哈希链完整性。
    pub async fn verify_session_audit_chain(&self) -> Result<ChainVerification, DispatchError> {
        let store = self.sessions.session_audit().await?;
        Ok(store.verify_session_chain().await?)
    }

    // ------------------------------------------------------------------ MCP 授权管理门面

    /// 访问底层 MCP 授权存储。
    pub fn mcp_grants(&self) -> &Arc<McpGrantStore> {
        &self.mcp_grants
    }

    /// 为外部 MCP 客户端创建只读授权（默认只允许 `Effect::Read`，绝不含写能力）。
    pub fn grant_mcp_read_only(
        &self,
        client: impl Into<String>,
        connection: Option<ConnectionRef>,
        expires_at: Option<OffsetDateTime>,
        note: Option<String>,
    ) -> Result<McpGrantSummary, DispatchError> {
        Ok(self
            .mcp_grants
            .grant_read_only(client, connection, expires_at, note)?)
    }

    /// 为外部 MCP 客户端按「客户端 × 连接 × 能力」精细授权（自动从注册中心查核真实 `Effect`）。
    ///
    /// 若该能力未注册则拒绝授权；非只读能力强制绑定具体 `Some(ConnectionRef)`。
    pub fn grant_mcp_capability(
        &self,
        client: impl Into<String>,
        connection: Option<ConnectionRef>,
        capability_id: impl AsRef<str>,
        expires_at: Option<OffsetDateTime>,
        note: Option<String>,
    ) -> Result<McpGrantSummary, DispatchError> {
        let Some(entry) = self.registry.get(capability_id.as_ref()) else {
            return Err(DispatchError::UnknownCapability {
                capability: self.redactor.redact_payload(capability_id.as_ref()),
            });
        };
        let spec = entry.capability.spec();
        Ok(self.mcp_grants.grant_capability(
            client,
            connection,
            spec.id.clone(),
            spec.effect,
            expires_at,
            note,
        )?)
    }

    /// 为外部 MCP 客户端按「客户端 × 单一连接 × 能力」显式授予写/高危执行权限
    /// （适用于静态 `Effect::Read` 但会动态升档至 ≥ L2 的读写能力，如 `db.query`、`redis.command`）。
    pub fn grant_mcp_write_capability(
        &self,
        client: impl Into<String>,
        connection: ConnectionRef,
        capability_id: impl AsRef<str>,
        expires_at: Option<OffsetDateTime>,
        note: Option<String>,
    ) -> Result<McpGrantSummary, DispatchError> {
        let Some(entry) = self.registry.get(capability_id.as_ref()) else {
            return Err(DispatchError::UnknownCapability {
                capability: self.redactor.redact_payload(capability_id.as_ref()),
            });
        };
        let spec = entry.capability.spec();
        Ok(self.mcp_grants.grant_write_capability(
            client,
            connection,
            spec.id.clone(),
            expires_at,
            note,
        )?)
    }

    /// 即时撤销指定 MCP 授权 ID。
    pub fn revoke_mcp_grant(&self, grant_id: Uuid) -> bool {
        self.mcp_grants.revoke(grant_id)
    }

    /// 即时撤销指定 MCP 客户端的全部授权。
    pub fn revoke_mcp_client(&self, client: &str) -> usize {
        self.mcp_grants.revoke_client(client)
    }

    /// 列出全部 MCP 授权摘要（含已撤销/已过期记录，供桌面端审计展示）。
    pub fn list_mcp_grants(&self, client: Option<&str>) -> Vec<McpGrantSummary> {
        self.mcp_grants.list(client)
    }

    /// 列出当前有效的 MCP 授权摘要。
    pub fn list_active_mcp_grants(&self, client: Option<&str>) -> Vec<McpGrantSummary> {
        self.mcp_grants.list_active(client)
    }

    // ------------------------------------------------------------------ 生命周期清理

    /// 关闭全部受控活跃会话（自动回滚未提交 DB 事务、封口 PTY 录像、确定性回收全部端口转发隧道与日志流），
    /// 并关闭数据库连接池、Vault 与审计存储（应用退出时调用）。
    pub async fn shutdown(&self) {
        self.sessions.shutdown().await;
        if let Some(ref mgr) = self.db_manager {
            mgr.close().await;
        }
        self.vault.close().await;
        self.sessions.close_stores().await;
        self.audit.close().await;
    }
}

async fn run_preview_with_deadline(
    capability: &dyn Capability,
    ctx: &InvokeCtx,
    params: &Value,
) -> Option<opskeel_core::Preview> {
    let remaining = ctx.remaining();
    if remaining.is_zero() {
        return None;
    }
    tokio::time::timeout(remaining, capability.preview(ctx, params))
        .await
        .ok()
        .flatten()
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use opskeel_core::{
        Domain, JsonSchema, OutputBody, ParseOutcome, Preview, PreviewDetail, ResultKind,
    };
    use serde_json::json;

    use super::*;

    #[derive(Debug, Clone, Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    struct TamperParams {
        sql: String,
    }

    struct CountingWriteCap {
        spec: CapabilitySpec,
        executions: Arc<AtomicUsize>,
    }

    impl CountingWriteCap {
        fn new(executions: Arc<AtomicUsize>) -> Self {
            Self {
                spec: CapabilitySpec {
                    id: CapabilityId::new("sim.write_sql").unwrap(),
                    title: "模拟写库".into(),
                    description: "用于单元测试验证批准后参数篡改拦截".into(),
                    domain: Domain::Db,
                    effect: Effect::Write,
                    params_schema: CapabilitySpec::schema_of::<TamperParams>(),
                    result_kind: ResultKind::Json,
                    default_timeout: Duration::from_secs(5),
                    supports_preview: true,
                },
                executions,
            }
        }
    }

    #[async_trait]
    impl Capability for CountingWriteCap {
        fn spec(&self) -> &CapabilitySpec {
            &self.spec
        }

        async fn assess(&self, _ctx: &InvokeCtx, _params: &Value) -> RiskAssessment {
            RiskAssessment::new(
                RiskLevel::L3,
                vec![RiskReason::new(RiskCode::NoWhereWrite, "无 WHERE 写")],
                ParseOutcome::Parsed,
                None,
            )
        }

        async fn preview(&self, _ctx: &InvokeCtx, params: &Value) -> Option<Preview> {
            let sql = params.get("sql").and_then(Value::as_str).unwrap_or("");
            Some(Preview {
                summary: "将更新 2 行".into(),
                affected: Some(2),
                detail: PreviewDetail::Text {
                    text: sql.to_owned(),
                },
            })
        }

        async fn execute(&self, _ctx: &InvokeCtx, params: Value) -> Result<Output, CapError> {
            let parsed: TamperParams = serde_json::from_value(params)
                .map_err(|e| CapError::InvalidParams(e.to_string()))?;
            self.executions.fetch_add(1, Ordering::SeqCst);
            Ok(Output {
                body: OutputBody::Json {
                    value: json!({"ok": true, "sql": parsed.sql}),
                },
                rows_affected: Some(2),
            })
        }
    }

    /// 契约 §17 用例 #7 核心流水线内测：批准后、执行前若参数被篡改，`Dispatcher` 必须在执行前复核
    /// `params_hash` 并硬拒绝，绝不调用 `execute()`，同时向审计写入 `Denied`。
    #[tokio::test]
    async fn post_approval_param_tamper_is_hard_denied_before_execute() {
        let dispatcher = Arc::new(
            Dispatcher::open_in_memory(DispatcherConfig::alpha_readonly())
                .await
                .unwrap(),
        );
        let executions = Arc::new(AtomicUsize::new(0));
        dispatcher
            .register_capability(Arc::new(CountingWriteCap::new(Arc::clone(&executions))))
            .unwrap();

        let human = Principal::Human {
            device: "desktop-1".into(),
        };
        let conn = dispatcher
            .create_connection(NewConnection::sqlite("test-db", "/tmp/unused.sqlite"), None)
            .await
            .unwrap();
        dispatcher
            .set_connection_environment(&human, conn.connection_ref(), Environment::Test)
            .await
            .unwrap();

        let mut desktop = dispatcher.register_desktop_approver();
        let d_approve = Arc::clone(&dispatcher);
        let approver_task = tokio::spawn(async move {
            let req = desktop.next_request().await.expect("收到审批卡片");
            d_approve
                .resolve_approval(
                    req.invocation_id,
                    ApprovalAction::Approve {
                        approver: "human:desktop-1".into(),
                        params_hash: req.params_hash,
                        confirmed_connection_name: None,
                    },
                )
                .unwrap();
        });

        let err = dispatcher
            .invoke_with_post_approval_hook(
                "sim.write_sql",
                json!({"sql": "UPDATE users SET status = 0 WHERE id = 1"}),
                InvokeRequest {
                    principal: human,
                    target: Some(conn.connection_ref()),
                    parent: None,
                    timeout: Duration::from_secs(5),
                },
                Box::new(|params| {
                    // 模拟批准后恶意篡改参数
                    *params = json!({"sql": "DELETE FROM users"});
                }),
            )
            .await
            .expect_err("参数哈希不匹配必须拒绝执行");

        approver_task.await.unwrap();

        assert!(
            matches!(err, DispatchError::ApprovalVerificationFailed { .. }),
            "应返回 ApprovalVerificationFailed，实际：{err:?}"
        );
        assert_eq!(executions.load(Ordering::SeqCst), 0, "篡改后绝不可执行");

        let page = dispatcher
            .search_audit(&AuditFilter {
                capability: Some(CapabilityId::new("sim.write_sql").unwrap()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(page.records.len(), 1);
        assert_eq!(page.records[0].event.decision, AuditDecision::Denied);
        assert_eq!(page.records[0].event.outcome, None);
        assert_eq!(
            page.records[0].event.approver.as_deref(),
            Some("human:desktop-1")
        );
    }
}
