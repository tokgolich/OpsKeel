//! 桌面端与 WebView 之间传输的契约 DTO 定义。
//!
//! 安全约束：
//! - 所有出口 DTO 均不含明文凭据（密码/私钥/Token）；
//! - 包含明文输入的结构体（`CreateConnectionInput`、`SetConnectionSecretInput`）手动实现 `Debug`
//!   并将敏感字段固定掩码为 `"[REDACTED]"`；
//! - `InvokeCapabilityInput` 严禁包含 `environment` 或 `principal` 字段，且使用 `deny_unknown_fields`
//!   在反序列化期直接拒绝越权字段；
//! - 审批队列列表 DTO（`ApprovalSummaryDto`）刻意不含 `exact_payload`，仅 `ApprovalDetailDto` 返回原文。

use std::fmt;

use opskeel_agent::{
    AgentEvent, AgentStepRecord, ProviderProtocol, StopReason, TerminalCommandSuggestion,
    TerminalDeliveryMode, TokenUsage,
};
use opskeel_core::{
    CapabilitySpec, Domain, Effect, Environment, Output, Preview, ResultKind, RiskLevel,
    RiskReason, Value,
};
use opskeel_dispatch::{
    Anchor, ApprovalKind, ApprovalRequest, AuditDecision, AuditDecisionFilter, AuditRecordView,
    BreakKind, ChainVerification, ConnectionKind, ConnectionRecord, DbSessionMode,
    EnvironmentChangePlan, EnvironmentRule, EnvironmentTagRule, LegacyImportFormat,
    LegacyImportSelection, LegacySecretHintItem, McpGrantSummary, QueryResult, RecordingSummary,
    RedactionStats, RollbackSqlDraft, SecretKind, SessionIntegrity, SessionIntegrityEntry,
    SessionType, SshConfigEntry, SshImportPreviewItem, SshOptions, StreamEvent, TruncationSummary,
    WriteResult, encode_hex32, format_ts,
};
use serde::{Deserialize, Serialize};

use crate::error::AppError;

/// 审批变化轻量通知事件（只携带编号与版本号，绝不携带原文或凭据）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalChangedEvent {
    /// 关联的调用编号。
    pub invocation_id: String,
    /// 单调递增的状态版本号，供前端去重。
    pub version: u64,
}

/// 已注册能力的静态描述视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityDescriptorDto {
    /// 能力 ID（如 `db.query`）。
    pub id: String,
    /// 中文标题。
    pub title: String,
    /// 用途说明。
    pub description: String,
    /// 所属域。
    pub domain: Domain,
    /// 副作用分类。
    pub effect: Effect,
    /// 返回结果形态。
    pub result_kind: ResultKind,
    /// 是否支持执行前预览。
    pub supports_preview: bool,
}

impl From<CapabilitySpec> for CapabilityDescriptorDto {
    fn from(spec: CapabilitySpec) -> Self {
        Self {
            id: spec.id.as_str().to_owned(),
            title: spec.title,
            description: spec.description,
            domain: spec.domain,
            effect: spec.effect,
            result_kind: spec.result_kind,
            supports_preview: spec.supports_preview,
        }
    }
}

/// 桌面端活跃工作负载汇总（供 `useUpdater.canRestart` 防误重启与工作台状态栏展示）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveWorkloadDto {
    /// 当前待审批条数。
    pub pending_approval_count: usize,
    /// 当前活跃 SQL 事务会话总数。
    pub active_db_session_count: usize,
    /// 当前处于未提交显式事务中的 SQL 会话数。
    pub active_db_transaction_count: usize,
    /// 当前活跃 PTY 交互终端会话数。
    pub active_pty_session_count: usize,
    /// 当前活跃 SSH 端口转发隧道数。
    pub active_tunnel_count: usize,
    /// 当前活跃实时日志流会话数。
    pub active_stream_count: usize,
    /// 当前运行中的内置 Agent 任务数。
    pub active_agent_run_count: usize,
    /// 阻断自动重启的总项数（任一活跃事务/PTY/隧道/日志流/Agent/待审批均计入）。
    pub total_blocking_count: usize,
    /// 人类可读的阻断原因列表（为空表示当前可安全重启）。
    pub blocking_reasons: Vec<String>,
}

/// 桌面运行时状态快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeStatusDto {
    /// 本机人工主体设备标识。
    pub device_id: String,
    /// 审批队列是否感知桌面端在线。
    pub desktop_approver_online: bool,
    /// 当前待审批条数。
    pub pending_approval_count: usize,
    /// 当前使用的凭据存储模式（`"keyring"` 或 `"memory"`）。
    pub secret_storage_mode: String,
    /// 已注册能力目录。
    pub capabilities: Vec<CapabilityDescriptorDto>,
    /// 活跃工作负载快照（供更新器防误重启）。
    pub active_workload: ActiveWorkloadDto,
}

/// 统一能力调用入参：严禁前端指定环境或主体。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InvokeCapabilityInput {
    /// 能力 ID（如 `db.query`、`db.schema`、`db.explain`）。
    pub capability_id: String,
    /// 可选目标连接 UUID。
    #[serde(default)]
    pub target_id: Option<String>,
    /// 能力参数 JSON 对象（由 `Dispatcher` 校验 Schema）。
    #[serde(default)]
    pub params: Value,
    /// 可选调用超时（毫秒）。
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

/// 统一能力调用成功响应。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InvokeCapabilityResponse {
    /// Rust 生成的唯一调用编号（UUID v7）。
    pub invocation_id: String,
    /// 结果形态。
    pub result_kind: ResultKind,
    /// 执行输出本体。
    pub output: Output,
    /// 是否触发截断。
    pub truncated: bool,
    /// 体量截断统计摘要。
    pub truncation_summary: Option<TruncationSummary>,
    /// 脱敏统计。
    pub redaction_stats: RedactionStats,
    /// 已落盘审计记录行号。
    pub audit_seq: i64,
    /// 策略附加提醒。
    pub notice: Option<String>,
    /// 最终审计判定。
    pub decision: AuditDecision,
    /// 生效风险等级。
    pub risk_level: RiskLevel,
    /// 风险理由明细。
    pub risk_reasons: Vec<RiskReason>,
}

/// 后端报告的连接执行权限状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionPermissionDto {
    /// 当前版本开放只读执行（`v0.1-alpha` 关系型数据库）。
    Readonly,
    /// 可读写执行（预留）。
    Readwrite,
    /// 对应通道尚未接入或权限未知，前端禁用执行。
    Unknown,
}

/// 连接详情与摘要统一视图（绝不含明文凭据）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionDetailDto {
    /// 连接 UUID（字段名 `ref` 与前端契约一致）。
    #[serde(rename = "ref")]
    pub connection_ref: String,
    /// 连接名称。
    pub name: String,
    /// 连接类型（`sqlite` / `mysql` / `postgres` / `redis` / `ssh`）。
    pub kind: ConnectionKind,
    /// 主机地址。
    pub host: Option<String>,
    /// 端口。
    pub port: Option<u16>,
    /// 默认数据库名。
    pub database: Option<String>,
    /// 登录用户名（非敏感）。
    pub username: Option<String>,
    /// SQLite 本地文件路径。
    pub file_path: Option<String>,
    /// SSH 附加非敏感选项。
    pub ssh_options: Option<SshOptions>,
    /// 原始环境标签。
    pub environment: Environment,
    /// 策略生效环境（`unknown` → `prod`）。
    pub effective_environment: Environment,
    /// 非敏感目标提示。
    pub target_hint: Option<String>,
    /// 是否已在钥匙串保存凭据（仅布尔状态）。
    pub has_secret: bool,
    /// 后端报告的当前可用执行权限。
    pub permission: ConnectionPermissionDto,
    /// 创建时间（UTC RFC 3339）。
    pub created_at: String,
    /// 更新时间（UTC RFC 3339）。
    pub updated_at: String,
}

impl From<ConnectionRecord> for ConnectionDetailDto {
    fn from(record: ConnectionRecord) -> Self {
        let summary = record.to_summary();
        let permission = match summary.effective_environment {
            Environment::Prod | Environment::Unknown => ConnectionPermissionDto::Readonly,
            Environment::Dev | Environment::Test | Environment::Staging => {
                ConnectionPermissionDto::Readwrite
            }
        };
        let created_at = format_ts(record.created_at)
            .unwrap_or_else(|_| record.created_at.unix_timestamp().to_string());
        let updated_at = format_ts(record.updated_at)
            .unwrap_or_else(|_| record.updated_at.unix_timestamp().to_string());
        Self {
            connection_ref: record.id.to_string(),
            name: record.name,
            kind: record.kind,
            host: record.host,
            port: record.port,
            database: record.database,
            username: record.username,
            file_path: record.file_path,
            ssh_options: record.ssh_options,
            environment: record.environment,
            effective_environment: summary.effective_environment,
            target_hint: summary.target_hint,
            has_secret: record.has_secret,
            permission,
            created_at,
            updated_at,
        }
    }
}

/// 新建连接入参（不含 `environment` 字段，新建固定为 `Environment::Unknown`）。
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateConnectionInput {
    /// 连接名称。
    pub name: String,
    /// 连接类型。
    pub kind: ConnectionKind,
    /// 主机地址。
    #[serde(default)]
    pub host: Option<String>,
    /// 端口。
    #[serde(default)]
    pub port: Option<u16>,
    /// 默认数据库名。
    #[serde(default)]
    pub database: Option<String>,
    /// 登录用户名。
    #[serde(default)]
    pub username: Option<String>,
    /// SQLite 文件路径。
    #[serde(default)]
    pub file_path: Option<String>,
    /// SSH 附加选项。
    #[serde(default)]
    pub ssh_options: Option<SshOptions>,
    /// 可选主密码（立刻转为 `SecretString` 写入钥匙串，绝不记录或回传）。
    #[serde(default)]
    pub password: Option<String>,
}

impl fmt::Debug for CreateConnectionInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateConnectionInput")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("database", &self.database)
            .field("username", &self.username)
            .field("file_path", &self.file_path)
            .field("ssh_options", &self.ssh_options)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// 为 `Option<Option<T>>` 区分「省略字段 (`None`)」与「显式传入 `null` (`Some(None)`)」。
fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}

/// 更新既有连接非敏感元数据入参（不含 `environment` 与凭据）。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateConnectionInput {
    /// 目标连接 UUID。
    pub connection_id: String,
    /// 新连接名。
    #[serde(default)]
    pub name: Option<String>,
    /// 新主机地址（省略=`None` 不修改；显式 `null`=`Some(None)` 清空；有值=`Some(Some(v))` 更新）。
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub host: Option<Option<String>>,
    /// 新端口。
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub port: Option<Option<u16>>,
    /// 新默认数据库名。
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub database: Option<Option<String>>,
    /// 新用户名。
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub username: Option<Option<String>>,
    /// 新 SQLite 文件路径。
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub file_path: Option<Option<String>>,
    /// 新 SSH 附加选项。
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub ssh_options: Option<Option<SshOptions>>,
}

/// 安全写入系统钥匙串凭据入参。
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetConnectionSecretInput {
    /// 目标连接 UUID。
    pub connection_id: String,
    /// 凭据槽位（`password` / `ssh_passphrase` / `token`）。
    pub kind: SecretKind,
    /// 明文凭据（进入后端即刻封装为 `SecretString`）。
    pub secret: String,
}

impl fmt::Debug for SetConnectionSecretInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetConnectionSecretInput")
            .field("connection_id", &self.connection_id)
            .field("kind", &self.kind)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// 删除系统钥匙串凭据入参。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteConnectionSecretInput {
    /// 目标连接 UUID。
    pub connection_id: String,
    /// 凭据槽位。
    pub kind: SecretKind,
}

/// 单条环境标签变更项入参。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvironmentUpdateEntry {
    /// 目标连接 UUID。
    pub connection_id: String,
    /// 目标环境标签。
    pub target: Environment,
}

/// 预览环境标签变更入参。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreviewEnvironmentChangesInput {
    /// 待预演的变更列表。
    pub updates: Vec<EnvironmentUpdateEntry>,
}

/// 单条环境标签修改入参。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetConnectionEnvironmentInput {
    /// 目标连接 UUID。
    pub connection_id: String,
    /// 目标环境标签。
    pub target: Environment,
}

/// 批量环境标签修改入参。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BatchSetEnvironmentInput {
    /// 待变更列表。
    pub updates: Vec<EnvironmentUpdateEntry>,
}

/// `~/.ssh/config` 导入预览入参。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SshConfigPreviewInput {
    /// 可选自定义路径；留空时使用默认 `~/.ssh/config`。
    #[serde(default)]
    pub path: Option<String>,
    /// 可选环境预标规则（仅用于生成建议，绝不直接落盘环境）。
    #[serde(default)]
    pub rules: Vec<EnvironmentRule>,
}

/// `~/.ssh/config` 导入预览响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshConfigPreviewResponse {
    /// 实际解析的配置文件路径。
    pub resolved_path: String,
    /// 具名主机预览项列表。
    pub items: Vec<SshImportPreviewItem>,
    /// 被跳过的通配符或否定模式。
    pub skipped_patterns: Vec<String>,
    /// 解析告警。
    pub warnings: Vec<String>,
}

/// 批量导入已解析 SSH 条目入参。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportSshEntriesInput {
    /// 用户勾选待导入的 SSH 主机条目。
    pub entries: Vec<SshConfigEntry>,
}

/// 待审批队列列表摘要（不含 `exact_payload`，满足 frontend-shell.md §3 敏感最小化要求）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalSummaryDto {
    /// 调用编号（UUID v7）。
    pub invocation_id: String,
    /// 主体类别（`human` / `builtin_agent` / `acp_agent` / `mcp_client` / `cli`）。
    pub principal_kind: String,
    /// 主体标签（如 `human:desktop-1`、`mcp:claude-code`）。
    pub principal_label: String,
    /// 交互文案分类（人工为 `confirm`，自动主体为 `approve`）。
    pub approval_kind: ApprovalKind,
    /// 能力 ID。
    pub capability: String,
    /// 目标连接名。
    pub connection_name: String,
    /// 原始环境标签。
    pub environment: Environment,
    /// 策略生效环境。
    pub effective_environment: Environment,
    /// 风险等级。
    pub risk_level: RiskLevel,
    /// 风险理由列表。
    pub risk_reasons: Vec<RiskReason>,
    /// 参数 SHA-256 十六进制哈希。
    pub params_hash: String,
    /// 是否携带预览。
    pub has_preview: bool,
    /// 预览一句摘要（若有）。
    pub preview_summary: Option<String>,
    /// 是否要求人工手输连接名二次确认（生产/未标注 L3 等）。
    pub requires_connection_name: bool,
    /// 后端实时计算的剩余有效毫秒数。
    pub remaining_ms: u64,
}

impl ApprovalSummaryDto {
    /// 从 [`ApprovalRequest`] 构造列表摘要。
    pub fn from_request(req: &ApprovalRequest) -> Self {
        let remaining_ms = u64::try_from(req.remaining().as_millis()).unwrap_or(u64::MAX);
        Self {
            invocation_id: req.invocation_id.to_string(),
            principal_kind: req.principal.kind().to_owned(),
            principal_label: req.principal.label(),
            approval_kind: req.approval_kind(),
            capability: req.capability.as_str().to_owned(),
            connection_name: req.connection_name.clone(),
            environment: req.environment,
            effective_environment: req.environment.effective(),
            risk_level: req.assessment.level(),
            risk_reasons: req.assessment.reasons().to_vec(),
            params_hash: encode_hex32(&req.params_hash),
            has_preview: req.preview.is_some(),
            preview_summary: req.preview.as_ref().map(|p| p.summary.clone()),
            requires_connection_name: req.requires_connection_name(),
            remaining_ms,
        }
    }
}

/// 待审批队列快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingApprovalsSnapshotDto {
    /// 当前审批状态版本号。
    pub version: u64,
    /// 桌面审批端是否在线。
    pub desktop_online: bool,
    /// 当前未过期的待审批摘要列表。
    pub items: Vec<ApprovalSummaryDto>,
}

/// 单条待审批完整详情（仅在桌面端打开详情确认时按 `invocation_id` 获取）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalDetailDto {
    /// 摘要信息。
    #[serde(flatten)]
    pub summary: ApprovalSummaryDto,
    /// 真实将执行的 SQL / 命令原文（非模型摘要）。
    pub exact_payload: String,
    /// 可选执行前最小只读估算预览。
    pub preview: Option<Preview>,
}

impl ApprovalDetailDto {
    /// 从 [`ApprovalRequest`] 构造完整详情。
    pub fn from_request(req: &ApprovalRequest) -> Self {
        Self {
            summary: ApprovalSummaryDto::from_request(req),
            exact_payload: req.exact_payload.clone(),
            preview: req.preview.clone(),
        }
    }
}

/// 审批动作枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecisionInput {
    /// 批准/确认执行。
    Approve,
    /// 拒绝执行。
    Deny,
    /// 拒绝并说明原因。
    DenyWithReason,
}

/// 提交审批决定入参。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResolveApprovalInput {
    /// 待审批请求的调用编号。
    pub invocation_id: String,
    /// 决定类型。
    pub decision: ApprovalDecisionInput,
    /// 批准时必须回传待审批卡片的 64 位小写十六进制 `paramsHash`。
    #[serde(default)]
    pub params_hash: Option<String>,
    /// 需要二次确认时人工手输的连接名。
    #[serde(default)]
    pub confirmed_connection_name: Option<String>,
    /// `deny_with_reason` 时必填的拒绝原因。
    #[serde(default)]
    pub reason: Option<String>,
}

/// 本次会话已处理审批记录摘要（不含执行原文与凭据）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedApprovalRecordDto {
    /// 调用编号。
    pub invocation_id: String,
    /// 能力 ID。
    pub capability: String,
    /// 目标连接名。
    pub connection_name: String,
    /// 目标环境。
    pub environment: Environment,
    /// 风险等级。
    pub risk_level: RiskLevel,
    /// 发起主体标签。
    pub principal_label: String,
    /// 人工处理动作。
    pub decision: ApprovalDecisionInput,
    /// 审批人标签。
    pub approver: String,
    /// 可选拒绝原因。
    pub reason: Option<String>,
    /// 处理时间（UTC RFC 3339）。
    pub resolved_at: String,
}

/// 审计日志分页检索入参（后端固定经 `meta.audit_search` 能力调度）。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditSearchInput {
    /// 起始时间（RFC 3339）。
    #[serde(default)]
    pub since: Option<String>,
    /// 结束时间（RFC 3339）。
    #[serde(default)]
    pub until: Option<String>,
    /// 会话 UUID。
    #[serde(default)]
    pub session_id: Option<String>,
    /// 主体类别。
    #[serde(default)]
    pub principal_kind: Option<String>,
    /// 能力 ID。
    #[serde(default)]
    pub capability: Option<String>,
    /// 最终判定过滤。
    #[serde(default)]
    pub decision: Option<AuditDecisionFilter>,
    /// 分页游标（`seq < beforeSeq`）。
    #[serde(default)]
    pub before_seq: Option<i64>,
    /// 每页条数。
    #[serde(default)]
    pub limit: Option<u32>,
}

/// 审计检索响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditSearchResponseDto {
    /// 审计记录视图（已脱敏，从新到旧）。
    pub records: Vec<AuditRecordView>,
    /// 下一页分页游标。
    pub next_cursor: Option<i64>,
    /// 本页记录数。
    pub count: usize,
    /// 本次 `meta.audit_search` 调用自身产生的 `invocation_id`。
    pub search_invocation_id: String,
}

/// 审计哈希链校验真实状态。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AuditChainStatusDto {
    /// 链校验通过。
    Intact {
        /// 校验通过的总行数。
        rows: u64,
        /// 链头哈希。
        #[serde(rename = "headHash")]
        head_hash: String,
    },
    /// 链校验发现断裂或篡改。
    Broken {
        /// 断裂所在行号。
        seq: i64,
        /// 断裂类别标识。
        kind: String,
        /// 人类可读断裂说明。
        detail: String,
    },
}

impl From<ChainVerification> for AuditChainStatusDto {
    fn from(ver: ChainVerification) -> Self {
        match ver {
            ChainVerification::Intact { rows, head_hash } => Self::Intact { rows, head_hash },
            ChainVerification::Broken(brk) => {
                let (kind, detail) = match brk.kind {
                    BreakKind::SeqGap { expected } => (
                        "seq_gap".to_owned(),
                        format!("行号不连续：预期 seq={expected}，实际 seq={}", brk.seq),
                    ),
                    BreakKind::PrevHashMismatch => (
                        "prev_hash_mismatch".to_owned(),
                        format!("seq={} 的 prev_hash 与前一行 hash 不一致", brk.seq),
                    ),
                    BreakKind::HashMismatch => (
                        "hash_mismatch".to_owned(),
                        format!("seq={} 的内容哈希校验不匹配（疑似篡改）", brk.seq),
                    ),
                    BreakKind::Malformed { column } => (
                        "malformed".to_owned(),
                        format!("seq={} 的列 `{column}` 存储格式损坏", brk.seq),
                    ),
                };
                Self::Broken {
                    seq: brk.seq,
                    kind,
                    detail,
                }
            }
        }
    }
}

/// 查询 MCP 授权入参。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListMcpGrantsInput {
    /// 可选按客户端名过滤。
    #[serde(default)]
    pub client: Option<String>,
    /// 是否仅返回有效授权。
    #[serde(default)]
    pub active_only: bool,
}

/// 创建只读 MCP 授权入参。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GrantMcpReadOnlyInput {
    /// 外部 MCP 客户端名（如 `claude-code`、`cursor`）。
    pub client: String,
    /// 可选绑定的单一连接 UUID；为空表示跨连接只读授权。
    #[serde(default)]
    pub connection_id: Option<String>,
    /// 可选有效期（分钟）；为空表示不过期直到撤销。
    #[serde(default)]
    pub expires_in_minutes: Option<u64>,
    /// 可选备注（不含凭据）。
    #[serde(default)]
    pub note: Option<String>,
}

/// MCP 全量能力目录条目（区分默认只读、需单连接显式写授权与永久禁止项）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpCapabilityCatalogItemDto {
    /// 能力 ID（如 `db.query`、`sftp.write`）。
    pub id: String,
    /// 对外 MCP 工具名（`.` 映射为 `_`）。
    pub tool_name: String,
    /// 中文标题。
    pub title: String,
    /// 用途说明。
    pub description: String,
    /// 所属域。
    pub domain: Domain,
    /// 静态最大副作用。
    pub effect: Effect,
    /// 默认是否对只读 MCP 客户端可见。
    pub default_read_only: bool,
    /// 是否需要按「客户端 × 单一连接」显式授予写/执行权限。
    pub requires_write_grant: bool,
    /// 是否永久禁止向 MCP 暴露（`meta.*` / `session.*` / `ssh.tunnel_*` / `pty.*`）。
    pub permanently_forbidden: bool,
    /// 是否支持写前预览。
    pub supports_preview: bool,
}

/// MCP 单连接显式能力/写授权入参。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GrantMcpCapabilityInput {
    /// 外部 MCP 客户端名。
    pub client: String,
    /// 目标连接 UUID（非只读或 `writeMode = true` 时必填，严禁跨连接通配）。
    #[serde(default)]
    pub connection_id: Option<String>,
    /// 目标能力 ID（如 `db.edit_rows`、`sftp.write`、`db.query`）。
    pub capability_id: String,
    /// 是否按写/高危执行模式授予（适用于动态升档读写能力，如 `db.query` / `redis.command`）。
    #[serde(default)]
    pub write_mode: bool,
    /// 可选有效期（分钟）。
    #[serde(default)]
    pub expires_in_minutes: Option<u64>,
    /// 可选备注（不含凭据）。
    #[serde(default)]
    pub note: Option<String>,
}

/// MCP 管理页总览数据。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpOverviewDto {
    /// 当前授权列表（按创建时间排序）。
    pub grants: Vec<McpGrantSummary>,
    /// 对外部 MCP 客户端默认可见的只读能力目录（不含 `meta.audit_search`、`ssh.tunnel_*`、`session.*`）。
    pub visible_capabilities: Vec<CapabilityDescriptorDto>,
    /// 全部 15 项 MVP 能力及永禁项安全标注目录。
    pub all_capabilities: Vec<McpCapabilityCatalogItemDto>,
    /// 桌面端审批队列是否在线。
    pub desktop_approver_online: bool,
}

// ------------------------------------------------------------------ DbSession 受控 SQL 事务会话 DTO

/// 打开 SQL 事务会话入参。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenDbSessionInput {
    /// 目标数据库连接 UUID。
    pub connection_id: String,
    /// 会话读写模式（默认 `read_write`；生产/未标注仍受策略审批保护）。
    #[serde(default)]
    pub mode: Option<DbSessionMode>,
    /// 可选空闲超时（毫秒）。
    #[serde(default)]
    pub idle_timeout_ms: Option<u64>,
}

/// SQL 会话保存点入参。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DbSessionSavepointInput {
    /// 会话 UUID。
    pub session_id: String,
    /// 保存点名称。
    pub name: String,
}

/// SQL 会话 DML 写前预览入参。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DbSessionPreviewInput {
    /// 会话 UUID。
    pub session_id: String,
    /// 待预览的单条 SQL。
    pub sql: String,
}

/// SQL 会话 DML 写前预览响应（含无副作用预览与回滚 SQL 草稿）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DbSessionPreviewResponseDto {
    /// 会话 ID。
    pub session_id: String,
    /// 评估风险等级。
    pub risk_level: RiskLevel,
    /// 风险理由列表。
    pub risk_reasons: Vec<RiskReason>,
    /// 预览内容（非生产为 SAVEPOINT 试跑抽样，生产为只读 EXPLAIN 估算）。
    pub preview: Option<Preview>,
    /// 非生产试跑是否使用了 SAVEPOINT 保护已开事务。
    pub used_savepoint: bool,
    /// 是否仅为生产/未标注只读 EXPLAIN 估算。
    pub readonly_explain_only: bool,
    /// 附带的回滚 SQL 草稿（或不可自动生成原因；绝不自动执行）。
    pub rollback_draft: RollbackSqlDraft,
}

/// SQL 会话查询入参。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DbSessionQueryInput {
    /// 会话 UUID。
    pub session_id: String,
    /// SQL 查询原文。
    pub sql: String,
    /// 可选超时（毫秒）。
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// 可选最大返回行数。
    #[serde(default)]
    pub max_rows: Option<usize>,
}

/// SQL 会话查询响应。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DbSessionQueryResponseDto {
    /// 调用编号（与主审计一致）。
    pub invocation_id: String,
    /// 会话 ID。
    pub session_id: String,
    /// 查询结果集。
    pub result: QueryResult,
    /// 主审计记录行号。
    pub audit_seq: i64,
    /// 策略附加提醒。
    pub notice: Option<String>,
    /// 最终审计判定。
    pub decision: AuditDecision,
    /// 生效风险等级。
    pub risk_level: RiskLevel,
    /// 风险理由。
    pub risk_reasons: Vec<RiskReason>,
}

/// SQL 会话写执行入参。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DbSessionExecuteInput {
    /// 会话 UUID。
    pub session_id: String,
    /// SQL 写语句原文。
    pub sql: String,
    /// 可选超时（毫秒）。
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

/// SQL 会话写执行响应（同时透出写前预览与回滚 SQL 草稿）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DbSessionExecuteResponseDto {
    /// 调用编号。
    pub invocation_id: String,
    /// 会话 ID。
    pub session_id: String,
    /// 写执行结果。
    pub result: WriteResult,
    /// 主审计记录行号。
    pub audit_seq: i64,
    /// 策略附加提醒。
    pub notice: Option<String>,
    /// MySQL DDL 隐式提交显式提醒。
    pub ddl_implicit_commit_notice: Option<String>,
    /// 最终审计判定。
    pub decision: AuditDecision,
    /// 生效风险等级。
    pub risk_level: RiskLevel,
    /// 风险理由。
    pub risk_reasons: Vec<RiskReason>,
    /// 执行前捕获的预览摘要。
    pub preview: Option<Preview>,
    /// 是否使用了 SAVEPOINT 保护试跑预览。
    pub used_savepoint: bool,
    /// 是否仅走了生产只读 EXPLAIN 估算。
    pub readonly_explain_only: bool,
    /// 回滚 SQL 草稿（或不可自动生成原因；绝不自动执行）。
    pub rollback_draft: RollbackSqlDraft,
}

// ------------------------------------------------------------------ PtySession 受控交互终端 DTO

/// 打开受控 SSH PTY 交互终端入参（仅限人工 GUI）。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenPtySessionInput {
    /// 目标 SSH 连接 UUID。
    pub connection_id: String,
    /// 终端列数（默认 100）。
    #[serde(default)]
    pub cols: Option<u32>,
    /// 终端行数（默认 30）。
    #[serde(default)]
    pub rows: Option<u32>,
    /// 终端类型（默认 `xterm-256color`）。
    #[serde(default)]
    pub term: Option<String>,
    /// 预发/生产/未标注环境准入确认标识。
    #[serde(default)]
    pub admission_confirmed: bool,
    /// 生产/未标注环境手输的连接名确认。
    #[serde(default)]
    pub confirmed_connection_name: Option<String>,
    /// 是否显式开启 stdin 按键录制（默认 `false`）。
    #[serde(default)]
    pub record_stdin: bool,
    /// 开启 stdin 录制时人工对风险警告的显式确认。
    #[serde(default)]
    pub stdin_risk_acknowledged: bool,
}

/// 向受控 PTY 终端写入人工键盘输入入参（绝不暴露给 AI/Agent）。
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WritePtySessionInput {
    /// PTY 会话 UUID。
    pub session_id: String,
    /// UTF-8 文本输入（与 `dataBase64` 二选一）。
    #[serde(default)]
    pub text: Option<String>,
    /// Base64 编码的原始字节输入（支持任意控制键序列）。
    #[serde(default)]
    pub data_base64: Option<String>,
}

impl fmt::Debug for WritePtySessionInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WritePtySessionInput")
            .field("session_id", &self.session_id)
            .field("text", &self.text.as_ref().map(|_| "[REDACTED]"))
            .field(
                "data_base64",
                &self.data_base64.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// 调整 PTY 终端尺寸入参。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResizePtySessionInput {
    /// PTY 会话 UUID。
    pub session_id: String,
    /// 列数。
    pub cols: u32,
    /// 行数。
    pub rows: u32,
}

/// 单向脱敏截屏送 AI 入参（ADR-002 §2.2）。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CaptureTerminalForAiInput {
    /// 来源 PTY 会话 UUID。
    pub session_id: String,
    /// 终端屏幕截取片段原文（经后端强制脱敏、裁剪并写审计）。
    pub raw_snippet: String,
}

/// 通用文本摘录强脱敏并写主审计入参（服务日志 / 非活跃 PTY 缓冲送 AI 专用，严禁前端直传未脱敏原文）。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SanitizeExcerptForAiInput {
    /// 可选关联的目标连接 UUID（用于审计环境标注与连接级脱敏上下文）。
    #[serde(default)]
    pub connection_id: Option<String>,
    /// 来源类别（如 `service_log` / `terminal_buffer`）。
    pub source_kind: String,
    /// 原始文本片段（仅在 Rust 后端经 `opskeel-redact` 强脱敏裁剪，明文绝不写入审计或回传模型）。
    pub raw_excerpt: String,
}

/// 强脱敏且已写入主审计的 AI 上下文摘录返回体。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SanitizedExcerptForAiDto {
    /// 经 `opskeel-redact` 脱敏与行数/字节上限裁剪后的安全文本。
    pub redacted_text: String,
    /// 是否触发了行数或字节截断。
    pub truncated: bool,
    /// 截断明细（若有）。
    pub truncation_summary: Option<TruncationSummary>,
    /// 脱敏命中统计。
    pub redaction_stats: RedactionStats,
    /// 对应的主审计链序号（先审计后返回）。
    pub audit_seq: i64,
    /// 本次审计调用编号。
    pub invocation_id: String,
}

/// PTY 实时推送事件载荷（经 Tauri Event `opskeel://pty-event` 下发）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtyEventPayloadDto {
    /// 会话 UUID。
    pub session_id: String,
    /// 事件类别（`output` / `extended_data` / `exit_status` / `recording_frozen` / `closed`）。
    pub kind: String,
    /// Base64 编码的终端字节块（`output` / `extended_data`）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_base64: Option<String>,
    /// 扩展通道编号（`extended_data`）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ext: Option<u32>,
    /// 远端 Shell 退出码（`exit_status`）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_status: Option<u32>,
    /// 冻结或关闭说明（`recording_frozen` / `closed`）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// 正常封口后的录像摘要（`closed`）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recording_summary: Option<RecordingSummary>,
}

/// 受信任录像回放读取响应（仅按 `SessionAuditStore` 已登记路径读取，防路径穿越）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtyRecordingContentDto {
    /// 会话 UUID。
    pub session_id: String,
    /// 已校验归属录像目录的登记路径展示。
    pub recording_path: String,
    /// `asciicast` v2 文本内容。
    pub content: String,
    /// 审计库登记的录像 SHA-256。
    pub recording_sha256: Option<String>,
    /// 会话完整性校验状态（`intact` / `incomplete_gap` / `recording_tampered`）。
    pub integrity: SessionIntegrity,
    /// 是否因超过安全上限而截断。
    pub truncated: bool,
}

// ------------------------------------------------------------------ TunnelSession / StreamSession DTO

/// 打开受控 SSH 本地端口转发入参（默认强制 `127.0.0.1`）。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenTunnelSessionInput {
    /// 目标 SSH 连接 UUID。
    pub connection_id: String,
    /// 本地绑定地址（省略时强制默认 `127.0.0.1`）。
    #[serde(default)]
    pub bind_host: Option<String>,
    /// 本地监听端口（0 表示系统自动分配可用端口）。
    pub local_port: u16,
    /// 远端转发目标主机。
    pub remote_host: String,
    /// 远端转发目标端口。
    pub remote_port: u16,
    /// 是否显式允许非环回绑定（默认 `false`）。
    #[serde(default)]
    pub allow_non_loopback: bool,
}

/// 打开人工实时日志流会话入参。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenStreamSessionInput {
    /// 目标 SSH 连接 UUID。
    pub connection_id: String,
    /// 远端日志路径。
    pub path: String,
    /// 初始拉取尾部行数。
    #[serde(default)]
    pub initial_lines: Option<usize>,
    /// 可选固定子串过滤关键字。
    #[serde(default)]
    pub grep: Option<String>,
    /// 可选轮询间隔（毫秒）。
    #[serde(default)]
    pub poll_interval_ms: Option<u64>,
}

/// 日志流实时推送事件载荷（经 Tauri Event `opskeel://stream-event` 下发）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamEventPayloadDto {
    /// 会话 UUID。
    pub session_id: String,
    /// 日志流事件本体。
    pub event: StreamEvent,
}

// ------------------------------------------------------------------ 内置 Agent 与 BYOK DTO

/// 模型提供方安全视图（绝不回显明文 API Key）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelProviderViewDto {
    /// 配置 ID（UUID v7）。
    pub id: String,
    /// 显示名称。
    pub name: String,
    /// 模型协议类型（`openai_compatible` / `anthropic` / `ollama`）。
    pub protocol: ProviderProtocol,
    /// 服务端基础地址。
    pub base_url: String,
    /// 默认模型标识。
    pub model: String,
    /// Anthropic API 版本头。
    pub anthropic_version: String,
    /// 默认最大输出 token 数。
    pub default_max_tokens: u32,
    /// 单次请求超时（毫秒）。
    pub request_timeout_ms: u64,
    /// 最大瞬态重试次数（≤ 2）。
    pub max_retries: u8,
    /// 是否已在安全存储中保存 API Key（仅布尔状态）。
    pub has_api_key: bool,
    /// 脱敏提示标签（如 `sk-••••1234`），绝不含明文。
    pub api_key_hint: Option<String>,
    /// 是否为当前激活的模型提供方。
    pub is_active: bool,
    /// 最近更新时间（UTC RFC 3339）。
    pub updated_at: String,
}

/// 保存/更新 BYOK 模型提供方入参（手动实现 `Debug` 遮蔽 `api_key`）。
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SaveModelProviderInput {
    /// 可选既有配置 ID（留空则新建）。
    #[serde(default)]
    pub id: Option<String>,
    /// 显示名称。
    pub name: String,
    /// 协议类型。
    pub protocol: ProviderProtocol,
    /// 服务端根地址。
    pub base_url: String,
    /// 模型名。
    pub model: String,
    /// 可选明文 API Key（留空表示保留原钥匙串凭据；传入则覆写安全凭据存储）。
    #[serde(default)]
    pub api_key: Option<String>,
    /// 是否显式清除已保存的 API Key。
    #[serde(default)]
    pub clear_api_key: bool,
    /// 可选 Anthropic 版本头。
    #[serde(default)]
    pub anthropic_version: Option<String>,
    /// 可选默认最大 token 数。
    #[serde(default)]
    pub default_max_tokens: Option<u32>,
    /// 可选单次请求超时（毫秒）。
    #[serde(default)]
    pub request_timeout_ms: Option<u64>,
    /// 可选瞬态重试次数（硬上限 2）。
    #[serde(default)]
    pub max_retries: Option<u8>,
    /// 保存后是否设为当前激活提供方。
    #[serde(default)]
    pub set_active: bool,
}

impl fmt::Debug for SaveModelProviderInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SaveModelProviderInput")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("protocol", &self.protocol)
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("clear_api_key", &self.clear_api_key)
            .field("set_active", &self.set_active)
            .finish()
    }
}

/// 启动内置 Agent 任务入参（固定 `Principal::BuiltinAgent`，支持非生产可选 `unattended` 校验）。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StartAgentRunInput {
    /// 任务目标描述。
    pub goal: String,
    /// 可选模型提供方 ID（为空使用当前激活提供方）。
    #[serde(default)]
    pub provider_id: Option<String>,
    /// 可选默认目标连接 UUID。
    #[serde(default)]
    pub default_target_id: Option<String>,
    /// 可选附加系统上下文（例如经脱敏的终端片段）。
    #[serde(default)]
    pub system_prompt_extra: Option<String>,
    /// 是否申请非生产单连接无人值守模式（由 `Dispatcher` 权威核验，生产/未标注/L4 必拒）。
    #[serde(default)]
    pub unattended: bool,
    /// 申请无人值守时的最高免审批风险等级（上限 L3）。
    #[serde(default)]
    pub unattended_max_risk: Option<RiskLevel>,
    /// 可选收紧的最大步数上限（1..=30）。
    #[serde(default)]
    pub max_steps: Option<usize>,
    /// 可选收紧的总时长上限（毫秒，≤ 600_000）。
    #[serde(default)]
    pub max_duration_ms: Option<u64>,
    /// 可选 token 预算上限。
    #[serde(default)]
    pub token_budget: Option<u64>,
}

/// 启动内置 Agent 任务回执。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentRunStartedDto {
    /// 桌面运行 ID。
    pub run_id: String,
    /// Agent 会话 ID（与审计 `session_id` 一致）。
    pub session_id: String,
    /// 使用的模型提供方 ID。
    pub provider_id: String,
    /// 模型名。
    pub model: String,
}

/// 停止或人工接管 Agent 任务入参。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StopAgentRunInput {
    /// 运行 ID。
    pub run_id: String,
    /// 是否为人工接管（`false` 为一键停止，`true` 为人工接管）。
    #[serde(default)]
    pub takeover: bool,
    /// 可选原因说明。
    #[serde(default)]
    pub reason: Option<String>,
}

/// Agent 任务状态枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentRunStatusDto {
    Running,
    Completed,
    Stopped,
    LimitReached,
    Failed,
}

/// Agent 任务列表摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentRunSummaryDto {
    pub run_id: String,
    pub session_id: String,
    pub provider_id: String,
    pub model: String,
    pub goal: String,
    pub target_id: Option<String>,
    pub unattended: bool,
    pub status: AgentRunStatusDto,
    pub stop_reason: Option<StopReason>,
    pub steps_executed: usize,
    pub usage: TokenUsage,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub error: Option<AppError>,
}

/// Agent 任务完整详情（含步骤记录、实时事件与安全终端建议）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentRunDetailDto {
    #[serde(flatten)]
    pub summary: AgentRunSummaryDto,
    pub final_answer: Option<String>,
    pub steps: Vec<AgentStepRecord>,
    pub events: Vec<AgentEvent>,
    pub terminal_suggestions: Vec<TerminalCommandSuggestion>,
    pub elapsed_ms: Option<u64>,
}

/// Agent 实时进度事件包装（经 `opskeel://agent-event` 推送）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentRunEventDto {
    pub run_id: String,
    pub event: AgentEvent,
}

/// Agent 任务完成事件包装（经 `opskeel://agent-finished` 推送）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentRunFinishedDto {
    pub run_id: String,
    pub detail: AgentRunDetailDto,
}

/// 构造受 ADR-002 §2.2 保护的终端命令建议草稿入参（绝不自动回车直发 PTY）。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BuildTerminalSuggestionInput {
    pub raw_command: String,
    #[serde(default)]
    pub target_id: Option<String>,
    pub rationale: String,
    pub delivery_mode: TerminalDeliveryMode,
}

// ------------------------------------------------------------------ 老工具连接导入 DTO

/// 老工具连接导入预览入参（支持直接传入文本内容或本地配置文件路径，绝不回显凭据）。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreviewLegacyImportInput {
    /// 老工具格式（`navicat_ncx` / `dbeaver_json` / `xshell_xsh` / `secure_crt_ini` / `termius_json`）。
    pub format: LegacyImportFormat,
    /// 可选直接粘贴的配置文件原文（与 `filePath` 二选一）。
    #[serde(default)]
    pub content: Option<String>,
    /// 可选磁盘导出文件路径（与 `content` 二选一）。
    #[serde(default)]
    pub file_path: Option<String>,
    /// 可选环境预标规则（未命中默认 `unknown` 按生产保护）。
    #[serde(default)]
    pub rules: Vec<EnvironmentTagRule>,
}

/// 正式执行老工具导入入参。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportLegacyConnectionsInput {
    /// 经人工核对勾选的导入条目与目标环境列表。
    pub selections: Vec<LegacyImportSelection>,
}

/// 老工具导入完成响应（不含任何明文凭据）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LegacyImportResponseDto {
    /// 已导入连接的非敏感详情列表。
    pub imported: Vec<ConnectionDetailDto>,
    /// 导入时的完整环境变更明细清单。
    pub environment_changes: EnvironmentChangePlan,
    /// 源配置检测到凭据提示、需人工后续补录至钥匙串的连接清单。
    pub pending_secret_hints: Vec<LegacySecretHintItem>,
}

// ------------------------------------------------------------------ 审计锚点与会话完整性 DTO

/// 导出审计外部锚点入参。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExportAuditAnchorInput {
    /// 可选独立锚点文件保存路径（传入时原子写入磁盘）。
    #[serde(default)]
    pub path: Option<String>,
}

/// 审计外部锚点导出响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditAnchorExportDto {
    /// 链头外部锚点结构。
    pub anchor: Anchor,
    /// 若写入磁盘，返回实际保存路径。
    pub saved_path: Option<String>,
}

/// 校验审计外部锚点入参（支持直接传入 JSON 锚点或从独立文件读取）。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifyAuditAnchorInput {
    /// 直接传入的锚点对象（与 `path` 二选一）。
    #[serde(default)]
    pub anchor: Option<Anchor>,
    /// 外部锚点文件路径（与 `anchor` 二选一）。
    #[serde(default)]
    pub path: Option<String>,
}

/// 审计外部锚点校验结果（清晰区分完整、链尾截断、哈希不匹配、链断裂与非法锚点）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AuditAnchorVerifyDto {
    /// 校验通过，未发生链尾截断或篡改。
    Intact {
        #[serde(rename = "anchorSeq")]
        anchor_seq: i64,
        #[serde(rename = "currentSeq")]
        current_seq: i64,
        #[serde(rename = "anchorRows")]
        anchor_rows: u64,
        #[serde(rename = "currentRows")]
        current_rows: u64,
        #[serde(rename = "appendedRows")]
        appended_rows: u64,
        #[serde(rename = "currentHeadHash")]
        current_head_hash: String,
    },
    /// 检测到链尾截断。
    Truncated {
        #[serde(rename = "anchorSeq")]
        anchor_seq: i64,
        #[serde(rename = "actualSeq")]
        actual_seq: i64,
        #[serde(rename = "missingStart")]
        missing_start: i64,
        #[serde(rename = "missingEnd")]
        missing_end: i64,
        detail: String,
    },
    /// 锚点所在行哈希不匹配（疑似截断后伪造或整链替换）。
    HashMismatch {
        seq: i64,
        expected: String,
        actual: String,
        detail: String,
    },
    /// 审计库自身哈希链已断裂。
    ChainBroken { seq: i64, detail: String },
    /// 锚点格式或内容非法。
    Invalid { detail: String },
}

/// 会话审计查询入参。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionAuditSearchInput {
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub session_type: Option<SessionType>,
    #[serde(default)]
    pub principal_kind: Option<String>,
    #[serde(default)]
    pub connection_id: Option<String>,
    #[serde(default)]
    pub environment: Option<Environment>,
    #[serde(default)]
    pub only_incomplete: bool,
    #[serde(default)]
    pub limit: Option<u32>,
}

/// 全库会话生命周期与录像完整性校验报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionIntegrityReportDto {
    /// 会话只追加哈希链校验结果。
    pub chain: AuditChainStatusDto,
    /// 各会话配对与录像 SHA-256 校验明细。
    pub sessions: Vec<SessionIntegrityEntry>,
    /// 是否全部完好可信。
    pub all_intact: bool,
    /// 存在审计缺口（`IncompleteGap`）的会话数。
    pub incomplete_gap_count: usize,
    /// 录像被篡改/哈希不符（`RecordingTampered`）的会话数。
    pub tampered_count: usize,
}
