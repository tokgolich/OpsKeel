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

use opskeel_core::{
    CapabilitySpec, Domain, Effect, Environment, Output, Preview, ResultKind, RiskLevel,
    RiskReason, Value,
};
use opskeel_dispatch::{
    ApprovalKind, ApprovalRequest, AuditDecision, AuditDecisionFilter, AuditRecordView, BreakKind,
    ChainVerification, ConnectionKind, ConnectionRecord, EnvironmentRule, McpGrantSummary,
    RedactionStats, SecretKind, SshConfigEntry, SshImportPreviewItem, SshOptions,
    TruncationSummary, encode_hex32, format_ts,
};
use serde::{Deserialize, Serialize};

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
        let permission = match record.kind {
            ConnectionKind::Sqlite | ConnectionKind::Mysql | ConnectionKind::Postgres => {
                ConnectionPermissionDto::Readonly
            }
            ConnectionKind::Redis | ConnectionKind::Ssh => ConnectionPermissionDto::Unknown,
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

/// MCP 管理页总览数据。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpOverviewDto {
    /// 当前授权列表（按创建时间排序）。
    pub grants: Vec<McpGrantSummary>,
    /// 对外部 MCP 客户端默认可见的只读能力目录（不含 `meta.audit_search`、`ssh.tunnel_*`、`session.*`）。
    pub visible_capabilities: Vec<CapabilityDescriptorDto>,
    /// 桌面端审批队列是否在线。
    pub desktop_approver_online: bool,
}
