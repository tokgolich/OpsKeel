//! 内置元能力：`meta.audit_search` 与保留的审计元能力 ID 常量（契约 §4、§14）。
//!
//! 安全边界（契约 §14）：
//! - `meta.audit_search` 为 `Effect::Read`，**仅允许 `Principal::Human` 与 `Principal::BuiltinAgent` 调用**；
//! - `Principal::AcpAgent`、`Principal::McpClient` 与 `Principal::Cli` 一律拒绝（并落审计），
//!   且绝不对外部 MCP 客户端暴露。

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use opskeel_audit::{AuditDecision, AuditFilter, AuditRecord, AuditStore, MAX_PAGE_SIZE, Outcome};
use opskeel_core::{
    CapError, Capability, CapabilityId, CapabilitySpec, Domain, Effect, Environment, InvokeCtx,
    JsonSchema, Output, OutputBody, ParseOutcome, Preview, Principal, ResultKind, RiskAssessment,
    RiskCode, RiskLevel, RiskReason, Uuid, Value,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::canonical::encode_hex32;

/// 内置审计检索能力 ID（契约 §14）。
pub const CAP_META_AUDIT_SEARCH: &str = "meta.audit_search";

/// 未注册能力在审计日志中统一记录的保留 ID（契约 §4 第 1 步）。
pub const CAP_META_UNKNOWN: &str = "meta.unknown";

/// 人工修改连接环境标签在审计日志中记录的保留 ID（ADR-001 §2.2）。
pub const CAP_META_SET_ENVIRONMENT: &str = "meta.set_environment";

/// 人工导入老工具连接配置在审计日志中记录的保留 ID（ADR-002 §2.3）。
pub const CAP_META_IMPORT_LEGACY: &str = "meta.import_legacy";

/// SQL 事务会话操作审计保留 ID。
pub const CAP_SESSION_DB_OPEN: &str = "session.db_open";
/// SQL 事务会话事务控制（BEGIN / COMMIT / ROLLBACK / SAVEPOINT）审计保留 ID。
pub const CAP_SESSION_DB_TX: &str = "session.db_tx";
/// SQL 事务会话内只读查询审计保留 ID。
pub const CAP_SESSION_DB_QUERY: &str = "session.db_query";
/// SQL 事务会话内受控写执行审计保留 ID。
pub const CAP_SESSION_DB_EXECUTE: &str = "session.db_execute";
/// SQL 事务会话关闭/取消审计保留 ID。
pub const CAP_SESSION_DB_CLOSE: &str = "session.db_close";

/// PTY 交互终端建连审计保留 ID。
pub const CAP_SESSION_PTY_OPEN: &str = "session.pty_open";
/// PTY 交互终端写入/缩放控制审计保留 ID（拦截自动主体时留痕）。
pub const CAP_SESSION_PTY_WRITE: &str = "session.pty_write";
/// PTY 交互终端单向脱敏截屏送 AI 审计保留 ID（ADR-002 §2.2）。
pub const CAP_SESSION_PTY_CAPTURE_AI: &str = "session.pty_capture_ai";
/// PTY 交互终端关闭审计保留 ID。
pub const CAP_SESSION_PTY_CLOSE: &str = "session.pty_close";

/// SSH 端口转发隧道开启审计保留 ID。
pub const CAP_SESSION_TUNNEL_OPEN: &str = "session.tunnel_open";
/// SSH 端口转发隧道关闭/列举审计保留 ID。
pub const CAP_SESSION_TUNNEL_CLOSE: &str = "session.tunnel_close";

/// 受控日志流开启审计保留 ID。
pub const CAP_SESSION_STREAM_OPEN: &str = "session.stream_open";
/// 受控日志流关闭审计保留 ID。
pub const CAP_SESSION_STREAM_CLOSE: &str = "session.stream_close";

/// `meta.audit_search` 默认超时。
pub const DEFAULT_AUDIT_SEARCH_TIMEOUT: Duration = Duration::from_secs(10);

/// 判断主体是否被允许调用 `meta.audit_search`（契约 §14：仅人工与内置 Agent）。
pub fn is_audit_search_principal_allowed(principal: &Principal) -> bool {
    matches!(
        principal,
        Principal::Human { .. } | Principal::BuiltinAgent { .. }
    )
}

/// 审计判定过滤取值（与 [`AuditDecision`] 一一对应，附加 `JsonSchema` 供 `meta.audit_search` 参数校验）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditDecisionFilter {
    /// 策略直接放行。
    Allow,
    /// 经人工审批后放行。
    Approved,
    /// 非生产无人值守模式自动放行。
    Unattended,
    /// 策略拒绝或审批被拒。
    Denied,
    /// 审批超时过期。
    Expired,
    /// 流水线判定前失败。
    Failed,
}

impl AuditDecisionFilter {
    /// 转为审计存储使用的 [`AuditDecision`]。
    pub const fn to_audit_decision(self) -> AuditDecision {
        match self {
            AuditDecisionFilter::Allow => AuditDecision::Allow,
            AuditDecisionFilter::Approved => AuditDecision::Approved,
            AuditDecisionFilter::Unattended => AuditDecision::Unattended,
            AuditDecisionFilter::Denied => AuditDecision::Denied,
            AuditDecisionFilter::Expired => AuditDecision::Expired,
            AuditDecisionFilter::Failed => AuditDecision::Failed,
        }
    }
}

/// `meta.audit_search` 参数结构。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MetaAuditSearchParams {
    /// 起始时间（含，RFC 3339 文本，如 `2026-12-21T00:00:00Z`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    /// 结束时间（不含，RFC 3339 文本）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
    /// 会话 ID（UUID）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// 主体类别（`human` / `builtin_agent` / `acp_agent` / `mcp_client` / `cli`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_kind: Option<String>,
    /// 能力 ID（点分小写，如 `db.query`、`meta.unknown`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability: Option<String>,
    /// 最终审计判定（`allow` / `approved` / `unattended` / `denied` / `expired` / `failed`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<AuditDecisionFilter>,
    /// 分页游标：仅返回 `seq` 小于此值的更早记录。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_seq: Option<i64>,
    /// 每页返回条数（默认 100，最大 1000）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// 面向前端与内置 Agent 的可序列化审计记录视图（绝不含明文凭据）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecordView {
    /// 连续递增行号。
    pub seq: i64,
    /// 调用 ID。
    pub invocation_id: Uuid,
    /// UTC RFC 3339 时间戳。
    pub ts: String,
    /// 主体类别。
    pub principal_kind: String,
    /// 主体标签。
    pub principal_label: String,
    /// 会话 ID。
    pub session_id: Option<Uuid>,
    /// MCP 授权 ID。
    pub grant_id: Option<Uuid>,
    /// 能力 ID。
    pub capability: String,
    /// 目标连接 ID。
    pub connection_id: Option<Uuid>,
    /// 原始环境标签。
    pub environment: Environment,
    /// 脱敏载荷。
    pub payload_redacted: String,
    /// 参数 SHA-256 十六进制哈希。
    pub params_hash: String,
    /// 风险等级。
    pub risk_level: RiskLevel,
    /// 风险理由列表。
    pub risk_reasons: Vec<RiskReason>,
    /// 最终审计判定。
    pub decision: AuditDecision,
    /// 审批人标识。
    pub approver: Option<String>,
    /// 执行结果状态。
    pub outcome: Option<Outcome>,
    /// 影响行数。
    pub rows_affected: Option<u64>,
    /// 耗时（毫秒）。
    pub duration_ms: Option<u64>,
    /// 脱敏错误信息。
    pub error: Option<String>,
    /// 上一行哈希。
    pub prev_hash: String,
    /// 本行哈希。
    pub hash: String,
}

impl From<&AuditRecord> for AuditRecordView {
    fn from(record: &AuditRecord) -> Self {
        let ev = &record.event;
        let ts =
            opskeel_audit::format_ts(ev.ts).unwrap_or_else(|_| ev.ts.unix_timestamp().to_string());
        Self {
            seq: record.seq,
            invocation_id: ev.invocation_id,
            ts,
            principal_kind: ev.principal_kind.clone(),
            principal_label: ev.principal_label.clone(),
            session_id: ev.session_id,
            grant_id: ev.grant_id,
            capability: ev.capability.as_str().to_owned(),
            connection_id: ev.connection_id,
            environment: ev.environment,
            payload_redacted: ev.payload_redacted.clone(),
            params_hash: encode_hex32(&ev.params_hash),
            risk_level: ev.risk_level,
            risk_reasons: ev.risk_reasons.clone(),
            decision: ev.decision,
            approver: ev.approver.clone(),
            outcome: ev.outcome,
            rows_affected: ev.rows_affected,
            duration_ms: ev.duration_ms,
            error: ev.error.clone(),
            prev_hash: record.prev_hash.clone(),
            hash: record.hash.clone(),
        }
    }
}

/// 内置 `meta.audit_search` 能力实现。
pub(crate) struct MetaAuditSearchCapability {
    spec: CapabilitySpec,
    audit: Arc<AuditStore>,
}

impl MetaAuditSearchCapability {
    pub(crate) fn new(audit: Arc<AuditStore>) -> Self {
        let spec = CapabilitySpec {
            id: CapabilityId::new(CAP_META_AUDIT_SEARCH).expect("static capability id is valid"),
            title: "检索审计日志".into(),
            description: "只读检索本地审计日志记录（按时间范围、会话、主体类别、能力与判定过滤及游标分页），仅限桌面端人工与内置 Agent 调用，无副作用。".into(),
            domain: Domain::Meta,
            effect: Effect::Read,
            params_schema: CapabilitySpec::schema_of::<MetaAuditSearchParams>(),
            result_kind: ResultKind::Json,
            default_timeout: DEFAULT_AUDIT_SEARCH_TIMEOUT,
            supports_preview: false,
        };
        Self { spec, audit }
    }
}

fn parse_filter(params: &Value) -> Result<AuditFilter, String> {
    if !params.is_object() {
        return Err("参数必须是 JSON 对象（可为空对象 {}）".into());
    }
    let parsed: MetaAuditSearchParams =
        serde_json::from_value(params.clone()).map_err(|e| format!("参数解析失败：{e}"))?;

    let since = parsed
        .since
        .as_deref()
        .map(|s| {
            OffsetDateTime::parse(s, &Rfc3339)
                .map_err(|e| format!("since 不是合法 RFC 3339 时间：{e}"))
        })
        .transpose()?;
    let until = parsed
        .until
        .as_deref()
        .map(|s| {
            OffsetDateTime::parse(s, &Rfc3339)
                .map_err(|e| format!("until 不是合法 RFC 3339 时间：{e}"))
        })
        .transpose()?;
    let session_id = parsed
        .session_id
        .as_deref()
        .map(|s| Uuid::parse_str(s).map_err(|e| format!("session_id 不是合法 UUID：{e}")))
        .transpose()?;
    let capability = parsed
        .capability
        .as_deref()
        .map(|s| CapabilityId::new(s).map_err(|e| format!("capability 不合法：{e}")))
        .transpose()?;

    if let Some(ref kind) = parsed.principal_kind {
        let valid = matches!(
            kind.as_str(),
            "human" | "builtin_agent" | "acp_agent" | "mcp_client" | "cli"
        );
        if !valid {
            return Err(format!("principal_kind 取值不合法：{kind}"));
        }
    }

    let limit = parsed.limit.unwrap_or(100).min(MAX_PAGE_SIZE);

    Ok(AuditFilter {
        since,
        until,
        session_id,
        principal_kind: parsed.principal_kind,
        capability,
        decision: parsed.decision.map(AuditDecisionFilter::to_audit_decision),
        before_seq: parsed.before_seq,
        limit,
    })
}

#[async_trait]
impl Capability for MetaAuditSearchCapability {
    fn spec(&self) -> &CapabilitySpec {
        &self.spec
    }

    async fn assess(&self, _ctx: &InvokeCtx, params: &Value) -> RiskAssessment {
        if let Err(err) = parse_filter(params) {
            return RiskAssessment::new(
                RiskLevel::L3,
                vec![RiskReason::new(
                    RiskCode::ParseFailed,
                    format!("meta.audit_search {err}"),
                )],
                ParseOutcome::Failed,
                None,
            );
        }
        RiskAssessment::new(RiskLevel::L0, vec![], ParseOutcome::Parsed, None)
    }

    async fn preview(&self, _ctx: &InvokeCtx, _params: &Value) -> Option<Preview> {
        None
    }

    async fn execute(&self, ctx: &InvokeCtx, params: Value) -> Result<Output, CapError> {
        // 纵深防御：即使被绕过 Dispatcher 第 3 步直接调用，依然坚守主体边界（契约 §14）。
        if !is_audit_search_principal_allowed(ctx.principal()) {
            return Err(CapError::Unsupported(
                "meta.audit_search 仅允许桌面端人工与内置 Agent 调用".into(),
            ));
        }
        let remaining = ctx.remaining();
        if remaining.is_zero() {
            return Err(CapError::Timeout);
        }

        let filter = parse_filter(&params).map_err(CapError::InvalidParams)?;
        let page = tokio::time::timeout(remaining, self.audit.search(&filter))
            .await
            .map_err(|_| CapError::Timeout)?
            .map_err(|e| CapError::Execution(format!("检索审计日志失败：{e}")))?;

        let views: Vec<AuditRecordView> = page.records.iter().map(AuditRecordView::from).collect();
        let count = views.len();
        Ok(Output {
            body: OutputBody::Json {
                value: json!({
                    "records": views,
                    "next_cursor": page.next_cursor,
                    "count": count,
                }),
            },
            rows_affected: None,
        })
    }
}
