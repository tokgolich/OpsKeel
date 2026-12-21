//! `db.explain` 能力：执行强制 ≤ 5 秒超时的只读 `EXPLAIN` 并返回执行计划与估算行数。

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use opskeel_conn::{ExplainPlan, MAX_EXPLAIN_TIMEOUT};
use opskeel_core::{
    CapError, Capability, CapabilityId, CapabilitySpec, Domain, Effect, InvokeCtx, JsonSchema,
    Output, OutputBody, ParseOutcome, Preview, ResultKind, RiskAssessment, RiskCode, RiskLevel,
    RiskReason, Value,
};
use serde::{Deserialize, Serialize};

use crate::backend::DbBackend;
use crate::risk::{SqlRiskAssessor, parse_failed_assessment};
use crate::sql_guard::validate_explain_sql;

/// `db.explain` 能力 ID。
pub const CAP_DB_EXPLAIN: &str = "db.explain";

/// 给底层连接层引擎中断与清理预留的外层超时宽限。
const EXPLAIN_OUTER_GRACE: Duration = Duration::from_millis(250);

/// `db.explain` 的调用参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DbExplainParams {
    /// 待分析的单条 SQL 语句（严禁 `EXPLAIN ANALYZE` / `EXPLAIN ANALYSE` 或多语句）。
    pub sql: String,
    /// 可选超时上限（毫秒，必须 > 0；实际生效时强制钳制为 ≤ 5000 ms 且不超过调用剩余时间）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// `db.explain` 能力实现。
pub struct DbExplainCapability {
    spec: CapabilitySpec,
    backend: Arc<dyn DbBackend>,
    assessor: Arc<dyn SqlRiskAssessor>,
}

impl DbExplainCapability {
    /// 构造 `db.explain` 能力。
    pub fn new(backend: Arc<dyn DbBackend>, assessor: Arc<dyn SqlRiskAssessor>) -> Self {
        let spec = CapabilitySpec {
            id: CapabilityId::new(CAP_DB_EXPLAIN).expect("static capability id is valid"),
            title: "查看 SQL 执行计划".into(),
            description: "执行只读 EXPLAIN（强制 ≤ 5 秒超时，禁止 EXPLAIN ANALYZE/ANALYSE），返回执行计划与可选估算行数，不执行目标语句且无写副作用。".into(),
            domain: Domain::Db,
            effect: Effect::Read,
            params_schema: CapabilitySpec::schema_of::<DbExplainParams>(),
            result_kind: ResultKind::Text,
            default_timeout: MAX_EXPLAIN_TIMEOUT,
            supports_preview: false,
        };
        Self {
            spec,
            backend,
            assessor,
        }
    }

    /// 执行只读 `EXPLAIN` 并返回结构化 [`ExplainPlan`]（供内部或测试读取精确字段）。
    pub async fn explain_plan(
        &self,
        ctx: &InvokeCtx,
        params: &DbExplainParams,
    ) -> Result<ExplainPlan, CapError> {
        let remaining = ctx.remaining();
        if remaining.is_zero() {
            return Err(CapError::Timeout);
        }

        let target = ctx.target().ok_or_else(|| {
            CapError::InvalidParams("db.explain 必须指定目标连接 (target)".into())
        })?;
        validate_params_fields(params).map_err(CapError::InvalidParams)?;

        let engine = self
            .backend
            .connection_engine(target)
            .await
            .map_err(CapError::from)?;
        let single_sql = validate_explain_sql(engine, &params.sql)
            .map_err(|err| CapError::InvalidParams(err.to_string()))?;

        let requested = params
            .timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(MAX_EXPLAIN_TIMEOUT);
        let effective_timeout = requested.min(MAX_EXPLAIN_TIMEOUT).min(remaining);
        if effective_timeout.is_zero() {
            return Err(CapError::Timeout);
        }

        let outer_limit = effective_timeout
            .saturating_add(EXPLAIN_OUTER_GRACE)
            .min(remaining.saturating_add(EXPLAIN_OUTER_GRACE));
        tokio::time::timeout(
            outer_limit,
            self.backend
                .explain_readonly(target, &single_sql, Some(effective_timeout)),
        )
        .await
        .map_err(|_| CapError::Timeout)?
        .map_err(CapError::from)
    }
}

fn validate_params_fields(params: &DbExplainParams) -> Result<(), String> {
    if params.sql.trim().is_empty() {
        return Err("sql 不能为空".into());
    }
    if params.timeout_ms == Some(0) {
        return Err("timeout_ms 必须大于 0".into());
    }
    Ok(())
}

fn parse_params(params: &Value) -> Result<DbExplainParams, String> {
    if !params.is_object() {
        return Err("参数必须是 JSON 对象".into());
    }
    let parsed: DbExplainParams =
        serde_json::from_value(params.clone()).map_err(|e| format!("参数解析失败：{e}"))?;
    validate_params_fields(&parsed)?;
    Ok(parsed)
}

/// 将 [`ExplainPlan`] 格式化为人类与模型均易读的纯文本计划与估算行数摘要。
pub(crate) fn format_explain_plan(plan: &ExplainPlan) -> String {
    let est_text = match plan.estimated_rows {
        Some(rows) => rows.to_string(),
        None => "未知（当前引擎未提供精确行数估算）".to_owned(),
    };
    let body = if plan.raw_text.trim().is_empty() {
        "(无执行计划输出)"
    } else {
        plan.raw_text.as_str()
    };
    format!(
        "引擎: {}\n执行计划 SQL: {}\n估算行数: {}\n耗时: {} ms\n---\n{}",
        plan.engine, plan.explain_sql, est_text, plan.duration_ms, body
    )
}

#[async_trait]
impl Capability for DbExplainCapability {
    fn spec(&self) -> &CapabilitySpec {
        &self.spec
    }

    async fn assess(&self, ctx: &InvokeCtx, params: &Value) -> RiskAssessment {
        let parsed = match parse_params(params) {
            Ok(p) => p,
            Err(err) => return parse_failed_assessment(format!("db.explain {err}")),
        };
        let Some(target) = ctx.target() else {
            return parse_failed_assessment("db.explain 缺少目标连接引用 (target)");
        };
        let engine = match self.backend.connection_engine(target).await {
            Ok(e) => e,
            Err(err) => {
                return parse_failed_assessment(format!(
                    "db.explain 无法确认目标数据库方言：{err}"
                ));
            }
        };

        if let Err(guard_err) = validate_explain_sql(engine, &parsed.sql) {
            // 检测到 EXPLAIN ANALYZE / 多语句 / MySQL 可执行注释 / 语法破损：
            // 叠加内层 SQL 风险评估并强制至少 L3，绝不按普通 L0 只读放行。
            let mut assessment = self.assessor.assess_sql(engine, &parsed.sql);
            assessment.raise_to(
                RiskLevel::L3,
                RiskReason::new(
                    RiskCode::ParseFailed,
                    format!("db.explain 拒绝高危或非法输入：{guard_err}"),
                ),
            );
            return assessment;
        }

        // 契约 §6.1 第 3 条：只读 EXPLAIN 执行计划为 L0。
        RiskAssessment::new(RiskLevel::L0, vec![], ParseOutcome::Parsed, None)
    }

    async fn preview(&self, _ctx: &InvokeCtx, _params: &Value) -> Option<Preview> {
        None
    }

    async fn execute(&self, ctx: &InvokeCtx, params: Value) -> Result<Output, CapError> {
        let parsed = parse_params(&params).map_err(CapError::InvalidParams)?;
        let plan = self.explain_plan(ctx, &parsed).await?;
        Ok(Output {
            body: OutputBody::Text {
                text: format_explain_plan(&plan),
                truncated: false,
            },
            rows_affected: None,
        })
    }
}
