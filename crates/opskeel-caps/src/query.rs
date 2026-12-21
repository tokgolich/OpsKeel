//! `db.query` 能力：`v0.1-alpha` 数据库只读查询、自动主体 `LIMIT` 注入、写语句最小只读 `EXPLAIN` 预览与写执行硬门控。
//!
//! 关键安全契约：
//! 1. **风险评估（`assess`）**：经依赖倒置 [`SqlRiskAssessor`] 按目标连接真实 [`DbEngine`] 方言分级；
//!    非法参数、缺失目标连接或获取方言失败一律按安全侧返回 `ParseOutcome::Failed` 且等级 ≥ L3；
//! 2. **自动防护（契约 §6.4、用例 #3）**：非 `Principal::Human` 发起无顶层 `LIMIT` 的只读查询时，
//!    自动附加 `LIMIT <limit + 1>` 并以 `max_rows = limit` 流式早停（默认 `500`，可配置），
//!    超出上限时返回恰好 `limit` 行并在 [`OutputBody::Table::truncated`] 明确标记为 `true`；
//! 3. **最小只读估算预览（ADR-001 §2.3）**：`preview()` 对可预览语句执行强制 ≤ 5 秒超时的只读 `EXPLAIN`
//!    估算影响行数（绝不在生产开启写事务回滚），超时、DDL 或估算失败返回 `None`（由 [`DbQueryCapability::preview_detailed`]
//!    返回带「无法预览」标记的结构化原因）；
//! 4. **`v0.1-alpha` 写执行硬门控**：`execute()` 仅放行同时通过 `SqlRiskAssessor` 与词法守卫双重校验的只读单语句；
//!    任何写语句（即使已通过审批）或无法确认为只读的语句进入 `execute()` 均返回明确的 `CapError::Unsupported`
//!    安全拒绝错误。

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use opskeel_conn::{ConnError, ExplainPlan, MAX_EXPLAIN_TIMEOUT};
use opskeel_core::{
    CapError, Capability, CapabilityId, CapabilitySpec, Domain, Effect, InvokeCtx, JsonSchema,
    Output, OutputBody, Preview, PreviewDetail, ResultKind, RiskAssessment, RiskCode, RiskLevel,
    RiskReason, Value,
};
use serde::{Deserialize, Serialize};

use crate::backend::DbBackend;
use crate::explain::format_explain_plan;
use crate::risk::{SqlRiskAssessor, is_non_readonly_assessment, parse_failed_assessment};
use crate::sql_guard::{SqlGuardError, SqlStatementKind, apply_auto_limit, classify_sql};

/// `db.query` 能力 ID。
pub const CAP_DB_QUERY: &str = "db.query";

/// 非人工主体无 `LIMIT` 查询默认自动附加的行数上限（契约 §6.4、用例 #3）。
pub const DEFAULT_AUTO_LIMIT_ROWS: usize = 500;

/// `db.query` 默认查询超时（30 秒）。
pub const DEFAULT_QUERY_TIMEOUT: Duration = Duration::from_secs(30);

/// `v0.1-alpha` 写执行硬门控统一拒绝提示语。
pub const ALPHA_WRITE_DENIED_MESSAGE: &str =
    "`v0.1-alpha` 阶段仅开放只读执行，写库将在 `v0.1.x` 开放";

/// 给底层连接层引擎中断与清理预留的外层超时宽限。
const QUERY_OUTER_GRACE: Duration = Duration::from_millis(250);

/// `db.query` 运行参数配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbQueryConfig {
    /// 非 `Principal::Human` 主体无 `LIMIT` `SELECT` 时自动附加的行数上限（默认 `500`）。
    pub auto_limit_rows: usize,
    /// 默认查询超时（默认 30 秒）。
    pub default_timeout: Duration,
    /// `preview()` 只读 `EXPLAIN` 估算超时（默认 5 秒，构造时强制钳制 ≤ 5 秒）。
    pub preview_timeout: Duration,
}

impl Default for DbQueryConfig {
    fn default() -> Self {
        Self {
            auto_limit_rows: DEFAULT_AUTO_LIMIT_ROWS,
            default_timeout: DEFAULT_QUERY_TIMEOUT,
            preview_timeout: MAX_EXPLAIN_TIMEOUT,
        }
    }
}

impl DbQueryConfig {
    pub(crate) fn normalized(mut self) -> Self {
        if self.auto_limit_rows == 0 {
            self.auto_limit_rows = DEFAULT_AUTO_LIMIT_ROWS;
        }
        if self.default_timeout.is_zero() {
            self.default_timeout = DEFAULT_QUERY_TIMEOUT;
        }
        if self.preview_timeout.is_zero() || self.preview_timeout > MAX_EXPLAIN_TIMEOUT {
            self.preview_timeout = MAX_EXPLAIN_TIMEOUT;
        }
        self
    }
}

/// `db.query` 的调用参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DbQueryParams {
    /// 待执行的 SQL 语句（`v0.1-alpha` 仅允许执行只读单语句；写语句会按风险升级并在预览后拒绝执行）。
    pub sql: String,
    /// 可选最大返回行数（必须 > 0；非人工主体受 `auto_limit_rows` 上限约束）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rows: Option<usize>,
    /// 可选超时上限（毫秒，必须 > 0；实际不超过调用上下文剩余时间）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// `db.query` 执行前只读 `EXPLAIN` 估算预览的结构化结论（ADR-001 §2.3）。
#[derive(Debug, Clone, PartialEq)]
pub enum QueryPreviewOutcome {
    /// 已在 ≤ 5 秒超时内完成只读 `EXPLAIN` 预览（未开启写事务）。
    Estimated {
        /// 面向审批卡片的标准预览结构。
        preview: Box<Preview>,
        /// 原始只读 `EXPLAIN` 执行计划。
        plan: Box<ExplainPlan>,
    },
    /// 无法预览（超时、DDL 不支持或 `EXPLAIN` 执行失败）；调用方应按契约 §7 标「无法预览」且风险等级 +1。
    Unavailable {
        /// 包含「无法预览」标记的安全可读原因（不含凭据）。
        reason: String,
        /// 是否因超时触发无法预览。
        timed_out: bool,
    },
}

/// `db.query` 能力实现。
pub struct DbQueryCapability {
    spec: CapabilitySpec,
    backend: Arc<dyn DbBackend>,
    assessor: Arc<dyn SqlRiskAssessor>,
    config: DbQueryConfig,
}

impl DbQueryCapability {
    /// 构造 `db.query` 能力。
    pub fn new(
        backend: Arc<dyn DbBackend>,
        assessor: Arc<dyn SqlRiskAssessor>,
        config: DbQueryConfig,
    ) -> Self {
        let config = config.normalized();
        let spec = CapabilitySpec {
            id: CapabilityId::new(CAP_DB_QUERY).expect("static capability id is valid"),
            title: "执行 SQL 查询".into(),
            description: "在目标关系型数据库执行 SQL；基础声明为只读，写语句或结构变更由风险分析动态升级并走只读 EXPLAIN 影响估算预览。v0.1-alpha 阶段仅开放只读执行（非人工主体无 LIMIT 的 SELECT 将自动附加行数上限并标记截断）。".into(),
            domain: Domain::Db,
            effect: Effect::Read,
            params_schema: CapabilitySpec::schema_of::<DbQueryParams>(),
            result_kind: ResultKind::Table,
            default_timeout: config.default_timeout,
            supports_preview: true,
        };
        Self {
            spec,
            backend,
            assessor,
            config,
        }
    }

    /// 获取生效后的 `db.query` 配置。
    pub fn config(&self) -> &DbQueryConfig {
        &self.config
    }

    /// 执行只读 `EXPLAIN` 估算预览并返回带「无法预览」结构化标记的完整结论（ADR-001 §2.3）。
    ///
    /// 绝不开启任何写事务回滚；全部 `EXPLAIN` 强制 ≤ 5 秒超时且受 `ctx.remaining()` 约束。
    pub async fn preview_detailed(&self, ctx: &InvokeCtx, params: &Value) -> QueryPreviewOutcome {
        let parsed = match parse_params(params) {
            Ok(p) => p,
            Err(err) => {
                return QueryPreviewOutcome::Unavailable {
                    reason: format!("无法预览：参数不合法（{err}）"),
                    timed_out: false,
                };
            }
        };
        let Some(target) = ctx.target() else {
            return QueryPreviewOutcome::Unavailable {
                reason: "无法预览：缺少目标连接引用 (target)".into(),
                timed_out: false,
            };
        };

        let remaining = ctx.remaining();
        if remaining.is_zero() {
            return QueryPreviewOutcome::Unavailable {
                reason: "无法预览：调用已超过截止时间".into(),
                timed_out: true,
            };
        }

        let engine = match self.backend.connection_engine(target).await {
            Ok(e) => e,
            Err(err) => {
                return QueryPreviewOutcome::Unavailable {
                    reason: format!("无法预览：无法获取目标数据库引擎（{err}）"),
                    timed_out: false,
                };
            }
        };

        let classification = match classify_sql(engine, &parsed.sql) {
            Ok(c) => c,
            Err(err) => {
                return QueryPreviewOutcome::Unavailable {
                    reason: format!("无法预览：{err}"),
                    timed_out: false,
                };
            }
        };

        match &classification {
            SqlStatementKind::NonExplainableWriteOrAdmin { summary } => {
                return QueryPreviewOutcome::Unavailable {
                    reason: format!("无法预览：{summary}不支持只读 EXPLAIN 估算预览"),
                    timed_out: false,
                };
            }
            SqlStatementKind::ForbiddenAnalyze => {
                return QueryPreviewOutcome::Unavailable {
                    reason: "无法预览：禁止执行可能触发写副作用的 EXPLAIN ANALYZE/ANALYSE".into(),
                    timed_out: false,
                };
            }
            SqlStatementKind::ReadOnlyLimitCapable { .. }
            | SqlStatementKind::ReadOnlyOther { .. }
            | SqlStatementKind::DmlWrite { .. } => {}
        }

        let effective_timeout = self
            .config
            .preview_timeout
            .min(MAX_EXPLAIN_TIMEOUT)
            .min(remaining);
        if effective_timeout.is_zero() {
            return QueryPreviewOutcome::Unavailable {
                reason: "无法预览：预览超时预算已耗尽".into(),
                timed_out: true,
            };
        }

        let outer_limit = effective_timeout
            .saturating_add(QUERY_OUTER_GRACE)
            .min(remaining.saturating_add(QUERY_OUTER_GRACE));
        let explain_res = tokio::time::timeout(
            outer_limit,
            self.backend
                .explain_readonly(target, &parsed.sql, Some(effective_timeout)),
        )
        .await;

        let plan = match explain_res {
            Err(_) => {
                return QueryPreviewOutcome::Unavailable {
                    reason: format!(
                        "无法预览：只读 EXPLAIN 估算超时（上限 {} ms）",
                        effective_timeout.as_millis()
                    ),
                    timed_out: true,
                };
            }
            Ok(Err(ConnError::Timeout { timeout_ms, .. })) => {
                return QueryPreviewOutcome::Unavailable {
                    reason: format!("无法预览：只读 EXPLAIN 估算超时（上限 {timeout_ms} ms）"),
                    timed_out: true,
                };
            }
            Ok(Err(err)) => {
                return QueryPreviewOutcome::Unavailable {
                    reason: format!("无法预览：只读 EXPLAIN 估算失败（{err}）"),
                    timed_out: false,
                };
            }
            Ok(Ok(plan)) => plan,
        };

        if plan.estimated_rows.is_none() && plan.raw_text.trim().is_empty() {
            return QueryPreviewOutcome::Unavailable {
                reason: "无法预览：数据库未返回有效执行计划或估算行数".into(),
                timed_out: false,
            };
        }

        let is_write = matches!(classification, SqlStatementKind::DmlWrite { .. });
        let summary = match (is_write, plan.estimated_rows) {
            (true, Some(rows)) => {
                format!("只读 EXPLAIN 估算写操作影响约 {rows} 行（未开启写事务，仅供参考）")
            }
            (false, Some(rows)) => {
                format!("只读 EXPLAIN 估算查询扫描约 {rows} 行（仅供参考）")
            }
            (true, None) => {
                "只读 EXPLAIN 写操作计划预览（无法估算精确影响行数，未开启写事务，请核对下方执行计划）"
                    .into()
            }
            (false, None) => "只读 EXPLAIN 查询计划预览（当前引擎未提供精确估算行数）".into(),
        };

        let detail_text = format!(
            "待执行原始 SQL:\n{}\n\n{}",
            parsed.sql.trim(),
            format_explain_plan(&plan)
        );
        let preview = Preview {
            summary,
            affected: plan.estimated_rows,
            detail: PreviewDetail::Text { text: detail_text },
        };

        QueryPreviewOutcome::Estimated {
            preview: Box::new(preview),
            plan: Box::new(plan),
        }
    }
}

fn validate_params_fields(params: &DbQueryParams) -> Result<(), String> {
    if params.sql.trim().is_empty() {
        return Err("sql 不能为空".into());
    }
    if params.max_rows == Some(0) {
        return Err("max_rows 必须大于 0".into());
    }
    if params.timeout_ms == Some(0) {
        return Err("timeout_ms 必须大于 0".into());
    }
    Ok(())
}

fn parse_params(params: &Value) -> Result<DbQueryParams, String> {
    if !params.is_object() {
        return Err("参数必须是 JSON 对象".into());
    }
    let parsed: DbQueryParams =
        serde_json::from_value(params.clone()).map_err(|e| format!("参数解析失败：{e}"))?;
    validate_params_fields(&parsed)?;
    Ok(parsed)
}

#[async_trait]
impl Capability for DbQueryCapability {
    fn spec(&self) -> &CapabilitySpec {
        &self.spec
    }

    async fn assess(&self, ctx: &InvokeCtx, params: &Value) -> RiskAssessment {
        let parsed = match parse_params(params) {
            Ok(p) => p,
            Err(err) => return parse_failed_assessment(format!("db.query {err}")),
        };
        let Some(target) = ctx.target() else {
            return parse_failed_assessment("db.query 缺少目标连接引用 (target)");
        };
        let engine = match self.backend.connection_engine(target).await {
            Ok(e) => e,
            Err(err) => {
                return parse_failed_assessment(format!("db.query 无法确认目标数据库方言：{err}"));
            }
        };

        let mut assessment = self.assessor.assess_sql(engine, &parsed.sql);

        // 词法安全侧兜底（只升不降）：若检测到未闭合注释、MySQL 可执行注释或禁止的 EXPLAIN ANALYZE，
        // 即使自定义评估器遗漏也强制抬升到至少 L3。
        match classify_sql(engine, &parsed.sql) {
            Err(SqlGuardError::MysqlExecutableComment) => {
                assessment.raise_to(
                    RiskLevel::L3,
                    RiskReason::new(
                        RiskCode::DynamicCode,
                        "包含 MySQL 可执行版本注释 /*! ... */，按高风险处理",
                    ),
                );
            }
            Err(SqlGuardError::Malformed(detail)) => {
                assessment.raise_to(
                    RiskLevel::L3,
                    RiskReason::new(RiskCode::ParseFailed, format!("SQL 词法不完整：{detail}")),
                );
            }
            Err(SqlGuardError::Empty) => {
                assessment.raise_to(
                    RiskLevel::L3,
                    RiskReason::new(RiskCode::ParseFailed, "SQL 不包含有效语句"),
                );
            }
            Ok(SqlStatementKind::ForbiddenAnalyze) => {
                assessment.raise_to(
                    RiskLevel::L3,
                    RiskReason::new(
                        RiskCode::DynamicCode,
                        "EXPLAIN ANALYZE / ANALYSE 可能触发写副作用",
                    ),
                );
            }
            Err(SqlGuardError::MultipleStatements {
                contains_non_readonly: true,
            }) => {
                assessment.raise_to(
                    RiskLevel::L3,
                    RiskReason::new(RiskCode::ParseFailed, "多语句输入中包含非只读语句"),
                );
            }
            Ok(_)
            | Err(SqlGuardError::MultipleStatements {
                contains_non_readonly: false,
            }) => {}
        }

        assessment
    }

    async fn preview(&self, ctx: &InvokeCtx, params: &Value) -> Option<Preview> {
        match self.preview_detailed(ctx, params).await {
            QueryPreviewOutcome::Estimated { preview, .. } => Some(*preview),
            QueryPreviewOutcome::Unavailable { .. } => None,
        }
    }

    async fn execute(&self, ctx: &InvokeCtx, params: Value) -> Result<Output, CapError> {
        let remaining = ctx.remaining();
        if remaining.is_zero() {
            return Err(CapError::Timeout);
        }

        let target = ctx
            .target()
            .ok_or_else(|| CapError::InvalidParams("db.query 必须指定目标连接 (target)".into()))?;
        let parsed = parse_params(&params).map_err(CapError::InvalidParams)?;

        let engine = self
            .backend
            .connection_engine(target)
            .await
            .map_err(CapError::from)?;

        // 双重只读执行门控（v0.1-alpha）：先过 SqlRiskAssessor，再过方言词法守卫，缺一不可。
        let assessment = self.assessor.assess_sql(engine, &parsed.sql);
        let classification = match classify_sql(engine, &parsed.sql) {
            Ok(c) => c,
            Err(SqlGuardError::Empty) => {
                return Err(CapError::InvalidParams("SQL 不能为空或仅包含注释".into()));
            }
            Err(SqlGuardError::Malformed(detail)) => {
                return Err(CapError::InvalidParams(format!("SQL 词法不完整：{detail}")));
            }
            Err(SqlGuardError::MultipleStatements {
                contains_non_readonly: true,
            }) => {
                return Err(CapError::Unsupported(format!(
                    "{ALPHA_WRITE_DENIED_MESSAGE}（检测到多语句中包含非只读操作）"
                )));
            }
            Err(SqlGuardError::MultipleStatements {
                contains_non_readonly: false,
            }) => {
                return Err(CapError::InvalidParams(
                    "只读查询仅允许单条 SQL 语句，已拒绝多语句输入".into(),
                ));
            }
            Err(SqlGuardError::MysqlExecutableComment) => {
                return Err(CapError::Unsupported(format!(
                    "{ALPHA_WRITE_DENIED_MESSAGE}（禁止包含 MySQL 可执行版本注释 /*! ... */）"
                )));
            }
        };

        match &classification {
            SqlStatementKind::DmlWrite { summary }
            | SqlStatementKind::NonExplainableWriteOrAdmin { summary } => {
                return Err(CapError::Unsupported(format!(
                    "{ALPHA_WRITE_DENIED_MESSAGE}（已拦截：{summary}）"
                )));
            }
            SqlStatementKind::ForbiddenAnalyze => {
                return Err(CapError::Unsupported(format!(
                    "{ALPHA_WRITE_DENIED_MESSAGE}（已拦截可能触发副作用的 EXPLAIN ANALYZE/ANALYSE）"
                )));
            }
            SqlStatementKind::ReadOnlyLimitCapable { .. }
            | SqlStatementKind::ReadOnlyOther { .. } => {}
        }

        if is_non_readonly_assessment(&assessment) {
            return Err(CapError::Unsupported(format!(
                "{ALPHA_WRITE_DENIED_MESSAGE}（风险评估为 {}，非安全只读语句）",
                assessment.level()
            )));
        }

        // 契约 §6.4、用例 #3：非 Human 主体发起无 LIMIT 的只读 SELECT 时自动附加 LIMIT 上限并标记截断。
        let is_automated = ctx.principal().is_automated();
        let (sql_to_run, effective_max_rows) = if is_automated {
            let cap = parsed.max_rows.map_or(self.config.auto_limit_rows, |n| {
                n.min(self.config.auto_limit_rows)
            });
            let rewrite = apply_auto_limit(&classification, cap);
            (rewrite.sql, Some(cap))
        } else {
            let raw_stmt = match classification {
                SqlStatementKind::ReadOnlyLimitCapable { statement, .. }
                | SqlStatementKind::ReadOnlyOther { statement } => statement,
                _ => unreachable!("non-readonly statements already rejected above"),
            };
            (raw_stmt, parsed.max_rows)
        };

        let requested_timeout = parsed
            .timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(self.config.default_timeout);
        let effective_timeout = requested_timeout.min(remaining);
        if effective_timeout.is_zero() {
            return Err(CapError::Timeout);
        }

        let outer_limit = effective_timeout
            .saturating_add(QUERY_OUTER_GRACE)
            .min(remaining.saturating_add(QUERY_OUTER_GRACE));
        let query_res = tokio::time::timeout(
            outer_limit,
            self.backend.query_readonly(
                target,
                &sql_to_run,
                Some(effective_timeout),
                effective_max_rows,
            ),
        )
        .await
        .map_err(|_| CapError::Timeout)?
        .map_err(CapError::from)?;

        let columns = query_res.columns.into_iter().map(|c| c.name).collect();
        let mut rows = query_res.rows;
        let mut truncated = query_res.truncated;
        // 防御性二次钳制：即使自定义后端忽略 max_rows，仍确保不超限且准确标记截断。
        if let Some(cap) = effective_max_rows
            && rows.len() > cap
        {
            rows.truncate(cap);
            truncated = true;
        }

        Ok(Output {
            body: OutputBody::Table {
                columns,
                rows,
                truncated,
            },
            rows_affected: None,
        })
    }
}
