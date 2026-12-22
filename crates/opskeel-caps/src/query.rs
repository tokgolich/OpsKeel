//! `db.query` 能力：数据库查询、受控写执行、非生产事务试跑抽样预览与带并发校验条件的回滚 SQL 草稿。
//!
//! 关键安全契约（契约 §6.4、§7；ADR-001 §2.3）：
//! 1. **风险评估（`assess`）**：经依赖倒置 [`SqlRiskAssessor`] 按目标连接真实 [`DbEngine`] 方言分级；
//!    非法参数、缺失目标连接或获取方言失败一律按安全侧返回 `ParseOutcome::Failed` 且等级 ≥ L3；
//! 2. **自动防护（契约 §6.4、用例 #3）**：非 `Principal::Human` 发起无顶层 `LIMIT` 的只读查询时，
//!    自动附加 `LIMIT <limit + 1>` 并以 `max_rows = limit` 流式早停（默认 `500`，可配置），
//!    超出上限时返回恰好 `limit` 行并在 [`OutputBody::Table::truncated`] 明确标记为 `true`；
//! 3. **按环境分层的写前预览（ADR-001 §2.3）**：
//!    - **生产 / 未标注环境（`Prod` / `Unknown`）**：严格执行强制 ≤ 5 秒超时的只读 `EXPLAIN` 估算影响行数，
//!      **绝不在生产开启写事务回滚**；
//!    - **开发 / 测试 / 预发非生产环境（开启 `allow_writes` 时）**：对 DML 优先走 `preview_dml_in_tx`
//!      事务内试跑抽样前后行差异并强制 `ROLLBACK`（零副作用），返回 [`PreviewDetail::RowSample`]，
//!      并对单表主键有界 `UPDATE` / `DELETE` 生成带并发值校验条件的**回滚 SQL 草稿**（多表 JOIN / 无主键 /
//!      无 WHERE / 超行数上限一律明确标注「不可自动生成可靠回滚 SQL」，绝不自动执行补偿 SQL）；
//! 4. **向后兼容写执行开关**：[`DbQueryConfig::default`] 保持 `allow_writes = false`（兼容 `v0.1-alpha` 既有测试）；
//!    经 [`DbQueryConfig::with_writes_enabled`] 或 [`crate::mvp_capabilities`] 开启 `allow_writes = true` 后，
//!    经 `Dispatcher` 策略/审批/哈希复核放行的单条写语句走受控可写连接池执行并返回 `rows_affected` 与回滚 SQL 草稿。

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use opskeel_conn::{
    ConnError, DEFAULT_PK_SNAPSHOT_MAX_ROWS, DEFAULT_PREVIEW_SAMPLE_LIMIT, DbEngine,
    DmlPreviewRequest, DmlPreviewResult, ExplainPlan, HARD_MAX_PK_SNAPSHOT_ROWS,
    HARD_MAX_PREVIEW_SAMPLE_LIMIT, MAX_EXPLAIN_TIMEOUT, MAX_PREVIEW_TIMEOUT, PkSnapshotRequest,
    SchemaFilter, TableSchema,
};
use opskeel_core::{
    CapError, Capability, CapabilityId, CapabilitySpec, ConnectionRef, Domain, Effect, InvokeCtx,
    JsonSchema, Output, OutputBody, Preview, PreviewDetail, ResultKind, RiskAssessment, RiskCode,
    RiskLevel, RiskReason, Value,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::backend::DbBackend;
use crate::explain::format_explain_plan;
use crate::risk::{SqlRiskAssessor, is_non_readonly_assessment, parse_failed_assessment};
use crate::rollback::{
    RollbackSqlDraft, build_delete_rollback_draft, build_update_rollback_draft,
    ensure_table_has_primary_key,
};
use crate::sql_guard::{
    SingleTableDml, SqlGuardError, SqlStatementKind, analyze_single_table_dml, apply_auto_limit,
    classify_sql, format_eq_predicate, quote_ident, quote_table_name,
};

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
    /// `preview()` 估算或事务试跑超时（默认 5 秒，构造时强制钳制 ≤ 5 秒）。
    pub preview_timeout: Duration,
    /// 是否启用受控写执行与非生产事务试跑预览（默认 `false` 兼容 `v0.1-alpha`；
    /// 经 [`DbQueryConfig::with_writes_enabled`] 或 [`crate::mvp_capabilities`] 开启）。
    pub allow_writes: bool,
    /// 自动生成回滚 SQL 草稿的最大受影响行数上限（默认 200，硬上限 1000）。
    pub rollback_max_rows: usize,
    /// 非生产 DML 事务试跑预览的抽样行数上限（默认 20，硬上限 100）。
    pub preview_sample_limit: usize,
}

impl Default for DbQueryConfig {
    fn default() -> Self {
        Self {
            auto_limit_rows: DEFAULT_AUTO_LIMIT_ROWS,
            default_timeout: DEFAULT_QUERY_TIMEOUT,
            preview_timeout: MAX_EXPLAIN_TIMEOUT,
            allow_writes: false,
            rollback_max_rows: DEFAULT_PK_SNAPSHOT_MAX_ROWS,
            preview_sample_limit: DEFAULT_PREVIEW_SAMPLE_LIMIT,
        }
    }
}

impl DbQueryConfig {
    /// 开启或关闭受控写执行与非生产事务试跑预览（链式构造辅助方法）。
    pub fn with_writes_enabled(mut self, enabled: bool) -> Self {
        self.allow_writes = enabled;
        self
    }

    /// 设置回滚 SQL 草稿最大受影响行数上限（构造时钳制在 `1..=1000`）。
    pub fn with_rollback_max_rows(mut self, max_rows: usize) -> Self {
        self.rollback_max_rows = max_rows;
        self
    }

    /// 设置非生产 DML 事务试跑抽样行数上限（构造时钳制在 `1..=100`）。
    pub fn with_preview_sample_limit(mut self, sample_limit: usize) -> Self {
        self.preview_sample_limit = sample_limit;
        self
    }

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
        if self.rollback_max_rows == 0 {
            self.rollback_max_rows = DEFAULT_PK_SNAPSHOT_MAX_ROWS;
        }
        self.rollback_max_rows = self.rollback_max_rows.min(HARD_MAX_PK_SNAPSHOT_ROWS);
        if self.preview_sample_limit == 0 {
            self.preview_sample_limit = DEFAULT_PREVIEW_SAMPLE_LIMIT;
        }
        self.preview_sample_limit = self.preview_sample_limit.min(HARD_MAX_PREVIEW_SAMPLE_LIMIT);
        self
    }
}

/// `db.query` 的调用参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DbQueryParams {
    /// 待执行的单条 SQL 语句（写语句或 DDL 经风险分析升级与策略审批后方可执行）。
    pub sql: String,
    /// 可选最大返回行数（必须 > 0；非人工主体受 `auto_limit_rows` 上限约束）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rows: Option<usize>,
    /// 可选超时上限（毫秒，必须 > 0；实际不超过调用上下文剩余时间）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// `db.query` 执行前预览的结构化结论（ADR-001 §2.3）。
#[derive(Debug, Clone, PartialEq)]
pub enum QueryPreviewOutcome {
    /// 已在 ≤ 5 秒超时内完成只读 `EXPLAIN` 估算预览（未开启写事务，生产/未标注默认通道）。
    Estimated {
        /// 面向审批卡片的标准预览结构。
        preview: Box<Preview>,
        /// 原始只读 `EXPLAIN` 执行计划。
        plan: Box<ExplainPlan>,
    },
    /// 非生产环境已在独立事务内试跑抽样前后行差异并强制 `ROLLBACK`（零副作用），附回滚 SQL 草稿结论。
    Transactional {
        /// 面向审批卡片的标准预览结构（[`PreviewDetail::RowSample`]）。
        preview: Box<Preview>,
        /// 底层事务试跑抽样结果（`rolled_back == true`）。
        dml_preview: Box<DmlPreviewResult>,
        /// 回滚 SQL 草稿生成结论（绝不自动执行）。
        rollback_draft: Box<RollbackSqlDraft>,
    },
    /// 无法预览（超时、DDL 不支持或估算失败）；调用方应按契约 §7 标「无法预览」且风险等级 +1。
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
        let description = if config.allow_writes {
            "在目标关系型数据库执行单条 SQL；只读查询自动为非人工主体附加行数上限并标记截断；写语句或结构变更由风险分析动态升级，生产走 ≤ 5 秒只读 EXPLAIN 估算预览，非生产走事务试跑抽样差异预览（强制回滚）并按条件生成带并发值校验的回滚 SQL 草稿。".into()
        } else {
            "在目标关系型数据库执行 SQL；基础声明为只读，写语句或结构变更由风险分析动态升级并走只读 EXPLAIN 影响估算预览。v0.1-alpha 阶段仅开放只读执行（非人工主体无 LIMIT 的 SELECT 将自动附加行数上限并标记截断）。".into()
        };
        let spec = CapabilitySpec {
            id: CapabilityId::new(CAP_DB_QUERY).expect("static capability id is valid"),
            title: "执行 SQL 查询".into(),
            description,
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

    /// 执行写前预览并返回结构化结论（ADR-001 §2.3）：
    /// - 生产/未标注环境严格走 ≤ 5 秒只读 `EXPLAIN` 估算（绝不开启写事务回滚）；
    /// - 开发/测试/预发非生产环境且开启 `allow_writes` 时，对单条 DML 走 `preview_dml_in_tx`
    ///   事务内试跑抽样前后行差异并强制 `ROLLBACK`，同时计算带并发校验条件的回滚 SQL 草稿结论。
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
            .min(MAX_PREVIEW_TIMEOUT)
            .min(remaining);
        if effective_timeout.is_zero() {
            return QueryPreviewOutcome::Unavailable {
                reason: "无法预览：预览超时预算已耗尽".into(),
                timed_out: true,
            };
        }

        let is_write = matches!(classification, SqlStatementKind::DmlWrite { .. });

        // 非生产环境（Dev / Test / Staging）且开启写能力时，对纯 DML 优先走事务试跑抽样前后差异并强制 ROLLBACK。
        // 生产与未标注环境（is_prod_like()）绝对禁止开启写事务试跑！
        if self.config.allow_writes && is_write && !ctx.environment().is_prod_like() {
            let dml_analysis = analyze_single_table_dml(engine, &parsed.sql);
            let sample_limit = self.config.preview_sample_limit;
            // 对单表有界 UPDATE 优先按主键预提取主键值列表构造 sample_select_sql，
            // 即使 UPDATE 修改了 WHERE 过滤列（如 SET status = 'x' WHERE status = 'y'），
            // 事务内前后抽样仍能精准命中同一批主键行以生成可靠回滚 SQL 草稿。
            let sample_select_sql = self
                .build_pk_pinned_sample_select(
                    target,
                    engine,
                    &dml_analysis,
                    sample_limit,
                    effective_timeout,
                )
                .await;
            let req = DmlPreviewRequest {
                sql: parsed.sql.clone(),
                sample_select_sql,
                sample_limit: Some(sample_limit),
                timeout: Some(effective_timeout),
            };
            let outer_limit = effective_timeout
                .saturating_add(QUERY_OUTER_GRACE)
                .min(remaining.saturating_add(QUERY_OUTER_GRACE));
            let tx_res =
                tokio::time::timeout(outer_limit, self.backend.preview_dml_in_tx(target, &req))
                    .await;

            match tx_res {
                Err(_) => {
                    return QueryPreviewOutcome::Unavailable {
                        reason: format!(
                            "无法预览：非生产事务试跑预览超时（上限 {} ms）",
                            effective_timeout.as_millis()
                        ),
                        timed_out: true,
                    };
                }
                Ok(Err(ConnError::Timeout { timeout_ms, .. })) => {
                    return QueryPreviewOutcome::Unavailable {
                        reason: format!("无法预览：非生产事务试跑预览超时（上限 {timeout_ms} ms）"),
                        timed_out: true,
                    };
                }
                Ok(Ok(dml_res)) => {
                    let rollback_draft = self
                        .compute_rollback_draft_from_tx_preview(
                            target,
                            engine,
                            &dml_analysis,
                            &dml_res,
                        )
                        .await;
                    let mut preview = dml_res.clone().into_preview();
                    preview.summary = format!("{}；{}", preview.summary, rollback_draft.message);
                    return QueryPreviewOutcome::Transactional {
                        preview: Box::new(preview),
                        dml_preview: Box::new(dml_res),
                        rollback_draft: Box::new(rollback_draft),
                    };
                }
                // 若底层后端不支持或特定 DML 无法事务试跑，降级回只读 EXPLAIN 估算。
                Ok(Err(_)) => {}
            }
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

        let mut detail_text = format!(
            "待执行原始 SQL:\n{}\n\n{}",
            parsed.sql.trim(),
            format_explain_plan(&plan)
        );
        if self.config.allow_writes && is_write {
            let analysis = analyze_single_table_dml(engine, &parsed.sql);
            let note = self
                .assess_readonly_rollback_eligibility(target, &analysis, plan.estimated_rows)
                .await;
            detail_text.push_str(&format!("\n\n{note}"));
        }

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

    /// 为单表有界 `UPDATE` 构造按主键锚定的抽样查询（只读，不影响事务试跑结果）。
    async fn build_pk_pinned_sample_select(
        &self,
        target: ConnectionRef,
        engine: DbEngine,
        analysis: &SingleTableDml,
        sample_limit: usize,
        timeout: Duration,
    ) -> Option<String> {
        let SingleTableDml::Update {
            schema,
            table,
            where_clause,
        } = analysis
        else {
            return None;
        };
        let table_schema = self
            .lookup_table_schema(target, schema.as_deref(), table)
            .await?;
        let pk_cols = ensure_table_has_primary_key(&table_schema).ok()?;

        let table_sql = quote_table_name(engine, schema.as_deref(), &table_schema.name);
        let pk_select_cols = pk_cols
            .iter()
            .map(|c| quote_ident(engine, c))
            .collect::<Vec<_>>()
            .join(", ");
        // 使用换行前置 LIMIT，防止 WHERE 尾部单行注释（`-- ...` / MySQL `# ...`）吞掉 LIMIT 触发无界扫描。
        let probe_sql = format!(
            "SELECT {pk_select_cols} FROM {table_sql} WHERE {where_clause}\nLIMIT {}",
            sample_limit.saturating_add(1)
        );
        let res = self
            .backend
            .query_readonly(target, &probe_sql, Some(timeout), Some(sample_limit))
            .await
            .ok()?;
        if res.rows.is_empty() || res.truncated {
            return None;
        }

        let mut row_preds = Vec::with_capacity(res.rows.len());
        for row in &res.rows {
            if row.len() != pk_cols.len() {
                return None;
            }
            let mut and_parts = Vec::with_capacity(pk_cols.len());
            for (pk_col, val) in pk_cols.iter().zip(row) {
                and_parts.push(format_eq_predicate(engine, pk_col, val).ok()?);
            }
            row_preds.push(format!("({})", and_parts.join(" AND ")));
        }

        Some(format!(
            "SELECT * FROM {table_sql} WHERE {}",
            row_preds.join(" OR ")
        ))
    }

    /// 基于非生产事务试跑结果构建回滚 SQL 草稿结论（零额外写副作用）。
    async fn compute_rollback_draft_from_tx_preview(
        &self,
        target: ConnectionRef,
        engine: DbEngine,
        analysis: &SingleTableDml,
        dml_res: &DmlPreviewResult,
    ) -> RollbackSqlDraft {
        let max_rows = self.config.rollback_max_rows;
        if dml_res.rows_affected > max_rows as u64 {
            return RollbackSqlDraft::unavailable(format!(
                "受影响行数（{} 行）超过自动回滚 SQL 草稿上限（{max_rows} 行）",
                dml_res.rows_affected
            ));
        }
        if dml_res.sample_truncated {
            return RollbackSqlDraft::unavailable(format!(
                "事务试跑抽样被截断（共影响 {} 行，超过预览抽样上限），无法在预览阶段完整生成全部回滚 SQL",
                dml_res.rows_affected
            ));
        }
        match analysis {
            SingleTableDml::Ineligible { reason } => RollbackSqlDraft::unavailable(reason),
            SingleTableDml::Update { schema, table, .. } => {
                let Some(table_schema) = self
                    .lookup_table_schema(target, schema.as_deref(), table)
                    .await
                else {
                    return RollbackSqlDraft::unavailable(format!(
                        "无法获取目标表 '{table}' 的表结构与主键信息"
                    ));
                };
                let cols: Vec<String> = dml_res.columns.iter().map(|c| c.name.clone()).collect();
                build_update_rollback_draft(
                    engine,
                    schema.as_deref(),
                    &table_schema,
                    &cols,
                    &dml_res.before,
                    &dml_res.after,
                    max_rows,
                )
            }
            SingleTableDml::Delete { schema, table, .. } => {
                let Some(table_schema) = self
                    .lookup_table_schema(target, schema.as_deref(), table)
                    .await
                else {
                    return RollbackSqlDraft::unavailable(format!(
                        "无法获取目标表 '{table}' 的表结构与主键信息"
                    ));
                };
                let cols: Vec<String> = dml_res.columns.iter().map(|c| c.name.clone()).collect();
                build_delete_rollback_draft(
                    engine,
                    schema.as_deref(),
                    &table_schema,
                    &cols,
                    &dml_res.before,
                    max_rows,
                )
            }
        }
    }

    /// 生产/只读预览阶段仅依据只读元数据与估算行数，提示执行后是否满足回滚 SQL 草稿生成前提。
    async fn assess_readonly_rollback_eligibility(
        &self,
        target: ConnectionRef,
        analysis: &SingleTableDml,
        estimated_rows: Option<u64>,
    ) -> String {
        let max_rows = self.config.rollback_max_rows;
        if let Some(est) = estimated_rows
            && est > max_rows as u64
        {
            return RollbackSqlDraft::unavailable(format!(
                "预估受影响行数（约 {est} 行）超过自动回滚草稿上限（{max_rows} 行）"
            ))
            .format_for_preview();
        }
        match analysis {
            SingleTableDml::Ineligible { reason } => {
                RollbackSqlDraft::unavailable(reason).format_for_preview()
            }
            SingleTableDml::Update { schema, table, .. }
            | SingleTableDml::Delete { schema, table, .. } => {
                match self
                    .lookup_table_schema(target, schema.as_deref(), table)
                    .await
                {
                    Some(ts) => match ensure_table_has_primary_key(&ts) {
                        Ok(pk) => format!(
                            "【回滚 SQL 草稿预检】目标表 '{}' 具备主键（{}）；如实际受影响行数 ≤ {max_rows} 行，将在审批执行时自动快照并生成带并发值校验条件的回滚 SQL 草稿（绝不自动执行）。",
                            ts.name,
                            pk.join(", ")
                        ),
                        Err(draft) => draft.format_for_preview(),
                    },
                    None => RollbackSqlDraft::unavailable(format!(
                        "无法读取目标表 '{table}' 的主键元数据"
                    ))
                    .format_for_preview(),
                }
            }
        }
    }

    /// 执行前只读快照：在真正执行受控写之前捕获目标表元数据与受影响行旧值（不超过 `rollback_max_rows`）。
    async fn capture_pre_write_snapshot(
        &self,
        target: ConnectionRef,
        engine: DbEngine,
        sql: &str,
        timeout: Duration,
    ) -> PreWriteSnapshot {
        let analysis = analyze_single_table_dml(engine, sql);
        let max_rows = self.config.rollback_max_rows;
        let (is_update, schema, table_name, where_clause) = match analysis {
            SingleTableDml::Update {
                schema,
                table,
                where_clause,
            } => (true, schema, table, where_clause),
            SingleTableDml::Delete {
                schema,
                table,
                where_clause,
            } => (false, schema, table, where_clause),
            SingleTableDml::Ineligible { reason } => {
                return PreWriteSnapshot::Unavailable(RollbackSqlDraft::unavailable(reason));
            }
        };

        let Some(table_schema) = self
            .lookup_table_schema(target, schema.as_deref(), &table_name)
            .await
        else {
            return PreWriteSnapshot::Unavailable(RollbackSqlDraft::unavailable(format!(
                "无法获取目标表 '{table_name}' 的结构与主键信息"
            )));
        };

        if let Err(draft) = ensure_table_has_primary_key(&table_schema) {
            return PreWriteSnapshot::Unavailable(draft);
        }

        let probe_limit = max_rows.saturating_add(1);
        let table_sql = quote_table_name(engine, schema.as_deref(), &table_schema.name);
        // 使用换行前置 LIMIT，防止 WHERE 尾部单行注释（`-- ...` / MySQL `# ...`）吞掉 LIMIT 触发无界扫描。
        let snap_sql =
            format!("SELECT * FROM {table_sql} WHERE {where_clause}\nLIMIT {probe_limit}");
        let snap_timeout = timeout.min(MAX_EXPLAIN_TIMEOUT);

        match self
            .backend
            .query_readonly(target, &snap_sql, Some(snap_timeout), Some(max_rows))
            .await
        {
            Ok(res) => {
                if res.truncated || res.rows.len() > max_rows {
                    PreWriteSnapshot::Unavailable(RollbackSqlDraft::unavailable(format!(
                        "受影响行数超过自动回滚 SQL 草稿上限（{max_rows} 行）"
                    )))
                } else {
                    let columns = res.columns.into_iter().map(|c| c.name).collect();
                    PreWriteSnapshot::Captured {
                        is_update,
                        schema,
                        table: table_schema,
                        columns,
                        before_rows: res.rows,
                    }
                }
            }
            Err(err) => PreWriteSnapshot::Unavailable(RollbackSqlDraft::unavailable(format!(
                "写前只读快照失败（{err}）"
            ))),
        }
    }

    async fn finalize_rollback_draft(
        &self,
        target: ConnectionRef,
        engine: DbEngine,
        pre: PreWriteSnapshot,
        rows_affected: u64,
        timeout: Duration,
    ) -> RollbackSqlDraft {
        let max_rows = self.config.rollback_max_rows;
        match pre {
            PreWriteSnapshot::Unavailable(draft) => draft,
            PreWriteSnapshot::Captured {
                is_update,
                schema,
                table,
                columns,
                before_rows,
            } => {
                // 核对真实受影响行数：实际影响 0 行直接返回空草稿，绝不误复活并发已删行或生成无效回滚。
                if rows_affected == 0 {
                    let kind_label = if is_update { "UPDATE" } else { "DELETE" };
                    return RollbackSqlDraft::generated(
                        format!("本次 {kind_label} 实际影响 0 行，无需回滚 SQL"),
                        Vec::new(),
                    );
                }
                // 写前快照行数与真实受影响行数不一致：说明执行窗口期发生并发增删，拒绝盲目生成可能误伤无关行的回滚草稿。
                if rows_affected != before_rows.len() as u64 {
                    return RollbackSqlDraft::unavailable(format!(
                        "写前快照行数（{} 行）与实际受影响行数（{rows_affected} 行）不一致（可能存在并发修改），已中止生成以防误覆盖或误复活无关行",
                        before_rows.len()
                    ));
                }

                if !is_update {
                    return build_delete_rollback_draft(
                        engine,
                        schema.as_deref(),
                        &table,
                        &columns,
                        &before_rows,
                        max_rows,
                    );
                }

                let pk_cols = table.primary_key.clone();
                let mut pk_indices = Vec::with_capacity(pk_cols.len());
                for pk in &pk_cols {
                    let Some(pos) = columns.iter().position(|c| c.eq_ignore_ascii_case(pk)) else {
                        return RollbackSqlDraft::unavailable(format!("写前快照缺少主键列 '{pk}'"));
                    };
                    pk_indices.push(pos);
                }
                let key_values: Vec<Vec<Value>> = before_rows
                    .iter()
                    .map(|row| pk_indices.iter().map(|&idx| row[idx].clone()).collect())
                    .collect();
                let req = PkSnapshotRequest {
                    schema: schema.clone(),
                    table: table.name.clone(),
                    primary_key_columns: pk_cols,
                    key_values,
                    columns: Some(columns.clone()),
                    max_rows: Some(max_rows),
                    timeout: Some(timeout.min(MAX_EXPLAIN_TIMEOUT)),
                };
                match self.backend.snapshot_rows_by_pk(target, &req).await {
                    Ok(after_snap) => {
                        let after_cols: Vec<String> =
                            after_snap.columns.into_iter().map(|c| c.name).collect();
                        if after_cols.len() == columns.len()
                            && after_cols
                                .iter()
                                .zip(&columns)
                                .all(|(a, b)| a.eq_ignore_ascii_case(b))
                        {
                            build_update_rollback_draft(
                                engine,
                                schema.as_deref(),
                                &table,
                                &columns,
                                &before_rows,
                                &after_snap.rows,
                                max_rows,
                            )
                        } else {
                            RollbackSqlDraft::unavailable("写后主键快照列序与写前快照不一致")
                        }
                    }
                    Err(err) => RollbackSqlDraft::unavailable(format!(
                        "写后主键快照读取失败，无法附带并发值校验条件（{err}）"
                    )),
                }
            }
        }
    }

    async fn lookup_table_schema(
        &self,
        target: ConnectionRef,
        schema: Option<&str>,
        table_name: &str,
    ) -> Option<TableSchema> {
        let filter = SchemaFilter {
            database: schema.map(str::to_owned),
            table_pattern: Some(table_name.to_owned()),
            include_views: true,
            include_system_schemas: false,
        };
        let snapshot = self
            .backend
            .inspect_schema(target, Some(&filter))
            .await
            .ok()?;
        for db in snapshot.databases {
            if let Some(sc) = schema
                && !db.name.eq_ignore_ascii_case(sc)
            {
                continue;
            }
            if let Some(ts) = db
                .tables
                .into_iter()
                .find(|t| t.name.eq_ignore_ascii_case(table_name))
            {
                return Some(ts);
            }
        }
        None
    }
}

enum PreWriteSnapshot {
    Unavailable(RollbackSqlDraft),
    Captured {
        is_update: bool,
        schema: Option<String>,
        table: TableSchema,
        columns: Vec<String>,
        before_rows: Vec<Vec<Value>>,
    },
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
            QueryPreviewOutcome::Estimated { preview, .. }
            | QueryPreviewOutcome::Transactional { preview, .. } => Some(*preview),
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
                if self.config.allow_writes {
                    return Err(CapError::InvalidParams(
                        "db.query 仅允许单条 SQL 语句，批量写导入请使用 db.import".into(),
                    ));
                }
                return Err(CapError::Unsupported(format!(
                    "{ALPHA_WRITE_DENIED_MESSAGE}（检测到多语句中包含非只读操作）"
                )));
            }
            Err(SqlGuardError::MultipleStatements {
                contains_non_readonly: false,
            }) => {
                return Err(CapError::InvalidParams(
                    "db.query 仅允许单条 SQL 语句，已拒绝多语句输入".into(),
                ));
            }
            Err(SqlGuardError::MysqlExecutableComment) => {
                if self.config.allow_writes {
                    return Err(CapError::Unsupported(
                        "安全策略禁止执行包含 MySQL 可执行版本注释 /*! ... */ 的语句".into(),
                    ));
                }
                return Err(CapError::Unsupported(format!(
                    "{ALPHA_WRITE_DENIED_MESSAGE}（禁止包含 MySQL 可执行版本注释 /*! ... */）"
                )));
            }
        };

        if matches!(classification, SqlStatementKind::ForbiddenAnalyze) {
            if self.config.allow_writes {
                return Err(CapError::Unsupported(
                    "禁止在 db.query 中执行可能触发副作用的 EXPLAIN ANALYZE/ANALYSE".into(),
                ));
            }
            return Err(CapError::Unsupported(format!(
                "{ALPHA_WRITE_DENIED_MESSAGE}（已拦截可能触发副作用的 EXPLAIN ANALYZE/ANALYSE）"
            )));
        }

        let is_write_by_syntax = matches!(
            classification,
            SqlStatementKind::DmlWrite { .. } | SqlStatementKind::NonExplainableWriteOrAdmin { .. }
        );
        let is_non_readonly = is_write_by_syntax || is_non_readonly_assessment(&assessment);

        let requested_timeout = parsed
            .timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(self.config.default_timeout);
        let effective_timeout = requested_timeout.min(remaining);
        if effective_timeout.is_zero() {
            return Err(CapError::Timeout);
        }

        // 受控写执行路径（需显式开启 allow_writes，且已由 Dispatcher 完成策略审批与参数哈希复核）
        if is_non_readonly {
            if !self.config.allow_writes {
                let reason = match &classification {
                    SqlStatementKind::DmlWrite { summary }
                    | SqlStatementKind::NonExplainableWriteOrAdmin { summary } => {
                        format!("{ALPHA_WRITE_DENIED_MESSAGE}（已拦截：{summary}）")
                    }
                    _ => format!(
                        "{ALPHA_WRITE_DENIED_MESSAGE}（风险评估为 {}，非安全只读语句）",
                        assessment.level()
                    ),
                };
                return Err(CapError::Unsupported(reason));
            }

            let stmt_kind = match &classification {
                SqlStatementKind::DmlWrite { summary }
                | SqlStatementKind::NonExplainableWriteOrAdmin { summary } => *summary,
                _ => "非只读 SQL 语句",
            };

            // 执行前捕获单表有界快照（仅用于写后生成带并发值校验条件的回滚 SQL 草稿）
            let pre_snapshot = self
                .capture_pre_write_snapshot(target, engine, &parsed.sql, effective_timeout)
                .await;

            let exec_remaining = ctx.remaining();
            if exec_remaining.is_zero() {
                return Err(CapError::Timeout);
            }
            let write_timeout = effective_timeout.min(exec_remaining);
            let outer_limit = write_timeout
                .saturating_add(QUERY_OUTER_GRACE)
                .min(exec_remaining.saturating_add(QUERY_OUTER_GRACE));
            let write_res = tokio::time::timeout(
                outer_limit,
                self.backend
                    .execute_write(target, &parsed.sql, Some(write_timeout)),
            )
            .await
            .map_err(|_| CapError::Timeout)?
            .map_err(CapError::from)?;

            let rollback_draft = self
                .finalize_rollback_draft(
                    target,
                    engine,
                    pre_snapshot,
                    write_res.rows_affected,
                    ctx.remaining(),
                )
                .await;

            let value = json!({
                "ok": true,
                "engine": write_res.engine,
                "statement_kind": stmt_kind,
                "rows_affected": write_res.rows_affected,
                "duration_ms": write_res.duration_ms,
                "rollback_draft": rollback_draft,
            });

            return Ok(Output {
                body: OutputBody::Json { value },
                rows_affected: Some(write_res.rows_affected),
            });
        }

        // 只读查询路径：非 Human 主体无顶层 LIMIT 时自动附加 LIMIT 上限并标记截断（契约 §6.4、用例 #3）。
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
                _ => unreachable!("non-readonly statements already handled above"),
            };
            (raw_stmt, parsed.max_rows)
        };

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
