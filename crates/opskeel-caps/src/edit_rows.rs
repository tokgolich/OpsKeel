//! `db.edit_rows` 能力：表格内按主键有界更新/删除行，附前后行差异预览与带并发值校验条件的回滚 SQL 草稿。
//!
//! 安全约束（契约 §7、§14；ADR-001 §2.3）：
//! - 目标表必须为普通表且具备明确主键（无主键表或视图一律拒绝）；
//! - 每条行编辑必须完整提供表主键列与主键值，且所有目标列必须真实存在于表结构中；
//! - `preview()` 仅执行只读主键行快照计算前后行差异（[`PreviewDetail::RowSample`]），绝不在生产开启写事务锁表；
//! - 生成带并发值校验条件的回滚 SQL 草稿（`UPDATE` 附 `WHERE pk = ... AND col = <after_val>`，
//!   `DELETE` 附 `INSERT ... SELECT ... WHERE NOT EXISTS (...)`），绝不自动执行补偿 SQL。

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use opskeel_conn::{
    DEFAULT_PK_SNAPSHOT_MAX_ROWS, DbEngine, HARD_MAX_PK_SNAPSHOT_ROWS, MAX_EXPLAIN_TIMEOUT,
    PkSnapshotRequest, SchemaFilter, TableKind, TableSchema,
};
use opskeel_core::{
    CapError, Capability, CapabilityId, CapabilitySpec, ConnectionRef, Domain, Effect, InvokeCtx,
    JsonSchema, Output, OutputBody, ParseOutcome, Preview, PreviewDetail, ResultKind,
    RiskAssessment, RiskCode, RiskLevel, RiskReason, Value,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::backend::DbBackend;
use crate::risk::{SqlRiskAssessor, parse_failed_assessment};
use crate::rollback::{
    ROLLBACK_DRAFT_NOTICE, RollbackSqlDraft, build_delete_rollback_draft,
    build_update_rollback_draft,
};
use crate::sql_guard::{format_eq_predicate, format_sql_literal, quote_ident, quote_table_name};

/// `db.edit_rows` 能力 ID。
pub const CAP_DB_EDIT_ROWS: &str = "db.edit_rows";

/// `db.edit_rows` 默认超时（30 秒）。
pub const DEFAULT_EDIT_ROWS_TIMEOUT: Duration = Duration::from_secs(30);

/// 单次 `db.edit_rows` 默认最大编辑条数。
pub const DEFAULT_MAX_EDIT_ROWS: usize = 100;

/// `db.edit_rows` 运行配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbEditRowsConfig {
    /// 单次调用最大允许的行编辑条数（默认 100，硬上限 1000）。
    pub max_edits: usize,
    /// 默认执行超时（默认 30 秒）。
    pub default_timeout: Duration,
}

impl Default for DbEditRowsConfig {
    fn default() -> Self {
        Self {
            max_edits: DEFAULT_MAX_EDIT_ROWS,
            default_timeout: DEFAULT_EDIT_ROWS_TIMEOUT,
        }
    }
}

impl DbEditRowsConfig {
    fn normalized(mut self) -> Self {
        if self.max_edits == 0 {
            self.max_edits = DEFAULT_MAX_EDIT_ROWS;
        }
        self.max_edits = self.max_edits.min(HARD_MAX_PK_SNAPSHOT_ROWS);
        if self.default_timeout.is_zero() {
            self.default_timeout = DEFAULT_EDIT_ROWS_TIMEOUT;
        }
        self
    }
}

/// 单行主键编辑操作。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RowEditOp {
    /// 按主键更新指定列。
    Update {
        /// 主键列名到主键值的映射（须完整匹配目标表主键）。
        primary_key: BTreeMap<String, Value>,
        /// 待更新列名到新值的映射（不得为空）。
        values: BTreeMap<String, Value>,
    },
    /// 按主键删除该行。
    Delete {
        /// 主键列名到主键值的映射（须完整匹配目标表主键）。
        primary_key: BTreeMap<String, Value>,
    },
}

impl RowEditOp {
    fn primary_key(&self) -> &BTreeMap<String, Value> {
        match self {
            RowEditOp::Update { primary_key, .. } | RowEditOp::Delete { primary_key } => {
                primary_key
            }
        }
    }
}

/// `db.edit_rows` 调用参数。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DbEditRowsParams {
    /// 可选库名或 Schema 名。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    /// 目标单表名称（须具备主键）。
    pub table: String,
    /// 待执行的行编辑操作列表（非空，按顺序生成按主键限定的 `UPDATE` / `DELETE`）。
    pub edits: Vec<RowEditOp>,
    /// 可选超时上限（毫秒，必须 > 0）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// `db.edit_rows` 预览结果（附带结构化回滚 SQL 草稿）。
#[derive(Debug, Clone, PartialEq)]
pub struct EditRowsPreview {
    /// 面向审批卡片的标准预览结构（[`PreviewDetail::RowSample`]）。
    pub preview: Preview,
    /// 将要执行的有界 SQL 语句列表。
    pub statements: Vec<String>,
    /// 带并发值校验条件的回滚 SQL 草稿（绝不自动执行）。
    pub rollback_draft: RollbackSqlDraft,
}

/// `db.edit_rows` 能力实现。
pub struct DbEditRowsCapability {
    spec: CapabilitySpec,
    backend: Arc<dyn DbBackend>,
    assessor: Arc<dyn SqlRiskAssessor>,
    config: DbEditRowsConfig,
}

impl DbEditRowsCapability {
    /// 构造 `db.edit_rows` 能力。
    pub fn new(
        backend: Arc<dyn DbBackend>,
        assessor: Arc<dyn SqlRiskAssessor>,
        config: DbEditRowsConfig,
    ) -> Self {
        let config = config.normalized();
        let spec = CapabilitySpec {
            id: CapabilityId::new(CAP_DB_EDIT_ROWS).expect("static capability id is valid"),
            title: "按主键编辑表数据行".into(),
            description: "按主键生成单表有界 UPDATE / DELETE 语句回写数据，执行前通过只读快照展示前后行差异预览，并生成带并发值校验条件的回滚 SQL 草稿（绝不自动执行补偿 SQL）。".into(),
            domain: Domain::Db,
            effect: Effect::Write,
            params_schema: CapabilitySpec::schema_of::<DbEditRowsParams>(),
            result_kind: ResultKind::Json,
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

    /// 执行只读行快照预览并返回完整差异预览与回滚 SQL 草稿（绝不产生写副作用）。
    pub async fn preview_detailed(
        &self,
        ctx: &InvokeCtx,
        params: &Value,
    ) -> Result<EditRowsPreview, String> {
        let parsed = parse_params(params, self.config.max_edits)?;
        let target = ctx
            .target()
            .ok_or_else(|| "缺少目标连接引用 (target)".to_owned())?;
        let remaining = ctx.remaining();
        if remaining.is_zero() {
            return Err("调用已超时".into());
        }

        let (engine, table_schema, statements, key_values) =
            self.prepare_validated_plan(target, &parsed).await?;

        let snapshot = self
            .snapshot_target_rows(
                target,
                parsed.schema.as_deref(),
                &table_schema,
                key_values,
                remaining.min(MAX_EXPLAIN_TIMEOUT),
            )
            .await
            .map_err(|e| e.to_string())?;

        let diff = compute_diff_and_rollback(
            engine,
            parsed.schema.as_deref(),
            &table_schema,
            &parsed.edits,
            &snapshot.columns,
            &snapshot.rows,
        );

        let update_cnt = parsed
            .edits
            .iter()
            .filter(|e| matches!(e, RowEditOp::Update { .. }))
            .count();
        let delete_cnt = parsed.edits.len().saturating_sub(update_cnt);

        let summary = format!(
            "将对表 '{}' 执行 {} 项主键行编辑（更新 {update_cnt} / 删除 {delete_cnt}，命中 {} 行）；{}",
            table_schema.name,
            parsed.edits.len(),
            diff.before.len(),
            diff.rollback_draft.message
        );

        let preview = Preview {
            summary,
            affected: Some(diff.before.len() as u64),
            detail: PreviewDetail::RowSample {
                columns: diff.columns,
                before: diff.before,
                after: diff.after,
            },
        };

        Ok(EditRowsPreview {
            preview,
            statements,
            rollback_draft: diff.rollback_draft,
        })
    }

    async fn prepare_validated_plan(
        &self,
        target: ConnectionRef,
        parsed: &DbEditRowsParams,
    ) -> Result<(DbEngine, TableSchema, Vec<String>, Vec<Vec<Value>>), String> {
        let engine = self
            .backend
            .connection_engine(target)
            .await
            .map_err(|e| format!("无法获取目标数据库引擎：{e}"))?;

        let table_schema = self
            .lookup_table(target, parsed.schema.as_deref(), &parsed.table)
            .await?;

        if table_schema.kind != TableKind::Table {
            return Err(format!(
                "目标 '{}' 为视图，不支持行级编辑",
                table_schema.name
            ));
        }
        if table_schema.primary_key.is_empty() {
            return Err(format!(
                "目标表 '{}' 无主键，禁止使用 db.edit_rows（请先为主键表操作）",
                table_schema.name
            ));
        }

        let valid_cols: HashSet<String> = table_schema
            .columns
            .iter()
            .map(|c| c.name.to_ascii_lowercase())
            .collect();

        let table_sql = quote_table_name(engine, parsed.schema.as_deref(), &table_schema.name);
        let mut statements = Vec::with_capacity(parsed.edits.len());
        let mut key_values = Vec::with_capacity(parsed.edits.len());
        let mut seen_pks: HashSet<String> = HashSet::new();

        for (idx, edit) in parsed.edits.iter().enumerate() {
            let pk_map = edit.primary_key();
            if pk_map.len() != table_schema.primary_key.len() {
                return Err(format!(
                    "第 {} 项编辑的主键列数量与表 '{}' 主键（{}）不匹配",
                    idx + 1,
                    table_schema.name,
                    table_schema.primary_key.join(", ")
                ));
            }
            let mut pk_tuple = Vec::with_capacity(table_schema.primary_key.len());
            let mut where_preds = Vec::with_capacity(table_schema.primary_key.len());

            for pk_col in &table_schema.primary_key {
                let Some((_, pk_val)) = pk_map.iter().find(|(k, _)| k.eq_ignore_ascii_case(pk_col))
                else {
                    return Err(format!("第 {} 项编辑缺少主键列 '{pk_col}'", idx + 1));
                };
                if pk_val.is_null() || pk_val.is_array() || pk_val.is_object() {
                    return Err(format!(
                        "第 {} 项编辑主键列 '{pk_col}' 必须为非空标量值",
                        idx + 1
                    ));
                }
                pk_tuple.push(pk_val.clone());
                where_preds.push(format_eq_predicate(engine, pk_col, pk_val)?);
            }

            let pk_dedup = serde_json::to_string(&pk_tuple).unwrap_or_default();
            if !seen_pks.insert(pk_dedup) {
                return Err(format!(
                    "第 {} 项编辑存在重复的主键值，同一请求内禁止重复编辑同一行",
                    idx + 1
                ));
            }
            key_values.push(pk_tuple);

            match edit {
                RowEditOp::Update { values, .. } => {
                    if values.is_empty() {
                        return Err(format!("第 {} 项 UPDATE 编辑的 values 不能为空", idx + 1));
                    }
                    let mut set_parts = Vec::with_capacity(values.len());
                    for (col, val) in values {
                        if !valid_cols.contains(&col.to_ascii_lowercase()) {
                            return Err(format!(
                                "第 {} 项编辑包含不存在的列 '{col}'（表 '{}'）",
                                idx + 1,
                                table_schema.name
                            ));
                        }
                        if table_schema
                            .primary_key
                            .iter()
                            .any(|pk| pk.eq_ignore_ascii_case(col))
                        {
                            return Err(format!(
                                "第 {} 项编辑禁止直接修改主键列 '{col}'（确保回滚 SQL 可靠对齐）",
                                idx + 1
                            ));
                        }
                        let canonical_col = table_schema
                            .columns
                            .iter()
                            .find(|c| c.name.eq_ignore_ascii_case(col))
                            .map(|c| c.name.as_str())
                            .unwrap_or(col.as_str());
                        set_parts.push(format!(
                            "{} = {}",
                            quote_ident(engine, canonical_col),
                            format_sql_literal(engine, val)?
                        ));
                    }
                    statements.push(format!(
                        "UPDATE {table_sql} SET {} WHERE {};",
                        set_parts.join(", "),
                        where_preds.join(" AND ")
                    ));
                }
                RowEditOp::Delete { .. } => {
                    statements.push(format!(
                        "DELETE FROM {table_sql} WHERE {};",
                        where_preds.join(" AND ")
                    ));
                }
            }
        }

        Ok((engine, table_schema, statements, key_values))
    }

    async fn lookup_table(
        &self,
        target: ConnectionRef,
        schema: Option<&str>,
        table_name: &str,
    ) -> Result<TableSchema, String> {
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
            .map_err(|e| format!("读取目标表结构失败：{e}"))?;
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
                return Ok(ts);
            }
        }
        Err(format!("目标表 '{table_name}' 不存在"))
    }

    async fn snapshot_target_rows(
        &self,
        target: ConnectionRef,
        schema: Option<&str>,
        table: &TableSchema,
        key_values: Vec<Vec<Value>>,
        timeout: Duration,
    ) -> Result<opskeel_conn::PkRowSnapshot, opskeel_conn::ConnError> {
        let req = PkSnapshotRequest {
            schema: schema.map(str::to_owned),
            table: table.name.clone(),
            primary_key_columns: table.primary_key.clone(),
            key_values,
            columns: None,
            max_rows: Some(self.config.max_edits.max(DEFAULT_PK_SNAPSHOT_MAX_ROWS)),
            timeout: Some(timeout),
        };
        self.backend.snapshot_rows_by_pk(target, &req).await
    }

    async fn build_post_execute_rollback_draft(
        &self,
        ctx: PostExecuteRollbackCtx<'_>,
    ) -> RollbackSqlDraft {
        if ctx.affected_update_keys.is_empty() && ctx.affected_delete_keys.is_empty() {
            return RollbackSqlDraft::generated(
                "本次行编辑实际影响 0 行，无需回滚 SQL",
                Vec::new(),
            );
        }

        let columns: Vec<String> = if ctx.pre_snap.columns.is_empty() {
            ctx.table.columns.iter().map(|c| c.name.clone()).collect()
        } else {
            ctx.pre_snap
                .columns
                .iter()
                .map(|c| c.name.clone())
                .collect()
        };
        let pk_indices: Vec<usize> = ctx
            .table
            .primary_key
            .iter()
            .filter_map(|pk| columns.iter().position(|c| c.eq_ignore_ascii_case(pk)))
            .collect();
        if pk_indices.len() != ctx.table.primary_key.len() {
            return RollbackSqlDraft::unavailable("写前主键快照缺少主键列，无法生成可靠回滚 SQL");
        }

        let mut pre_by_pk: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        for row in &ctx.pre_snap.rows {
            pre_by_pk.insert(pk_key_from_row(row, &pk_indices), row.clone());
        }

        let mut rollback_stmts = Vec::new();

        // 1. 已生效 UPDATE 行：重新读取落库后的真实主键快照，确保并发校验条件精准反映数据库实际值
        //    （含数据库触发器、类型隐式转换或 ON UPDATE 默认值）。
        if !ctx.affected_update_keys.is_empty() {
            let mut upd_before = Vec::with_capacity(ctx.affected_update_keys.len());
            for pk_tuple in ctx.affected_update_keys {
                let key = serde_json::to_string(pk_tuple).unwrap_or_default();
                let Some(old_row) = pre_by_pk.get(&key) else {
                    return RollbackSqlDraft::unavailable(
                        "部分已更新行不在写前快照中（可能为并发新插入），无法生成可靠回滚 SQL",
                    );
                };
                upd_before.push(old_row.clone());
            }

            let after_snap = match self
                .snapshot_target_rows(
                    ctx.target,
                    ctx.schema,
                    ctx.table,
                    ctx.affected_update_keys.to_vec(),
                    ctx.timeout,
                )
                .await
            {
                Ok(s) => s,
                Err(err) => {
                    return RollbackSqlDraft::unavailable(format!(
                        "写后主键快照读取失败，无法附带真实并发值校验条件（{err}）"
                    ));
                }
            };

            let after_cols: Vec<String> =
                after_snap.columns.iter().map(|c| c.name.clone()).collect();
            if after_cols.len() != columns.len()
                || !after_cols
                    .iter()
                    .zip(&columns)
                    .all(|(a, b)| a.eq_ignore_ascii_case(b))
            {
                return RollbackSqlDraft::unavailable("写后主键快照列序与写前快照不一致");
            }

            let upd_draft = build_update_rollback_draft(
                ctx.engine,
                ctx.schema,
                ctx.table,
                &columns,
                &upd_before,
                &after_snap.rows,
                HARD_MAX_PK_SNAPSHOT_ROWS,
            );
            if !upd_draft.available {
                return upd_draft;
            }
            rollback_stmts.extend(upd_draft.statements);
        }

        // 2. 已生效 DELETE 行：仅对真实删除成功（rows_affected > 0）的行生成回滚草稿，
        //    并发已删（rows_affected == 0）的行绝不误生成 INSERT 复活草稿。
        if !ctx.affected_delete_keys.is_empty() {
            let mut del_before = Vec::with_capacity(ctx.affected_delete_keys.len());
            for pk_tuple in ctx.affected_delete_keys {
                let key = serde_json::to_string(pk_tuple).unwrap_or_default();
                let Some(old_row) = pre_by_pk.get(&key) else {
                    return RollbackSqlDraft::unavailable(
                        "部分已删除行不在写前快照中（可能存在并发变更），无法生成可靠回滚 SQL",
                    );
                };
                del_before.push(old_row.clone());
            }

            let del_draft = build_delete_rollback_draft(
                ctx.engine,
                ctx.schema,
                ctx.table,
                &columns,
                &del_before,
                HARD_MAX_PK_SNAPSHOT_ROWS,
            );
            if !del_draft.available {
                return del_draft;
            }
            rollback_stmts.extend(del_draft.statements);
        }

        RollbackSqlDraft {
            available: true,
            message: if rollback_stmts.is_empty() {
                "本次行编辑未产生可回滚的数据变更".into()
            } else {
                format!(
                    "已为表 '{}' 生成 {} 条基于真实落库快照的带并发值校验回滚 SQL 草稿",
                    ctx.table.name,
                    rollback_stmts.len()
                )
            },
            statements: rollback_stmts,
            notice: ROLLBACK_DRAFT_NOTICE.to_owned(),
        }
    }
}

struct PostExecuteRollbackCtx<'a> {
    target: ConnectionRef,
    engine: DbEngine,
    schema: Option<&'a str>,
    table: &'a TableSchema,
    pre_snap: &'a opskeel_conn::PkRowSnapshot,
    affected_update_keys: &'a [Vec<Value>],
    affected_delete_keys: &'a [Vec<Value>],
    timeout: Duration,
}

struct RowEditDiffResult {
    columns: Vec<String>,
    before: Vec<Vec<Value>>,
    after: Vec<Vec<Value>>,
    rollback_draft: RollbackSqlDraft,
}

fn compute_diff_and_rollback(
    engine: DbEngine,
    schema: Option<&str>,
    table: &TableSchema,
    edits: &[RowEditOp],
    snap_columns: &[opskeel_conn::QueryColumn],
    snap_rows: &[Vec<Value>],
) -> RowEditDiffResult {
    let columns: Vec<String> = if snap_columns.is_empty() {
        table.columns.iter().map(|c| c.name.clone()).collect()
    } else {
        snap_columns.iter().map(|c| c.name.clone()).collect()
    };

    let pk_indices: Vec<usize> = table
        .primary_key
        .iter()
        .filter_map(|pk| columns.iter().position(|c| c.eq_ignore_ascii_case(pk)))
        .collect();

    let mut row_by_pk: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for row in snap_rows {
        let key = pk_key_from_row(row, &pk_indices);
        row_by_pk.insert(key, row.clone());
    }

    let mut before_all = Vec::new();
    let mut after_all = Vec::new();
    let mut upd_before = Vec::new();
    let mut upd_after = Vec::new();
    let mut del_before = Vec::new();

    for edit in edits {
        let pk_tuple: Vec<Value> = table
            .primary_key
            .iter()
            .filter_map(|pk| {
                edit.primary_key()
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(pk))
                    .map(|(_, v)| v.clone())
            })
            .collect();
        let pk_key = serde_json::to_string(&pk_tuple).unwrap_or_default();
        let Some(old_row) = row_by_pk.get(&pk_key) else {
            continue;
        };

        before_all.push(old_row.clone());
        match edit {
            RowEditOp::Update { values, .. } => {
                let mut new_row = old_row.clone();
                for (col, val) in values {
                    if let Some(pos) = columns.iter().position(|c| c.eq_ignore_ascii_case(col)) {
                        new_row[pos] = val.clone();
                    }
                }
                after_all.push(new_row.clone());
                upd_before.push(old_row.clone());
                upd_after.push(new_row);
            }
            RowEditOp::Delete { .. } => {
                del_before.push(old_row.clone());
            }
        }
    }

    let mut rollback_stmts = Vec::new();
    if !upd_before.is_empty() {
        let draft = build_update_rollback_draft(
            engine,
            schema,
            table,
            &columns,
            &upd_before,
            &upd_after,
            HARD_MAX_PK_SNAPSHOT_ROWS,
        );
        if !draft.available {
            return RowEditDiffResult {
                columns,
                before: before_all,
                after: after_all,
                rollback_draft: draft,
            };
        }
        rollback_stmts.extend(draft.statements);
    }
    if !del_before.is_empty() {
        let draft = build_delete_rollback_draft(
            engine,
            schema,
            table,
            &columns,
            &del_before,
            HARD_MAX_PK_SNAPSHOT_ROWS,
        );
        if !draft.available {
            return RowEditDiffResult {
                columns,
                before: before_all,
                after: after_all,
                rollback_draft: draft,
            };
        }
        rollback_stmts.extend(draft.statements);
    }

    let rollback_draft = RollbackSqlDraft {
        available: true,
        message: if rollback_stmts.is_empty() {
            "未命中需要回滚的数据行".into()
        } else {
            format!(
                "已为表 '{}' 生成 {} 条带并发值校验条件的回滚 SQL 草稿",
                table.name,
                rollback_stmts.len()
            )
        },
        statements: rollback_stmts,
        notice: ROLLBACK_DRAFT_NOTICE.to_owned(),
    };

    RowEditDiffResult {
        columns,
        before: before_all,
        after: after_all,
        rollback_draft,
    }
}

fn pk_key_from_row(row: &[Value], pk_indices: &[usize]) -> String {
    let vals: Vec<&Value> = pk_indices.iter().map(|&idx| &row[idx]).collect();
    serde_json::to_string(&vals).unwrap_or_default()
}

fn parse_params(params: &Value, max_edits: usize) -> Result<DbEditRowsParams, String> {
    if !params.is_object() {
        return Err("参数必须是 JSON 对象".into());
    }
    let parsed: DbEditRowsParams =
        serde_json::from_value(params.clone()).map_err(|e| format!("参数解析失败：{e}"))?;
    if parsed.table.trim().is_empty() {
        return Err("table 不能为空".into());
    }
    if let Some(sc) = parsed.schema.as_deref() {
        if sc.trim().is_empty() {
            return Err("schema 不能为空白字符串".into());
        }
        if sc.contains('\0') || sc.contains('\n') || sc.contains('\r') {
            return Err("schema 不得包含控制字符或换行".into());
        }
    }
    if parsed.edits.is_empty() {
        return Err("edits 不能为空".into());
    }
    if parsed.edits.len() > max_edits {
        return Err(format!(
            "单次行编辑数量（{}）超过上限（{max_edits}）",
            parsed.edits.len()
        ));
    }
    if parsed.timeout_ms == Some(0) {
        return Err("timeout_ms 必须大于 0".into());
    }
    Ok(parsed)
}

#[async_trait]
impl Capability for DbEditRowsCapability {
    fn spec(&self) -> &CapabilitySpec {
        &self.spec
    }

    async fn assess(&self, ctx: &InvokeCtx, params: &Value) -> RiskAssessment {
        let parsed = match parse_params(params, self.config.max_edits) {
            Ok(p) => p,
            Err(err) => return parse_failed_assessment(format!("db.edit_rows {err}")),
        };
        let Some(target) = ctx.target() else {
            return parse_failed_assessment("db.edit_rows 缺少目标连接引用 (target)");
        };
        let (engine, _, statements, _) = match self.prepare_validated_plan(target, &parsed).await {
            Ok(plan) => plan,
            Err(err) => return parse_failed_assessment(format!("db.edit_rows {err}")),
        };

        let mut max_level = RiskLevel::L2;
        let mut parsed_outcome = ParseOutcome::Parsed;
        let mut reasons = vec![RiskReason::new(
            RiskCode::BoundedWrite,
            format!(
                "按主键对表 '{}' 执行 {} 项有界行编辑",
                parsed.table,
                statements.len()
            ),
        )];

        for stmt in &statements {
            let sub = self.assessor.assess_sql(engine, stmt);
            max_level = max_level.at_least(sub.level());
            if sub.parsed() == ParseOutcome::Failed {
                parsed_outcome = ParseOutcome::Failed;
            } else if sub.parsed() == ParseOutcome::Partial
                && parsed_outcome == ParseOutcome::Parsed
            {
                parsed_outcome = ParseOutcome::Partial;
            }
            for r in sub.reasons() {
                if !reasons.iter().any(|existing| existing.code() == r.code()) {
                    reasons.push(r.clone());
                }
            }
        }

        RiskAssessment::new(
            max_level,
            reasons,
            parsed_outcome,
            Some(statements.len() as u64),
        )
    }

    async fn preview(&self, ctx: &InvokeCtx, params: &Value) -> Option<Preview> {
        self.preview_detailed(ctx, params)
            .await
            .ok()
            .map(|p| p.preview)
    }

    async fn execute(&self, ctx: &InvokeCtx, params: Value) -> Result<Output, CapError> {
        let remaining = ctx.remaining();
        if remaining.is_zero() {
            return Err(CapError::Timeout);
        }
        let target = ctx.target().ok_or_else(|| {
            CapError::InvalidParams("db.edit_rows 必须指定目标连接 (target)".into())
        })?;
        let parsed =
            parse_params(&params, self.config.max_edits).map_err(CapError::InvalidParams)?;

        let (engine, table_schema, statements, key_values) = self
            .prepare_validated_plan(target, &parsed)
            .await
            .map_err(CapError::InvalidParams)?;

        let requested_timeout = parsed
            .timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(self.config.default_timeout);
        let deadline_budget = requested_timeout.min(remaining);
        if deadline_budget.is_zero() {
            return Err(CapError::Timeout);
        }

        // 执行前再次快照当前行旧值，确保回滚 SQL 草稿反映真实写前状态。
        let pre_snap = self
            .snapshot_target_rows(
                target,
                parsed.schema.as_deref(),
                &table_schema,
                key_values.clone(),
                deadline_budget.min(MAX_EXPLAIN_TIMEOUT),
            )
            .await
            .map_err(CapError::from)?;

        let mut total_affected = 0u64;
        let mut applied_edits = 0usize;
        let mut affected_update_keys: Vec<Vec<Value>> = Vec::new();
        let mut affected_delete_keys: Vec<Vec<Value>> = Vec::new();

        for ((stmt, edit), pk_tuple) in statements.iter().zip(&parsed.edits).zip(&key_values) {
            let rem = ctx.remaining();
            if rem.is_zero() {
                return Err(CapError::Timeout);
            }
            let step_timeout = requested_timeout.min(rem);
            let res = tokio::time::timeout(
                step_timeout.saturating_add(Duration::from_millis(250)),
                self.backend.execute_write(target, stmt, Some(step_timeout)),
            )
            .await
            .map_err(|_| CapError::Timeout)?
            .map_err(|e| {
                CapError::Execution(format!(
                    "执行第 {} 条主键行编辑失败（此前已应用 {applied_edits} 条，累计影响 {total_affected} 行）：{e}",
                    applied_edits + 1
                ))
            })?;
            total_affected = total_affected.saturating_add(res.rows_affected);
            if res.rows_affected > 0 {
                match edit {
                    RowEditOp::Update { .. } => affected_update_keys.push(pk_tuple.clone()),
                    RowEditOp::Delete { .. } => affected_delete_keys.push(pk_tuple.clone()),
                }
            }
            applied_edits += 1;
        }

        // 仅对真实生效（rows_affected > 0）的行生成回滚草稿：
        // - Update 必须写后重新读取数据库落库真实行快照（捕获类型隐式转换/默认值/触发器变更），
        //   确保并发校验条件与数据库真实状态严格一致；
        // - Delete 仅对实际删除成功的行生成回滚草稿，并发已删（rows_affected == 0）绝不误复活。
        let rollback_draft = self
            .build_post_execute_rollback_draft(PostExecuteRollbackCtx {
                target,
                engine,
                schema: parsed.schema.as_deref(),
                table: &table_schema,
                pre_snap: &pre_snap,
                affected_update_keys: &affected_update_keys,
                affected_delete_keys: &affected_delete_keys,
                timeout: ctx.remaining().min(MAX_EXPLAIN_TIMEOUT),
            })
            .await;

        let value = json!({
            "ok": true,
            "engine": engine,
            "table": table_schema.name,
            "applied_edits": applied_edits,
            "rows_affected": total_affected,
            "executed_sql": statements,
            "rollback_draft": rollback_draft,
        });

        Ok(Output {
            body: OutputBody::Json { value },
            rows_affected: Some(total_affected),
        })
    }
}
