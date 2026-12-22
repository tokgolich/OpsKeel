//! `db.import` 能力：解析 SQL / JSON / CSV 导入数据，逐条风险评估并生成影响预览，经审批后受控执行。
//!
//! 安全约束（契约 §6.1、§7、§14.1）：
//! - **全面解析与逐条评估**：无论是 SQL 脚本还是 JSON/CSV 生成的 `INSERT` 语句，均逐条交由 [`SqlRiskAssessor`]
//!   评估并取最高风险等级；导入行数超阈值（默认 1000）自动抬升至至少 L3（`RiskCode::RowsOverThreshold`）；
//! - **严格白名单表列校验**：JSON / CSV 导入强制通过 `inspect_schema` 核实目标表为普通表且全部列名存在，
//!   绝不直接拼接未经校验的表名或列名；
//! - **执行前预览**：`preview()` 零副作用解析待导入语句数、类型统计与前 N 条代表性 SQL 原文，
//!   审批通过后才由 `execute()` 逐条受控执行并返回累计 `rows_affected`。

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use opskeel_conn::{DbEngine, SchemaFilter, TableKind, TableSchema};
use opskeel_core::{
    CapError, Capability, CapabilityId, CapabilitySpec, ConnectionRef, Domain, Effect, InvokeCtx,
    JsonSchema, Output, OutputBody, ParseOutcome, Preview, PreviewDetail, ResultKind,
    RiskAssessment, RiskCode, RiskLevel, RiskReason, Value,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::backend::DbBackend;
use crate::risk::{SqlRiskAssessor, parse_failed_assessment};
use crate::sql_guard::{
    SqlGuardError, SqlStatementKind, classify_sql, format_sql_literal, quote_ident,
    quote_table_name, split_sql_statements,
};

/// `db.import` 能力 ID。
pub const CAP_DB_IMPORT: &str = "db.import";

/// `db.import` 默认执行超时（60 秒）。
pub const DEFAULT_IMPORT_TIMEOUT: Duration = Duration::from_secs(60);

/// `db.import` 单次默认最大语句/行数。
pub const DEFAULT_IMPORT_MAX_STATEMENTS: usize = 1_000;

/// `db.import` 单次最大语句/行数硬上限。
pub const HARD_IMPORT_MAX_STATEMENTS: usize = 5_000;

/// `db.import` 输入内容最大字节数硬上限（4 MiB）。
pub const HARD_IMPORT_MAX_BYTES: usize = 4 * 1024 * 1024;

/// 契约 §6.1 第 5 条影响行数升档阈值默认值。
const IMPORT_ROW_ESCALATION_THRESHOLD: usize = 1_000;

/// 预览中展示的最大代表性 SQL 条数。
const PREVIEW_SAMPLE_STATEMENTS: usize = 10;

/// `db.import` 支持的导入格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImportFormat {
    /// 分号分隔的 SQL 语句列表（按目标引擎方言安全切分）。
    Sql,
    /// JSON 对象数组（每项代表一行待插入记录，须提供 `table`）。
    Json,
    /// RFC 4180 CSV 文本（首行为列名，后续为数据行，须提供 `table`）。
    Csv,
}

/// `db.import` 运行配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbImportConfig {
    /// 默认最大导入语句/行数（默认 1000）。
    pub default_max_statements: usize,
    /// 最大导入语句/行数硬上限（默认 5000）。
    pub hard_max_statements: usize,
    /// 最大输入字节数上限（默认 4 MiB）。
    pub max_input_bytes: usize,
    /// 默认执行超时（默认 60 秒）。
    pub default_timeout: Duration,
}

impl Default for DbImportConfig {
    fn default() -> Self {
        Self {
            default_max_statements: DEFAULT_IMPORT_MAX_STATEMENTS,
            hard_max_statements: HARD_IMPORT_MAX_STATEMENTS,
            max_input_bytes: HARD_IMPORT_MAX_BYTES,
            default_timeout: DEFAULT_IMPORT_TIMEOUT,
        }
    }
}

impl DbImportConfig {
    fn normalized(mut self) -> Self {
        if self.hard_max_statements == 0 {
            self.hard_max_statements = HARD_IMPORT_MAX_STATEMENTS;
        }
        self.hard_max_statements = self.hard_max_statements.min(HARD_IMPORT_MAX_STATEMENTS);
        self.default_max_statements = self
            .default_max_statements
            .clamp(1, self.hard_max_statements);
        if self.max_input_bytes == 0 || self.max_input_bytes > HARD_IMPORT_MAX_BYTES {
            self.max_input_bytes = HARD_IMPORT_MAX_BYTES;
        }
        if self.default_timeout.is_zero() {
            self.default_timeout = DEFAULT_IMPORT_TIMEOUT;
        }
        self
    }
}

/// `db.import` 调用参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DbImportParams {
    /// 导入数据格式：`sql` / `json` / `csv`。
    pub format: ImportFormat,
    /// 待导入的数据或 SQL 原文（最大 4 MiB）。
    pub content: String,
    /// 可选库名或 Schema 名（`json` / `csv` 模式使用）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    /// 目标表名（`json` / `csv` 模式必填；`sql` 模式可省略）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<String>,
    /// 可选单次最大导入语句/行数（必须 > 0，硬上限 5000）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_statements: Option<usize>,
    /// 可选超时上限（毫秒，必须 > 0）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// `db.import` 能力实现。
pub struct DbImportCapability {
    spec: CapabilitySpec,
    backend: Arc<dyn DbBackend>,
    assessor: Arc<dyn SqlRiskAssessor>,
    config: DbImportConfig,
}

impl DbImportCapability {
    /// 构造 `db.import` 能力。
    pub fn new(
        backend: Arc<dyn DbBackend>,
        assessor: Arc<dyn SqlRiskAssessor>,
        config: DbImportConfig,
    ) -> Self {
        let config = config.normalized();
        let spec = CapabilitySpec {
            id: CapabilityId::new(CAP_DB_IMPORT).expect("static capability id is valid"),
            title: "导入数据到数据库".into(),
            description: "解析 SQL、JSON 或 CSV 导入数据，逐条完成风险评估并生成待执行语句影响预览，经策略放行与人工审批后按序写入目标数据库并返回累计影响行数。".into(),
            domain: Domain::Db,
            effect: Effect::Write,
            params_schema: CapabilitySpec::schema_of::<DbImportParams>(),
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

    async fn build_import_statements(
        &self,
        target: ConnectionRef,
        parsed: &DbImportParams,
    ) -> Result<(DbEngine, Vec<String>), String> {
        let engine = self
            .backend
            .connection_engine(target)
            .await
            .map_err(|e| format!("无法获取目标数据库引擎：{e}"))?;

        let limit = parsed
            .max_statements
            .unwrap_or(self.config.default_max_statements)
            .min(self.config.hard_max_statements);

        let trimmed_schema = parsed.schema.as_deref().map(str::trim);
        let statements = match parsed.format {
            ImportFormat::Sql => parse_sql_import(engine, &parsed.content, limit)?,
            ImportFormat::Json => {
                let table_name = parsed
                    .table
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "JSON 导入必须提供目标表名 table".to_owned())?;
                let table_schema = self
                    .lookup_table(target, trimmed_schema, table_name)
                    .await?;
                parse_json_import(
                    engine,
                    trimmed_schema,
                    &table_schema,
                    &parsed.content,
                    limit,
                )?
            }
            ImportFormat::Csv => {
                let table_name = parsed
                    .table
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "CSV 导入必须提供目标表名 table".to_owned())?;
                let table_schema = self
                    .lookup_table(target, trimmed_schema, table_name)
                    .await?;
                parse_csv_import(
                    engine,
                    trimmed_schema,
                    &table_schema,
                    &parsed.content,
                    limit,
                )?
            }
        };

        if statements.is_empty() {
            return Err("导入内容未解析出任何可执行语句".into());
        }

        Ok((engine, statements))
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
                if ts.kind != TableKind::Table {
                    return Err(format!("目标 '{}' 为视图，不支持数据导入", ts.name));
                }
                return Ok(ts);
            }
        }
        Err(format!("目标表 '{table_name}' 不存在"))
    }
}

fn parse_params(params: &Value, max_bytes: usize) -> Result<DbImportParams, String> {
    if !params.is_object() {
        return Err("参数必须是 JSON 对象".into());
    }
    let parsed: DbImportParams =
        serde_json::from_value(params.clone()).map_err(|e| format!("参数解析失败：{e}"))?;
    if parsed.content.trim().is_empty() {
        return Err("content 不能为空".into());
    }
    if parsed.content.len() > max_bytes {
        return Err(format!(
            "导入内容大小（{} 字节）超过安全上限（{max_bytes} 字节）",
            parsed.content.len()
        ));
    }
    if let Some(sc) = parsed.schema.as_deref() {
        if sc.trim().is_empty() {
            return Err("schema 不能为空白字符串".into());
        }
        if sc.contains('\0') || sc.contains('\n') || sc.contains('\r') {
            return Err("schema 不得包含控制字符或换行".into());
        }
    }
    if matches!(parsed.format, ImportFormat::Json | ImportFormat::Csv)
        && parsed
            .table
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty)
    {
        return Err("json / csv 导入必须提供非空的 table".into());
    }
    if parsed.max_statements == Some(0) {
        return Err("max_statements 必须大于 0".into());
    }
    if parsed.timeout_ms == Some(0) {
        return Err("timeout_ms 必须大于 0".into());
    }
    Ok(parsed)
}

fn parse_sql_import(engine: DbEngine, content: &str, limit: usize) -> Result<Vec<String>, String> {
    let raw_stmts = split_sql_statements(engine, content).map_err(|e| match e {
        SqlGuardError::MysqlExecutableComment => {
            "禁止导入包含 MySQL 可执行版本注释 /*! ... */ 的语句".to_owned()
        }
        other => other.to_string(),
    })?;
    if raw_stmts.is_empty() {
        return Err("SQL 导入内容不包含任何有效语句".into());
    }
    if raw_stmts.len() > limit {
        return Err(format!(
            "导入语句数（{}）超过单次上限（{limit}）",
            raw_stmts.len()
        ));
    }

    let mut out = Vec::with_capacity(raw_stmts.len());
    for (idx, stmt) in raw_stmts.into_iter().enumerate() {
        match classify_sql(engine, stmt) {
            Ok(SqlStatementKind::ForbiddenAnalyze) => {
                return Err(format!(
                    "第 {} 条语句包含禁止的 EXPLAIN ANALYZE / ANALYSE",
                    idx + 1
                ));
            }
            Ok(_) => out.push(stmt.to_owned()),
            Err(err) => {
                return Err(format!("第 {} 条语句校验失败：{err}", idx + 1));
            }
        }
    }
    Ok(out)
}

fn parse_json_import(
    engine: DbEngine,
    schema: Option<&str>,
    table: &TableSchema,
    content: &str,
    limit: usize,
) -> Result<Vec<String>, String> {
    let value: Value =
        serde_json::from_str(content).map_err(|e| format!("JSON 导入解析失败：{e}"))?;
    let Some(items) = value.as_array() else {
        return Err("JSON 导入内容必须为对象数组（例如 [{\"col\": 1}]）".into());
    };
    if items.is_empty() {
        return Err("JSON 导入数组不能为空".into());
    }
    if items.len() > limit {
        return Err(format!(
            "JSON 导入行数（{}）超过单次上限（{limit}）",
            items.len()
        ));
    }

    let table_sql = quote_table_name(engine, schema, &table.name);
    let mut statements = Vec::with_capacity(items.len());

    for (row_idx, item) in items.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            return Err(format!("JSON 导入第 {} 项必须是 JSON 对象", row_idx + 1));
        };
        if obj.is_empty() {
            return Err(format!("JSON 导入第 {} 项对象不能为空", row_idx + 1));
        }

        let mut cols = Vec::with_capacity(obj.len());
        let mut vals = Vec::with_capacity(obj.len());
        for (col_name, val) in obj {
            let Some(col_schema) = table
                .columns
                .iter()
                .find(|c| c.name.eq_ignore_ascii_case(col_name))
            else {
                return Err(format!(
                    "JSON 导入第 {} 行包含表 '{}' 中不存在的列 '{col_name}'",
                    row_idx + 1,
                    table.name
                ));
            };
            cols.push(quote_ident(engine, &col_schema.name));
            vals.push(format_sql_literal(engine, val)?);
        }
        statements.push(format!(
            "INSERT INTO {table_sql} ({}) VALUES ({});",
            cols.join(", "),
            vals.join(", ")
        ));
    }

    Ok(statements)
}

fn parse_csv_import(
    engine: DbEngine,
    schema: Option<&str>,
    table: &TableSchema,
    content: &str,
    limit: usize,
) -> Result<Vec<String>, String> {
    let records = parse_rfc4180_csv(content)?;
    if records.len() < 2 {
        return Err("CSV 导入至少需要 1 行表头和 1 行数据".into());
    }
    let header = &records[0];
    if header.is_empty() {
        return Err("CSV 表头不能为空".into());
    }
    let data_rows = &records[1..];
    if data_rows.len() > limit {
        return Err(format!(
            "CSV 导入行数（{}）超过单次上限（{limit}）",
            data_rows.len()
        ));
    }

    let mut seen_cols: HashSet<String> = HashSet::new();
    let mut resolved_cols = Vec::with_capacity(header.len());
    for field in header {
        let name = field.text.trim();
        if name.is_empty() {
            return Err("CSV 表头包含空列名".into());
        }
        let lower = name.to_ascii_lowercase();
        if !seen_cols.insert(lower) {
            return Err(format!("CSV 表头包含重复列名 '{name}'"));
        }
        let Some(col_schema) = table
            .columns
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(name))
        else {
            return Err(format!(
                "CSV 表头列 '{name}' 在目标表 '{}' 中不存在",
                table.name
            ));
        };
        resolved_cols.push(col_schema);
    }

    let table_sql = quote_table_name(engine, schema, &table.name);
    let cols_sql = resolved_cols
        .iter()
        .map(|c| quote_ident(engine, &c.name))
        .collect::<Vec<_>>()
        .join(", ");

    let mut statements = Vec::with_capacity(data_rows.len());
    for (idx, row) in data_rows.iter().enumerate() {
        if row.len() != resolved_cols.len() {
            return Err(format!(
                "CSV 第 {} 行列数（{}）与表头列数（{}）不一致",
                idx + 2,
                row.len(),
                resolved_cols.len()
            ));
        }
        let mut vals = Vec::with_capacity(row.len());
        for (cell, col_schema) in row.iter().zip(&resolved_cols) {
            let val = if !cell.quoted && cell.text.is_empty() && col_schema.nullable {
                Value::Null
            } else {
                Value::String(cell.text.clone())
            };
            vals.push(format_sql_literal(engine, &val)?);
        }
        statements.push(format!(
            "INSERT INTO {table_sql} ({cols_sql}) VALUES ({});",
            vals.join(", ")
        ));
    }

    Ok(statements)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CsvField {
    text: String,
    quoted: bool,
}

/// 纯 Rust RFC 4180 CSV 解析器（支持引号字段、转义双引号 `""`、字段内逗号与换行、`\r\n` / `\n`）。
fn parse_rfc4180_csv(input: &str) -> Result<Vec<Vec<CsvField>>, String> {
    let mut rows: Vec<Vec<CsvField>> = Vec::new();
    let mut row: Vec<CsvField> = Vec::new();
    let mut chars = input.chars().peekable();

    // 跳过可选 UTF-8 BOM
    if chars.peek() == Some(&'\u{feff}') {
        chars.next();
    }

    while chars.peek().is_some() {
        let mut field = String::new();
        let quoted;
        if chars.peek() == Some(&'"') {
            quoted = true;
            chars.next();
            let mut closed = false;
            while let Some(ch) = chars.next() {
                if ch == '"' {
                    if chars.peek() == Some(&'"') {
                        chars.next();
                        field.push('"');
                    } else {
                        closed = true;
                        break;
                    }
                } else {
                    field.push(ch);
                }
            }
            if !closed {
                return Err("CSV 存在未闭合的双引号字段".into());
            }
            // 允许引号后直接跟 `,`、`\r`、`\n` 或 EOF
            if let Some(&next) = chars.peek()
                && !matches!(next, ',' | '\r' | '\n')
            {
                return Err(format!("CSV 引号字段后出现非法字符 '{next}'"));
            }
        } else {
            quoted = false;
            while let Some(&ch) = chars.peek() {
                if matches!(ch, ',' | '\r' | '\n') {
                    break;
                }
                if ch == '"' {
                    return Err("CSV 未加引号字段内不得出现双引号".into());
                }
                field.push(ch);
                chars.next();
            }
        }

        row.push(CsvField {
            text: field,
            quoted,
        });

        match chars.peek().copied() {
            Some(',') => {
                chars.next();
                // 仅当逗号后直接到达 EOF 时才在此补入末尾空字段并结束当前行；
                // 若后接 `\r`/`\n`，下一轮循环会自然解析该空字段并消费换行符。
                if chars.peek().is_none() {
                    row.push(CsvField {
                        text: String::new(),
                        quoted: false,
                    });
                    rows.push(std::mem::take(&mut row));
                    break;
                }
            }
            Some('\r') => {
                chars.next();
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                if !is_empty_csv_row(&row) {
                    rows.push(std::mem::take(&mut row));
                } else {
                    row.clear();
                }
            }
            Some('\n') => {
                chars.next();
                if !is_empty_csv_row(&row) {
                    rows.push(std::mem::take(&mut row));
                } else {
                    row.clear();
                }
            }
            None => {
                if !is_empty_csv_row(&row) {
                    rows.push(std::mem::take(&mut row));
                }
                break;
            }
            Some(other) => return Err(format!("CSV 解析遇到意外字符 '{other}'")),
        }
    }

    Ok(rows)
}

fn is_empty_csv_row(row: &[CsvField]) -> bool {
    row.len() == 1 && !row[0].quoted && row[0].text.is_empty()
}

#[async_trait]
impl Capability for DbImportCapability {
    fn spec(&self) -> &CapabilitySpec {
        &self.spec
    }

    async fn assess(&self, ctx: &InvokeCtx, params: &Value) -> RiskAssessment {
        let parsed = match parse_params(params, self.config.max_input_bytes) {
            Ok(p) => p,
            Err(err) => return parse_failed_assessment(format!("db.import {err}")),
        };
        let Some(target) = ctx.target() else {
            return parse_failed_assessment("db.import 缺少目标连接引用 (target)");
        };
        let (engine, statements) = match self.build_import_statements(target, &parsed).await {
            Ok(plan) => plan,
            Err(err) => return parse_failed_assessment(format!("db.import {err}")),
        };

        let mut max_level = RiskLevel::L2;
        let mut parsed_outcome = ParseOutcome::Parsed;
        let mut reasons = vec![RiskReason::new(
            RiskCode::BoundedWrite,
            format!("批量数据导入（共 {} 条语句）", statements.len()),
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

        if statements.len() > IMPORT_ROW_ESCALATION_THRESHOLD {
            max_level = max_level.at_least(RiskLevel::L3);
            reasons.push(RiskReason::new(
                RiskCode::RowsOverThreshold,
                format!(
                    "导入语句数（{}）超过阈值（{}），升级为高风险写操作",
                    statements.len(),
                    IMPORT_ROW_ESCALATION_THRESHOLD
                ),
            ));
        }

        RiskAssessment::new(
            max_level,
            reasons,
            parsed_outcome,
            Some(statements.len() as u64),
        )
    }

    async fn preview(&self, ctx: &InvokeCtx, params: &Value) -> Option<Preview> {
        let parsed = parse_params(params, self.config.max_input_bytes).ok()?;
        let target = ctx.target()?;
        if ctx.remaining().is_zero() {
            return None;
        }
        let (engine, statements) = self.build_import_statements(target, &parsed).await.ok()?;

        let mut dml_count = 0usize;
        let mut ddl_or_admin_count = 0usize;
        let mut read_count = 0usize;
        for stmt in &statements {
            match classify_sql(engine, stmt) {
                Ok(SqlStatementKind::DmlWrite { .. }) => dml_count += 1,
                Ok(SqlStatementKind::NonExplainableWriteOrAdmin { .. }) => {
                    ddl_or_admin_count += 1;
                }
                _ => read_count += 1,
            }
        }

        let total = statements.len();
        let sample_count = total.min(PREVIEW_SAMPLE_STATEMENTS);
        let sample_lines: Vec<String> = statements
            .iter()
            .take(sample_count)
            .enumerate()
            .map(|(i, s)| format!("[{}] {}", i + 1, s.trim()))
            .collect();
        let truncated_note = if total > sample_count {
            format!("\n... 其余 {} 条语句已省略", total - sample_count)
        } else {
            String::new()
        };

        let table_note = parsed
            .table
            .as_deref()
            .map(|t| format!("（目标表：{t}）"))
            .unwrap_or_default();

        let summary = format!(
            "将向 {engine} 导入并执行 {total} 条语句{table_note}（DML {dml_count} / DDL或管理 {ddl_or_admin_count} / 只读 {read_count}）"
        );
        let detail_text = format!(
            "导入格式: {:?}\n目标引擎: {engine}\n待执行语句总数: {total}\n前 {sample_count} 条待执行 SQL 原文:\n{}{truncated_note}",
            parsed.format,
            sample_lines.join("\n")
        );

        Some(Preview {
            summary,
            affected: Some(total as u64),
            detail: PreviewDetail::Text { text: detail_text },
        })
    }

    async fn execute(&self, ctx: &InvokeCtx, params: Value) -> Result<Output, CapError> {
        let remaining = ctx.remaining();
        if remaining.is_zero() {
            return Err(CapError::Timeout);
        }
        let target = ctx
            .target()
            .ok_or_else(|| CapError::InvalidParams("db.import 必须指定目标连接 (target)".into()))?;
        let parsed =
            parse_params(&params, self.config.max_input_bytes).map_err(CapError::InvalidParams)?;

        let (engine, statements) = self
            .build_import_statements(target, &parsed)
            .await
            .map_err(CapError::InvalidParams)?;

        let requested_timeout = parsed
            .timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(self.config.default_timeout);

        let mut executed_statements = 0usize;
        let mut total_rows_affected = 0u64;

        for stmt in &statements {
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
                    "执行第 {} / {} 条导入语句失败（已成功执行 {executed_statements} 条，累计影响 {total_rows_affected} 行）：{e}",
                    executed_statements + 1,
                    statements.len()
                ))
            })?;

            executed_statements += 1;
            total_rows_affected = total_rows_affected.saturating_add(res.rows_affected);
        }

        let value = json!({
            "ok": true,
            "engine": engine,
            "format": parsed.format,
            "table": parsed.table,
            "executed_statements": executed_statements,
            "rows_affected": total_rows_affected,
        });

        Ok(Output {
            body: OutputBody::Json { value },
            rows_affected: Some(total_rows_affected),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4180_csv_handles_trailing_commas_eof_crlf_and_multiline_quoted_fields() {
        let csv = "\u{feff}a,b,c\r\n1,\"x, \"\"y\"\"\nline2\",\r\n2,plain,";
        let rows = parse_rfc4180_csv(csv).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].len(), 3);
        assert_eq!(rows[0][0].text, "a");
        assert_eq!(rows[1].len(), 3);
        assert_eq!(rows[1][1].text, "x, \"y\"\nline2");
        assert!(rows[1][1].quoted);
        assert_eq!(rows[1][2].text, "");
        assert!(!rows[1][2].quoted);
        assert_eq!(rows[2].len(), 3);
        assert_eq!(rows[2][2].text, "");
    }
}
