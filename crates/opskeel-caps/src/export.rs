//! `db.export` 能力：有界流式导出数据库只读查询结果为 CSV / JSON / SQL，并支持敏感列与值脱敏开关。
//!
//! 安全约束（契约 §6.4、§10、§14.1）：
//! - **只读硬校验**：仅允许同时通过 `SqlRiskAssessor` 与 `sql_guard` 校验的单条只读查询，绝不执行写语句；
//! - **有界流式防 OOM**：通过 [`DbBackend::export_query_stream`] 按批次增量拉取并编码，达到 `max_rows` 或
//!   `max_bytes` 时立即调用 `stream.cancel()` 早停底层行流并标记 `truncated = true`；
//! - **敏感数据脱敏**：默认开启 `redact_sensitive = true`（支持额外敏感列配置）；对非人工主体
//!   （`ctx.principal().is_automated()`）强制启用脱敏，防止通过关闭开关绕过契约 §10。

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use opskeel_conn::{
    DEFAULT_EXPORT_BATCH_SIZE, DbEngine, DbExportRequest, HARD_MAX_EXPORT_BATCH_SIZE,
};
use opskeel_core::{
    CapError, Capability, CapabilityId, CapabilitySpec, Domain, Effect, InvokeCtx, JsonSchema,
    Output, OutputBody, Preview, ResultKind, RiskAssessment, RiskCode, RiskLevel, RiskReason,
    Value,
};
use serde::{Deserialize, Serialize};

use crate::backend::DbBackend;
use crate::risk::{SqlRiskAssessor, is_non_readonly_assessment, parse_failed_assessment};
use crate::sql_guard::{
    SqlGuardError, SqlStatementKind, classify_sql, format_sql_literal, quote_ident,
    quote_table_name,
};

/// `db.export` 能力 ID。
pub const CAP_DB_EXPORT: &str = "db.export";

/// `db.export` 默认超时（60 秒）。
pub const DEFAULT_EXPORT_TIMEOUT: Duration = Duration::from_secs(60);

/// `db.export` 默认最大导出行数。
pub const DEFAULT_CAP_EXPORT_MAX_ROWS: usize = 5_000;

/// `db.export` 最大导出行数硬上限。
pub const HARD_CAP_EXPORT_MAX_ROWS: usize = 100_000;

/// `db.export` 默认输出字节上限（4 MiB）。
pub const DEFAULT_EXPORT_MAX_BYTES: usize = 4 * 1024 * 1024;

/// `db.export` 输出字节硬上限（16 MiB）。
pub const HARD_EXPORT_MAX_BYTES: usize = 16 * 1024 * 1024;

/// 契约 §10 默认敏感列名关键词（大小写不敏感匹配）。
const SENSITIVE_COLUMN_PATTERNS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "access_key",
    "private_key",
    "salt",
    "id_card",
    "ssn",
    "phone",
    "mobile",
    "email",
];

fn default_true() -> bool {
    true
}

/// `db.export` 支持的输出格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    /// RFC 4180 标准逗号分隔值（含表头）。
    Csv,
    /// JSON 对象数组（每行映射为列名到值的对象）。
    Json,
    /// 方言兼容的 `INSERT INTO <table> (...) VALUES (...);` 语句集合。
    Sql,
}

/// `db.export` 运行配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbExportConfig {
    /// 默认每批流式读取行数（默认 500）。
    pub default_batch_size: usize,
    /// 默认最大导出行数（默认 5000）。
    pub default_max_rows: usize,
    /// 单次导出允许的最大行数硬上限（默认 100_000）。
    pub hard_max_rows: usize,
    /// 默认最大输出字节数（默认 4 MiB）。
    pub default_max_bytes: usize,
    /// 最大输出字节数硬上限（默认 16 MiB）。
    pub hard_max_bytes: usize,
    /// 默认导出超时（默认 60 秒）。
    pub default_timeout: Duration,
}

impl Default for DbExportConfig {
    fn default() -> Self {
        Self {
            default_batch_size: DEFAULT_EXPORT_BATCH_SIZE,
            default_max_rows: DEFAULT_CAP_EXPORT_MAX_ROWS,
            hard_max_rows: HARD_CAP_EXPORT_MAX_ROWS,
            default_max_bytes: DEFAULT_EXPORT_MAX_BYTES,
            hard_max_bytes: HARD_EXPORT_MAX_BYTES,
            default_timeout: DEFAULT_EXPORT_TIMEOUT,
        }
    }
}

impl DbExportConfig {
    fn normalized(mut self) -> Self {
        self.default_batch_size = self.default_batch_size.clamp(1, HARD_MAX_EXPORT_BATCH_SIZE);
        if self.hard_max_rows == 0 {
            self.hard_max_rows = HARD_CAP_EXPORT_MAX_ROWS;
        }
        self.hard_max_rows = self.hard_max_rows.min(HARD_CAP_EXPORT_MAX_ROWS);
        self.default_max_rows = self.default_max_rows.clamp(1, self.hard_max_rows);
        if self.hard_max_bytes == 0 {
            self.hard_max_bytes = HARD_EXPORT_MAX_BYTES;
        }
        self.hard_max_bytes = self.hard_max_bytes.min(HARD_EXPORT_MAX_BYTES);
        self.default_max_bytes = self.default_max_bytes.clamp(1024, self.hard_max_bytes);
        if self.default_timeout.is_zero() {
            self.default_timeout = DEFAULT_EXPORT_TIMEOUT;
        }
        self
    }
}

/// `db.export` 调用参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DbExportParams {
    /// 待导出的单条只读查询 SQL。
    pub sql: String,
    /// 导出格式：`csv` / `json` / `sql`。
    pub format: ExportFormat,
    /// 当 `format = "sql"` 时的目标表名（必填）；其他格式可省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_name: Option<String>,
    /// 当 `format = "sql"` 时的可选 Schema / 库名前缀。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    /// 是否对敏感列（如 password/token/phone/email 等）与凭据模式值脱敏（默认 `true`；非人工主体强制开启）。
    #[serde(default = "default_true")]
    pub redact_sensitive: bool,
    /// 额外需要强制脱敏的列名列表（大小写不敏感）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_sensitive_columns: Vec<String>,
    /// 可选最大导出行数（必须 > 0）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rows: Option<usize>,
    /// 可选流式分批大小（必须 > 0，硬上限 5000）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_size: Option<usize>,
    /// 可选最大输出字节数（必须 > 0，防止大结果集 OOM）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
    /// 可选超时上限（毫秒，必须 > 0）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// `db.export` 能力实现。
pub struct DbExportCapability {
    spec: CapabilitySpec,
    backend: Arc<dyn DbBackend>,
    assessor: Arc<dyn SqlRiskAssessor>,
    config: DbExportConfig,
}

impl DbExportCapability {
    /// 构造 `db.export` 能力。
    pub fn new(
        backend: Arc<dyn DbBackend>,
        assessor: Arc<dyn SqlRiskAssessor>,
        config: DbExportConfig,
    ) -> Self {
        let config = config.normalized();
        let spec = CapabilitySpec {
            id: CapabilityId::new(CAP_DB_EXPORT).expect("static capability id is valid"),
            title: "导出查询数据".into(),
            description: "在只读通道上流式分批导出单条只读查询结果为 CSV、JSON 或 INSERT SQL，内置行数/字节上限早停防 OOM，并支持敏感列与凭据值脱敏（非人工主体强制启用脱敏）。无写副作用。".into(),
            domain: Domain::Db,
            effect: Effect::Read,
            params_schema: CapabilitySpec::schema_of::<DbExportParams>(),
            result_kind: ResultKind::Text,
            default_timeout: config.default_timeout,
            supports_preview: false,
        };
        Self {
            spec,
            backend,
            assessor,
            config,
        }
    }
}

fn parse_params(params: &Value) -> Result<DbExportParams, String> {
    if !params.is_object() {
        return Err("参数必须是 JSON 对象".into());
    }
    let parsed: DbExportParams =
        serde_json::from_value(params.clone()).map_err(|e| format!("参数解析失败：{e}"))?;
    if parsed.sql.trim().is_empty() {
        return Err("sql 不能为空".into());
    }
    if parsed.format == ExportFormat::Sql {
        let Some(tbl) = parsed
            .table_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err("format 为 sql 时必须提供非空的 table_name".into());
        };
        if tbl.contains('\0') || tbl.contains('\n') || tbl.contains('\r') {
            return Err("table_name 不得包含控制字符或换行".into());
        }
    }
    if let Some(sc) = parsed.schema.as_deref() {
        if sc.trim().is_empty() {
            return Err("schema 不能为空白字符串".into());
        }
        if sc.contains('\0') || sc.contains('\n') || sc.contains('\r') {
            return Err("schema 不得包含控制字符或换行".into());
        }
    }
    if parsed.max_rows == Some(0) {
        return Err("max_rows 必须大于 0".into());
    }
    if parsed.batch_size == Some(0) {
        return Err("batch_size 必须大于 0".into());
    }
    if parsed.max_bytes == Some(0) {
        return Err("max_bytes 必须大于 0".into());
    }
    if parsed.timeout_ms == Some(0) {
        return Err("timeout_ms 必须大于 0".into());
    }
    Ok(parsed)
}

fn is_sensitive_column(col_name: &str, extra_cols: &[String]) -> bool {
    let lower = col_name.trim().to_ascii_lowercase();
    if extra_cols
        .iter()
        .any(|e| e.trim().eq_ignore_ascii_case(col_name.trim()))
    {
        return true;
    }
    SENSITIVE_COLUMN_PATTERNS
        .iter()
        .any(|pat| lower.contains(pat))
}

/// 依据契约 §10 对敏感列、嵌套 JSON 对象/数组以及字符串中任意内嵌凭据（私钥/JWT/云 AK/带口令 DSN）执行递归与子串级脱敏。
fn redact_export_value(value: &Value, is_sensitive_col: bool, extra_cols: &[String]) -> Value {
    if is_sensitive_col {
        return if value.is_null() {
            Value::Null
        } else {
            Value::String("***".into())
        };
    }
    match value {
        Value::String(s) => Value::String(redact_sensitive_string(s)),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| redact_export_value(item, false, extra_cols))
                .collect(),
        ),
        Value::Object(map) => {
            let mut redacted = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let child_sensitive = is_sensitive_column(k, extra_cols);
                redacted.insert(
                    k.clone(),
                    redact_export_value(v, child_sensitive, extra_cols),
                );
            }
            Value::Object(redacted)
        }
        other => other.clone(),
    }
}

/// 子串级凭据清洗：支持任意正文内嵌的 PEM 私钥块、JWT（如 `Bearer eyJ...`）、云厂商 AK（`AKIA...`/`ASIA...`/`LTAI...`）及带口令 DSN。
fn redact_sensitive_string(s: &str) -> String {
    let step1 = redact_pem_private_keys(s);
    let step2 = redact_embedded_jwts(&step1);
    let step3 = redact_embedded_cloud_aks(&step2);
    redact_embedded_dsn_passwords(&step3)
}

fn redact_pem_private_keys(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(begin_pos) = rest.find("-----BEGIN ") {
        let after_begin = &rest[begin_pos..];
        let Some(header_end_rel) = after_begin.find("-----") else {
            break;
        };
        let search_second = &after_begin[header_end_rel + 5..];
        let Some(close_rel) = search_second.find("-----") else {
            out.push_str(&rest[..begin_pos + 11]);
            rest = &rest[begin_pos + 11..];
            continue;
        };
        let header_inner = &search_second[..close_rel];
        if !header_inner.to_ascii_uppercase().contains("PRIVATE KEY") {
            let advance = begin_pos + 11;
            out.push_str(&rest[..advance]);
            rest = &rest[advance..];
            continue;
        }
        out.push_str(&rest[..begin_pos]);
        out.push_str("[已脱敏:private_key]");
        let after_header = &search_second[close_rel + 5..];
        if let Some(end_marker) = after_header.find("-----END ") {
            let after_end_prefix = &after_header[end_marker + 9..];
            if let Some(end_close) = after_end_prefix.find("-----") {
                rest = &after_end_prefix[end_close + 5..];
                continue;
            }
        }
        return out;
    }
    out.push_str(rest);
    out
}

fn is_b64url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn redact_embedded_jwts(s: &str) -> String {
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        if i + 3 <= len
            && &bytes[i..i + 3] == b"eyJ"
            && (i == 0 || !is_b64url_byte(bytes[i - 1]))
            && let Some(end) = match_jwt_span(bytes, i)
        {
            out.push_str("[已脱敏:jwt]");
            i = end;
            continue;
        }
        let ch = s[i..].chars().next().expect("valid utf-8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn match_jwt_span(bytes: &[u8], start: usize) -> Option<usize> {
    let len = bytes.len();
    let mut i = start;
    let s1_start = i;
    while i < len && is_b64url_byte(bytes[i]) {
        i += 1;
    }
    if i - s1_start < 8 || bytes.get(i) != Some(&b'.') {
        return None;
    }
    i += 1;
    let s2_start = i;
    while i < len && is_b64url_byte(bytes[i]) {
        i += 1;
    }
    if i - s2_start < 8 || bytes.get(i) != Some(&b'.') {
        return None;
    }
    i += 1;
    let s3_start = i;
    while i < len && is_b64url_byte(bytes[i]) {
        i += 1;
    }
    if i - s3_start < 8 {
        return None;
    }
    if i < len && bytes[i] == b'.' {
        return None;
    }
    Some(i)
}

fn redact_embedded_cloud_aks(s: &str) -> String {
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        let left_boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if left_boundary && i + 4 <= len {
            let prefix = &bytes[i..i + 4];
            if (prefix == b"AKIA" || prefix == b"ASIA") && i + 20 <= len {
                let cand = &bytes[i..i + 20];
                let right_boundary = i + 20 == len || !bytes[i + 20].is_ascii_alphanumeric();
                if right_boundary
                    && cand
                        .iter()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                {
                    out.push_str("[已脱敏:access_key]");
                    i += 20;
                    continue;
                }
            }
            if prefix == b"LTAI" {
                let mut end = i + 4;
                while end < len && bytes[end].is_ascii_alphanumeric() {
                    end += 1;
                }
                let span_len = end - i;
                if (16..=32).contains(&span_len) {
                    out.push_str("[已脱敏:access_key]");
                    i = end;
                    continue;
                }
            }
        }
        let ch = s[i..].chars().next().expect("valid utf-8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_embedded_dsn_passwords(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme_start = scheme_pos + 3;
        let tail = &rest[after_scheme_start..];
        let seg_end = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | ',' | ';'))
            .unwrap_or(tail.len());
        let authority_and_path = &tail[..seg_end];
        if let Some(at_pos) = authority_and_path.rfind('@') {
            let userinfo = &authority_and_path[..at_pos];
            if let Some(colon_pos) = userinfo.find(':')
                && !userinfo[colon_pos + 1..].is_empty()
            {
                out.push_str(&rest[..after_scheme_start + colon_pos + 1]);
                out.push_str("[已脱敏:password]");
                rest = &rest[after_scheme_start + at_pos..];
                continue;
            }
        }
        out.push_str(&rest[..after_scheme_start]);
        rest = tail;
    }
    out.push_str(rest);
    out
}

fn format_csv_cell(val: &Value) -> String {
    let raw = match val {
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Array(_) | Value::Object(_) => serde_json::to_string(val).unwrap_or_default(),
    };
    if raw.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", raw.replace('"', "\"\""))
    } else {
        raw
    }
}

fn format_csv_row(cells: &[String]) -> String {
    let mut line = cells.join(",");
    line.push('\n');
    line
}

fn format_sql_insert_row(
    engine: DbEngine,
    table_sql: &str,
    cols_sql: &str,
    row: &[Value],
) -> Result<String, String> {
    let mut lits = Vec::with_capacity(row.len());
    for v in row {
        lits.push(format_sql_literal(engine, v)?);
    }
    Ok(format!(
        "INSERT INTO {table_sql} ({cols_sql}) VALUES ({});\n",
        lits.join(", ")
    ))
}

#[async_trait]
impl Capability for DbExportCapability {
    fn spec(&self) -> &CapabilitySpec {
        &self.spec
    }

    async fn assess(&self, ctx: &InvokeCtx, params: &Value) -> RiskAssessment {
        let parsed = match parse_params(params) {
            Ok(p) => p,
            Err(err) => return parse_failed_assessment(format!("db.export {err}")),
        };
        let Some(target) = ctx.target() else {
            return parse_failed_assessment("db.export 缺少目标连接引用 (target)");
        };
        let engine = match self.backend.connection_engine(target).await {
            Ok(e) => e,
            Err(err) => {
                return parse_failed_assessment(format!("db.export 无法确认目标数据库方言：{err}"));
            }
        };

        let mut assessment = self.assessor.assess_sql(engine, &parsed.sql);

        match classify_sql(engine, &parsed.sql) {
            Ok(
                SqlStatementKind::ReadOnlyLimitCapable { .. }
                | SqlStatementKind::ReadOnlyOther { .. },
            ) => {}
            Ok(SqlStatementKind::DmlWrite { summary })
            | Ok(SqlStatementKind::NonExplainableWriteOrAdmin { summary }) => {
                assessment.raise_to(
                    RiskLevel::L3,
                    RiskReason::new(
                        RiskCode::ParseFailed,
                        format!("db.export 仅允许只读查询，已拒绝：{summary}"),
                    ),
                );
            }
            Ok(SqlStatementKind::ForbiddenAnalyze) => {
                assessment.raise_to(
                    RiskLevel::L3,
                    RiskReason::new(
                        RiskCode::DynamicCode,
                        "db.export 禁止 EXPLAIN ANALYZE / ANALYSE",
                    ),
                );
            }
            Err(err) => {
                assessment.raise_to(
                    RiskLevel::L3,
                    RiskReason::new(RiskCode::ParseFailed, format!("db.export SQL 非法：{err}")),
                );
            }
        }

        // 批量导出属于较重只读操作，若评估未达到 L1 且可能超过 1000 行则提醒升级至 L1。
        let requested_rows = parsed.max_rows.unwrap_or(self.config.default_max_rows);
        if assessment.level() == RiskLevel::L0 && requested_rows > 1_000 {
            assessment.raise_to(
                RiskLevel::L1,
                RiskReason::new(
                    RiskCode::FullTableScan,
                    format!("大批量数据导出（上限 {requested_rows} 行）"),
                ),
            );
        }

        assessment
    }

    async fn preview(&self, _ctx: &InvokeCtx, _params: &Value) -> Option<Preview> {
        None
    }

    async fn execute(&self, ctx: &InvokeCtx, params: Value) -> Result<Output, CapError> {
        let remaining = ctx.remaining();
        if remaining.is_zero() {
            return Err(CapError::Timeout);
        }

        let target = ctx
            .target()
            .ok_or_else(|| CapError::InvalidParams("db.export 必须指定目标连接 (target)".into()))?;
        let parsed = parse_params(&params).map_err(CapError::InvalidParams)?;
        let engine = self
            .backend
            .connection_engine(target)
            .await
            .map_err(CapError::from)?;

        // 双重只读硬门控：严禁通过 db.export 执行写操作
        let assessment = self.assessor.assess_sql(engine, &parsed.sql);
        let single_sql = match classify_sql(engine, &parsed.sql) {
            Ok(SqlStatementKind::ReadOnlyLimitCapable { statement, .. })
            | Ok(SqlStatementKind::ReadOnlyOther { statement }) => statement,
            Ok(SqlStatementKind::DmlWrite { summary })
            | Ok(SqlStatementKind::NonExplainableWriteOrAdmin { summary }) => {
                return Err(CapError::Unsupported(format!(
                    "db.export 仅允许只读查询（已拒绝：{summary}）"
                )));
            }
            Ok(SqlStatementKind::ForbiddenAnalyze) => {
                return Err(CapError::Unsupported(
                    "db.export 禁止执行 EXPLAIN ANALYZE / ANALYSE".into(),
                ));
            }
            Err(SqlGuardError::MysqlExecutableComment) => {
                return Err(CapError::Unsupported(
                    "db.export 禁止包含 MySQL 可执行版本注释 /*! ... */".into(),
                ));
            }
            Err(err) => return Err(CapError::InvalidParams(err.to_string())),
        };
        if is_non_readonly_assessment(&assessment) {
            return Err(CapError::Unsupported(format!(
                "db.export 仅允许安全只读查询（风险评估为 {}）",
                assessment.level()
            )));
        }

        let effective_max_rows = parsed
            .max_rows
            .unwrap_or(self.config.default_max_rows)
            .min(self.config.hard_max_rows);
        let effective_batch_size = parsed
            .batch_size
            .unwrap_or(self.config.default_batch_size)
            .clamp(1, HARD_MAX_EXPORT_BATCH_SIZE);
        let effective_max_bytes = parsed
            .max_bytes
            .unwrap_or(self.config.default_max_bytes)
            .min(self.config.hard_max_bytes);
        let requested_timeout = parsed
            .timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(self.config.default_timeout);
        let effective_timeout = requested_timeout.min(remaining);
        if effective_timeout.is_zero() {
            return Err(CapError::Timeout);
        }

        // 契约 §10：非人工主体强制启用脱敏，即使请求显式传 redact_sensitive = false。
        let should_redact = parsed.redact_sensitive || ctx.principal().is_automated();

        let export_req = DbExportRequest {
            sql: single_sql,
            batch_size: Some(effective_batch_size),
            max_rows: Some(effective_max_rows),
            timeout: Some(effective_timeout),
        };
        let mut stream = tokio::time::timeout(
            effective_timeout,
            self.backend.export_query_stream(target, &export_req),
        )
        .await
        .map_err(|_| CapError::Timeout)?
        .map_err(CapError::from)?;

        let mut buf = String::new();
        let mut header_written = false;
        let mut columns: Vec<String> = Vec::new();
        let mut sensitive_mask: Vec<bool> = Vec::new();
        let mut rows_written = 0usize;
        let mut truncated = false;

        let table_sql = parsed
            .table_name
            .as_deref()
            .map(|t| quote_table_name(engine, parsed.schema.as_deref().map(str::trim), t.trim()))
            .unwrap_or_default();
        let mut cols_sql = String::new();

        if parsed.format == ExportFormat::Json {
            buf.push('[');
        }

        while let Some(batch_res) =
            tokio::time::timeout(ctx.remaining().min(effective_timeout), stream.next_batch())
                .await
                .map_err(|_| {
                    stream.cancel();
                    CapError::Timeout
                })?
        {
            let batch = match batch_res {
                Ok(b) => b,
                Err(err) => {
                    stream.cancel();
                    return Err(CapError::from(err));
                }
            };

            if !header_written {
                columns = batch.columns.iter().map(|c| c.name.clone()).collect();
                sensitive_mask = columns
                    .iter()
                    .map(|c| {
                        should_redact && is_sensitive_column(c, &parsed.extra_sensitive_columns)
                    })
                    .collect();
                match parsed.format {
                    ExportFormat::Csv => {
                        let header_cells: Vec<String> = columns
                            .iter()
                            .map(|c| format_csv_cell(&Value::String(c.clone())))
                            .collect();
                        let line = format_csv_row(&header_cells);
                        if line.len() <= effective_max_bytes {
                            buf.push_str(&line);
                        } else {
                            truncated = true;
                            stream.cancel();
                            break;
                        }
                    }
                    ExportFormat::Sql => {
                        cols_sql = columns
                            .iter()
                            .map(|c| quote_ident(engine, c))
                            .collect::<Vec<_>>()
                            .join(", ");
                    }
                    ExportFormat::Json => {}
                }
                header_written = true;
            }

            let mut stop_stream = false;
            for row in &batch.rows {
                if rows_written >= effective_max_rows {
                    truncated = true;
                    stop_stream = true;
                    break;
                }

                let processed: Vec<Value> = row
                    .iter()
                    .enumerate()
                    .map(|(i, v)| {
                        if should_redact {
                            let is_sens = sensitive_mask.get(i).copied().unwrap_or(false);
                            redact_export_value(v, is_sens, &parsed.extra_sensitive_columns)
                        } else {
                            v.clone()
                        }
                    })
                    .collect();

                let chunk = match parsed.format {
                    ExportFormat::Csv => {
                        let cells: Vec<String> = processed.iter().map(format_csv_cell).collect();
                        format_csv_row(&cells)
                    }
                    ExportFormat::Json => {
                        let mut obj = serde_json::Map::with_capacity(columns.len());
                        for (i, col) in columns.iter().enumerate() {
                            let val = processed.get(i).cloned().unwrap_or(Value::Null);
                            obj.insert(col.clone(), val);
                        }
                        let mut s = String::new();
                        if rows_written > 0 {
                            s.push_str(",\n");
                        } else {
                            s.push('\n');
                        }
                        let serialized =
                            serde_json::to_string(&Value::Object(obj)).map_err(|e| {
                                CapError::Internal(format!("序列化 JSON 导出行失败：{e}"))
                            })?;
                        let _ = write!(s, "  {serialized}");
                        s
                    }
                    ExportFormat::Sql => {
                        format_sql_insert_row(engine, &table_sql, &cols_sql, &processed)
                            .map_err(CapError::Execution)?
                    }
                };

                // 为 JSON 结尾预留闭合字节 `"\n]"`，保证即使触发字节上限截断也输出合法 JSON。
                let reserve = if parsed.format == ExportFormat::Json {
                    2
                } else {
                    0
                };
                if buf
                    .len()
                    .saturating_add(chunk.len())
                    .saturating_add(reserve)
                    > effective_max_bytes
                {
                    truncated = true;
                    stop_stream = true;
                    break;
                }

                buf.push_str(&chunk);
                rows_written += 1;
            }

            if batch.truncated {
                truncated = true;
            }
            if stop_stream {
                stream.cancel();
                break;
            }
        }

        if parsed.format == ExportFormat::Json {
            if rows_written > 0 {
                buf.push('\n');
            }
            buf.push(']');
        }

        Ok(Output {
            body: OutputBody::Text {
                text: buf,
                truncated,
            },
            rows_affected: None,
        })
    }
}
