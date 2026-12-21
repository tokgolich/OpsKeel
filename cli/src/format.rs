//! 人类友好表格/文本输出与 `--json` 稳定机器可读渲染。
//!
//! 安全约束：本模块只格式化经 `Dispatcher` 脱敏和审计后的输出视图，不接触明文凭据。

use std::fmt::Write as _;
use std::path::PathBuf;

use opskeel_core::{FileKind, Output, OutputBody, ResultKind, RiskLevel, RiskReason, Uuid, Value};
use opskeel_dispatch::{
    Anchor, AnchorVerification, AuditDecision, AuditRecordView, InvokeOutput, McpCapabilityScope,
    McpGrantSummary, Outcome, RedactionStats, TruncationSummary, format_ts,
};
use serde::Serialize;

use crate::error::CliError;

/// CLI 命令执行完成后的结构化输出（用于统一分派人类文本与 `--json` 渲染）。
#[derive(Debug, Clone)]
pub enum CommandOutput {
    /// 经 `Dispatcher::invoke` 完成的能力调用结果。
    Invoke {
        /// 能力 ID（如 `db.query`）。
        capability: String,
        /// 调度器返回的安全结果（已脱敏、已写审计）。
        result: Box<InvokeOutput>,
        /// 若命令同时将结果写出到本地文件（如 `db export --output`），记录路径与写出字节数。
        written_file: Option<WrittenFileInfo>,
    },
    /// `audit search` 检索结果。
    AuditSearch {
        /// 安全审计视图列表（从新到旧）。
        records: Vec<AuditRecordView>,
        /// 下一页游标。
        next_cursor: Option<i64>,
    },
    /// `audit verify` 链完整性校验通过结果。
    AuditVerify {
        /// 审计总行数。
        rows: u64,
        /// 链头哈希。
        head_hash: String,
    },
    /// `audit anchor-export` 锚点导出结果。
    AuditAnchorExport {
        /// 导出的外部锚点。
        anchor: Anchor,
        /// 可选写出路径。
        output_path: Option<PathBuf>,
    },
    /// `audit anchor-verify` 外部锚点校验通过结果。
    AuditAnchorVerify {
        /// 外部锚点校验报告。
        verification: AnchorVerification,
    },
    /// `mcp grants` 只读授权查看结果。
    McpGrants {
        /// 是否仅展示当前有效授权。
        active_only: bool,
        /// 按客户端过滤条件（若有）。
        client_filter: Option<String>,
        /// 授权摘要列表。
        grants: Vec<McpGrantSummary>,
    },
}

/// 命令额外写出到本地文件的元信息。
#[derive(Debug, Clone, Serialize)]
pub struct WrittenFileInfo {
    /// 目标文件路径。
    pub path: String,
    /// 写出字节数。
    pub bytes: usize,
}

#[derive(Serialize)]
struct InvokeJsonEnvelope<'a> {
    ok: bool,
    command: &'a str,
    invocation_id: Uuid,
    audit_seq: i64,
    decision: AuditDecision,
    risk_level: RiskLevel,
    risk_reasons: &'a [RiskReason],
    notice: Option<&'a str>,
    truncated: bool,
    truncation_summary: Option<&'a TruncationSummary>,
    redaction_stats: &'a RedactionStats,
    result_kind: ResultKind,
    rows_affected: Option<u64>,
    output: &'a Output,
    #[serde(skip_serializing_if = "Option::is_none")]
    written_file: Option<&'a WrittenFileInfo>,
}

#[derive(Serialize)]
struct AuditSearchJsonEnvelope<'a> {
    ok: bool,
    command: &'static str,
    count: usize,
    next_cursor: Option<i64>,
    records: &'a [AuditRecordView],
}

#[derive(Serialize)]
struct AuditVerifyJsonEnvelope<'a> {
    ok: bool,
    command: &'static str,
    intact: bool,
    rows: u64,
    head_hash: &'a str,
}

#[derive(Serialize)]
struct AuditAnchorExportJsonEnvelope<'a> {
    ok: bool,
    command: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    output_path: Option<String>,
    anchor: &'a Anchor,
}

#[derive(Serialize)]
struct AuditAnchorVerifyJsonEnvelope<'a> {
    ok: bool,
    command: &'static str,
    verified: bool,
    anchor_seq: i64,
    current_seq: i64,
    anchor_rows: u64,
    current_rows: u64,
    appended_rows: u64,
    current_head_hash: &'a str,
}

#[derive(Serialize)]
struct McpGrantsJsonEnvelope<'a> {
    ok: bool,
    command: &'static str,
    active_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_filter: Option<&'a str>,
    count: usize,
    grants: &'a [McpGrantSummary],
}

impl CommandOutput {
    /// 渲染为人类可读文本或 `--json` 机器可读文本。
    pub fn render(&self, as_json: bool) -> Result<String, CliError> {
        if as_json {
            self.render_json()
        } else {
            Ok(self.render_human())
        }
    }

    /// 渲染为稳定 JSON 字符串。
    pub fn render_json(&self) -> Result<String, CliError> {
        let json = match self {
            CommandOutput::Invoke {
                capability,
                result,
                written_file,
            } => {
                let env = InvokeJsonEnvelope {
                    ok: true,
                    command: capability,
                    invocation_id: result.invocation_id,
                    audit_seq: result.audit_seq,
                    decision: result.decision,
                    risk_level: result.assessment.level(),
                    risk_reasons: result.assessment.reasons(),
                    notice: result.notice.as_deref(),
                    truncated: result.truncated,
                    truncation_summary: result.truncation_summary.as_ref(),
                    redaction_stats: &result.redaction_stats,
                    result_kind: result.output.kind(),
                    rows_affected: result.output.rows_affected,
                    output: &result.output,
                    written_file: written_file.as_ref(),
                };
                serde_json::to_string_pretty(&env)
            }
            CommandOutput::AuditSearch {
                records,
                next_cursor,
            } => {
                let env = AuditSearchJsonEnvelope {
                    ok: true,
                    command: "audit.search",
                    count: records.len(),
                    next_cursor: *next_cursor,
                    records,
                };
                serde_json::to_string_pretty(&env)
            }
            CommandOutput::AuditVerify { rows, head_hash } => {
                let env = AuditVerifyJsonEnvelope {
                    ok: true,
                    command: "audit.verify",
                    intact: true,
                    rows: *rows,
                    head_hash,
                };
                serde_json::to_string_pretty(&env)
            }
            CommandOutput::AuditAnchorExport {
                anchor,
                output_path,
            } => {
                let env = AuditAnchorExportJsonEnvelope {
                    ok: true,
                    command: "audit.anchor_export",
                    output_path: output_path.as_ref().map(|p| p.display().to_string()),
                    anchor,
                };
                serde_json::to_string_pretty(&env)
            }
            CommandOutput::AuditAnchorVerify { verification } => {
                let env = AuditAnchorVerifyJsonEnvelope {
                    ok: true,
                    command: "audit.anchor_verify",
                    verified: true,
                    anchor_seq: verification.anchor_seq,
                    current_seq: verification.current_seq,
                    anchor_rows: verification.anchor_rows,
                    current_rows: verification.current_rows,
                    appended_rows: verification.appended_rows,
                    current_head_hash: &verification.current_head_hash,
                };
                serde_json::to_string_pretty(&env)
            }
            CommandOutput::McpGrants {
                active_only,
                client_filter,
                grants,
            } => {
                let env = McpGrantsJsonEnvelope {
                    ok: true,
                    command: "mcp.grants",
                    active_only: *active_only,
                    client_filter: client_filter.as_deref(),
                    count: grants.len(),
                    grants,
                };
                serde_json::to_string_pretty(&env)
            }
        };

        json.map_err(|e| CliError::InvalidArg(format!("序列化 JSON 输出失败：{e}")))
    }

    /// 渲染为人类可读的表格与文本视图。
    pub fn render_human(&self) -> String {
        match self {
            CommandOutput::Invoke {
                capability,
                result,
                written_file,
            } => render_invoke_human(capability, result, written_file.as_ref()),
            CommandOutput::AuditSearch {
                records,
                next_cursor,
            } => render_audit_search_human(records, *next_cursor),
            CommandOutput::AuditVerify { rows, head_hash } => {
                format!("审计哈希链校验通过：共 {rows} 行\n链头哈希：{head_hash}")
            }
            CommandOutput::AuditAnchorExport {
                anchor,
                output_path,
            } => render_anchor_export_human(anchor, output_path.as_deref()),
            CommandOutput::AuditAnchorVerify { verification } => {
                render_anchor_verify_human(verification)
            }
            CommandOutput::McpGrants {
                active_only,
                client_filter,
                grants,
            } => render_mcp_grants_human(*active_only, client_filter.as_deref(), grants),
        }
    }
}

/// 将错误渲染为人类可读文本或 `--json` 结构化错误 JSON。
pub fn render_error(err: &CliError, as_json: bool) -> String {
    if as_json {
        serde_json::to_string_pretty(&err.to_envelope()).unwrap_or_else(|_| {
            format!(
                r#"{{"ok":false,"exit_code":{},"error":{{"code":"{}","message":"序列化错误失败"}}}}"#,
                err.exit_code(),
                err.error_code()
            )
        })
    } else {
        format!(
            "错误 [{} | 退出码 {}]：{err}",
            err.error_code(),
            err.exit_code()
        )
    }
}

fn render_invoke_human(
    capability: &str,
    res: &InvokeOutput,
    written_file: Option<&WrittenFileInfo>,
) -> String {
    let mut out = String::new();

    match &res.output.body {
        OutputBody::Table {
            columns,
            rows,
            truncated,
        } => {
            if rows.is_empty() {
                let _ = writeln!(out, "（共 0 行）");
            } else {
                let str_rows: Vec<Vec<String>> = rows
                    .iter()
                    .map(|r| r.iter().map(format_cell_value).collect())
                    .collect();
                out.push_str(&render_table(columns, &str_rows));
                out.push('\n');
            }
            if *truncated {
                let _ = writeln!(out, "[提示] 结果已按行数或体量上限截断。");
            }
        }
        OutputBody::Text { text, truncated } => {
            if text.is_empty() {
                let _ = writeln!(out, "（无文本输出）");
            } else {
                out.push_str(text);
                if !text.ends_with('\n') {
                    out.push('\n');
                }
            }
            if *truncated {
                let _ = writeln!(out, "[提示] 文本输出已截断。");
            }
        }
        OutputBody::FileList { entries } => {
            if entries.is_empty() {
                let _ = writeln!(out, "（空目录）");
            } else {
                let headers = vec!["类型".to_owned(), "大小".to_owned(), "路径".to_owned()];
                let rows: Vec<Vec<String>> = entries
                    .iter()
                    .map(|e| {
                        vec![
                            format_file_kind(e.kind).to_owned(),
                            e.size
                                .map(|s| s.to_string())
                                .unwrap_or_else(|| "-".to_owned()),
                            e.path.clone(),
                        ]
                    })
                    .collect();
                out.push_str(&render_table(&headers, &rows));
                out.push('\n');
            }
        }
        OutputBody::Json { value } => {
            if capability == "db.list_connections"
                && let Some(rendered) = try_render_connections_json(value)
            {
                out.push_str(&rendered);
                out.push('\n');
            } else if capability == "db.schema"
                && let Some(rendered) = try_render_schema_json(value)
            {
                out.push_str(&rendered);
                out.push('\n');
            } else {
                let pretty =
                    serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string());
                out.push_str(&pretty);
                out.push('\n');
            }
        }
    }

    if let Some(written) = written_file {
        let _ = writeln!(
            out,
            "[文件] 已写出 {} 字节到 {}",
            written.bytes, written.path
        );
    }

    if let Some(notice) = res.notice.as_deref() {
        let _ = writeln!(out, "[提醒] {notice}");
    }

    if let Some(summary) = res.truncation_summary.as_ref() {
        let _ = writeln!(out, "[截断] {}", summary.message);
    } else if res.truncated
        && !matches!(
            res.output.body,
            OutputBody::Table {
                truncated: true,
                ..
            } | OutputBody::Text {
                truncated: true,
                ..
            }
        )
    {
        let _ = writeln!(out, "[截断] 输出已按自动防护上限截断。");
    }

    let stats = &res.redaction_stats;
    if stats.hidden_columns > 0 || stats.masked_values > 0 || stats.value_redactions > 0 {
        let _ = writeln!(
            out,
            "[脱敏] 隐藏列 {}，掩码单元格 {}，值内容脱敏 {}",
            stats.hidden_columns, stats.masked_values, stats.value_redactions
        );
    }

    let rows_part = match &res.output.body {
        OutputBody::Table { rows, .. } => format!(" | 返回行={}", rows.len()),
        _ => res
            .output
            .rows_affected
            .map(|n| format!(" | 影响行={n}"))
            .unwrap_or_default(),
    };

    let _ = write!(
        out,
        "[调用] id={} | 审计=#{} | 判定={} | 风险={}{rows_part}",
        res.invocation_id,
        res.audit_seq,
        res.decision.as_str(),
        res.assessment.level(),
    );

    out
}

fn try_render_connections_json(value: &Value) -> Option<String> {
    let conns = value.get("connections")?.as_array()?;
    if conns.is_empty() {
        return Some("（暂无匹配的连接）".to_owned());
    }
    let headers = vec![
        "名称".to_owned(),
        "类型".to_owned(),
        "环境(生效)".to_owned(),
        "目标".to_owned(),
        "凭据".to_owned(),
        "连接 ID".to_owned(),
    ];
    let mut rows = Vec::with_capacity(conns.len());
    for item in conns {
        let name = item.get("name")?.as_str()?.to_owned();
        let kind = item.get("kind")?.as_str()?.to_owned();
        let env = item.get("environment")?.as_str().unwrap_or("unknown");
        let eff = item
            .get("effective_environment")
            .and_then(Value::as_str)
            .unwrap_or(env);
        let env_display = if env == eff {
            env.to_owned()
        } else {
            format!("{env}({eff})")
        };
        let target = item
            .get("target_hint")
            .and_then(Value::as_str)
            .unwrap_or("-")
            .to_owned();
        let has_secret = item
            .get("has_secret")
            .and_then(Value::as_bool)
            .map(|b| if b { "已配置" } else { "无" })
            .unwrap_or("-");
        let id = item
            .get("ref")
            .and_then(|r| r.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("-")
            .to_owned();
        rows.push(vec![
            name,
            kind,
            env_display,
            target,
            has_secret.to_owned(),
            id,
        ]);
    }
    Some(render_table(&headers, &rows))
}

fn try_render_schema_json(value: &Value) -> Option<String> {
    let engine = value.get("engine")?.as_str()?;
    let databases = value.get("databases")?.as_array()?;
    let duration_ms = value
        .get("duration_ms")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let mut out = String::new();
    let _ = writeln!(out, "引擎：{engine}（耗时 {duration_ms} ms）");
    if databases.is_empty() {
        out.push_str("（未发现匹配的库或表）");
        return Some(out);
    }

    for db in databases {
        let db_name = db.get("name").and_then(Value::as_str).unwrap_or("-");
        let tables = db
            .get("tables")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let _ = writeln!(out, "\n库/Schema：{db_name}（{} 张表/视图）", tables.len());
        for tbl in tables {
            let tbl_name = tbl.get("name").and_then(Value::as_str).unwrap_or("-");
            let tbl_kind = tbl.get("kind").and_then(Value::as_str).unwrap_or("table");
            let pk_list: Vec<&str> = tbl
                .get("primary_key")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            if pk_list.is_empty() {
                let _ = writeln!(out, "  [{tbl_kind}] {tbl_name}");
            } else {
                let _ = writeln!(
                    out,
                    "  [{tbl_kind}] {tbl_name} (PK: {})",
                    pk_list.join(", ")
                );
            }

            if let Some(cols) = tbl.get("columns").and_then(Value::as_array)
                && !cols.is_empty()
            {
                let headers = vec![
                    "列名".to_owned(),
                    "类型".to_owned(),
                    "可空".to_owned(),
                    "主键".to_owned(),
                    "默认值".to_owned(),
                ];
                let mut rows = Vec::with_capacity(cols.len());
                for col in cols {
                    let cname = col
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("-")
                        .to_owned();
                    let dtype = col
                        .get("data_type")
                        .and_then(Value::as_str)
                        .unwrap_or("-")
                        .to_owned();
                    let nullable = col
                        .get("nullable")
                        .and_then(Value::as_bool)
                        .map(|b| if b { "YES" } else { "NO" })
                        .unwrap_or("-")
                        .to_owned();
                    let pk = col
                        .get("is_primary_key")
                        .and_then(Value::as_bool)
                        .map(|b| if b { "PK" } else { "" })
                        .unwrap_or("")
                        .to_owned();
                    let def = col
                        .get("default_value")
                        .and_then(Value::as_str)
                        .unwrap_or("-")
                        .to_owned();
                    rows.push(vec![cname, dtype, nullable, pk, def]);
                }
                for line in render_table(&headers, &rows).lines() {
                    let _ = writeln!(out, "    {line}");
                }
            }

            if let Some(indexes) = tbl.get("indexes").and_then(Value::as_array)
                && !indexes.is_empty()
            {
                let idx_desc: Vec<String> = indexes
                    .iter()
                    .map(|idx| {
                        let name = idx.get("name").and_then(Value::as_str).unwrap_or("-");
                        let cols: Vec<&str> = idx
                            .get("columns")
                            .and_then(Value::as_array)
                            .map(|a| a.iter().filter_map(Value::as_str).collect())
                            .unwrap_or_default();
                        let unique = idx.get("unique").and_then(Value::as_bool).unwrap_or(false);
                        if unique {
                            format!("{name} (UNIQUE: {})", cols.join(", "))
                        } else {
                            format!("{name} ({})", cols.join(", "))
                        }
                    })
                    .collect();
                let _ = writeln!(out, "    索引：{}", idx_desc.join("；"));
            }
        }
    }

    Some(out.trim_end().to_owned())
}

fn render_audit_search_human(records: &[AuditRecordView], next_cursor: Option<i64>) -> String {
    if records.is_empty() {
        return "（未命中匹配的审计记录）".to_owned();
    }

    let headers = vec![
        "序号".to_owned(),
        "时间(UTC)".to_owned(),
        "主体标签".to_owned(),
        "能力".to_owned(),
        "环境".to_owned(),
        "风险".to_owned(),
        "判定".to_owned(),
        "结果".to_owned(),
        "耗时ms".to_owned(),
        "脱敏载荷 / 错误".to_owned(),
    ];

    let rows: Vec<Vec<String>> = records
        .iter()
        .map(|rec| {
            let outcome = rec.outcome.map(Outcome::as_str).unwrap_or("-");
            let dur = rec
                .duration_ms
                .map(|d| d.to_string())
                .unwrap_or_else(|| "-".to_owned());
            let env = format!("{:?}", rec.environment).to_ascii_lowercase();
            let summary = match rec.error.as_deref() {
                Some(err) => format!(
                    "{} | ERR: {}",
                    truncate_chars(&rec.payload_redacted, 48),
                    truncate_chars(err, 48)
                ),
                None => truncate_chars(&rec.payload_redacted, 72),
            };
            vec![
                rec.seq.to_string(),
                rec.ts.clone(),
                rec.principal_label.clone(),
                rec.capability.clone(),
                env,
                rec.risk_level.to_string(),
                rec.decision.as_str().to_owned(),
                outcome.to_owned(),
                dur,
                summary,
            ]
        })
        .collect();

    let mut out = render_table(&headers, &rows);
    let _ = write!(out, "\n共 {} 条记录", records.len());
    if let Some(cursor) = next_cursor {
        let _ = write!(out, "（下一页请传 `--before-seq {cursor}`）");
    }
    out
}

fn render_anchor_export_human(anchor: &Anchor, output_path: Option<&std::path::Path>) -> String {
    let ts = format_ts(anchor.created_at)
        .unwrap_or_else(|_| anchor.created_at.unix_timestamp().to_string());
    let mut out = format!(
        "审计外部锚点导出成功：\n  seq：{}\n  总行数：{}\n  链头哈希：{}\n  生成时间：{}",
        anchor.seq, anchor.rows, anchor.hash, ts
    );
    if let Some(path) = output_path {
        let _ = write!(out, "\n  已原子写入：{}", path.display());
    }
    out
}

fn render_anchor_verify_human(v: &AnchorVerification) -> String {
    format!(
        "审计外部锚点校验通过：\n  锚点 seq/行数：{} / {}\n  当前 seq/行数：{} / {}\n  锚点后新增行数：{}\n  当前链头哈希：{}",
        v.anchor_seq,
        v.anchor_rows,
        v.current_seq,
        v.current_rows,
        v.appended_rows,
        v.current_head_hash
    )
}

fn render_mcp_grants_human(
    active_only: bool,
    client_filter: Option<&str>,
    grants: &[McpGrantSummary],
) -> String {
    if grants.is_empty() {
        let scope = if active_only { "有效" } else { "全部" };
        return match client_filter {
            Some(c) => format!("（暂无客户端 `{c}` 的{scope} MCP 授权记录）"),
            None => format!("（暂无{scope} MCP 授权记录）"),
        };
    }

    let headers = vec![
        "授权 ID".to_owned(),
        "客户端".to_owned(),
        "状态".to_owned(),
        "能力范围".to_owned(),
        "含非只读".to_owned(),
        "绑定连接".to_owned(),
        "过期时间".to_owned(),
        "备注".to_owned(),
    ];

    let rows: Vec<Vec<String>> = grants
        .iter()
        .map(|g| {
            let status = if g.revoked {
                "revoked"
            } else if g.expired {
                "expired"
            } else if g.active {
                "active"
            } else {
                "inactive"
            };
            let scope = match &g.capabilities {
                McpCapabilityScope::ReadOnlyAll => "read_only_all".to_owned(),
                McpCapabilityScope::Specific(ids) => ids
                    .iter()
                    .map(|id| id.as_str())
                    .collect::<Vec<_>>()
                    .join(","),
            };
            let conn = g
                .connection
                .map(|c| c.id.to_string())
                .unwrap_or_else(|| "* (只读)".to_owned());
            vec![
                g.id.to_string(),
                g.client.clone(),
                status.to_owned(),
                scope,
                if g.includes_non_read { "是" } else { "否" }.to_owned(),
                conn,
                g.expires_at.clone().unwrap_or_else(|| "-".to_owned()),
                g.note.clone().unwrap_or_else(|| "-".to_owned()),
            ]
        })
        .collect();

    let mut out = render_table(&headers, &rows);
    let _ = write!(out, "\n共 {} 条 MCP 授权记录（只读视图）", grants.len());
    out
}

fn format_file_kind(kind: FileKind) -> &'static str {
    match kind {
        FileKind::File => "file",
        FileKind::Dir => "dir",
        FileKind::Symlink => "symlink",
        FileKind::Other => "other",
    }
}

fn format_cell_value(v: &Value) -> String {
    match v {
        Value::Null => "NULL".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => sanitize_single_line(s),
        other => sanitize_single_line(&other.to_string()),
    }
}

fn sanitize_single_line(s: &str) -> String {
    s.replace('\r', "\\r").replace('\n', "\\n")
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let clean = sanitize_single_line(s);
    if clean.chars().count() <= max_chars {
        return clean;
    }
    let mut out: String = clean.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn display_width(s: &str) -> usize {
    s.chars().map(|ch| if ch.is_ascii() { 1 } else { 2 }).sum()
}

fn pad_cell(s: &str, width: usize) -> String {
    let w = display_width(s);
    if w >= width {
        s.to_owned()
    } else {
        format!("{s}{}", " ".repeat(width - w))
    }
}

/// 渲染列宽自适应的对齐文本表格。
pub fn render_table(headers: &[String], rows: &[Vec<String>]) -> String {
    if headers.is_empty() {
        return String::new();
    }
    let mut widths: Vec<usize> = headers.iter().map(|h| display_width(h)).collect();
    for row in rows {
        for (idx, cell) in row.iter().enumerate() {
            if let Some(w) = widths.get_mut(idx) {
                *w = (*w).max(display_width(cell));
            }
        }
    }

    let mut out = String::new();
    let header_cells: Vec<String> = headers
        .iter()
        .enumerate()
        .map(|(i, h)| pad_cell(h, widths[i]))
        .collect();
    let _ = writeln!(out, "{}", header_cells.join(" | "));

    let sep_cells: Vec<String> = widths.iter().map(|&w| "-".repeat(w.max(1))).collect();
    let _ = writeln!(out, "{}", sep_cells.join("-+-"));

    for (row_idx, row) in rows.iter().enumerate() {
        let cells: Vec<String> = widths
            .iter()
            .enumerate()
            .map(|(i, &w)| {
                let text = row.get(i).map(String::as_str).unwrap_or("");
                pad_cell(text, w)
            })
            .collect();
        out.push_str(&cells.join(" | "));
        if row_idx + 1 < rows.len() {
            out.push('\n');
        }
    }

    out
}

/// 将 [`InvokeOutput`] 提取为适合导出落盘的脱敏文本内容（用于 `db export --output`）。
pub fn extract_export_text(output: &Output) -> Result<String, CliError> {
    match &output.body {
        OutputBody::Text { text, .. } => Ok(text.clone()),
        OutputBody::Json { value } => serde_json::to_string_pretty(value)
            .map_err(|e| CliError::InvalidArg(format!("导出内容序列化失败：{e}"))),
        OutputBody::Table { columns, rows, .. } => {
            let str_rows: Vec<Vec<String>> = rows
                .iter()
                .map(|r| r.iter().map(format_cell_value).collect())
                .collect();
            Ok(render_table(columns, &str_rows))
        }
        OutputBody::FileList { entries } => serde_json::to_string_pretty(entries)
            .map_err(|e| CliError::InvalidArg(format!("导出内容序列化失败：{e}"))),
    }
}
