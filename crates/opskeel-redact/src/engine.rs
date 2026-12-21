//! 脱敏引擎核心入口：主体分流、结果集/预览脱敏与体量裁剪（契约 §6.4、§10、§17）。

use opskeel_core::{FileEntry, Output, OutputBody, Preview, PreviewDetail, Principal, Value};
use serde::{Deserialize, Serialize};

use crate::limits::{
    OutputLimits, TruncationSummary, truncate_file_list, truncate_json, truncate_table,
    truncate_text,
};
use crate::rules::{
    ConnectionColumnRule, ConnectionRules, EffectiveColumnPolicy, MASK_PLACEHOLDER, OutputContext,
    resolve_column_policy,
};
use crate::values::{redact_payload, redact_payload_value, redact_value_text};

/// JSON 递归脱敏的最大深度保护。
const MAX_JSON_DEPTH: usize = 128;

/// 单次脱敏统计（用于审计观测与测试核验）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionStats {
    /// 被连接级 `Hide` 规则完全隐藏的列/字段数。
    pub hidden_columns: usize,
    /// 被列名规则或连接级 `Mask` 规则掩码为 `***` 的单元格/字段数。
    pub masked_values: usize,
    /// 命中值内容正则或高熵规则的替换次数。
    pub value_redactions: usize,
}

/// 脱敏与体量裁剪后的结果包装。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RedactedOutput {
    /// 处理后的 [`Output`]（`Principal::Human` 原样返回，非人工主体已脱敏与裁剪）。
    pub output: Output,
    /// 是否发生或携带截断标记（与 Table/Text 的 `truncated` 字段同步）。
    pub truncated: bool,
    /// 发生体量裁剪时的统计摘要（原始/保留行数与字节数及说明）。
    pub truncation_summary: Option<TruncationSummary>,
    /// 本次执行的脱敏统计。
    pub stats: RedactionStats,
}

/// 可复用的脱敏器（持有一组连接级规则与体量上限，适合挂在 `Dispatcher` 中复用）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Redactor {
    limits: OutputLimits,
    rules: Vec<ConnectionColumnRule>,
}

impl Redactor {
    /// 构造指定体量上限与连接级规则集的脱敏器。
    pub fn new(limits: OutputLimits, rules: Vec<ConnectionColumnRule>) -> Self {
        Self { limits, rules }
    }

    /// 读取当前体量上限配置。
    pub fn limits(&self) -> OutputLimits {
        self.limits
    }

    /// 读取当前连接级列覆盖规则。
    pub fn rules(&self) -> &[ConnectionColumnRule] {
        &self.rules
    }

    /// 按主体分流对执行结果执行脱敏与体量裁剪（契约 §6.4、§10、用例 #10）。
    ///
    /// - [`Principal::Human`]：原样返回，不做脱敏与体量裁剪；
    /// - 所有非人工主体（`BuiltinAgent` / `AcpAgent` / `McpClient` / `Cli` 含 tty）：
    ///   依次执行连接级列覆盖 → 默认列名规则 → 值内容正则/高熵脱敏 → 体量裁剪。
    pub fn redact_output(
        &self,
        output: &Output,
        principal: &Principal,
        ctx: &OutputContext,
    ) -> RedactedOutput {
        if !principal.is_automated() {
            let already_truncated = match &output.body {
                OutputBody::Table { truncated, .. } | OutputBody::Text { truncated, .. } => {
                    *truncated
                }
                OutputBody::Json { .. } | OutputBody::FileList { .. } => false,
            };
            return RedactedOutput {
                output: output.clone(),
                truncated: already_truncated,
                truncation_summary: None,
                stats: RedactionStats::default(),
            };
        }

        let mut stats = RedactionStats::default();
        let (body, truncated, truncation_summary) = match &output.body {
            OutputBody::Table {
                columns,
                rows,
                truncated,
            } => {
                let (out_cols, out_rows) =
                    redact_table_contents(columns, rows, ctx, &self.rules, &mut stats);
                truncate_table(out_cols, out_rows, *truncated, self.limits)
            }
            OutputBody::Text { text, truncated } => {
                let (redacted_text, hits) = redact_value_text(text);
                stats.value_redactions += hits;
                truncate_text(redacted_text, *truncated, self.limits)
            }
            OutputBody::Json { value } => {
                let redacted_val = redact_json_value(value, ctx, &self.rules, &mut stats, 0);
                truncate_json(redacted_val, self.limits)
            }
            OutputBody::FileList { entries } => {
                let redacted_entries: Vec<FileEntry> = entries
                    .iter()
                    .map(|e| {
                        let (path, hits) = redact_value_text(&e.path);
                        stats.value_redactions += hits;
                        FileEntry {
                            path,
                            kind: e.kind,
                            size: e.size,
                        }
                    })
                    .collect();
                truncate_file_list(redacted_entries, self.limits)
            }
        };

        RedactedOutput {
            output: Output {
                body,
                rows_affected: output.rows_affected,
            },
            truncated,
            truncation_summary,
            stats,
        }
    }

    /// 对预览对象按主体分流脱敏（`opskeel-core` 要求：发给非人工主体前的预览须经脱敏层）。
    pub fn redact_preview(
        &self,
        preview: &Preview,
        principal: &Principal,
        ctx: &OutputContext,
    ) -> Preview {
        if !principal.is_automated() {
            return preview.clone();
        }
        let mut stats = RedactionStats::default();
        let (summary, _) = redact_value_text(&preview.summary);
        let detail = match &preview.detail {
            PreviewDetail::RowSample {
                columns,
                before,
                after,
            } => {
                let (out_cols, out_before) =
                    redact_table_contents(columns, before, ctx, &self.rules, &mut stats);
                let (_, out_after) =
                    redact_table_contents(columns, after, ctx, &self.rules, &mut stats);
                PreviewDetail::RowSample {
                    columns: out_cols,
                    before: out_before,
                    after: out_after,
                }
            }
            PreviewDetail::Diff { unified } => PreviewDetail::Diff {
                unified: redact_value_text(unified).0,
            },
            PreviewDetail::Command {
                command,
                host,
                user,
                workdir,
            } => PreviewDetail::Command {
                command: redact_payload(command),
                host: redact_value_text(host).0,
                user: redact_value_text(user).0,
                workdir: workdir.as_deref().map(|w| redact_value_text(w).0),
            },
            PreviewDetail::KeySample { matched, sample } => PreviewDetail::KeySample {
                matched: *matched,
                sample: sample.iter().map(|s| redact_value_text(s).0).collect(),
            },
            PreviewDetail::Text { text } => PreviewDetail::Text {
                text: redact_value_text(text).0,
            },
        };
        Preview {
            summary,
            affected: preview.affected,
            detail,
        }
    }

    /// 对任意主体写入审计 `payload_redacted` 前的文本载荷脱敏（契约用例 #11）。
    pub fn redact_payload(&self, payload: &str) -> String {
        redact_payload(payload)
    }

    /// 对任意主体写入审计前的 JSON 载荷脱敏（契约用例 #11）。
    pub fn redact_payload_value(&self, payload: &Value) -> Value {
        redact_payload_value(payload)
    }
}

/// 顶层便捷函数：按主体分流对执行结果执行脱敏与体量裁剪（契约 §6.4、§10、用例 #10）。
pub fn redact_output(
    output: &Output,
    principal: &Principal,
    connection_rules: &ConnectionRules,
) -> RedactedOutput {
    let redactor = Redactor::new(connection_rules.limits, connection_rules.rules.clone());
    redactor.redact_output(output, principal, &connection_rules.context())
}

fn redact_table_contents(
    columns: &[String],
    rows: &[Vec<Value>],
    ctx: &OutputContext,
    rules: &[ConnectionColumnRule],
    stats: &mut RedactionStats,
) -> (Vec<String>, Vec<Vec<Value>>) {
    let policies: Vec<EffectiveColumnPolicy> = columns
        .iter()
        .map(|col| resolve_column_policy(col, ctx, rules))
        .collect();

    let mut out_columns = Vec::with_capacity(columns.len());
    let mut kept_indices = Vec::with_capacity(columns.len());
    for (idx, (col, policy)) in columns.iter().zip(policies.iter()).enumerate() {
        if *policy == EffectiveColumnPolicy::Hide {
            stats.hidden_columns += 1;
        } else {
            out_columns.push(col.clone());
            kept_indices.push((idx, *policy));
        }
    }

    let mut out_rows = Vec::with_capacity(rows.len());
    for row in rows {
        let mut out_row = Vec::with_capacity(kept_indices.len());
        for &(col_idx, policy) in &kept_indices {
            let Some(cell) = row.get(col_idx) else {
                continue;
            };
            match policy {
                EffectiveColumnPolicy::Hide => {}
                EffectiveColumnPolicy::Mask => {
                    if cell.is_null() {
                        out_row.push(Value::Null);
                    } else {
                        stats.masked_values += 1;
                        out_row.push(Value::String(MASK_PLACEHOLDER.to_owned()));
                    }
                }
                EffectiveColumnPolicy::Keep | EffectiveColumnPolicy::Normal => {
                    out_row.push(redact_json_value(cell, ctx, rules, stats, 0));
                }
            }
        }
        // 防御畸形行（单元格数量多于列数）：对多出的无名尾部单元格仍执行值脱敏。
        if row.len() > columns.len() {
            for extra in &row[columns.len()..] {
                out_row.push(redact_json_value(extra, ctx, rules, stats, 0));
            }
        }
        out_rows.push(out_row);
    }

    (out_columns, out_rows)
}

fn redact_json_value(
    val: &Value,
    ctx: &OutputContext,
    rules: &[ConnectionColumnRule],
    stats: &mut RedactionStats,
    depth: usize,
) -> Value {
    if depth >= MAX_JSON_DEPTH {
        return Value::String("[已截断:嵌套过深]".to_owned());
    }
    match val {
        Value::Null | Value::Bool(_) | Value::Number(_) => val.clone(),
        Value::String(s) => {
            let (redacted, hits) = redact_value_text(s);
            stats.value_redactions += hits;
            Value::String(redacted)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| redact_json_value(item, ctx, rules, stats, depth + 1))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (key, value) in map {
                match resolve_column_policy(key, ctx, rules) {
                    EffectiveColumnPolicy::Hide => {
                        stats.hidden_columns += 1;
                    }
                    EffectiveColumnPolicy::Mask => {
                        if value.is_null() {
                            out.insert(key.clone(), Value::Null);
                        } else {
                            stats.masked_values += 1;
                            out.insert(key.clone(), Value::String(MASK_PLACEHOLDER.to_owned()));
                        }
                    }
                    EffectiveColumnPolicy::Keep | EffectiveColumnPolicy::Normal => {
                        out.insert(
                            key.clone(),
                            redact_json_value(value, ctx, rules, stats, depth + 1),
                        );
                    }
                }
            }
            Value::Object(out)
        }
    }
}
