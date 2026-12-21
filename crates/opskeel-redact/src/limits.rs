//! 非人工主体输出的体量裁剪与 UTF-8 安全截断（契约 §6.4）。
//!
//! 默认上限：**200 行 / 64 KB**（[`DEFAULT_MAX_ROWS`] / [`DEFAULT_MAX_BYTES`]）。
//! 允许通过 [`OutputLimits::new`] 调整，但受硬上限 [`HARD_MAX_ROWS`] / [`HARD_MAX_BYTES`] 约束，
//! 不可无限放大（反序列化同样强制校验）。

use std::io;

use opskeel_core::{FileEntry, OutputBody, Value};
use serde::{Deserialize, Deserializer, Serialize};

use crate::error::RedactError;

/// 默认最大返回行数（契约 §6.4：200 行）。
pub const DEFAULT_MAX_ROWS: usize = 200;

/// 默认最大返回字节数（契约 §6.4：64 KB）。
pub const DEFAULT_MAX_BYTES: usize = 64 * 1024;

/// 允许配置的最大行数硬上限（不可无限放大）。
pub const HARD_MAX_ROWS: usize = 2_000;

/// 允许配置的最大字节数硬上限（1 MiB，不可无限放大）。
pub const HARD_MAX_BYTES: usize = 1024 * 1024;

/// 单元格/字段单值被按字节截断时附加的标记。
const CELL_TRUNCATION_SUFFIX: &str = "…[已截断]";

/// 非人工输出体量限制（构造与反序列化均受硬上限守护）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct OutputLimits {
    max_rows: usize,
    max_bytes: usize,
}

impl Default for OutputLimits {
    fn default() -> Self {
        Self {
            max_rows: DEFAULT_MAX_ROWS,
            max_bytes: DEFAULT_MAX_BYTES,
        }
    }
}

impl OutputLimits {
    /// 构造并校验体量上限（必须在 `1..=HARD_MAX_*` 范围内）。
    pub fn new(max_rows: usize, max_bytes: usize) -> Result<Self, RedactError> {
        if max_rows == 0 || max_rows > HARD_MAX_ROWS {
            return Err(RedactError::InvalidRowLimit {
                got: max_rows,
                max_allowed: HARD_MAX_ROWS,
            });
        }
        if max_bytes == 0 || max_bytes > HARD_MAX_BYTES {
            return Err(RedactError::InvalidByteLimit {
                got: max_bytes,
                max_allowed: HARD_MAX_BYTES,
            });
        }
        Ok(Self {
            max_rows,
            max_bytes,
        })
    }

    /// 最大行数上限。
    pub fn max_rows(&self) -> usize {
        self.max_rows
    }

    /// 最大字节数上限（UTF-8 字节）。
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }
}

impl<'de> Deserialize<'de> for OutputLimits {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct RawLimits {
            max_rows: usize,
            max_bytes: usize,
        }
        let raw = RawLimits::deserialize(deserializer)?;
        OutputLimits::new(raw.max_rows, raw.max_bytes).map_err(serde::de::Error::custom)
    }
}

/// 发生截断的原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TruncationReason {
    /// 仅超过行数上限。
    MaxRows,
    /// 仅超过字节数上限。
    MaxBytes,
    /// 同时超过行数与字节数上限。
    RowsAndBytes,
}

/// 体量截断统计摘要（契约 §6.4）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TruncationSummary {
    /// 截断原因。
    pub reason: TruncationReason,
    /// 截断前总行数（表格行数 / 文本行数 / JSON 条目数 / 文件条目数）。
    pub original_rows: usize,
    /// 截断后保留行数。
    pub kept_rows: usize,
    /// 截断前总字节数（UTF-8 字节）。
    pub original_bytes: usize,
    /// 截断后保留字节数（UTF-8 字节）。
    pub kept_bytes: usize,
    /// 人类与模型可读的中文统计摘要说明。
    pub message: String,
}

impl TruncationSummary {
    pub(crate) fn new(
        exceeded_rows: bool,
        exceeded_bytes: bool,
        original_rows: usize,
        kept_rows: usize,
        original_bytes: usize,
        kept_bytes: usize,
        limits: OutputLimits,
    ) -> Self {
        let reason = match (exceeded_rows, exceeded_bytes) {
            (true, true) => TruncationReason::RowsAndBytes,
            (true, false) => TruncationReason::MaxRows,
            (false, true) => TruncationReason::MaxBytes,
            (false, false) => TruncationReason::MaxBytes,
        };
        let message = format!(
            "输出已截断：原始共 {original_rows} 行 / {original_bytes} 字节，保留 {kept_rows} 行 / {kept_bytes} 字节（上限：{} 行 / {} 字节）",
            limits.max_rows(),
            limits.max_bytes()
        );
        Self {
            reason,
            original_rows,
            kept_rows,
            original_bytes,
            kept_bytes,
            message,
        }
    }
}

/// 返回不大于 `max_bytes` 且落在合法 UTF-8 字符边界上的最大字节下标，永不 panic。
pub fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

/// 将字符串按 UTF-8 字符边界安全裁剪到 `max_bytes` 以内；若发生截断，尽量附加截断标记。
pub(crate) fn truncate_utf8_with_suffix(s: &str, max_bytes: usize, suffix: &str) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    if max_bytes <= suffix.len() {
        let cut = floor_char_boundary(s, max_bytes);
        return s[..cut].to_owned();
    }
    let body_budget = max_bytes - suffix.len();
    let cut = floor_char_boundary(s, body_budget);
    let mut out = String::with_capacity(cut + suffix.len());
    out.push_str(&s[..cut]);
    out.push_str(suffix);
    out
}

/// 零堆分配计算 `serde_json` 紧凑序列化后的 UTF-8 字节长度。
pub(crate) fn json_byte_len<T: Serialize>(value: &T) -> usize {
    struct ByteCounter(usize);
    impl io::Write for ByteCounter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0 = self.0.saturating_add(buf.len());
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut counter = ByteCounter(0);
    let _ = serde_json::to_writer(&mut counter, value);
    counter.0
}

pub(crate) fn count_text_lines(text: &str) -> usize {
    if text.is_empty() {
        0
    } else {
        text.lines().count()
    }
}

/// 返回最多前 `max_lines` 行对应的字节切片（保留原换行风格，不在行中截断）。
fn slice_first_lines(text: &str, max_lines: usize) -> &str {
    if max_lines == 0 || text.is_empty() {
        return "";
    }
    let mut lines_seen = 0usize;
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            lines_seen += 1;
            if lines_seen == max_lines {
                // 不含末行后的尾随换行，避免拼接摘要时多出空行
                let end = if i > 0 && bytes[i - 1] == b'\r' {
                    i - 1
                } else {
                    i
                };
                return &text[..end];
            }
        }
        i += 1;
    }
    text
}

/// 裁剪 `OutputBody::Text`：同时遵守行数与字节数上限，保证 UTF-8 边界安全并附截断摘要。
pub(crate) fn truncate_text(
    text: String,
    already_truncated: bool,
    limits: OutputLimits,
) -> (OutputBody, bool, Option<TruncationSummary>) {
    let original_rows = count_text_lines(&text);
    let original_bytes = text.len();
    let exceeded_rows = original_rows > limits.max_rows();
    let exceeded_bytes = original_bytes > limits.max_bytes();

    if !exceeded_rows && !exceeded_bytes {
        return (
            OutputBody::Text {
                text,
                truncated: already_truncated,
            },
            already_truncated,
            None,
        );
    }

    let row_limited = if exceeded_rows {
        slice_first_lines(&text, limits.max_rows())
    } else {
        text.as_str()
    };

    // 用上界位数预估摘要尾部最大字节数，再以两段收敛保证最终 `result.len() <= max_bytes`。
    let worst_footer = format_text_footer(
        original_rows,
        original_bytes,
        original_rows,
        limits.max_bytes(),
        limits,
    );

    let (final_text, kept_rows, kept_bytes, cut_by_bytes) =
        if limits.max_bytes() > worst_footer.len() + 1 {
            let body_budget = limits.max_bytes() - worst_footer.len() - 1;
            let cut = floor_char_boundary(row_limited, body_budget);
            let kept_body = &row_limited[..cut];
            let kept_rows = count_text_lines(kept_body);
            let kept_bytes = kept_body.len();
            let footer =
                format_text_footer(original_rows, original_bytes, kept_rows, kept_bytes, limits);

            let mut combined = String::with_capacity(kept_body.len() + footer.len() + 1);
            combined.push_str(kept_body);
            if !kept_body.is_empty() && !kept_body.ends_with('\n') {
                combined.push('\n');
            }
            combined.push_str(&footer);
            debug_assert!(combined.len() <= limits.max_bytes());
            (combined, kept_rows, kept_bytes, cut < row_limited.len())
        } else {
            // 极端小字节上限时直接安全截断正文，不突破 max_bytes 且不 panic
            let cut = floor_char_boundary(row_limited, limits.max_bytes());
            let kept_body = &row_limited[..cut];
            let kept_rows = count_text_lines(kept_body);
            let kept_bytes = kept_body.len();
            (
                kept_body.to_owned(),
                kept_rows,
                kept_bytes,
                cut < row_limited.len(),
            )
        };

    let summary = TruncationSummary::new(
        exceeded_rows,
        exceeded_bytes || cut_by_bytes,
        original_rows,
        kept_rows,
        original_bytes,
        kept_bytes,
        limits,
    );

    (
        OutputBody::Text {
            text: final_text,
            truncated: true,
        },
        true,
        Some(summary),
    )
}

fn format_text_footer(
    original_rows: usize,
    original_bytes: usize,
    kept_rows: usize,
    kept_bytes: usize,
    limits: OutputLimits,
) -> String {
    format!(
        "[已截断：原始共 {original_rows} 行 / {original_bytes} 字节，保留 {kept_rows} 行 / {kept_bytes} 字节，上限 {} 行 / {} 字节]",
        limits.max_rows(),
        limits.max_bytes()
    )
}

/// 裁剪 `OutputBody::Table`：按行数与 JSON 字节上限截断，并兼容单行超大 UTF-8 单元格。
pub(crate) fn truncate_table(
    columns: Vec<String>,
    rows: Vec<Vec<Value>>,
    already_truncated: bool,
    limits: OutputLimits,
) -> (OutputBody, bool, Option<TruncationSummary>) {
    let original_rows = rows.len();
    let base_table_bytes = json_byte_len(&OutputBody::Table {
        columns: columns.clone(),
        rows: Vec::new(),
        truncated: false,
    });

    let mut original_bytes = base_table_bytes;
    let mut kept_rows_vec: Vec<Vec<Value>> = Vec::new();
    let mut kept_bytes = base_table_bytes;
    let mut exceeded_rows = false;
    let mut exceeded_bytes = false;
    let mut stopped = false;

    for (idx, row) in rows.into_iter().enumerate() {
        let row_bytes = json_byte_len(&row);
        let comma = usize::from(idx > 0);
        original_bytes = original_bytes.saturating_add(row_bytes + comma);

        if stopped {
            if idx >= limits.max_rows() {
                exceeded_rows = true;
            }
            continue;
        }

        if kept_rows_vec.len() >= limits.max_rows() {
            exceeded_rows = true;
            stopped = true;
            continue;
        }

        let kept_comma = usize::from(!kept_rows_vec.is_empty());
        let projected = kept_bytes.saturating_add(row_bytes + kept_comma);
        if projected <= limits.max_bytes() {
            kept_rows_vec.push(row);
            kept_bytes = projected;
        } else {
            exceeded_bytes = true;
            // 若首行自身即超出字节上限，在预算允许时尝试按 UTF-8 安全裁剪超大单元格，避免返回空表。
            if kept_rows_vec.is_empty() && limits.max_bytes() > base_table_bytes + 32 {
                let budget_for_row = limits.max_bytes() - base_table_bytes;
                if let Some(trimmed_row) = trim_single_row_to_budget(&row, budget_for_row) {
                    let trimmed_bytes = json_byte_len(&trimmed_row);
                    if base_table_bytes.saturating_add(trimmed_bytes) <= limits.max_bytes() {
                        kept_rows_vec.push(trimmed_row);
                        kept_bytes = base_table_bytes + trimmed_bytes;
                    }
                }
            }
            stopped = true;
        }
    }

    // 补充检查原始是否超出字节上限（例如所有行未达 max_rows 但最后几行超字节）
    if original_bytes > limits.max_bytes() {
        exceeded_bytes = true;
    }

    let did_truncate = exceeded_rows || exceeded_bytes;
    let final_truncated = already_truncated || did_truncate;
    let summary = if did_truncate {
        Some(TruncationSummary::new(
            exceeded_rows,
            exceeded_bytes,
            original_rows,
            kept_rows_vec.len(),
            original_bytes,
            kept_bytes,
            limits,
        ))
    } else {
        None
    };

    (
        OutputBody::Table {
            columns,
            rows: kept_rows_vec,
            truncated: final_truncated,
        },
        final_truncated,
        summary,
    )
}

fn trim_single_row_to_budget(row: &[Value], budget_bytes: usize) -> Option<Vec<Value>> {
    if row.is_empty() || budget_bytes < 8 {
        return None;
    }
    let per_cell_budget = (budget_bytes.saturating_sub(row.len() * 4)) / row.len();
    let cell_limit = per_cell_budget.max(16);

    let trimmed: Vec<Value> = row
        .iter()
        .map(|cell| trim_json_value_to_budget(cell, cell_limit))
        .collect();
    if json_byte_len(&trimmed) <= budget_bytes {
        Some(trimmed)
    } else {
        None
    }
}

/// 裁剪 `OutputBody::Json`：
/// - 未超限时保持原始 JSON 形状不变；
/// - 超行数（数组长度 > `max_rows`）或超字节（> `max_bytes`）时裁剪并封装带统计摘要的 JSON 结构。
pub(crate) fn truncate_json(
    value: Value,
    limits: OutputLimits,
) -> (OutputBody, bool, Option<TruncationSummary>) {
    let original_bytes = json_byte_len(&value);
    let (original_rows, has_oversized_array) = inspect_json_row_count(&value, limits.max_rows());
    let exceeded_rows = has_oversized_array;
    let exceeded_bytes = original_bytes > limits.max_bytes();

    if !exceeded_rows && !exceeded_bytes {
        return (OutputBody::Json { value }, false, None);
    }

    // 预留外层摘要信封预算，再裁剪 data；确保最终整体 JSON 长度受 max_bytes 约束。
    let worst_summary = TruncationSummary::new(
        exceeded_rows,
        exceeded_bytes,
        original_rows,
        original_rows,
        original_bytes,
        limits.max_bytes(),
        limits,
    );
    let envelope_overhead = json_byte_len(&serde_json::json!({
        "truncated": true,
        "summary": worst_summary.message,
        "original_rows": original_rows,
        "kept_rows": original_rows,
        "original_bytes": original_bytes,
        "kept_bytes": limits.max_bytes(),
        "data": null
    }));

    if limits.max_bytes() <= envelope_overhead + 16 {
        // 极端小字节上限：退化为 UTF-8 安全截断字符串，保证不超限且不 panic
        let raw = serde_json::to_string(&value).unwrap_or_default();
        let max_str = limits.max_bytes().saturating_sub(2);
        let safe_str = truncate_json_string_to_wire_budget(&raw, max_str);
        let out_val = Value::String(safe_str);
        let kept_bytes = json_byte_len(&out_val);
        let summary = TruncationSummary::new(
            exceeded_rows,
            true,
            original_rows,
            0,
            original_bytes,
            kept_bytes,
            limits,
        );
        return (OutputBody::Json { value: out_val }, true, Some(summary));
    }

    let data_budget = limits.max_bytes() - envelope_overhead;
    let (trimmed_data, mut kept_rows) = trim_json_root(&value, limits.max_rows(), data_budget);
    if matches!(&value, Value::Object(_)) && exceeded_rows {
        kept_rows = max_nested_array_len(&trimmed_data, 0);
    }
    let kept_bytes = json_byte_len(&trimmed_data);
    let cut_by_bytes = exceeded_bytes
        || (matches!(&value, Value::Array(_)) && kept_rows < original_rows.min(limits.max_rows()));

    let summary = TruncationSummary::new(
        exceeded_rows,
        cut_by_bytes,
        original_rows,
        kept_rows,
        original_bytes,
        kept_bytes,
        limits,
    );

    let wrapped = serde_json::json!({
        "truncated": true,
        "summary": summary.message,
        "original_rows": summary.original_rows,
        "kept_rows": summary.kept_rows,
        "original_bytes": summary.original_bytes,
        "kept_bytes": summary.kept_bytes,
        "data": trimmed_data,
    });

    (OutputBody::Json { value: wrapped }, true, Some(summary))
}

fn inspect_json_row_count(value: &Value, max_rows: usize) -> (usize, bool) {
    match value {
        Value::Array(items) => {
            let mut max_len = items.len();
            let mut over = items.len() > max_rows;
            for item in items.iter().take(max_rows) {
                let (sub_rows, sub_over) = inspect_nested_arrays(item, max_rows, 1);
                if sub_over {
                    over = true;
                    max_len = max_len.max(sub_rows);
                }
            }
            (max_len, over)
        }
        Value::Object(map) => {
            let mut max_nested = 0usize;
            let mut over = false;
            for v in map.values() {
                let (sub_rows, sub_over) = inspect_nested_arrays(v, max_rows, 1);
                if sub_over {
                    over = true;
                    max_nested = max_nested.max(sub_rows);
                }
            }
            if over { (max_nested, true) } else { (1, false) }
        }
        _ => (1, false),
    }
}

fn max_nested_array_len(value: &Value, depth: usize) -> usize {
    if depth >= 32 {
        return 0;
    }
    match value {
        Value::Array(items) => {
            let mut max_len = items.len();
            for item in items {
                max_len = max_len.max(max_nested_array_len(item, depth + 1));
            }
            max_len
        }
        Value::Object(map) => map
            .values()
            .map(|v| max_nested_array_len(v, depth + 1))
            .max()
            .unwrap_or(0),
        _ => 0,
    }
}

fn inspect_nested_arrays(value: &Value, max_rows: usize, depth: usize) -> (usize, bool) {
    if depth >= 32 {
        return (0, false);
    }
    match value {
        Value::Array(items) => {
            let mut max_len = items.len();
            let mut over = items.len() > max_rows;
            for item in items.iter().take(max_rows) {
                let (sub_rows, sub_over) = inspect_nested_arrays(item, max_rows, depth + 1);
                if sub_over {
                    over = true;
                    max_len = max_len.max(sub_rows);
                }
            }
            (max_len, over)
        }
        Value::Object(map) => {
            let mut max_len = 0usize;
            let mut over = false;
            for v in map.values() {
                let (sub_rows, sub_over) = inspect_nested_arrays(v, max_rows, depth + 1);
                if sub_over {
                    over = true;
                    max_len = max_len.max(sub_rows);
                }
            }
            (max_len, over)
        }
        _ => (0, false),
    }
}

fn trim_json_root(value: &Value, max_rows: usize, budget: usize) -> (Value, usize) {
    match value {
        Value::Array(items) => {
            let mut kept = Vec::new();
            let mut used = 2usize; // `[]`
            for item in items.iter().take(max_rows) {
                let capped = cap_nested_arrays(item, max_rows, 1);
                let item_bytes = json_byte_len(&capped);
                let comma = usize::from(!kept.is_empty());
                if used + item_bytes + comma <= budget {
                    kept.push(capped);
                    used += item_bytes + comma;
                } else {
                    if kept.is_empty() && budget > 16 {
                        let trimmed_item = trim_json_value_to_budget(&capped, budget - 2);
                        if json_byte_len(&trimmed_item) + 2 <= budget {
                            kept.push(trimmed_item);
                        }
                    }
                    break;
                }
            }
            let count = kept.len();
            (Value::Array(kept), count)
        }
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            let mut used = 2usize; // `{}`
            for (k, v) in map {
                let capped = cap_nested_arrays(v, max_rows, 1);
                let key_overhead = json_byte_len(k) + 1 + usize::from(!out.is_empty());
                let val_bytes = json_byte_len(&capped);
                if used + key_overhead + val_bytes <= budget {
                    out.insert(k.clone(), capped);
                    used += key_overhead + val_bytes;
                } else if used + key_overhead + 16 <= budget {
                    let rem = budget - used - key_overhead;
                    let trimmed = trim_json_value_to_budget(&capped, rem);
                    let trimmed_bytes = json_byte_len(&trimmed);
                    if used + key_overhead + trimmed_bytes <= budget {
                        out.insert(k.clone(), trimmed);
                    }
                    break;
                } else {
                    break;
                }
            }
            let kept_rows = if out.is_empty() { 0 } else { 1 };
            (Value::Object(out), kept_rows)
        }
        Value::String(s) => {
            let trimmed = truncate_json_string_to_wire_budget(s, budget.saturating_sub(2));
            (Value::String(trimmed), 1)
        }
        other => (other.clone(), 1),
    }
}

fn cap_nested_arrays(value: &Value, max_rows: usize, depth: usize) -> Value {
    if depth >= 32 {
        return Value::String("[已截断:嵌套过深]".to_owned());
    }
    match value {
        Value::Array(items) => Value::Array(
            items
                .iter()
                .take(max_rows)
                .map(|v| cap_nested_arrays(v, max_rows, depth + 1))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.clone(), cap_nested_arrays(v, max_rows, depth + 1));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn trim_json_value_to_budget(value: &Value, budget: usize) -> Value {
    if json_byte_len(value) <= budget {
        return value.clone();
    }
    match value {
        Value::String(s) => {
            let trimmed = truncate_json_string_to_wire_budget(s, budget.saturating_sub(2));
            Value::String(trimmed)
        }
        Value::Array(items) => {
            let mut out = Vec::new();
            let mut used = 2usize;
            for item in items {
                let comma = usize::from(!out.is_empty());
                if used + comma + 4 > budget {
                    break;
                }
                let rem = budget - used - comma;
                let trimmed = trim_json_value_to_budget(item, rem);
                let sz = json_byte_len(&trimmed);
                if used + comma + sz <= budget {
                    out.push(trimmed);
                    used += comma + sz;
                } else {
                    break;
                }
            }
            Value::Array(out)
        }
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            let mut used = 2usize;
            for (k, v) in map {
                let overhead = json_byte_len(k) + 1 + usize::from(!out.is_empty());
                if used + overhead + 4 > budget {
                    break;
                }
                let rem = budget - used - overhead;
                let trimmed = trim_json_value_to_budget(v, rem);
                let sz = json_byte_len(&trimmed);
                if used + overhead + sz <= budget {
                    out.insert(k.clone(), trimmed);
                    used += overhead + sz;
                } else {
                    break;
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// 将字符串按 UTF-8 字符边界裁剪，确保其作为 JSON 字符串序列化后的内部字节数 ≤ `inner_budget`
/// （处理转义字符如 `\"` / `\\` / `\n` 导致的字节膨胀）。
fn truncate_json_string_to_wire_budget(s: &str, inner_budget: usize) -> String {
    let mut target = inner_budget;
    loop {
        let candidate = truncate_utf8_with_suffix(s, target, CELL_TRUNCATION_SUFFIX);
        let wire_inner = json_byte_len(&candidate).saturating_sub(2);
        if wire_inner <= inner_budget || target == 0 {
            return candidate;
        }
        let overflow = wire_inner - inner_budget;
        target = target.saturating_sub(overflow.max(1));
    }
}

/// 裁剪 `OutputBody::FileList`：按条目数（`max_rows`）与 JSON 字节上限（`max_bytes`）截断。
pub(crate) fn truncate_file_list(
    entries: Vec<FileEntry>,
    limits: OutputLimits,
) -> (OutputBody, bool, Option<TruncationSummary>) {
    let original_rows = entries.len();
    let base_bytes = json_byte_len(&OutputBody::FileList {
        entries: Vec::new(),
    });
    let mut original_bytes = base_bytes;
    let mut kept = Vec::new();
    let mut kept_bytes = base_bytes;
    let mut exceeded_rows = false;
    let mut exceeded_bytes = false;
    let mut stopped = false;

    for (idx, entry) in entries.into_iter().enumerate() {
        let entry_bytes = json_byte_len(&entry);
        let comma = usize::from(idx > 0);
        original_bytes = original_bytes.saturating_add(entry_bytes + comma);

        if stopped {
            if idx >= limits.max_rows() {
                exceeded_rows = true;
            }
            continue;
        }

        if kept.len() >= limits.max_rows() {
            exceeded_rows = true;
            stopped = true;
            continue;
        }

        let kept_comma = usize::from(!kept.is_empty());
        let projected = kept_bytes.saturating_add(entry_bytes + kept_comma);
        if projected <= limits.max_bytes() {
            kept.push(entry);
            kept_bytes = projected;
        } else {
            exceeded_bytes = true;
            stopped = true;
        }
    }

    if original_bytes > limits.max_bytes() {
        exceeded_bytes = true;
    }

    let did_truncate = exceeded_rows || exceeded_bytes;
    let summary = if did_truncate {
        Some(TruncationSummary::new(
            exceeded_rows,
            exceeded_bytes,
            original_rows,
            kept.len(),
            original_bytes,
            kept_bytes,
            limits,
        ))
    } else {
        None
    };

    (
        OutputBody::FileList { entries: kept },
        did_truncate,
        summary,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_limits_rejects_zero_and_hard_cap_overflow() {
        assert_eq!(
            OutputLimits::new(0, DEFAULT_MAX_BYTES),
            Err(RedactError::InvalidRowLimit {
                got: 0,
                max_allowed: HARD_MAX_ROWS,
            })
        );
        assert_eq!(
            OutputLimits::new(HARD_MAX_ROWS + 1, DEFAULT_MAX_BYTES),
            Err(RedactError::InvalidRowLimit {
                got: HARD_MAX_ROWS + 1,
                max_allowed: HARD_MAX_ROWS,
            })
        );
        assert_eq!(
            OutputLimits::new(DEFAULT_MAX_ROWS, 0),
            Err(RedactError::InvalidByteLimit {
                got: 0,
                max_allowed: HARD_MAX_BYTES,
            })
        );
        assert_eq!(
            OutputLimits::new(DEFAULT_MAX_ROWS, HARD_MAX_BYTES + 1),
            Err(RedactError::InvalidByteLimit {
                got: HARD_MAX_BYTES + 1,
                max_allowed: HARD_MAX_BYTES,
            })
        );

        let invalid_json = format!(
            r#"{{"max_rows": {}, "max_bytes": 1024}}"#,
            HARD_MAX_ROWS + 1
        );
        assert!(serde_json::from_str::<OutputLimits>(&invalid_json).is_err());
    }

    #[test]
    fn floor_char_boundary_never_panics_on_multibyte_utf8() {
        let sample = "Aé中🚀B字😀end";
        for byte_limit in 0..=sample.len() + 5 {
            let cut = floor_char_boundary(sample, byte_limit);
            assert!(cut <= byte_limit);
            assert!(sample.is_char_boundary(cut));
            let _ = &sample[..cut];
        }
    }
}
