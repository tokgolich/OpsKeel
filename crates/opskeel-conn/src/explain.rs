//! 三引擎只读 `EXPLAIN` 语句构造、按方言单语句词法校验与 `estimated_rows` 解析器。
//!
//! 安全约束（ADR-001 §2.3）：
//! - 严禁下发 `EXPLAIN ANALYZE` / `EXPLAIN ANALYSE`（PostgreSQL / MySQL 8 中会真实执行目标语句并产生写副作用）；
//! - 全部词法与注释扫描均显式感知 [`DbEngine`]：
//!   - 块注释嵌套 `/* /* */ */` **仅在 PostgreSQL** 生效，SQLite / MySQL 遇到首个 `*/` 即闭合；
//!   - `#` 行注释 **仅在 MySQL** 生效（PostgreSQL 中 `#` 为运算符）；
//!   - MySQL 可执行版本注释 `/*!...*/` 绝不按无害注释跳过，防止 `EXPLAIN /*!80018 ANALYZE */` 绕过；
//!   - `EXPLAIN (...)` 括号匹配按方言词法扫描，封堵 `EXPLAIN (/* ) */ ANALYZE)` 与未闭合注释绕过；
//! - 按方言区分单引号反斜杠转义（SQLite 与标准 PostgreSQL 不把 `\'` 当转义，仅 PG `E'...'`
//!   与 MySQL 支持反斜杠转义），封堵多语句分号逃逸；
//! - 估算行数解析以“宁可返回 `None` 绝不伪造”为原则。

use serde_json::Value;

use crate::error::ConnError;
use crate::types::{DbEngine, ExplainFormat, QueryColumn};

/// 按方言校验并清理待执行单条 SQL：禁止空 SQL、未闭合块注释与多条语句，返回单语句文本。
pub(crate) fn ensure_single_statement(engine: DbEngine, sql: &str) -> Result<String, ConnError> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Err(ConnError::InvalidInput {
            detail: "SQL 不能为空".into(),
        });
    }

    let statements = split_sql_statements(engine, trimmed)?;
    if statements.is_empty() {
        return Err(ConnError::InvalidInput {
            detail: "SQL 不包含有效语句".into(),
        });
    }
    if statements.len() > 1 {
        return Err(ConnError::InvalidInput {
            detail: "只读执行原语仅允许单条 SQL 语句，已拒绝多语句输入".into(),
        });
    }

    Ok(statements[0].to_owned())
}

/// 判断单条 MySQL 语句在遇到预处理协议 1295（`ER_UNSUPPORTED_PS`）时是否允许回退文本协议：
/// 仅限不含 `;`、不含 MySQL 可执行版本注释 `/*!`、注释合法闭合，且以 `SHOW`/`DESCRIBE`/`DESC`
/// 或通过安全校验的只读 `EXPLAIN` 开头的单语句。
pub(crate) fn is_safe_mysql_text_protocol_fallback(sql: &str) -> bool {
    if sql.contains(';') || sql.contains("/*!") {
        return false;
    }
    let Ok(body) = skip_ws_and_comments(DbEngine::Mysql, sql) else {
        return false;
    };
    let upper = body.to_ascii_uppercase();
    starts_with_keyword(&upper, "SHOW")
        || starts_with_keyword(&upper, "DESCRIBE")
        || starts_with_keyword(&upper, "DESC")
        || (starts_with_keyword(&upper, "EXPLAIN")
            && strip_safe_explain_prefix(DbEngine::Mysql, body).is_ok())
}

/// 为指定引擎构造安全的只读 `EXPLAIN` SQL（绝不含 `ANALYZE` / `ANALYSE`）。
pub(crate) fn build_explain_sql(engine: DbEngine, sql: &str) -> Result<String, ConnError> {
    let single = ensure_single_statement(engine, sql)?;
    let target = strip_safe_explain_prefix(engine, &single)?;

    let explain_sql = match engine {
        DbEngine::Sqlite => format!("EXPLAIN QUERY PLAN {target}"),
        DbEngine::Mysql => format!("EXPLAIN FORMAT=JSON {target}"),
        DbEngine::Postgres => format!("EXPLAIN (FORMAT JSON) {target}"),
    };
    Ok(explain_sql)
}

/// 为 MySQL 构造降级表格版 `EXPLAIN <sql>`（当某些语句或旧版服务端不支持 `FORMAT=JSON` 时使用）。
pub(crate) fn build_mysql_fallback_explain_sql(sql: &str) -> Result<String, ConnError> {
    let single = ensure_single_statement(DbEngine::Mysql, sql)?;
    let target = strip_safe_explain_prefix(DbEngine::Mysql, &single)?;
    Ok(format!("EXPLAIN {target}"))
}

/// 扫描并跳过位于 `input[0..]` 的一段常规块注释 `/* ... */`，返回闭合 `*/` 之后的字节偏移。
///
/// - 仅在 `DbEngine::Postgres` 下支持嵌套块注释；SQLite 与 MySQL 遇首个 `*/` 立即闭合；
/// - 遇未闭合块注释返回 `InvalidInput`（绝不默默吞掉尾部语句）。
fn scan_block_comment_end(
    engine: DbEngine,
    bytes: &[u8],
    start: usize,
) -> Result<usize, ConnError> {
    let nested = engine == DbEngine::Postgres;
    let len = bytes.len();
    let mut i = start + 2;
    let mut depth = 1usize;

    while i + 1 < len {
        if nested && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            depth += 1;
            i += 2;
        } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
            depth -= 1;
            i += 2;
            if depth == 0 {
                return Ok(i);
            }
        } else {
            i += 1;
        }
    }

    Err(ConnError::InvalidInput {
        detail: "SQL 包含未闭合的块注释".into(),
    })
}

/// 判断 `bytes[i..]` 是否为 MySQL 可执行版本注释 `/*!...*/`（在 MySQL 中会实际执行，绝非无害注释）。
fn is_mysql_executable_comment(engine: DbEngine, bytes: &[u8], i: usize) -> bool {
    engine == DbEngine::Mysql
        && i + 2 < bytes.len()
        && bytes[i] == b'/'
        && bytes[i + 1] == b'*'
        && bytes[i + 2] == b'!'
}

/// 按方言跳过开头的全部空白与无害 SQL 注释（`-- ...`、仅 MySQL 的 `# ...`、常规 `/* ... */`）。
///
/// - MySQL 可执行版本注释 `/*!...*/` 不会被跳过，而是作为有效 SQL 正文保留；
/// - 遇未闭合块注释立即报错。
pub(crate) fn skip_ws_and_comments(engine: DbEngine, mut input: &str) -> Result<&str, ConnError> {
    loop {
        input = input.trim_start();
        let bytes = input.as_bytes();
        if bytes.len() >= 2 && bytes[0] == b'-' && bytes[1] == b'-' {
            match input.find('\n') {
                Some(nl) => input = &input[nl + 1..],
                None => return Ok(""),
            }
            continue;
        }
        if engine == DbEngine::Mysql && bytes.first() == Some(&b'#') {
            match input.find('\n') {
                Some(nl) => input = &input[nl + 1..],
                None => return Ok(""),
            }
            continue;
        }
        if bytes.len() >= 2 && bytes[0] == b'/' && bytes[1] == b'*' {
            if is_mysql_executable_comment(engine, bytes, 0) {
                return Ok(input);
            }
            let end = scan_block_comment_end(engine, bytes, 0)?;
            input = &input[end..];
            continue;
        }
        return Ok(input);
    }
}

/// 扫描以 `(` 开头的选项块，跳过字符串、标识符与按方言注释，找到匹配的闭合 `)` 字节索引。
fn find_matching_paren(engine: DbEngine, input: &str) -> Result<usize, ConnError> {
    let bytes = input.as_bytes();
    if bytes.first() != Some(&b'(') {
        return Err(ConnError::InvalidInput {
            detail: "EXPLAIN 选项缺少起始括号".into(),
        });
    }

    let len = bytes.len();
    let mut i = 1;
    let mut paren_depth = 1usize;

    while i < len {
        match bytes[i] {
            b'(' => {
                paren_depth += 1;
                i += 1;
            }
            b')' => {
                paren_depth -= 1;
                if paren_depth == 0 {
                    return Ok(i);
                }
                i += 1;
            }
            b'\'' | b'"' | b'`' => {
                i = scan_quoted_end(engine, bytes, i)?;
            }
            b'-' if i + 1 < len && bytes[i + 1] == b'-' => {
                i += 2;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'#' if engine == DbEngine::Mysql => {
                i += 1;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'*' => {
                if is_mysql_executable_comment(engine, bytes, i) {
                    // MySQL 可执行注释内部内容视为正常语法继续扫描，不跳过其中的关键字或括号。
                    i += 3;
                    while i < len && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                } else {
                    i = scan_block_comment_end(engine, bytes, i)?;
                }
            }
            b'$' if engine == DbEngine::Postgres => {
                if let Some(tag_len) = match_dollar_quote_tag(&bytes[i..]) {
                    let tag = &bytes[i..i + tag_len];
                    i += tag_len;
                    while i + tag_len <= len && &bytes[i..i + tag_len] != tag {
                        i += 1;
                    }
                    if i + tag_len <= len {
                        i += tag_len;
                    } else {
                        return Err(ConnError::InvalidInput {
                            detail: "EXPLAIN 选项包含未闭合的美元引号".into(),
                        });
                    }
                } else {
                    i += 1;
                }
            }
            _ => {
                i += 1;
            }
        }
    }

    Err(ConnError::InvalidInput {
        detail: "EXPLAIN 选项括号未闭合".into(),
    })
}

/// 按方言剥离片段内的无害注释（MySQL 可执行注释 `/*!...*/` 剥离壳体保留正文），便于安全检测 `ANALYZE`/`ANALYSE`。
fn strip_comments_in_segment(engine: DbEngine, segment: &str) -> Result<String, ConnError> {
    let bytes = segment.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        if i + 1 < len && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            out.push(' ');
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
        } else if engine == DbEngine::Mysql && bytes[i] == b'#' {
            out.push(' ');
            i += 1;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
        } else if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            if is_mysql_executable_comment(engine, bytes, i) {
                out.push(' ');
                i += 3;
                while i < len && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            } else {
                out.push(' ');
                i = scan_block_comment_end(engine, bytes, i)?;
            }
        } else if engine == DbEngine::Mysql
            && i + 1 < len
            && bytes[i] == b'*'
            && bytes[i + 1] == b'/'
        {
            out.push(' ');
            i += 2;
        } else {
            let ch = segment[i..].chars().next().expect("valid utf-8 boundary");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Ok(out)
}

fn is_analyze_keyword(upper_text: &str) -> bool {
    starts_with_keyword(upper_text, "ANALYZE") || starts_with_keyword(upper_text, "ANALYSE")
}

fn contains_analyze_keyword(upper_text: &str) -> bool {
    contains_keyword(upper_text, "ANALYZE") || contains_keyword(upper_text, "ANALYSE")
}

/// 剥离调用方可能已经传入的安全 `EXPLAIN` 前缀；若检测到任何形式的 `ANALYZE` / `ANALYSE`
/// 或 MySQL 可执行版本注释选项，立即拒绝。
fn strip_safe_explain_prefix(engine: DbEngine, sql: &str) -> Result<&str, ConnError> {
    let mut current = skip_ws_and_comments(engine, sql)?;

    loop {
        let upper = current.to_ascii_uppercase();
        if !starts_with_keyword(&upper, "EXPLAIN") {
            // 兜底拦截：防止调用方传入无 `EXPLAIN` 前缀的 `ANALYZE ...`、`ANALYSE ...`、
            // `/* c */ ANALYZE ...`、`/*!80018 ANALYZE */ ...` 或 `FORMAT=... ANALYZE ...`，
            // 在拼接 `EXPLAIN <target>`（尤其是 MySQL 降级路径）后意外执行 `EXPLAIN ANALYZE`。
            if is_analyze_keyword(&upper) {
                return Err(ConnError::InvalidInput {
                    detail: "explain_readonly 禁止对 ANALYZE/ANALYSE 语句构造或执行 EXPLAIN".into(),
                });
            }
            if engine == DbEngine::Mysql && current.starts_with("/*!") {
                return Err(ConnError::InvalidInput {
                    detail: "explain_readonly 禁止以 MySQL 可执行版本注释开头构造 EXPLAIN".into(),
                });
            }
            if starts_with_keyword(&upper, "FORMAT") {
                let after_format = skip_ws_and_comments(engine, &current["FORMAT".len()..])?;
                if after_format.starts_with('=') {
                    return Err(ConnError::InvalidInput {
                        detail: "explain_readonly 禁止传入裸 EXPLAIN FORMAT=... 选项片段".into(),
                    });
                }
            }
            if current.starts_with('(') {
                let close_idx = find_matching_paren(engine, current)?;
                let inner_clean =
                    strip_comments_in_segment(engine, &current[1..close_idx])?.to_ascii_uppercase();
                let looks_like_subquery = starts_with_keyword(inner_clean.trim_start(), "SELECT")
                    || starts_with_keyword(inner_clean.trim_start(), "WITH")
                    || starts_with_keyword(inner_clean.trim_start(), "VALUES")
                    || starts_with_keyword(inner_clean.trim_start(), "TABLE");
                if !looks_like_subquery && contains_analyze_keyword(&inner_clean) {
                    return Err(ConnError::InvalidInput {
                        detail: "explain_readonly 禁止传入包含 ANALYZE/ANALYSE 的选项括号片段"
                            .into(),
                    });
                }
            }
            return Ok(current);
        }

        let rest = skip_ws_and_comments(engine, &current["EXPLAIN".len()..])?;
        if rest.is_empty() {
            return Err(ConnError::InvalidInput {
                detail: "EXPLAIN 后缺少目标 SQL 语句".into(),
            });
        }

        // MySQL 可执行版本注释跟在 EXPLAIN 之后可能藏有 `/*!80018 ANALYZE */`，直接拒绝。
        if engine == DbEngine::Mysql && rest.starts_with("/*!") {
            return Err(ConnError::InvalidInput {
                detail: "explain_readonly 禁止在 EXPLAIN 中使用 MySQL 可执行版本注释".into(),
            });
        }

        let rest_upper = rest.to_ascii_uppercase();
        // 显式拦截 `EXPLAIN ANALYZE` / `EXPLAIN ANALYSE`（PostgreSQL 支持英式拼写）。
        if is_analyze_keyword(&rest_upper) {
            return Err(ConnError::InvalidInput {
                detail: "explain_readonly 禁止执行可能触发写副作用的 EXPLAIN ANALYZE/ANALYSE"
                    .into(),
            });
        }

        if rest.starts_with('(') {
            let close_idx = find_matching_paren(engine, rest)?;
            let opts_clean =
                strip_comments_in_segment(engine, &rest[1..close_idx])?.to_ascii_uppercase();
            if contains_analyze_keyword(&opts_clean) {
                return Err(ConnError::InvalidInput {
                    detail: "explain_readonly 禁止执行包含 ANALYZE/ANALYSE 选项的 EXPLAIN".into(),
                });
            }
            let inner = skip_ws_and_comments(engine, &rest[close_idx + 1..])?;
            if inner.is_empty() {
                return Err(ConnError::InvalidInput {
                    detail: "EXPLAIN 后缺少目标 SQL 语句".into(),
                });
            }
            current = inner;
            continue;
        }

        // 处理 `EXPLAIN QUERY PLAN <stmt>`。
        if starts_with_keyword(&rest_upper, "QUERY") {
            let after_query = skip_ws_and_comments(engine, &rest["QUERY".len()..])?;
            let after_query_upper = after_query.to_ascii_uppercase();
            if starts_with_keyword(&after_query_upper, "PLAN") {
                let inner = skip_ws_and_comments(engine, &after_query["PLAN".len()..])?;
                if inner.is_empty() {
                    return Err(ConnError::InvalidInput {
                        detail: "EXPLAIN QUERY PLAN 后缺少目标 SQL 语句".into(),
                    });
                }
                current = inner;
                continue;
            }
        }

        // 处理 `EXPLAIN FORMAT=JSON <stmt>` / `EXPLAIN FORMAT = TRADITIONAL <stmt>`。
        if starts_with_keyword(&rest_upper, "FORMAT") {
            let after_format = skip_ws_and_comments(engine, &rest["FORMAT".len()..])?;
            if let Some(after_eq) = after_format.strip_prefix('=') {
                let after_eq = skip_ws_and_comments(engine, after_eq)?;
                let fmt_len = after_eq
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(after_eq.len());
                let inner = skip_ws_and_comments(engine, &after_eq[fmt_len..])?;
                if inner.is_empty() {
                    return Err(ConnError::InvalidInput {
                        detail: "EXPLAIN FORMAT=... 后缺少目标 SQL 语句".into(),
                    });
                }
                if (engine == DbEngine::Mysql && inner.starts_with("/*!"))
                    || is_analyze_keyword(&inner.to_ascii_uppercase())
                {
                    return Err(ConnError::InvalidInput {
                        detail:
                            "explain_readonly 禁止执行可能触发写副作用的 EXPLAIN ANALYZE/ANALYSE"
                                .into(),
                    });
                }
                current = inner;
                continue;
            }
        }

        current = rest;
    }
}

fn starts_with_keyword(upper_text: &str, keyword: &str) -> bool {
    if !upper_text.starts_with(keyword) {
        return false;
    }
    match upper_text.as_bytes().get(keyword.len()) {
        None => true,
        Some(&b) => !(b.is_ascii_alphanumeric() || b == b'_'),
    }
}

fn contains_keyword(upper_text: &str, keyword: &str) -> bool {
    let bytes = upper_text.as_bytes();
    let klen = keyword.len();
    let mut start = 0;
    while let Some(pos) = upper_text[start..].find(keyword) {
        let idx = start + pos;
        let left_ok =
            idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
        let right_idx = idx + klen;
        let right_ok = right_idx >= bytes.len()
            || !(bytes[right_idx].is_ascii_alphanumeric() || bytes[right_idx] == b'_');
        if left_ok && right_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

/// 从三引擎执行计划结果中格式化展示文本并解析可选 `estimated_rows`。
pub(crate) fn parse_explain_output(
    engine: DbEngine,
    format: ExplainFormat,
    columns: &[QueryColumn],
    rows: &[Vec<Value>],
) -> (String, Option<u64>) {
    match (engine, format) {
        (DbEngine::Postgres, ExplainFormat::Json) => parse_postgres_explain_json(rows),
        (DbEngine::Mysql, ExplainFormat::Json) => parse_mysql_explain_json(rows),
        (DbEngine::Mysql, ExplainFormat::Table) => parse_mysql_explain_table(columns, rows),
        (DbEngine::Sqlite, _) => parse_sqlite_explain_table(columns, rows),
        _ => (format_rows_as_text(columns, rows), None),
    }
}

fn parse_postgres_explain_json(rows: &[Vec<Value>]) -> (String, Option<u64>) {
    let json_val = extract_first_json_value(rows);
    let raw_text = match &json_val {
        Some(v) => serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string()),
        None => format_rows_as_text(&[], rows),
    };
    let estimated = json_val.as_ref().and_then(extract_pg_plan_rows);
    (raw_text, estimated)
}

/// 从 PostgreSQL `EXPLAIN (FORMAT JSON)` 提取预估行数。
///
/// PostgreSQL 对 `UPDATE`/`DELETE` 的顶层节点常为 `ModifyTable`（其 `Plan Rows` 为 0，实际待改行数
/// 位于其子扫描节点 `Plans` 中），因此遇到 `ModifyTable` 且顶层 `Plan Rows == 0` 时累加子计划的
/// `Plan Rows`。
pub(crate) fn extract_pg_plan_rows(val: &Value) -> Option<u64> {
    let root_obj = match val {
        Value::Array(items) => items.first()?.as_object()?,
        Value::Object(map) => map,
        _ => return None,
    };
    let plan = root_obj.get("Plan")?.as_object()?;
    let node_type = plan.get("Node Type").and_then(Value::as_str).unwrap_or("");
    let top_rows = plan.get("Plan Rows").and_then(json_to_u64);

    if node_type.eq_ignore_ascii_case("ModifyTable")
        && top_rows.unwrap_or(0) == 0
        && let Some(children) = plan.get("Plans").and_then(Value::as_array)
    {
        let mut sum: u64 = 0;
        let mut found = false;
        for child in children {
            if let Some(r) = child.get("Plan Rows").and_then(json_to_u64) {
                sum = sum.saturating_add(r);
                found = true;
            }
        }
        if found {
            return Some(sum);
        }
    }

    top_rows
}

fn parse_mysql_explain_json(rows: &[Vec<Value>]) -> (String, Option<u64>) {
    let json_val = extract_first_json_value(rows);
    let raw_text = match &json_val {
        Some(v) => serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string()),
        None => format_rows_as_text(&[], rows),
    };
    let estimated = json_val.as_ref().and_then(extract_mysql_json_rows);
    (raw_text, estimated)
}

/// 从 MySQL `EXPLAIN FORMAT=JSON` 递归提取预估扫描/产出行数。
pub(crate) fn extract_mysql_json_rows(val: &Value) -> Option<u64> {
    let mut best: Option<u64> = None;
    collect_mysql_rows(val, &mut best);
    best
}

fn collect_mysql_rows(val: &Value, best: &mut Option<u64>) {
    match val {
        Value::Object(map) => {
            for key in ["rows_examined_per_scan", "rows_produced_per_join", "rows"] {
                if let Some(n) = map.get(key).and_then(json_to_u64) {
                    *best = Some(best.map_or(n, |cur| cur.max(n)));
                }
            }
            for child in map.values() {
                collect_mysql_rows(child, best);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_mysql_rows(item, best);
            }
        }
        _ => {}
    }
}

fn parse_mysql_explain_table(
    columns: &[QueryColumn],
    rows: &[Vec<Value>],
) -> (String, Option<u64>) {
    let raw_text = format_rows_as_text(columns, rows);
    let rows_col_idx = columns
        .iter()
        .position(|c| c.name.eq_ignore_ascii_case("rows"));
    let estimated = rows_col_idx.and_then(|idx| {
        rows.iter()
            .filter_map(|r| r.get(idx).and_then(json_to_u64))
            .max()
    });
    (raw_text, estimated)
}

fn parse_sqlite_explain_table(
    columns: &[QueryColumn],
    rows: &[Vec<Value>],
) -> (String, Option<u64>) {
    let detail_idx = columns
        .iter()
        .position(|c| c.name.eq_ignore_ascii_case("detail"))
        .or_else(|| columns.len().checked_sub(1));

    let mut lines = Vec::with_capacity(rows.len());
    let mut estimated: Option<u64> = None;

    for row in rows {
        if let Some(idx) = detail_idx
            && let Some(Value::String(detail)) = row.get(idx)
        {
            lines.push(detail.clone());
            if let Some(n) = extract_sqlite_approx_rows(detail) {
                estimated = Some(estimated.map_or(n, |cur| cur.max(n)));
            }
            continue;
        }
        lines.push(
            row.iter()
                .map(value_compact_string)
                .collect::<Vec<_>>()
                .join(" | "),
        );
    }

    (lines.join("\n"), estimated)
}

/// 解析 SQLite `EXPLAIN QUERY PLAN` 文本中可选出现的 `(~1234 rows)` / `(~1 row)` 估算片段。
fn extract_sqlite_approx_rows(detail: &str) -> Option<u64> {
    let mut cursor = 0;
    while let Some(pos) = detail[cursor..].find("(~") {
        let num_start = cursor + pos + 2;
        let rest = &detail[num_start..];
        let digits_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits_len > 0 {
            let after_digits = rest[digits_len..].trim_start();
            if after_digits.to_ascii_lowercase().starts_with("row")
                && let Ok(n) = rest[..digits_len].parse::<u64>()
            {
                return Some(n);
            }
        }
        cursor = num_start;
    }
    None
}

fn extract_first_json_value(rows: &[Vec<Value>]) -> Option<Value> {
    let first_cell = rows.first()?.first()?;
    match first_cell {
        Value::String(s) => serde_json::from_str::<Value>(s).ok(),
        other => Some(other.clone()),
    }
}

fn json_to_u64(v: &Value) -> Option<u64> {
    if let Some(u) = v.as_u64() {
        return Some(u);
    }
    if let Some(i) = v.as_i64()
        && i >= 0
    {
        return Some(i as u64);
    }
    if let Some(f) = v.as_f64()
        && f.is_finite()
        && f >= 0.0
    {
        return Some(f.round() as u64);
    }
    if let Some(s) = v.as_str() {
        return s.trim().parse::<u64>().ok();
    }
    None
}

fn format_rows_as_text(columns: &[QueryColumn], rows: &[Vec<Value>]) -> String {
    let mut lines = Vec::with_capacity(rows.len() + 1);
    if !columns.is_empty() {
        lines.push(
            columns
                .iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>()
                .join(" | "),
        );
    }
    for row in rows {
        lines.push(
            row.iter()
                .map(value_compact_string)
                .collect::<Vec<_>>()
                .join(" | "),
        );
    }
    lines.join("\n")
}

fn value_compact_string(v: &Value) -> String {
    match v {
        Value::Null => "NULL".into(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn scan_quoted_end(engine: DbEngine, bytes: &[u8], start: usize) -> Result<usize, ConnError> {
    let quote = bytes[start];
    let allow_backslash = if quote == b'\'' {
        match engine {
            DbEngine::Mysql => true,
            DbEngine::Sqlite => false,
            DbEngine::Postgres => {
                start > 0
                    && matches!(bytes[start - 1], b'E' | b'e')
                    && (start == 1
                        || !(bytes[start - 2].is_ascii_alphanumeric() || bytes[start - 2] == b'_'))
            }
        }
    } else {
        false
    };

    let len = bytes.len();
    let mut i = start + 1;
    while i < len {
        if allow_backslash && bytes[i] == b'\\' && i + 1 < len {
            i += 2;
            continue;
        }
        if bytes[i] == quote {
            if i + 1 < len && bytes[i + 1] == quote {
                i += 2;
                continue;
            }
            return Ok(i + 1);
        }
        i += 1;
    }

    Ok(len)
}

/// 按方言感知的 SQL 语句分割器：忽略字面量、标识符、美元引号与无害注释内的分号，返回非空语句切片。
///
/// 安全约束：
/// - SQLite / MySQL 普通块注释不嵌套（防 `SELECT /* /* */ 1; DROP TABLE t` 吞分号）；
/// - 仅 PostgreSQL 嵌套块注释；仅 MySQL 识别 `#` 行注释；
/// - MySQL 可执行版本注释 `/*!...*/` 按代码正文扫描其中的分号；
/// - 遇未闭合块注释直接拒绝。
fn split_sql_statements(engine: DbEngine, sql: &str) -> Result<Vec<&str>, ConnError> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;

    while i < len {
        match bytes[i] {
            b'\'' | b'"' | b'`' => {
                i = scan_quoted_end(engine, bytes, i)?;
            }
            b'-' if i + 1 < len && bytes[i + 1] == b'-' => {
                i += 2;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'#' if engine == DbEngine::Mysql => {
                i += 1;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'*' => {
                if is_mysql_executable_comment(engine, bytes, i) {
                    // MySQL 可执行版本注释内的 SQL 会真实执行，继续扫描其内部的分号与结构。
                    i += 3;
                    while i < len && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                } else {
                    i = scan_block_comment_end(engine, bytes, i)?;
                }
            }
            b'$' if engine == DbEngine::Postgres => {
                if let Some(tag_len) = match_dollar_quote_tag(&bytes[i..]) {
                    let tag = &bytes[i..i + tag_len];
                    i += tag_len;
                    while i + tag_len <= len && &bytes[i..i + tag_len] != tag {
                        i += 1;
                    }
                    if i + tag_len <= len {
                        i += tag_len;
                    } else {
                        i = len;
                    }
                } else {
                    i += 1;
                }
            }
            b';' => {
                let candidate = sql[start..i].trim();
                if has_non_comment_content(engine, candidate)? {
                    out.push(candidate);
                }
                i += 1;
                start = i;
            }
            _ => {
                i += 1;
            }
        }
    }

    let tail = sql[start..].trim();
    if has_non_comment_content(engine, tail)? {
        out.push(tail);
    }
    Ok(out)
}

fn match_dollar_quote_tag(slice: &[u8]) -> Option<usize> {
    if slice.first() != Some(&b'$') {
        return None;
    }
    let mut j = 1;
    while j < slice.len() {
        let b = slice[j];
        if b == b'$' {
            return Some(j + 1);
        }
        if !(b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        j += 1;
    }
    None
}

fn has_non_comment_content(engine: DbEngine, segment: &str) -> Result<bool, ConnError> {
    Ok(!skip_ws_and_comments(engine, segment)?.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn single_statement_enforces_dialect_quoting_comments_and_rejects_multi_statements() {
        assert_eq!(
            ensure_single_statement(DbEngine::Sqlite, "SELECT 'a;b' AS x; -- trailing comment")
                .unwrap(),
            "SELECT 'a;b' AS x"
        );
        assert!(ensure_single_statement(DbEngine::Sqlite, "SELECT 1; DROP TABLE users").is_err());
        assert!(ensure_single_statement(DbEngine::Sqlite, "   ;  -- only comment").is_err());

        // 防反斜杠单引号词法绕过：SQLite 与标准 PG 中 `'foo\'` 是已闭合字符串，后续 `; DROP TABLE` 必须被切出拒绝。
        assert!(
            ensure_single_statement(DbEngine::Sqlite, "SELECT 'foo\\'; DROP TABLE users --'")
                .is_err()
        );
        assert!(
            ensure_single_statement(DbEngine::Postgres, "SELECT 'foo\\'; DROP TABLE users --'")
                .is_err()
        );
        assert!(ensure_single_statement(DbEngine::Postgres, "SELECT E'foo\\';bar' AS txt").is_ok());

        // SQLite / MySQL 不支持嵌套块注释：第一个 `*/` 立即闭合，`SELECT /* /* */ 1; DROP TABLE users` 必须识别为 2 条语句并拒绝！
        assert!(
            ensure_single_statement(DbEngine::Sqlite, "SELECT /* /* */ 1; DROP TABLE users")
                .is_err(),
            "SQLite 不应嵌套块注释而放行分号后语句"
        );
        assert!(
            ensure_single_statement(DbEngine::Mysql, "SELECT /* /* */ 1; DROP TABLE users")
                .is_err(),
            "MySQL 不应嵌套块注释而放行分号后语句"
        );
        // PostgreSQL 支持嵌套块注释，合法嵌套且仅单语句应放行，但未闭合注释必须拒绝。
        assert!(ensure_single_statement(DbEngine::Postgres, "SELECT /* /* */ */ 1").is_ok());
        assert!(
            ensure_single_statement(DbEngine::Postgres, "SELECT /* /* */ 1; DROP TABLE users")
                .is_err()
        );

        // `#` 仅在 MySQL 为行注释，在 PostgreSQL 中是运算符，绝不把分号后内容吞成注释！
        assert!(
            ensure_single_statement(DbEngine::Postgres, "SELECT 1 # 2; DROP TABLE users").is_err()
        );
        assert!(
            ensure_single_statement(DbEngine::Sqlite, "SELECT 1 # ; DROP TABLE users").is_err()
        );
        assert!(
            ensure_single_statement(DbEngine::Mysql, "SELECT 1 # comment with ; inside").is_ok()
        );

        // MySQL 可执行版本注释 `/*!...*/` 不得被判空，且其中多语句分号必须被拦截！
        assert!(
            ensure_single_statement(DbEngine::Mysql, "/*!80000 SELECT 1 */").is_ok(),
            "MySQL 可执行版本注释不应被误判为空注释"
        );
        assert!(
            ensure_single_statement(DbEngine::Mysql, "/*!80000 SELECT 1; DROP TABLE users */")
                .is_err(),
            "MySQL 可执行版本注释内分号多语句必须被拦截"
        );
    }

    #[test]
    fn build_explain_blocks_analyze_analyse_paren_comment_and_mysql_version_comment() {
        assert_eq!(
            build_explain_sql(DbEngine::Sqlite, "SELECT * FROM users;").unwrap(),
            "EXPLAIN QUERY PLAN SELECT * FROM users"
        );
        assert_eq!(
            build_explain_sql(DbEngine::Mysql, "EXPLAIN SELECT * FROM users").unwrap(),
            "EXPLAIN FORMAT=JSON SELECT * FROM users"
        );
        assert_eq!(
            build_explain_sql(DbEngine::Postgres, "EXPLAIN (COSTS true) SELECT 1").unwrap(),
            "EXPLAIN (FORMAT JSON) SELECT 1"
        );
        assert_eq!(
            build_explain_sql(DbEngine::Postgres, "EXPLAIN (/* ) */ COSTS true) SELECT 1").unwrap(),
            "EXPLAIN (FORMAT JSON) SELECT 1"
        );

        let blocked_pg = [
            "EXPLAIN ANALYZE DELETE FROM users",
            "EXPLAIN ANALYSE DELETE FROM users",
            "/* comment */ EXPLAIN ANALYZE DELETE FROM users",
            "/* comment */ EXPLAIN ANALYSE DELETE FROM users",
            "-- lead comment\nEXPLAIN ANALYZE SELECT 1",
            "EXPLAIN /* inline */ ANALYZE DELETE FROM users",
            "EXPLAIN /* inline */ (ANALYZE) DELETE FROM users",
            "EXPLAIN (ANALYSE true) DELETE FROM users",
            "EXPLAIN (/* ) */ ANALYZE) DELETE FROM users",
            "EXPLAIN (/* ) */ ANALYSE) DELETE FROM users",
            "EXPLAIN (FORMAT JSON, /* sneaky */ ANALYZE true) DELETE FROM users",
            "EXPLAIN EXPLAIN ANALYZE DELETE FROM users",
        ];
        for sql in blocked_pg {
            assert!(
                build_explain_sql(DbEngine::Postgres, sql).is_err(),
                "PostgreSQL 应拒绝危险 EXPLAIN：{sql}"
            );
        }

        let blocked_mysql = [
            "EXPLAIN ANALYZE DELETE FROM users",
            "EXPLAIN ANALYSE DELETE FROM users",
            "EXPLAIN /*!80018 ANALYZE */ DELETE FROM users",
            "EXPLAIN FORMAT=TREE /*!80018 ANALYZE */ SELECT 1",
            "EXPLAIN FORMAT=TREE ANALYZE SELECT 1",
            "EXPLAIN /* c */ ANALYZE DELETE FROM users",
            // 无 EXPLAIN 前缀绕过（防止 MySQL 降级路径拼出 `EXPLAIN ANALYZE`）。
            "ANALYZE DELETE FROM users",
            "ANALYSE DELETE FROM users",
            "/* c */ ANALYZE DELETE FROM users",
            "/*!80018 ANALYZE */ DELETE FROM users",
            "FORMAT=TREE ANALYZE DELETE FROM users",
            "EXPLAIN (COSTS true) ANALYZE DELETE FROM users",
            "(ANALYZE) DELETE FROM users",
        ];
        for sql in blocked_mysql {
            assert!(
                build_explain_sql(DbEngine::Mysql, sql).is_err(),
                "MySQL build_explain_sql 应拒绝危险 EXPLAIN：{sql}"
            );
            assert!(
                build_mysql_fallback_explain_sql(sql).is_err(),
                "MySQL build_mysql_fallback_explain_sql 应拒绝危险 EXPLAIN：{sql}"
            );
        }

        // 无 EXPLAIN 前缀的 ANALYZE/ANALYSE 在 PG / SQLite 同样拦截，且合法括号子查询保持放行。
        for sql in [
            "ANALYZE DELETE FROM users",
            "ANALYSE DELETE FROM users",
            "/* c */ ANALYZE SELECT 1",
            "EXPLAIN (COSTS true) ANALYZE DELETE FROM users",
            "(ANALYZE) DELETE FROM users",
        ] {
            assert!(
                build_explain_sql(DbEngine::Postgres, sql).is_err(),
                "PostgreSQL 应拒绝无前缀 ANALYZE：{sql}"
            );
            assert!(
                build_explain_sql(DbEngine::Sqlite, sql).is_err(),
                "SQLite 应拒绝无前缀 ANALYZE：{sql}"
            );
        }
        assert_eq!(
            build_explain_sql(DbEngine::Postgres, "(SELECT 1) UNION (SELECT 2)").unwrap(),
            "EXPLAIN (FORMAT JSON) (SELECT 1) UNION (SELECT 2)"
        );
    }

    #[test]
    fn mysql_text_protocol_fallback_is_strictly_allowlisted_and_blocks_version_comments() {
        assert!(is_safe_mysql_text_protocol_fallback("SHOW TABLES"));
        assert!(is_safe_mysql_text_protocol_fallback(
            "/* meta */ DESCRIBE users"
        ));
        assert!(is_safe_mysql_text_protocol_fallback(
            "EXPLAIN FORMAT=JSON SELECT 1"
        ));
        assert!(!is_safe_mysql_text_protocol_fallback(
            "SHOW TABLES; DROP TABLE users"
        ));
        assert!(!is_safe_mysql_text_protocol_fallback(
            "EXPLAIN ANALYZE DELETE FROM users"
        ));
        assert!(!is_safe_mysql_text_protocol_fallback(
            "EXPLAIN /*!80018 ANALYZE */ DELETE FROM users"
        ));
        assert!(!is_safe_mysql_text_protocol_fallback(
            "SET SESSION TRANSACTION READ WRITE"
        ));
    }

    #[test]
    fn extract_estimated_rows_for_pg_mysql_and_sqlite() {
        let pg_select = json!([{
            "Plan": {
                "Node Type": "Seq Scan",
                "Plan Rows": 420
            }
        }]);
        assert_eq!(extract_pg_plan_rows(&pg_select), Some(420));

        let pg_update = json!([{
            "Plan": {
                "Node Type": "ModifyTable",
                "Plan Rows": 0,
                "Plans": [
                    { "Node Type": "Index Scan", "Plan Rows": 17 }
                ]
            }
        }]);
        assert_eq!(extract_pg_plan_rows(&pg_update), Some(17));

        let mysql_json = json!({
            "query_block": {
                "select_id": 1,
                "table": {
                    "table_name": "orders",
                    "rows_examined_per_scan": 1280,
                    "rows_produced_per_join": 128
                }
            }
        });
        assert_eq!(extract_mysql_json_rows(&mysql_json), Some(1280));

        assert_eq!(
            extract_sqlite_approx_rows("SCAN users (~250 rows)"),
            Some(250)
        );
        assert_eq!(extract_sqlite_approx_rows("SCAN users"), None);
    }
}
