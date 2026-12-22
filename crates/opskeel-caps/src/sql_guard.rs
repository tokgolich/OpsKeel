//! 方言感知的 SQL 只读校验、写语句识别与自动主体 `LIMIT` 安全改写（契约 §6.4、ADR-001 §2.3）。
//!
//! 安全约束：
//! - 严格感知 [`DbEngine`] 词法差异（与 `opskeel-conn` 保持一致）：
//!   - 块注释嵌套 `/* /* */ */` 仅在 PostgreSQL 生效，SQLite / MySQL 遇首个 `*/` 即闭合；
//!   - `#` 行注释仅在 MySQL 生效；
//!   - 单引号反斜杠转义仅在 MySQL 与 PostgreSQL `E'...'` 生效，SQLite 与标准 PG 不视 `\'` 为转义；
//!   - MySQL 可执行版本注释 `/*!...*/` 一律视为潜在可执行写/动态代码并拒绝在 `v0.1-alpha` 执行或 `EXPLAIN`；
//!   - 未闭合块注释、未闭合引号或未闭合美元引号均视为非法 SQL 拒绝；
//! - 自动 `LIMIT` 改写仅在括号深度 0 确认不存在顶层 `LIMIT`/`FETCH`/`OFFSET` 时，对可附加 `LIMIT` 的
//!   只读查询（`SELECT`、`WITH ... SELECT`、`TABLE` 或括号包裹查询）在末尾换行追加 `LIMIT <n>`，
//!   避免被尾部单行注释吞掉，同时绝不粗暴包裹子查询导致重复列名报错。

use opskeel_conn::DbEngine;
use opskeel_core::Value;
use thiserror::Error;

/// SQL 词法分析或结构校验失败。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub(crate) enum SqlGuardError {
    /// 空 SQL 或仅包含空白/注释。
    #[error("SQL 不能为空或仅包含注释")]
    Empty,
    /// 包含未闭合的块注释、字符串引号或美元引号。
    #[error("SQL 词法不完整：{0}")]
    Malformed(&'static str),
    /// 包含多条 SQL 语句。
    #[error("仅允许单条 SQL 语句，已拒绝多语句输入")]
    MultipleStatements {
        /// 是否在切分出的语句中发现了疑似写/DDL/管理语句。
        contains_non_readonly: bool,
    },
    /// 包含 MySQL 可执行版本注释 `/*!...*/`。
    #[error("禁止包含 MySQL 可执行版本注释 /*! ... */")]
    MysqlExecutableComment,
}

/// 单个 SQL 词法 token 的轻量表示（仅用于安全分类与顶层 `LIMIT` 检测）。
#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    /// 未加引号的关键字/标识符（统一转大写）。
    Word(String),
    /// 标识符/字面量/标点（非关键字，防止误匹配）。
    Other,
    /// `(`
    LParen,
    /// `)`
    RParen,
    /// `=`
    Eq,
}

#[derive(Debug, Clone)]
struct LexToken {
    kind: TokenKind,
    /// 该 token 所处括号嵌套深度（进入 `(` 前或离开 `)` 后的外层深度）。
    depth: usize,
}

/// 单条 SQL 的分类结论（用于 `v0.1-alpha` 只读门控、自动 `LIMIT` 与只读 `EXPLAIN` 预览）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SqlStatementKind {
    /// 纯只读查询，且语法上支持在末尾附加 `LIMIT`（`SELECT` / `WITH ... SELECT` / `TABLE` / `(SELECT ...)`）。
    ReadOnlyLimitCapable {
        /// 去掉尾部分号与首尾空白后的单条 SQL。
        statement: String,
        /// 顶层（括号深度 0）是否已存在 `LIMIT` / `FETCH` / `OFFSET` 子句。
        has_top_level_limit_clause: bool,
    },
    /// 纯只读非分页语句（`SHOW` / `DESCRIBE` / `DESC` / `VALUES` / 安全 `EXPLAIN`）。
    ReadOnlyOther {
        /// 去掉尾部分号与首尾空白后的单条 SQL。
        statement: String,
    },
    /// 可执行只读 `EXPLAIN` 预览的 DML 写语句（`INSERT` / `UPDATE` / `DELETE` / `REPLACE` / `MERGE` / 可写 CTE / 加锁 `SELECT`）。
    DmlWrite {
        /// 简短类别说明。
        summary: &'static str,
    },
    /// DDL、权限变更、事务/会话控制或不可只读 `EXPLAIN` 预览的语句（`CREATE` / `ALTER` / `DROP` / `TRUNCATE` / `GRANT` / `PRAGMA` / `SET` 等）。
    NonExplainableWriteOrAdmin {
        /// 简短类别说明。
        summary: &'static str,
    },
    /// `EXPLAIN ANALYZE` / `EXPLAIN ANALYSE` 或裸 `ANALYZE`（禁止在只读通道与预览中执行）。
    ForbiddenAnalyze,
}

/// 自动 `LIMIT` 改写结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AutoLimitRewrite {
    /// 最终下发给数据库的 SQL。
    pub sql: String,
    /// 是否实际向 SQL 末尾附加了 `LIMIT` 子句。
    pub limit_appended: bool,
    /// 附加的探测行数（通常为 `limit_cap + 1`，用于精确判断截断）。
    pub probe_limit: Option<usize>,
}

/// 按方言解析并分类一条 SQL。
pub(crate) fn classify_sql(engine: DbEngine, sql: &str) -> Result<SqlStatementKind, SqlGuardError> {
    let statements = split_statements(engine, sql)?;
    if statements.is_empty() {
        return Err(SqlGuardError::Empty);
    }
    if statements.len() > 1 {
        let mut contains_non_readonly = false;
        for stmt in &statements {
            match classify_single_statement(engine, stmt) {
                Ok(
                    SqlStatementKind::ReadOnlyLimitCapable { .. }
                    | SqlStatementKind::ReadOnlyOther { .. },
                ) => {}
                _ => {
                    contains_non_readonly = true;
                    break;
                }
            }
        }
        return Err(SqlGuardError::MultipleStatements {
            contains_non_readonly,
        });
    }

    classify_single_statement(engine, statements[0])
}

/// 校验传入 `db.explain` 的 SQL 是否为安全的单条可 `EXPLAIN` 语句（严禁多语句、`ANALYZE`/`ANALYSE`、`/*!`）。
pub(crate) fn validate_explain_sql(engine: DbEngine, sql: &str) -> Result<String, SqlGuardError> {
    let statements = split_statements(engine, sql)?;
    if statements.is_empty() {
        return Err(SqlGuardError::Empty);
    }
    if statements.len() > 1 {
        return Err(SqlGuardError::MultipleStatements {
            contains_non_readonly: true,
        });
    }
    let single = statements[0];
    let tokens = tokenize_statement(engine, single)?;
    if tokens.is_empty() {
        return Err(SqlGuardError::Empty);
    }
    if contains_forbidden_explain_analyze(&tokens) {
        return Err(SqlGuardError::Malformed(
            "禁止执行可能触发写副作用的 EXPLAIN ANALYZE / ANALYSE 或裸 ANALYZE",
        ));
    }
    Ok(single.to_owned())
}

/// 为自动主体无顶层 `LIMIT` 的只读查询附加 `\nLIMIT <probe_limit>`（契约 §6.4、用例 #3）。
///
/// 采用 `probe_limit = limit_cap.saturating_add(1)` 配合下层流式 `max_rows = limit_cap`：
/// - 数据库端最多产出 `limit_cap + 1` 行即止，避免全表扫描拖垮数据库；
/// - 若存在第 `limit_cap + 1` 行，连接层精确早停并置 `truncated = true`（不漏报、不误报）。
pub(crate) fn apply_auto_limit(
    classification: &SqlStatementKind,
    limit_cap: usize,
) -> AutoLimitRewrite {
    match classification {
        SqlStatementKind::ReadOnlyLimitCapable {
            statement,
            has_top_level_limit_clause: false,
        } => {
            let probe = limit_cap.saturating_add(1);
            // 使用换行分隔，防止语句末尾的单行注释（`-- ...` / MySQL `# ...`）吞掉 `LIMIT`。
            let rewritten = format!("{statement}\nLIMIT {probe}");
            AutoLimitRewrite {
                sql: rewritten,
                limit_appended: true,
                probe_limit: Some(probe),
            }
        }
        SqlStatementKind::ReadOnlyLimitCapable { statement, .. }
        | SqlStatementKind::ReadOnlyOther { statement } => AutoLimitRewrite {
            sql: statement.clone(),
            limit_appended: false,
            probe_limit: None,
        },
        _ => AutoLimitRewrite {
            sql: String::new(),
            limit_appended: false,
            probe_limit: None,
        },
    }
}

fn classify_single_statement(
    engine: DbEngine,
    stmt: &str,
) -> Result<SqlStatementKind, SqlGuardError> {
    let tokens = tokenize_statement(engine, stmt)?;
    if tokens.is_empty() {
        return Err(SqlGuardError::Empty);
    }

    if contains_forbidden_explain_analyze(&tokens) {
        return Ok(SqlStatementKind::ForbiddenAnalyze);
    }

    // 剥离开头包裹查询的括号，例如 `(SELECT 1) UNION (SELECT 2)`。
    let first_word = first_effective_word(&tokens);
    let Some(first) = first_word else {
        return Ok(SqlStatementKind::NonExplainableWriteOrAdmin {
            summary: "无法识别的 SQL 开头",
        });
    };

    match first {
        "EXPLAIN" => Ok(SqlStatementKind::ReadOnlyOther {
            statement: stmt.to_owned(),
        }),
        "SHOW" | "DESCRIBE" | "DESC" => Ok(SqlStatementKind::ReadOnlyOther {
            statement: stmt.to_owned(),
        }),
        "VALUES" => Ok(SqlStatementKind::ReadOnlyOther {
            statement: stmt.to_owned(),
        }),
        "SELECT" | "WITH" | "TABLE" => {
            if let Some(reason) = detect_write_or_lock_inside_query(&tokens, first) {
                return Ok(SqlStatementKind::DmlWrite { summary: reason });
            }
            let has_top_level_limit_clause = has_top_level_limit_or_fetch_or_offset(&tokens);
            Ok(SqlStatementKind::ReadOnlyLimitCapable {
                statement: stmt.to_owned(),
                has_top_level_limit_clause,
            })
        }
        "INSERT" | "UPDATE" | "DELETE" | "REPLACE" | "MERGE" | "UPSERT" => {
            let summary = match first {
                "INSERT" => "INSERT 写入语句",
                "UPDATE" => "UPDATE 更新语句",
                "DELETE" => "DELETE 删除语句",
                "REPLACE" => "REPLACE 覆盖写语句",
                "MERGE" => "MERGE 合并写语句",
                _ => "UPSERT 写入语句",
            };
            Ok(SqlStatementKind::DmlWrite { summary })
        }
        "CREATE" | "ALTER" | "DROP" | "TRUNCATE" | "RENAME" | "COMMENT" => {
            Ok(SqlStatementKind::NonExplainableWriteOrAdmin {
                summary: "DDL 结构变更语句",
            })
        }
        "GRANT" | "REVOKE" => Ok(SqlStatementKind::NonExplainableWriteOrAdmin {
            summary: "权限变更语句",
        }),
        "BEGIN" | "START" | "COMMIT" | "ROLLBACK" | "SAVEPOINT" | "RELEASE" | "END" | "ABORT"
        | "SET" | "PRAGMA" | "USE" | "LOCK" | "UNLOCK" | "CALL" | "DO" | "COPY" | "LOAD"
        | "VACUUM" | "ATTACH" | "DETACH" | "REINDEX" | "KILL" | "FLUSH" | "RESET" | "PURGE"
        | "PREPARE" | "EXECUTE" | "DEALLOCATE" | "LISTEN" | "NOTIFY" | "UNLISTEN" | "DISCARD"
        | "CHECKPOINT" | "CLUSTER" | "REFRESH" => {
            Ok(SqlStatementKind::NonExplainableWriteOrAdmin {
                summary: "会话控制、事务或管理语句",
            })
        }
        _ => Ok(SqlStatementKind::NonExplainableWriteOrAdmin {
            summary: "未识别的非只读语句",
        }),
    }
}

fn first_effective_word(tokens: &[LexToken]) -> Option<&str> {
    let mut i = 0;
    while i < tokens.len() && matches!(tokens[i].kind, TokenKind::LParen) {
        i += 1;
    }
    match tokens.get(i).map(|t| &t.kind) {
        Some(TokenKind::Word(w)) => Some(w.as_str()),
        _ => None,
    }
}

/// 检测 `EXPLAIN ANALYZE` / `EXPLAIN ANALYSE`、括号选项中的 `ANALYZE`/`ANALYSE`、裸 `ANALYZE`/`ANALYSE`
/// 以及裸 `FORMAT=...` 片段（对齐 `opskeel-conn` 封堵规则）。
fn contains_forbidden_explain_analyze(tokens: &[LexToken]) -> bool {
    let Some(first) = tokens.first() else {
        return false;
    };

    // 裸 `ANALYZE` / `ANALYSE` 或裸 `FORMAT = ...`
    if let TokenKind::Word(w) = &first.kind {
        if w == "ANALYZE" || w == "ANALYSE" {
            return true;
        }
        if w == "FORMAT" && matches!(tokens.get(1).map(|t| &t.kind), Some(TokenKind::Eq)) {
            return true;
        }
    }

    // 非子查询的 `(ANALYZE ...) ...` 选项片段
    if matches!(first.kind, TokenKind::LParen)
        && let Some(close_idx) = find_matching_rparen_token(tokens, 0)
    {
        let inner = &tokens[1..close_idx];
        let looks_like_subquery = matches!(
            inner.first().map(|t| &t.kind),
            Some(TokenKind::Word(w)) if matches!(w.as_str(), "SELECT" | "WITH" | "VALUES" | "TABLE")
        );
        if !looks_like_subquery && slice_has_analyze(inner) {
            return true;
        }
    }

    // 循环剥离多层 `EXPLAIN` 前缀及其任意修饰选项（括号选项、`QUERY PLAN`、`FORMAT=...`、
    // `VERBOSE`/`EXTENDED`/`PARTITIONS` 等），在到达目标语句首词前检测任何 `ANALYZE`/`ANALYSE`。
    let mut i = 0;
    while let Some(TokenKind::Word(w)) = tokens.get(i).map(|t| &t.kind) {
        if w != "EXPLAIN" {
            if w == "ANALYZE" || w == "ANALYSE" {
                return true;
            }
            break;
        }
        i += 1;
        if i >= tokens.len() {
            return true;
        }
        while let Some(tok) = tokens.get(i) {
            match &tok.kind {
                TokenKind::Word(nw) if nw == "ANALYZE" || nw == "ANALYSE" => return true,
                TokenKind::Word(nw) if nw == "EXPLAIN" => break,
                TokenKind::Word(nw)
                    if matches!(
                        nw.as_str(),
                        "SELECT"
                            | "WITH"
                            | "VALUES"
                            | "TABLE"
                            | "INSERT"
                            | "UPDATE"
                            | "DELETE"
                            | "MERGE"
                            | "REPLACE"
                            | "UPSERT"
                            | "CREATE"
                            | "ALTER"
                            | "DROP"
                            | "TRUNCATE"
                            | "SHOW"
                            | "DESCRIBE"
                            | "DESC"
                            | "DECLARE"
                            | "EXECUTE"
                    ) =>
                {
                    break;
                }
                TokenKind::LParen => {
                    let Some(close_idx) = find_matching_rparen_token(tokens, i) else {
                        return true;
                    };
                    let inner = &tokens[i + 1..close_idx];
                    let looks_like_subquery = matches!(
                        inner.first().map(|t| &t.kind),
                        Some(TokenKind::Word(sw))
                            if matches!(sw.as_str(), "SELECT" | "WITH" | "VALUES" | "TABLE")
                    );
                    if looks_like_subquery {
                        break;
                    }
                    if slice_has_analyze(inner) {
                        return true;
                    }
                    i = close_idx + 1;
                }
                TokenKind::Word(nw) if nw == "QUERY" => {
                    if matches!(
                        tokens.get(i + 1).map(|t| &t.kind),
                        Some(TokenKind::Word(p)) if p == "PLAN"
                    ) {
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                TokenKind::Word(nw) if nw == "FORMAT" => {
                    if matches!(tokens.get(i + 1).map(|t| &t.kind), Some(TokenKind::Eq)) {
                        match tokens.get(i + 2).map(|t| &t.kind) {
                            None => return true,
                            Some(TokenKind::Word(val)) if val == "ANALYZE" || val == "ANALYSE" => {
                                return true;
                            }
                            Some(TokenKind::LParen) => {
                                i += 2;
                            }
                            _ => {
                                i += 3;
                            }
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
    }

    false
}

fn find_matching_rparen_token(tokens: &[LexToken], lparen_idx: usize) -> Option<usize> {
    let start_depth = tokens.get(lparen_idx)?.depth;
    for (idx, tok) in tokens.iter().enumerate().skip(lparen_idx + 1) {
        if matches!(tok.kind, TokenKind::RParen) && tok.depth == start_depth {
            return Some(idx);
        }
    }
    None
}

fn slice_has_analyze(tokens: &[LexToken]) -> bool {
    tokens
        .iter()
        .any(|t| matches!(&t.kind, TokenKind::Word(w) if w == "ANALYZE" || w == "ANALYSE"))
}

/// 检测 `SELECT` / `WITH` / `TABLE` 查询中隐藏的写副作用或行锁子句：
/// - 可写 CTE（`WITH ... AS (INSERT/UPDATE/DELETE/MERGE ...)`）；
/// - `INTO OUTFILE` / `INTO DUMPFILE` / `SELECT ... INTO <table>`；
/// - `FOR UPDATE` / `FOR SHARE` / `FOR NO KEY UPDATE` / `FOR KEY SHARE` / `LOCK IN SHARE MODE`。
fn detect_write_or_lock_inside_query(
    tokens: &[LexToken],
    first_word: &str,
) -> Option<&'static str> {
    for (i, tok) in tokens.iter().enumerate() {
        let TokenKind::Word(w) = &tok.kind else {
            continue;
        };

        // CTE 或嵌套查询中含 DML / DDL 关键字
        if matches!(
            w.as_str(),
            "INSERT"
                | "UPDATE"
                | "DELETE"
                | "REPLACE"
                | "MERGE"
                | "UPSERT"
                | "CREATE"
                | "ALTER"
                | "DROP"
                | "TRUNCATE"
        ) {
            // 放行标准只读标量函数 `REPLACE(...)`（三引擎通用）与 `INSERT(...)`（MySQL 字符串函数）：
            // DML 语法的 `REPLACE` / `INSERT` 均不会紧跟 `(`。
            if matches!(w.as_str(), "REPLACE" | "INSERT")
                && matches!(tokens.get(i + 1).map(|t| &t.kind), Some(TokenKind::LParen))
            {
                continue;
            }
            // 排除 `FOR UPDATE` / `FOR NO KEY UPDATE`（在下方按行锁单独识别）
            if w == "UPDATE" && is_preceded_by_for_lock(tokens, i) {
                return Some("SELECT ... FOR UPDATE 行锁查询");
            }
            return Some("查询内包含数据修改子句（如可写 CTE）");
        }

        // `INTO OUTFILE` / `INTO DUMPFILE` / `SELECT ... INTO <table_or_var>`
        if w == "INTO" {
            if matches!(
                tokens.get(i + 1).map(|t| &t.kind),
                Some(TokenKind::Word(next)) if next == "OUTFILE" || next == "DUMPFILE"
            ) {
                return Some("SELECT INTO OUTFILE / DUMPFILE 写服务器文件");
            }
            if first_word == "SELECT" || first_word == "WITH" {
                return Some("SELECT INTO 写入表或变量");
            }
        }

        // 行锁子句：`FOR UPDATE` / `FOR SHARE` / `FOR NO KEY UPDATE` / `FOR KEY SHARE`
        if w == "FOR" && is_for_locking_clause(tokens, i) {
            return Some("SELECT ... FOR UPDATE / SHARE 行锁查询");
        }

        // MySQL 经典行锁：`LOCK IN SHARE MODE`
        if w == "LOCK"
            && matches!(tokens.get(i + 1).map(|t| &t.kind), Some(TokenKind::Word(w1)) if w1 == "IN")
            && matches!(tokens.get(i + 2).map(|t| &t.kind), Some(TokenKind::Word(w2)) if w2 == "SHARE")
            && matches!(tokens.get(i + 3).map(|t| &t.kind), Some(TokenKind::Word(w3)) if w3 == "MODE")
        {
            return Some("SELECT ... LOCK IN SHARE MODE 行锁查询");
        }
    }
    None
}

fn is_preceded_by_for_lock(tokens: &[LexToken], update_idx: usize) -> bool {
    if update_idx >= 1
        && matches!(tokens[update_idx - 1].kind, TokenKind::Word(ref w) if w == "FOR")
    {
        return true;
    }
    if update_idx >= 3
        && matches!(tokens[update_idx - 3].kind, TokenKind::Word(ref w) if w == "FOR")
        && matches!(tokens[update_idx - 2].kind, TokenKind::Word(ref w) if w == "NO")
        && matches!(tokens[update_idx - 1].kind, TokenKind::Word(ref w) if w == "KEY")
    {
        return true;
    }
    false
}

fn is_for_locking_clause(tokens: &[LexToken], for_idx: usize) -> bool {
    match tokens.get(for_idx + 1).map(|t| &t.kind) {
        Some(TokenKind::Word(w1)) if w1 == "UPDATE" || w1 == "SHARE" => true,
        Some(TokenKind::Word(w1)) if w1 == "KEY" => {
            matches!(
                tokens.get(for_idx + 2).map(|t| &t.kind),
                Some(TokenKind::Word(w2)) if w2 == "SHARE"
            )
        }
        Some(TokenKind::Word(w1)) if w1 == "NO" => {
            matches!(
                tokens.get(for_idx + 2).map(|t| &t.kind),
                Some(TokenKind::Word(w2)) if w2 == "KEY"
            ) && matches!(
                tokens.get(for_idx + 3).map(|t| &t.kind),
                Some(TokenKind::Word(w3)) if w3 == "UPDATE"
            )
        }
        _ => false,
    }
}

/// 仅在顶层（括号深度 0）检查是否已存在 `LIMIT` / `FETCH` / `OFFSET` 子句。
///
/// 子查询或 CTE 内部的 `LIMIT` 括号深度 > 0，不会影响顶层判断。
fn has_top_level_limit_or_fetch_or_offset(tokens: &[LexToken]) -> bool {
    tokens.iter().any(|tok| {
        tok.depth == 0
            && matches!(
                &tok.kind,
                TokenKind::Word(w) if w == "LIMIT" || w == "FETCH" || w == "OFFSET"
            )
    })
}

/// 按方言将 SQL 切分为非空语句切片（忽略字面量、标识符、美元引号和无害注释内的分号）。
fn split_statements(engine: DbEngine, sql: &str) -> Result<Vec<&str>, SqlGuardError> {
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
            b'[' if engine == DbEngine::Sqlite => {
                i = scan_sqlite_bracket_ident_end(bytes, i)?;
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
                    return Err(SqlGuardError::MysqlExecutableComment);
                }
                i = scan_block_comment_end(engine, bytes, i)?;
            }
            b'$' if engine == DbEngine::Postgres => {
                if let Some(tag_len) = match_dollar_quote_tag(&bytes[i..]) {
                    i = scan_dollar_quote_end(bytes, i, tag_len)?;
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

/// 对单条 SQL 进行轻量级方言词法扫描，跳过注释、字符串与带引号标识符，提取未加引号关键字与括号深度。
fn tokenize_statement(engine: DbEngine, sql: &str) -> Result<Vec<LexToken>, SqlGuardError> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut tokens = Vec::new();
    let mut i = 0;
    let mut depth = 0usize;

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if engine == DbEngine::Mysql && b == b'#' {
            i += 1;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            if is_mysql_executable_comment(engine, bytes, i) {
                return Err(SqlGuardError::MysqlExecutableComment);
            }
            i = scan_block_comment_end(engine, bytes, i)?;
            continue;
        }
        if matches!(b, b'\'' | b'"' | b'`') {
            i = scan_quoted_end(engine, bytes, i)?;
            tokens.push(LexToken {
                kind: TokenKind::Other,
                depth,
            });
            continue;
        }
        if engine == DbEngine::Postgres
            && b == b'$'
            && let Some(tag_len) = match_dollar_quote_tag(&bytes[i..])
        {
            i = scan_dollar_quote_end(bytes, i, tag_len)?;
            tokens.push(LexToken {
                kind: TokenKind::Other,
                depth,
            });
            continue;
        }
        if b == b'(' {
            tokens.push(LexToken {
                kind: TokenKind::LParen,
                depth,
            });
            depth += 1;
            i += 1;
            continue;
        }
        if b == b')' {
            depth = depth.saturating_sub(1);
            tokens.push(LexToken {
                kind: TokenKind::RParen,
                depth,
            });
            i += 1;
            continue;
        }
        if b == b'=' {
            tokens.push(LexToken {
                kind: TokenKind::Eq,
                depth,
            });
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            // PostgreSQL `E'...'` 转义字符串：将 `E` 与后续单引号合并为字面量，不作为关键字。
            if engine == DbEngine::Postgres
                && matches!(b, b'E' | b'e')
                && i + 1 < len
                && bytes[i + 1] == b'\''
            {
                i = scan_quoted_end(engine, bytes, i + 1)?;
                tokens.push(LexToken {
                    kind: TokenKind::Other,
                    depth,
                });
                continue;
            }
            let word_start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = sql[word_start..i].to_ascii_uppercase();
            tokens.push(LexToken {
                kind: TokenKind::Word(word),
                depth,
            });
            continue;
        }
        if b == b'[' && engine == DbEngine::Sqlite {
            // SQLite 方括号引号标识符 `[col]`
            i = scan_sqlite_bracket_ident_end(bytes, i)?;
            tokens.push(LexToken {
                kind: TokenKind::Other,
                depth,
            });
            continue;
        }

        // 其他标点或数字（按 UTF-8 字符步进）
        let ch = sql[i..].chars().next().expect("valid utf-8 boundary");
        i += ch.len_utf8();
        tokens.push(LexToken {
            kind: TokenKind::Other,
            depth,
        });
    }

    Ok(tokens)
}

fn scan_sqlite_bracket_ident_end(bytes: &[u8], start: usize) -> Result<usize, SqlGuardError> {
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b']' {
            return Ok(i + 1);
        }
        i += 1;
    }
    Err(SqlGuardError::Malformed("未闭合的方括号标识符"))
}

fn is_mysql_executable_comment(engine: DbEngine, bytes: &[u8], i: usize) -> bool {
    engine == DbEngine::Mysql
        && i + 2 < bytes.len()
        && bytes[i] == b'/'
        && bytes[i + 1] == b'*'
        && bytes[i + 2] == b'!'
}

fn scan_block_comment_end(
    engine: DbEngine,
    bytes: &[u8],
    start: usize,
) -> Result<usize, SqlGuardError> {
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

    Err(SqlGuardError::Malformed("包含未闭合的块注释"))
}

fn scan_quoted_end(engine: DbEngine, bytes: &[u8], start: usize) -> Result<usize, SqlGuardError> {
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

    Err(SqlGuardError::Malformed("包含未闭合的字符串或标识符引号"))
}

fn match_dollar_quote_tag(bytes: &[u8]) -> Option<usize> {
    if bytes.first() != Some(&b'$') {
        return None;
    }
    let mut i = 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'$' {
            return Some(i + 1);
        }
        if i == 1 {
            if !(b.is_ascii_alphabetic() || b == b'_') {
                return None;
            }
        } else if !(b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        i += 1;
    }
    None
}

fn scan_dollar_quote_end(
    bytes: &[u8],
    start: usize,
    tag_len: usize,
) -> Result<usize, SqlGuardError> {
    let tag = &bytes[start..start + tag_len];
    let mut i = start + tag_len;
    while i + tag_len <= bytes.len() {
        if &bytes[i..i + tag_len] == tag {
            return Ok(i + tag_len);
        }
        i += 1;
    }
    Err(SqlGuardError::Malformed("包含未闭合的 PostgreSQL 美元引号"))
}

fn has_non_comment_content(engine: DbEngine, sql: &str) -> Result<bool, SqlGuardError> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if i + 1 < len && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if engine == DbEngine::Mysql && bytes[i] == b'#' {
            i += 1;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            if is_mysql_executable_comment(engine, bytes, i) {
                return Err(SqlGuardError::MysqlExecutableComment);
            }
            i = scan_block_comment_end(engine, bytes, i)?;
            continue;
        }
        return Ok(true);
    }

    Ok(false)
}

/// 按方言将多条 SQL 文本安全拆分为非空单条语句（供 `db.import` 等受控批执行使用）。
pub(crate) fn split_sql_statements(
    engine: DbEngine,
    sql: &str,
) -> Result<Vec<&str>, SqlGuardError> {
    split_statements(engine, sql)
}

/// 按数据库方言安全引用单个标识符（防止关键字冲突与标识符注入）。
pub(crate) fn quote_ident(engine: DbEngine, ident: &str) -> String {
    match engine {
        DbEngine::Mysql => format!("`{}`", ident.replace('`', "``")),
        DbEngine::Sqlite | DbEngine::Postgres => format!("\"{}\"", ident.replace('"', "\"\"")),
    }
}

/// 按数据库方言安全引用表名（支持可选 schema/库名前缀）。
pub(crate) fn quote_table_name(engine: DbEngine, schema: Option<&str>, table: &str) -> String {
    match schema.map(str::trim).filter(|s| !s.is_empty()) {
        Some(sc) => format!("{}.{}", quote_ident(engine, sc), quote_ident(engine, table)),
        None => quote_ident(engine, table),
    }
}

/// 按数据库方言将 JSON 标量/值格式化为安全的 SQL 字面量（防单引号与反斜杠逃逸）。
pub(crate) fn format_sql_literal(engine: DbEngine, value: &Value) -> Result<String, String> {
    match value {
        Value::Null => Ok("NULL".into()),
        Value::Bool(b) => match engine {
            DbEngine::Sqlite => Ok(if *b { "1".into() } else { "0".into() }),
            DbEngine::Mysql | DbEngine::Postgres => {
                Ok(if *b { "TRUE".into() } else { "FALSE".into() })
            }
        },
        Value::Number(n) => {
            if let Some(f) = n.as_f64()
                && !f.is_finite()
            {
                return Err("数值必须是有限数".into());
            }
            Ok(n.to_string())
        }
        Value::String(s) => Ok(quote_sql_string(engine, s)),
        Value::Array(_) | Value::Object(_) => {
            let encoded =
                serde_json::to_string(value).map_err(|e| format!("序列化 JSON 字段值失败：{e}"))?;
            Ok(quote_sql_string(engine, &encoded))
        }
    }
}

fn quote_sql_string(engine: DbEngine, s: &str) -> String {
    match engine {
        DbEngine::Mysql => {
            let escaped = s.replace('\\', "\\\\").replace('\'', "''");
            format!("'{escaped}'")
        }
        DbEngine::Sqlite | DbEngine::Postgres => {
            let escaped = s.replace('\'', "''");
            format!("'{escaped}'")
        }
    }
}

/// 构造列值相等校验谓词（`NULL` 严格使用 `IS NULL`，非空使用 `= <literal>`）。
pub(crate) fn format_eq_predicate(
    engine: DbEngine,
    column: &str,
    value: &Value,
) -> Result<String, String> {
    let col = quote_ident(engine, column);
    if value.is_null() {
        Ok(format!("{col} IS NULL"))
    } else {
        Ok(format!("{col} = {}", format_sql_literal(engine, value)?))
    }
}

/// 单条 DML 语句目标表与有界性结构分析结果（供生成回滚 SQL 草稿判断适用条件）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SingleTableDml {
    /// 单表带 `WHERE` 条件的 `UPDATE` 语句。
    Update {
        schema: Option<String>,
        table: String,
        where_clause: String,
    },
    /// 单表带 `WHERE` 条件的 `DELETE` 语句。
    Delete {
        schema: Option<String>,
        table: String,
        where_clause: String,
    },
    /// 明确不可自动生成可靠回滚 SQL 的场景（多表 JOIN、无 WHERE、INSERT/DDL 等）。
    Ineligible { reason: String },
}

/// 分析一条单语句 DML 是否符合单表有界 `UPDATE` / `DELETE` 条件（ADR-001 §2.3）。
///
/// 严格拒绝多表 `JOIN`、逗号多表、`UPDATE ... FROM`、`DELETE ... USING`、CTE、无 `WHERE` 条件等情形。
pub(crate) fn analyze_single_table_dml(engine: DbEngine, sql: &str) -> SingleTableDml {
    let Ok(stmts) = split_statements(engine, sql) else {
        return SingleTableDml::Ineligible {
            reason: "SQL 词法不完整或包含不受支持的注释结构".into(),
        };
    };
    if stmts.len() != 1 {
        return SingleTableDml::Ineligible {
            reason: "仅单条 DML 语句支持自动生成回滚 SQL 草稿".into(),
        };
    }
    let stmt = stmts[0];
    let Ok(tokens) = tokenize_statement(engine, stmt) else {
        return SingleTableDml::Ineligible {
            reason: "SQL 词法解析失败".into(),
        };
    };
    let Some(first) = first_effective_word(&tokens) else {
        return SingleTableDml::Ineligible {
            reason: "无法识别 SQL 语句类型".into(),
        };
    };

    // 检测顶层是否存在多表关联关键字 JOIN
    if tokens
        .iter()
        .any(|t| t.depth == 0 && matches!(&t.kind, TokenKind::Word(w) if w == "JOIN"))
    {
        return SingleTableDml::Ineligible {
            reason: "检测到多表 JOIN 写操作".into(),
        };
    }

    // 顶层含 LIMIT / OFFSET / FETCH 时，写前按 WHERE 快照的行集无法与实际被截断更新/删除的行一一对应，
    // 必须拒绝自动生成回滚 SQL（防止为未修改或未删除的行误生成复活草稿）。
    if has_top_level_limit_or_fetch_or_offset(&tokens) {
        return SingleTableDml::Ineligible {
            reason: "包含顶层 LIMIT / OFFSET / FETCH 子句，快照行与实际受影响行无法保证一一对应"
                .into(),
        };
    }

    let stripped = strip_leading_ws_and_comments(engine, stmt);
    let upper = stripped.to_ascii_uppercase();
    match first {
        "UPDATE" if starts_with_sql_word(&upper, "UPDATE") => {
            analyze_single_table_update(engine, stripped, &tokens)
        }
        "DELETE" if starts_with_sql_word(&upper, "DELETE") => {
            analyze_single_table_delete(engine, stripped, &tokens)
        }
        "UPDATE" | "DELETE" => SingleTableDml::Ineligible {
            reason: "语句包含前导括号等非标准单表 DML 形态，不支持自动生成回滚 SQL".into(),
        },
        "INSERT" | "REPLACE" | "MERGE" | "UPSERT" => SingleTableDml::Ineligible {
            reason: format!("{first} 插入/合并语句可能依赖自增键或触发器，不支持自动生成回滚 SQL"),
        },
        other => SingleTableDml::Ineligible {
            reason: format!("{other} 语句不属于单表有界 UPDATE/DELETE"),
        },
    }
}

fn analyze_single_table_update(
    engine: DbEngine,
    stripped: &str,
    tokens: &[LexToken],
) -> SingleTableDml {
    // PG `UPDATE t SET ... FROM other WHERE ...` 属于多表关联更新
    if tokens
        .iter()
        .any(|t| t.depth == 0 && matches!(&t.kind, TokenKind::Word(w) if w == "FROM"))
    {
        return SingleTableDml::Ineligible {
            reason: "检测到 UPDATE ... FROM 多表关联写操作".into(),
        };
    }

    let rest = stripped.get("UPDATE".len()..).unwrap_or("").trim_start();
    let rest = skip_dml_modifiers(rest);
    let Some(set_pos) = find_top_level_keyword(engine, rest, "SET") else {
        return SingleTableDml::Ineligible {
            reason: "无法定位 UPDATE 的 SET 子句".into(),
        };
    };
    let target_clause = rest[..set_pos].trim();
    if target_clause.is_empty() || contains_top_level_comma(engine, target_clause) {
        return SingleTableDml::Ineligible {
            reason: "检测到多表逗号连接 UPDATE 写操作".into(),
        };
    }
    let Some((schema, table)) = parse_simple_table_ref(target_clause) else {
        return SingleTableDml::Ineligible {
            reason: "目标表表达式含复杂别名或关联子句，无法安全提取单表名".into(),
        };
    };

    let after_set = &rest[set_pos + 3..];
    let Some(where_clause) = extract_top_level_where_clause(engine, after_set) else {
        return SingleTableDml::Ineligible {
            reason: "UPDATE 缺少 WHERE 条件（无界写操作）".into(),
        };
    };

    SingleTableDml::Update {
        schema,
        table,
        where_clause,
    }
}

fn analyze_single_table_delete(
    engine: DbEngine,
    stripped: &str,
    tokens: &[LexToken],
) -> SingleTableDml {
    // PG / MySQL `DELETE FROM t USING other ...` 属于多表删除
    if tokens
        .iter()
        .any(|t| t.depth == 0 && matches!(&t.kind, TokenKind::Word(w) if w == "USING"))
    {
        return SingleTableDml::Ineligible {
            reason: "检测到 DELETE ... USING 多表关联删除".into(),
        };
    }

    let rest = stripped.get("DELETE".len()..).unwrap_or("").trim_start();
    let rest = skip_dml_modifiers(rest);
    let Some(from_pos) = find_top_level_keyword(engine, rest, "FROM") else {
        return SingleTableDml::Ineligible {
            reason: "无法定位 DELETE 的 FROM 子句".into(),
        };
    };
    if !rest[..from_pos].trim().is_empty() {
        return SingleTableDml::Ineligible {
            reason: "检测到多表 DELETE 语法（DELETE 与 FROM 之间存在目标表列表）".into(),
        };
    }

    let after_from = rest[from_pos + 4..].trim_start();
    let after_from = skip_dml_modifiers(after_from);
    let clause_start =
        find_top_level_delete_tail_start(engine, after_from).unwrap_or(after_from.len());
    let target_clause = after_from[..clause_start].trim();
    if target_clause.is_empty() || contains_top_level_comma(engine, target_clause) {
        return SingleTableDml::Ineligible {
            reason: "检测到多表逗号连接 DELETE 写操作".into(),
        };
    }
    let Some((schema, table)) = parse_simple_table_ref(target_clause) else {
        return SingleTableDml::Ineligible {
            reason: "目标表表达式含复杂别名或关联子句，无法安全提取单表名".into(),
        };
    };

    let Some(where_clause) = extract_top_level_where_clause(engine, &after_from[clause_start..])
    else {
        return SingleTableDml::Ineligible {
            reason: "DELETE 缺少 WHERE 条件（无界写操作）".into(),
        };
    };

    SingleTableDml::Delete {
        schema,
        table,
        where_clause,
    }
}

fn strip_leading_ws_and_comments(engine: DbEngine, sql: &str) -> &str {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if i + 1 < len && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if engine == DbEngine::Mysql && bytes[i] == b'#' {
            i += 1;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < len
            && bytes[i] == b'/'
            && bytes[i + 1] == b'*'
            && let Ok(end) = scan_block_comment_end(engine, bytes, i)
        {
            i = end;
            continue;
        }
        break;
    }
    &sql[i..]
}

fn starts_with_sql_word(upper: &str, word: &str) -> bool {
    if !upper.starts_with(word) {
        return false;
    }
    match upper.as_bytes().get(word.len()) {
        None => true,
        Some(&b) => !(b.is_ascii_alphanumeric() || b == b'_'),
    }
}

fn skip_dml_modifiers(mut s: &str) -> &str {
    loop {
        let upper = s.to_ascii_uppercase();
        if starts_with_sql_word(&upper, "ONLY") {
            s = s["ONLY".len()..].trim_start();
        } else if starts_with_sql_word(&upper, "LOW_PRIORITY") {
            s = s["LOW_PRIORITY".len()..].trim_start();
        } else if starts_with_sql_word(&upper, "QUICK") {
            s = s["QUICK".len()..].trim_start();
        } else if starts_with_sql_word(&upper, "IGNORE") {
            s = s["IGNORE".len()..].trim_start();
        } else if starts_with_sql_word(&upper, "OR") {
            let after_or = s["OR".len()..].trim_start();
            let mod_len = after_or
                .bytes()
                .take_while(|b| b.is_ascii_alphabetic())
                .count();
            if mod_len > 0 {
                s = after_or[mod_len..].trim_start();
            } else {
                break;
            }
        } else {
            break;
        }
    }
    s
}

fn find_top_level_keyword(engine: DbEngine, sql: &str, keyword: &str) -> Option<usize> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < len {
        let b = bytes[i];
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if engine == DbEngine::Mysql && b == b'#' {
            i += 1;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i = scan_block_comment_end(engine, bytes, i).ok()?;
            continue;
        }
        if matches!(b, b'\'' | b'"' | b'`') {
            i = scan_quoted_end(engine, bytes, i).ok()?;
            continue;
        }
        if engine == DbEngine::Sqlite && b == b'[' {
            i = scan_sqlite_bracket_ident_end(bytes, i).ok()?;
            continue;
        }
        if engine == DbEngine::Postgres
            && b == b'$'
            && let Some(tag_len) = match_dollar_quote_tag(&bytes[i..])
        {
            i = scan_dollar_quote_end(bytes, i, tag_len).ok()?;
            continue;
        }
        if b == b'(' {
            depth += 1;
            i += 1;
            continue;
        }
        if b == b')' {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if depth == 0 && (b.is_ascii_alphabetic() || b == b'_') {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if sql[start..i].eq_ignore_ascii_case(keyword) {
                return Some(start);
            }
            continue;
        }
        let ch = sql[i..].chars().next()?;
        i += ch.len_utf8();
    }
    None
}

fn contains_top_level_comma(engine: DbEngine, sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < len {
        let b = bytes[i];
        if matches!(b, b'\'' | b'"' | b'`') {
            let Ok(next) = scan_quoted_end(engine, bytes, i) else {
                return true;
            };
            i = next;
            continue;
        }
        if engine == DbEngine::Sqlite && b == b'[' {
            let Ok(next) = scan_sqlite_bracket_ident_end(bytes, i) else {
                return true;
            };
            i = next;
            continue;
        }
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth = depth.saturating_sub(1);
        } else if b == b',' && depth == 0 {
            return true;
        }
        i += 1;
    }
    false
}

fn find_top_level_delete_tail_start(engine: DbEngine, clause: &str) -> Option<usize> {
    let mut earliest: Option<usize> = None;
    for kw in ["WHERE", "ORDER", "LIMIT", "RETURNING", "USING"] {
        if let Some(pos) = find_top_level_keyword(engine, clause, kw) {
            earliest = Some(earliest.map_or(pos, |cur| cur.min(pos)));
        }
    }
    earliest
}

fn extract_top_level_where_clause(engine: DbEngine, clause: &str) -> Option<String> {
    let where_pos = find_top_level_keyword(engine, clause, "WHERE")?;
    let after_where = clause[where_pos + "WHERE".len()..].trim_start();
    let mut end = after_where.len();
    for stop_kw in ["ORDER", "LIMIT", "RETURNING", "GROUP", "HAVING", "OFFSET"] {
        if let Some(pos) = find_top_level_keyword(engine, after_where, stop_kw) {
            end = end.min(pos);
        }
    }
    let cond = after_where[..end].trim();
    if cond.is_empty() {
        None
    } else {
        Some(cond.to_owned())
    }
}

/// 解析简单的单表名引用（支持 `table`、`schema.table` 与引号包裹，不允许带未声明的复杂别名/多表）。
fn parse_simple_table_ref(raw: &str) -> Option<(Option<String>, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // 拆分出标识符段，允许至多一个 `.` 分隔 schema.table，拒绝空白分隔的多词（防止遗漏表别名导致 WHERE 别名失配）
    let mut parts: Vec<String> = Vec::new();
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let (ident, next_i) = parse_single_ident_at(trimmed, i)?;
        parts.push(ident);
        i = next_i;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() {
            if bytes[i] == b'.' && parts.len() == 1 {
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
            } else {
                // 存在额外表别名或非法尾随词：为避免生成 WHERE 中引用了表别名而失效的 SQL，保守拒绝
                return None;
            }
        }
    }
    match parts.len() {
        1 => Some((None, parts.remove(0))),
        2 => {
            let table = parts.pop()?;
            let schema = parts.pop()?;
            Some((Some(schema), table))
        }
        _ => None,
    }
}

fn parse_single_ident_at(s: &str, start: usize) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    let first = *bytes.get(start)?;
    match first {
        b'"' | b'`' => {
            let mut i = start + 1;
            let mut out = String::new();
            while i < bytes.len() {
                if bytes[i] == first {
                    if i + 1 < bytes.len() && bytes[i + 1] == first {
                        out.push(first as char);
                        i += 2;
                        continue;
                    }
                    return if out.is_empty() {
                        None
                    } else {
                        Some((out, i + 1))
                    };
                }
                let ch = s[i..].chars().next()?;
                out.push(ch);
                i += ch.len_utf8();
            }
            None
        }
        b'[' => {
            let close = s[start + 1..].find(']')?;
            let inner = &s[start + 1..start + 1 + close];
            if inner.is_empty() {
                None
            } else {
                Some((inner.to_owned(), start + 1 + close + 1))
            }
        }
        b if b.is_ascii_alphabetic() || b == b'_' => {
            let mut i = start + 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            Some((s[start..i].to_owned(), i))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_limit_rewrites_unbounded_select_and_preserves_existing_limit() {
        let cls = classify_sql(DbEngine::Sqlite, "SELECT * FROM orders -- all rows").unwrap();
        let rw = apply_auto_limit(&cls, 500);
        assert!(rw.limit_appended);
        assert_eq!(rw.probe_limit, Some(501));
        assert_eq!(rw.sql, "SELECT * FROM orders -- all rows\nLIMIT 501");

        // 子查询内有 LIMIT，但顶层无 LIMIT：必须附加顶层 LIMIT。
        let sub = classify_sql(
            DbEngine::Postgres,
            "SELECT * FROM orders WHERE id IN (SELECT id FROM items LIMIT 10);",
        )
        .unwrap();
        let rw_sub = apply_auto_limit(&sub, 500);
        assert!(rw_sub.limit_appended);
        assert!(rw_sub.sql.ends_with("\nLIMIT 501"));

        // 字符串内含 LIMIT 关键字：不应误判为顶层 LIMIT。
        let lit = classify_sql(DbEngine::Mysql, "SELECT 'LIMIT 10' AS tip FROM orders").unwrap();
        assert!(apply_auto_limit(&lit, 500).limit_appended);

        // 已有顶层 LIMIT / FETCH / OFFSET：不重复追加。
        for bounded in [
            "SELECT * FROM orders LIMIT 10",
            "SELECT * FROM orders LIMIT 5, 10",
            "SELECT * FROM orders FETCH FIRST 10 ROWS ONLY",
            "SELECT * FROM orders OFFSET 20",
        ] {
            let c = classify_sql(DbEngine::Postgres, bounded).unwrap();
            let rw_b = apply_auto_limit(&c, 500);
            assert!(!rw_b.limit_appended, "{bounded} 不应重复追加 LIMIT");
            assert_eq!(rw_b.sql, bounded);
        }

        // SHOW / DESCRIBE 不追加 LIMIT。
        let show = classify_sql(DbEngine::Mysql, "SHOW TABLES").unwrap();
        let rw_show = apply_auto_limit(&show, 500);
        assert!(!rw_show.limit_appended);
        assert_eq!(rw_show.sql, "SHOW TABLES");
    }

    #[test]
    fn detects_hidden_writes_locks_cte_and_dialect_escapes() {
        // 可写 CTE
        assert!(matches!(
            classify_sql(
                DbEngine::Postgres,
                "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d"
            ),
            Ok(SqlStatementKind::DmlWrite { .. })
        ));
        // 行锁 SELECT
        for locking in [
            "SELECT * FROM users FOR UPDATE",
            "SELECT * FROM users FOR SHARE",
            "SELECT * FROM users FOR NO KEY UPDATE",
            "SELECT * FROM users FOR KEY SHARE",
            "SELECT * FROM users LOCK IN SHARE MODE",
        ] {
            assert!(
                matches!(
                    classify_sql(DbEngine::Postgres, locking),
                    Ok(SqlStatementKind::DmlWrite { .. })
                ),
                "{locking} 应判为写/加锁"
            );
        }
        // SUBSTRING(... FOR 3) 不应误判为行锁
        assert!(matches!(
            classify_sql(
                DbEngine::Postgres,
                "SELECT SUBSTRING(name FROM 1 FOR 3) FROM users"
            ),
            Ok(SqlStatementKind::ReadOnlyLimitCapable { .. })
        ));
        // INTO OUTFILE / SELECT INTO
        assert!(matches!(
            classify_sql(
                DbEngine::Mysql,
                "SELECT * FROM users INTO OUTFILE '/tmp/dump'"
            ),
            Ok(SqlStatementKind::DmlWrite { .. })
        ));
        // SQLite 单引号不认反斜杠转义：必须识破多语句逃逸
        assert!(matches!(
            classify_sql(DbEngine::Sqlite, r"SELECT '\'; DELETE FROM users --'"),
            Err(SqlGuardError::MultipleStatements {
                contains_non_readonly: true
            })
        ));
        // SQLite 非嵌套块注释：必须识破多语句逃逸
        assert!(matches!(
            classify_sql(DbEngine::Sqlite, "SELECT /* /* */ 1; DROP TABLE users"),
            Err(SqlGuardError::MultipleStatements {
                contains_non_readonly: true
            })
        ));
        // PG 嵌套块注释：内部 `;` 属于注释，合法单语句
        assert!(matches!(
            classify_sql(DbEngine::Postgres, "SELECT /* /* ; */ */ 1"),
            Ok(SqlStatementKind::ReadOnlyLimitCapable { .. })
        ));
        // MySQL 可执行版本注释：一律拒绝
        assert_eq!(
            classify_sql(DbEngine::Mysql, "SELECT /*!80000 1 */ FROM users"),
            Err(SqlGuardError::MysqlExecutableComment)
        );
        // EXPLAIN ANALYZE / ANALYSE 一律拦截（含无括号修饰词与 FORMAT=ANALYZE）
        for bad_explain in [
            "EXPLAIN ANALYZE SELECT 1",
            "EXPLAIN (ANALYZE true) DELETE FROM users",
            "EXPLAIN VERBOSE ANALYZE DELETE FROM users",
            "EXPLAIN (COSTS true) ANALYZE DELETE FROM users",
            "EXPLAIN FORMAT=JSON ANALYZE DELETE FROM users",
            "EXPLAIN FORMAT=ANALYZE DELETE FROM users",
            "EXPLAIN FORMAT = ANALYSE SELECT 1",
            "EXPLAIN FORMAT=(ANALYZE) DELETE FROM users",
            "EXPLAIN ANALYSE UPDATE users SET a = 1",
            "ANALYZE DELETE FROM users",
            "(ANALYZE) DELETE FROM users",
        ] {
            assert_eq!(
                classify_sql(DbEngine::Postgres, bad_explain),
                Ok(SqlStatementKind::ForbiddenAnalyze),
                "{bad_explain} 应判为 ForbiddenAnalyze"
            );
            assert!(validate_explain_sql(DbEngine::Postgres, bad_explain).is_err());
        }
    }

    #[test]
    fn allows_scalar_replace_and_insert_functions_while_blocking_dml_writes() {
        // 标准只读标量函数 REPLACE(...) 与 MySQL INSERT(...) 必须放行
        for readonly_fn in [
            (
                DbEngine::Sqlite,
                "SELECT REPLACE(name, 'a', 'b') FROM users",
            ),
            (
                DbEngine::Postgres,
                "SELECT pg_catalog.replace(name, 'a', 'b') FROM users",
            ),
            (DbEngine::Mysql, "SELECT INSERT('abcdef', 2, 3, 'X')"),
            (
                DbEngine::Sqlite,
                "WITH t AS (SELECT REPLACE(name, 'x', 'y') AS n FROM users) SELECT * FROM t",
            ),
        ] {
            assert!(
                matches!(
                    classify_sql(readonly_fn.0, readonly_fn.1),
                    Ok(SqlStatementKind::ReadOnlyLimitCapable { .. })
                ),
                "{} 应判为只读查询",
                readonly_fn.1
            );
        }

        // 真正 DML（REPLACE INTO / INSERT INTO / 可写 CTE）仍必须 100% 判为 DmlWrite
        for dml in [
            (
                DbEngine::Sqlite,
                "REPLACE INTO users (id, name) VALUES (1, 'a')",
            ),
            (
                DbEngine::Postgres,
                "WITH ins AS (INSERT INTO users (id) VALUES (1) RETURNING *) SELECT * FROM ins",
            ),
            (
                DbEngine::Sqlite,
                "WITH rep AS (REPLACE INTO users (id) VALUES (1)) SELECT * FROM rep",
            ),
            (
                DbEngine::Postgres,
                "WITH upd AS (UPDATE users SET name = REPLACE(name, 'a', 'b') RETURNING *) SELECT * FROM upd",
            ),
        ] {
            assert!(
                matches!(
                    classify_sql(dml.0, dml.1),
                    Ok(SqlStatementKind::DmlWrite { .. })
                ),
                "{} 应判为 DmlWrite",
                dml.1
            );
        }
    }

    #[test]
    fn sqlite_bracket_identifiers_preserve_semicolons_and_quotes_in_split() {
        for valid in [
            "SELECT [a;b] FROM t",
            "SELECT [a'b] FROM t",
            "SELECT [a;b], [c'd] FROM [my;table] WHERE id = 1",
        ] {
            assert!(
                matches!(
                    classify_sql(DbEngine::Sqlite, valid),
                    Ok(SqlStatementKind::ReadOnlyLimitCapable {
                        has_top_level_limit_clause: false,
                        ..
                    })
                ),
                "SQLite 方括号标识符 {valid} 应被识别为合法单条只读查询"
            );
        }

        assert_eq!(
            classify_sql(DbEngine::Sqlite, "SELECT [unclosed FROM t"),
            Err(SqlGuardError::Malformed("未闭合的方括号标识符"))
        );
    }
}
