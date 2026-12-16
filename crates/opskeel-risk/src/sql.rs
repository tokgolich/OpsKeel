//! SQL 风险分析（契约 6.1）：用 sqlparser 按方言解析，逐条语句判定，多语句取最高。
//!
//! 安全约束：
//! - 解析失败 → `ParseOutcome::Failed`，至少 L3；并用词法扫描兜底识别 DROP / GRANT 等更高风险关键字，
//!   只升不降；
//! - 空输入或只有注释 → 按解析失败处理；
//! - 含 MySQL 可执行注释 `/*! ... */` → 注释内容会被 MySQL 执行，按“无法静态确定”抬升到至少 L3，
//!   并对注释内容做关键字扫描；
//! - 未识别的语句类型 → L3（`unknown_command`）。

use std::ops::ControlFlow;

use opskeel_core::{RiskAssessment, RiskCode, RiskLevel};
use sqlparser::ast::{
    BinaryOperator, Expr, LimitClause, Query, Select, SetExpr, Statement, UnaryOperator, Value,
    Visit, Visitor, visit_expressions,
};
use sqlparser::dialect::{Dialect, MySqlDialect, PostgreSqlDialect, SQLiteDialect};
use sqlparser::parser::Parser;
use sqlparser::tokenizer::{Token, Tokenizer};

use crate::MAX_INPUT_BYTES;
use crate::acc::Acc;

use RiskCode as C;
use RiskLevel::{L0, L1, L2, L3, L4};

/// 支持的 SQL 方言（MVP：MySQL / PostgreSQL / SQLite）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SqlDialect {
    MySql,
    Postgres,
    Sqlite,
}

impl SqlDialect {
    fn dialect(self) -> Box<dyn Dialect> {
        match self {
            SqlDialect::MySql => Box::new(MySqlDialect {}),
            SqlDialect::Postgres => Box::new(PostgreSqlDialect {}),
            SqlDialect::Sqlite => Box::new(SQLiteDialect {}),
        }
    }
}

/// 评估一段 SQL（可含多条语句）。
pub fn assess_sql(sql: &str, dialect: SqlDialect) -> RiskAssessment {
    let mut acc = Acc::new();
    if sql.len() > MAX_INPUT_BYTES {
        acc.fail(format!("SQL 超过 {MAX_INPUT_BYTES} 字节上限，拒绝分析"));
        return acc.finish();
    }
    if sql.trim().is_empty() {
        acc.fail("空 SQL");
        return acc.finish();
    }
    let d = dialect.dialect();
    if sql.contains("/*!") {
        acc.dynamic("含 MySQL 可执行注释 /*! */，注释内容会被执行");
        let unwrapped = sql.replace("/*!", "   ");
        keyword_scan(&unwrapped, d.as_ref(), &mut acc);
    }
    match Parser::parse_sql(d.as_ref(), sql) {
        Ok(stmts) if stmts.is_empty() => acc.fail("未解析出任何语句（空语句或只有注释）"),
        Ok(stmts) => {
            for s in &stmts {
                analyze_stmt(s, &mut acc);
                scan_functions(s, &mut acc);
            }
        }
        Err(_) => {
            acc.fail("SQL 解析失败，默认按高风险处理");
            keyword_scan(sql, d.as_ref(), &mut acc);
        }
    }
    acc.finish()
}

fn analyze_stmt(stmt: &Statement, acc: &mut Acc) {
    match stmt {
        Statement::Query(q) => {
            analyze_query(q, false, acc);
            let _ = q.visit(&mut NestedEffectVisitor { acc });
            let text = stmt.to_string().to_ascii_uppercase();
            if text.contains(" INTO OUTFILE") || text.contains(" INTO DUMPFILE") {
                acc.add(
                    L3,
                    C::FileWrite,
                    "SELECT INTO OUTFILE 在数据库服务器上写文件",
                );
            }
        }
        Statement::Insert(_) => {
            acc.add(L2, C::BoundedWrite, "INSERT 写入数据");
            let _ = stmt.visit(&mut NestedEffectVisitor { acc });
        }
        Statement::Update(u) => {
            bounded_write("UPDATE", u.selection.as_ref(), acc);
            let _ = stmt.visit(&mut NestedEffectVisitor { acc });
        }
        Statement::Delete(d) => {
            bounded_write("DELETE", d.selection.as_ref(), acc);
            let _ = stmt.visit(&mut NestedEffectVisitor { acc });
        }
        Statement::Merge(_) => {
            acc.add(L3, C::NoWhereWrite, "MERGE 批量写，影响范围不确定");
            let _ = stmt.visit(&mut NestedEffectVisitor { acc });
        }
        Statement::Explain {
            analyze, statement, ..
        } => {
            // EXPLAIN ANALYZE 会真实执行被分析的语句，按内层语句分级；普通 EXPLAIN 只读。
            if *analyze {
                analyze_stmt(statement, acc);
            }
        }
        Statement::ExplainTable { .. } => {}
        other => {
            let text = other.to_string();
            let words = leading_words(&text);
            let (lvl, reason) = classify_words(&words, &text);
            if let Some((code, msg)) = reason {
                acc.add(lvl, code, msg);
            }
        }
    }
}

fn bounded_write(kind: &str, selection: Option<&Expr>, acc: &mut Acc) {
    match selection {
        None => acc.add(L3, C::NoWhereWrite, format!("{kind} 没有 WHERE 条件")),
        Some(e) if unbounded_where(e) => acc.add(
            L3,
            C::NoWhereWrite,
            format!("{kind} 的 WHERE 条件恒真或不引用任何列，等同于无条件写"),
        ),
        Some(_) => acc.add(L2, C::BoundedWrite, format!("{kind} 带条件的有界写")),
    }
}

fn analyze_query(q: &Query, outer_limited: bool, acc: &mut Acc) {
    if let Some(with) = &q.with {
        for cte in &with.cte_tables {
            analyze_query(&cte.query, false, acc);
        }
    }
    if !q.locks.is_empty() {
        acc.add(
            L2,
            C::BoundedWrite,
            "SELECT ... FOR UPDATE / SHARE 会对行加锁",
        );
    }
    let limited = outer_limited || has_finite_limit(q);
    analyze_set_expr(&q.body, limited, acc);
}

/// 遍历 AST 中全部嵌套查询（FROM 派生表、JOIN 派生表、表达式子查询、CTE、集合运算等），
/// 提取其中不会因外层 `LIMIT` 消除的副作用（行锁、`SELECT INTO`、数据修改子句）。
struct NestedEffectVisitor<'a> {
    acc: &'a mut Acc,
}

impl Visitor for NestedEffectVisitor<'_> {
    type Break = ();

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        if !query.locks.is_empty() {
            self.acc.add(
                L2,
                C::BoundedWrite,
                "SELECT ... FOR UPDATE / SHARE 会对行加锁",
            );
        }
        match query.body.as_ref() {
            SetExpr::Insert(_) => self.acc.add(L2, C::BoundedWrite, "INSERT 写入数据"),
            SetExpr::Update(s) | SetExpr::Delete(s) | SetExpr::Merge(s) => match s {
                Statement::Update(u) => {
                    bounded_write("UPDATE", u.selection.as_ref(), self.acc);
                }
                Statement::Delete(d) => {
                    bounded_write("DELETE", d.selection.as_ref(), self.acc);
                }
                Statement::Merge(_) => {
                    self.acc
                        .add(L3, C::NoWhereWrite, "MERGE 批量写，影响范围不确定");
                }
                _ => {}
            },
            _ => {}
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_select(&mut self, select: &Select) -> ControlFlow<Self::Break> {
        if select.into.is_some() {
            self.acc.add(L3, C::Ddl, "SELECT INTO 会创建新表并写入");
        }
        ControlFlow::Continue(())
    }
}

/// 仅在查询明确给出可静态确认的非负整数返回行数上限时返回 `true`；
/// 单独 `OFFSET`、`LIMIT ALL`、`LIMIT NULL`、`LIMIT -1`、`LIMIT (0 - 1)`、动态表达式或 `FETCH ... PERCENT` 均保守视为无界。
fn has_finite_limit(q: &Query) -> bool {
    let limit_bounded = match &q.limit_clause {
        Some(LimitClause::LimitOffset {
            limit: Some(expr), ..
        }) => is_finite_limit_expr(expr),
        Some(LimitClause::LimitOffset { limit: None, .. }) => false,
        Some(LimitClause::OffsetCommaLimit { limit, .. }) => is_finite_limit_expr(limit),
        None => false,
    };
    let fetch_bounded = match &q.fetch {
        Some(f) if f.percent => false,
        Some(f) => match &f.quantity {
            Some(expr) => is_finite_limit_expr(expr),
            None => true, // `FETCH FIRST ROW ONLY` 省略数量时固定为 1 行
        },
        None => false,
    };
    limit_bounded || fetch_bounded
}

fn is_finite_limit_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Nested(inner) => is_finite_limit_expr(inner),
        Expr::UnaryOp {
            op: UnaryOperator::Plus,
            expr: inner,
        } => is_finite_limit_expr(inner),
        Expr::Value(v) => matches!(&v.value, Value::Number(n, _) if n.parse::<u64>().is_ok()),
        _ => false,
    }
}

fn analyze_set_expr(body: &SetExpr, limited: bool, acc: &mut Acc) {
    match body {
        SetExpr::Select(s) => {
            if s.into.is_some() {
                acc.add(L3, C::Ddl, "SELECT INTO 会创建新表并写入");
            }
            let limited = limited || s.top.is_some();
            if !s.from.is_empty() && !limited {
                match &s.selection {
                    None => acc.add(
                        L1,
                        C::FullTableScan,
                        "无 WHERE、无 LIMIT 的查询，可能全表扫描（自动主体将附加 LIMIT）",
                    ),
                    Some(e) if unbounded_where(e) => acc.add(
                        L1,
                        C::FullTableScan,
                        "WHERE 条件恒真且无 LIMIT，可能全表扫描",
                    ),
                    Some(_) => {}
                }
            }
        }
        SetExpr::Query(q) => analyze_query(q, limited, acc),
        SetExpr::SetOperation { left, right, .. } => {
            analyze_set_expr(left, limited, acc);
            analyze_set_expr(right, limited, acc);
        }
        SetExpr::Values(_) => {}
        SetExpr::Insert(s) | SetExpr::Update(s) | SetExpr::Delete(s) | SetExpr::Merge(s) => {
            analyze_stmt(s, acc);
        }
        SetExpr::Table(_) => {
            if !limited {
                acc.add(L1, C::FullTableScan, "TABLE 语句读取整表");
            }
        }
    }
}

/// WHERE 是否等同于无条件：不引用任何列（常量表达式）、`OR` 任一侧恒真、或 `x = x` 自反比较。
fn unbounded_where(e: &Expr) -> bool {
    if !has_column_ref(e) {
        return true;
    }
    match e {
        Expr::BinaryOp {
            left,
            op: BinaryOperator::Or,
            right,
        } => unbounded_where(left) || unbounded_where(right),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::Eq | BinaryOperator::GtEq | BinaryOperator::LtEq,
            right,
        } => left == right,
        Expr::Nested(inner) => unbounded_where(inner),
        _ => false,
    }
}

fn has_column_ref(e: &Expr) -> bool {
    visit_expressions(e, |x| match x {
        Expr::Identifier(_)
        | Expr::CompoundIdentifier(_)
        | Expr::Subquery(_)
        | Expr::Exists { .. } => ControlFlow::Break(()),
        _ => ControlFlow::Continue(()),
    })
    .is_break()
}

/// 有副作用的内置函数（只升不降）。用户自定义函数的副作用无法静态识别（已知局限）。
fn scan_functions(stmt: &Statement, acc: &mut Acc) {
    let _ = visit_expressions(stmt, |e| {
        if let Expr::Function(f) = e {
            let full = f.name.to_string().to_ascii_lowercase();
            let name = full
                .rsplit('.')
                .next()
                .unwrap_or(&full)
                .trim_matches(['"', '`', '['])
                .trim_end_matches(']')
                .to_string();
            let hit: Option<(RiskLevel, RiskCode, &str)> = match name.as_str() {
                "pg_terminate_backend" | "pg_cancel_backend" => {
                    Some((L3, C::ProcessKill, "调用函数终止数据库会话"))
                }
                "pg_read_file"
                | "pg_read_binary_file"
                | "pg_ls_dir"
                | "pg_stat_file"
                | "load_file"
                | "lo_import"
                | "readfile" => Some((L1, C::SensitiveRead, "调用函数读取服务器文件")),
                "lo_export" | "pg_file_write" | "writefile" => {
                    Some((L3, C::FileWrite, "调用函数在服务器上写文件"))
                }
                "dblink" | "dblink_exec" | "sys_exec" | "sys_eval" | "xp_cmdshell"
                | "load_extension" => Some((L3, C::DynamicCode, "调用函数执行外部命令或远程语句")),
                "pg_reload_conf"
                | "set_config"
                | "pg_rotate_logfile"
                | "pg_switch_wal"
                | "pg_promote"
                | "pg_create_restore_point" => {
                    Some((L3, C::ServerAdmin, "调用函数修改服务端配置或状态"))
                }
                "pg_drop_replication_slot" | "lo_unlink" => {
                    Some((L3, C::DropObject, "调用函数删除服务端对象"))
                }
                "nextval" | "setval" => Some((L2, C::BoundedWrite, "调用函数修改序列值")),
                "sleep" | "pg_sleep" | "pg_sleep_for" | "pg_sleep_until" | "benchmark" => {
                    Some((L1, C::UnknownCommand, "调用函数长时间占用连接"))
                }
                _ => None,
            };
            if let Some((lvl, code, msg)) = hit {
                acc.add(lvl, code, msg);
            }
        }
        ControlFlow::<()>::Continue(())
    });
}

fn leading_words(text: &str) -> Vec<String> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .take(4)
        .map(str::to_ascii_uppercase)
        .collect()
}

type Reason = Option<(RiskCode, String)>;

/// 按语句开头关键字分级（用于结构化分析之外的语句类型，以及解析失败时的兜底）。
fn classify_words(w: &[String], raw: &str) -> (RiskLevel, Reason) {
    let first = w.first().map(String::as_str).unwrap_or("");
    let second = w.get(1).map(String::as_str).unwrap_or("");
    let upper = raw.to_ascii_uppercase();
    let r = |lvl, code, msg: &str| (lvl, Some((code, msg.to_string())));
    match first {
        "SELECT" | "WITH" | "VALUES" | "SHOW" | "DESCRIBE" | "DESC" | "EXPLAIN" | "USE"
        | "BEGIN" | "COMMIT" | "ROLLBACK" | "SAVEPOINT" | "RELEASE" | "END" | "UNLOCK"
        | "DECLARE" | "FETCH" | "CLOSE" | "LISTEN" | "UNLISTEN" | "DEALLOCATE" | "DISCARD"
        | "ABORT" => (L0, None),
        "START" if matches!(second, "TRANSACTION" | "") => (L0, None),
        "START" | "STOP" => r(L3, C::ServerAdmin, "启停复制或服务端组件"),
        "CHANGE" => r(L4, C::ServerAdmin, "修改复制源配置"),
        "INSERT" | "REPLACE" | "UPSERT" => r(L2, C::BoundedWrite, "写入数据"),
        "UPDATE" | "DELETE" => {
            if upper.contains("WHERE") {
                r(L2, C::BoundedWrite, "带条件的写")
            } else {
                r(L3, C::NoWhereWrite, "写语句没有 WHERE 条件")
            }
        }
        "MERGE" => r(L3, C::NoWhereWrite, "MERGE 批量写，影响范围不确定"),
        "CREATE" | "ALTER" if w.iter().any(|x| x == "USER" || x == "ROLE") => {
            r(L4, C::PrivilegeChange, "创建或修改数据库账户 / 角色")
        }
        "ALTER" if second == "SYSTEM" => r(L4, C::ServerAdmin, "ALTER SYSTEM 修改服务端配置"),
        "CREATE" | "ALTER" | "RENAME" | "COMMENT" => {
            r(L3, C::Ddl, "DDL 结构变更（MySQL 下隐式提交、不可预览）")
        }
        "DROP" => r(L4, C::DropObject, "DROP 不可逆删除对象"),
        "TRUNCATE" => r(L3, C::Truncate, "TRUNCATE 清空整表"),
        "GRANT" | "REVOKE" | "REASSIGN" | "SECURITY" => r(L4, C::PrivilegeChange, "权限变更"),
        "SET" => {
            if matches!(second, "GLOBAL" | "PERSIST" | "PERSIST_ONLY") || upper.contains("@@GLOBAL")
            {
                r(L3, C::ServerAdmin, "修改全局服务端变量")
            } else if second == "PASSWORD" {
                r(L4, C::PrivilegeChange, "修改账户密码")
            } else {
                r(L1, C::ServerAdmin, "修改会话变量")
            }
        }
        "COPY" => {
            if upper.contains("PROGRAM") {
                r(
                    L4,
                    C::DynamicCode,
                    "COPY ... PROGRAM 在数据库服务器上执行系统命令",
                )
            } else if w.iter().any(|x| x == "FROM") {
                r(L2, C::BoundedWrite, "COPY FROM 批量导入数据")
            } else if upper.contains("STDOUT") {
                r(L1, C::FullTableScan, "COPY TO STDOUT 导出整表")
            } else {
                r(L3, C::FileWrite, "COPY TO 在数据库服务器上写文件")
            }
        }
        "LOAD" if second == "DATA" || second == "XML" => {
            r(L2, C::BoundedWrite, "LOAD DATA 批量导入")
        }
        "LOAD" | "INSTALL" | "UNINSTALL" => r(L4, C::ServerAdmin, "加载或卸载服务端插件 / 扩展"),
        "CALL" | "EXECUTE" | "EXEC" | "DO" | "PREPARE" | "HANDLER" => {
            r(L3, C::DynamicCode, "执行存储过程或动态语句，内容不可知")
        }
        "VACUUM" | "OPTIMIZE" | "REINDEX" | "CLUSTER" | "REPAIR" | "REFRESH" => {
            r(L3, C::Ddl, "维护操作可能长时间锁表")
        }
        "ANALYZE" | "CHECKSUM" | "CHECK" => r(L1, C::FullTableScan, "统计 / 校验操作会扫描整表"),
        "KILL" => r(L3, C::ProcessKill, "KILL 终止数据库会话"),
        "FLUSH" | "RESET" | "PURGE" => r(L3, C::ServerAdmin, "刷新或重置服务端状态"),
        "SHUTDOWN" | "RESTART" => r(L4, C::ServerAdmin, "关闭或重启数据库服务"),
        "PRAGMA" => {
            if raw.contains('=') || raw.contains('(') {
                r(L3, C::ServerAdmin, "PRAGMA 修改数据库设置")
            } else {
                (L0, None)
            }
        }
        "ATTACH" | "DETACH" => r(L3, C::Ddl, "ATTACH / DETACH 数据库文件"),
        "LOCK" => r(L2, C::BoundedWrite, "LOCK TABLES 锁表"),
        "NOTIFY" => r(L1, C::UnknownCommand, "发送通知"),
        _ => r(L3, C::UnknownCommand, "未识别的语句类型，按高风险处理"),
    }
}

/// 解析失败或含可执行注释时的词法兜底：按分号切段，逐段看开头关键字，
/// 并在任意位置出现 DROP / GRANT / REVOKE / TRUNCATE / SHUTDOWN 时抬升。只升不降。
fn keyword_scan(text: &str, d: &dyn Dialect, acc: &mut Acc) {
    let segments: Vec<(Vec<String>, String)> = match Tokenizer::new(d, text).tokenize() {
        Ok(tokens) => {
            let mut segs = Vec::new();
            let mut words = Vec::new();
            let mut raw = String::new();
            for t in tokens {
                match &t {
                    Token::SemiColon => {
                        segs.push((std::mem::take(&mut words), std::mem::take(&mut raw)));
                        continue;
                    }
                    Token::Word(w) if w.quote_style.is_none() => {
                        words.push(w.value.to_ascii_uppercase());
                    }
                    _ => {}
                }
                raw.push_str(&t.to_string());
            }
            segs.push((words, raw));
            segs
        }
        Err(_) => {
            // 词法也失败（如引号未闭合）：退化为按非字母数字切词。
            let words: Vec<String> = text
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .filter(|w| !w.is_empty())
                .map(str::to_ascii_uppercase)
                .collect();
            vec![(words, text.to_string())]
        }
    };
    for (words, raw) in segments {
        if words.is_empty() {
            continue;
        }
        let (lvl, reason) = classify_words(&words, &raw);
        if let Some((code, msg)) = reason {
            acc.add(lvl, code, format!("关键字兜底：{msg}"));
        }
        for w in &words {
            let hit = match w.as_str() {
                "DROP" => Some((L4, C::DropObject, "出现 DROP 关键字")),
                "GRANT" | "REVOKE" => Some((L4, C::PrivilegeChange, "出现权限变更关键字")),
                "TRUNCATE" => Some((L3, C::Truncate, "出现 TRUNCATE 关键字")),
                "SHUTDOWN" => Some((L4, C::ServerAdmin, "出现 SHUTDOWN 关键字")),
                _ => None,
            };
            if let Some((lvl, code, msg)) = hit {
                acc.add(lvl, code, format!("关键字兜底：{msg}"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opskeel_core::ParseOutcome;

    fn lvl(sql: &str) -> RiskLevel {
        assess_sql(sql, SqlDialect::Postgres).level()
    }

    #[test]
    fn unbounded_where_detection() {
        assert_eq!(lvl("DELETE FROM t WHERE 1=1"), L3);
        assert_eq!(lvl("DELETE FROM t WHERE id = 5 OR 1=1"), L3);
        assert_eq!(lvl("DELETE FROM t WHERE id = id"), L3);
        assert_eq!(lvl("DELETE FROM t WHERE id = 5"), L2);
        assert_eq!(lvl("DELETE FROM t WHERE id IN (SELECT id FROM u)"), L2);
    }

    #[test]
    fn empty_and_comment_only_fail_safe() {
        for s in ["", "  ", "-- only comment", "/* x */", ";"] {
            let a = assess_sql(s, SqlDialect::MySql);
            assert!(a.level() >= L3, "{s:?}");
            assert_eq!(a.parsed(), ParseOutcome::Failed, "{s:?}");
        }
    }

    #[test]
    fn tokenizer_failure_still_scans_keywords() {
        let a = assess_sql("DROP TABLE x; SELECT 'unterminated", SqlDialect::Postgres);
        assert_eq!(a.parsed(), ParseOutcome::Failed);
        assert_eq!(a.level(), L4);
    }

    #[test]
    fn select_variants() {
        assert_eq!(lvl("SELECT 1"), L0);
        assert_eq!(lvl("SELECT * FROM t LIMIT 10"), L0);
        assert_eq!(lvl("SELECT * FROM t WHERE TRUE"), L1);
        assert_eq!(lvl("SELECT * FROM a UNION SELECT * FROM b LIMIT 5"), L0);
        assert_eq!(lvl("SELECT * FROM t FOR UPDATE"), L2);
        assert_eq!(lvl("SELECT * INTO t2 FROM t"), L3);
    }

    #[test]
    fn nested_query_side_effects_are_not_masked_by_outer_limit() {
        // 派生表含 FOR UPDATE，外层 LIMIT 1 不能消除行锁风险
        let derived = assess_sql(
            "SELECT * FROM (SELECT * FROM fixture WHERE id = 1 FOR UPDATE) AS t LIMIT 1",
            SqlDialect::Postgres,
        );
        assert_eq!(derived.parsed(), ParseOutcome::Parsed);
        assert_eq!(derived.level(), L2);
        assert!(
            derived
                .reasons()
                .iter()
                .any(|r| r.code() == C::BoundedWrite)
        );

        // 表达式子查询（标量 / EXISTS / IN）含 FOR UPDATE
        for sql in [
            "SELECT (SELECT id FROM fixture WHERE id = 1 FOR UPDATE) LIMIT 1",
            "SELECT * FROM a WHERE EXISTS (SELECT 1 FROM fixture WHERE id = 1 FOR UPDATE) LIMIT 1",
            "SELECT * FROM a JOIN (SELECT * FROM fixture WHERE id = 1 FOR SHARE) AS b ON a.id = b.id LIMIT 1",
            "SELECT * FROM (SELECT * FROM (SELECT * FROM fixture WHERE id = 1 FOR UPDATE) AS s1) AS s2 LIMIT 1",
        ] {
            let a = assess_sql(sql, SqlDialect::Postgres);
            assert_eq!(a.parsed(), ParseOutcome::Parsed, "{sql}");
            assert_eq!(a.level(), L2, "{sql}");
        }

        // 普通只读派生表与表达式子查询对照保持 L0
        for sql in [
            "SELECT * FROM (SELECT * FROM fixture WHERE id = 1) AS t LIMIT 1",
            "SELECT (SELECT id FROM fixture WHERE id = 1) AS x",
            "SELECT * FROM fixture WHERE id IN (SELECT id FROM fixture WHERE id = 1) LIMIT 10",
            "EXPLAIN SELECT * FROM (SELECT * FROM fixture WHERE id = 1 FOR UPDATE) AS t LIMIT 1",
        ] {
            let a = assess_sql(sql, SqlDialect::Postgres);
            assert_eq!(a.parsed(), ParseOutcome::Parsed, "{sql}");
            assert_eq!(a.level(), L0, "{sql}");
        }
    }

    #[test]
    fn offset_only_and_limit_all_do_not_bound_rows() {
        // 单独 OFFSET、LIMIT ALL、LIMIT ALL OFFSET、LIMIT NULL 均不限制返回行数 -> L1
        for sql in [
            "SELECT * FROM fixture OFFSET 1",
            "SELECT * FROM fixture LIMIT ALL",
            "SELECT * FROM fixture LIMIT ALL OFFSET 5",
            "SELECT * FROM fixture LIMIT NULL",
        ] {
            let a = assess_sql(sql, SqlDialect::Postgres);
            assert_eq!(a.parsed(), ParseOutcome::Parsed, "{sql}");
            assert_eq!(a.level(), L1, "{sql}");
            assert!(
                a.reasons().iter().any(|r| r.code() == C::FullTableScan),
                "{sql}"
            );
        }

        // SQLite LIMIT -1 与 LIMIT (0 - 1) 均不限制返回行数 -> L1
        for sql in [
            "SELECT * FROM fixture LIMIT -1",
            "SELECT * FROM fixture LIMIT (0 - 1)",
        ] {
            let neg = assess_sql(sql, SqlDialect::Sqlite);
            assert_eq!(neg.parsed(), ParseOutcome::Parsed, "{sql}");
            assert_eq!(neg.level(), L1, "{sql}");
            assert!(
                neg.reasons().iter().any(|r| r.code() == C::FullTableScan),
                "{sql}"
            );
        }

        // 有限 LIMIT（含 OFFSET、MySQL offset,limit、FETCH FIRST）仍为 L0
        assert_eq!(lvl("SELECT * FROM fixture LIMIT 10"), L0);
        assert_eq!(lvl("SELECT * FROM fixture LIMIT 10 OFFSET 1"), L0);
        assert_eq!(lvl("SELECT * FROM fixture FETCH FIRST 10 ROWS ONLY"), L0);
        assert_eq!(
            assess_sql("SELECT * FROM fixture LIMIT 5, 10", SqlDialect::MySql).level(),
            L0
        );
    }
}
