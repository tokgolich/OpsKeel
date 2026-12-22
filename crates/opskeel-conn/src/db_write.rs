//! 受控数据库写执行、非生产 DML 事务试跑抽样预览、单表主键行快照与流式分批导出原语。
//!
//! 安全约束（ADR-001 §2.3、ADR-002 §2.1）：
//! - 所有写执行均走独立按需构建的 [`WritableDbPool`]，与只读连接池严格隔离；
//! - `preview_dml_in_tx` 默认拒绝 `Prod` 与 `Unknown`（按生产处理）环境，超时强制 ≤ 5 秒，
//!   仅允许单条 DML 语句，并在任意成功/错误路径下强制 `ROLLBACK`（失败时立即销毁连接防脏池）；
//! - `snapshot_rows_by_pk` 严格校验单表存在且具有匹配主键（无主键表拒绝），全部主键条件参数化绑定；
//! - `export_query_stream` 运行在只读连接池上，按批次增量输出并受行数上限与提前 Drop 中断保护。

use std::collections::HashSet;
use std::error::Error as StdError;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use opskeel_core::Environment;
use serde_json::Value;
use sqlx::mysql::MySqlPool;
use sqlx::pool::PoolConnection;
use sqlx::postgres::PgPool;
use sqlx::sqlite::SqlitePool;
use sqlx::{AssertSqlSafe, Column, Executor, SqlSafeStr, Statement, TypeInfo};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::decode::{
    decode_mysql_row, decode_pg_row, decode_sqlite_row, mysql_columns, pg_columns, sqlite_columns,
};
use crate::error::{ConnError, duration_to_ms, map_sqlx_error};
use crate::explain::{ensure_single_statement, skip_ws_and_comments};
use crate::manager::{CLOSE_GRACE, ENGINE_CANCEL_GRACE};
use crate::pool::{ReadOnlyDbPool, WritableDbPool};
use crate::types::{
    DEFAULT_EXPORT_BATCH_SIZE, DEFAULT_EXPORT_MAX_ROWS, DEFAULT_PK_SNAPSHOT_MAX_ROWS,
    DEFAULT_PREVIEW_SAMPLE_LIMIT, DbEngine, DbExportBatch, DbExportRequest, DmlPreviewRequest,
    DmlPreviewResult, HARD_MAX_EXPORT_BATCH_SIZE, HARD_MAX_PK_SNAPSHOT_ROWS,
    HARD_MAX_PREVIEW_SAMPLE_LIMIT, MAX_PREVIEW_TIMEOUT, PkRowSnapshot, PkSnapshotRequest,
    QueryColumn, SchemaSnapshot, TableKind, TableSchema, WriteResult,
};

/// 流式导出默认整次超时（60 秒）。
const DEFAULT_EXPORT_TIMEOUT: Duration = Duration::from_secs(60);

/// 流式导出总行数硬上限（避免调用方传入极大 `max_rows` 引发无界内存增长）。
const HARD_MAX_EXPORT_ROWS: usize = 1_000_000;

/// 流式导出有界通道容量（批次数）。
const EXPORT_CHANNEL_CAPACITY: usize = 16;

/// 当消费者极慢导致有界通道暂满时的最大溢出暂存行数，超限即提前触发保护中止防止 OOM。
const MAX_PENDING_EXPORT_ROWS: usize = 50_000;

/// 规整后的 DML 试跑预览参数。
pub(crate) struct PreparedDmlPreview {
    pub(crate) single_sql: String,
    pub(crate) sample_sql: Option<String>,
    pub(crate) sample_is_auto_synthesized: bool,
    pub(crate) sample_limit: usize,
    pub(crate) timeout: Duration,
}

/// 单次 DML 试跑预览的执行上下文（封装参数以保持签名整洁）。
pub(crate) struct DmlPreviewExecParams<'a> {
    pub(crate) single_sql: &'a str,
    pub(crate) sample_sql: Option<&'a str>,
    pub(crate) sample_is_auto_synthesized: bool,
    pub(crate) sample_limit: usize,
    pub(crate) timeout: Duration,
    pub(crate) deadline: Instant,
    pub(crate) use_savepoint: bool,
    pub(crate) cancel_flag: Option<&'a Arc<AtomicBool>>,
}

/// 供 `db_write` 与 `db_session` 复用的原始查询结果行。
pub(crate) struct RawConnRows {
    pub(crate) columns: Vec<QueryColumn>,
    pub(crate) rows: Vec<Vec<Value>>,
    pub(crate) truncated: bool,
}

/// 预览试跑主体内部输出（避免复杂多元组类型）。
struct PreviewBodyOutput {
    rows_affected: u64,
    columns: Vec<QueryColumn>,
    before: Vec<Vec<Value>>,
    after: Vec<Vec<Value>>,
    sample_truncated: bool,
}

#[derive(Debug)]
struct StreamStopLimit;

impl fmt::Display for StreamStopLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("stream row limit reached")
    }
}

impl StdError for StreamStopLimit {}

#[derive(Debug)]
struct StreamStopDecode;

impl fmt::Display for StreamStopDecode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("stream decode aborted")
    }
}

impl StdError for StreamStopDecode {}

#[derive(Debug)]
struct StreamStopCancelled;

impl fmt::Display for StreamStopCancelled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("stream cancelled by consumer")
    }
}

impl StdError for StreamStopCancelled {}

#[derive(Debug)]
struct StreamStopBackpressure;

impl fmt::Display for StreamStopBackpressure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("stream export buffer limit reached")
    }
}

impl StdError for StreamStopBackpressure {}

fn is_limit_stop(err: &sqlx::Error) -> bool {
    matches!(err, sqlx::Error::Decode(inner) if inner.is::<StreamStopLimit>())
}

fn is_decode_stop(err: &sqlx::Error) -> bool {
    matches!(err, sqlx::Error::Decode(inner) if inner.is::<StreamStopDecode>())
}

fn is_cancel_stop(err: &sqlx::Error) -> bool {
    matches!(err, sqlx::Error::Decode(inner) if inner.is::<StreamStopCancelled>())
}

fn is_backpressure_stop(err: &sqlx::Error) -> bool {
    matches!(err, sqlx::Error::Decode(inner) if inner.is::<StreamStopBackpressure>())
}

/// 在可写连接池上执行单条受控写语句，返回 `rows_affected` 与耗时。
pub(crate) async fn execute_write_on_pool(
    pool: &WritableDbPool,
    sql: &str,
    timeout: Duration,
) -> Result<WriteResult, ConnError> {
    let engine = pool.engine();
    let single_sql = ensure_single_statement(engine, sql)?;
    let started = Instant::now();
    let deadline = started + timeout;

    let rows_affected = match pool {
        WritableDbPool::Sqlite(p) => {
            let mut conn =
                acquire_with_timeout(p, engine, "execute_write", timeout, deadline).await?;
            let res = exec_sqlite_write_conn(
                &mut conn,
                &single_sql,
                "execute_write",
                timeout,
                deadline,
                None,
            )
            .await;
            match res {
                Ok(affected) => affected,
                Err((err, dirty)) => {
                    if dirty {
                        discard_sqlite_conn(conn).await;
                    }
                    return Err(err);
                }
            }
        }
        WritableDbPool::Mysql { pool: p, .. } => {
            let mut conn =
                acquire_with_timeout(p, engine, "execute_write", timeout, deadline).await?;
            let res =
                exec_mysql_write_conn(&mut conn, &single_sql, "execute_write", timeout, deadline)
                    .await;
            match res {
                Ok(affected) => affected,
                Err((err, dirty)) => {
                    if dirty {
                        discard_mysql_conn(conn).await;
                    }
                    return Err(err);
                }
            }
        }
        WritableDbPool::Postgres(p) => {
            let mut conn =
                acquire_with_timeout(p, engine, "execute_write", timeout, deadline).await?;
            let res = exec_pg_write_conn(
                &mut conn,
                &single_sql,
                "execute_write",
                timeout,
                deadline,
                false,
            )
            .await;
            match res {
                Ok(affected) => affected,
                Err((err, dirty)) => {
                    if dirty {
                        discard_pg_conn(conn).await;
                    }
                    return Err(err);
                }
            }
        }
    };

    Ok(WriteResult {
        engine,
        rows_affected,
        duration_ms: duration_to_ms(started.elapsed()),
    })
}

/// 在独立事务内执行非生产 DML 试跑抽样预览，并在所有路径强制 `ROLLBACK` 保证零副作用。
pub(crate) async fn preview_dml_on_pool(
    pool: &WritableDbPool,
    environment: Environment,
    request: &DmlPreviewRequest,
) -> Result<DmlPreviewResult, ConnError> {
    validate_preview_environment(environment)?;
    let engine = pool.engine();
    let prepared = prepare_dml_preview_params(engine, request)?;
    let started = Instant::now();
    let deadline = started + prepared.timeout;

    let params = DmlPreviewExecParams {
        single_sql: &prepared.single_sql,
        sample_sql: prepared.sample_sql.as_deref(),
        sample_is_auto_synthesized: prepared.sample_is_auto_synthesized,
        sample_limit: prepared.sample_limit,
        timeout: prepared.timeout,
        deadline,
        use_savepoint: false,
        cancel_flag: None,
    };

    match pool {
        WritableDbPool::Sqlite(p) => {
            let mut conn =
                acquire_with_timeout(p, engine, "preview_dml_in_tx", prepared.timeout, deadline)
                    .await?;
            let res = preview_dml_on_sqlite_conn(&mut conn, &params).await;
            match res {
                Ok(mut preview) => {
                    preview.duration_ms = duration_to_ms(started.elapsed());
                    Ok(preview)
                }
                Err((err, dirty)) => {
                    if dirty {
                        discard_sqlite_conn(conn).await;
                    }
                    Err(err)
                }
            }
        }
        WritableDbPool::Mysql { pool: p, .. } => {
            let mut conn =
                acquire_with_timeout(p, engine, "preview_dml_in_tx", prepared.timeout, deadline)
                    .await?;
            let res = preview_dml_on_mysql_conn(&mut conn, &params).await;
            match res {
                Ok(mut preview) => {
                    preview.duration_ms = duration_to_ms(started.elapsed());
                    Ok(preview)
                }
                Err((err, dirty)) => {
                    if dirty {
                        discard_mysql_conn(conn).await;
                    }
                    Err(err)
                }
            }
        }
        WritableDbPool::Postgres(p) => {
            let mut conn =
                acquire_with_timeout(p, engine, "preview_dml_in_tx", prepared.timeout, deadline)
                    .await?;
            let res = preview_dml_on_pg_conn(&mut conn, &params).await;
            match res {
                Ok(mut preview) => {
                    preview.duration_ms = duration_to_ms(started.elapsed());
                    Ok(preview)
                }
                Err((err, dirty)) => {
                    if dirty {
                        discard_pg_conn(conn).await;
                    }
                    Err(err)
                }
            }
        }
    }
}

/// 校验环境是否允许事务内写试跑预览（ADR-001 §2.3：`Prod`/`Unknown` 一律拒绝）。
pub(crate) fn validate_preview_environment(environment: Environment) -> Result<(), ConnError> {
    if environment.is_prod_like() {
        return Err(ConnError::PreviewUnavailable {
            detail: "生产或未标注环境默认禁止在写事务内试跑 DML 预览，请改用只读 EXPLAIN 估算预览"
                .into(),
        });
    }
    Ok(())
}

/// 校验并规整 DML 试跑预览参数：确保单条纯 DML 语句、5 秒硬超时上限与有界抽样语句。
pub(crate) fn prepare_dml_preview_params(
    engine: DbEngine,
    request: &DmlPreviewRequest,
) -> Result<PreparedDmlPreview, ConnError> {
    let single_sql = ensure_single_statement(engine, &request.sql)?;
    ensure_dml_statement(engine, &single_sql)?;

    let timeout = match request.timeout {
        Some(d) if d.is_zero() => {
            return Err(ConnError::InvalidInput {
                detail: "timeout 必须大于 0".into(),
            });
        }
        Some(d) => d.min(MAX_PREVIEW_TIMEOUT),
        None => MAX_PREVIEW_TIMEOUT,
    };

    let sample_limit = match request.sample_limit {
        Some(0) => {
            return Err(ConnError::InvalidInput {
                detail: "sample_limit 必须大于 0".into(),
            });
        }
        Some(n) => n.min(HARD_MAX_PREVIEW_SAMPLE_LIMIT),
        None => DEFAULT_PREVIEW_SAMPLE_LIMIT,
    };

    let (sample_sql, sample_is_auto_synthesized) = match request.sample_select_sql.as_deref() {
        Some(raw) => {
            let clean = ensure_single_statement(engine, raw)?;
            ensure_select_statement(engine, &clean)?;
            (Some(clean), false)
        }
        None => (
            synthesize_dml_sample_select(engine, &single_sql, sample_limit),
            true,
        ),
    };

    Ok(PreparedDmlPreview {
        single_sql,
        sample_sql,
        sample_is_auto_synthesized,
        sample_limit,
        timeout,
    })
}

fn ensure_dml_statement(engine: DbEngine, single_sql: &str) -> Result<(), ConnError> {
    let body = skip_ws_and_comments(engine, single_sql)?;
    let keyword = leading_keyword(body);
    match keyword.as_str() {
        "INSERT" | "UPDATE" | "DELETE" | "REPLACE" | "MERGE" => Ok(()),
        _ => Err(ConnError::PreviewUnavailable {
            detail: format!(
                "事务试跑预览仅支持单条 DML（INSERT/UPDATE/DELETE/REPLACE/MERGE），已拒绝 '{keyword}'"
            ),
        }),
    }
}

fn ensure_select_statement(engine: DbEngine, single_sql: &str) -> Result<(), ConnError> {
    let body = skip_ws_and_comments(engine, single_sql)?;
    let keyword = leading_keyword(body);
    match keyword.as_str() {
        "SELECT" | "WITH" | "VALUES" | "TABLE" => Ok(()),
        _ => Err(ConnError::InvalidInput {
            detail: format!("sample_select_sql 必须是只读查询语句，已拒绝 '{keyword}'"),
        }),
    }
}

fn leading_keyword(sql: &str) -> String {
    sql.chars()
        .take_while(|c| c.is_ascii_alphabetic() || *c == '_')
        .collect::<String>()
        .to_ascii_uppercase()
}

/// 尽力从单表 `UPDATE` / `DELETE` 语句自动构造有界抽样 `SELECT * FROM <table> [WHERE ...] LIMIT N`。
fn synthesize_dml_sample_select(
    engine: DbEngine,
    single_sql: &str,
    sample_limit: usize,
) -> Option<String> {
    let body = skip_ws_and_comments(engine, single_sql).ok()?;
    let upper = body.to_ascii_uppercase();

    if starts_with_word(&upper, "UPDATE") {
        let rest = body["UPDATE".len()..].trim_start();
        // 跳过 SQLite 的 `OR REPLACE` / `OR IGNORE` / `OR ABORT` / `OR FAIL` / `OR ROLLBACK`
        // 或 MySQL 的 `LOW_PRIORITY` / `IGNORE` / PG 的 `ONLY`。
        let rest = skip_dml_modifiers(rest);
        let set_pos = find_top_level_keyword(engine, rest, "SET")?;
        let target_clause = rest[..set_pos].trim();
        if target_clause.is_empty() || target_clause.contains(',') {
            return None;
        }
        let after_set = &rest[set_pos + 3..];
        let where_clause = extract_top_level_where(engine, after_set);
        return Some(match where_clause {
            Some(cond) => {
                format!("SELECT * FROM {target_clause} WHERE {cond} LIMIT {sample_limit}")
            }
            None => format!("SELECT * FROM {target_clause} LIMIT {sample_limit}"),
        });
    }

    if starts_with_word(&upper, "DELETE") {
        let rest = body["DELETE".len()..].trim_start();
        let rest = skip_dml_modifiers(rest);
        let from_pos = find_top_level_keyword(engine, rest, "FROM")?;
        if !rest[..from_pos].trim().is_empty() {
            return None;
        }
        let after_from = rest[from_pos + 4..].trim_start();
        let after_from = skip_dml_modifiers(after_from);
        let end_target =
            find_top_level_clause_start(engine, after_from).unwrap_or(after_from.len());
        let target_clause = after_from[..end_target].trim();
        if target_clause.is_empty() || target_clause.contains(',') {
            return None;
        }
        let where_clause = extract_top_level_where(engine, &after_from[end_target..]);
        return Some(match where_clause {
            Some(cond) => {
                format!("SELECT * FROM {target_clause} WHERE {cond} LIMIT {sample_limit}")
            }
            None => format!("SELECT * FROM {target_clause} LIMIT {sample_limit}"),
        });
    }

    None
}

fn starts_with_word(upper: &str, word: &str) -> bool {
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
        if starts_with_word(&upper, "ONLY") {
            s = s["ONLY".len()..].trim_start();
        } else if starts_with_word(&upper, "LOW_PRIORITY") {
            s = s["LOW_PRIORITY".len()..].trim_start();
        } else if starts_with_word(&upper, "QUICK") {
            s = s["QUICK".len()..].trim_start();
        } else if starts_with_word(&upper, "IGNORE") {
            s = s["IGNORE".len()..].trim_start();
        } else if starts_with_word(&upper, "OR") {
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

fn extract_top_level_where(engine: DbEngine, clause: &str) -> Option<String> {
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

fn find_top_level_clause_start(engine: DbEngine, clause: &str) -> Option<usize> {
    let mut earliest: Option<usize> = None;
    for kw in ["WHERE", "ORDER", "LIMIT", "RETURNING", "USING"] {
        if let Some(pos) = find_top_level_keyword(engine, clause, kw) {
            earliest = Some(earliest.map_or(pos, |cur| cur.min(pos)));
        }
    }
    earliest
}

/// 在括号深度为 0 且跳过字面量/注释的位置查找首个完整 SQL 关键字（大小写不敏感）。
fn find_top_level_keyword(engine: DbEngine, sql: &str, keyword_upper: &str) -> Option<usize> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let klen = keyword_upper.len();
    let mut i = 0;
    let mut depth = 0usize;

    while i < len {
        match bytes[i] {
            b'\'' | b'"' | b'`' => {
                let quote = bytes[i];
                let allow_bs = quote == b'\'' && engine == DbEngine::Mysql;
                i += 1;
                while i < len {
                    if allow_bs && bytes[i] == b'\\' && i + 1 < len {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == quote {
                        if i + 1 < len && bytes[i + 1] == quote {
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            b'-' if i + 1 < len && bytes[i + 1] == b'-' => {
                i += 2;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'*' => {
                i += 2;
                while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(len);
            }
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            _ => {
                if depth == 0 && i + klen <= len {
                    let left_ok =
                        i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
                    let right_ok = i + klen == len
                        || !(bytes[i + klen].is_ascii_alphanumeric() || bytes[i + klen] == b'_');
                    // `keyword_upper` 严格为纯 ASCII；按字节不区分大小写比较避免在多字节 UTF-8
                    // 字符内部切片触发 panic，且命中时首尾字节均 < 0x80，数学上必为合法字符边界。
                    if left_ok
                        && right_ok
                        && bytes[i..i + klen].eq_ignore_ascii_case(keyword_upper.as_bytes())
                    {
                        return Some(i);
                    }
                }
                i += 1;
            }
        }
    }
    None
}

/// 在已获取的 SQLite 连接上执行 DML 试跑预览：
/// - `use_savepoint == true`（位于已开事务会话内）：仅用 `SAVEPOINT` / `ROLLBACK TO SAVEPOINT` / `RELEASE SAVEPOINT`；
/// - `use_savepoint == false`：开独立 `BEGIN` 并在所有路径强制 `ROLLBACK`。
pub(crate) async fn preview_dml_on_sqlite_conn(
    conn: &mut PoolConnection<sqlx::Sqlite>,
    params: &DmlPreviewExecParams<'_>,
) -> Result<DmlPreviewResult, (ConnError, bool)> {
    const SP: &str = "__opskeel_dml_preview";
    let start_sql = if params.use_savepoint {
        format!("SAVEPOINT {SP}")
    } else {
        "BEGIN".to_owned()
    };

    exec_sqlite_simple_ddl_or_tcl(
        conn,
        &start_sql,
        "preview_dml_in_tx",
        params.timeout,
        params.deadline,
        params.cancel_flag,
    )
    .await?;

    let body: Result<PreviewBodyOutput, (ConnError, bool)> = async {
        let mut active_sample_sql = params.sample_sql;
        let (before_cols, before_rows, before_trunc) = match active_sample_sql {
            Some(sel) => {
                match exec_sqlite_query_conn(
                    conn,
                    sel,
                    "preview_dml_in_tx",
                    params.timeout,
                    params.deadline,
                    params.sample_limit,
                    params.cancel_flag,
                )
                .await
                {
                    Ok(raw) => (raw.columns, raw.rows, raw.truncated),
                    // 自动合成抽样 SQL 遇复杂多表 UPDATE ... FROM / JOIN 失败时优雅降级为空采样，不阻断主 DML 试跑。
                    Err((ConnError::QueryFailed { .. }, false))
                        if params.sample_is_auto_synthesized =>
                    {
                        active_sample_sql = None;
                        (Vec::new(), Vec::new(), false)
                    }
                    Err(err) => return Err(err),
                }
            }
            None => (Vec::new(), Vec::new(), false),
        };

        let rows_affected = exec_sqlite_write_conn(
            conn,
            params.single_sql,
            "preview_dml_in_tx",
            params.timeout,
            params.deadline,
            params.cancel_flag,
        )
        .await?;

        let (after_cols, after_rows, after_trunc) = match active_sample_sql {
            Some(sel) => {
                match exec_sqlite_query_conn(
                    conn,
                    sel,
                    "preview_dml_in_tx",
                    params.timeout,
                    params.deadline,
                    params.sample_limit,
                    params.cancel_flag,
                )
                .await
                {
                    Ok(raw) => (raw.columns, raw.rows, raw.truncated),
                    Err((ConnError::QueryFailed { .. }, false))
                        if params.sample_is_auto_synthesized =>
                    {
                        (Vec::new(), Vec::new(), false)
                    }
                    Err(err) => return Err(err),
                }
            }
            None => (Vec::new(), Vec::new(), false),
        };

        let columns = if !before_cols.is_empty() {
            before_cols
        } else {
            after_cols
        };
        Ok(PreviewBodyOutput {
            rows_affected,
            columns,
            before: before_rows,
            after: after_rows,
            sample_truncated: before_trunc || after_trunc,
        })
    }
    .await;

    // 无论成功或失败都必须确定性回滚（已开事务内仅回滚到保存点，绝不整事务 ROLLBACK！）。
    let rollback_ok = tokio::time::timeout(CLOSE_GRACE, async {
        if params.use_savepoint {
            let rb = sqlx::query(AssertSqlSafe(format!("ROLLBACK TO SAVEPOINT {SP}")))
                .execute(&mut **conn)
                .await
                .is_ok();
            let rel = sqlx::query(AssertSqlSafe(format!("RELEASE SAVEPOINT {SP}")))
                .execute(&mut **conn)
                .await
                .is_ok();
            rb && rel
        } else {
            sqlx::query("ROLLBACK").execute(&mut **conn).await.is_ok()
        }
    })
    .await
    .unwrap_or(false);

    if !rollback_ok {
        return Err((
            ConnError::PreviewUnavailable {
                detail: "DML 试跑预览回滚失败，已销毁连接以防止残留副作用".into(),
            },
            true,
        ));
    }

    match body {
        Ok(out) => Ok(DmlPreviewResult {
            engine: DbEngine::Sqlite,
            rows_affected: out.rows_affected,
            columns: out.columns,
            before: out.before,
            after: out.after,
            sample_truncated: out.sample_truncated,
            rolled_back: true,
            used_savepoint: params.use_savepoint,
            duration_ms: 0,
        }),
        Err((err, dirty)) => Err((err, dirty)),
    }
}

/// 在已获取的 MySQL 连接上执行 DML 试跑预览。
pub(crate) async fn preview_dml_on_mysql_conn(
    conn: &mut PoolConnection<sqlx::MySql>,
    params: &DmlPreviewExecParams<'_>,
) -> Result<DmlPreviewResult, (ConnError, bool)> {
    const SP: &str = "__opskeel_dml_preview";
    let start_sql = if params.use_savepoint {
        format!("SAVEPOINT {SP}")
    } else {
        "START TRANSACTION".to_owned()
    };

    exec_mysql_simple_tcl(
        conn,
        &start_sql,
        "preview_dml_in_tx",
        params.timeout,
        params.deadline,
    )
    .await?;

    let body: Result<PreviewBodyOutput, (ConnError, bool)> = async {
        let mut active_sample_sql = params.sample_sql;
        let (before_cols, before_rows, before_trunc) = match active_sample_sql {
            Some(sel) => {
                match exec_mysql_query_conn(
                    conn,
                    sel,
                    "preview_dml_in_tx",
                    params.timeout,
                    params.deadline,
                    params.sample_limit,
                )
                .await
                {
                    Ok(raw) => (raw.columns, raw.rows, raw.truncated),
                    Err((ConnError::QueryFailed { .. }, false))
                        if params.sample_is_auto_synthesized =>
                    {
                        active_sample_sql = None;
                        (Vec::new(), Vec::new(), false)
                    }
                    Err(err) => return Err(err),
                }
            }
            None => (Vec::new(), Vec::new(), false),
        };

        let rows_affected = exec_mysql_write_conn(
            conn,
            params.single_sql,
            "preview_dml_in_tx",
            params.timeout,
            params.deadline,
        )
        .await?;

        let (after_cols, after_rows, after_trunc) = match active_sample_sql {
            Some(sel) => {
                match exec_mysql_query_conn(
                    conn,
                    sel,
                    "preview_dml_in_tx",
                    params.timeout,
                    params.deadline,
                    params.sample_limit,
                )
                .await
                {
                    Ok(raw) => (raw.columns, raw.rows, raw.truncated),
                    Err((ConnError::QueryFailed { .. }, false))
                        if params.sample_is_auto_synthesized =>
                    {
                        (Vec::new(), Vec::new(), false)
                    }
                    Err(err) => return Err(err),
                }
            }
            None => (Vec::new(), Vec::new(), false),
        };

        let columns = if !before_cols.is_empty() {
            before_cols
        } else {
            after_cols
        };
        Ok(PreviewBodyOutput {
            rows_affected,
            columns,
            before: before_rows,
            after: after_rows,
            sample_truncated: before_trunc || after_trunc,
        })
    }
    .await;

    let rollback_ok = tokio::time::timeout(CLOSE_GRACE, async {
        if params.use_savepoint {
            let rb = sqlx::query(AssertSqlSafe(format!("ROLLBACK TO SAVEPOINT {SP}")))
                .execute(&mut **conn)
                .await
                .is_ok();
            let rel = sqlx::query(AssertSqlSafe(format!("RELEASE SAVEPOINT {SP}")))
                .execute(&mut **conn)
                .await
                .is_ok();
            rb && rel
        } else {
            sqlx::query("ROLLBACK").execute(&mut **conn).await.is_ok()
        }
    })
    .await
    .unwrap_or(false);

    if !rollback_ok {
        return Err((
            ConnError::PreviewUnavailable {
                detail: "MySQL DML 试跑预览回滚失败，已销毁连接以防止残留副作用".into(),
            },
            true,
        ));
    }

    match body {
        Ok(out) => Ok(DmlPreviewResult {
            engine: DbEngine::Mysql,
            rows_affected: out.rows_affected,
            columns: out.columns,
            before: out.before,
            after: out.after,
            sample_truncated: out.sample_truncated,
            rolled_back: true,
            used_savepoint: params.use_savepoint,
            duration_ms: 0,
        }),
        Err((err, dirty)) => Err((err, dirty)),
    }
}

/// 在已获取的 PostgreSQL 连接上执行 DML 试跑预览。
pub(crate) async fn preview_dml_on_pg_conn(
    conn: &mut PoolConnection<sqlx::Postgres>,
    params: &DmlPreviewExecParams<'_>,
) -> Result<DmlPreviewResult, (ConnError, bool)> {
    const SP: &str = "__opskeel_dml_preview";
    let start_sql = if params.use_savepoint {
        format!("SAVEPOINT {SP}")
    } else {
        "BEGIN".to_owned()
    };

    exec_pg_simple_tcl(
        conn,
        &start_sql,
        "preview_dml_in_tx",
        params.timeout,
        params.deadline,
    )
    .await?;

    let body: Result<PreviewBodyOutput, (ConnError, bool)> = async {
        const SAMPLE_SP: &str = "__opskeel_sample_probe";
        let mut active_sample_sql = params.sample_sql;
        let (before_cols, before_rows, before_trunc) = match active_sample_sql {
            Some(sel) => {
                if params.sample_is_auto_synthesized {
                    exec_pg_simple_tcl(
                        conn,
                        &format!("SAVEPOINT {SAMPLE_SP}"),
                        "preview_dml_in_tx",
                        params.timeout,
                        params.deadline,
                    )
                    .await?;
                }
                match exec_pg_query_conn(
                    conn,
                    sel,
                    "preview_dml_in_tx",
                    params.timeout,
                    params.deadline,
                    params.sample_limit,
                    true,
                )
                .await
                {
                    Ok(raw) => {
                        if params.sample_is_auto_synthesized {
                            let _ = exec_pg_simple_tcl(
                                conn,
                                &format!("RELEASE SAVEPOINT {SAMPLE_SP}"),
                                "preview_dml_in_tx",
                                params.timeout,
                                params.deadline,
                            )
                            .await;
                        }
                        (raw.columns, raw.rows, raw.truncated)
                    }
                    // PG 事务内单语句报错会令事务进入 aborted 态，先回滚采样保存点再降级为空采样。
                    Err((ConnError::QueryFailed { .. }, false))
                        if params.sample_is_auto_synthesized =>
                    {
                        exec_pg_simple_tcl(
                            conn,
                            &format!("ROLLBACK TO SAVEPOINT {SAMPLE_SP}"),
                            "preview_dml_in_tx",
                            params.timeout,
                            params.deadline,
                        )
                        .await?;
                        exec_pg_simple_tcl(
                            conn,
                            &format!("RELEASE SAVEPOINT {SAMPLE_SP}"),
                            "preview_dml_in_tx",
                            params.timeout,
                            params.deadline,
                        )
                        .await?;
                        active_sample_sql = None;
                        (Vec::new(), Vec::new(), false)
                    }
                    Err(err) => return Err(err),
                }
            }
            None => (Vec::new(), Vec::new(), false),
        };

        let rows_affected = exec_pg_write_conn(
            conn,
            params.single_sql,
            "preview_dml_in_tx",
            params.timeout,
            params.deadline,
            true,
        )
        .await?;

        let (after_cols, after_rows, after_trunc) = match active_sample_sql {
            Some(sel) => {
                if params.sample_is_auto_synthesized {
                    exec_pg_simple_tcl(
                        conn,
                        &format!("SAVEPOINT {SAMPLE_SP}"),
                        "preview_dml_in_tx",
                        params.timeout,
                        params.deadline,
                    )
                    .await?;
                }
                match exec_pg_query_conn(
                    conn,
                    sel,
                    "preview_dml_in_tx",
                    params.timeout,
                    params.deadline,
                    params.sample_limit,
                    true,
                )
                .await
                {
                    Ok(raw) => {
                        if params.sample_is_auto_synthesized {
                            let _ = exec_pg_simple_tcl(
                                conn,
                                &format!("RELEASE SAVEPOINT {SAMPLE_SP}"),
                                "preview_dml_in_tx",
                                params.timeout,
                                params.deadline,
                            )
                            .await;
                        }
                        (raw.columns, raw.rows, raw.truncated)
                    }
                    Err((ConnError::QueryFailed { .. }, false))
                        if params.sample_is_auto_synthesized =>
                    {
                        exec_pg_simple_tcl(
                            conn,
                            &format!("ROLLBACK TO SAVEPOINT {SAMPLE_SP}"),
                            "preview_dml_in_tx",
                            params.timeout,
                            params.deadline,
                        )
                        .await?;
                        exec_pg_simple_tcl(
                            conn,
                            &format!("RELEASE SAVEPOINT {SAMPLE_SP}"),
                            "preview_dml_in_tx",
                            params.timeout,
                            params.deadline,
                        )
                        .await?;
                        (Vec::new(), Vec::new(), false)
                    }
                    Err(err) => return Err(err),
                }
            }
            None => (Vec::new(), Vec::new(), false),
        };

        let columns = if !before_cols.is_empty() {
            before_cols
        } else {
            after_cols
        };
        Ok(PreviewBodyOutput {
            rows_affected,
            columns,
            before: before_rows,
            after: after_rows,
            sample_truncated: before_trunc || after_trunc,
        })
    }
    .await;

    let rollback_ok = tokio::time::timeout(CLOSE_GRACE, async {
        if params.use_savepoint {
            let rb = sqlx::query(AssertSqlSafe(format!("ROLLBACK TO SAVEPOINT {SP}")))
                .execute(&mut **conn)
                .await
                .is_ok();
            let rel = sqlx::query(AssertSqlSafe(format!("RELEASE SAVEPOINT {SP}")))
                .execute(&mut **conn)
                .await
                .is_ok();
            rb && rel
        } else {
            sqlx::query("ROLLBACK").execute(&mut **conn).await.is_ok()
        }
    })
    .await
    .unwrap_or(false);

    if !rollback_ok {
        return Err((
            ConnError::PreviewUnavailable {
                detail: "PostgreSQL DML 试跑预览回滚失败，已销毁连接以防止残留副作用".into(),
            },
            true,
        ));
    }

    match body {
        Ok(out) => Ok(DmlPreviewResult {
            engine: DbEngine::Postgres,
            rows_affected: out.rows_affected,
            columns: out.columns,
            before: out.before,
            after: out.after,
            sample_truncated: out.sample_truncated,
            rolled_back: true,
            used_savepoint: params.use_savepoint,
            duration_ms: 0,
        }),
        Err((err, dirty)) => Err((err, dirty)),
    }
}

/// 单表主键有界行快照读取：校验目标表与主键元数据，再通过参数化只读查询抓取行旧值。
pub(crate) async fn snapshot_rows_by_pk_on_pool(
    pool: &ReadOnlyDbPool,
    schema_snapshot: &SchemaSnapshot,
    request: &PkSnapshotRequest,
) -> Result<PkRowSnapshot, ConnError> {
    let engine = pool.engine();
    let started = Instant::now();

    let table_name = request.table.trim();
    if table_name.is_empty() {
        return Err(ConnError::InvalidInput {
            detail: "table 不能为空".into(),
        });
    }
    if request.primary_key_columns.is_empty() {
        return Err(ConnError::InvalidInput {
            detail: "primary_key_columns 不能为空（无主键表不支持生成行快照与回滚 SQL 草稿）"
                .into(),
        });
    }

    let max_rows = match request.max_rows {
        Some(0) => {
            return Err(ConnError::InvalidInput {
                detail: "max_rows 必须大于 0".into(),
            });
        }
        Some(n) => n.min(HARD_MAX_PK_SNAPSHOT_ROWS),
        None => DEFAULT_PK_SNAPSHOT_MAX_ROWS,
    };
    if request.key_values.len() > max_rows {
        return Err(ConnError::InvalidInput {
            detail: format!(
                "主键快照请求包含 {} 条主键，超过有界上限 {max_rows}",
                request.key_values.len()
            ),
        });
    }
    for (idx, tuple) in request.key_values.iter().enumerate() {
        if tuple.len() != request.primary_key_columns.len() {
            return Err(ConnError::InvalidInput {
                detail: format!(
                    "第 {idx} 项主键值个数（{}）与主键列数（{}）不匹配",
                    tuple.len(),
                    request.primary_key_columns.len()
                ),
            });
        }
    }

    let timeout = match request.timeout {
        Some(d) if d.is_zero() => {
            return Err(ConnError::InvalidInput {
                detail: "timeout 必须大于 0".into(),
            });
        }
        Some(d) => d,
        None => MAX_PREVIEW_TIMEOUT,
    };

    let (resolved_schema, table_schema) =
        resolve_pk_table_schema(schema_snapshot, request.schema.as_deref(), table_name)?;

    if table_schema.kind != TableKind::Table {
        return Err(ConnError::InvalidInput {
            detail: format!("对象 '{table_name}' 不是普通表，无法抓取主键行快照"),
        });
    }
    if table_schema.primary_key.is_empty() {
        return Err(ConnError::PreviewUnavailable {
            detail: format!(
                "表 '{resolved_schema}.{table_name}' 缺少主键定义，按 ADR-001 §2.3 拒绝生成自动回滚快照"
            ),
        });
    }

    // 校验调用方传入的主键列与真实表主键完全一致（按列名规范化匹配）。
    let actual_pk_lower: HashSet<String> = table_schema
        .primary_key
        .iter()
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let req_pk_lower: HashSet<String> = request
        .primary_key_columns
        .iter()
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if req_pk_lower.len() != request.primary_key_columns.len() || req_pk_lower != actual_pk_lower {
        return Err(ConnError::InvalidInput {
            detail: format!(
                "传入的主键列 {:?} 与表 '{resolved_schema}.{table_name}' 实际主键 {:?} 不一致",
                request.primary_key_columns, table_schema.primary_key
            ),
        });
    }

    // 解析规范主键列名顺序（与请求元组列序对应）。
    let canonical_pk_cols: Vec<String> = request
        .primary_key_columns
        .iter()
        .map(|req_col| {
            table_schema
                .columns
                .iter()
                .find(|c| c.name.eq_ignore_ascii_case(req_col))
                .map(|c| c.name.clone())
                .unwrap_or_else(|| req_col.clone())
        })
        .collect();

    // 校验返回列均存在于表结构中。
    let selected_cols: Vec<String> = match request.columns.as_ref() {
        Some(req_cols) if !req_cols.is_empty() => {
            let mut out = Vec::with_capacity(req_cols.len());
            for rc in req_cols {
                let matched = table_schema
                    .columns
                    .iter()
                    .find(|c| c.name.eq_ignore_ascii_case(rc))
                    .ok_or_else(|| ConnError::InvalidInput {
                        detail: format!("表 '{table_name}' 不存在列 '{rc}'"),
                    })?;
                out.push(matched.name.clone());
            }
            out
        }
        _ => table_schema
            .columns
            .iter()
            .map(|c| c.name.clone())
            .collect(),
    };

    if request.key_values.is_empty() {
        let cols_meta = selected_cols
            .iter()
            .map(|name| {
                let ty = table_schema
                    .columns
                    .iter()
                    .find(|c| c.name == *name)
                    .map(|c| c.data_type.clone())
                    .unwrap_or_default();
                QueryColumn {
                    name: name.clone(),
                    type_name: ty,
                }
            })
            .collect();
        return Ok(PkRowSnapshot {
            engine,
            schema: resolved_schema,
            table: table_schema.name.clone(),
            primary_key_columns: canonical_pk_cols,
            columns: cols_meta,
            rows: Vec::new(),
            requested_keys: 0,
            matched_rows: 0,
            duration_ms: duration_to_ms(started.elapsed()),
        });
    }

    let select_list = selected_cols
        .iter()
        .map(|c| quote_ident(engine, c))
        .collect::<Vec<_>>()
        .join(", ");
    let table_ref = format!(
        "{}.{}",
        quote_ident(engine, &resolved_schema),
        quote_ident(engine, &table_schema.name)
    );

    // 构造参数化 WHERE 子句：((pk1 = ? AND pk2 = ?) OR (...)) LIMIT N。
    let mut param_index = 1usize;
    let mut flat_values: Vec<&Value> =
        Vec::with_capacity(request.key_values.len() * canonical_pk_cols.len());
    let mut tuple_preds = Vec::with_capacity(request.key_values.len());
    for tuple in &request.key_values {
        let mut col_preds = Vec::with_capacity(canonical_pk_cols.len());
        for (pk_col, val) in canonical_pk_cols.iter().zip(tuple.iter()) {
            let q_col = quote_ident(engine, pk_col);
            if val.is_null() {
                col_preds.push(format!("{q_col} IS NULL"));
            } else {
                let ph = match engine {
                    DbEngine::Postgres => {
                        let p = format!("${param_index}");
                        param_index += 1;
                        p
                    }
                    DbEngine::Sqlite | DbEngine::Mysql => "?".to_owned(),
                };
                col_preds.push(format!("{q_col} = {ph}"));
                flat_values.push(val);
            }
        }
        tuple_preds.push(format!("({})", col_preds.join(" AND ")));
    }
    let where_expr = tuple_preds.join(" OR ");
    let sql = format!("SELECT {select_list} FROM {table_ref} WHERE {where_expr} LIMIT {max_rows}");
    let deadline = started + timeout;

    let raw = match pool {
        ReadOnlyDbPool::Sqlite(p) => {
            exec_bound_sqlite_snapshot(p, &sql, &flat_values, timeout, deadline, max_rows).await?
        }
        ReadOnlyDbPool::Mysql { pool: p, .. } => {
            exec_bound_mysql_snapshot(p, &sql, &flat_values, timeout, deadline, max_rows).await?
        }
        ReadOnlyDbPool::Postgres(p) => {
            exec_bound_pg_snapshot(p, &sql, &flat_values, timeout, deadline, max_rows).await?
        }
    };

    let matched_rows = raw.rows.len();
    Ok(PkRowSnapshot {
        engine,
        schema: resolved_schema,
        table: table_schema.name.clone(),
        primary_key_columns: canonical_pk_cols,
        columns: raw.columns,
        rows: raw.rows,
        requested_keys: request.key_values.len(),
        matched_rows,
        duration_ms: duration_to_ms(started.elapsed()),
    })
}

fn resolve_pk_table_schema<'a>(
    snapshot: &'a SchemaSnapshot,
    requested_schema: Option<&str>,
    table_name: &str,
) -> Result<(String, &'a TableSchema), ConnError> {
    for db in &snapshot.databases {
        if let Some(req_s) = requested_schema
            && !db.name.eq_ignore_ascii_case(req_s)
        {
            continue;
        }
        if let Some(tbl) = db
            .tables
            .iter()
            .find(|t| t.name.eq_ignore_ascii_case(table_name))
        {
            return Ok((db.name.clone(), tbl));
        }
    }
    Err(ConnError::InvalidInput {
        detail: format!("未在当前数据库元数据中找到表 '{table_name}'"),
    })
}

fn quote_ident(engine: DbEngine, ident: &str) -> String {
    match engine {
        DbEngine::Mysql => format!("`{}`", ident.replace('`', "``")),
        DbEngine::Sqlite | DbEngine::Postgres => format!("\"{}\"", ident.replace('"', "\"\"")),
    }
}

async fn exec_bound_sqlite_snapshot(
    pool: &SqlitePool,
    sql: &str,
    values: &[&Value],
    timeout: Duration,
    deadline: Instant,
    max_rows: usize,
) -> Result<RawConnRows, ConnError> {
    let mut conn = acquire_with_timeout(
        pool,
        DbEngine::Sqlite,
        "snapshot_rows_by_pk",
        timeout,
        deadline,
    )
    .await?;
    install_sqlite_progress(&mut conn, "snapshot_rows_by_pk", timeout, deadline, None)
        .await
        .map_err(|(e, _)| e)?;

    let remaining = deadline.saturating_duration_since(Instant::now());
    let outer = remaining.saturating_add(ENGINE_CANCEL_GRACE);
    let run_res = tokio::time::timeout(outer, async {
        let mut q = sqlx::query(AssertSqlSafe(sql));
        for val in values {
            q = bind_sqlite_value(q, val)?;
        }
        let rows = q.fetch_all(&mut *conn).await.map_err(|e| {
            map_sqlx_error(
                DbEngine::Sqlite,
                "snapshot_rows_by_pk",
                timeout,
                Instant::now() >= deadline,
                &e,
                &[],
            )
        })?;
        let columns = rows.first().map(sqlite_columns).unwrap_or_default();
        let mut decoded = Vec::with_capacity(rows.len().min(max_rows));
        for r in rows.iter().take(max_rows) {
            decoded.push(decode_sqlite_row(r)?);
        }
        Ok::<RawConnRows, ConnError>(RawConnRows {
            columns,
            rows: decoded,
            truncated: rows.len() > max_rows,
        })
    })
    .await;

    match run_res {
        Ok(res) => {
            if !clear_sqlite_progress(&mut conn).await {
                discard_sqlite_conn(conn).await;
            }
            res
        }
        Err(_) => {
            discard_sqlite_conn(conn).await;
            Err(ConnError::Timeout {
                operation: "snapshot_rows_by_pk",
                timeout_ms: duration_to_ms(timeout),
            })
        }
    }
}

async fn exec_bound_mysql_snapshot(
    pool: &MySqlPool,
    sql: &str,
    values: &[&Value],
    timeout: Duration,
    deadline: Instant,
    max_rows: usize,
) -> Result<RawConnRows, ConnError> {
    let mut conn = acquire_with_timeout(
        pool,
        DbEngine::Mysql,
        "snapshot_rows_by_pk",
        timeout,
        deadline,
    )
    .await?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    let outer = remaining.saturating_add(ENGINE_CANCEL_GRACE);
    let run_res = tokio::time::timeout(outer, async {
        let mut q = sqlx::query(AssertSqlSafe(sql));
        for val in values {
            q = bind_mysql_value(q, val)?;
        }
        let rows = q.fetch_all(&mut *conn).await.map_err(|e| {
            map_sqlx_error(
                DbEngine::Mysql,
                "snapshot_rows_by_pk",
                timeout,
                Instant::now() >= deadline,
                &e,
                &[],
            )
        })?;
        let columns = rows.first().map(mysql_columns).unwrap_or_default();
        let mut decoded = Vec::with_capacity(rows.len().min(max_rows));
        for r in rows.iter().take(max_rows) {
            decoded.push(decode_mysql_row(r)?);
        }
        Ok::<RawConnRows, ConnError>(RawConnRows {
            columns,
            rows: decoded,
            truncated: rows.len() > max_rows,
        })
    })
    .await;

    match run_res {
        Ok(res) => res,
        Err(_) => {
            discard_mysql_conn(conn).await;
            Err(ConnError::Timeout {
                operation: "snapshot_rows_by_pk",
                timeout_ms: duration_to_ms(timeout),
            })
        }
    }
}

async fn exec_bound_pg_snapshot(
    pool: &PgPool,
    sql: &str,
    values: &[&Value],
    timeout: Duration,
    deadline: Instant,
    max_rows: usize,
) -> Result<RawConnRows, ConnError> {
    let mut conn = acquire_with_timeout(
        pool,
        DbEngine::Postgres,
        "snapshot_rows_by_pk",
        timeout,
        deadline,
    )
    .await?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    let outer = remaining.saturating_add(ENGINE_CANCEL_GRACE);
    let run_res = tokio::time::timeout(outer, async {
        let mut q = sqlx::query(AssertSqlSafe(sql));
        for val in values {
            q = bind_pg_value(q, val)?;
        }
        let rows = q.fetch_all(&mut *conn).await.map_err(|e| {
            map_sqlx_error(
                DbEngine::Postgres,
                "snapshot_rows_by_pk",
                timeout,
                Instant::now() >= deadline,
                &e,
                &[],
            )
        })?;
        let columns = rows.first().map(pg_columns).unwrap_or_default();
        let mut decoded = Vec::with_capacity(rows.len().min(max_rows));
        for r in rows.iter().take(max_rows) {
            decoded.push(decode_pg_row(r)?);
        }
        Ok::<RawConnRows, ConnError>(RawConnRows {
            columns,
            rows: decoded,
            truncated: rows.len() > max_rows,
        })
    })
    .await;

    match run_res {
        Ok(res) => res,
        Err(_) => {
            discard_pg_conn(conn).await;
            Err(ConnError::Timeout {
                operation: "snapshot_rows_by_pk",
                timeout_ms: duration_to_ms(timeout),
            })
        }
    }
}

fn bind_sqlite_value<'q>(
    q: sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments>,
    val: &'q Value,
) -> Result<sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments>, ConnError> {
    match val {
        Value::Bool(b) => Ok(q.bind(*b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(q.bind(i))
            } else if let Some(f) = n.as_f64() {
                Ok(q.bind(f))
            } else {
                Ok(q.bind(n.to_string()))
            }
        }
        Value::String(s) => Ok(q.bind(s.as_str())),
        _ => Err(ConnError::InvalidInput {
            detail: "主键值仅支持标量类型（整数、浮点、字符串、布尔、NULL）".into(),
        }),
    }
}

fn bind_mysql_value<'q>(
    q: sqlx::query::Query<'q, sqlx::MySql, sqlx::mysql::MySqlArguments>,
    val: &'q Value,
) -> Result<sqlx::query::Query<'q, sqlx::MySql, sqlx::mysql::MySqlArguments>, ConnError> {
    match val {
        Value::Bool(b) => Ok(q.bind(*b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(q.bind(i))
            } else if let Some(u) = n.as_u64() {
                Ok(q.bind(u))
            } else if let Some(f) = n.as_f64() {
                Ok(q.bind(f))
            } else {
                Ok(q.bind(n.to_string()))
            }
        }
        Value::String(s) => Ok(q.bind(s.as_str())),
        _ => Err(ConnError::InvalidInput {
            detail: "主键值仅支持标量类型（整数、浮点、字符串、布尔、NULL）".into(),
        }),
    }
}

fn bind_pg_value<'q>(
    q: sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments>,
    val: &'q Value,
) -> Result<sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments>, ConnError> {
    match val {
        Value::Bool(b) => Ok(q.bind(*b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(q.bind(i))
            } else if let Some(f) = n.as_f64() {
                Ok(q.bind(f))
            } else {
                Ok(q.bind(n.to_string()))
            }
        }
        Value::String(s) => Ok(q.bind(s.as_str())),
        _ => Err(ConnError::InvalidInput {
            detail: "主键值仅支持标量类型（整数、浮点、字符串、布尔、NULL）".into(),
        }),
    }
}

/// 数据库只读流式分批导出读取器（有界通道 + Drop 时确定性中断底层流并清理后台任务）。
pub struct DbExportStream {
    engine: DbEngine,
    rx: mpsc::Receiver<Result<DbExportBatch, ConnError>>,
    cancel_flag: Arc<AtomicBool>,
    task: Option<JoinHandle<()>>,
}

impl fmt::Debug for DbExportStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbExportStream")
            .field("engine", &self.engine)
            .field("cancelled", &self.cancel_flag.load(Ordering::Relaxed))
            .finish()
    }
}

impl DbExportStream {
    /// 目标数据库引擎。
    pub fn engine(&self) -> DbEngine {
        self.engine
    }

    /// 异步拉取下一批导出数据；流正常结束或取消后返回 `None`。
    pub async fn next_batch(&mut self) -> Option<Result<DbExportBatch, ConnError>> {
        self.rx.recv().await
    }

    /// 立即通知后台导出任务取消并释放连接。
    pub fn cancel(&self) {
        self.cancel_flag.store(true, Ordering::Relaxed);
    }
}

impl Drop for DbExportStream {
    fn drop(&mut self) {
        self.cancel_flag.store(true, Ordering::Relaxed);
        self.rx.close();
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

/// 在只读连接池上启动流式分批导出读取原语。
pub(crate) fn start_export_stream(
    pool: ReadOnlyDbPool,
    request: &DbExportRequest,
) -> Result<DbExportStream, ConnError> {
    let engine = pool.engine();
    let single_sql = ensure_single_statement(engine, &request.sql)?;
    ensure_select_statement(engine, &single_sql)?;

    let batch_size = match request.batch_size {
        Some(0) => {
            return Err(ConnError::InvalidInput {
                detail: "batch_size 必须大于 0".into(),
            });
        }
        Some(n) => n.min(HARD_MAX_EXPORT_BATCH_SIZE),
        None => DEFAULT_EXPORT_BATCH_SIZE,
    };
    let max_rows = match request.max_rows {
        Some(0) => {
            return Err(ConnError::InvalidInput {
                detail: "max_rows 必须大于 0".into(),
            });
        }
        Some(n) => n.min(HARD_MAX_EXPORT_ROWS),
        None => DEFAULT_EXPORT_MAX_ROWS,
    };
    let timeout = match request.timeout {
        Some(d) if d.is_zero() => {
            return Err(ConnError::InvalidInput {
                detail: "timeout 必须大于 0".into(),
            });
        }
        Some(d) => d,
        None => DEFAULT_EXPORT_TIMEOUT,
    };

    let (tx, rx) = mpsc::channel(EXPORT_CHANNEL_CAPACITY);
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let flag_for_task = Arc::clone(&cancel_flag);

    let task = tokio::spawn(async move {
        let outcome = run_export_producer(
            pool,
            single_sql,
            batch_size,
            max_rows,
            timeout,
            flag_for_task,
            tx.clone(),
        )
        .await;
        if let Err(err) = outcome {
            let _ = tx.send(Err(err)).await;
        }
    });

    Ok(DbExportStream {
        engine,
        rx,
        cancel_flag,
        task: Some(task),
    })
}

/// 尝试将导出批次写入有界通道；若通道满则暂存至受硬上限保护的溢出队列，避免无界内存堆积。
fn push_export_batch_bounded(
    tx: &mpsc::Sender<Result<DbExportBatch, ConnError>>,
    pending: &mut Vec<DbExportBatch>,
    pending_rows: &mut usize,
    batch: DbExportBatch,
) -> Result<(), sqlx::Error> {
    if pending.is_empty() {
        match tx.try_send(Ok(batch)) {
            Ok(()) => return Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                return Err(sqlx::Error::Decode(Box::new(StreamStopCancelled)));
            }
            Err(mpsc::error::TrySendError::Full(Ok(b))) => {
                let rows = b.rows.len();
                if pending_rows.saturating_add(rows) > MAX_PENDING_EXPORT_ROWS {
                    return Err(sqlx::Error::Decode(Box::new(StreamStopBackpressure)));
                }
                *pending_rows = pending_rows.saturating_add(rows);
                pending.push(b);
                return Ok(());
            }
            Err(mpsc::error::TrySendError::Full(Err(_))) => return Ok(()),
        }
    }

    if tx.is_closed() {
        return Err(sqlx::Error::Decode(Box::new(StreamStopCancelled)));
    }
    let rows = batch.rows.len();
    if pending_rows.saturating_add(rows) > MAX_PENDING_EXPORT_ROWS {
        return Err(sqlx::Error::Decode(Box::new(StreamStopBackpressure)));
    }
    *pending_rows = pending_rows.saturating_add(rows);
    pending.push(batch);
    Ok(())
}

async fn run_export_producer(
    pool: ReadOnlyDbPool,
    sql: String,
    batch_size: usize,
    max_rows: usize,
    timeout: Duration,
    cancel_flag: Arc<AtomicBool>,
    tx: mpsc::Sender<Result<DbExportBatch, ConnError>>,
) -> Result<(), ConnError> {
    let engine = pool.engine();
    let deadline = Instant::now() + timeout;

    match pool {
        ReadOnlyDbPool::Sqlite(p) => {
            let mut conn =
                acquire_with_timeout(&p, engine, "export_query_stream", timeout, deadline).await?;
            install_sqlite_progress(
                &mut conn,
                "export_query_stream",
                timeout,
                deadline,
                Some(&cancel_flag),
            )
            .await
            .map_err(|(e, _)| e)?;

            let remaining = deadline.saturating_duration_since(Instant::now());
            let outer = remaining.saturating_add(ENGINE_CANCEL_GRACE);
            let res = tokio::time::timeout(outer, async {
                let mut columns: Option<Vec<QueryColumn>> = None;
                let mut batch_rows: Vec<Vec<Value>> = Vec::with_capacity(batch_size.min(256));
                let mut pending_batches: Vec<DbExportBatch> = Vec::new();
                let mut pending_rows = 0usize;
                let mut batch_index = 0usize;
                let mut total_rows = 0usize;
                let mut truncated = false;
                let mut decode_err: Option<ConnError> = None;

                let fetch_res = sqlx::query(AssertSqlSafe(sql.as_str()))
                    .try_map(|row| {
                        if cancel_flag.load(Ordering::Relaxed) || tx.is_closed() {
                            return Err(sqlx::Error::Decode(Box::new(StreamStopCancelled)));
                        }
                        if total_rows >= max_rows {
                            truncated = true;
                            return Err(sqlx::Error::Decode(Box::new(StreamStopLimit)));
                        }
                        if columns.is_none() {
                            columns = Some(sqlite_columns(&row));
                        }
                        match decode_sqlite_row(&row) {
                            Ok(vals) => {
                                batch_rows.push(vals);
                                total_rows += 1;
                                if batch_rows.len() >= batch_size {
                                    let emit = DbExportBatch {
                                        engine,
                                        batch_index,
                                        columns: columns.clone().unwrap_or_default(),
                                        rows: std::mem::take(&mut batch_rows),
                                        total_rows_so_far: total_rows,
                                        is_final: false,
                                        truncated: false,
                                    };
                                    batch_index += 1;
                                    push_export_batch_bounded(
                                        &tx,
                                        &mut pending_batches,
                                        &mut pending_rows,
                                        emit,
                                    )?;
                                }
                                Ok(())
                            }
                            Err(err) => {
                                decode_err = Some(err);
                                Err(sqlx::Error::Decode(Box::new(StreamStopDecode)))
                            }
                        }
                    })
                    .fetch_all(&mut *conn)
                    .await;

                finalize_export_batches(
                    ExportFinalizeArgs {
                        engine,
                        fetch_res,
                        decode_err,
                        columns,
                        pending_batches,
                        batch_rows,
                        batch_index,
                        total_rows,
                        truncated,
                        timeout,
                        deadline,
                    },
                    &tx,
                )
                .await
            })
            .await;

            match res {
                Ok(inner) => {
                    if !clear_sqlite_progress(&mut conn).await {
                        discard_sqlite_conn(conn).await;
                    }
                    inner
                }
                Err(_) => {
                    discard_sqlite_conn(conn).await;
                    Err(ConnError::Timeout {
                        operation: "export_query_stream",
                        timeout_ms: duration_to_ms(timeout),
                    })
                }
            }
        }
        ReadOnlyDbPool::Mysql { pool: p, .. } => {
            let mut conn =
                acquire_with_timeout(&p, engine, "export_query_stream", timeout, deadline).await?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ConnError::Timeout {
                    operation: "export_query_stream",
                    timeout_ms: duration_to_ms(timeout),
                });
            }
            let outer = remaining.saturating_add(ENGINE_CANCEL_GRACE);
            let res = tokio::time::timeout(outer, async {
                let timeout_ms = duration_to_ms(remaining).max(1);
                let set_ok = sqlx::query(AssertSqlSafe(format!(
                    "SET SESSION max_execution_time = {timeout_ms}"
                )))
                .execute(&mut *conn)
                .await
                .is_ok();
                if let Err(err) = sqlx::query("START TRANSACTION READ ONLY")
                    .execute(&mut *conn)
                    .await
                {
                    let reset_ok = !set_ok
                        || sqlx::query("SET SESSION max_execution_time = 0")
                            .execute(&mut *conn)
                            .await
                            .is_ok();
                    return (
                        Err(map_sqlx_error(
                            engine,
                            "export_query_stream",
                            timeout,
                            Instant::now() >= deadline,
                            &err,
                            &[],
                        )),
                        !reset_ok,
                    );
                }

                let mut columns: Option<Vec<QueryColumn>> = None;
                let mut batch_rows: Vec<Vec<Value>> = Vec::with_capacity(batch_size.min(256));
                let mut pending_batches: Vec<DbExportBatch> = Vec::new();
                let mut pending_rows = 0usize;
                let mut batch_index = 0usize;
                let mut total_rows = 0usize;
                let mut truncated = false;
                let mut decode_err: Option<ConnError> = None;

                let fetch_res = sqlx::query(AssertSqlSafe(sql.as_str()))
                    .try_map(|row| {
                        if cancel_flag.load(Ordering::Relaxed) || tx.is_closed() {
                            return Err(sqlx::Error::Decode(Box::new(StreamStopCancelled)));
                        }
                        if total_rows >= max_rows {
                            truncated = true;
                            return Err(sqlx::Error::Decode(Box::new(StreamStopLimit)));
                        }
                        if columns.is_none() {
                            columns = Some(mysql_columns(&row));
                        }
                        match decode_mysql_row(&row) {
                            Ok(vals) => {
                                batch_rows.push(vals);
                                total_rows += 1;
                                if batch_rows.len() >= batch_size {
                                    let emit = DbExportBatch {
                                        engine,
                                        batch_index,
                                        columns: columns.clone().unwrap_or_default(),
                                        rows: std::mem::take(&mut batch_rows),
                                        total_rows_so_far: total_rows,
                                        is_final: false,
                                        truncated: false,
                                    };
                                    batch_index += 1;
                                    push_export_batch_bounded(
                                        &tx,
                                        &mut pending_batches,
                                        &mut pending_rows,
                                        emit,
                                    )?;
                                }
                                Ok(())
                            }
                            Err(err) => {
                                decode_err = Some(err);
                                Err(sqlx::Error::Decode(Box::new(StreamStopDecode)))
                            }
                        }
                    })
                    .fetch_all(&mut *conn)
                    .await;

                let rb_ok = sqlx::query("ROLLBACK").execute(&mut *conn).await.is_ok();
                let reset_ok = !set_ok
                    || sqlx::query("SET SESSION max_execution_time = 0")
                        .execute(&mut *conn)
                        .await
                        .is_ok();

                let outcome = finalize_export_batches(
                    ExportFinalizeArgs {
                        engine,
                        fetch_res,
                        decode_err,
                        columns,
                        pending_batches,
                        batch_rows,
                        batch_index,
                        total_rows,
                        truncated,
                        timeout,
                        deadline,
                    },
                    &tx,
                )
                .await;
                (outcome, !(rb_ok && reset_ok))
            })
            .await;

            match res {
                Ok((inner, dirty)) => {
                    if dirty {
                        discard_mysql_conn(conn).await;
                    }
                    inner
                }
                Err(_) => {
                    discard_mysql_conn(conn).await;
                    Err(ConnError::Timeout {
                        operation: "export_query_stream",
                        timeout_ms: duration_to_ms(timeout),
                    })
                }
            }
        }
        ReadOnlyDbPool::Postgres(p) => {
            let mut conn =
                acquire_with_timeout(&p, engine, "export_query_stream", timeout, deadline).await?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ConnError::Timeout {
                    operation: "export_query_stream",
                    timeout_ms: duration_to_ms(timeout),
                });
            }
            let outer = remaining.saturating_add(ENGINE_CANCEL_GRACE);
            let res = tokio::time::timeout(outer, async {
                if let Err(err) = sqlx::query("BEGIN TRANSACTION READ ONLY")
                    .execute(&mut *conn)
                    .await
                {
                    return (
                        Err(map_sqlx_error(
                            engine,
                            "export_query_stream",
                            timeout,
                            Instant::now() >= deadline,
                            &err,
                            &[],
                        )),
                        true,
                    );
                }
                let timeout_ms = duration_to_ms(remaining).max(1);
                if let Err(err) = sqlx::query(AssertSqlSafe(format!(
                    "SET LOCAL statement_timeout = '{timeout_ms}ms'"
                )))
                .execute(&mut *conn)
                .await
                {
                    let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                    return (
                        Err(map_sqlx_error(
                            engine,
                            "export_query_stream",
                            timeout,
                            Instant::now() >= deadline,
                            &err,
                            &[],
                        )),
                        true,
                    );
                }

                let mut columns: Option<Vec<QueryColumn>> = None;
                let mut batch_rows: Vec<Vec<Value>> = Vec::with_capacity(batch_size.min(256));
                let mut pending_batches: Vec<DbExportBatch> = Vec::new();
                let mut pending_rows = 0usize;
                let mut batch_index = 0usize;
                let mut total_rows = 0usize;
                let mut truncated = false;
                let mut decode_err: Option<ConnError> = None;

                let fetch_res = sqlx::query(AssertSqlSafe(sql.as_str()))
                    .try_map(|row| {
                        if cancel_flag.load(Ordering::Relaxed) || tx.is_closed() {
                            return Err(sqlx::Error::Decode(Box::new(StreamStopCancelled)));
                        }
                        if total_rows >= max_rows {
                            truncated = true;
                            return Err(sqlx::Error::Decode(Box::new(StreamStopLimit)));
                        }
                        if columns.is_none() {
                            columns = Some(pg_columns(&row));
                        }
                        match decode_pg_row(&row) {
                            Ok(vals) => {
                                batch_rows.push(vals);
                                total_rows += 1;
                                if batch_rows.len() >= batch_size {
                                    let emit = DbExportBatch {
                                        engine,
                                        batch_index,
                                        columns: columns.clone().unwrap_or_default(),
                                        rows: std::mem::take(&mut batch_rows),
                                        total_rows_so_far: total_rows,
                                        is_final: false,
                                        truncated: false,
                                    };
                                    batch_index += 1;
                                    push_export_batch_bounded(
                                        &tx,
                                        &mut pending_batches,
                                        &mut pending_rows,
                                        emit,
                                    )?;
                                }
                                Ok(())
                            }
                            Err(err) => {
                                decode_err = Some(err);
                                Err(sqlx::Error::Decode(Box::new(StreamStopDecode)))
                            }
                        }
                    })
                    .fetch_all(&mut *conn)
                    .await;

                let rb_ok = sqlx::query("ROLLBACK").execute(&mut *conn).await.is_ok();
                let outcome = finalize_export_batches(
                    ExportFinalizeArgs {
                        engine,
                        fetch_res,
                        decode_err,
                        columns,
                        pending_batches,
                        batch_rows,
                        batch_index,
                        total_rows,
                        truncated,
                        timeout,
                        deadline,
                    },
                    &tx,
                )
                .await;
                (outcome, !rb_ok)
            })
            .await;

            match res {
                Ok((inner, dirty)) => {
                    if dirty {
                        discard_pg_conn(conn).await;
                    }
                    inner
                }
                Err(_) => {
                    discard_pg_conn(conn).await;
                    Err(ConnError::Timeout {
                        operation: "export_query_stream",
                        timeout_ms: duration_to_ms(timeout),
                    })
                }
            }
        }
    }
}

struct ExportFinalizeArgs {
    engine: DbEngine,
    fetch_res: Result<Vec<()>, sqlx::Error>,
    decode_err: Option<ConnError>,
    columns: Option<Vec<QueryColumn>>,
    pending_batches: Vec<DbExportBatch>,
    batch_rows: Vec<Vec<Value>>,
    batch_index: usize,
    total_rows: usize,
    truncated: bool,
    timeout: Duration,
    deadline: Instant,
}

async fn finalize_export_batches(
    args: ExportFinalizeArgs,
    tx: &mpsc::Sender<Result<DbExportBatch, ConnError>>,
) -> Result<(), ConnError> {
    match args.fetch_res {
        Ok(_) => {
            for batch in args.pending_batches {
                if tx.send(Ok(batch)).await.is_err() {
                    return Ok(());
                }
            }
            let _ = tx
                .send(Ok(DbExportBatch {
                    engine: args.engine,
                    batch_index: args.batch_index,
                    columns: args.columns.unwrap_or_default(),
                    rows: args.batch_rows,
                    total_rows_so_far: args.total_rows,
                    is_final: true,
                    truncated: args.truncated,
                }))
                .await;
            Ok(())
        }
        Err(err) if is_cancel_stop(&err) => Ok(()),
        Err(err) if is_backpressure_stop(&err) => Err(ConnError::QueryFailed {
            engine: args.engine,
            code: None,
            detail: format!(
                "流式导出消费速率过慢，待消费缓冲超过安全上限（{MAX_PENDING_EXPORT_ROWS} 行），已中止以防内存堆积"
            ),
        }),
        Err(err) if is_limit_stop(&err) => {
            for batch in args.pending_batches {
                if tx.send(Ok(batch)).await.is_err() {
                    return Ok(());
                }
            }
            let _ = tx
                .send(Ok(DbExportBatch {
                    engine: args.engine,
                    batch_index: args.batch_index,
                    columns: args.columns.unwrap_or_default(),
                    rows: args.batch_rows,
                    total_rows_so_far: args.total_rows,
                    is_final: true,
                    truncated: true,
                }))
                .await;
            Ok(())
        }
        Err(err) if is_decode_stop(&err) => Err(args.decode_err.unwrap_or_else(|| {
            map_sqlx_error(
                args.engine,
                "export_query_stream",
                args.timeout,
                Instant::now() >= args.deadline,
                &err,
                &[],
            )
        })),
        Err(err) => Err(map_sqlx_error(
            args.engine,
            "export_query_stream",
            args.timeout,
            Instant::now() >= args.deadline,
            &err,
            &[],
        )),
    }
}

// ============================================================================
// 共享单连接执行原语（供 db_write 与 db_session 共用）
// ============================================================================

pub(crate) async fn acquire_with_timeout<DB: sqlx::Database>(
    pool: &sqlx::Pool<DB>,
    engine: DbEngine,
    operation: &'static str,
    timeout: Duration,
    deadline: Instant,
) -> Result<PoolConnection<DB>, ConnError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(ConnError::Timeout {
            operation,
            timeout_ms: duration_to_ms(timeout),
        });
    }
    match tokio::time::timeout(remaining, pool.acquire()).await {
        Ok(Ok(c)) => Ok(c),
        Ok(Err(e)) => Err(map_sqlx_error(
            engine,
            operation,
            timeout,
            Instant::now() >= deadline,
            &e,
            &[],
        )),
        Err(_) => Err(ConnError::Timeout {
            operation,
            timeout_ms: duration_to_ms(timeout),
        }),
    }
}

pub(crate) async fn discard_sqlite_conn(mut conn: PoolConnection<sqlx::Sqlite>) {
    conn.close_on_drop();
    let _ = tokio::time::timeout(CLOSE_GRACE, conn.close()).await;
}

pub(crate) async fn discard_mysql_conn(mut conn: PoolConnection<sqlx::MySql>) {
    conn.close_on_drop();
    let _ = tokio::time::timeout(CLOSE_GRACE, conn.close()).await;
}

pub(crate) async fn discard_pg_conn(mut conn: PoolConnection<sqlx::Postgres>) {
    conn.close_on_drop();
    let _ = tokio::time::timeout(CLOSE_GRACE, conn.close()).await;
}

pub(crate) async fn install_sqlite_progress(
    conn: &mut PoolConnection<sqlx::Sqlite>,
    operation: &'static str,
    timeout: Duration,
    deadline: Instant,
    cancel_flag: Option<&Arc<AtomicBool>>,
) -> Result<(), (ConnError, bool)> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err((
            ConnError::Timeout {
                operation,
                timeout_ms: duration_to_ms(timeout),
            },
            false,
        ));
    }
    let cancel_clone = cancel_flag.map(Arc::clone);
    let res = tokio::time::timeout(remaining, async {
        let mut handle = conn.lock_handle().await?;
        handle.set_progress_handler(1_000, move || {
            let not_cancelled = cancel_clone
                .as_ref()
                .is_none_or(|f| !f.load(Ordering::Relaxed));
            not_cancelled && Instant::now() < deadline
        });
        Ok::<(), sqlx::Error>(())
    })
    .await;

    match res {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err((
            map_sqlx_error(
                DbEngine::Sqlite,
                operation,
                timeout,
                Instant::now() >= deadline,
                &e,
                &[],
            ),
            true,
        )),
        Err(_) => Err((
            ConnError::Timeout {
                operation,
                timeout_ms: duration_to_ms(timeout),
            },
            true,
        )),
    }
}

pub(crate) async fn clear_sqlite_progress(conn: &mut PoolConnection<sqlx::Sqlite>) -> bool {
    let cleared = tokio::time::timeout(CLOSE_GRACE, async {
        let mut handle = conn.lock_handle().await?;
        handle.set_progress_handler(0, || true);
        Ok::<(), sqlx::Error>(())
    })
    .await;
    matches!(cleared, Ok(Ok(())))
}

pub(crate) async fn exec_sqlite_simple_ddl_or_tcl(
    conn: &mut PoolConnection<sqlx::Sqlite>,
    sql: &str,
    operation: &'static str,
    timeout: Duration,
    deadline: Instant,
    cancel_flag: Option<&Arc<AtomicBool>>,
) -> Result<(), (ConnError, bool)> {
    install_sqlite_progress(conn, operation, timeout, deadline, cancel_flag).await?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    let outer = remaining.saturating_add(ENGINE_CANCEL_GRACE);
    let res =
        tokio::time::timeout(outer, sqlx::query(AssertSqlSafe(sql)).execute(&mut **conn)).await;

    match res {
        Ok(Ok(_)) => {
            if !clear_sqlite_progress(conn).await {
                return Err((
                    ConnError::QueryFailed {
                        engine: DbEngine::Sqlite,
                        code: None,
                        detail: "卸载 SQLite 进度处理器失败".into(),
                    },
                    true,
                ));
            }
            Ok(())
        }
        Ok(Err(e)) => {
            let clean = clear_sqlite_progress(conn).await;
            let cancelled = cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed));
            let mapped = if cancelled {
                ConnError::SessionClosed {
                    detail: "会话查询已取消".into(),
                }
            } else {
                map_sqlx_error(
                    DbEngine::Sqlite,
                    operation,
                    timeout,
                    Instant::now() >= deadline,
                    &e,
                    &[],
                )
            };
            Err((mapped, !clean))
        }
        Err(_) => Err((
            ConnError::Timeout {
                operation,
                timeout_ms: duration_to_ms(timeout),
            },
            true,
        )),
    }
}

pub(crate) async fn exec_sqlite_write_conn(
    conn: &mut PoolConnection<sqlx::Sqlite>,
    sql: &str,
    operation: &'static str,
    timeout: Duration,
    deadline: Instant,
    cancel_flag: Option<&Arc<AtomicBool>>,
) -> Result<u64, (ConnError, bool)> {
    install_sqlite_progress(conn, operation, timeout, deadline, cancel_flag).await?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    let outer = remaining.saturating_add(ENGINE_CANCEL_GRACE);
    let res =
        tokio::time::timeout(outer, sqlx::query(AssertSqlSafe(sql)).execute(&mut **conn)).await;

    match res {
        Ok(Ok(done)) => {
            if !clear_sqlite_progress(conn).await {
                return Err((
                    ConnError::QueryFailed {
                        engine: DbEngine::Sqlite,
                        code: None,
                        detail: "卸载 SQLite 进度处理器失败".into(),
                    },
                    true,
                ));
            }
            Ok(done.rows_affected())
        }
        Ok(Err(e)) => {
            let clean = clear_sqlite_progress(conn).await;
            let cancelled = cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed));
            let mapped = if cancelled {
                ConnError::SessionClosed {
                    detail: "会话写操作已取消".into(),
                }
            } else {
                map_sqlx_error(
                    DbEngine::Sqlite,
                    operation,
                    timeout,
                    Instant::now() >= deadline,
                    &e,
                    &[],
                )
            };
            Err((mapped, !clean))
        }
        Err(_) => Err((
            ConnError::Timeout {
                operation,
                timeout_ms: duration_to_ms(timeout),
            },
            true,
        )),
    }
}

pub(crate) async fn exec_sqlite_query_conn(
    conn: &mut PoolConnection<sqlx::Sqlite>,
    sql: &str,
    operation: &'static str,
    timeout: Duration,
    deadline: Instant,
    max_rows: usize,
    cancel_flag: Option<&Arc<AtomicBool>>,
) -> Result<RawConnRows, (ConnError, bool)> {
    install_sqlite_progress(conn, operation, timeout, deadline, cancel_flag).await?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    let outer = remaining.saturating_add(ENGINE_CANCEL_GRACE);
    let res = tokio::time::timeout(outer, async {
        let mut columns: Option<Vec<QueryColumn>> = None;
        let mut decoded: Vec<Vec<Value>> = Vec::with_capacity(max_rows.min(64));
        let mut truncated = false;
        let mut decode_err: Option<ConnError> = None;

        let fetch_res = sqlx::query(AssertSqlSafe(sql))
            .try_map(|row| {
                if cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
                    return Err(sqlx::Error::Decode(Box::new(StreamStopCancelled)));
                }
                if decoded.len() >= max_rows {
                    truncated = true;
                    return Err(sqlx::Error::Decode(Box::new(StreamStopLimit)));
                }
                if columns.is_none() {
                    columns = Some(sqlite_columns(&row));
                }
                match decode_sqlite_row(&row) {
                    Ok(vals) => {
                        decoded.push(vals);
                        Ok(())
                    }
                    Err(err) => {
                        decode_err = Some(err);
                        Err(sqlx::Error::Decode(Box::new(StreamStopDecode)))
                    }
                }
            })
            .fetch_all(&mut **conn)
            .await;

        match fetch_res {
            Ok(_) => {}
            Err(err) if is_limit_stop(&err) => {}
            Err(err) if is_cancel_stop(&err) => {
                return Err(ConnError::SessionClosed {
                    detail: "会话查询已取消".into(),
                });
            }
            Err(err) if is_decode_stop(&err) => {
                return Err(decode_err.unwrap_or_else(|| {
                    map_sqlx_error(
                        DbEngine::Sqlite,
                        operation,
                        timeout,
                        Instant::now() >= deadline,
                        &err,
                        &[],
                    )
                }));
            }
            Err(err) => {
                let cancelled = cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed));
                if cancelled {
                    return Err(ConnError::SessionClosed {
                        detail: "会话查询已取消".into(),
                    });
                }
                return Err(map_sqlx_error(
                    DbEngine::Sqlite,
                    operation,
                    timeout,
                    Instant::now() >= deadline,
                    &err,
                    &[],
                ));
            }
        }

        let cols = match columns {
            Some(c) => c,
            None => match (&mut **conn)
                .prepare(AssertSqlSafe(sql.to_owned()).into_sql_str())
                .await
            {
                Ok(stmt) => stmt
                    .columns()
                    .iter()
                    .map(|c| QueryColumn {
                        name: c.name().to_owned(),
                        type_name: c.type_info().name().to_owned(),
                    })
                    .collect(),
                Err(_) => Vec::new(),
            },
        };

        Ok(RawConnRows {
            columns: cols,
            rows: decoded,
            truncated,
        })
    })
    .await;

    match res {
        Ok(inner) => {
            let clean = clear_sqlite_progress(conn).await;
            match inner {
                Ok(rows) if clean => Ok(rows),
                Ok(_) => Err((
                    ConnError::QueryFailed {
                        engine: DbEngine::Sqlite,
                        code: None,
                        detail: "卸载 SQLite 进度处理器失败".into(),
                    },
                    true,
                )),
                Err(e) => Err((e, !clean)),
            }
        }
        Err(_) => Err((
            ConnError::Timeout {
                operation,
                timeout_ms: duration_to_ms(timeout),
            },
            true,
        )),
    }
}

pub(crate) async fn exec_mysql_simple_tcl(
    conn: &mut PoolConnection<sqlx::MySql>,
    sql: &str,
    operation: &'static str,
    timeout: Duration,
    deadline: Instant,
) -> Result<(), (ConnError, bool)> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err((
            ConnError::Timeout {
                operation,
                timeout_ms: duration_to_ms(timeout),
            },
            false,
        ));
    }
    let outer = remaining.saturating_add(ENGINE_CANCEL_GRACE);
    match tokio::time::timeout(outer, sqlx::query(AssertSqlSafe(sql)).execute(&mut **conn)).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err((
            map_sqlx_error(
                DbEngine::Mysql,
                operation,
                timeout,
                Instant::now() >= deadline,
                &e,
                &[],
            ),
            false,
        )),
        Err(_) => Err((
            ConnError::Timeout {
                operation,
                timeout_ms: duration_to_ms(timeout),
            },
            true,
        )),
    }
}

pub(crate) async fn exec_mysql_write_conn(
    conn: &mut PoolConnection<sqlx::MySql>,
    sql: &str,
    operation: &'static str,
    timeout: Duration,
    deadline: Instant,
) -> Result<u64, (ConnError, bool)> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err((
            ConnError::Timeout {
                operation,
                timeout_ms: duration_to_ms(timeout),
            },
            false,
        ));
    }
    let outer = remaining.saturating_add(ENGINE_CANCEL_GRACE);
    match tokio::time::timeout(outer, sqlx::query(AssertSqlSafe(sql)).execute(&mut **conn)).await {
        Ok(Ok(done)) => Ok(done.rows_affected()),
        Ok(Err(e)) => Err((
            map_sqlx_error(
                DbEngine::Mysql,
                operation,
                timeout,
                Instant::now() >= deadline,
                &e,
                &[],
            ),
            false,
        )),
        Err(_) => Err((
            ConnError::Timeout {
                operation,
                timeout_ms: duration_to_ms(timeout),
            },
            true,
        )),
    }
}

pub(crate) async fn exec_mysql_query_conn(
    conn: &mut PoolConnection<sqlx::MySql>,
    sql: &str,
    operation: &'static str,
    timeout: Duration,
    deadline: Instant,
    max_rows: usize,
) -> Result<RawConnRows, (ConnError, bool)> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err((
            ConnError::Timeout {
                operation,
                timeout_ms: duration_to_ms(timeout),
            },
            false,
        ));
    }
    let outer = remaining.saturating_add(ENGINE_CANCEL_GRACE);
    let res = tokio::time::timeout(outer, async {
        let timeout_ms = duration_to_ms(remaining).max(1);
        let set_ok = sqlx::query(AssertSqlSafe(format!(
            "SET SESSION max_execution_time = {timeout_ms}"
        )))
        .execute(&mut **conn)
        .await
        .is_ok();

        let mut columns: Option<Vec<QueryColumn>> = None;
        let mut decoded: Vec<Vec<Value>> = Vec::with_capacity(max_rows.min(64));
        let mut truncated = false;
        let mut decode_err: Option<ConnError> = None;

        let fetch_res = sqlx::query(AssertSqlSafe(sql))
            .try_map(|row| {
                if decoded.len() >= max_rows {
                    truncated = true;
                    return Err(sqlx::Error::Decode(Box::new(StreamStopLimit)));
                }
                if columns.is_none() {
                    columns = Some(mysql_columns(&row));
                }
                match decode_mysql_row(&row) {
                    Ok(vals) => {
                        decoded.push(vals);
                        Ok(())
                    }
                    Err(err) => {
                        decode_err = Some(err);
                        Err(sqlx::Error::Decode(Box::new(StreamStopDecode)))
                    }
                }
            })
            .fetch_all(&mut **conn)
            .await;

        let outcome = match fetch_res {
            Ok(_) => Ok(RawConnRows {
                columns: columns.unwrap_or_default(),
                rows: decoded,
                truncated,
            }),
            Err(err) if is_limit_stop(&err) => Ok(RawConnRows {
                columns: columns.unwrap_or_default(),
                rows: decoded,
                truncated: true,
            }),
            Err(err) if is_decode_stop(&err) => Err(decode_err.unwrap_or_else(|| {
                map_sqlx_error(
                    DbEngine::Mysql,
                    operation,
                    timeout,
                    Instant::now() >= deadline,
                    &err,
                    &[],
                )
            })),
            Err(err) => Err(map_sqlx_error(
                DbEngine::Mysql,
                operation,
                timeout,
                Instant::now() >= deadline,
                &err,
                &[],
            )),
        };

        let reset_ok = !set_ok
            || sqlx::query("SET SESSION max_execution_time = 0")
                .execute(&mut **conn)
                .await
                .is_ok();
        (outcome, reset_ok)
    })
    .await;

    match res {
        Ok((Ok(rows), reset_ok)) => {
            if reset_ok {
                Ok(rows)
            } else {
                Err((
                    ConnError::QueryFailed {
                        engine: DbEngine::Mysql,
                        code: None,
                        detail: "恢复 MySQL 会话超时设置失败".into(),
                    },
                    true,
                ))
            }
        }
        Ok((Err(e), reset_ok)) => Err((e, !reset_ok)),
        Err(_) => Err((
            ConnError::Timeout {
                operation,
                timeout_ms: duration_to_ms(timeout),
            },
            true,
        )),
    }
}

pub(crate) async fn exec_pg_simple_tcl(
    conn: &mut PoolConnection<sqlx::Postgres>,
    sql: &str,
    operation: &'static str,
    timeout: Duration,
    deadline: Instant,
) -> Result<(), (ConnError, bool)> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err((
            ConnError::Timeout {
                operation,
                timeout_ms: duration_to_ms(timeout),
            },
            false,
        ));
    }
    let outer = remaining.saturating_add(ENGINE_CANCEL_GRACE);
    match tokio::time::timeout(outer, sqlx::query(AssertSqlSafe(sql)).execute(&mut **conn)).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err((
            map_sqlx_error(
                DbEngine::Postgres,
                operation,
                timeout,
                Instant::now() >= deadline,
                &e,
                &[],
            ),
            false,
        )),
        Err(_) => Err((
            ConnError::Timeout {
                operation,
                timeout_ms: duration_to_ms(timeout),
            },
            true,
        )),
    }
}

pub(crate) async fn exec_pg_write_conn(
    conn: &mut PoolConnection<sqlx::Postgres>,
    sql: &str,
    operation: &'static str,
    timeout: Duration,
    deadline: Instant,
    in_transaction: bool,
) -> Result<u64, (ConnError, bool)> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err((
            ConnError::Timeout {
                operation,
                timeout_ms: duration_to_ms(timeout),
            },
            false,
        ));
    }
    let outer = remaining.saturating_add(ENGINE_CANCEL_GRACE);
    let res = tokio::time::timeout(outer, async {
        let timeout_ms = duration_to_ms(remaining).max(1);
        let set_sql = if in_transaction {
            format!("SET LOCAL statement_timeout = '{timeout_ms}ms'")
        } else {
            format!("SET statement_timeout = '{timeout_ms}ms'")
        };
        let set_ok = sqlx::query(AssertSqlSafe(set_sql))
            .execute(&mut **conn)
            .await
            .is_ok();

        let outcome = sqlx::query(AssertSqlSafe(sql))
            .execute(&mut **conn)
            .await
            .map(|d| d.rows_affected())
            .map_err(|e| {
                map_sqlx_error(
                    DbEngine::Postgres,
                    operation,
                    timeout,
                    Instant::now() >= deadline,
                    &e,
                    &[],
                )
            });

        let reset_ok = if in_transaction || !set_ok {
            true
        } else {
            sqlx::query("SET statement_timeout = '0'")
                .execute(&mut **conn)
                .await
                .is_ok()
        };

        (outcome, reset_ok)
    })
    .await;

    match res {
        Ok((Ok(affected), reset_ok)) => {
            if reset_ok {
                Ok(affected)
            } else {
                Err((
                    ConnError::QueryFailed {
                        engine: DbEngine::Postgres,
                        code: None,
                        detail: "恢复 PostgreSQL statement_timeout 失败".into(),
                    },
                    true,
                ))
            }
        }
        Ok((Err(e), reset_ok)) => Err((e, !reset_ok)),
        Err(_) => Err((
            ConnError::Timeout {
                operation,
                timeout_ms: duration_to_ms(timeout),
            },
            true,
        )),
    }
}

pub(crate) async fn exec_pg_query_conn(
    conn: &mut PoolConnection<sqlx::Postgres>,
    sql: &str,
    operation: &'static str,
    timeout: Duration,
    deadline: Instant,
    max_rows: usize,
    in_transaction: bool,
) -> Result<RawConnRows, (ConnError, bool)> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err((
            ConnError::Timeout {
                operation,
                timeout_ms: duration_to_ms(timeout),
            },
            false,
        ));
    }
    let outer = remaining.saturating_add(ENGINE_CANCEL_GRACE);
    let res = tokio::time::timeout(outer, async {
        let timeout_ms = duration_to_ms(remaining).max(1);
        let set_sql = if in_transaction {
            format!("SET LOCAL statement_timeout = '{timeout_ms}ms'")
        } else {
            format!("SET statement_timeout = '{timeout_ms}ms'")
        };
        let set_ok = sqlx::query(AssertSqlSafe(set_sql))
            .execute(&mut **conn)
            .await
            .is_ok();

        let mut columns: Option<Vec<QueryColumn>> = None;
        let mut decoded: Vec<Vec<Value>> = Vec::with_capacity(max_rows.min(64));
        let mut truncated = false;
        let mut decode_err: Option<ConnError> = None;

        let fetch_res = sqlx::query(AssertSqlSafe(sql))
            .try_map(|row| {
                if decoded.len() >= max_rows {
                    truncated = true;
                    return Err(sqlx::Error::Decode(Box::new(StreamStopLimit)));
                }
                if columns.is_none() {
                    columns = Some(pg_columns(&row));
                }
                match decode_pg_row(&row) {
                    Ok(vals) => {
                        decoded.push(vals);
                        Ok(())
                    }
                    Err(err) => {
                        decode_err = Some(err);
                        Err(sqlx::Error::Decode(Box::new(StreamStopDecode)))
                    }
                }
            })
            .fetch_all(&mut **conn)
            .await;

        let outcome = match fetch_res {
            Ok(_) => Ok(RawConnRows {
                columns: columns.unwrap_or_default(),
                rows: decoded,
                truncated,
            }),
            Err(err) if is_limit_stop(&err) => Ok(RawConnRows {
                columns: columns.unwrap_or_default(),
                rows: decoded,
                truncated: true,
            }),
            Err(err) if is_decode_stop(&err) => Err(decode_err.unwrap_or_else(|| {
                map_sqlx_error(
                    DbEngine::Postgres,
                    operation,
                    timeout,
                    Instant::now() >= deadline,
                    &err,
                    &[],
                )
            })),
            Err(err) => Err(map_sqlx_error(
                DbEngine::Postgres,
                operation,
                timeout,
                Instant::now() >= deadline,
                &err,
                &[],
            )),
        };

        let reset_ok = if in_transaction || !set_ok {
            true
        } else {
            sqlx::query("SET statement_timeout = '0'")
                .execute(&mut **conn)
                .await
                .is_ok()
        };

        (outcome, reset_ok)
    })
    .await;

    match res {
        Ok((Ok(rows), reset_ok)) => {
            if reset_ok {
                Ok(rows)
            } else {
                Err((
                    ConnError::QueryFailed {
                        engine: DbEngine::Postgres,
                        code: None,
                        detail: "恢复 PostgreSQL statement_timeout 失败".into(),
                    },
                    true,
                ))
            }
        }
        Ok((Err(e), reset_ok)) => Err((e, !reset_ok)),
        Err(_) => Err((
            ConnError::Timeout {
                operation,
                timeout_ms: duration_to_ms(timeout),
            },
            true,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthesize_sample_select_handles_update_and_delete() {
        let s1 = synthesize_dml_sample_select(
            DbEngine::Sqlite,
            "UPDATE users SET score = 9.5 WHERE id = 1",
            20,
        )
        .unwrap();
        assert_eq!(s1, "SELECT * FROM users WHERE id = 1 LIMIT 20");

        let s2 = synthesize_dml_sample_select(
            DbEngine::Postgres,
            "DELETE FROM public.orders WHERE status = 'expired' RETURNING id",
            15,
        )
        .unwrap();
        assert_eq!(
            s2,
            "SELECT * FROM public.orders WHERE status = 'expired' LIMIT 15"
        );

        let s3 = synthesize_dml_sample_select(DbEngine::Sqlite, "UPDATE users SET score = 0", 10)
            .unwrap();
        assert_eq!(s3, "SELECT * FROM users LIMIT 10");

        let s_unicode = synthesize_dml_sample_select(
            DbEngine::Sqlite,
            "/* 中文注释 */ UPDATE 用户表 SET 名称 = '张三' WHERE 编号 = 1",
            10,
        )
        .unwrap();
        assert_eq!(s_unicode, "SELECT * FROM 用户表 WHERE 编号 = 1 LIMIT 10");
    }

    #[test]
    fn preview_rejects_prod_and_unknown_environments_and_non_dml() {
        assert!(matches!(
            validate_preview_environment(Environment::Prod),
            Err(ConnError::PreviewUnavailable { .. })
        ));
        assert!(matches!(
            validate_preview_environment(Environment::Unknown),
            Err(ConnError::PreviewUnavailable { .. })
        ));
        assert!(validate_preview_environment(Environment::Dev).is_ok());
        assert!(validate_preview_environment(Environment::Test).is_ok());
        assert!(validate_preview_environment(Environment::Staging).is_ok());

        assert!(matches!(
            prepare_dml_preview_params(
                DbEngine::Sqlite,
                &DmlPreviewRequest::new("DROP TABLE users")
            ),
            Err(ConnError::PreviewUnavailable { .. })
        ));
        assert!(matches!(
            prepare_dml_preview_params(DbEngine::Sqlite, &DmlPreviewRequest::new("COMMIT")),
            Err(ConnError::PreviewUnavailable { .. })
        ));
    }
}
