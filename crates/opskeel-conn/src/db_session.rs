//! 独占单连接 SQL 事务会话 [`DbSessionHandle`]（ADR-002 §2.1）。
//!
//! 职责与安全边界：
//! - 独占一条数据库连接（支持 [`DbSessionMode::ReadOnly`] 与 [`DbSessionMode::ReadWrite`]），
//!   支持手动 `begin` / `query` / `execute` / `savepoint` / `rollback_to_savepoint` /
//!   `release_savepoint` / `preview_dml` / `commit` / `rollback` / `cancel` / `close`；
//! - 在已开启事务内调用 `preview_dml` 时**严格仅使用 `SAVEPOINT` / `ROLLBACK TO SAVEPOINT`**，
//!   绝不执行整事务 `ROLLBACK` 破坏人工已执行的未提交语句；
//! - 切换目标、调用 `cancel`/`close` 或直接 `Drop` 句柄时自动回滚未提交事务并清理连接，
//!   绝不把带有未提交事务的脏连接归还连接池。

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use opskeel_core::{ConnectionRef, Environment, Uuid};
use sqlx::pool::PoolConnection;

use crate::db_write::{
    DmlPreviewExecParams, acquire_with_timeout, discard_mysql_conn, discard_pg_conn,
    discard_sqlite_conn, exec_mysql_query_conn, exec_mysql_simple_tcl, exec_mysql_write_conn,
    exec_pg_query_conn, exec_pg_simple_tcl, exec_pg_write_conn, exec_sqlite_query_conn,
    exec_sqlite_simple_ddl_or_tcl, exec_sqlite_write_conn, prepare_dml_preview_params,
    preview_dml_on_mysql_conn, preview_dml_on_pg_conn, preview_dml_on_sqlite_conn,
    validate_preview_environment,
};
use crate::error::{ConnError, duration_to_ms};
use crate::explain::ensure_single_statement;
use crate::manager::CLOSE_GRACE;
use crate::pool::{ReadOnlyDbPool, WritableDbPool};
use crate::types::{
    DbEngine, DbPoolConfig, DbSessionMode, DmlPreviewRequest, DmlPreviewResult, QueryResult,
    WriteResult,
};

/// 独占单连接的底层驱动句柄（手动实现 `Debug`，绝不暴露底层连接选项或凭据）。
enum SessionConn {
    Sqlite(PoolConnection<sqlx::Sqlite>),
    Mysql(PoolConnection<sqlx::MySql>),
    Postgres(PoolConnection<sqlx::Postgres>),
}

impl SessionConn {
    fn engine(&self) -> DbEngine {
        match self {
            SessionConn::Sqlite(_) => DbEngine::Sqlite,
            SessionConn::Mysql(_) => DbEngine::Mysql,
            SessionConn::Postgres(_) => DbEngine::Postgres,
        }
    }

    fn mark_close_on_drop(&mut self) {
        match self {
            SessionConn::Sqlite(c) => c.close_on_drop(),
            SessionConn::Mysql(c) => c.close_on_drop(),
            SessionConn::Postgres(c) => c.close_on_drop(),
        }
    }

    async fn discard(self) {
        match self {
            SessionConn::Sqlite(c) => discard_sqlite_conn(c).await,
            SessionConn::Mysql(c) => discard_mysql_conn(c).await,
            SessionConn::Postgres(c) => discard_pg_conn(c).await,
        }
    }

    async fn rollback_best_effort(&mut self) -> bool {
        tokio::time::timeout(CLOSE_GRACE, async {
            match self {
                SessionConn::Sqlite(c) => sqlx::query("ROLLBACK").execute(&mut **c).await.is_ok(),
                SessionConn::Mysql(c) => sqlx::query("ROLLBACK").execute(&mut **c).await.is_ok(),
                SessionConn::Postgres(c) => sqlx::query("ROLLBACK").execute(&mut **c).await.is_ok(),
            }
        })
        .await
        .unwrap_or(false)
    }
}

/// 可克隆的会话取消句柄，供 UI 取消按钮或超时监视任务从外部中断执行中的查询/写语句。
#[derive(Debug, Clone)]
pub struct DbSessionCancelHandle {
    session_id: Uuid,
    cancelled: Arc<AtomicBool>,
}

impl DbSessionCancelHandle {
    /// 对应会话 id。
    pub fn session_id(&self) -> Uuid {
        self.session_id
    }

    /// 触发取消标记。
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }

    /// 查询是否已触发取消。
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }
}

/// 独占单连接的有状态 SQL 会话句柄（支持手动事务、`SAVEPOINT`、取消与 Drop 自动回滚）。
pub struct DbSessionHandle {
    session_id: Uuid,
    connection_ref: ConnectionRef,
    engine: DbEngine,
    environment: Environment,
    mode: DbSessionMode,
    config: DbPoolConfig,
    conn: Option<SessionConn>,
    in_transaction: bool,
    savepoints: Vec<String>,
    cancel_flag: Arc<AtomicBool>,
}

impl fmt::Debug for DbSessionHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbSessionHandle")
            .field("session_id", &self.session_id)
            .field("connection_ref", &self.connection_ref)
            .field("engine", &self.engine)
            .field("environment", &self.environment)
            .field("mode", &self.mode)
            .field("in_transaction", &self.in_transaction)
            .field("savepoints", &self.savepoints)
            .field("closed", &self.conn.is_none())
            .finish()
    }
}

impl DbSessionHandle {
    pub(crate) async fn open_readonly(
        connection_ref: ConnectionRef,
        environment: Environment,
        pool: &ReadOnlyDbPool,
        config: DbPoolConfig,
    ) -> Result<Self, ConnError> {
        let engine = pool.engine();
        let timeout = config.connect_timeout;
        let deadline = Instant::now() + timeout;
        let conn = match pool {
            ReadOnlyDbPool::Sqlite(p) => SessionConn::Sqlite(
                acquire_with_timeout(p, engine, "open_session", timeout, deadline).await?,
            ),
            ReadOnlyDbPool::Mysql { pool: p, .. } => SessionConn::Mysql(
                acquire_with_timeout(p, engine, "open_session", timeout, deadline).await?,
            ),
            ReadOnlyDbPool::Postgres(p) => SessionConn::Postgres(
                acquire_with_timeout(p, engine, "open_session", timeout, deadline).await?,
            ),
        };
        Ok(Self::from_conn(
            connection_ref,
            environment,
            DbSessionMode::ReadOnly,
            config,
            conn,
        ))
    }

    pub(crate) async fn open_readwrite(
        connection_ref: ConnectionRef,
        environment: Environment,
        pool: &WritableDbPool,
        config: DbPoolConfig,
    ) -> Result<Self, ConnError> {
        let engine = pool.engine();
        let timeout = config.connect_timeout;
        let deadline = Instant::now() + timeout;
        let conn = match pool {
            WritableDbPool::Sqlite(p) => SessionConn::Sqlite(
                acquire_with_timeout(p, engine, "open_session", timeout, deadline).await?,
            ),
            WritableDbPool::Mysql { pool: p, .. } => SessionConn::Mysql(
                acquire_with_timeout(p, engine, "open_session", timeout, deadline).await?,
            ),
            WritableDbPool::Postgres(p) => SessionConn::Postgres(
                acquire_with_timeout(p, engine, "open_session", timeout, deadline).await?,
            ),
        };
        Ok(Self::from_conn(
            connection_ref,
            environment,
            DbSessionMode::ReadWrite,
            config,
            conn,
        ))
    }

    fn from_conn(
        connection_ref: ConnectionRef,
        environment: Environment,
        mode: DbSessionMode,
        config: DbPoolConfig,
        conn: SessionConn,
    ) -> Self {
        Self {
            session_id: Uuid::now_v7(),
            connection_ref,
            engine: conn.engine(),
            environment,
            mode,
            config,
            conn: Some(conn),
            in_transaction: false,
            savepoints: Vec::new(),
            cancel_flag: Arc::new(AtomicBool::new(false)),
        }
    }

    /// 会话唯一 ID（UUID v7）。
    pub fn session_id(&self) -> Uuid {
        self.session_id
    }

    /// 目标连接引用。
    pub fn connection_ref(&self) -> ConnectionRef {
        self.connection_ref
    }

    /// 数据库引擎。
    pub fn engine(&self) -> DbEngine {
        self.engine
    }

    /// 目标连接环境标签。
    pub fn environment(&self) -> Environment {
        self.environment
    }

    /// 会话模式（只读或读写）。
    pub fn mode(&self) -> DbSessionMode {
        self.mode
    }

    /// 当前是否处于已开启的显式事务中。
    pub fn in_transaction(&self) -> bool {
        self.in_transaction
    }

    /// 当前已建立的保存点名称栈。
    pub fn savepoints(&self) -> &[String] {
        &self.savepoints
    }

    /// 会话是否已关闭。
    pub fn is_closed(&self) -> bool {
        self.conn.is_none()
    }

    /// 获取可跨任务触发的取消句柄。
    pub fn cancel_handle(&self) -> DbSessionCancelHandle {
        DbSessionCancelHandle {
            session_id: self.session_id,
            cancelled: Arc::clone(&self.cancel_flag),
        }
    }

    /// 开启显式事务。
    pub async fn begin(&mut self) -> Result<(), ConnError> {
        self.ensure_open()?;
        if self.in_transaction {
            return Err(ConnError::SessionState {
                detail: "当前会话已存在未结束事务，请先提交、回滚或使用 SAVEPOINT".into(),
            });
        }

        let sql = match (self.engine, self.mode) {
            (DbEngine::Sqlite, _) => "BEGIN",
            (DbEngine::Mysql, DbSessionMode::ReadOnly) => "START TRANSACTION READ ONLY",
            (DbEngine::Mysql, DbSessionMode::ReadWrite) => "START TRANSACTION",
            (DbEngine::Postgres, DbSessionMode::ReadOnly) => "BEGIN TRANSACTION READ ONLY",
            (DbEngine::Postgres, DbSessionMode::ReadWrite) => "BEGIN",
        };
        self.run_tcl(sql, "session_begin").await?;
        self.in_transaction = true;
        self.savepoints.clear();
        Ok(())
    }

    /// 在当前独占会话上执行单条查询语句。
    pub async fn query(
        &mut self,
        sql: &str,
        timeout: Option<Duration>,
        max_rows: Option<usize>,
    ) -> Result<QueryResult, ConnError> {
        self.ensure_open()?;
        let effective_timeout =
            resolve_session_timeout(timeout, self.config.default_query_timeout)?;
        let effective_max_rows = resolve_session_max_rows(
            max_rows,
            self.config.default_max_rows,
            self.config.hard_max_rows,
        )?;
        let single_sql = ensure_single_statement(self.engine, sql)?;
        let started = Instant::now();
        let deadline = started + effective_timeout;
        let in_tx = self.in_transaction;
        let cancel_flag = Arc::clone(&self.cancel_flag);

        let res = match self.conn.as_mut() {
            Some(SessionConn::Sqlite(c)) => {
                exec_sqlite_query_conn(
                    c,
                    &single_sql,
                    "session_query",
                    effective_timeout,
                    deadline,
                    effective_max_rows,
                    Some(&cancel_flag),
                )
                .await
            }
            Some(SessionConn::Mysql(c)) => {
                exec_mysql_query_conn(
                    c,
                    &single_sql,
                    "session_query",
                    effective_timeout,
                    deadline,
                    effective_max_rows,
                )
                .await
            }
            Some(SessionConn::Postgres(c)) => {
                exec_pg_query_conn(
                    c,
                    &single_sql,
                    "session_query",
                    effective_timeout,
                    deadline,
                    effective_max_rows,
                    in_tx,
                )
                .await
            }
            None => return Err(closed_error()),
        };

        match res {
            Ok(raw) => {
                let row_count = raw.rows.len();
                Ok(QueryResult {
                    engine: self.engine,
                    columns: raw.columns,
                    rows: raw.rows,
                    row_count,
                    truncated: raw.truncated,
                    max_rows: effective_max_rows,
                    duration_ms: duration_to_ms(started.elapsed()),
                })
            }
            Err((err, dirty)) => {
                if dirty {
                    self.destroy_dirty().await;
                }
                Err(err)
            }
        }
    }

    /// 在当前独占读写会话上执行单条写语句（只读会话调用将返回 `ReadOnlyViolation`）。
    pub async fn execute(
        &mut self,
        sql: &str,
        timeout: Option<Duration>,
    ) -> Result<WriteResult, ConnError> {
        self.ensure_open()?;
        if self.mode == DbSessionMode::ReadOnly {
            return Err(ConnError::ReadOnlyViolation {
                engine: self.engine,
                detail: "只读事务会话禁止执行写语句".into(),
            });
        }
        let effective_timeout =
            resolve_session_timeout(timeout, self.config.default_query_timeout)?;
        let single_sql = ensure_single_statement(self.engine, sql)?;
        let started = Instant::now();
        let deadline = started + effective_timeout;
        let in_tx = self.in_transaction;
        let cancel_flag = Arc::clone(&self.cancel_flag);

        let res = match self.conn.as_mut() {
            Some(SessionConn::Sqlite(c)) => {
                exec_sqlite_write_conn(
                    c,
                    &single_sql,
                    "session_execute",
                    effective_timeout,
                    deadline,
                    Some(&cancel_flag),
                )
                .await
            }
            Some(SessionConn::Mysql(c)) => {
                exec_mysql_write_conn(
                    c,
                    &single_sql,
                    "session_execute",
                    effective_timeout,
                    deadline,
                )
                .await
            }
            Some(SessionConn::Postgres(c)) => {
                exec_pg_write_conn(
                    c,
                    &single_sql,
                    "session_execute",
                    effective_timeout,
                    deadline,
                    in_tx,
                )
                .await
            }
            None => return Err(closed_error()),
        };

        match res {
            Ok(rows_affected) => Ok(WriteResult {
                engine: self.engine,
                rows_affected,
                duration_ms: duration_to_ms(started.elapsed()),
            }),
            Err((err, dirty)) => {
                if dirty {
                    self.destroy_dirty().await;
                }
                Err(err)
            }
        }
    }

    /// 在已开启事务中创建命名保存点（`SAVEPOINT <name>`）。
    pub async fn savepoint(&mut self, name: &str) -> Result<(), ConnError> {
        self.ensure_open()?;
        if !self.in_transaction {
            return Err(ConnError::SessionState {
                detail: "创建 SAVEPOINT 前必须先开启事务".into(),
            });
        }
        validate_savepoint_name(name)?;
        let sql = format!("SAVEPOINT {name}");
        self.run_tcl(&sql, "session_savepoint").await?;
        self.savepoints.push(name.to_owned());
        Ok(())
    }

    /// 回滚至指定保存点（`ROLLBACK TO SAVEPOINT <name>`），不影响保存点之前的未提交变更。
    pub async fn rollback_to_savepoint(&mut self, name: &str) -> Result<(), ConnError> {
        self.ensure_open()?;
        if !self.in_transaction {
            return Err(ConnError::SessionState {
                detail: "当前会话未开启事务，无法回滚保存点".into(),
            });
        }
        validate_savepoint_name(name)?;
        let sql = format!("ROLLBACK TO SAVEPOINT {name}");
        self.run_tcl(&sql, "session_rollback_to_savepoint").await?;
        if let Some(pos) = self.savepoints.iter().rposition(|sp| sp == name) {
            self.savepoints.truncate(pos + 1);
        }
        Ok(())
    }

    /// 释放指定保存点（`RELEASE SAVEPOINT <name>`）。
    pub async fn release_savepoint(&mut self, name: &str) -> Result<(), ConnError> {
        self.ensure_open()?;
        if !self.in_transaction {
            return Err(ConnError::SessionState {
                detail: "当前会话未开启事务，无法释放保存点".into(),
            });
        }
        validate_savepoint_name(name)?;
        let sql = format!("RELEASE SAVEPOINT {name}");
        self.run_tcl(&sql, "session_release_savepoint").await?;
        if let Some(pos) = self.savepoints.iter().rposition(|sp| sp == name) {
            self.savepoints.truncate(pos);
        }
        Ok(())
    }

    /// 在当前非生产读写会话内试跑 DML 抽样预览：
    /// - 若会话已开启事务，严格仅用 `SAVEPOINT` / `ROLLBACK TO SAVEPOINT`，绝不整事务回滚；
    /// - 若会话未开启事务，临时开启独立事务试跑后强制 `ROLLBACK`。
    pub async fn preview_dml(
        &mut self,
        request: &DmlPreviewRequest,
    ) -> Result<DmlPreviewResult, ConnError> {
        self.ensure_open()?;
        validate_preview_environment(self.environment)?;
        if self.mode == DbSessionMode::ReadOnly {
            return Err(ConnError::ReadOnlyViolation {
                engine: self.engine,
                detail: "只读事务会话禁止执行 DML 试跑预览".into(),
            });
        }

        let prepared = prepare_dml_preview_params(self.engine, request)?;
        let started = Instant::now();
        let deadline = started + prepared.timeout;
        let use_savepoint = self.in_transaction;
        let cancel_flag = Arc::clone(&self.cancel_flag);
        let exec_params = DmlPreviewExecParams {
            single_sql: &prepared.single_sql,
            sample_sql: prepared.sample_sql.as_deref(),
            sample_is_auto_synthesized: prepared.sample_is_auto_synthesized,
            sample_limit: prepared.sample_limit,
            timeout: prepared.timeout,
            deadline,
            use_savepoint,
            cancel_flag: Some(&cancel_flag),
        };

        let res = match self.conn.as_mut() {
            Some(SessionConn::Sqlite(c)) => preview_dml_on_sqlite_conn(c, &exec_params).await,
            Some(SessionConn::Mysql(c)) => preview_dml_on_mysql_conn(c, &exec_params).await,
            Some(SessionConn::Postgres(c)) => preview_dml_on_pg_conn(c, &exec_params).await,
            None => return Err(closed_error()),
        };

        match res {
            Ok(mut preview) => {
                preview.duration_ms = duration_to_ms(started.elapsed());
                Ok(preview)
            }
            Err((err, dirty)) => {
                if dirty {
                    self.destroy_dirty().await;
                }
                Err(err)
            }
        }
    }

    /// 提交当前显式事务（`COMMIT`）。
    pub async fn commit(&mut self) -> Result<(), ConnError> {
        self.ensure_open()?;
        if !self.in_transaction {
            return Err(ConnError::SessionState {
                detail: "当前会话未开启事务，无法提交".into(),
            });
        }
        self.run_tcl("COMMIT", "session_commit").await?;
        self.in_transaction = false;
        self.savepoints.clear();
        Ok(())
    }

    /// 回滚当前显式事务（`ROLLBACK`）。
    pub async fn rollback(&mut self) -> Result<(), ConnError> {
        self.ensure_open()?;
        if !self.in_transaction {
            return Err(ConnError::SessionState {
                detail: "当前会话未开启事务，无法回滚".into(),
            });
        }
        self.run_tcl("ROLLBACK", "session_rollback").await?;
        self.in_transaction = false;
        self.savepoints.clear();
        Ok(())
    }

    /// 取消会话：设置取消标记、对读写会话尽力回滚未提交事务并确定性销毁底层连接（绝不归还共享池）。
    pub async fn cancel(&mut self) -> Result<(), ConnError> {
        self.cancel_flag.store(true, Ordering::Relaxed);
        self.cleanup_and_close().await;
        Ok(())
    }

    /// 显式关闭会话：对读写会话尽力回滚未提交事务并确定性销毁底层连接（绝不归还共享池）。
    pub async fn close(mut self) -> Result<(), ConnError> {
        self.cleanup_and_close().await;
        Ok(())
    }

    async fn run_tcl(&mut self, sql: &str, operation: &'static str) -> Result<(), ConnError> {
        let timeout = self.config.default_query_timeout;
        let deadline = Instant::now() + timeout;
        let cancel_flag = Arc::clone(&self.cancel_flag);
        let res = match self.conn.as_mut() {
            Some(SessionConn::Sqlite(c)) => {
                exec_sqlite_simple_ddl_or_tcl(
                    c,
                    sql,
                    operation,
                    timeout,
                    deadline,
                    Some(&cancel_flag),
                )
                .await
            }
            Some(SessionConn::Mysql(c)) => {
                exec_mysql_simple_tcl(c, sql, operation, timeout, deadline).await
            }
            Some(SessionConn::Postgres(c)) => {
                exec_pg_simple_tcl(c, sql, operation, timeout, deadline).await
            }
            None => return Err(closed_error()),
        };

        match res {
            Ok(()) => Ok(()),
            Err((err, dirty)) => {
                if dirty {
                    self.destroy_dirty().await;
                }
                Err(err)
            }
        }
    }

    fn ensure_open(&self) -> Result<(), ConnError> {
        if self.conn.is_none() || self.cancel_flag.load(Ordering::Relaxed) {
            return Err(closed_error());
        }
        Ok(())
    }

    async fn destroy_dirty(&mut self) {
        self.in_transaction = false;
        self.savepoints.clear();
        if let Some(conn) = self.conn.take() {
            conn.discard().await;
        }
    }

    async fn cleanup_and_close(&mut self) {
        self.in_transaction = false;
        self.savepoints.clear();

        if let Some(mut conn) = self.conn.take() {
            // 读写会话无论 `in_transaction` 真假（例如用户曾手动执行 `BEGIN` / `SET autocommit=0`）
            // 均尽力执行 `ROLLBACK`；且无论读写或只读会话均确定性销毁底层物理连接，
            // 绝不将可能被 `SET SESSION ...` / `CREATE TEMP TABLE` 污染的连接归还共享池。
            if self.mode == DbSessionMode::ReadWrite {
                let _ = conn.rollback_best_effort().await;
            }
            conn.discard().await;
        }
    }
}

impl Drop for DbSessionHandle {
    fn drop(&mut self) {
        self.cancel_flag.store(true, Ordering::Relaxed);
        self.in_transaction = false;
        self.savepoints.clear();

        if let Some(mut conn) = self.conn.take() {
            // 无论 `in_transaction` 真假与会话模式，先标记 `close_on_drop` 保证即使在无 Tokio
            // 运行时上下文中也不会把独占会话连接归还共享池；若运行时可用则异步回滚（读写模式）并物理关闭。
            conn.mark_close_on_drop();
            let is_rw = self.mode == DbSessionMode::ReadWrite;
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    if is_rw {
                        let _ = conn.rollback_best_effort().await;
                    }
                    conn.discard().await;
                });
            }
        }
    }
}

fn closed_error() -> ConnError {
    ConnError::SessionClosed {
        detail: "数据库事务会话已关闭或取消".into(),
    }
}

fn resolve_session_timeout(
    timeout: Option<Duration>,
    default: Duration,
) -> Result<Duration, ConnError> {
    let dur = timeout.unwrap_or(default);
    if dur.is_zero() {
        return Err(ConnError::InvalidInput {
            detail: "timeout 必须大于 0".into(),
        });
    }
    Ok(dur)
}

fn resolve_session_max_rows(
    max_rows: Option<usize>,
    default: usize,
    hard_max: usize,
) -> Result<usize, ConnError> {
    let limit = max_rows.unwrap_or(default);
    if limit == 0 {
        return Err(ConnError::InvalidInput {
            detail: "max_rows 必须大于 0".into(),
        });
    }
    Ok(limit.min(hard_max))
}

/// 严格校验保存点标识符，仅允许 ASCII 字母/下划线开头及字母/数字/下划线（最长 64 字符），封堵 SQL 注入。
pub(crate) fn validate_savepoint_name(name: &str) -> Result<(), ConnError> {
    if name.is_empty() || name.len() > 64 {
        return Err(ConnError::InvalidInput {
            detail: "SAVEPOINT 名称长度必须在 1..=64 之间".into(),
        });
    }
    let mut chars = name.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    let rest_ok = chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !first_ok || !rest_ok {
        return Err(ConnError::InvalidInput {
            detail: format!("SAVEPOINT 名称 '{name}' 仅允许以字母/下划线开头的 ASCII 标识符"),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn savepoint_name_validation_blocks_injection() {
        assert!(validate_savepoint_name("sp_1").is_ok());
        assert!(validate_savepoint_name("_inner").is_ok());
        assert!(validate_savepoint_name("").is_err());
        assert!(validate_savepoint_name("1bad").is_err());
        assert!(validate_savepoint_name("sp; DROP TABLE users").is_err());
        assert!(validate_savepoint_name("sp name").is_err());
    }
}
