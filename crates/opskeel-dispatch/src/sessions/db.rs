//! 受控 SQL 事务会话管辖（`DbSession`，ADR-002 §2.1、§2.4）。
//!
//! 核心安全红线：
//! - **仅限 `Principal::Human`**（`BuiltinAgent` / `McpClient` / `AcpAgent` / `Cli` 一律硬拒绝并落审计）；
//! - 会话内每条 SQL（`query` / `execute`）均走完整流水线：
//!   `实时连接一致性校验 → opskeel-risk 风险评估 → opskeel-policy 策略判定 → 预览 → 审批队列 → 双哈希复核 → 执行 → 先审计后返回`；
//! - **ADR-002 §2.4 `SAVEPOINT` 约束**：已开启事务内，开发/测试/预发环境的 DML 预览严格仅用
//!   `SAVEPOINT` 试跑并 `ROLLBACK TO SAVEPOINT` + `RELEASE SAVEPOINT`，绝不破坏会话内已有未提交修改；
//!   生产/未标注环境严格仅走 ≤ 5 秒只读 `EXPLAIN` 预览（绝不跑写事务预览）；
//! - 关闭会话、目标连接被删除/变更/改环境或空闲超时清理时，自动回滚未提交事务、销毁物理连接，
//!   并只追加 `session_closed` 审计。

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use opskeel_audit::{
    AuditDecision, AuditEvent, Outcome, SessionClosedEvent, SessionStartedEvent, SessionType,
};
use opskeel_caps::{
    DbEngine, DbSessionCancelHandle, DbSessionHandle, DbSessionMode, DmlPreviewRequest,
    MAX_EXPLAIN_TIMEOUT, QueryResult, WriteResult,
};
use opskeel_core::{
    CapabilityId, CapabilitySpec, ConnectionRef, Domain, Effect, Environment, InvokeCtx,
    InvokeRequest, ParseOutcome, Preview, PreviewDetail, Principal, ResultKind, RiskAssessment,
    RiskCode, RiskLevel, RiskReason, Uuid, Value,
};
use opskeel_policy::{ApprovalOutcome, DESKTOP_OFFLINE_REASON, PolicyInput, PolicyOutcome};
use opskeel_risk::assess_sql;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use tokio::sync::Mutex;

use crate::canonical::{
    canonical_params_hash, compute_connection_target_hash, format_redacted_audit_payload,
};
use crate::error::DispatchError;
use crate::meta::{
    CAP_SESSION_DB_CLOSE, CAP_SESSION_DB_EXECUTE, CAP_SESSION_DB_OPEN, CAP_SESSION_DB_QUERY,
    CAP_SESSION_DB_TX,
};
use crate::risk_adapter::db_engine_to_sql_dialect;
use crate::sessions::{SessionAlert, SessionContext, elapsed_ms};

/// `DbSession` 默认空闲超时（30 分钟）。
pub const DEFAULT_DB_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// MySQL DDL 隐式提交提醒文案（ADR-002 §2.1）。
const MYSQL_DDL_IMPLICIT_COMMIT_NOTICE: &str =
    "注意：MySQL 下执行 DDL 会隐式提交当前事务，且无法通过事务回滚撤销。";

/// 打开 SQL 事务会话的配置参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbSessionOpenOptions {
    /// 会话模式（只读或读写，默认读写）。
    pub mode: DbSessionMode,
    /// 可选空闲超时（为空时使用 `SessionConfig::db_idle_timeout`）。
    pub idle_timeout: Option<Duration>,
}

impl Default for DbSessionOpenOptions {
    fn default() -> Self {
        Self {
            mode: DbSessionMode::ReadWrite,
            idle_timeout: None,
        }
    }
}

impl DbSessionOpenOptions {
    /// 构造只读 SQL 会话选项。
    pub fn read_only() -> Self {
        Self {
            mode: DbSessionMode::ReadOnly,
            idle_timeout: None,
        }
    }

    /// 构造读写 SQL 会话选项。
    pub fn read_write() -> Self {
        Self {
            mode: DbSessionMode::ReadWrite,
            idle_timeout: None,
        }
    }

    /// 自定义空闲超时。
    pub fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = Some(timeout);
        self
    }
}

/// 活跃 SQL 事务会话摘要（绝不含凭据）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbSessionInfo {
    /// 会话 ID（与 `SessionAuditStore` 一致）。
    pub session_id: Uuid,
    /// 目标数据库连接引用。
    pub connection_ref: ConnectionRef,
    /// 目标连接名。
    pub connection_name: String,
    /// 数据库引擎类型。
    pub engine: DbEngine,
    /// 目标环境标签。
    pub environment: Environment,
    /// 会话读写模式。
    pub mode: DbSessionMode,
    /// 当前是否处于已开启的显式事务中。
    pub in_transaction: bool,
    /// 当前保存点名称栈。
    pub savepoints: Vec<String>,
    /// 创建时间（UTC）。
    #[serde(with = "crate::sessions::utc_rfc3339")]
    pub created_at: OffsetDateTime,
    /// 最近活跃时间（UTC）。
    #[serde(with = "crate::sessions::utc_rfc3339")]
    pub last_active_at: OffsetDateTime,
}

/// 显式调用 `preview_db_session_dml` 返回的无副作用写前预览结果。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DbSessionPreview {
    /// 会话 ID。
    pub session_id: Uuid,
    /// 风险评估结果（含影响行数阈值升档后的最终结论）。
    pub assessment: RiskAssessment,
    /// 预览内容（非生产为 `SAVEPOINT` 试跑抽样，生产为只读 `EXPLAIN` 估算）。
    pub preview: Option<Preview>,
    /// 非生产试跑时是否使用了 `SAVEPOINT` 保护已开启事务。
    pub used_savepoint: bool,
    /// 是否为生产/未标注只读 `EXPLAIN` 估算模式（绝未开启写事务）。
    pub readonly_explain_only: bool,
}

/// SQL 事务会话内 `query` 的执行结果。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DbSessionQueryOutcome {
    /// 本次调用 ID（与主审计 `invocation_id` 一致）。
    pub invocation_id: Uuid,
    /// 会话 ID。
    pub session_id: Uuid,
    /// 查询结果集（人工会话保持原值）。
    pub result: QueryResult,
    /// 主审计记录行号（先审计后返回）。
    pub audit_seq: i64,
    /// 策略附加提醒（如人工 · 生产 · L1）。
    pub notice: Option<String>,
    /// 最终审计判定。
    pub decision: AuditDecision,
    /// 最终风险评估。
    pub assessment: RiskAssessment,
}

/// SQL 事务会话内 `execute` 的执行结果。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DbSessionExecuteOutcome {
    /// 本次调用 ID（与主审计 `invocation_id` 一致）。
    pub invocation_id: Uuid,
    /// 会话 ID。
    pub session_id: Uuid,
    /// 写执行结果（影响行数与耗时）。
    pub result: WriteResult,
    /// 主审计记录行号（先审计后返回）。
    pub audit_seq: i64,
    /// 策略附加提醒。
    pub notice: Option<String>,
    /// MySQL DDL 隐式提交显式提醒（若适用）。
    pub ddl_implicit_commit_notice: Option<String>,
    /// 最终审计判定。
    pub decision: AuditDecision,
    /// 最终风险评估。
    pub assessment: RiskAssessment,
}

struct DbSessionEntry {
    session_id: Uuid,
    principal: Principal,
    connection_ref: ConnectionRef,
    connection_name: String,
    engine: DbEngine,
    environment: Environment,
    target_hash: [u8; 32],
    mode: DbSessionMode,
    created_at: OffsetDateTime,
    started_at: Instant,
    idle_timeout: Duration,
    last_active: std::sync::Mutex<(OffsetDateTime, Instant)>,
    cancel_handle: DbSessionCancelHandle,
    closed_audited: AtomicBool,
    handle: Mutex<Option<DbSessionHandle>>,
}

impl DbSessionEntry {
    fn touch(&self) {
        let mut guard = self
            .last_active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = (OffsetDateTime::now_utc(), Instant::now());
    }

    fn is_idle_expired(&self) -> bool {
        let guard = self
            .last_active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.1.elapsed() >= self.idle_timeout
    }

    fn last_active_at(&self) -> OffsetDateTime {
        let guard = self
            .last_active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.0
    }

    fn snapshot_info(&self, handle: &DbSessionHandle) -> DbSessionInfo {
        DbSessionInfo {
            session_id: self.session_id,
            connection_ref: self.connection_ref,
            connection_name: self.connection_name.clone(),
            engine: self.engine,
            environment: self.environment,
            mode: self.mode,
            in_transaction: handle.in_transaction(),
            savepoints: handle.savepoints().to_vec(),
            created_at: self.created_at,
            last_active_at: self.last_active_at(),
        }
    }
}

pub(crate) struct DbSessionRegistry {
    ctx: Arc<SessionContext>,
    sessions: Mutex<HashMap<Uuid, Arc<DbSessionEntry>>>,
}

impl DbSessionRegistry {
    pub(crate) fn new(ctx: Arc<SessionContext>) -> Self {
        Self {
            ctx,
            sessions: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) async fn open_db_session(
        &self,
        principal: &Principal,
        conn: ConnectionRef,
        options: DbSessionOpenOptions,
    ) -> Result<DbSessionInfo, DispatchError> {
        let started = Instant::now();
        let req_payload = json!({
            "connection_id": conn.id,
            "mode": options.mode,
        });

        // 1. 强制仅限 Principal::Human
        self.ctx
            .ensure_human(
                principal,
                SessionType::Db,
                CAP_SESSION_DB_OPEN,
                Some(conn),
                None,
                &req_payload,
            )
            .await?;

        let Some(ref db_mgr) = self.ctx.db_manager else {
            return Err(DispatchError::SessionState {
                detail: "数据库连接管理器未装配，无法打开 SQL 事务会话".into(),
            });
        };

        let record = self.ctx.resolve_connection(conn).await?;
        let Some(engine) = DbEngine::from_connection_kind(record.kind) else {
            return Err(DispatchError::SessionState {
                detail: format!(
                    "连接 `{}` 类型为 {}，SQL 事务会话仅支持关系型数据库（sqlite / mysql / postgres）",
                    record.name, record.kind
                ),
            });
        };

        let target_hash = compute_connection_target_hash(Some(&record), record.environment);
        let idle_timeout = options
            .idle_timeout
            .filter(|d| !d.is_zero())
            .unwrap_or(self.ctx.config.db_idle_timeout);

        // 2. 先追加 session_started 审计（审计不可用则直接拒绝建连）
        let session_id = Uuid::now_v7();
        let started_ev = SessionStartedEvent::new(
            session_id,
            SessionType::Db,
            principal,
            Some(conn.id),
            record.environment,
        );
        self.ctx.record_session_started(&started_ev).await?;

        // 3. 打开底层独占单连接 SQL 会话
        let handle = match db_mgr.open_session(conn, options.mode).await {
            Ok(h) => h,
            Err(conn_err) => {
                let err_text = self.ctx.redactor.redact_payload(&conn_err.to_string());
                let closed = SessionClosedEvent::new(
                    session_id,
                    SessionType::Db,
                    principal,
                    Some(conn.id),
                    record.environment,
                    elapsed_ms(started),
                    format!("db_open_failed: {err_text}"),
                );
                let _ = self.ctx.record_session_closed(&closed).await;
                return Err(conn_err.into());
            }
        };

        let cancel_handle = handle.cancel_handle();
        let now = OffsetDateTime::now_utc();
        let entry = Arc::new(DbSessionEntry {
            session_id,
            principal: principal.clone(),
            connection_ref: conn,
            connection_name: record.name.clone(),
            engine,
            environment: record.environment,
            target_hash,
            mode: options.mode,
            created_at: now,
            started_at: Instant::now(),
            idle_timeout,
            last_active: std::sync::Mutex::new((now, Instant::now())),
            cancel_handle,
            closed_audited: AtomicBool::new(false),
            handle: Mutex::new(Some(handle)),
        });

        let info = {
            let guard = entry.handle.lock().await;
            let h = guard.as_ref().expect("newly opened handle exists");
            entry.snapshot_info(h)
        };

        // 4. 写主审计（先审计后返回；失败则销毁会话）
        let invoke_ctx = InvokeCtx::from_request(
            InvokeRequest {
                principal: principal.clone(),
                target: Some(conn),
                parent: Some(session_id),
                timeout: Duration::from_secs(5),
            },
            record.environment,
        );
        let mut ev = AuditEvent::from_ctx(
            &invoke_ctx,
            CapabilityId::new(CAP_SESSION_DB_OPEN).expect("valid static id"),
            format_redacted_audit_payload(&self.ctx.redactor, &req_payload),
            canonical_params_hash(&req_payload),
            RiskLevel::L0,
            AuditDecision::Allow,
        );
        ev.session_id = Some(session_id);
        ev.outcome = Some(Outcome::Ok);
        ev.duration_ms = Some(elapsed_ms(started));
        if let Err(audit_err) = self.ctx.append_main_audit("db_session_open_ok", &ev).await {
            let _ = self.close_entry(entry, "main_audit_failed").await;
            return Err(audit_err);
        }

        self.sessions.lock().await.insert(session_id, entry);
        Ok(info)
    }

    pub(crate) async fn list_db_sessions(
        &self,
        principal: &Principal,
    ) -> Result<Vec<DbSessionInfo>, DispatchError> {
        self.ctx
            .ensure_human(
                principal,
                SessionType::Db,
                CAP_SESSION_DB_OPEN,
                None,
                None,
                &json!({"action": "list_db_sessions"}),
            )
            .await?;

        let _ = self.cleanup_expired().await;
        let entries: Vec<Arc<DbSessionEntry>> =
            { self.sessions.lock().await.values().cloned().collect() };
        let mut infos = Vec::with_capacity(entries.len());
        for entry in entries {
            let guard = entry.handle.lock().await;
            if let Some(ref h) = *guard {
                infos.push(entry.snapshot_info(h));
            }
        }
        infos.sort_by_key(|i| (i.created_at, i.session_id));
        Ok(infos)
    }

    pub(crate) async fn begin_tx(
        &self,
        principal: &Principal,
        session_id: Uuid,
    ) -> Result<DbSessionInfo, DispatchError> {
        self.run_tcl_op(principal, session_id, "begin_tx", None)
            .await
    }

    pub(crate) async fn commit_tx(
        &self,
        principal: &Principal,
        session_id: Uuid,
    ) -> Result<DbSessionInfo, DispatchError> {
        self.run_tcl_op(principal, session_id, "commit_tx", None)
            .await
    }

    pub(crate) async fn rollback_tx(
        &self,
        principal: &Principal,
        session_id: Uuid,
    ) -> Result<DbSessionInfo, DispatchError> {
        self.run_tcl_op(principal, session_id, "rollback_tx", None)
            .await
    }

    pub(crate) async fn savepoint(
        &self,
        principal: &Principal,
        session_id: Uuid,
        name: &str,
    ) -> Result<DbSessionInfo, DispatchError> {
        self.run_tcl_op(principal, session_id, "savepoint", Some(name))
            .await
    }

    pub(crate) async fn rollback_to_savepoint(
        &self,
        principal: &Principal,
        session_id: Uuid,
        name: &str,
    ) -> Result<DbSessionInfo, DispatchError> {
        self.run_tcl_op(principal, session_id, "rollback_to_savepoint", Some(name))
            .await
    }

    pub(crate) async fn release_savepoint(
        &self,
        principal: &Principal,
        session_id: Uuid,
        name: &str,
    ) -> Result<DbSessionInfo, DispatchError> {
        self.run_tcl_op(principal, session_id, "release_savepoint", Some(name))
            .await
    }

    async fn run_tcl_op(
        &self,
        principal: &Principal,
        session_id: Uuid,
        op: &'static str,
        savepoint_name: Option<&str>,
    ) -> Result<DbSessionInfo, DispatchError> {
        let started = Instant::now();
        let payload = json!({
            "session_id": session_id,
            "op": op,
            "savepoint": savepoint_name,
        });
        self.ctx
            .ensure_human(
                principal,
                SessionType::Db,
                CAP_SESSION_DB_TX,
                None,
                Some(session_id),
                &payload,
            )
            .await?;

        let entry = self.get_live_entry(session_id).await?;
        let mut guard = entry.handle.lock().await;
        let Some(ref mut handle) = *guard else {
            return Err(DispatchError::SessionClosed {
                session_id,
                reason: "SQL 事务会话已关闭".into(),
            });
        };

        let res = match op {
            "begin_tx" => handle.begin().await,
            "commit_tx" => handle.commit().await,
            "rollback_tx" => handle.rollback().await,
            "savepoint" => handle.savepoint(savepoint_name.unwrap_or("")).await,
            "rollback_to_savepoint" => {
                handle
                    .rollback_to_savepoint(savepoint_name.unwrap_or(""))
                    .await
            }
            "release_savepoint" => handle.release_savepoint(savepoint_name.unwrap_or("")).await,
            _ => unreachable!(),
        };

        let invoke_ctx = InvokeCtx::from_request(
            InvokeRequest {
                principal: principal.clone(),
                target: Some(entry.connection_ref),
                parent: Some(session_id),
                timeout: Duration::from_secs(10),
            },
            entry.environment,
        );

        match res {
            Ok(()) => {
                entry.touch();
                let info = entry.snapshot_info(handle);
                drop(guard);

                let mut ev = AuditEvent::from_ctx(
                    &invoke_ctx,
                    CapabilityId::new(CAP_SESSION_DB_TX).expect("valid static id"),
                    format_redacted_audit_payload(&self.ctx.redactor, &payload),
                    canonical_params_hash(&payload),
                    if op == "commit_tx" && entry.environment.is_prod_like() {
                        RiskLevel::L2
                    } else {
                        RiskLevel::L0
                    },
                    AuditDecision::Allow,
                );
                ev.session_id = Some(session_id);
                ev.outcome = Some(Outcome::Ok);
                ev.duration_ms = Some(elapsed_ms(started));
                self.ctx.append_main_audit("db_session_tcl_ok", &ev).await?;
                Ok(info)
            }
            Err(conn_err) => {
                drop(guard);
                let detail = self.ctx.redactor.redact_payload(&conn_err.to_string());
                let mut ev = AuditEvent::from_ctx(
                    &invoke_ctx,
                    CapabilityId::new(CAP_SESSION_DB_TX).expect("valid static id"),
                    format_redacted_audit_payload(&self.ctx.redactor, &payload),
                    canonical_params_hash(&payload),
                    RiskLevel::L1,
                    AuditDecision::Allow,
                );
                ev.session_id = Some(session_id);
                ev.outcome = Some(Outcome::Error);
                ev.duration_ms = Some(elapsed_ms(started));
                ev.error = Some(detail);
                self.ctx
                    .append_main_audit("db_session_tcl_error", &ev)
                    .await?;
                Err(conn_err.into())
            }
        }
    }

    pub(crate) async fn preview_db_session_dml(
        &self,
        principal: &Principal,
        session_id: Uuid,
        sql: &str,
    ) -> Result<DbSessionPreview, DispatchError> {
        let payload = json!({
            "session_id": session_id,
            "action": "preview_dml",
            "sql": sql,
        });
        self.ctx
            .ensure_human(
                principal,
                SessionType::Db,
                CAP_SESSION_DB_EXECUTE,
                None,
                Some(session_id),
                &payload,
            )
            .await?;

        let entry = self.get_live_entry(session_id).await?;
        let mut assessment = assess_sql(sql, db_engine_to_sql_dialect(entry.engine));
        let (preview, used_savepoint, readonly_explain_only) =
            self.build_sql_preview(&entry, sql, &mut assessment).await;
        entry.touch();
        Ok(DbSessionPreview {
            session_id,
            assessment,
            preview,
            used_savepoint,
            readonly_explain_only,
        })
    }

    pub(crate) async fn query(
        &self,
        principal: &Principal,
        session_id: Uuid,
        sql: &str,
        timeout: Option<Duration>,
        max_rows: Option<usize>,
    ) -> Result<DbSessionQueryOutcome, DispatchError> {
        let started = Instant::now();
        let params_val = json!({
            "session_id": session_id,
            "sql": sql,
            "timeout_ms": timeout.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
            "max_rows": max_rows,
        });
        self.ctx
            .ensure_human(
                principal,
                SessionType::Db,
                CAP_SESSION_DB_QUERY,
                None,
                Some(session_id),
                &params_val,
            )
            .await?;

        let entry = self.get_live_entry(session_id).await?;
        reject_raw_tcl_statement(CAP_SESSION_DB_QUERY, sql)?;
        let cap_spec = db_session_cap_spec(CAP_SESSION_DB_QUERY, Effect::Read, ResultKind::Table);

        // `DbSession::query()` 固定以 `Effect::Read` 语义运行：
        // 严禁放行任何写/DDL/无法解析的语句（如 `DELETE/UPDATE/INSERT ... RETURNING *`）
        // 或篡改会话只读/事务态语句（如 `SET SESSION TRANSACTION READ WRITE` / `SET default_transaction_read_only = off` / `PRAGMA query_only`），
        // 违者写 `Denied` 审计并硬拒绝，引导变更语句走 `execute()`（`Effect::Write`）。
        let pre_assessment = assess_sql(sql, db_engine_to_sql_dialect(entry.engine));
        if is_session_readonly_mutation_sql(sql)
            || is_non_readonly_query_assessment(&pre_assessment)
        {
            let reason = if is_session_readonly_mutation_sql(sql) {
                "SQL 事务会话的 query() 禁止执行修改会话只读或事务特性的语句（如 SET TRANSACTION / default_transaction_read_only / PRAGMA query_only）"
                    .to_owned()
            } else {
                "SQL 事务会话的 query() 仅允许只读查询语句（已拦截写/DDL/会话变更或无法解析语句），请改用 execute() 执行变更操作"
                    .to_owned()
            };
            let invoke_ctx = InvokeCtx::from_request(
                InvokeRequest {
                    principal: principal.clone(),
                    target: Some(entry.connection_ref),
                    parent: Some(entry.session_id),
                    timeout: Duration::from_secs(5),
                },
                entry.environment,
            );
            let mut ev = AuditEvent::from_ctx(
                &invoke_ctx,
                cap_spec.id,
                format_redacted_audit_payload(&self.ctx.redactor, &params_val),
                canonical_params_hash(&params_val),
                pre_assessment.level().at_least(RiskLevel::L2),
                AuditDecision::Denied,
            );
            ev.session_id = Some(entry.session_id);
            ev.risk_reasons = pre_assessment.reasons().to_vec();
            ev.duration_ms = Some(elapsed_ms(started));
            ev.error = Some(reason.clone());
            self.ctx
                .append_main_audit("db_session_query_write_denied", &ev)
                .await?;
            return Err(DispatchError::Denied { reason });
        }

        let gate = self
            .gate_sql_statement(&entry, principal, &cap_spec, sql, &params_val, started)
            .await?;

        let exec_res = {
            let mut guard = entry.handle.lock().await;
            let Some(ref mut handle) = *guard else {
                return Err(DispatchError::SessionClosed {
                    session_id,
                    reason: "SQL 事务会话在审批期间已被关闭".into(),
                });
            };
            handle.query(sql, timeout, max_rows).await
        };

        let duration_ms = elapsed_ms(started);
        match exec_res {
            Ok(result) => {
                entry.touch();
                let mut ev = AuditEvent::from_ctx(
                    &gate.invoke_ctx,
                    cap_spec.id,
                    gate.payload_redacted,
                    gate.params_hash,
                    gate.assessment.level(),
                    gate.decision,
                );
                ev.session_id = Some(session_id);
                ev.risk_reasons = gate.assessment.reasons().to_vec();
                ev.approver = gate.approver;
                ev.outcome = Some(Outcome::Ok);
                ev.rows_affected = Some(result.row_count as u64);
                ev.duration_ms = Some(duration_ms);
                let rec = self
                    .ctx
                    .append_main_audit("db_session_query_ok", &ev)
                    .await?;
                Ok(DbSessionQueryOutcome {
                    invocation_id: gate.invoke_ctx.invocation_id(),
                    session_id,
                    result,
                    audit_seq: rec.seq,
                    notice: gate.notice,
                    decision: gate.decision,
                    assessment: gate.assessment,
                })
            }
            Err(conn_err) => {
                let detail = self.ctx.redactor.redact_payload(&conn_err.to_string());
                let mut ev = AuditEvent::from_ctx(
                    &gate.invoke_ctx,
                    cap_spec.id,
                    gate.payload_redacted,
                    gate.params_hash,
                    gate.assessment.level(),
                    gate.decision,
                );
                ev.session_id = Some(session_id);
                ev.risk_reasons = gate.assessment.reasons().to_vec();
                ev.approver = gate.approver;
                ev.outcome = Some(Outcome::Error);
                ev.duration_ms = Some(duration_ms);
                ev.error = Some(detail);
                self.ctx
                    .append_main_audit("db_session_query_error", &ev)
                    .await?;
                Err(conn_err.into())
            }
        }
    }

    pub(crate) async fn execute(
        &self,
        principal: &Principal,
        session_id: Uuid,
        sql: &str,
        timeout: Option<Duration>,
    ) -> Result<DbSessionExecuteOutcome, DispatchError> {
        let started = Instant::now();
        let params_val = json!({
            "session_id": session_id,
            "sql": sql,
            "timeout_ms": timeout.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
        });
        self.ctx
            .ensure_human(
                principal,
                SessionType::Db,
                CAP_SESSION_DB_EXECUTE,
                None,
                Some(session_id),
                &params_val,
            )
            .await?;

        let entry = self.get_live_entry(session_id).await?;
        reject_raw_tcl_statement(CAP_SESSION_DB_EXECUTE, sql)?;
        if is_session_readonly_mutation_sql(sql) {
            return Err(DispatchError::InvalidParams {
                capability: CAP_SESSION_DB_EXECUTE.into(),
                detail: "SQL 事务会话内禁止通过裸 SET TRANSACTION / default_transaction_read_only / PRAGMA query_only 篡改会话只读或事务模式，请在打开会话时指定 DbSessionMode".into(),
            });
        }
        let cap_spec = db_session_cap_spec(CAP_SESSION_DB_EXECUTE, Effect::Write, ResultKind::Json);
        let gate = self
            .gate_sql_statement(&entry, principal, &cap_spec, sql, &params_val, started)
            .await?;

        let (was_in_tx, exec_res) = {
            let mut guard = entry.handle.lock().await;
            let Some(ref mut handle) = *guard else {
                return Err(DispatchError::SessionClosed {
                    session_id,
                    reason: "SQL 事务会话在审批期间已被关闭".into(),
                });
            };
            let in_tx = handle.in_transaction();
            (in_tx, handle.execute(sql, timeout).await)
        };

        let duration_ms = elapsed_ms(started);
        let ddl_implicit_commit_notice = if entry.engine == DbEngine::Mysql
            && was_in_tx
            && is_ddl_or_admin_assessment(&gate.assessment)
        {
            Some(MYSQL_DDL_IMPLICIT_COMMIT_NOTICE.to_owned())
        } else {
            None
        };

        match exec_res {
            Ok(result) => {
                entry.touch();
                let mut ev = AuditEvent::from_ctx(
                    &gate.invoke_ctx,
                    cap_spec.id,
                    gate.payload_redacted,
                    gate.params_hash,
                    gate.assessment.level(),
                    gate.decision,
                );
                ev.session_id = Some(session_id);
                ev.risk_reasons = gate.assessment.reasons().to_vec();
                ev.approver = gate.approver;
                ev.outcome = Some(Outcome::Ok);
                ev.rows_affected = Some(result.rows_affected);
                ev.duration_ms = Some(duration_ms);
                let rec = self
                    .ctx
                    .append_main_audit("db_session_execute_ok", &ev)
                    .await?;
                Ok(DbSessionExecuteOutcome {
                    invocation_id: gate.invoke_ctx.invocation_id(),
                    session_id,
                    result,
                    audit_seq: rec.seq,
                    notice: gate.notice,
                    ddl_implicit_commit_notice,
                    decision: gate.decision,
                    assessment: gate.assessment,
                })
            }
            Err(conn_err) => {
                let detail = self.ctx.redactor.redact_payload(&conn_err.to_string());
                let mut ev = AuditEvent::from_ctx(
                    &gate.invoke_ctx,
                    cap_spec.id,
                    gate.payload_redacted,
                    gate.params_hash,
                    gate.assessment.level(),
                    gate.decision,
                );
                ev.session_id = Some(session_id);
                ev.risk_reasons = gate.assessment.reasons().to_vec();
                ev.approver = gate.approver;
                ev.outcome = Some(Outcome::Error);
                ev.duration_ms = Some(duration_ms);
                ev.error = Some(detail);
                self.ctx
                    .append_main_audit("db_session_execute_error", &ev)
                    .await?;
                Err(conn_err.into())
            }
        }
    }

    pub(crate) async fn cancel_active_query(
        &self,
        principal: &Principal,
        session_id: Uuid,
    ) -> Result<(), DispatchError> {
        let payload = json!({"session_id": session_id, "action": "cancel_active_query"});
        self.ctx
            .ensure_human(
                principal,
                SessionType::Db,
                CAP_SESSION_DB_CLOSE,
                None,
                Some(session_id),
                &payload,
            )
            .await?;

        let Some(entry) = self.sessions.lock().await.remove(&session_id) else {
            return Err(DispatchError::SessionNotFound { session_id });
        };
        // 立刻触发无锁原子取消标志，无需等待执行中的查询释放互斥锁
        entry.cancel_handle.cancel();
        self.close_entry(entry, "query_cancelled").await
    }

    pub(crate) async fn close_db_session(
        &self,
        principal: &Principal,
        session_id: Uuid,
    ) -> Result<(), DispatchError> {
        let payload = json!({"session_id": session_id, "action": "close_db_session"});
        self.ctx
            .ensure_human(
                principal,
                SessionType::Db,
                CAP_SESSION_DB_CLOSE,
                None,
                Some(session_id),
                &payload,
            )
            .await?;

        let Some(entry) = self.sessions.lock().await.remove(&session_id) else {
            return Err(DispatchError::SessionNotFound { session_id });
        };
        self.close_entry(entry, "user_closed").await
    }

    pub(crate) async fn cleanup_expired(&self) -> usize {
        let expired: Vec<Arc<DbSessionEntry>> = {
            let mut guard = self.sessions.lock().await;
            let ids: Vec<Uuid> = guard
                .iter()
                .filter(|(_, e)| e.is_idle_expired())
                .map(|(id, _)| *id)
                .collect();
            ids.into_iter().filter_map(|id| guard.remove(&id)).collect()
        };
        let count = expired.len();
        for entry in expired {
            let _ = self.close_entry(entry, "idle_timeout").await;
        }
        count
    }

    pub(crate) async fn close_for_connection(&self, conn: ConnectionRef, reason: &str) {
        let matched: Vec<Arc<DbSessionEntry>> = {
            let mut guard = self.sessions.lock().await;
            let ids: Vec<Uuid> = guard
                .iter()
                .filter(|(_, e)| e.connection_ref == conn)
                .map(|(id, _)| *id)
                .collect();
            ids.into_iter().filter_map(|id| guard.remove(&id)).collect()
        };
        for entry in matched {
            entry.cancel_handle.cancel();
            let _ = self.close_entry(entry, reason).await;
        }
    }

    pub(crate) async fn shutdown(&self) {
        let drained: Vec<Arc<DbSessionEntry>> = {
            let mut guard = self.sessions.lock().await;
            guard.drain().map(|(_, v)| v).collect()
        };
        for entry in drained {
            entry.cancel_handle.cancel();
            let _ = self.close_entry(entry, "shutdown").await;
        }
    }

    async fn close_entry(
        &self,
        entry: Arc<DbSessionEntry>,
        reason: &str,
    ) -> Result<(), DispatchError> {
        let handle_opt = entry.handle.lock().await.take();
        if let Some(handle) = handle_opt {
            // DbSessionHandle::close 自动回滚未提交事务并销毁底层连接（绝不归还共享池）
            let _ = handle.close().await;
        }
        if entry.closed_audited.swap(true, Ordering::SeqCst) {
            return Ok(());
        }

        let duration_ms = elapsed_ms(entry.started_at);
        let closed_ev = SessionClosedEvent::new(
            entry.session_id,
            SessionType::Db,
            &entry.principal,
            Some(entry.connection_ref.id),
            entry.environment,
            duration_ms,
            reason,
        );
        if let Err(err) = self.ctx.record_session_closed(&closed_ev).await {
            self.ctx.emit_alert(SessionAlert::SessionAuditWriteFailed {
                session_id: entry.session_id,
                session_type: SessionType::Db,
                detail: err.to_string(),
            });
            return Err(err);
        }

        let close_payload = json!({
            "session_id": entry.session_id,
            "connection_id": entry.connection_ref.id,
            "reason": reason,
        });
        let invoke_ctx = InvokeCtx::from_request(
            InvokeRequest {
                principal: entry.principal.clone(),
                target: Some(entry.connection_ref),
                parent: Some(entry.session_id),
                timeout: Duration::from_secs(5),
            },
            entry.environment,
        );
        let mut ev = AuditEvent::from_ctx(
            &invoke_ctx,
            CapabilityId::new(CAP_SESSION_DB_CLOSE).expect("valid static id"),
            format_redacted_audit_payload(&self.ctx.redactor, &close_payload),
            canonical_params_hash(&close_payload),
            RiskLevel::L0,
            AuditDecision::Allow,
        );
        ev.session_id = Some(entry.session_id);
        ev.outcome = Some(Outcome::Ok);
        ev.duration_ms = Some(duration_ms);
        self.ctx
            .append_main_audit("db_session_close_ok", &ev)
            .await?;
        Ok(())
    }

    async fn get_live_entry(&self, session_id: Uuid) -> Result<Arc<DbSessionEntry>, DispatchError> {
        let entry = {
            let guard = self.sessions.lock().await;
            guard.get(&session_id).cloned()
        };
        let Some(entry) = entry else {
            return Err(DispatchError::SessionNotFound { session_id });
        };

        if entry.is_idle_expired() {
            if let Some(removed) = self.sessions.lock().await.remove(&session_id) {
                let _ = self.close_entry(removed, "idle_timeout").await;
            }
            return Err(DispatchError::SessionClosed {
                session_id,
                reason: "SQL 事务会话空闲超时，已自动回滚未提交事务并关闭".into(),
            });
        }

        // 实时核查目标连接仍在 Vault 中且端点与环境标签未发生变化
        match self.ctx.vault.get_connection(entry.connection_ref).await {
            Ok(live) => {
                let live_hash = compute_connection_target_hash(Some(&live), live.environment);
                if live_hash != entry.target_hash {
                    if let Some(removed) = self.sessions.lock().await.remove(&session_id) {
                        let _ = self.close_entry(removed, "connection_changed").await;
                    }
                    return Err(DispatchError::SessionClosed {
                        session_id,
                        reason: "目标连接元数据或环境标签已变更，已自动回滚并关闭旧会话".into(),
                    });
                }
            }
            Err(_) => {
                if let Some(removed) = self.sessions.lock().await.remove(&session_id) {
                    let _ = self.close_entry(removed, "connection_deleted").await;
                }
                return Err(DispatchError::SessionClosed {
                    session_id,
                    reason: "目标连接已删除或不可用，已自动回滚并关闭会话".into(),
                });
            }
        }

        Ok(entry)
    }

    /// 完整风险 → 策略 → 预览（`SAVEPOINT` / 只读 `EXPLAIN`）→ 审批队列 → 双哈希复核管线。
    async fn gate_sql_statement(
        &self,
        entry: &Arc<DbSessionEntry>,
        principal: &Principal,
        cap_spec: &CapabilitySpec,
        sql: &str,
        params_val: &Value,
        started: Instant,
    ) -> Result<SqlGateOutcome, DispatchError> {
        let params_hash = canonical_params_hash(params_val);
        let payload_redacted = format_redacted_audit_payload(&self.ctx.redactor, params_val);
        let invoke_ctx = InvokeCtx::from_request(
            InvokeRequest {
                principal: principal.clone(),
                target: Some(entry.connection_ref),
                parent: Some(entry.session_id),
                timeout: Duration::from_secs(30),
            },
            entry.environment,
        );

        let mut assessment = assess_sql(sql, db_engine_to_sql_dialect(entry.engine));
        let eval =
            self.evaluate_db_policy(&invoke_ctx, cap_spec, &entry.connection_name, &assessment);

        match eval.outcome {
            PolicyOutcome::Allow => Ok(SqlGateOutcome {
                invoke_ctx,
                params_hash,
                payload_redacted,
                assessment,
                decision: AuditDecision::Allow,
                approver: None,
                notice: None,
            }),
            PolicyOutcome::AllowWithNotice { notice } => Ok(SqlGateOutcome {
                invoke_ctx,
                params_hash,
                payload_redacted,
                assessment,
                decision: AuditDecision::Allow,
                approver: None,
                notice: Some(notice),
            }),
            PolicyOutcome::AllowUnattended { .. } => Ok(SqlGateOutcome {
                invoke_ctx,
                params_hash,
                payload_redacted,
                assessment,
                decision: AuditDecision::Unattended,
                approver: None,
                notice: None,
            }),
            PolicyOutcome::Deny { reason } => {
                let redacted = self.ctx.redactor.redact_payload(&reason);
                let mut ev = AuditEvent::from_ctx(
                    &invoke_ctx,
                    cap_spec.id.clone(),
                    payload_redacted,
                    params_hash,
                    assessment.level(),
                    AuditDecision::Denied,
                );
                ev.session_id = Some(entry.session_id);
                ev.risk_reasons = assessment.reasons().to_vec();
                ev.duration_ms = Some(elapsed_ms(started));
                ev.error = Some(redacted.clone());
                self.ctx
                    .append_main_audit("db_session_policy_deny", &ev)
                    .await?;
                Err(DispatchError::Denied { reason: redacted })
            }
            PolicyOutcome::RequireApproval { .. } => {
                // 预览（非生产已开事务内仅用 SAVEPOINT；生产/未标注仅用只读 EXPLAIN；
                // 影响行数阈值升档已在 `build_sql_preview` 内单处完成，避免重复记录 `RowsOverThreshold`）
                let (preview_opt, _, _) = self.build_sql_preview(entry, sql, &mut assessment).await;

                if preview_opt.is_none() {
                    // 契约 §7、ADR-001 §2.3：无法预览则风险等级 +1（上限 L4）并重评策略
                    assessment.escalate(RiskReason::new(
                        RiskCode::PreviewUnavailable,
                        "SQL 事务会话内无法预览，风险等级 +1",
                    ));
                }

                let re_eval = self.evaluate_db_policy(
                    &invoke_ctx,
                    cap_spec,
                    &entry.connection_name,
                    &assessment,
                );
                if let PolicyOutcome::Deny { reason } = re_eval.outcome {
                    let redacted = self.ctx.redactor.redact_payload(&reason);
                    let mut ev = AuditEvent::from_ctx(
                        &invoke_ctx,
                        cap_spec.id.clone(),
                        payload_redacted,
                        params_hash,
                        assessment.level(),
                        AuditDecision::Denied,
                    );
                    ev.session_id = Some(entry.session_id);
                    ev.risk_reasons = assessment.reasons().to_vec();
                    ev.duration_ms = Some(elapsed_ms(started));
                    ev.error = Some(redacted.clone());
                    self.ctx
                        .append_main_audit("db_session_post_preview_deny", &ev)
                        .await?;
                    return Err(DispatchError::Denied { reason: redacted });
                }

                let mut approval_req = self.ctx.approvals.create_request(
                    &invoke_ctx,
                    cap_spec.id.clone(),
                    &entry.connection_name,
                    sql.to_owned(),
                    params_hash,
                    assessment.clone(),
                );
                if let Some(preview) = preview_opt {
                    approval_req = approval_req.with_preview(preview);
                }

                match self.ctx.approvals.request_approval(approval_req).await? {
                    ApprovalOutcome::Denied { approver, reason } => {
                        let redacted = reason
                            .as_deref()
                            .map(|r| self.ctx.redactor.redact_payload(r));
                        let mut ev = AuditEvent::from_ctx(
                            &invoke_ctx,
                            cap_spec.id.clone(),
                            payload_redacted,
                            params_hash,
                            assessment.level(),
                            AuditDecision::Denied,
                        );
                        ev.session_id = Some(entry.session_id);
                        ev.risk_reasons = assessment.reasons().to_vec();
                        ev.approver = Some(approver.clone());
                        ev.duration_ms = Some(elapsed_ms(started));
                        ev.error = Some(
                            redacted
                                .clone()
                                .unwrap_or_else(|| "SQL 事务会话操作审批被人工拒绝".into()),
                        );
                        self.ctx
                            .append_main_audit("db_session_approval_denied", &ev)
                            .await?;
                        Err(DispatchError::ApprovalDenied {
                            approver,
                            reason: redacted,
                        })
                    }
                    ApprovalOutcome::Expired => {
                        let mut ev = AuditEvent::from_ctx(
                            &invoke_ctx,
                            cap_spec.id.clone(),
                            payload_redacted,
                            params_hash,
                            assessment.level(),
                            AuditDecision::Expired,
                        );
                        ev.session_id = Some(entry.session_id);
                        ev.risk_reasons = assessment.reasons().to_vec();
                        ev.duration_ms = Some(elapsed_ms(started));
                        ev.error = Some("SQL 事务会话审批超时过期".into());
                        self.ctx
                            .append_main_audit("db_session_approval_expired", &ev)
                            .await?;
                        Err(DispatchError::ApprovalExpired {
                            invocation_id: invoke_ctx.invocation_id(),
                        })
                    }
                    ApprovalOutcome::DesktopOffline => {
                        let mut ev = AuditEvent::from_ctx(
                            &invoke_ctx,
                            cap_spec.id.clone(),
                            payload_redacted,
                            params_hash,
                            assessment.level(),
                            AuditDecision::Denied,
                        );
                        ev.session_id = Some(entry.session_id);
                        ev.risk_reasons = assessment.reasons().to_vec();
                        ev.duration_ms = Some(elapsed_ms(started));
                        ev.error = Some(DESKTOP_OFFLINE_REASON.into());
                        self.ctx
                            .append_main_audit("db_session_desktop_offline", &ev)
                            .await?;
                        Err(DispatchError::DesktopOffline {
                            reason: DESKTOP_OFFLINE_REASON.into(),
                        })
                    }
                    ApprovalOutcome::Approved(receipt) => {
                        let approver_label = receipt.approver().to_owned();
                        // 批准后实时核对目标连接端点哈希 + 一次性参数哈希回执复核
                        let live = match self.ctx.vault.get_connection(entry.connection_ref).await {
                            Ok(rec) => rec,
                            Err(_) => {
                                let reason =
                                    "批准后目标连接已不存在或不可读取，拒绝执行".to_owned();
                                let mut ev = AuditEvent::from_ctx(
                                    &invoke_ctx,
                                    cap_spec.id.clone(),
                                    payload_redacted,
                                    params_hash,
                                    assessment.level(),
                                    AuditDecision::Denied,
                                );
                                ev.session_id = Some(entry.session_id);
                                ev.approver = Some(approver_label);
                                ev.error = Some(reason.clone());
                                self.ctx
                                    .append_main_audit("db_session_target_missing", &ev)
                                    .await?;
                                return Err(DispatchError::ApprovalVerificationFailed { reason });
                            }
                        };
                        let live_hash =
                            compute_connection_target_hash(Some(&live), live.environment);
                        if live_hash != entry.target_hash {
                            let reason =
                                "批准后目标连接元数据或环境标签发生变化，目标哈希不匹配，拒绝执行"
                                    .to_owned();
                            let mut ev = AuditEvent::from_ctx(
                                &invoke_ctx,
                                cap_spec.id.clone(),
                                payload_redacted,
                                params_hash,
                                assessment.level(),
                                AuditDecision::Denied,
                            );
                            ev.session_id = Some(entry.session_id);
                            ev.approver = Some(approver_label);
                            ev.error = Some(reason.clone());
                            self.ctx
                                .append_main_audit("db_session_target_mismatch", &ev)
                                .await?;
                            return Err(DispatchError::ApprovalVerificationFailed { reason });
                        }

                        match receipt.verify_and_consume(&params_hash, &live.name) {
                            Ok(verified) => Ok(SqlGateOutcome {
                                invoke_ctx,
                                params_hash,
                                payload_redacted,
                                assessment,
                                decision: AuditDecision::Approved,
                                approver: Some(verified.approver),
                                notice: None,
                            }),
                            Err(verify_err) => {
                                let reason =
                                    self.ctx.redactor.redact_payload(&verify_err.to_string());
                                let mut ev = AuditEvent::from_ctx(
                                    &invoke_ctx,
                                    cap_spec.id.clone(),
                                    payload_redacted,
                                    params_hash,
                                    assessment.level(),
                                    AuditDecision::Denied,
                                );
                                ev.session_id = Some(entry.session_id);
                                ev.approver = Some(approver_label);
                                ev.error = Some(reason.clone());
                                self.ctx
                                    .append_main_audit("db_session_verify_failed", &ev)
                                    .await?;
                                Err(DispatchError::ApprovalVerificationFailed { reason })
                            }
                        }
                    }
                }
            }
        }
    }

    /// 按环境分层生成写前预览（ADR-002 §2.1 & §2.4）：
    /// - 生产 / 未标注：仅走只读 `EXPLAIN`（绝不在会话中执行写事务预览）；
    /// - 非生产：对 DML 在独占会话上调用 `handle.preview_dml`（已开事务内严格仅用 `SAVEPOINT`）。
    async fn build_sql_preview(
        &self,
        entry: &Arc<DbSessionEntry>,
        sql: &str,
        assessment: &mut RiskAssessment,
    ) -> (Option<Preview>, bool, bool) {
        if entry.environment.is_prod_like() {
            // 生产/未标注：绝不走写事务试跑，仅通过只读池跑 ≤ 5s EXPLAIN 估算
            let Some(ref db_mgr) = self.ctx.db_manager else {
                return (None, false, true);
            };
            match db_mgr
                .explain_readonly(entry.connection_ref, sql, Some(MAX_EXPLAIN_TIMEOUT))
                .await
            {
                Ok(plan) => {
                    if let Some(rows) = plan.estimated_rows {
                        opskeel_risk::apply_row_threshold(assessment, rows, self.ctx.row_threshold);
                    }
                    let summary = match plan.estimated_rows {
                        Some(rows) => {
                            format!("只读 EXPLAIN 估算：预计影响约 {rows} 行（未执行写事务）")
                        }
                        None => "只读 EXPLAIN 执行计划预览（未执行写事务）".to_owned(),
                    };
                    let preview = Preview {
                        summary,
                        affected: plan.estimated_rows,
                        detail: PreviewDetail::Text {
                            text: plan.raw_text,
                        },
                    };
                    (Some(preview), false, true)
                }
                Err(_) => (None, false, true),
            }
        } else {
            // 非生产：若为 DML 且会话读写模式，走独占会话的 preview_dml（已开事务内自动走 SAVEPOINT）
            if entry.mode == DbSessionMode::ReadWrite && !is_ddl_or_admin_assessment(assessment) {
                let dml_res = {
                    let mut guard = entry.handle.lock().await;
                    match guard.as_mut() {
                        Some(handle) => {
                            let req = DmlPreviewRequest::new(sql);
                            handle.preview_dml(&req).await
                        }
                        None => return (None, false, false),
                    }
                };
                if let Ok(dml_preview) = dml_res {
                    let used_sp = dml_preview.used_savepoint;
                    opskeel_risk::apply_row_threshold(
                        assessment,
                        dml_preview.rows_affected,
                        self.ctx.row_threshold,
                    );
                    return (Some(dml_preview.into_preview()), used_sp, false);
                }
            }

            // 非 DML（如 SELECT/DDL）回退到只读 EXPLAIN 预览
            if let Some(ref db_mgr) = self.ctx.db_manager
                && let Ok(plan) = db_mgr
                    .explain_readonly(entry.connection_ref, sql, Some(MAX_EXPLAIN_TIMEOUT))
                    .await
            {
                if let Some(rows) = plan.estimated_rows {
                    opskeel_risk::apply_row_threshold(assessment, rows, self.ctx.row_threshold);
                }
                let summary =
                    if entry.engine == DbEngine::Mysql && is_ddl_or_admin_assessment(assessment) {
                        format!("只读 EXPLAIN 预览；{MYSQL_DDL_IMPLICIT_COMMIT_NOTICE}")
                    } else {
                        "只读 EXPLAIN 执行计划预览".to_owned()
                    };
                let preview = Preview {
                    summary,
                    affected: plan.estimated_rows,
                    detail: PreviewDetail::Text {
                        text: plan.raw_text,
                    },
                };
                return (Some(preview), false, true);
            }

            (None, false, false)
        }
    }

    fn evaluate_db_policy(
        &self,
        ctx: &InvokeCtx,
        spec: &CapabilitySpec,
        connection_name: &str,
        assessment: &RiskAssessment,
    ) -> opskeel_policy::PolicyEvaluation {
        let input =
            PolicyInput::from_spec(ctx, spec, assessment).with_connection_name(connection_name);
        self.ctx.policy.evaluate(&input)
    }
}

struct SqlGateOutcome {
    invoke_ctx: InvokeCtx,
    params_hash: [u8; 32],
    payload_redacted: String,
    assessment: RiskAssessment,
    decision: AuditDecision,
    approver: Option<String>,
    notice: Option<String>,
}

fn db_session_cap_spec(id: &str, effect: Effect, result_kind: ResultKind) -> CapabilitySpec {
    CapabilitySpec {
        id: CapabilityId::new(id).expect("valid static db session cap id"),
        title: "SQL 事务会话语句执行".into(),
        description: "在人工独占 SQL 事务会话中执行受控查询或写语句。".into(),
        domain: Domain::Db,
        effect,
        params_schema: CapabilitySpec::schema_of::<Value>(),
        result_kind,
        default_timeout: Duration::from_secs(30),
        supports_preview: true,
    }
}

fn is_ddl_or_admin_assessment(assessment: &RiskAssessment) -> bool {
    assessment.reasons().iter().any(|r| {
        matches!(
            r.code(),
            RiskCode::Ddl
                | RiskCode::Truncate
                | RiskCode::DropObject
                | RiskCode::PrivilegeChange
                | RiskCode::ParseFailed
        )
    })
}

fn is_non_readonly_query_assessment(assessment: &RiskAssessment) -> bool {
    if assessment.level() >= RiskLevel::L2 || assessment.parsed() != ParseOutcome::Parsed {
        return true;
    }
    assessment.reasons().iter().any(|r| {
        matches!(
            r.code(),
            RiskCode::BoundedWrite
                | RiskCode::NoWhereWrite
                | RiskCode::Ddl
                | RiskCode::Truncate
                | RiskCode::DropObject
                | RiskCode::PrivilegeChange
                | RiskCode::ServerAdmin
                | RiskCode::DynamicCode
                | RiskCode::FileWrite
                | RiskCode::ProcessKill
                | RiskCode::ParseFailed
                | RiskCode::UnknownCommand
        )
    })
}

/// 剥离前导空白、SQL 注释（`-- ...`、`/* ... */`、`# ...`）与前导括号 `(` 后拦截裸事务控制语句
///（含 PostgreSQL `ABORT` / `END` / `PREPARE TRANSACTION` 与 MySQL `XA`），
/// 防止绕过 `begin_tx`/`commit_tx`/`rollback_tx`/`savepoint` 导致会话事务状态漂移。
fn reject_raw_tcl_statement(capability: &str, sql: &str) -> Result<(), DispatchError> {
    let stripped = strip_leading_sql_comments_and_parens(sql);
    let first_word = next_sql_ident(stripped);
    let rest_after_first = strip_leading_sql_comments_and_parens(&stripped[first_word.len()..]);
    let second_word = next_sql_ident(rest_after_first);
    let is_tcl = match first_word.as_str() {
        "BEGIN" | "COMMIT" | "ROLLBACK" | "ABORT" | "SAVEPOINT" | "RELEASE" | "END" | "XA" => true,
        "START" | "PREPARE" => second_word == "TRANSACTION",
        _ => false,
    };
    if is_tcl {
        return Err(DispatchError::InvalidParams {
            capability: capability.to_owned(),
            detail: "SQL 事务会话内禁止直接发送裸 BEGIN/COMMIT/ROLLBACK/ABORT/SAVEPOINT/PREPARE TRANSACTION 语句，请使用显式事务控制方法（begin_tx / commit_tx / rollback_tx / savepoint）".into(),
        });
    }
    Ok(())
}

/// 识别尝试修改会话只读模式或事务特性的语句（如 `SET [SESSION|LOCAL] TRANSACTION ...`、
/// `SET ... default_transaction_read_only ...`、`SET ... transaction_read_only ...`、
/// `SET ... tx_read_only ...`、`PRAGMA query_only ...`、`PRAGMA writable_schema ...`）。
fn is_session_readonly_mutation_sql(sql: &str) -> bool {
    let stripped = strip_leading_sql_comments_and_parens(sql);
    let first = next_sql_ident(stripped);
    let rest1 = strip_leading_sql_comments_and_parens(&stripped[first.len()..]);
    let second = next_sql_ident(rest1);
    let rest2 = strip_leading_sql_comments_and_parens(&rest1[second.len()..]);
    let third = next_sql_ident(rest2);
    let upper_rest = stripped.to_ascii_uppercase();

    match first.as_str() {
        "SET" => {
            let target_word = if matches!(second.as_str(), "SESSION" | "LOCAL") {
                third.as_str()
            } else {
                second.as_str()
            };
            matches!(
                target_word,
                "TRANSACTION"
                    | "DEFAULT_TRANSACTION_READ_ONLY"
                    | "TRANSACTION_READ_ONLY"
                    | "TX_READ_ONLY"
            ) || upper_rest.contains("DEFAULT_TRANSACTION_READ_ONLY")
                || upper_rest.contains("TRANSACTION_READ_ONLY")
                || upper_rest.contains("TX_READ_ONLY")
        }
        "PRAGMA" => {
            matches!(second.as_str(), "QUERY_ONLY" | "WRITABLE_SCHEMA")
                || upper_rest.contains("QUERY_ONLY")
                || upper_rest.contains("WRITABLE_SCHEMA")
        }
        _ => false,
    }
}

fn next_sql_ident(s: &str) -> String {
    s.chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect::<String>()
        .to_ascii_uppercase()
}

fn strip_leading_sql_comments_and_parens(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix('(') {
            s = rest;
        } else if let Some(rest) = s.strip_prefix("--") {
            match rest.find('\n') {
                Some(idx) => s = &rest[idx + 1..],
                None => return "",
            }
        } else if let Some(rest) = s.strip_prefix('#') {
            match rest.find('\n') {
                Some(idx) => s = &rest[idx + 1..],
                None => return "",
            }
        } else if let Some(rest) = s.strip_prefix("/*") {
            match rest.find("*/") {
                Some(idx) => s = &rest[idx + 2..],
                None => return "",
            }
        } else {
            return s;
        }
    }
}
