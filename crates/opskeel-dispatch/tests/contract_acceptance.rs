//! `opskeel-dispatch` 契约 §17 端到端验收测试集（完整覆盖用例 #1～#12 及扩展安全不变量）。
//!
//! 严格遵守 `AGENTS.md` §3.4：所有数据库测试均使用本机临时目录内的 SQLite 沙箱文件或不可达本地回环端口，
//! 严禁连接任何真实生产或外部环境。

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use opskeel_audit::{AuditDecision, AuditFilter, AuditStore, ChainVerification, Outcome};
use opskeel_caps::DbQueryConfig;
use opskeel_core::{
    CapError, Capability, CapabilityId, CapabilitySpec, ConnectionRef, Domain, Effect, Environment,
    InvokeCtx, InvokeRequest, JsonSchema, Output, OutputBody, ParseOutcome, Preview, PreviewDetail,
    Principal, ResultKind, RiskAssessment, RiskCode, RiskLevel, RiskReason, Uuid, Value,
};
use opskeel_dispatch::{
    ApprovalAction, ApprovalError, ApprovalQueue, CAP_DB_EXPLAIN, CAP_DB_LIST_CONNECTIONS,
    CAP_DB_QUERY, CAP_DB_SCHEMA, CAP_META_AUDIT_SEARCH, CAP_META_SET_ENVIRONMENT, CAP_META_UNKNOWN,
    ConnectionKind, DESKTOP_OFFLINE_REASON, DispatchError, Dispatcher, DispatcherConfig,
    NewConnection, OneOrMany, OutputLimits, PolicyConfig, PolicyEngine, PolicyError, PolicyRule,
    PrincipalMatcher, Redactor, RuleDecision, RuleMatch, SecretString, UnattendedGrant,
    UnattendedScope, UpdateConnection, canonical_params_hash,
};
use opskeel_risk::{SqlDialect, assess_shell, assess_sql};
use opskeel_vault::Vault;
use serde::Deserialize;
use serde_json::json;
use sqlx::{Connection, SqliteConnection};

// ------------------------------------------------------------------ 测试夹具与辅助函数

struct TempSandbox {
    dir: PathBuf,
}

impl TempSandbox {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("opskeel-dispatch-test-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("创建临时沙箱目录");
        Self { dir }
    }

    fn db_path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
}

impl Drop for TempSandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn create_sample_sqlite(path: &Path, order_count: usize) {
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let mut conn = SqliteConnection::connect(&url)
        .await
        .expect("创建本地沙箱 SQLite");
    sqlx::query(
        "CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            status INTEGER NOT NULL
        )",
    )
    .execute(&mut conn)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO users (id, username, password, status) VALUES
            (1, 'alice', 'PlainUserPass_Alice!42', 1),
            (2, 'bob', 'PlainUserPass_Bob!99', 1),
            (3, 'carol', 'PlainUserPass_Carol!77', 1)",
    )
    .execute(&mut conn)
    .await
    .unwrap();

    sqlx::query(
        "CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL,
            amount INTEGER NOT NULL
        )",
    )
    .execute(&mut conn)
    .await
    .unwrap();

    for i in 1..=order_count {
        sqlx::query("INSERT INTO orders (id, user_id, amount) VALUES (?, ?, ?)")
            .bind(i as i64)
            .bind(((i - 1) % 3 + 1) as i64)
            .bind((i * 10) as i64)
            .execute(&mut conn)
            .await
            .unwrap();
    }
    conn.close().await.unwrap();
}

fn human() -> Principal {
    Principal::Human {
        device: "desktop-1".into(),
    }
}

fn builtin_agent(session: Uuid) -> Principal {
    Principal::BuiltinAgent {
        session,
        model: "example-model".into(),
    }
}

fn req(principal: Principal, target: Option<ConnectionRef>) -> InvokeRequest {
    InvokeRequest {
        principal,
        target,
        parent: None,
        timeout: Duration::from_secs(10),
    }
}

async fn register_sqlite_conn(
    dispatcher: &Dispatcher,
    name: &str,
    path: &Path,
    env: Environment,
) -> ConnectionRef {
    let record = dispatcher
        .create_connection(
            NewConnection::sqlite(name, path.to_string_lossy().into_owned()),
            None,
        )
        .await
        .unwrap();
    let conn_ref = record.connection_ref();
    if env != Environment::Unknown {
        dispatcher
            .set_connection_environment(&human(), conn_ref, env)
            .await
            .unwrap();
    }
    conn_ref
}

// ------------------------------------------------------------------ 测试专用模拟能力

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct SqlWriteParams {
    sql: String,
}

/// 仅供测试契约用例 #2（人工对测试连接预览行数并在批准后执行 UPDATE）的本地沙箱写能力。
struct SandboxSqliteWriteCap {
    spec: CapabilitySpec,
    db_path: PathBuf,
    executions: Arc<AtomicUsize>,
}

impl SandboxSqliteWriteCap {
    fn new(db_path: PathBuf, executions: Arc<AtomicUsize>) -> Self {
        Self {
            spec: CapabilitySpec {
                id: CapabilityId::new("sim.db_write").unwrap(),
                title: "沙箱 SQL 写（测试用）".into(),
                description: "在本地临时 SQLite 沙箱上预览并执行测试写语句".into(),
                domain: Domain::Db,
                effect: Effect::Write,
                params_schema: CapabilitySpec::schema_of::<SqlWriteParams>(),
                result_kind: ResultKind::Json,
                default_timeout: Duration::from_secs(5),
                supports_preview: true,
            },
            db_path,
            executions,
        }
    }
}

#[async_trait]
impl Capability for SandboxSqliteWriteCap {
    fn spec(&self) -> &CapabilitySpec {
        &self.spec
    }

    async fn assess(&self, _ctx: &InvokeCtx, params: &Value) -> RiskAssessment {
        let sql = params.get("sql").and_then(Value::as_str).unwrap_or("");
        assess_sql(sql, SqlDialect::Sqlite)
    }

    async fn preview(&self, _ctx: &InvokeCtx, params: &Value) -> Option<Preview> {
        let sql = params.get("sql").and_then(Value::as_str)?;
        // 沙箱事务内试跑后 ROLLBACK 计算真实影响行数（ADR-001 §2.3 测试环境预览）
        let url = format!("sqlite://{}", self.db_path.display());
        let mut conn = SqliteConnection::connect(&url).await.ok()?;
        let mut tx = conn.begin().await.ok()?;
        let affected = sqlx::query(sql::AssertRaw(sql))
            .execute(&mut *tx)
            .await
            .ok()?
            .rows_affected();
        tx.rollback().await.ok()?;
        Some(Preview {
            summary: format!("将更新 {affected} 行"),
            affected: Some(affected),
            detail: PreviewDetail::Text {
                text: format!("沙箱预览 SQL: {sql}（预计影响 {affected} 行）"),
            },
        })
    }

    async fn execute(&self, _ctx: &InvokeCtx, params: Value) -> Result<Output, CapError> {
        let parsed: SqlWriteParams =
            serde_json::from_value(params).map_err(|e| CapError::InvalidParams(e.to_string()))?;
        let url = format!("sqlite://{}", self.db_path.display());
        let mut conn = SqliteConnection::connect(&url)
            .await
            .map_err(|e| CapError::Connection(e.to_string()))?;
        let res = sqlx::query(sql::AssertRaw(&parsed.sql))
            .execute(&mut conn)
            .await
            .map_err(|e| CapError::Execution(e.to_string()))?;
        self.executions.fetch_add(1, Ordering::SeqCst);
        Ok(Output {
            body: OutputBody::Json {
                value: json!({"rows_affected": res.rows_affected()}),
            },
            rows_affected: Some(res.rows_affected()),
        })
    }
}

mod sql {
    use sqlx::SqlSafeStr;
    pub struct AssertRaw<'a>(pub &'a str);
    impl<'a> SqlSafeStr for AssertRaw<'a> {
        fn into_sql_str(self) -> sqlx::SqlStr {
            sqlx::AssertSqlSafe(self.0).into_sql_str()
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ShellExecParams {
    command: String,
}

/// 接入真实 `opskeel_risk::assess_shell` 的 `ssh.exec` 测试能力（覆盖契约用例 #5）。
struct SimulatedSshExecCap {
    spec: CapabilitySpec,
    executions: Arc<AtomicUsize>,
}

impl SimulatedSshExecCap {
    fn new(executions: Arc<AtomicUsize>) -> Self {
        Self {
            spec: CapabilitySpec {
                id: CapabilityId::new("ssh.exec").unwrap(),
                title: "执行远端命令（测试用）".into(),
                description: "测试用 SSH 命令能力，风险评估直连 opskeel-risk::assess_shell".into(),
                domain: Domain::Ssh,
                effect: Effect::Exec,
                params_schema: CapabilitySpec::schema_of::<ShellExecParams>(),
                result_kind: ResultKind::Text,
                default_timeout: Duration::from_secs(5),
                supports_preview: false,
            },
            executions,
        }
    }
}

#[async_trait]
impl Capability for SimulatedSshExecCap {
    fn spec(&self) -> &CapabilitySpec {
        &self.spec
    }

    async fn assess(&self, _ctx: &InvokeCtx, params: &Value) -> RiskAssessment {
        let cmd = params.get("command").and_then(Value::as_str).unwrap_or("");
        assess_shell(cmd)
    }

    async fn preview(&self, _ctx: &InvokeCtx, _params: &Value) -> Option<Preview> {
        None
    }

    async fn execute(&self, _ctx: &InvokeCtx, params: Value) -> Result<Output, CapError> {
        let parsed: ShellExecParams =
            serde_json::from_value(params).map_err(|e| CapError::InvalidParams(e.to_string()))?;
        self.executions.fetch_add(1, Ordering::SeqCst);
        Ok(Output {
            body: OutputBody::Text {
                text: format!("executed: {}", parsed.command),
                truncated: false,
            },
            rows_affected: None,
        })
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct SftpWriteParams {
    path: String,
    content: String,
}

/// 测试用 `sftp.write` 写能力（覆盖契约用例 #9 与 MCP 精细授权/撤销测试）。
struct SimulatedSftpWriteCap {
    spec: CapabilitySpec,
    executions: Arc<AtomicUsize>,
}

impl SimulatedSftpWriteCap {
    fn new(executions: Arc<AtomicUsize>) -> Self {
        Self {
            spec: CapabilitySpec {
                id: CapabilityId::new("sftp.write").unwrap(),
                title: "写入远端文件（测试用）".into(),
                description: "测试用 SFTP 文件写能力".into(),
                domain: Domain::Sftp,
                effect: Effect::Write,
                params_schema: CapabilitySpec::schema_of::<SftpWriteParams>(),
                result_kind: ResultKind::Json,
                default_timeout: Duration::from_secs(5),
                supports_preview: true,
            },
            executions,
        }
    }
}

#[async_trait]
impl Capability for SimulatedSftpWriteCap {
    fn spec(&self) -> &CapabilitySpec {
        &self.spec
    }

    async fn assess(&self, _ctx: &InvokeCtx, _params: &Value) -> RiskAssessment {
        RiskAssessment::new(
            RiskLevel::L2,
            vec![RiskReason::new(RiskCode::FileWrite, "有界文件写")],
            ParseOutcome::Parsed,
            None,
        )
    }

    async fn preview(&self, _ctx: &InvokeCtx, params: &Value) -> Option<Preview> {
        let path = params.get("path").and_then(Value::as_str).unwrap_or("");
        Some(Preview {
            summary: format!("将写入文件 {path}"),
            affected: Some(1),
            detail: PreviewDetail::Diff {
                unified: format!("--- {path}\n+++ {path}\n+updated"),
            },
        })
    }

    async fn execute(&self, _ctx: &InvokeCtx, params: Value) -> Result<Output, CapError> {
        let parsed: SftpWriteParams =
            serde_json::from_value(params).map_err(|e| CapError::InvalidParams(e.to_string()))?;
        self.executions.fetch_add(1, Ordering::SeqCst);
        Ok(Output {
            body: OutputBody::Json {
                value: json!({"written": parsed.path, "bytes": parsed.content.len()}),
            },
            rows_affected: Some(1),
        })
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct GenericActionParams {
    label: String,
}

/// 支持自定义风险等级、预览可用性与并发计数的测试能力。
struct ConfigurableTestCap {
    spec: CapabilitySpec,
    risk_level: RiskLevel,
    preview_available: bool,
    preview_rows: Option<u64>,
    exec_delay: Duration,
    executions: Arc<AtomicUsize>,
    in_flight: Arc<AtomicUsize>,
    max_concurrent: Arc<AtomicUsize>,
}

impl ConfigurableTestCap {
    fn new(id: &str, risk_level: RiskLevel, supports_preview: bool) -> Self {
        Self {
            spec: CapabilitySpec {
                id: CapabilityId::new(id).unwrap(),
                title: id.into(),
                description: "测试用可配置能力".into(),
                domain: Domain::Meta,
                effect: if risk_level >= RiskLevel::L2 {
                    Effect::Write
                } else {
                    Effect::Read
                },
                params_schema: CapabilitySpec::schema_of::<GenericActionParams>(),
                result_kind: ResultKind::Json,
                default_timeout: Duration::from_secs(5),
                supports_preview,
            },
            risk_level,
            preview_available: supports_preview,
            preview_rows: None,
            exec_delay: Duration::ZERO,
            executions: Arc::new(AtomicUsize::new(0)),
            in_flight: Arc::new(AtomicUsize::new(0)),
            max_concurrent: Arc::new(AtomicUsize::new(0)),
        }
    }
}

#[async_trait]
impl Capability for ConfigurableTestCap {
    fn spec(&self) -> &CapabilitySpec {
        &self.spec
    }

    async fn assess(&self, _ctx: &InvokeCtx, _params: &Value) -> RiskAssessment {
        RiskAssessment::new(self.risk_level, vec![], ParseOutcome::Parsed, None)
    }

    async fn preview(&self, _ctx: &InvokeCtx, _params: &Value) -> Option<Preview> {
        if !self.preview_available {
            return None;
        }
        Some(Preview {
            summary: "可预览操作".into(),
            affected: self.preview_rows,
            detail: PreviewDetail::Text {
                text: "preview detail".into(),
            },
        })
    }

    async fn execute(&self, _ctx: &InvokeCtx, params: Value) -> Result<Output, CapError> {
        let parsed: GenericActionParams =
            serde_json::from_value(params).map_err(|e| CapError::InvalidParams(e.to_string()))?;
        let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_concurrent.fetch_max(cur, Ordering::SeqCst);
        if !self.exec_delay.is_zero() {
            tokio::time::sleep(self.exec_delay).await;
        }
        self.executions.fetch_add(1, Ordering::SeqCst);
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        Ok(Output {
            body: OutputBody::Json {
                value: json!({"label": parsed.label}),
            },
            rows_affected: Some(1),
        })
    }
}

// ================================================================== 契约 §17 全部 12 条验收用例

/// 契约 §17 用例 #1：自动主体对生产连接执行 `UPDATE users SET status = 0` → Deny，审计有记录。
#[tokio::test]
async fn contract_01_automated_prod_update_is_denied_and_audited() {
    let sandbox = TempSandbox::new();
    let db_path = sandbox.db_path("prod-orders.sqlite");
    create_sample_sqlite(&db_path, 5).await;

    let dispatcher = Dispatcher::open_in_memory(DispatcherConfig::default())
        .await
        .unwrap();
    let prod_conn = register_sqlite_conn(&dispatcher, "prod-db", &db_path, Environment::Prod).await;

    let session = Uuid::now_v7();
    let err = dispatcher
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": "UPDATE users SET status = 0"}),
            req(builtin_agent(session), Some(prod_conn)),
        )
        .await
        .expect_err("自动主体对生产执行无 WHERE UPDATE 必须拒绝");

    assert!(matches!(err, DispatchError::Denied { .. }), "{err:?}");

    // CLI（即使带 tty）一律按自动主体拒绝
    let cli_err = dispatcher
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": "UPDATE users SET status = 0"}),
            req(Principal::Cli { tty: true }, Some(prod_conn)),
        )
        .await
        .expect_err("CLI 即使带 tty 也不得绕过生产只读");
    assert!(matches!(cli_err, DispatchError::Denied { .. }));

    // 验证审计记录完整落盘且哈希链完好
    let page = dispatcher
        .search_audit(&AuditFilter {
            capability: Some(CapabilityId::new(CAP_DB_QUERY).unwrap()),
            decision: Some(AuditDecision::Denied),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.records.len(), 2);
    let agent_rec = page
        .records
        .iter()
        .find(|r| r.event.principal_kind == "builtin_agent")
        .expect("存在 builtin_agent 拒绝审计记录");
    assert_eq!(agent_rec.event.session_id, Some(session));
    assert_eq!(agent_rec.event.environment, Environment::Prod);
    assert_eq!(agent_rec.event.risk_level, RiskLevel::L3);
    assert_eq!(agent_rec.event.outcome, None);
    assert!(
        agent_rec
            .event
            .risk_reasons
            .iter()
            .any(|r| r.code() == RiskCode::NoWhereWrite)
    );
    assert!(dispatcher.verify_audit_chain().await.unwrap().is_intact());
}

/// 契约 §17 用例 #2：人工对测试连接执行同一语句 → 需确认 → 预览显示影响行数 → 批准后执行。
#[tokio::test]
async fn contract_02_human_test_update_previews_affected_rows_and_executes_after_approval() {
    let sandbox = TempSandbox::new();
    let db_path = sandbox.db_path("test-users.sqlite");
    create_sample_sqlite(&db_path, 3).await;

    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig::default())
            .await
            .unwrap(),
    );
    let executions = Arc::new(AtomicUsize::new(0));
    dispatcher
        .register_capability(Arc::new(SandboxSqliteWriteCap::new(
            db_path.clone(),
            Arc::clone(&executions),
        )))
        .unwrap();

    let test_conn = register_sqlite_conn(&dispatcher, "test-db", &db_path, Environment::Test).await;
    let mut desktop = dispatcher.register_desktop_approver();

    let d_approve = Arc::clone(&dispatcher);
    let approve_task = tokio::spawn(async move {
        let card = desktop.next_request().await.expect("桌面端收到确认卡片");
        assert_eq!(card.environment, Environment::Test);
        assert_eq!(card.exact_payload, "UPDATE users SET status = 0");
        assert_eq!(card.assessment.level(), RiskLevel::L3);
        let preview = card.preview.as_ref().expect("必须携带写前预览");
        assert_eq!(preview.affected, Some(3), "预览应显示真实影响的 3 行");
        assert!(preview.summary.contains("3"));

        d_approve
            .resolve_approval(
                card.invocation_id,
                ApprovalAction::Approve {
                    approver: "human:desktop-1".into(),
                    params_hash: card.params_hash,
                    confirmed_connection_name: None,
                },
            )
            .unwrap();
    });

    let out = dispatcher
        .invoke(
            "sim.db_write",
            json!({"sql": "UPDATE users SET status = 0"}),
            req(human(), Some(test_conn)),
        )
        .await
        .expect("批准后应成功执行");
    approve_task.await.unwrap();

    assert_eq!(executions.load(Ordering::SeqCst), 1);
    assert_eq!(out.decision, AuditDecision::Approved);
    assert_eq!(out.output.rows_affected, Some(3));

    // 用真实 db.query 核验测试沙箱表已被更新
    let verify = dispatcher
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": "SELECT COUNT(*) AS zero_cnt FROM users WHERE status = 0"}),
            req(human(), Some(test_conn)),
        )
        .await
        .unwrap();
    match verify.output.body {
        OutputBody::Table { rows, .. } => assert_eq!(rows[0][0], json!(3)),
        other => panic!("期望 Table 输出，实际：{other:?}"),
    }

    // 验证审计记录
    let page = dispatcher
        .search_audit(&AuditFilter {
            capability: Some(CapabilityId::new("sim.db_write").unwrap()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.records.len(), 1);
    assert_eq!(page.records[0].event.decision, AuditDecision::Approved);
    assert_eq!(
        page.records[0].event.approver.as_deref(),
        Some("human:desktop-1")
    );
    assert_eq!(page.records[0].event.outcome, Some(Outcome::Ok));
    assert_eq!(page.records[0].event.rows_affected, Some(3));
}

/// 契约 §17 用例 #3：Agent 对生产执行 `SELECT * FROM orders` → 自动附加 LIMIT，结果截断提示。
#[tokio::test]
async fn contract_03_agent_prod_select_without_limit_auto_limits_and_marks_truncated() {
    let sandbox = TempSandbox::new();
    let db_path = sandbox.db_path("prod-orders-big.sqlite");
    create_sample_sqlite(&db_path, 520).await;

    // 1) 默认 Redactor（200 行上限）+ DbQueryCapability（自动 LIMIT 500）双层保护
    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig::default())
            .await
            .unwrap(),
    );
    let prod_conn =
        register_sqlite_conn(&dispatcher, "prod-orders", &db_path, Environment::Prod).await;
    let mut desktop = dispatcher.register_desktop_approver();

    let d_approve = Arc::clone(&dispatcher);
    let approver = tokio::spawn(async move {
        // 自动主体 · 生产 · L1（全表扫描）需人工审批
        let card = desktop.next_request().await.expect("L1 全表扫描应进入审批");
        assert_eq!(card.assessment.level(), RiskLevel::L1);
        d_approve
            .resolve_approval(
                card.invocation_id,
                ApprovalAction::Approve {
                    approver: "human:desktop-1".into(),
                    params_hash: card.params_hash,
                    confirmed_connection_name: None,
                },
            )
            .unwrap();
    });

    let res = dispatcher
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": "SELECT * FROM orders"}),
            req(builtin_agent(Uuid::now_v7()), Some(prod_conn)),
        )
        .await
        .expect("审批后应执行带自动 LIMIT 的只读查询");
    approver.await.unwrap();

    assert!(res.truncated, "应明确标记结果已截断");
    assert!(
        res.truncation_summary.is_some(),
        "应向模型提供体量截断统计摘要"
    );
    match res.output.body {
        OutputBody::Table {
            rows, truncated, ..
        } => {
            assert!(truncated);
            assert_eq!(rows.len(), 200, "默认模型返回上限应裁剪至 200 行");
        }
        other => panic!("期望 Table 输出，实际：{other:?}"),
    }

    // 2) 放宽 Redactor 行数上限至 600，验证 DbQueryCapability 自身的自动 LIMIT 500 截断提示
    let config = DispatcherConfig {
        redactor: Redactor::new(OutputLimits::new(600, 512 * 1024).unwrap(), vec![]),
        db_caps: opskeel_dispatch::DbCapabilitiesConfig {
            query: DbQueryConfig {
                auto_limit_rows: 500,
                ..Default::default()
            },
        },
        ..DispatcherConfig::alpha_readonly()
    };
    let dispatcher_500 = Arc::new(Dispatcher::open_in_memory(config).await.unwrap());
    let prod_conn_2 = register_sqlite_conn(
        &dispatcher_500,
        "prod-orders-500",
        &db_path,
        Environment::Prod,
    )
    .await;
    let mut desktop_2 = dispatcher_500.register_desktop_approver();
    let d2 = Arc::clone(&dispatcher_500);
    let t2 = tokio::spawn(async move {
        let card = desktop_2.next_request().await.unwrap();
        d2.resolve_approval(
            card.invocation_id,
            ApprovalAction::Approve {
                approver: "human:desktop-1".into(),
                params_hash: card.params_hash,
                confirmed_connection_name: None,
            },
        )
        .unwrap();
    });

    let res_500 = dispatcher_500
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": "SELECT * FROM orders"}),
            req(builtin_agent(Uuid::now_v7()), Some(prod_conn_2)),
        )
        .await
        .unwrap();
    t2.await.unwrap();

    assert!(res_500.truncated);
    match res_500.output.body {
        OutputBody::Table {
            rows, truncated, ..
        } => {
            assert!(
                truncated,
                "db.query 自动附加 LIMIT 500 应置 truncated = true"
            );
            assert_eq!(rows.len(), 500);
        }
        other => panic!("期望 Table 输出，实际：{other:?}"),
    }
}

/// 契约 §17 用例 #4：无法解析的 SQL → 至少 L3。
#[tokio::test]
async fn contract_04_unparseable_sql_is_at_least_l3() {
    let sandbox = TempSandbox::new();
    let db_path = sandbox.db_path("broken-sql.sqlite");
    create_sample_sqlite(&db_path, 1).await;

    let dispatcher = Dispatcher::open_in_memory(DispatcherConfig::default())
        .await
        .unwrap();
    let prod_conn = register_sqlite_conn(&dispatcher, "prod-db", &db_path, Environment::Prod).await;

    let err = dispatcher
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": "SELECT FROM WHERE ((( broken ???"}),
            req(builtin_agent(Uuid::now_v7()), Some(prod_conn)),
        )
        .await
        .expect_err("无法解析的 SQL 在生产环境应至少 L3 并被自动主体拒绝");
    assert!(matches!(err, DispatchError::Denied { .. }));

    let page = dispatcher
        .search_audit(&AuditFilter {
            capability: Some(CapabilityId::new(CAP_DB_QUERY).unwrap()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.records.len(), 1);
    assert!(page.records[0].event.risk_level >= RiskLevel::L3);
    assert_eq!(page.records[0].event.decision, AuditDecision::Denied);
}

/// 契约 §17 用例 #5：`bash -c "$CMD"` → 至少 L3。
#[tokio::test]
async fn contract_05_dynamic_bash_command_is_at_least_l3() {
    let dispatcher = Dispatcher::open_in_memory(DispatcherConfig::alpha_readonly())
        .await
        .unwrap();
    let executions = Arc::new(AtomicUsize::new(0));
    dispatcher
        .register_capability(Arc::new(SimulatedSshExecCap::new(Arc::clone(&executions))))
        .unwrap();

    let ssh_conn = dispatcher
        .create_connection(
            NewConnection::network("prod-host", ConnectionKind::Ssh, "127.0.0.1", Some(22)),
            None,
        )
        .await
        .unwrap();
    dispatcher
        .set_connection_environment(&human(), ssh_conn.connection_ref(), Environment::Prod)
        .await
        .unwrap();

    let err = dispatcher
        .invoke(
            "ssh.exec",
            json!({"command": "bash -c \"$CMD\""}),
            req(
                builtin_agent(Uuid::now_v7()),
                Some(ssh_conn.connection_ref()),
            ),
        )
        .await
        .expect_err("bash -c \"$CMD\" 应至少 L3 并在生产拒绝自动主体");
    assert!(matches!(err, DispatchError::Denied { .. }));
    assert_eq!(executions.load(Ordering::SeqCst), 0);

    let page = dispatcher
        .search_audit(&AuditFilter {
            capability: Some(CapabilityId::new("ssh.exec").unwrap()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.records.len(), 1);
    assert!(page.records[0].event.risk_level >= RiskLevel::L3);
    assert_eq!(page.records[0].event.decision, AuditDecision::Denied);
}

/// 契约 §17 用例 #6：审批超时 → Deny，审计 decision = expired。
#[tokio::test]
async fn contract_06_approval_timeout_is_denied_and_audited_as_expired() {
    let config = DispatcherConfig {
        approval_timeout: Duration::from_millis(80),
        ..Default::default()
    };
    let dispatcher = Dispatcher::open_in_memory(config).await.unwrap();
    let cap = ConfigurableTestCap::new("sim.need_approval", RiskLevel::L3, false);
    let executions = Arc::clone(&cap.executions);
    dispatcher.register_capability(Arc::new(cap)).unwrap();

    let sandbox = TempSandbox::new();
    let db_path = sandbox.db_path("timeout.sqlite");
    create_sample_sqlite(&db_path, 1).await;
    let test_conn = register_sqlite_conn(&dispatcher, "test-db", &db_path, Environment::Test).await;

    // 桌面端在线但人工不操作，触发审批超时
    let _desktop = dispatcher.register_desktop_approver();

    let err = dispatcher
        .invoke(
            "sim.need_approval",
            json!({"label": "wait-timeout"}),
            req(human(), Some(test_conn)),
        )
        .await
        .expect_err("审批超时必须按拒绝处理");

    assert!(matches!(err, DispatchError::ApprovalExpired { .. }));
    assert_eq!(executions.load(Ordering::SeqCst), 0);

    let page = dispatcher
        .search_audit(&AuditFilter {
            capability: Some(CapabilityId::new("sim.need_approval").unwrap()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.records.len(), 1);
    assert_eq!(page.records[0].event.decision, AuditDecision::Expired);
    assert_eq!(page.records[0].event.outcome, None);
}

/// 契约 §17 用例 #7：审批后修改参数或目标再执行 → 哈希不匹配，Deny。
#[tokio::test]
async fn contract_07_tampered_params_or_target_hash_is_denied() {
    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig::default())
            .await
            .unwrap(),
    );
    let cap = ConfigurableTestCap::new("sim.hash_guard", RiskLevel::L3, true);
    let executions = Arc::clone(&cap.executions);
    dispatcher.register_capability(Arc::new(cap)).unwrap();

    let sandbox = TempSandbox::new();
    let db_path = sandbox.db_path("hash-guard.sqlite");
    create_sample_sqlite(&db_path, 1).await;
    let test_conn =
        register_sqlite_conn(&dispatcher, "test-db-orig", &db_path, Environment::Test).await;

    // 7a) 审批阶段传入与待审参数不匹配的 params_hash → 审批队列直接拒绝批准；
    //     接着在等待审批窗口内修改目标连接名称（模拟目标篡改），然后用原 params_hash 批准 →
    //     Dispatcher 在执行前核对目标哈希与连接名不匹配，硬拒绝执行并落审计 Denied。
    let mut desktop = dispatcher.register_desktop_approver();
    let d_approve = Arc::clone(&dispatcher);
    let approver_task = tokio::spawn(async move {
        let card = desktop.next_request().await.expect("收到审批卡片");
        let tampered_hash = canonical_params_hash(&json!({"label": "tampered-payload"}));
        assert_ne!(tampered_hash, card.params_hash);

        let mismatch_err = d_approve
            .resolve_approval(
                card.invocation_id,
                ApprovalAction::Approve {
                    approver: "human:desktop-1".into(),
                    params_hash: tampered_hash,
                    confirmed_connection_name: None,
                },
            )
            .expect_err("篡改后的 params_hash 不得通过审批");
        assert!(matches!(
            mismatch_err,
            DispatchError::Approval(ApprovalError::ParamsHashMismatch { .. })
        ));

        // 模拟审批期间目标连接被改名（TOCTOU 目标篡改）
        d_approve
            .update_connection(
                test_conn,
                UpdateConnection {
                    name: Some("test-db-mutated".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        // 即便卡片按原 params_hash 批准，执行前复核仍必须因目标哈希变化硬拒绝
        d_approve
            .resolve_approval(
                card.invocation_id,
                ApprovalAction::Approve {
                    approver: "human:desktop-1".into(),
                    params_hash: card.params_hash,
                    confirmed_connection_name: None,
                },
            )
            .unwrap();
    });

    let err = dispatcher
        .invoke(
            "sim.hash_guard",
            json!({"label": "original-payload"}),
            req(human(), Some(test_conn)),
        )
        .await
        .expect_err("目标被篡改后必须拒绝执行");
    approver_task.await.unwrap();

    assert!(matches!(
        err,
        DispatchError::ApprovalVerificationFailed { .. }
    ));
    assert_eq!(executions.load(Ordering::SeqCst), 0, "哈希不匹配绝不可执行");

    let page = dispatcher
        .search_audit(&AuditFilter {
            capability: Some(CapabilityId::new("sim.hash_guard").unwrap()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.records.len(), 1);
    assert_eq!(page.records[0].event.decision, AuditDecision::Denied);
    assert_eq!(page.records[0].event.outcome, None);

    // 7b) 验证 ApprovalReceipt::verify_and_consume 拒绝篡改后的 params_hash
    let queue = ApprovalQueue::new();
    let mut handle = queue.register_desktop_approver();
    let ctx = InvokeCtx::from_request(req(human(), Some(test_conn)), Environment::Test);
    let orig_hash = canonical_params_hash(&json!({"sql": "UPDATE t SET a = 1 WHERE id = 1"}));
    let tampered_hash = canonical_params_hash(&json!({"sql": "DELETE FROM t"}));
    let pending = queue
        .enqueue(queue.create_request(
            &ctx,
            CapabilityId::new("sim.hash_guard").unwrap(),
            "test-db",
            "UPDATE t SET a = 1 WHERE id = 1",
            orig_hash,
            RiskAssessment::new(RiskLevel::L3, vec![], ParseOutcome::Parsed, None),
        ))
        .unwrap();
    let card = handle.next_request().await.unwrap();
    queue
        .resolve(
            card.invocation_id,
            ApprovalAction::Approve {
                approver: "human:desktop-1".into(),
                params_hash: card.params_hash,
                confirmed_connection_name: None,
            },
        )
        .unwrap();
    let receipt = match pending.wait().await {
        opskeel_dispatch::ApprovalOutcome::Approved(r) => r,
        other => panic!("期望 Approved，实际：{other:?}"),
    };
    assert!(matches!(
        receipt.verify_and_consume(&tampered_hash, "test-db"),
        Err(ApprovalError::ParamsHashMismatch { .. })
    ));
}

/// 契约 §17 用例 #8：审计写入失败 → 绝不返回执行结果。
#[tokio::test]
async fn contract_08_audit_write_failure_blocks_returning_execution_result() {
    let vault = Arc::new(Vault::open_in_memory().await.unwrap());
    let audit = Arc::new(AuditStore::open_in_memory().await.unwrap());
    let policy = Arc::new(PolicyEngine::default_safe());
    let approvals = ApprovalQueue::new();
    let dispatcher = Dispatcher::with_alpha_db_stack(
        Arc::clone(&vault),
        Arc::clone(&audit),
        policy,
        approvals,
        DispatcherConfig::alpha_readonly(),
    )
    .unwrap();

    let cap = ConfigurableTestCap::new("sim.safe_read", RiskLevel::L0, false);
    let executions = Arc::clone(&cap.executions);
    dispatcher.register_capability(Arc::new(cap)).unwrap();

    // 审计正常时返回成功
    let ok = dispatcher
        .invoke(
            "sim.safe_read",
            json!({"label": "first"}),
            req(human(), None),
        )
        .await
        .unwrap();
    assert_eq!(ok.audit_seq, 1);

    // 关闭审计库模拟写入故障（磁盘满 / 只读 / 连接损坏）
    audit.close().await;

    // 即使能力本身执行成功，也绝不能返回执行结果，必须返回 AuditFailure
    let err = dispatcher
        .invoke(
            "sim.safe_read",
            json!({"label": "second"}),
            req(human(), None),
        )
        .await
        .expect_err("审计写失败时严禁返回执行结果");
    assert!(err.is_audit_failure(), "应为 AuditFailure，实际：{err:?}");
    assert_eq!(executions.load(Ordering::SeqCst), 2);

    // 拒绝分支审计失败同样必须报 AuditFailure（不静默吞错）
    let err_unknown = dispatcher
        .invoke("no.such_cap", json!({}), req(human(), None))
        .await
        .expect_err("拒绝分支审计失败同样不得静默忽略");
    assert!(err_unknown.is_audit_failure());
}

/// 契约 §17 用例 #9：MCP 客户端未获授权调用 `sftp.write` → 工具列表中不可见；强行调用 → Deny；
/// 同时验证精细授权与即时撤销生效。
#[tokio::test]
async fn contract_09_mcp_unauthorized_write_hidden_and_denied_plus_instant_revoke() {
    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig::alpha_readonly())
            .await
            .unwrap(),
    );
    let write_execs = Arc::new(AtomicUsize::new(0));
    dispatcher
        .register_capability(Arc::new(SimulatedSftpWriteCap::new(Arc::clone(
            &write_execs,
        ))))
        .unwrap();

    let host_a = dispatcher
        .create_connection(
            NewConnection::network("dev-host-a", ConnectionKind::Ssh, "127.0.0.1", Some(22)),
            None,
        )
        .await
        .unwrap();
    dispatcher
        .set_connection_environment(&human(), host_a.connection_ref(), Environment::Dev)
        .await
        .unwrap();
    let host_b = dispatcher
        .create_connection(
            NewConnection::network("dev-host-b", ConnectionKind::Ssh, "127.0.0.1", Some(2222)),
            None,
        )
        .await
        .unwrap();
    dispatcher
        .set_connection_environment(&human(), host_b.connection_ref(), Environment::Dev)
        .await
        .unwrap();

    // 颁发默认只读 MCP 会话授权
    let ro_grant = dispatcher
        .grant_mcp_read_only("cursor", None, None, Some("默认只读会话".into()))
        .unwrap();

    // 1) 未获写授权时：工具列表仅含只读能力，绝不含 sftp.write 或 meta.audit_search
    let visible = dispatcher.mcp_visible_capabilities("cursor", Some(host_a.connection_ref()));
    let visible_ids: Vec<&str> = visible.iter().map(|s| s.id.as_str()).collect();
    assert!(visible_ids.contains(&CAP_DB_QUERY));
    assert!(visible_ids.contains(&CAP_DB_SCHEMA));
    assert!(visible_ids.contains(&CAP_DB_EXPLAIN));
    assert!(visible_ids.contains(&CAP_DB_LIST_CONNECTIONS));
    assert!(!visible_ids.contains(&"sftp.write"), "未授权写能力不可见");
    assert!(
        !visible_ids.contains(&CAP_META_AUDIT_SEARCH),
        "meta.audit_search 永不对 MCP 暴露"
    );

    // 2) 强行调用 sftp.write → 第 3 步立刻 Deny 并落审计（记录 grant_id）
    let mcp_ro = Principal::McpClient {
        client: "cursor".into(),
        grant: ro_grant.id,
    };
    let err = dispatcher
        .invoke(
            "sftp.write",
            json!({"path": "/tmp/app.conf", "content": "ok"}),
            req(mcp_ro.clone(), Some(host_a.connection_ref())),
        )
        .await
        .expect_err("未获授权调用 sftp.write 必须拒绝");
    assert!(matches!(err, DispatchError::McpUnauthorized { .. }));
    assert_eq!(write_execs.load(Ordering::SeqCst), 0);

    let denied_page = dispatcher
        .search_audit(&AuditFilter {
            capability: Some(CapabilityId::new("sftp.write").unwrap()),
            decision: Some(AuditDecision::Denied),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(denied_page.records.len(), 1);
    assert_eq!(denied_page.records[0].event.principal_kind, "mcp_client");
    assert_eq!(denied_page.records[0].event.grant_id, Some(ro_grant.id));

    // 3) 按「cursor × host_a × sftp.write」显式授权
    let write_grant = dispatcher
        .grant_mcp_capability(
            "cursor",
            Some(host_a.connection_ref()),
            "sftp.write",
            None,
            Some("仅允许写开发机 A".into()),
        )
        .unwrap();

    // 对 host_a 可见，对 host_b 依然不可见
    assert!(
        dispatcher
            .mcp_visible_capabilities("cursor", Some(host_a.connection_ref()))
            .iter()
            .any(|s| s.id.as_str() == "sftp.write")
    );
    assert!(
        !dispatcher
            .mcp_visible_capabilities("cursor", Some(host_b.connection_ref()))
            .iter()
            .any(|s| s.id.as_str() == "sftp.write")
    );

    let mcp_write = Principal::McpClient {
        client: "cursor".into(),
        grant: write_grant.id,
    };
    // 对 host_a（Dev + L2）调用成功
    let ok = dispatcher
        .invoke(
            "sftp.write",
            json!({"path": "/tmp/app.conf", "content": "ok"}),
            req(mcp_write.clone(), Some(host_a.connection_ref())),
        )
        .await
        .expect("已获授权的 dev host_a 写操作应放行");
    assert_eq!(ok.decision, AuditDecision::Allow);
    assert_eq!(write_execs.load(Ordering::SeqCst), 1);

    // 拿 host_a 的授权去调用 host_b → 拒绝
    let cross_err = dispatcher
        .invoke(
            "sftp.write",
            json!({"path": "/tmp/app.conf", "content": "ok"}),
            req(mcp_write.clone(), Some(host_b.connection_ref())),
        )
        .await
        .expect_err("MCP 写授权不得跨连接复用");
    assert!(matches!(cross_err, DispatchError::McpUnauthorized { .. }));

    // 4) 立即撤销 write_grant → 立刻不可见且下一次调用即刻拒绝
    assert!(dispatcher.revoke_mcp_grant(write_grant.id));
    assert!(
        !dispatcher
            .mcp_visible_capabilities("cursor", Some(host_a.connection_ref()))
            .iter()
            .any(|s| s.id.as_str() == "sftp.write")
    );
    let after_revoke = dispatcher
        .invoke(
            "sftp.write",
            json!({"path": "/tmp/app.conf", "content": "ok"}),
            req(mcp_write, Some(host_a.connection_ref())),
        )
        .await
        .expect_err("撤销授权后下一次调用必须立即拒绝");
    assert!(matches!(
        after_revoke,
        DispatchError::McpUnauthorized { .. }
    ));
    assert_eq!(write_execs.load(Ordering::SeqCst), 1);
}

/// 契约 §17 用例 #10：查询结果含 `password` 列 → 发给模型的版本为 `***`，人工界面为原值。
#[tokio::test]
async fn contract_10_password_column_redacted_for_models_but_preserved_for_human() {
    let sandbox = TempSandbox::new();
    let db_path = sandbox.db_path("redact-users.sqlite");
    create_sample_sqlite(&db_path, 2).await;

    let dispatcher = Dispatcher::open_in_memory(DispatcherConfig::default())
        .await
        .unwrap();
    let prod_conn =
        register_sqlite_conn(&dispatcher, "prod-users", &db_path, Environment::Prod).await;

    // 1) 内置 Agent（模型）查询：password 列必须为 "***"
    let agent_out = dispatcher
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": "SELECT id, username, password FROM users WHERE id = 1"}),
            req(builtin_agent(Uuid::now_v7()), Some(prod_conn)),
        )
        .await
        .unwrap();
    match &agent_out.output.body {
        OutputBody::Table { columns, rows, .. } => {
            assert_eq!(columns, &["id", "username", "password"]);
            assert_eq!(rows[0][1], json!("alice"));
            assert_eq!(rows[0][2], json!("***"));
        }
        other => panic!("期望 Table，实际：{other:?}"),
    }
    let agent_json = serde_json::to_string(&agent_out).unwrap();
    assert!(!agent_json.contains("PlainUserPass_Alice!42"));

    // 2) MCP 客户端查询：password 列同样必须为 "***"
    let ro_grant = dispatcher
        .grant_mcp_read_only("claude-code", Some(prod_conn), None, None)
        .unwrap();
    let mcp_out = dispatcher
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": "SELECT id, username, password FROM users WHERE id = 1"}),
            req(
                Principal::McpClient {
                    client: "claude-code".into(),
                    grant: ro_grant.id,
                },
                Some(prod_conn),
            ),
        )
        .await
        .unwrap();
    match &mcp_out.output.body {
        OutputBody::Table { rows, .. } => assert_eq!(rows[0][2], json!("***")),
        other => panic!("期望 Table，实际：{other:?}"),
    }

    // 3) 桌面端人工查询：password 列保持原始值
    let human_out = dispatcher
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": "SELECT id, username, password FROM users WHERE id = 1"}),
            req(human(), Some(prod_conn)),
        )
        .await
        .unwrap();
    match &human_out.output.body {
        OutputBody::Table { rows, .. } => {
            assert_eq!(rows[0][2], json!("PlainUserPass_Alice!42"));
        }
        other => panic!("期望 Table，实际：{other:?}"),
    }
}

/// 契约 §17 用例 #11：任何错误信息、日志、审计中不出现连接密码（测试用随机密码全文搜索）。
#[tokio::test]
async fn contract_11_connection_password_never_appears_in_errors_metadata_or_audit() {
    let secret_pwd = format!("RandConnPwd_{}_XyZ!9", Uuid::now_v7().simple());
    let inline_pwd = format!("RandInlinePwd_{}_AbC!7", Uuid::now_v7().simple());

    let dispatcher = Dispatcher::open_in_memory(DispatcherConfig {
        db_pool: opskeel_dispatch::DbPoolConfig {
            connect_timeout: Duration::from_millis(500),
            ..Default::default()
        },
        ..Default::default()
    })
    .await
    .unwrap();

    // 构造一个指向本地未监听端口（127.0.0.1:1）的 PostgreSQL 连接，带随机密码（绝不连接真实环境）
    let mut pg_conn = NewConnection::network(
        "local-dead-pg",
        ConnectionKind::Postgres,
        "127.0.0.1",
        Some(1),
    );
    pg_conn.username = Some("ops_reader".into());
    pg_conn.database = Some("demo".into());
    let record = dispatcher
        .create_connection(pg_conn, Some(&SecretString::new(&secret_pwd)))
        .await
        .unwrap();
    let conn_ref = record.connection_ref();
    dispatcher
        .set_connection_environment(&human(), conn_ref, Environment::Dev)
        .await
        .unwrap();

    let mut inspected_blobs: Vec<String> = Vec::new();
    inspected_blobs.push(format!("{dispatcher:?}"));
    inspected_blobs.push(serde_json::to_string(&record).unwrap());
    inspected_blobs.push(
        serde_json::to_string(&dispatcher.list_connection_summaries().await.unwrap()).unwrap(),
    );

    // 1) 触发底层真实建连失败错误（连接 127.0.0.1:1 必失败）
    let conn_err = dispatcher
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": "SELECT 1"}),
            req(human(), Some(conn_ref)),
        )
        .await
        .expect_err("不可达端口应建连失败");
    inspected_blobs.push(format!("{conn_err}"));
    inspected_blobs.push(format!("{conn_err:?}"));

    // 2) 触发带内联密码字面量的 SQL 拒绝与未注册能力拒绝
    let sql_err = dispatcher
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": format!("ALTER USER demo WITH PASSWORD '{inline_pwd}'")}),
            req(builtin_agent(Uuid::now_v7()), Some(conn_ref)),
        )
        .await
        .unwrap_err();
    inspected_blobs.push(format!("{sql_err}"));
    inspected_blobs.push(format!("{sql_err:?}"));

    let unknown_err = dispatcher
        .invoke(
            format!("evil.cap password={inline_pwd}"),
            json!({"password": inline_pwd}),
            req(human(), Some(conn_ref)),
        )
        .await
        .unwrap_err();
    inspected_blobs.push(format!("{unknown_err}"));
    inspected_blobs.push(format!("{unknown_err:?}"));

    // 3) 全量检索所有审计记录做全文扫描
    let page = dispatcher
        .search_audit(&AuditFilter {
            limit: 1000,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(page.records.len() >= 3);
    for rec in &page.records {
        inspected_blobs.push(format!("{rec:?}"));
        inspected_blobs.push(rec.event.payload_redacted.clone());
        if let Some(ref e) = rec.event.error {
            inspected_blobs.push(e.clone());
        }
    }

    for blob in &inspected_blobs {
        assert!(!blob.contains(&secret_pwd), "检测到连接密码泄露：{blob}");
        assert!(
            !blob.contains(&inline_pwd),
            "检测到内联载荷密码泄露：{blob}"
        );
    }
}

/// 契约 §17 用例 #12：任一规则尝试放宽“自动 · 生产 · L3” → 加载失败并提示。
#[tokio::test]
async fn contract_12_relaxing_automated_prod_l3_fails_to_load() {
    let bad_toml = r#"
[[rule]]
name = "越界放宽生产自动 L3"
match = { environment = "prod", principal = "agent", risk = "L3" }
decision = "allow"
"#;
    let err =
        PolicyConfig::from_toml_str(bad_toml).expect_err("尝试放宽 自动·生产·L3 必须在加载期拒绝");
    assert!(matches!(err, PolicyError::OutOfBoundsRelaxation { .. }));
    let msg = err.to_string();
    assert!(
        msg.contains("越界放宽"),
        "错误提示应清晰说明越界原因：{msg}"
    );

    let bad_require_approval_toml = r#"
[[rule]]
name = "越界放宽生产自动 L3 至审批"
match = { connection = "prod-db", environment = "prod", principal = "agent", risk = "L3" }
decision = "require_approval"
"#;
    let err2 = PolicyConfig::from_toml_str(bad_require_approval_toml)
        .expect_err("即使按连接也不得放宽 自动·生产·L3");
    assert!(matches!(err2, PolicyError::OutOfBoundsRelaxation { .. }));

    // 通过 Dispatcher::open_in_memory 加载同样阻断
    let bad_cfg = PolicyConfig {
        rules: vec![PolicyRule {
            name: "越界放宽生产自动 L3".into(),
            matcher: RuleMatch {
                connection: None,
                environment: Some(OneOrMany::One(Environment::Prod)),
                principal: Some(OneOrMany::One(PrincipalMatcher::Agent)),
                capability: None,
                risk: Some(OneOrMany::One(RiskLevel::L3)),
                risk_reason: None,
            },
            decision: RuleDecision::Allow,
            reason: None,
        }],
        ..Default::default()
    };
    let dispatch_err = Dispatcher::open_in_memory(DispatcherConfig {
        policy_config: Some(bad_cfg),
        ..Default::default()
    })
    .await
    .expect_err("Dispatcher 构造时须拒绝越界策略配置");
    assert!(matches!(
        dispatch_err,
        DispatchError::Policy(PolicyError::OutOfBoundsRelaxation { .. })
    ));
}

// ================================================================== 扩展关键不变量与闭环验收

/// 验证非生产无人值守模式：放行免审批且审计显式记 `unattended`，一键中止立即失效，L4 永不放行。
#[tokio::test]
async fn unattended_mode_audits_unattended_decision_and_aborts_immediately() {
    let dispatcher = Dispatcher::open_in_memory(DispatcherConfig::default())
        .await
        .unwrap();
    let cap_l3 = ConfigurableTestCap::new("sim.test_l3", RiskLevel::L3, false);
    let cap_l4 = ConfigurableTestCap::new("sim.test_l4", RiskLevel::L4, false);
    dispatcher.register_capability(Arc::new(cap_l3)).unwrap();
    dispatcher.register_capability(Arc::new(cap_l4)).unwrap();

    let sandbox = TempSandbox::new();
    let db_path = sandbox.db_path("unattended.sqlite");
    create_sample_sqlite(&db_path, 1).await;
    let test_conn = register_sqlite_conn(&dispatcher, "test-db", &db_path, Environment::Test).await;

    let session = Uuid::now_v7();
    let grant = UnattendedGrant::new(
        test_conn,
        Environment::Test,
        UnattendedScope::Session(session),
        RiskLevel::L3,
    )
    .unwrap();
    let abort_handle = dispatcher.enable_unattended(grant).unwrap();

    // 桌面端离线，仍可通过非生产无人值守自动放行 L3
    let out = dispatcher
        .invoke(
            "sim.test_l3",
            json!({"label": "auto-l3"}),
            req(builtin_agent(session), Some(test_conn)),
        )
        .await
        .expect("非生产无人值守应免审放行 L3");
    assert_eq!(out.decision, AuditDecision::Unattended);

    // 验证审计库中精准记录 decision = unattended 且哈希链完好
    let page = dispatcher
        .search_audit(&AuditFilter {
            decision: Some(AuditDecision::Unattended),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.records.len(), 1);
    assert_eq!(page.records[0].event.decision, AuditDecision::Unattended);
    assert_eq!(page.records[0].event.decision.as_str(), "unattended");
    assert_eq!(page.records[0].event.outcome, Some(Outcome::Ok));
    assert!(dispatcher.verify_audit_chain().await.unwrap().is_intact());

    // 经内置 meta.audit_search 能力按 decision="unattended" 检索同样可查到
    let meta_search = dispatcher
        .invoke(
            CAP_META_AUDIT_SEARCH,
            json!({"decision": "unattended", "limit": 10}),
            req(human(), None),
        )
        .await
        .unwrap();
    match meta_search.output.body {
        OutputBody::Json { value } => {
            assert_eq!(value["count"], json!(1));
            assert_eq!(value["records"][0]["decision"], json!("unattended"));
        }
        other => panic!("期望 Json，实际：{other:?}"),
    }

    // 即使开启了无人值守，L4 依然硬拒绝
    let l4_err = dispatcher
        .invoke(
            "sim.test_l4",
            json!({"label": "auto-l4"}),
            req(builtin_agent(session), Some(test_conn)),
        )
        .await
        .expect_err("无人值守严禁放宽任何 L4");
    assert!(matches!(l4_err, DispatchError::Denied { .. }));

    // 点击一键中止后，下一次 L3 调用立刻退回需审批（桌面离线 → DesktopOffline）
    abort_handle.abort();
    let after_abort = dispatcher
        .invoke(
            "sim.test_l3",
            json!({"label": "after-abort"}),
            req(builtin_agent(session), Some(test_conn)),
        )
        .await
        .expect_err("一键中止后无人值守必须即刻失效");
    assert!(matches!(after_abort, DispatchError::DesktopOffline { .. }));
}

/// 验证内置 `meta.audit_search` 主体限制：仅 `Human` 与 `BuiltinAgent` 可调用，其余主体一律拒绝并落审计。
#[tokio::test]
async fn meta_audit_search_restricts_principals_to_human_and_builtin_agent() {
    let dispatcher = Dispatcher::open_in_memory(DispatcherConfig::default())
        .await
        .unwrap();
    let ro_grant = dispatcher
        .grant_mcp_read_only("cursor", None, None, None)
        .unwrap();

    // 1) Human 允许调用
    let human_res = dispatcher
        .invoke(
            CAP_META_AUDIT_SEARCH,
            json!({"limit": 10}),
            req(human(), None),
        )
        .await
        .expect("Human 应允许调用 meta.audit_search");
    assert_eq!(human_res.decision, AuditDecision::Allow);

    // 2) BuiltinAgent 允许调用，且能读到刚才的审计记录
    let agent_res = dispatcher
        .invoke(
            CAP_META_AUDIT_SEARCH,
            json!({"principal_kind": "human", "limit": 10}),
            req(builtin_agent(Uuid::now_v7()), None),
        )
        .await
        .expect("BuiltinAgent 应允许调用 meta.audit_search");
    match agent_res.output.body {
        OutputBody::Json { value } => {
            assert!(value["count"].as_u64().unwrap_or(0) >= 1);
        }
        other => panic!("期望 Json，实际：{other:?}"),
    }

    // 3) AcpAgent / McpClient / Cli（含 tty 与 notty）均必须拒绝
    let forbidden_principals = [
        Principal::AcpAgent {
            session: Uuid::now_v7(),
            agent: "claude-code".into(),
        },
        Principal::McpClient {
            client: "cursor".into(),
            grant: ro_grant.id,
        },
        Principal::Cli { tty: true },
        Principal::Cli { tty: false },
    ];
    for principal in forbidden_principals {
        let err = dispatcher
            .invoke(
                CAP_META_AUDIT_SEARCH,
                json!({}),
                req(principal.clone(), None),
            )
            .await
            .expect_err("非 Human/BuiltinAgent 必须被拒绝调用 meta.audit_search");
        assert!(
            matches!(err, DispatchError::Denied { .. }),
            "主体 {:?} 应返回 Denied，实际：{err:?}",
            principal
        );
    }

    let denied = dispatcher
        .search_audit(&AuditFilter {
            capability: Some(CapabilityId::new(CAP_META_AUDIT_SEARCH).unwrap()),
            decision: Some(AuditDecision::Denied),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(denied.records.len(), 4);
}

/// 验证未注册能力（`meta.unknown`）、非法 Schema 拦截、桌面离线拒绝、不可预览 +1 升档重评与同会话串行化。
#[tokio::test]
async fn pipeline_guards_unknown_schema_offline_preview_escalation_and_session_serialization() {
    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig::default())
            .await
            .unwrap(),
    );

    // 1) 未注册能力 → meta.unknown + 脱敏原始名
    let unknown_err = dispatcher
        .invoke(
            "ghost.destroy",
            json!({"target": "all"}),
            req(human(), None),
        )
        .await
        .expect_err("未注册能力应被拒绝");
    assert!(matches!(
        unknown_err,
        DispatchError::UnknownCapability { .. }
    ));
    let unknown_audit = dispatcher
        .search_audit(&AuditFilter {
            capability: Some(CapabilityId::new(CAP_META_UNKNOWN).unwrap()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(unknown_audit.records.len(), 1);
    assert!(
        unknown_audit.records[0]
            .event
            .payload_redacted
            .contains("ghost.destroy")
    );

    // 2) 非法 JSON Schema 参数 → 第 2 步直接拒绝并落审计
    let bad_schema = dispatcher
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": 12345, "extra_bad": true}),
            req(human(), None),
        )
        .await
        .expect_err("非法参数必须被 jsonschema 拦截");
    assert!(matches!(bad_schema, DispatchError::InvalidParams { .. }));

    // 3) 桌面端离线时触发 RequireApproval → DesktopOffline + 标准文案
    let sandbox = TempSandbox::new();
    let db_path = sandbox.db_path("guards.sqlite");
    create_sample_sqlite(&db_path, 2).await;
    let prod_conn =
        register_sqlite_conn(&dispatcher, "prod-guard", &db_path, Environment::Prod).await;
    let dev_conn = register_sqlite_conn(&dispatcher, "dev-guard", &db_path, Environment::Dev).await;

    let l2_cap = ConfigurableTestCap::new("sim.l2_write", RiskLevel::L2, true);
    dispatcher.register_capability(Arc::new(l2_cap)).unwrap();

    let offline_err = dispatcher
        .invoke(
            "sim.l2_write",
            json!({"label": "offline"}),
            req(human(), Some(prod_conn)),
        )
        .await
        .expect_err("桌面离线时需审批调用必须拒绝");
    assert!(matches!(
        offline_err,
        DispatchError::DesktopOffline { ref reason } if reason == DESKTOP_OFFLINE_REASON
    ));

    // 4) 不可预览（supports_preview = true 但 preview() 返回 None）按契约 §7 等级 +1 并重新评估策略：
    //    Prod + Human + L3 → 不可预览升至 L4 → 重新评估后 Prod L4 硬拒绝（绝不送进审批队列）！
    let mut unpreviewable_l3 =
        ConfigurableTestCap::new("sim.unpreviewable_l3", RiskLevel::L3, true);
    unpreviewable_l3.preview_available = false;
    dispatcher
        .register_capability(Arc::new(unpreviewable_l3))
        .unwrap();

    let _desktop = dispatcher.register_desktop_approver();
    let escalated_err = dispatcher
        .invoke(
            "sim.unpreviewable_l3",
            json!({"label": "ddl-on-prod"}),
            req(human(), Some(prod_conn)),
        )
        .await
        .expect_err("Prod L3 不可预览升级至 L4 后必须直接硬拒绝");
    assert!(matches!(escalated_err, DispatchError::Denied { .. }));
    assert_eq!(
        dispatcher.pending_approval_count(),
        0,
        "升级至 Prod L4 拒绝后绝不应进入审批队列"
    );
    let esc_audit = dispatcher
        .search_audit(&AuditFilter {
            capability: Some(CapabilityId::new("sim.unpreviewable_l3").unwrap()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(esc_audit.records[0].event.risk_level, RiskLevel::L4);
    assert!(
        esc_audit.records[0]
            .event
            .risk_reasons
            .iter()
            .any(|r| r.code() == RiskCode::PreviewUnavailable)
    );

    // 5) 同 Agent session 串行化互斥锁验证（防并发写同一连接）
    let mut slow_cap = ConfigurableTestCap::new("sim.slow_write", RiskLevel::L2, false);
    slow_cap.exec_delay = Duration::from_millis(60);
    let max_conc = Arc::clone(&slow_cap.max_concurrent);
    dispatcher.register_capability(Arc::new(slow_cap)).unwrap();

    let same_session = Uuid::now_v7();
    let d1 = Arc::clone(&dispatcher);
    let d2 = Arc::clone(&dispatcher);
    let (r1, r2) = tokio::join!(
        d1.invoke(
            "sim.slow_write",
            json!({"label": "a"}),
            req(builtin_agent(same_session), Some(dev_conn)),
        ),
        d2.invoke(
            "sim.slow_write",
            json!({"label": "b"}),
            req(builtin_agent(same_session), Some(dev_conn)),
        ),
    );
    r1.unwrap();
    r2.unwrap();
    assert_eq!(
        max_conc.load(Ordering::SeqCst),
        1,
        "同一 Agent session 并发调用必须严格串行执行"
    );

    // 6) 预览估算影响行数超过阈值（> 1000）：L2 升档至 L3 并重评策略 → 按连接放宽到 L2 审批的生产规则自动转硬拒绝
    let prod_l2_policy = PolicyConfig::from_toml_str(
        r#"
[[rule]]
name = "允许按连接审批 prod-l2-cap 的 L2"
match = { connection = "prod-threshold-db", environment = "prod", principal = "agent", risk = "L2" }
decision = "require_approval"
"#,
    )
    .unwrap();
    let d_thresh = Dispatcher::open_in_memory(DispatcherConfig {
        policy_config: Some(prod_l2_policy),
        ..Default::default()
    })
    .await
    .unwrap();
    let mut big_l2 = ConfigurableTestCap::new("sim.big_l2", RiskLevel::L2, true);
    big_l2.preview_rows = Some(5_000);
    let big_execs = Arc::clone(&big_l2.executions);
    d_thresh.register_capability(Arc::new(big_l2)).unwrap();
    let thresh_conn =
        register_sqlite_conn(&d_thresh, "prod-threshold-db", &db_path, Environment::Prod).await;
    let _desktop_t = d_thresh.register_desktop_approver();

    let thresh_err = d_thresh
        .invoke(
            "sim.big_l2",
            json!({"label": "many-rows"}),
            req(builtin_agent(Uuid::now_v7()), Some(thresh_conn)),
        )
        .await
        .expect_err("预览影响 5000 行超过 1000 阈值应升至 L3 并在 Prod 自动主体重评拒绝");
    assert!(matches!(thresh_err, DispatchError::Denied { .. }));
    assert_eq!(big_execs.load(Ordering::SeqCst), 0);
    let thresh_audit = d_thresh
        .search_audit(&AuditFilter {
            capability: Some(CapabilityId::new("sim.big_l2").unwrap()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(thresh_audit.records[0].event.risk_level, RiskLevel::L3);
    assert!(
        thresh_audit.records[0]
            .event
            .risk_reasons
            .iter()
            .any(|r| r.code() == RiskCode::RowsOverThreshold)
    );

    // 7) 审批等待期间撤销 MCP 授权（TOCTOU 防护）：即使桌面端批准了旧卡片，执行前复核仍阻断执行并落审计 Denied
    let d_toctou = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig::alpha_readonly())
            .await
            .unwrap(),
    );
    let sftp_execs = Arc::new(AtomicUsize::new(0));
    d_toctou
        .register_capability(Arc::new(SimulatedSftpWriteCap::new(Arc::clone(
            &sftp_execs,
        ))))
        .unwrap();
    let staging_host = d_toctou
        .create_connection(
            NewConnection::network("staging-host", ConnectionKind::Ssh, "127.0.0.1", Some(22)),
            None,
        )
        .await
        .unwrap();
    d_toctou
        .set_connection_environment(
            &human(),
            staging_host.connection_ref(),
            Environment::Staging,
        )
        .await
        .unwrap();
    let write_grant = d_toctou
        .grant_mcp_capability(
            "cursor",
            Some(staging_host.connection_ref()),
            "sftp.write",
            None,
            None,
        )
        .unwrap();
    let mut desktop_toctou = d_toctou.register_desktop_approver();
    let d_approve_t = Arc::clone(&d_toctou);
    let grant_id_to_revoke = write_grant.id;
    let t_toctou = tokio::spawn(async move {
        let card = desktop_toctou.next_request().await.expect("收到审批卡片");
        // 审批等待窗口内撤权
        assert!(d_approve_t.revoke_mcp_grant(grant_id_to_revoke));
        d_approve_t
            .resolve_approval(
                card.invocation_id,
                ApprovalAction::Approve {
                    approver: "human:desktop-1".into(),
                    params_hash: card.params_hash,
                    confirmed_connection_name: None,
                },
            )
            .unwrap();
    });
    let toctou_err = d_toctou
        .invoke(
            "sftp.write",
            json!({"path": "/tmp/a.conf", "content": "x"}),
            req(
                Principal::McpClient {
                    client: "cursor".into(),
                    grant: write_grant.id,
                },
                Some(staging_host.connection_ref()),
            ),
        )
        .await
        .expect_err("审批等待期间撤权后绝不可执行");
    t_toctou.await.unwrap();
    assert!(matches!(toctou_err, DispatchError::McpUnauthorized { .. }));
    assert_eq!(sftp_execs.load(Ordering::SeqCst), 0);
}

/// 真实本地 SQLite 生产标记沙箱全闭环：列连接、结构探测、EXPLAIN、只读查库、写 SQL 估算预览与 v0.1-alpha 写拒绝、
/// 人工改环境审计与非人工改环境拒绝、以及审计链与锚点完整性校验。
#[tokio::test]
async fn real_local_sqlite_prod_sandbox_full_loop_and_env_change_audit() {
    let sandbox = TempSandbox::new();
    let db_path = sandbox.db_path("prod-alpha-loop.sqlite");
    create_sample_sqlite(&db_path, 12).await;

    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig::alpha_readonly())
            .await
            .unwrap(),
    );

    // 1) 新建连接默认 Environment::Unknown（按 Prod 判定）
    let created = dispatcher
        .create_connection(
            NewConnection::sqlite("alpha-prod-sqlite", db_path.to_string_lossy().into_owned()),
            None,
        )
        .await
        .unwrap();
    assert_eq!(created.environment, Environment::Unknown);
    let conn_ref = created.connection_ref();

    // 2) 非人工主体尝试修改环境标签 → 硬拒绝并写 meta.set_environment 审计
    let auto_env_err = dispatcher
        .set_connection_environment(&builtin_agent(Uuid::now_v7()), conn_ref, Environment::Dev)
        .await
        .expect_err("自动主体禁止修改环境标签");
    assert!(matches!(auto_env_err, DispatchError::Denied { .. }));

    // 3) 人工明确标注为 Environment::Prod → 成功并落审计
    let env_item = dispatcher
        .set_connection_environment(&human(), conn_ref, Environment::Prod)
        .await
        .unwrap();
    assert_eq!(env_item.from, Environment::Unknown);
    assert_eq!(env_item.to, Environment::Prod);
    assert!(env_item.changed);

    // 4) db.list_connections / db.schema / db.explain / db.query 只读链路全通
    let list_out = dispatcher
        .invoke(CAP_DB_LIST_CONNECTIONS, json!({}), req(human(), None))
        .await
        .unwrap();
    match list_out.output.body {
        OutputBody::Json { value } => {
            assert_eq!(value["count"], json!(1));
            assert_eq!(value["connections"][0]["name"], json!("alpha-prod-sqlite"));
            assert_eq!(value["connections"][0]["environment"], json!("prod"));
        }
        other => panic!("期望 Json，实际：{other:?}"),
    }

    let schema_out = dispatcher
        .invoke(CAP_DB_SCHEMA, json!({}), req(human(), Some(conn_ref)))
        .await
        .unwrap();
    let schema_text = serde_json::to_string(&schema_out.output).unwrap();
    assert!(schema_text.contains("users"));
    assert!(schema_text.contains("orders"));

    let explain_out = dispatcher
        .invoke(
            CAP_DB_EXPLAIN,
            json!({"sql": "SELECT * FROM orders WHERE id = 1"}),
            req(human(), Some(conn_ref)),
        )
        .await
        .unwrap();
    assert_eq!(explain_out.output.kind(), ResultKind::Text);

    // 5) 人工在生产库提交写 SQL（L2 有界写）→ 触发只读 EXPLAIN 预览 → 批准后命中 v0.1-alpha 写门控安全拒绝
    let mut desktop = dispatcher.register_desktop_approver();
    let d_approve = Arc::clone(&dispatcher);
    let approve_task = tokio::spawn(async move {
        let card = desktop
            .next_request()
            .await
            .expect("收到生产写 SQL 确认卡片");
        assert_eq!(card.environment, Environment::Prod);
        assert_eq!(card.assessment.level(), RiskLevel::L2);
        let preview = card
            .preview
            .as_ref()
            .expect("写 SQL 应生成只读 EXPLAIN 估算预览");
        assert!(preview.summary.contains("EXPLAIN"));

        d_approve
            .resolve_approval(
                card.invocation_id,
                ApprovalAction::Approve {
                    approver: "human:desktop-1".into(),
                    params_hash: card.params_hash,
                    confirmed_connection_name: None,
                },
            )
            .unwrap();
    });

    let write_err = dispatcher
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": "UPDATE users SET status = 0 WHERE id = 1"}),
            req(human(), Some(conn_ref)),
        )
        .await
        .expect_err("v0.1-alpha 写库门控应安全拒绝执行");
    approve_task.await.unwrap();
    assert!(matches!(
        write_err,
        DispatchError::Execution(CapError::Unsupported(_))
    ));

    // 确认本地 SQLite 沙箱数据零篡改
    let check_out = dispatcher
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": "SELECT status FROM users WHERE id = 1"}),
            req(human(), Some(conn_ref)),
        )
        .await
        .unwrap();
    match check_out.output.body {
        OutputBody::Table { rows, .. } => assert_eq!(rows[0][0], json!(1)),
        other => panic!("期望 Table，实际：{other:?}"),
    }

    // 6) 校验审计记录（含 meta.set_environment）、哈希链与外部锚点全部完好
    let env_audits = dispatcher
        .search_audit(&AuditFilter {
            capability: Some(CapabilityId::new(CAP_META_SET_ENVIRONMENT).unwrap()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(env_audits.records.len(), 2);

    let chain = dispatcher.verify_audit_chain().await.unwrap();
    assert!(matches!(chain, ChainVerification::Intact { rows, .. } if rows >= 7));
    let anchor = dispatcher.export_audit_anchor().await.unwrap();
    let anchor_report = dispatcher
        .verify_audit_against_anchor(&anchor)
        .await
        .unwrap();
    assert_eq!(anchor_report.current_rows, anchor.rows);
}

// ================================================================== 初审返工加固回归测试（verifier-1 板 #50）

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct DynamicRwParams {
    write: bool,
}

/// 静态声明 `Effect::Read`，运行期按参数动态升级至 `L2` 写的测试能力（模拟 `db.query` / `redis.command`）。
struct DynamicReadWriteCap {
    spec: CapabilitySpec,
    executions: Arc<AtomicUsize>,
}

impl DynamicReadWriteCap {
    fn new(executions: Arc<AtomicUsize>) -> Self {
        Self {
            spec: CapabilitySpec {
                id: CapabilityId::new("sim.dynamic_rw").unwrap(),
                title: "动态读写测试能力".into(),
                description: "静态 Effect::Read，write=true 时动态升级至 L2".into(),
                domain: Domain::Db,
                effect: Effect::Read,
                params_schema: CapabilitySpec::schema_of::<DynamicRwParams>(),
                result_kind: ResultKind::Json,
                default_timeout: Duration::from_secs(5),
                supports_preview: false,
            },
            executions,
        }
    }
}

#[async_trait]
impl Capability for DynamicReadWriteCap {
    fn spec(&self) -> &CapabilitySpec {
        &self.spec
    }

    async fn assess(&self, _ctx: &InvokeCtx, params: &Value) -> RiskAssessment {
        let is_write = params.get("write").and_then(Value::as_bool).unwrap_or(true);
        if is_write {
            RiskAssessment::new(
                RiskLevel::L2,
                vec![RiskReason::new(RiskCode::BoundedWrite, "动态有界写")],
                ParseOutcome::Parsed,
                None,
            )
        } else {
            RiskAssessment::new(RiskLevel::L0, vec![], ParseOutcome::Parsed, None)
        }
    }

    async fn preview(&self, _ctx: &InvokeCtx, _params: &Value) -> Option<Preview> {
        None
    }

    async fn execute(&self, _ctx: &InvokeCtx, params: Value) -> Result<Output, CapError> {
        let parsed: DynamicRwParams =
            serde_json::from_value(params).map_err(|e| CapError::InvalidParams(e.to_string()))?;
        self.executions.fetch_add(1, Ordering::SeqCst);
        Ok(Output {
            body: OutputBody::Json {
                value: json!({"write": parsed.write}),
            },
            rows_affected: if parsed.write { Some(1) } else { None },
        })
    }
}

/// 回归测试 #1（verifier-1 缺陷 1）：仅持 `grant_mcp_read_only`（及普通只读特定授权）的 MCP 客户端
/// 调用静态 `Effect::Read` 但动态升档至 `≥ L2` 的写操作（真实 `db.query` UPDATE 与自定义 `sim.dynamic_rw`）
/// 在 Dev/Test/Staging 上必须被 `McpUnauthorized` 拦截并落审计 `Denied`，绝不进 `execute()` 或弹审批卡；
/// 正常 `L0`/`L1` 只读查询仍放行，且单连接显式 `grant_mcp_write_capability` 仅在指定连接上放行。
#[tokio::test]
async fn mcp_readonly_grant_blocks_dynamic_l2_write_across_envs_and_allows_reads() {
    let sandbox = TempSandbox::new();
    let db_path = sandbox.db_path("mcp-dynamic.sqlite");
    create_sample_sqlite(&db_path, 10).await;

    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig::alpha_readonly())
            .await
            .unwrap(),
    );
    let dyn_execs = Arc::new(AtomicUsize::new(0));
    dispatcher
        .register_capability(Arc::new(DynamicReadWriteCap::new(Arc::clone(&dyn_execs))))
        .unwrap();

    let dev_conn = register_sqlite_conn(&dispatcher, "mcp-dev", &db_path, Environment::Dev).await;
    let test_conn =
        register_sqlite_conn(&dispatcher, "mcp-test", &db_path, Environment::Test).await;
    let staging_conn =
        register_sqlite_conn(&dispatcher, "mcp-staging", &db_path, Environment::Staging).await;

    // 保持桌面端在线以验证 Staging 上也绝不会弹出审批卡
    let _desktop = dispatcher.register_desktop_approver();

    let ro_grant = dispatcher
        .grant_mcp_read_only("cursor", None, None, Some("全局只读".into()))
        .unwrap();
    let mcp_ro = Principal::McpClient {
        client: "cursor".into(),
        grant: ro_grant.id,
    };

    // 1) 真实 db.query 执行 L2 UPDATE：在 Dev / Test / Staging 均须直接被 McpUnauthorized 拦截
    for (env_name, conn) in [
        ("dev", dev_conn),
        ("test", test_conn),
        ("staging", staging_conn),
    ] {
        let err = dispatcher
            .invoke(
                CAP_DB_QUERY,
                json!({"sql": "UPDATE users SET status = 0 WHERE id = 1"}),
                req(mcp_ro.clone(), Some(conn)),
            )
            .await
            .expect_err("只读 MCP 授权不得执行动态 L2 写 SQL");
        assert!(
            matches!(err, DispatchError::McpUnauthorized { .. }),
            "环境 {env_name} 应返回 McpUnauthorized，实际：{err:?}"
        );
        assert_eq!(
            dispatcher.pending_approval_count(),
            0,
            "环境 {env_name} 被拦截的动态写绝不应弹出审批卡"
        );
    }

    // 审计应记录 3 条 db.query Denied 且 outcome = None（未进入 execute）
    let db_denied = dispatcher
        .search_audit(&AuditFilter {
            capability: Some(CapabilityId::new(CAP_DB_QUERY).unwrap()),
            decision: Some(AuditDecision::Denied),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(db_denied.records.len(), 3);
    for rec in &db_denied.records {
        assert_eq!(rec.event.outcome, None);
        assert_eq!(rec.event.risk_level, RiskLevel::L2);
        assert_eq!(rec.event.grant_id, Some(ro_grant.id));
    }

    // 2) 自定义静态 Effect::Read + 动态 L2 能力：只读授权与普通单连接只读授权均须拦下 write=true
    for conn in [dev_conn, test_conn, staging_conn] {
        let err = dispatcher
            .invoke(
                "sim.dynamic_rw",
                json!({"write": true}),
                req(mcp_ro.clone(), Some(conn)),
            )
            .await
            .expect_err("只读授权不得放行动态 L2 写");
        assert!(matches!(err, DispatchError::McpUnauthorized { .. }));
    }
    assert_eq!(dyn_execs.load(Ordering::SeqCst), 0);

    let ro_specific = dispatcher
        .grant_mcp_capability("cursor", Some(dev_conn), "sim.dynamic_rw", None, None)
        .unwrap();
    let mcp_ro_specific = Principal::McpClient {
        client: "cursor".into(),
        grant: ro_specific.id,
    };
    let ok_read = dispatcher
        .invoke(
            "sim.dynamic_rw",
            json!({"write": false}),
            req(mcp_ro_specific.clone(), Some(dev_conn)),
        )
        .await
        .expect("普通单连接只读授权应放行 L0 读");
    assert_eq!(ok_read.decision, AuditDecision::Allow);
    assert_eq!(dyn_execs.load(Ordering::SeqCst), 1);

    let denied_write = dispatcher
        .invoke(
            "sim.dynamic_rw",
            json!({"write": true}),
            req(mcp_ro_specific, Some(dev_conn)),
        )
        .await
        .expect_err("普通单连接只读授权不得放行动态 L2 写");
    assert!(matches!(
        denied_write,
        DispatchError::McpUnauthorized { .. }
    ));
    assert_eq!(dyn_execs.load(Ordering::SeqCst), 1);

    // 3) 显式按单连接授予写权限后，仅在该单一 dev_conn 上放行动态写，test_conn 仍被拒
    let write_grant = dispatcher
        .grant_mcp_write_capability(
            "cursor",
            dev_conn,
            "sim.dynamic_rw",
            None,
            Some("显式授予 dev 单连接动态写".into()),
        )
        .unwrap();
    let mcp_write = Principal::McpClient {
        client: "cursor".into(),
        grant: write_grant.id,
    };
    let ok_write = dispatcher
        .invoke(
            "sim.dynamic_rw",
            json!({"write": true}),
            req(mcp_write.clone(), Some(dev_conn)),
        )
        .await
        .expect("显式单连接写授权在 Dev L2 应放行");
    assert_eq!(ok_write.decision, AuditDecision::Allow);
    assert_eq!(dyn_execs.load(Ordering::SeqCst), 2);

    let cross_write = dispatcher
        .invoke(
            "sim.dynamic_rw",
            json!({"write": true}),
            req(mcp_write, Some(test_conn)),
        )
        .await
        .expect_err("显式单连接写授权不得跨连接使用");
    assert!(matches!(cross_write, DispatchError::McpUnauthorized { .. }));
    assert_eq!(dyn_execs.load(Ordering::SeqCst), 2);

    // 4) 验证只读 MCP 授权下的正常 L0 与 L1 SELECT 依然畅通
    let l0_out = dispatcher
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": "SELECT id, username FROM users WHERE id = 1"}),
            req(mcp_ro.clone(), Some(dev_conn)),
        )
        .await
        .expect("L0 SELECT 应正常放行");
    assert_eq!(l0_out.decision, AuditDecision::Allow);

    let l1_out = dispatcher
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": "SELECT * FROM orders"}),
            req(mcp_ro, Some(dev_conn)),
        )
        .await
        .expect("Dev 环境 L1 SELECT 应正常放行");
    assert_eq!(l1_out.decision, AuditDecision::Allow);
}

/// 回归测试 #2（verifier-1 缺陷 2）：`request.timeout = 80ms`、`approval_timeout = 5s`，
/// 桌面端延迟 `150ms`（超过 `request.timeout`）后批准，批准后按原始 `request.timeout` 重起执行截止时间，
/// 完整执行成功且 `InvokeOutput.invocation_id` 与审批卡片/审计记录一致；同时保留 `Duration::ZERO` 仍超时的语义。
#[tokio::test]
async fn approval_wait_exceeding_request_timeout_still_executes_with_consistent_invocation_id() {
    let sandbox = TempSandbox::new();
    let db_path = sandbox.db_path("approval-deadline.sqlite");
    create_sample_sqlite(&db_path, 5).await;

    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig {
            approval_timeout: Duration::from_secs(5),
            ..Default::default()
        })
        .await
        .unwrap(),
    );
    let prod_conn =
        register_sqlite_conn(&dispatcher, "prod-timing", &db_path, Environment::Prod).await;
    let test_conn =
        register_sqlite_conn(&dispatcher, "test-timing", &db_path, Environment::Test).await;

    let cap = ConfigurableTestCap::new("sim.fast_l3", RiskLevel::L3, false);
    let executions = Arc::clone(&cap.executions);
    dispatcher.register_capability(Arc::new(cap)).unwrap();

    // 1) 真实 db.query（Agent · Prod · L1 全表扫描需审批）：request.timeout = 80ms，审批等待 150ms 后批准
    let mut desktop = dispatcher.register_desktop_approver();
    let d_approve = Arc::clone(&dispatcher);
    let approve_task = tokio::spawn(async move {
        let card = desktop.next_request().await.expect("收到审批卡片");
        let card_id = card.invocation_id;
        tokio::time::sleep(Duration::from_millis(150)).await;
        d_approve
            .resolve_approval(
                card.invocation_id,
                ApprovalAction::Approve {
                    approver: "human:desktop-1".into(),
                    params_hash: card.params_hash,
                    confirmed_connection_name: None,
                },
            )
            .unwrap();
        card_id
    });

    let short_req = InvokeRequest {
        principal: builtin_agent(Uuid::now_v7()),
        target: Some(prod_conn),
        parent: None,
        timeout: Duration::from_millis(80),
    };
    let out = dispatcher
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": "SELECT * FROM orders"}),
            short_req,
        )
        .await
        .expect("审批耗时超过 request.timeout 时批准后仍应获得完整执行超时并执行成功");
    let card_id = approve_task.await.unwrap();

    assert_eq!(out.decision, AuditDecision::Approved);
    assert_eq!(
        out.invocation_id, card_id,
        "返回值与审批卡片 invocation_id 必须一致"
    );

    let audit_page = dispatcher
        .search_audit(&AuditFilter {
            capability: Some(CapabilityId::new(CAP_DB_QUERY).unwrap()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(audit_page.records.len(), 1);
    assert_eq!(
        audit_page.records[0].event.invocation_id, card_id,
        "审计记录与审批卡片 invocation_id 必须一致"
    );
    assert_eq!(
        audit_page.records[0].event.decision,
        AuditDecision::Approved
    );
    assert_eq!(audit_page.records[0].event.outcome, Some(Outcome::Ok));

    // 2) 保留 request.timeout == Duration::ZERO 仍按超时拒绝的语义
    let mut desktop_zero = dispatcher.register_desktop_approver();
    let d_zero = Arc::clone(&dispatcher);
    let zero_task = tokio::spawn(async move {
        let card = desktop_zero
            .next_request()
            .await
            .expect("收到零超时审批卡片");
        d_zero
            .resolve_approval(
                card.invocation_id,
                ApprovalAction::Approve {
                    approver: "human:desktop-1".into(),
                    params_hash: card.params_hash,
                    confirmed_connection_name: None,
                },
            )
            .unwrap();
    });
    let zero_err = dispatcher
        .invoke(
            "sim.fast_l3",
            json!({"label": "zero-timeout"}),
            InvokeRequest {
                principal: human(),
                target: Some(test_conn),
                parent: None,
                timeout: Duration::ZERO,
            },
        )
        .await
        .expect_err("Duration::ZERO 批准后依然必须超时");
    zero_task.await.unwrap();
    assert!(matches!(
        zero_err,
        DispatchError::Execution(CapError::Timeout)
    ));
    assert_eq!(executions.load(Ordering::SeqCst), 0);
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct MultiFieldCmdParams {
    command: String,
    workdir: String,
}

struct MultiFieldCmdCap {
    spec: CapabilitySpec,
    executions: Arc<AtomicUsize>,
}

impl MultiFieldCmdCap {
    fn new(executions: Arc<AtomicUsize>) -> Self {
        Self {
            spec: CapabilitySpec {
                id: CapabilityId::new("sim.multi_cmd").unwrap(),
                title: "带工作目录命令（测试用）".into(),
                description: "多字段审批载荷展示测试能力".into(),
                domain: Domain::Ssh,
                effect: Effect::Exec,
                params_schema: CapabilitySpec::schema_of::<MultiFieldCmdParams>(),
                result_kind: ResultKind::Text,
                default_timeout: Duration::from_secs(5),
                supports_preview: false,
            },
            executions,
        }
    }
}

#[async_trait]
impl Capability for MultiFieldCmdCap {
    fn spec(&self) -> &CapabilitySpec {
        &self.spec
    }

    async fn assess(&self, _ctx: &InvokeCtx, _params: &Value) -> RiskAssessment {
        RiskAssessment::new(
            RiskLevel::L3,
            vec![RiskReason::new(RiskCode::RecursiveDelete, "递归删除")],
            ParseOutcome::Parsed,
            None,
        )
    }

    async fn preview(&self, _ctx: &InvokeCtx, _params: &Value) -> Option<Preview> {
        None
    }

    async fn execute(&self, _ctx: &InvokeCtx, params: Value) -> Result<Output, CapError> {
        let parsed: MultiFieldCmdParams =
            serde_json::from_value(params).map_err(|e| CapError::InvalidParams(e.to_string()))?;
        self.executions.fetch_add(1, Ordering::SeqCst);
        Ok(Output {
            body: OutputBody::Text {
                text: format!("{}:{}", parsed.workdir, parsed.command),
                truncated: false,
            },
            rows_affected: None,
        })
    }
}

/// 回归测试 #3（verifier-1 缺陷 3a & 3b）：
/// - 多字段参数（`command + workdir`、`sql + max_rows`）在审批卡片 `exact_payload` 中完整保留全部字段；
/// - 审批等待窗口内若仅修改连接端点（SQLite `file_path` 或网络 `host`，连接名与环境均不变），
///   批准后执行前目标端点哈希复核必须硬拒绝，绝不执行并落审计 `Denied`。
#[tokio::test]
async fn approval_exact_payload_preserves_extra_fields_and_endpoint_tamper_is_blocked() {
    let sandbox = TempSandbox::new();
    let db_a = sandbox.db_path("endpoint-a.sqlite");
    let db_b = sandbox.db_path("endpoint-b.sqlite");
    create_sample_sqlite(&db_a, 2).await;
    create_sample_sqlite(&db_b, 2).await;

    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig::default())
            .await
            .unwrap(),
    );
    let cmd_execs = Arc::new(AtomicUsize::new(0));
    dispatcher
        .register_capability(Arc::new(MultiFieldCmdCap::new(Arc::clone(&cmd_execs))))
        .unwrap();

    let sqlite_conn =
        register_sqlite_conn(&dispatcher, "same-name-sqlite", &db_a, Environment::Prod).await;
    let ssh_record = dispatcher
        .create_connection(
            NewConnection::network("same-name-ssh", ConnectionKind::Ssh, "127.0.0.1", Some(22)),
            None,
        )
        .await
        .unwrap();
    let ssh_conn = ssh_record.connection_ref();
    dispatcher
        .set_connection_environment(&human(), ssh_conn, Environment::Test)
        .await
        .unwrap();

    // 3a + 3b(1)：多字段 sql + max_rows 审批卡片保留全部字段，且审批期改指 SQLite file_path（不改名/环境）被拦截
    let mut desktop = dispatcher.register_desktop_approver();
    let d1 = Arc::clone(&dispatcher);
    let db_b_str = db_b.to_string_lossy().into_owned();
    let t1 = tokio::spawn(async move {
        let card = desktop.next_request().await.expect("收到 SQL 审批卡");
        assert!(
            card.exact_payload.contains("SELECT * FROM orders")
                && card.exact_payload.contains("max_rows")
                && card.exact_payload.contains("999999"),
            "多字段 SQL 审批卡片不得丢弃 max_rows：{}",
            card.exact_payload
        );
        // 仅修改 file_path，连接名与环境保持完全不变
        d1.update_connection(
            sqlite_conn,
            UpdateConnection {
                file_path: Some(Some(db_b_str)),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        d1.resolve_approval(
            card.invocation_id,
            ApprovalAction::Approve {
                approver: "human:desktop-1".into(),
                params_hash: card.params_hash,
                confirmed_connection_name: None,
            },
        )
        .unwrap();
    });

    let err_sqlite = dispatcher
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": "SELECT * FROM orders", "max_rows": 999_999}),
            req(builtin_agent(Uuid::now_v7()), Some(sqlite_conn)),
        )
        .await
        .expect_err("审批期间修改 SQLite file_path 必须在执行前被目标哈希拦截");
    t1.await.unwrap();
    assert!(matches!(
        err_sqlite,
        DispatchError::ApprovalVerificationFailed { .. }
    ));

    // 3a + 3b(2)：多字段 command + workdir 审批卡片保留 workdir，且审批期改指 SSH host（不改名/环境）被拦截
    let mut desktop2 = dispatcher.register_desktop_approver();
    let d2 = Arc::clone(&dispatcher);
    let t2 = tokio::spawn(async move {
        let card = desktop2.next_request().await.expect("收到 SSH 审批卡");
        assert!(
            card.exact_payload.contains("rm -rf ./out")
                && card.exact_payload.contains("workdir")
                && card.exact_payload.contains("/etc"),
            "多字段命令审批卡片不得丢弃 workdir：{}",
            card.exact_payload
        );
        // 仅修改 host，连接名与环境保持完全不变
        d2.update_connection(
            ssh_conn,
            UpdateConnection {
                host: Some(Some("127.0.0.2".into())),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        d2.resolve_approval(
            card.invocation_id,
            ApprovalAction::Approve {
                approver: "human:desktop-1".into(),
                params_hash: card.params_hash,
                confirmed_connection_name: None,
            },
        )
        .unwrap();
    });

    let err_ssh = dispatcher
        .invoke(
            "sim.multi_cmd",
            json!({"command": "rm -rf ./out", "workdir": "/etc"}),
            req(human(), Some(ssh_conn)),
        )
        .await
        .expect_err("审批期间修改 SSH host 必须在执行前被目标哈希拦截");
    t2.await.unwrap();
    assert!(matches!(
        err_ssh,
        DispatchError::ApprovalVerificationFailed { .. }
    ));
    assert_eq!(cmd_execs.load(Ordering::SeqCst), 0, "端点被篡改绝不可执行");

    let ssh_audit = dispatcher
        .search_audit(&AuditFilter {
            capability: Some(CapabilityId::new("sim.multi_cmd").unwrap()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(ssh_audit.records.len(), 1);
    assert_eq!(ssh_audit.records[0].event.decision, AuditDecision::Denied);
    assert_eq!(ssh_audit.records[0].event.outcome, None);
}
