//! `opskeel-caps` 全面单元测试：覆盖 4 项能力的 Spec、JSON Schema、方言风险评估、
//! 自动主体 `LIMIT 500` 改写、只读 `EXPLAIN` 估算预览、`v0.1-alpha` 写执行硬门控、超时与错误边界。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use opskeel_core::{
    CapError, Capability, ConnectionRef, Domain, Effect, Environment, InvokeCtx, InvokeRequest,
    OutputBody, ParseOutcome, PreviewDetail, Principal, ResultKind, RiskAssessment, RiskCode,
    RiskLevel, RiskReason, Uuid,
};
use serde_json::{Value, json};

use crate::{
    ALPHA_WRITE_DENIED_MESSAGE, CAP_DB_EXPLAIN, CAP_DB_LIST_CONNECTIONS, CAP_DB_QUERY,
    CAP_DB_SCHEMA, ColumnSchema, ConnError, ConnectionKind, ConnectionSummary,
    DEFAULT_AUTO_LIMIT_ROWS, DatabaseSchema, DbBackend, DbCapabilitiesConfig, DbExplainCapability,
    DbListConnectionsCapability, DbQueryCapability, DbQueryConfig, DbSchemaCapability,
    ExplainFormat, ExplainPlan, IndexSchema, MAX_EXPLAIN_TIMEOUT, QueryColumn, QueryPreviewOutcome,
    QueryResult, SchemaFilter, SchemaSnapshot, SqlRiskAssessor, TableKind, TableSchema,
    db_alpha_capabilities_with_backend,
};

#[derive(Debug, Clone)]
struct RecordedQuery {
    conn: ConnectionRef,
    sql: String,
    timeout: Option<Duration>,
    max_rows: Option<usize>,
}

#[derive(Debug, Clone)]
struct RecordedExplain {
    conn: ConnectionRef,
    sql: String,
    timeout: Option<Duration>,
}

struct MockDbBackend {
    connections: Vec<ConnectionSummary>,
    engines: HashMap<Uuid, Result<DbEngine, ConnError>>,
    query_rows: Mutex<Vec<Vec<Value>>>,
    query_delay: Mutex<Option<Duration>>,
    query_err: Mutex<Option<ConnError>>,
    explain_plan: Mutex<Option<ExplainPlan>>,
    explain_delay: Mutex<Option<Duration>>,
    explain_err: Mutex<Option<ConnError>>,
    schema_snapshot: Mutex<Option<SchemaSnapshot>>,
    schema_delay: Mutex<Option<Duration>>,
    list_delay: Mutex<Option<Duration>>,
    recorded_queries: Mutex<Vec<RecordedQuery>>,
    recorded_explains: Mutex<Vec<RecordedExplain>>,
    recorded_schema_filters: Mutex<Vec<Option<SchemaFilter>>>,
}

use crate::DbEngine;

impl MockDbBackend {
    fn new(connections: Vec<ConnectionSummary>) -> Self {
        let mut engines = HashMap::new();
        for c in &connections {
            let entry = match DbEngine::from_connection_kind(c.kind) {
                Some(eng) => Ok(eng),
                None => Err(ConnError::UnsupportedKind {
                    connection_id: c.connection_ref.id,
                    kind: c.kind,
                    expected: "sqlite / mysql / postgres",
                }),
            };
            engines.insert(c.connection_ref.id, entry);
        }
        Self {
            connections,
            engines,
            query_rows: Mutex::new(Vec::new()),
            query_delay: Mutex::new(None),
            query_err: Mutex::new(None),
            explain_plan: Mutex::new(None),
            explain_delay: Mutex::new(None),
            explain_err: Mutex::new(None),
            schema_snapshot: Mutex::new(None),
            schema_delay: Mutex::new(None),
            list_delay: Mutex::new(None),
            recorded_queries: Mutex::new(Vec::new()),
            recorded_explains: Mutex::new(Vec::new()),
            recorded_schema_filters: Mutex::new(Vec::new()),
        }
    }

    fn set_query_rows(&self, rows: Vec<Vec<Value>>) {
        *self.query_rows.lock().unwrap() = rows;
    }

    fn set_explain_plan(&self, plan: ExplainPlan) {
        *self.explain_plan.lock().unwrap() = Some(plan);
    }

    fn set_explain_err(&self, err: ConnError) {
        *self.explain_err.lock().unwrap() = Some(err);
    }

    fn set_explain_delay(&self, delay: Duration) {
        *self.explain_delay.lock().unwrap() = Some(delay);
    }

    fn set_query_delay(&self, delay: Duration) {
        *self.query_delay.lock().unwrap() = Some(delay);
    }

    fn as_backend(self: &Arc<Self>) -> Arc<dyn DbBackend> {
        Arc::clone(self) as Arc<dyn DbBackend>
    }

    fn take_queries(&self) -> Vec<RecordedQuery> {
        std::mem::take(&mut *self.recorded_queries.lock().unwrap())
    }

    fn take_explains(&self) -> Vec<RecordedExplain> {
        std::mem::take(&mut *self.recorded_explains.lock().unwrap())
    }

    fn take_schema_filters(&self) -> Vec<Option<SchemaFilter>> {
        std::mem::take(&mut *self.recorded_schema_filters.lock().unwrap())
    }
}

#[async_trait]
impl DbBackend for MockDbBackend {
    async fn list_connections(&self) -> Result<Vec<ConnectionSummary>, ConnError> {
        let delay = *self.list_delay.lock().unwrap();
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
        Ok(self.connections.clone())
    }

    async fn list_db_connections(&self) -> Result<Vec<ConnectionSummary>, ConnError> {
        let delay = *self.list_delay.lock().unwrap();
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
        Ok(self
            .connections
            .iter()
            .filter(|c| DbEngine::from_connection_kind(c.kind).is_some())
            .cloned()
            .collect())
    }

    async fn connection_engine(&self, conn_ref: ConnectionRef) -> Result<DbEngine, ConnError> {
        match self.engines.get(&conn_ref.id) {
            Some(Ok(e)) => Ok(*e),
            Some(Err(err)) => Err(err.clone()),
            None => Err(ConnError::ConnectionNotFound { id: conn_ref.id }),
        }
    }

    async fn query_readonly(
        &self,
        conn_ref: ConnectionRef,
        sql: &str,
        timeout: Option<Duration>,
        max_rows: Option<usize>,
    ) -> Result<QueryResult, ConnError> {
        self.recorded_queries.lock().unwrap().push(RecordedQuery {
            conn: conn_ref,
            sql: sql.to_owned(),
            timeout,
            max_rows,
        });
        let delay = *self.query_delay.lock().unwrap();
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
        let forced_err = self.query_err.lock().unwrap().clone();
        if let Some(err) = forced_err {
            return Err(err);
        }
        let engine = self.connection_engine(conn_ref).await?;
        let all_rows = self.query_rows.lock().unwrap().clone();
        let cap = max_rows.unwrap_or(500);
        let truncated = all_rows.len() > cap;
        let rows: Vec<Vec<Value>> = all_rows.into_iter().take(cap).collect();
        let row_count = rows.len();
        Ok(QueryResult {
            engine,
            columns: vec![QueryColumn {
                name: "id".into(),
                type_name: "INTEGER".into(),
            }],
            rows,
            row_count,
            truncated,
            max_rows: cap,
            duration_ms: 1,
        })
    }

    async fn explain_readonly(
        &self,
        conn_ref: ConnectionRef,
        sql: &str,
        timeout: Option<Duration>,
    ) -> Result<ExplainPlan, ConnError> {
        self.recorded_explains
            .lock()
            .unwrap()
            .push(RecordedExplain {
                conn: conn_ref,
                sql: sql.to_owned(),
                timeout,
            });
        let delay = *self.explain_delay.lock().unwrap();
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
        let forced_err = self.explain_err.lock().unwrap().clone();
        if let Some(err) = forced_err {
            return Err(err);
        }
        let engine = self.connection_engine(conn_ref).await?;
        let preset_plan = self.explain_plan.lock().unwrap().clone();
        if let Some(plan) = preset_plan {
            return Ok(plan);
        }
        Ok(ExplainPlan {
            engine,
            explain_sql: format!("EXPLAIN {sql}"),
            format: ExplainFormat::Json,
            columns: vec![QueryColumn {
                name: "QUERY PLAN".into(),
                type_name: "JSON".into(),
            }],
            rows: vec![vec![json!({"Plan": {"Plan Rows": 42}})]],
            raw_text: "{\"Plan\":{\"Plan Rows\":42}}".into(),
            estimated_rows: Some(42),
            duration_ms: 2,
        })
    }

    async fn inspect_schema(
        &self,
        conn_ref: ConnectionRef,
        filter: Option<&SchemaFilter>,
    ) -> Result<SchemaSnapshot, ConnError> {
        self.recorded_schema_filters
            .lock()
            .unwrap()
            .push(filter.cloned());
        let delay = *self.schema_delay.lock().unwrap();
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
        let engine = self.connection_engine(conn_ref).await?;
        let preset_snap = self.schema_snapshot.lock().unwrap().clone();
        if let Some(snap) = preset_snap {
            return Ok(snap);
        }
        Ok(SchemaSnapshot {
            engine,
            databases: vec![DatabaseSchema {
                name: "main".into(),
                tables: vec![TableSchema {
                    name: "orders".into(),
                    kind: TableKind::Table,
                    columns: vec![ColumnSchema {
                        name: "id".into(),
                        data_type: "INTEGER".into(),
                        nullable: false,
                        default_value: None,
                        is_primary_key: true,
                        ordinal_position: 1,
                    }],
                    primary_key: vec!["id".into()],
                    indexes: vec![IndexSchema {
                        name: "PRIMARY".into(),
                        columns: vec!["id".into()],
                        unique: true,
                        is_primary: true,
                    }],
                }],
            }],
            duration_ms: 1,
        })
    }
}

/// 可控测试用 `SqlRiskAssessor`：记录收到的方言与 SQL，按约定规则返回可控风险评估。
struct StubSqlRiskAssessor {
    seen: Mutex<Vec<(DbEngine, String)>>,
    force_assessment: Mutex<Option<RiskAssessment>>,
}

impl StubSqlRiskAssessor {
    fn new() -> Self {
        Self {
            seen: Mutex::new(Vec::new()),
            force_assessment: Mutex::new(None),
        }
    }

    fn as_assessor(self: &Arc<Self>) -> Arc<dyn SqlRiskAssessor> {
        Arc::clone(self) as Arc<dyn SqlRiskAssessor>
    }

    fn take_seen(&self) -> Vec<(DbEngine, String)> {
        std::mem::take(&mut *self.seen.lock().unwrap())
    }
}

impl SqlRiskAssessor for StubSqlRiskAssessor {
    fn assess_sql(&self, engine: DbEngine, sql: &str) -> RiskAssessment {
        self.seen.lock().unwrap().push((engine, sql.to_owned()));
        if let Some(forced) = self.force_assessment.lock().unwrap().clone() {
            return forced;
        }
        let upper = sql.trim().to_ascii_uppercase();
        if upper.starts_with("DROP ") {
            RiskAssessment::new(
                RiskLevel::L4,
                vec![RiskReason::new(RiskCode::DropObject, "DROP 不可逆删除")],
                ParseOutcome::Parsed,
                None,
            )
        } else if upper.starts_with("ALTER ") || upper.starts_with("CREATE ") {
            RiskAssessment::new(
                RiskLevel::L3,
                vec![RiskReason::new(RiskCode::Ddl, "DDL 结构变更")],
                ParseOutcome::Parsed,
                None,
            )
        } else if upper.starts_with("UPDATE ") || upper.starts_with("DELETE ") {
            if upper.contains("WHERE") {
                RiskAssessment::new(
                    RiskLevel::L2,
                    vec![RiskReason::new(RiskCode::BoundedWrite, "带条件有界写")],
                    ParseOutcome::Parsed,
                    None,
                )
            } else {
                RiskAssessment::new(
                    RiskLevel::L3,
                    vec![RiskReason::new(RiskCode::NoWhereWrite, "无 WHERE 写")],
                    ParseOutcome::Parsed,
                    None,
                )
            }
        } else if upper.starts_with("INSERT ") {
            RiskAssessment::new(
                RiskLevel::L2,
                vec![RiskReason::new(RiskCode::BoundedWrite, "INSERT 写")],
                ParseOutcome::Parsed,
                None,
            )
        } else if upper.starts_with("SELECT")
            && !upper.contains("WHERE")
            && !upper.contains("LIMIT")
        {
            RiskAssessment::new(
                RiskLevel::L1,
                vec![RiskReason::new(RiskCode::FullTableScan, "无条件全表扫描")],
                ParseOutcome::Parsed,
                None,
            )
        } else if upper.starts_with("SELECT")
            || upper.starts_with("WITH")
            || upper.starts_with("SHOW")
            || upper.starts_with("EXPLAIN")
        {
            RiskAssessment::new(RiskLevel::L0, vec![], ParseOutcome::Parsed, None)
        } else {
            RiskAssessment::new(
                RiskLevel::L3,
                vec![RiskReason::new(RiskCode::ParseFailed, "无法解析 SQL")],
                ParseOutcome::Failed,
                None,
            )
        }
    }
}

fn sample_summary(
    name: &str,
    kind: ConnectionKind,
    env: Environment,
    hint: &str,
) -> ConnectionSummary {
    ConnectionSummary {
        connection_ref: ConnectionRef::generate(),
        name: name.into(),
        kind,
        environment: env,
        effective_environment: env.effective(),
        target_hint: Some(hint.into()),
        has_secret: kind != ConnectionKind::Sqlite,
    }
}

fn make_ctx(principal: Principal, target: Option<ConnectionRef>, timeout: Duration) -> InvokeCtx {
    InvokeCtx::from_request(
        InvokeRequest {
            principal,
            target,
            parent: None,
            timeout,
        },
        Environment::Prod,
    )
}

fn agent_principal() -> Principal {
    Principal::BuiltinAgent {
        session: Uuid::now_v7(),
        model: "test-model".into(),
    }
}

fn human_principal() -> Principal {
    Principal::Human {
        device: "desktop-1".into(),
    }
}

#[test]
fn smoke_crate_identity() {
    assert_eq!(super::CRATE_NAME, "opskeel-caps");
    let expected: &[&str] = &["opskeel-core", "opskeel-conn"];
    assert_eq!(super::INTERNAL_DEPS, expected);
}

#[test]
fn alpha_specs_and_json_schemas_are_complete_and_strict() {
    let backend = Arc::new(MockDbBackend::new(vec![]));
    let assessor = Arc::new(StubSqlRiskAssessor::new());
    let caps =
        db_alpha_capabilities_with_backend(backend, assessor, DbCapabilitiesConfig::default());
    assert_eq!(caps.len(), 4);

    let ids: Vec<&str> = caps.iter().map(|c| c.spec().id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            CAP_DB_LIST_CONNECTIONS,
            CAP_DB_SCHEMA,
            CAP_DB_EXPLAIN,
            CAP_DB_QUERY,
        ]
    );

    for cap in &caps {
        let spec = cap.spec();
        assert_eq!(spec.domain, Domain::Db);
        assert_eq!(spec.effect, Effect::Read);
        assert!(!spec.title.is_empty());
        assert!(!spec.description.is_empty());

        let schema_val = serde_json::to_value(&spec.params_schema).unwrap();
        assert_eq!(
            schema_val["type"], "object",
            "{} schema 顶层应为 object",
            spec.id
        );
        assert_eq!(
            schema_val["additionalProperties"], false,
            "{} schema 应拒绝未知字段",
            spec.id
        );
    }

    // 逐项核对结果形态、preview 支持与关键 Schema 字段
    assert_eq!(caps[0].spec().result_kind, ResultKind::Json);
    assert!(!caps[0].spec().supports_preview);
    let list_schema = serde_json::to_value(&caps[0].spec().params_schema).unwrap();
    assert!(list_schema["properties"]["include_non_db"].is_object());
    assert!(list_schema["properties"]["environment"].is_object());
    assert!(list_schema["properties"]["kind"].is_object());

    assert_eq!(caps[1].spec().result_kind, ResultKind::Json);
    assert!(!caps[1].spec().supports_preview);
    let schema_schema = serde_json::to_value(&caps[1].spec().params_schema).unwrap();
    assert!(schema_schema["properties"]["database"].is_object());
    assert!(schema_schema["properties"]["table_pattern"].is_object());
    assert!(schema_schema["properties"]["include_views"].is_object());
    assert!(schema_schema["properties"]["include_system_schemas"].is_object());

    assert_eq!(caps[2].spec().result_kind, ResultKind::Text);
    assert!(!caps[2].spec().supports_preview);
    assert_eq!(caps[2].spec().default_timeout, MAX_EXPLAIN_TIMEOUT);
    let explain_schema = serde_json::to_value(&caps[2].spec().params_schema).unwrap();
    assert!(explain_schema["properties"]["sql"].is_object());
    assert!(explain_schema["properties"]["timeout_ms"].is_object());
    assert!(
        explain_schema["required"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "sql")
    );

    assert_eq!(caps[3].spec().result_kind, ResultKind::Table);
    assert!(caps[3].spec().supports_preview);
    let query_schema = serde_json::to_value(&caps[3].spec().params_schema).unwrap();
    assert!(query_schema["properties"]["sql"].is_object());
    assert!(query_schema["properties"]["max_rows"].is_object());
    assert!(query_schema["properties"]["timeout_ms"].is_object());
    assert!(
        query_schema["required"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "sql")
    );
}

#[tokio::test]
async fn list_connections_filters_safely_and_never_exposes_credentials() {
    let pg_prod = sample_summary(
        "orders-prod",
        ConnectionKind::Postgres,
        Environment::Prod,
        "127.0.0.1:5432",
    );
    let sqlite_unk = sample_summary(
        "local-unknown",
        ConnectionKind::Sqlite,
        Environment::Unknown,
        "/tmp/local.db",
    );
    let mysql_dev = sample_summary(
        "shop-dev",
        ConnectionKind::Mysql,
        Environment::Dev,
        "127.0.0.1:3306",
    );
    let redis_dev = sample_summary(
        "cache-dev",
        ConnectionKind::Redis,
        Environment::Dev,
        "127.0.0.1:6379",
    );
    let backend = Arc::new(MockDbBackend::new(vec![
        pg_prod, sqlite_unk, mysql_dev, redis_dev,
    ]));
    let cap = DbListConnectionsCapability::new(backend);
    let ctx = make_ctx(agent_principal(), None, Duration::from_secs(5));

    // 默认仅列出关系型数据库连接（排除 Redis）
    let out = cap.execute(&ctx, json!({})).await.unwrap();
    assert_eq!(out.kind(), ResultKind::Json);
    let OutputBody::Json { value } = out.body else {
        panic!("expected json");
    };
    assert_eq!(value["count"], 3);
    let text = value.to_string();
    assert!(!text.contains("password"));
    assert!(!text.contains("token"));

    // environment: prod 应包含 Prod 与 Unknown（生效环境均为 Prod）
    let prod_out = cap
        .execute(&ctx, json!({"environment": "prod"}))
        .await
        .unwrap();
    let OutputBody::Json { value: prod_val } = prod_out.body else {
        panic!("expected json");
    };
    assert_eq!(prod_val["count"], 2);

    // environment: unknown 仅匹配原始未标注连接
    let unk_out = cap
        .execute(&ctx, json!({"environment": "unknown"}))
        .await
        .unwrap();
    let OutputBody::Json { value: unk_val } = unk_out.body else {
        panic!("expected json");
    };
    assert_eq!(unk_val["count"], 1);
    assert_eq!(unk_val["connections"][0]["name"], "local-unknown");

    // 显式按 kind: redis 过滤可返回非关系型连接
    let redis_out = cap.execute(&ctx, json!({"kind": "redis"})).await.unwrap();
    let OutputBody::Json { value: redis_val } = redis_out.body else {
        panic!("expected json");
    };
    assert_eq!(redis_val["count"], 1);
    assert_eq!(redis_val["connections"][0]["name"], "cache-dev");

    // 非法未知字段：assess 返回 >= L3 + ParseFailed，execute 报 InvalidParams
    let bad = json!({"unknown_key": true});
    let assess = cap.assess(&ctx, &bad).await;
    assert_eq!(assess.parsed(), ParseOutcome::Failed);
    assert!(assess.level() >= RiskLevel::L3);
    assert!(matches!(
        cap.execute(&ctx, bad).await,
        Err(CapError::InvalidParams(_))
    ));
}

#[tokio::test]
async fn schema_capability_validates_target_filters_and_errors() {
    let pg = sample_summary(
        "orders-pg",
        ConnectionKind::Postgres,
        Environment::Dev,
        "127.0.0.1:5432",
    );
    let ssh = sample_summary(
        "web-ssh",
        ConnectionKind::Ssh,
        Environment::Dev,
        "127.0.0.1:22",
    );
    let pg_ref = pg.connection_ref;
    let ssh_ref = ssh.connection_ref;

    let backend = Arc::new(MockDbBackend::new(vec![pg, ssh]));
    let cap = DbSchemaCapability::new(backend.as_backend());

    let ctx_pg = make_ctx(agent_principal(), Some(pg_ref), Duration::from_secs(5));
    assert_eq!(cap.assess(&ctx_pg, &json!({})).await.level(), RiskLevel::L0);

    let out = cap
        .execute(
            &ctx_pg,
            json!({
                "database": "public",
                "table_pattern": "ord*",
                "include_views": false,
                "include_system_schemas": false
            }),
        )
        .await
        .unwrap();
    assert_eq!(out.kind(), ResultKind::Json);
    let filters = backend.take_schema_filters();
    assert_eq!(filters.len(), 1);
    let f = filters[0].as_ref().unwrap();
    assert_eq!(f.database.as_deref(), Some("public"));
    assert_eq!(f.table_pattern.as_deref(), Some("ord*"));
    assert!(!f.include_views);

    // 缺失 target / 非关系型连接 / 空白过滤字段 → assess 均 >= L3 + ParseFailed
    let ctx_no_target = make_ctx(agent_principal(), None, Duration::from_secs(5));
    assert_eq!(
        cap.assess(&ctx_no_target, &json!({})).await.parsed(),
        ParseOutcome::Failed
    );
    assert!(matches!(
        cap.execute(&ctx_no_target, json!({})).await,
        Err(CapError::InvalidParams(_))
    ));

    let ctx_ssh = make_ctx(agent_principal(), Some(ssh_ref), Duration::from_secs(5));
    assert_eq!(
        cap.assess(&ctx_ssh, &json!({})).await.parsed(),
        ParseOutcome::Failed
    );
    assert!(matches!(
        cap.execute(&ctx_ssh, json!({})).await,
        Err(CapError::Unsupported(_))
    ));

    assert!(matches!(
        cap.execute(&ctx_pg, json!({"database": "   "})).await,
        Err(CapError::InvalidParams(_))
    ));
}

#[tokio::test]
async fn explain_capability_clamps_timeout_and_blocks_analyze() {
    let pg = sample_summary(
        "pg-prod",
        ConnectionKind::Postgres,
        Environment::Prod,
        "127.0.0.1:5432",
    );
    let pg_ref = pg.connection_ref;
    let backend = Arc::new(MockDbBackend::new(vec![pg]));
    let assessor = Arc::new(StubSqlRiskAssessor::new());
    let cap = DbExplainCapability::new(backend.as_backend(), assessor);
    let ctx = make_ctx(agent_principal(), Some(pg_ref), Duration::from_secs(30));

    // 正常只读 EXPLAIN：L0，且 timeout_ms=60000 被强钳制 ≤ 5000ms
    let params = json!({"sql": "SELECT * FROM orders WHERE id = 1", "timeout_ms": 60_000});
    assert_eq!(cap.assess(&ctx, &params).await.level(), RiskLevel::L0);
    let out = cap.execute(&ctx, params).await.unwrap();
    assert_eq!(out.kind(), ResultKind::Text);
    let OutputBody::Text { text, truncated } = out.body else {
        panic!("expected text");
    };
    assert!(!truncated);
    assert!(text.contains("估算行数: 42"));
    let explains = backend.take_explains();
    assert_eq!(explains.len(), 1);
    assert_eq!(explains[0].conn, pg_ref);
    assert_eq!(explains[0].sql, "SELECT * FROM orders WHERE id = 1");
    assert_eq!(explains[0].timeout, Some(MAX_EXPLAIN_TIMEOUT));

    // EXPLAIN ANALYZE / 多语句：assess >= L3，execute 直接拒绝且绝不调用后端
    for bad_sql in [
        "EXPLAIN ANALYZE DELETE FROM orders",
        "EXPLAIN (ANALYZE true) UPDATE orders SET status = 0",
        "EXPLAIN FORMAT=ANALYZE DELETE FROM orders",
        "EXPLAIN ANALYSE SELECT 1",
        "SELECT 1; DROP TABLE orders",
    ] {
        let p = json!({"sql": bad_sql});
        let a = cap.assess(&ctx, &p).await;
        assert!(a.level() >= RiskLevel::L3, "{bad_sql} 应抬升到 ≥ L3");
        assert!(
            matches!(cap.execute(&ctx, p).await, Err(CapError::InvalidParams(_))),
            "{bad_sql} 应在 execute 被拒绝"
        );
    }
    assert!(backend.take_explains().is_empty());
}

#[tokio::test]
async fn query_auto_limit_applies_to_all_automated_principals_but_not_human() {
    let pg = sample_summary(
        "pg-prod",
        ConnectionKind::Postgres,
        Environment::Prod,
        "127.0.0.1:5432",
    );
    let pg_ref = pg.connection_ref;
    let backend = Arc::new(MockDbBackend::new(vec![pg]));
    // 准备 600 行数据验证 500 行截断标记
    let rows_600: Vec<Vec<Value>> = (1..=600).map(|i| vec![json!(i)]).collect();
    backend.set_query_rows(rows_600);

    let assessor = Arc::new(StubSqlRiskAssessor::new());
    let cap = DbQueryCapability::new(backend.as_backend(), assessor, DbQueryConfig::default());
    assert_eq!(cap.config().auto_limit_rows, DEFAULT_AUTO_LIMIT_ROWS);

    // 全部自动主体（含 CLI tty=true）发起无 LIMIT SELECT 均自动附加 LIMIT 501 且截断为 500 行并标 truncated=true
    let automated_principals = [
        agent_principal(),
        Principal::AcpAgent {
            session: Uuid::now_v7(),
            agent: "codex".into(),
        },
        Principal::McpClient {
            client: "cursor".into(),
            grant: Uuid::now_v7(),
        },
        Principal::Cli { tty: true },
        Principal::Cli { tty: false },
    ];

    for principal in automated_principals {
        let ctx = make_ctx(principal.clone(), Some(pg_ref), Duration::from_secs(10));
        let out = cap
            .execute(&ctx, json!({"sql": "SELECT * FROM orders"}))
            .await
            .unwrap();
        let OutputBody::Table {
            rows, truncated, ..
        } = out.body
        else {
            panic!("expected table");
        };
        assert_eq!(rows.len(), 500, "{principal:?} 应被限制在 500 行");
        assert!(
            truncated,
            "{principal:?} 超过 500 行必须标记 truncated=true"
        );
    }

    let queries = backend.take_queries();
    assert_eq!(queries.len(), 5);
    for q in &queries {
        assert_eq!(q.conn, pg_ref);
        assert_eq!(q.sql, "SELECT * FROM orders\nLIMIT 501");
        assert!(q.timeout.is_some_and(|t| t <= Duration::from_secs(10)));
        assert_eq!(q.max_rows, Some(500));
    }

    // 人工主体（Principal::Human）不改写 SQL，且显式 max_rows=600 可拿满 600 行且不截断
    let human_ctx = make_ctx(human_principal(), Some(pg_ref), Duration::from_secs(10));
    let human_out = cap
        .execute(
            &human_ctx,
            json!({"sql": "SELECT * FROM orders", "max_rows": 600}),
        )
        .await
        .unwrap();
    let OutputBody::Table {
        rows: human_rows,
        truncated: human_truncated,
        ..
    } = human_out.body
    else {
        panic!("expected table");
    };
    assert_eq!(human_rows.len(), 600);
    assert!(!human_truncated);
    let human_queries = backend.take_queries();
    assert_eq!(human_queries[0].sql, "SELECT * FROM orders");
    assert_eq!(human_queries[0].max_rows, Some(600));

    // 自动主体传 max_rows=20 时进一步收紧为 LIMIT 21 + max_rows=20；传 max_rows=2000 仍钳制在 500
    let agent_ctx = make_ctx(agent_principal(), Some(pg_ref), Duration::from_secs(10));
    let small_out = cap
        .execute(
            &agent_ctx,
            json!({"sql": "SELECT * FROM orders", "max_rows": 20}),
        )
        .await
        .unwrap();
    let OutputBody::Table {
        rows: small_rows,
        truncated: small_truncated,
        ..
    } = small_out.body
    else {
        panic!("expected table");
    };
    assert_eq!(small_rows.len(), 20);
    assert!(small_truncated);

    let clamped_out = cap
        .execute(
            &agent_ctx,
            json!({"sql": "SELECT * FROM orders", "max_rows": 2000}),
        )
        .await
        .unwrap();
    let OutputBody::Table {
        rows: clamped_rows,
        truncated: clamped_truncated,
        ..
    } = clamped_out.body
    else {
        panic!("expected table");
    };
    assert_eq!(clamped_rows.len(), 500);
    assert!(clamped_truncated);

    let qs = backend.take_queries();
    assert_eq!(qs[0].sql, "SELECT * FROM orders\nLIMIT 21");
    assert_eq!(qs[0].max_rows, Some(20));
    assert_eq!(qs[1].sql, "SELECT * FROM orders\nLIMIT 501");
    assert_eq!(qs[1].max_rows, Some(500));
}

#[tokio::test]
async fn query_assess_uses_real_connection_dialect_and_fail_safe_floor() {
    let mysql = sample_summary(
        "mysql-dev",
        ConnectionKind::Mysql,
        Environment::Dev,
        "127.0.0.1:3306",
    );
    let mysql_ref = mysql.connection_ref;
    let backend = Arc::new(MockDbBackend::new(vec![mysql]));
    let assessor = Arc::new(StubSqlRiskAssessor::new());
    let cap = DbQueryCapability::new(
        backend.as_backend(),
        assessor.as_assessor(),
        DbQueryConfig::default(),
    );

    let ctx = make_ctx(agent_principal(), Some(mysql_ref), Duration::from_secs(10));
    let a = cap
        .assess(
            &ctx,
            &json!({"sql": "UPDATE orders SET status = 0 WHERE id = 1"}),
        )
        .await;
    assert_eq!(a.level(), RiskLevel::L2);
    let seen = assessor.take_seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, DbEngine::Mysql);

    // 缺失连接 / 非法参数 / 未闭合块注释 → 安全侧 >= L3
    let missing_ctx = make_ctx(
        agent_principal(),
        Some(ConnectionRef::generate()),
        Duration::from_secs(5),
    );
    let missing_a = cap.assess(&missing_ctx, &json!({"sql": "SELECT 1"})).await;
    assert_eq!(missing_a.parsed(), ParseOutcome::Failed);
    assert!(missing_a.level() >= RiskLevel::L3);
    assert!(
        missing_a
            .reasons()
            .iter()
            .any(|r| r.code() == RiskCode::ParseFailed)
    );

    let bad_comment = cap
        .assess(&ctx, &json!({"sql": "SELECT 1 /* unclosed"}))
        .await;
    assert!(bad_comment.level() >= RiskLevel::L3);

    let mysql_exec_comment = cap
        .assess(&ctx, &json!({"sql": "SELECT /*!50000 1 */"}))
        .await;
    assert!(mysql_exec_comment.level() >= RiskLevel::L3);
}

#[tokio::test]
async fn query_preview_estimates_via_readonly_explain_and_handles_unavailable_or_timeout() {
    let pg = sample_summary(
        "pg-prod",
        ConnectionKind::Postgres,
        Environment::Prod,
        "127.0.0.1:5432",
    );
    let pg_ref = pg.connection_ref;
    let backend = Arc::new(MockDbBackend::new(vec![pg]));
    let assessor = Arc::new(StubSqlRiskAssessor::new());
    let cap = DbQueryCapability::new(
        backend.as_backend(),
        assessor,
        DbQueryConfig {
            auto_limit_rows: 500,
            default_timeout: Duration::from_secs(30),
            // 超过 5 秒的配置必须被自动钳制到 5 秒
            preview_timeout: Duration::from_secs(60),
            ..Default::default()
        },
    );
    assert_eq!(cap.config().preview_timeout, MAX_EXPLAIN_TIMEOUT);

    let ctx = make_ctx(human_principal(), Some(pg_ref), Duration::from_secs(30));

    // 1. 写语句成功通过只读 EXPLAIN 估算影响行数（绝不调用 query_readonly）
    let update_params = json!({"sql": "UPDATE orders SET status = 0 WHERE id = 42"});
    let preview = cap.preview(&ctx, &update_params).await.expect("应返回预览");
    assert_eq!(preview.affected, Some(42));
    assert!(preview.summary.contains("42"));
    let PreviewDetail::Text { text } = &preview.detail else {
        panic!("expected text detail");
    };
    assert!(text.contains("UPDATE orders SET status = 0 WHERE id = 42"));
    assert!(backend.take_queries().is_empty());
    let explains = backend.take_explains();
    assert_eq!(explains.len(), 1);
    assert_eq!(explains[0].conn, pg_ref);
    assert_eq!(
        explains[0].sql,
        "UPDATE orders SET status = 0 WHERE id = 42"
    );
    assert_eq!(explains[0].timeout, Some(MAX_EXPLAIN_TIMEOUT));

    // 1b. 含标准标量函数 REPLACE(...) 的只读 SELECT 经 preview() 应走只读查询估算，绝不误判为写操作
    let replace_preview = cap
        .preview(
            &ctx,
            &json!({"sql": "SELECT REPLACE(name, 'a', 'b') FROM orders WHERE id = 1"}),
        )
        .await
        .expect("只读 REPLACE(...) 查询应正常预览");
    assert!(
        replace_preview.summary.contains("查询扫描"),
        "REPLACE(...) 不应被误判为写操作预览：{}",
        replace_preview.summary
    );
    let _ = backend.take_explains();

    // 2. DDL 语句不支持只读 EXPLAIN 估算 → preview 返回 None，preview_detailed 标「无法预览」
    let ddl_params = json!({"sql": "ALTER TABLE orders ADD COLUMN note TEXT"});
    assert!(cap.preview(&ctx, &ddl_params).await.is_none());
    let ddl_outcome = cap.preview_detailed(&ctx, &ddl_params).await;
    match ddl_outcome {
        QueryPreviewOutcome::Unavailable { reason, timed_out } => {
            assert!(reason.contains("无法预览"));
            assert!(!timed_out);
        }
        QueryPreviewOutcome::Estimated { .. } | QueryPreviewOutcome::Transactional { .. } => {
            panic!("DDL 不应返回估算或试跑成功")
        }
    }

    // 3. EXPLAIN 执行失败 → 返回「无法预览」
    backend.set_explain_err(ConnError::QueryFailed {
        engine: DbEngine::Postgres,
        code: Some("42P01".into()),
        detail: "relation does not exist".into(),
    });
    assert!(cap.preview(&ctx, &update_params).await.is_none());
    let err_outcome = cap.preview_detailed(&ctx, &update_params).await;
    assert!(matches!(
        err_outcome,
        QueryPreviewOutcome::Unavailable {
            ref reason,
            timed_out: false
        } if reason.contains("无法预览")
    ));

    // 4. EXPLAIN 超时 → 返回「无法预览」且 timed_out = true
    *backend.explain_err.lock().unwrap() = None;
    backend.set_explain_delay(Duration::from_millis(600));
    let fast_cap = DbQueryCapability::new(
        backend.as_backend(),
        Arc::new(StubSqlRiskAssessor::new()),
        DbQueryConfig {
            preview_timeout: Duration::from_millis(40),
            ..Default::default()
        },
    );
    let timeout_outcome = fast_cap.preview_detailed(&ctx, &update_params).await;
    assert!(matches!(
        timeout_outcome,
        QueryPreviewOutcome::Unavailable {
            ref reason,
            timed_out: true
        } if reason.contains("无法预览")
    ));
    assert!(fast_cap.preview(&ctx, &update_params).await.is_none());

    // 5. 空计划且无估算行数 → 视为「无法预览」
    *backend.explain_delay.lock().unwrap() = None;
    backend.set_explain_plan(ExplainPlan {
        engine: DbEngine::Sqlite,
        explain_sql: "EXPLAIN QUERY PLAN UPDATE t SET a = 1".into(),
        format: ExplainFormat::Table,
        columns: vec![],
        rows: vec![],
        raw_text: "   ".into(),
        estimated_rows: None,
        duration_ms: 1,
    });
    assert!(cap.preview(&ctx, &update_params).await.is_none());
}

#[tokio::test]
async fn query_alpha_write_gate_blocks_all_writes_and_unsafe_statements() {
    let pg = sample_summary(
        "pg-dev",
        ConnectionKind::Postgres,
        Environment::Dev,
        "127.0.0.1:5432",
    );
    let pg_ref = pg.connection_ref;
    let backend = Arc::new(MockDbBackend::new(vec![pg]));
    let assessor = Arc::new(StubSqlRiskAssessor::new());
    let cap = DbQueryCapability::new(
        backend.as_backend(),
        assessor.as_assessor(),
        DbQueryConfig::default(),
    );
    let ctx = make_ctx(human_principal(), Some(pg_ref), Duration::from_secs(10));

    let blocked_sqls = [
        "INSERT INTO orders (id) VALUES (1)",
        "UPDATE orders SET status = 0 WHERE id = 1",
        "DELETE FROM orders WHERE id = 1",
        "DELETE FROM orders",
        "ALTER TABLE orders ADD COLUMN x INT",
        "DROP TABLE orders",
        "TRUNCATE TABLE orders",
        "GRANT ALL ON orders TO bob",
        "SET TRANSACTION READ WRITE",
        "PRAGMA query_only = OFF",
        "SELECT * FROM orders FOR UPDATE",
        "SELECT * FROM orders INTO OUTFILE '/tmp/x'",
        "WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d",
        "EXPLAIN ANALYZE DELETE FROM orders",
        "SELECT 1; DELETE FROM orders",
    ];

    for sql in blocked_sqls {
        let err = cap
            .execute(&ctx, json!({"sql": sql}))
            .await
            .expect_err(&format!("{sql} 必须被 alpha 写门控拒绝"));
        match err {
            CapError::Unsupported(msg) => {
                assert!(
                    msg.contains(ALPHA_WRITE_DENIED_MESSAGE),
                    "{sql} 错误消息缺少 alpha 拒写提示：{msg}"
                );
            }
            other => panic!("{sql} 期望 CapError::Unsupported，实得：{other:?}"),
        }
    }

    // 即使词法上是 SELECT，只要注入的风险评估器判为 L2+（如带写副作用的数据库函数 nextval），也必须拒绝执行
    *assessor.force_assessment.lock().unwrap() = Some(RiskAssessment::new(
        RiskLevel::L2,
        vec![RiskReason::new(RiskCode::BoundedWrite, "修改序列值")],
        ParseOutcome::Parsed,
        None,
    ));
    let fn_err = cap
        .execute(&ctx, json!({"sql": "SELECT nextval('orders_id_seq')"}))
        .await
        .expect_err("高风险函数调用必须被 alpha 门控拒绝");
    assert!(matches!(
        fn_err,
        CapError::Unsupported(ref msg) if msg.contains(ALPHA_WRITE_DENIED_MESSAGE)
    ));

    // 以上全部被门控拦截的调用均未触达底层 query_readonly
    assert!(backend.take_queries().is_empty());
}

#[tokio::test]
async fn query_respects_context_deadline_and_timeout_boundaries() {
    let pg = sample_summary(
        "pg-dev",
        ConnectionKind::Postgres,
        Environment::Dev,
        "127.0.0.1:5432",
    );
    let pg_ref = pg.connection_ref;
    let backend = Arc::new(MockDbBackend::new(vec![pg]));
    backend.set_query_delay(Duration::from_millis(600));

    let cap = DbQueryCapability::new(
        backend.as_backend(),
        Arc::new(StubSqlRiskAssessor::new()),
        DbQueryConfig::default(),
    );

    // 已过期的调用上下文：直接报 Timeout 且不触发后端查询
    let expired_ctx = make_ctx(human_principal(), Some(pg_ref), Duration::ZERO);
    assert_eq!(
        cap.execute(&expired_ctx, json!({"sql": "SELECT 1"})).await,
        Err(CapError::Timeout)
    );
    assert!(backend.take_queries().is_empty());

    // 短超时参数触发外层 Timeout
    let live_ctx = make_ctx(human_principal(), Some(pg_ref), Duration::from_secs(5));
    let res = cap
        .execute(&live_ctx, json!({"sql": "SELECT 1", "timeout_ms": 30}))
        .await;
    assert_eq!(res, Err(CapError::Timeout));
}
