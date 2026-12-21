//! `opskeel-caps` 本地 SQLite 端到端集成测试（零外部依赖，真实经 `DbConnectionManager` + `SQLITE_OPEN_READONLY` 执行）。
//!
//! 覆盖：
//! - 经 `DbConnectionManager::from_local_sqlite` + `db_alpha_capabilities` / `register_db_alpha_capabilities`
//!   完整串联全部 4 项 `v0.1-alpha` 数据库能力；
//! - `db.list_connections` 安全连接摘要与环境筛选（不含凭据）；
//! - `db.schema` 探测真实 SQLite 表、视图、列、单主键、复合主键、唯一/普通索引与过滤条件；
//! - `db.explain` 真实 SQLite `EXPLAIN QUERY PLAN` 与写语句只读计划零副作用；
//! - `db.query` 自动主体（`BuiltinAgent` / `McpClient` / `Cli`）对 620 行大表无 `LIMIT` `SELECT`
//!   自动附加 `LIMIT 500` 截断标记（契约 §6.4、用例 #3）、恰好 500 行不误报截断、自定义限行与人工放行；
//! - `db.query` 场景 C4 写语句全链路：`assess`（L2/L3/L4）→ `preview`（只读 `EXPLAIN` 计划或 DDL 无法预览）
//!   → `execute`（`v0.1-alpha` 写执行硬门控拒绝且数据库数据毫发无损）；
//! - 真实 SQLite 递归 CTE 超时真中断与连接池恢复，以及 `:memory:` / `file:` URI 路径安全拦截。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use opskeel_caps::{
    ALPHA_WRITE_DENIED_MESSAGE, CAP_DB_EXPLAIN, CAP_DB_LIST_CONNECTIONS, CAP_DB_QUERY,
    CAP_DB_SCHEMA, DbBackend, DbCapabilitiesConfig, DbConnectionManager, DbEngine, DbPoolConfig,
    DbQueryCapability, DbQueryConfig, LocalSqliteEntry, QueryPreviewOutcome, SqlRiskAssessor,
    db_alpha_capabilities, register_db_alpha_capabilities,
};
use opskeel_core::{
    CapError, Capability, ConnectionRef, Environment, InvokeCtx, InvokeRequest, OutputBody,
    ParseOutcome, PreviewDetail, Principal, ResultKind, RiskAssessment, RiskCode, RiskLevel,
    RiskReason, Uuid,
};
use serde_json::json;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

struct TempDirGuard {
    dir: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("opskeel-caps-{prefix}-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self { dir }
    }

    fn db_path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// 初始化本地临时 SQLite 测试数据库：
/// - `orders` 表 620 行（用于验证自动主体 `LIMIT 500` 注入与精确截断）；
/// - `users` 表含主键、唯一约束与普通索引；
/// - `order_items` 表含复合主键与复合索引；
/// - `active_orders` 视图。
async fn seed_sqlite_fixture(path: &Path) {
    let opts = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .expect("open writable sqlite fixture");

    let ddls = [
        "CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            role TEXT NOT NULL DEFAULT 'member'
        )",
        "CREATE INDEX idx_users_role ON users(role)",
        "CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL,
            amount_cents INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'paid'
        )",
        "CREATE INDEX idx_orders_status ON orders(status)",
        "CREATE TABLE order_items (
            order_id INTEGER NOT NULL,
            line_no INTEGER NOT NULL,
            sku TEXT NOT NULL,
            qty INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY (order_id, line_no)
        )",
        "CREATE INDEX idx_order_items_sku ON order_items(sku, qty)",
        "CREATE VIEW active_orders AS SELECT id, user_id, amount_cents FROM orders WHERE status = 'paid'",
    ];

    for ddl in ddls {
        sqlx::query(ddl)
            .execute(&pool)
            .await
            .expect("execute fixture ddl");
    }

    sqlx::query(
        "INSERT INTO users (id, username, role) VALUES \
         (1, 'alice', 'admin'), (2, 'bob', 'member'), (3, 'carol', 'member')",
    )
    .execute(&pool)
    .await
    .expect("seed users");

    // 事务内批量插入 620 条订单记录，保证集成测试毫秒级完成。
    let mut tx = pool.begin().await.expect("begin seed tx");
    for id in 1..=620_i64 {
        let user_id = (id % 3) + 1;
        let amount_cents = id * 100;
        let status = if id % 10 == 0 { "refunded" } else { "paid" };
        sqlx::query(
            "INSERT INTO orders (id, user_id, amount_cents, status) VALUES (?1, ?2, ?3, ?4)",
        )
        .bind(id)
        .bind(user_id)
        .bind(amount_cents)
        .bind(status)
        .execute(&mut *tx)
        .await
        .expect("seed order row");
    }
    sqlx::query(
        "INSERT INTO order_items (order_id, line_no, sku, qty) VALUES \
         (1, 1, 'SKU-A', 2), (1, 2, 'SKU-B', 1), (2, 1, 'SKU-C', 4)",
    )
    .execute(&mut *tx)
    .await
    .expect("seed order_items");
    tx.commit().await.expect("commit seed tx");
    pool.close().await;
}

/// 集成测试用的轻量方言感知 SQL 风险评估器（不依赖 `opskeel-risk`，遵守 `xtask check-deps`）。
struct TestSqlRiskAssessor;

impl SqlRiskAssessor for TestSqlRiskAssessor {
    fn assess_sql(&self, _engine: DbEngine, sql: &str) -> RiskAssessment {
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
                    vec![RiskReason::new(RiskCode::BoundedWrite, "带条件写操作")],
                    ParseOutcome::Parsed,
                    None,
                )
            } else {
                RiskAssessment::new(
                    RiskLevel::L3,
                    vec![RiskReason::new(RiskCode::NoWhereWrite, "无 WHERE 写操作")],
                    ParseOutcome::Parsed,
                    None,
                )
            }
        } else if upper.starts_with("INSERT ") {
            RiskAssessment::new(
                RiskLevel::L2,
                vec![RiskReason::new(RiskCode::BoundedWrite, "INSERT 写入")],
                ParseOutcome::Parsed,
                None,
            )
        } else if upper.starts_with("SELECT")
            && !upper.contains("WHERE")
            && !upper.contains("LIMIT")
        {
            RiskAssessment::new(
                RiskLevel::L1,
                vec![RiskReason::new(RiskCode::FullTableScan, "全表扫描查询")],
                ParseOutcome::Parsed,
                None,
            )
        } else if upper.starts_with("SELECT")
            || upper.starts_with("WITH")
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

fn make_ctx(
    principal: Principal,
    target: Option<ConnectionRef>,
    env: Environment,
    timeout: Duration,
) -> InvokeCtx {
    InvokeCtx::from_request(
        InvokeRequest {
            principal,
            target,
            parent: None,
            timeout,
        },
        env,
    )
}

#[tokio::test]
async fn sqlite_e2e_all_four_alpha_capabilities_and_register_helper() {
    let guard = TempDirGuard::new("all-four");
    let db_path = guard.db_path("shop.sqlite");
    seed_sqlite_fixture(&db_path).await;

    let prod_ref = ConnectionRef::generate();
    let dev_ref = ConnectionRef::generate();
    let manager = Arc::new(DbConnectionManager::from_local_sqlite(
        [
            LocalSqliteEntry::new(prod_ref, "orders-prod-sqlite", Environment::Prod, &db_path),
            LocalSqliteEntry::new(dev_ref, "orders-dev-sqlite", Environment::Dev, &db_path),
        ],
        DbPoolConfig::default(),
    ));
    let assessor: Arc<dyn SqlRiskAssessor> = Arc::new(TestSqlRiskAssessor);

    // 验证便捷注册辅助能一次性注册全部 4 项能力
    let mut registry: HashMap<String, Arc<dyn Capability>> = HashMap::new();
    register_db_alpha_capabilities(
        Arc::clone(&manager),
        Arc::clone(&assessor),
        DbCapabilitiesConfig::default(),
        |cap| -> Result<(), String> {
            let id = cap.spec().id.as_str().to_owned();
            if registry.insert(id.clone(), cap).is_some() {
                return Err(format!("duplicate capability: {id}"));
            }
            Ok(())
        },
    )
    .expect("register all 4 alpha db capabilities");
    assert_eq!(registry.len(), 4);

    // 1. db.list_connections
    let list_cap = registry.get(CAP_DB_LIST_CONNECTIONS).unwrap();
    let agent = Principal::BuiltinAgent {
        session: Uuid::now_v7(),
        model: "alpha-agent".into(),
    };
    let list_ctx = make_ctx(
        agent.clone(),
        None,
        Environment::Prod,
        Duration::from_secs(5),
    );
    let list_out = list_cap.execute(&list_ctx, json!({})).await.unwrap();
    assert_eq!(list_out.kind(), ResultKind::Json);
    let OutputBody::Json { value: list_val } = list_out.body else {
        panic!("expected json");
    };
    assert_eq!(list_val["count"], 2);
    assert_eq!(list_val["connections"][0]["name"], "orders-prod-sqlite");
    assert_eq!(list_val["connections"][0]["kind"], "sqlite");
    assert_eq!(list_val["connections"][0]["has_secret"], false);

    // 按 prod 环境过滤
    let prod_only = list_cap
        .execute(&list_ctx, json!({"environment": "prod"}))
        .await
        .unwrap();
    let OutputBody::Json { value: prod_val } = prod_only.body else {
        panic!("expected json");
    };
    assert_eq!(prod_val["count"], 1);
    assert_eq!(prod_val["connections"][0]["name"], "orders-prod-sqlite");

    // 2. db.schema（完整探测表/视图/列/单主键/复合主键/索引 + 过滤）
    let schema_cap = registry.get(CAP_DB_SCHEMA).unwrap();
    let prod_ctx = make_ctx(
        agent.clone(),
        Some(prod_ref),
        Environment::Prod,
        Duration::from_secs(10),
    );
    let schema_out = schema_cap.execute(&prod_ctx, json!({})).await.unwrap();
    assert_eq!(schema_out.kind(), ResultKind::Json);
    let OutputBody::Json { value: snap } = schema_out.body else {
        panic!("expected json");
    };
    assert_eq!(snap["engine"], "sqlite");
    let tables = snap["databases"][0]["tables"].as_array().unwrap();
    let table_names: Vec<&str> = tables.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        table_names,
        vec!["active_orders", "order_items", "orders", "users"]
    );
    let order_items = tables.iter().find(|t| t["name"] == "order_items").unwrap();
    assert_eq!(order_items["primary_key"], json!(["order_id", "line_no"]));
    assert!(
        order_items["indexes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|idx| idx["name"] == "idx_order_items_sku")
    );

    // 排除视图 + 表名通配过滤
    let filtered_schema = schema_cap
        .execute(
            &prod_ctx,
            json!({"table_pattern": "order*", "include_views": false}),
        )
        .await
        .unwrap();
    let OutputBody::Json { value: f_snap } = filtered_schema.body else {
        panic!("expected json");
    };
    let f_names: Vec<&str> = f_snap["databases"][0]["tables"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(f_names, vec!["order_items", "orders"]);

    // 3. db.explain（真实 SQLite EXPLAIN QUERY PLAN，SELECT 与写语句均零副作用）
    let explain_cap = registry.get(CAP_DB_EXPLAIN).unwrap();
    let explain_out = explain_cap
        .execute(
            &prod_ctx,
            json!({"sql": "SELECT id, amount_cents FROM orders WHERE id = 10"}),
        )
        .await
        .unwrap();
    assert_eq!(explain_out.kind(), ResultKind::Text);
    let OutputBody::Text { text, truncated } = explain_out.body else {
        panic!("expected text");
    };
    assert!(!truncated);
    assert!(text.contains("引擎: sqlite"));
    assert!(text.contains("EXPLAIN QUERY PLAN"));
    assert!(text.contains("SEARCH orders USING INTEGER PRIMARY KEY"));

    // 4. db.query：真实 SQLite 查单行
    let query_cap = registry.get(CAP_DB_QUERY).unwrap();
    let q_out = query_cap
        .execute(
            &prod_ctx,
            json!({"sql": "SELECT id, username, role FROM users WHERE id = 1"}),
        )
        .await
        .unwrap();
    assert_eq!(q_out.kind(), ResultKind::Table);
    let OutputBody::Table {
        columns,
        rows,
        truncated,
    } = q_out.body
    else {
        panic!("expected table");
    };
    assert_eq!(columns, vec!["id", "username", "role"]);
    assert_eq!(rows, vec![vec![json!(1), json!("alice"), json!("admin")]]);
    assert!(!truncated);

    // 4b. db.query：真实 SQLite 执行含标准标量函数 REPLACE(...) 的只读查询（绝不误判为 DmlWrite）
    let replace_out = query_cap
        .execute(
            &prod_ctx,
            json!({"sql": "SELECT id, REPLACE(username, 'alice', 'ALICE') AS upper_name FROM users WHERE id = 1"}),
        )
        .await
        .unwrap();
    assert_eq!(replace_out.kind(), ResultKind::Table);
    let OutputBody::Table {
        columns: rep_cols,
        rows: rep_rows,
        truncated: rep_truncated,
    } = replace_out.body
    else {
        panic!("expected table");
    };
    assert_eq!(rep_cols, vec!["id", "upper_name"]);
    assert_eq!(rep_rows, vec![vec![json!(1), json!("ALICE")]]);
    assert!(!rep_truncated);

    manager.close().await;
}

#[tokio::test]
async fn sqlite_e2e_auto_limit_500_injection_truncation_and_exact_boundary() {
    let guard = TempDirGuard::new("auto-limit");
    let db_path = guard.db_path("orders.sqlite");
    seed_sqlite_fixture(&db_path).await;

    let conn_ref = ConnectionRef::generate();
    let manager = Arc::new(DbConnectionManager::from_local_sqlite(
        [LocalSqliteEntry::new(
            conn_ref,
            "orders-prod",
            Environment::Prod,
            &db_path,
        )],
        DbPoolConfig::default(),
    ));
    let assessor: Arc<dyn SqlRiskAssessor> = Arc::new(TestSqlRiskAssessor);
    let caps = db_alpha_capabilities(
        Arc::clone(&manager),
        Arc::clone(&assessor),
        DbCapabilitiesConfig::default(),
    );
    let query_cap = &caps[3];
    assert_eq!(query_cap.spec().id.as_str(), CAP_DB_QUERY);

    // 契约用例 #3：MCP / BuiltinAgent / CLI(tty=true) 无 LIMIT 查询 620 行大表 → 返回 500 行且 truncated=true
    for principal in [
        Principal::BuiltinAgent {
            session: Uuid::now_v7(),
            model: "agent-1".into(),
        },
        Principal::McpClient {
            client: "claude-code".into(),
            grant: Uuid::now_v7(),
        },
        Principal::Cli { tty: true },
    ] {
        let ctx = make_ctx(
            principal.clone(),
            Some(conn_ref),
            Environment::Prod,
            Duration::from_secs(10),
        );
        // 带尾部行注释与分号（且注释中刻意包含 `limit 10` 干扰词），验证改写后 SQL 依然在真实 SQLite 合法执行并截断
        let sql = "SELECT id, amount_cents FROM orders -- comment with limit 10 ;";
        assert_eq!(
            query_cap
                .assess(&ctx, &json!({"sql": "SELECT id, amount_cents FROM orders"}))
                .await
                .level(),
            RiskLevel::L1
        );
        let out = query_cap.execute(&ctx, json!({"sql": sql})).await.unwrap();
        let OutputBody::Table {
            rows, truncated, ..
        } = out.body
        else {
            panic!("expected table");
        };
        assert_eq!(rows.len(), 500, "{principal:?} 应严格截断为 500 行");
        assert!(truncated, "{principal:?} 必须设置 truncated=true");
    }

    // 精确边界：表查询恰好 500 行时，不应误报 truncated=true
    let agent_ctx = make_ctx(
        Principal::BuiltinAgent {
            session: Uuid::now_v7(),
            model: "agent-1".into(),
        },
        Some(conn_ref),
        Environment::Prod,
        Duration::from_secs(10),
    );
    let exact_500 = query_cap
        .execute(
            &agent_ctx,
            json!({"sql": "SELECT id FROM orders WHERE id <= 500"}),
        )
        .await
        .unwrap();
    let OutputBody::Table {
        rows: exact_rows,
        truncated: exact_truncated,
        ..
    } = exact_500.body
    else {
        panic!("expected table");
    };
    assert_eq!(exact_rows.len(), 500);
    assert!(!exact_truncated, "恰好 500 行不应误报截断");

    // 501 行应触发截断返回 500 行且 truncated=true
    let over_501 = query_cap
        .execute(
            &agent_ctx,
            json!({"sql": "SELECT id FROM orders WHERE id <= 501"}),
        )
        .await
        .unwrap();
    let OutputBody::Table {
        rows: over_rows,
        truncated: over_truncated,
        ..
    } = over_501.body
    else {
        panic!("expected table");
    };
    assert_eq!(over_rows.len(), 500);
    assert!(over_truncated, "501 行必须标记截断");

    // 可配置自动 LIMIT 上限（设为 25）
    let custom_query = DbQueryCapability::new(
        Arc::clone(&manager) as Arc<dyn DbBackend>,
        Arc::clone(&assessor),
        DbQueryConfig {
            auto_limit_rows: 25,
            ..Default::default()
        },
    );
    let custom_out = custom_query
        .execute(&agent_ctx, json!({"sql": "SELECT id FROM orders"}))
        .await
        .unwrap();
    let OutputBody::Table {
        rows: custom_rows,
        truncated: custom_truncated,
        ..
    } = custom_out.body
    else {
        panic!("expected table");
    };
    assert_eq!(custom_rows.len(), 25);
    assert!(custom_truncated);

    // Principal::Human 发起无 LIMIT 查询并指定 max_rows=650，完整拿到全部 620 行且不截断
    let human_ctx = make_ctx(
        Principal::Human {
            device: "macbook".into(),
        },
        Some(conn_ref),
        Environment::Prod,
        Duration::from_secs(10),
    );
    let human_out = query_cap
        .execute(
            &human_ctx,
            json!({"sql": "SELECT id FROM orders", "max_rows": 650}),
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
    assert_eq!(human_rows.len(), 620);
    assert!(!human_truncated);

    manager.close().await;
}

#[tokio::test]
async fn sqlite_e2e_write_explain_preview_and_alpha_hard_gate_leave_db_untouched() {
    let guard = TempDirGuard::new("write-gate");
    let db_path = guard.db_path("orders.sqlite");
    seed_sqlite_fixture(&db_path).await;

    let conn_ref = ConnectionRef::generate();
    let manager = Arc::new(DbConnectionManager::from_local_sqlite(
        [LocalSqliteEntry::new(
            conn_ref,
            "orders-prod",
            Environment::Prod,
            &db_path,
        )],
        DbPoolConfig::default(),
    ));
    let query_cap = DbQueryCapability::new(
        Arc::clone(&manager) as Arc<dyn DbBackend>,
        Arc::new(TestSqlRiskAssessor),
        DbQueryConfig::default(),
    );
    let human_ctx = make_ctx(
        Principal::Human {
            device: "desktop-1".into(),
        },
        Some(conn_ref),
        Environment::Prod,
        Duration::from_secs(10),
    );

    // 1. 有界 UPDATE：assess=L2 → preview 返回真实 SQLite 只读 EXPLAIN QUERY PLAN → execute 被 alpha 写门控硬拒绝
    let update_params = json!({"sql": "UPDATE orders SET status = 'cancelled' WHERE id = 1"});
    assert_eq!(
        query_cap.assess(&human_ctx, &update_params).await.level(),
        RiskLevel::L2
    );
    let preview = query_cap
        .preview(&human_ctx, &update_params)
        .await
        .expect("DML 应通过只读 EXPLAIN 生成计划预览");
    let PreviewDetail::Text { text } = &preview.detail else {
        panic!("expected text detail");
    };
    assert!(text.contains("UPDATE orders SET status = 'cancelled' WHERE id = 1"));
    assert!(text.contains("SEARCH orders USING INTEGER PRIMARY KEY"));

    let exec_err = query_cap
        .execute(&human_ctx, update_params)
        .await
        .expect_err("v0.1-alpha 必须硬拒绝写执行");
    assert!(matches!(
        exec_err,
        CapError::Unsupported(ref msg) if msg.contains(ALPHA_WRITE_DENIED_MESSAGE)
    ));

    // 2. 带 WHERE 条件的 DELETE：assess=L2 → preview 返回真实索引扫描计划 → execute 被拒绝
    let bounded_delete = json!({"sql": "DELETE FROM orders WHERE status = 'refunded'"});
    assert_eq!(
        query_cap.assess(&human_ctx, &bounded_delete).await.level(),
        RiskLevel::L2
    );
    let del_preview = query_cap
        .preview(&human_ctx, &bounded_delete)
        .await
        .expect("带 WHERE 的 DELETE 应通过只读 EXPLAIN 生成计划预览");
    let PreviewDetail::Text { text: del_text } = &del_preview.detail else {
        panic!("expected text detail");
    };
    assert!(del_text.contains("SEARCH orders USING INDEX idx_orders_status"));
    assert!(matches!(
        query_cap.execute(&human_ctx, bounded_delete).await,
        Err(CapError::Unsupported(ref msg)) if msg.contains(ALPHA_WRITE_DENIED_MESSAGE)
    ));

    // 3. 无 WHERE DELETE：assess=L3；SQLite 对全表 DELETE 启用 truncate 优化不输出扫描计划，
    //    preview 返回 None（Unavailable 含「无法预览」标记）且 execute 被硬拒绝
    let delete_params = json!({"sql": "DELETE FROM orders"});
    assert_eq!(
        query_cap.assess(&human_ctx, &delete_params).await.level(),
        RiskLevel::L3
    );
    assert!(
        query_cap
            .preview(&human_ctx, &delete_params)
            .await
            .is_none()
    );
    assert!(matches!(
        query_cap.preview_detailed(&human_ctx, &delete_params).await,
        QueryPreviewOutcome::Unavailable { ref reason, timed_out: false } if reason.contains("无法预览")
    ));
    assert!(matches!(
        query_cap.execute(&human_ctx, delete_params).await,
        Err(CapError::Unsupported(ref msg)) if msg.contains(ALPHA_WRITE_DENIED_MESSAGE)
    ));

    // 4. DDL（DROP TABLE）：assess=L4 → preview 返回 None（Unavailable 带「无法预览」）→ execute 被拒绝
    let drop_params = json!({"sql": "DROP TABLE orders"});
    assert_eq!(
        query_cap.assess(&human_ctx, &drop_params).await.level(),
        RiskLevel::L4
    );
    assert!(query_cap.preview(&human_ctx, &drop_params).await.is_none());
    assert!(matches!(
        query_cap.preview_detailed(&human_ctx, &drop_params).await,
        QueryPreviewOutcome::Unavailable { ref reason, timed_out: false } if reason.contains("无法预览")
    ));
    assert!(matches!(
        query_cap.execute(&human_ctx, drop_params).await,
        Err(CapError::Unsupported(ref msg)) if msg.contains(ALPHA_WRITE_DENIED_MESSAGE)
    ));

    // 4. 核验数据库毫发无损（id=1 仍为 paid，总行数仍为 620）
    let verify_out = query_cap
        .execute(
            &human_ctx,
            json!({"sql": "SELECT COUNT(*), (SELECT status FROM orders WHERE id = 1) FROM orders"}),
        )
        .await
        .unwrap();
    let OutputBody::Table { rows, .. } = verify_out.body else {
        panic!("expected table");
    };
    assert_eq!(rows, vec![vec![json!(620), json!("paid")]]);

    manager.close().await;
}

#[tokio::test]
async fn sqlite_e2e_timeout_interrupts_recursive_cte_and_rejects_unsafe_paths() {
    let guard = TempDirGuard::new("timeout-and-paths");
    let db_path = guard.db_path("orders.sqlite");
    seed_sqlite_fixture(&db_path).await;

    let valid_ref = ConnectionRef::generate();
    let memory_ref = ConnectionRef::generate();
    let uri_ref = ConnectionRef::generate();

    let manager = Arc::new(DbConnectionManager::from_local_sqlite(
        [
            LocalSqliteEntry::new(valid_ref, "valid", Environment::Test, &db_path),
            LocalSqliteEntry::new(memory_ref, "mem", Environment::Test, ":memory:"),
            LocalSqliteEntry::new(
                uri_ref,
                "uri",
                Environment::Test,
                format!("file:{}?mode=rwc", db_path.display()),
            ),
        ],
        DbPoolConfig {
            max_connections: 1,
            ..Default::default()
        },
    ));
    let query_cap = DbQueryCapability::new(
        Arc::clone(&manager) as Arc<dyn DbBackend>,
        Arc::new(TestSqlRiskAssessor),
        DbQueryConfig::default(),
    );

    // 1. 无限递归 CTE 聚合在 80ms 内触发真实 SQLite 中断并返回 CapError::Timeout
    let ctx = make_ctx(
        Principal::Human {
            device: "desktop-1".into(),
        },
        Some(valid_ref),
        Environment::Test,
        Duration::from_secs(5),
    );
    let started = Instant::now();
    let timeout_res = query_cap
        .execute(
            &ctx,
            json!({
                "sql": "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt) SELECT COUNT(*) FROM cnt",
                "timeout_ms": 80
            }),
        )
        .await;
    assert_eq!(timeout_res, Err(CapError::Timeout));
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "超时中断耗时过长：{:?}",
        started.elapsed()
    );

    // 中断后同一单连接池立即恢复可正常查询
    let recover = query_cap
        .execute(&ctx, json!({"sql": "SELECT 42 AS ok"}))
        .await
        .unwrap();
    let OutputBody::Table { rows, .. } = recover.body else {
        panic!("expected table");
    };
    assert_eq!(rows, vec![vec![json!(42)]]);

    // 2. `:memory:` 与 `file:` URI 仍被 `opskeel-conn` 安全校验拦截
    for bad_ref in [memory_ref, uri_ref] {
        let bad_ctx = make_ctx(
            Principal::Human {
                device: "desktop-1".into(),
            },
            Some(bad_ref),
            Environment::Test,
            Duration::from_secs(5),
        );
        assert!(matches!(
            query_cap
                .execute(&bad_ctx, json!({"sql": "SELECT 1"}))
                .await,
            Err(CapError::Connection(_))
        ));
    }

    manager.close().await;
}
