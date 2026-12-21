//! 本地 SQLite 端到端集成测试（零外部依赖，CI 100% 可跑）。
//!
//! 覆盖：
//! - `SQLITE_OPEN_READONLY` 硬只读打开与拒写验证（含尝试 `PRAGMA query_only = OFF` 仍无法突破）；
//! - `list_connections` / `list_db_connections` / `connection_engine` / 非关系型连接拒绝；
//! - `query_readonly`（多类型解码、空结果列元数据、`max_rows` 截断、多语句拦截、非法参数拦截、`OutputBody` 转换）；
//! - `explain_readonly`（`SELECT` 与写语句只读计划、`EXPLAIN ANALYZE` 硬拒绝、写语句零副作用）；
//! - `inspect_schema`（单主键/复合主键、列可空性/默认值、唯一/普通/复合索引、视图、过滤条件）；
//! - 基于 SQLite `progress_handler` 的超时真中断与连接池复原；
//! - 连接元数据更新自动失效与显式 `invalidate` / `close`。

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use opskeel_conn::{
    ConnError, ConnectionKind, DbConnectionManager, DbEngine, DbPoolConfig, ExplainFormat,
    MAX_EXPLAIN_TIMEOUT, SchemaFilter, TableKind,
};
use opskeel_core::{ConnectionRef, OutputBody, Uuid};
use opskeel_vault::{NewConnection, UpdateConnection, Vault};
use serde_json::json;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

struct TempDirGuard {
    dir: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("opskeel-conn-{prefix}-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("create temp test dir");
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

/// 使用独立读写连接初始化本地临时 SQLite 测试库（建表、索引、视图与测试数据），随后关闭写连接。
async fn seed_sqlite_fixture(path: &std::path::Path) {
    let opts = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .expect("open writable sqlite fixture");

    let ddl_statements = [
        "CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            score REAL DEFAULT 0.0,
            bio TEXT,
            avatar BLOB,
            active BOOLEAN NOT NULL DEFAULT 1
        )",
        "CREATE INDEX idx_users_score ON users(score)",
        "CREATE TABLE order_items (
            tenant_id INTEGER NOT NULL,
            order_no TEXT NOT NULL,
            item_name TEXT NOT NULL,
            qty INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY (tenant_id, order_no)
        )",
        "CREATE INDEX idx_order_items_name_qty ON order_items(item_name, qty)",
        "CREATE VIEW active_users AS SELECT id, username, score FROM users WHERE active = 1",
    ];

    for stmt in ddl_statements {
        sqlx::query(stmt)
            .execute(&pool)
            .await
            .expect("create fixture ddl");
    }

    for i in 1..=25_i64 {
        let username = format!("user_{i:02}");
        let score = (i as f64) * 1.5;
        let bio: Option<String> = if i % 2 == 0 {
            Some(format!("bio for {i}"))
        } else {
            None
        };
        let avatar: Option<Vec<u8>> = if i == 1 {
            Some(vec![0xde, 0xad, 0xbe, 0xef])
        } else {
            None
        };
        let active = i % 3 != 0;

        sqlx::query(
            "INSERT INTO users (id, username, score, bio, avatar, active) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(i)
        .bind(username)
        .bind(score)
        .bind(bio)
        .bind(avatar)
        .bind(active)
        .execute(&pool)
        .await
        .expect("insert fixture user");
    }

    sqlx::query(
        "INSERT INTO order_items (tenant_id, order_no, item_name, qty) VALUES \
         (1, 'ORD-001', 'keyboard', 2), \
         (1, 'ORD-002', 'mouse', 5), \
         (2, 'ORD-001', 'monitor', 1)",
    )
    .execute(&pool)
    .await
    .expect("insert fixture orders");

    pool.close().await;
}

async fn setup_manager(
    db_path: &std::path::Path,
) -> (
    Arc<Vault<opskeel_vault::InMemorySecretStore>>,
    DbConnectionManager,
    ConnectionRef,
) {
    let vault = Arc::new(Vault::open_in_memory().await.expect("open in-memory vault"));
    let sqlite_rec = vault
        .create_connection(
            NewConnection::sqlite("local-sqlite", db_path.to_string_lossy().to_string()),
            None,
        )
        .await
        .expect("register sqlite connection");
    let manager = DbConnectionManager::new(Arc::clone(&vault));
    (vault, manager, sqlite_rec.connection_ref())
}

#[tokio::test]
async fn sqlite_readonly_blocks_all_writes_and_pragma_bypass() {
    let tmp = TempDirGuard::new("readonly");
    let db_path = tmp.db_path("readonly.db");
    seed_sqlite_fixture(&db_path).await;
    let (_vault, manager, conn_ref) = setup_manager(&db_path).await;

    let write_attempts = [
        "INSERT INTO users (id, username, score) VALUES (999, 'hacker', 1.0)",
        "UPDATE users SET score = 999.0 WHERE id = 1",
        "DELETE FROM users WHERE id = 1",
        "CREATE TABLE evil (id INTEGER PRIMARY KEY)",
        "DROP TABLE users",
        "ALTER TABLE users ADD COLUMN extra TEXT",
    ];

    for sql in write_attempts {
        let err = manager
            .query_readonly(conn_ref, sql, None, None)
            .await
            .expect_err(&format!("写语句应被只读连接拒绝：{sql}"));
        assert!(
            matches!(
                err,
                ConnError::ReadOnlyViolation {
                    engine: DbEngine::Sqlite,
                    ..
                }
            ),
            "期望 ReadOnlyViolation，实际得到 {err:?}（SQL: {sql}）"
        );
    }

    // 尝试先关闭 PRAGMA query_only，再尝试写入：SQLITE_OPEN_READONLY 属于底层文件打开标志，绝不可被 SQL 改回！
    let _ = manager
        .query_readonly(conn_ref, "PRAGMA query_only = OFF", None, None)
        .await;
    let after_pragma = manager
        .query_readonly(
            conn_ref,
            "INSERT INTO users (id, username, score) VALUES (1000, 'bypass', 0.0)",
            None,
            None,
        )
        .await
        .expect_err("SQLITE_OPEN_READONLY 不得被 PRAGMA query_only = OFF 绕过");
    assert!(matches!(
        after_pragma,
        ConnError::ReadOnlyViolation {
            engine: DbEngine::Sqlite,
            ..
        }
    ));

    // 确认数据完全未被修改。
    let verify = manager
        .query_readonly(conn_ref, "SELECT COUNT(*) AS cnt FROM users", None, None)
        .await
        .expect("count query should succeed");
    assert_eq!(verify.rows, vec![vec![json!(25)]]);

    manager.close().await;
}

#[tokio::test]
async fn sqlite_query_readonly_decodes_types_truncates_and_validates_inputs() {
    let tmp = TempDirGuard::new("query");
    let db_path = tmp.db_path("query.db");
    seed_sqlite_fixture(&db_path).await;
    let (vault, manager, conn_ref) = setup_manager(&db_path).await;

    // 额外注册一个 Redis 连接，验证 list_connections 与 list_db_connections、UnsupportedKind。
    let redis_rec = vault
        .create_connection(
            NewConnection::network(
                "local-redis",
                ConnectionKind::Redis,
                "127.0.0.1",
                Some(6379),
            ),
            None,
        )
        .await
        .expect("register redis");

    let all = manager.list_connections().await.expect("list all");
    assert_eq!(all.len(), 2);
    let dbs = manager.list_db_connections().await.expect("list db");
    assert_eq!(dbs.len(), 1);
    assert_eq!(dbs[0].name, "local-sqlite");
    assert_eq!(
        manager.connection_engine(conn_ref).await.expect("engine"),
        DbEngine::Sqlite
    );
    let unsupported = manager
        .query_readonly(redis_rec.connection_ref(), "SELECT 1", None, None)
        .await
        .expect_err("redis should be unsupported for SQL query");
    assert!(matches!(
        unsupported,
        ConnError::UnsupportedKind {
            kind: ConnectionKind::Redis,
            ..
        }
    ));

    // 1. 多数据类型解码验证（INTEGER / TEXT / REAL / NULL / BLOB / BOOLEAN）。
    let row1 = manager
        .query_readonly(
            conn_ref,
            "SELECT id, username, score, bio, avatar, active FROM users WHERE id = 1;",
            None,
            None,
        )
        .await
        .expect("select user 1");
    assert_eq!(row1.engine, DbEngine::Sqlite);
    assert_eq!(row1.row_count, 1);
    assert!(!row1.truncated);
    let col_names: Vec<&str> = row1.columns.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        col_names,
        vec!["id", "username", "score", "bio", "avatar", "active"]
    );
    assert_eq!(row1.rows[0][0], json!(1));
    assert_eq!(row1.rows[0][1], json!("user_01"));
    assert_eq!(row1.rows[0][2], json!(1.5));
    assert_eq!(row1.rows[0][3], json!(null));
    assert_eq!(row1.rows[0][4], json!("0xdeadbeef"));
    assert_eq!(row1.rows[0][5], json!(true));

    // 2. 空结果集也应尽量保留列元数据。
    let empty = manager
        .query_readonly(
            conn_ref,
            "SELECT id, username FROM users WHERE id = -1",
            None,
            None,
        )
        .await
        .expect("empty select");
    assert_eq!(empty.row_count, 0);
    assert!(!empty.truncated);
    assert_eq!(
        empty
            .columns
            .iter()
            .map(|c| c.name.as_str())
            .collect::<Vec<_>>(),
        vec!["id", "username"]
    );

    // 3. max_rows 截断行为与 OutputBody 转换。
    let capped = manager
        .query_readonly(
            conn_ref,
            "SELECT id, username FROM users ORDER BY id",
            None,
            Some(10),
        )
        .await
        .expect("capped query");
    assert_eq!(capped.row_count, 10);
    assert_eq!(capped.max_rows, 10);
    assert!(capped.truncated);
    assert_eq!(capped.rows[0][0], json!(1));
    assert_eq!(capped.rows[9][0], json!(10));

    let exact = manager
        .query_readonly(conn_ref, "SELECT id FROM users ORDER BY id", None, Some(25))
        .await
        .expect("exact count query");
    assert_eq!(exact.row_count, 25);
    assert!(!exact.truncated);

    match capped.into_output_body() {
        OutputBody::Table {
            columns,
            rows,
            truncated,
        } => {
            assert_eq!(columns, vec!["id", "username"]);
            assert_eq!(rows.len(), 10);
            assert!(truncated);
        }
        other => panic!("期望 OutputBody::Table，实际得到 {other:?}"),
    }

    // 4. 输入参数与多语句防护。
    assert!(matches!(
        manager.query_readonly(conn_ref, "   ", None, None).await,
        Err(ConnError::InvalidInput { .. })
    ));
    assert!(matches!(
        manager
            .query_readonly(conn_ref, "SELECT 1; SELECT 2", None, None)
            .await,
        Err(ConnError::InvalidInput { .. })
    ));
    assert!(matches!(
        manager
            .query_readonly(conn_ref, "SELECT 1", Some(Duration::ZERO), None)
            .await,
        Err(ConnError::InvalidInput { .. })
    ));
    assert!(matches!(
        manager
            .query_readonly(conn_ref, "SELECT 1", None, Some(0))
            .await,
        Err(ConnError::InvalidInput { .. })
    ));

    manager.close().await;
}

#[tokio::test]
async fn sqlite_explain_readonly_supports_select_and_write_preview_without_side_effects() {
    let tmp = TempDirGuard::new("explain");
    let db_path = tmp.db_path("explain.db");
    seed_sqlite_fixture(&db_path).await;
    let (_vault, manager, conn_ref) = setup_manager(&db_path).await;

    // 1. 索引查询 EXPLAIN。
    let plan = manager
        .explain_readonly(
            conn_ref,
            "SELECT id, username FROM users WHERE username = 'user_01'",
            Some(Duration::from_secs(30)), // 故意传入 > 5s，内部强制钳制到 ≤ 5s
        )
        .await
        .expect("explain select");
    assert_eq!(plan.engine, DbEngine::Sqlite);
    assert_eq!(plan.format, ExplainFormat::Table);
    assert!(plan.explain_sql.starts_with("EXPLAIN QUERY PLAN "));
    assert!(!plan.raw_text.is_empty());
    assert!(
        plan.raw_text.contains("SEARCH") || plan.raw_text.contains("SCAN"),
        "执行计划应包含 SEARCH 或 SCAN，实际：{}",
        plan.raw_text
    );
    assert!(plan.duration_ms <= MAX_EXPLAIN_TIMEOUT.as_millis() as u64);

    // 2. 写语句只读 EXPLAIN（支撑 ADR-001 §2.3 生产写前只读预览），且数据库绝对不被修改。
    let write_plan = manager
        .explain_readonly(conn_ref, "UPDATE users SET score = 0 WHERE id = 1", None)
        .await
        .expect("explain update should succeed on readonly sqlite");
    assert!(!write_plan.raw_text.is_empty());

    let check = manager
        .query_readonly(conn_ref, "SELECT score FROM users WHERE id = 1", None, None)
        .await
        .expect("verify score unchanged");
    assert_eq!(check.rows, vec![vec![json!(1.5)]]);

    // 3. 严禁 EXPLAIN ANALYZE。
    let analyze_err = manager
        .explain_readonly(conn_ref, "EXPLAIN ANALYZE SELECT * FROM users", None)
        .await
        .expect_err("EXPLAIN ANALYZE must be rejected");
    assert!(matches!(analyze_err, ConnError::InvalidInput { .. }));

    manager.close().await;
}

#[tokio::test]
async fn sqlite_inspect_schema_returns_tables_views_columns_pks_and_indexes() {
    let tmp = TempDirGuard::new("schema");
    let db_path = tmp.db_path("schema.db");
    seed_sqlite_fixture(&db_path).await;
    let (_vault, manager, conn_ref) = setup_manager(&db_path).await;

    let snapshot = manager
        .inspect_schema(conn_ref, None)
        .await
        .expect("inspect full schema");
    assert_eq!(snapshot.engine, DbEngine::Sqlite);
    assert_eq!(snapshot.databases.len(), 1);
    let main_db = &snapshot.databases[0];
    assert_eq!(main_db.name, "main");

    let table_names: Vec<&str> = main_db.tables.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(table_names, vec!["active_users", "order_items", "users"]);

    // 校验视图。
    let view = main_db
        .tables
        .iter()
        .find(|t| t.name == "active_users")
        .unwrap();
    assert_eq!(view.kind, TableKind::View);
    assert_eq!(view.columns.len(), 3);

    // 校验 users 表（单主键 + 唯一索引 + 普通索引 + 默认值与可空性）。
    let users = main_db.tables.iter().find(|t| t.name == "users").unwrap();
    assert_eq!(users.kind, TableKind::Table);
    assert_eq!(users.primary_key, vec!["id"]);
    let id_col = users.columns.iter().find(|c| c.name == "id").unwrap();
    assert!(id_col.is_primary_key);
    assert_eq!(id_col.ordinal_position, 1);
    let username_col = users.columns.iter().find(|c| c.name == "username").unwrap();
    assert!(!username_col.nullable);
    let bio_col = users.columns.iter().find(|c| c.name == "bio").unwrap();
    assert!(bio_col.nullable);
    let score_col = users.columns.iter().find(|c| c.name == "score").unwrap();
    assert_eq!(score_col.default_value.as_deref(), Some("0.0"));

    assert!(
        users
            .indexes
            .iter()
            .any(|idx| idx.is_primary && idx.columns == vec!["id"] && idx.unique),
        "users 应包含主键索引：{:?}",
        users.indexes
    );
    assert!(
        users.indexes.iter().any(|idx| idx.name == "idx_users_score"
            && idx.columns == vec!["score"]
            && !idx.unique),
        "users 应包含 idx_users_score：{:?}",
        users.indexes
    );
    assert!(
        users
            .indexes
            .iter()
            .any(|idx| idx.unique && !idx.is_primary && idx.columns == vec!["username"]),
        "users 应包含 username 唯一索引：{:?}",
        users.indexes
    );

    // 校验 order_items 表（复合主键顺序 + 复合索引顺序）。
    let orders = main_db
        .tables
        .iter()
        .find(|t| t.name == "order_items")
        .unwrap();
    assert_eq!(orders.primary_key, vec!["tenant_id", "order_no"]);
    assert!(
        orders.indexes.iter().any(|idx| {
            idx.name == "idx_order_items_name_qty" && idx.columns == vec!["item_name", "qty"]
        }),
        "order_items 应包含复合索引：{:?}",
        orders.indexes
    );

    // 过滤条件：不含视图 + 通配符过滤表名。
    let filtered = manager
        .inspect_schema(
            conn_ref,
            Some(&SchemaFilter {
                database: Some("main".into()),
                table_pattern: Some("order*".into()),
                include_views: false,
                include_system_schemas: false,
            }),
        )
        .await
        .expect("filtered schema");
    assert_eq!(filtered.databases.len(), 1);
    assert_eq!(filtered.databases[0].tables.len(), 1);
    assert_eq!(filtered.databases[0].tables[0].name, "order_items");

    manager.close().await;
}

#[tokio::test]
async fn sqlite_query_timeout_interrupts_recursive_cte_and_pool_recovers() {
    let tmp = TempDirGuard::new("timeout");
    let db_path = tmp.db_path("timeout.db");
    seed_sqlite_fixture(&db_path).await;
    let vault = Arc::new(Vault::open_in_memory().await.unwrap());
    let rec = vault
        .create_connection(
            NewConnection::sqlite("timeout-sqlite", db_path.to_string_lossy().to_string()),
            None,
        )
        .await
        .unwrap();
    // 刻意设置 max_connections = 1，验证超时后底层 SQLite 线程确实被中断释放而不是卡死整个池！
    let manager = DbConnectionManager::with_config(
        vault,
        DbPoolConfig {
            max_connections: 1,
            ..Default::default()
        },
    );
    let conn_ref = rec.connection_ref();

    let slow_sql = "WITH RECURSIVE cnt(x) AS ( \
                        SELECT 1 \
                        UNION ALL \
                        SELECT x + 1 FROM cnt WHERE x < 100000000 \
                    ) \
                    SELECT SUM(x) FROM cnt";

    let started = Instant::now();
    let err = manager
        .query_readonly(conn_ref, slow_sql, Some(Duration::from_millis(80)), None)
        .await
        .expect_err("慢查询必须触发超时中断");
    let elapsed = started.elapsed();

    assert!(
        matches!(
            err,
            ConnError::Timeout {
                operation: "query_readonly",
                ..
            }
        ),
        "期望 Timeout，实际得到 {err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "超时中断耗时过长（{elapsed:?}），疑似未真正中断 SQLite 执行"
    );

    // 紧接着在唯一连接池（max_connections = 1）上先调用 inspect_schema 再调用 query_readonly，
    // 验证超时后既不会遗留过期 progress_handler 导致 SQLITE_INTERRUPT，连接池也完全健康可复用。
    let schema_after_timeout = manager
        .inspect_schema(conn_ref, None)
        .await
        .expect("超时中断后单连接池上 inspect_schema 应立即成功且不报 SQLITE_INTERRUPT");
    assert_eq!(schema_after_timeout.databases.len(), 1);
    assert!(
        schema_after_timeout.databases[0]
            .tables
            .iter()
            .any(|t| t.name == "users")
    );

    let ok = manager
        .query_readonly(
            conn_ref,
            "SELECT COUNT(*) FROM users",
            Some(Duration::from_secs(2)),
            None,
        )
        .await
        .expect("超时中断后单连接池应立即复原可用");
    assert_eq!(ok.rows, vec![vec![json!(25)]]);

    manager.invalidate(conn_ref).await;
    let after_invalidate = manager
        .query_readonly(conn_ref, "SELECT 42 AS answer", None, None)
        .await
        .expect("invalidate 后应可按需重建只读连接池");
    assert_eq!(after_invalidate.rows, vec![vec![json!(42)]]);

    manager.close().await;
}

#[tokio::test]
async fn sqlite_streaming_max_rows_stops_infinite_recursive_cte_immediately() {
    let tmp = TempDirGuard::new("stream-cap");
    let db_path = tmp.db_path("stream-cap.db");
    seed_sqlite_fixture(&db_path).await;

    let vault = Arc::new(Vault::open_in_memory().await.unwrap());
    let rec = vault
        .create_connection(
            NewConnection::sqlite("stream-sqlite", db_path.to_string_lossy().to_string()),
            None,
        )
        .await
        .unwrap();
    let manager = DbConnectionManager::with_config(
        vault,
        DbPoolConfig {
            max_connections: 1,
            ..Default::default()
        },
    );
    let conn_ref = rec.connection_ref();

    // 真正的无界无限递归 CTE：若未在流式拉取层早停，必然无限产出直到超时或 OOM！
    let infinite_cte =
        "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt) SELECT x FROM cnt";

    let started = Instant::now();
    let res = manager
        .query_readonly(
            conn_ref,
            infinite_cte,
            Some(Duration::from_secs(2)),
            Some(5),
        )
        .await
        .expect("流式 max_rows 早停应立即返回而非超时");
    let elapsed = started.elapsed();

    assert_eq!(res.row_count, 5);
    assert_eq!(res.max_rows, 5);
    assert!(res.truncated, "应标记 truncated = true");
    assert_eq!(
        res.rows,
        vec![
            vec![json!(1)],
            vec![json!(2)],
            vec![json!(3)],
            vec![json!(4)],
            vec![json!(5)],
        ]
    );
    assert!(
        elapsed < Duration::from_secs(1),
        "流式早停耗时过长（{elapsed:?}），疑似未在读满 max_rows+1 时立即中断行流"
    );

    // 紧接着在唯一连接池上复验 inspect_schema 与普通查询，确认流早停后连接状态干净可复用。
    let schema = manager
        .inspect_schema(conn_ref, None)
        .await
        .expect("流早停后 inspect_schema 应正常执行");
    assert!(!schema.databases.is_empty());

    let follow_up = manager
        .query_readonly(conn_ref, "SELECT COUNT(*) FROM users", None, None)
        .await
        .expect("流早停后后续查询应正常复用连接池");
    assert_eq!(follow_up.rows, vec![vec![json!(25)]]);

    manager.close().await;
}

#[tokio::test]
async fn missing_connection_and_metadata_update_auto_rebuilds_pool() {
    let tmp = TempDirGuard::new("rebind");
    let db_a = tmp.db_path("a.db");
    let db_b = tmp.db_path("b.db");

    // 分别初始化两个内容不同的本地 SQLite 文件。
    for (path, marker) in [(&db_a, "from_a"), (&db_b, "from_b")] {
        let opts = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .unwrap();
        sqlx::query("CREATE TABLE tag (val TEXT NOT NULL)")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO tag (val) VALUES (?1)")
            .bind(marker)
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
    }

    let vault = Arc::new(Vault::open_in_memory().await.unwrap());
    let rec = vault
        .create_connection(
            NewConnection::sqlite("switchable-sqlite", db_a.to_string_lossy().to_string()),
            None,
        )
        .await
        .unwrap();
    let manager = DbConnectionManager::new(Arc::clone(&vault));

    // 不存在的连接应映射为 ConnectionNotFound。
    let ghost = ConnectionRef::generate();
    assert!(matches!(
        manager.query_readonly(ghost, "SELECT 1", None, None).await,
        Err(ConnError::ConnectionNotFound { id }) if id == ghost.id
    ));

    let res_a = manager
        .query_readonly(rec.connection_ref(), "SELECT val FROM tag", None, None)
        .await
        .unwrap();
    assert_eq!(res_a.rows, vec![vec![json!("from_a")]]);

    // 通过 Vault 更新连接指向 db_b，下一次查询应自动检测指纹变化并重建连接池。
    tokio::time::sleep(Duration::from_millis(5)).await;
    vault
        .update_connection(
            rec.connection_ref(),
            UpdateConnection {
                file_path: Some(Some(db_b.to_string_lossy().to_string())),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let res_b = manager
        .query_readonly(rec.connection_ref(), "SELECT val FROM tag", None, None)
        .await
        .unwrap();
    assert_eq!(res_b.rows, vec![vec![json!("from_b")]]);

    manager.close().await;
}
