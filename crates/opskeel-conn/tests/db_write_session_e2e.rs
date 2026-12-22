//! 数据库受控写、独占事务会话（`DbSessionHandle`）、非生产 DML 试跑预览、
//! 单表主键行快照与流式分批导出的本地 SQLite 端到端集成测试（零外部依赖，CI 直接通过）。

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use opskeel_conn::{
    ConnError, DbConnectionManager, DbEngine, DbExportRequest, DbPoolConfig, DbSessionMode,
    DmlPreviewRequest, PkSnapshotRequest,
};
use opskeel_core::{ConnectionRef, Environment, PreviewDetail, Principal, Uuid};
use opskeel_vault::{NewConnection, Vault};
use serde_json::json;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

struct TempDirGuard {
    dir: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("opskeel-dbw-{prefix}-{}", Uuid::now_v7()));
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

async fn seed_db(path: &Path) {
    let opts = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .expect("open fixture db");

    let ddls = [
        "CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            score REAL NOT NULL DEFAULT 0.0,
            active INTEGER NOT NULL DEFAULT 1
        )",
        "CREATE TABLE order_items (
            tenant_id INTEGER NOT NULL,
            order_no TEXT NOT NULL,
            item_name TEXT NOT NULL,
            qty INTEGER NOT NULL,
            PRIMARY KEY (tenant_id, order_no)
        )",
        "CREATE TABLE audit_scratch (
            note TEXT NOT NULL
        )",
    ];
    for ddl in ddls {
        sqlx::query(ddl).execute(&pool).await.unwrap();
    }

    for i in 1..=25_i64 {
        sqlx::query("INSERT INTO users (id, username, score, active) VALUES (?1, ?2, ?3, ?4)")
            .bind(i)
            .bind(format!("user_{i:02}"))
            .bind((i as f64) * 10.0)
            .bind(if i % 2 == 0 { 1_i64 } else { 0_i64 })
            .execute(&pool)
            .await
            .unwrap();
    }

    sqlx::query(
        "INSERT INTO order_items (tenant_id, order_no, item_name, qty) VALUES \
         (1, 'ORD-01', 'keyboard', 2), \
         (1, 'ORD-02', 'mouse', 5), \
         (2, 'ORD-01', 'monitor', 1)",
    )
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query("INSERT INTO audit_scratch (note) VALUES ('no-pk-row')")
        .execute(&pool)
        .await
        .unwrap();

    pool.close().await;
}

async fn setup_vault_and_manager(
    db_path: &Path,
    env: Environment,
) -> (
    Arc<Vault<opskeel_vault::InMemorySecretStore>>,
    DbConnectionManager,
    ConnectionRef,
) {
    let vault = Arc::new(Vault::open_in_memory().await.unwrap());
    let rec = vault
        .create_connection(
            NewConnection::sqlite("local-rw", db_path.to_string_lossy().to_string()),
            None,
        )
        .await
        .unwrap();
    let conn_ref = rec.connection_ref();
    if env != Environment::Unknown {
        let human = Principal::Human {
            device: "test-mac".into(),
        };
        vault.set_environment(&human, conn_ref, env).await.unwrap();
    }
    let mgr = DbConnectionManager::with_config(
        Arc::clone(&vault),
        DbPoolConfig {
            max_connections: 2,
            ..Default::default()
        },
    );
    (vault, mgr, conn_ref)
}

#[tokio::test]
async fn execute_write_updates_data_while_readonly_pool_stays_strictly_isolated() {
    let tmp = TempDirGuard::new("exec-write");
    let db_path = tmp.db_path("write.db");
    seed_db(&db_path).await;
    let (_vault, mgr, conn_ref) = setup_vault_and_manager(&db_path, Environment::Test).await;

    // 1. 通过受控 execute_write 执行 INSERT / UPDATE / DELETE。
    let ins = mgr
        .execute_write(
            conn_ref,
            "INSERT INTO users (id, username, score, active) VALUES (100, 'new_user', 99.5, 1)",
            None,
        )
        .await
        .expect("insert should succeed");
    assert_eq!(ins.engine, DbEngine::Sqlite);
    assert_eq!(ins.rows_affected, 1);

    let upd = mgr
        .execute_write(
            conn_ref,
            "UPDATE users SET score = score + 5.0 WHERE id IN (1, 2, 100)",
            None,
        )
        .await
        .expect("update should succeed");
    assert_eq!(upd.rows_affected, 3);

    let del = mgr
        .execute_write(conn_ref, "DELETE FROM users WHERE id = 100", None)
        .await
        .expect("delete should succeed");
    assert_eq!(del.rows_affected, 1);

    // 2. 即使已构建可写连接池，只读通道 query_readonly 仍由独立的 SQLITE_OPEN_READONLY 池严格守护。
    let ro_err = mgr
        .query_readonly(conn_ref, "DELETE FROM users WHERE id = 1", None, None)
        .await
        .expect_err("query_readonly must still reject writes");
    assert!(matches!(
        ro_err,
        ConnError::ReadOnlyViolation {
            engine: DbEngine::Sqlite,
            ..
        }
    ));

    // 3. 确认修改结果可读回。
    let res = mgr
        .query_readonly(conn_ref, "SELECT score FROM users WHERE id = 1", None, None)
        .await
        .unwrap();
    assert_eq!(res.rows, vec![vec![json!(15.0)]]);

    mgr.close().await;
}

#[tokio::test]
async fn preview_dml_in_tx_has_zero_side_effects_and_blocks_prod_or_unknown() {
    let tmp = TempDirGuard::new("preview");
    let db_path = tmp.db_path("preview.db");
    seed_db(&db_path).await;

    // 1. 未标注环境（按生产处理）禁止写事务试跑预览。
    let (vault, mgr, conn_ref) = setup_vault_and_manager(&db_path, Environment::Unknown).await;
    let prod_err = mgr
        .preview_dml_in_tx(
            conn_ref,
            &DmlPreviewRequest::new("UPDATE users SET score = 999 WHERE id = 1"),
        )
        .await
        .expect_err("Unknown env must reject tx trial preview");
    assert!(matches!(prod_err, ConnError::PreviewUnavailable { .. }));

    // 显式标为 Prod 也必须拒绝。
    let human = Principal::Human {
        device: "test-mac".into(),
    };
    vault
        .set_environment(&human, conn_ref, Environment::Prod)
        .await
        .unwrap();
    let prod_err2 = mgr
        .preview_dml_in_tx(
            conn_ref,
            &DmlPreviewRequest::new("UPDATE users SET score = 999 WHERE id = 1"),
        )
        .await
        .expect_err("Prod env must reject tx trial preview");
    assert!(matches!(prod_err2, ConnError::PreviewUnavailable { .. }));

    // 2. 切为 Test 环境后允许试跑前后差异预览，且绝对零副作用。
    vault
        .set_environment(&human, conn_ref, Environment::Test)
        .await
        .unwrap();

    let upd_preview = mgr
        .preview_dml_in_tx(
            conn_ref,
            &DmlPreviewRequest::new("UPDATE users SET score = 777.0 WHERE id IN (1, 2)"),
        )
        .await
        .expect("test env update preview should succeed");
    assert_eq!(upd_preview.engine, DbEngine::Sqlite);
    assert_eq!(upd_preview.rows_affected, 2);
    assert!(upd_preview.rolled_back);
    assert!(!upd_preview.used_savepoint);
    assert_eq!(upd_preview.before.len(), 2);
    assert_eq!(upd_preview.after.len(), 2);
    assert_eq!(upd_preview.before[0][2], json!(10.0));
    assert_eq!(upd_preview.after[0][2], json!(777.0));

    // 转为 core Preview 检查结构。
    let core_preview = upd_preview.into_preview();
    assert_eq!(core_preview.affected, Some(2));
    assert!(matches!(
        core_preview.detail,
        PreviewDetail::RowSample { .. }
    ));

    // DELETE 预览检查 before 非空、after 为空。
    let mut del_req = DmlPreviewRequest::new("DELETE FROM users WHERE id = 3");
    del_req.sample_select_sql = Some("SELECT id, username FROM users WHERE id = 3".into());
    let del_preview = mgr
        .preview_dml_in_tx(conn_ref, &del_req)
        .await
        .expect("delete preview should succeed");
    assert_eq!(del_preview.rows_affected, 1);
    assert_eq!(del_preview.before, vec![vec![json!(3), json!("user_03")]]);
    assert!(del_preview.after.is_empty());
    assert!(del_preview.rolled_back);

    // 确认数据库未留下任何修改痕迹！
    let verify = mgr
        .query_readonly(
            conn_ref,
            "SELECT id, score FROM users WHERE id IN (1, 2, 3) ORDER BY id",
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        verify.rows,
        vec![
            vec![json!(1), json!(10.0)],
            vec![json!(2), json!(20.0)],
            vec![json!(3), json!(30.0)],
        ]
    );

    mgr.close().await;
}

#[tokio::test]
async fn db_session_supports_transactions_savepoints_in_tx_preview_and_drop_auto_rollback() {
    let tmp = TempDirGuard::new("session");
    let db_path = tmp.db_path("session.db");
    seed_db(&db_path).await;
    let (_vault, mgr, conn_ref) = setup_vault_and_manager(&db_path, Environment::Dev).await;

    // 1. 事务 + SAVEPOINT + 会话内仅用 SAVEPOINT 的预览（绝不破坏外层未提交写入！）+ COMMIT。
    let mut sess = mgr
        .open_session(conn_ref, DbSessionMode::ReadWrite)
        .await
        .expect("open rw session");
    assert!(!sess.in_transaction());

    // 未开启事务时调用 commit / savepoint 应返回 SessionState。
    assert!(matches!(
        sess.commit().await,
        Err(ConnError::SessionState { .. })
    ));
    assert!(matches!(
        sess.savepoint("sp_bad").await,
        Err(ConnError::SessionState { .. })
    ));

    sess.begin().await.unwrap();
    assert!(sess.in_transaction());

    // 外层事务写入：把 id=1 的 score 改为 111.0。
    sess.execute("UPDATE users SET score = 111.0 WHERE id = 1", None)
        .await
        .unwrap();

    // 建立保存点 sp1，再修改 id=2，再回滚到 sp1。
    sess.savepoint("sp1").await.unwrap();
    sess.execute("UPDATE users SET score = 222.0 WHERE id = 2", None)
        .await
        .unwrap();
    sess.rollback_to_savepoint("sp1").await.unwrap();
    sess.release_savepoint("sp1").await.unwrap();

    // 在已开事务内执行 DML 试跑预览：必须走 SAVEPOINT，不能把外层的 id=1=111.0 回滚掉！
    let sp_preview = sess
        .preview_dml(&DmlPreviewRequest::new(
            "UPDATE users SET score = 888.0 WHERE id = 1",
        ))
        .await
        .expect("in-session savepoint preview should succeed");
    assert!(sp_preview.used_savepoint);
    assert!(sp_preview.rolled_back);
    assert_eq!(sp_preview.before[0][2], json!(111.0));
    assert_eq!(sp_preview.after[0][2], json!(888.0));

    // 会话内读取：id=1 仍为外层未提交的 111.0，id=2 已回退到 20.0！
    let mid = sess
        .query(
            "SELECT id, score FROM users WHERE id IN (1, 2) ORDER BY id",
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        mid.rows,
        vec![vec![json!(1), json!(111.0)], vec![json!(2), json!(20.0)]]
    );

    sess.commit().await.unwrap();
    assert!(!sess.in_transaction());
    sess.close().await.unwrap();

    // 确认 COMMIT 后外层改动已持久落盘。
    let persisted = mgr
        .query_readonly(
            conn_ref,
            "SELECT id, score FROM users WHERE id IN (1, 2) ORDER BY id",
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        persisted.rows,
        vec![vec![json!(1), json!(111.0)], vec![json!(2), json!(20.0)]]
    );

    // 2. Drop 自动回滚未提交事务验证：写入新行后直接 drop 句柄不提交，不得落盘且不锁死后续写操作。
    {
        let mut dropped_sess = mgr
            .open_session(conn_ref, DbSessionMode::ReadWrite)
            .await
            .unwrap();
        dropped_sess.begin().await.unwrap();
        dropped_sess
            .execute(
                "INSERT INTO users (id, username, score, active) VALUES (999, 'ghost', 0.0, 0)",
                None,
            )
            .await
            .unwrap();
        // 故意不调用 commit/rollback/close，直接离开作用域触发 Drop 自动回滚！
    }

    // 给异步清理任务短暂调度窗口后，立即验证既无残留行又能立刻发起新写操作。
    tokio::time::sleep(Duration::from_millis(30)).await;
    let count_after_drop = mgr
        .query_readonly(
            conn_ref,
            "SELECT COUNT(*) FROM users WHERE id = 999",
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(count_after_drop.rows, vec![vec![json!(0)]]);

    let follow_write = mgr
        .execute_write(
            conn_ref,
            "UPDATE users SET score = 112.0 WHERE id = 1",
            None,
        )
        .await
        .expect("write after dropped tx session must not be locked");
    assert_eq!(follow_write.rows_affected, 1);

    // 3. 只读会话拒绝写与试跑预览。
    let mut ro_sess = mgr
        .open_session(conn_ref, DbSessionMode::ReadOnly)
        .await
        .unwrap();
    assert!(matches!(
        ro_sess
            .execute("UPDATE users SET score = 0 WHERE id = 1", None)
            .await,
        Err(ConnError::ReadOnlyViolation { .. })
    ));
    ro_sess.close().await.unwrap();

    // 4. 取消句柄中断慢查询并关闭会话。
    let mut cancel_sess = mgr
        .open_session(conn_ref, DbSessionMode::ReadOnly)
        .await
        .unwrap();
    let cancel_handle = cancel_sess.cancel_handle();
    let trigger = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        cancel_handle.cancel();
    });
    let slow_cte = "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 50000000) SELECT SUM(x) FROM cnt";
    let cancel_err = cancel_sess
        .query(slow_cte, Some(Duration::from_secs(5)), None)
        .await
        .expect_err("cancelled query must abort");
    assert!(
        matches!(
            cancel_err,
            ConnError::SessionClosed { .. } | ConnError::Timeout { .. }
        ),
        "意外取消结果：{cancel_err:?}"
    );
    let _ = trigger.await;
    cancel_sess.cancel().await.unwrap();
    assert!(cancel_sess.is_closed());

    mgr.close().await;
}

#[tokio::test]
async fn pk_snapshot_and_streaming_export_cover_composite_pks_limits_and_early_drop() {
    let tmp = TempDirGuard::new("snap-export");
    let db_path = tmp.db_path("snap.db");
    seed_db(&db_path).await;
    let (_vault, mgr, conn_ref) = setup_vault_and_manager(&db_path, Environment::Test).await;

    // 1. 单主键快照读取。
    let snap_users = mgr
        .snapshot_rows_by_pk(
            conn_ref,
            &PkSnapshotRequest {
                schema: None,
                table: "users".into(),
                primary_key_columns: vec!["id".into()],
                key_values: vec![vec![json!(1)], vec![json!(5)]],
                columns: Some(vec!["id".into(), "username".into(), "score".into()]),
                max_rows: Some(10),
                timeout: None,
            },
        )
        .await
        .expect("single pk snapshot");
    assert_eq!(snap_users.matched_rows, 2);
    assert_eq!(snap_users.requested_keys, 2);
    assert_eq!(snap_users.columns.len(), 3);

    // 2. 复合主键快照读取。
    let snap_orders = mgr
        .snapshot_rows_by_pk(
            conn_ref,
            &PkSnapshotRequest {
                schema: Some("main".into()),
                table: "order_items".into(),
                primary_key_columns: vec!["tenant_id".into(), "order_no".into()],
                key_values: vec![
                    vec![json!(1), json!("ORD-02")],
                    vec![json!(2), json!("ORD-01")],
                ],
                columns: None,
                max_rows: None,
                timeout: None,
            },
        )
        .await
        .expect("composite pk snapshot");
    assert_eq!(snap_orders.matched_rows, 2);

    // 3. 无主键表必须被明确拒绝（ADR-001 §2.3）。
    let no_pk_err = mgr
        .snapshot_rows_by_pk(
            conn_ref,
            &PkSnapshotRequest {
                schema: None,
                table: "audit_scratch".into(),
                primary_key_columns: vec!["note".into()],
                key_values: vec![vec![json!("no-pk-row")]],
                columns: None,
                max_rows: None,
                timeout: None,
            },
        )
        .await
        .expect_err("table without PK must be rejected");
    assert!(matches!(no_pk_err, ConnError::PreviewUnavailable { .. }));

    // 4. 流式分批导出：25 行按每批 10 行分 3 批输出。
    let mut stream = mgr
        .export_query_stream(
            conn_ref,
            &DbExportRequest {
                sql: "SELECT id, username FROM users ORDER BY id".into(),
                batch_size: Some(10),
                max_rows: Some(100),
                timeout: Some(Duration::from_secs(10)),
            },
        )
        .await
        .expect("start export stream");

    let mut batches = Vec::new();
    while let Some(item) = stream.next_batch().await {
        batches.push(item.expect("batch ok"));
    }
    assert_eq!(batches.len(), 3);
    assert_eq!(batches[0].rows.len(), 10);
    assert!(!batches[0].is_final);
    assert_eq!(batches[1].rows.len(), 10);
    assert!(!batches[1].is_final);
    assert_eq!(batches[2].rows.len(), 5);
    assert!(batches[2].is_final);
    assert!(!batches[2].truncated);
    assert_eq!(batches[2].total_rows_so_far, 25);

    // 5. 流式导出命中 max_rows 截断。
    let mut capped = mgr
        .export_query_stream(
            conn_ref,
            &DbExportRequest {
                sql: "SELECT id FROM users ORDER BY id".into(),
                batch_size: Some(5),
                max_rows: Some(12),
                timeout: Some(Duration::from_secs(10)),
            },
        )
        .await
        .unwrap();
    let mut capped_total = 0usize;
    let mut saw_truncated = false;
    while let Some(item) = capped.next_batch().await {
        let b = item.unwrap();
        capped_total += b.rows.len();
        if b.is_final {
            saw_truncated = b.truncated;
        }
    }
    assert_eq!(capped_total, 12);
    assert!(saw_truncated);

    // 6. 消费者提前 Drop 导出流：无限递归 CTE 被立即中断，连接池立刻可复用。
    {
        let mut inf_stream = mgr
            .export_query_stream(
                conn_ref,
                &DbExportRequest {
                    sql: "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT x FROM c".into(),
                    batch_size: Some(5),
                    max_rows: Some(100_000),
                    timeout: Some(Duration::from_secs(5)),
                },
            )
            .await
            .unwrap();
        let first = inf_stream.next_batch().await.unwrap().unwrap();
        assert_eq!(first.rows.len(), 5);
        // 立刻 drop，不再继续消费。
    }
    let health = mgr
        .query_readonly(conn_ref, "SELECT COUNT(*) FROM users", None, None)
        .await
        .expect("pool healthy after early export drop");
    assert_eq!(health.rows, vec![vec![json!(25)]]);

    mgr.close().await;
}

#[tokio::test]
async fn db_session_discards_connection_and_rolls_back_manual_begin_and_temp_state_on_close_and_drop()
 {
    let tmp = TempDirGuard::new("session-discard");
    let db_path = tmp.db_path("session_discard.sqlite3");
    seed_db(&db_path).await;

    let (_vault, mgr, conn_ref) = setup_vault_and_manager(&db_path, Environment::Dev).await;

    // 1. 手动 execute("BEGIN") + INSERT 后未调 commit 直接 close()：
    //    即使 in_transaction == false，关闭时也必须尽力 ROLLBACK 并销毁物理连接，绝不污染共享池。
    {
        let mut s1 = mgr
            .open_session(conn_ref, DbSessionMode::ReadWrite)
            .await
            .unwrap();
        assert!(!s1.in_transaction());
        s1.execute("BEGIN", None).await.unwrap();
        s1.execute(
            "INSERT INTO users (id, username, score, active) VALUES (901, 'manual_close_leak', 1.0, 1)",
            None,
        )
        .await
        .unwrap();
        s1.close().await.unwrap();
    }
    let after_close = mgr
        .query_readonly(
            conn_ref,
            "SELECT COUNT(*) FROM users WHERE id = 901",
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        after_close.rows,
        vec![vec![json!(0)]],
        "手动 BEGIN + INSERT 后 close() 必须回滚未提交写入"
    );

    // 2. 手动 execute("BEGIN") + INSERT 后直接 drop(session)：
    //    同样必须回滚并物理关闭，不锁表、不把未提交事务归还共享池。
    {
        let mut s2 = mgr
            .open_session(conn_ref, DbSessionMode::ReadWrite)
            .await
            .unwrap();
        assert!(!s2.in_transaction());
        s2.execute("BEGIN", None).await.unwrap();
        s2.execute(
            "INSERT INTO users (id, username, score, active) VALUES (902, 'manual_drop_leak', 2.0, 1)",
            None,
        )
        .await
        .unwrap();
        drop(s2);
    }
    // 稍作让步待 Drop 异步回滚与物理关连完成，随后验证共享写池健康可用且无脏数据。
    tokio::time::sleep(Duration::from_millis(80)).await;
    let after_drop = mgr
        .query_readonly(
            conn_ref,
            "SELECT COUNT(*) FROM users WHERE id = 902",
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        after_drop.rows,
        vec![vec![json!(0)]],
        "手动 BEGIN + INSERT 后 drop() 必须回滚未提交写入"
    );
    // 共享写池可立即正常执行写入，证明未被前序未提交连接锁死或污染。
    let clean_write = mgr
        .execute_write(
            conn_ref,
            "INSERT INTO users (id, username, score, active) VALUES (903, 'clean_after_drop', 3.0, 1)",
            None,
        )
        .await
        .expect("write pool must stay clean after session close/drop");
    assert_eq!(clean_write.rows_affected, 1);

    // 3. 会话级临时表验证物理连接已销毁（若连接被归还复用，后续会话仍能查到 TEMP TABLE）。
    {
        let mut s3 = mgr
            .open_session(conn_ref, DbSessionMode::ReadWrite)
            .await
            .unwrap();
        s3.execute("CREATE TEMP TABLE tmp_dirty_probe (v INTEGER)", None)
            .await
            .unwrap();
        s3.execute("INSERT INTO tmp_dirty_probe VALUES (42)", None)
            .await
            .unwrap();
        s3.close().await.unwrap();
    }
    let mut s4 = mgr
        .open_session(conn_ref, DbSessionMode::ReadWrite)
        .await
        .unwrap();
    let probe_err = s4
        .query("SELECT v FROM tmp_dirty_probe", None, None)
        .await
        .expect_err("物理连接已销毁，新会话绝不得看到前序会话的 TEMP TABLE");
    assert!(matches!(probe_err, ConnError::QueryFailed { .. }));
    s4.close().await.unwrap();

    // 4. 多表 UPDATE ... FROM 导致自动合成采样 SQL 执行失败时，preview_dml_in_tx 应优雅降级为空采样、
    //    准确返回 rows_affected 并保持零副作用。
    let multi_table_preview = mgr
        .preview_dml_in_tx(
            conn_ref,
            &DmlPreviewRequest::new(
                "UPDATE users SET score = score + oi.qty FROM order_items oi WHERE users.id = oi.tenant_id AND oi.order_no = 'ORD-01'",
            ),
        )
        .await
        .expect("auto-synthesized sample failure on multi-table UPDATE FROM should degrade gracefully");
    assert_eq!(multi_table_preview.rows_affected, 2);
    assert!(multi_table_preview.rolled_back);
    assert!(multi_table_preview.before.is_empty());
    assert!(multi_table_preview.after.is_empty());

    // 确认零副作用：user 1 与 user 2 的 score 仍保持原始值 10.0 与 20.0。
    let unchanged = mgr
        .query_readonly(
            conn_ref,
            "SELECT score FROM users WHERE id IN (1, 2) ORDER BY id",
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(unchanged.rows, vec![vec![json!(10.0)], vec![json!(20.0)]]);

    mgr.close().await;
}
