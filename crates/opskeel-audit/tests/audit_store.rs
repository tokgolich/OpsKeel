//! opskeel-audit 集成测试：只用临时文件或内存 SQLite，不连接任何外部服务。

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use opskeel_audit::{
    AuditDecision, AuditError, AuditEvent, AuditFilter, AuditStore, AuditStoreOptions, BreakKind,
    CONTENT_COLUMNS, ChainBreak, ChainVerification, GENESIS_HASH, OffsetDateTime, Outcome,
};
use opskeel_core::{
    CapabilityId, ConnectionRef, Environment, InvokeCtx, InvokeRequest, Principal, RiskCode,
    RiskLevel, RiskReason, Uuid,
};
use sha2::{Digest, Sha256};
use sqlx::{Connection, SqliteConnection};

/// 测试用临时目录，Drop 时删除。
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("opskeel-audit-test-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        Self(dir)
    }

    fn db(&self) -> PathBuf {
        self.0.join("audit.db")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn ctx(principal: Principal, env: Environment) -> InvokeCtx {
    InvokeCtx::from_request(
        InvokeRequest {
            principal,
            target: Some(ConnectionRef::generate()),
            parent: None,
            timeout: Duration::from_secs(30),
        },
        env,
    )
}

fn event(principal: Principal, cap: &str, decision: AuditDecision, n: u64) -> AuditEvent {
    let c = ctx(principal, Environment::Test);
    let mut ev = AuditEvent::from_ctx(
        &c,
        CapabilityId::new(cap).unwrap(),
        format!("UPDATE t SET a = 1 WHERE id = {n}"),
        Sha256::digest(n.to_be_bytes()).into(),
        RiskLevel::L2,
        decision,
    );
    ev.risk_reasons = vec![RiskReason::new(RiskCode::BoundedWrite, "带条件的有界写")];
    if matches!(decision, AuditDecision::Allow | AuditDecision::Approved) {
        ev.outcome = Some(Outcome::Ok);
        ev.rows_affected = Some(n);
        ev.duration_ms = Some(n * 2);
    }
    if decision == AuditDecision::Approved {
        ev.approver = Some("human:desktop-1".into());
    }
    ev
}

fn human() -> Principal {
    Principal::Human {
        device: "desktop-1".into(),
    }
}

async fn raw_conn(path: &Path) -> SqliteConnection {
    SqliteConnection::connect(&format!("sqlite://{}", path.display()))
        .await
        .expect("打开原始连接")
}

async fn count(store: &AuditStore) -> usize {
    let mut total = 0;
    let mut filter = AuditFilter {
        limit: 1000,
        ..Default::default()
    };
    loop {
        let page = store.search(&filter).await.unwrap();
        total += page.records.len();
        match page.next_cursor {
            Some(c) => filter.before_seq = Some(c),
            None => return total,
        }
    }
}

// ---------------------------------------------------------------- 基本链

#[tokio::test]
async fn append_builds_chain_from_genesis() {
    let store = AuditStore::open_in_memory().await.unwrap();
    assert_eq!(
        store.verify_chain().await.unwrap(),
        ChainVerification::Intact {
            rows: 0,
            head_hash: GENESIS_HASH.into()
        }
    );
    let r1 = store
        .append(&event(human(), "db.query", AuditDecision::Allow, 1))
        .await
        .unwrap();
    let r2 = store
        .append(&event(human(), "db.query", AuditDecision::Allow, 2))
        .await
        .unwrap();
    assert_eq!((r1.seq, r2.seq), (1, 2));
    assert_eq!(r1.prev_hash, GENESIS_HASH);
    assert_eq!(r2.prev_hash, r1.hash);
    assert_ne!(r1.hash, r2.hash);
    assert_eq!(
        store.verify_chain().await.unwrap(),
        ChainVerification::Intact {
            rows: 2,
            head_hash: r2.hash
        }
    );
}

#[tokio::test]
async fn appended_event_roundtrips_and_ts_is_utc() {
    let dir = TempDir::new();
    let store = AuditStore::open(dir.db()).await.unwrap();
    let mut ev = event(human(), "db.exec", AuditDecision::Approved, 7);
    // 东八区时间写入后应转为 UTC
    ev.ts = OffsetDateTime::from_unix_timestamp(1_800_000_000)
        .unwrap()
        .to_offset(time::UtcOffset::from_hms(8, 0, 0).unwrap());
    let rec = store.append(&ev).await.unwrap();
    assert_eq!(rec.event, ev, "OffsetDateTime 比较按时刻，与偏移无关");
    assert_eq!(rec.event.ts.offset(), time::UtcOffset::UTC);

    let page = store.search(&AuditFilter::default()).await.unwrap();
    assert_eq!(page.records, vec![rec]);

    let mut conn = raw_conn(&dir.db()).await;
    let ts: String = sqlx::query_scalar("SELECT ts FROM audit_events WHERE seq = 1")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(ts, "2027-01-15T08:00:00.000000Z");
}

#[tokio::test]
async fn reopen_runs_migrations_idempotently_and_continues_chain() {
    let dir = TempDir::new();
    {
        let store = AuditStore::open(dir.db()).await.unwrap();
        store
            .append(&event(human(), "db.query", AuditDecision::Allow, 1))
            .await
            .unwrap();
        store.close().await;
    }
    let store = AuditStore::open(dir.db()).await.unwrap();
    let r = store
        .append(&event(human(), "db.query", AuditDecision::Allow, 2))
        .await
        .unwrap();
    assert_eq!(r.seq, 2);
    assert!(store.verify_chain().await.unwrap().is_intact());
}

// ------------------------------------------------- 契约 17 节第 6、8 条

/// 契约 17-1 / 17-6：被拒绝、审批超时的调用同样落审计，可按判定检索。
#[tokio::test]
async fn denied_and_expired_invocations_are_audited() {
    let store = AuditStore::open_in_memory().await.unwrap();
    let agent = Principal::AcpAgent {
        session: Uuid::now_v7(),
        agent: "claude-code".into(),
    };
    let mut denied = AuditEvent::from_ctx(
        &ctx(agent.clone(), Environment::Prod),
        CapabilityId::new("db.exec").unwrap(),
        "UPDATE users SET status = 0",
        [1u8; 32],
        RiskLevel::L3,
        AuditDecision::Denied,
    );
    // 固定亚微秒部分，避免结果依赖操作系统时钟精度。
    denied.ts = denied.ts.replace_nanosecond(123_456_789).unwrap();
    denied.risk_reasons = vec![RiskReason::new(RiskCode::NoWhereWrite, "UPDATE 没有 WHERE")];
    let expired = AuditEvent::from_ctx(
        &ctx(human(), Environment::Test),
        CapabilityId::new("db.exec").unwrap(),
        "DELETE FROM t WHERE id = ?",
        [2u8; 32],
        RiskLevel::L2,
        AuditDecision::Expired,
    );
    store.append(&denied).await.unwrap();
    store.append(&expired).await.unwrap();

    let by = |d| AuditFilter {
        decision: Some(d),
        ..Default::default()
    };
    let d = store.search(&by(AuditDecision::Denied)).await.unwrap();
    assert_eq!(d.records.len(), 1);
    // 存储契约要求截断到微秒，不能四舍五入。
    let mut expected = denied;
    expected.ts = expected.ts.replace_nanosecond(123_456_000).unwrap();
    assert_eq!(d.records[0].event, expected);
    assert_eq!(d.records[0].event.outcome, None, "被拒绝的调用没有执行结果");
    assert_eq!(d.records[0].event.principal_label, "claude-code");
    assert_eq!(d.records[0].event.principal_kind, "acp_agent");

    let e = store.search(&by(AuditDecision::Expired)).await.unwrap();
    assert_eq!(e.records.len(), 1);
    assert_eq!(e.records[0].event.decision, AuditDecision::Expired);
    assert!(store.verify_chain().await.unwrap().is_intact());
}

/// 契约 17-8：审计写不进去（数据库被其他写者锁住）时 append 返回错误，不吞错误、不写半行。
#[tokio::test]
async fn append_returns_error_when_database_is_locked() {
    let dir = TempDir::new();
    let store = AuditStore::open_with(
        dir.db(),
        AuditStoreOptions {
            busy_timeout: Duration::from_millis(200),
            max_connections: 2,
        },
    )
    .await
    .unwrap();
    store
        .append(&event(human(), "db.query", AuditDecision::Allow, 1))
        .await
        .unwrap();

    // 另一个“进程”拿住独占写锁
    let mut locker = raw_conn(&dir.db()).await;
    sqlx::query("BEGIN EXCLUSIVE")
        .execute(&mut locker)
        .await
        .unwrap();

    let result = store
        .append(&event(human(), "db.exec", AuditDecision::Allow, 2))
        .await;
    assert!(
        matches!(result, Err(AuditError::Database(_))),
        "被锁时必须返回数据库错误，实际：{result:?}"
    );

    sqlx::query("ROLLBACK").execute(&mut locker).await.unwrap();
    drop(locker);
    assert_eq!(count(&store).await, 1, "失败的追加不得留下任何行");
    assert!(store.verify_chain().await.unwrap().is_intact());

    // 锁释放后恢复正常，链接续
    let r = store
        .append(&event(human(), "db.exec", AuditDecision::Allow, 3))
        .await
        .unwrap();
    assert_eq!(r.seq, 2);
}

/// 契约 17-8：审计库不可用（已关闭）时 append 返回错误。
#[tokio::test]
async fn append_returns_error_when_store_is_closed() {
    let store = AuditStore::open_in_memory().await.unwrap();
    store.close().await;
    let result = store
        .append(&event(human(), "db.query", AuditDecision::Allow, 1))
        .await;
    assert!(matches!(result, Err(AuditError::Database(_))), "{result:?}");
}

/// 事件本身不合法时 append 返回错误，不截断写入。
#[tokio::test]
async fn append_rejects_out_of_range_values() {
    let store = AuditStore::open_in_memory().await.unwrap();
    let mut ev = event(human(), "db.query", AuditDecision::Allow, 1);
    ev.duration_ms = Some(u64::MAX);
    assert!(matches!(
        store.append(&ev).await,
        Err(AuditError::InvalidEvent(_))
    ));
    assert_eq!(count(&store).await, 0);
}

// ------------------------------------------------------- 只追加触发器

#[tokio::test]
async fn update_and_delete_are_rejected_by_database() {
    let dir = TempDir::new();
    let store = AuditStore::open(dir.db()).await.unwrap();
    for n in 1..=3 {
        store
            .append(&event(human(), "db.query", AuditDecision::Allow, n))
            .await
            .unwrap();
    }
    let mut conn = raw_conn(&dir.db()).await;
    for sql in [
        "UPDATE audit_events SET payload_redacted = 'x' WHERE seq = 2",
        "UPDATE audit_events SET hash = hash",
        "DELETE FROM audit_events WHERE seq = 3",
        "DELETE FROM audit_events",
    ] {
        let err = sqlx::query(sql)
            .execute(&mut conn)
            .await
            .expect_err(sql)
            .to_string();
        assert!(err.contains("append-only"), "{sql} 应被触发器拒绝：{err}");
    }
    assert_eq!(count(&store).await, 3);
    assert!(store.verify_chain().await.unwrap().is_intact());
}

// ------------------------------------------------------------ 篡改定位

const ROWS: u64 = 5;
const TARGET: i64 = 3;

/// 建库写 5 行，返回（临时目录、store、绕过触发器的原始连接）。
async fn tamper_fixture() -> (TempDir, AuditStore, SqliteConnection) {
    let dir = TempDir::new();
    let store = AuditStore::open(dir.db()).await.unwrap();
    let agent = Principal::BuiltinAgent {
        session: Uuid::now_v7(),
        model: "example-model".into(),
    };
    let mcp = Principal::McpClient {
        client: "cursor".into(),
        grant: Uuid::now_v7(),
    };
    // 第 3 行（TARGET）为 MCP 客户端，使 grant_id 在被篡改行上非空；偶数行为 Agent（session_id 非空）
    for n in 1..=ROWS {
        let p = match n {
            3 => mcp.clone(),
            n if n % 2 == 0 => agent.clone(),
            _ => human(),
        };
        store
            .append(&event(p, "db.exec", AuditDecision::Approved, n))
            .await
            .unwrap();
    }
    assert!(store.verify_chain().await.unwrap().is_intact());
    // 模拟攻击者直接改库文件：先删掉只追加触发器
    let mut conn = raw_conn(&dir.db()).await;
    for t in ["audit_events_reject_update", "audit_events_reject_delete"] {
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP TRIGGER {t}")))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    (dir, store, conn)
}

/// 篡改任意一行的任意内容列（含改成 NULL 或改类型），verify_chain 都定位到该行。
#[tokio::test]
async fn tampering_any_content_column_is_located() {
    for column in CONTENT_COLUMNS {
        // 每列测两种改法：改成另一个文本、改成另一个整数（类型也算内容）
        for new_value in ["'tampered'", "424242"] {
            let (_dir, store, mut conn) = tamper_fixture().await;
            let sql =
                format!("UPDATE audit_events SET {column} = {new_value} WHERE seq = {TARGET}");
            let changed = sqlx::query(sqlx::AssertSqlSafe(sql.clone()))
                .execute(&mut conn)
                .await
                .unwrap()
                .rows_affected();
            assert_eq!(changed, 1, "{sql}");
            assert_eq!(
                store.verify_chain().await.unwrap(),
                ChainVerification::Broken(ChainBreak {
                    seq: TARGET,
                    kind: BreakKind::HashMismatch
                }),
                "篡改 {column} = {new_value} 未被定位"
            );
        }
    }
}

/// 可为空的列被清成 NULL 也能定位（rows_affected 等在 fixture 中均非空）。
#[tokio::test]
async fn nulling_a_nullable_column_is_located() {
    for column in [
        "session_id",
        "grant_id",
        "connection_id",
        "approver",
        "outcome",
        "rows_affected",
        "duration_ms",
    ] {
        let (_dir, store, mut conn) = tamper_fixture().await;
        // 选一行该列非空的：session_id 只在偶数行（Agent）非空
        let seq = if column == "session_id" { 4 } else { TARGET };
        let sql = format!("UPDATE audit_events SET {column} = NULL WHERE seq = {seq}");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(&mut conn)
            .await
            .unwrap();
        assert_eq!(
            store.verify_chain().await.unwrap(),
            ChainVerification::Broken(ChainBreak {
                seq,
                kind: BreakKind::HashMismatch
            }),
            "{column} 置空未被定位"
        );
    }
}

#[tokio::test]
async fn tampering_hash_columns_is_located() {
    let (_dir, store, mut conn) = tamper_fixture().await;
    sqlx::query(
        "UPDATE audit_events \
         SET hash = CASE WHEN substr(hash, 1, 2) = 'ff' THEN '00' ELSE 'ff' END || substr(hash, 3) \
         WHERE seq = 3",
    )
    .execute(&mut conn)
    .await
    .unwrap();
    assert_eq!(
        store.verify_chain().await.unwrap(),
        ChainVerification::Broken(ChainBreak {
            seq: 3,
            kind: BreakKind::HashMismatch
        })
    );

    let (_dir, store, mut conn) = tamper_fixture().await;
    sqlx::query(
        "UPDATE audit_events \
         SET prev_hash = CASE WHEN substr(prev_hash, 1, 2) = 'ff' THEN '00' ELSE 'ff' END || substr(prev_hash, 3) \
         WHERE seq = 3",
    )
    .execute(&mut conn)
    .await
    .unwrap();
    assert_eq!(
        store.verify_chain().await.unwrap(),
        ChainVerification::Broken(ChainBreak {
            seq: 3,
            kind: BreakKind::PrevHashMismatch
        })
    );
}

#[tokio::test]
async fn deleted_row_is_located() {
    let (_dir, store, mut conn) = tamper_fixture().await;
    sqlx::query("DELETE FROM audit_events WHERE seq = 3")
        .execute(&mut conn)
        .await
        .unwrap();
    assert_eq!(
        store.verify_chain().await.unwrap(),
        ChainVerification::Broken(ChainBreak {
            seq: 4,
            kind: BreakKind::SeqGap { expected: 3 }
        })
    );
}

#[tokio::test]
async fn malformed_storage_type_is_located() {
    let (_dir, store, mut conn) = tamper_fixture().await;
    sqlx::query("UPDATE audit_events SET payload_redacted = X'00FF' WHERE seq = 3")
        .execute(&mut conn)
        .await
        .unwrap();
    assert_eq!(
        store.verify_chain().await.unwrap(),
        ChainVerification::Broken(ChainBreak {
            seq: 3,
            kind: BreakKind::Malformed {
                column: "payload_redacted"
            }
        })
    );
    // 检索遇到损坏行时报告错误，而不是悄悄跳过
    assert!(matches!(
        store.search(&AuditFilter::default()).await,
        Err(AuditError::Corrupt { seq: 3, .. })
    ));
}

// ---------------------------------------------------------------- 并发

/// 同一 store 并发追加 100 条：seq 连续、链完整、无分叉。
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_appends_keep_chain_intact() {
    let dir = TempDir::new();
    let store = Arc::new(AuditStore::open(dir.db()).await.unwrap());
    let mut handles = Vec::new();
    for n in 0..100u64 {
        let store = Arc::clone(&store);
        handles.push(tokio::spawn(async move {
            store
                .append(&event(human(), "db.query", AuditDecision::Allow, n))
                .await
                .map(|r| r.seq)
        }));
    }
    let mut seqs = Vec::new();
    for h in handles {
        seqs.push(h.await.unwrap().unwrap());
    }
    seqs.sort_unstable();
    assert_eq!(seqs, (1..=100).collect::<Vec<i64>>());
    match store.verify_chain().await.unwrap() {
        ChainVerification::Intact { rows, .. } => assert_eq!(rows, 100),
        other => panic!("链断裂：{other:?}"),
    }
}

/// 两个独立 store 实例（模拟桌面端与 CLI 两个进程）同时写同一文件：
/// 进程内互斥锁不起作用，只靠 BEGIN IMMEDIATE 保证链不分叉。
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_appends_from_two_store_instances_keep_chain_intact() {
    let dir = TempDir::new();
    let opts = AuditStoreOptions {
        busy_timeout: Duration::from_secs(30),
        max_connections: 4,
    };
    let a = Arc::new(AuditStore::open_with(dir.db(), opts.clone()).await.unwrap());
    let b = Arc::new(AuditStore::open_with(dir.db(), opts).await.unwrap());
    let mut handles = Vec::new();
    for n in 0..100u64 {
        let store = Arc::clone(if n % 2 == 0 { &a } else { &b });
        handles.push(tokio::spawn(async move {
            store
                .append(&event(
                    Principal::Cli { tty: false },
                    "db.query",
                    AuditDecision::Allow,
                    n,
                ))
                .await
                .map(|r| r.seq)
        }));
    }
    for h in handles {
        h.await.unwrap().unwrap();
    }
    match a.verify_chain().await.unwrap() {
        ChainVerification::Intact { rows, .. } => assert_eq!(rows, 100),
        other => panic!("链断裂：{other:?}"),
    }
}

// ---------------------------------------------------------------- 检索

/// MCP 客户端调用的授权记录 id 落库、可检索、往返一致；其他主体为 NULL。
#[tokio::test]
async fn mcp_grant_id_is_recorded_and_roundtrips() {
    let dir = TempDir::new();
    let store = AuditStore::open(dir.db()).await.unwrap();
    let grant = Uuid::now_v7();
    let mcp = Principal::McpClient {
        client: "cursor".into(),
        grant,
    };
    let ev = event(mcp, "sftp.write", AuditDecision::Denied, 1);
    assert_eq!(ev.grant_id, Some(grant), "from_ctx 应自动填入 grant_id");
    assert_eq!(ev.principal_label, "mcp:cursor");
    let rec = store.append(&ev).await.unwrap();
    assert_eq!(rec.event.grant_id, Some(grant));
    store
        .append(&event(human(), "db.query", AuditDecision::Allow, 2))
        .await
        .unwrap();

    let page = store
        .search(&AuditFilter {
            principal_kind: Some("mcp_client".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.records, vec![rec]);

    let mut conn = raw_conn(&dir.db()).await;
    let rows: Vec<(i64, Option<String>)> =
        sqlx::query_as("SELECT seq, grant_id FROM audit_events ORDER BY seq")
            .fetch_all(&mut conn)
            .await
            .unwrap();
    assert_eq!(rows, vec![(1, Some(grant.to_string())), (2, None)]);
    assert!(store.verify_chain().await.unwrap().is_intact());
}

#[tokio::test]
async fn search_filters_and_paginates() {
    let store = AuditStore::open_in_memory().await.unwrap();
    let session = Uuid::now_v7();
    let agent = Principal::BuiltinAgent {
        session,
        model: "example-model".into(),
    };
    let mcp = Principal::McpClient {
        client: "cursor".into(),
        grant: Uuid::now_v7(),
    };
    let base = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    // 30 行：10 行人工 db.query allow、10 行 Agent db.exec denied、10 行 MCP ssh.exec approved
    for n in 0..30u64 {
        let (p, cap, d) = match n % 3 {
            0 => (human(), "db.query", AuditDecision::Allow),
            1 => (agent.clone(), "db.exec", AuditDecision::Denied),
            _ => (mcp.clone(), "ssh.exec", AuditDecision::Approved),
        };
        let mut ev = event(p, cap, d, n);
        ev.ts = base + time::Duration::minutes(n as i64);
        store.append(&ev).await.unwrap();
    }

    let all = store.search(&AuditFilter::default()).await.unwrap();
    assert_eq!(all.records.len(), 30);
    assert_eq!(all.records[0].seq, 30, "从新到旧");
    assert_eq!(all.next_cursor, None);

    let only = |f: AuditFilter| {
        let store = &store;
        async move { store.search(&f).await.unwrap().records }
    };

    let r = only(AuditFilter {
        session_id: Some(session),
        ..Default::default()
    })
    .await;
    assert_eq!(r.len(), 10);
    assert!(r.iter().all(|x| x.event.session_id == Some(session)));

    let r = only(AuditFilter {
        principal_kind: Some("mcp_client".into()),
        ..Default::default()
    })
    .await;
    assert_eq!(r.len(), 10);
    assert!(r.iter().all(|x| x.event.principal_label == "mcp:cursor"));
    assert!(r.iter().all(|x| x.event.grant_id.is_some()));

    let r = only(AuditFilter {
        capability: Some(CapabilityId::new("db.query").unwrap()),
        ..Default::default()
    })
    .await;
    assert_eq!(r.len(), 10);
    assert!(r.iter().all(|x| x.event.capability.as_str() == "db.query"));

    let r = only(AuditFilter {
        decision: Some(AuditDecision::Denied),
        principal_kind: Some("builtin_agent".into()),
        ..Default::default()
    })
    .await;
    assert_eq!(r.len(), 10);

    let r = only(AuditFilter {
        decision: Some(AuditDecision::Denied),
        principal_kind: Some("human".into()),
        ..Default::default()
    })
    .await;
    assert!(r.is_empty(), "条件取交集");

    // 时间范围 [base+5min, base+15min) → n = 5..=14，共 10 行；输入用非 UTC 偏移也应正确
    let r = only(AuditFilter {
        since: Some(
            (base + time::Duration::minutes(5))
                .to_offset(time::UtcOffset::from_hms(8, 0, 0).unwrap()),
        ),
        until: Some(base + time::Duration::minutes(15)),
        ..Default::default()
    })
    .await;
    assert_eq!(r.len(), 10);
    assert_eq!(r.first().unwrap().seq, 15);
    assert_eq!(r.last().unwrap().seq, 6);

    // 分页：每页 7 条，翻完正好 30 条且不重复
    let mut filter = AuditFilter {
        limit: 7,
        ..Default::default()
    };
    let mut seen = Vec::new();
    let mut pages = 0;
    loop {
        let page = store.search(&filter).await.unwrap();
        pages += 1;
        assert!(page.records.len() <= 7);
        seen.extend(page.records.iter().map(|r| r.seq));
        match page.next_cursor {
            Some(c) => filter.before_seq = Some(c),
            None => break,
        }
    }
    assert_eq!(pages, 5);
    assert_eq!(seen, (1..=30).rev().collect::<Vec<i64>>());
}

// ---------------------------------------------------------- 不额外泄露

/// 调用方给的参数里含随机“密码”：参数只以哈希形式、载荷只以脱敏后形式交给审计层，
/// 全库文件（含 WAL/SHM）字节搜索都找不到该密码——审计层不会额外泄露。
#[tokio::test]
async fn audit_layer_does_not_leak_secret_it_was_not_given() {
    let dir = TempDir::new();
    let secret = format!("pw-{}", Uuid::now_v7().simple());
    let params = format!(r#"{{"sql":"ALTER USER app IDENTIFIED BY '{secret}'"}}"#);
    let marker = format!("redacted-marker-{}", Uuid::now_v7().simple());

    let store = AuditStore::open(dir.db()).await.unwrap();
    let mut ev = AuditEvent::from_ctx(
        &ctx(human(), Environment::Dev),
        CapabilityId::new("db.exec").unwrap(),
        format!("ALTER USER app IDENTIFIED BY '***' /* {marker} */"),
        Sha256::digest(params.as_bytes()).into(),
        RiskLevel::L3,
        AuditDecision::Approved,
    );
    ev.outcome = Some(Outcome::Error);
    ev.error = Some("权限不足（已脱敏）".into());
    store.append(&ev).await.unwrap();
    store.close().await;

    let mut found_marker = false;
    for entry in std::fs::read_dir(&dir.0).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        assert!(
            !bytes.windows(secret.len()).any(|w| w == secret.as_bytes()),
            "审计库文件中出现了明文密码"
        );
        found_marker |= bytes.windows(marker.len()).any(|w| w == marker.as_bytes());
    }
    assert!(found_marker, "扫描本身必须有效：脱敏载荷应能在库文件中找到");
}

// ------------------------------------------------------ 链首异常序号与跨批次校验

/// 在保留原有记录与触发器的前提下，向 `audit_events` 直接插入一条非正 `seq` 的异常行，
/// 验证 `verify_chain` 不会因 `WHERE seq > 0` 漏检，而是指向该异常行并报告 `SeqGap { expected: 1 }`。
#[tokio::test]
async fn non_positive_seq_at_chain_head_is_detected() {
    for bad_seq in [0_i64, -1_i64, i64::MIN] {
        let dir = TempDir::new();
        let store = AuditStore::open(dir.db()).await.unwrap();
        let r1 = store
            .append(&event(human(), "db.query", AuditDecision::Allow, 1))
            .await
            .unwrap();
        assert_eq!(r1.seq, 1);

        let mut raw = raw_conn(&dir.db()).await;
        sqlx::query(
            "INSERT INTO audit_events (seq, invocation_id, ts, principal_kind, principal_label, \
             session_id, grant_id, capability, connection_id, environment, payload_redacted, \
             params_hash, risk_level, risk_reasons, decision, approver, outcome, rows_affected, \
             duration_ms, error, prev_hash, hash) \
             VALUES (?, ?, ?, 'human', 'human:tampered', NULL, NULL, 'db.query', NULL, 'test', \
             'SELECT 1', ?, 'L0', '[]', 'allow', NULL, 'ok', 1, 1, NULL, ?, ?)",
        )
        .bind(bad_seq)
        .bind(Uuid::now_v7().to_string())
        .bind("2026-12-12T00:00:00.000000Z")
        .bind("a".repeat(64))
        .bind("1".repeat(64))
        .bind("2".repeat(64))
        .execute(&mut raw)
        .await
        .unwrap();
        raw.close().await.unwrap();

        assert_eq!(
            count(&store).await,
            2,
            "bad_seq={bad_seq} 应真实存在且与正常行并存"
        );
        assert_eq!(
            store.verify_chain().await.unwrap(),
            ChainVerification::Broken(ChainBreak {
                seq: bad_seq,
                kind: BreakKind::SeqGap { expected: 1 },
            }),
            "bad_seq={bad_seq} 必须被检出为链首 SeqGap"
        );
    }

    // 仅有单条非正序号记录（无正常 seq=1）也必须被检出
    let dir = TempDir::new();
    let store = AuditStore::open(dir.db()).await.unwrap();
    let mut raw = raw_conn(&dir.db()).await;
    sqlx::query(
        "INSERT INTO audit_events (seq, invocation_id, ts, principal_kind, principal_label, \
         session_id, grant_id, capability, connection_id, environment, payload_redacted, \
         params_hash, risk_level, risk_reasons, decision, approver, outcome, rows_affected, \
         duration_ms, error, prev_hash, hash) \
         VALUES (?, ?, ?, 'human', 'human:tampered', NULL, NULL, 'db.query', NULL, 'test', \
         'SELECT 1', ?, 'L0', '[]', 'allow', NULL, 'ok', 1, 1, NULL, ?, ?)",
    )
    .bind(i64::MIN)
    .bind(Uuid::now_v7().to_string())
    .bind("2026-12-12T00:00:00.000000Z")
    .bind("a".repeat(64))
    .bind(GENESIS_HASH)
    .bind("2".repeat(64))
    .execute(&mut raw)
    .await
    .unwrap();
    raw.close().await.unwrap();

    assert_eq!(
        store.verify_chain().await.unwrap(),
        ChainVerification::Broken(ChainBreak {
            seq: i64::MIN,
            kind: BreakKind::SeqGap { expected: 1 },
        })
    );
}

/// 验证空表与超过单批（1000 行）的正常跨批次分页校验均正确完成。
#[tokio::test]
async fn verify_chain_handles_empty_table_and_multi_batch_pagination() {
    let store = AuditStore::open_in_memory().await.unwrap();
    assert_eq!(
        store.verify_chain().await.unwrap(),
        ChainVerification::Intact {
            rows: 0,
            head_hash: GENESIS_HASH.into(),
        }
    );

    let total: u64 = 1005;
    let mut last_hash = String::new();
    for i in 1..=total {
        let rec = store
            .append(&event(human(), "db.query", AuditDecision::Allow, i))
            .await
            .unwrap();
        assert_eq!(rec.seq, i as i64);
        last_hash = rec.hash;
    }

    assert_eq!(
        store.verify_chain().await.unwrap(),
        ChainVerification::Intact {
            rows: total,
            head_hash: last_hash,
        }
    );
}
