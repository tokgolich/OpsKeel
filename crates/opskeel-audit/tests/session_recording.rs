//! T027 集成测试：会话生命周期只追加迁移、缺口检测与 asciicast v2 录像器。
//! 仅使用临时目录、内存 SQLite 与本地内存故障注入，不连接任何外部服务。

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use opskeel_audit::{
    AsciicastRecorder, AuditDecision, AuditError, AuditEvent, AuditStore, AuditStoreOptions,
    BreakKind, ChainBreak, ChainVerification, GENESIS_HASH, GapReason, OffsetDateTime,
    RecorderConfig, RecorderError, SESSION_CONTENT_COLUMNS, SessionAuditStore, SessionClosedEvent,
    SessionFilter, SessionIntegrity, SessionStartedEvent, SessionType, StdinRecordingPolicy,
    StdinRiskAcknowledgement,
};
use opskeel_core::{
    CapabilityId, ConnectionRef, Environment, InvokeCtx, InvokeRequest, Principal, RiskLevel, Uuid,
};
use sha2::{Digest, Sha256};
use sqlx::{Connection, SqliteConnection};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("opskeel-session-audit-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        Self(dir)
    }

    fn db(&self) -> PathBuf {
        self.0.join("audit.db")
    }

    fn cast(&self, name: &str) -> PathBuf {
        self.0.join("recordings").join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn human() -> Principal {
    Principal::Human {
        device: "desktop-1".into(),
    }
}

async fn raw_conn(path: &Path) -> SqliteConnection {
    SqliteConnection::connect(&format!("sqlite://{}", path.display()))
        .await
        .expect("打开原始 SQLite 连接")
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// 测试用脱敏器：模拟替换 `sk-...`、`token=...` 以及多行 PEM 私钥块。
fn mock_redactor() -> opskeel_audit::RedactFn {
    Arc::new(|input: &str| {
        let mut s = input.to_owned();

        // 1. 替换多行 PEM 私钥块
        while let Some(start) = s.find("-----BEGIN PRIVATE KEY-----") {
            let Some(rel_end) = s[start..].find("-----END PRIVATE KEY-----") else {
                break;
            };
            let end = start + rel_end + "-----END PRIVATE KEY-----".len();
            s.replace_range(start..end, "[REDACTED:PRIVATE_KEY]");
        }

        // 2. 替换 sk- 后连续 >= 20 个字母/数字/下划线/短横
        s = redact_prefixed_token(&s, "sk-", 20, "[REDACTED:API_KEY]");

        // 3. 替换 token= 后连续 >= 4 个字母/数字/下划线
        s = redact_kv_token(&s, "token=", 4, "token=[REDACTED:TOKEN]");

        s
    })
}

fn redact_prefixed_token(input: &str, prefix: &str, min_tail: usize, replacement: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(prefix) {
        out.push_str(&rest[..idx]);
        let after_prefix = &rest[idx + prefix.len()..];
        let token_len = after_prefix
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
            .count();
        if token_len >= min_tail {
            out.push_str(replacement);
            rest = &after_prefix[token_len..];
        } else {
            out.push_str(prefix);
            rest = after_prefix;
        }
    }
    out.push_str(rest);
    out
}

fn redact_kv_token(input: &str, key_eq: &str, min_val: usize, replacement: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(key_eq) {
        out.push_str(&rest[..idx]);
        let after_key = &rest[idx + key_eq.len()..];
        let val_len = after_key
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        if val_len >= min_val {
            out.push_str(replacement);
            rest = &after_key[val_len..];
        } else {
            out.push_str(key_eq);
            rest = after_key;
        }
    }
    out.push_str(rest);
    out
}

/// 可注入写入/刷盘故障的内存 Writer。
struct FaultyWriter {
    written: Arc<Mutex<Vec<u8>>>,
    write_calls: Arc<AtomicUsize>,
    fail_on_write_call: Option<usize>,
    fail_on_flush_call: Option<usize>,
    flush_calls: Arc<AtomicUsize>,
    fail_all_subsequent: Arc<AtomicBool>,
}

impl FaultyWriter {
    fn new(fail_on_write_call: Option<usize>, fail_on_flush_call: Option<usize>) -> Self {
        Self {
            written: Arc::new(Mutex::new(Vec::new())),
            write_calls: Arc::new(AtomicUsize::new(0)),
            fail_on_write_call,
            fail_on_flush_call,
            flush_calls: Arc::new(AtomicUsize::new(0)),
            fail_all_subsequent: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl Write for FaultyWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let call = self.write_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if self.fail_all_subsequent.load(Ordering::SeqCst) || self.fail_on_write_call == Some(call)
        {
            self.fail_all_subsequent.store(true, Ordering::SeqCst);
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "simulated disk full on write",
            ));
        }
        self.written.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let call = self.flush_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if self.fail_on_flush_call == Some(call) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "simulated flush failure",
            ));
        }
        Ok(())
    }
}

fn parse_asciicast_v2(text: &str) -> (serde_json::Value, Vec<(f64, String, String)>) {
    let mut lines = text.lines();
    let header_line = lines.next().expect("应存在 header 行");
    let header: serde_json::Value =
        serde_json::from_str(header_line).expect("header 应为合法 JSON");
    assert_eq!(header["version"], 2);
    assert!(header["width"].as_u64().unwrap() > 0);
    assert!(header["height"].as_u64().unwrap() > 0);
    assert!(header["timestamp"].is_i64());

    let mut frames = Vec::new();
    let mut prev_ts = 0.0_f64;
    for line in lines {
        let arr: serde_json::Value = serde_json::from_str(line).expect("事件帧应为合法 JSON");
        let tuple = arr.as_array().expect("事件帧应为 JSON 数组");
        assert_eq!(tuple.len(), 3);
        let ts = tuple[0].as_f64().expect("时间戳应为有限浮点数");
        assert!(ts >= 0.0 && ts.is_finite());
        assert!(ts >= prev_ts, "时间戳必须单调不减：{ts} < {prev_ts}");
        prev_ts = ts;
        let kind = tuple[1].as_str().expect("事件类型应为字符串").to_owned();
        assert!(matches!(kind.as_str(), "o" | "i"));
        let data = tuple[2].as_str().expect("事件数据应为字符串").to_owned();
        frames.push((ts, kind, data));
    }
    (header, frames)
}

// ------------------------------------------------------ 1. 迁移幂等与同库共存

#[tokio::test]
async fn migrations_are_idempotent_and_coexist_with_audit_store() {
    let dir = TempDir::new();

    // 先由现有 AuditStore 打开并写入主审计表
    let main_store = AuditStore::open(dir.db()).await.unwrap();
    let ctx = InvokeCtx::from_request(
        InvokeRequest {
            principal: human(),
            target: Some(ConnectionRef::generate()),
            parent: None,
            timeout: Duration::from_secs(10),
        },
        Environment::Prod,
    );
    let ev = AuditEvent::from_ctx(
        &ctx,
        CapabilityId::new("db.query").unwrap(),
        "SELECT 1",
        [1u8; 32],
        RiskLevel::L0,
        AuditDecision::Allow,
    );
    main_store.append(&ev).await.unwrap();

    // 同一 SQLite 文件打开 SessionAuditStore 运行新迁移
    let session_store = SessionAuditStore::open(dir.db()).await.unwrap();
    let sid = Uuid::now_v7();
    let started = SessionStartedEvent::new(
        sid,
        SessionType::Db,
        &human(),
        Some(Uuid::now_v7()),
        Environment::Staging,
    );
    let r1 = session_store
        .record_session_started(&started)
        .await
        .unwrap();
    assert_eq!(r1.seq, 1);
    assert_eq!(r1.prev_hash, GENESIS_HASH);

    // 复用同一连接池再次构造 SessionAuditStore（验证 from_pool 幂等）
    let shared = SessionAuditStore::from_pool(session_store.pool().clone())
        .await
        .unwrap();
    let closed = SessionClosedEvent::new(
        sid,
        SessionType::Db,
        &human(),
        started.connection_id,
        Environment::Staging,
        250,
        "normal",
    );
    let r2 = shared.record_session_closed(&closed).await.unwrap();
    assert_eq!(r2.seq, 2);
    assert_eq!(r2.prev_hash, r1.hash);

    main_store.close().await;
    session_store.close().await;

    // 重启后再次以任意顺序打开 AuditStore 和 SessionAuditStore，不得报 VersionMissing
    let reopened_main = AuditStore::open(dir.db()).await.unwrap();
    assert!(reopened_main.verify_chain().await.unwrap().is_intact());
    reopened_main.append(&ev).await.unwrap();
    assert_eq!(
        match reopened_main.verify_chain().await.unwrap() {
            ChainVerification::Intact { rows, .. } => rows,
            other => panic!("主审计链异常：{other:?}"),
        },
        2
    );

    let reopened_session = SessionAuditStore::open(dir.db()).await.unwrap();
    let report = reopened_session.verify_session_integrity().await.unwrap();
    assert!(report.is_all_intact());
    assert_eq!(report.sessions.len(), 1);
}

// ------------------------------------------------------ 2. 触发器防改删与不变量

#[tokio::test]
async fn update_and_delete_triggers_reject_mutations() {
    let dir = TempDir::new();
    let store = SessionAuditStore::open(dir.db()).await.unwrap();
    let sid = Uuid::now_v7();
    let started = SessionStartedEvent::new(
        sid,
        SessionType::Tunnel,
        &human(),
        Some(Uuid::now_v7()),
        Environment::Prod,
    );
    store.record_session_started(&started).await.unwrap();
    store
        .record_session_closed(&SessionClosedEvent::new(
            sid,
            SessionType::Tunnel,
            &human(),
            started.connection_id,
            Environment::Prod,
            1000,
            "user_closed",
        ))
        .await
        .unwrap();

    let mut conn = raw_conn(&dir.db()).await;
    for sql in [
        "UPDATE session_audit_events SET close_reason = 'tampered' WHERE seq = 2",
        "UPDATE session_audit_events SET hash = hash",
        "DELETE FROM session_audit_events WHERE seq = 1",
        "DELETE FROM session_audit_events",
    ] {
        let err = sqlx::query(sql)
            .execute(&mut conn)
            .await
            .expect_err(sql)
            .to_string();
        assert!(
            err.contains("append-only"),
            "{sql} 必须被只追加触发器拒绝，实际错误：{err}"
        );
    }

    assert!(store.verify_session_chain().await.unwrap().is_intact());

    // 重复开启、重复关闭、孤儿关闭、非法哈希、空关闭原因均被拒绝
    assert!(matches!(
        store.record_session_started(&started).await,
        Err(AuditError::InvalidEvent(_))
    ));
    assert!(matches!(
        store
            .record_session_closed(&SessionClosedEvent::new(
                sid,
                SessionType::Tunnel,
                &human(),
                started.connection_id,
                Environment::Prod,
                1000,
                "duplicate",
            ))
            .await,
        Err(AuditError::InvalidEvent(_))
    ));
    assert!(matches!(
        store
            .record_session_closed(&SessionClosedEvent::new(
                Uuid::now_v7(),
                SessionType::Db,
                &human(),
                None,
                Environment::Dev,
                10,
                "orphan",
            ))
            .await,
        Err(AuditError::InvalidEvent(_))
    ));
    assert!(matches!(
        store
            .record_session_closed(&SessionClosedEvent::new(
                Uuid::now_v7(),
                SessionType::Db,
                &human(),
                None,
                Environment::Dev,
                10,
                "   ",
            ))
            .await,
        Err(AuditError::InvalidEvent(_))
    ));
    let bad_hash_closed = SessionClosedEvent::new(
        Uuid::now_v7(),
        SessionType::Pty,
        &human(),
        None,
        Environment::Dev,
        10,
        "normal",
    )
    .with_recording(dir.cast("bad.cast"), "NOT_A_VALID_SHA256", false);
    assert!(matches!(
        store.record_session_closed(&bad_hash_closed).await,
        Err(AuditError::InvalidEvent(_))
    ));
}

// ------------------------------------------------------ 3. 会话哈希链篡改定位与并发

async fn session_tamper_fixture() -> (TempDir, SessionAuditStore, SqliteConnection) {
    let dir = TempDir::new();
    let store = SessionAuditStore::open(dir.db()).await.unwrap();
    for i in 0..3 {
        let sid = Uuid::now_v7();
        let path = dir.cast(&format!("s-{i}.cast"));
        let started = SessionStartedEvent::new(
            sid,
            SessionType::Pty,
            &human(),
            Some(Uuid::now_v7()),
            Environment::Prod,
        )
        .with_recording(path.clone(), false);
        store.record_session_started(&started).await.unwrap();
        let closed = SessionClosedEvent::new(
            sid,
            SessionType::Pty,
            &human(),
            started.connection_id,
            Environment::Prod,
            500,
            "normal",
        )
        .with_recording(path, "a".repeat(64), false);
        store.record_session_closed(&closed).await.unwrap();
    }
    assert!(store.verify_session_chain().await.unwrap().is_intact());

    let mut conn = raw_conn(&dir.db()).await;
    for trigger in [
        "session_audit_events_reject_update",
        "session_audit_events_reject_delete",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP TRIGGER {trigger}")))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    (dir, store, conn)
}

#[tokio::test]
async fn session_chain_detects_tampering_on_every_content_column_and_deletion() {
    // seq=4 是第 2 个会话的 session_closed，全部 13 列均为非空值
    const TARGET: i64 = 4;

    for column in SESSION_CONTENT_COLUMNS {
        let (_dir, store, mut conn) = session_tamper_fixture().await;
        let sql = format!(
            "UPDATE session_audit_events SET {column} = 'tampered-value' WHERE seq = {TARGET}"
        );
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(&mut conn)
            .await
            .unwrap();
        assert_eq!(
            store.verify_session_chain().await.unwrap(),
            ChainVerification::Broken(ChainBreak {
                seq: TARGET,
                kind: BreakKind::HashMismatch,
            }),
            "篡改列 {column} 未被 verify_session_chain 检出"
        );
    }

    // 篡改 prev_hash
    {
        let (_dir, store, mut conn) = session_tamper_fixture().await;
        sqlx::query(
            "UPDATE session_audit_events \
             SET prev_hash = CASE WHEN substr(prev_hash, 1, 2) = 'ff' THEN '00' ELSE 'ff' END \
                             || substr(prev_hash, 3) \
             WHERE seq = 4",
        )
        .execute(&mut conn)
        .await
        .unwrap();
        assert_eq!(
            store.verify_session_chain().await.unwrap(),
            ChainVerification::Broken(ChainBreak {
                seq: 4,
                kind: BreakKind::PrevHashMismatch,
            })
        );
    }

    // 删除中间行
    {
        let (_dir, store, mut conn) = session_tamper_fixture().await;
        sqlx::query("DELETE FROM session_audit_events WHERE seq = 3")
            .execute(&mut conn)
            .await
            .unwrap();
        assert_eq!(
            store.verify_session_chain().await.unwrap(),
            ChainVerification::Broken(ChainBreak {
                seq: 4,
                kind: BreakKind::SeqGap { expected: 3 },
            })
        );
    }

    // 存储类型篡改为 BLOB
    {
        let (_dir, store, mut conn) = session_tamper_fixture().await;
        sqlx::query("UPDATE session_audit_events SET close_reason = X'CAFE' WHERE seq = 4")
            .execute(&mut conn)
            .await
            .unwrap();
        assert_eq!(
            store.verify_session_chain().await.unwrap(),
            ChainVerification::Broken(ChainBreak {
                seq: 4,
                kind: BreakKind::Malformed {
                    column: "close_reason",
                },
            })
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_session_appends_across_two_stores_keep_chain_intact() {
    let dir = TempDir::new();
    let opts = AuditStoreOptions {
        busy_timeout: Duration::from_secs(30),
        max_connections: 4,
    };
    let a = Arc::new(
        SessionAuditStore::open_with(dir.db(), opts.clone())
            .await
            .unwrap(),
    );
    let b = Arc::new(SessionAuditStore::open_with(dir.db(), opts).await.unwrap());

    let mut handles = Vec::new();
    for i in 0..40usize {
        let store = Arc::clone(if i % 2 == 0 { &a } else { &b });
        handles.push(tokio::spawn(async move {
            let sid = Uuid::now_v7();
            let started =
                SessionStartedEvent::new(sid, SessionType::Db, &human(), None, Environment::Test);
            store.record_session_started(&started).await.unwrap();
            let closed = SessionClosedEvent::new(
                sid,
                SessionType::Db,
                &human(),
                None,
                Environment::Test,
                15,
                "normal",
            );
            store.record_session_closed(&closed).await.unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    match a.verify_session_chain().await.unwrap() {
        ChainVerification::Intact { rows, .. } => assert_eq!(rows, 80),
        other => panic!("并发会话写入后链断裂：{other:?}"),
    }
}

// ------------------------------------------------------ 4. 缺口检测与录像防篡改

#[tokio::test]
async fn complete_pty_and_non_pty_sessions_pass_integrity_and_filter() {
    let dir = TempDir::new();
    let store = SessionAuditStore::open(dir.db()).await.unwrap();

    // 1. 完整 PTY 会话 + 真实 AsciicastRecorder 录像
    let pty_sid = Uuid::now_v7();
    let conn_id = Uuid::now_v7();
    let cast_path = dir.cast("pty-session.cast");
    let mut rec = AsciicastRecorder::create(
        RecorderConfig::new(&cast_path)
            .with_size(120, 40)
            .with_title("prod-ssh-session")
            .with_redactor(mock_redactor()),
    )
    .unwrap();
    store
        .record_session_started(
            &SessionStartedEvent::new(
                pty_sid,
                SessionType::Pty,
                &human(),
                Some(conn_id),
                Environment::Prod,
            )
            .with_recording(cast_path.clone(), rec.record_stdin_enabled()),
        )
        .await
        .unwrap();

    rec.record_stdout("welcome to host\r\n").unwrap();
    rec.record_stdout("uptime: 42 days\r\n").unwrap();
    let summary = rec.finish().unwrap();

    let closed_pty = SessionClosedEvent::new(
        pty_sid,
        SessionType::Pty,
        &human(),
        Some(conn_id),
        Environment::Prod,
        summary.duration_ms,
        "user_closed",
    )
    .with_recording_summary(&summary);
    store.record_session_closed(&closed_pty).await.unwrap();

    // 2. 完整 Db 会话（无录像）
    let db_sid = Uuid::now_v7();
    store
        .record_session_started(&SessionStartedEvent::new(
            db_sid,
            SessionType::Db,
            &human(),
            Some(conn_id),
            Environment::Dev,
        ))
        .await
        .unwrap();
    store
        .record_session_closed(&SessionClosedEvent::new(
            db_sid,
            SessionType::Db,
            &human(),
            Some(conn_id),
            Environment::Dev,
            88,
            "committed",
        ))
        .await
        .unwrap();

    let report = store.verify_session_integrity().await.unwrap();
    assert!(report.is_all_intact(), "完整会话应全部通过：{report:?}");
    assert!(report.incomplete_gaps().is_empty());
    assert!(report.tampered_recordings().is_empty());
    assert_eq!(report.sessions.len(), 2);

    // 验证 list_sessions 过滤
    let only_pty = store
        .list_sessions(&SessionFilter {
            session_type: Some(SessionType::Pty),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(only_pty.len(), 1);
    assert_eq!(only_pty[0].session_id, pty_sid);
    assert_eq!(
        only_pty[0].recording_sha256.as_deref(),
        Some(summary.sha256_hex.as_str())
    );
    assert!(!only_pty[0].record_stdin);

    let incomplete = store
        .list_sessions(&SessionFilter {
            only_incomplete: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(incomplete.is_empty());
}

#[tokio::test]
async fn missing_session_closed_and_missing_recording_are_flagged_as_incomplete_gap() {
    let dir = TempDir::new();
    let store = SessionAuditStore::open(dir.db()).await.unwrap();

    // 场景 A：仅有 session_started，缺少 session_closed（模拟崩溃/强杀）
    let crashed_sid = Uuid::now_v7();
    let crashed_cast = dir.cast("crashed.cast");
    let mut crashed_rec = AsciicastRecorder::create(RecorderConfig::new(&crashed_cast)).unwrap();
    store
        .record_session_started(
            &SessionStartedEvent::new(
                crashed_sid,
                SessionType::Pty,
                &human(),
                None,
                Environment::Prod,
            )
            .with_recording(crashed_cast.clone(), false),
        )
        .await
        .unwrap();
    crashed_rec.record_stdout("sudden crash").unwrap();
    drop(crashed_rec);

    // 场景 B：有配对关闭，但录像文件随后被从磁盘删除
    let deleted_file_sid = Uuid::now_v7();
    let missing_cast = dir.cast("deleted.cast");
    let mut rec = AsciicastRecorder::create(RecorderConfig::new(&missing_cast)).unwrap();
    store
        .record_session_started(
            &SessionStartedEvent::new(
                deleted_file_sid,
                SessionType::Pty,
                &human(),
                None,
                Environment::Prod,
            )
            .with_recording(missing_cast.clone(), false),
        )
        .await
        .unwrap();
    rec.record_stdout("ok").unwrap();
    let summary = rec.finish().unwrap();
    store
        .record_session_closed(
            &SessionClosedEvent::new(
                deleted_file_sid,
                SessionType::Pty,
                &human(),
                None,
                Environment::Prod,
                summary.duration_ms,
                "normal",
            )
            .with_recording_summary(&summary),
        )
        .await
        .unwrap();
    std::fs::remove_file(&missing_cast).unwrap();

    // 场景 C：PTY 会话关闭但缺失录像路径与哈希元数据
    let no_meta_sid = Uuid::now_v7();
    store
        .record_session_started(&SessionStartedEvent::new(
            no_meta_sid,
            SessionType::Pty,
            &human(),
            None,
            Environment::Staging,
        ))
        .await
        .unwrap();
    store
        .record_session_closed(&SessionClosedEvent::new(
            no_meta_sid,
            SessionType::Pty,
            &human(),
            None,
            Environment::Staging,
            12,
            "normal",
        ))
        .await
        .unwrap();

    let report = store.verify_session_integrity().await.unwrap();
    assert!(report.chain.is_intact());
    assert!(!report.is_all_intact());
    assert_eq!(report.incomplete_gaps().len(), 3);

    assert!(matches!(
        report.get(crashed_sid).unwrap().integrity,
        SessionIntegrity::IncompleteGap {
            reason: GapReason::MissingSessionClosed,
            ..
        }
    ));
    assert!(matches!(
        report.get(deleted_file_sid).unwrap().integrity,
        SessionIntegrity::IncompleteGap {
            reason: GapReason::RecordingFileMissing,
            ..
        }
    ));
    assert!(matches!(
        report.get(no_meta_sid).unwrap().integrity,
        SessionIntegrity::IncompleteGap {
            reason: GapReason::MissingRecordingMetadata,
            ..
        }
    ));

    // only_incomplete 列表筛出缺少配对事件的会话
    let list_incomplete = store
        .list_sessions(&SessionFilter {
            only_incomplete: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(list_incomplete.len(), 1);
    assert_eq!(list_incomplete[0].session_id, crashed_sid);

    // 场景 D：数据库中出现孤儿 session_closed（无 session_started）及非正 seq 异常行
    let orphan_sid = Uuid::now_v7();
    let mut conn = raw_conn(&dir.db()).await;
    sqlx::query(
        "INSERT INTO session_audit_events (seq, session_id, event_kind, session_type, ts, \
         principal_kind, principal_label, connection_id, environment, recording_path, \
         recording_sha256, duration_ms, record_stdin, close_reason, prev_hash, hash) \
         VALUES (0, ?, 'session_closed', 'stream', '2026-12-22T00:00:00.000000Z', \
         'human', 'human:desktop-1', NULL, 'dev', NULL, NULL, 5, 0, 'orphan', ?, ?)",
    )
    .bind(orphan_sid.to_string())
    .bind("1".repeat(64))
    .bind("2".repeat(64))
    .execute(&mut conn)
    .await
    .unwrap();
    conn.close().await.unwrap();

    let after_orphan = store.verify_session_integrity().await.unwrap();
    assert_eq!(
        after_orphan.chain,
        ChainVerification::Broken(ChainBreak {
            seq: 0,
            kind: BreakKind::SeqGap { expected: 1 },
        })
    );
    assert!(matches!(
        after_orphan.get(orphan_sid).unwrap().integrity,
        SessionIntegrity::IncompleteGap {
            reason: GapReason::MissingSessionStarted,
            ..
        }
    ));
}

#[tokio::test]
async fn tampered_recording_bytes_are_detected_as_recording_tampered() {
    let dir = TempDir::new();
    let store = SessionAuditStore::open(dir.db()).await.unwrap();
    let sid = Uuid::now_v7();
    let cast_path = dir.cast("tampered.cast");

    let mut rec = AsciicastRecorder::create(RecorderConfig::new(&cast_path)).unwrap();
    store
        .record_session_started(
            &SessionStartedEvent::new(sid, SessionType::Pty, &human(), None, Environment::Prod)
                .with_recording(cast_path.clone(), false),
        )
        .await
        .unwrap();
    rec.record_stdout("ls -la\r\n").unwrap();
    let summary = rec.finish().unwrap();
    store
        .record_session_closed(
            &SessionClosedEvent::new(
                sid,
                SessionType::Pty,
                &human(),
                None,
                Environment::Prod,
                summary.duration_ms,
                "normal",
            )
            .with_recording_summary(&summary),
        )
        .await
        .unwrap();

    // 篡改前校验通过
    assert!(
        store
            .verify_single_session(sid)
            .await
            .unwrap()
            .unwrap()
            .integrity
            .is_intact()
    );

    // 篡改磁盘录像文件 1 个字节（模拟事后擦除高危命令痕迹）
    let mut bytes = std::fs::read(&cast_path).unwrap();
    bytes.push(b' ');
    std::fs::write(&cast_path, &bytes).unwrap();
    let expected_actual_hash = sha256_hex(&bytes);

    let report = store.verify_session_integrity().await.unwrap();
    assert!(report.chain.is_intact());
    assert!(!report.is_all_intact());
    assert_eq!(report.tampered_recordings().len(), 1);

    let entry = report.get(sid).unwrap();
    assert_eq!(
        entry.integrity,
        SessionIntegrity::RecordingTampered {
            recording_path: cast_path,
            expected_sha256: summary.sha256_hex,
            actual_sha256: expected_actual_hash,
        }
    );
}

// ------------------------------------------------------ 5. asciicast v2、stdin 策略与 0o600

#[test]
fn asciicast_v2_format_default_stdout_only_and_explicit_stdin_ack() {
    let dir = TempDir::new();

    // 1. 默认仅录 stdout：stdin 密码不落盘
    let stdout_only_path = dir.cast("stdout-only.cast");
    let fixed_ts = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let mut rec = AsciicastRecorder::create(
        RecorderConfig::new(&stdout_only_path)
            .with_size(100, 30)
            .with_title("ops-session")
            .with_env("TERM", "xterm-256color")
            .with_timestamp(fixed_ts)
            .with_redactor(mock_redactor()),
    )
    .unwrap();
    assert!(!rec.record_stdin_enabled());

    rec.record_stdout("Password: ").unwrap();
    rec.record_stdin("UnEchoedSudoSecret_999!\n").unwrap();
    rec.record_stdout("\r\nroot@prod:~# id\r\n").unwrap();
    let summary = rec.finish().unwrap();

    let raw_bytes = std::fs::read(&stdout_only_path).unwrap();
    assert_eq!(summary.bytes_written, raw_bytes.len() as u64);
    assert_eq!(summary.sha256_hex, sha256_hex(&raw_bytes));
    assert!(!summary.record_stdin);

    let text = String::from_utf8(raw_bytes).unwrap();
    assert!(!text.contains("UnEchoedSudoSecret_999!"));
    let (header, frames) = parse_asciicast_v2(&text);
    assert_eq!(header["width"], 100);
    assert_eq!(header["height"], 30);
    assert_eq!(header["timestamp"], 1_800_000_000);
    assert_eq!(header["title"], "ops-session");
    assert_eq!(header["env"]["TERM"], "xterm-256color");
    assert!(frames.iter().all(|(_, kind, _)| kind == "o"));
    let joined_out: String = frames.iter().map(|(_, _, d)| d.as_str()).collect();
    assert_eq!(joined_out, "Password: \r\nroot@prod:~# id\r\n");

    // 2. 显式确认后开启 stdin 录制：记录 "i" 帧且 stdin 同样经过脱敏回调
    let with_stdin_path = dir.cast("with-stdin.cast");
    let ack = StdinRiskAcknowledgement::acknowledge_plaintext_keystroke_risk();
    assert!(ack.is_acknowledged());
    let mut rec_stdin = AsciicastRecorder::create(
        RecorderConfig::new(&with_stdin_path)
            .with_stdin_policy(StdinRecordingPolicy::EnabledWithRiskAck(ack))
            .with_redactor(mock_redactor())
            .with_overlap_bytes(32),
    )
    .unwrap();
    assert!(rec_stdin.record_stdin_enabled());
    rec_stdin.record_stdin("export API=sk-1234567890").unwrap();
    rec_stdin.record_stdin("abcdefghij1234567890\n").unwrap();
    rec_stdin.record_stdout("ok\r\n").unwrap();
    let summary2 = rec_stdin.finish().unwrap();
    assert!(summary2.record_stdin);

    let text2 = std::fs::read_to_string(&with_stdin_path).unwrap();
    assert!(!text2.contains("sk-1234567890"));
    assert!(!text2.contains("abcdefghij1234567890"));
    let (_, frames2) = parse_asciicast_v2(&text2);
    let stdin_joined: String = frames2
        .iter()
        .filter(|(_, k, _)| k == "i")
        .map(|(_, _, d)| d.as_str())
        .collect();
    assert_eq!(stdin_joined, "export API=[REDACTED:API_KEY]\n");
}

#[cfg(unix)]
#[test]
fn recording_file_enforces_0600_and_refuses_overwrite_or_symlink() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = TempDir::new();
    let path = dir.cast("secure.cast");
    let mut rec = AsciicastRecorder::create(RecorderConfig::new(&path)).unwrap();
    rec.record_stdout("hello\r\n").unwrap();
    let _summary = rec.finish().unwrap();

    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "录像文件在 Unix 下必须强制 0o600 独占权限");

    // 禁止覆盖已存在录像文件
    let dup_err = AsciicastRecorder::create(RecorderConfig::new(&path))
        .expect_err("create_new 必须拒绝覆盖已有录像文件");
    assert!(matches!(
        dup_err,
        RecorderError::CreateFailed { ref source, .. }
            if source.kind() == io::ErrorKind::AlreadyExists
    ));

    // 禁止通过符号链接劫持写入目标文件
    let victim = dir.0.join("victim.txt");
    std::fs::write(&victim, "original-content").unwrap();
    let link_path = dir.cast("symlink.cast");
    symlink(&victim, &link_path).unwrap();

    let sym_err = AsciicastRecorder::create(RecorderConfig::new(&link_path))
        .expect_err("create_new 必须拒绝符号链接路径");
    assert!(matches!(sym_err, RecorderError::CreateFailed { .. }));
    assert_eq!(
        std::fs::read_to_string(&victim).unwrap(),
        "original-content"
    );
}

// ------------------------------------------------------ 6. 跨分块滑动窗口脱敏

#[test]
fn sliding_window_redacts_secrets_split_across_chunks_and_preserves_utf8() {
    let dir = TempDir::new();
    let path = dir.cast("sliding-window.cast");

    let secret_api = "sk-9876543210fedcba9876543210fedcba";
    let secret_bytewise = "sk-ByteByByteSecretKey1234567890";
    let secret_boundary = "sk-BoundaryCrossSecret1234567890";
    let secret_pem = "-----BEGIN PRIVATE KEY-----\nMIIE_FAKE_KEY_LINE_1\nMIIE_FAKE_KEY_LINE_2\n-----END PRIVATE KEY-----";

    let mut rec = AsciicastRecorder::create(
        RecorderConfig::new(&path)
            .with_redactor(mock_redactor())
            .with_overlap_bytes(64)
            .with_max_buffer_bytes(1024),
    )
    .unwrap();

    // 场景 A：前面有大段普通文本迫使滑窗推进，敏感串跨两个 chunk
    let pad_a = "A".repeat(200);
    rec.record_stdout(&format!("{pad_a} key=sk-9876543210fed"))
        .unwrap();
    rec.record_stdout(&format!("cba9876543210fedcba {pad_a}\n"))
        .unwrap();

    // 场景 B：逐字节写入整串敏感密钥
    rec.record_stdout("bytewise=").unwrap();
    for ch in secret_bytewise.chars() {
        let mut buf = [0u8; 4];
        rec.record_stdout(ch.encode_utf8(&mut buf)).unwrap();
    }
    rec.record_stdout("\n").unwrap();

    // 场景 C：半截 token 已经匹配短规则，但后半截在下一个 chunk，绝不能漏掉后半截
    let pad_c = "C".repeat(120);
    rec.record_stdout(&format!("{pad_c} token=PART1AAA"))
        .unwrap();
    rec.record_stdout("PART2BBBPART3CCC done\n").unwrap();

    // 场景 D：敏感串恰好跨越 len - overlap_bytes 切分线
    let pad_d = "D".repeat(50);
    rec.record_stdout(&format!("prefix {secret_boundary} {pad_d}\n"))
        .unwrap();

    // 场景 E：多行 PEM 私钥跨 4 个 chunk
    rec.record_stdout("pem:\n-----BEGIN PRI").unwrap();
    rec.record_stdout("VATE KEY-----\nMIIE_FAKE_KEY_LINE_1\n")
        .unwrap();
    rec.record_stdout("MIIE_FAKE_KEY_LINE_2\n-----END ")
        .unwrap();
    rec.record_stdout("PRIVATE KEY-----\nafter_pem\n").unwrap();

    // 场景 F：跨分片多字节 UTF-8 中文与 Emoji 字节流无损拼接
    let utf8_msg = "中文输出🚀正常保留\n";
    let utf8_bytes = utf8_msg.as_bytes();
    rec.record_stdout_bytes(&utf8_bytes[..4]).unwrap();
    rec.record_stdout_bytes(&utf8_bytes[4..11]).unwrap();
    rec.record_stdout_bytes(&utf8_bytes[11..]).unwrap();

    let summary = rec.finish().unwrap();
    let raw = std::fs::read(&path).unwrap();
    assert_eq!(summary.sha256_hex, sha256_hex(&raw));

    let text = String::from_utf8(raw).unwrap();
    let (_, frames) = parse_asciicast_v2(&text);
    let combined: String = frames.iter().map(|(_, _, d)| d.as_str()).collect();

    // 严格核验：所有敏感明文及其分片在原始录像文件与拼接还原流中均零出现
    for leaked in [
        secret_api,
        "9876543210fed",
        "cba9876543210fedcba",
        secret_bytewise,
        "ByteByByteSecret",
        "PART1AAA",
        "PART2BBBPART3CCC",
        secret_boundary,
        "BoundaryCrossSecret",
        secret_pem,
        "MIIE_FAKE_KEY_LINE_1",
        "MIIE_FAKE_KEY_LINE_2",
    ] {
        assert!(
            !text.contains(leaked),
            "录像文件泄露了敏感片段 {leaked:?}，完整内容：{text}"
        );
        assert!(
            !combined.contains(leaked),
            "还原终端输出流泄露了敏感片段 {leaked:?}，完整流：{combined}"
        );
    }

    assert!(combined.contains(&format!("{pad_a} key=[REDACTED:API_KEY] {pad_a}\n")));
    assert!(combined.contains("bytewise=[REDACTED:API_KEY]\n"));
    assert!(combined.contains(&format!("{pad_c} token=[REDACTED:TOKEN] done\n")));
    assert!(combined.contains(&format!("prefix [REDACTED:API_KEY] {pad_d}\n")));
    assert!(combined.contains("pem:\n[REDACTED:PRIVATE_KEY]\nafter_pem\n"));
    assert!(combined.contains(utf8_msg));
}

#[test]
fn sliding_window_redacts_large_multiline_pem_exceeding_overlap_bytes() {
    let dir = TempDir::new();
    let path = dir.cast("large-pem.cast");
    let mut rec = AsciicastRecorder::create(
        RecorderConfig::new(&path)
            .with_redactor(mock_redactor())
            .with_overlap_bytes(64)
            .with_max_buffer_bytes(8192),
    )
    .unwrap();

    // 构造约 2.5 KB 的多行私钥（远超 64 字节 overlap_bytes），按 128 字节分片写入
    let mut large_pem = String::from("before_key\n-----BEGIN PRIVATE KEY-----\n");
    for line_idx in 0..40 {
        large_pem.push_str(&format!(
            "FAKEPEMBODYLINE{:02}ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdef\n",
            line_idx
        ));
    }
    large_pem.push_str("-----END PRIVATE KEY-----\nafter_key\n");

    for chunk in large_pem.as_bytes().chunks(128) {
        rec.record_stdout_bytes(chunk).unwrap();
    }
    let summary = rec.finish().unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert_eq!(summary.sha256_hex, sha256_hex(text.as_bytes()));

    let (_, frames) = parse_asciicast_v2(&text);
    let combined: String = frames.iter().map(|(_, _, d)| d.as_str()).collect();
    assert!(!text.contains("FAKEPEMBODYLINE"));
    assert!(!combined.contains("FAKEPEMBODYLINE"));
    assert_eq!(combined, "before_key\n[REDACTED:PRIVATE_KEY]\nafter_key\n");
}

#[test]
fn sliding_window_respects_max_buffer_bound_without_leaking() {
    let dir = TempDir::new();
    let path = dir.cast("bounded.cast");
    let mut rec = AsciicastRecorder::create(
        RecorderConfig::new(&path)
            .with_redactor(mock_redactor())
            .with_overlap_bytes(32)
            .with_max_buffer_bytes(128),
    )
    .unwrap();

    // 构造不含任何空白分隔符且持续超长的连续输入，迫使缓冲触发 max_buffer_bytes 强制排出
    let chunk = "X".repeat(200);
    rec.record_stdout(&chunk).unwrap();
    rec.record_stdout("sk-BoundedSecretKey1234567890abcd")
        .unwrap();
    rec.record_stdout(&chunk).unwrap();
    let summary = rec.finish().unwrap();

    let text = std::fs::read_to_string(&path).unwrap();
    assert_eq!(summary.sha256_hex, sha256_hex(text.as_bytes()));
    assert!(!text.contains("BoundedSecretKey"));
    assert!(text.contains("[REDACTED:API_KEY]"));
}

// ------------------------------------------------------ 7. 写入/刷盘故障冻结阻断

#[test]
fn write_and_flush_failure_freezes_recorder_and_rejects_all_further_writes() {
    let dir = TempDir::new();

    // 1. 初始化写 header 失败：直接拒绝创建
    let init_fail_writer = FaultyWriter::new(Some(1), None);
    let init_err = AsciicastRecorder::with_writer(
        RecorderConfig::new(dir.cast("init-fail.cast")),
        init_fail_writer,
    )
    .expect_err("header 写入失败必须拒绝初始化");
    assert!(matches!(
        init_err,
        RecorderError::WriteFailed { frozen: true, .. }
    ));

    // 2. 运行中第 2 次写入失败：立即置冻结态，后续全部写入/stdin/flush/finish 均拒绝
    let writer = FaultyWriter::new(Some(2), None);
    let write_calls = Arc::clone(&writer.write_calls);
    let mut rec = AsciicastRecorder::with_writer(
        RecorderConfig::new(dir.cast("mid-write-fail.cast")).with_overlap_bytes(0),
        writer,
    )
    .unwrap();
    assert!(!rec.is_frozen());
    assert_eq!(
        write_calls.load(Ordering::SeqCst),
        1,
        "初始化应已写 1 次 header"
    );

    let err = rec
        .record_stdout("trigger write failure\n")
        .expect_err("写入失败必须立即返回错误");
    assert!(matches!(
        err,
        RecorderError::WriteFailed { frozen: true, .. }
    ));
    assert!(rec.is_frozen());
    let calls_at_freeze = write_calls.load(Ordering::SeqCst);

    // 冻结后任何后续写入（包含未开启录制时的 record_stdin）、flush、finish 均拒绝且不再调用底层 writer
    assert!(matches!(
        rec.record_stdout("more output"),
        Err(RecorderError::WriteFailed { frozen: true, .. })
    ));
    assert!(matches!(
        rec.record_stdout_bytes(b"more bytes"),
        Err(RecorderError::WriteFailed { frozen: true, .. })
    ));
    assert!(matches!(
        rec.record_stdin("ignored normally but frozen must error"),
        Err(RecorderError::WriteFailed { frozen: true, .. })
    ));
    assert!(matches!(
        rec.flush(),
        Err(RecorderError::WriteFailed { frozen: true, .. })
    ));
    assert!(matches!(
        rec.finish(),
        Err(RecorderError::WriteFailed { frozen: true, .. })
    ));
    assert_eq!(
        write_calls.load(Ordering::SeqCst),
        calls_at_freeze,
        "冻结后绝不得再向底层 writer 写入任何字节"
    );

    // 3. 运行中 flush 失败：同样立即冻结并拒绝后续操作
    let flush_writer = FaultyWriter::new(None, Some(2));
    let mut rec_flush = AsciicastRecorder::with_writer(
        RecorderConfig::new(dir.cast("flush-fail.cast")).with_overlap_bytes(0),
        flush_writer,
    )
    .unwrap();
    let flush_err = rec_flush
        .record_stdout("flush will fail\n")
        .expect_err("flush 失败必须立即冻结");
    assert!(matches!(
        flush_err,
        RecorderError::WriteFailed { frozen: true, .. }
    ));
    assert!(rec_flush.is_frozen());
    assert!(matches!(
        rec_flush.finish(),
        Err(RecorderError::WriteFailed { frozen: true, .. })
    ));

    // 4. 正常 finish 后拒绝再次写入或重复关闭
    let ok_path = dir.cast("closed-ok.cast");
    let mut rec_ok = AsciicastRecorder::create(RecorderConfig::new(&ok_path)).unwrap();
    rec_ok.record_stdout("done\n").unwrap();
    let (p, hash, _dur, bytes) = rec_ok.finish().unwrap().into_tuple();
    assert_eq!(p, ok_path);
    assert_eq!(hash.len(), 64);
    assert!(bytes > 0);
    assert!(rec_ok.is_closed());
    assert!(matches!(
        rec_ok.record_stdout("after close"),
        Err(RecorderError::AlreadyClosed { .. })
    ));
    assert!(matches!(
        rec_ok.finish(),
        Err(RecorderError::AlreadyClosed { .. })
    ));
}
