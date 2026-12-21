//! T007 审计链头外部锚点集成测试：仅使用临时目录与内存 SQLite，不连接任何外部服务。

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use opskeel_audit::{
    Anchor, AnchorError, AnchorVerification, AuditDecision, AuditError, AuditEvent, AuditStore,
    BreakKind, ChainBreak, GENESIS_HASH, OffsetDateTime, Outcome, export_anchor, read_anchor_file,
    verify_against_anchor, write_anchor_file,
};
use opskeel_core::{
    CapabilityId, ConnectionRef, Environment, InvokeCtx, InvokeRequest, Principal, RiskLevel, Uuid,
};
use sha2::{Digest, Sha256};
use sqlx::{Connection, SqliteConnection};

/// 测试用临时目录，Drop 时自动清理。
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("opskeel-audit-anchor-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        Self(dir)
    }

    fn db(&self) -> PathBuf {
        self.0.join("audit.db")
    }

    fn anchor(&self) -> PathBuf {
        self.0.join("external").join("audit-anchor.json")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sample_event(n: u64) -> AuditEvent {
    let ctx = InvokeCtx::from_request(
        InvokeRequest {
            principal: Principal::Human {
                device: "desktop-1".into(),
            },
            target: Some(ConnectionRef::generate()),
            parent: None,
            timeout: Duration::from_secs(10),
        },
        Environment::Test,
    );
    let mut ev = AuditEvent::from_ctx(
        &ctx,
        CapabilityId::new("db.query").unwrap(),
        format!("SELECT {n}"),
        Sha256::digest(n.to_be_bytes()).into(),
        RiskLevel::L0,
        AuditDecision::Allow,
    );
    ev.outcome = Some(Outcome::Ok);
    ev.rows_affected = Some(1);
    ev.duration_ms = Some(n);
    ev
}

async fn raw_conn(path: &Path) -> SqliteConnection {
    SqliteConnection::connect(&format!("sqlite://{}", path.display()))
        .await
        .expect("打开原始 SQLite 连接")
}

/// 建库写入 `rows` 条审计事件，并删除只追加触发器以便模拟攻击者直接改库文件。
async fn fixture_with_rows(rows: u64) -> (TempDir, AuditStore, Anchor, SqliteConnection) {
    let dir = TempDir::new();
    let store = AuditStore::open(dir.db()).await.unwrap();
    for n in 1..=rows {
        store.append(&sample_event(n)).await.unwrap();
    }
    let anchor = export_anchor(&store).await.unwrap();
    assert_eq!(anchor.seq, rows as i64);
    assert_eq!(anchor.rows, rows);

    let mut conn = raw_conn(&dir.db()).await;
    for trigger in ["audit_events_reject_update", "audit_events_reject_delete"] {
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP TRIGGER {trigger}")))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    (dir, store, anchor, conn)
}

fn list_tmp_files(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|entry| {
            let path = entry.ok()?.path();
            let name = path.file_name()?.to_string_lossy();
            name.ends_with(".tmp").then_some(path)
        })
        .collect()
}

// ------------------------------------------------------ 链尾截断检测（核心验收）

#[tokio::test]
async fn detects_tail_truncation_of_single_row() {
    let (_dir, store, anchor, mut conn) = fixture_with_rows(5).await;

    // 删掉链尾 1 行（seq = 5），剩余 1..=4 仍是一条自洽哈希链
    sqlx::query("DELETE FROM audit_events WHERE seq = 5")
        .execute(&mut conn)
        .await
        .unwrap();
    assert!(
        store.verify_chain().await.unwrap().is_intact(),
        "仅靠 verify_chain 无法发现链尾删除"
    );

    let err = verify_against_anchor(&store, &anchor)
        .await
        .expect_err("锚点必须检测到链尾删除 1 行");
    assert!(
        matches!(
            err,
            AnchorError::Truncated {
                anchor_seq: 5,
                anchor_rows: 5,
                actual_seq: 4,
                actual_rows: 4,
                ref missing_seq_range,
            } if *missing_seq_range == (5..=5)
        ),
        "期望 Truncated(5..=5)，实际：{err:?}"
    );
    assert!(err.to_string().contains("5..=5"));
}

#[tokio::test]
async fn detects_tail_truncation_of_multiple_rows() {
    let (_dir, store, anchor, mut conn) = fixture_with_rows(8).await;

    // 删掉链尾 3 行（seq = 6, 7, 8），剩余 1..=5 仍自洽
    sqlx::query("DELETE FROM audit_events WHERE seq >= 6")
        .execute(&mut conn)
        .await
        .unwrap();
    assert!(store.verify_chain().await.unwrap().is_intact());

    let err = verify_against_anchor(&store, &anchor)
        .await
        .expect_err("锚点必须检测到链尾删除多行");
    assert!(
        matches!(
            err,
            AnchorError::Truncated {
                anchor_seq: 8,
                anchor_rows: 8,
                actual_seq: 5,
                actual_rows: 5,
                ref missing_seq_range,
            } if *missing_seq_range == (6..=8)
        ),
        "期望 Truncated(6..=8)，实际：{err:?}"
    );
    assert!(err.to_string().contains("6..=8"));
}

#[tokio::test]
async fn detects_full_table_wipe_as_truncation() {
    let (_dir, store, anchor, mut conn) = fixture_with_rows(5).await;

    sqlx::query("DELETE FROM audit_events")
        .execute(&mut conn)
        .await
        .unwrap();
    assert!(store.verify_chain().await.unwrap().is_intact());

    let err = verify_against_anchor(&store, &anchor)
        .await
        .expect_err("清空审计表必须被锚点检出");
    assert!(
        matches!(
            err,
            AnchorError::Truncated {
                anchor_seq: 5,
                anchor_rows: 5,
                actual_seq: 0,
                actual_rows: 0,
                ref missing_seq_range,
            } if *missing_seq_range == (1..=5)
        ),
        "期望 Truncated(1..=5)，实际：{err:?}"
    );
}

#[tokio::test]
async fn detects_single_row_store_wiped_to_empty() {
    let (_dir, store, anchor, mut conn) = fixture_with_rows(1).await;

    sqlx::query("DELETE FROM audit_events WHERE seq = 1")
        .execute(&mut conn)
        .await
        .unwrap();
    let err = verify_against_anchor(&store, &anchor)
        .await
        .expect_err("单行库清空必须被锚点检出");
    assert!(
        matches!(
            err,
            AnchorError::Truncated {
                anchor_seq: 1,
                anchor_rows: 1,
                actual_seq: 0,
                actual_rows: 0,
                ref missing_seq_range,
            } if *missing_seq_range == (1..=1)
        ),
        "期望 Truncated(1..=1)，实际：{err:?}"
    );
}

// ------------------------------------------------------ 删尾后伪造重写检测

#[tokio::test]
async fn detects_tail_truncate_and_rewrite_same_length() {
    let (_dir, store, anchor, mut conn) = fixture_with_rows(5).await;

    // 删掉 seq=5，再正常追加一条新事件使总行数仍为 5 且哈希链自洽
    sqlx::query("DELETE FROM audit_events WHERE seq = 5")
        .execute(&mut conn)
        .await
        .unwrap();
    let forged = store.append(&sample_event(999)).await.unwrap();
    assert_eq!(forged.seq, 5);
    assert_ne!(forged.hash, anchor.hash);
    assert!(store.verify_chain().await.unwrap().is_intact());

    let err = verify_against_anchor(&store, &anchor)
        .await
        .expect_err("删尾后补写同长度新行必须被锚点检出");
    assert!(
        matches!(
            err,
            AnchorError::HashMismatch {
                seq: 5,
                ref expected,
                ref actual,
            } if *expected == anchor.hash && *actual == forged.hash
        ),
        "期望 HashMismatch@5，实际：{err:?}"
    );
}

#[tokio::test]
async fn detects_tail_truncate_and_rewrite_longer_chain() {
    let (_dir, store, anchor, mut conn) = fixture_with_rows(5).await;

    // 删掉 seq=4, 5，再正常追加 4 条新事件使总行数增至 7（大于锚点行数 5）
    sqlx::query("DELETE FROM audit_events WHERE seq >= 4")
        .execute(&mut conn)
        .await
        .unwrap();
    let mut forged_seq5_hash = String::new();
    for n in 100..104 {
        let rec = store.append(&sample_event(n)).await.unwrap();
        if rec.seq == 5 {
            forged_seq5_hash = rec.hash;
        }
    }
    assert!(store.verify_chain().await.unwrap().is_intact());

    let err = verify_against_anchor(&store, &anchor)
        .await
        .expect_err("删尾后补写更长新链必须被锚点检出");
    assert!(
        matches!(
            err,
            AnchorError::HashMismatch {
                seq: 5,
                ref expected,
                ref actual,
            } if *expected == anchor.hash && *actual == forged_seq5_hash
        ),
        "期望 HashMismatch@5，实际：{err:?}"
    );
}

// ------------------------------------------------------ 正常追加与空库边界

#[tokio::test]
async fn old_anchor_still_passes_after_normal_appends() {
    let store = AuditStore::open_in_memory().await.unwrap();
    for n in 1..=3 {
        store.append(&sample_event(n)).await.unwrap();
    }
    let anchor = export_anchor(&store).await.unwrap();

    // 导出后立即校验通过
    let same = verify_against_anchor(&store, &anchor).await.unwrap();
    assert_eq!(
        same,
        AnchorVerification {
            anchor_seq: 3,
            current_seq: 3,
            anchor_rows: 3,
            current_rows: 3,
            appended_rows: 0,
            current_head_hash: anchor.hash.clone(),
        }
    );

    // 正常追加 4 条新事件，旧锚点依然通过
    let mut last_hash = String::new();
    for n in 4..=7 {
        last_hash = store.append(&sample_event(n)).await.unwrap().hash;
    }
    let after = verify_against_anchor(&store, &anchor).await.unwrap();
    assert_eq!(
        after,
        AnchorVerification {
            anchor_seq: 3,
            current_seq: 7,
            anchor_rows: 3,
            current_rows: 7,
            appended_rows: 4,
            current_head_hash: last_hash,
        }
    );
}

#[tokio::test]
async fn empty_store_anchor_passes_on_empty_and_appended_stores() {
    let store = AuditStore::open_in_memory().await.unwrap();
    let empty_anchor = export_anchor(&store).await.unwrap();
    assert_eq!(empty_anchor.seq, 0);
    assert_eq!(empty_anchor.rows, 0);
    assert_eq!(empty_anchor.hash, GENESIS_HASH);

    let on_empty = verify_against_anchor(&store, &empty_anchor).await.unwrap();
    assert_eq!(
        on_empty,
        AnchorVerification {
            anchor_seq: 0,
            current_seq: 0,
            anchor_rows: 0,
            current_rows: 0,
            appended_rows: 0,
            current_head_hash: GENESIS_HASH.into(),
        }
    );

    let r1 = store.append(&sample_event(1)).await.unwrap();
    let r2 = store.append(&sample_event(2)).await.unwrap();
    assert_eq!(r1.seq, 1);

    let on_appended = verify_against_anchor(&store, &empty_anchor).await.unwrap();
    assert_eq!(
        on_appended,
        AnchorVerification {
            anchor_seq: 0,
            current_seq: 2,
            anchor_rows: 0,
            current_rows: 2,
            appended_rows: 2,
            current_head_hash: r2.hash,
        }
    );
}

#[tokio::test]
async fn broken_chain_blocks_export_and_verify() {
    let (_dir, store, anchor, mut conn) = fixture_with_rows(5).await;

    // 篡改中间行（seq = 3）
    sqlx::query("UPDATE audit_events SET payload_redacted = 'TAMPERED' WHERE seq = 3")
        .execute(&mut conn)
        .await
        .unwrap();

    let export_err = export_anchor(&store)
        .await
        .expect_err("损坏的审计链不得签发锚点");
    assert!(matches!(
        export_err,
        AnchorError::ChainBroken(ChainBreak {
            seq: 3,
            kind: BreakKind::HashMismatch
        })
    ));

    let verify_err = verify_against_anchor(&store, &anchor)
        .await
        .expect_err("损坏的审计链不得通过锚点校验");
    assert!(matches!(
        verify_err,
        AnchorError::ChainBroken(ChainBreak {
            seq: 3,
            kind: BreakKind::HashMismatch
        })
    ));

    // 即使是空库锚点，面对已损坏的库也不能放行
    let empty_anchor = Anchor {
        seq: 0,
        hash: GENESIS_HASH.into(),
        rows: 0,
        created_at: OffsetDateTime::now_utc(),
    };
    let empty_verify_err = verify_against_anchor(&store, &empty_anchor)
        .await
        .expect_err("空库锚点面对损坏链同样必须失败");
    assert!(matches!(
        empty_verify_err,
        AnchorError::ChainBroken(ChainBreak {
            seq: 3,
            kind: BreakKind::HashMismatch
        })
    ));
}

#[tokio::test]
async fn closed_store_returns_audit_database_error() {
    let store = AuditStore::open_in_memory().await.unwrap();
    let anchor = export_anchor(&store).await.unwrap();
    store.close().await;

    assert!(matches!(
        export_anchor(&store).await,
        Err(AnchorError::Audit(AuditError::Database(_)))
    ));
    assert!(matches!(
        verify_against_anchor(&store, &anchor).await,
        Err(AnchorError::Audit(AuditError::Database(_)))
    ));
}

#[tokio::test]
async fn invalid_anchor_is_rejected_before_db_access() {
    let store = AuditStore::open_in_memory().await.unwrap();
    let bad = Anchor {
        seq: 3,
        hash: "a".repeat(64),
        rows: 2,
        created_at: OffsetDateTime::now_utc(),
    };
    assert!(matches!(
        verify_against_anchor(&store, &bad).await,
        Err(AnchorError::InvalidAnchor(_))
    ));
}

// ------------------------------------------------------ 锚点文件原子读写

#[tokio::test]
async fn write_and_read_anchor_file_roundtrip_and_overwrite_atomically() {
    let dir = TempDir::new();
    let store = AuditStore::open(dir.db()).await.unwrap();
    let anchor_path = dir.anchor();
    let anchor_dir = anchor_path.parent().unwrap();

    // 首次写入（父目录尚不存在，自动创建）
    store.append(&sample_event(1)).await.unwrap();
    let a1 = export_anchor(&store).await.unwrap();
    write_anchor_file(&anchor_path, &a1).unwrap();

    let loaded1 = read_anchor_file(&anchor_path).unwrap();
    assert_eq!(loaded1, a1);
    assert!(list_tmp_files(anchor_dir).is_empty(), "不应遗留临时文件");

    // 覆盖写入新锚点
    store.append(&sample_event(2)).await.unwrap();
    let a2 = export_anchor(&store).await.unwrap();
    write_anchor_file(&anchor_path, &a2).unwrap();

    let loaded2 = read_anchor_file(&anchor_path).unwrap();
    assert_eq!(loaded2, a2);
    assert!(list_tmp_files(anchor_dir).is_empty(), "不应遗留临时文件");

    // 从文件加载的锚点可直接校验
    let verified = verify_against_anchor(&store, &loaded2).await.unwrap();
    assert_eq!(verified.current_seq, 2);
    assert_eq!(verified.appended_rows, 0);
}

#[test]
fn atomic_write_failure_cleans_up_temp_file_and_rejects_invalid_anchor() {
    let dir = TempDir::new();
    let existing_dir = dir.0.join("dir-as-target");
    std::fs::create_dir_all(&existing_dir).unwrap();

    let valid = Anchor {
        seq: 1,
        hash: "c".repeat(64),
        rows: 1,
        created_at: OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
    };

    // 目标路径本身是一个目录：rename 失败，且不残留临时文件
    let err = write_anchor_file(&existing_dir, &valid).expect_err("目录路径不能作为锚点文件");
    assert!(matches!(err, AnchorError::Io { .. }));
    assert!(
        list_tmp_files(&dir.0).is_empty(),
        "原子改名失败后必须清理临时文件"
    );

    // 非法锚点不得写出或覆盖已有合法锚点文件
    let target = dir.0.join("existing-anchor.json");
    write_anchor_file(&target, &valid).unwrap();
    let invalid = Anchor {
        seq: 2,
        hash: "not-a-hash".into(),
        rows: 2,
        created_at: OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
    };
    assert!(matches!(
        write_anchor_file(&target, &invalid),
        Err(AnchorError::InvalidAnchor(_))
    ));
    assert_eq!(read_anchor_file(&target).unwrap(), valid);
    assert!(list_tmp_files(&dir.0).is_empty());

    // 无文件名的路径（空路径或根目录）应返回 Io(InvalidInput)
    for bad_path in [Path::new(""), Path::new("/")] {
        let err = write_anchor_file(bad_path, &valid).expect_err("无文件名的路径必须失败");
        assert!(matches!(
            err,
            AnchorError::Io { ref source, .. } if source.kind() == std::io::ErrorKind::InvalidInput
        ));
    }
}

#[tokio::test]
async fn anchor_works_across_multi_batch_chain() {
    let store = AuditStore::open_in_memory().await.unwrap();
    for n in 1..=1005 {
        store.append(&sample_event(n)).await.unwrap();
    }
    let anchor = export_anchor(&store).await.unwrap();
    assert_eq!(anchor.seq, 1005);
    assert_eq!(anchor.rows, 1005);

    for n in 1006..=1010 {
        store.append(&sample_event(n)).await.unwrap();
    }
    let report = verify_against_anchor(&store, &anchor).await.unwrap();
    assert_eq!(report.anchor_seq, 1005);
    assert_eq!(report.current_seq, 1010);
    assert_eq!(report.appended_rows, 5);
}

#[test]
fn read_anchor_file_rejects_missing_corrupt_and_inconsistent_files() {
    let dir = TempDir::new();

    // 不存在的文件
    assert!(matches!(
        read_anchor_file(dir.0.join("missing.json")),
        Err(AnchorError::Io { .. })
    ));

    // 损坏 JSON
    let broken = dir.0.join("broken.json");
    std::fs::write(&broken, "{not json").unwrap();
    assert!(matches!(
        read_anchor_file(&broken),
        Err(AnchorError::Json(_))
    ));

    // 结构合法但语义自相矛盾的锚点文件
    let inconsistent = dir.0.join("inconsistent.json");
    std::fs::write(
        &inconsistent,
        format!(
            r#"{{"seq":5,"hash":"{}","rows":3,"created_at":"2027-01-15T08:00:00.000000Z"}}"#,
            "d".repeat(64)
        ),
    )
    .unwrap();
    assert!(matches!(
        read_anchor_file(&inconsistent),
        Err(AnchorError::InvalidAnchor(_))
    ));
}

#[test]
fn concurrent_atomic_writes_never_expose_partial_json() {
    let dir = TempDir::new();
    let target = Arc::new(dir.anchor());
    let base_ts = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();

    // 先写入初始合法锚点，保证读者线程始终有文件可读
    let init = Anchor {
        seq: 0,
        hash: GENESIS_HASH.into(),
        rows: 0,
        created_at: base_ts,
    };
    write_anchor_file(target.as_ref(), &init).unwrap();

    let mut handles = Vec::new();
    for worker in 1..=4i64 {
        let path = Arc::clone(&target);
        handles.push(std::thread::spawn(move || {
            for round in 1..=25i64 {
                let seq = worker * 100 + round;
                let anchor = Anchor {
                    seq,
                    hash: format!("{seq:064x}"),
                    rows: seq as u64,
                    created_at: base_ts + time::Duration::seconds(seq),
                };
                write_anchor_file(path.as_ref(), &anchor).unwrap();
                let read_back = read_anchor_file(path.as_ref()).unwrap();
                assert_eq!(read_back.rows, read_back.seq as u64);
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    let final_anchor = read_anchor_file(target.as_ref()).unwrap();
    assert!(final_anchor.seq > 0);
    assert!(
        list_tmp_files(target.parent().unwrap()).is_empty(),
        "并发写入结束后不应遗留任何 .tmp 文件"
    );
}
