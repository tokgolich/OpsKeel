//! SQLite 审计存储：追加、校验、检索。

use std::borrow::Cow;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use opskeel_core::{CapabilityId, Uuid};
use sqlx::migrate::{Migration, MigrationType, Migrator};
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteRow,
    SqliteSynchronous,
};
use sqlx::{QueryBuilder, Row, SqlSafeStr, Sqlite, TypeInfo, ValueRef};
use time::OffsetDateTime;
use tokio::sync::Mutex;

use crate::chain::{CONTENT_COLUMNS, Cell, GENESIS_HASH, row_hash};
use crate::error::AuditError;
use crate::event::{AuditDecision, AuditEvent, AuditRecord, format_ts};

/// 嵌入的迁移脚本（不依赖外部 sqlx-cli，也不启用 sqlx 的编译期宏）。
const MIGRATIONS: &[(i64, &str, &str)] = &[(
    20261212000001,
    "audit_events",
    include_str!("../migrations/20261212000001_audit_events.sql"),
)];

fn migrator() -> Migrator {
    Migrator::with_migrations(
        MIGRATIONS
            .iter()
            .map(|(version, desc, sql)| {
                Migration::new(
                    *version,
                    Cow::Borrowed(*desc),
                    MigrationType::Simple,
                    sql.into_sql_str(),
                    false,
                )
            })
            .collect(),
    )
}

/// 全部列（`seq` + 内容列 + `prev_hash` + `hash`），读取时按此顺序 SELECT。
const SELECT_COLUMNS: &str = "seq, invocation_id, ts, principal_kind, principal_label, session_id, \
     grant_id, capability, connection_id, environment, payload_redacted, params_hash, risk_level, \
     risk_reasons, decision, approver, outcome, rows_affected, duration_ms, error, prev_hash, hash";

const INSERT_SQL: &str = "INSERT INTO audit_events (seq, invocation_id, ts, principal_kind, \
     principal_label, session_id, grant_id, capability, connection_id, environment, payload_redacted, \
     params_hash, risk_level, risk_reasons, decision, approver, outcome, rows_affected, \
     duration_ms, error, prev_hash, hash) \
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

/// `verify_chain` 每批读取的行数。
const VERIFY_BATCH: i64 = 1000;

/// `search` 单页最大条数。
pub const MAX_PAGE_SIZE: u32 = 1000;

/// 打开审计库的选项。
#[derive(Debug, Clone)]
pub struct AuditStoreOptions {
    /// 遇到数据库被锁（其他进程正在写）时的最长等待；超时则 `append` 返回错误。默认 5 秒。
    pub busy_timeout: Duration,
    /// 连接池上限。默认 4。
    pub max_connections: u32,
}

impl Default for AuditStoreOptions {
    fn default() -> Self {
        Self {
            busy_timeout: Duration::from_secs(5),
            max_connections: 4,
        }
    }
}

/// 本地 SQLite 审计日志：只追加、哈希链防篡改、可检索、可校验（契约第 9 节）。
///
/// # 安全约束
/// - **调用方须先脱敏；本层不记录明文凭据与完整结果集**（只记行数与耗时），也不做任何脱敏。
/// - 只提供追加接口，不提供更新与删除；数据库触发器同样拒绝 `UPDATE` / `DELETE`。
/// - [`AuditStore::append`] 失败一律返回错误，不吞错误、不重试到成功为止；
///   Dispatcher 收到错误后不得返回执行结果（契约第 4 节）。
///
/// # 并发策略：`BEGIN IMMEDIATE` 事务串行化（另加进程内互斥锁）
/// 每次追加在 `BEGIN IMMEDIATE` 事务内完成“读链头 → 计算哈希 → 插入”。`IMMEDIATE`
/// 在事务开始时就拿到 SQLite 的写锁，同一数据库文件上的其他写者（包括**其他进程**，如桌面端与
/// CLI 同时写同一个审计库）只能等待，读链头与插入之间不可能插进别的行，因此链不会分叉。
/// 选它而不是单写者 actor 的理由：actor 只能串行化本进程内的写入，挡不住多进程；
/// 文件锁则对进程内外一视同仁。进程内额外的 `tokio::sync::Mutex` 只是让本进程的写者排队，
/// 减少忙等重试，正确性不依赖它。表上 `prev_hash` 的唯一索引是第三道防线：即使出现分叉企图，
/// 第二个引用同一 `prev_hash` 的插入也会失败。
#[derive(Debug)]
pub struct AuditStore {
    pool: SqlitePool,
    write_lock: Mutex<()>,
}

/// `search` 的过滤条件；未设置的条件不参与过滤。结果按 `seq` 从新到旧排列。
#[derive(Debug, Clone, Default)]
pub struct AuditFilter {
    /// 起始时间（含）。
    pub since: Option<OffsetDateTime>,
    /// 结束时间（不含）。
    pub until: Option<OffsetDateTime>,
    /// 会话 id。
    pub session_id: Option<Uuid>,
    /// 主体类别，取值同 [`opskeel_core::Principal::kind`]。
    pub principal_kind: Option<String>,
    /// 能力 id。
    pub capability: Option<CapabilityId>,
    /// 判定结果。
    pub decision: Option<AuditDecision>,
    /// 分页游标：只返回 `seq` 小于它的记录（取上一页的 [`AuditPage::next_cursor`]）。
    pub before_seq: Option<i64>,
    /// 每页条数；0 视为 100，超过 [`MAX_PAGE_SIZE`] 按上限截断。
    pub limit: u32,
}

/// `search` 的一页结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditPage {
    /// 记录，按 `seq` 从新到旧。
    pub records: Vec<AuditRecord>,
    /// 还有更早的记录时，作为下一页的 `before_seq`。
    pub next_cursor: Option<i64>,
}

/// 哈希链校验结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainVerification {
    /// 全链完整。
    Intact {
        /// 行数。
        rows: u64,
        /// 链头哈希（最后一行的 `hash`；空库为创世值）。
        head_hash: String,
    },
    /// 发现断裂，只报告第一处。
    Broken(ChainBreak),
}

impl ChainVerification {
    /// 是否完整。
    pub fn is_intact(&self) -> bool {
        matches!(self, ChainVerification::Intact { .. })
    }
}

/// 第一处断裂的位置与类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainBreak {
    /// 断裂所在行的 `seq`。
    pub seq: i64,
    /// 断裂类型。
    pub kind: BreakKind,
}

/// 断裂类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BreakKind {
    /// 行号不连续（中间的行被删除，或 `seq` 被改动）；`expected` 为应出现的行号。
    SeqGap {
        /// 应出现的行号。
        expected: i64,
    },
    /// 本行 `prev_hash` 与上一行 `hash` 不一致（本行 `prev_hash` 被改，或上一行 `hash` 被改）。
    PrevHashMismatch,
    /// 按本行内容重算的哈希与 `hash` 列不一致（本行内容或 `hash` 被改）。
    HashMismatch,
    /// 某列存储类型异常（如被改成浮点或二进制），无法规范化。
    Malformed {
        /// 列名。
        column: &'static str,
    },
}

/// 读出一行的原始单元格；类型异常时返回出问题的列名。
fn read_raw(row: &SqliteRow) -> Result<RawRow, &'static str> {
    fn cell(row: &SqliteRow, idx: usize, name: &'static str) -> Result<Cell, &'static str> {
        let raw = row.try_get_raw(idx).map_err(|_| name)?;
        if raw.is_null() {
            return Ok(Cell::Null);
        }
        let ty = raw.type_info().name().to_owned();
        match ty.as_str() {
            "INTEGER" => row.try_get::<i64, _>(idx).map(Cell::Int).map_err(|_| name),
            "TEXT" => row
                .try_get::<String, _>(idx)
                .map(Cell::Text)
                .map_err(|_| name),
            _ => Err(name),
        }
    }
    let seq = match cell(row, 0, "seq")? {
        Cell::Int(n) => n,
        _ => return Err("seq"),
    };
    let mut cells: [Cell; 19] = std::array::from_fn(|_| Cell::Null);
    for (i, name) in CONTENT_COLUMNS.iter().enumerate() {
        cells[i] = cell(row, i + 1, name)?;
    }
    let text = |c: Cell, name: &'static str| match c {
        Cell::Text(s) => Ok(s),
        _ => Err(name),
    };
    let prev_hash = text(cell(row, 20, "prev_hash")?, "prev_hash")?;
    let hash = text(cell(row, 21, "hash")?, "hash")?;
    Ok(RawRow {
        seq,
        cells,
        prev_hash,
        hash,
    })
}

struct RawRow {
    seq: i64,
    cells: [Cell; 19],
    prev_hash: String,
    hash: String,
}

impl AuditStore {
    /// 打开（不存在则创建）审计库文件，并执行嵌入的迁移。
    pub async fn open(path: impl AsRef<Path>) -> Result<Self, AuditError> {
        Self::open_with(path, AuditStoreOptions::default()).await
    }

    /// 以指定选项打开审计库文件。
    ///
    /// 使用 WAL 日志模式与 `synchronous = FULL`：提交返回即已落盘，审计记录不因断电丢失。
    pub async fn open_with(
        path: impl AsRef<Path>,
        options: AuditStoreOptions,
    ) -> Result<Self, AuditError> {
        let connect = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .busy_timeout(options.busy_timeout);
        let pool = SqlitePoolOptions::new()
            .max_connections(options.max_connections.max(1))
            .connect_with(connect)
            .await?;
        Self::init(pool).await
    }

    /// 打开内存审计库（仅用于测试与临时场景；进程结束即丢失）。
    ///
    /// 内存库每个连接各自独立，因此固定使用单连接且永不回收。
    pub async fn open_in_memory() -> Result<Self, AuditError> {
        let connect = SqliteConnectOptions::from_str("sqlite::memory:")?;
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .min_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .connect_with(connect)
            .await?;
        Self::init(pool).await
    }

    async fn init(pool: SqlitePool) -> Result<Self, AuditError> {
        migrator().run(&pool).await?;
        Ok(Self {
            pool,
            write_lock: Mutex::new(()),
        })
    }

    /// 关闭连接池；之后的任何操作都返回错误。
    pub async fn close(&self) {
        self.pool.close().await;
    }

    /// 追加一条事件，返回落盘后的记录（含 `seq`、`prev_hash`、`hash`）。
    ///
    /// 调用方须先脱敏；本层原样保存。失败时返回错误且不会写入任何行（事务回滚）。
    pub async fn append(&self, event: &AuditEvent) -> Result<AuditRecord, AuditError> {
        let cells = event.to_cells()?;
        let _guard = self.write_lock.lock().await;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        let head: Option<(i64, String)> =
            sqlx::query_as("SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1")
                .fetch_optional(&mut *tx)
                .await?;
        let (seq, prev_hash) = match head {
            None => (1, GENESIS_HASH.to_owned()),
            Some((last, hash)) => (
                last.checked_add(1)
                    .ok_or_else(|| AuditError::InvalidEvent("seq 已达上限".into()))?,
                hash,
            ),
        };
        let hash = row_hash(&prev_hash, seq, &cells);

        let mut query = sqlx::query(INSERT_SQL).bind(seq);
        for cell in &cells {
            query = match cell {
                Cell::Null => query.bind(None::<String>),
                Cell::Int(n) => query.bind(*n),
                Cell::Text(s) => query.bind(s.clone()),
            };
        }
        query
            .bind(prev_hash.clone())
            .bind(hash.clone())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;

        Ok(AuditRecord {
            seq,
            event: AuditEvent::from_cells(seq, cells)?,
            prev_hash,
            hash,
        })
    }

    /// 逐行重算哈希链，返回第一处断裂；全部完好时返回行数与链头哈希。
    ///
    /// 检查项：`seq` 从 1 起连续；每行 `prev_hash` 等于上一行 `hash`（首行等于创世值）；
    /// 按本行实际存储的列值重算的哈希等于 `hash`。
    ///
    /// 分页策略：首批无下界按 `seq ASC` 读取，避免 `seq <= 0`（含 `i64::MIN`）的异常行
    /// 被 `WHERE seq > 0` 跳过；后续批次按上一批实际末行 `seq` 严格递增翻页。
    pub async fn verify_chain(&self) -> Result<ChainVerification, AuditError> {
        self.verify_chain_with_batch(VERIFY_BATCH).await
    }

    async fn verify_chain_with_batch(
        &self,
        batch_size: i64,
    ) -> Result<ChainVerification, AuditError> {
        let first_sql =
            format!("SELECT {SELECT_COLUMNS} FROM audit_events ORDER BY seq ASC LIMIT ?");
        let next_sql = format!(
            "SELECT {SELECT_COLUMNS} FROM audit_events WHERE seq > ? ORDER BY seq ASC LIMIT ?"
        );
        let mut expected_seq: i64 = 1;
        let mut expected_prev = GENESIS_HASH.to_owned();
        let mut last_seq: Option<i64> = None;
        let mut rows: u64 = 0;
        loop {
            let batch = match last_seq {
                None => {
                    sqlx::query(sqlx::AssertSqlSafe(first_sql.clone()))
                        .bind(batch_size)
                        .fetch_all(&self.pool)
                        .await?
                }
                Some(cursor) => {
                    sqlx::query(sqlx::AssertSqlSafe(next_sql.clone()))
                        .bind(cursor)
                        .bind(batch_size)
                        .fetch_all(&self.pool)
                        .await?
                }
            };
            if batch.is_empty() {
                break;
            }
            for row in &batch {
                let raw = match read_raw(row) {
                    Ok(raw) => raw,
                    Err(column) => {
                        let seq = row.try_get::<i64, _>(0).unwrap_or(expected_seq);
                        return Ok(broken(seq, BreakKind::Malformed { column }));
                    }
                };
                if raw.seq != expected_seq {
                    return Ok(broken(
                        raw.seq,
                        BreakKind::SeqGap {
                            expected: expected_seq,
                        },
                    ));
                }
                if raw.prev_hash != expected_prev {
                    return Ok(broken(raw.seq, BreakKind::PrevHashMismatch));
                }
                if row_hash(&raw.prev_hash, raw.seq, &raw.cells) != raw.hash {
                    return Ok(broken(raw.seq, BreakKind::HashMismatch));
                }
                expected_prev = raw.hash;
                last_seq = Some(raw.seq);
                rows += 1;
                if let Some(next_expected) = expected_seq.checked_add(1) {
                    expected_seq = next_expected;
                } else {
                    break;
                }
            }
            if (batch.len() as i64) < batch_size {
                break;
            }
        }
        Ok(ChainVerification::Intact {
            rows,
            head_hash: expected_prev,
        })
    }

    /// 按条件检索，分页返回（从新到旧）。
    ///
    /// 时间范围按 `ts` 文本比较：`ts` 固定为 UTC、6 位小数秒，文本序即时间序。
    pub async fn search(&self, filter: &AuditFilter) -> Result<AuditPage, AuditError> {
        let limit = match filter.limit {
            0 => 100,
            n => n.min(MAX_PAGE_SIZE),
        };
        let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(format!(
            "SELECT {SELECT_COLUMNS} FROM audit_events WHERE 1 = 1"
        ));
        if let Some(since) = filter.since {
            qb.push(" AND ts >= ").push_bind(format_ts(since)?);
        }
        if let Some(until) = filter.until {
            qb.push(" AND ts < ").push_bind(format_ts(until)?);
        }
        if let Some(session) = filter.session_id {
            qb.push(" AND session_id = ").push_bind(session.to_string());
        }
        if let Some(kind) = &filter.principal_kind {
            qb.push(" AND principal_kind = ").push_bind(kind.clone());
        }
        if let Some(cap) = &filter.capability {
            qb.push(" AND capability = ")
                .push_bind(cap.as_str().to_owned());
        }
        if let Some(decision) = filter.decision {
            qb.push(" AND decision = ").push_bind(decision.as_str());
        }
        if let Some(before) = filter.before_seq {
            qb.push(" AND seq < ").push_bind(before);
        }
        qb.push(" ORDER BY seq DESC LIMIT ")
            .push_bind(i64::from(limit) + 1);

        let rows = qb.build().fetch_all(&self.pool).await?;
        let has_more = rows.len() > limit as usize;
        let mut records = Vec::with_capacity(rows.len().min(limit as usize));
        for row in rows.iter().take(limit as usize) {
            let raw = read_raw(row).map_err(|column| AuditError::Corrupt {
                seq: row.try_get::<i64, _>(0).unwrap_or(-1),
                detail: format!("列 {column} 存储类型异常"),
            })?;
            records.push(AuditRecord {
                seq: raw.seq,
                event: AuditEvent::from_cells(raw.seq, raw.cells)?,
                prev_hash: raw.prev_hash,
                hash: raw.hash,
            });
        }
        let next_cursor = if has_more {
            records.last().map(|r| r.seq)
        } else {
            None
        };
        Ok(AuditPage {
            records,
            next_cursor,
        })
    }
}

fn broken(seq: i64, kind: BreakKind) -> ChainVerification {
    ChainVerification::Broken(ChainBreak { seq, kind })
}

#[cfg(test)]
mod tests {
    use super::*;
    use opskeel_core::{Environment, InvokeCtx, InvokeRequest, Principal, RiskLevel};

    fn sample_event(n: u64) -> AuditEvent {
        let ctx = InvokeCtx::from_request(
            InvokeRequest {
                principal: Principal::Human {
                    device: "dev".into(),
                },
                target: None,
                parent: None,
                timeout: Duration::from_secs(10),
            },
            Environment::Dev,
        );
        AuditEvent::from_ctx(
            &ctx,
            CapabilityId::new("db.query").unwrap(),
            format!("SELECT {n}"),
            [n as u8; 32],
            RiskLevel::L0,
            AuditDecision::Allow,
        )
    }

    #[tokio::test]
    async fn verify_chain_with_batch_covers_exact_multiple_and_later_batch_tamper() {
        let store = AuditStore::open_in_memory().await.unwrap();
        let mut last_hash = String::new();
        for i in 1..=6 {
            last_hash = store.append(&sample_event(i)).await.unwrap().hash;
        }
        assert_eq!(
            store.verify_chain_with_batch(3).await.unwrap(),
            ChainVerification::Intact {
                rows: 6,
                head_hash: last_hash.clone(),
            }
        );

        let r7 = store.append(&sample_event(7)).await.unwrap();
        assert_eq!(
            store.verify_chain_with_batch(3).await.unwrap(),
            ChainVerification::Intact {
                rows: 7,
                head_hash: r7.hash,
            }
        );

        // 破坏第二批（seq=5）的载荷，验证跨批能精确定位
        sqlx::query("DROP TRIGGER audit_events_reject_update")
            .execute(&store.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE audit_events SET payload_redacted = 'TAMPERED' WHERE seq = 5")
            .execute(&store.pool)
            .await
            .unwrap();
        assert_eq!(
            store.verify_chain_with_batch(3).await.unwrap(),
            ChainVerification::Broken(ChainBreak {
                seq: 5,
                kind: BreakKind::HashMismatch,
            })
        );
    }
}
