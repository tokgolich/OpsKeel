//! 审计链头外部锚点（T007，防范链尾截断）。
//!
//! # 为什么需要外部锚点
//! [`AuditStore::verify_chain`] 能发现链中任意一行的内容篡改、哈希篡改或中间行删除，
//! 但**无法发现“链尾若干行被整段删除”**——删掉末尾 `N` 行后，剩余前缀仍是一条自洽的哈希链。
//!
//! 外部锚点把某一时刻审计链头的 `{ seq, hash, rows, created_at }` 序列化为 JSON，
//! 保存到**审计数据库之外的独立位置**（由调用方指定路径）。后续校验时，使用
//! [`verify_against_anchor`] 同时验证：
//! 1. 当前审计库自身哈希链完整（无中途篡改或空洞）；
//! 2. 当前行数不少于锚点记录的行数且锚点 `seq` 依然存在（否则报告精确的缺失 `seq` 范围）；
//! 3. 审计库中 `seq == anchor.seq` 这一行的 `hash` 与锚点一致（防范删尾后重新伪造新行）。
//!
//! # 后续桌面端 / CLI 接入用法
//! 界面展示链头与定时导出由后续 `app` 任务接入，本模块提供底层库函数：
//! - 定期或关键事件后调用 [`export_anchor`] 获取当前链头快照，再调用 [`write_anchor_file`]
//!   以“先写同目录临时文件并落盘，再原子改名”的方式写入独立路径；
//! - 应用启动或用户触发审计校验时，调用 [`read_anchor_file`] 读取锚点，再调用
//!   [`verify_against_anchor`] 校验审计库；
//! - 界面可将 [`Anchor::seq`]、[`Anchor::hash`] 摘要与 [`Anchor::created_at`] 展示给用户，
//!   用于人工核对或同步到外部只追加存储。
//!
//! ```rust,no_run
//! use std::path::Path;
//! use opskeel_audit::{
//!     AuditStore, export_anchor, read_anchor_file, verify_against_anchor, write_anchor_file,
//! };
//!
//! async fn sync_and_verify(db_path: &Path, anchor_path: &Path) -> Result<(), Box<dyn std::error::Error>> {
//!     let store = AuditStore::open(db_path).await?;
//!
//!     // 导出当前链头并原子写入独立锚点文件
//!     let anchor = export_anchor(&store).await?;
//!     write_anchor_file(anchor_path, &anchor)?;
//!
//!     // 后续启动或巡检时读取锚点并校验（正常追加新行仍通过）
//!     let saved = read_anchor_file(anchor_path)?;
//!     let report = verify_against_anchor(&store, &saved).await?;
//!     assert!(report.current_rows >= report.anchor_rows);
//!     Ok(())
//! }
//! ```
//!
//! # 安全边界
//! - 锚点文件不含凭据或事件载荷，只含链头元信息，仍应存放在审计库之外的独立目录或同步介质，
//!   避免与审计库一起被整体回滚；
//! - 锚点只能保护到**最近一次导出时刻**的链头；若在导出后新增了若干行但尚未刷新锚点，
//!   这些尚未锚定的最新行被整段删除仍无法由旧锚点发现。

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::ops::RangeInclusive;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use opskeel_core::Uuid;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::chain::{GENESIS_HASH, from_hex32};
use crate::error::AuditError;
use crate::store::{AuditFilter, AuditStore, ChainBreak, ChainVerification};

/// 审计链头外部锚点。
///
/// 序列化为 JSON 对象 `{ "seq", "hash", "rows", "created_at" }`：
/// - 空库锚点：`seq == 0`、`rows == 0`、`hash == GENESIS_HASH`；
/// - 非空库锚点：`seq >= 1`、`rows == seq as u64`、`hash` 为第 `seq` 行的 64 位小写十六进制 SHA-256。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchor {
    /// 导出时审计链头的行号；空库为 `0`，非空库从 `1` 开始连续递增。
    pub seq: i64,
    /// 导出时审计链头的哈希（64 位小写十六进制）；空库为 [`GENESIS_HASH`]。
    pub hash: String,
    /// 导出时审计库的总行数（空库为 `0`）。
    pub rows: u64,
    /// 锚点生成时间（UTC RFC 3339，序列化为固定 6 位小数秒 `Z` 结尾）。
    #[serde(with = "utc_rfc3339")]
    pub created_at: OffsetDateTime,
}

impl Anchor {
    /// 校验锚点自身结构与不变量是否合法。
    ///
    /// 规则：
    /// - `seq < 0` 视为非法；
    /// - `seq == 0`（空库锚点）要求 `rows == 0` 且 `hash == GENESIS_HASH`；
    /// - `seq > 0` 要求 `rows == seq as u64` 且 `hash` 为 64 位小写十六进制字符串。
    pub fn validate(&self) -> Result<(), AnchorError> {
        if self.seq < 0 {
            return Err(AnchorError::InvalidAnchor(format!(
                "锚点 seq 不能为负：{}",
                self.seq
            )));
        }
        if self.seq == 0 {
            if self.rows != 0 {
                return Err(AnchorError::InvalidAnchor(format!(
                    "空库锚点 seq=0 但 rows={}（应为 0）",
                    self.rows
                )));
            }
            if self.hash != GENESIS_HASH {
                return Err(AnchorError::InvalidAnchor(
                    "空库锚点 seq=0 的 hash 必须等于创世哈希".into(),
                ));
            }
            return Ok(());
        }
        let expected_rows = u64::try_from(self.seq)
            .map_err(|_| AnchorError::InvalidAnchor(format!("锚点 seq 非法：{}", self.seq)))?;
        if self.rows != expected_rows {
            return Err(AnchorError::InvalidAnchor(format!(
                "锚点 seq={} 与 rows={} 不一致（完整链中二者必须相等）",
                self.seq, self.rows
            )));
        }
        if from_hex32(&self.hash).is_none() {
            return Err(AnchorError::InvalidAnchor(
                "锚点 hash 必须为 64 位小写十六进制 SHA-256".into(),
            ));
        }
        Ok(())
    }
}

/// 锚点校验通过后的审计链状态摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorVerification {
    /// 锚点记录的链头 `seq`（空库锚点为 `0`）。
    pub anchor_seq: i64,
    /// 当前审计库链头的 `seq`（空库为 `0`）。
    pub current_seq: i64,
    /// 锚点记录的总行数。
    pub anchor_rows: u64,
    /// 当前审计库的总行数（保证 `>= anchor_rows`）。
    pub current_rows: u64,
    /// 自锚点生成后新增的审计行数（`current_rows - anchor_rows`）。
    pub appended_rows: u64,
    /// 当前审计库链头哈希（空库为 [`GENESIS_HASH`]）。
    pub current_head_hash: String,
}

/// 审计锚点导出、校验与文件读写的错误类型。
#[derive(Debug)]
#[non_exhaustive]
pub enum AnchorError {
    /// 审计库读取或查询失败（如连接关闭、数据库被锁、记录损坏）。
    Audit(AuditError),
    /// 审计库自身哈希链已断裂，拒绝签发锚点或判定锚点校验失败。
    ChainBroken(ChainBreak),
    /// 检测到链尾截断：当前行数少于锚点或锚点 `seq` 已不存在。
    Truncated {
        /// 锚点记录的链头 `seq`。
        anchor_seq: i64,
        /// 锚点记录的最少行数。
        anchor_rows: u64,
        /// 当前审计库实际链头 `seq`（空库为 `0`）。
        actual_seq: i64,
        /// 当前审计库实际总行数。
        actual_rows: u64,
        /// 缺失的 `seq` 闭区间（`start..=end`，保证 `start <= end`）。
        missing_seq_range: RangeInclusive<i64>,
    },
    /// 锚点 `seq` 存在但哈希不一致（可能发生了截断后重写或整链替换）。
    HashMismatch {
        /// 不匹配的 `seq`。
        seq: i64,
        /// 锚点记录的期望哈希。
        expected: String,
        /// 审计库中该 `seq` 当前的实际哈希。
        actual: String,
    },
    /// 锚点数据自身不合法。
    InvalidAnchor(String),
    /// 锚点文件读写、建目录或原子改名失败。
    Io {
        /// 目标锚点文件路径。
        path: PathBuf,
        /// 底层 IO 错误。
        source: io::Error,
    },
    /// 锚点 JSON 序列化或反序列化失败。
    Json(serde_json::Error),
}

impl fmt::Display for AnchorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AnchorError::Audit(e) => write!(f, "审计存储操作失败：{e}"),
            AnchorError::ChainBroken(b) => {
                write!(f, "审计哈希链已断裂（seq={}，{:?}）", b.seq, b.kind)
            }
            AnchorError::Truncated {
                anchor_seq,
                anchor_rows,
                actual_seq,
                actual_rows,
                missing_seq_range,
            } => write!(
                f,
                "检测到审计链尾截断：锚点要求至少 seq={anchor_seq}（{anchor_rows} 行），\
                 当前仅剩 seq={actual_seq}（{actual_rows} 行），缺失 seq 范围 {}..={}",
                missing_seq_range.start(),
                missing_seq_range.end()
            ),
            AnchorError::HashMismatch {
                seq,
                expected,
                actual,
            } => write!(
                f,
                "审计锚点哈希不匹配（seq={seq}）：期望 {expected}，实际 {actual}"
            ),
            AnchorError::InvalidAnchor(msg) => write!(f, "审计锚点不合法：{msg}"),
            AnchorError::Io { path, source } => {
                write!(f, "锚点文件 {} 读写失败：{source}", path.display())
            }
            AnchorError::Json(e) => write!(f, "锚点 JSON 编解码失败：{e}"),
        }
    }
}

impl std::error::Error for AnchorError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            AnchorError::Audit(e) => Some(e),
            AnchorError::Io { source, .. } => Some(source),
            AnchorError::Json(e) => Some(e),
            AnchorError::ChainBroken(_)
            | AnchorError::Truncated { .. }
            | AnchorError::HashMismatch { .. }
            | AnchorError::InvalidAnchor(_) => None,
        }
    }
}

impl From<AuditError> for AnchorError {
    fn from(e: AuditError) -> Self {
        AnchorError::Audit(e)
    }
}

impl From<serde_json::Error> for AnchorError {
    fn from(e: serde_json::Error) -> Self {
        AnchorError::Json(e)
    }
}

/// 读取当前审计链头并生成外部锚点。
///
/// 导出前先执行 [`AuditStore::verify_chain`]：
/// - 若链已断裂，拒绝签发锚点并返回 [`AnchorError::ChainBroken`]；
/// - 若审计库为空，返回 `seq = 0, rows = 0, hash = GENESIS_HASH` 的创世锚点；
/// - 若链完整，返回当前链头 `seq`、链头 `hash`、总行数 `rows` 与当前 UTC 时间（微秒精度）。
pub async fn export_anchor(store: &AuditStore) -> Result<Anchor, AnchorError> {
    match store.verify_chain().await? {
        ChainVerification::Broken(chain_break) => Err(AnchorError::ChainBroken(chain_break)),
        ChainVerification::Intact { rows, head_hash } => {
            let seq = i64::try_from(rows).map_err(|_| {
                AnchorError::InvalidAnchor(format!("审计总行数 {rows} 超出 i64 范围"))
            })?;
            let anchor = Anchor {
                seq,
                hash: head_hash,
                rows,
                created_at: now_utc_micros(),
            };
            anchor.validate()?;
            Ok(anchor)
        }
    }
}

/// 依据外部锚点校验审计库，防范链尾截断与删尾重写。
///
/// 校验步骤：
/// 1. 校验锚点自身格式与不变量（[`Anchor::validate`]）；
/// 2. 执行 [`AuditStore::verify_chain`] 确认当前链完整无篡改或中间缺行；
/// 3. 确认当前行数不少于 `anchor.rows` 且当前链头 `seq >= anchor.seq`，
///    否则返回 [`AnchorError::Truncated`] 并给出缺失 `seq` 闭区间 `(actual_seq + 1)..=anchor.seq`；
/// 4. 确认审计库中 `seq == anchor.seq` 的记录哈希与 `anchor.hash` 完全一致，
///    否则返回 [`AnchorError::HashMismatch`]。
///
/// 正常向审计库追加新行后，旧锚点仍会校验通过，返回的 [`AnchorVerification::appended_rows`]
/// 为新增行数。
pub async fn verify_against_anchor(
    store: &AuditStore,
    anchor: &Anchor,
) -> Result<AnchorVerification, AnchorError> {
    anchor.validate()?;

    let (current_rows, current_head_hash) = match store.verify_chain().await? {
        ChainVerification::Broken(chain_break) => {
            return Err(AnchorError::ChainBroken(chain_break));
        }
        ChainVerification::Intact { rows, head_hash } => (rows, head_hash),
    };

    let current_seq = i64::try_from(current_rows).map_err(|_| {
        AnchorError::InvalidAnchor(format!("当前审计行数 {current_rows} 超出 i64 范围"))
    })?;

    if current_rows < anchor.rows || current_seq < anchor.seq {
        let missing_start = current_seq.saturating_add(1);
        return Err(AnchorError::Truncated {
            anchor_seq: anchor.seq,
            anchor_rows: anchor.rows,
            actual_seq: current_seq,
            actual_rows: current_rows,
            missing_seq_range: missing_start..=anchor.seq,
        });
    }

    if anchor.seq > 0 {
        if current_seq == anchor.seq {
            if current_head_hash != anchor.hash {
                return Err(AnchorError::HashMismatch {
                    seq: anchor.seq,
                    expected: anchor.hash.clone(),
                    actual: current_head_hash,
                });
            }
        } else {
            let before_seq = anchor.seq.checked_add(1).ok_or_else(|| {
                AnchorError::InvalidAnchor(format!("锚点 seq={} 无法递增检索", anchor.seq))
            })?;
            let page = store
                .search(&AuditFilter {
                    before_seq: Some(before_seq),
                    limit: 1,
                    ..Default::default()
                })
                .await?;
            match page.records.first() {
                Some(record) if record.seq == anchor.seq => {
                    if record.hash != anchor.hash {
                        return Err(AnchorError::HashMismatch {
                            seq: anchor.seq,
                            expected: anchor.hash.clone(),
                            actual: record.hash.clone(),
                        });
                    }
                }
                Some(record) if record.seq < anchor.seq => {
                    let actual_seq = record.seq.max(0);
                    let actual_rows = u64::try_from(actual_seq).unwrap_or(0);
                    return Err(AnchorError::Truncated {
                        anchor_seq: anchor.seq,
                        anchor_rows: anchor.rows,
                        actual_seq,
                        actual_rows,
                        missing_seq_range: actual_seq.saturating_add(1)..=anchor.seq,
                    });
                }
                None => {
                    return Err(AnchorError::Truncated {
                        anchor_seq: anchor.seq,
                        anchor_rows: anchor.rows,
                        actual_seq: 0,
                        actual_rows: 0,
                        missing_seq_range: 1..=anchor.seq,
                    });
                }
                Some(record) => {
                    return Err(AnchorError::InvalidAnchor(format!(
                        "检索锚点 seq={} 返回意外序号 {}",
                        anchor.seq, record.seq
                    )));
                }
            }
        }
    }

    Ok(AnchorVerification {
        anchor_seq: anchor.seq,
        current_seq,
        anchor_rows: anchor.rows,
        current_rows,
        appended_rows: current_rows - anchor.rows,
        current_head_hash,
    })
}

/// 将锚点以 JSON 格式原子写入审计库之外的指定路径。
///
/// 写入策略（防半截写入与崩溃损坏）：
/// 1. 先校验锚点自身合法性，拒绝将非法锚点落盘；
/// 2. 若父目录不存在则自动创建；
/// 3. 在目标文件的**同一目录**下用 `create_new(true)` 创建唯一临时文件（Unix 权限 `0o600`），
///    保证同文件系统内可原子改名并防符号链接劫持；
/// 4. 完整写入 JSON 并 `sync_all()` 刷盘后关闭句柄；
/// 5. 使用 [`std::fs::rename`] 原子替换目标文件（Unix 下再对父目录尽力 `sync_all()`）；
/// 6. 任一步失败均自动清理临时文件，不破坏原有锚点文件且不遗留垃圾文件。
pub fn write_anchor_file(path: impl AsRef<Path>, anchor: &Anchor) -> Result<(), AnchorError> {
    anchor.validate()?;

    let path = path.as_ref();
    let io_err = |source: io::Error| AnchorError::Io {
        path: path.to_path_buf(),
        source,
    };

    let file_name = path.file_name().ok_or_else(|| {
        io_err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "锚点路径必须包含文件名",
        ))
    })?;

    let parent_dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            fs::create_dir_all(parent).map_err(io_err)?;
            parent
        }
        _ => Path::new("."),
    };

    let mut payload = serde_json::to_vec_pretty(anchor)?;
    payload.push(b'\n');

    let tmp_path = temp_path_in(parent_dir, file_name);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);

    let mut file = opts.open(&tmp_path).map_err(io_err)?;
    if let Err(err) = file.write_all(&payload).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(io_err(err));
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(io_err(err));
    }

    #[cfg(unix)]
    if let Ok(dir) = File::open(parent_dir) {
        let _ = dir.sync_all();
    }

    Ok(())
}

/// 从指定路径读取并解析锚点 JSON 文件，同时校验锚点结构不变量。
pub fn read_anchor_file(path: impl AsRef<Path>) -> Result<Anchor, AnchorError> {
    let path = path.as_ref();
    let bytes = fs::read(path).map_err(|source| AnchorError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let anchor: Anchor = serde_json::from_slice(&bytes)?;
    anchor.validate()?;
    Ok(anchor)
}

fn temp_path_in(parent_dir: &Path, file_name: &std::ffi::OsStr) -> PathBuf {
    let mut name = OsString::from(".");
    name.push(file_name);
    name.push(format!(".{}.tmp", Uuid::now_v7().simple()));
    parent_dir.join(name)
}

fn now_utc_micros() -> OffsetDateTime {
    let utc = OffsetDateTime::now_utc();
    let truncated_ns = (utc.nanosecond() / 1_000) * 1_000;
    utc.replace_nanosecond(truncated_ns).unwrap_or(utc)
}

mod utc_rfc3339 {
    use serde::{Deserialize, Deserializer, Serializer};
    use time::format_description::well_known::Rfc3339;
    use time::{OffsetDateTime, UtcOffset};

    use crate::event::format_ts;

    pub(super) fn serialize<S>(ts: &OffsetDateTime, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let formatted = format_ts(*ts).map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(&formatted)
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<OffsetDateTime, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        OffsetDateTime::parse(&raw, &Rfc3339)
            .map(|ts| ts.to_offset(UtcOffset::UTC))
            .map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::UtcOffset;

    fn sample_anchor() -> Anchor {
        Anchor {
            seq: 5,
            hash: "a".repeat(64),
            rows: 5,
            created_at: OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
        }
    }

    #[test]
    fn anchor_json_schema_and_roundtrip() {
        let anchor = sample_anchor();
        let json = serde_json::to_string(&anchor).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["seq"], 5);
        assert_eq!(value["hash"], "a".repeat(64));
        assert_eq!(value["rows"], 5);
        assert_eq!(value["created_at"], "2027-01-15T08:00:00.000000Z");

        let back: Anchor = serde_json::from_str(&json).unwrap();
        assert_eq!(back, anchor);
        assert_eq!(back.created_at.offset(), UtcOffset::UTC);
    }

    #[test]
    fn anchor_deserializes_non_utc_rfc3339_to_utc() {
        let json = format!(
            r#"{{"seq":1,"hash":"{}","rows":1,"created_at":"2027-01-15T16:00:00+08:00"}}"#,
            "b".repeat(64)
        );
        let parsed: Anchor = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.created_at.offset(), UtcOffset::UTC);
        assert_eq!(
            parsed.created_at,
            OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
        );
    }

    #[test]
    fn validate_checks_invariants() {
        let empty = Anchor {
            seq: 0,
            hash: GENESIS_HASH.into(),
            rows: 0,
            created_at: now_utc_micros(),
        };
        assert!(empty.validate().is_ok());
        assert!(sample_anchor().validate().is_ok());

        // 负 seq
        let mut bad = sample_anchor();
        bad.seq = -1;
        assert!(matches!(bad.validate(), Err(AnchorError::InvalidAnchor(_))));

        // 空库锚点但 rows 非零
        let mut bad = empty.clone();
        bad.rows = 1;
        assert!(matches!(bad.validate(), Err(AnchorError::InvalidAnchor(_))));

        // 空库锚点但 hash 非创世值
        let mut bad = empty;
        bad.hash = "1".repeat(64);
        assert!(matches!(bad.validate(), Err(AnchorError::InvalidAnchor(_))));

        // 非空锚点 seq 与 rows 不一致
        let mut bad = sample_anchor();
        bad.rows = 4;
        assert!(matches!(bad.validate(), Err(AnchorError::InvalidAnchor(_))));

        // 非法 hash（非 64 位小写 hex）
        let mut bad = sample_anchor();
        bad.hash = "A".repeat(64);
        assert!(matches!(bad.validate(), Err(AnchorError::InvalidAnchor(_))));

        let mut bad = sample_anchor();
        bad.hash = "short".into();
        assert!(matches!(bad.validate(), Err(AnchorError::InvalidAnchor(_))));
    }

    #[test]
    fn temp_path_stays_in_same_directory_and_is_unique() {
        let dir = Path::new("/tmp/opskeel-example");
        let name = std::ffi::OsStr::new("audit-anchor.json");
        let a = temp_path_in(dir, name);
        let b = temp_path_in(dir, name);
        assert_eq!(a.parent(), Some(dir));
        assert_eq!(b.parent(), Some(dir));
        assert_ne!(a, b);
        assert!(
            a.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".audit-anchor.json.")
        );
        assert!(a.file_name().unwrap().to_string_lossy().ends_with(".tmp"));
    }
}
