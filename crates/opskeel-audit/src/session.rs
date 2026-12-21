//! 有状态会话生命周期只追加审计与缺口检测（ADR-002 §2.2、§2.4；契约第 9 节）。
//!
//! # 设计要点
//! - 复用与 [`crate::AuditStore`] 相同的 SQLite 数据库文件或连接池，运行独立只追加迁移
//!   `20261222000001_session_recordings.sql`（使用独立迁移追踪表 `_sqlx_session_audit_migrations`，
//!   避免与已有 `AuditStore` 的 `_sqlx_migrations` 冲突，实现双向幂等共存）；
//! - 会话开启写入 `session_started`，关闭另追加一条 `session_closed`，**绝不 UPDATE 已有行**；
//! - `session_audit_events` 维护独立只追加哈希链（`BEGIN IMMEDIATE` + 进程内锁 +
//!   `prev_hash` 唯一索引 + `BEFORE UPDATE`/`BEFORE DELETE` 拒绝触发器）；
//! - [`SessionAuditStore::verify_session_integrity`] 核验哈希链、每条 `session_started` 是否配对
//!   `session_closed`，以及关联录像文件是否存在且磁盘真实 SHA-256 与记录一致，缺失配对或录像
//!   标记为 [`SessionIntegrity::IncompleteGap`]，哈希不符标记为 [`SessionIntegrity::RecordingTampered`]。

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use opskeel_core::{Environment, Principal, Uuid};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::migrate::{Migration, MigrationType, Migrator};
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteRow,
    SqliteSynchronous,
};
use sqlx::{Row, SqlSafeStr, TypeInfo, ValueRef};
use time::OffsetDateTime;
use time::format_description::BorrowedFormatItem;
use time::macros::format_description;
use tokio::sync::Mutex;

use crate::chain::{Cell, GENESIS_HASH, from_hex32, to_hex};
use crate::error::AuditError;
use crate::event::{environment_str, format_ts};
use crate::recorder::RecordingSummary;
use crate::store::{AuditStoreOptions, BreakKind, ChainBreak, ChainVerification, MAX_PAGE_SIZE};

/// 会话审计表规范化格式版本标签。
pub const SESSION_CANONICAL_VERSION: &str = "opskeel-session-audit/v1";

/// 参与会话哈希链计算的内容列（与迁移列顺序一致，不含 `seq`、`prev_hash`、`hash`）。
pub const SESSION_CONTENT_COLUMNS: [&str; 13] = [
    "session_id",
    "event_kind",
    "session_type",
    "ts",
    "principal_kind",
    "principal_label",
    "connection_id",
    "environment",
    "recording_path",
    "recording_sha256",
    "duration_ms",
    "record_stdin",
    "close_reason",
];

const SESSION_MIGRATIONS: &[(i64, &str, &str)] = &[(
    20261222000001,
    "session_recordings",
    include_str!("../migrations/20261222000001_session_recordings.sql"),
)];

const SESSION_MIGRATIONS_TABLE: &str = "_sqlx_session_audit_migrations";

const SELECT_COLUMNS: &str = "seq, session_id, event_kind, session_type, ts, principal_kind, \
     principal_label, connection_id, environment, recording_path, recording_sha256, duration_ms, \
     record_stdin, close_reason, prev_hash, hash";

const INSERT_SQL: &str = "INSERT INTO session_audit_events (seq, session_id, event_kind, \
     session_type, ts, principal_kind, principal_label, connection_id, environment, \
     recording_path, recording_sha256, duration_ms, record_stdin, close_reason, prev_hash, hash) \
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

const VERIFY_BATCH: i64 = 1000;

const TS_FORMAT: &[BorrowedFormatItem<'static>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:6]Z");

fn parse_ts(s: &str) -> Option<OffsetDateTime> {
    time::PrimitiveDateTime::parse(s, TS_FORMAT)
        .ok()
        .map(|p| p.assume_utc())
}

fn session_migrator() -> Migrator {
    let mut migrator = Migrator::with_migrations(
        SESSION_MIGRATIONS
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
    );
    migrator.dangerous_set_table_name(SESSION_MIGRATIONS_TABLE);
    migrator
}

fn encode_text(buf: &mut Vec<u8>, s: &str) {
    buf.push(b'T');
    buf.extend_from_slice(&(s.len() as u64).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn encode_cell(buf: &mut Vec<u8>, cell: &Cell) {
    match cell {
        Cell::Null => buf.push(b'N'),
        Cell::Int(v) => {
            buf.push(b'I');
            buf.extend_from_slice(&v.to_be_bytes());
        }
        Cell::Text(s) => encode_text(buf, s),
    }
}

fn session_canonical(seq: i64, cells: &[Cell; 13]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(384);
    encode_text(&mut buf, SESSION_CANONICAL_VERSION);
    encode_cell(&mut buf, &Cell::Int(seq));
    for (name, cell) in SESSION_CONTENT_COLUMNS.iter().zip(cells.iter()) {
        encode_text(&mut buf, name);
        encode_cell(&mut buf, cell);
    }
    buf
}

fn session_row_hash(prev_hash: &str, seq: i64, cells: &[Cell; 13]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(session_canonical(seq, cells));
    to_hex(&hasher.finalize())
}

/// 受控有状态会话类型（ADR-002 §2.1）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionType {
    /// SQL 事务会话（`DbSession`）。
    Db,
    /// SSH 交互终端会话（`PtySession`）。
    Pty,
    /// SSH 端口转发隧道会话（`TunnelSession`）。
    Tunnel,
    /// 受控流式会话（`StreamSession`，如日志流）。
    Stream,
}

impl SessionType {
    /// 全部会话类型取值。
    pub const ALL: [SessionType; 4] = [
        SessionType::Db,
        SessionType::Pty,
        SessionType::Tunnel,
        SessionType::Stream,
    ];

    /// 数据库中的文本取值。
    pub fn as_str(self) -> &'static str {
        match self {
            SessionType::Db => "db",
            SessionType::Pty => "pty",
            SessionType::Tunnel => "tunnel",
            SessionType::Stream => "stream",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.as_str() == s)
    }
}

/// 会话生命周期只追加事件类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionEventKind {
    /// 会话建立事件（对应契约 `session.open`）。
    SessionStarted,
    /// 会话关闭事件（对应契约 `session.close`）。
    SessionClosed,
}

impl SessionEventKind {
    /// 数据库中的文本取值。
    pub fn as_str(self) -> &'static str {
        match self {
            SessionEventKind::SessionStarted => "session_started",
            SessionEventKind::SessionClosed => "session_closed",
        }
    }

    /// 对应的契约能力名称（`session.open` / `session.close`）。
    pub fn capability_name(self) -> &'static str {
        match self {
            SessionEventKind::SessionStarted => "session.open",
            SessionEventKind::SessionClosed => "session.close",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "session_started" => Some(SessionEventKind::SessionStarted),
            "session_closed" => Some(SessionEventKind::SessionClosed),
            _ => None,
        }
    }
}

/// 待写入的 `session_started` 会话开启事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionStartedEvent {
    /// 会话唯一标识（UUID v7）。
    pub session_id: Uuid,
    /// 会话类型。
    pub session_type: SessionType,
    /// 事件时间（写入时转为 UTC 微秒精度）。
    pub ts: OffsetDateTime,
    /// 主体类别（同 [`Principal::kind`]）。
    pub principal_kind: String,
    /// 主体标签（同 [`Principal::label`]）。
    pub principal_label: String,
    /// 目标连接 id。
    pub connection_id: Option<Uuid>,
    /// 目标连接环境标签（原样记录）。
    pub environment: Environment,
    /// 关联的录像文件路径（PTY 会话在建立时应已创建录像文件并填入路径）。
    pub recording_path: Option<PathBuf>,
    /// 是否显式开启 stdin 录制（默认 `false`）。
    pub record_stdin: bool,
}

impl SessionStartedEvent {
    /// 从调用主体构造默认开启事件（当前 UTC 时间、`record_stdin = false`、`recording_path = None`）。
    pub fn new(
        session_id: Uuid,
        session_type: SessionType,
        principal: &Principal,
        connection_id: Option<Uuid>,
        environment: Environment,
    ) -> Self {
        Self {
            session_id,
            session_type,
            ts: OffsetDateTime::now_utc(),
            principal_kind: principal.kind().to_owned(),
            principal_label: principal.label(),
            connection_id,
            environment,
            recording_path: None,
            record_stdin: false,
        }
    }

    /// 设置录像文件路径与 stdin 录制标记。
    pub fn with_recording(mut self, recording_path: PathBuf, record_stdin: bool) -> Self {
        self.recording_path = Some(recording_path);
        self.record_stdin = record_stdin;
        self
    }

    fn into_audit_event(self) -> SessionAuditEvent {
        SessionAuditEvent {
            session_id: self.session_id,
            event_kind: SessionEventKind::SessionStarted,
            session_type: self.session_type,
            ts: self.ts,
            principal_kind: self.principal_kind,
            principal_label: self.principal_label,
            connection_id: self.connection_id,
            environment: self.environment,
            recording_path: self.recording_path,
            recording_sha256: None,
            duration_ms: None,
            record_stdin: self.record_stdin,
            close_reason: None,
        }
    }
}

/// 待写入的 `session_closed` 会话关闭事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionClosedEvent {
    /// 与 `session_started` 配对的会话唯一标识（UUID v7）。
    pub session_id: Uuid,
    /// 会话类型（须与对应 `session_started` 一致）。
    pub session_type: SessionType,
    /// 关闭时间（写入时转为 UTC 微秒精度）。
    pub ts: OffsetDateTime,
    /// 主体类别（同 [`Principal::kind`]）。
    pub principal_kind: String,
    /// 主体标签（同 [`Principal::label`]）。
    pub principal_label: String,
    /// 目标连接 id。
    pub connection_id: Option<Uuid>,
    /// 目标连接环境标签。
    pub environment: Environment,
    /// 录像文件路径（若关联录像）。
    pub recording_path: Option<PathBuf>,
    /// 录像文件的 64 位小写十六进制 SHA-256（若关联录像）。
    pub recording_sha256: Option<String>,
    /// 会话总时长（毫秒）。
    pub duration_ms: u64,
    /// 本次会话是否开启了 stdin 录制。
    pub record_stdin: bool,
    /// 关闭原因（非空，如 `"normal"`、`"user_closed"`、`"recorder_write_failed"`）。
    pub close_reason: String,
}

impl SessionClosedEvent {
    /// 构造默认关闭事件（无录像、`record_stdin = false`、当前 UTC 时间）。
    pub fn new(
        session_id: Uuid,
        session_type: SessionType,
        principal: &Principal,
        connection_id: Option<Uuid>,
        environment: Environment,
        duration_ms: u64,
        close_reason: impl Into<String>,
    ) -> Self {
        Self {
            session_id,
            session_type,
            ts: OffsetDateTime::now_utc(),
            principal_kind: principal.kind().to_owned(),
            principal_label: principal.label(),
            connection_id,
            environment,
            recording_path: None,
            recording_sha256: None,
            duration_ms,
            record_stdin: false,
            close_reason: close_reason.into(),
        }
    }

    /// 填入录像路径、SHA-256 哈希与 stdin 录制标记。
    pub fn with_recording(
        mut self,
        recording_path: PathBuf,
        recording_sha256: impl Into<String>,
        record_stdin: bool,
    ) -> Self {
        self.recording_path = Some(recording_path);
        self.recording_sha256 = Some(recording_sha256.into());
        self.record_stdin = record_stdin;
        self
    }

    /// 直接从 [`RecordingSummary`] 填入录像路径、SHA-256、时长与 stdin 录制标记。
    pub fn with_recording_summary(mut self, summary: &RecordingSummary) -> Self {
        self.recording_path = Some(summary.recording_path.clone());
        self.recording_sha256 = Some(summary.sha256_hex.clone());
        self.duration_ms = summary.duration_ms;
        self.record_stdin = summary.record_stdin;
        self
    }

    fn into_audit_event(self) -> Result<SessionAuditEvent, AuditError> {
        if self.close_reason.trim().is_empty() {
            return Err(AuditError::InvalidEvent("close_reason 不能为空".into()));
        }
        if let Some(ref hash) = self.recording_sha256 {
            if from_hex32(hash).is_none() {
                return Err(AuditError::InvalidEvent(
                    "recording_sha256 必须为 64 位小写十六进制 SHA-256".into(),
                ));
            }
            if self.recording_path.is_none() {
                return Err(AuditError::InvalidEvent(
                    "提供 recording_sha256 时必须同时提供 recording_path".into(),
                ));
            }
        }
        Ok(SessionAuditEvent {
            session_id: self.session_id,
            event_kind: SessionEventKind::SessionClosed,
            session_type: self.session_type,
            ts: self.ts,
            principal_kind: self.principal_kind,
            principal_label: self.principal_label,
            connection_id: self.connection_id,
            environment: self.environment,
            recording_path: self.recording_path,
            recording_sha256: self.recording_sha256,
            duration_ms: Some(self.duration_ms),
            record_stdin: self.record_stdin,
            close_reason: Some(self.close_reason),
        })
    }
}

/// 会话审计表中的单条结构化事件内容。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionAuditEvent {
    /// 会话 id。
    pub session_id: Uuid,
    /// 事件类别（`session_started` / `session_closed`）。
    pub event_kind: SessionEventKind,
    /// 会话类型（`db` / `pty` / `tunnel` / `stream`）。
    pub session_type: SessionType,
    /// 事件时间（UTC 微秒精度）。
    pub ts: OffsetDateTime,
    /// 主体类别。
    pub principal_kind: String,
    /// 主体标签。
    pub principal_label: String,
    /// 目标连接 id。
    pub connection_id: Option<Uuid>,
    /// 目标连接环境标签。
    pub environment: Environment,
    /// 录像文件路径。
    pub recording_path: Option<PathBuf>,
    /// 录像文件 SHA-256 十六进制摘要。
    pub recording_sha256: Option<String>,
    /// 会话时长（毫秒）。
    pub duration_ms: Option<u64>,
    /// 是否录制 stdin。
    pub record_stdin: bool,
    /// 关闭原因。
    pub close_reason: Option<String>,
}

impl SessionAuditEvent {
    fn to_cells(&self) -> Result<[Cell; 13], AuditError> {
        let opt_text = |v: Option<String>| v.map_or(Cell::Null, Cell::Text);
        let recording_path = match &self.recording_path {
            None => Cell::Null,
            Some(p) => {
                let text = p.to_str().ok_or_else(|| {
                    AuditError::InvalidEvent("recording_path 必须为合法 UTF-8 路径".into())
                })?;
                if text.is_empty() {
                    return Err(AuditError::InvalidEvent("recording_path 不能为空".into()));
                }
                Cell::Text(text.to_owned())
            }
        };
        let duration_ms = match self.duration_ms {
            None => Cell::Null,
            Some(n) => i64::try_from(n).map(Cell::Int).map_err(|_| {
                AuditError::InvalidEvent("duration_ms 超出 SQLite INTEGER 范围".into())
            })?,
        };
        Ok([
            Cell::Text(self.session_id.to_string()),
            Cell::Text(self.event_kind.as_str().to_owned()),
            Cell::Text(self.session_type.as_str().to_owned()),
            Cell::Text(format_ts(self.ts)?),
            Cell::Text(self.principal_kind.clone()),
            Cell::Text(self.principal_label.clone()),
            opt_text(self.connection_id.map(|u| u.to_string())),
            Cell::Text(environment_str(self.environment)?),
            recording_path,
            opt_text(self.recording_sha256.clone()),
            duration_ms,
            Cell::Int(i64::from(self.record_stdin)),
            opt_text(self.close_reason.clone()),
        ])
    }

    fn from_cells(seq: i64, cells: [Cell; 13]) -> Result<Self, AuditError> {
        let corrupt = |col: &str, why: &str| AuditError::Corrupt {
            seq,
            detail: format!("session_audit_events 列 {col}：{why}"),
        };
        let [
            session_id,
            event_kind,
            session_type,
            ts,
            principal_kind,
            principal_label,
            connection_id,
            environment,
            recording_path,
            recording_sha256,
            duration_ms,
            record_stdin,
            close_reason,
        ] = cells;

        let text = |c: Cell, col: &str| match c {
            Cell::Text(s) => Ok(s),
            _ => Err(corrupt(col, "应为文本")),
        };
        let opt_text = |c: Cell, col: &str| match c {
            Cell::Null => Ok(None),
            Cell::Text(s) => Ok(Some(s)),
            Cell::Int(_) => Err(corrupt(col, "应为文本或 NULL")),
        };
        let opt_u64 = |c: Cell, col: &str| match c {
            Cell::Null => Ok(None),
            Cell::Int(n) => u64::try_from(n)
                .map(Some)
                .map_err(|_| corrupt(col, "不能为负")),
            Cell::Text(_) => Err(corrupt(col, "应为整数或 NULL")),
        };
        let uuid =
            |s: String, col: &str| Uuid::parse_str(&s).map_err(|_| corrupt(col, "非法 UUID"));

        let kind_text = text(event_kind, "event_kind")?;
        let type_text = text(session_type, "session_type")?;
        let ts_text = text(ts, "ts")?;
        let env_text = text(environment, "environment")?;
        let stdin_flag = match record_stdin {
            Cell::Int(0) => false,
            Cell::Int(1) => true,
            _ => return Err(corrupt("record_stdin", "应为 0 或 1")),
        };
        let recording_sha256 = opt_text(recording_sha256, "recording_sha256")?;
        if let Some(ref hash) = recording_sha256
            && from_hex32(hash).is_none()
        {
            return Err(corrupt("recording_sha256", "应为 64 位小写十六进制"));
        }

        Ok(Self {
            session_id: uuid(text(session_id, "session_id")?, "session_id")?,
            event_kind: SessionEventKind::parse(&kind_text)
                .ok_or_else(|| corrupt("event_kind", "未知事件类别"))?,
            session_type: SessionType::parse(&type_text)
                .ok_or_else(|| corrupt("session_type", "未知会话类型"))?,
            ts: parse_ts(&ts_text).ok_or_else(|| corrupt("ts", "非法时间戳"))?,
            principal_kind: text(principal_kind, "principal_kind")?,
            principal_label: text(principal_label, "principal_label")?,
            connection_id: opt_text(connection_id, "connection_id")?
                .map(|s| uuid(s, "connection_id"))
                .transpose()?,
            environment: serde_json::from_value(serde_json::Value::String(env_text))
                .map_err(|_| corrupt("environment", "未知环境"))?,
            recording_path: opt_text(recording_path, "recording_path")?.map(PathBuf::from),
            recording_sha256,
            duration_ms: opt_u64(duration_ms, "duration_ms")?,
            record_stdin: stdin_flag,
            close_reason: opt_text(close_reason, "close_reason")?,
        })
    }
}

/// 已落盘的会话生命周期只追加审计记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionAuditRecord {
    /// 行号（从 1 开始连续递增）。
    pub seq: i64,
    /// 事件内容。
    pub event: SessionAuditEvent,
    /// 上一行哈希；首行为 [`GENESIS_HASH`]。
    pub prev_hash: String,
    /// 本行哈希。
    pub hash: String,
}

/// 按 `session_id` 配对聚合后的会话摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    /// 会话 id。
    pub session_id: Uuid,
    /// 会话类型。
    pub session_type: SessionType,
    /// 主体类别。
    pub principal_kind: String,
    /// 主体标签。
    pub principal_label: String,
    /// 目标连接 id。
    pub connection_id: Option<Uuid>,
    /// 目标连接环境标签。
    pub environment: Environment,
    /// `session_started` 所在行号（缺失时为 `None`）。
    pub started_seq: Option<i64>,
    /// 会话开始时间（UTC）。
    #[serde(with = "opt_utc_rfc3339")]
    pub started_at: Option<OffsetDateTime>,
    /// `session_closed` 所在行号（尚未关闭或异常退出缺失时为 `None`）。
    pub closed_seq: Option<i64>,
    /// 会话关闭时间（UTC）。
    #[serde(with = "opt_utc_rfc3339")]
    pub closed_at: Option<OffsetDateTime>,
    /// 会话总时长（毫秒）。
    pub duration_ms: Option<u64>,
    /// 关联的录像文件路径。
    pub recording_path: Option<PathBuf>,
    /// 关闭时记录的录像 SHA-256。
    pub recording_sha256: Option<String>,
    /// 是否开启 stdin 录制。
    pub record_stdin: bool,
    /// 关闭原因。
    pub close_reason: Option<String>,
}

/// [`SessionAuditStore::list_sessions`] 的查询过滤条件。
#[derive(Debug, Clone, Default)]
pub struct SessionFilter {
    /// 仅查看指定会话。
    pub session_id: Option<Uuid>,
    /// 按会话类型过滤。
    pub session_type: Option<SessionType>,
    /// 按主体类别过滤。
    pub principal_kind: Option<String>,
    /// 按目标连接过滤。
    pub connection_id: Option<Uuid>,
    /// 按环境标签过滤。
    pub environment: Option<Environment>,
    /// 仅返回缺少配对 `session_started` 或 `session_closed` 的不完整会话。
    pub only_incomplete: bool,
    /// 起始时间（含，按会话开始时间或首次事件时间过滤）。
    pub since: Option<OffsetDateTime>,
    /// 结束时间（不含）。
    pub until: Option<OffsetDateTime>,
    /// 返回条数上限；0 视为 100，超过 [`MAX_PAGE_SIZE`] 按上限截断。
    pub limit: u32,
}

/// 审计缺口的具体原因分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapReason {
    /// 存在 `session_started` 但缺少配对的 `session_closed`（异常退出、强杀或尚未关闭）。
    MissingSessionClosed,
    /// 存在 `session_closed` 但缺少配对的 `session_started`。
    MissingSessionStarted,
    /// 关联录像（或 PTY 会话）缺少录像路径或录像 SHA-256 元数据。
    MissingRecordingMetadata,
    /// 审计记录中登记的录像文件在磁盘上不存在或无法读取。
    RecordingFileMissing,
    /// `session_started` 与 `session_closed` 的会话类型或录像路径等元数据自相矛盾。
    MetadataMismatch,
}

/// 单个会话的完整性核验结论（ADR-002 §2.2）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SessionIntegrity {
    /// 配对完整；若关联录像则磁盘文件存在且实际 SHA-256 与审计记录一致。
    Intact,
    /// 存在审计缺口或录像不完整，不得显示为完整可信。
    IncompleteGap {
        /// 缺口原因分类。
        reason: GapReason,
        /// 人类可读说明。
        detail: String,
    },
    /// 录像文件磁盘实际内容与审计记录 SHA-256 不匹配（疑似篡改或损坏）。
    RecordingTampered {
        /// 录像文件路径。
        recording_path: PathBuf,
        /// 审计记录中登记的期望 SHA-256。
        expected_sha256: String,
        /// 对磁盘文件实际重算得到的 SHA-256。
        actual_sha256: String,
    },
}

impl SessionIntegrity {
    /// 是否完整可信。
    pub fn is_intact(&self) -> bool {
        matches!(self, SessionIntegrity::Intact)
    }

    /// 是否标记为审计缺口/录像不完整。
    pub fn is_incomplete_gap(&self) -> bool {
        matches!(self, SessionIntegrity::IncompleteGap { .. })
    }

    /// 是否标记为录像被篡改。
    pub fn is_recording_tampered(&self) -> bool {
        matches!(self, SessionIntegrity::RecordingTampered { .. })
    }
}

/// 单个会话的摘要与完整性核验条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionIntegrityEntry {
    /// 会话配对摘要。
    pub summary: SessionSummary,
    /// 完整性核验结果。
    pub integrity: SessionIntegrity,
}

/// 全库会话生命周期审计与录像完整性校验报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionIntegrityReport {
    /// `session_audit_events` 只追加哈希链本身的校验结果。
    pub chain: ChainVerification,
    /// 按会话最新活动顺序排列的逐会话完整性校验结果。
    pub sessions: Vec<SessionIntegrityEntry>,
}

impl SessionIntegrityReport {
    /// 哈希链完好且所有会话均完整可信。
    pub fn is_all_intact(&self) -> bool {
        self.chain.is_intact() && self.sessions.iter().all(|s| s.integrity.is_intact())
    }

    /// 返回全部被标为 [`SessionIntegrity::IncompleteGap`] 的会话。
    pub fn incomplete_gaps(&self) -> Vec<&SessionIntegrityEntry> {
        self.sessions
            .iter()
            .filter(|s| s.integrity.is_incomplete_gap())
            .collect()
    }

    /// 返回全部被标为 [`SessionIntegrity::RecordingTampered`] 的会话。
    pub fn tampered_recordings(&self) -> Vec<&SessionIntegrityEntry> {
        self.sessions
            .iter()
            .filter(|s| s.integrity.is_recording_tampered())
            .collect()
    }

    /// 按 `session_id` 查找对应的校验条目。
    pub fn get(&self, session_id: Uuid) -> Option<&SessionIntegrityEntry> {
        self.sessions
            .iter()
            .find(|s| s.summary.session_id == session_id)
    }
}

struct RawSessionRow {
    seq: i64,
    cells: [Cell; 13],
    prev_hash: String,
    hash: String,
}

fn read_raw_session(row: &SqliteRow) -> Result<RawSessionRow, &'static str> {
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
    let mut cells: [Cell; 13] = std::array::from_fn(|_| Cell::Null);
    for (i, name) in SESSION_CONTENT_COLUMNS.iter().enumerate() {
        cells[i] = cell(row, i + 1, name)?;
    }
    let text = |c: Cell, name: &'static str| match c {
        Cell::Text(s) => Ok(s),
        _ => Err(name),
    };
    let prev_hash = text(cell(row, 14, "prev_hash")?, "prev_hash")?;
    let hash = text(cell(row, 15, "hash")?, "hash")?;
    Ok(RawSessionRow {
        seq,
        cells,
        prev_hash,
        hash,
    })
}

/// 会话生命周期只追加审计存储（SQLite）。
///
/// 可通过 [`SessionAuditStore::from_pool`] 直接复用已有 SQLite 连接池，
/// 或通过 [`SessionAuditStore::open`] 与 [`crate::AuditStore`] 共用同一审计库文件。
#[derive(Debug)]
pub struct SessionAuditStore {
    pool: SqlitePool,
    write_lock: Mutex<()>,
}

impl SessionAuditStore {
    /// 打开（不存在则创建）审计库文件，并幂等执行会话审计迁移。
    pub async fn open(path: impl AsRef<Path>) -> Result<Self, AuditError> {
        Self::open_with(path, AuditStoreOptions::default()).await
    }

    /// 以指定连接池选项打开审计库文件并执行会话审计迁移。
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
        Self::from_pool(pool).await
    }

    /// 打开内存会话审计库（仅用于测试与临时场景）。
    pub async fn open_in_memory() -> Result<Self, AuditError> {
        let connect = SqliteConnectOptions::from_str("sqlite::memory:")?;
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .min_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .connect_with(connect)
            .await?;
        Self::from_pool(pool).await
    }

    /// 复用已有 [`SqlitePool`] 并幂等运行会话审计只追加迁移。
    pub async fn from_pool(pool: SqlitePool) -> Result<Self, AuditError> {
        session_migrator().run(&pool).await?;
        Ok(Self {
            pool,
            write_lock: Mutex::new(()),
        })
    }

    /// 返回底层 [`SqlitePool`] 引用，便于同一数据库的其他只追加表共享连接池。
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// 关闭底层连接池；之后的任何操作都返回错误。
    pub async fn close(&self) {
        self.pool.close().await;
    }

    /// 追加一条 `session_started`（`session.open`）会话开启记录。
    ///
    /// 同一 `session_id` 若已存在 `session_started` 记录，返回 [`AuditError::InvalidEvent`] 拒绝重复开启。
    pub async fn record_session_started(
        &self,
        event: &SessionStartedEvent,
    ) -> Result<SessionAuditRecord, AuditError> {
        let audit_event = event.clone().into_audit_event();
        self.append_checked(&audit_event).await
    }

    /// 追加一条 `session_closed`（`session.close`）会话关闭记录（绝不 UPDATE 已有行）。
    ///
    /// 安全约束：
    /// - 必须已有配对的 `session_started` 且尚未关闭；
    /// - `session_type` 必须与开启时一致；
    /// - 若开启与关闭均提供了 `recording_path`，路径必须一致；
    /// - `close_reason` 不能为空；若提供 `recording_sha256` 须为 64 位小写十六进制且带 `recording_path`。
    pub async fn record_session_closed(
        &self,
        event: &SessionClosedEvent,
    ) -> Result<SessionAuditRecord, AuditError> {
        let audit_event = event.clone().into_audit_event()?;
        self.append_checked(&audit_event).await
    }

    async fn append_checked(
        &self,
        event: &SessionAuditEvent,
    ) -> Result<SessionAuditRecord, AuditError> {
        let cells = event.to_cells()?;
        let _guard = self.write_lock.lock().await;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        let existing: Vec<(String, String, Option<String>)> = sqlx::query_as(
            "SELECT event_kind, session_type, recording_path \
             FROM session_audit_events WHERE session_id = ? ORDER BY seq ASC",
        )
        .bind(event.session_id.to_string())
        .fetch_all(&mut *tx)
        .await?;

        match event.event_kind {
            SessionEventKind::SessionStarted => {
                if !existing.is_empty() {
                    return Err(AuditError::InvalidEvent(format!(
                        "会话 {} 已存在生命周期记录，拒绝重复写入 session_started",
                        event.session_id
                    )));
                }
            }
            SessionEventKind::SessionClosed => {
                let Some((_, started_type, started_rec_path)) = existing
                    .iter()
                    .find(|(kind, _, _)| kind == SessionEventKind::SessionStarted.as_str())
                else {
                    return Err(AuditError::InvalidEvent(format!(
                        "会话 {} 缺少前置 session_started，拒绝写入孤儿 session_closed",
                        event.session_id
                    )));
                };
                if existing
                    .iter()
                    .any(|(kind, _, _)| kind == SessionEventKind::SessionClosed.as_str())
                {
                    return Err(AuditError::InvalidEvent(format!(
                        "会话 {} 已存在 session_closed，拒绝重复关闭",
                        event.session_id
                    )));
                }
                if started_type != event.session_type.as_str() {
                    return Err(AuditError::InvalidEvent(format!(
                        "会话 {} 关闭类型 {} 与开启类型 {started_type} 不一致",
                        event.session_id,
                        event.session_type.as_str()
                    )));
                }
                if let (Some(start_path), Some(close_path)) =
                    (started_rec_path.as_deref(), event.recording_path.as_deref())
                    && close_path.to_str() != Some(start_path)
                {
                    return Err(AuditError::InvalidEvent(format!(
                        "会话 {} 关闭录像路径与开启录像路径不一致",
                        event.session_id
                    )));
                }
            }
        }

        let head: Option<(i64, String)> =
            sqlx::query_as("SELECT seq, hash FROM session_audit_events ORDER BY seq DESC LIMIT 1")
                .fetch_optional(&mut *tx)
                .await?;
        let (seq, prev_hash) = match head {
            None => (1, GENESIS_HASH.to_owned()),
            Some((last, hash)) => (
                last.checked_add(1)
                    .ok_or_else(|| AuditError::InvalidEvent("session seq 已达上限".into()))?,
                hash,
            ),
        };
        let hash = session_row_hash(&prev_hash, seq, &cells);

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

        Ok(SessionAuditRecord {
            seq,
            event: SessionAuditEvent::from_cells(seq, cells)?,
            prev_hash,
            hash,
        })
    }

    /// 逐行重算 `session_audit_events` 哈希链，返回第一处断裂或完整摘要。
    pub async fn verify_session_chain(&self) -> Result<ChainVerification, AuditError> {
        self.verify_session_chain_with_batch(VERIFY_BATCH).await
    }

    async fn verify_session_chain_with_batch(
        &self,
        batch_size: i64,
    ) -> Result<ChainVerification, AuditError> {
        let first_sql =
            format!("SELECT {SELECT_COLUMNS} FROM session_audit_events ORDER BY seq ASC LIMIT ?");
        let next_sql = format!(
            "SELECT {SELECT_COLUMNS} FROM session_audit_events WHERE seq > ? ORDER BY seq ASC LIMIT ?"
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
                let raw = match read_raw_session(row) {
                    Ok(raw) => raw,
                    Err(column) => {
                        let seq = row.try_get::<i64, _>(0).unwrap_or(expected_seq);
                        return Ok(ChainVerification::Broken(ChainBreak {
                            seq,
                            kind: BreakKind::Malformed { column },
                        }));
                    }
                };
                if raw.seq != expected_seq {
                    return Ok(ChainVerification::Broken(ChainBreak {
                        seq: raw.seq,
                        kind: BreakKind::SeqGap {
                            expected: expected_seq,
                        },
                    }));
                }
                if raw.prev_hash != expected_prev {
                    return Ok(ChainVerification::Broken(ChainBreak {
                        seq: raw.seq,
                        kind: BreakKind::PrevHashMismatch,
                    }));
                }
                if session_row_hash(&raw.prev_hash, raw.seq, &raw.cells) != raw.hash {
                    return Ok(ChainVerification::Broken(ChainBreak {
                        seq: raw.seq,
                        kind: BreakKind::HashMismatch,
                    }));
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

    /// 列出按 `session_id` 配对聚合后的会话列表（按最近活动 `seq` 从新到旧排序）。
    pub async fn list_sessions(
        &self,
        filter: &SessionFilter,
    ) -> Result<Vec<SessionSummary>, AuditError> {
        let limit = match filter.limit {
            0 => 100,
            n => n.min(MAX_PAGE_SIZE),
        } as usize;

        let groups = self.load_session_groups(filter.session_id).await?;
        let mut items: Vec<(i64, SessionSummary)> = groups
            .into_iter()
            .map(|group| {
                let latest_seq = group.latest_seq();
                (latest_seq, group.into_summary())
            })
            .filter(|(_, summary)| matches_filter(summary, filter))
            .collect();

        items.sort_by_key(|a| std::cmp::Reverse(a.0));
        items.truncate(limit);
        Ok(items.into_iter().map(|(_, s)| s).collect())
    }

    /// 核验全库会话审计链、每条 `session_started` 是否配对 `session_closed`、
    /// 以及所有关联录像文件的存在性与磁盘 SHA-256 完整性。
    pub async fn verify_session_integrity(&self) -> Result<SessionIntegrityReport, AuditError> {
        let chain = self.verify_session_chain().await?;
        let groups = self.load_session_groups(None).await?;
        let mut entries: Vec<(i64, SessionIntegrityEntry)> = groups
            .into_iter()
            .map(|group| {
                let latest_seq = group.latest_seq();
                let entry = evaluate_group_integrity(group);
                (latest_seq, entry)
            })
            .collect();
        entries.sort_by_key(|a| std::cmp::Reverse(a.0));
        Ok(SessionIntegrityReport {
            chain,
            sessions: entries.into_iter().map(|(_, e)| e).collect(),
        })
    }

    /// 针对单个 `session_id` 执行配对与录像磁盘 SHA-256 完整性核验。
    pub async fn verify_single_session(
        &self,
        session_id: Uuid,
    ) -> Result<Option<SessionIntegrityEntry>, AuditError> {
        let groups = self.load_session_groups(Some(session_id)).await?;
        Ok(groups.into_iter().next().map(evaluate_group_integrity))
    }

    async fn load_session_groups(
        &self,
        session_id: Option<Uuid>,
    ) -> Result<Vec<SessionGroup>, AuditError> {
        let rows = match session_id {
            Some(id) => {
                let sql = format!(
                    "SELECT {SELECT_COLUMNS} FROM session_audit_events \
                     WHERE session_id = ? ORDER BY seq ASC"
                );
                sqlx::query(sqlx::AssertSqlSafe(sql))
                    .bind(id.to_string())
                    .fetch_all(&self.pool)
                    .await?
            }
            None => {
                let sql =
                    format!("SELECT {SELECT_COLUMNS} FROM session_audit_events ORDER BY seq ASC");
                sqlx::query(sqlx::AssertSqlSafe(sql))
                    .fetch_all(&self.pool)
                    .await?
            }
        };

        let mut map: BTreeMap<Uuid, SessionGroup> = BTreeMap::new();
        for row in &rows {
            let raw = read_raw_session(row).map_err(|column| AuditError::Corrupt {
                seq: row.try_get::<i64, _>(0).unwrap_or(-1),
                detail: format!("session_audit_events 列 {column} 存储类型异常"),
            })?;
            let event = SessionAuditEvent::from_cells(raw.seq, raw.cells)?;
            let record = SessionAuditRecord {
                seq: raw.seq,
                event,
                prev_hash: raw.prev_hash,
                hash: raw.hash,
            };
            let group = map
                .entry(record.event.session_id)
                .or_insert_with(|| SessionGroup {
                    session_id: record.event.session_id,
                    started: None,
                    closed: None,
                    extra_events: 0,
                });
            match record.event.event_kind {
                SessionEventKind::SessionStarted => {
                    if group.started.is_none() {
                        group.started = Some(record);
                    } else {
                        group.extra_events += 1;
                    }
                }
                SessionEventKind::SessionClosed => {
                    if group.closed.is_none() {
                        group.closed = Some(record);
                    } else {
                        group.extra_events += 1;
                    }
                }
            }
        }
        Ok(map.into_values().collect())
    }
}

struct SessionGroup {
    session_id: Uuid,
    started: Option<SessionAuditRecord>,
    closed: Option<SessionAuditRecord>,
    extra_events: usize,
}

impl SessionGroup {
    fn latest_seq(&self) -> i64 {
        let s = self.started.as_ref().map_or(0, |r| r.seq);
        let c = self.closed.as_ref().map_or(0, |r| r.seq);
        s.max(c)
    }

    fn summary_ref(&self) -> SessionSummary {
        let primary = self
            .started
            .as_ref()
            .or(self.closed.as_ref())
            .expect("SessionGroup 至少含有一条记录");
        let recording_path = self
            .closed
            .as_ref()
            .and_then(|r| r.event.recording_path.clone())
            .or_else(|| {
                self.started
                    .as_ref()
                    .and_then(|r| r.event.recording_path.clone())
            });
        let record_stdin = self.started.as_ref().is_some_and(|r| r.event.record_stdin)
            || self.closed.as_ref().is_some_and(|r| r.event.record_stdin);

        SessionSummary {
            session_id: self.session_id,
            session_type: primary.event.session_type,
            principal_kind: primary.event.principal_kind.clone(),
            principal_label: primary.event.principal_label.clone(),
            connection_id: primary
                .event
                .connection_id
                .or_else(|| self.closed.as_ref().and_then(|r| r.event.connection_id)),
            environment: primary.event.environment,
            started_seq: self.started.as_ref().map(|r| r.seq),
            started_at: self.started.as_ref().map(|r| r.event.ts),
            closed_seq: self.closed.as_ref().map(|r| r.seq),
            closed_at: self.closed.as_ref().map(|r| r.event.ts),
            duration_ms: self.closed.as_ref().and_then(|r| r.event.duration_ms),
            recording_path,
            recording_sha256: self
                .closed
                .as_ref()
                .and_then(|r| r.event.recording_sha256.clone()),
            record_stdin,
            close_reason: self
                .closed
                .as_ref()
                .and_then(|r| r.event.close_reason.clone()),
        }
    }

    fn into_summary(self) -> SessionSummary {
        self.summary_ref()
    }
}

fn matches_filter(summary: &SessionSummary, filter: &SessionFilter) -> bool {
    if let Some(id) = filter.session_id
        && summary.session_id != id
    {
        return false;
    }
    if let Some(st) = filter.session_type
        && summary.session_type != st
    {
        return false;
    }
    if let Some(ref kind) = filter.principal_kind
        && summary.principal_kind != *kind
    {
        return false;
    }
    if let Some(conn) = filter.connection_id
        && summary.connection_id != Some(conn)
    {
        return false;
    }
    if let Some(env) = filter.environment
        && summary.environment != env
    {
        return false;
    }
    if filter.only_incomplete && summary.started_seq.is_some() && summary.closed_seq.is_some() {
        return false;
    }
    let anchor_ts = summary.started_at.or(summary.closed_at);
    if let Some(since) = filter.since
        && anchor_ts.is_none_or(|t| t < since)
    {
        return false;
    }
    if let Some(until) = filter.until
        && anchor_ts.is_none_or(|t| t >= until)
    {
        return false;
    }
    true
}

fn evaluate_group_integrity(group: SessionGroup) -> SessionIntegrityEntry {
    let summary = group.summary_ref();
    let integrity = check_group_integrity(&group, &summary);
    SessionIntegrityEntry { summary, integrity }
}

fn check_group_integrity(group: &SessionGroup, summary: &SessionSummary) -> SessionIntegrity {
    if group.extra_events > 0 {
        return SessionIntegrity::IncompleteGap {
            reason: GapReason::MetadataMismatch,
            detail: format!(
                "会话 {} 出现 {} 条重复生命周期记录",
                group.session_id, group.extra_events
            ),
        };
    }

    let (Some(started), Some(closed)) = (&group.started, &group.closed) else {
        return if group.started.is_some() {
            SessionIntegrity::IncompleteGap {
                reason: GapReason::MissingSessionClosed,
                detail: format!(
                    "会话 {} 仅有 session_started（seq={}），缺少配对的 session_closed（录像不完整 / 存在审计缺口）",
                    group.session_id,
                    group.started.as_ref().map_or(0, |r| r.seq)
                ),
            }
        } else {
            SessionIntegrity::IncompleteGap {
                reason: GapReason::MissingSessionStarted,
                detail: format!(
                    "会话 {} 仅有 session_closed（seq={}），缺少配对的 session_started",
                    group.session_id,
                    group.closed.as_ref().map_or(0, |r| r.seq)
                ),
            }
        };
    };

    if started.event.session_type != closed.event.session_type {
        return SessionIntegrity::IncompleteGap {
            reason: GapReason::MetadataMismatch,
            detail: format!(
                "会话 {} 开启类型 {} 与关闭类型 {} 不一致",
                group.session_id,
                started.event.session_type.as_str(),
                closed.event.session_type.as_str()
            ),
        };
    }

    if let (Some(start_path), Some(close_path)) = (
        started.event.recording_path.as_ref(),
        closed.event.recording_path.as_ref(),
    ) && start_path != close_path
    {
        return SessionIntegrity::IncompleteGap {
            reason: GapReason::MetadataMismatch,
            detail: format!(
                "会话 {} 开启与关闭登记的录像路径不一致（{} vs {}）",
                group.session_id,
                start_path.display(),
                close_path.display()
            ),
        };
    }

    let rec_path = summary.recording_path.as_ref();
    let rec_sha = summary.recording_sha256.as_ref();

    match (rec_path, rec_sha) {
        (None, None) => {
            if summary.session_type == SessionType::Pty {
                SessionIntegrity::IncompleteGap {
                    reason: GapReason::MissingRecordingMetadata,
                    detail: format!(
                        "PTY 会话 {} 缺少录像路径与 SHA-256 校验记录",
                        group.session_id
                    ),
                }
            } else {
                SessionIntegrity::Intact
            }
        }
        (Some(path), None) => SessionIntegrity::IncompleteGap {
            reason: GapReason::MissingRecordingMetadata,
            detail: format!(
                "会话 {} 关联了录像文件 {}，但关闭记录缺少 recording_sha256",
                group.session_id,
                path.display()
            ),
        },
        (None, Some(_)) => SessionIntegrity::IncompleteGap {
            reason: GapReason::MissingRecordingMetadata,
            detail: format!(
                "会话 {} 记录了 recording_sha256 但缺少 recording_path",
                group.session_id
            ),
        },
        (Some(path), Some(expected_sha256)) => match sha256_file_hex(path) {
            Ok(actual_sha256) => {
                if actual_sha256 == *expected_sha256 {
                    SessionIntegrity::Intact
                } else {
                    SessionIntegrity::RecordingTampered {
                        recording_path: path.clone(),
                        expected_sha256: expected_sha256.clone(),
                        actual_sha256,
                    }
                }
            }
            Err(err) => SessionIntegrity::IncompleteGap {
                reason: GapReason::RecordingFileMissing,
                detail: format!("录像文件 {} 缺失或无法读取：{err}", path.display()),
            },
        },
    }
}

fn sha256_file_hex(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "目标路径不是普通文件",
        ));
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(to_hex(&hasher.finalize()))
}

mod opt_utc_rfc3339 {
    use serde::{Deserialize, Deserializer, Serializer};
    use time::format_description::well_known::Rfc3339;
    use time::{OffsetDateTime, UtcOffset};

    use crate::event::format_ts;

    pub(super) fn serialize<S>(
        ts: &Option<OffsetDateTime>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match ts {
            None => serializer.serialize_none(),
            Some(dt) => {
                let formatted = format_ts(*dt).map_err(serde::ser::Error::custom)?;
                serializer.serialize_str(&formatted)
            }
        }
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Option<OffsetDateTime>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Option::<String>::deserialize(deserializer)?;
        raw.map(|s| {
            OffsetDateTime::parse(&s, &Rfc3339)
                .map(|ts| ts.to_offset(UtcOffset::UTC))
                .map_err(serde::de::Error::custom)
        })
        .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_canonical_depends_on_prev_seq_and_all_columns() {
        let cells: [Cell; 13] = std::array::from_fn(|i| match i % 3 {
            0 => Cell::Text(format!("val-{i}")),
            1 => Cell::Int(i as i64),
            _ => Cell::Null,
        });
        let base = session_row_hash(GENESIS_HASH, 1, &cells);
        assert_eq!(base.len(), 64);
        assert!(from_hex32(&base).is_some());
        assert_ne!(base, session_row_hash(&"1".repeat(64), 1, &cells));
        assert_ne!(base, session_row_hash(GENESIS_HASH, 2, &cells));
        for i in 0..SESSION_CONTENT_COLUMNS.len() {
            let mut mutated = cells.clone();
            mutated[i] = Cell::Text("changed".into());
            assert_ne!(
                base,
                session_row_hash(GENESIS_HASH, 1, &mutated),
                "会话内容列 {i} 未参与哈希"
            );
        }
    }

    #[test]
    fn session_type_and_kind_strings_match_contract() {
        assert_eq!(SessionType::Db.as_str(), "db");
        assert_eq!(SessionType::Pty.as_str(), "pty");
        assert_eq!(SessionType::Tunnel.as_str(), "tunnel");
        assert_eq!(SessionType::Stream.as_str(), "stream");
        assert_eq!(SessionEventKind::SessionStarted.as_str(), "session_started");
        assert_eq!(
            SessionEventKind::SessionStarted.capability_name(),
            "session.open"
        );
        assert_eq!(SessionEventKind::SessionClosed.as_str(), "session_closed");
        assert_eq!(
            SessionEventKind::SessionClosed.capability_name(),
            "session.close"
        );
    }

    #[tokio::test]
    async fn verify_session_chain_with_batch_locates_later_batch_tamper() {
        let store = SessionAuditStore::open_in_memory().await.unwrap();
        let human = Principal::Human {
            device: "dev".into(),
        };
        let mut last_hash = String::new();
        for _ in 0..3 {
            let sid = Uuid::now_v7();
            store
                .record_session_started(&SessionStartedEvent::new(
                    sid,
                    SessionType::Db,
                    &human,
                    None,
                    Environment::Dev,
                ))
                .await
                .unwrap();
            last_hash = store
                .record_session_closed(&SessionClosedEvent::new(
                    sid,
                    SessionType::Db,
                    &human,
                    None,
                    Environment::Dev,
                    10,
                    "normal",
                ))
                .await
                .unwrap()
                .hash;
        }
        assert_eq!(
            store.verify_session_chain_with_batch(2).await.unwrap(),
            ChainVerification::Intact {
                rows: 6,
                head_hash: last_hash,
            }
        );

        sqlx::query("DROP TRIGGER session_audit_events_reject_update")
            .execute(&store.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE session_audit_events SET close_reason = 'tampered' WHERE seq = 6")
            .execute(&store.pool)
            .await
            .unwrap();
        assert_eq!(
            store.verify_session_chain_with_batch(2).await.unwrap(),
            ChainVerification::Broken(ChainBreak {
                seq: 6,
                kind: BreakKind::HashMismatch,
            })
        );
    }
}
