//! 审计：SQLite 存储、哈希链与检索（契约 `docs/20261212-capability-policy-contract.md` 第 9 节）。
//!
//! - [`AuditStore::append`]：只追加；`hash = sha256(prev_hash || 规范化内容)`，首行 `prev_hash`
//!   为 [`GENESIS_HASH`]；规范化方式见 [`chain`] 模块文档。
//! - [`AuditStore::verify_chain`]：逐行重算，返回第一处断裂的 `seq`。
//! - [`AuditStore::search`]：按时间范围、会话、主体类别、能力、判定过滤，游标分页。
//! - 不提供更新与删除接口；数据库触发器拒绝 `UPDATE` / `DELETE`。
//!
//! # 安全约束
//! **调用方须先脱敏；本层不记录明文凭据与完整结果集**（只记影响行数与耗时），本层也不做脱敏。
//! 审计写入失败一律返回 [`AuditError`]，不吞错误；按契约第 4 节，Dispatcher 收到错误后
//! 不得返回执行结果。时间戳一律为 UTC RFC 3339。

pub mod anchor;
pub mod chain;
mod error;
mod event;
pub mod recorder;
pub mod session;
mod store;

pub use anchor::{
    Anchor, AnchorError, AnchorVerification, export_anchor, read_anchor_file,
    verify_against_anchor, write_anchor_file,
};
pub use chain::{CANONICAL_VERSION, CONTENT_COLUMNS, GENESIS_HASH};
pub use error::AuditError;
pub use event::{AuditDecision, AuditEvent, AuditRecord, Outcome, format_ts};
pub use recorder::{
    AsciicastRecorder, DEFAULT_MAX_BUFFER_BYTES, DEFAULT_OVERLAP_BYTES, RecorderConfig,
    RecorderError, RecordingSummary, RedactFn, StdinRecordingPolicy, StdinRiskAcknowledgement,
};
pub use session::{
    GapReason, SESSION_CANONICAL_VERSION, SESSION_CONTENT_COLUMNS, SessionAuditEvent,
    SessionAuditRecord, SessionAuditStore, SessionClosedEvent, SessionEventKind, SessionFilter,
    SessionIntegrity, SessionIntegrityEntry, SessionIntegrityReport, SessionStartedEvent,
    SessionSummary, SessionType,
};
pub use store::{
    AuditFilter, AuditPage, AuditStore, AuditStoreOptions, BreakKind, ChainBreak,
    ChainVerification, MAX_PAGE_SIZE,
};

/// 再导出：SQLite 连接池类型（供同库共享连接池初始化 [`SessionAuditStore::from_pool`]）。
pub use sqlx::SqlitePool;
/// 再导出：事件时间类型。
pub use time::OffsetDateTime;

/// 本 crate 的包名，用于骨架冒烟测试与诊断输出。
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// 本 crate 直接依赖的内部 crate（与 Cargo.toml 一致，方向见契约第 2 节）。
pub const INTERNAL_DEPS: &[&str] = &[opskeel_core::CRATE_NAME];

#[cfg(test)]
mod tests {
    #[test]
    fn smoke_crate_identity() {
        assert_eq!(super::CRATE_NAME, "opskeel-audit");
        let expected: &[&str] = &["opskeel-core"];
        assert_eq!(super::INTERNAL_DEPS, expected);
    }
}
