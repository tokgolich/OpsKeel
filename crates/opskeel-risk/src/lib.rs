//! 风险分析（契约第 6 节）：SQL、Shell、Redis 命令的纯函数式风险分级。
//!
//! 公开 API：
//! - [`assess_sql`]：按方言（MySQL / PostgreSQL / SQLite）解析 SQL，多语句取最高；
//! - [`assess_shell`]：用 tree-sitter-bash 解析命令序列，逐命令取最高，提权包装器按 ADR-001 §2.1 分级（清单外严格 +1 兜底）；
//! - [`assess_redis`]：按命令名与参数分级；
//! - [`apply_row_threshold`]：调用方给出预估影响行数后按阈值升级（契约 6.1 第 5 条）。
//!
//! 安全约束：本 crate 不连接任何数据库或服务器；解析失败、无法静态确定的结构一律至少 L3；
//! 未识别的 shell / SQL / Redis 命令均按契约第 1 节“未知风险按高风险处理”至少取 L3。
//! 所有函数对任意输入都不 panic（输入过长同样按解析失败处理）。

mod acc;
mod paths;
mod redis;
mod shell;
mod shell_cmds;
mod sql;

use opskeel_core::{RiskAssessment, RiskCode, RiskLevel, RiskReason};

pub use redis::assess_redis;
pub use shell::assess_shell;
pub use sql::{SqlDialect, assess_sql};

/// 本 crate 的包名，用于骨架冒烟测试与诊断输出。
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// 本 crate 直接依赖的内部 crate（与 Cargo.toml 一致，方向见契约第 2 节）。
pub const INTERNAL_DEPS: &[&str] = &[opskeel_core::CRATE_NAME];

/// 影响行数阈值默认值（契约 6.1 第 5 条：默认 1000）。
pub const DEFAULT_ROW_THRESHOLD: u64 = 1000;

/// 单次分析允许的最大输入字节数；超过即按解析失败处理（防止超大输入拖慢解析）。
pub const MAX_INPUT_BYTES: usize = 256 * 1024;

/// 按调用方给出的预估影响行数（如 EXPLAIN 结果）调整评估，并记录 `estimated_rows`。
///
/// 规则（只升不降）：
/// - `estimated_rows > threshold` 且原等级 ≥ L2（写操作）→ 至少 L3，理由 `rows_over_threshold`；
/// - `estimated_rows > threshold` 且原等级 < L2（读操作）→ 至少 L1（大结果集属于重量级只读）；
/// - 未超过阈值只记录行数，不改等级。
pub fn apply_row_threshold(a: &mut RiskAssessment, estimated_rows: u64, threshold: u64) {
    let mut updated = RiskAssessment::new(
        a.level(),
        a.reasons().to_vec(),
        a.parsed(),
        Some(estimated_rows),
    );
    if estimated_rows > threshold {
        let (floor, what) = if a.level() >= RiskLevel::L2 {
            (RiskLevel::L3, "写操作")
        } else {
            (RiskLevel::L1, "读操作")
        };
        updated.raise_to(
            floor,
            RiskReason::new(
                RiskCode::RowsOverThreshold,
                format!("{what}预估影响 {estimated_rows} 行，超过阈值 {threshold}"),
            ),
        );
    }
    *a = updated;
}

#[cfg(test)]
mod tests {
    use super::*;
    use opskeel_core::ParseOutcome;

    #[test]
    fn smoke_crate_identity() {
        assert_eq!(super::CRATE_NAME, "opskeel-risk");
        let expected: &[&str] = &["opskeel-core"];
        assert_eq!(super::INTERNAL_DEPS, expected);
    }

    #[test]
    fn row_threshold_raises_writes_to_l3() {
        let mut a = RiskAssessment::new(
            RiskLevel::L2,
            vec![RiskReason::new(RiskCode::BoundedWrite, "有界写")],
            ParseOutcome::Parsed,
            None,
        );
        apply_row_threshold(&mut a, 5000, DEFAULT_ROW_THRESHOLD);
        assert_eq!(a.level(), RiskLevel::L3);
        assert_eq!(a.estimated_rows(), Some(5000));
        assert!(
            a.reasons()
                .iter()
                .any(|r| r.code() == RiskCode::RowsOverThreshold)
        );
    }

    #[test]
    fn row_threshold_boundary_and_reads() {
        let mut a = RiskAssessment::new(RiskLevel::L2, vec![], ParseOutcome::Parsed, None);
        apply_row_threshold(&mut a, 1000, 1000);
        assert_eq!(a.level(), RiskLevel::L2, "等于阈值不升级");
        assert_eq!(a.estimated_rows(), Some(1000));

        let mut r = RiskAssessment::new(RiskLevel::L0, vec![], ParseOutcome::Parsed, None);
        apply_row_threshold(&mut r, 1_000_000, 1000);
        assert_eq!(r.level(), RiskLevel::L1);

        let mut hi = RiskAssessment::new(RiskLevel::L4, vec![], ParseOutcome::Parsed, None);
        apply_row_threshold(&mut hi, 1, 1000);
        assert_eq!(hi.level(), RiskLevel::L4, "不会降级");
    }
}
