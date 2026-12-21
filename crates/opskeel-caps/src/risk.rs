//! SQL 风险评估依赖倒置接口 [`SqlRiskAssessor`]（契约 §2、§6.1）。
//!
//! 架构约束（由 `cargo run -p xtask -- check-deps` 强制守护）：
//! - `opskeel-caps` 仅允许依赖 `opskeel-core` 与 `opskeel-conn`，严禁依赖 `opskeel-risk`；
//! - 因此在本模块定义 [`SqlRiskAssessor`] trait，由下游 `opskeel-dispatch` 注入
//!   `opskeel_risk::assess_sql` 实现；单元测试中可注入可控测试实现。

use opskeel_conn::DbEngine;
use opskeel_core::{ParseOutcome, RiskAssessment, RiskCode, RiskLevel, RiskReason};

/// SQL 风险评估器（纯分析接口，不得产生任何副作用或 I/O）。
///
/// 安全约束：
/// - 必须按目标连接真实的 [`DbEngine`] 方言分析 SQL；
/// - 无法解析、空输入或含动态/不可静态确定片段时必须返回 `ParseOutcome::Failed` 且等级 ≥ L3。
pub trait SqlRiskAssessor: Send + Sync {
    /// 按目标数据库引擎方言评估一段 SQL 的风险等级与理由。
    fn assess_sql(&self, engine: DbEngine, sql: &str) -> RiskAssessment;
}

impl<F> SqlRiskAssessor for F
where
    F: Fn(DbEngine, &str) -> RiskAssessment + Send + Sync,
{
    fn assess_sql(&self, engine: DbEngine, sql: &str) -> RiskAssessment {
        (self)(engine, sql)
    }
}

/// 构造安全侧兜底的解析失败风险评估（`ParseOutcome::Failed` 且至少 L3，含 `RiskCode::ParseFailed`）。
pub(crate) fn parse_failed_assessment(message: impl Into<String>) -> RiskAssessment {
    RiskAssessment::new(
        RiskLevel::L3,
        vec![RiskReason::new(RiskCode::ParseFailed, message)],
        ParseOutcome::Failed,
        None,
    )
}

/// 判断一次风险评估是否属于写操作、结构/权限变更、动态不确定代码或解析失败（非安全只读）。
///
/// 用于 `v0.1-alpha` 只读执行门控的第一道评估校验：
/// - 任何等级 ≥ L2（有界写、无界写/DDL、不可逆破坏）均视为非只读；
/// - 任何 `ParseOutcome::Partial` / `ParseOutcome::Failed` 均视为非安全只读；
/// - 任何携带写/DDL/管理/动态/解析失败理由码的评估，即使等级被错误低报也一票否决。
pub(crate) fn is_non_readonly_assessment(assessment: &RiskAssessment) -> bool {
    assessment.level() >= RiskLevel::L2
        || assessment.parsed() != ParseOutcome::Parsed
        || assessment.reasons().iter().any(|reason| {
            matches!(
                reason.code(),
                RiskCode::ParseFailed
                    | RiskCode::DynamicCode
                    | RiskCode::BoundedWrite
                    | RiskCode::NoWhereWrite
                    | RiskCode::Ddl
                    | RiskCode::Truncate
                    | RiskCode::DropObject
                    | RiskCode::PrivilegeChange
                    | RiskCode::FileWrite
                    | RiskCode::ServiceControl
                    | RiskCode::ProcessKill
                    | RiskCode::RecursiveDelete
                    | RiskCode::SystemPathDelete
                    | RiskCode::DiskDestroy
                    | RiskCode::RemoteScriptExec
                    | RiskCode::ServerAdmin
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closure_implements_sql_risk_assessor() {
        let assessor = |_engine: DbEngine, sql: &str| {
            if sql.to_ascii_uppercase().starts_with("SELECT") {
                RiskAssessment::new(RiskLevel::L0, vec![], ParseOutcome::Parsed, None)
            } else {
                RiskAssessment::new(
                    RiskLevel::L2,
                    vec![RiskReason::new(RiskCode::BoundedWrite, "write")],
                    ParseOutcome::Parsed,
                    None,
                )
            }
        };

        let read = assessor.assess_sql(DbEngine::Sqlite, "SELECT 1");
        assert!(!is_non_readonly_assessment(&read));

        let write = assessor.assess_sql(DbEngine::Sqlite, "UPDATE t SET a = 1 WHERE id = 1");
        assert!(is_non_readonly_assessment(&write));
    }

    #[test]
    fn non_readonly_assessment_catches_failed_partial_and_write_codes() {
        let l1_full_scan = RiskAssessment::new(
            RiskLevel::L1,
            vec![RiskReason::new(RiskCode::FullTableScan, "全表扫描")],
            ParseOutcome::Parsed,
            None,
        );
        assert!(!is_non_readonly_assessment(&l1_full_scan));

        let partial = RiskAssessment::new(RiskLevel::L0, vec![], ParseOutcome::Partial, None);
        assert!(is_non_readonly_assessment(&partial));

        let failed = parse_failed_assessment("解析失败");
        assert!(failed.level() >= RiskLevel::L3);
        assert_eq!(failed.parsed(), ParseOutcome::Failed);
        assert!(is_non_readonly_assessment(&failed));

        // 即使自定义评估器错误给出 L0，只要理由码属于写/DDL 也必须拦下。
        let mislabeled = RiskAssessment::new(
            RiskLevel::L0,
            vec![RiskReason::new(RiskCode::BoundedWrite, "写")],
            ParseOutcome::Parsed,
            None,
        );
        assert!(is_non_readonly_assessment(&mislabeled));
    }
}
