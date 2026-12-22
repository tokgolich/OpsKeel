//! 依赖倒置风险评估接口：[`SqlRiskAssessor`]、[`ShellRiskAssessor`]、[`RedisRiskAssessor`]（契约 §2、§6）。
//!
//! 架构约束（由 `cargo run -p xtask -- check-deps` 强制守护）：
//! - `opskeel-caps` 仅允许依赖 `opskeel-core` 与 `opskeel-conn`，严禁依赖 `opskeel-risk`；
//! - 因此在本模块定义三域风险评估 trait，由下游 `opskeel-dispatch` 注入 `opskeel-risk` 的
//!   `assess_sql` / `assess_shell` / `assess_redis` 实现；单元测试中可注入可控测试实现。

use std::sync::Arc;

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

/// Shell 命令风险评估器（纯分析接口，对应 `opskeel_risk::assess_shell`，不得产生任何副作用或 I/O）。
///
/// 安全约束：
/// - 须解析复合命令序列（管道、`&&`、`;`、子 shell、`$(...)` 等）并取最高风险等级；
/// - 无法解析、空输入或含动态不可静态确定命令时必须返回等级 ≥ L3。
pub trait ShellRiskAssessor: Send + Sync {
    /// 评估一段 Shell 命令文本的风险等级与理由。
    fn assess_shell(&self, command: &str) -> RiskAssessment;
}

impl<F> ShellRiskAssessor for F
where
    F: Fn(&str) -> RiskAssessment + Send + Sync,
{
    fn assess_shell(&self, command: &str) -> RiskAssessment {
        (self)(command)
    }
}

/// Redis 命令风险评估器（纯分析接口，对应 `opskeel_risk::assess_redis`，不得产生任何副作用或 I/O）。
///
/// 安全约束：
/// - `args[0]` 为命令名（不区分大小写），其余元素为命令参数；
/// - 空输入或未识别命令必须返回等级 ≥ L3。
pub trait RedisRiskAssessor: Send + Sync {
    /// 评估一条拆分后的 Redis 命令参数数组的风险等级与理由。
    fn assess_redis(&self, args: &[&str]) -> RiskAssessment;
}

impl<F> RedisRiskAssessor for F
where
    F: Fn(&[&str]) -> RiskAssessment + Send + Sync,
{
    fn assess_redis(&self, args: &[&str]) -> RiskAssessment {
        (self)(args)
    }
}

/// 全量 MVP 能力装配所需的三域风险评估器集合。
#[derive(Clone)]
pub struct RiskAssessors {
    /// SQL 风险评估器。
    pub sql: Arc<dyn SqlRiskAssessor>,
    /// Shell 风险评估器。
    pub shell: Arc<dyn ShellRiskAssessor>,
    /// Redis 风险评估器。
    pub redis: Arc<dyn RedisRiskAssessor>,
}

impl RiskAssessors {
    /// 构造三域风险评估器集合。
    pub fn new(
        sql: Arc<dyn SqlRiskAssessor>,
        shell: Arc<dyn ShellRiskAssessor>,
        redis: Arc<dyn RedisRiskAssessor>,
    ) -> Self {
        Self { sql, shell, redis }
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
/// 用于只读门控（`v0.1-alpha` `db.query` 与 `db.export`）的第一道评估校验：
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
    fn closures_implement_all_risk_assessors() {
        let sql_assessor = |_engine: DbEngine, sql: &str| {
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

        let read = sql_assessor.assess_sql(DbEngine::Sqlite, "SELECT 1");
        assert!(!is_non_readonly_assessment(&read));

        let write = sql_assessor.assess_sql(DbEngine::Sqlite, "UPDATE t SET a = 1 WHERE id = 1");
        assert!(is_non_readonly_assessment(&write));

        let shell_assessor = |cmd: &str| {
            if cmd.starts_with("ls") {
                RiskAssessment::new(RiskLevel::L0, vec![], ParseOutcome::Parsed, None)
            } else {
                RiskAssessment::new(
                    RiskLevel::L3,
                    vec![RiskReason::new(RiskCode::UnknownCommand, "unknown")],
                    ParseOutcome::Parsed,
                    None,
                )
            }
        };
        assert_eq!(shell_assessor.assess_shell("ls -la").level(), RiskLevel::L0);
        assert_eq!(
            shell_assessor.assess_shell("custom_tool").level(),
            RiskLevel::L3
        );

        let redis_assessor = |args: &[&str]| {
            if args.first().is_some_and(|c| c.eq_ignore_ascii_case("GET")) {
                RiskAssessment::new(RiskLevel::L0, vec![], ParseOutcome::Parsed, None)
            } else {
                RiskAssessment::new(
                    RiskLevel::L2,
                    vec![RiskReason::new(RiskCode::KeyWrite, "write")],
                    ParseOutcome::Parsed,
                    None,
                )
            }
        };
        assert_eq!(
            redis_assessor.assess_redis(&["GET", "k"]).level(),
            RiskLevel::L0
        );
        assert_eq!(
            redis_assessor.assess_redis(&["SET", "k", "v"]).level(),
            RiskLevel::L2
        );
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
