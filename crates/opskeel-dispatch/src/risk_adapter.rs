//! `opskeel-risk` 到 `opskeel-caps::SqlRiskAssessor` 的依赖倒置适配器。
//!
//! 架构背景（契约 §2）：`opskeel-caps` 严禁直接依赖 `opskeel-risk`，而是暴露 [`SqlRiskAssessor`] trait；
//! 由同时依赖两者的 `opskeel-dispatch` 在组装能力时注入 [`OpskeelSqlRiskAssessor`]。

use opskeel_caps::{DbEngine, SqlRiskAssessor};
use opskeel_core::RiskAssessment;
use opskeel_risk::{SqlDialect, assess_sql};

/// 将数据库连接层的 [`DbEngine`] 映射为风险分析层的 [`SqlDialect`]。
pub fn db_engine_to_sql_dialect(engine: DbEngine) -> SqlDialect {
    match engine {
        DbEngine::Sqlite => SqlDialect::Sqlite,
        DbEngine::Mysql => SqlDialect::MySql,
        DbEngine::Postgres => SqlDialect::Postgres,
    }
}

/// 基于 `opskeel-risk` 的 SQL 风险评估适配器。
#[derive(Debug, Clone, Copy, Default)]
pub struct OpskeelSqlRiskAssessor;

impl OpskeelSqlRiskAssessor {
    /// 构造适配器实例。
    pub const fn new() -> Self {
        Self
    }
}

impl SqlRiskAssessor for OpskeelSqlRiskAssessor {
    fn assess_sql(&self, engine: DbEngine, sql: &str) -> RiskAssessment {
        assess_sql(sql, db_engine_to_sql_dialect(engine))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opskeel_core::{ParseOutcome, RiskLevel};

    #[test]
    fn maps_engines_and_assesses_sql() {
        let assessor = OpskeelSqlRiskAssessor::new();
        let read = assessor.assess_sql(DbEngine::Sqlite, "SELECT * FROM users WHERE id = 1");
        assert_eq!(read.level(), RiskLevel::L0);
        assert_eq!(read.parsed(), ParseOutcome::Parsed);

        let write = assessor.assess_sql(DbEngine::Mysql, "UPDATE users SET status = 0");
        assert_eq!(write.level(), RiskLevel::L3);

        let broken = assessor.assess_sql(DbEngine::Postgres, "SELECT FROM WHERE (((");
        assert!(broken.level() >= RiskLevel::L3);
        assert_eq!(broken.parsed(), ParseOutcome::Failed);
    }
}
