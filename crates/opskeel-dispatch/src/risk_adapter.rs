//! `opskeel-risk` 到 `opskeel-caps` 三域风险评估接口的依赖倒置适配器。
//!
//! 架构背景（契约 §2）：`opskeel-caps` 严禁直接依赖 `opskeel-risk`，而是暴露
//! [`SqlRiskAssessor`] / [`ShellRiskAssessor`] / [`RedisRiskAssessor`] trait；
//! 由同时依赖两者的 `opskeel-dispatch` 在组装能力时注入完整三域适配器。

use std::sync::Arc;

use opskeel_caps::{
    DbEngine, RedisRiskAssessor, RiskAssessors, ShellRiskAssessor, SqlRiskAssessor,
};
use opskeel_core::RiskAssessment;
use opskeel_risk::{SqlDialect, assess_redis, assess_shell, assess_sql};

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
    /// 构造 SQL 风险评估适配器实例。
    pub const fn new() -> Self {
        Self
    }
}

impl SqlRiskAssessor for OpskeelSqlRiskAssessor {
    fn assess_sql(&self, engine: DbEngine, sql: &str) -> RiskAssessment {
        assess_sql(sql, db_engine_to_sql_dialect(engine))
    }
}

/// 基于 `opskeel-risk` 的 Shell 命令风险评估适配器。
#[derive(Debug, Clone, Copy, Default)]
pub struct OpskeelShellRiskAssessor;

impl OpskeelShellRiskAssessor {
    /// 构造 Shell 风险评估适配器实例。
    pub const fn new() -> Self {
        Self
    }
}

impl ShellRiskAssessor for OpskeelShellRiskAssessor {
    fn assess_shell(&self, command: &str) -> RiskAssessment {
        assess_shell(command)
    }
}

/// 基于 `opskeel-risk` 的 Redis 命令风险评估适配器。
#[derive(Debug, Clone, Copy, Default)]
pub struct OpskeelRedisRiskAssessor;

impl OpskeelRedisRiskAssessor {
    /// 构造 Redis 风险评估适配器实例。
    pub const fn new() -> Self {
        Self
    }
}

impl RedisRiskAssessor for OpskeelRedisRiskAssessor {
    fn assess_redis(&self, args: &[&str]) -> RiskAssessment {
        assess_redis(args)
    }
}

/// 一键构造装配 `opskeel-caps::mvp_capabilities` 所需的完整三域（SQL / Shell / Redis）风险评估器集合。
pub fn opskeel_risk_assessors() -> RiskAssessors {
    RiskAssessors::new(
        Arc::new(OpskeelSqlRiskAssessor::new()),
        Arc::new(OpskeelShellRiskAssessor::new()),
        Arc::new(OpskeelRedisRiskAssessor::new()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use opskeel_core::{ParseOutcome, RiskLevel};

    #[test]
    fn maps_engines_and_assesses_all_three_domains() {
        let assessors = opskeel_risk_assessors();

        let read = assessors
            .sql
            .assess_sql(DbEngine::Sqlite, "SELECT * FROM users WHERE id = 1");
        assert_eq!(read.level(), RiskLevel::L0);
        assert_eq!(read.parsed(), ParseOutcome::Parsed);

        let write = assessors
            .sql
            .assess_sql(DbEngine::Mysql, "UPDATE users SET status = 0");
        assert_eq!(write.level(), RiskLevel::L3);

        let broken = assessors
            .sql
            .assess_sql(DbEngine::Postgres, "SELECT FROM WHERE (((");
        assert!(broken.level() >= RiskLevel::L3);
        assert_eq!(broken.parsed(), ParseOutcome::Failed);

        let shell_read = assessors.shell.assess_shell("tail -n 20 /var/log/app.log");
        assert_eq!(shell_read.level(), RiskLevel::L0);

        let shell_dyn = assessors.shell.assess_shell("bash -c \"$CMD\"");
        assert!(shell_dyn.level() >= RiskLevel::L3);

        let shell_destroy = assessors.shell.assess_shell("rm -rf /");
        assert_eq!(shell_destroy.level(), RiskLevel::L4);

        let redis_read = assessors.redis.assess_redis(&["GET", "user:1"]);
        assert_eq!(redis_read.level(), RiskLevel::L0);

        let redis_write = assessors.redis.assess_redis(&["SET", "k", "v"]);
        assert_eq!(redis_write.level(), RiskLevel::L2);

        let redis_flush = assessors.redis.assess_redis(&["FLUSHALL"]);
        assert_eq!(redis_flush.level(), RiskLevel::L4);
    }
}
