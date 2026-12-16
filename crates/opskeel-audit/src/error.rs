//! 审计层错误类型。

use std::fmt;

/// 审计存储的错误。
///
/// 安全约束（契约第 4 节）：`append` 失败一律以本类型返回，**不吞错误**；
/// Dispatcher 收到错误后不得向调用方返回执行结果。
/// 错误信息不含事件内容（SQL 一律参数绑定），不会把载荷带进日志。
#[derive(Debug)]
#[non_exhaustive]
pub enum AuditError {
    /// 数据库错误（打开失败、被锁超时、磁盘满、只读、连接已关闭等）。
    Database(sqlx::Error),
    /// 迁移执行失败。
    Migrate(sqlx::migrate::MigrateError),
    /// 事件本身不合法，未写入（如数值超出 SQLite INTEGER 范围、时间无法格式化）。
    InvalidEvent(String),
    /// 读取时某行无法还原为结构化事件（可能被篡改）；请用 `verify_chain` 定位。
    Corrupt {
        /// 出问题的行号。
        seq: i64,
        /// 原因。
        detail: String,
    },
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuditError::Database(e) => write!(f, "审计数据库错误：{e}"),
            AuditError::Migrate(e) => write!(f, "审计数据库迁移失败：{e}"),
            AuditError::InvalidEvent(msg) => write!(f, "审计事件不合法：{msg}"),
            AuditError::Corrupt { seq, detail } => {
                write!(f, "审计记录 seq={seq} 无法解析（可能被篡改）：{detail}")
            }
        }
    }
}

impl std::error::Error for AuditError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            AuditError::Database(e) => Some(e),
            AuditError::Migrate(e) => Some(e),
            AuditError::InvalidEvent(_) | AuditError::Corrupt { .. } => None,
        }
    }
}

impl From<sqlx::Error> for AuditError {
    fn from(e: sqlx::Error) -> Self {
        AuditError::Database(e)
    }
}

impl From<sqlx::migrate::MigrateError> for AuditError {
    fn from(e: sqlx::migrate::MigrateError) -> Self {
        AuditError::Migrate(e)
    }
}
