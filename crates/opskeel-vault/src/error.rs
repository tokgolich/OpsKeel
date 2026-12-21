//! `opskeel-vault` 错误类型。
//!
//! 安全约束（契约 §11、用例 #11）：
//! - 任何错误变体的 `Display`、`Debug` 与 `source` 链都**绝不包含**明文密码、私钥正文或凭据原始字节；
//! - 底层 `keyring::Error` 中的 `BadEncoding(Vec<u8>)`、`BadDataFormat(Vec<u8>, _)` 等可能携带敏感字节的
//!   变体在映射阶段即丢弃原始载荷，仅保留脱敏后的操作与故障类别说明。

use opskeel_core::Uuid;
use thiserror::Error;

/// `opskeel-vault` 统一错误类型。
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum VaultError {
    /// 权限拒绝（例如非人工主体尝试修改连接环境标签）。
    #[error("权限拒绝（主体：{principal_kind}）：{reason}")]
    PermissionDenied {
        /// 尝试执行操作的主体类别（`Principal::kind()`）。
        principal_kind: String,
        /// 拒绝原因。
        reason: String,
    },

    /// 目标连接不存在。
    #[error("连接不存在：{id}")]
    ConnectionNotFound {
        /// 未找到的连接 id。
        id: Uuid,
    },

    /// 连接名称冲突（名称唯一）。
    #[error("连接名称已存在：{name}")]
    DuplicateName {
        /// 冲突的连接名称。
        name: String,
    },

    /// 连接参数、规则或批次输入不合法。
    #[error("输入参数不合法：{0}")]
    InvalidInput(String),

    /// 钥匙串中未找到对应凭据。
    #[error("未找到连接 {connection_id} 的凭据")]
    SecretNotFound {
        /// 目标连接 id。
        connection_id: Uuid,
    },

    /// 系统钥匙串不可用（例如无桌面会话、钥匙串未解锁或平台不支持）。
    #[error("系统钥匙串不可用：{detail}")]
    KeyringUnavailable {
        /// 脱敏后的不可用原因。
        detail: String,
    },

    /// 凭据存储读写失败（已脱敏，不含凭据原文与原始字节）。
    #[error("凭据存储操作失败（{op}）：{detail}")]
    SecretStore {
        /// 发生故障的操作名（如 `set_secret` / `get_secret` / `delete_secret`）。
        op: &'static str,
        /// 脱敏后的错误说明。
        detail: String,
    },

    /// 连接元数据数据库错误。
    #[error("连接元数据数据库错误：{0}")]
    Database(#[from] sqlx::Error),

    /// 连接元数据数据库迁移失败。
    #[error("连接元数据数据库迁移失败：{0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),

    /// 数据库中连接记录损坏或枚举取值异常。
    #[error("连接记录损坏（{id}）：{detail}")]
    CorruptRecord {
        /// 出问题的连接 id（或原始列文本）。
        id: String,
        /// 损坏说明。
        detail: String,
    },

    /// 读取或解析 SSH 配置文件失败（绝不读取私钥正文）。
    #[error("SSH 配置文件处理失败：{0}")]
    SshConfig(String),
}
