//! 脱敏与体量裁剪配置错误类型。

use thiserror::Error;

/// 脱敏层配置校验错误。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RedactError {
    /// 行数上限非法（必须位于 `1..=max_allowed`）。
    #[error("行数上限非法：{got}（允许范围：1..={max_allowed}）")]
    InvalidRowLimit {
        /// 调用方传入的值。
        got: usize,
        /// 允许的硬上限。
        max_allowed: usize,
    },

    /// 字节数上限非法（必须位于 `1..=max_allowed`）。
    #[error("字节上限非法：{got}（允许范围：1..={max_allowed}）")]
    InvalidByteLimit {
        /// 调用方传入的值。
        got: usize,
        /// 允许的硬上限。
        max_allowed: usize,
    },

    /// 连接级列覆盖规则中的列名为空。
    #[error("连接级列覆盖规则的列名不能为空")]
    EmptyColumnName,
}
