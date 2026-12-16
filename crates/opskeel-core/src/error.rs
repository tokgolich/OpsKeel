//! 错误类型（thiserror）。

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// 能力 id 不合法。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CapabilityIdError {
    /// 不符合“点分小写”格式。
    #[error("能力 id `{id}` 不合法：{reason}")]
    Invalid {
        /// 原始输入。
        id: String,
        /// 不合法的原因。
        reason: &'static str,
    },
}

/// 能力执行失败。
///
/// 职责：由 [`crate::Capability::execute`] 返回，Dispatcher 写入审计 `error` 字段后返回给调用方。
///
/// 安全约束：错误信息会进入审计、日志并可能展示给模型，**不得包含明文凭据**
/// （连接字符串、密码、Token 等）；实现方包装底层驱动错误时必须先去掉其中的连接串（契约第 11 节）。
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
#[serde(tag = "kind", content = "message", rename_all = "snake_case")]
pub enum CapError {
    /// 参数不合法（Schema 校验之外的业务校验失败）。
    #[error("参数不合法：{0}")]
    InvalidParams(String),
    /// 超过截止时间。
    #[error("执行超时")]
    Timeout,
    /// 建立或使用连接失败。
    #[error("连接失败：{0}")]
    Connection(String),
    /// 目标端执行失败（SQL 报错、命令非零退出等）。
    #[error("执行失败：{0}")]
    Execution(String),
    /// 能力不支持该操作或该目标类型。
    #[error("不支持：{0}")]
    Unsupported(String),
    /// 内部错误。
    #[error("内部错误：{0}")]
    Internal(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cap_error_display_and_serde() {
        let e = CapError::Execution("语法错误".into());
        assert_eq!(e.to_string(), "执行失败：语法错误");
        let json = serde_json::to_string(&e).unwrap();
        assert_eq!(json, r#"{"kind":"execution","message":"语法错误"}"#);
        assert_eq!(serde_json::from_str::<CapError>(&json).unwrap(), e);

        let t = CapError::Timeout;
        let json = serde_json::to_string(&t).unwrap();
        assert_eq!(serde_json::from_str::<CapError>(&json).unwrap(), t);
    }

    #[test]
    fn capability_id_error_message() {
        let e = crate::CapabilityId::new("DB").unwrap_err();
        assert!(e.to_string().contains("`DB`"));
    }
}
