//! `opskeel-agent` 错误类型定义。
//!
//! 安全约束（契约 §4、§11、AGENTS.md §3.6）：
//! - 任何错误变体的 `Display` 与 `Debug` 均不得携带明文 API Key 或连接凭据；
//! - 底层 `Dispatcher` 报告审计写入失败（[`DispatchError::AuditFailure`]）时，运行时必须立即硬中止并返回
//!   [`AgentError::AuditFailure`]，严禁伪装成普通工具失败继续执行循环。

use std::time::Duration;

use opskeel_dispatch::DispatchError;
use thiserror::Error;

/// 模型提供方配置、网络传输与协议解析错误。
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ProviderError {
    /// 提供方配置不合法（如缺少模型名、URL 非法、缺少 API Key、重试次数越界等）。
    #[error("模型提供方配置不合法：{0}")]
    InvalidConfig(String),

    /// HTTP 请求在超时上限内未完成。
    #[error("模型请求超时（上限 {}ms）", timeout.as_millis())]
    Timeout {
        /// 本次请求生效的超时上限。
        timeout: Duration,
    },

    /// 底层网络传输或客户端构造失败（已脱敏，不含 API Key）。
    #[error("模型网络请求失败：{message}")]
    HttpTransport {
        /// 已清洗的错误说明。
        message: String,
        /// 是否属于可重试的瞬态网络故障。
        retryable: bool,
    },

    /// 模型服务端返回非 2xx 状态码（响应正文摘要已清洗，不含 API Key）。
    #[error("模型服务端返回错误状态 HTTP {status}：{body_excerpt}")]
    HttpStatus {
        /// HTTP 状态码。
        status: u16,
        /// 已脱敏且长度受限的响应摘要。
        body_excerpt: String,
        /// 是否属于可重试的瞬态状态码（408 / 429 / 5xx）。
        retryable: bool,
    },

    /// 模型响应 JSON 结构不符合对应协议规范。
    #[error("模型响应解析失败：{0}")]
    InvalidResponse(String),

    /// 等待模型响应期间收到外部取消信号。
    #[error("模型请求已被取消")]
    Cancelled,
}

impl ProviderError {
    /// 是否属于允许在有限次数内重试的瞬态故障。
    pub fn is_retryable(&self) -> bool {
        match self {
            ProviderError::Timeout { .. } => true,
            ProviderError::HttpTransport { retryable, .. }
            | ProviderError::HttpStatus { retryable, .. } => *retryable,
            ProviderError::InvalidConfig(_)
            | ProviderError::InvalidResponse(_)
            | ProviderError::Cancelled => false,
        }
    }
}

/// 内置 Agent 运行时顶层错误。
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AgentError {
    /// 运行参数或安全上限配置不合法（例如设为 0 或企图突破 §13 硬上限）。
    #[error("Agent 运行配置不合法：{0}")]
    InvalidConfig(String),

    /// 任务目标为空。
    #[error("Agent 任务目标不能为空")]
    EmptyGoal,

    /// 模型提供方调用失败。
    #[error(transparent)]
    Provider(#[from] ProviderError),

    /// 显式请求的非生产无人值守模式被 `Dispatcher` / `PolicyEngine` 拒绝（如 `Prod`/`Unknown`/`L4`）。
    #[error("非生产无人值守模式请求被拒绝：{reason}")]
    UnattendedNotAllowed {
        /// 权威拒绝原因。
        reason: String,
    },

    /// 审计日志写入失败（契约 §4：审计不可用等于系统不可用，必须立即中止任务）。
    #[error("审计存储不可用，已立即中止 Agent 任务：{detail}")]
    AuditFailure {
        /// 脱敏后的故障说明。
        detail: String,
    },

    /// 构造终端建议命令草稿违反安全约束（如空命令或含换行字符尝试直发 PTY）。
    #[error("终端建议命令草稿不合法：{0}")]
    InvalidTerminalSuggestion(String),

    /// 调度器返回的其他不可恢复错误。
    #[error(transparent)]
    Dispatch(#[from] DispatchError),
}
