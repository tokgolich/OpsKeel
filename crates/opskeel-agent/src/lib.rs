//! `opskeel-agent`：OpsKeel 内置 Agent 运行时（BYOK / 本地模型 / 受控多步工具循环 / 安全上限）。
//!
//! 依据[产品设计](../../docs/design.md)（§3、§4）、[能力与策略契约](../../docs/20261212-capability-policy-contract.md)（§12、§13）
//! 与 [ADR-002](../../docs/20261216-adr-002-session-model-and-terminal-boundary.md)（§2.2）实现：
//! - **依赖方向严守**：仅依赖内部 crate `opskeel-core` 与 `opskeel-dispatch`，严禁直接依赖 `opskeel-caps` 或 `opskeel-conn`；
//! - **三协议模型适配器**（[`provider`]）：支持 `OpenAiCompatible`（`/v1/chat/completions`）、
//!   `Anthropic`（`/v1/messages`）与 `Ollama`（`/api/chat`），具备请求超时、有限瞬态重试（≤ 2）与 token 用量提取；
//! - **受控 ReAct 工具循环**（[`runtime`]）：一切工具调用均固定以 `Principal::BuiltinAgent { session, model }`
//!   经 `Dispatcher::invoke` 走完整策略、审批、脱敏与哈希链审计流水线，严格执行契约 §13 四项运行上限、
//!   外部一键停止/人工接管信号与 ADR-002 §2.2 终端安全交界。

pub mod error;
pub mod provider;
pub mod runtime;
pub mod secret;

pub use error::{AgentError, ProviderError};
pub use provider::{
    AgentToolDefinition, ChatMessage, DEFAULT_ANTHROPIC_BASE_URL, DEFAULT_ANTHROPIC_VERSION,
    DEFAULT_MAX_RETRIES, DEFAULT_MAX_TOKENS, DEFAULT_OLLAMA_BASE_URL, DEFAULT_OPENAI_BASE_URL,
    DEFAULT_REQUEST_TIMEOUT, DEFAULT_RETRY_BASE_DELAY, FinishReason, HttpModelProvider,
    MAX_PROVIDER_RETRIES, MAX_RESPONSE_BODY_BYTES, ModelProvider, ModelTurnRequest,
    ModelTurnResponse, PARAM_CONNECTION_ID, ProviderConfig, ProviderProtocol, TokenUsage,
    ToolCallRequest, build_agent_tools, capability_id_to_tool_name, capability_requires_target,
    is_agent_forbidden_capability, is_agent_forbidden_name, resolve_tool_capability,
    spec_to_agent_tool,
};
pub use runtime::{
    AgentCancelHandle, AgentEvent, AgentEventCallback, AgentLimits, AgentRunReport,
    AgentRunRequest, AgentRuntime, AgentStepRecord, AgentStepStatus, CancelKind,
    CancellationHandle, DEFAULT_MAX_CONSECUTIVE_TOOL_FAILURES, DEFAULT_MAX_DURATION,
    DEFAULT_MAX_STEPS, DEFAULT_SYSTEM_PROMPT, SanitizedTerminalExcerpt, StopReason,
    TerminalCommandSuggestion, TerminalDeliveryMode, UnattendedRequest,
};
pub use secret::ApiKey;

/// 本 crate 的包名，用于骨架冒烟测试与诊断输出。
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// 本 crate 直接依赖的内部 crate（与 Cargo.toml 一致，方向见契约第 2 节）。
pub const INTERNAL_DEPS: &[&str] = &[opskeel_core::CRATE_NAME, opskeel_dispatch::CRATE_NAME];

#[cfg(test)]
mod tests {
    #[test]
    fn smoke_crate_identity() {
        assert_eq!(super::CRATE_NAME, "opskeel-agent");
        let expected: &[&str] = &["opskeel-core", "opskeel-dispatch"];
        assert_eq!(super::INTERNAL_DEPS, expected);
    }
}
