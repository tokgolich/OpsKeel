//! 模型提供方抽象、三协议 HTTP 适配器（OpenAI 兼容 / Anthropic / Ollama）与能力注册中心工具映射。
//!
//! 依据[产品设计](../../docs/design.md)（§3、§4）、[能力与策略契约](../../docs/20261212-capability-policy-contract.md)（§12）
//! 与 [ADR-002](../../docs/20261216-adr-002-session-model-and-terminal-boundary.md)（§2.1、§2.2）实现：
//! - 支持 `OpenAiCompatible`（`/v1/chat/completions`）、`Anthropic`（`/v1/messages`）与 `Ollama`（`/api/chat`）；
//! - 统一单次请求超时、有限瞬态重试（仅 408/429/5xx 与传输超时/重置，硬上限 ≤ 2 次）与 token 用量提取；
//! - API Key 经 [`ApiKey`] 封装，不进入 `Debug` / 错误 / 日志，且错误正文经过 [`sanitize_error_text`] 清洗；
//! - 自动从 [`Dispatcher`] 注册中心生成模型工具定义，严格排除人工独占会话/终端/隧道/环境变更能力。

use std::fmt;
use std::sync::Once;
use std::time::Duration;

use async_trait::async_trait;
use opskeel_core::{CapabilityId, CapabilitySpec, ConnectionRef, Domain, Effect, Uuid, Value};
use opskeel_dispatch::{
    CAP_DB_LIST_CONNECTIONS, CAP_META_SET_ENVIRONMENT, CAP_META_UNKNOWN, Dispatcher,
};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::{Map, json};

use crate::error::ProviderError;
use crate::secret::{ApiKey, sanitize_error_text};

/// 工具参数中用于指定目标连接引用的标准字段名（与 `opskeel-mcp` 保持一致）。
pub const PARAM_CONNECTION_ID: &str = "connection_id";

/// OpenAI 兼容协议默认根地址。
pub const DEFAULT_OPENAI_BASE_URL: &str = "https://api.openai.com";

/// Anthropic Messages API 默认根地址。
pub const DEFAULT_ANTHROPIC_BASE_URL: &str = "https://api.anthropic.com";

/// Ollama 本地服务默认根地址。
pub const DEFAULT_OLLAMA_BASE_URL: &str = "http://127.0.0.1:11434";

/// Anthropic API 默认版本请求头。
pub const DEFAULT_ANTHROPIC_VERSION: &str = "2023-06-01";

/// 单次模型 HTTP 请求默认超时（60 秒）。
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// 模型请求默认最大生成 token 数（Anthropic `/v1/messages` 必填）。
pub const DEFAULT_MAX_TOKENS: u32 = 4096;

/// 瞬态故障默认最大重试次数。
pub const DEFAULT_MAX_RETRIES: u8 = 2;

/// 瞬态故障重试硬上限（契约与任务卡要求 ≤ 2，禁止无界重试）。
pub const MAX_PROVIDER_RETRIES: u8 = 2;

/// 瞬态重试指数退避基础间隔。
pub const DEFAULT_RETRY_BASE_DELAY: Duration = Duration::from_millis(200);

/// 模型单次 HTTP 响应体读取硬上限（8 MiB，防止恶意或异常上游返回超大响应体导致 OOM）。
pub const MAX_RESPONSE_BODY_BYTES: usize = 8 * 1024 * 1024;

/// 确保 `rustls` 默认加密提供方（基于已锁定的 `ring`）在进程内一次性安装，支撑 `reqwest` 的 `rustls-no-provider` 模式。
static RUSTLS_PROVIDER_INIT: Once = Once::new();

#[derive(Debug)]
struct RingCryptoAdapter;

impl rustls::crypto::SecureRandom for RingCryptoAdapter {
    fn fill(&self, buf: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
        use ring::rand::SecureRandom;

        ring::rand::SystemRandom::new()
            .fill(buf)
            .map_err(|_| rustls::crypto::GetRandomFailed)
    }
}

impl rustls::crypto::KeyProvider for RingCryptoAdapter {
    fn load_private_key(
        &self,
        key_der: rustls::pki_types::PrivateKeyDer<'static>,
    ) -> Result<std::sync::Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
        rustls::crypto::ring::sign::any_supported_type(&key_der)
    }
}

static RING_VERIFICATION_ALGS: rustls::crypto::WebPkiSupportedAlgorithms =
    rustls::crypto::WebPkiSupportedAlgorithms {
        all: &[
            webpki::ring::ECDSA_P256_SHA256,
            webpki::ring::ECDSA_P256_SHA384,
            webpki::ring::ECDSA_P384_SHA256,
            webpki::ring::ECDSA_P384_SHA384,
            webpki::ring::ED25519,
            webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
            webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
            webpki::ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
            webpki::ring::RSA_PKCS1_2048_8192_SHA256,
            webpki::ring::RSA_PKCS1_2048_8192_SHA384,
            webpki::ring::RSA_PKCS1_2048_8192_SHA512,
            webpki::ring::RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
            webpki::ring::RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
            webpki::ring::RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
        ],
        mapping: &[
            (
                rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
                &[
                    webpki::ring::ECDSA_P384_SHA384,
                    webpki::ring::ECDSA_P256_SHA384,
                ],
            ),
            (
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                &[
                    webpki::ring::ECDSA_P256_SHA256,
                    webpki::ring::ECDSA_P384_SHA256,
                ],
            ),
            (rustls::SignatureScheme::ED25519, &[webpki::ring::ED25519]),
            (
                rustls::SignatureScheme::RSA_PSS_SHA512,
                &[webpki::ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY],
            ),
            (
                rustls::SignatureScheme::RSA_PSS_SHA384,
                &[webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY],
            ),
            (
                rustls::SignatureScheme::RSA_PSS_SHA256,
                &[webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY],
            ),
            (
                rustls::SignatureScheme::RSA_PKCS1_SHA512,
                &[webpki::ring::RSA_PKCS1_2048_8192_SHA512],
            ),
            (
                rustls::SignatureScheme::RSA_PKCS1_SHA384,
                &[webpki::ring::RSA_PKCS1_2048_8192_SHA384],
            ),
            (
                rustls::SignatureScheme::RSA_PKCS1_SHA256,
                &[webpki::ring::RSA_PKCS1_2048_8192_SHA256],
            ),
        ],
    };

fn ensure_rustls_crypto_provider() {
    RUSTLS_PROVIDER_INIT.call_once(|| {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let provider = rustls::crypto::CryptoProvider {
                cipher_suites: rustls::crypto::ring::DEFAULT_CIPHER_SUITES.to_vec(),
                kx_groups: rustls::crypto::ring::DEFAULT_KX_GROUPS.to_vec(),
                signature_verification_algorithms: RING_VERIFICATION_ALGS,
                secure_random: &RingCryptoAdapter,
                key_provider: &RingCryptoAdapter,
            };
            let _ = provider.install_default();
        }
    });
}

// ------------------------------------------------------------------ 注册中心到模型工具定义映射

/// 判断某能力是否属于内置 Agent 严禁暴露与调用的人工独占能力（契约 §12、§14、ADR-001 §2.2、ADR-002 §2.1/§2.2）。
///
/// 排除范围：
/// - `session.*`（SQL 事务会话、PTY 会话、流会话控制，仅人工 GUI）；
/// - `pty.*` / `terminal.*`（交互式终端写能力，AI 永不授予 PTY 写权限）；
/// - `ssh.tunnel_*`（托管端口转发，仅人工 GUI）；
/// - `meta.set_environment`（环境标签变更，仅桌面端人工可改）；
/// - `meta.unknown`（审计保留内部标识）。
pub fn is_agent_forbidden_capability(id: &CapabilityId) -> bool {
    is_agent_forbidden_name(id.as_str())
}

/// 基于原始能力名或工具名（兼容 `.` 与 `_` 形式）双重校验是否属于内置 Agent 禁止调用范围。
pub fn is_agent_forbidden_name(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    lower.starts_with("session.")
        || lower.starts_with("session_")
        || lower.starts_with("pty.")
        || lower.starts_with("pty_")
        || lower.starts_with("terminal.")
        || lower.starts_with("terminal_")
        || lower.starts_with("ssh.tunnel_")
        || lower.starts_with("ssh_tunnel_")
        || lower == CAP_META_SET_ENVIRONMENT
        || lower == "meta_set_environment"
        || lower == CAP_META_UNKNOWN
        || lower == "meta_unknown"
}

/// 将 OpsKeel 能力 ID 映射为模型工具名（`.` 替换为 `_`，满足 OpenAI / Anthropic / Ollama 标识符规范）。
pub fn capability_id_to_tool_name(id: &CapabilityId) -> String {
    id.as_str().replace('.', "_")
}

/// 判断能力是否需要通过 `connection_id` 指定目标连接。
pub fn capability_requires_target(spec: &CapabilitySpec) -> bool {
    spec.domain != Domain::Meta && spec.id.as_str() != CAP_DB_LIST_CONNECTIONS
}

/// 面向模型协议层的工具定义（自动由 [`Dispatcher`] 注册中心生成）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentToolDefinition {
    /// 暴露给模型的函数/工具名（如 `db_query`）。
    pub name: String,
    /// 对应的 OpsKeel 真实能力 ID（如 `db.query`）。
    pub capability_id: CapabilityId,
    /// 人类可读标题。
    pub title: String,
    /// 给模型看的能力说明（已附带副作用分类标记，便于模型遵守安全边界）。
    pub description: String,
    /// 能力静态声明的最大副作用。
    pub effect: Effect,
    /// 规范化后的参数 JSON Schema（顶层 `type: "object"`，需目标连接的能力自动注入 `connection_id`）。
    pub parameters_schema: Value,
    /// 该能力是否需要目标连接引用。
    pub requires_target: bool,
}

/// 从 [`Dispatcher`] 注册中心自动构建内置 Agent 可见的模型工具列表。
///
/// - 自动排除全部人工独占会话、交互终端 PTY、端口转发与环境修改能力；
/// - 保留 `meta.audit_search`（契约 §14 明确允许人工与内置 Agent 只读检索审计）；
/// - 需要目标连接的能力自动注入 `connection_id` 参数定义：
///   - `default_target == None` 时标记 `connection_id` 为必填；
///   - `default_target == Some(_)` 时标记为可选（缺省自动落到该连接）。
pub fn build_agent_tools(
    dispatcher: &Dispatcher,
    default_target: Option<ConnectionRef>,
) -> Vec<AgentToolDefinition> {
    let has_default_target = default_target.is_some();
    dispatcher
        .list_capabilities()
        .into_iter()
        .filter(|spec| !is_agent_forbidden_capability(&spec.id))
        .map(|spec| spec_to_agent_tool(&spec, has_default_target))
        .collect()
}

/// 将单个 [`CapabilitySpec`] 转换为 [`AgentToolDefinition`]。
pub fn spec_to_agent_tool(spec: &CapabilitySpec, has_default_target: bool) -> AgentToolDefinition {
    let requires_target = capability_requires_target(spec);
    let effect_tag = match spec.effect {
        Effect::Read => "read",
        Effect::Write => "write",
        Effect::Exec => "exec",
        Effect::Admin => "admin",
    };
    let description = format!(
        "[capability={}][effect={effect_tag}] {}：{}",
        spec.id, spec.title, spec.description
    );
    let parameters_schema = build_tool_input_schema(spec, requires_target, has_default_target);

    AgentToolDefinition {
        name: capability_id_to_tool_name(&spec.id),
        capability_id: spec.id.clone(),
        title: spec.title.clone(),
        description,
        effect: spec.effect,
        parameters_schema,
        requires_target,
    }
}

fn schema_declares_connection_id(spec: &CapabilitySpec) -> bool {
    serde_json::to_value(&spec.params_schema)
        .ok()
        .and_then(|v| v.get("properties")?.as_object().cloned())
        .is_some_and(|props| props.contains_key(PARAM_CONNECTION_ID))
}

fn build_tool_input_schema(
    spec: &CapabilitySpec,
    requires_target: bool,
    has_default_target: bool,
) -> Value {
    let mut obj = match serde_json::to_value(&spec.params_schema) {
        Ok(Value::Object(map)) => map,
        _ => Map::new(),
    };

    // 清理 $schema 元键以提高各主流模型协议兼容性
    obj.remove("$schema");
    obj.entry("type".to_owned())
        .or_insert_with(|| Value::String("object".to_owned()));

    if requires_target {
        let props_value = obj
            .entry("properties".to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if !props_value.is_object() {
            *props_value = Value::Object(Map::new());
        }

        let already_declared = props_value
            .as_object()
            .is_some_and(|props| props.contains_key(PARAM_CONNECTION_ID));

        if !already_declared {
            if let Some(props) = props_value.as_object_mut() {
                props.insert(
                    PARAM_CONNECTION_ID.to_owned(),
                    json!({
                        "type": "string",
                        "format": "uuid",
                        "description": "目标连接引用 ID（UUID v7，可通过 db_list_connections 获取；真实环境由 OpsKeel 连接库权威解析，模型不可指定）"
                    }),
                );
            }

            if !has_default_target {
                let req_value = obj
                    .entry("required".to_owned())
                    .or_insert_with(|| Value::Array(Vec::new()));
                if let Some(req_arr) = req_value.as_array_mut() {
                    let exists = req_arr
                        .iter()
                        .any(|item| item.as_str() == Some(PARAM_CONNECTION_ID));
                    if !exists {
                        req_arr.push(Value::String(PARAM_CONNECTION_ID.to_owned()));
                    }
                }
            }
        }
    }

    Value::Object(obj)
}

/// 将模型输出的工具名反查为 `Dispatcher` 注册中心中的真实能力 ID。
///
/// 规则：
/// 1. 优先匹配当前可见工具定义列表中的 `name` 或 `capability_id`；
/// 2. 再在注册中心中反查 `_` 映射或原名（便于越权/未暴露能力进入守卫与审计）；
/// 3. 均未命中则原样返回，由 `Dispatcher` 第 1 步按 `meta.unknown` 拒绝并落审计。
pub fn resolve_tool_capability(
    dispatcher: &Dispatcher,
    tools: &[AgentToolDefinition],
    tool_name: &str,
) -> String {
    if let Some(def) = tools
        .iter()
        .find(|t| t.name == tool_name || t.capability_id.as_str() == tool_name)
    {
        return def.capability_id.as_str().to_owned();
    }
    let specs = dispatcher.list_capabilities();
    if let Some(found) = specs
        .iter()
        .find(|spec| capability_id_to_tool_name(&spec.id) == tool_name)
    {
        return found.id.as_str().to_owned();
    }
    if let Some(spec) = dispatcher.get_capability_spec(tool_name) {
        return spec.id.as_str().to_owned();
    }
    tool_name.to_owned()
}

/// 从模型输出的工具参数对象中提取 `InvokeRequest.target` 与清洗后的能力参数。
///
/// 安全约束：
/// - 对于无目标能力（`!capability_requires_target(spec)`，如 `meta.*` 与 `db.list_connections`），
///   **强制 `target = None`**，绝不继承 `default_target`（防止将无目标能力降级为非生产环境或污染审计
///   `connection_id`）；且若其原生 Schema 未声明 `connection_id`，模型强行传入 `connection_id` 直接拒绝；
/// - 对于未注册能力（`spec == None`），同样不继承 `default_target`，保持安全默认 `Environment::Unknown`；
/// - 若需要目标连接且模型传入 `connection_id`，必须为合法 UUID 字符串，严禁静默忽略；
/// - 若能力原生 Schema 未声明 `connection_id`，转发前剥离该路由字段以免触发 `deny_unknown_fields`；
/// - 绝不信任或传递任何模型伪造的环境信息（环境由 `Dispatcher` 从 Vault 权威解析）。
pub(crate) fn extract_target_and_params(
    spec: Option<&CapabilitySpec>,
    arguments: Value,
    default_target: Option<ConnectionRef>,
) -> Result<(Option<ConnectionRef>, Value), String> {
    let mut map = match arguments {
        Value::Object(map) => map,
        Value::Null => Map::new(),
        _ => return Err("工具参数必须是 JSON 对象".to_owned()),
    };

    let keep_in_params = spec.is_some_and(schema_declares_connection_id);
    let requires_target = spec.is_some_and(capability_requires_target);

    if !requires_target {
        if let Some(raw_val) = map.get(PARAM_CONNECTION_ID)
            && !keep_in_params
        {
            if raw_val.is_null() {
                map.remove(PARAM_CONNECTION_ID);
            } else {
                return Err("该能力为无目标能力，禁止传入 `connection_id` 参数".to_owned());
            }
        }
        return Ok((None, Value::Object(map)));
    }

    let explicit_target = if let Some(raw_val) = map.get(PARAM_CONNECTION_ID) {
        if raw_val.is_null() {
            if !keep_in_params {
                map.remove(PARAM_CONNECTION_ID);
            }
            None
        } else {
            let raw_str = raw_val
                .as_str()
                .ok_or_else(|| "参数 `connection_id` 必须是合法的 UUID 字符串".to_owned())?;
            let parsed = Uuid::parse_str(raw_str.trim())
                .map_err(|_| "参数 `connection_id` 不是合法的 UUID 格式".to_owned())?;
            if !keep_in_params {
                map.remove(PARAM_CONNECTION_ID);
            }
            Some(ConnectionRef::new(parsed))
        }
    } else {
        None
    };

    let target = explicit_target.or(default_target);
    Ok((target, Value::Object(map)))
}

// ------------------------------------------------------------------ 对话消息、Token 与提供方抽象

/// 支持的模型 API 协议类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderProtocol {
    /// OpenAI 兼容协议（OpenAI / DeepSeek / 通义千问 / vLLM / LM Studio：`/v1/chat/completions`）。
    OpenAiCompatible,
    /// Anthropic Messages API（`/v1/messages`）。
    Anthropic,
    /// Ollama 本地模型协议（`/api/chat`）。
    Ollama,
}

impl ProviderProtocol {
    /// 协议短名称。
    pub const fn as_str(self) -> &'static str {
        match self {
            ProviderProtocol::OpenAiCompatible => "openai_compatible",
            ProviderProtocol::Anthropic => "anthropic",
            ProviderProtocol::Ollama => "ollama",
        }
    }
}

impl fmt::Display for ProviderProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 单轮或累计的 token 用量统计。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    /// 输入提示词 token 数。
    pub prompt_tokens: u64,
    /// 模型输出补全 token 数。
    pub completion_tokens: u64,
    /// 总 token 数（上游未显式给出时自动取 `prompt_tokens + completion_tokens`）。
    pub total_tokens: u64,
}

impl TokenUsage {
    /// 根据输入/输出与可选总计构造（总计缺失或小于二者之和时自动校正）。
    pub fn from_parts(prompt: u64, completion: u64, total: Option<u64>) -> Self {
        let sum = prompt.saturating_add(completion);
        let total_tokens = total.map_or(sum, |t| t.max(sum));
        Self {
            prompt_tokens: prompt,
            completion_tokens: completion,
            total_tokens,
        }
    }

    /// 饱和累加另一份用量。
    pub fn saturating_add_assign(&mut self, other: TokenUsage) {
        self.prompt_tokens = self.prompt_tokens.saturating_add(other.prompt_tokens);
        self.completion_tokens = self
            .completion_tokens
            .saturating_add(other.completion_tokens);
        self.total_tokens = self.total_tokens.saturating_add(other.total_tokens);
    }
}

/// 模型发出的单次工具调用请求（不可信输入，须经 `Dispatcher` 校验、风险分析与策略判定）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCallRequest {
    /// 工具调用唯一 ID（用于向模型回传对应结果）。
    pub id: String,
    /// 模型请求的工具名。
    pub name: String,
    /// 解析后的 JSON 参数（解析失败时为 `Value::Null`，细节见 `parse_error`）。
    pub arguments: Value,
    /// 若模型给出了无法解析的原始 JSON 参数文本，记录解析错误以便安全回传模型纠错。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parse_error: Option<String>,
}

/// 协议无关的多轮对话消息。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "role", rename_all = "snake_case")]
pub enum ChatMessage {
    /// 系统安全准则与上下文提示。
    System {
        /// 系统提示正文。
        content: String,
    },
    /// 用户目标或后续补充指令。
    User {
        /// 用户正文。
        content: String,
    },
    /// 助手回复（可同时包含计划文本与待执行工具调用）。
    Assistant {
        /// 可选自然语言文本。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        content: Option<String>,
        /// 待执行的工具调用列表。
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        tool_calls: Vec<ToolCallRequest>,
    },
    /// 工具执行结果回传（来自 `Dispatcher` 的脱敏结果或安全拒绝原因）。
    Tool {
        /// 对应的 [`ToolCallRequest::id`]。
        tool_call_id: String,
        /// 工具名。
        tool_name: String,
        /// 脱敏且结构化的回传内容。
        content: String,
        /// 本次工具调用是否失败或被策略拒绝。
        is_error: bool,
    },
}

/// 单轮模型响应的结束原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinishReason {
    /// 正常结束输出。
    Stop,
    /// 请求调用工具。
    ToolCalls,
    /// 达到单轮生成长度上限。
    Length,
    /// 其他或未提供。
    Other,
}

/// 单轮模型推理输入。
#[derive(Debug, Clone)]
pub struct ModelTurnRequest {
    /// 完整对话消息序列。
    pub messages: Vec<ChatMessage>,
    /// 本轮向模型提供的可用工具列表。
    pub tools: Vec<AgentToolDefinition>,
    /// 可选采样温度。
    pub temperature: Option<f32>,
    /// 可选最大生成 token 数。
    pub max_tokens: Option<u32>,
}

/// 单轮模型推理输出。
#[derive(Debug, Clone, PartialEq)]
pub struct ModelTurnResponse {
    /// 模型文本内容（可能为空，例如纯工具调用回合）。
    pub content: Option<String>,
    /// 模型请求的工具调用列表。
    pub tool_calls: Vec<ToolCallRequest>,
    /// 本轮消耗的 token 用量。
    pub usage: TokenUsage,
    /// 结束原因。
    pub finish_reason: FinishReason,
}

/// 统一模型提供方抽象，供 [`crate::AgentRuntime`] 驱动多步受控循环。
#[async_trait]
pub trait ModelProvider: Send + Sync {
    /// 当前模型标识（将写入 `Principal::BuiltinAgent { session, model }` 与审计 `principal_label`）。
    fn model_name(&self) -> &str;

    /// 当前适配器所使用的协议类型。
    fn protocol(&self) -> ProviderProtocol;

    /// 发起单轮模型对话 / 工具决策请求。
    async fn complete(
        &self,
        request: &ModelTurnRequest,
    ) -> Result<ModelTurnResponse, ProviderError>;
}

// ------------------------------------------------------------------ 三协议 HTTP 适配器

/// HTTP 模型提供方配置（`Debug` 中 API Key 固定呈现为 `[REDACTED]`）。
#[derive(Debug, Clone)]
pub struct ProviderConfig {
    /// 协议类型。
    pub protocol: ProviderProtocol,
    /// 服务端根地址或完整端点地址（如 `https://api.openai.com`、`http://127.0.0.1:11434`）。
    pub base_url: String,
    /// 模型名（如 `gpt-4.1-mini`、`claude-sonnet-4-20250514`、`qwen2.5:14b`）。
    pub model: String,
    /// BYOK API Key（防泄露封装；`Ollama` 或本地回环 `OpenAiCompatible` 如 vLLM / LM Studio 可为空）。
    pub api_key: Option<ApiKey>,
    /// Anthropic API 版本头（仅 `Anthropic` 协议使用，默认 `2023-06-01`）。
    pub anthropic_version: String,
    /// 请求未显式指定 `max_tokens` 时的默认值（主要用于 Anthropic 必填项）。
    pub default_max_tokens: u32,
    /// 单次 HTTP 请求超时上限。
    pub request_timeout: Duration,
    /// 瞬态故障最大重试次数（硬上限 ≤ [`MAX_PROVIDER_RETRIES`] = 2）。
    pub max_retries: u8,
    /// 瞬态重试指数退避基础间隔。
    pub retry_base_delay: Duration,
    /// 单次 HTTP 响应体最大读取字节数（默认且硬上限 [`MAX_RESPONSE_BODY_BYTES`] = 8 MiB，可收紧不可无界）。
    pub max_response_bytes: usize,
}

impl ProviderConfig {
    /// 构造 OpenAI 兼容协议配置（支持 OpenAI / DeepSeek / 通义 / vLLM / LM Studio 等）。
    pub fn openai_compatible(
        base_url: impl Into<String>,
        model: impl Into<String>,
        api_key: ApiKey,
    ) -> Self {
        Self {
            protocol: ProviderProtocol::OpenAiCompatible,
            base_url: base_url.into(),
            model: model.into(),
            api_key: Some(api_key),
            anthropic_version: DEFAULT_ANTHROPIC_VERSION.to_owned(),
            default_max_tokens: DEFAULT_MAX_TOKENS,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_retries: DEFAULT_MAX_RETRIES,
            retry_base_delay: DEFAULT_RETRY_BASE_DELAY,
            max_response_bytes: MAX_RESPONSE_BODY_BYTES,
        }
    }

    /// 构造免 API Key 的本机 OpenAI 兼容配置（适用于本地 vLLM / LM Studio 等回环端点）。
    pub fn local_openai_compatible(base_url: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            protocol: ProviderProtocol::OpenAiCompatible,
            base_url: base_url.into(),
            model: model.into(),
            api_key: None,
            anthropic_version: DEFAULT_ANTHROPIC_VERSION.to_owned(),
            default_max_tokens: DEFAULT_MAX_TOKENS,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_retries: DEFAULT_MAX_RETRIES,
            retry_base_delay: DEFAULT_RETRY_BASE_DELAY,
            max_response_bytes: MAX_RESPONSE_BODY_BYTES,
        }
    }

    /// 构造 Anthropic Messages API 配置。
    pub fn anthropic(
        base_url: impl Into<String>,
        model: impl Into<String>,
        api_key: ApiKey,
    ) -> Self {
        Self {
            protocol: ProviderProtocol::Anthropic,
            base_url: base_url.into(),
            model: model.into(),
            api_key: Some(api_key),
            anthropic_version: DEFAULT_ANTHROPIC_VERSION.to_owned(),
            default_max_tokens: DEFAULT_MAX_TOKENS,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_retries: DEFAULT_MAX_RETRIES,
            retry_base_delay: DEFAULT_RETRY_BASE_DELAY,
            max_response_bytes: MAX_RESPONSE_BODY_BYTES,
        }
    }

    /// 构造本地 Ollama 协议配置。
    pub fn ollama(base_url: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            protocol: ProviderProtocol::Ollama,
            base_url: base_url.into(),
            model: model.into(),
            api_key: None,
            anthropic_version: DEFAULT_ANTHROPIC_VERSION.to_owned(),
            default_max_tokens: DEFAULT_MAX_TOKENS,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_retries: DEFAULT_MAX_RETRIES,
            retry_base_delay: DEFAULT_RETRY_BASE_DELAY,
            max_response_bytes: MAX_RESPONSE_BODY_BYTES,
        }
    }

    /// 可选附加 API Key（例如带反代鉴权的 Ollama 或自定义 OpenAI 兼容端点）。
    #[must_use]
    pub fn with_api_key(mut self, api_key: ApiKey) -> Self {
        self.api_key = Some(api_key);
        self
    }

    /// 设置单次请求超时。
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// 设置瞬态故障最大重试次数（必须 ≤ [`MAX_PROVIDER_RETRIES`] = 2）。
    #[must_use]
    pub fn with_max_retries(mut self, max_retries: u8) -> Self {
        self.max_retries = max_retries;
        self
    }

    /// 设置重试退避基础延迟。
    #[must_use]
    pub fn with_retry_base_delay(mut self, delay: Duration) -> Self {
        self.retry_base_delay = delay;
        self
    }

    /// 设置默认最大输出 token 数。
    #[must_use]
    pub fn with_default_max_tokens(mut self, max_tokens: u32) -> Self {
        self.default_max_tokens = max_tokens;
        self
    }

    /// 设置 Anthropic API 版本号。
    #[must_use]
    pub fn with_anthropic_version(mut self, version: impl Into<String>) -> Self {
        self.anthropic_version = version.into();
        self
    }

    /// 收紧单次 HTTP 响应体读取字节数上限（须满足 `1..=MAX_RESPONSE_BODY_BYTES`）。
    #[must_use]
    pub fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// 校验配置完整性与安全边界。
    pub fn validate(&self) -> Result<(), ProviderError> {
        if self.model.trim().is_empty() {
            return Err(ProviderError::InvalidConfig("模型名不能为空".into()));
        }
        let base = self.base_url.trim();
        if base.is_empty() {
            return Err(ProviderError::InvalidConfig("端点地址不能为空".into()));
        }
        let parsed = reqwest::Url::parse(base)
            .map_err(|_| ProviderError::InvalidConfig("端点地址不是合法的 HTTP(S) URL".into()))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(ProviderError::InvalidConfig(
                "端点地址仅允许 http:// 或 https:// 协议".into(),
            ));
        }
        if parsed.host_str().is_none() {
            return Err(ProviderError::InvalidConfig(
                "端点地址缺少有效主机名".into(),
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(ProviderError::InvalidConfig(
                "端点 URL 禁止嵌入用户名或密码（userinfo），请改用防泄露 ApiKey 字段".into(),
            ));
        }
        if self.request_timeout.is_zero() {
            return Err(ProviderError::InvalidConfig("请求超时必须大于 0".into()));
        }
        if self.max_retries > MAX_PROVIDER_RETRIES {
            return Err(ProviderError::InvalidConfig(format!(
                "瞬态重试次数上限不能超过 {MAX_PROVIDER_RETRIES}（收到 {}）",
                self.max_retries
            )));
        }
        if self.default_max_tokens == 0 {
            return Err(ProviderError::InvalidConfig(
                "default_max_tokens 必须大于 0".into(),
            ));
        }
        if self.max_response_bytes == 0 || self.max_response_bytes > MAX_RESPONSE_BODY_BYTES {
            return Err(ProviderError::InvalidConfig(format!(
                "max_response_bytes 必须在 1..={MAX_RESPONSE_BODY_BYTES} 范围内（收到 {}）",
                self.max_response_bytes
            )));
        }
        let has_key = self.api_key.as_ref().is_some_and(|k| !k.is_empty());
        let is_local = is_loopback_url(&parsed);
        match self.protocol {
            ProviderProtocol::Anthropic => {
                if !has_key {
                    return Err(ProviderError::InvalidConfig(
                        "Anthropic 协议必须提供非空 API Key".into(),
                    ));
                }
                if self.anthropic_version.trim().is_empty() {
                    return Err(ProviderError::InvalidConfig(
                        "Anthropic 版本头不能为空".into(),
                    ));
                }
            }
            ProviderProtocol::OpenAiCompatible => {
                if !has_key && !is_local {
                    return Err(ProviderError::InvalidConfig(
                        "非本机 OpenAI 兼容端点必须提供非空 API Key".into(),
                    ));
                }
            }
            ProviderProtocol::Ollama => {}
        }
        Ok(())
    }

    /// 归一化拼接目标协议的完整聊天推理 URL。
    pub fn endpoint_url(&self) -> String {
        let trimmed = self.base_url.trim().trim_end_matches('/');
        match self.protocol {
            ProviderProtocol::OpenAiCompatible => {
                if trimmed.ends_with("/chat/completions") {
                    trimmed.to_owned()
                } else if trimmed.ends_with("/v1") {
                    format!("{trimmed}/chat/completions")
                } else {
                    format!("{trimmed}/v1/chat/completions")
                }
            }
            ProviderProtocol::Anthropic => {
                if trimmed.ends_with("/messages") {
                    trimmed.to_owned()
                } else if trimmed.ends_with("/v1") {
                    format!("{trimmed}/messages")
                } else {
                    format!("{trimmed}/v1/messages")
                }
            }
            ProviderProtocol::Ollama => {
                if trimmed.ends_with("/api/chat") {
                    trimmed.to_owned()
                } else if trimmed.ends_with("/api") {
                    format!("{trimmed}/chat")
                } else {
                    format!("{trimmed}/api/chat")
                }
            }
        }
    }
}

fn is_loopback_url(url: &reqwest::Url) -> bool {
    matches!(
        url.host_str(),
        Some("127.0.0.1" | "localhost" | "::1" | "[::1]")
    )
}

/// 基于 `reqwest`（`json` + `rustls`）的统一三协议 HTTP 模型适配器。
pub struct HttpModelProvider {
    config: ProviderConfig,
    endpoint: String,
    client: reqwest::Client,
}

impl fmt::Debug for HttpModelProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpModelProvider")
            .field("config", &self.config)
            .field("endpoint", &self.endpoint)
            .finish()
    }
}

impl HttpModelProvider {
    /// 按配置校验并构造 [`HttpModelProvider`]。
    pub fn new(config: ProviderConfig) -> Result<Self, ProviderError> {
        config.validate()?;
        ensure_rustls_crypto_provider();

        let endpoint = config.endpoint_url();
        let parsed = reqwest::Url::parse(&endpoint)
            .map_err(|_| ProviderError::InvalidConfig("归一化后的端点 URL 非法".into()))?;

        // 严禁跟随 HTTP 重定向（防止 3xx 将 x-api-key 与上下文转发至任意第三方或内网 SSRF 目标）
        let mut builder = reqwest::Client::builder()
            .timeout(config.request_timeout)
            .redirect(reqwest::redirect::Policy::none());
        // 本机回环端点（如 Ollama / 本地 vLLM / 集成测试 Mock）显式跳过系统代理，避免被环境代理劫持
        if is_loopback_url(&parsed) {
            builder = builder.no_proxy();
        }
        let client = builder
            .build()
            .map_err(|err| ProviderError::HttpTransport {
                message: sanitize_error_text(&err.to_string(), config.api_key.as_ref()),
                retryable: false,
            })?;

        Ok(Self {
            config,
            endpoint,
            client,
        })
    }

    /// 读取生效配置（其中 `api_key` 受 [`ApiKey`] 保护）。
    pub fn config(&self) -> &ProviderConfig {
        &self.config
    }

    /// 返回归一化后的目标推理端点 URL。
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    fn build_headers(&self) -> Result<HeaderMap, ProviderError> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        match self.config.protocol {
            ProviderProtocol::OpenAiCompatible | ProviderProtocol::Ollama => {
                if let Some(ref key) = self.config.api_key
                    && !key.is_empty()
                {
                    let mut val = HeaderValue::from_str(&format!("Bearer {}", key.expose_secret()))
                        .map_err(|_| {
                            ProviderError::InvalidConfig("API Key 包含非法 HTTP 请求头字符".into())
                        })?;
                    val.set_sensitive(true);
                    headers.insert(AUTHORIZATION, val);
                }
            }
            ProviderProtocol::Anthropic => {
                if let Some(ref key) = self.config.api_key
                    && !key.is_empty()
                {
                    let mut val = HeaderValue::from_str(key.expose_secret()).map_err(|_| {
                        ProviderError::InvalidConfig("Anthropic API Key 包含非法请求头字符".into())
                    })?;
                    val.set_sensitive(true);
                    headers.insert("x-api-key", val);
                }
                let ver =
                    HeaderValue::from_str(self.config.anthropic_version.trim()).map_err(|_| {
                        ProviderError::InvalidConfig("anthropic-version 包含非法请求头字符".into())
                    })?;
                headers.insert("anthropic-version", ver);
            }
        }
        Ok(headers)
    }

    /// 按当前协议组装请求 JSON 体。
    pub fn build_request_body(&self, request: &ModelTurnRequest) -> Value {
        match self.config.protocol {
            ProviderProtocol::OpenAiCompatible => build_openai_request_body(&self.config, request),
            ProviderProtocol::Anthropic => build_anthropic_request_body(&self.config, request),
            ProviderProtocol::Ollama => build_ollama_request_body(&self.config, request),
        }
    }

    /// 按当前协议解析模型 JSON 响应。
    pub fn parse_response_body(&self, body: &Value) -> Result<ModelTurnResponse, ProviderError> {
        match self.config.protocol {
            ProviderProtocol::OpenAiCompatible => parse_openai_response(body),
            ProviderProtocol::Anthropic => parse_anthropic_response(body),
            ProviderProtocol::Ollama => parse_ollama_response(body),
        }
    }

    async fn send_once(
        &self,
        headers: &HeaderMap,
        body: &Value,
    ) -> Result<ModelTurnResponse, ProviderError> {
        let mut resp = self
            .client
            .post(&self.endpoint)
            .headers(headers.clone())
            .json(body)
            .send()
            .await
            .map_err(|err| {
                if err.is_timeout() {
                    ProviderError::Timeout {
                        timeout: self.config.request_timeout,
                    }
                } else {
                    let retryable = err.is_connect() || err.is_request() || err.is_body();
                    ProviderError::HttpTransport {
                        message: sanitize_error_text(
                            &err.to_string(),
                            self.config.api_key.as_ref(),
                        ),
                        retryable,
                    }
                }
            })?;

        let status = resp.status();
        let max_bytes = self.config.max_response_bytes.min(MAX_RESPONSE_BODY_BYTES);
        if let Some(declared_len) = resp.content_length()
            && declared_len > max_bytes as u64
        {
            return Err(ProviderError::InvalidResponse(format!(
                "模型响应体声明大小（{declared_len} 字节）超出安全上限（{max_bytes} 字节），已拒绝读取"
            )));
        }

        let mut buf: Vec<u8> = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|err| {
            if err.is_timeout() {
                ProviderError::Timeout {
                    timeout: self.config.request_timeout,
                }
            } else {
                ProviderError::HttpTransport {
                    message: sanitize_error_text(&err.to_string(), self.config.api_key.as_ref()),
                    retryable: true,
                }
            }
        })? {
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err(ProviderError::InvalidResponse(format!(
                    "模型响应体流式大小超出安全上限（{max_bytes} 字节），已中止读取"
                )));
            }
            buf.extend_from_slice(&chunk);
        }
        let raw_text = String::from_utf8_lossy(&buf).into_owned();

        if !status.is_success() {
            let code = status.as_u16();
            let retryable = code == 408 || code == 429 || (500..=599).contains(&code);
            let excerpt = sanitize_error_text(&raw_text, self.config.api_key.as_ref());
            return Err(ProviderError::HttpStatus {
                status: code,
                body_excerpt: excerpt,
                retryable,
            });
        }

        let json_val: Value = serde_json::from_str(&raw_text).map_err(|err| {
            let clean = sanitize_error_text(
                &format!("无法解析 JSON 响应：{err}；正文摘要：{raw_text}"),
                self.config.api_key.as_ref(),
            );
            ProviderError::InvalidResponse(clean)
        })?;

        self.parse_response_body(&json_val)
            .map_err(|err| match err {
                ProviderError::InvalidResponse(msg) => ProviderError::InvalidResponse(
                    sanitize_error_text(&msg, self.config.api_key.as_ref()),
                ),
                other => other,
            })
    }
}

#[async_trait]
impl ModelProvider for HttpModelProvider {
    fn model_name(&self) -> &str {
        self.config.model.trim()
    }

    fn protocol(&self) -> ProviderProtocol {
        self.config.protocol
    }

    async fn complete(
        &self,
        request: &ModelTurnRequest,
    ) -> Result<ModelTurnResponse, ProviderError> {
        let headers = self.build_headers()?;
        let body = self.build_request_body(request);
        let max_retries = self.config.max_retries.min(MAX_PROVIDER_RETRIES);

        let mut attempt: u8 = 0;
        loop {
            match self.send_once(&headers, &body).await {
                Ok(resp) => return Ok(resp),
                Err(err) => {
                    if !err.is_retryable() || attempt >= max_retries {
                        return Err(err);
                    }
                    let shift = u32::from(attempt);
                    let factor = 1u32.checked_shl(shift).unwrap_or(1);
                    let delay = self.config.retry_base_delay.saturating_mul(factor);
                    attempt = attempt.saturating_add(1);
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                }
            }
        }
    }
}

// ------------------------------------------------------------------ OpenAI 兼容协议编解码

fn build_openai_request_body(config: &ProviderConfig, request: &ModelTurnRequest) -> Value {
    let messages: Vec<Value> = request
        .messages
        .iter()
        .map(|msg| match msg {
            ChatMessage::System { content } => json!({
                "role": "system",
                "content": content,
            }),
            ChatMessage::User { content } => json!({
                "role": "user",
                "content": content,
            }),
            ChatMessage::Assistant {
                content,
                tool_calls,
            } => {
                let mut obj = Map::new();
                obj.insert("role".into(), Value::String("assistant".into()));
                if let Some(text) = content {
                    obj.insert("content".into(), Value::String(text.clone()));
                } else {
                    obj.insert("content".into(), Value::Null);
                }
                if !tool_calls.is_empty() {
                    let calls: Vec<Value> = tool_calls
                        .iter()
                        .map(|call| {
                            let args_str = if call.arguments.is_object() {
                                serde_json::to_string(&call.arguments)
                                    .unwrap_or_else(|_| "{}".to_owned())
                            } else {
                                "{}".to_owned()
                            };
                            json!({
                                "id": call.id,
                                "type": "function",
                                "function": {
                                    "name": call.name,
                                    "arguments": args_str,
                                }
                            })
                        })
                        .collect();
                    obj.insert("tool_calls".into(), Value::Array(calls));
                }
                Value::Object(obj)
            }
            ChatMessage::Tool {
                tool_call_id,
                tool_name,
                content,
                ..
            } => json!({
                "role": "tool",
                "tool_call_id": tool_call_id,
                "name": tool_name,
                "content": content,
            }),
        })
        .collect();

    let mut body = Map::new();
    body.insert(
        "model".into(),
        Value::String(config.model.trim().to_owned()),
    );
    body.insert("messages".into(), Value::Array(messages));
    body.insert("stream".into(), Value::Bool(false));

    if !request.tools.is_empty() {
        let tools: Vec<Value> = request
            .tools
            .iter()
            .map(|tool| {
                json!({
                    "type": "function",
                    "function": {
                        "name": tool.name,
                        "description": tool.description,
                        "parameters": tool.parameters_schema,
                    }
                })
            })
            .collect();
        body.insert("tools".into(), Value::Array(tools));
    }

    if let Some(temp) = request.temperature {
        body.insert("temperature".into(), json!(temp));
    }
    if let Some(max_tokens) = request.max_tokens {
        body.insert("max_tokens".into(), json!(max_tokens));
    }

    Value::Object(body)
}

fn parse_openai_response(body: &Value) -> Result<ModelTurnResponse, ProviderError> {
    let choice = body
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .ok_or_else(|| ProviderError::InvalidResponse("OpenAI 响应缺少 choices[0]".into()))?;

    let message = choice.get("message").ok_or_else(|| {
        ProviderError::InvalidResponse("OpenAI 响应缺少 choices[0].message".into())
    })?;

    let content = message
        .get("content")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .filter(|s| !s.is_empty());

    let mut tool_calls = Vec::new();
    if let Some(raw_calls) = message.get("tool_calls").and_then(Value::as_array) {
        for (idx, item) in raw_calls.iter().enumerate() {
            let id = item
                .get("id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map_or_else(|| format!("openai_call_{idx}"), str::to_owned);
            let func = item.get("function").ok_or_else(|| {
                ProviderError::InvalidResponse(format!(
                    "OpenAI tool_calls[{idx}] 缺少 function 字段"
                ))
            })?;
            let name = func
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ProviderError::InvalidResponse(format!(
                        "OpenAI tool_calls[{idx}] 缺少 function.name"
                    ))
                })?
                .to_owned();

            let (arguments, parse_error) = parse_tool_arguments(func.get("arguments"));
            tool_calls.push(ToolCallRequest {
                id,
                name,
                arguments,
                parse_error,
            });
        }
    }

    let finish_reason = match choice.get("finish_reason").and_then(Value::as_str) {
        Some("stop") => FinishReason::Stop,
        Some("tool_calls" | "function_call") => FinishReason::ToolCalls,
        Some("length") => FinishReason::Length,
        _ if !tool_calls.is_empty() => FinishReason::ToolCalls,
        _ => FinishReason::Other,
    };

    let usage = match body.get("usage") {
        Some(u) => TokenUsage::from_parts(
            u.get("prompt_tokens").and_then(Value::as_u64).unwrap_or(0),
            u.get("completion_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            u.get("total_tokens").and_then(Value::as_u64),
        ),
        None => TokenUsage::default(),
    };

    Ok(ModelTurnResponse {
        content,
        tool_calls,
        usage,
        finish_reason,
    })
}

// ------------------------------------------------------------------ Anthropic 协议编解码

fn build_anthropic_request_body(config: &ProviderConfig, request: &ModelTurnRequest) -> Value {
    let mut system_parts: Vec<&str> = Vec::new();
    let mut messages: Vec<Value> = Vec::new();
    let mut pending_tool_results: Vec<Value> = Vec::new();

    let flush_tool_results = |pending: &mut Vec<Value>, msgs: &mut Vec<Value>| {
        if !pending.is_empty() {
            let blocks = std::mem::take(pending);
            msgs.push(json!({
                "role": "user",
                "content": blocks,
            }));
        }
    };

    for msg in &request.messages {
        match msg {
            ChatMessage::System { content } => {
                if !content.trim().is_empty() {
                    system_parts.push(content.as_str());
                }
            }
            ChatMessage::Tool {
                tool_call_id,
                content,
                is_error,
                ..
            } => {
                pending_tool_results.push(json!({
                    "type": "tool_result",
                    "tool_use_id": tool_call_id,
                    "content": content,
                    "is_error": is_error,
                }));
            }
            ChatMessage::User { content } => {
                flush_tool_results(&mut pending_tool_results, &mut messages);
                messages.push(json!({
                    "role": "user",
                    "content": content,
                }));
            }
            ChatMessage::Assistant {
                content,
                tool_calls,
            } => {
                flush_tool_results(&mut pending_tool_results, &mut messages);
                let mut blocks: Vec<Value> = Vec::new();
                if let Some(text) = content
                    && !text.is_empty()
                {
                    blocks.push(json!({
                        "type": "text",
                        "text": text,
                    }));
                }
                for call in tool_calls {
                    let input = if call.arguments.is_object() {
                        call.arguments.clone()
                    } else {
                        json!({})
                    };
                    blocks.push(json!({
                        "type": "tool_use",
                        "id": call.id,
                        "name": call.name,
                        "input": input,
                    }));
                }
                if blocks.is_empty() {
                    blocks.push(json!({ "type": "text", "text": "" }));
                }
                messages.push(json!({
                    "role": "assistant",
                    "content": blocks,
                }));
            }
        }
    }
    flush_tool_results(&mut pending_tool_results, &mut messages);

    let mut body = Map::new();
    body.insert(
        "model".into(),
        Value::String(config.model.trim().to_owned()),
    );
    body.insert(
        "max_tokens".into(),
        json!(request.max_tokens.unwrap_or(config.default_max_tokens)),
    );
    if !system_parts.is_empty() {
        body.insert("system".into(), Value::String(system_parts.join("\n\n")));
    }
    body.insert("messages".into(), Value::Array(messages));

    if !request.tools.is_empty() {
        let tools: Vec<Value> = request
            .tools
            .iter()
            .map(|tool| {
                json!({
                    "name": tool.name,
                    "description": tool.description,
                    "input_schema": tool.parameters_schema,
                })
            })
            .collect();
        body.insert("tools".into(), Value::Array(tools));
    }

    if let Some(temp) = request.temperature {
        body.insert("temperature".into(), json!(temp));
    }

    Value::Object(body)
}

fn parse_anthropic_response(body: &Value) -> Result<ModelTurnResponse, ProviderError> {
    let blocks = body
        .get("content")
        .and_then(Value::as_array)
        .ok_or_else(|| ProviderError::InvalidResponse("Anthropic 响应缺少 content 数组".into()))?;

    let mut text_parts: Vec<String> = Vec::new();
    let mut tool_calls: Vec<ToolCallRequest> = Vec::new();

    for (idx, block) in blocks.iter().enumerate() {
        match block.get("type").and_then(Value::as_str) {
            Some("text") => {
                if let Some(text) = block.get("text").and_then(Value::as_str)
                    && !text.is_empty()
                {
                    text_parts.push(text.to_owned());
                }
            }
            Some("tool_use") => {
                let id = block
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map_or_else(|| format!("anthropic_call_{idx}"), str::to_owned);
                let name = block
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        ProviderError::InvalidResponse(format!(
                            "Anthropic tool_use 块 [{idx}] 缺少 name"
                        ))
                    })?
                    .to_owned();
                let (arguments, parse_error) = parse_tool_arguments(block.get("input"));
                tool_calls.push(ToolCallRequest {
                    id,
                    name,
                    arguments,
                    parse_error,
                });
            }
            _ => {}
        }
    }

    let content = if text_parts.is_empty() {
        None
    } else {
        Some(text_parts.join("\n"))
    };

    let finish_reason = match body.get("stop_reason").and_then(Value::as_str) {
        Some("end_turn" | "stop_sequence") => FinishReason::Stop,
        Some("tool_use") => FinishReason::ToolCalls,
        Some("max_tokens") => FinishReason::Length,
        _ if !tool_calls.is_empty() => FinishReason::ToolCalls,
        _ => FinishReason::Other,
    };

    let usage = match body.get("usage") {
        Some(u) => TokenUsage::from_parts(
            u.get("input_tokens").and_then(Value::as_u64).unwrap_or(0),
            u.get("output_tokens").and_then(Value::as_u64).unwrap_or(0),
            None,
        ),
        None => TokenUsage::default(),
    };

    Ok(ModelTurnResponse {
        content,
        tool_calls,
        usage,
        finish_reason,
    })
}

// ------------------------------------------------------------------ Ollama 协议编解码

fn build_ollama_request_body(config: &ProviderConfig, request: &ModelTurnRequest) -> Value {
    let messages: Vec<Value> = request
        .messages
        .iter()
        .map(|msg| match msg {
            ChatMessage::System { content } => json!({
                "role": "system",
                "content": content,
            }),
            ChatMessage::User { content } => json!({
                "role": "user",
                "content": content,
            }),
            ChatMessage::Assistant {
                content,
                tool_calls,
            } => {
                let mut obj = Map::new();
                obj.insert("role".into(), Value::String("assistant".into()));
                obj.insert(
                    "content".into(),
                    Value::String(content.clone().unwrap_or_default()),
                );
                if !tool_calls.is_empty() {
                    let calls: Vec<Value> = tool_calls
                        .iter()
                        .map(|call| {
                            let args = if call.arguments.is_object() {
                                call.arguments.clone()
                            } else {
                                json!({})
                            };
                            json!({
                                "id": call.id,
                                "function": {
                                    "name": call.name,
                                    "arguments": args,
                                }
                            })
                        })
                        .collect();
                    obj.insert("tool_calls".into(), Value::Array(calls));
                }
                Value::Object(obj)
            }
            ChatMessage::Tool {
                tool_name, content, ..
            } => json!({
                "role": "tool",
                "tool_name": tool_name,
                "content": content,
            }),
        })
        .collect();

    let mut body = Map::new();
    body.insert(
        "model".into(),
        Value::String(config.model.trim().to_owned()),
    );
    body.insert("messages".into(), Value::Array(messages));
    body.insert("stream".into(), Value::Bool(false));

    if !request.tools.is_empty() {
        let tools: Vec<Value> = request
            .tools
            .iter()
            .map(|tool| {
                json!({
                    "type": "function",
                    "function": {
                        "name": tool.name,
                        "description": tool.description,
                        "parameters": tool.parameters_schema,
                    }
                })
            })
            .collect();
        body.insert("tools".into(), Value::Array(tools));
    }

    let mut options = Map::new();
    if let Some(temp) = request.temperature {
        options.insert("temperature".into(), json!(temp));
    }
    if let Some(max_tokens) = request.max_tokens {
        options.insert("num_predict".into(), json!(max_tokens));
    }
    if !options.is_empty() {
        body.insert("options".into(), Value::Object(options));
    }

    Value::Object(body)
}

fn parse_ollama_response(body: &Value) -> Result<ModelTurnResponse, ProviderError> {
    let message = body
        .get("message")
        .ok_or_else(|| ProviderError::InvalidResponse("Ollama 响应缺少 message 字段".into()))?;

    let content = message
        .get("content")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .filter(|s| !s.is_empty());

    let mut tool_calls = Vec::new();
    if let Some(raw_calls) = message.get("tool_calls").and_then(Value::as_array) {
        for (idx, item) in raw_calls.iter().enumerate() {
            let id = item
                .get("id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map_or_else(|| format!("ollama_call_{idx}"), str::to_owned);
            let func = item.get("function").ok_or_else(|| {
                ProviderError::InvalidResponse(format!(
                    "Ollama tool_calls[{idx}] 缺少 function 字段"
                ))
            })?;
            let name = func
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ProviderError::InvalidResponse(format!(
                        "Ollama tool_calls[{idx}] 缺少 function.name"
                    ))
                })?
                .to_owned();
            let (arguments, parse_error) = parse_tool_arguments(func.get("arguments"));
            tool_calls.push(ToolCallRequest {
                id,
                name,
                arguments,
                parse_error,
            });
        }
    }

    let finish_reason = if !tool_calls.is_empty() {
        FinishReason::ToolCalls
    } else {
        match body.get("done_reason").and_then(Value::as_str) {
            Some("stop") => FinishReason::Stop,
            Some("length") => FinishReason::Length,
            _ if body.get("done").and_then(Value::as_bool) == Some(true) => FinishReason::Stop,
            _ => FinishReason::Other,
        }
    };

    let usage = TokenUsage::from_parts(
        body.get("prompt_eval_count")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        body.get("eval_count").and_then(Value::as_u64).unwrap_or(0),
        None,
    );

    Ok(ModelTurnResponse {
        content,
        tool_calls,
        usage,
        finish_reason,
    })
}

/// 解析模型输出的工具参数（兼容 JSON 字符串与直接 JSON 对象；非法 JSON 记录 `parse_error` 而不崩溃）。
fn parse_tool_arguments(raw: Option<&Value>) -> (Value, Option<String>) {
    match raw {
        None | Some(Value::Null) => (json!({}), None),
        Some(Value::Object(map)) => (Value::Object(map.clone()), None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return (json!({}), None);
            }
            match serde_json::from_str::<Value>(trimmed) {
                Ok(Value::Object(map)) => (Value::Object(map), None),
                Ok(Value::Null) => (json!({}), None),
                Ok(_) => (
                    Value::Null,
                    Some("模型输出的工具参数 JSON 顶层必须是对象".into()),
                ),
                Err(err) => (
                    Value::Null,
                    Some(format!("模型输出的工具参数不是合法 JSON：{err}")),
                ),
            }
        }
        Some(_) => (
            Value::Null,
            Some("模型输出的工具参数必须是 JSON 对象或 JSON 字符串".into()),
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use opskeel_core::{
        CapError, Capability, InvokeCtx, Output, OutputBody, ParseOutcome, Preview, ResultKind,
        RiskAssessment, RiskLevel,
    };
    use opskeel_dispatch::DispatcherConfig;

    use super::*;

    struct DummyCap {
        spec: CapabilitySpec,
    }

    impl DummyCap {
        fn new(id: &str, domain: Domain, effect: Effect) -> Self {
            Self {
                spec: CapabilitySpec {
                    id: CapabilityId::new(id).unwrap(),
                    title: id.into(),
                    description: format!("模拟能力 {id}"),
                    domain,
                    effect,
                    params_schema: serde_json::from_value(json!({
                        "type": "object",
                        "properties": { "cmd": { "type": "string" } },
                        "required": ["cmd"],
                        "additionalProperties": false
                    }))
                    .unwrap(),
                    result_kind: ResultKind::Text,
                    default_timeout: Duration::from_secs(5),
                    supports_preview: false,
                },
            }
        }
    }

    #[async_trait]
    impl Capability for DummyCap {
        fn spec(&self) -> &CapabilitySpec {
            &self.spec
        }
        async fn assess(&self, _ctx: &InvokeCtx, _params: &Value) -> RiskAssessment {
            RiskAssessment::new(RiskLevel::L0, vec![], ParseOutcome::Parsed, None)
        }
        async fn preview(&self, _ctx: &InvokeCtx, _params: &Value) -> Option<Preview> {
            None
        }
        async fn execute(&self, _ctx: &InvokeCtx, _params: Value) -> Result<Output, CapError> {
            Ok(Output {
                body: OutputBody::Text {
                    text: "ok".into(),
                    truncated: false,
                },
                rows_affected: None,
            })
        }
    }

    #[tokio::test]
    async fn build_agent_tools_excludes_human_only_sessions_and_injects_connection_id() {
        let dispatcher = Dispatcher::open_in_memory(DispatcherConfig::default())
            .await
            .unwrap();
        for (id, domain, effect) in [
            ("session.open", Domain::Meta, Effect::Admin),
            ("session.close", Domain::Meta, Effect::Admin),
            ("pty.write", Domain::Ssh, Effect::Exec),
            ("terminal.send_keys", Domain::Ssh, Effect::Exec),
            ("ssh.tunnel_open", Domain::Ssh, Effect::Admin),
            ("meta.set_environment", Domain::Meta, Effect::Admin),
            ("ssh.exec", Domain::Ssh, Effect::Exec),
        ] {
            dispatcher
                .register_capability(Arc::new(DummyCap::new(id, domain, effect)))
                .unwrap();
        }

        let tools = build_agent_tools(&dispatcher, None);
        let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();

        // 允许的能力存在（含 meta.audit_search 与离散 ssh.exec）
        assert!(names.contains(&"db_list_connections"));
        assert!(names.contains(&"db_query"));
        assert!(names.contains(&"db_schema"));
        assert!(names.contains(&"db_explain"));
        assert!(names.contains(&"meta_audit_search"));
        assert!(names.contains(&"ssh_exec"));

        // 人工独占会话/PTY/隧道/环境变更全部排除
        for forbidden in [
            "session_open",
            "session_close",
            "pty_write",
            "terminal_send_keys",
            "ssh_tunnel_open",
            "meta_set_environment",
        ] {
            assert!(!names.contains(&forbidden), "不应向 Agent 暴露 {forbidden}");
        }

        // db_query 在无 default_target 时要求 connection_id
        let query_tool = tools.iter().find(|t| t.name == "db_query").unwrap();
        assert!(query_tool.requires_target);
        assert!(query_tool.description.contains("[effect=read]"));
        let required = query_tool.parameters_schema["required"].as_array().unwrap();
        assert!(required.iter().any(|v| v == "connection_id"));

        // 绑定 default_target 后 connection_id 不再必填
        let bound_tools = build_agent_tools(&dispatcher, Some(ConnectionRef::generate()));
        let bound_query = bound_tools.iter().find(|t| t.name == "db_query").unwrap();
        let bound_required = bound_query.parameters_schema["required"]
            .as_array()
            .unwrap();
        assert!(!bound_required.iter().any(|v| v == "connection_id"));

        // db_list_connections 与 meta_audit_search 不注入 connection_id
        let list_tool = tools
            .iter()
            .find(|t| t.name == "db_list_connections")
            .unwrap();
        assert!(!list_tool.requires_target);
        assert!(
            list_tool.parameters_schema["properties"]
                .get("connection_id")
                .is_none()
        );
    }

    #[test]
    fn endpoint_url_normalizes_all_three_protocols() {
        let key = ApiKey::new("sk-demo");

        assert_eq!(
            ProviderConfig::openai_compatible("https://api.openai.com", "gpt-4o", key.clone())
                .endpoint_url(),
            "https://api.openai.com/v1/chat/completions"
        );
        assert_eq!(
            ProviderConfig::openai_compatible(
                "https://api.deepseek.com/v1/",
                "deepseek-chat",
                key.clone()
            )
            .endpoint_url(),
            "https://api.deepseek.com/v1/chat/completions"
        );
        assert_eq!(
            ProviderConfig::anthropic("https://api.anthropic.com", "claude-sonnet", key.clone())
                .endpoint_url(),
            "https://api.anthropic.com/v1/messages"
        );
        assert_eq!(
            ProviderConfig::anthropic("http://127.0.0.1:8080/v1", "claude-sonnet", key)
                .endpoint_url(),
            "http://127.0.0.1:8080/v1/messages"
        );
        assert_eq!(
            ProviderConfig::ollama("http://127.0.0.1:11434", "qwen2.5:14b").endpoint_url(),
            "http://127.0.0.1:11434/api/chat"
        );
        assert_eq!(
            ProviderConfig::ollama("http://127.0.0.1:11434/api/", "qwen2.5:14b").endpoint_url(),
            "http://127.0.0.1:11434/api/chat"
        );
    }

    #[test]
    fn config_validation_enforces_retry_ceiling_and_api_key_rules() {
        let key = ApiKey::new("sk-valid-key");

        let too_many_retries =
            ProviderConfig::openai_compatible("http://127.0.0.1:8080", "gpt-4o", key.clone())
                .with_max_retries(3);
        assert!(matches!(
            too_many_retries.validate(),
            Err(ProviderError::InvalidConfig(_))
        ));

        let remote_no_key =
            ProviderConfig::local_openai_compatible("https://api.openai.com", "gpt-4o");
        assert!(matches!(
            remote_no_key.validate(),
            Err(ProviderError::InvalidConfig(_))
        ));

        let local_no_key =
            ProviderConfig::local_openai_compatible("http://127.0.0.1:1234", "local-vllm");
        assert!(local_no_key.validate().is_ok());

        let anthropic_empty_key =
            ProviderConfig::anthropic("http://127.0.0.1:8080", "claude-sonnet", ApiKey::new("   "));
        assert!(matches!(
            anthropic_empty_key.validate(),
            Err(ProviderError::InvalidConfig(_))
        ));

        // 严禁在 base_url 中嵌入 userinfo（防止 Debug 与 URL 拼装泄露凭据）
        for url_with_userinfo in [
            "http://user:secret@127.0.0.1:8080",
            "https://onlyuser@api.openai.com",
        ] {
            let bad = ProviderConfig::openai_compatible(url_with_userinfo, "gpt-4o", key.clone());
            assert!(
                matches!(bad.validate(), Err(ProviderError::InvalidConfig(_))),
                "含 userinfo 的 URL 必须拒绝：{url_with_userinfo}"
            );
        }

        // 响应体大小上限校验（不可为 0 或超过硬上限）
        assert!(matches!(
            ProviderConfig::ollama("http://127.0.0.1:11434", "qwen")
                .with_max_response_bytes(0)
                .validate(),
            Err(ProviderError::InvalidConfig(_))
        ));
        assert!(matches!(
            ProviderConfig::ollama("http://127.0.0.1:11434", "qwen")
                .with_max_response_bytes(MAX_RESPONSE_BODY_BYTES + 1)
                .validate(),
            Err(ProviderError::InvalidConfig(_))
        ));

        let provider = HttpModelProvider::new(ProviderConfig::openai_compatible(
            "http://127.0.0.1:8080",
            "gpt-4o",
            key,
        ))
        .unwrap();
        let headers = provider.build_headers().unwrap();
        assert!(
            headers.get(AUTHORIZATION).unwrap().is_sensitive(),
            "Authorization 请求头必须标记 sensitive"
        );
        let ant_provider = HttpModelProvider::new(ProviderConfig::anthropic(
            "http://127.0.0.1:8080",
            "claude-sonnet",
            ApiKey::new("sk-ant-sens"),
        ))
        .unwrap();
        let ant_headers = ant_provider.build_headers().unwrap();
        assert!(
            ant_headers.get("x-api-key").unwrap().is_sensitive(),
            "x-api-key 请求头必须标记 sensitive"
        );
        let dbg = format!("{provider:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("sk-valid-key"));
    }

    #[test]
    fn extract_target_and_params_never_attaches_target_to_targetless_capabilities() {
        let dev_conn = ConnectionRef::generate();
        let meta_spec = DummyCap::new("meta.audit_search", Domain::Meta, Effect::Read).spec;
        let list_spec = DummyCap::new("db.list_connections", Domain::Db, Effect::Read).spec;
        let query_spec = DummyCap::new("db.query", Domain::Db, Effect::Read).spec;

        // 即使绑定了 default_target，无目标能力强制返回 target = None
        let (target_meta, params_meta) =
            extract_target_and_params(Some(&meta_spec), json!({"limit": 10}), Some(dev_conn))
                .unwrap();
        assert_eq!(target_meta, None);
        assert_eq!(params_meta, json!({"limit": 10}));

        let (target_list, _) =
            extract_target_and_params(Some(&list_spec), json!({}), Some(dev_conn)).unwrap();
        assert_eq!(target_list, None);

        // 模型强行向无目标能力传入 connection_id 必须直接拒绝
        let err_meta = extract_target_and_params(
            Some(&meta_spec),
            json!({"connection_id": dev_conn.id.to_string(), "limit": 5}),
            Some(dev_conn),
        )
        .expect_err("无目标能力强传 connection_id 必须拒绝");
        assert!(err_meta.contains("connection_id"));

        // 未注册能力（spec == None）也不得继承 default_target
        let (target_unknown, _) =
            extract_target_and_params(None, json!({}), Some(dev_conn)).unwrap();
        assert_eq!(target_unknown, None);

        // 连接型能力正常继承 default_target 并剥离未声明的 connection_id
        let (target_query, params_query) = extract_target_and_params(
            Some(&query_spec),
            json!({"cmd": "SELECT 1"}),
            Some(dev_conn),
        )
        .unwrap();
        assert_eq!(target_query, Some(dev_conn));
        assert_eq!(params_query, json!({"cmd": "SELECT 1"}));
    }

    #[test]
    fn anthropic_request_merges_system_and_adjacent_tool_results() {
        let cfg = ProviderConfig::anthropic(
            "http://127.0.0.1:8080",
            "claude-test",
            ApiKey::new("sk-ant-test"),
        );
        let req = ModelTurnRequest {
            messages: vec![
                ChatMessage::System {
                    content: "安全规则 A".into(),
                },
                ChatMessage::User {
                    content: "查库".into(),
                },
                ChatMessage::Assistant {
                    content: Some("先查两项".into()),
                    tool_calls: vec![
                        ToolCallRequest {
                            id: "toolu_1".into(),
                            name: "db_schema".into(),
                            arguments: json!({}),
                            parse_error: None,
                        },
                        ToolCallRequest {
                            id: "toolu_2".into(),
                            name: "db_query".into(),
                            arguments: json!({"sql": "SELECT 1"}),
                            parse_error: None,
                        },
                    ],
                },
                ChatMessage::Tool {
                    tool_call_id: "toolu_1".into(),
                    tool_name: "db_schema".into(),
                    content: "{\"ok\":true}".into(),
                    is_error: false,
                },
                ChatMessage::Tool {
                    tool_call_id: "toolu_2".into(),
                    tool_name: "db_query".into(),
                    content: "{\"error\":\"denied\"}".into(),
                    is_error: true,
                },
            ],
            tools: vec![],
            temperature: Some(0.1),
            max_tokens: Some(1024),
        };

        let body = build_anthropic_request_body(&cfg, &req);
        assert_eq!(body["system"], "安全规则 A");
        assert_eq!(body["max_tokens"], 1024);
        let msgs = body["messages"].as_array().unwrap();
        assert_eq!(
            msgs.len(),
            3,
            "相邻两条 tool_result 应合并为同一条 user 消息"
        );
        assert_eq!(msgs[2]["role"], "user");
        let tool_blocks = msgs[2]["content"].as_array().unwrap();
        assert_eq!(tool_blocks.len(), 2);
        assert_eq!(tool_blocks[0]["type"], "tool_result");
        assert_eq!(tool_blocks[0]["tool_use_id"], "toolu_1");
        assert_eq!(tool_blocks[1]["is_error"], true);
    }

    #[test]
    fn parses_invalid_openai_tool_arguments_without_panicking() {
        let resp = json!({
            "choices": [{
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_bad",
                        "type": "function",
                        "function": {
                            "name": "db_query",
                            "arguments": "{not valid json"
                        }
                    }]
                }
            }],
            "usage": { "prompt_tokens": 10, "completion_tokens": 5 }
        });
        let parsed = parse_openai_response(&resp).unwrap();
        assert_eq!(parsed.tool_calls.len(), 1);
        assert!(parsed.tool_calls[0].parse_error.is_some());
        assert_eq!(parsed.usage.total_tokens, 15);
    }
}
