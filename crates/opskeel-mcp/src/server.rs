//! 基于官方 Rust SDK `rmcp` 的 OpsKeel MCP Server 实现（契约 §2、§8、§12、§17 用例 #9）。
//!
//! 安全不变量：
//! 1. **唯一执行通道**：所有 `tools/call` 一律经 [`Dispatcher::invoke`] 执行，严禁直接调用能力或连接层；
//! 2. **默认只读与严格过滤**：
//!    - `meta.audit_search`、`ssh.tunnel_*`、`session.*` 绝不对 MCP 暴露；
//!    - 默认只暴露 `Effect::Read` 能力；写/执行/管理能力仅在该 MCP 客户端持有有效且包含非只读权限的
//!      连接级 `McpGrant` 时出现在 `tools/list`；
//!    - 未授权或被禁能力不在 `tools/list` 中，强行 `tools/call` 时仍携带 `Principal::McpClient` 经
//!      `Dispatcher` 拒绝并写入审计日志（覆盖契约用例 #9）；
//! 3. **主体真实性与零缓存撤权**：
//!    - 客户端名称由本地宿主在构造服务端时固定，严禁采信外部客户端在 `initialize` 中自报的 `clientInfo.name`；
//!    - 每次 `tools/list` 与 `tools/call` 均实时查询 `McpGrantStore`，授权撤销后下一次请求立即失效；
//! 4. **桌面未运行拒审**：任何触发 `RequireApproval` 的调用在桌面端未运行时由 `Dispatcher` 直接返回明确拒绝。

use std::sync::Arc;
use std::time::Duration;

use opskeel_core::{
    CapabilityId, CapabilitySpec, ConnectionRef, Effect, InvokeRequest, Principal, Uuid,
};
use opskeel_dispatch::{
    DispatchError, Dispatcher, InvokeOutput, McpCapabilityScope, McpGrantSummary,
    is_mcp_forbidden_capability,
};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, Implementation, ListToolsResult,
    PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::{RequestContext, RoleServer, RunningService};
use rmcp::transport::IntoTransport;
use rmcp::{ErrorData as McpError, ServerHandler};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream};

use crate::error::McpServerError;
use crate::mapping::{
    extract_target_and_params, is_mcp_permanently_forbidden, resolve_capability_id,
    spec_to_mcp_tool,
};

/// 无法从注册中心查到能力时的回退超时时长（仅用于未注册能力的拒绝审计构造）。
const FALLBACK_INVOKE_TIMEOUT: Duration = Duration::from_secs(30);

/// 正在运行的 OpsKeel MCP Server 句柄（支持 `.waiting()` 等待结束或 `.cancel()` 优雅停止）。
pub type RunningMcpServer = RunningService<RoleServer, OpskeelMcpServer>;

/// MCP 会话的授权绑定模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpGrantMode {
    /// 绑定单一固定 `grant_id`：仅按该条授权实时判定 `tools/list` 可见性与 `tools/call` 身份。
    ///
    /// 适用于严格隔离的令牌式会话；一旦该 `grant_id` 被撤销或过期，下一次 `tools/list` 立即返回空列表，
    /// 下一次 `tools/call` 立即由 `Dispatcher` 拒绝并落审计。
    PinnedGrant(Uuid),
    /// 按客户端动态匹配有效授权：每次 `tools/list` 与 `tools/call` 实时查询 `McpGrantStore` 中该客户端的全部有效授权，
    /// 优先选用更精细的连接级显式授权；当不存在有效授权（如未授权强调用或授权已全部撤销）时，
    /// 回退携带 `fallback_grant` 交由 `Dispatcher` 拒绝并写入审计日志。
    ClientDynamic {
        /// 无匹配有效授权时用于传入 `Dispatcher` 留痕审计的回退 `grant_id`。
        fallback_grant: Uuid,
    },
}

/// OpsKeel MCP Server 启动配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpServerConfig {
    /// 由本地宿主权威指定的外部 MCP 客户端名称（如 `"claude-code"`、`"cursor"`），
    /// 严禁由外部客户端在握手阶段自报覆写。
    pub client: String,
    /// 授权绑定模式。
    pub grant_mode: McpGrantMode,
    /// 可选绑定的单一目标连接；设置后 `tools/list` 按该连接过滤，且未显式传 `connection_id` 时默认指向该连接。
    pub bound_connection: Option<ConnectionRef>,
    /// MCP `initialize` 中对外宣告的服务端名称。
    pub server_name: String,
    /// MCP `initialize` 中对外宣告的服务端版本。
    pub server_version: String,
    /// MCP `initialize` 中对外宣告的可选使用说明。
    pub instructions: Option<String>,
}

impl McpServerConfig {
    /// 构造默认配置（需提供权威客户端名与授权模式）。
    pub fn new(client: impl Into<String>, grant_mode: McpGrantMode) -> Self {
        Self {
            client: client.into(),
            grant_mode,
            bound_connection: None,
            server_name: "opskeel-mcp".to_owned(),
            server_version: env!("CARGO_PKG_VERSION").to_owned(),
            instructions: Some(
                "OpsKeel 安全开发运维 MCP Server（默认只读，覆盖 Database / Redis / SSH / SFTP）。\
                 所有调用均经统一策略引擎、敏感列与凭据脱敏及防篡改审计；\
                 请先调用 db_list_connections 获取连接 ref.id（查看 Redis / SSH 连接请传 include_non_db=true），\
                 再以 connection_id 调用目标工具；写/执行能力需由用户在桌面端按客户端 × 单一连接显式授权，\
                 交互终端（PTY）与端口转发隧道永不对 MCP 开放。"
                    .to_owned(),
            ),
        }
    }

    /// 绑定单一目标连接。
    pub fn with_bound_connection(mut self, connection: ConnectionRef) -> Self {
        self.bound_connection = Some(connection);
        self
    }

    /// 自定义服务端说明文本。
    pub fn with_instructions(mut self, instructions: impl Into<String>) -> Self {
        self.instructions = Some(instructions.into());
        self
    }
}

/// OpsKeel 对外 MCP Server（实现 `rmcp::ServerHandler`）。
#[derive(Clone)]
pub struct OpskeelMcpServer {
    dispatcher: Arc<Dispatcher>,
    config: Arc<McpServerConfig>,
}

impl std::fmt::Debug for OpskeelMcpServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpskeelMcpServer")
            .field("client", &self.config.client)
            .field("grant_mode", &self.config.grant_mode)
            .field("bound_connection", &self.config.bound_connection)
            .finish()
    }
}

impl OpskeelMcpServer {
    /// 按显式配置构造 MCP Server。
    pub fn new(
        dispatcher: Arc<Dispatcher>,
        mut config: McpServerConfig,
    ) -> Result<Self, McpServerError> {
        let trimmed = config.client.trim();
        if trimmed.is_empty() {
            return Err(McpServerError::EmptyClientName);
        }
        config.client = trimmed.to_owned();
        Ok(Self {
            dispatcher,
            config: Arc::new(config),
        })
    }

    /// 一键为指定外部 MCP 客户端创建默认只读会话授权并返回 `(OpskeelMcpServer, McpGrantSummary)`。
    ///
    /// 默认仅暴露 `Effect::Read` 能力；后续若桌面端按「客户端 × 单一连接」显式增授写权限，
    /// 下一次 `tools/list` 将实时可见，撤销后立即失效。
    pub fn new_read_only(
        dispatcher: Arc<Dispatcher>,
        client: impl Into<String>,
    ) -> Result<(Self, McpGrantSummary), McpServerError> {
        let client_name = client.into();
        let trimmed = client_name.trim();
        if trimmed.is_empty() {
            return Err(McpServerError::EmptyClientName);
        }
        let grant = dispatcher.grant_mcp_read_only(
            trimmed,
            None,
            None,
            Some("MCP 默认只读会话授权".to_owned()),
        )?;
        let config = McpServerConfig::new(
            trimmed,
            McpGrantMode::ClientDynamic {
                fallback_grant: grant.id,
            },
        );
        let server = Self::new(dispatcher, config)?;
        Ok((server, grant))
    }

    /// 构造绑定单一固定 `grant_id` 的 MCP Server（仅按该授权判定可见性与执行身份）。
    pub fn with_pinned_grant(
        dispatcher: Arc<Dispatcher>,
        client: impl Into<String>,
        grant_id: Uuid,
    ) -> Result<Self, McpServerError> {
        let config = McpServerConfig::new(client, McpGrantMode::PinnedGrant(grant_id));
        Self::new(dispatcher, config)
    }

    /// 获取当前服务端配置。
    pub fn config(&self) -> &McpServerConfig {
        &self.config
    }

    /// 获取底层统一调度器引用。
    pub fn dispatcher(&self) -> &Arc<Dispatcher> {
        &self.dispatcher
    }

    /// 实时计算当前 MCP 会话允许对外暴露的能力清单（零缓存，撤权即刻生效）。
    pub fn visible_capabilities(&self) -> Vec<CapabilitySpec> {
        match self.config.grant_mode {
            McpGrantMode::PinnedGrant(grant_id) => {
                let Some(summary) = self.dispatcher.mcp_grants().get(grant_id) else {
                    return Vec::new();
                };
                if !summary.active || summary.client != self.config.client {
                    return Vec::new();
                }
                let effective_target = self.config.bound_connection.or(summary.connection);
                self.dispatcher
                    .mcp_visible_capabilities_for_grant(
                        &self.config.client,
                        grant_id,
                        effective_target,
                    )
                    .into_iter()
                    .filter(|spec| !is_mcp_permanently_forbidden(spec.id.as_str()))
                    .collect()
            }
            McpGrantMode::ClientDynamic { .. } => {
                let active_grants = self
                    .dispatcher
                    .list_active_mcp_grants(Some(&self.config.client));
                if active_grants.is_empty() {
                    return Vec::new();
                }
                let bound = self.config.bound_connection;
                self.dispatcher
                    .list_capabilities()
                    .into_iter()
                    .filter(|spec| {
                        if is_mcp_permanently_forbidden(spec.id.as_str()) {
                            return false;
                        }
                        active_grants
                            .iter()
                            .any(|grant| grant_exposes_spec_in_list(grant, spec, bound))
                    })
                    .collect()
            }
        }
    }

    /// 实时生成对外暴露的 MCP 工具定义列表（供 `tools/list` 与单元测试使用）。
    pub fn visible_tools(&self) -> Vec<Tool> {
        let has_bound_connection = self.config.bound_connection.is_some();
        self.visible_capabilities()
            .iter()
            .map(|spec| spec_to_mcp_tool(spec, has_bound_connection))
            .collect()
    }

    /// 在标准输入输出（stdio）传输上启动 MCP Server（面向 Claude Code / Codex 等外部宿主）。
    pub async fn serve_stdio(self) -> Result<RunningMcpServer, McpServerError> {
        self.serve_transport(rmcp::transport::io::stdio()).await
    }

    /// 在任意异步读写流对上启动 MCP Server。
    pub async fn serve_async_rw<R, W>(
        self,
        reader: R,
        writer: W,
    ) -> Result<RunningMcpServer, McpServerError>
    where
        R: AsyncRead + Send + Unpin + 'static,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        self.serve_transport((reader, writer)).await
    }

    /// 在内存双工通道（`tokio::io::DuplexStream`）上启动 MCP Server（专用于进程内协议端到端测试）。
    pub async fn serve_duplex(
        self,
        stream: DuplexStream,
    ) -> Result<RunningMcpServer, McpServerError> {
        self.serve_transport(stream).await
    }

    /// 在任意实现了 `rmcp::transport::IntoTransport` 的传输层上启动 MCP Server。
    pub async fn serve_transport<T, E, A>(
        self,
        transport: T,
    ) -> Result<RunningMcpServer, McpServerError>
    where
        T: IntoTransport<RoleServer, E, A>,
        E: std::error::Error + Send + Sync + 'static,
    {
        rmcp::serve_server(self, transport)
            .await
            .map_err(|err| McpServerError::Initialize(err.to_string()))
    }

    /// 为本次 `tools/call` 解析应写入 `Principal::McpClient` 的 `grant_id`。
    ///
    /// 安全保证：
    /// - 若会话通过 `bound_connection` 绑定了单一连接，且调用方显式传入了不同的目标连接，
    ///   无论处于 `PinnedGrant` 还是 `ClientDynamic` 模式，均严禁匹配或透传任何有效授权，
    ///   直接返回 `Uuid::nil()`（绝不命中任何有效 UUID v7 授权）交由 `Dispatcher` 第 3b 步拒绝并落审计；
    /// - 无论当前是否存在有效授权，均返回一个确定性的 `grant_id` 交由 `Dispatcher::invoke`
    ///   执行权威校验与审计留痕（绝不绕过 `Dispatcher`）。
    fn resolve_grant_for_call(
        &self,
        spec: Option<&CapabilitySpec>,
        target: Option<ConnectionRef>,
    ) -> Uuid {
        if let Some(bound) = self.config.bound_connection
            && target.is_some_and(|requested| requested != bound)
        {
            return Uuid::nil();
        }
        // 双重永久禁止守卫：若能力命中 MCP 扩展禁止清单（如 pty.* / terminal.*）但未在底层
        // `is_mcp_forbidden_capability` 中声明，则无论 PinnedGrant 还是 ClientDynamic 均强制降为
        // `Uuid::nil()`，确保经 `Dispatcher` 第 3b 步硬拒并落审计，绝不放行。
        if let Some(spec) = spec
            && is_mcp_permanently_forbidden(spec.id.as_str())
            && !is_mcp_forbidden_capability(&spec.id)
        {
            return Uuid::nil();
        }
        match self.config.grant_mode {
            McpGrantMode::PinnedGrant(grant_id) => grant_id,
            McpGrantMode::ClientDynamic { fallback_grant } => {
                let Some(spec) = spec else {
                    return fallback_grant;
                };
                if is_mcp_permanently_forbidden(spec.id.as_str()) {
                    return fallback_grant;
                }
                let active_grants = self
                    .dispatcher
                    .list_active_mcp_grants(Some(&self.config.client));
                select_best_grant_for_call(&active_grants, spec, target).unwrap_or(fallback_grant)
            }
        }
    }

    async fn execute_tool_call(&self, request: CallToolRequestParams) -> CallToolResult {
        let raw_name = request.name.as_ref();
        let capability_id = resolve_capability_id(&self.dispatcher, raw_name);
        let spec = self.dispatcher.get_capability_spec(&capability_id);
        let forbidden =
            is_mcp_permanently_forbidden(raw_name) || is_mcp_permanently_forbidden(&capability_id);

        let (target, params) = match extract_target_and_params(
            spec.as_ref(),
            request.arguments,
            self.config.bound_connection,
        ) {
            Ok(parsed) => parsed,
            Err(_) if forbidden => {
                // 对永久禁止能力即便客户端传入畸形 connection_id，也不绕过 Dispatcher，
                // 仍交由 Dispatcher 统一拒绝并落审计。
                (
                    self.config.bound_connection,
                    Value::Object(Default::default()),
                )
            }
            Err(message) => {
                return encode_error_result("invalid_params", &capability_id, &message);
            }
        };

        let grant_id = self.resolve_grant_for_call(spec.as_ref(), target);
        let timeout = spec
            .as_ref()
            .map_or(FALLBACK_INVOKE_TIMEOUT, |s| s.default_timeout);

        let invoke_req = InvokeRequest {
            principal: Principal::McpClient {
                client: self.config.client.clone(),
                grant: grant_id,
            },
            target,
            parent: None,
            timeout,
        };

        match self
            .dispatcher
            .invoke(&capability_id, params, invoke_req)
            .await
        {
            Ok(invoke_output) => encode_success_result(&capability_id, invoke_output),
            Err(dispatch_err) => encode_dispatch_error(&capability_id, &dispatch_err),
        }
    }
}

impl ServerHandler for OpskeelMcpServer {
    fn get_info(&self) -> ServerConfig {
        let capabilities = ServerCapabilities::builder().enable_tools().build();
        let mut config = ServerConfig::new(capabilities).with_server_info(Implementation::new(
            self.config.server_name.clone(),
            self.config.server_version.clone(),
        ));
        if let Some(ref instructions) = self.config.instructions {
            config = config.with_instructions(instructions.clone());
        }
        config
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let tools = self.visible_tools();
        // 明确宣告 ttl_ms = 0，避免新协议客户端缓存工具列表导致撤权后列表陈旧。
        Ok(ListToolsResult::with_all_items(tools).with_ttl_ms(0))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        self.visible_tools()
            .into_iter()
            .find(|tool| tool.name.as_ref() == name)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let result = self.execute_tool_call(request).await;
        Ok(CallToolResponse::Complete(result))
    }
}

/// 判断一条处于激活状态的 `McpGrantSummary` 是否应使 `spec` 出现在 `tools/list` 中。
fn grant_exposes_spec_in_list(
    grant: &McpGrantSummary,
    spec: &CapabilitySpec,
    bound_connection: Option<ConnectionRef>,
) -> bool {
    if !grant.active || is_mcp_permanently_forbidden(spec.id.as_str()) {
        return false;
    }

    if spec.effect == Effect::Read {
        let scope_ok = scope_allows_read(&grant.capabilities, &spec.id);
        let conn_ok = match bound_connection {
            Some(bound) => grant.connection.is_none() || grant.connection == Some(bound),
            None => true,
        };
        scope_ok && conn_ok
    } else {
        // 非只读能力（Write / Exec / Admin）必须具备包含非只读权限的显式单连接授权。
        let explicitly_granted = grant.includes_non_read
            && matches!(&grant.capabilities, McpCapabilityScope::Specific(ids) if ids.contains(&spec.id));
        let conn_ok = match bound_connection {
            Some(bound) => grant.connection == Some(bound),
            None => grant.connection.is_some(),
        };
        explicitly_granted && conn_ok
    }
}

fn scope_allows_read(scope: &McpCapabilityScope, cap_id: &CapabilityId) -> bool {
    match scope {
        McpCapabilityScope::ReadOnlyAll => true,
        McpCapabilityScope::Specific(ids) => ids.contains(cap_id),
    }
}

/// 在有效授权集合中以确定性优先级挑选最匹配 `(spec, target)` 的 `grant_id`。
///
/// 排序规则（从高到低）：
/// 1. 精细范围 `Specific` > `ReadOnlyAll`；
/// 2. 精确绑定单一目标连接 > 全局连接通配；
/// 3. 包含非只读权限（支持动态写能力如 `db.query` 在已授权连接上升级）> 纯只读；
/// 4. 创建时间与 `id` 升序保证完全确定性。
fn select_best_grant_for_call(
    active_grants: &[McpGrantSummary],
    spec: &CapabilitySpec,
    target: Option<ConnectionRef>,
) -> Option<Uuid> {
    let mut best: Option<((u8, u8, u8), Uuid)> = None;

    for grant in active_grants {
        if !grant.active {
            continue;
        }
        let allowed = if spec.effect == Effect::Read {
            let scope_ok = scope_allows_read(&grant.capabilities, &spec.id);
            let conn_ok = grant.connection.is_none() || grant.connection == target;
            scope_ok && conn_ok
        } else {
            let scope_ok = grant.includes_non_read
                && matches!(&grant.capabilities, McpCapabilityScope::Specific(ids) if ids.contains(&spec.id));
            let conn_ok = grant.connection.is_some() && grant.connection == target;
            scope_ok && conn_ok
        };
        if !allowed {
            continue;
        }

        let scope_rank = match grant.capabilities {
            McpCapabilityScope::Specific(_) => 1,
            McpCapabilityScope::ReadOnlyAll => 0,
        };
        let conn_rank = u8::from(grant.connection.is_some());
        let non_read_rank = u8::from(grant.includes_non_read);
        let score = (scope_rank, conn_rank, non_read_rank);

        let is_better = match best {
            None => true,
            Some((best_score, best_id)) => {
                score > best_score || (score == best_score && grant.id > best_id)
            }
        };
        if is_better {
            best = Some((score, grant.id));
        }
    }

    best.map(|(_, id)| id)
}

fn encode_success_result(capability: &str, invoke_output: InvokeOutput) -> CallToolResult {
    let mut payload = serde_json::Map::new();
    payload.insert(
        "invocation_id".to_owned(),
        Value::String(invoke_output.invocation_id.to_string()),
    );
    payload.insert("audit_seq".to_owned(), json!(invoke_output.audit_seq));
    payload.insert(
        "capability".to_owned(),
        Value::String(capability.to_owned()),
    );
    payload.insert("decision".to_owned(), json!(invoke_output.decision));
    payload.insert(
        "risk_level".to_owned(),
        json!(invoke_output.assessment.level()),
    );
    payload.insert("truncated".to_owned(), Value::Bool(invoke_output.truncated));
    if let Some(summary) = invoke_output.truncation_summary {
        payload.insert("truncation_summary".to_owned(), json!(summary));
    }
    payload.insert(
        "redaction_stats".to_owned(),
        json!(invoke_output.redaction_stats),
    );
    if let Some(notice) = invoke_output.notice {
        payload.insert("notice".to_owned(), Value::String(notice));
    }
    payload.insert("output".to_owned(), json!(invoke_output.output));

    CallToolResult::structured(Value::Object(payload))
}

fn encode_dispatch_error(capability: &str, err: &DispatchError) -> CallToolResult {
    let code = dispatch_error_code(err);
    // 所有 DispatchError::Display 均已在 Dispatcher 内部完成脱敏，绝不含凭据。
    encode_error_result(code, capability, &err.to_string())
}

fn encode_error_result(error_code: &str, capability: &str, message: &str) -> CallToolResult {
    CallToolResult::structured_error(json!({
        "error_code": error_code,
        "capability": capability,
        "message": message,
    }))
}

fn dispatch_error_code(err: &DispatchError) -> &'static str {
    match err {
        DispatchError::UnknownCapability { .. } => "unknown_capability",
        DispatchError::InvalidParams { .. } => "invalid_params",
        DispatchError::TargetNotFound { .. } => "target_not_found",
        DispatchError::TargetResolutionFailed { .. } => "target_resolution_failed",
        DispatchError::McpUnauthorized { .. } => "mcp_unauthorized",
        DispatchError::Denied { .. } => "policy_denied",
        DispatchError::ApprovalDenied { .. } => "approval_denied",
        DispatchError::ApprovalExpired { .. } => "approval_expired",
        DispatchError::DesktopOffline { .. } => "desktop_offline",
        DispatchError::ApprovalVerificationFailed { .. } => "approval_verification_failed",
        DispatchError::Execution(_) => "execution_error",
        DispatchError::AuditFailure { .. } => "audit_failure",
        _ => "dispatch_error",
    }
}

#[cfg(test)]
mod tests {
    use opskeel_dispatch::DispatcherConfig;

    use super::*;

    #[tokio::test]
    async fn rejects_empty_client_name() {
        let dispatcher = Arc::new(
            Dispatcher::open_in_memory(DispatcherConfig::default())
                .await
                .unwrap(),
        );
        assert!(matches!(
            OpskeelMcpServer::new_read_only(Arc::clone(&dispatcher), "   "),
            Err(McpServerError::EmptyClientName)
        ));
        assert!(matches!(
            OpskeelMcpServer::with_pinned_grant(dispatcher, "", Uuid::now_v7()),
            Err(McpServerError::EmptyClientName)
        ));
    }

    #[tokio::test]
    async fn server_info_declares_tools_only_without_resources_or_prompts() {
        let dispatcher = Arc::new(
            Dispatcher::open_in_memory(DispatcherConfig::default())
                .await
                .unwrap(),
        );
        let (server, _grant) = OpskeelMcpServer::new_read_only(dispatcher, "claude-code").unwrap();
        let info = server.get_info();
        assert_eq!(info.server_info.name, "opskeel-mcp");
        assert!(info.capabilities.tools.is_some());
        assert!(info.capabilities.resources.is_none());
        assert!(info.capabilities.prompts.is_none());
        assert!(info.instructions.is_some());
    }

    #[tokio::test]
    async fn default_mvp_readonly_exposes_exact_10_read_tools_and_hides_writes_and_meta() {
        let dispatcher = Arc::new(
            Dispatcher::open_in_memory(DispatcherConfig::default())
                .await
                .unwrap(),
        );
        let (server, _grant) = OpskeelMcpServer::new_read_only(dispatcher, "claude-code").unwrap();
        let tools = server.visible_tools();
        let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
        assert_eq!(
            names,
            vec![
                "db_explain",
                "db_export",
                "db_list_connections",
                "db_query",
                "db_schema",
                "redis_get",
                "redis_scan",
                "sftp_list",
                "sftp_read",
                "ssh_tail_log",
            ],
            "MvpFull 默认只读模式必须精确暴露全部 10 项 Effect::Read 能力"
        );
        for tool in &tools {
            let ann = tool.annotations.as_ref().expect("必须设置 ToolAnnotations");
            assert_eq!(ann.read_only_hint, Some(true));
            assert_eq!(ann.destructive_hint, Some(false));
        }
        for hidden in [
            "db_edit_rows",
            "db_import",
            "redis_command",
            "ssh_exec",
            "sftp_write",
            "meta_audit_search",
            "session_pty_open",
            "ssh_tunnel_open",
            "pty_write",
        ] {
            assert!(
                server.get_tool(hidden).is_none(),
                "默认只读模式绝不暴露 {hidden}"
            );
        }
    }
}
