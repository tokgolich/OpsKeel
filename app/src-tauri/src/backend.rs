//! 桌面端核心适配服务 [`DesktopBackend`]（封装 `opskeel-dispatch`、`opskeel-agent`、`opskeel-mcp`、
//! `DesktopApproverHandle` 与安全约束）。
//!
//! 架构红线（决策 #23）：
//! - 本模块仅直接依赖 `opskeel-core`、`opskeel-dispatch` 及托管同级入口 `opskeel-agent` / `opskeel-mcp`，
//!   绝不直接依赖 `opskeel-caps`、`opskeel-conn` 或 `opskeel-vault`；
//! - 全部人工业务调用固定注入 `Principal::Human { device }`，忽略并拒绝前端传入环境或主体；
//! - 启动时注册 `DesktopApproverHandle` 并监听新入队审批与会话安全告警，通过轻量回调通知前端；
//! - 退出时显式中止所有运行中 Agent、关闭受控会话、断开审批句柄并关闭连接池、Vault 与审计存储。

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use opskeel_core::{ConnectionRef, InvokeRequest, Principal, Uuid, Value};
use opskeel_dispatch::{
    ApprovalAction, CAP_META_AUDIT_SEARCH, DEFAULT_AUDIT_SEARCH_TIMEOUT, DesktopApproverHandle,
    Dispatcher, DispatcherConfig, EnvironmentChangeItem, EnvironmentChangePlan, McpGrantSummary,
    NewConnection, OffsetDateTime, SecretString, SessionAlert, UpdateConnection,
    default_ssh_config_path, format_ts, preview_ssh_import_environments,
};
use tokio::sync::{Mutex as AsyncMutex, oneshot};
use tokio::task::JoinHandle;

use crate::agent_store::AgentStore;
use crate::dto::{
    ActiveWorkloadDto, AgentRunEventDto, AgentRunFinishedDto, ApprovalChangedEvent,
    ApprovalDecisionInput, ApprovalDetailDto, ApprovalSummaryDto, AuditChainStatusDto,
    AuditSearchInput, AuditSearchResponseDto, BatchSetEnvironmentInput, CapabilityDescriptorDto,
    ConnectionDetailDto, CreateConnectionInput, DeleteConnectionSecretInput, GrantMcpReadOnlyInput,
    ImportSshEntriesInput, InvokeCapabilityInput, InvokeCapabilityResponse, ListMcpGrantsInput,
    McpOverviewDto, PendingApprovalsSnapshotDto, PreviewEnvironmentChangesInput,
    PtyEventPayloadDto, ResolveApprovalInput, ResolvedApprovalRecordDto, RuntimeStatusDto,
    SetConnectionEnvironmentInput, SetConnectionSecretInput, SshConfigPreviewInput,
    SshConfigPreviewResponse, StreamEventPayloadDto, UpdateConnectionInput,
};
use crate::error::AppError;

/// 默认离散能力调用超时（30 秒）。
const DEFAULT_INVOKE_TIMEOUT_MS: u64 = 30_000;
/// 允许前端请求的最大调用超时上限（10 分钟，防止无界挂起）。
const MAX_INVOKE_TIMEOUT_MS: u64 = 10 * 60 * 1_000;
/// 会话内已处理审批记录最大缓存条数。
const MAX_RESOLVED_HISTORY: usize = 256;

/// 审批队列变更轻量事件回调（仅传递编号与版本号，绝不携带原文）。
pub type ApprovalEventSink = Arc<dyn Fn(ApprovalChangedEvent) + Send + Sync>;
/// PTY 会话实时输出/冻结/关闭事件回调。
pub type PtyEventSink = Arc<dyn Fn(PtyEventPayloadDto) + Send + Sync>;
/// 实时日志流事件回调。
pub type StreamEventSink = Arc<dyn Fn(StreamEventPayloadDto) + Send + Sync>;
/// 全局受控会话安全告警回调（如 PTY 录像故障冻结终止）。
pub type SessionAlertSink = Arc<dyn Fn(SessionAlert) + Send + Sync>;
/// 内置 Agent 实时步骤事件回调。
pub type AgentEventSink = Arc<dyn Fn(AgentRunEventDto) + Send + Sync>;
/// 内置 Agent 任务结束事件回调。
pub type AgentFinishedSink = Arc<dyn Fn(AgentRunFinishedDto) + Send + Sync>;

/// 桌面端实时推送回调集合（解耦 Tauri `AppHandle` 以便无头 Rust 集成测试完整覆盖）。
#[derive(Clone, Default)]
pub struct DesktopEventSinks {
    pub approval: Option<ApprovalEventSink>,
    pub pty_event: Option<PtyEventSink>,
    pub stream_event: Option<StreamEventSink>,
    pub session_alert: Option<SessionAlertSink>,
    pub agent_event: Option<AgentEventSink>,
    pub agent_finished: Option<AgentFinishedSink>,
}

struct ApproverRuntime {
    shutdown_tx: Option<oneshot::Sender<()>>,
    watcher_task: Option<JoinHandle<()>>,
    alert_shutdown_tx: Option<oneshot::Sender<()>>,
    alert_watcher_task: Option<JoinHandle<()>>,
}

/// OpsKeel 桌面端业务适配服务与 Tauri 托管状态。
pub struct DesktopBackend {
    pub(crate) dispatcher: Arc<Dispatcher>,
    device_id: String,
    secret_storage_mode: String,
    approval_version: Arc<AtomicU64>,
    resolved_history: Mutex<VecDeque<ResolvedApprovalRecordDto>>,
    approver_runtime: AsyncMutex<ApproverRuntime>,
    pub(crate) agent_store: Arc<AgentStore>,
    pub(crate) sinks: DesktopEventSinks,
    background_tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl DesktopBackend {
    /// 打开生产持久化本地 SQLite 连接库（绑定系统钥匙串）与审计库，并自动注册桌面审批在线句柄。
    pub async fn open(
        vault_db_path: impl AsRef<Path>,
        audit_db_path: impl AsRef<Path>,
        device_id: impl Into<String>,
        config: DispatcherConfig,
        event_sink: Option<ApprovalEventSink>,
    ) -> Result<Self, AppError> {
        let sinks = DesktopEventSinks {
            approval: event_sink,
            ..DesktopEventSinks::default()
        };
        Self::open_with_sinks(vault_db_path, audit_db_path, device_id, config, sinks).await
    }

    /// 打开生产持久化后端并挂载全量实时事件推送回调。
    pub async fn open_with_sinks(
        vault_db_path: impl AsRef<Path>,
        audit_db_path: impl AsRef<Path>,
        device_id: impl Into<String>,
        config: DispatcherConfig,
        sinks: DesktopEventSinks,
    ) -> Result<Self, AppError> {
        let providers_path = providers_path_for_vault(vault_db_path.as_ref());
        let dispatcher = Dispatcher::open(vault_db_path, audit_db_path, config).await?;
        Ok(Self::from_dispatcher_with_sinks(
            Arc::new(dispatcher),
            device_id,
            "keyring",
            Some(providers_path),
            false,
            sinks,
        ))
    }

    /// 打开持久化 SQLite 元数据/审计库 + 内存凭据存储（适用于无桌面钥匙串的本地调试与集成测试）。
    pub async fn open_with_memory_secrets(
        vault_db_path: impl AsRef<Path>,
        audit_db_path: impl AsRef<Path>,
        device_id: impl Into<String>,
        config: DispatcherConfig,
        event_sink: Option<ApprovalEventSink>,
    ) -> Result<Self, AppError> {
        let sinks = DesktopEventSinks {
            approval: event_sink,
            ..DesktopEventSinks::default()
        };
        Self::open_with_memory_secrets_and_sinks(
            vault_db_path,
            audit_db_path,
            device_id,
            config,
            sinks,
        )
        .await
    }

    /// 打开持久化元数据/审计库 + 内存凭据存储并挂载全量实时事件推送回调。
    pub async fn open_with_memory_secrets_and_sinks(
        vault_db_path: impl AsRef<Path>,
        audit_db_path: impl AsRef<Path>,
        device_id: impl Into<String>,
        config: DispatcherConfig,
        sinks: DesktopEventSinks,
    ) -> Result<Self, AppError> {
        let providers_path = providers_path_for_vault(vault_db_path.as_ref());
        let dispatcher =
            Dispatcher::open_with_memory_secrets(vault_db_path, audit_db_path, config).await?;
        Ok(Self::from_dispatcher_with_sinks(
            Arc::new(dispatcher),
            device_id,
            "memory",
            Some(providers_path),
            true,
            sinks,
        ))
    }

    /// 打开纯内存存储后端（专用于测试与沙箱联调）。
    pub async fn open_in_memory(
        device_id: impl Into<String>,
        config: DispatcherConfig,
        event_sink: Option<ApprovalEventSink>,
    ) -> Result<Self, AppError> {
        let sinks = DesktopEventSinks {
            approval: event_sink,
            ..DesktopEventSinks::default()
        };
        let dispatcher = Dispatcher::open_in_memory(config).await?;
        Ok(Self::from_dispatcher_with_sinks(
            Arc::new(dispatcher),
            device_id,
            "memory",
            None,
            true,
            sinks,
        ))
    }

    /// 基于已装配的 [`Dispatcher`] 构建桌面适配服务，并立即注册 [`DesktopApproverHandle`]。
    pub fn from_dispatcher(
        dispatcher: Arc<Dispatcher>,
        device_id: impl Into<String>,
        secret_storage_mode: impl Into<String>,
        event_sink: Option<ApprovalEventSink>,
    ) -> Self {
        let mode = secret_storage_mode.into();
        let use_memory = mode != "keyring";
        let sinks = DesktopEventSinks {
            approval: event_sink,
            ..DesktopEventSinks::default()
        };
        Self::from_dispatcher_with_sinks(dispatcher, device_id, mode, None, use_memory, sinks)
    }

    /// 基于已装配的 [`Dispatcher`] 与全量事件回调构建桌面适配服务。
    pub fn from_dispatcher_with_sinks(
        dispatcher: Arc<Dispatcher>,
        device_id: impl Into<String>,
        secret_storage_mode: impl Into<String>,
        providers_path: Option<PathBuf>,
        use_memory_secrets: bool,
        sinks: DesktopEventSinks,
    ) -> Self {
        let device_id = normalize_device_id(device_id.into());
        let approval_version = Arc::new(AtomicU64::new(1));
        let handle = dispatcher.register_desktop_approver();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let watcher_task = spawn_approver_watcher(
            handle,
            Arc::clone(&approval_version),
            sinks.approval.clone(),
            shutdown_rx,
        );

        let alert_rx = dispatcher.sessions().subscribe_alerts();
        let (alert_shutdown_tx, alert_shutdown_rx) = oneshot::channel();
        let alert_watcher_task =
            spawn_session_alert_watcher(alert_rx, sinks.session_alert.clone(), alert_shutdown_rx);

        let agent_store = Arc::new(AgentStore::new(providers_path, use_memory_secrets));

        // 幂等注册桌面端人工专用脱敏摘录审计能力（`session.*` 前缀，对 MCP 与内置 Agent 均永久不可见且禁止授权）。
        crate::backend_sessions::register_desktop_sanitize_capability(&dispatcher);

        Self {
            dispatcher,
            device_id,
            secret_storage_mode: secret_storage_mode.into(),
            approval_version,
            resolved_history: Mutex::new(VecDeque::new()),
            approver_runtime: AsyncMutex::new(ApproverRuntime {
                shutdown_tx: Some(shutdown_tx),
                watcher_task: Some(watcher_task),
                alert_shutdown_tx: Some(alert_shutdown_tx),
                alert_watcher_task: Some(alert_watcher_task),
            }),
            agent_store,
            sinks,
            background_tasks: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn register_background_task(&self, handle: JoinHandle<()>) {
        let mut guard = self
            .background_tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(|h| !h.is_finished());
        guard.push(handle);
    }

    /// 访问底层 [`Dispatcher`]（供 Rust 集成测试模拟外部 MCP 主体同库协作验证）。
    pub fn dispatcher(&self) -> &Arc<Dispatcher> {
        &self.dispatcher
    }

    /// 当前桌面端固定使用的人工主体。
    pub fn human_principal(&self) -> Principal {
        Principal::Human {
            device: self.device_id.clone(),
        }
    }

    /// 获取桌面端运行时状态、已注册能力列表与审批在线状态。
    pub fn runtime_status(&self) -> RuntimeStatusDto {
        let capabilities = self
            .dispatcher
            .list_capabilities()
            .into_iter()
            .map(CapabilityDescriptorDto::from)
            .collect();
        let pending_approval_count = self.dispatcher.pending_approval_count();
        let active_agent_run_count = self.agent_store.active_run_count();
        let mut blocking_reasons = Vec::new();
        if pending_approval_count > 0 {
            blocking_reasons.push(format!("有 {pending_approval_count} 条待处理操作审批"));
        }
        if active_agent_run_count > 0 {
            blocking_reasons.push(format!(
                "有 {active_agent_run_count} 个运行中的内置 Agent 任务"
            ));
        }
        let active_workload = ActiveWorkloadDto {
            pending_approval_count,
            active_agent_run_count,
            total_blocking_count: pending_approval_count + active_agent_run_count,
            blocking_reasons,
            ..ActiveWorkloadDto::default()
        };
        RuntimeStatusDto {
            device_id: self.device_id.clone(),
            desktop_approver_online: self.dispatcher.is_desktop_approver_online(),
            pending_approval_count,
            secret_storage_mode: self.secret_storage_mode.clone(),
            capabilities,
            active_workload,
        }
    }

    // ------------------------------------------------------------------ 统一能力调用

    /// 统一能力调用入口：固定以 `Principal::Human { device }` 走 `Dispatcher::invoke`，
    /// 绝不采信前端传入的环境标签；审计写失败返回 `audit_blocked: true` 阻断错误。
    pub async fn invoke_capability(
        &self,
        input: InvokeCapabilityInput,
    ) -> Result<InvokeCapabilityResponse, AppError> {
        let cap_id = input.capability_id.trim();
        if cap_id.is_empty() {
            return Err(AppError::invalid_input("capabilityId 不能为空"));
        }

        let target = input
            .target_id
            .as_deref()
            .map(parse_connection_ref)
            .transpose()?;

        let timeout_ms = match input.timeout_ms {
            Some(0) => return Err(AppError::invalid_input("timeoutMs 必须大于 0")),
            Some(ms) => ms.min(MAX_INVOKE_TIMEOUT_MS),
            None => DEFAULT_INVOKE_TIMEOUT_MS,
        };

        let request = InvokeRequest {
            principal: self.human_principal(),
            target,
            parent: None,
            timeout: Duration::from_millis(timeout_ms),
        };

        let out = self
            .dispatcher
            .invoke(cap_id, input.params, request)
            .await
            .map_err(AppError::from)?;

        let result_kind = out.output.kind();
        Ok(InvokeCapabilityResponse {
            invocation_id: out.invocation_id.to_string(),
            result_kind,
            output: out.output,
            truncated: out.truncated,
            truncation_summary: out.truncation_summary,
            redaction_stats: out.redaction_stats,
            audit_seq: out.audit_seq,
            notice: out.notice,
            decision: out.decision,
            risk_level: out.assessment.level(),
            risk_reasons: out.assessment.reasons().to_vec(),
        })
    }

    // ------------------------------------------------------------------ 连接与凭据管理

    /// 列出全部连接非敏感详情与摘要（绝不含明文凭据）。
    pub async fn list_connections(&self) -> Result<Vec<ConnectionDetailDto>, AppError> {
        let records = self.dispatcher.list_connections().await?;
        Ok(records.into_iter().map(ConnectionDetailDto::from).collect())
    }

    /// 获取单个连接非敏感详情（绝不含明文凭据）。
    pub async fn get_connection(
        &self,
        connection_id: &str,
    ) -> Result<ConnectionDetailDto, AppError> {
        let conn = parse_connection_ref(connection_id)?;
        let record = self.dispatcher.get_connection(conn).await?;
        Ok(ConnectionDetailDto::from(record))
    }

    /// 新建连接（固定以 `Environment::Unknown` 入库，可选安全写入主密码至系统钥匙串）。
    pub async fn create_connection(
        &self,
        input: CreateConnectionInput,
    ) -> Result<ConnectionDetailDto, AppError> {
        let new_conn = NewConnection {
            name: input.name,
            kind: input.kind,
            host: input.host,
            port: input.port,
            database: input.database,
            username: input.username,
            file_path: input.file_path,
            ssh_options: input.ssh_options,
        };
        let secret = input
            .password
            .filter(|raw| !raw.is_empty())
            .map(SecretString::new);
        let record = self
            .dispatcher
            .create_connection(new_conn, secret.as_ref())
            .await?;
        Ok(ConnectionDetailDto::from(record))
    }

    /// 更新连接非敏感元数据（不含环境标签与凭据）。
    pub async fn update_connection(
        &self,
        input: UpdateConnectionInput,
    ) -> Result<ConnectionDetailDto, AppError> {
        let conn = parse_connection_ref(&input.connection_id)?;
        let patch = UpdateConnection {
            name: input.name,
            host: input.host,
            port: input.port,
            database: input.database,
            username: input.username,
            file_path: input.file_path,
            ssh_options: input.ssh_options,
        };
        let record = self.dispatcher.update_connection(conn, patch).await?;
        Ok(ConnectionDetailDto::from(record))
    }

    /// 删除连接（同时清理钥匙串凭据、连接池及关联 MCP / 无人值守授权）。
    pub async fn delete_connection(&self, connection_id: &str) -> Result<bool, AppError> {
        let conn = parse_connection_ref(connection_id)?;
        Ok(self.dispatcher.delete_connection(conn).await?)
    }

    /// 安全写入凭据至系统钥匙串（绝不回传明文，仅返回更新后的非敏感元数据）。
    pub async fn set_connection_secret(
        &self,
        input: SetConnectionSecretInput,
    ) -> Result<ConnectionDetailDto, AppError> {
        let conn = parse_connection_ref(&input.connection_id)?;
        if input.secret.is_empty() {
            return Err(AppError::invalid_input(
                "凭据内容不能为空；如需清除请使用删除凭据",
            ));
        }
        let secret = SecretString::new(input.secret);
        let record = self
            .dispatcher
            .set_connection_secret(conn, input.kind, &secret)
            .await?;
        Ok(ConnectionDetailDto::from(record))
    }

    /// 从系统钥匙串删除指定槽位凭据。
    pub async fn delete_connection_secret(
        &self,
        input: DeleteConnectionSecretInput,
    ) -> Result<ConnectionDetailDto, AppError> {
        let conn = parse_connection_ref(&input.connection_id)?;
        let record = self
            .dispatcher
            .delete_connection_secret(conn, input.kind)
            .await?;
        Ok(ConnectionDetailDto::from(record))
    }

    /// 预演环境标签变更清单（仅人工主体，供前端二次确认弹窗展示降级影响）。
    pub async fn preview_environment_changes(
        &self,
        input: PreviewEnvironmentChangesInput,
    ) -> Result<EnvironmentChangePlan, AppError> {
        if input.updates.is_empty() {
            return Err(AppError::invalid_input("待变更的连接列表不能为空"));
        }
        let mut updates = Vec::with_capacity(input.updates.len());
        for entry in &input.updates {
            updates.push((parse_connection_ref(&entry.connection_id)?, entry.target));
        }
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .preview_environment_changes(&principal, &updates)
            .await?)
    }

    /// 人工修改单条连接环境标签并返回变更明细（写审计 `meta.set_environment`）。
    pub async fn set_connection_environment(
        &self,
        input: SetConnectionEnvironmentInput,
    ) -> Result<EnvironmentChangeItem, AppError> {
        let conn = parse_connection_ref(&input.connection_id)?;
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .set_connection_environment(&principal, conn, input.target)
            .await?)
    }

    /// 人工批量修改连接环境标签并返回变更清单（写审计 `meta.set_environment`）。
    pub async fn batch_set_connection_environment(
        &self,
        input: BatchSetEnvironmentInput,
    ) -> Result<EnvironmentChangePlan, AppError> {
        if input.updates.is_empty() {
            return Err(AppError::invalid_input("待批量变更的连接列表不能为空"));
        }
        let mut updates = Vec::with_capacity(input.updates.len());
        for entry in &input.updates {
            updates.push((parse_connection_ref(&entry.connection_id)?, entry.target));
        }
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .batch_set_connection_environment(&principal, &updates)
            .await?)
    }

    /// 只读解析 `~/.ssh/config` 并返回导入预览（绝不读取任何私钥正文）。
    pub fn preview_ssh_config_import(
        &self,
        input: SshConfigPreviewInput,
    ) -> Result<SshConfigPreviewResponse, AppError> {
        let resolved = match input
            .path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(p) => std::path::PathBuf::from(p),
            None => default_ssh_config_path().ok_or_else(|| {
                AppError::invalid_input("无法定位当前用户默认 ~/.ssh/config 路径")
            })?,
        };
        let parsed = self.dispatcher.parse_ssh_config_file(&resolved)?;
        let items = preview_ssh_import_environments(&parsed.entries, &input.rules);
        Ok(SshConfigPreviewResponse {
            resolved_path: resolved.to_string_lossy().into_owned(),
            items,
            skipped_patterns: parsed.skipped_patterns,
            warnings: parsed.warnings,
        })
    }

    /// 批量导入已确认的 SSH 条目（全部默认 `Environment::Unknown`）。
    pub async fn import_ssh_entries(
        &self,
        input: ImportSshEntriesInput,
    ) -> Result<Vec<ConnectionDetailDto>, AppError> {
        if input.entries.is_empty() {
            return Err(AppError::invalid_input("请至少选择一条 SSH 主机进行导入"));
        }
        let created = self.dispatcher.import_ssh_entries(&input.entries).await?;
        Ok(created.into_iter().map(ConnectionDetailDto::from).collect())
    }

    // ------------------------------------------------------------------ 审批队列

    /// 列出待审批快照（列表仅返回摘要，不含 `exact_payload`，附带后端计算的 `remaining_ms`）。
    pub fn list_pending_approvals(&self) -> PendingApprovalsSnapshotDto {
        let mut items: Vec<ApprovalSummaryDto> = self
            .dispatcher
            .pending_approvals()
            .iter()
            .map(ApprovalSummaryDto::from_request)
            .collect();
        items.sort_by(|a, b| a.invocation_id.cmp(&b.invocation_id));
        PendingApprovalsSnapshotDto {
            version: self.approval_version.load(Ordering::Acquire),
            desktop_online: self.dispatcher.is_desktop_approver_online(),
            items,
        }
    }

    /// 按 `invocation_id` 获取单条待审批完整详情（含 `exact_payload`、`params_hash` 与预览）。
    pub fn get_approval_detail(&self, invocation_id: &str) -> Result<ApprovalDetailDto, AppError> {
        let id = parse_uuid(invocation_id, "invocationId")?;
        let found = self
            .dispatcher
            .pending_approvals()
            .into_iter()
            .find(|req| req.invocation_id == id)
            .ok_or_else(|| {
                AppError::new(
                    "APPROVAL_NOT_FOUND",
                    "未找到对应的待审批请求，可能已超时或已处理",
                    false,
                )
            })?;
        Ok(ApprovalDetailDto::from_request(&found))
    }

    /// 提交人工审批决定（批准 / 拒绝 / 拒绝并说明原因；后端校验 `params_hash` 与生产 L3 连接名）。
    pub fn resolve_approval(
        &self,
        input: ResolveApprovalInput,
    ) -> Result<ResolvedApprovalRecordDto, AppError> {
        let id = parse_uuid(&input.invocation_id, "invocationId")?;
        let approver = self.human_principal().label();

        // 在解析前抓取只读摘要用于记录已处理历史（不含原文或凭据）
        let snapshot = self
            .dispatcher
            .pending_approvals()
            .into_iter()
            .find(|req| req.invocation_id == id);

        let action = match input.decision {
            ApprovalDecisionInput::Approve => {
                let raw_hash = input.params_hash.as_deref().ok_or_else(|| {
                    AppError::invalid_input("批准操作必须携带待审批卡片对应的 paramsHash")
                })?;
                let params_hash = parse_hex32(raw_hash)?;
                ApprovalAction::Approve {
                    approver: approver.clone(),
                    params_hash,
                    confirmed_connection_name: input.confirmed_connection_name,
                }
            }
            ApprovalDecisionInput::Deny => ApprovalAction::Deny {
                approver: approver.clone(),
            },
            ApprovalDecisionInput::DenyWithReason => {
                let reason = input
                    .reason
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| AppError::invalid_input("拒绝并说明原因时必须填写非空原因"))?
                    .to_owned();
                ApprovalAction::DenyWithReason {
                    approver: approver.clone(),
                    reason,
                }
            }
        };

        self.dispatcher.resolve_approval(id, action)?;
        self.approval_version.fetch_add(1, Ordering::AcqRel);

        let now = OffsetDateTime::now_utc();
        let resolved_at = format_ts(now).unwrap_or_else(|_| now.unix_timestamp().to_string());
        let record = ResolvedApprovalRecordDto {
            invocation_id: id.to_string(),
            capability: snapshot
                .as_ref()
                .map(|s| s.capability.as_str().to_owned())
                .unwrap_or_default(),
            connection_name: snapshot
                .as_ref()
                .map(|s| s.connection_name.clone())
                .unwrap_or_default(),
            environment: snapshot
                .as_ref()
                .map(|s| s.environment)
                .unwrap_or(opskeel_core::Environment::Unknown),
            risk_level: snapshot
                .as_ref()
                .map(|s| s.assessment.level())
                .unwrap_or(opskeel_core::RiskLevel::L2),
            principal_label: snapshot
                .as_ref()
                .map(|s| s.principal.label())
                .unwrap_or_default(),
            decision: input.decision,
            approver,
            reason: input
                .reason
                .map(|r| r.trim().to_owned())
                .filter(|r| !r.is_empty()),
            resolved_at,
        };

        let mut history = self
            .resolved_history
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        history.push_front(record.clone());
        while history.len() > MAX_RESOLVED_HISTORY {
            history.pop_back();
        }

        Ok(record)
    }

    /// 列出本次会话内人工已处理的审批记录摘要（不含原文与凭据）。
    pub fn list_resolved_approvals(&self) -> Vec<ResolvedApprovalRecordDto> {
        let history = self
            .resolved_history
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        history.iter().cloned().collect()
    }

    // ------------------------------------------------------------------ 审计日志与链校验

    /// 经由统一 `Dispatcher` 调度内置 `meta.audit_search` 能力执行分页检索。
    pub async fn search_audit(
        &self,
        input: AuditSearchInput,
    ) -> Result<AuditSearchResponseDto, AppError> {
        let mut params = serde_json::Map::new();
        if let Some(since) = trim_non_empty(input.since) {
            params.insert("since".to_owned(), Value::String(since));
        }
        if let Some(until) = trim_non_empty(input.until) {
            params.insert("until".to_owned(), Value::String(until));
        }
        if let Some(session_id) = trim_non_empty(input.session_id) {
            params.insert("session_id".to_owned(), Value::String(session_id));
        }
        if let Some(principal_kind) = trim_non_empty(input.principal_kind) {
            params.insert("principal_kind".to_owned(), Value::String(principal_kind));
        }
        if let Some(capability) = trim_non_empty(input.capability) {
            params.insert("capability".to_owned(), Value::String(capability));
        }
        if let Some(decision) = input.decision {
            params.insert(
                "decision".to_owned(),
                serde_json::to_value(decision)
                    .map_err(|e| AppError::invalid_input(format!("decision 序列化失败：{e}")))?,
            );
        }
        if let Some(before_seq) = input.before_seq {
            params.insert("before_seq".to_owned(), Value::Number(before_seq.into()));
        }
        if let Some(limit) = input.limit {
            params.insert("limit".to_owned(), Value::Number(limit.into()));
        }

        let request = InvokeRequest {
            principal: self.human_principal(),
            target: None,
            parent: None,
            timeout: DEFAULT_AUDIT_SEARCH_TIMEOUT,
        };
        let invoke_out = self
            .dispatcher
            .invoke(CAP_META_AUDIT_SEARCH, Value::Object(params), request)
            .await
            .map_err(AppError::from)?;

        let json_val = match invoke_out.output.body {
            opskeel_core::OutputBody::Json { value } => value,
            _ => {
                return Err(AppError::new(
                    "AUDIT_UNAVAILABLE",
                    "审计检索返回了非预期的输出结构",
                    true,
                ));
            }
        };

        #[derive(serde::Deserialize)]
        struct RawAuditSearchPage {
            records: Vec<opskeel_dispatch::AuditRecordView>,
            next_cursor: Option<i64>,
            count: usize,
        }

        let parsed: RawAuditSearchPage = serde_json::from_value(json_val).map_err(|e| {
            AppError::new(
                "AUDIT_UNAVAILABLE",
                format!("解析审计检索响应失败：{e}"),
                true,
            )
        })?;

        Ok(AuditSearchResponseDto {
            records: parsed.records,
            next_cursor: parsed.next_cursor,
            count: parsed.count,
            search_invocation_id: invoke_out.invocation_id.to_string(),
        })
    }

    /// 执行真实审计日志哈希链完整性校验。
    pub async fn verify_audit_chain(&self) -> Result<AuditChainStatusDto, AppError> {
        let verification = self.dispatcher.verify_audit_chain().await?;
        Ok(AuditChainStatusDto::from(verification))
    }

    // ------------------------------------------------------------------ MCP 客户端授权

    /// 列出 MCP 客户端授权及默认可见只读能力目录。
    pub fn list_mcp_grants(&self, input: ListMcpGrantsInput) -> McpOverviewDto {
        let client = input
            .client
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let grants = if input.active_only {
            self.dispatcher.list_active_mcp_grants(client)
        } else {
            self.dispatcher.list_mcp_grants(client)
        };
        let visible_capabilities = self
            .dispatcher
            .mcp_visible_capabilities(client.unwrap_or("__default_readonly__"), None)
            .into_iter()
            .map(CapabilityDescriptorDto::from)
            .collect();

        let all_capabilities = self.build_mcp_capability_catalog();

        McpOverviewDto {
            grants,
            visible_capabilities,
            all_capabilities,
            desktop_approver_online: self.dispatcher.is_desktop_approver_online(),
        }
    }

    /// 创建外部 MCP 客户端只读授权（支持绑定单一连接或跨连接只读，绝不含写能力）。
    pub async fn grant_mcp_read_only(
        &self,
        input: GrantMcpReadOnlyInput,
    ) -> Result<McpGrantSummary, AppError> {
        let conn = match input
            .connection_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw_id) => {
                let conn_ref = parse_connection_ref(raw_id)?;
                // 确认连接真实存在，避免颁发指向不存在目标的无效授权
                let _ = self.dispatcher.get_connection(conn_ref).await?;
                Some(conn_ref)
            }
            None => None,
        };

        let expires_at = match input.expires_in_minutes {
            Some(0) => return Err(AppError::invalid_input("有效期分钟数必须大于 0")),
            Some(mins) => {
                let secs = i64::try_from(mins.saturating_mul(60))
                    .map_err(|_| AppError::invalid_input("有效期超出允许范围"))?;
                Some(OffsetDateTime::now_utc() + time::Duration::seconds(secs))
            }
            None => None,
        };

        let note = trim_non_empty(input.note);
        Ok(self
            .dispatcher
            .grant_mcp_read_only(input.client, conn, expires_at, note)?)
    }

    /// 一键即时撤销单条 MCP 授权（零宽限期）。
    pub fn revoke_mcp_grant(&self, grant_id: &str) -> Result<bool, AppError> {
        let id = parse_uuid(grant_id, "grantId")?;
        Ok(self.dispatcher.revoke_mcp_grant(id))
    }

    /// 一键即时撤销指定 MCP 客户端的全部授权。
    pub fn revoke_mcp_client(&self, client: &str) -> Result<usize, AppError> {
        let trimmed = client.trim();
        if trimmed.is_empty() {
            return Err(AppError::invalid_input("client 不能为空"));
        }
        Ok(self.dispatcher.revoke_mcp_client(trimmed))
    }

    // ------------------------------------------------------------------ 退出清理

    /// 安全退出清理：先中止运行中 Agent、断开审批与告警监听器、释放后台事件转发任务，
    /// 再由 `Dispatcher::shutdown()` 确定性回滚事务/封口录像/回收转发端口并关闭存储。
    pub async fn shutdown(&self) {
        self.agent_store.shutdown_all().await;

        let (task, alert_task) = {
            let mut guard = self.approver_runtime.lock().await;
            if let Some(tx) = guard.shutdown_tx.take() {
                let _ = tx.send(());
            }
            if let Some(tx) = guard.alert_shutdown_tx.take() {
                let _ = tx.send(());
            }
            (guard.watcher_task.take(), guard.alert_watcher_task.take())
        };
        if let Some(handle) = task {
            let _ = handle.await;
        }
        if let Some(handle) = alert_task {
            let _ = handle.await;
        }

        self.dispatcher.shutdown().await;

        let bg_tasks: Vec<JoinHandle<()>> = {
            let mut guard = self
                .background_tasks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *guard)
        };
        for h in bg_tasks {
            h.abort();
        }
    }
}

impl Drop for DesktopBackend {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.approver_runtime.try_lock() {
            if let Some(tx) = guard.shutdown_tx.take() {
                let _ = tx.send(());
            }
            if let Some(tx) = guard.alert_shutdown_tx.take() {
                let _ = tx.send(());
            }
        }
    }
}

fn providers_path_for_vault(vault_path: &Path) -> PathBuf {
    vault_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("agent-providers.json")
}

fn spawn_session_alert_watcher(
    mut rx: tokio::sync::broadcast::Receiver<SessionAlert>,
    sink: Option<SessionAlertSink>,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                res = rx.recv() => {
                    match res {
                        Ok(alert) => {
                            if let Some(ref emit) = sink {
                                emit(alert);
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    })
}

fn spawn_approver_watcher(
    mut handle: DesktopApproverHandle,
    approval_version: Arc<AtomicU64>,
    event_sink: Option<ApprovalEventSink>,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    handle.disconnect();
                    break;
                }
                maybe_req = handle.next_request() => {
                    match maybe_req {
                        Some(req) => {
                            let version = approval_version.fetch_add(1, Ordering::AcqRel) + 1;
                            if let Some(ref sink) = event_sink {
                                sink(ApprovalChangedEvent {
                                    invocation_id: req.invocation_id.to_string(),
                                    version,
                                });
                            }
                        }
                        None => break,
                    }
                }
            }
        }
    })
}

fn normalize_device_id(raw: String) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "desktop-local".to_owned()
    } else {
        trimmed.to_owned()
    }
}

pub(crate) fn trim_non_empty(opt: Option<String>) -> Option<String> {
    opt.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    })
}

pub(crate) fn parse_uuid(raw: &str, field: &str) -> Result<Uuid, AppError> {
    Uuid::parse_str(raw.trim())
        .map_err(|_| AppError::invalid_input(format!("{field} 不是合法的 UUID")))
}

pub(crate) fn parse_connection_ref(raw: &str) -> Result<ConnectionRef, AppError> {
    parse_uuid(raw, "connectionId").map(ConnectionRef::new)
}

fn parse_hex32(raw: &str) -> Result<[u8; 32], AppError> {
    let bytes = raw.trim().as_bytes();
    if bytes.len() != 64 {
        return Err(AppError::invalid_input(
            "paramsHash 必须为 64 位小写十六进制字符串",
        ));
    }
    let nibble = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; 32];
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = nibble(pair[0])
            .ok_or_else(|| AppError::invalid_input("paramsHash 包含非法十六进制字符"))?;
        let lo = nibble(pair[1])
            .ok_or_else(|| AppError::invalid_input("paramsHash 包含非法十六进制字符"))?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}
