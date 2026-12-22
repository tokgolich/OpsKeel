//! Tauri 2 命令注册层：将 [`DesktopBackend`] 全部受控能力、会话、Agent 与审计安全暴露给 WebView。
//!
//! 全部命令均转发至托管的 `Arc<DesktopBackend>`：
//! - 人工操作固定注入 `Principal::Human { device }`，内置 Agent 固定 `Principal::BuiltinAgent`；
//! - 严禁暴露任何让 AI/Agent 直接向 PTY 写入的命令或内部通道；
//! - 错误统一序列化为不含凭据的 [`AppError`]；
//! - 审批变更事件仅广播编号与版本，不推送原文。

use std::sync::Arc;

use opskeel_agent::TerminalCommandSuggestion;
use opskeel_dispatch::{
    DbSessionInfo, EnvironmentChangeItem, EnvironmentChangePlan, LegacyImportPreview,
    McpGrantSummary, PtySessionInfo, RecordingSummary, SessionSummary, StreamSessionInfo,
    TerminalCaptureForAi, TunnelSessionInfo,
};
use tauri::State;

use crate::backend::DesktopBackend;
use crate::dto::{
    ActiveWorkloadDto, AgentRunDetailDto, AgentRunStartedDto, AgentRunSummaryDto,
    ApprovalDetailDto, AuditAnchorExportDto, AuditAnchorVerifyDto, AuditChainStatusDto,
    AuditSearchInput, AuditSearchResponseDto, BatchSetEnvironmentInput,
    BuildTerminalSuggestionInput, CaptureTerminalForAiInput, ConnectionDetailDto,
    CreateConnectionInput, DbSessionExecuteInput, DbSessionExecuteResponseDto,
    DbSessionPreviewInput, DbSessionPreviewResponseDto, DbSessionQueryInput,
    DbSessionQueryResponseDto, DbSessionSavepointInput, DeleteConnectionSecretInput,
    ExportAuditAnchorInput, GrantMcpCapabilityInput, GrantMcpReadOnlyInput,
    ImportLegacyConnectionsInput, ImportSshEntriesInput, InvokeCapabilityInput,
    InvokeCapabilityResponse, LegacyImportResponseDto, ListMcpGrantsInput, McpOverviewDto,
    ModelProviderViewDto, OpenDbSessionInput, OpenPtySessionInput, OpenStreamSessionInput,
    OpenTunnelSessionInput, PendingApprovalsSnapshotDto, PreviewEnvironmentChangesInput,
    PreviewLegacyImportInput, PtyRecordingContentDto, ResizePtySessionInput, ResolveApprovalInput,
    ResolvedApprovalRecordDto, RuntimeStatusDto, SanitizeExcerptForAiInput,
    SanitizedExcerptForAiDto, SaveModelProviderInput, SessionAuditSearchInput,
    SessionIntegrityReportDto, SetConnectionEnvironmentInput, SetConnectionSecretInput,
    SshConfigPreviewInput, SshConfigPreviewResponse, StartAgentRunInput, StopAgentRunInput,
    UpdateConnectionInput, VerifyAuditAnchorInput, WritePtySessionInput,
};
use crate::error::AppError;

/// Tauri 托管的桌面后端状态包装。
pub struct AppState {
    backend: Arc<DesktopBackend>,
}

impl AppState {
    /// 封装桌面适配服务。
    pub fn new(backend: Arc<DesktopBackend>) -> Self {
        Self { backend }
    }

    /// 访问内部桌面适配服务。
    pub fn backend(&self) -> &Arc<DesktopBackend> {
        &self.backend
    }
}

/// 轻量审批队列变更事件名（仅携带 `invocationId` 与 `version`，不含原文）。
pub const EVENT_APPROVAL_CHANGED: &str = "opskeel://approval-changed";
/// PTY 交互终端实时输出/冻结/关闭事件名。
pub const EVENT_PTY_EVENT: &str = "opskeel://pty-event";
/// 实时日志流事件名。
pub const EVENT_STREAM_EVENT: &str = "opskeel://stream-event";
/// 受控会话全局安全告警事件名（如 PTY 录像写入故障冻结）。
pub const EVENT_SESSION_ALERT: &str = "opskeel://session-alert";
/// 内置 Agent 实时步骤进度事件名。
pub const EVENT_AGENT_EVENT: &str = "opskeel://agent-event";
/// 内置 Agent 任务完成/中止事件名。
pub const EVENT_AGENT_FINISHED: &str = "opskeel://agent-finished";

// ------------------------------------------------------------------ 运行时与离散能力调用

#[tauri::command]
pub fn get_runtime_status(state: State<'_, AppState>) -> RuntimeStatusDto {
    state.backend().runtime_status()
}

#[tauri::command]
pub async fn get_active_workload_status(
    state: State<'_, AppState>,
) -> Result<ActiveWorkloadDto, AppError> {
    Ok(state.backend().active_workload_status().await)
}

#[tauri::command]
pub async fn invoke_capability(
    state: State<'_, AppState>,
    input: InvokeCapabilityInput,
) -> Result<InvokeCapabilityResponse, AppError> {
    state.backend().invoke_capability(input).await
}

// ------------------------------------------------------------------ 连接、凭据与导入管理

#[tauri::command]
pub async fn list_connections(
    state: State<'_, AppState>,
) -> Result<Vec<ConnectionDetailDto>, AppError> {
    state.backend().list_connections().await
}

#[tauri::command]
pub async fn get_connection(
    state: State<'_, AppState>,
    connection_id: String,
) -> Result<ConnectionDetailDto, AppError> {
    state.backend().get_connection(&connection_id).await
}

#[tauri::command]
pub async fn create_connection(
    state: State<'_, AppState>,
    input: CreateConnectionInput,
) -> Result<ConnectionDetailDto, AppError> {
    state.backend().create_connection(input).await
}

#[tauri::command]
pub async fn update_connection(
    state: State<'_, AppState>,
    input: UpdateConnectionInput,
) -> Result<ConnectionDetailDto, AppError> {
    state.backend().update_connection(input).await
}

#[tauri::command]
pub async fn delete_connection(
    state: State<'_, AppState>,
    connection_id: String,
) -> Result<bool, AppError> {
    state.backend().delete_connection(&connection_id).await
}

#[tauri::command]
pub async fn set_connection_secret(
    state: State<'_, AppState>,
    input: SetConnectionSecretInput,
) -> Result<ConnectionDetailDto, AppError> {
    state.backend().set_connection_secret(input).await
}

#[tauri::command]
pub async fn delete_connection_secret(
    state: State<'_, AppState>,
    input: DeleteConnectionSecretInput,
) -> Result<ConnectionDetailDto, AppError> {
    state.backend().delete_connection_secret(input).await
}

#[tauri::command]
pub async fn preview_environment_changes(
    state: State<'_, AppState>,
    input: PreviewEnvironmentChangesInput,
) -> Result<EnvironmentChangePlan, AppError> {
    state.backend().preview_environment_changes(input).await
}

#[tauri::command]
pub async fn set_connection_environment(
    state: State<'_, AppState>,
    input: SetConnectionEnvironmentInput,
) -> Result<EnvironmentChangeItem, AppError> {
    state.backend().set_connection_environment(input).await
}

#[tauri::command]
pub async fn batch_set_connection_environment(
    state: State<'_, AppState>,
    input: BatchSetEnvironmentInput,
) -> Result<EnvironmentChangePlan, AppError> {
    state
        .backend()
        .batch_set_connection_environment(input)
        .await
}

#[tauri::command]
pub fn preview_ssh_config_import(
    state: State<'_, AppState>,
    input: Option<SshConfigPreviewInput>,
) -> Result<SshConfigPreviewResponse, AppError> {
    state
        .backend()
        .preview_ssh_config_import(input.unwrap_or_default())
}

#[tauri::command]
pub async fn import_ssh_entries(
    state: State<'_, AppState>,
    input: ImportSshEntriesInput,
) -> Result<Vec<ConnectionDetailDto>, AppError> {
    state.backend().import_ssh_entries(input).await
}

#[tauri::command]
pub fn preview_legacy_import(
    state: State<'_, AppState>,
    input: PreviewLegacyImportInput,
) -> Result<LegacyImportPreview, AppError> {
    state.backend().preview_legacy_import(input)
}

#[tauri::command]
pub async fn import_legacy_connections(
    state: State<'_, AppState>,
    input: ImportLegacyConnectionsInput,
) -> Result<LegacyImportResponseDto, AppError> {
    state.backend().import_legacy_connections(input).await
}

// ------------------------------------------------------------------ 受控 SQL 事务会话（DbSession）

#[tauri::command]
pub async fn open_db_session(
    state: State<'_, AppState>,
    input: OpenDbSessionInput,
) -> Result<DbSessionInfo, AppError> {
    state.backend().open_db_session(input).await
}

#[tauri::command]
pub async fn list_db_sessions(state: State<'_, AppState>) -> Result<Vec<DbSessionInfo>, AppError> {
    state.backend().list_db_sessions().await
}

#[tauri::command]
pub async fn db_session_begin_tx(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<DbSessionInfo, AppError> {
    state.backend().db_session_begin_tx(&session_id).await
}

#[tauri::command]
pub async fn db_session_savepoint(
    state: State<'_, AppState>,
    input: DbSessionSavepointInput,
) -> Result<DbSessionInfo, AppError> {
    state.backend().db_session_savepoint(input).await
}

#[tauri::command]
pub async fn db_session_rollback_to_savepoint(
    state: State<'_, AppState>,
    input: DbSessionSavepointInput,
) -> Result<DbSessionInfo, AppError> {
    state
        .backend()
        .db_session_rollback_to_savepoint(input)
        .await
}

#[tauri::command]
pub async fn db_session_release_savepoint(
    state: State<'_, AppState>,
    input: DbSessionSavepointInput,
) -> Result<DbSessionInfo, AppError> {
    state.backend().db_session_release_savepoint(input).await
}

#[tauri::command]
pub async fn db_session_preview_dml(
    state: State<'_, AppState>,
    input: DbSessionPreviewInput,
) -> Result<DbSessionPreviewResponseDto, AppError> {
    state.backend().db_session_preview_dml(input).await
}

#[tauri::command]
pub async fn db_session_query(
    state: State<'_, AppState>,
    input: DbSessionQueryInput,
) -> Result<DbSessionQueryResponseDto, AppError> {
    state.backend().db_session_query(input).await
}

#[tauri::command]
pub async fn db_session_execute(
    state: State<'_, AppState>,
    input: DbSessionExecuteInput,
) -> Result<DbSessionExecuteResponseDto, AppError> {
    state.backend().db_session_execute(input).await
}

#[tauri::command]
pub async fn db_session_commit_tx(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<DbSessionInfo, AppError> {
    state.backend().db_session_commit_tx(&session_id).await
}

#[tauri::command]
pub async fn db_session_rollback_tx(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<DbSessionInfo, AppError> {
    state.backend().db_session_rollback_tx(&session_id).await
}

#[tauri::command]
pub async fn db_session_cancel_query(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<(), AppError> {
    state.backend().db_session_cancel_query(&session_id).await
}

#[tauri::command]
pub async fn close_db_session(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<(), AppError> {
    state.backend().close_db_session(&session_id).await
}

// ------------------------------------------------------------------ 受控 SSH 交互终端（PtySession，仅人工）

#[tauri::command]
pub async fn open_pty_session(
    state: State<'_, AppState>,
    input: OpenPtySessionInput,
) -> Result<PtySessionInfo, AppError> {
    state.backend().open_pty_session(input).await
}

#[tauri::command]
pub async fn write_pty_session(
    state: State<'_, AppState>,
    input: WritePtySessionInput,
) -> Result<(), AppError> {
    state.backend().write_pty_session(input).await
}

#[tauri::command]
pub async fn resize_pty_session(
    state: State<'_, AppState>,
    input: ResizePtySessionInput,
) -> Result<(), AppError> {
    state.backend().resize_pty_session(input).await
}

#[tauri::command]
pub async fn close_pty_session(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<Option<RecordingSummary>, AppError> {
    state.backend().close_pty_session(&session_id).await
}

#[tauri::command]
pub async fn list_pty_sessions(
    state: State<'_, AppState>,
) -> Result<Vec<PtySessionInfo>, AppError> {
    state.backend().list_pty_sessions().await
}

#[tauri::command]
pub async fn capture_terminal_for_ai(
    state: State<'_, AppState>,
    input: CaptureTerminalForAiInput,
) -> Result<TerminalCaptureForAi, AppError> {
    state.backend().capture_terminal_for_ai(input).await
}

#[tauri::command]
pub async fn sanitize_excerpt_for_ai(
    state: State<'_, AppState>,
    input: SanitizeExcerptForAiInput,
) -> Result<SanitizedExcerptForAiDto, AppError> {
    state.backend().sanitize_excerpt_for_ai(input).await
}

#[tauri::command]
pub async fn read_pty_recording(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<PtyRecordingContentDto, AppError> {
    state.backend().read_pty_recording(&session_id).await
}

// ------------------------------------------------------------------ 受控端口转发与实时日志流

#[tauri::command]
pub async fn open_tunnel_session(
    state: State<'_, AppState>,
    input: OpenTunnelSessionInput,
) -> Result<TunnelSessionInfo, AppError> {
    state.backend().open_tunnel_session(input).await
}

#[tauri::command]
pub async fn list_tunnel_sessions(
    state: State<'_, AppState>,
) -> Result<Vec<TunnelSessionInfo>, AppError> {
    state.backend().list_tunnel_sessions().await
}

#[tauri::command]
pub async fn close_tunnel_session(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<(), AppError> {
    state.backend().close_tunnel_session(&session_id).await
}

#[tauri::command]
pub async fn close_all_tunnel_sessions(state: State<'_, AppState>) -> Result<usize, AppError> {
    state.backend().close_all_tunnel_sessions().await
}

#[tauri::command]
pub async fn open_stream_session(
    state: State<'_, AppState>,
    input: OpenStreamSessionInput,
) -> Result<StreamSessionInfo, AppError> {
    state.backend().open_stream_session(input).await
}

#[tauri::command]
pub async fn list_stream_sessions(
    state: State<'_, AppState>,
) -> Result<Vec<StreamSessionInfo>, AppError> {
    state.backend().list_stream_sessions().await
}

#[tauri::command]
pub async fn close_stream_session(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<(), AppError> {
    state.backend().close_stream_session(&session_id).await
}

// ------------------------------------------------------------------ 内置 Agent 与 BYOK 模型配置

#[tauri::command]
pub fn list_model_providers(state: State<'_, AppState>) -> Vec<ModelProviderViewDto> {
    state.backend().list_model_providers()
}

#[tauri::command]
pub fn save_model_provider(
    state: State<'_, AppState>,
    input: SaveModelProviderInput,
) -> Result<ModelProviderViewDto, AppError> {
    state.backend().save_model_provider(input)
}

#[tauri::command]
pub fn delete_model_provider(
    state: State<'_, AppState>,
    provider_id: String,
) -> Result<bool, AppError> {
    state.backend().delete_model_provider(&provider_id)
}

#[tauri::command]
pub fn set_active_model_provider(
    state: State<'_, AppState>,
    provider_id: String,
) -> Result<ModelProviderViewDto, AppError> {
    state.backend().set_active_model_provider(&provider_id)
}

#[tauri::command]
pub async fn start_agent_run(
    state: State<'_, AppState>,
    input: StartAgentRunInput,
) -> Result<AgentRunStartedDto, AppError> {
    state.backend().start_agent_run(input).await
}

#[tauri::command]
pub fn stop_agent_run(
    state: State<'_, AppState>,
    input: StopAgentRunInput,
) -> Result<bool, AppError> {
    state.backend().stop_agent_run(input)
}

#[tauri::command]
pub fn list_agent_runs(state: State<'_, AppState>) -> Vec<AgentRunSummaryDto> {
    state.backend().list_agent_runs()
}

#[tauri::command]
pub fn get_agent_run(
    state: State<'_, AppState>,
    run_id: String,
) -> Result<AgentRunDetailDto, AppError> {
    state.backend().get_agent_run(&run_id)
}

#[tauri::command]
pub fn build_terminal_suggestion(
    state: State<'_, AppState>,
    input: BuildTerminalSuggestionInput,
) -> Result<TerminalCommandSuggestion, AppError> {
    state.backend().build_terminal_suggestion(input)
}

// ------------------------------------------------------------------ 审批队列

#[tauri::command]
pub fn list_pending_approvals(state: State<'_, AppState>) -> PendingApprovalsSnapshotDto {
    state.backend().list_pending_approvals()
}

#[tauri::command]
pub fn get_approval_detail(
    state: State<'_, AppState>,
    invocation_id: String,
) -> Result<ApprovalDetailDto, AppError> {
    state.backend().get_approval_detail(&invocation_id)
}

#[tauri::command]
pub fn resolve_approval(
    state: State<'_, AppState>,
    input: ResolveApprovalInput,
) -> Result<ResolvedApprovalRecordDto, AppError> {
    state.backend().resolve_approval(input)
}

#[tauri::command]
pub fn list_resolved_approvals(state: State<'_, AppState>) -> Vec<ResolvedApprovalRecordDto> {
    state.backend().list_resolved_approvals()
}

// ------------------------------------------------------------------ 审计日志、外部锚点与会话完整性

#[tauri::command]
pub async fn search_audit(
    state: State<'_, AppState>,
    input: Option<AuditSearchInput>,
) -> Result<AuditSearchResponseDto, AppError> {
    state
        .backend()
        .search_audit(input.unwrap_or_default())
        .await
}

#[tauri::command]
pub async fn verify_audit_chain(
    state: State<'_, AppState>,
) -> Result<AuditChainStatusDto, AppError> {
    state.backend().verify_audit_chain().await
}

#[tauri::command]
pub async fn export_audit_anchor(
    state: State<'_, AppState>,
    input: Option<ExportAuditAnchorInput>,
) -> Result<AuditAnchorExportDto, AppError> {
    state
        .backend()
        .export_audit_anchor(input.unwrap_or_default())
        .await
}

#[tauri::command]
pub async fn verify_audit_anchor(
    state: State<'_, AppState>,
    input: VerifyAuditAnchorInput,
) -> Result<AuditAnchorVerifyDto, AppError> {
    state.backend().verify_audit_anchor(input).await
}

#[tauri::command]
pub async fn search_session_audit(
    state: State<'_, AppState>,
    input: Option<SessionAuditSearchInput>,
) -> Result<Vec<SessionSummary>, AppError> {
    state
        .backend()
        .search_session_audit(input.unwrap_or_default())
        .await
}

#[tauri::command]
pub async fn check_session_integrity(
    state: State<'_, AppState>,
) -> Result<SessionIntegrityReportDto, AppError> {
    state.backend().check_session_integrity().await
}

// ------------------------------------------------------------------ MCP 授权管理

#[tauri::command]
pub fn list_mcp_grants(
    state: State<'_, AppState>,
    input: Option<ListMcpGrantsInput>,
) -> McpOverviewDto {
    state.backend().list_mcp_grants(input.unwrap_or_default())
}

#[tauri::command]
pub async fn grant_mcp_read_only(
    state: State<'_, AppState>,
    input: GrantMcpReadOnlyInput,
) -> Result<McpGrantSummary, AppError> {
    state.backend().grant_mcp_read_only(input).await
}

#[tauri::command]
pub async fn grant_mcp_capability(
    state: State<'_, AppState>,
    input: GrantMcpCapabilityInput,
) -> Result<McpGrantSummary, AppError> {
    state.backend().grant_mcp_capability(input).await
}

#[tauri::command]
pub fn revoke_mcp_grant(state: State<'_, AppState>, grant_id: String) -> Result<bool, AppError> {
    state.backend().revoke_mcp_grant(&grant_id)
}

#[tauri::command]
pub fn revoke_mcp_client(state: State<'_, AppState>, client: String) -> Result<usize, AppError> {
    state.backend().revoke_mcp_client(&client)
}
