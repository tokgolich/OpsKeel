//! Tauri 2 命令注册层：将 [`DesktopBackend`] 安全暴露给桌面端 WebView。
//!
//! 全部命令均转发至托管的 `Arc<DesktopBackend>`：
//! - 主体固定为 `Principal::Human { device }`，不接收前端自报身份或环境；
//! - 错误统一序列化为不含凭据的 [`AppError`]；
//! - 审批变更事件仅广播编号与版本，不推送原文。

use std::sync::Arc;

use opskeel_dispatch::{EnvironmentChangeItem, EnvironmentChangePlan, McpGrantSummary};
use tauri::State;

use crate::backend::DesktopBackend;
use crate::dto::{
    ApprovalDetailDto, AuditChainStatusDto, AuditSearchInput, AuditSearchResponseDto,
    BatchSetEnvironmentInput, ConnectionDetailDto, CreateConnectionInput,
    DeleteConnectionSecretInput, GrantMcpReadOnlyInput, ImportSshEntriesInput,
    InvokeCapabilityInput, InvokeCapabilityResponse, ListMcpGrantsInput, McpOverviewDto,
    PendingApprovalsSnapshotDto, PreviewEnvironmentChangesInput, ResolveApprovalInput,
    ResolvedApprovalRecordDto, RuntimeStatusDto, SetConnectionEnvironmentInput,
    SetConnectionSecretInput, SshConfigPreviewInput, SshConfigPreviewResponse,
    UpdateConnectionInput,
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

#[tauri::command]
pub fn get_runtime_status(state: State<'_, AppState>) -> RuntimeStatusDto {
    state.backend().runtime_status()
}

#[tauri::command]
pub async fn invoke_capability(
    state: State<'_, AppState>,
    input: InvokeCapabilityInput,
) -> Result<InvokeCapabilityResponse, AppError> {
    state.backend().invoke_capability(input).await
}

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
pub fn revoke_mcp_grant(state: State<'_, AppState>, grant_id: String) -> Result<bool, AppError> {
    state.backend().revoke_mcp_grant(&grant_id)
}

#[tauri::command]
pub fn revoke_mcp_client(state: State<'_, AppState>, client: String) -> Result<usize, AppError> {
    state.backend().revoke_mcp_client(&client)
}
