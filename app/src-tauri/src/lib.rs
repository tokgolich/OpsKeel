//! OpsKeel（维卫）桌面客户端 Rust 端（Tauri 2）。
//!
//! 所有业务能力统一通过 Tauri commands 经 [`DesktopBackend`]、`opskeel-dispatch` 与托管同级入口
//! `opskeel-agent`/`opskeel-mcp` 调度，严禁直接依赖底层能力实现、连接层或 Vault 实现；
//! 同时保留桌面更新器与重启插件及启动安全自检。

pub mod agent_store;
pub mod backend;
mod backend_agent;
mod backend_sessions;
mod base64_util;
pub mod commands;
pub mod dto;
pub mod error;
pub mod updater;

#[cfg(test)]
mod tests;

use std::sync::Arc;

use opskeel_dispatch::DispatcherConfig;
use tauri::{Emitter, Manager};

use crate::backend::{DesktopBackend, DesktopEventSinks};
use crate::commands::{
    AppState, EVENT_AGENT_EVENT, EVENT_AGENT_FINISHED, EVENT_APPROVAL_CHANGED, EVENT_PTY_EVENT,
    EVENT_SESSION_ALERT, EVENT_STREAM_EVENT,
};

/// 桌面宿主依赖的内部 crate，用于骨架冒烟测试，确认依赖方向符合决策 #23 契约。
pub fn internal_crates() -> [&'static str; 4] {
    [
        opskeel_core::CRATE_NAME,
        opskeel_dispatch::CRATE_NAME,
        opskeel_agent::CRATE_NAME,
        opskeel_mcp::CRATE_NAME,
    ]
}

fn default_device_id() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(|host| format!("desktop-{host}"))
        .unwrap_or_else(|| "desktop-local".to_owned())
}

/// 启动 Tauri 应用，初始化本地数据目录中的 `DesktopBackend`、注册 `DesktopApproverHandle`
/// 与全部受控 Tauri commands，并在退出时确定性回收全部会话与任务。
pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            updater::validate_app_updater_config(app)
                .map_err(|err| -> Box<dyn std::error::Error> { Box::new(err) })?;

            let data_dir = app
                .path()
                .app_local_data_dir()
                .map_err(|err| -> Box<dyn std::error::Error> { Box::new(err) })?;
            std::fs::create_dir_all(&data_dir)?;

            let vault_path = data_dir.join("vault.sqlite3");
            let audit_path = data_dir.join("audit.sqlite3");
            let device_id = default_device_id();

            let h_approval = app.handle().clone();
            let h_pty = app.handle().clone();
            let h_stream = app.handle().clone();
            let h_alert = app.handle().clone();
            let h_agent = app.handle().clone();
            let h_agent_done = app.handle().clone();

            let sinks = DesktopEventSinks {
                approval: Some(Arc::new(move |event| {
                    let _ = h_approval.emit(EVENT_APPROVAL_CHANGED, event);
                })),
                pty_event: Some(Arc::new(move |event| {
                    let _ = h_pty.emit(EVENT_PTY_EVENT, event);
                })),
                stream_event: Some(Arc::new(move |event| {
                    let _ = h_stream.emit(EVENT_STREAM_EVENT, event);
                })),
                session_alert: Some(Arc::new(move |alert| {
                    let _ = h_alert.emit(EVENT_SESSION_ALERT, alert);
                })),
                agent_event: Some(Arc::new(move |event| {
                    let _ = h_agent.emit(EVENT_AGENT_EVENT, event);
                })),
                agent_finished: Some(Arc::new(move |event| {
                    let _ = h_agent_done.emit(EVENT_AGENT_FINISHED, event);
                })),
            };

            let use_memory_secrets = std::env::var("OPSKEEL_MEMORY_SECRETS")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);

            let backend = tauri::async_runtime::block_on(async move {
                if use_memory_secrets {
                    DesktopBackend::open_with_memory_secrets_and_sinks(
                        &vault_path,
                        &audit_path,
                        device_id,
                        DispatcherConfig::default(),
                        sinks,
                    )
                    .await
                } else {
                    DesktopBackend::open_with_sinks(
                        &vault_path,
                        &audit_path,
                        device_id,
                        DispatcherConfig::default(),
                        sinks,
                    )
                    .await
                }
            })
            .map_err(|err| -> Box<dyn std::error::Error> { Box::new(err) })?;

            app.manage(AppState::new(Arc::new(backend)));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_runtime_status,
            commands::get_active_workload_status,
            commands::invoke_capability,
            commands::list_connections,
            commands::get_connection,
            commands::create_connection,
            commands::update_connection,
            commands::delete_connection,
            commands::set_connection_secret,
            commands::delete_connection_secret,
            commands::preview_environment_changes,
            commands::set_connection_environment,
            commands::batch_set_connection_environment,
            commands::preview_ssh_config_import,
            commands::import_ssh_entries,
            commands::preview_legacy_import,
            commands::import_legacy_connections,
            commands::open_db_session,
            commands::list_db_sessions,
            commands::db_session_begin_tx,
            commands::db_session_savepoint,
            commands::db_session_rollback_to_savepoint,
            commands::db_session_release_savepoint,
            commands::db_session_preview_dml,
            commands::db_session_query,
            commands::db_session_execute,
            commands::db_session_commit_tx,
            commands::db_session_rollback_tx,
            commands::db_session_cancel_query,
            commands::close_db_session,
            commands::open_pty_session,
            commands::write_pty_session,
            commands::resize_pty_session,
            commands::close_pty_session,
            commands::list_pty_sessions,
            commands::capture_terminal_for_ai,
            commands::sanitize_excerpt_for_ai,
            commands::read_pty_recording,
            commands::open_tunnel_session,
            commands::list_tunnel_sessions,
            commands::close_tunnel_session,
            commands::close_all_tunnel_sessions,
            commands::open_stream_session,
            commands::list_stream_sessions,
            commands::close_stream_session,
            commands::list_model_providers,
            commands::save_model_provider,
            commands::delete_model_provider,
            commands::set_active_model_provider,
            commands::start_agent_run,
            commands::stop_agent_run,
            commands::list_agent_runs,
            commands::get_agent_run,
            commands::build_terminal_suggestion,
            commands::list_pending_approvals,
            commands::get_approval_detail,
            commands::resolve_approval,
            commands::list_resolved_approvals,
            commands::search_audit,
            commands::verify_audit_chain,
            commands::export_audit_anchor,
            commands::verify_audit_anchor,
            commands::search_session_audit,
            commands::check_session_integrity,
            commands::list_mcp_grants,
            commands::grant_mcp_read_only,
            commands::grant_mcp_capability,
            commands::revoke_mcp_grant,
            commands::revoke_mcp_client,
        ])
        .build(tauri::generate_context!())
        .expect("OpsKeel 桌面端构建失败");

    app.run(|app_handle, event| {
        if let tauri::RunEvent::Exit = event
            && let Some(state) = app_handle.try_state::<AppState>()
        {
            let backend = Arc::clone(state.backend());
            tauri::async_runtime::block_on(async move {
                backend.shutdown().await;
            });
        }
    });
}
