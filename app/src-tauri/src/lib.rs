//! OpsKeel（维卫）桌面客户端 Rust 端（Tauri 2）。
//!
//! 所有业务能力统一通过 Tauri commands 经 [`DesktopBackend`] 与 `opskeel-dispatch` 调度，
//! 不得直接依赖底层能力实现、连接层或凭据实现；同时保留桌面更新器与重启插件及启动安全自检。

pub mod backend;
pub mod commands;
pub mod dto;
pub mod error;
pub mod updater;

#[cfg(test)]
mod tests;

use std::sync::Arc;

use opskeel_dispatch::DispatcherConfig;
use tauri::{Emitter, Manager};

use crate::backend::{ApprovalEventSink, DesktopBackend};
use crate::commands::{AppState, EVENT_APPROVAL_CHANGED};

/// 桌面端依赖的内部 crate，用于骨架冒烟测试，确认依赖方向符合契约。
pub fn internal_crates() -> [&'static str; 2] {
    [opskeel_core::CRATE_NAME, opskeel_dispatch::CRATE_NAME]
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
/// 与全部安全 Tauri commands，并在退出时执行安全清理。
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

            let emitter_handle = app.handle().clone();
            let sink: ApprovalEventSink = Arc::new(move |event| {
                let _ = emitter_handle.emit(EVENT_APPROVAL_CHANGED, event);
            });

            let use_memory_secrets = std::env::var("OPSKEEL_MEMORY_SECRETS")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);

            let backend = tauri::async_runtime::block_on(async move {
                if use_memory_secrets {
                    DesktopBackend::open_with_memory_secrets(
                        &vault_path,
                        &audit_path,
                        device_id,
                        DispatcherConfig::default(),
                        Some(sink),
                    )
                    .await
                } else {
                    DesktopBackend::open(
                        &vault_path,
                        &audit_path,
                        device_id,
                        DispatcherConfig::default(),
                        Some(sink),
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
            commands::list_pending_approvals,
            commands::get_approval_detail,
            commands::resolve_approval,
            commands::list_resolved_approvals,
            commands::search_audit,
            commands::verify_audit_chain,
            commands::list_mcp_grants,
            commands::grant_mcp_read_only,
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
