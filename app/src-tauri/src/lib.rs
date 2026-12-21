//! OpsKeel（维卫）桌面客户端 Rust 端（Tauri 2）。
//!
//! GUI 后续通过 Tauri command `invoke_capability` 经 `opskeel-dispatch` 调用能力，
//! 不得直接依赖能力实现。本模块同时注册桌面更新器与重启插件并执行启动配置自检。

pub mod updater;

/// 桌面端依赖的内部 crate，用于骨架冒烟测试，确认依赖方向符合契约。
pub fn internal_crates() -> [&'static str; 2] {
    [opskeel_core::CRATE_NAME, opskeel_dispatch::CRATE_NAME]
}

/// 启动 Tauri 应用。
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            updater::validate_app_updater_config(app)
                .map_err(|err| -> Box<dyn std::error::Error> { Box::new(err) })?;
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("OpsKeel 桌面端启动失败");
}

#[cfg(test)]
mod tests {
    #[test]
    fn depends_only_on_core_and_dispatch() {
        assert_eq!(
            super::internal_crates(),
            ["opskeel-core", "opskeel-dispatch"]
        );
    }
}
