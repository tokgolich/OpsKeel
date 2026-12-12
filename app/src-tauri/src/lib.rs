//! OpsWard（维卫）桌面客户端 Rust 端（Tauri 2）。
//!
//! 当前为 T003 工程骨架：只创建主窗口。GUI 后续通过 Tauri command
//! `invoke_capability` 经 `opsward-dispatch` 调用能力，不得直接依赖能力实现。

/// 桌面端依赖的内部 crate，用于骨架冒烟测试，确认依赖方向符合契约。
pub fn internal_crates() -> [&'static str; 2] {
    [opsward_core::CRATE_NAME, opsward_dispatch::CRATE_NAME]
}

/// 启动 Tauri 应用。
pub fn run() {
    tauri::Builder::default()
        .run(tauri::generate_context!())
        .expect("OpsWard 桌面端启动失败");
}

#[cfg(test)]
mod tests {
    #[test]
    fn depends_only_on_core_and_dispatch() {
        assert_eq!(
            super::internal_crates(),
            ["opsward-core", "opsward-dispatch"]
        );
    }
}
