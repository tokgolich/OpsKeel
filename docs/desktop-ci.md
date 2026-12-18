# 桌面端持续集成

2026-12-18 · 目标为验证源码并提供未签名测试包。依据 [工作流](../.github/workflows/desktop.yml)、[Tauri 打包指南](https://v2.tauri.app/distribute/pipelines/github/) 与 [GitHub 运行器清单](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)。

向 main 发起 PR 时，checks 运行前端类型检查、构建、Rust 格式检查、Clippy、工作区测试和依赖方向检查。推送 main 或在 Actions → Desktop → Run workflow 手动运行时，还会并行打包以下版本。

| 平台 | 安装包 |
| --- | --- |
| macOS Apple Silicon 和 Intel | 各自的 DMG |
| Windows x64 | NSIS EXE、MSI |
| Linux x64 | DEB、AppImage |

在运行详情页的 Artifacts 下载，保留 14 天。只使用检查和各平台构建全部通过的版本。工作流只读仓库，不创建 Release，不执行签名或公证。安装包来自 app 中的桌面源码，V6 设计原型单独按 [界面基线](ui-design.md) 预览。

本地复现时先按 [Tauri 环境说明](https://v2.tauri.app/start/prerequisites/) 安装系统依赖、Rust stable 和 Node.js 24。在仓库根执行 `npm --prefix app ci`，再执行 `npm --prefix app run tauri -- build --bundles dmg -- --locked`。Windows 将 dmg 换成 nsis,msi，Linux 换成 deb,appimage。产物目录为 `target/release/bundle/`。
