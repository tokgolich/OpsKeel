---
id: T014
title: "桌面端接入 Tauri 2 检查更新与交互升级组件"
owner: antigravity
status: done
write_scope:
  - app/src-tauri/Cargo.toml
  - app/src-tauri/tauri.conf.json
  - app/src-tauri/tauri.release.conf.json
  - app/src-tauri/capabilities/default.json
  - app/src-tauri/src/lib.rs
  - app/src-tauri/src/updater.rs
  - app/package.json
  - app/src/App.tsx
  - app/src/styles.css
  - app/src/updater/
  - outputs/T014/
workspace: agent/<agent>/T014
depends_on: []
spec: docs/specs/20261221-desktop-updater
sensitivity: none
lease_until:
reviewer:
---

## 背景与目标
依据规格与技术设计 [spec.md](../docs/specs/20261221-desktop-updater/spec.md) / [design.md](../docs/specs/20261221-desktop-updater/design.md)，为 OpsKeel 桌面客户端接入 Tauri 2 官方更新检查与人工确认升级能力（覆盖 AC-1～AC-5），并保持与既有无私钥开发/CI 构建完全兼容。

**开工前门禁（A 档）**：
- 须先经用户确认 `spec.md`、`design.md`（含拟新增依赖清单）并执行 `spec.py confirm-design docs/specs/20261221-desktop-updater` 后再认领编码；
- 合并正式上线前，须由维护者本地运行 `tauri signer generate` 提供公开 `pubkey` 写入 `tauri.conf.json`（开发与本地自测可用临时密钥验证验签闭环，但严禁把私钥写入仓库）。

**实施范围**：
1. 依赖接入：`app/src-tauri/Cargo.toml` 新增 `tauri-plugin-updater = "2.14.1"`、`tauri-plugin-process = "2.4.0"`；`app/package.json` 新增对应 `@tauri-apps/plugin-updater`、`@tauri-apps/plugin-process`（npm 锁文件保持官方源 `registry.npmjs.org`；`Cargo.lock` 与 `app/package-lock.json` 按 `HANDOFF.md` 约定在合并时由 Lead 统筹同步）。
2. 配置分离与最小权限：`app/src-tauri/tauri.conf.json` 配置 `plugins.updater`（HTTPS `endpoints` 与 `pubkey`）并保持 `bundle.createUpdaterArtifacts: false`；新建 `app/src-tauri/tauri.release.conf.json` 仅开启 `bundle.createUpdaterArtifacts: true`；`app/src-tauri/capabilities/default.json` 仅追加更新器与重启所需最小权限，不开放 `fs:*` / `shell:*`。
3. Rust 侧注册与防线：`app/src-tauri/src/lib.rs` 注册插件；`app/src-tauri/src/updater.rs` 实现 HTTPS 端点强校验及单元测试；保持 `xtask check-deps` 内部依赖方向不变。
4. 前端独立复用模块：`app/src/updater/` 封装状态机与展示组件（启动静默检查、手动检查、新版本弹窗/提示条、手动点击后下载进度、安装重启与 `canRestart` 拦截钩子、稍后提醒、纯浏览器与离线安全降级），并在 `app/src/App.tsx` 挂载验证；便于后续无缝迁入 9 入口桌面外壳的「顶栏通知」与「设置 → 关于」。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [x] 完成目标功能/交付物并实测验证（不修改 `write_scope` 以外的已有文件，共享锁文件同步除外）
- [x] 如填写了 `spec:`：逐条满足对应规格的验收标准（AC-1～AC-5），并在进度记录中写明每条 AC 的验证结果
- [x] 前端单元测试覆盖状态机全部关键分支（发现更新不自动下载、用户确认下载与进度、稍后提醒、离线/预览态降级、防并发重入）
- [x] Rust 单元测试覆盖更新端点 HTTPS 校验，且实测验签失败/篡改包被硬拒绝（不覆盖本地文件）
- [x] 无 `TAURI_SIGNING_PRIVATE_KEY` 环境下，`typecheck`、`npm --prefix app run build`、`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo run -p xtask -- check-deps`、`cd app && cargo tauri build --debug --no-bundle` 全部通过，验收摘要存入 `outputs/T014/acceptance-run.txt`
- [x] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板）

## 进度记录（owner 追加）
- 2026-12-21｜antigravity｜初始化建卡，待认领。
- 2026-12-21｜antigravity｜在分支 `agent/antigravity/T014` 完成桌面端更新器与交互升级组件开发及自测（未勾选验收复选框，待独立审查）：
  - 依赖与配置：`app/src-tauri/Cargo.toml` 接入已批准的 `tauri-plugin-updater 2.14.1`、`tauri-plugin-process 2.4.0`（并复用工作区既有 `serde_json 1.0.157` 以支持 `tauri::generate_context!()` 展开 `plugins` 配置，测试依赖启用零新增 crate 的 `tauri` `test` 特性）；`app/package.json` 通过官方源 `registry.npmjs.org` 接入 `@tauri-apps/plugin-updater 2.14.1` 与 `@tauri-apps/plugin-process 2.4.0`（未引入未批测试框架）；`tauri.conf.json` 保持 `bundle.createUpdaterArtifacts: false`、配置 HTTPS 更新端点与明确标注 `DEV-PLACEHOLDER-REPLACE-BEFORE-RELEASE` 的合法格式开发占位公钥（无对应私钥，正式发版前替换）；新增 `tauri.release.conf.json` 开启 `createUpdaterArtifacts: true`；`capabilities/default.json` 仅授予主窗口 `core:default` + 更新器与重启最小权限。
  - Rust 端与防线：`app/src-tauri/src/updater.rs` 实现 HTTPS 端点/下载地址强校验、公钥格式识别与启动配置校验并在 `lib.rs` 注册插件与启动检查；在 `tmp/` 生成一次性临时密钥对实测签名与篡改拒绝后立即彻底销毁私钥，并在 `updater.rs` 单测中以真实 `tauri-plugin-updater` 验证合法验签、1 字节篡改拒绝、公钥不匹配拒绝、缺失签名拒绝与版本替换拒绝（均保持本地目标文件不被改动）。
  - 前端独立模块：`app/src/updater/` 实现完整纯逻辑状态机（`controller.ts`）、Tauri 适配器（`tauriAdapter.ts`）、兼容 React 19 StrictMode 的 `useUpdater` Hook 及复用组件 `<UpdateBanner />` / `<UpdateCheckControl />`，挂载至 `App.tsx` 与 `styles.css`，并附 `node --test` 状态机单测（10 项全通过）。
  - AC-1～AC-5 验证结果：AC-1（发现更新仅展示不自动下载）、AC-2（人工确认下载进度/`canRestart` 拦截/重启/稍后提醒）、AC-3（无更新/浏览器预览/离线超时/非法 JSON 降级/静默检查不打扰/防并发重入）、AC-4（非 HTTPS/缺失签名/公钥不匹配/篡改包安装前硬拒绝）、AC-5（无 `TAURI_SIGNING_PRIVATE_KEY` 环境下全量前后端检查、108 项 Rust workspace 测试、`xtask check-deps` 与无私钥桌面调试构建全通过），详细记录见 `outputs/T014/acceptance-run.txt`。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
- 2026-12-21｜verifier-1（独立隔离工作区核验，消息板 #24）｜已独立检出 `f1c54c7c` 核验 `write_scope`、已批准依赖、官方源 `package-lock.json`、零私钥残留、`tauri.release.conf.json` 配置分离与最小权限，并逐条核验 `spec.md` AC-1～AC-5（含真实 `tauri-plugin-updater` 验签与 1 字节篡改拒签）；无私钥环境实跑前端 `typecheck`/`test:updater`（10/10）/`build`、Rust `fmt`/`clippy`/`test`（108/108）/`check-deps` 与 `tauri build --debug --no-bundle` 全绿。代码已合入 `main`（`8ea0848`），正式发版前仅须由维护者替换 `tauri.conf.json` 开发占位公钥，按用户 2026-12-21 授权收口置 `done` 以解锁 `T015` 及桌面 9 入口外壳实施卡。
