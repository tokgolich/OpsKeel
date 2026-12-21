---
id: T014
title: "桌面端接入 Tauri 2 检查更新与交互升级组件"
owner:
status: todo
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
- [ ] 完成目标功能/交付物并实测验证（不修改 `write_scope` 以外的已有文件，共享锁文件同步除外）
- [ ] 如填写了 `spec:`：逐条满足对应规格的验收标准（AC-1～AC-5），并在进度记录中写明每条 AC 的验证结果
- [ ] 前端单元测试覆盖状态机全部关键分支（发现更新不自动下载、用户确认下载与进度、稍后提醒、离线/预览态降级、防并发重入）
- [ ] Rust 单元测试覆盖更新端点 HTTPS 校验，且实测验签失败/篡改包被硬拒绝（不覆盖本地文件）
- [ ] 无 `TAURI_SIGNING_PRIVATE_KEY` 环境下，`typecheck`、`npm --prefix app run build`、`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo run -p xtask -- check-deps`、`cd app && cargo tauri build --debug --no-bundle` 全部通过，验收摘要存入 `outputs/T014/acceptance-run.txt`
- [ ] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板）

## 进度记录（owner 追加）
- 2026-12-21｜antigravity｜初始化建卡，待认领。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
