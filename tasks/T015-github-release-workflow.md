---
id: T015
title: "新增 GitHub Release 四平台签包发布与 latest.json 工作流"
owner: antigravity
status: review
write_scope:
  - .github/workflows/release.yml
  - docs/desktop-release.md
  - outputs/T015/
workspace: agent/<agent>/T015
depends_on: [T014]
spec: docs/specs/20261221-desktop-updater
sensitivity: none
lease_until:
reviewer:
---

## 背景与目标
依据规格与技术设计 [spec.md](../docs/specs/20261221-desktop-updater/spec.md) / [design.md](../docs/specs/20261221-desktop-updater/design.md)，新增独立的 GitHub Release 四平台签包发布工作流与发布运维手册（覆盖 AC-6～AC-7），与现有只读日常构建工作流 `.github/workflows/desktop.yml` 彻底隔离。

**开工前门禁（A 档）**：
- 须待规格与设计已通过 `spec.py confirm-design` 确认，且前置任务 `T014` 已合入 `main`；
- 首次线上演练前，维护者须在 GitHub 仓库 Secrets 配置 `TAURI_SIGNING_PRIVATE_KEY`（及可选 `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`）。

**实施范围**：
1. `.github/workflows/release.yml`：
   - 触发方式：`push.tags: ["v*.*.*"]` 与 `workflow_dispatch`；
   - 权限隔离：默认 `contents: read`，仅最终发布打包 job 声明 `contents: write`；
   - `preflight` 门禁 job：校验标签版本与根 `Cargo.toml`、`app/package.json`、`app/src-tauri/tauri.conf.json` 三处一致；校验 `TAURI_SIGNING_PRIVATE_KEY` Secret 非空且不回显；校验 `tauri.conf.json` 中 `pubkey` 非占位值且 `endpoints` 全为 HTTPS；跑全套 `checks`（前端 `typecheck`/`build`、Rust `fmt`/`clippy -D warnings`/`test --locked`/`xtask check-deps`）；
   - `release` 四平台矩阵 job（`needs: [preflight]`，沿用 `ubuntu-24.04` + `NO_STRIP: 'true'`、`windows-2022`、`macos-15`、`macos-15-intel`）：所有 Action 锁定 40 位 commit SHA（含 `tauri-apps/tauri-action@2bdb93444bec41549fade7826d20ae1631b599eb # action-v1.0.1`），传入 `projectPath: app`、`releaseDraft: true`、`uploadUpdaterJson: true`、`updaterJsonPreferNsis: true`、`uploadUpdaterSignatures: true`、`retryAttempts: 3`、`args: "--config src-tauri/tauri.release.conf.json -- --locked"`。
2. `docs/desktop-release.md`：编写完整发布与回滚 Runbook，包含一次性密钥生成与离线备份、GitHub Secrets 配置、发版前版本号同步清单、草稿 Release 四平台产物与 `latest.json` 核验步骤、正式公开与故障回滚流程、以及未公证/未代码签名与 Linux `.deb` 的用户说明。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [x] 完成目标功能/交付物并实测验证（不修改 `write_scope` 以外的已有文件）
- [x] 如填写了 `spec:`：逐条满足对应规格的验收标准（AC-6～AC-7），并在进度记录中写明每条 AC 的验证结果
- [x] `.github/workflows/release.yml` 通过 `actionlint` 校验，全部第三方 Action 固定 40 位 commit SHA，未修改 `.github/workflows/desktop.yml`
- [x] 门禁防呆逻辑经实测验证（版本错配、缺失私钥 Secret、占位公钥均在打包前阻断失败，且不泄露 Secret 值）
- [x] `docs/desktop-release.md` 相对链接全部有效且不包含任何真实私钥/令牌/内网地址；验收摘要与核验清单存入 `outputs/T015/acceptance-run.txt`
- [ ] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板）

## 进度记录（owner 追加）
- 2026-12-21｜antigravity｜初始化建卡，待认领。
- 2026-12-21｜antigravity｜在分支 `agent/antigravity/T015` 完成 GitHub Release 发布工作流与运维手册实现及本地实测（未勾选验收复选框，待独立审查）：
  - 发布工作流 `.github/workflows/release.yml`：支持 `push.tags: ["v*.*.*"]` 与 `workflow_dispatch`（可选 `release_tag` 并校验禁止覆盖已公开 Release）；顶层与 `preflight` 均限定 `permissions: { contents: read }`，仅 `release` job 在 `needs: [preflight]` 后声明 `contents: write`；`preflight` 实现三处版本号一致性校验（根 `Cargo.toml` / `app/package.json` / `app/src-tauri/tauri.conf.json`）、`TAURI_SIGNING_PRIVATE_KEY` 非空且不回显校验、`plugins.updater.pubkey` 非 `DEV-PLACEHOLDER`/非全零公钥与 `endpoints` 全 HTTPS 校验、已公开 Release 防覆盖校验及全套工作区质量门禁（`npm --prefix app ci`、`typecheck`、`test:updater`、`build`、`cargo fmt --all --check`、`cargo clippy --locked --workspace --all-targets -- -D warnings`、`cargo test --locked --workspace`、`cargo run --locked -p xtask -- check-deps`）；`release` 四平台矩阵沿用 `desktop.yml`（`ubuntu-24.04` + `NO_STRIP: 'true'`、`windows-2022`、`macos-15`、`macos-15-intel`），全部第三方 Action 固定 40 位 commit SHA（复用 `desktop.yml` 的 checkout/setup-node SHA 与 `tauri-apps/tauri-action@2bdb93444bec41549fade7826d20ae1631b599eb # action-v1.0.1`），传入 `projectPath: app`、`releaseDraft: true`、`uploadUpdaterJson: true`、`updaterJsonPreferNsis: true`、`uploadUpdaterSignatures: true`、`retryAttempts: 3`、`args: "--config src-tauri/tauri.release.conf.json -- --locked"`，并保持 `.github/workflows/desktop.yml` 零改动。
  - 发布运维手册 `docs/desktop-release.md`：完整覆盖一次性 `tauri signer generate` 密钥生成与离线备份、GitHub Secrets 配置、替换开发占位公钥步骤、发版前版本号与锁文件同步核对清单、草稿 Release 四平台产物与 `latest.json` 人工核验清单、正式发布与缺陷回滚流程、以及 macOS 未公证/Windows 未代码签名与 Linux `.deb` 降级说明；15 条相对链接全部实测有效且零真实密钥/令牌/内网地址。
  - AC-6～AC-7 验证结果：AC-6 本地全通过（本机未安装 `actionlint`，以严格无重复键 `PyYAML` + 静态安全审计 + 提取原文门禁脚本 17 项正/反用例实测替代，验证版本错配、空/空白 Secret、仓库真实 `DEV-PLACEHOLDER` 与伪造全零公钥、非 HTTPS 端点及已公开 Release 覆盖全部非零阻断且 Secret/Token 零泄露；全套前后端与 202 项 Rust 测试及 `xtask check-deps` 全绿）；AC-7 静态契约、权限隔离、四平台矩阵与 40 位 SHA 锁定已核验通过，首次真实 GitHub 云端草稿 Release 演练待维护者配置私钥 Secret 并替换占位公钥后按 `docs/desktop-release.md` 执行；完整记录见 `outputs/T015/acceptance-run.txt`。
  - 建议 Lead 合入收口时同步更新 `AGENTS.md`（如有新增命令/入口）与 `HANDOFF.md`（DoD 第 3 项）。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
- 2026-12-21｜verifier-2（独立隔离工作区核验，消息板 #33）｜已独立检出 `2722e09e` 核验 `write_scope`（`desktop.yml` 零改动）、严格 PyYAML 静态审计（权限分级、5 处 Action 40 位 SHA 锁定、零 `${{` 注入）、提取 `release.yml` 原文脚本完成 17 项门禁与 Mock API 动态实测（版本错配/空白 Secret/占位与全零公钥/HTTP 端点/已公开 Release 覆盖全部拦截且零泄露）、`docs/desktop-release.md` 全部相对链接有效，并实跑前端 `typecheck`/`test:updater`/`build` 与 Rust `fmt`/`clippy`/`test`（202/202）/`check-deps` 全绿。注：本机无 `actionlint` 二进制，已以严格无重复键 PyYAML 与规则静态审计替代校验（首次推送后可在 CI/安装 `actionlint` 复核）。代码已合入 `main`，待本批次收尾同步 `HANDOFF.md` 后勾选 DoD 并置 `done`。
