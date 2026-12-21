---
id: T015
title: "新增 GitHub Release 四平台签包发布与 latest.json 工作流"
owner:
status: todo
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
- [ ] 完成目标功能/交付物并实测验证（不修改 `write_scope` 以外的已有文件）
- [ ] 如填写了 `spec:`：逐条满足对应规格的验收标准（AC-6～AC-7），并在进度记录中写明每条 AC 的验证结果
- [ ] `.github/workflows/release.yml` 通过 `actionlint` 校验，全部第三方 Action 固定 40 位 commit SHA，未修改 `.github/workflows/desktop.yml`
- [ ] 门禁防呆逻辑经实测验证（版本错配、缺失私钥 Secret、占位公钥均在打包前阻断失败，且不泄露 Secret 值）
- [ ] `docs/desktop-release.md` 相对链接全部有效且不包含任何真实私钥/令牌/内网地址；验收摘要与核验清单存入 `outputs/T015/acceptance-run.txt`
- [ ] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板）

## 进度记录（owner 追加）
- 2026-12-21｜antigravity｜初始化建卡，待认领。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
