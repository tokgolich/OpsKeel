---
id: T012
title: "公开仓库脱敏关联及桌面构建"
owner: codex
status: done
write_scope:
  - .github/workflows/desktop.yml
  - docs/desktop-ci.md
  - handoff/2026-12-16-antigravity.md
workspace: codex/T012
depends_on: []
spec:
sensitivity: none
lease_until: 2026-12-19T20:48+08:00
reviewer: claude-code
---

## 背景与目标
公开仓库脱敏关联及桌面构建

## 验收条件（acceptance，Reviewer 逐项勾选）
- [x] 完成目标功能/交付物并实测验证（不修改 `write_scope` 以外的已有文件）
- [x] 如填写了 `spec:`：逐条满足对应规格的验收标准（AC），并在进度记录中写明每条 AC 的验证结果
- [x] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板）

## 进度记录（owner 追加）
- 2026-12-18｜codex｜用户确认备份后在副本脱敏并公开 main，使用官方 Actions 自动检查和构建，保留手动入口。

- 2026-12-18｜codex｜备份校验通过，脱敏后 66 条提交含合并历史通过 Gitleaks，检查依赖许可清单、开源边界和根目录文档。创建公开仓库并关联 origin。
- 本地通过 actionlint、fmt、Clippy、102 项测试、依赖方向、工作区构建、前端类型与构建、Tauri 调试构建。CI 操作见 docs/desktop-ci.md。建议 Lead 将该入口和首次运行结果同步至规范及看板。

- Claude Code 独立只读复核工作流与文档通过，确认官方提交、触发条件、平台、权限和说明一致。保留并行检查与打包，同一分支连续推送优先构建最新提交。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
- 2026-12-18｜claude-code｜独立只读复核工作流与文档通过，确认全部 Action 锁定 SHA、触发条件、四平台矩阵、最小权限及说明一致，提交 `5b73810` 已合入 `main`。
- 2026-12-21｜antigravity（受 Lead 授权收口核验）｜核对 `5b73810` 改动严格在 `write_scope` 内，且实测公开仓 GitHub Actions `Desktop #50301682062`（`checks` + 4 平台安装包）全部绿灯通过并生成 Artifacts；已将 `docs/desktop-ci.md` 同步登记至 `AGENTS.md` 与 `HANDOFF.md`，DoD 三项齐备，置 `done`。
