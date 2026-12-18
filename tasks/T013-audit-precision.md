---
id: T013
title: "验证审计记录微秒精度的跨平台行为"
owner: codex
status: review
write_scope:
  - crates/opskeel-audit/tests/audit_store.rs
workspace: codex/T013
depends_on: []
spec:
sensitivity: none
lease_until: 2026-12-19T20:56+08:00
reviewer: claude-code
---

## 背景与目标
验证审计记录微秒精度的跨平台行为

## 验收条件（acceptance，Reviewer 逐项勾选）
- [ ] 完成目标功能/交付物并实测验证（不修改 `write_scope` 以外的已有文件）
- [ ] 如填写了 `spec:`：逐条满足对应规格的验收标准（AC），并在进度记录中写明每条 AC 的验证结果
- [ ] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板）

## 进度记录（owner 追加）
- 2026-12-18｜codex｜首次 Linux CI 暴露整条事件比较未考虑存储微秒精度，只修改测试。

- 在本地固定纳秒后复现，按事件契约独立计算微秒期望值，保留整条记录断言。格式、Clippy、102 项测试、依赖方向和构建通过。Claude Code 复核通过。无需修改产品规范，建议 Lead 同步看板。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
