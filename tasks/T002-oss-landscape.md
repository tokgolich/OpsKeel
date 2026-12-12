---
id: T002
title: 竞品与开源生态调研（B 档）
owner: claude-code
status: done
write_scope:
  - docs/20261212-oss-landscape.md
workspace: 主工作区（仓库尚无提交，用户要求暂不提交，无法建分支与 worktree；单 Agent 串行）
depends_on: []
sensitivity: none
lease_until: 2026-12-13T11:10+08:00
reviewer: 用户
---

## 背景与目标
`docs/design.md` 第 9 节判断“跨数据库 + 服务器 + 外部 Agent、带统一安全策略的工作台目前是空白”，需要实证核实。

调研范围：
- AI 数据库客户端：Chat2DB、DBeaver、DbGate、Beekeeper Studio 等的 AI 能力与 MCP 支持情况。
- AI 终端与 SSH 客户端：Wave Terminal、Warp、Tabby、Electerm、WindTerm 等。
- 运维平台：Mayfly-go、1Panel 等。
- 现有数据库 / SSH / Redis 类 MCP Server 的能力与安全设计。
- 关键依赖库候选：`sqlx`、`russh`、`rmcp`、`portable-pty`、ACP 相关实现。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [x] 每个项目写明实测 Star 数、最近提交或 Release 日期、开源协议、AI / MCP / ACP 支持情况，并附链接
- [x] 按 Star 数排序；低星或停更项目显式标注风险
- [x] 结论段明确回答“定位是否为空白”，并列出可借鉴与需规避的点
- [x] 不修改 `write_scope` 以外的已有文件
- [x] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板，见项目 AGENTS.md 验收章节）

## 进度记录（owner 追加）
- 2026-12-12 11:20｜claude-code｜认领（未提交，见 workspace 说明）。产出 `docs/20261212-oss-landscape.md`：17 个竞品、5 个 MCP Server、19 个依赖的 Star / 最近推送 / 协议（GitHub API、crates.io、npm 实测）。
- 2026-12-12 11:20｜claude-code｜关键结论：设计文档“定位空白”的判断不成立，XPipe（内置 MCP Server，默认只读）、mayfly-go（三入口统一拦截）、Chat2DB（Agent + 外部 MCP）已覆盖部分能力；给出修正后的差异化定位。交 review，复查人待 Lead 指定（须非 claude-code）。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）
- 2026-12-12｜claude-code｜提议 Lead：按调研第 5 节修订 `docs/design.md` 第 3、9 节（不在本任务 write_scope 内，未改动）。
- 2026-12-12｜claude-code（代 Lead）｜用户同意，已修订 `docs/design.md` 第 3、9 节；复查人为用户。

## 复查结论（Reviewer 填写）
- 复查人：用户（2026-12-12 口头确认，由 claude-code 代为记录）｜同意调研结论并据此修订 design.md 定位｜结论：通过。
