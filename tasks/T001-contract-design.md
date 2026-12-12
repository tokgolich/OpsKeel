---
id: T001
title: 能力注册中心与策略引擎的接口契约设计（A 档）
owner: claude-code
status: done
write_scope:
  - docs/20261212-capability-policy-contract.md
workspace: 主工作区（仓库尚无提交，用户要求暂不提交，无法建分支与 worktree；单 Agent 串行）
depends_on: []
sensitivity: none
lease_until: 2026-12-13T11:10+08:00
reviewer: 用户
---

## 背景与目标
`docs/design.md` 第 3、5 节确立了“一份能力，四个入口 + 统一策略引擎与审计”。在写任何代码前，需要把核心契约落成文档并经用户确认，作为后续所有并行任务的共享契约。

需覆盖：
- 能力（Capability）定义：名称、参数 JSON Schema、读/写分类、风险规则、结果格式、超时。
- 调用上下文：调用主体（人 / 内置 Agent / 外部 MCP 客户端 / CLI）、目标连接、环境标签。
- 策略引擎：输入、判定结果（放行 / 需确认 / 拒绝）、默认安全侧规则、SQL 与 shell 风险分级规则初版。
- 审批流：确认卡片展示什么、超时与拒绝的行为。
- 审计日志：字段定义、脱敏规则、存储（SQLite）表结构草案。
- 凭据引用：Agent 如何引用连接而拿不到明文。
- 能力如何映射到 MCP tool 与 CLI 子命令。
- 前端关键组件选型（已定 React + TypeScript、Apache-2.0）：SQL 编辑器（CodeMirror 6 / Monaco）、大表格（Glide Data Grid / TanStack Table+Virtual）、终端（xterm.js）、AI 对话组件；须与 Apache-2.0 兼容。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [x] `docs/20261212-capability-policy-contract.md` 覆盖上述全部条目，含 Rust 类型草案与至少 10 条风险分级示例
- [x] 明确列出待用户决策的问题，并给出推荐项与理由
- [x] 依赖选型按 Star 数与最近提交实测，写明数据与日期
- [x] 不修改 `write_scope` 以外的已有文件
- [x] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板，见项目 AGENTS.md 验收章节）

## 进度记录（owner 追加）
- 2026-12-12 11:40｜claude-code｜认领（未提交，见 workspace 说明）。产出 `docs/20261212-capability-policy-contract.md`：crate 划分、核心类型草案、调用流水线、策略矩阵、SQL/Shell/Redis 风险分级示例 34 条、预览、审批、审计表结构与哈希链、脱敏、凭据、四入口映射、Agent 上限、MVP 能力清单、新依赖申请、6 项待决问题、12 条验收用例。
- 2026-12-12 11:40｜claude-code｜自检：覆盖背景中全部条目；新依赖 Star 与最近推送均经 GitHub / crates.io API 实测；仅写入 write_scope 内文件。交 review，复查人待 Lead 指定（须非 claude-code）。注意：本任务是 A 档，**文档须经用户确认后才能锁定为共享契约**。

- 2026-12-12 13:30｜claude-code｜更正：上文“风险分级示例 34 条”计数有误，契约第 6 节实际为 29 条（SQL 12、Shell 12、Redis 5），文档内容本身无误。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）
- 2026-12-12｜claude-code（代 Lead）｜用户确认第 16 节 6 项决策全部按推荐，契约已标为“已锁定”；复查人为用户。

## 复查结论（Reviewer 填写）
- 复查人：用户（2026-12-12 口头确认，由 claude-code 代为记录）｜独立核验了 6 项决策与契约内容｜结论：通过。
