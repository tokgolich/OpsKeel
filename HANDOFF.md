# 项目状态与交接看板（HANDOFF.md）

> 先读 `AGENTS.md` 与 `docs/AGENT-PROTOCOL.md`，再读本文件。**本文件仅 Lead 改写**；其他 Agent 的日志写在 `handoff/`，诉求写在任务卡。

- **最后更新**：2026-12-12（claude-code，代 Lead 初始化）
- **当前 Lead**：用户
- **当前阶段**：设计阶段，尚无代码。已完成产品设计草案、协作骨架、开源协议与前端框架决策；T001 契约草案与 T002 调研已交 review；下一步是用户确认 T001 第 16 节决策并锁定契约，然后开工 T003。Git 已初始化，按用户要求暂不提交。

## 1. 已敲定的关键决策（受保护：推翻须先写 ADR 并经用户确认）
1. **项目定位与范围**：AI 原生开发运维工作台，面向 IT 从业者；MVP 只做数据库（MySQL / PG / SQLite / Redis）、服务器（SSH / SFTP / 端口转发 / 日志）、AI 底座（工具调用 Agent、MCP Server、BYOK、策略引擎、审计）。详见 `docs/design.md`。
2. **项目名**：OpsWard（中文名：维卫）；域名与商标 [待验证]。
3. **开发位置**：用户决定直接在 `projects-oss/opsward/` 开发（2026-12-12），不走 `projects-private` 先行流程。
4. **技术栈 / 核心选型**：Tauri 2 + Rust 核心；前端 React + TypeScript + Vite（Zustand、TanStack Query、shadcn/ui + Tailwind），用户 2026-12-12 确认。具体组件库（编辑器、表格、终端、AI 对话）在 T001 中按 Star 数与活跃度实测后确定。
4.1 **开源协议**：Apache-2.0，用户 2026-12-12 确认；理由：专利授权、第 6 条不授予商标权以保护“OpsWard / 维卫”品牌、对企业友好，适配开源核心 + 商业版模式。`LICENSE`、`NOTICE` 已就位。
5. **启用扩展包与关键红线**：Core + Profile A + Profile D；最高红线为“开发测试只连本地容器/沙箱，严禁连真实生产环境”与“凭据不入仓、不进模型”。
6. **已锁定的共享契约**：架构原则“一份能力，四个入口 + 统一策略引擎与审计”（`docs/design.md` 第 3 节）。具体接口契约暂无，待 T001 产出并确认后锁定。

## 2. 当前目录状态
- `AGENTS.md` / `CLAUDE.md` / `GEMINI.md`：总控规范（单源软链接）
- `docs/`：`design.md`（产品设计）、`AGENT-PROTOCOL.md`（协作协议）、`20261212-oss-landscape.md`（竞品与依赖调研）、`20261212-capability-policy-contract.md`（能力与策略契约草案，未锁定）
- `OSS-PLAN.md`：开源范围与商业版边界
- `tasks/`：T001～T003 任务卡
- `handoff/`：分 Agent 交接日志
- `samples/`：空，预留回归评测集
- `crates/`、`app/`、`cli/`：尚未创建（T003）
- `LICENSE`（Apache-2.0 官方原文）、`NOTICE`（版权与商标声明）

## 3. 任务总览（详情见 `tasks/`）
| 任务 | 状态 | 认领人 | 写入边界 |
|---|---|---|---|
| T001-contract-design | review（待用户确认 6 项决策 + 指定复查人） | claude-code | `docs/20261212-capability-policy-contract.md` |
| T002-oss-landscape | review（待指定复查人） | claude-code | `docs/20261212-oss-landscape.md` |
| T003-project-scaffold | todo（依赖 T001） | — | `Cargo.toml`、`Cargo.lock`、`crates/`、`app/`、`cli/`、`dev/`、`rust-toolchain.toml` |

## 4. 最近交接记录索引（只留最近 10 条，更早的见 `handoff/archive/`）
- 2026-12-12｜claude-code｜完成 T001 契约草案与 T002 调研，交 review；调研证伪“定位空白” → `handoff/2026-12-12-claude-code.md`
- 2026-12-12｜claude-code｜项目从 projects-private 迁入 projects-oss，完成跨 Agent 协作骨架初始化 → `handoff/2026-12-12-claude-code.md`
