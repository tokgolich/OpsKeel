# 项目状态与交接看板（HANDOFF.md）

> 先读 `AGENTS.md` 与 `docs/AGENT-PROTOCOL.md`，再读本文件。**本文件仅 Lead 改写**；其他 Agent 的日志写在 `handoff/`，诉求写在任务卡。

- **最后更新**：2026-12-16（antigravity，受用户指令将协作规范升级至 2026-12-13）
- **当前 Lead**：用户
- **当前阶段**：工程骨架与核心类型已合并到 main（cargo workspace + Tauri 2 客户端 + CLI，测试与 lint 全通过）。T001、T002 已完成；T003 全部通过（Docker 环境在用户局域网 Linux 主机上验证）；T004 核心类型已合并。T005 风险分级、T006 审计存储已交独立复查。T008 桌面 UI 原型已归档至 main，客户端仍为工程骨架。T009 [产品规划](docs/product-roadmap.md) 已合并，候选扩展未立项。

- **前端下一步**：按[设计基线](docs/ui-design.md)中的场景编号和浅深色截图启动 T010 前端框架详细设计，确认后再实施。
- **既有待办（2026-12-16 独立审查记入，不阻断当前规范升级）**：① 核对 T005、T006、T010 任务分支并同步 `main` 上已过期租约/状态及本看板 T010 登记；② 后续择机更新 `README.md` 过时状态（「设计阶段，尚无代码」）与认领速查。

## 1. 已敲定的关键决策（受保护：推翻须先写 ADR 并经用户确认）
1. **项目定位与范围**：AI 原生开发运维工作台，面向 IT 从业者；MVP 只做数据库（MySQL / PG / SQLite / Redis）、服务器（SSH / SFTP / 端口转发 / 日志）、AI 底座（工具调用 Agent、MCP Server、BYOK、策略引擎、审计）。详见 `docs/design.md`。
2. **项目名**：OpsKeel（中文名：维卫）；域名与商标 [待验证]。
3. **开发位置**：用户决定直接在 `projects-oss/opskeel/` 开发（2026-12-12），不走 `projects-private` 先行流程。
4. **技术栈 / 核心选型**：Tauri 2 + Rust 核心；前端 React + TypeScript + Vite（Zustand、TanStack Query、shadcn/ui + Tailwind），用户 2026-12-12 确认。具体组件库（编辑器、表格、终端、AI 对话）在 T001 中按 Star 数与活跃度实测后确定。
4.1 **开源协议**：Apache-2.0，用户 2026-12-12 确认；理由：专利授权、第 6 条不授予商标权以保护“OpsKeel / 维卫”品牌、对企业友好，适配开源核心 + 商业版模式。`LICENSE`、`NOTICE` 已就位。
5. **启用扩展包与关键红线**：Core + Profile A + Profile D；最高红线为“开发测试只连本地容器/沙箱，严禁连真实生产环境”与“凭据不入仓、不进模型”。
6. **已锁定的共享契约**：架构原则“一份能力，四个入口 + 统一策略引擎与审计”（`docs/design.md` 第 3 节）；**能力注册中心与策略引擎契约** `docs/20261212-capability-policy-contract.md`（2026-12-12 用户确认锁定）。
7. **安全默认值**（用户 2026-12-12 确认）：AI 等自动主体在生产默认只读，可按连接放宽到 L2 需审批，L3/L4 永不放开；生产 L4 对人工也拒绝；桌面端未运行时 MCP 写请求直接拒绝；审计用哈希链。
8. **新增依赖**（用户 2026-12-12 确认）：sqlparser、tree-sitter + tree-sitter-bash、keyring、schemars、jsonschema。
9. **定位修正**（用户 2026-12-12 确认）：竞品已覆盖部分能力，差异化落在本地桌面 + 双领域深度 + 细粒度策略引擎 + ACP，见 `docs/design.md` 第 9 节。
10. **复查人**：T001、T002 及后续任务默认由用户复查。
13. **新增基础依赖与 ID 类型**（用户 2026-12-12 确认）：serde、serde_json、thiserror、async-trait、tokio、sha2、time、uuid；契约中 ID 由 ULID 改为 UUID v7。
14. **核心类型安全约束**（用户 2026-12-12 确认）：风险理由用理由码 + 说明；CLI 一律按自动主体；入口只构造不含环境的 `InvokeRequest`，`InvokeCtx` 字段私有。
15. **审计细则**（用户 2026-12-12 确认，T006 提出）：主体标签由 `Principal::label()` 统一生成；审计记录 MCP 授权 id（`grant_id`）；未注册能力记为 `meta.unknown`；`prev_hash` 唯一索引写入契约；链尾截断用外部锚点解决（T007）。
12. **集成测试环境**（用户 2026-12-12 指定）：本机无 Docker，`dev/` 环境跑在用户局域网 Linux Docker 主机上，经 SSH 端口转发使用；主机名与地址不入仓，见 `dev/README.md`。
11. **工程骨架约定**（用户 2026-12-12 确认）：xtask 为第 13 个 workspace 成员；caps 不得依赖 vault；接受 T003 依赖清单（clap、tauri、react、vite 等）及 MPL-2.0 传递依赖（未修改使用）；npm 锁文件使用官方源。
16. **桌面 UI 设计基线**（用户 2026-12-12 确认，T008）：以[交互原型](outputs/T008/OpsKeel.html)和[对照图集](outputs/T008/Gallery.html)为准。默认浅色，支持深色和跟随系统。主要布局、导航或交互流程调整须先经用户确认。

## 2. 当前目录状态
- `AGENTS.md` / `CLAUDE.md` / `GEMINI.md`：总控规范（单源软链接）
- `docs/`：`design.md`（产品设计）、`AGENT-PROTOCOL.md`（协作协议）、`20261212-oss-landscape.md`（竞品与依赖调研）、`20261212-capability-policy-contract.md`（能力与策略契约，已锁定）、`ui-design.md`（桌面设计基线）、`product-roadmap.md`（产品规划与优先级）
- `OSS-PLAN.md`：开源范围与商业版边界
- `tasks/`：T001～T009 任务卡
- `handoff/`：分 Agent 交接日志
- `samples/`：空，预留回归评测集
- `crates/`（12 个 opskeel-* + xtask）、`app/`（Tauri 2 + React）、`cli/`（opskeel）、`dev/`（docker compose，已验证）、`outputs/T003/`（验收记录与截图）、`outputs/T004/`（核心类型验收记录）、`outputs/T008/`（交互原型、总览、图集及 30 组浅深色参考图）
- `LICENSE`（Apache-2.0 官方原文）、`NOTICE`（版权与商标声明）

## 3. 任务总览（详情见 `tasks/`）
| 任务 | 状态 | 认领人 | 写入边界 |
|---|---|---|---|
| T001-contract-design | done | claude-code | `docs/20261212-capability-policy-contract.md` |
| T002-oss-landscape | done | claude-code | `docs/20261212-oss-landscape.md` |
| T003-project-scaffold | done | claude-subagent | `Cargo.toml`、`Cargo.lock`、`crates/`、`app/`、`cli/`、`dev/`、`rust-toolchain.toml` |
| T004-core-types | done | claude-subagent | `crates/opskeel-core/`、`Cargo.lock`、`outputs/T004/` |
| T005-risk-classify | in-progress | claude-subagent | `crates/opskeel-risk/`、`samples/risk/`、`Cargo.lock`、`outputs/T005/` |
| T006-audit-store | in-progress | claude-subagent | `crates/opskeel-audit/`、`Cargo.lock`、`outputs/T006/` |
| T007-audit-anchor | todo（依赖 T006） | — | `crates/opskeel-audit/src/anchor.rs`、`crates/opskeel-audit/tests/anchor.rs`、`outputs/T007/` |
| T008-ui-baseline | done | codex | `outputs/T008/`、`docs/ui-design.md` |
| T009-product-roadmap | done | codex | `docs/product-roadmap.md`、`docs/design.md` 第 6 节入口 |

> `Cargo.lock` 为自动生成文件，T004～T006 共享；合并冲突时由 Lead 取 main 版本后重新生成，不视为写入边界重叠。

## 4. 最近交接记录索引（只留最近 10 条，更早的见 `handoff/archive/`）
- 2026-12-16｜antigravity｜受用户指令将协作规范由 `2026-12-07` 升级至 `2026-12-13`（Parallel / tracked），经 Claude Code 独立只读审查通过并吸收意见修订 → [交接日志](handoff/2026-12-16-antigravity.md)
- 2026-12-12｜codex｜Claude Opus 5.5 独立复查通过，用户授权合并 T009 → [交接日志](handoff/2026-12-12-codex.md)
- 2026-12-12｜codex｜用户复查通过，代 Lead 合并 T008 桌面 UI 设计基线 → [交接日志](handoff/2026-12-12-codex.md)
- 2026-12-12｜claude-code｜T004 代改三项契约决策、合并；派发 T005、T006 → `handoff/2026-12-12-claude-code.md`
- 2026-12-12｜claude-subagent｜完成 T004 核心类型（接续中断任务）→ `handoff/2026-12-12-claude-subagent.md`
- 2026-12-12｜claude-code｜Lead 修正 T003、合并到 main、清理 worktree、完成 DoD → `handoff/2026-12-12-claude-code.md`
- 2026-12-12｜claude-subagent｜完成 T003 工程骨架 → `handoff/2026-12-12-claude-subagent.md`
- 2026-12-12｜claude-code｜完成 T001 契约草案与 T002 调研，交 review；调研证伪“定位空白” → `handoff/2026-12-12-claude-code.md`
- 2026-12-12｜claude-code｜项目从 projects-private 迁入 projects-oss，完成跨 Agent 协作骨架初始化 → `handoff/2026-12-12-claude-code.md`
