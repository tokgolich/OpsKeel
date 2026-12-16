# 竞品与开源生态调研

- **日期**：2026-12-12（claude-code，任务 T002）
- **目标**：实证核实 `docs/design.md` 第 9 节“跨数据库 + 服务器 + 外部 Agent、带统一安全策略的工作台目前是空白”的判断，并为依赖选型提供数据。
- **方法**：Star 数、最近推送日期、协议均来自 GitHub REST API（`repos/<owner>/<repo>`、`/license`），2026-12-12 实测；AI / MCP / ACP 支持情况来自各项目 README 原文检索；crate 版本与协议来自 crates.io API；npm 包来自 registry.npmjs.org。
- **局限**：只读了 README 与少量源码，未安装试用；README 没写的能力不代表不存在，标为“README 未提及”。

## 1. 结论（先说答案）

**“空白”的判断不成立，需要修正。** 已有三个项目覆盖了 OpsKeel 设计中的关键部分：

| 项目 | 已经做到的 | 与 OpsKeel 的差异 |
|---|---|---|
| **XPipe**（14,683 星，Apache-2.0） | 桌面端连接中心（SSH、容器、虚拟机等），**内置 MCP Server**；默认只开放只读工具，写工具需在设置里整体打开；可给 MCP 客户端追加自定义上下文指令 | 写工具只有“全开 / 全关”一个总开关；未见按命令或 SQL 的风险分级、执行前预览、审计（README 未提及）；数据库不是重点 |
| **mayfly-go**（2,380 星，Apache-2.0） | Web 版统一资源平台（机器、数据库、Redis、Mongo 等），**命令安全拦截在“终端、API、AI Agent 三个入口统一校验”**，有工单审批与 AgentOps | 是需要部署的团队 Web 平台，不是本地桌面工具；拦截规则是正则黑名单；README 未提及 MCP / ACP |
| **Chat2DB**（28,389 星，修改版 Apache-2.0，附加限制条件） | AI 数据库客户端；可选本地 Agent 运行时，支持 Skills、**外部 MCP Server**、文件与终端工具；另有带 MCP 支持的开源 CLI | 以数据库为中心，服务器运维能力弱；协议有附加条件，不是标准开源协议 |

**修正后的差异化定位（建议，需用户确认）**：不是“没人做”，而是没有人把下面几件事同时做好：
1. **本地优先的桌面工具**（区别于 mayfly-go 的部署型 Web 平台）；
2. **数据库与服务器同等深度**（区别于 Chat2DB 偏数据库、XPipe 偏连接）；
3. **细粒度策略引擎**：按单条 SQL / 命令解析风险、写操作事务预览与差异展示、发给模型前脱敏、全入口审计（XPipe 只有总开关，mayfly-go 是正则黑名单）；
4. **协议双向 + ACP**：以上项目 README 均未提及 ACP。

这意味着 OpsKeel 的护城河要落在**策略引擎的精细程度**和**桌面端体验**上，而不是“有 MCP”本身——MCP Server 已经是 XPipe 的现成功能。

## 2. 竞品明细（按 Star 数排序）

| 项目 | Star | 最近推送 | 协议 | 类型 | AI | MCP | ACP |
|---|---:|---|---|---|---|---|---|
| [Tabby](https://github.com/Eugeny/tabby) | 75,823 | 2026-12-11 | MIT | 终端 / SSH | README 少量提及 | 仅第三方插件（tabby-mcp-server） | 未提及 |
| [Warp](https://github.com/warpdotdev/warp) | 66,299 | 2026-12-12 | AGPL-3.0 | Agent 化终端 | 核心卖点 | README 未提及 | 未提及 |
| [DBeaver](https://github.com/dbeaver/dbeaver) | 52,672 | 2026-12-11 | Apache-2.0 | 数据库客户端 | AI Chat 视图 | README 未提及 | 未提及 |
| [1Panel](https://github.com/1Panel-dev/1Panel) | 37,634 | 2026-12-11 | GPL-3.0 | 服务器面板 | 有提及 | README 未提及 | 未提及 |
| [AnotherRedisDesktopManager](https://github.com/qishibo/AnotherRedisDesktopManager) | 34,872 | 2026-12-11 | MIT | Redis 客户端 | 无 | 无 | 无 |
| [WindTerm](https://github.com/kingToolbox/WindTerm) | 32,857 | **2025-03-11** | 无（GitHub 未识别） | 终端 / SSH | — | — | — |
| [JumpServer](https://github.com/jumpserver/jumpserver) | 32,124 | 2026-12-12 | GPL-3.0 | 堡垒机 | 有提及 | README 未提及 | 未提及 |
| [Chat2DB](https://github.com/OtterMind/Chat2DB) | 28,389 | 2026-12-08 | 修改版 Apache-2.0 | AI 数据库客户端 | 核心卖点 | 支持外部 MCP；CLI 支持 MCP | 未提及 |
| [Beekeeper Studio](https://github.com/beekeeper-studio/beekeeper-studio) | 23,980 | 2026-12-11 | GPL-3.0（社区版） | 数据库客户端 | README 未提及 | 未提及 | 未提及 |
| [Wave Terminal](https://github.com/wavetermdev/waveterm) | 22,821 | 2026-12-11 | Apache-2.0 | AI 终端 | BYOK（OpenAI / Claude / Gemini / Ollama），读终端输出、做文件操作 | README 未提及 | 未提及 |
| [Electerm](https://github.com/electerm/electerm) | 15,836 | 2026-12-12 | MIT | 终端 / SSH / RDP / VNC | 有 AI 功能 | MCP Widget | 未提及 |
| [XPipe](https://github.com/xpipe-io/xpipe) | 14,683 | 2026-12-10 | Apache-2.0 | 连接中心 | — | **内置 MCP Server**（默认只读） | 未提及 |
| [Tiny RDM](https://github.com/tiny-craft/tiny-rdm) | 13,190 | 2026-11-27 | GPL-3.0 | Redis 客户端 | 无 | 无 | 无 |
| [RedisInsight](https://github.com/redis/RedisInsight) | 8,965 | 2026-12-11 | SSPL | Redis 客户端 | 少量 | 未提及 | 未提及 |
| [DbGate](https://github.com/dbgate/dbgate) | 7,419 | 2026-12-02 | GPL-3.0 | 数据库客户端 | 少量 | 未提及 | 未提及 |
| [Next Terminal](https://github.com/next-terminal/next-terminal) | 5,695 | 2026-10-18 | Apache-2.0 | 堡垒机 / 审计 | — | — | — |
| [mayfly-go](https://github.com/dromara/mayfly-go) | 2,380 | 2026-12-11 | Apache-2.0 | Web 运维平台 | AI 助手 + AgentOps | README 未提及 | 未提及 |

风险标注：WindTerm 最近推送停在 2025-03-11，且 GitHub 未识别出协议，不作为参考对象；mayfly-go Star 数较低，但功能与我们重合度最高，值得深入研究其拦截规则设计。

### 相关 MCP Server

| 项目 | Star | 最近推送 | 协议 | 说明 |
|---|---:|---|---|---|
| [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers) | 92,770 | 2026-12-11 | MIT → Apache-2.0 迁移中 | 官方参考实现 |
| [MCP Toolbox for Databases](https://github.com/googleapis/mcp-toolbox) | 17,204 | 2026-12-11 | Apache-2.0 | Google 出品的数据库 MCP |
| [DBHub](https://github.com/bytebase/dbhub) | 4,125 | 2026-12-10 | MIT | 多数据库 MCP，强调省 token |
| [ssh-mcp](https://github.com/tufantunc/ssh-mcp) | 950 | 2026-12-11 | MIT | SSH MCP，低星 |
| [Redis 官方 MCP](https://github.com/redis/mcp-redis) | 646 | 2026-12-11 | MIT | 低星，但为官方维护 |

这些都是“单一领域 + 单一入口”的工具，没有跨领域的统一策略与审计。这正是 OpsKeel 可以作为“安全网关”的位置。

## 3. 依赖选型数据

### Rust 侧

| 依赖 | GitHub Star | 最近推送 | crate 最新版 / 日期 | 协议 | 结论 |
|---|---:|---|---|---|---|
| Tauri | 113,559 | 2026-12-11 | — | Apache-2.0 / MIT | 已定 |
| sqlx（仓库已迁至 `transact-rs/sqlx`） | 17,930 | 2026-12-11 | 0.9.1 / 2026-11-18 | MIT OR Apache-2.0 | 采用 |
| redis-rs | 4,284 | 2026-12-11 | 1.8.4 / 2026-12-06 | BSD-3-Clause | 采用，协议兼容 |
| russh | 1,981 | 2026-12-05 | 0.66.1 / 2026-12-05 | Apache-2.0 | 采用；Star 不高但为纯 Rust SSH 主流实现，活跃 |
| portable-pty（wezterm 子 crate） | 29,908（wezterm） | 2026-12-10 | **0.9.0 / 2025-02-11** | MIT | 可用；crate 发版已近两年未更新，需关注 |
| rmcp（MCP 官方 Rust SDK） | 4,218 | 2026-12-11 | 3.13.0 / 2026-12-09 | Apache-2.0 | 采用 |
| agent-client-protocol | 4,863 | 2026-12-11 | 5.9.0 / 2026-12-11 | Apache-2.0 | 采用（ACP 官方实现） |

说明：本地 SQLite 使用 sqlx 自带的 SQLite 驱动，不另引依赖。

### 前端侧

| 依赖 | Star | 最近推送 | 协议 | 结论 |
|---|---:|---|---|---|
| shadcn/ui | 130,437 | 2026-12-10 | MIT | 采用 |
| Zustand | 59,192 | 2026-12-07 | MIT | 采用 |
| TanStack Query | 50,830 | 2026-12-12 | MIT | 采用 |
| Monaco Editor | 47,055 | 2026-12-11 | MIT | 备选 |
| TanStack Table | 28,788 | 2026-12-09 | MIT | 备选（通用表格） |
| Vercel AI SDK | 28,510 | 2026-12-12 | Apache-2.0 | 采用其 UI 流式层（可选） |
| xterm.js | 21,423 | 2026-12-07 | MIT | 采用 |
| assistant-ui | 13,624 | 2026-12-11 | MIT | 采用（AI 对话组件） |
| CodeMirror 6 | 7,797（GitHub 镜像） | GitHub 仓库已归档；npm `@codemirror/view` 6.44.3 于 2026-12-10 发布，源码迁至 code.haverbeke.berlin | MIT | **采用**：GitHub 归档是迁移托管所致，项目本身仍活跃 |
| TanStack Virtual | 7,237 | 2026-12-11 | MIT | 采用（虚拟滚动） |
| Glide Data Grid | 5,467 | 2026-12-06 | MIT | **采用**（结果集主表格，Canvas 渲染） |

协议核查：以上依赖均为 MIT / Apache-2.0 / BSD-3-Clause，与本项目 Apache-2.0 兼容。**不得引入**：Chat2DB（附加条件）、RedisInsight（SSPL）、DbGate / Tiny RDM / Beekeeper / 1Panel / JumpServer（GPL-3.0）的代码；只可参考其设计。

## 4. 可借鉴与需规避

**可借鉴**
- XPipe：MCP 默认只读、写工具需显式开启；允许用户给 MCP 客户端追加“行为约束”上下文。
- mayfly-go：多入口统一拦截；策略结果分“禁止 / 审批 / 仅提醒”三档；工单审批流。
- Wave Terminal：AI 直接读取终端输出作为上下文。
- DBHub：控制返回给模型的数据量，节省 token。

**需规避**
- 只有总开关的权限模型（太粗，用户要么不敢开，要么全开）。
- 仅靠正则黑名单判断风险（易绕过，应做 SQL / shell 语法解析）。
- 把数据库和服务器做成两个割裂的产品。

## 5. 对 `docs/design.md` 的修订建议（交 Lead 决定）
- 第 9 节“目前是空白”改为“已有 XPipe / mayfly-go / Chat2DB 覆盖部分能力，OpsKeel 差异在本地桌面 + 双领域深度 + 细粒度策略引擎 + ACP”。
- 第 3 节补充：MCP Server 默认只读，写工具按连接与环境逐项授权（比 XPipe 的总开关更细）。
