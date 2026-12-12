# OpsWard（维卫）

> AI 原生的开发运维工作台：人、AI 与外部 Agent 共用同一套连接与能力，每一步可见、可审批、可回滚、可审计。

状态：`实验中`（设计阶段，尚无代码）

## 一句话定位

不是“工具里加个 AI 聊天框”，而是**让 AI 成为能真正动手、但始终被安全策略看护的运维操作员**。面向程序员、运维、测试等 IT 从业者。

## 核心理念

1. **一份能力，四个入口**：每项能力（执行 SQL、读远程文件、扫描 Redis 键、重启服务……）只实现一次，同时提供给图形界面、内置 Agent、MCP Server、命令行工具。
2. **协议双向开放**：作为 MCP Server 把连接开放给 Claude Code / Codex / Cursor；作为 MCP Client 挂载用户自己的 MCP；作为 ACP Client 把外部编程 Agent 当大脑；同时支持自带 API Key 和本地模型。
3. **安全是核心而非附加**：环境分级、风险分级、执行前预览、数据脱敏、凭据隔离、全量审计。
4. **先深后广**：第一版只做数据库、服务器、AI 底座三件事。

## 文档

- [产品设计](docs/design.md)：定位、竞品缺陷对照、架构、AI 三层能力、安全设计、MVP、技术选型。
- [开源规划](OSS-PLAN.md)：哪些模块开源、哪些只留在私有版。

## 目录（规划）

```
opsward/
├── docs/            # 设计文档
├── crates/          # Rust 核心（连接层、能力注册、策略引擎、Agent 运行时、MCP）
├── tasks/ handoff/  # 多 Agent 协作：任务卡与交接日志
├── app/             # Tauri 2 桌面客户端前端
└── cli/             # 命令行工具
```

商业版专属模块（同步、团队、审批流等）不放在本仓库，见 [OSS-PLAN.md](OSS-PLAN.md)。

## 跨 Agent 交接速查

- **开工读什么**：`AGENTS.md` → `docs/AGENT-PROTOCOL.md` → `HANDOFF.md` → 自己认领的 `tasks/` 任务卡。
- **怎么认领**：在 `main` 上把任务卡 `owner` 写成自己的 Agent 名、`status: claimed`、填租约，立即单独提交；Lead 再建分支与 `.worktrees/<任务号>/`。
- **收尾写什么**：自己任务卡的进度记录与续租；`handoff/YYYY-MM-DD-<agent>.md` 追加会话日志；交 `review` 前核对 DoD 三项。
- **切换 Agent 话术**：“先读 AGENTS.md、docs/AGENT-PROTOCOL.md 和 HANDOFF.md，然后认领 tasks/ 里的 T00X。”

## 开源协议

[Apache License 2.0](LICENSE)。“OpsWard / 维卫”名称不随协议授权使用，详见 [NOTICE](NOTICE)。
