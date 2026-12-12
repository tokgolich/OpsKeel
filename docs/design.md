# OpsWard 产品设计

> 版本：v0.2（2026-12-12，按 T002 调研修订第 3、9 节）
> 来源：对竞品 Xboard（xboard.com.cn，v2.1.0）的官网文案、公开版本接口与客户端二进制的静态分析，加上产品构想。标注“判断”的内容为个人观点，立项前需复核。

## 1. 定位

**一个程序员、AI 和团队共用的基础设施操作台。**

- 人用图形界面操作，AI 用工具操作，两者面对同一套连接和能力。
- AI 每一步做了什么都能看到、能审批、能回滚、有记录。
- 对外完全开放：外部 Agent 能接进来用你的能力，你的 Agent 也能用外部的模型和工具。

目标用户：开发、运维、测试等 IT 从业者；先个人，后团队。

## 2. 竞品 Xboard 的缺陷与对应设计

| Xboard 现状（已核实） | OpsWard 做法 |
|---|---|
| AI 只调用 `/chat/completions` 生成文本，没有 tool_calls / 函数调用 | 带工具调用的多步 Agent：计划 → 审批 → 执行 → 验证 |
| 没有 MCP、ACP 协议实现，只能配 API Key（DeepSeek / 通义 / OpenAI） | 双向开放协议（见第 3 节） |
| 宣称替代 12 类工具，数据库只有 MySQL 系做得深 | MVP 只做 3 件事，做深 |
| 闭源，但保管全部生产凭据 | 开源核心，凭据进系统钥匙串，可审计 |
| 1.4.0 之后每个版本都强制更新 | 稳定版 / 尝鲜版双渠道，从不强制更新 |
| 无 Linux 版 | 三端同时发布 |
| 两名维护者、上线约 3 周，持续性存疑 | 开源核心：停更了用户也带得走 |

Xboard 值得借鉴的点：体积小（Tauri，约 20 MB）、本地优先、BYOK、本地多版本服务管理（MySQL / Redis / Java 多版本并存）、价格低。

## 3. 核心架构：一份能力，四个入口

```
              ┌──────────── 能力注册中心（Rust 核心）────────────┐
              │ db.query  db.schema  redis.scan  ssh.exec        │
              │ sftp.read  http.send  log.tail  docker.ps ...    │
              └──┬───────────┬──────────────┬──────────────┬─────┘
            图形界面      内置 Agent      MCP Server       CLI
           （人点按钮）  （内置智能体）  （外部 Agent）  （脚本 / CI）
                     ↘          ↓            ↓          ↙
                   策略引擎（权限 / 风险 / 审批） + 审计日志
```

每项能力的定义包含：名称、参数 JSON Schema、风险等级规则、是否写操作、结果格式。四个入口都只是同一定义的不同外壳；所有调用必须经过同一个策略引擎和审计日志。

### 协议接入

1. **MCP Server**：让 Claude Code、Codex、Cursor 直接使用 OpsWard 里管理的数据库和服务器连接，受同一套权限策略约束。**默认只暴露只读能力**，写能力按“客户端 × 连接”逐项授权（比 XPipe 的全局总开关更细）。
2. **MCP Client**：挂载用户自己的 MCP（Jira、Grafana、K8s、飞书等），内置 Agent 一起调用。
3. **ACP Client**：Agent 的大脑可换成 Claude Code、Codex、Gemini CLI，复用用户已有订阅。
4. **模型自带**：OpenAI 兼容、Anthropic 兼容、Ollama 等本地模型、国产模型。

## 4. AI 的三个层次

### 第一层：嵌在每个操作里
- SQL 编辑器：基于真实表结构补全；自然语言写 SQL；解读 EXPLAIN 并给出索引建议。
- 终端：报错后在旁边给出原因和修复命令；自然语言改配置。
- 结果集和日志：选中即可解释、统计、找异常。
- 接口测试：粘贴 curl 或接口文档，生成请求和断言。

### 第二层：Agent 工作区
- 用户给目标，例如“订单服务 502 了，查原因”。
- Agent 列计划 → 依次 SSH 看进程和日志、查数据库连接数、查 Redis 内存 → 输出排查报告。
- 每一步都在界面里实际打开标签页执行，用户可随时接管。

### 第三层：基础设施上下文与长期记忆
- 自动索引：表结构、服务器清单、服务、端口、部署路径、依赖关系，组成关系图。
- 运维手册（Runbook）：处理过的故障沉淀成手册，Agent 复用。
- 连接备注：“这台是主库”“订单表数据量很大，禁止全表扫描”，Agent 必须遵守。

## 5. 安全设计

- **环境分级**：开发 / 测试 / 生产。生产默认只读，AI 写操作必须人工审批。
- **风险分级**：解析 SQL 与 shell 命令。无 WHERE 的 DELETE/UPDATE、DROP、TRUNCATE、`rm -rf`、`systemctl stop`、`kill` 等标为高风险，弹确认卡片。
- **执行前预览**：写 SQL 先在事务中试跑，展示影响行数与数据差异，确认后提交；改文件先展示差异。
- **数据脱敏**：发给模型前对密码、Token、手机号、身份证等打码，可按列配置。
- **凭据隔离**：Agent 只拿连接引用，永远看不到明文；凭据存系统钥匙串；云同步端到端加密。
- **审计日志**：记录主体（人 / 内置 Agent / 哪个外部 Agent）、时间、连接、操作、结果，可检索导出。

## 6. MVP（约 3 个月）

新增功能的建议顺序、版本依赖与验收场景见[产品规划与优先级](product-roadmap.md)。下列范围保持不变，候选扩展需单独确认。

只做三件事：
1. **数据库**：MySQL、PostgreSQL、SQLite、Redis——结构浏览、查询、编辑、导入导出。
2. **服务器**：SSH、SFTP、端口转发、日志查看（tail / grep + AI 分析）。
3. **AI 底座**：工具调用 Agent、MCP Server、BYOK、策略引擎、审计日志。

暂不做：抓包、压测、CI/CD、内网穿透、云笔记、面板类功能（后续通过插件或 MCP 补齐）。

| 阶段 | 内容 |
|---|---|
| v0.x（1～3 月） | MVP，开源发布，开发者社区验证 |
| v1（4～6 月） | ACP、MCP Client、关系图、运维手册、MongoDB、ClickHouse |
| v2（6 月后） | 团队版：共享连接、RBAC、审批流、私有化、堡垒机、SSO |

## 7. 技术选型

| 层 | 选型 |
|---|---|
| 客户端 | Tauri 2 + Rust 核心 |
| 前端 | React + TypeScript + Vite；Zustand、TanStack Query、shadcn/ui + Tailwind；编辑器倾向 CodeMirror 6（比 Monaco 轻），终端 xterm.js，大表格 Glide Data Grid 或 TanStack Table/Virtual（T001 实测后定） |
| 开源协议 | Apache-2.0 |
| 数据库 | `sqlx`（MySQL / PG / SQLite）、`redis` |
| SSH / 终端 | `russh`（纯 Rust、异步友好）、`portable-pty` |
| Agent | Rust 实现能力注册与策略引擎；模型层统一适配 OpenAI / Anthropic / Ollama / ACP |
| MCP | `rmcp`，支持 stdio 与 Streamable HTTP |
| 存储 | 本地 SQLite（配置、审计）、系统钥匙串（凭据）；同步方案待定 |

## 8. 商业模式

| 版本 | 内容 | 价格参考 |
|---|---|---|
| 社区版（开源） | 单机全部功能、BYOK、MCP、基础审计 | 免费 |
| Pro | 加密多设备同步、高级 Agent、托管 AI 额度 | 约 ¥199/年 |
| Team | 共享连接、RBAC、审批流、集中审计 | 按人头 |
| Enterprise | 私有化、SSO、合规报告、堡垒机 | 项目制 |

AI 推理成本主要由 BYOK 与 ACP（用户自有订阅）承担。

## 9. 竞争与风险

- 竞品：XPipe、mayfly-go、Chat2DB、Wave Terminal、Warp、DBeaver、Tabby、Electerm、Xboard 等，数据见 `docs/20261212-oss-landscape.md`。
- 判断（2026-12-12 调研修正）：并非空白。XPipe 已有内置 MCP Server（默认只读、写工具总开关），mayfly-go 已有终端 / API / AI Agent 三入口统一拦截（Web 平台、正则黑名单），Chat2DB 已有 Agent + 外部 MCP（偏数据库）。OpsWard 的差异在于同时做到：本地优先的桌面端、数据库与服务器同等深度、细粒度策略引擎（逐条解析风险、事务预览、脱敏、全入口审计）、支持 ACP。护城河在策略引擎的精细程度，而不是“有 MCP”本身。
- 主要风险：AI 误操作导致事故（对策：生产默认只读 + 审批 + 预览）；范围失控（对策：MVP 守住三件事）。
- 护城河：成为“外部 Agent 操作基础设施的安全网关”——连接、权限、审计、上下文都在这里，换模型也离不开。

## 10. 待决问题

- [x] 开源协议：Apache-2.0（2026-12-12 确认）
- [x] 前端框架：React + TypeScript（2026-12-12 确认）
- [ ] 域名与商标核查
- [ ] 同步方案：CRDT 还是简单版本合并
- [ ] MVP 首个验证场景：数据库 Agent 还是故障排查 Agent
