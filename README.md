# OpsKeel（维卫）

> AI 原生的开发运维工作台：人、内置 AI 与外部 Agent 共用同一套连接与能力，每一步可见、可审批、可回滚、可审计。

**当前状态**：`v0.1.0` 完整开源 MVP 已落地（协议：[Apache-2.0](LICENSE)｜桌面端支持 **macOS Apple Silicon / macOS Intel / Windows x64 / Linux x64** 四平台构建，同步提供 `opskeel` CLI 与 MCP Server）。

> **如实说明当前边界**：本版本已交付数据库、服务器、内置 BYOK Agent、MCP Server、CLI、9 入口桌面端与统一安全审计底座；`crates/opskeel-acp`（ACP Client）当前为**工程骨架预留**（规划于 `v1`）；API 调试、Docker / Kubernetes、对象存储（S3/OSS）与 MCP Client 等能力属 **`v0.2+` 规划**（详见[产品规划与优先级](docs/product-roadmap.md)）；商业版专属模块不放在本仓库（详见[开源规划](OSS-PLAN.md)）。

---

## 一句话定位

不是“传统工具里硬塞一个 AI 聊天框”，而是**让 AI 成为能真正动手、但始终受统一策略引擎与审计链看护的开发运维操作员**，面向程序员、运维与测试等 IT 从业者。

---

## 核心理念与安全红线

### 1. 一份能力，四个入口 + 受控会话层

每项核心能力只在 Rust 核心实现一次，由唯一不可绕过的统一调度器 `opskeel-dispatch` 向全部入口提供服务，共享同一套凭据隔离、风险分级、策略审批、数据脱敏与防篡改审计链：

```text
           ┌─────────────── 能力注册中心与受控会话层（Rust 核心）───────────────┐
           │ 离散能力（15 项）：db.*  redis.*  ssh.exec  ssh.tail_log  sftp.*  │
           │ 人工独占会话：DbSession（SQL 事务）/ PtySession / TunnelSession   │
           └─────┬──────────────┬─────────────────┬─────────────────┬──────────┘
             桌面 GUI       内置 Agent        MCP Server        opskeel CLI
            （人点操作）    （BYOK / 本地）    （外部 Agent）     （脚本 / CI）
                 ↘               ↓                 ↓                ↙
        opskeel-dispatch：策略引擎（环境×风险×主体）+ 脱敏层 + SHA-256 哈希链审计
```

### 2. 「第二道防线」与核心安全红线

OpsKeel 主动引导用户优先在数据库与服务器侧配置只读账号与最小权限账号作为第一道防线，自身承担策略、审批、脱敏与审计的**第二道防线**：

- **凭据彻底隔离**：明文密码、私钥与 Token 仅存系统钥匙串（`opskeel-vault`），界面、内置 Agent、外部 MCP、CLI 与审计日志永不接触明文；老工具导入同样绝不读取私钥正文或保存明文密码。
- **环境分级与保守默认**：支持 `dev` / `test` / `staging` / `prod`，**未标注连接默认按生产处理**；生产环境对自动主体默认只读；**环境标签仅人工可在桌面端修改**（禁止自动主体自降级）。非生产环境支持按会话显式开启「无人值守免审批模式」（限 L0–L3、全程审计标 `unattended`、受运行上限与一键中止约束，严禁用于生产/未标注环境或 L4）。
- **三域精准风险分级（L0–L4）**：基于 `sqlparser`、`tree-sitter-bash` 与 Redis 命令解析进行结构化分级（含 `sudo` / `doas` / `pkexec` / `run0` / `su -c` 等提权包装器的子命令精准分级与清单外严格 `+1` 兜底）；生产与未标注环境的不可逆毁灭级操作（如 `DROP DATABASE`、`rm -rf /`、`FLUSHALL` 等离散 L4 调用）对人工与自动主体**一律硬拒绝**，由 212 条回归样本（`samples/risk/golden.json`）持续守护。
- **写前预览与回滚 SQL 草稿**：生产环境大表写前默认走 ≤ 5 秒超时的只读 `EXPLAIN` 与估算预览（避免事务试跑持锁或触发副作用）；开发/测试环境支持事务试跑抽样差异并回滚（在已开启的 SQL 事务会话内采用 `SAVEPOINT` 防误回滚）；满足条件的单表有界写可自动生成带并发校验的回滚 SQL 草稿（补偿执行仍须重新审批与审计）。
- **双通道会话边界（ADR-002）**：人工独占 `DbSession`、`PtySession`、`TunnelSession`（`StreamSession` 同时支持人工持续跟踪与自动主体带持续超时/最大行数/最大字节数上限及强制脱敏的有界日志流）；**内置 AI、外部 MCP 与 CLI 绝不可向交互终端（PTY）写命令**，AI 建议严禁一键回车发往终端；预发/生产/未标注环境的 PTY 必须经准入确认并默认开启 `asciicast` v2 脱敏录像（仅录 stdout、`0600` 权限、跨分块脱敏，**录像写入故障立即冻结终止会话**并记录审计）。
- **发模必脱敏与防篡改审计**：输出进入模型或外部客户端前经列名、值正则与连接级脱敏并限行截断；所有操作落入本地 SQLite 只追加 SHA-256 哈希链审计（`opskeel-audit`），支持外部锚点导出校验防链尾截断与会话缺口检测，**审计写失败直接阻断结果返回**。

---

## 已实现的核心能力（`v0.1.0`）

### 数据库与 Redis 工作台
- **多引擎支持**：MySQL、PostgreSQL、SQLite、Redis（含 DB-over-SSH 跳板接入）。
- **SQL 工作台**：跨连接多标签与左右分屏、SQL 事务会话（`BEGIN` / `COMMIT` / `ROLLBACK` 与开发/测试 `SAVEPOINT` 试跑预览）、写前预览与带并发校验的回滚 SQL 草稿、按主键受控行编辑（`db.edit_rows`）、脱敏导出（CSV / JSON / SQL）、受控导入（`db.import`）、10 万行虚拟滚动大表与脱敏复制（支持 INSERT / `IN` / JSON / Markdown）、查询历史与代码片段。
- **Redis 工具链**：分批 `SCAN`、`KEYS *` 自动安全改写为受限 `SCAN`、多数据类型查看与 JSON / Gzip / Base64 等值解码、`SLOWLOG` 与大 Key 只读诊断。

### 服务器与终端
- **SSH 连接体系**：支持 `known_hosts` 主机指纹校验、`~/.ssh/config` 解析、`ProxyJump` 多级跳板、MFA / OTP 交互认证与经堡垒机标准 SSH 网关登录。
- **真交互终端（`@xterm/xterm`）**：预发/生产/未标注准入确认、`asciicast` v2 脱敏录像与回放、录像故障冻结告警、终端选区经脱敏并落主审计后送 AI 分析。
- **SFTP、端口转发与日志**：远程文件浏览与写前统一 Diff 预览（超 256 KiB 截断内容强制只读保护防误覆写）、本地仅绑定 `127.0.0.1` 的托管端口转发（断线自动清理）、单机服务日志快照与实时流查看。

### AI 与开放协议
- **内置 BYOK Agent（`opskeel-agent`）**：原生适配 OpenAI 兼容、Anthropic 与 Ollama 本地模型；一切工具调用固定走 `Dispatcher` 完整策略与审计流水线，强制执行最大步数、连续失败重试、总时长与 Token 预算四项运行上限，支持随时一键停止或人工接管，非生产环境可选无人值守模式。
- **MCP Server（`opskeel-mcp`，基于 `rmcp`）**：
  - **默认仅暴露 10 项只读工具**：`db_list_connections`、`db_schema`、`db_explain`、`db_query`（无写授权时默认只读门控）、`db_export`、`redis_scan`、`redis_get`、`ssh_tail_log`、`sftp_list`、`sftp_read`；
  - **5 项写/执行工具显式授权**：`db_edit_rows`、`db_import`、`redis_command`、`ssh_exec`、`sftp_write`，仅按「外部客户端 × 单一连接」显式授权并在桌面端实时撤权（零缓存立即生效）；
  - **永久屏蔽高危面**：审计检索、修改环境标签、老工具导入、全部交互会话/PTY 与端口转发隧道永不对 MCP 暴露；桌面端未运行时，任何需人工审批的 MCP 请求直接拒绝。
- **完整命令行工具（`opskeel` CLI）**：覆盖 `db`、`redis`、`ssh`、`sftp`、`audit`、`mcp` 六大领域子命令，统一以自动主体 `Principal::Cli` 经策略引擎与审计链执行，支持 `--json` 机器可读输出与确定性退出码（`0` 成功、`2` 参数或连接错误、`3` 策略或审批拒绝、`4` 执行或审计故障）。

### 迁入迁移、审计与桌面端更新
- **5 类老工具非敏感导入向导**：支持导入 Navicat（`.ncx`）、DBeaver（`data-sources.json`）、Xshell（`.xsh`）、SecureCRT（`.ini`）与 Termius（JSON）连接配置，自动规则预演环境分组，所有条目默认落盘为 `Unknown` 且绝不保存或解密密码/私钥。
- **只追加哈希链审计与核验**：本地 SQLite 哈希链检索、完整性校验、外部锚点导出与校验、会话录音与中断缺口检测。
- **安全应用内更新（Tauri 2 Updater）**：启动静默检查（失败不弹窗打扰）+ 发现新版本后提示 + **仅在人工点击确认后下载、Minisign 验签、安装并重启**（从不强制更新，存在活跃 SQL 事务、交互终端或 Agent 任务时自动阻止误重启）。

### 尚未上线与规划范围
- `crates/opskeel-acp`（ACP Client，接入外部编程 Agent 作为大脑）：当前仅为工程骨架预留，计划于 `v1` 实施。
- 单条 API 调试、测试沙箱快照与脱敏缺陷证据包：`v0.2` 候选。
- Docker、Kubernetes 三层权限观测/执行、对象存储（S3/OSS/MinIO/COS）与 MCP Client：`v0.3` 候选。
- 商业版专属能力（端到端加密同步、团队共享连接、RBAC、审批流、集中审计、堡垒机厂商 API 集成等）独立规划，不进入本开源仓库，详见 [OSS-PLAN.md](OSS-PLAN.md)。

---

## 快速开始

### 方式一：下载四平台桌面安装包

#### 1. 获取 GitHub Actions 云端测试安装包（未签名）
推送 `main` 或手动运行 [Desktop 工作流](.github/workflows/desktop.yml) 会并行构建并上传 4 平台安装包 Artifact（保留 14 天，请仅使用 `checks` 与四平台均绿灯通过的运行）：

| 平台 | Artifact 名称 | 安装包格式 |
| --- | --- | --- |
| macOS（Apple Silicon） | `OpsKeel-macos-arm64` | `.dmg` |
| macOS（Intel） | `OpsKeel-macos-x64` | `.dmg` |
| Windows x64 | `OpsKeel-windows-x64` | NSIS `.exe`、`.msi` |
| Linux x64 | `OpsKeel-linux-x64` | `.deb`、`.AppImage` |

- 下载步骤：打开本仓库 **Actions → Desktop**，选择 `main` 上最近一次全绿运行，在页面底部 **Artifacts** 下载对应平台压缩包。
- 首次打开提示：在未接入系统级代码签名与苹果公证前，macOS Gatekeeper 或 Windows SmartScreen 会弹出未知开发者提示；核对来源为官方仓库后，可按 [桌面端签包发布手册 §9](docs/desktop-release.md) 放行。
- 正式 Minisign 签名 Release（含自动更新清单 `latest.json`）的发布、验签与回滚流程见 [docs/desktop-release.md](docs/desktop-release.md) 与 [docs/desktop-ci.md](docs/desktop-ci.md)。

### 方式二：从源码本地构建与运行

#### 前置环境
- **Rust**：`stable` 工具链（含 `clippy`、`rustfmt`，见 [rust-toolchain.toml](rust-toolchain.toml)）
- **Node.js**：`24.x`
- **Tauri 2 系统依赖**：按 [桌面端持续集成](docs/desktop-ci.md) 安装对应平台依赖（Linux 需 `libwebkit2gtk-4.1-dev`、`libayatana-appindicator3-dev`、`librsvg2-dev`、`patchelf`、`libssl-dev`、`libfuse2t64` 等）。

#### 常用开发、测试与构建命令（仓库根目录执行）

```bash
# 1. 安装前端依赖（锁文件统一使用官方源 registry.npmjs.org）
npm --prefix app ci

# 2. 启动桌面端开发模式 / 仅启动前端
cd app && cargo tauri dev
# 或仅跑前端：npm --prefix app run dev

# 3. 运行 opskeel CLI（示例：查看帮助、列出连接、校验审计链、查看 MCP 授权）
cargo run -p opskeel-cli -- --help
cargo run -p opskeel-cli -- db list --json
cargo run -p opskeel-cli -- audit verify
cargo run -p opskeel-cli -- mcp grants

# 4. 格式、Lint、类型检查与架构依赖方向门禁
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
npm --prefix app run typecheck
cargo run --locked -p xtask -- check-deps

# 5. 全量测试（Rust 工作区 + 风险 212 条回归集 + 前端单测）
cargo test --locked --workspace
cargo test --locked -p opskeel-risk --test golden
npm --prefix app run test:updater
node --test app/src/shell/__tests__/shell.test.mjs app/src/bridge/__tests__/bridge.test.mjs app/src/features/__tests__/t034.test.mjs

# 6. 构建工作区、前端与无签名私钥桌面调试包
cargo build --workspace
npm --prefix app run build
cd app && cargo tauri build --debug --no-bundle
```

#### 本地测试沙箱（重要安全红线）
> **严禁使用任何真实生产或他人环境进行开发测试**。仓库提供仅绑定 `127.0.0.1` 的 Docker 测试环境（MySQL 8.4 / PostgreSQL 16 / Redis 7 / sshd，详见 [dev/README.md](dev/README.md)）：

```bash
cp .env.example .env
docker compose -f dev/docker-compose.yml up -d
# 测试完毕停止并清理数据卷：
docker compose -f dev/docker-compose.yml down -v
```

---

## 仓库结构与文档导航

### 目录结构

```text
opskeel/
├── .github/workflows/       # desktop.yml（CI 检查 + 四平台测试包）、release.yml（签包草稿发布）
├── crates/                  # Rust 核心（12 个 opskeel-* crate + xtask 工程依赖校验）
│   ├── opskeel-core/        # 核心领域类型、能力契约与不可伪造执行上下文
│   ├── opskeel-vault/       # 连接元数据 SQLite、系统钥匙串抽象、~/.ssh/config 与 5 类老工具导入
│   ├── opskeel-conn/        # MySQL/PG/SQLite/Redis/SSH/SFTP、PTY、端口转发与 DB-over-SSH 连接层
│   ├── opskeel-risk/        # SQL / Shell / Redis 三域风险分级引擎（含 ADR-001 提权分级）
│   ├── opskeel-policy/      # 策略引擎、审批队列与非生产无人值守
│   ├── opskeel-audit/       # 只追加 SHA-256 哈希链审计、外部锚点校验与 asciicast v2 会话录像
│   ├── opskeel-redact/      # 列名 / 值正则 / 连接级脱敏与输出体量裁剪
│   ├── opskeel-caps/        # 15 项 MVP 统一能力实现（含回滚 SQL 草稿与 SFTP 统一 Diff）
│   ├── opskeel-dispatch/    # 唯一统一调度管线、双通道受控会话枢纽与 MCP 单连接授权存储（McpGrantStore）
│   ├── opskeel-agent/       # 内置 BYOK Agent 运行时（OpenAI / Anthropic / Ollama）
│   ├── opskeel-mcp/         # 基于 rmcp 的对外 MCP Server（默认只读、按连接写授权）
│   ├── opskeel-acp/         # ACP Client（当前为工程骨架预留，规划于 v1）
│   └── xtask/               # 架构依赖方向检查工具（check-deps）
├── app/                     # Tauri 2 桌面客户端（React + TypeScript + Vite 前端 + src-tauri Rust 宿主）
├── cli/                     # 命令行工具（包名 opskeel-cli，二进制名 opskeel）
├── dev/                     # 仅绑定 127.0.0.1 的本地沙箱 docker-compose 环境
├── samples/                 # 脱敏回归样本集（含 samples/risk/golden.json 212 条用例）
├── docs/                    # 设计、契约、ADR、路线图、CI/发布手册与协作协议
├── tasks/ handoff/ outputs/ # 多 Agent 协作任务卡、分 Agent 交接日志与任务验收记录
├── AGENTS.md                # 总控工程与协作规范（CLAUDE.md / GEMINI.md 为指向它的软链接）
├── HANDOFF.md               # 项目状态与决策看板
├── OSS-PLAN.md              # 开源范围与商业版边界
└── LICENSE / NOTICE         # Apache-2.0 协议与商标声明
```

### 核心文档导航

| 文档 | 说明 |
| --- | --- |
| [产品设计](docs/design.md) | 产品定位、竞品缺陷对照、四入口架构、AI 三层次、安全设计与技术选型 |
| [开源规划](OSS-PLAN.md) | 社区开源范围与商业版边界约定 |
| [能力与策略契约](docs/20261212-capability-policy-contract.md) | 已锁定的核心 Crate 依赖方向、能力接口、策略、审批、脱敏、审计与协议契约 |
| [ADR-001：安全规则与写前预览](docs/20261216-adr-001-safety-rules-and-preview.md) | 提权包装器分级、生产只读预览与带并发校验的回滚 SQL 草稿决策 |
| [ADR-002：会话模型与终端边界](docs/20261216-adr-002-session-model-and-terminal-boundary.md) | 双通道会话模型、交互终端 PTY 边界与录像故障冻结策略 |
| [ADR-001 风险回归对比报告](docs/20261221-risk-adr001-regression.md) | 212 条风险分级 Golden Cases 回归验证记录 |
| [产品规划与优先级](docs/product-roadmap.md) | `v0.1` 里程碑拆解与 `v0.2`～`v1` 候选演进路线 |
| [桌面 UI 基线](docs/ui-design.md) | 桌面界面视觉基线与浅/深色主题规范 |
| [桌面前端框架详细设计](docs/frontend-shell.md) | 桌面 9 入口外壳、布局、状态隔离与桥接设计 |
| [桌面端持续集成](docs/desktop-ci.md) | PR 检查项、四平台未签名安装包构建与本地复现命令 |
| [桌面端签包发布手册](docs/desktop-release.md) | Minisign 密钥初始化、草稿 Release 核验、正式公开与紧急回滚 Runbook |
| [桌面端更新器规格](docs/specs/20261221-desktop-updater/spec.md) 与 [技术设计](docs/specs/20261221-desktop-updater/design.md) | 应用内检查更新、Minisign 验签与人工确认重启机制设计 |
| [开源生态与依赖调研](docs/20261212-oss-landscape.md) | 竞品对比与核心第三方依赖实测选型 |
| [本地测试沙箱说明](dev/README.md) | 本地与远程 Docker 沙箱容器启动与端口转发说明 |
| [总控规范](AGENTS.md) / [多 Agent 协作协议](docs/AGENT-PROTOCOL.md) / [状态看板](HANDOFF.md) | 工程纪律、写入边界、门禁与当前项目状态 |

---

## 跨 Agent 协作速查

本仓库遵循 [AGENTS.md](AGENTS.md) 与 [docs/AGENT-PROTOCOL.md](docs/AGENT-PROTOCOL.md)（2026-12-13 Parallel / tracked 规范）：

- **接手顺序**：`AGENTS.md` → `docs/AGENT-PROTOCOL.md` → `HANDOFF.md` → 目标 `tasks/` 任务卡 → 相关 `docs/`。
- **建卡、认领与隔离开发**：在 `main` 上优先使用 `task.py new` 建卡、`claim.py` 原子认领（或按协议 §2 手动单独提交认领）；在独立分支 `agent/<agent>/<任务号>` 与 `.worktrees/<任务号>/` 中开发，严格只写任务卡 `write_scope` 内路径，禁止直接在 `main` 裸改。
- **提交与独立复查**：所有提交统一执行 `git -c user.name=<agent> -c user.email=<agent>@agents.local commit` 并附 `Agent: <agent>` 尾注；`Reviewer ≠ Worker` 独立复查，Worker 交 `review` 时**不得勾选**任务卡验收复选框。
- **交接与收尾**：在 `handoff/YYYY-MM-DD-<agent>.md` 追加会话日志（只追加，不改他人日志）；宣告完成前核对 DoD 三项（活文档正文 / 规范入口 / `HANDOFF.md` 看板，由 Lead 同步看板）。

---

## 开源协议与商标声明

本项目采用 [Apache License 2.0](LICENSE) 开源许可协议。

“OpsKeel” 与 “维卫” 为本项目名称，Apache License 2.0 第 6 条不授予商标或标识使用许可，详见 [NOTICE](NOTICE)。
