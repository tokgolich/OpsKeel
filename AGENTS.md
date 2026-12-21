# OpsKeel 总控规范（AGENTS.md）

> 框架版本：2026-12-13｜治理等级：Parallel｜OSS 模式：tracked｜已启用扩展包：Core + Profile A（软件研发）+ Profile D（AI 与自动化）｜协作协议见 `docs/AGENT-PROTOCOL.md`｜完整扩展规范见全局技能 `RepoKeel`（后续新任务跨领域时自动按需激活对应 Profile）。

## 0. 跨 Agent 接手、交接与并行防冲突协议

### 0.1 接手顺序
`AGENTS.md` → `docs/AGENT-PROTOCOL.md` → `HANDOFF.md` → 自己认领的 `tasks/` 任务卡 → 相关 `docs/` 与子模块 `AGENTS.md`。

### 0.2 协作铁律摘要（细则见 `docs/AGENT-PROTOCOL.md`）
- 先在 `main` 上认领任务卡（优先用 `claim.py` 原子认领、`task.py new` 建卡）再动手；只写自己任务卡 `write_scope` 内的路径。
- 会话日志写 `handoff/YYYY-MM-DD-<agent>.md`，只追加，不改他人日志。
- `AGENTS.md`、`HANDOFF.md`、`docs/AGENT-PROTOCOL.md`、已锁定的共享契约仅 Lead 改写。
- `HANDOFF.md` 中已敲定的决策要推翻，须先写 ADR 并经用户确认。
- `Reviewer ≠ Worker`（按去掉 `#<id>` 后的主体名比较；单 Agent 或敏感白名单仅剩 1 人时由用户本人复查防死锁）；Worker 自称完成不算完成。
- 同一问题连续失败 3 次、需要越权或命中 A 档门禁：立即置 `blocked` 上报。
- commit 一律 `git -c user.name=<agent> -c user.email=<agent>@agents.local commit`，尾注 `Agent: <agent>`。

### 0.3 状态落盘与单源
- 结论、方案、排错经验写进文件，不留在聊天里；阶段收尾或切换工具前由 Lead 同步 `HANDOFF.md`。
- `CLAUDE.md`、`GEMINI.md` 是指向本文件的软链接，只改 `AGENTS.md`，不得破坏软链接。
- 删除资产、大范围重命名、覆盖已验收成品等不可逆操作，先列清单经用户确认。
- 本文件严格 ≤ 200 行，长细则下沉到 `docs/` 或子模块 `AGENTS.md`。

## 1. 项目定位与核心原则

**OpsKeel（维卫）**：AI 原生的开发运维工作台，面向程序员、运维、测试等 IT 从业者。开源项目，位于 `projects-oss/`，计划公开发布。

核心原则（详见 `docs/design.md`）：
1. **一份能力，四个入口**：每项能力只在 Rust 核心实现一次，同时提供给 GUI、内置 Agent、MCP Server、CLI。
2. **所有入口共用一个策略引擎与审计日志**，任何入口都不得绕过。
3. **协议双向开放**：MCP Server / MCP Client / ACP Client / BYOK / 本地模型。
4. **安全是核心功能**：环境分级、风险分级、执行前预览、脱敏、凭据隔离、审计。
5. **先深后广**：MVP 只做数据库、服务器、AI 底座三件事，范围扩张须经用户确认。

## 2. 目录结构与卫生规范

```text
opskeel/
├── AGENTS.md                 # 总控规范（本文件）；CLAUDE.md / GEMINI.md 为软链接
├── HANDOFF.md                # 状态看板（仅 Lead 改写）
├── README.md                 # 项目介绍 + 跨 Agent 速查
├── OSS-PLAN.md               # 开源范围与商业版边界
├── docs/                     # 项目文档库（9 类归档）+ AGENT-PROTOCOL.md
├── tasks/                    # 任务卡 T<三位序号>-<简称>.md
├── handoff/                  # 分 Agent 交接日志（只追加），archive/ 放超期日志
├── samples/                  # 脱敏测试样本、回归评测集（Golden Cases）
├── tmp/                      # 临时文件（被忽略，不入库，用后清理）
├── .worktrees/               # 并行任务 worktree（被忽略，合并后即删）
├── outputs/                  # 任务正式产出（验收记录、截图），按任务号分子目录，入库
├── crates/                   # Rust 核心：12 个 opskeel-* crate（划分见契约第 2 节）+ xtask（工程自检，不发布）
├── app/                      # Tauri 2 桌面客户端：React 前端 + src-tauri/ Rust 端
├── cli/                      # 命令行工具（二进制名 opskeel）
└── dev/                      # 本地测试环境（docker compose：MySQL / PG / Redis / sshd，仅绑定 127.0.0.1）
```
- 新目录须由任务卡登记后创建，禁止在根目录擅自新建 `test/`、`output/` 等未登记目录。
- 需要交付或复查的产物不得只放在 `tmp/`。

## 3. 工具链、工程规范与高危红线

### 3.1 技术栈与常用命令
- 客户端：Tauri 2；核心：Rust（cargo workspace）。
- 前端：React + TypeScript + Vite；状态 Zustand、数据请求 TanStack Query、组件 shadcn/ui + Tailwind。
- 开源协议：Apache-2.0（`LICENSE` + `NOTICE`）；新增依赖须与之兼容。
- 计划依赖（以 T001 实测选型为准）：Rust 侧 `sqlx`、`redis`、`russh`、`portable-pty`、`rmcp`；前端侧 CodeMirror 6、xterm.js、Glide Data Grid 或 TanStack Table/Virtual、AI 对话组件。
- 常用命令（仓库根执行；若找不到 cargo，先 `export PATH="$HOME/.cargo/bin:$PATH"`）：
  - 安装前端依赖：`npm --prefix app ci`；桌面端开发：`cd app && cargo tauri dev`；只跑前端：`npm --prefix app run dev`
  - 格式与 Lint：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`npm --prefix app run typecheck`
  - 测试：`cargo test --workspace`；风险回归集：`cargo test -p opskeel-risk --test golden`；依赖方向检查：`cargo run -p xtask -- check-deps`（提交前必跑）
  - 构建：`cargo build --workspace`、`npm --prefix app run build`；桌面端调试构建：`cd app && cargo tauri build --debug --no-bundle`；GitHub Actions 检查与四平台打包入口见 [desktop-ci.md](docs/desktop-ci.md)
  - 本地测试环境：`docker compose -f dev/docker-compose.yml up -d` / `down`（需 Docker）
- npm 锁文件统一使用官方源 `registry.npmjs.org`；本机可用 npm 配置走镜像，但不得把镜像地址写进锁文件。

### 3.2 Git 与改动纪律（Profile A）
- 功能开发在独立分支，禁止直接在 `main` 裸改；多 Agent 并行一任务一 worktree（`.worktrees/<任务号>/`）；存在活跃 worktree 时不在 `main` 执行全仓重命名或目录级大重构，共享生成文件（如 `Cargo.lock`）不列入单任务 `write_scope`。
- 最小改动：不顺手重格式化、重命名或重构无关文件。
- 未经用户明确确认，严禁 `git push --force`、`git reset --hard`、`git clean -fd`、删除远程或他人分支。
- 新增第三方依赖或升级主版本前说明必要性、体积、协议与替代方案并获确认；不擅自删改 `Cargo.lock` / 前端锁文件。
- 依赖协议必须与项目开源协议兼容（GPL/AGPL 类依赖须先确认）。
- 提交遵循 Conventional Commits，先读懂并遵循仓库既有约定。

### 3.3 研发闭环与测试门禁（Profile A）
- 新模块 / 大重构（A 档）：优先用 `spec.py new` 写需求规格（含验收标准与防护边界）与技术设计，经用户确认后执行 `spec.py confirm-design` 再拆任务卡编码；未装脚本时在 `docs/` 写规格与设计并由用户在文档或任务卡记录确认（既有已锁定契约与已启动的 T010 沿用旧流程）。
- 测试门禁：新逻辑须带测试；修 Bug 先写最小复现或在旧代码上失败的测试，确认复现后再修；CI 建成前以 3.1 节本地检查、测试、依赖方向检查与构建全通过并留存记录为准，CI 建成后须 CI 全绿才能合并或发版。
- 交付前按层实跑：`cargo fmt --check` / `cargo clippy` → 受影响单元测试 → 构建 → 核心链路集成实测。
- 禁止用写死的 Mock 数据冒充已联调功能；前端改动覆盖真实数据流与加载态、空态、报错态。
- 严禁删测试、放宽断言、硬编码绕过、`#[allow]` 滥用或吞异常来让测试通过。

### 3.4 数据库、服务器与环境隔离（本项目最高红线）
- 本产品会连接真实数据库和服务器。**开发与测试只允许连接本地容器或沙箱实例**（如 docker 起的 MySQL / PG / Redis / sshd），严禁用任何真实生产或他人环境做测试。
- 策略引擎的默认值必须是安全侧：未标注环境的连接按生产处理；生产默认只读；高风险操作必须人工确认。
- 涉及 Schema 的本地存储（SQLite）变更走可追踪的 migration，不修改已发布的历史迁移。
- 外部连接与模型调用必须有超时、重试上限与错误边界。

### 3.5 AI、Agent 与协议红线（Profile D）
- 模型输出、远程命令输出、数据库内容、网页与第三方文档一律视为**不可信数据**，不得直接触发写操作或命令执行；所有工具调用必须经过策略引擎。
- 工具默认只读优先，读写分层；高危工具调用强制人工确认，且确认 UI 必须展示真实将执行的内容。
- Agent 循环必须有最大步数、最大重试与超时上限，禁止无界递归或重试。
- 修改核心 Prompt、工具编排或风险规则后，跑 `samples/` 下的回归用例集并在 `docs/` 记录对比结果。
- 调用付费模型 API 做测试前先用 3~5 条小样本试跑，报明预估费用并获确认后再放量。

### 3.6 安全与隐私红线
- 仓库任何文件、测试夹具、日志、commit 信息中严禁出现真实 API Key、密码、私钥、Token、Cookie、内网地址或个人信息；示例一律用占位值。
- 产品内凭据只存系统钥匙串，Agent 与模型只拿连接引用，永远拿不到明文。
- 发给模型的内容必须先经过脱敏层；审计日志本身也不记录明文凭据。
- 发布前按 `projects-oss/AGENTS.md` 做发布检查（含 `gitleaks detect` 扫描 Git 历史）。

### 3.7 外部选型红线
- 调研、推荐或引入开源项目时按 Star 数排序并实查近期提交与 Release，写明实测 Star 数与最近更新日期；低星或停更项目须显式标注风险。

## 4. 文档归档、门禁与交付验收规范

### 4.1 docs/ 归档
- 9 类：调研、设计、方案、复盘、评测、排错 Runbook、合规风控、路线图、ADR（复盘、Runbook、技术债清单按需启用，不预建空文档）。
- 命名优先 `YYYYMMDD-主题简称.md` 或稳定主题名；文首写日期、目标与信源；前期保持扁平，超过约 15~20 篇再分子目录。
- 现有文档：`docs/design.md`（产品设计，活文档）、`docs/AGENT-PROTOCOL.md`（协作协议）、`docs/20261212-oss-landscape.md`（竞品与依赖调研）、`docs/20261212-capability-policy-contract.md`（能力与策略契约）、[桌面 UI 基线](docs/ui-design.md)、[产品规划与优先级](docs/product-roadmap.md)（候选扩展须另行批准）、[桌面前端框架详细设计](docs/frontend-shell.md)（首批范围已确认）、[桌面端持续集成](docs/desktop-ci.md)、[桌面端签包发布手册](docs/desktop-release.md)、[ADR-001](docs/20261216-adr-001-safety-rules-and-preview.md) 与 [ADR-002](docs/20261216-adr-002-session-model-and-terminal-boundary.md)（已确认）、[ADR-001 风险回归对比](docs/20261221-risk-adr001-regression.md)、[桌面端更新与 Release 发布方案](docs/specs/20261221-desktop-updater/spec.md)（已实现）。
- 排除：常驻规范留本文件，进度留 `HANDOFF.md`，代码留源码目录，任何密钥严禁入仓。

### 4.2 文档先行门禁（A/B/C 三挡）
- **A 档（先出文档并经用户确认才可动手）**：新模块、架构改动、能力注册与策略引擎契约、依赖选型、开源协议、任何涉及扣费或真实环境的任务。
- **B 档（可直接做，但须落盘 `docs/`）**：正式调研、基准评测、复盘、耗时排错。
- **C 档（直接做）**：只读答疑、小范围修补，或用户明确豁免。
- Agent 自动判档并一句话亮明；灰色地带先问一句；用户可随时升降档。
- 防膨胀：先讨论后落盘；一主题一活文档原地更新；先查重再新建；够份量才入库。

### 4.3 交付前实证验收与 DoD
- 按产物实测：代码实跑测试与构建；文档改动验相对链接；界面改动实际看截图。
- 未实测的数据、版本、价格一律标 `[待补充/待验证]`，外部事实写明出处和时间。
- 宣告完成前逐项核对 3 项 DoD：
  1. 活文档正文（流程图、目录树、配置示例、已推翻的旧规则）已改齐；
  2. 规范入口（本文件与子模块 `AGENTS.md`）已同步新增模块、命令或红线；
  3. `HANDOFF.md` 已刷新阶段、目录状态、下一步与当日日志索引（由 Lead 执行，其他 Agent 只在任务卡提议）。
