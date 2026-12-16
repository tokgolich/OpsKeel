# 2026-12-12 claude-subagent 交接日志

## T003 工程骨架（分支 `agent/claude-subagent/T003`，worktree `.worktrees/T003`，经 Lead 授权自建）

- **任务**：T003-project-scaffold。搭建 cargo workspace、12 个核心 crate 骨架与依赖方向守护、CLI 空壳、Tauri 2 + React 客户端空壳，以及 dev/ 本地测试环境。当前状态：review。
- **改动文件**：`Cargo.toml`、`Cargo.lock`、`rust-toolchain.toml`、`crates/opsward-*`（12 个）、`crates/xtask`、`cli/`、`app/`（含 `src-tauri/`、`package-lock.json`）、`dev/docker-compose.yml`、`dev/README.md`、`outputs/T003/acceptance-run.txt`、`outputs/T003/app-window.png`、`tasks/T003-project-scaffold.md`（进度与留言），以及本日志。
- **已验证**：以下命令均实跑通过：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`（0 告警）、`cargo test --workspace`（20 个测试）、`cargo run -p xtask -- check-deps`（另做了负向注入实测，能正确报违规）、`npm --prefix app ci`、`npm --prefix app run build`、`cargo build -p opsward-app`、`cargo tauri build --debug --no-bundle`、`cargo tauri dev`。桌面端窗口截图见 `outputs/T003/app-window.png`（只截了该窗口）。
- **未验证 / 风险**：dev/ 的 docker compose 没有实际启动（本机无 Docker）；Windows / Linux 构建未验证；`npm audit` 因镜像不支持未运行；存在 MPL-2.0 传递依赖（Rust 5 个、npm 12 个），需要用户确认；`package-lock.json` 的 resolved 地址指向 npmmirror 镜像。
- **下一步**：等用户复查。安装 Docker 后验证 dev/ 环境。后续任务按契约第 3 节起在 opsward-core 中实现核心类型。
- **需 Lead 决策**：见任务卡留言区 (a)～(e)：xtask 作为第 13 个成员、conn/caps → vault 的依赖方向、依赖清单与 MPL-2.0、`.gitignore` 中的 `build/` 规则、npm 镜像源。另请把常用命令写入 AGENTS.md 3.1。

## 15:30 会话 3（T004 核心类型，分支 `agent/claude-subagent/T004`，worktree `.worktrees/T004`）

- **接续说明**：会话 2（前任实例）认领 T004（main 提交 dd6e25f）并建好 worktree 后因网络中断（ECONNRESET）停止，未留日志；本会话接续。worktree 经 Lead 授权由 Worker 自建。接续时 `git status` 核对：仅任务卡 `status: claimed → in-progress` 一处未提交改动（保留并提交），`crates/opsward-core` 仍是 T003 骨架。
- **任务**：T004-core-types，按契约第 3 节在 `opsward-core` 实现全部共享类型。当前状态：review。
- **改动文件**：`crates/opsward-core/Cargo.toml`、`crates/opsward-core/src/{lib,capability,ctx,risk,decision,output,error}.rs`、`Cargo.lock`、`outputs/T004/acceptance-run.txt`、`tasks/T004-core-types.md`（状态、进度、留言），以及本日志。
- **已验证**：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`（0 告警）、`cargo test --workspace`（47 个测试，其中 opsward-core 28 个，0 失败）、`cargo run -p xtask -- check-deps`（15 个成员通过），均实跑通过，摘要见 `outputs/T004/acceptance-run.txt`。
- **新增依赖**：serde 1.0.230、serde_json 1.0.157、thiserror 2.0.21、async-trait 0.1.92、uuid 1.29.3（v7、serde）、schemars 1.2.3，均为 MIT 或 MIT OR Apache-2.0，均在 T004 允许清单内。
- **未验证 / 风险**：类型形状尚未被下游（T005 风险分级、T006 审计）实际使用，可能需要小调整；`ResultKind::Stream` 暂无对应输出结构。
- **下一步**：等待用户复查；复查通过后由 Lead 合并。
- **需 Lead 决策**：见任务卡留言区 1～8：`RiskAssessment` 字段私有化、`RiskReason` 是否需要机器码、`Preview`/`Output` 结构、交互式 CLI 的人工/自动归属、`InvokeCtx` 序列化方式、`CapabilityId` 规则与 MCP 名称冲突、`params_schema` 类型、T003 占位常量保留。

## T006 审计存储与哈希链（分支 `agent/claude-subagent/T006`，worktree `.worktrees/T006`）

- **任务**：T006-audit-store。按契约第 9 节实现 `opsward-audit`，包括只追加的 SQLite 审计表、哈希链、`verify_chain` 与 `search`。当前状态：review。会话中途因额度中断，恢复后保留未提交的半成品继续写完（阶段性提交 b2da039）。
- **改动文件**：`crates/opsward-audit/{Cargo.toml, migrations/20261212000001_audit_events.sql, src/{lib,chain,event,store,error}.rs, tests/audit_store.rs}`、`Cargo.lock`、`outputs/T006/acceptance-run.txt`、`tasks/T006-audit-store.md`，以及本日志。
- **已验证**：以下命令均实跑，退出码都是 0：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（75 个测试通过，其中 opsward-audit 27 个）、`cargo run -p xtask -- check-deps`。测试只用临时文件和内存 SQLite。
- **设计要点**：规范化采用“类型标签 + 长度前缀 + 固定列序（含列名、seq、版本标签）”，从库中实际存储的值计算哈希；并发写入用 `BEGIN IMMEDIATE`，跨进程同样有效，进程内另加互斥锁，`prev_hash` 上建唯一索引兜底；迁移用 `include_str!` 嵌入，没有启用 sqlx macros。
- **未验证 / 风险**：哈希链本身发现不了末尾若干行被截掉，需要外部锚点；Windows / Linux 未实测；Cargo.lock 含未启用的 sqlx-mysql / postgres / macros 条目。
- **下一步**：等用户复查，通过后由 Lead 合并。
- **需 Lead 决策**：见任务卡留言区 1～5，涉及 principal_label 规则、MCP grant 是否落审计、非法能力 id 怎么记、prev_hash 唯一索引是否回写契约、链头锚点。

## T006 返工（Lead 转达用户决策：留言区第 1、2 项）

- **任务**：T006 返工。把 `Principal::label()` 移到 core，并让 MCP 授权 id（`grant_id`）落审计。当前状态：review。
- **改动文件**：`crates/opsward-core/src/ctx.rs`（经 Lead 授权扩展 write_scope，只改这一个 core 文件）、`crates/opsward-audit/{migrations/20261212000001_audit_events.sql, src/{chain,event,lib,store}.rs, tests/audit_store.rs}`、`outputs/T006/acceptance-run.txt`、`tasks/T006-audit-store.md`，以及本日志。
- **已验证**：fmt、clippy -D warnings、`cargo test --workspace`（77 个测试通过）、check-deps，退出码都是 0。
- **说明**：初始迁移尚未发布，直接修改，没有新增迁移；`CONTENT_COLUMNS` 变为 19 列，规范化版本标签仍为 v1。
- **下一步**：等用户复查。第 3～5 项由 Lead 处理：约定 meta.unknown、回写 prev_hash 唯一索引、新开 T007 链头锚点任务。

## 18:20 会话（T005 风险分级，分支 `agent/claude-subagent/T005`，worktree `.worktrees/T005`）

- **接续说明**：本会话中途因额度中断一次，恢复后核对 `git status`：分支上有 b78c8f0（in-progress），未提交改动仅 `Cargo.lock` 与 `crates/opsward-risk/Cargo.toml`（新增依赖），保留并继续。
- **任务**：T005-risk-classify，在 `opsward-risk` 实现契约第 6 节的 SQL / Shell / Redis 纯函数风险分级。当前状态：review。
- **改动文件**：`crates/opsward-risk/{Cargo.toml,src/*.rs,tests/golden.rs}`、`Cargo.lock`、`samples/risk/golden.json`、`outputs/T005/acceptance-run.txt`、`tasks/T005-risk-classify.md`（状态、进度、留言），以及本日志。
- **已验证**：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（68 个测试）、`cargo run -p xtask -- check-deps` 均实跑通过；回归用例集 139 条（契约 29 + 并列示例 15 + 绕过 85 + 兜底 10）全部通过，并做了负向自检。
- **新增依赖**：sqlparser 0.64.0（Apache-2.0，visitor）、tree-sitter 0.27.2（MIT）、tree-sitter-bash 0.25.1（MIT）；dev：serde、serde_json。传递依赖清单见任务卡。
- **未验证 / 风险**：已知局限 6 条见任务卡进度记录（动态命令名只能判 L3、容器 / 远程执行、符号链接、UDF 副作用等）；部分规则偏严，可能带来审批噪音。
- **下一步**：等待复查；复查通过后由 Lead 合并。
- **需 Lead 决策**：见任务卡留言区 1～6（建议新增理由码、full_table_scan 附加范围、sudo 规则、若干等级取值、依赖确认、DoD 规范入口同步）。
