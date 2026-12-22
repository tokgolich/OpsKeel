# 项目状态与交接看板（HANDOFF.md）

> 先读 `AGENTS.md` 与 `docs/AGENT-PROTOCOL.md`，再读本文件。**本文件仅 Lead 改写**；其他 Agent 的日志写在 `handoff/`，诉求写在任务卡。

- **最后更新**：2026-12-22（antigravity，T034 桌面端 9 入口完整联调二轮审查通过并合入 `main`，进入最终 Wave E `T035` 开源合规核查、推送 GitHub 四平台云端打包验收与更新 `README.md`）
- **当前 Lead**：用户
- **当前阶段**：`v0.1-alpha`（`T001`～`T025`）与 `v0.1-beta`/`v0.1.x` 全部 9 项开发任务（`T026`～`T034`）均已独立复审加固通过并合入本地 `main`（全仓 Rust 457 passed + 前端 41 passed + `xtask check-deps` 15 成员全绿 + 无私钥 `tauri build --debug --no-bundle` 通过）。现进入最终收官 Wave E（`T035`）：执行首次开源安全合规与许可核查 → 推送 `origin/main` 验收 GitHub Actions 四平台（Linux/Windows/macOS arm64/macOS x64）云端打包全绿 → 最后更新根目录 `README.md` 与最终收口。

- **前端下一步**：桌面端全部 9 个一级入口真实联调（含跨连接多标签分屏、SQL 事务/回滚草稿/10 万行虚拟大表、Redis、xterm.js 交互终端录像回放、SFTP Diff、端口转发、服务日志、内置 Agent/BYOK、5 类老工具导入、审计锚点/缺口与 MCP 单连接写授权）已于 `T034` 全部落地，待 `T035` 四平台云端打包验收完成后即可公开发布。
- **既有待办（不阻断）**：后续择机更新 `README.md` 过时状态（「设计阶段，尚无代码」）与认领速查。

## 1. 已敲定的关键决策（受保护：推翻须先写 ADR 并经用户确认）
1. **项目定位与范围**：AI 原生开发运维工作台，面向 IT 从业者；MVP 只做数据库（MySQL / PG / SQLite / Redis）、服务器（SSH / SFTP / 端口转发 / 日志）、AI 底座（工具调用 Agent、MCP Server、BYOK、策略引擎、审计）。详见 `docs/design.md`。（2026-12-16 经 [ADR-002](docs/20261216-adr-002-session-model-and-terminal-boundary.md) 与[产品规划](docs/product-roadmap.md) v2 细化为 `v0.1-alpha` / `v0.1-beta` / `v0.1.x` 三步交付，社区版覆盖跳板机/MFA/经堡垒机标准 SSH 网关登录与老工具导入，宿主机本地终端移出首次开源。）
2. **项目名**：OpsKeel（中文名：维卫）；域名与商标 [待验证]。
3. **开发位置**：用户决定直接在 `projects-oss/opskeel/` 开发（2026-12-12），不走 `projects-private` 先行流程。
4. **技术栈 / 核心选型**：Tauri 2 + Rust 核心；前端 React + TypeScript + Vite（Zustand、TanStack Query、shadcn/ui + Tailwind），用户 2026-12-12 确认。具体组件库（编辑器、表格、终端、AI 对话）在 T001 中按 Star 数与活跃度实测后确定。
4.1 **开源协议**：Apache-2.0，用户 2026-12-12 确认；理由：专利授权、第 6 条不授予商标权以保护“OpsKeel / 维卫”品牌、对企业友好，适配开源核心 + 商业版模式。`LICENSE`、`NOTICE` 已就位。
5. **启用扩展包与关键红线**：Core + Profile A + Profile D；最高红线为“开发测试只连本地容器/沙箱，严禁连真实生产环境”与“凭据不入仓、不进模型”。
6. **已锁定的共享契约**：架构原则“一份能力，四个入口 + 统一策略引擎与审计”（`docs/design.md` 第 3 节）；**能力注册中心与策略引擎契约** `docs/20261212-capability-policy-contract.md`（2026-12-12 用户确认锁定；2026-12-16 经用户终审通过 [ADR-001](docs/20261216-adr-001-safety-rules-and-preview.md) 与 [ADR-002](docs/20261216-adr-002-session-model-and-terminal-boundary.md) 同步修订）。
7. **安全默认值**（用户 2026-12-12 确认，2026-12-16 经 ADR-001 / ADR-002 细化）：AI 等自动主体在生产默认只读，可按连接放宽到 L2 需审批，L3/L4 永不放开；生产/未标注环境 L4 对人工硬拒绝仅管离散 `invoke`（人工交互终端 PTY 为经准入确认与录像审计的受控例外）；环境标签仅人工桌面端可改；非生产环境允许用户按任务/会话显式开启「无人值守免审批模式」（限 L0–L3、全程审计标 `unattended`、可一键中止，严禁用于生产/未标注或 L4）；桌面端未运行时 MCP 写请求直接拒绝；审计用哈希链。
8. **新增依赖**（用户 2026-12-12 确认）：sqlparser、tree-sitter + tree-sitter-bash、keyring、schemars、jsonschema。
9. **定位修正**（用户 2026-12-12 确认）：竞品已覆盖部分能力，差异化落在本地桌面 + 双领域深度 + 细粒度策略引擎 + ACP，见 `docs/design.md` 第 9 节。
10. **复查人**：T001、T002 及后续任务默认由用户复查。
13. **新增基础依赖与 ID 类型**（用户 2026-12-12 确认）：serde、serde_json、thiserror、async-trait、tokio、sha2、time、uuid；契约中 ID 由 ULID 改为 UUID v7。
14. **核心类型安全约束**（用户 2026-12-12 确认）：风险理由用理由码 + 说明；CLI 一律按自动主体；入口只构造不含环境的 `InvokeRequest`，`InvokeCtx` 字段私有。
15. **审计细则**（用户 2026-12-12 确认，T006 提出）：主体标签由 `Principal::label()` 统一生成；审计记录 MCP 授权 id（`grant_id`）；未注册能力记为 `meta.unknown`；`prev_hash` 唯一索引写入契约；链尾截断用外部锚点解决（T007）。
12. **集成测试环境**（用户 2026-12-12 指定）：本机无 Docker，`dev/` 环境跑在用户局域网 Linux Docker 主机上，经 SSH 端口转发使用；主机名与地址不入仓，见 `dev/README.md`。
11. **工程骨架约定**（用户 2026-12-12 确认）：xtask 为第 13 个 workspace 成员；caps 不得依赖 vault；接受 T003 依赖清单（clap、tauri、react、vite 等）及 MPL-2.0 传递依赖（未修改使用）；npm 锁文件使用官方源。
16. **桌面 UI 设计基线**（用户 2026-12-12 确认，T008）：以[交互原型](outputs/T008/OpsKeel.html)和[对照图集](outputs/T008/Gallery.html)为准。默认浅色，支持深色和跟随系统。主要布局、导航或交互流程调整须先经用户确认。（2026-12-18 归档的 T011 V6 完整产品概念定稿供后续设计与验收参考，不扩充 T008/T010 首发范围。）
17. **桌面前端框架首批范围**（用户 2026-12-16 确认，T010）：批准[桌面前端框架详细设计](docs/frontend-shell.md)第 7 节——首批交付 9 入口浅/深/跟随系统外壳（只持久化白名单外观偏好）；真实联调顺序为「连接列表 → 只读查询 → 审计核对」；暂缓跨连接多标签、分屏、项目切换及 API 调试（2026-12-16 经 ADR-002 将跨连接多标签与分屏排入 `v0.1-beta`，首批外壳范围不变）。
18. **审计哈希规范化标签**（用户 2026-12-16 确认，T006）：适配项目改名，规范化版本标签更新为 `opskeel-audit/v1`（发布前生效）。
19. **风险分级边界与依赖**（用户 2026-12-16 确认，T005）：未识别 Shell 命令按契约 §1 最低 L3；暂不扩展 `opskeel-core` 理由码；`full_table_scan` 仅附于无 WHERE/恒真且无有限 LIMIT 查询；`sudo` 对任意命令 +1（**已由下方决策 #20 及 ADR-001 提权分级表覆盖，后续单独立项更新代码与 `golden.json`**）；`reboot`/L3、`docker volume rm`/L4；接受 `tree-sitter 0.27.x` 与 `ar_archive_writer`（`Apache-2.0 WITH LLVM-exception`）依赖。
20. **产品路线 v2、安全体验与会话边界**（用户 2026-12-16 终审确认，见 [ADR-001](docs/20261216-adr-001-safety-rules-and-preview.md)、[ADR-002](docs/20261216-adr-002-session-model-and-terminal-boundary.md) 与[产品规划](docs/product-roadmap.md)）：① 提权包装器（`sudo`/`doas`/`pkexec`/`run0`/`su -c`）按真实子命令与目标分级、清单外严格 `+1` 兜底（如生产 `sudo systemctl restart` 改 L3 手输连接名，`poweroff`/`stop sshd`/`kill -9 1`/`iptables -F`/`sudo -E` 非只读/解释器与远程脚本/递归删除/未知命令/交互提权锁死 L4）；② 生产写前默认带 5 秒超时的只读 `EXPLAIN` 估算预览，开发/测试支持事务试跑（`DbSession` 内仅用 `SAVEPOINT`），并支持带并发值校验与重审约束的回滚 SQL 草稿；③ 引入双通道会话模型（`DbSession`/`PtySession`/`TunnelSession`/`StreamSession`），AI/MCP/CLI 禁入 PTY 写权限且 AI 建议禁一键回车执行，PTY 录像默认仅录 stdout、`0600` 权限、故障即冻结终止且只追加 `session_started`/`session_closed` 审计，`TunnelSession` 仅限人工且本地默认绑 `127.0.0.1`；④ 砍独立工具箱页改右键微工具、砍桌面定时巡检交 CLI、前置 K8s 三层权限与 MCP Client 至 `v0.3` 候选、补测试三板斧（沙箱快照仅限显式 `dev`/`test`）与对象存储；⑤ 明确 OpsKeel 为「第二道防线」，社区版覆盖跳板/MFA/经堡垒机标准 SSH 网关登录，Enterprise 聚焦厂商 API 级集成。
21. **桌面端检查更新与 GitHub Release 自动发布**（用户 2026-12-21 确认，见[需求规格](docs/specs/20261221-desktop-updater/spec.md)与[技术设计](docs/specs/20261221-desktop-updater/design.md)，指纹 `cc15226b7da47882`）：① 批准引入 `tauri-plugin-updater` `2.14.1`、`tauri-plugin-process` `2.4.0`（`Apache-2.0 OR MIT`）与 SHA 锁定的 `tauri-apps/tauri-action@action-v1.0.1`（`MIT`）；② 客户端默认启动静默检查（失败不弹窗）+ 发现新版本后提示 + 仅人工点击确认后下载、Minisign 验签、安装并重启（禁静默替换）；③ 通过 `tauri.release.conf.json` 与只读 `desktop.yml` 配置分离，独立 `release.yml` 默认创建草稿 Release 供人工核验后公开，正式合并前由维护者本机生成 Minisign 密钥（公钥入仓、私钥存 GitHub Secrets）。
22. **`v0.1-alpha` 补增轻量依赖与前端排期**（用户 2026-12-21 确认）：① 批准引入 `toml` `1.2.3+spec-1.1.0`（`MIT OR Apache-2.0`，供 `T018` `opskeel-policy` 解析 `policy.toml`）与 `regex` `1.13.2`（`MIT OR Apache-2.0`，供 `T019` `opskeel-redact` 值内容正则脱敏）；② Wave 1 优先推进 `T014`（更新器）及 Rust 核心并行线，待 `T014` 合入释出 `app/` 入口后立即补建桌面 9 入口外壳与联调两张实施卡。
23. **`v0.1-beta` 与 `v0.1.x` 完整开源版连续推进与打包顺序**（用户 2026-12-22 确认）：① 暂不提前推送打包，连续建卡（`T026`～`T035`）并按最大并行度完成全部 `v0.1-beta` 与 `v0.1.x` 实施与审查；② 依赖全部采用 T002 已选型兼容协议库（`redis 1.8.5` BSD-3-Clause、`russh 0.66.2` Apache-2.0、`russh-sftp 4.0.0` Apache-2.0、`@xterm/xterm 6.0.0` & `@xterm/addon-fit 0.11.0` MIT，其余复用 `Cargo.lock` 既有 `reqwest`/`flate2`/`base64`/`clap`），且 `T034` 仅允许 `opskeel-app` 作为桌面宿主托管同级入口 `opskeel-agent`/`opskeel-mcp`（严守禁止直接依赖 `caps`/`conn`/`vault` 红线）；③ 全部任务完成后一次性推送 GitHub 验证云端四平台安装包全部构建成功，最后更新 `README.md`。

## 2. 当前目录状态
- `AGENTS.md` / `CLAUDE.md` / `GEMINI.md`：总控规范（单源软链接）
- `.github/workflows/`：`desktop.yml`（只读 PR 检查 + `main`/手动四平台未签名打包 CI）、`release.yml`（Tag/手动触发四平台签包草稿 Release 与 `latest.json`）
- `docs/`：`design.md`（产品设计 v0.3）、`AGENT-PROTOCOL.md`（协作协议）、`20261212-oss-landscape.md`（竞品与依赖调研）、`20261212-capability-policy-contract.md`（能力与策略契约，已锁定并同步 ADR-001/002）、`ui-design.md`（桌面设计基线含 V6 说明）、`product-roadmap.md`（产品规划与优先级 v2）、`frontend-shell.md`（桌面前端框架详细设计，已确认）、`desktop-ci.md`（桌面端持续集成说明）、`desktop-release.md`（桌面端签包发布与回滚 Runbook）、`20261216-adr-001-safety-rules-and-preview.md`（ADR-001）、`20261216-adr-002-session-model-and-terminal-boundary.md`（ADR-002）、`20261221-risk-adr001-regression.md`（212 条风险回归对比报告）、`specs/20261221-desktop-updater/`（桌面端更新与 Release 发布规格与技术设计）
- `OSS-PLAN.md`：开源范围与商业版边界
- `tasks/`：T001～T035 任务卡（`T001`～`T034` 全部 `done`，仅剩最终收官 `T035`）
- `handoff/`：分 Agent 交接日志
- `samples/`：`samples/risk/golden.json`（212 条风险分级回归用例集）
- `crates/`（12 个 opskeel-* + xtask）、`app/`（Tauri 2 + React）、`cli/`（opskeel）、`dev/`（docker compose，已验证）、`outputs/T003/`～`outputs/T006/`（各任务验收记录）、`outputs/T008/`（首批交互原型与 30 组浅深色图集）、`outputs/T011/`（V6 完整概念定稿原型与 48 组双主题参考图）
- `LICENSE`（Apache-2.0 官方原文）、`NOTICE`（版权与商标声明）

## 3. 任务总览（详情见 `tasks/`）
| 任务 | 状态 | 认领人 | 写入边界 |
|---|---|---|---|
| T001-contract-design | done | claude-code | `docs/20261212-capability-policy-contract.md` |
| T002-oss-landscape | done | claude-code | `docs/20261212-oss-landscape.md` |
| T003-project-scaffold | done | claude-subagent | `Cargo.toml`、`Cargo.lock`、`crates/`、`app/`、`cli/`、`dev/`、`rust-toolchain.toml` |
| T004-core-types | done | claude-subagent | `crates/opskeel-core/`、`Cargo.lock`、`outputs/T004/` |
| T005-risk-classify | done | claude-subagent（antigravity 返工收口） | `crates/opskeel-risk/`、`samples/risk/`、`Cargo.lock`、`outputs/T005/` |
| T006-audit-store | done | claude-subagent（antigravity 返工收口） | `crates/opskeel-audit/`、`crates/opskeel-core/src/ctx.rs`、`Cargo.lock`、`outputs/T006/` |
| T007-audit-anchor | done | antigravity（verifier-1 核验） | `crates/opskeel-audit/src/anchor.rs`、`crates/opskeel-audit/tests/anchor.rs`、`outputs/T007/` |
| T008-ui-baseline | done | codex | `outputs/T008/`、`docs/ui-design.md` |
| T009-product-roadmap | done | codex | `docs/product-roadmap.md`、`docs/design.md` 第 6 节入口 |
| T010-frontend-shell | done | codex（antigravity 改名收口） | `docs/frontend-shell.md`、`docs/ui-design.md` |
| T011-ui-v6 | done | codex | `outputs/T011/`、`docs/ui-design.md` |
| T012-desktop-ci | done | codex | `.github/workflows/desktop.yml`、`docs/desktop-ci.md`、`handoff/2026-12-16-antigravity.md` |
| T013-audit-precision | done | codex | `crates/opskeel-audit/tests/audit_store.rs` |
| T014-desktop-updater | done | antigravity（verifier-1 核验） | `app/src-tauri/` 更新器配置与代码、`app/package.json`、`app/src/updater/`、`outputs/T014/` |
| T015-github-release-workflow | done | antigravity（verifier-2 核验） | `.github/workflows/release.yml`、`docs/desktop-release.md`、`outputs/T015/` |
| T016-risk-adr001 | done | antigravity（verifier-1 复审加固） | `crates/opskeel-risk/`、`crates/opskeel-core/src/risk.rs`、`samples/risk/`、`docs/20261221-risk-adr001-regression.md`、`outputs/T016/` |
| T017-vault-connections | done | antigravity（verifier-1 核验） | `crates/opskeel-vault/`、`outputs/T017/` |
| T018-policy-approvals | done | antigravity（verifier-2 核验） | `crates/opskeel-policy/`、`outputs/T018/` |
| T019-redact-engine | done | antigravity（verifier-2 核验） | `crates/opskeel-redact/`、`outputs/T019/` |
| T020-conn-db-readonly | done | antigravity（verifier-1 二轮加固） | `crates/opskeel-conn/`、`outputs/T020/` |
| T021-caps-db-alpha | done | antigravity（verifier-2 复审加固） | `crates/opskeel-caps/`、`outputs/T021/` |
| T022-dispatch-pipeline | done | antigravity（verifier-1 复审加固） | `crates/opskeel-dispatch/`、`crates/opskeel-audit/src/event.rs`、`outputs/T022/` |
| T023-mcp-server-readonly | done | antigravity（verifier-1 复审加固） | `crates/opskeel-mcp/`、`outputs/T023/` |
| T024-frontend-shell-impl | done | antigravity（verifier-2 核验） | `app/src/{App.tsx,styles.css,shell/,bridge/,features/}`、`outputs/T024/` |
| T025-desktop-alpha-wiring | done | antigravity（verifier-2 复审加固） | `app/src-tauri/{Cargo.toml,src/}`、`app/src/{App.tsx,styles.css,bridge/,features/,shell/}`、`outputs/T025/` |
| T026-vault-legacy-importers | done | antigravity（reviewer-1 复审加固） | `crates/opskeel-vault/src/{importers.rs,lib.rs}`、`crates/opskeel-vault/tests/importers.rs`、`outputs/T026/` |
| T027-audit-session-recorder | done | antigravity（reviewer-1 核验） | `crates/opskeel-audit/migrations/20261222000001_session_recordings.sql`、`crates/opskeel-audit/src/{session.rs,recorder.rs,lib.rs}`、`tests/session_recording.rs`、`outputs/T027/` |
| T028-conn-beta-full | done | antigravity（reviewer-1 复审加固） | `crates/opskeel-conn/`、`outputs/T028/` |
| T029-builtin-agent-runtime | done | antigravity（reviewer-2 复审加固） | `crates/opskeel-agent/`、`outputs/T029/` |
| T030-cli-full | done | antigravity（reviewer-2 复审加固） | `cli/`、`outputs/T030/` |
| T031-caps-mvp-full | done | antigravity（reviewer-2 复审加固） | `crates/opskeel-caps/`、`outputs/T031/` |
| T032-dispatch-sessions-full | done | antigravity（reviewer-1 复审加固） | `crates/opskeel-dispatch/`、`outputs/T032/` |
| T033-mcp-mvp-full | done | antigravity（reviewer-1 一次通过） | `crates/opskeel-mcp/`、`crates/opskeel-dispatch/{src/dispatcher.rs,tests/mvp_sessions_e2e.rs}`、`crates/opskeel-agent/src/provider.rs`、`cli/{src/exec.rs,tests/cli_e2e.rs}`、`outputs/T033/` |
| T034-desktop-mvp-full | done | antigravity（reviewer-2 复审加固） | `app/`、`crates/xtask/src/main.rs`、`outputs/T034/` |
| T035-oss-release-pack-readme | todo（Wave E 已解锁） | — | `README.md`、`outputs/T035/` |

> 约定：共享自动生成文件（如 `Cargo.lock`）今后不再列入单任务 `write_scope`，统一由 Lead 合并时重新生成。

## 4. 最近交接记录索引（只留最近 10 条，更早的见 `handoff/archive/`）
- 2026-12-22｜antigravity｜完成 Wave A～C 全部 7 项（`T026`～`T032`：老工具导入、会话录像迁移、全量连接层、内置 Agent、CLI、15 项 MVP 能力、双通道受控会话枢纽）独立审查加固并合入本地 `main`，解锁 Wave D（`T033`/`T034`）→ [交接日志](handoff/2026-12-22-antigravity.md)
- 2026-12-21｜antigravity｜完成桌面更新方案定稿（T014/T015）、收口 T011～T013，并经 `/swarm` 四波并行与双审查完成 `v0.1-alpha` 全部 12 项（T007、T014～T025）合入 `main` 与终局融合验收 → [交接日志](handoff/2026-12-21-antigravity.md)
- 2026-12-18｜codex｜完成 V6 桌面概念定稿（T011）、公开仓关联与四平台桌面 CI（T012，Run `#50301682062` 全绿）及审计微秒精度回归验证（T013）→ [交接日志](handoff/2026-12-18-codex.md)
- 2026-12-16｜antigravity｜完成三方产品评审、三轮跨模型文档复审与用户终审，定稿 ADR-001 / ADR-002 并同步契约、开源规划、路线图、设计与看板（零业务代码改动）→ [交接日志](handoff/2026-12-16-antigravity.md)
- 2026-12-16｜antigravity｜收口合并 T010 / T006 / T005、清理全部遗留 worktree 与分支、修复 audit 1/256 测试隐患并恢复全仓严格校验全绿 → [交接日志](handoff/2026-12-16-antigravity.md)
- 2026-12-16｜antigravity｜受用户指令将协作规范由 `2026-12-07` 升级至 `2026-12-13`（Parallel / tracked），经 Claude Code 独立只读审查通过并吸收意见修订 → [交接日志](handoff/2026-12-16-antigravity.md)
- 2026-12-12｜codex｜Claude Opus 5.5 独立复查通过，用户授权合并 T009 → [交接日志](handoff/2026-12-12-codex.md)
- 2026-12-12｜codex｜用户复查通过，代 Lead 合并 T008 桌面 UI 设计基线 → [交接日志](handoff/2026-12-12-codex.md)
- 2026-12-12｜claude-code｜T004 代改三项契约决策、合并；派发 T005、T006 → `handoff/2026-12-12-claude-code.md`
- 2026-12-12｜claude-subagent｜完成 T004 核心类型（接续中断任务）→ `handoff/2026-12-12-claude-subagent.md`
