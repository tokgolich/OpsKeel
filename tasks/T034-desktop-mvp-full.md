---
id: T034
title: "桌面端 v0.1-beta/v0.1.x 全量 9 入口联调（多标签分屏/PTY录像/事务/Redis/SFTP/Agent）"
owner: antigravity
status: done
write_scope:
  - app/
  - crates/xtask/src/main.rs
  - outputs/T034/
workspace: agent/<agent>/T034
depends_on: [T029, T032, T033]
spec:
sensitivity: none
lease_until:
reviewer: reviewer-2
---

## 背景与目标
依据[产品规划](../docs/product-roadmap.md)（`v0.1-beta` & `v0.1.x`）、[ADR-002](../docs/20261216-adr-002-session-model-and-terminal-boundary.md) 与[桌面前端框架详细设计](../docs/frontend-shell.md)，完成 OpsKeel 桌面端全部 **9 个一级入口真实联调**、**跨连接多标签与分屏**、**真交互式终端（`@xterm/xterm` + 录像/回放）**、**SQL 事务会话与结果集高频手感**、**Redis/SFTP/端口转发/日志**、**内置 Agent 与 BYOK 模型配置**及**老工具连接导入向导**，交付完整开源 MVP 桌面应用。前置依赖 `T029`、`T032`、`T033`。

**依赖与 `xtask` 约束**：
- 前端新增已于 T002 选型确认的 **`@xterm/xterm` `6.0.0`** 与 **`@xterm/addon-fit` `0.11.0`**（`MIT`，通过官方源 `registry.npmjs.org` 安装并保持 `app/package-lock.json` 纯官方源无镜像）；不引入未批准重型依赖；
- `crates/xtask/src/main.rs` 仅允许将桌面宿主 `opskeel-app` 的允许内部依赖由 `["opskeel-core", "opskeel-dispatch"]` 扩展为 `["opskeel-core", "opskeel-dispatch", "opskeel-agent", "opskeel-mcp"]`（同时严格维持 `ENTRY_FORBIDDEN: opskeel-caps, opskeel-conn` 红线，绝不放开 `caps`/`conn`/`vault`！并更新对应单测说明原因）。

**实施范围**：
1. **Rust 桌面适配扩展（`app/src-tauri/src/`）**：
   - 接入 `SessionManager` 全部受控会话 Tauri commands（`DbSession` 事务/取消/提交/回滚、`PtySession` 预发/生产准入确认 + 输入/Resize/关闭 + Tauri 事件流推 stdout + 录像故障冻结告警 + 回放读取、`TunnelSession` 开关与列表、`StreamSession` 日志流、终端截屏脱敏送 AI）；
   - 接入 `opskeel-agent` 内置 Agent commands（BYOK 模型配置存钥匙串不回显、启动任务、步骤事件推送、一键停止/接管，且严禁暴露任何 AI→PTY 直写接口）；
   - 接入老工具导入向导 commands（Navicat/DBeaver/Xshell/SecureCRT/Termius 预览与导入）与审计外部锚点导出/校验、会话缺口查询 commands；
   - 保留 `T014` 更新器与无 `TAURI_SIGNING_PRIVATE_KEY` 调试构建完全兼容；编写 Rust 端到端集成测试覆盖会话、写库预览/回滚草稿、内置 Agent（本地 Mock HTTP）、老工具导入与零凭据泄露。
2. **前端 9 入口完整联调与高频手感（`app/src/`）**：
   - **跨连接多标签与分屏**：每个标签独立持有目标、环境徽章、草稿、`revision` 与调用编号；分屏双面板各自独立显示环境与焦点归属；
   - **数据库工作区全功能**：SQL 事务会话栏（`BEGIN`/`COMMIT`/`ROLLBACK`/取消查询/切目标自动提示回滚）、写操作预览与**回滚 SQL 草稿查看/复制**、表内行编辑（`db.edit_rows`）、脱敏导出/受控导入（`db.export`/`db.import`）、结果集高频操作（虚拟滚动支撑大结果集、本地筛选、一键复制为 `INSERT`/`IN`/JSON/Markdown 含脱敏复制、查询历史与片段管理）、Redis 视图（分批 `SCAN`、类型展示、JSON/Gzip/Base64 值解码、慢查与大 Key 诊断）；
   - **服务器工作区全功能**：
     - 真交互终端（`@xterm/xterm` + `@xterm/addon-fit`、浅/深主题同步、预发/生产准入确认弹窗、录像运行中状态与故障冻结全局告警、`asciicast` 回放查看器；AI 建议命令仅支持走离散 `ssh.exec` 审批或无换行草稿粘贴，**严禁一键回车发送 PTY**）；
     - SFTP 文件浏览、读取与写前统一 Diff 预览；
     - 端口转发托管（默认 `127.0.0.1` 安全提示 + 一键停止）；
     - 单机服务日志跟踪（`ssh.tail_log` + 实时流）；
   - **AI 助手（完整页 + 右侧 AI 侧栏）**：BYOK（OpenAI/Anthropic/Ollama）配置（凭据存钥匙串仅显示已配置）、多步计划与工具调用进度卡片、审批联动、一键停止与接管；
   - **连接管理 / 审计日志 / MCP 访问 / 设置**：补齐 5 类老工具连接导入向导、审计会话录像回放与缺口标识 + 外部锚点导出校验按钮、MCP 全量只读与单连接写授权管理、`useUpdater.canRestart` 同步感知活跃事务/终端/Agent 任务防误重启。
3. **跨平台性能自测基线**：编写可复现的虚拟大表格（10 万行）与终端高频输出吞吐基准单测/脚本并将数据记入 `outputs/T034/acceptance-run.txt`（注明本机 macOS 实测数据及 Linux WebKitGTK 待实机复核说明）。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [x] 完成目标功能/交付物并实测验证（不修改 `write_scope` 以外的已有文件，共享锁文件同步除外）
- [x] 全部 9 个一级入口真实联调可用，无伪造数据；跨连接多标签与分屏、SQL 事务会话与回滚草稿、Redis 解码、真交互 PTY（含准入确认/录像故障冻结/禁 AI 回车直发）、SFTP Diff、端口转发、内置 Agent（Mock HTTP 实测）与老工具导入均已验证
- [x] `app/package-lock.json` 纯官方源 `registry.npmjs.org`；`xtask check-deps` 严格通过且 `opskeel-app` 仍禁止直接依赖 `caps`/`conn`/`vault`
- [x] 无 `TAURI_SIGNING_PRIVATE_KEY` 环境下全套门禁全绿：`typecheck`、`test:updater`、`shell.test.mjs`、`bridge.test.mjs`、新增前端单测、`vite build`、`cargo fmt --check`、`cargo clippy --locked --workspace --all-targets -- -D warnings`、`cargo test --locked --workspace`、`cargo run --locked -p xtask -- check-deps`、`npm --prefix app run tauri -- build --debug --no-bundle`，验收摘要存入 `outputs/T034/acceptance-run.txt`
- [x] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板）

## 进度记录（owner 追加）
- 2026-12-22｜antigravity｜初始化建卡，待认领。
- 2026-12-22｜antigravity｜在独立分支 `agent/antigravity/T034` 完成桌面端 v0.1-beta/v0.1.x 全量 9 入口真实联调（Rust 受控会话/内置 Agent/BYOK/老工具导入/审计外部锚点与缺口检查/MCP 单连接写授权、前端跨连接多标签与左右分屏/SQL 事务与回滚草稿/10 万行虚拟表与行编辑/Redis 全功能/xterm.js 交互终端与录像回放/SFTP 写前 Diff/端口转发/实时日志流/AI 助手与侧栏/活跃会话防误重启），全套 10 项交付门禁与性能基准全绿，详见 `outputs/T034/acceptance-run.txt`，待 Reviewer 复核。
- 2026-12-22｜antigravity｜完成 `@reviewer-2`（#118）全部 7 项阻塞缺陷与 3 项非阻塞建议修复（单调事件序号消费、非 PTY 终端/日志后端强制脱敏审计 `sanitize_excerpt_for_ai`、Redis `u64` cursor/`ttl_secs`/`payload` 对齐、SFTP 截断文件只读禁写、关标签/改环境/删连接孤儿会话清理、`DbSession` 回滚草稿 ADR-001 合规/MySQL 方言/实际行数核对、PTY 冻结后继续转发 `Closed` 事件，以及设置页文案/SQL 导出表名校验/JWT-PEM-AK 脱敏），新增 3 个 Rust 与 4 个前端回归测试，全套 10 项交付门禁再次全绿（workspace `457 passed`，前端 `31+10 passed`），详见 `outputs/T034/acceptance-run.txt`，提请复审。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
- 2026-12-22｜reviewer-2（首轮退回 #118 → 复审通过 #120）｜首轮精准拦截 7 项阻断缺陷（滑动窗后终端/日志永久停更、未脱敏日志直传 AI、Redis `SCAN` `u64`/`ttl_secs` 字段错位、SFTP >256 KiB 截断文件可覆写、关标签/改环境孤儿会话锁死更新器重启、`DbSession` 回滚草稿 MySQL 方言/PK/行数核对、PTY 冻结后丢失 `Closed` 终态）及 3 项非阻断建议；Author 于 `7738860c` 全部修复并补齐 3 个 Rust 与 4 个前端回归测试。复审独立核验写入边界、`package-lock.json` 87/87 纯官方源、`Cargo.lock` 0 新增外部 Rust crate、`xtask check-deps`、0 `unsafe`/0 `#[allow]` 及全套 10/10 门禁全绿（Rust 457 passed + 前端 41 passed + 无私钥 `tauri build --debug --no-bundle` 通过），已合入 `main` 并完成 DoD 收口。
