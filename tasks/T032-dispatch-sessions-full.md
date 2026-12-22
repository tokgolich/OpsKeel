---
id: T032
title: "opskeel-dispatch 双通道受控会话管辖（Db/Pty/Tunnel/Stream）与全量能力合龙"
owner: antigravity
status: done
write_scope:
  - crates/opskeel-dispatch/
  - outputs/T032/
workspace: agent/<agent>/T032
depends_on: [T026, T027, T028, T031]
spec:
sensitivity: none
lease_until:
reviewer: reviewer-1
---

## 背景与目标
依据 [ADR-002](../docs/20261216-adr-002-session-model-and-terminal-boundary.md)（§2.1–§2.4）与[能力与策略契约](../docs/20261212-capability-policy-contract.md)（§1、§4、§9、§12、§14），升级核心枢纽 `opskeel-dispatch` 为**双通道模型（离散 `invoke` + 受控有状态会话 `SessionManager`）**，接入全部 MVP 能力与风险适配器，并向上游入口（桌面端、MCP、Agent、CLI）提供完整安全门面。前置依赖 `T026`、`T027`、`T028`、`T031`。

**实施范围**：
1. **全量能力与风险适配器合龙**：
   - 在一键装配工厂中注册 `T031` 全部数据库 / Redis / SSH / SFTP 能力与 `meta.audit_search`；
   - 装配 `opskeel-risk` 的 SQL、Shell、Redis 全套风险评估适配器；
   - 接入 `T026` 老工具连接导入门面（含环境批量标注预览、强制 `Principal::Human` 确认与写审计）与 `T007`/`T027` 审计锚点导出/校验、会话完整性缺口查询门面。
2. **受控有状态会话管辖层 `SessionManager`（严守 ADR-002 全部安全底线）**：
   - **`DbSession`（SQL 事务会话）**：仅限 `Principal::Human`（自动主体硬拒绝）；支持 `open`/`begin`/`query`/`execute`（会话内每条 SQL 仍走完整风险→策略→预览→审批→哈希复核→执行→审计，已开事务内开发/测试预览仅用 `SAVEPOINT` 禁整事务回滚）/`commit`/`rollback`/`cancel`/`close`；切目标、超时或关闭自动回滚未提交事务；只追加 `session_started`/`session_closed` 审计；
   - **`PtySession`（SSH 交互终端）**：**仅限 `Principal::Human`**（`BuiltinAgent` / `McpClient` / `AcpAgent` / `Cli` 一律硬拒绝！）；预发/生产/未标注环境强制要求显式准入确认标识；初始化即绑定 `T027` `AsciicastRecorder`（注入 `opskeel-redact` 滑动窗口脱敏回调，默认仅录 stdout、`0600` 权限）并先追加 `session_started` 审计——**录像创建或审计写失败直接拒绝建连**；运行中任一录像写入或审计故障**立即冻结写入通道、终止会话并上抛全局告警错误**；关闭时只追加 `session_closed` 关联录像路径与 SHA-256；提供 `capture_terminal_for_ai(session_id, raw_snippet)` 经 `opskeel-redact` 脱敏+体量裁剪并写入审计后再交付 AI（严禁提供 AI 直接写 PTY 接口！）；
   - **`TunnelSession`（SSH 端口转发）**：**仅限 `Principal::Human`**（自动主体硬拒绝、MCP 永不可见）；支持 `open_tunnel`（本地默认强制 `127.0.0.1`）/ `list_tunnels` / `close_tunnel` / `close_all_tunnels`，写只追加会话审计并在退出或断线时确定性回收全部监听端口；
   - **`StreamSession`（单机日志流）**：支持人工持续跟踪与自动主体带超时+行数上限的有界流，退出释放资源。
3. **端到端集成测试**：覆盖全部 4 类会话的主体隔离（证明自动主体对 `DbSession`/`PtySession`/`TunnelSession` 100% 硬拒绝）、PTY 预发/生产准入拦截、录像初始化失败拒建连、运行中写入故障立即冻结终止、终端截屏脱敏送 AI 审计留痕、SQL 事务 `SAVEPOINT` 预览不破坏事务内已有未提交修改、端口转发退出确定性清理、全量 15+ 能力与契约 §17 全部 12 用例零回归。

**架构约束**：严守 `xtask check-deps`（不直接依赖 `opskeel-conn`，通过 `opskeel-caps` 非凭据再导出消费），0 `unsafe` / 0 `#[allow]`。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [x] 完成目标功能/交付物并实测验证（不修改 `write_scope` 以外的已有文件，共享锁文件同步除外）
- [x] `DbSession`/`PtySession`/`TunnelSession` 主体隔离测试覆盖全部非 `Human` 主体硬拒绝；PTY 预发/生产准入、录像故障冻结终止、只追加 `session_started`/`session_closed` 与终端截屏脱敏审计测试全通过
- [x] SQL 事务会话 `SAVEPOINT` 预览与关闭自动回滚、端口转发仅绑 `127.0.0.1` 与确定性清理测试通过
- [x] 既有契约 §17 全 12 条验收用例及新增 Redis/SSH/SFTP/写库回滚草稿端到端集成测试全绿
- [x] `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo run -p xtask -- check-deps` 全绿，摘要存入 `outputs/T032/acceptance-run.txt`
- [x] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板）

## 进度记录（owner 追加）
- 2026-12-22｜antigravity｜初始化建卡，待认领。
- 2026-12-22｜antigravity｜在分支 `agent/antigravity/T032` 完成 `opskeel-dispatch` 双通道受控会话管辖层（`DbSession` / `PtySession` / `TunnelSession` / `StreamSession`）、`CapabilityBundle`（默认暂保持 `AlphaReadOnly`，提供 `DispatcherConfig::mvp()` 一键装配 15 项 MVP 能力 + `meta.audit_search` 与 SQL/Shell/Redis 三域风险适配器）、老工具连接导入安全门面与审计锚点/会话完整性门面；新增 14 项端到端实测用例（`tests/mvp_sessions_e2e.rs` 13 项 + `src/sessions/pty.rs` 运行中录像故障冻结单测 1 项，含嵌入式 `127.0.0.1` SSH/SFTP/PTY/隧道与微型 RESP2 Redis），`cargo fmt --all --check`、`cargo clippy --locked --workspace --all-targets -- -D warnings`、`cargo test --locked --workspace`（442 passed, 0 failed, 3 ignored）与 `cargo run --locked -p xtask -- check-deps` 全绿，实跑摘要写入 `outputs/T032/acceptance-run.txt`，提请独立复查。
- 2026-12-22｜antigravity｜按复查退回意见（#103）完成全部 3 项阻塞安全修复与 3 项建议清理：`StreamSession` 补齐审批后 MCP TOCTOU 复核与运行中撤销零延迟即时中止（`session_closed(mcp_grant_revoked)`）、新增跨行/跨轮询 `StreamPemRedactor` 折叠多行 PEM 私钥块（含 `Proc-Type`/`DEK-Info`/短尾行）、路径规整防尾部 `..` 与 `/dev/<device>` 升档及越权关闭主审计；`DbSession::query()` 严守只读边界硬拒写/DDL/`RETURNING *` 及改写会话只读态语句，裸 TCL 拦截补齐 `ABORT`/`PREPARE TRANSACTION`/前导括号/`XA`，去重 `apply_row_threshold`；`PtySession::shutdown()` 清理历史元数据。新增 3 项端到端回归测试，复跑全套 `--locked` 门禁全绿（445 passed, 0 failed, 3 ignored，`check-deps` 通过），刷新 `outputs/T032/acceptance-run.txt` 提请复审。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
- 2026-12-22｜reviewer-1（首轮退回 #103 → 复审通过 #107）｜首轮拦截 `StreamSession` MCP 授权 TOCTOU 与运行中撤销缺失、多行/跨轮询 PEM 私钥正文泄露、`DbSession::query` 只读边界与裸 TCL 遗漏 3 项阻塞安全问题；Author 于 `91c7102175d4a9454607ffb044bfad68af2c6934` 全部修复并补齐 3 组端到端回归测试。复审独立核验 `write_scope`、0 新增第三方依赖、0 `unsafe`/0 `#[allow]`、跨平台条件编译与全仓 `--locked` 门禁（445 passed / 0 failed / 3 ignored，`check-deps` 15 成员全绿），已合入 `main` 并完成 DoD 收口。
