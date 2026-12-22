---
id: T033
title: "opskeel-mcp 全量能力适配与会话/隧道隔离守卫"
owner: antigravity
status: done
write_scope:
  - crates/opskeel-mcp/
  - crates/opskeel-dispatch/src/dispatcher.rs
  - crates/opskeel-dispatch/tests/mvp_sessions_e2e.rs
  - crates/opskeel-agent/src/provider.rs
  - cli/src/exec.rs
  - cli/tests/cli_e2e.rs
  - outputs/T033/
workspace: agent/<agent>/T033
depends_on: [T032]
spec:
sensitivity: none
lease_until:
reviewer: reviewer-1
---

## 背景与目标
依据[能力与策略契约](../docs/20261212-capability-policy-contract.md)（§12）与 [ADR-002](../docs/20261216-adr-002-session-model-and-terminal-boundary.md)（§2.1–§2.2），将 `opskeel-mcp` 扩展适配到完整 MVP 全量能力集（Database / Redis / SSH / SFTP），确保所有新增只读能力可安全暴露、写/执行能力严守按「客户端 × 连接」授权、且一切人工独占会话（`PtySession`、`DbSession`、`TunnelSession`、`ssh.tunnel_*`、`session.*`）永不对外部 MCP 暴露。前置依赖 `T032`。

**实施范围**：
1. 工具映射与 Schema 适配覆盖全部新增 MVP 能力（`db.edit_rows`/`export`/`import`、`redis.scan`/`get`/`command`、`ssh.exec`/`tail_log`、`sftp.list`/`read`/`write`），精确标注 `readOnlyHint` 与 `destructiveHint`；
2. 强化静态与动态隔离守卫：
   - 仅 `Effect::Read` 默认可见（`db.list_connections`、`db.schema`、`db.explain`、`db.query` 只读、`db.export`、`redis.scan`、`redis.get`、`ssh.tail_log`、`sftp.list`、`sftp.read`）；
   - `sftp.write`、`ssh.exec`、`redis.command`、`db.edit_rows`、`db.import` 等非只读能力默认隐藏，仅按单连接显式 `grant` 可见，未授权强调用经 `Dispatcher` 拒审并落审计；
   - `meta.audit_search`、`session.*`、`ssh.tunnel_*` 及任何 PTY/隧道操作永久禁止暴露且强调用硬拒并审计；
3. 补齐基于本机嵌入式 SSH/SFTP 与本地 SQLite 沙箱的双工 JSON-RPC 2.0 端到端协议测试，覆盖多领域只读工具、显式单连接写授权（含撤权即刻失效）、未授权写与隐藏会话能力拦截。
4. **全仓默认能力集切换为 `MvpFull`**：将 `crates/opskeel-dispatch/src/dispatcher.rs` 中 `CapabilityBundle` 的 `#[default]` 由 `AlphaReadOnly` 正式切换为 `MvpFull`（使 GUI / Agent / MCP / CLI 四入口开箱默认装配全部 15 项 MVP 能力 + `meta.audit_search`），并同步更新 `cli/tests/cli_e2e.rs` 中原 Wave A 占位断言为真实已注册 MVP 能力端到端校验。

**架构约束**：严守 `xtask check-deps`（`opskeel-mcp` 只依赖 `opskeel-core` 与 `opskeel-dispatch`），不新增外部依赖。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [x] 完成目标功能/交付物并实测验证（不修改 `write_scope` 以外的已有文件，共享锁文件同步除外）
- [x] 全量 MVP 能力映射与 `readOnlyHint`/`destructiveHint` 注解测试通过；隐藏列表完整屏蔽 `meta.audit_search`、`session.*`、`ssh.tunnel_*`
- [x] 端到端 JSON-RPC 协议测试覆盖 Redis/SSH/SFTP 只读工具、单连接写授权与撤权失效、以及强调用未授权写工具/会话工具被拒落审计
- [x] `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo run -p xtask -- check-deps` 全绿，摘要存入 `outputs/T033/acceptance-run.txt`
- [x] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板）

## 进度记录（owner 追加）
- 2026-12-22｜antigravity｜初始化建卡，待认领。
- 2026-12-22｜antigravity｜在独立分支 `agent/antigravity/T033` 完成全量实施与验证：(1) 全入口默认能力集切换为 `MvpFull` 并保留 `DispatcherConfig::alpha_readonly()` 及 `db_caps.query` 兼容合并，同步更新 `mvp_sessions_e2e.rs` 与 `opskeel-agent/src/provider.rs`（#110 批准扩展）；(2) 完善 `opskeel-mcp` 全部 15 项 MVP 能力映射/注解及 `is_mcp_permanently_forbidden` 静动态双重守卫，补齐基于本机 SQLite、127.0.0.1 嵌入式 SSH/SFTP 与 RESP2 Redis 的双工 JSON-RPC 2.0 端到端协议测试；(3) 对齐 `cli/src/exec.rs`（#110 批准扩展）全部 MVP 子命令 Schema 并升级 `cli/tests/cli_e2e.rs`；(4) 全套四项 `--locked` 门禁（`fmt`/`clippy -D warnings`/`test --workspace` 449 passed/`xtask check-deps`）全绿，摘要存入 `outputs/T033/acceptance-run.txt`，0 新增外部包、0 `unsafe`/0 `#[allow]`，待 Reviewer 独立复查。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
- 2026-12-22｜reviewer-1（独立隔离工作区一次通过，看板 #113）｜独立检出 `427dae44` 核验扩展后的 `write_scope`（0 新增外部包、0 `unsafe`/0 `#[allow]`、跨平台条件编译）、`CapabilityBundle::default()` 切换 `MvpFull` 零回归、MCP 10 项默认只读 / 5 项隐藏写单连接授权撤权与 `is_mcp_permanently_forbidden` 静动态双重封堵、`cli/src/exec.rs` 全部 15 项子命令 Schema 对齐与真实协议测试，并独立复跑全仓 `--locked` 门禁（449 passed / 0 failed / 3 ignored，`check-deps` 15 成员全绿）。已合入 `main` 并完成 DoD 收口。
