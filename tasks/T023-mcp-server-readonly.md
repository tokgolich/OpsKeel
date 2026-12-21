---
id: T023
title: "opskeel-mcp MCP Server 默认只读入口实现"
owner: antigravity
status: review
write_scope:
  - crates/opskeel-mcp/
  - outputs/T023/
workspace: agent/<agent>/T023
depends_on: [T022]
spec:
sensitivity: none
lease_until:
reviewer:
---

## 背景与目标
依据已锁定[能力与策略契约](../docs/20261212-capability-policy-contract.md)（§2、§12、§17）与[产品规划](../docs/product-roadmap.md)（`v0.1-alpha` 场景 C4），实现 `opskeel-mcp` 的 MCP Server 入口，让 Claude Code / Codex 等外部 Agent 能通过标准 MCP 协议安全只读查库并全程受统一策略、脱敏与审计约束。

**实施范围**：
1. MCP 协议服务实现（基于 T002 已确认的官方 Rust SDK `rmcp` `3.13.0`，`Apache-2.0`）：
   - 仅依赖 `opskeel-core` 与 `opskeel-dispatch`（严禁绕过 Dispatcher 直接调用 `caps` 或 `conn`，受 `xtask check-deps` 守护）；
   - 工具名映射：能力 ID `.` 转 `_`（如 `db.list_connections` → `db_list_connections`、`db.schema` → `db_schema`、`db.query` → `db_query`、`db.explain` → `db_explain`）；
   - 自动由注册中心的 `CapabilitySpec` 生成工具定义与输入 Schema，`Effect::Read` 标注 `readOnlyHint: true`，`Effect::Admin` 标注 `destructiveHint: true`；
   - 默认只暴露 `Effect::Read` 能力；写能力仅在该客户端对目标连接存在有效 `grant` 时可见；未授权能力既不出现在 `tools/list` 中，强行 `tools/call` 时经 `Dispatcher` 拒绝并落审计（契约用例 #9）；`PtySession`、`ssh.tunnel_*` 与 `meta.audit_search` 不对外部 MCP 暴露。
2. 主体与授权绑定：
   - 每次 MCP 调用绑定 `Principal::McpClient { client, grant }`；授权在 `McpGrantStore` 撤销后下一次调用立即失效；
   - 桌面端未运行时，任何触发 `RequireApproval` 的 MCP 请求直接返回明确拒绝（契约 §8）。
3. `v0.1-alpha` 端到端验收测试（覆盖场景 C4 的 MCP 侧）：
   - 以本地 SQLite 沙箱（在 `opskeel-vault` 标记为 `Environment::Prod`）启动 MCP Server（stdio 传输或内存双工通道），模拟外部 MCP 客户端拉取工具列表、执行只读查订单 SQL、尝试发起写 SQL 被拒，验证：
     1. 敏感列已脱敏为 `***` 且无 `LIMIT` 查询已限行截断；
     2. 审计日志中 `principal_kind = mcp_client`、`grant_id` 与 `invocation_id` 完整可追溯；
     3. 任何返回与错误文本中均无凭据泄露。

**依赖约束**：仅使用已确认依赖（`opskeel-core`、`opskeel-dispatch`、`rmcp`、`serde`、`serde_json`、`thiserror`、`tokio`、`uuid`）；`Cargo.lock` 由 Lead 合并时同步。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [x] 完成目标功能/交付物并实测验证（不修改 `write_scope` 以外的已有文件，共享锁文件同步除外）
- [x] 工具映射（`.` → `_`）、`readOnlyHint`/`destructiveHint` 注解与默认只读过滤测试通过
- [x] 覆盖契约用例 #9（未授权写能力不可见且强调被拒并审计）及撤权后立即失效、桌面未运行拒审测试
- [x] 本地 SQLite 生产标记沙箱 MCP 端到端测试通过（含脱敏、自动 `LIMIT` 限行、审计按 `grant_id` 可查）
- [x] `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo run -p xtask -- check-deps` 全绿，摘要存入 `outputs/T023/acceptance-run.txt`
- [ ] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板）

## 进度记录（owner 追加）
- 2026-12-21｜antigravity｜初始化建卡，待认领。
- 2026-12-21｜antigravity｜在分支 `agent/antigravity/T023` 完成 `opskeel-mcp` 基于 `rmcp 3.16.0` 的 MCP Server 实现（支持 stdio / async-rw / 内存双工通道，能力 ID `.`→`_`、Schema 注入与 `readOnlyHint`/`destructiveHint` 注解、默认只读与禁暴露过滤、实时撤权失效与统一经 `Dispatcher` 审计）及 7 项单元测试 + 5 项双工 JSON-RPC 端到端协议测试（覆盖用例 #9、动态写拦截、桌面未运行拒审与场景 C4 生产标记本地 SQLite 沙箱脱敏/自动 `LIMIT`/审计追溯/零凭据泄露）；`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（292 passed, 0 failed, 2 ignored）与 `cargo run -p xtask -- check-deps` 全绿，摘要已落盘 `outputs/T023/acceptance-run.txt`，待 Reviewer 复查。
- 2026-12-21｜antigravity｜按 Reviewer 初审意见完成 2 项修复：1) 消除 `mapping.rs`（`clippy::needless-bool`）与 `tests/mcp_e2e.rs`（`clippy::too_many_arguments`）告警；2) 在 `server.rs` `resolve_grant_for_call` 加固 `bound_connection` 会话单连接绑定守卫（跨连接显式传参一律以 `Uuid::nil()` 交由 `Dispatcher` 第 3b 步拒绝并落审计，覆盖 `ClientDynamic` 与 `PinnedGrant`）并补齐端到端回归测试 `bound_connection_blocks_cross_connection_reads_and_writes_across_grant_modes`。严格 `set -euo pipefail` 实跑 `fmt`/`clippy --workspace --all-targets -- -D warnings`/`cargo test --workspace`（293 passed, 0 failed, 2 ignored，含 `opskeel-mcp` 7 单测 + 6 端到端）/`xtask check-deps` 全绿并刷新 `outputs/T023/acceptance-run.txt`，待 Reviewer 复审。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
- 2026-12-22｜verifier-1（首轮退回 #57 → 复审通过 #59）｜首轮捕获 `clippy::needless-bool` 门禁失败与 `McpServerConfig::bound_connection` 在 `ClientDynamic` 下可被显式传入他连接绕过的问题；Author 于 `e7c9a87e` 全部修复并补齐跨模式回归测试。复审独立核验 `write_scope`、`rmcp 3.16.0`（Apache-2.0）精简特性、工具映射与注解、契约用例 #9 与本地 SQLite 生产标记沙箱场景 C4 端到端闭环（脱敏/限行/按 `grant_id` 审计可查），实跑 `fmt` / `clippy -D warnings` / `cargo test --workspace`（293 passed / 2 ignored）/ `xtask check-deps` 全绿。代码已合入 `main`，待本批次收尾同步 `HANDOFF.md` 后勾选 DoD 并置 `done`。
