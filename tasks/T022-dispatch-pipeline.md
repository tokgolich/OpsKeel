---
id: T022
title: "opskeel-dispatch 统一调用流水线、无人值守审计与 MCP 授权管理"
owner: antigravity
status: done
write_scope:
  - crates/opskeel-dispatch/
  - crates/opskeel-audit/src/event.rs
  - outputs/T022/
workspace: agent/<agent>/T022
depends_on: [T016, T017, T018, T019, T021]
spec:
sensitivity: none
lease_until:
reviewer:
---

## 背景与目标
依据已锁定[能力与策略契约](../docs/20261212-capability-policy-contract.md)（§4、§8、§9、§12、§14、§17）与 [ADR-001](../docs/20261216-adr-001-safety-rules-and-preview.md)，实现核心枢纽 `opskeel-dispatch`：将 `vault`、`risk`、`policy`、`redact`、`caps`、`audit` 串联为不可绕过的单一调用流水线，内置 `meta.audit_search` 与 MCP 授权（`grant`）管理，并在 `opskeel-audit` 补齐 `AuditDecision::Unattended` 变体。

**实施范围**：
1. 审计判定枚举补齐（仅改 `crates/opskeel-audit/src/event.rs`，不触碰 `T007` 的 `anchor.rs` / `tests/anchor.rs`）：
   - 按契约 §9 新增 `AuditDecision::Unattended`（文本值 `"unattended"`），更新 `AuditDecision::ALL` 与往返测试，不修改既有 SQLite migration。
2. 能力注册中心与完整 10 步调用流水线（契约 §4）：
   - 第 1 步：查注册中心；未注册 → `Deny`，审计 `capability` 记 `meta.unknown`，脱敏原始名称记入 `payload_redacted`；
   - 第 2 步：用已确认的 `jsonschema` 校验参数 Schema → 不合法直接 `Deny` 并审计；
   - 第 3 步：按 `target` 从 `opskeel-vault` 解析真实 `Environment`（无目标的 `Meta` 能力按安全默认），通过 `InvokeCtx::from_request` 构造只读上下文；
   - 第 4 步：通过注入 `opskeel-risk` 完成 `capability.assess()`（无法预览时按契约 §7 等级 +1）；
   - 第 5 步：调用 `opskeel-policy` 判定（支持非生产 `unattended` 放行并标记审计 `AuditDecision::Unattended`）；
   - 第 6 步：`RequireApproval` 先执行 `preview()`，计算 `params_hash = sha256(规范化参数)` 进入审批队列等待；批准后严格复核 `params_hash` 与目标一致才执行；拒绝/超时分别记 `Denied`/`Expired`；
   - 第 7 步：带 `deadline` 执行 `execute()`（同一 Agent 会话串行化防并发写同一连接）；
   - 第 8 步：经 `opskeel-redact` 对非人工输出脱敏限行、对所有审计载荷脱敏；
   - 第 9 步：**先审计后返回**：任意分支必写 `AuditStore::append`；**若审计写入失败，严禁返回执行结果**，返回明确的审计故障错误（契约用例 #8）。
3. 内置管理能力与 MCP 授权管理（供 GUI 与 MCP 共用）：
   - 内置注册 `meta.audit_search`（`Effect::Read`，按契约 §14 仅限 `Principal::Human` 与 `Principal::BuiltinAgent` 调用，其余主体拒绝）；
   - 实现 `McpGrantStore`（按「客户端 × 连接 × 能力」创建、查询、校验与即时撤销授权；写能力默认未授权，MCP 调用必带并核验有效 `grant_id`）。
4. 端到端契约验收测试集：完整覆盖契约 §17 用例 #1～#12（使用本地 SQLite 沙箱与模拟测试能力，不连真实生产），并额外验证 `unattended` 放行审计标记与 MCP 撤权即刻生效。

**依赖约束**：仅使用已确认依赖（`opskeel-core`/`vault`/`risk`/`policy`/`audit`/`redact`/`caps`、`jsonschema`、`sha2`、`serde`、`serde_json`、`thiserror`、`tokio`、`time`、`uuid`、`async-trait`）；`Cargo.lock` 由 Lead 合并时同步。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [x] 完成目标功能/交付物并实测验证（不修改 `write_scope` 以外的已有文件，共享锁文件同步除外）
- [x] `crates/opskeel-audit/src/event.rs` 支持 `AuditDecision::Unattended` 且全部既有 `opskeel-audit` 测试通过
- [x] 集成测试逐条覆盖契约 §17 全部 12 条验收用例（含生产拒写、参数哈希篡改拦截、审批超时记 `expired`、审计写失败阻断结果返回、脱敏、凭据零泄露、越界规则拒载）
- [x] `meta.audit_search` 主体限制测试与 `McpGrantStore` 授权/校验/撤销即刻生效测试通过
- [x] `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo run -p xtask -- check-deps` 全绿，摘要存入 `outputs/T022/acceptance-run.txt`
- [x] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板）

## 进度记录（owner 追加）
- 2026-12-21｜antigravity｜初始化建卡，待认领。
- 2026-12-21｜antigravity｜在分支 `agent/antigravity/T022` 完成 `opskeel-audit` `AuditDecision::Unattended` 补齐与 `opskeel-dispatch` 完整 10 步统一调用流水线、内置 `meta.audit_search`、`McpGrantStore` 及面向下游 `opskeel-mcp`/`opskeel-app` 的无凭据读取安全门面与一键组装工厂；已通过 `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（276 通过 / 0 失败 / 2 忽略，含契约 §17 全部 12 条端到端验收用例）、`cargo build --workspace` 与 `cargo run -p xtask -- check-deps`（15 成员全通过），验收摘要已落盘 `outputs/T022/acceptance-run.txt`，待 Reviewer 独立复查。
- 2026-12-21｜antigravity｜按 verifier-1 初审（消息板 #50）完成 3 项返工加固：1) 第 4b/6/6b 步按动态评估风险（`spec.effect != Read || level >= L2`）强制复核 `McpGrantStore` 非只读单连接授权并新增 `grant_mcp_write_capability`；2) 第 6 步获批后按原始 `request.timeout` 为第 7 步重建 `exec_ctx`（保持外层审计/返回 `invocation_id` 一致且保留 `Duration::ZERO` 超时语义）；3) 收紧 `extract_exact_payload` 多字段展示完整规范化 JSON，并将 `ConnectionRecord` 全量非敏感端点字段纳入批准后目标哈希复核。已补齐 2 个单测 + 3 个端到端回归测试，全仓复跑 `fmt` / `clippy`（0 告警）/ `cargo test --workspace`（281 通过 / 0 失败 / 2 忽略，`opskeel-dispatch` 28/28、`opskeel-audit` 53/53）/ `cargo build --workspace` / `xtask check-deps` 全绿，已刷新 `outputs/T022/acceptance-run.txt`，待 verifier-1 复审。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
- 2026-12-21｜verifier-1（首轮退回 #50 → 复审通过 #53）｜首轮拦截动态 `db.query` 写语句绕过 `McpGrantStore` 只读授权、审批等待耗尽 `request.timeout` 以及 `extract_exact_payload` 丢弃附加字段 / 目标哈希漏绑端点 3 项阻断缺陷；Author 于 `bb1c34c3` 全部修复并补齐端到端回归测试。复审独立核验 `write_scope`、零 `#[allow]`/`unsafe`、`AuditDecision::Unattended`、完整 10 步流水线、契约 §17 全 12 条用例、面向 `opskeel-mcp`/`opskeel-app` 的无凭据门面与 `fmt`/`clippy -D warnings`/`cargo test --workspace`（281 passed / 2 ignored）/`cargo build`/`xtask check-deps` 全绿。已合入 `main` 并同步 `HANDOFF.md`，置 `done`。
