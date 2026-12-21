---
id: T019
title: "opskeel-redact 结果集与载荷脱敏及体量裁剪层"
owner: antigravity
status: review
write_scope:
  - crates/opskeel-redact/
  - outputs/T019/
workspace: agent/<agent>/T019
depends_on: []
spec:
sensitivity: none
lease_until:
reviewer:
---

## 背景与目标
依据已锁定[能力与策略契约](../docs/20261212-capability-policy-contract.md)（§6.4、§10、§17）与 [ADR-001](../docs/20261216-adr-001-safety-rules-and-preview.md)（§2.4），实现 `opskeel-redact`：对发往非人工主体（模型、MCP、ACP、CLI）的输出结果执行列名脱敏、值正则脱敏、连接级列覆盖与体量裁剪，并对写入审计日志的请求载荷执行脱敏。

**依赖准入（已于 2026-12-21 获用户确认）**：
- 本任务按契约 §10 实现 JWT、PEM 私钥、云厂商 AK、高熵随机串等值内容匹配，已获准新增依赖 **`regex` `1.13.2`**（2026-12-21 实测：`MIT OR Apache-2.0`，约 162.6 KB，GitHub `rust-lang/regex` 4,081 Stars，最近推送 2026-11-18）；其余仅使用已确认的 `opskeel-core`、`serde`、`serde_json`、`thiserror`。

**实施范围**：
1. 列名规则（契约 §10.1，大小写不敏感与常见分隔符变体）：命中 `password|passwd|pwd|secret|token|api_key|private_key|salt|id_card|ssn|phone|mobile|email` 等字段时，值替换为 `***`。
2. 值内容规则（契约 §10.2）：识别 JWT、PEM 私钥块（`-----BEGIN ... PRIVATE KEY-----`）、常见云厂商 AK（AWS `AKIA...`、阿里云 `LTAI...` 等）、Bearer Token / 连接串口令及高熵长随机串，替换为 `[已脱敏:<类型>]`。
3. 连接级列覆盖规则（契约 §10.3）：支持按 `connection_id` + 可选表名 + 列名配置 `Hide`（完全隐藏）/ `Mask`（掩码）/ `Keep`（保留），优先级高于默认列名规则。
4. 体量裁剪（契约 §6.4）：针对非人工主体输出默认限制 **200 行 / 64 KB**（可配置，不可无限放大），超限时截断并附加 `truncated = true` 与统计摘要（总行数/总字节数/截断说明）。
5. 主体分流与审计载荷脱敏：
   - `redact_output(output, principal, connection_rules)`：`Principal::Human` 保持原始结果，非人工主体完整执行脱敏与体量裁剪（覆盖契约用例 #10）；
   - `redact_payload(payload)`：无论人工或自动主体，写入审计 `payload_redacted` 前均清除 SQL/命令/JSON 中的内嵌密钥、口令与私钥字面量（覆盖契约用例 #11）。

**架构约束**：严禁依赖除 `opskeel-core` 以外的内部 crate（受 `xtask check-deps` 守护）；`Cargo.lock` 由 Lead 合并时同步。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [x] 完成目标功能/交付物并实测验证（不修改 `write_scope` 以外的已有文件，共享锁文件同步除外）
- [x] `regex` 依赖已获用户确认后再引入；列名规则、值正则规则、连接级覆盖规则均有全面单元测试（含表格、JSON、文本三类 `OutputBody`）
- [x] 覆盖契约用例 #10（含 `password` 列结果发给非人工主体为 `***`、人工保持原值）与用例 #11（载荷脱敏不残留密码/私钥/JWT/AK）
- [x] 体量裁剪测试验证超 200 行与超 64 KB 时截断准确且 UTF-8 字符边界安全不 panic，并附截断摘要
- [x] `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo run -p xtask -- check-deps` 全绿，摘要存入 `outputs/T019/acceptance-run.txt`
- [ ] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板）

## 进度记录（owner 追加）
- 2026-12-21｜antigravity｜初始化建卡，待认领。
- 2026-12-21｜antigravity｜在分支 `agent/antigravity/T019` 完成 `opskeel-redact` 全部核心模块（`error.rs` / `rules.rs` / `values.rs` / `limits.rs` / `engine.rs` / `lib.rs`）与 29 个单元/集成测试（覆盖列名规则、值正则与高熵规则、连接级 `Hide`/`Mask`/`Keep` 覆盖、Table/Json/Text/FileList 200 行/64 KB UTF-8 安全体量裁剪、主体分流用例 #10 与审计载荷脱敏用例 #11）；`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（130 passed / 0 failed）、`cargo run -p xtask -- check-deps` 全绿，实跑摘要落盘 `outputs/T019/acceptance-run.txt`；待 Reviewer 独立复查，合并后建议 Lead 同步刷新 `HANDOFF.md` 状态看板。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
- 2026-12-21｜verifier-2（独立隔离工作区核验，消息板 #25）｜已独立检出 `2afda9e2` 核验 `write_scope`、已批准 `regex` 依赖边界、列名/值正则/连接级规则优先级、主体分流与审计载荷脱敏（用例 #10/#11）及 200 行/64 KB UTF-8 安全裁剪；实跑 `fmt` / `clippy -D warnings` / `cargo test --workspace`（130/130，其中 `opskeel-redact` 29/29）/ `xtask check-deps` 全绿。代码已合入 `main`（`770e31a`），待本批次收尾同步 `HANDOFF.md` 后勾选 DoD 并置 `done`。
