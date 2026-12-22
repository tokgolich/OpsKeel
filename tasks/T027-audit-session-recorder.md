---
id: T027
title: "opskeel-audit 会话生命周期只追加迁移、缺口检测与 asciicast 录像器"
owner: antigravity
status: done
write_scope:
  - crates/opskeel-audit/migrations/20261222000001_session_recordings.sql
  - crates/opskeel-audit/src/session.rs
  - crates/opskeel-audit/src/recorder.rs
  - crates/opskeel-audit/src/lib.rs
  - crates/opskeel-audit/tests/session_recording.rs
  - outputs/T027/
workspace: agent/<agent>/T027
depends_on: []
spec:
sensitivity: none
lease_until:
reviewer: reviewer-1
---

## 背景与目标
依据 [ADR-002](../docs/20261216-adr-002-session-model-and-terminal-boundary.md)（§2.2、§2.4）与[能力与策略契约](../docs/20261212-capability-policy-contract.md)（§9），扩展 `opskeel-audit` 以支持有状态会话（`DbSession` / `PtySession` / `TunnelSession` / `StreamSession`）的只追加生命周期审计、异常断开缺口识别，以及符合 `asciicast` v2 格式的受控终端录像器。

**实施范围**：
1. 新增只追加 SQLite 迁移 `crates/opskeel-audit/migrations/20261222000001_session_recordings.sql`（**严禁修改已有 `20261212000001_audit_events.sql`！**）：
   - 新建只追加表 `session_audit_events`（带拒绝 `UPDATE` / `DELETE` 触发器），通过 `session_id` 配对记录 `session_started`（`session.open`）与 `session_closed`（`session.close`），字段含 `seq`、`session_id`、`event_kind`（`session_started` / `session_closed`）、`session_type`（`db` / `pty` / `tunnel` / `stream`）、`ts`（UTC RFC 3339 固定微秒）、`principal_kind`、`principal_label`、`connection_id`、`environment`、`recording_path`、`recording_sha256`、`duration_ms`、`record_stdin`、`close_reason`、`prev_hash`、`hash`（独立防分叉唯一索引与只追加哈希链，或同步落主审计事件）。
2. 会话审计与缺口识别（`crates/opskeel-audit/src/session.rs`）：
   - `SessionAuditStore`：提供 `record_session_started`、`record_session_closed`、`list_sessions`、`verify_session_integrity`（核验每条 `session_started` 是否配对 `session_closed`、录像文件是否存在且实际 SHA-256 与记录一致；缺失 `session_closed` 或文件缺失/哈希不匹配明确标为 `SessionIntegrity::IncompleteGap` / `RecordingTampered`）。
3. `asciicast` v2 录像器（`crates/opskeel-audit/src/recorder.rs`）：
   - 默认仅录制 stdout（`record_stdin: false`，显式开启 stdin 录制须通过带警告标记的构造参数）；
   - 创建文件强制限制本机当前用户独占权限（Unix `0o600`，Windows 安全创建）并立即写合法 `asciicast` v2 header；
   - **跨分块滑动窗口脱敏**：接收调用方可注入的脱敏回调 `Fn(&str) -> String`（内部依赖仍严守仅 `opskeel-core`），维护跨 chunk 重叠尾缓冲防止敏感 Token/密钥跨两个 TCP 分片漏脱敏，落盘实时更新 SHA-256；
   - **写入故障硬阻断**：任意一次 `write`/`flush` 失败立即将录像器置为冻结态并返回 `RecorderError::WriteFailed`（上层据此立即冻结终止 PTY 会话，绝不静默转无录像运行）；关闭时返回 `(recording_path, sha256_hex, duration_ms, bytes_written)`。
4. 在 `crates/opskeel-audit/src/lib.rs` 导出新模块与符号，在 `crates/opskeel-audit/tests/session_recording.rs` 编写全面集成测试（含 `UPDATE`/`DELETE` 触发器拒改、缺 `session_closed` 标缺口、篡改录像字节检出哈希不符、跨分块敏感串脱敏、Unix `0o600` 权限验证、写失败冻结）。

**依赖约束**：不新增未批准依赖（复用 `opskeel-audit` 已有的 `opskeel-core`、`sqlx`、`sha2`、`serde`、`serde_json`、`thiserror`、`time`、`tokio`、`uuid`）；不触碰 `event.rs`/`anchor.rs` 与历史迁移文件。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [x] 完成目标功能/交付物并实测验证（不修改 `write_scope` 以外的已有文件）
- [x] 新迁移幂等且 `UPDATE`/`DELETE` 触发器生效，未改动已有 `20261212000001_audit_events.sql`
- [x] 集成测试覆盖 `session_started`/`session_closed` 只追加配对、缺少 `session_closed` 标缺口、篡改录像检出哈希不符、跨分块滑动窗口脱敏、Unix `0o600` 权限与写入故障冻结
- [x] `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo run -p xtask -- check-deps` 全绿，摘要存入 `outputs/T027/acceptance-run.txt`
- [x] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板）

## 进度记录（owner 追加）
- 2026-12-22｜antigravity｜初始化建卡，待认领。
- 2026-12-22｜antigravity（recorder-dev）｜在分支 `agent/antigravity/T027` 完成只追加迁移 `20261222000001_session_recordings.sql`、`SessionAuditStore`（同池/同库双向幂等迁移、独立哈希链与缺口/录像篡改核验）、`AsciicastRecorder`（asciicast v2、默认仅录 stdout 与显式 stdin 确认枚举、Unix `0o600`/Windows 独占创建、跨分块滑动窗口与未闭合 PEM 脱敏、实时 SHA-256 与写失败硬冻结）及 13 项集成测试；全仓 `fmt` / `clippy --locked --workspace --all-targets -- -D warnings` / `test --locked --workspace`（318 passed，其中 `opskeel-audit` 72 passed 零回归） / `xtask check-deps` 全绿，摘要已写入 `outputs/T027/acceptance-run.txt`，待独立复查。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
- 2026-12-22｜reviewer-1（独立隔离工作区核验，消息板 #81）｜已独立检出 `4810bb8e` 核验 `write_scope`（历史迁移/已有文件零触碰、0 新增依赖、0 `unsafe`/0 `#[allow]`）、只追加迁移与触发器、会话链/缺口/篡改校验、`asciicast` v2 录像器跨平台权限与跨分块滑窗脱敏及写失败冻结，并实跑 `fmt`/`clippy -D warnings`/`cargo test --workspace`（318 passed / 2 ignored）/`xtask check-deps` 全绿。代码已合入 `main`，待批次收口同步 `HANDOFF.md` 后置 `done`。
