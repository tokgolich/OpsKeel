---
id: T029
title: "opskeel-agent 内置 Agent 运行时（BYOK/本地模型/多步工具循环/安全上限）"
owner: antigravity
status: done
write_scope:
  - crates/opskeel-agent/
  - outputs/T029/
workspace: agent/<agent>/T029
depends_on: []
spec:
sensitivity: none
lease_until:
reviewer: reviewer-2
---

## 背景与目标
依据[产品设计](../docs/design.md)（§3、§4、§6）、[能力与策略契约](../docs/20261212-capability-policy-contract.md)（§12、§13）与 [ADR-002](../docs/20261216-adr-002-session-model-and-terminal-boundary.md)（§2.2），实现 `opskeel-agent` 内置 Agent 运行时，支持 BYOK（OpenAI 兼容 / Anthropic / 本地模型 Ollama）与多步受控工具循环。

**架构与安全红线**：
- 严守 `xtask check-deps`：`opskeel-agent` **只能依赖内部 crate `opskeel-core` 与 `opskeel-dispatch`**，一切工具调用必须经 `Dispatcher::invoke` 且固定以 `Principal::BuiltinAgent { session, model }` 发起（绝不可冒充 `Human`，绝不可获取 PTY 写权限）；
- 模型输出一律视为不可信数据，绝不绕过策略引擎直接触发写操作或命令；
- 第三方依赖仅复用 `Cargo.lock` 已锁定的 `reqwest`（`json` + `rustls`）、`serde`、`serde_json`、`thiserror`、`tokio`、`time`、`uuid`；API Key 以防泄露类型封装（`Debug` 固定 `[REDACTED]`、不进日志/错误）；
- 所有测试使用本机 `127.0.0.1` Mock HTTP 模型服务，**严禁调用真实付费模型 API**。

**实施范围**：
1. **模型提供方抽象与适配器（`provider.rs`）**：
   - 支持 3 类协议：`OpenAiCompatible`（覆盖 OpenAI / DeepSeek / 通义 / vLLM / LM Studio `/v1/chat/completions`）、`Anthropic`（`/v1/messages`）与 `Ollama`（`/api/chat`）；
   - 统一请求超时、有限重试（仅瞬态 429/5xx，上限 ≤2）与 token 用量统计（`prompt_tokens` / `completion_tokens`）；
   - 自动将 `Dispatcher` 注册中心的 `CapabilitySpec` 转换为模型工具定义（名称、副作用说明、JSON Schema，排除人工独占会话能力）。
2. **多步受控 Agent 循环（`runtime.rs`）**：
   - 契约 §13 硬上限（可收紧不可无界）：单次任务默认最大 **30 步**、同一工具连续失败 **3 次**即停、单次任务总时长默认 **10 分钟**、可配 **token 预算上限**；到达任一上限立即停止并输出已完成步骤摘要与当前结论；
   - 支持外部取消/停止与人工接管信号（`CancellationHandle` / `AtomicBool` + `Notify`），以及步骤事件流（计划/工具发起/等待审批/工具完成/拒绝/最终回答）供桌面端实时展示；
   - 支持可选非生产 `unattended` 标志透传（仍由 `Dispatcher` / `PolicyEngine` 权威校验，生产/未标注或 L4 永不放行）；
   - 面向终端/AI 交界（ADR-002 §2.2）：提供安全的建议命令草稿结构（带 `opskeel-risk` 评估结果提示，明确标识绝不自动回车发送到 PTY）。
3. **测试覆盖**：
   - 本机 `127.0.0.1` Mock HTTP 服务端端到端实测 OpenAI / Anthropic / Ollama 三种协议的工具调用闭环（真实调用 `Dispatcher` 查本地 SQLite 生产标记沙箱、触发脱敏、遇拒写向模型返回拒绝原因并收尾）；
   - 覆盖全部 4 类 §13 运行上限（步数超限、同工具连错 3 次、总时长超时、token 预算耗尽）及中途人工一键停止；API Key 零泄露全文断言。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [x] 完成目标功能/交付物并实测验证（不修改 `write_scope` 以外的已有文件，共享锁文件同步除外）
- [x] OpenAI 兼容 / Anthropic / Ollama 三协议适配器经本机 `127.0.0.1` Mock HTTP 服务实测工具调用与结果回传通过
- [x] 契约 §13 四项运行上限（30 步、同工具连错 3 次、总时长、token 预算）与人工一键停止均有确定性测试验证
- [x] 端到端集成测试验证所有工具调用固定为 `Principal::BuiltinAgent` 经 `Dispatcher` 走策略/脱敏/审计，且 API Key 绝不泄露到错误/Debug/审计日志
- [x] `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo run -p xtask -- check-deps` 全绿，摘要存入 `outputs/T029/acceptance-run.txt`
- [x] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板）

## 进度记录（owner 追加）
- 2026-12-22｜antigravity｜初始化建卡，待认领。
- 2026-12-22｜antigravity｜在分支 `agent/antigravity/T029` 完成 `opskeel-agent` 实现（`secret.rs`、`error.rs`、`provider.rs`、`runtime.rs`、`lib.rs` 及本机 `127.0.0.1` Mock HTTP 端到端测试 `tests/agent_e2e.rs`），`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（322 passed，其中 `opskeel-agent` 24 passed）、`cargo run -p xtask -- check-deps` 全绿，摘要已落盘 `outputs/T029/acceptance-run.txt`，待独立复查。
- 2026-12-22｜antigravity｜按独立复查意见闭环全部 3 项安全缺陷与 3 项建议（禁用 HTTP 3xx 重定向、鉴权头标 `sensitive`、拒绝含 `userinfo` 的 `base_url`；无目标能力强制 `target=None` 并拒绝未声明 `connection_id`；`send_once` 改为 `content_length` + `chunk()` 8 MiB 硬上限防 OOM 并强化 `Authorization: Basic/Digest` 全段脱敏；清理 `empty_turn_streak` 死代码、统一 OpenAI 非对象 `arguments` 归一化及测试 `SqliteConnectOptions`），复跑全仓 326 passed（`opskeel-agent` 28 passed）全绿，刷新 `outputs/T029/acceptance-run.txt`，待复查。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
- 2026-12-22｜reviewer-2（首轮退回 #83 → 复审通过 #88）｜首轮拦截 `reqwest` 默认 3xx 重定向泄露 `x-api-key`、无目标能力继承 `default_target` 导致环境降级与审计污染、无界响应体 OOM 及 `Authorization: Basic` 脱敏缺口 3 项阻断缺陷；Author 于 `51e3e595` 全部修复并补齐本机 307 重定向/流式超限/Basic 脱敏与审计断言回归测试。复审独立核验 `write_scope`、0 新增外部 crate、0 `unsafe`/0 `#[allow]` 及全仓 `fmt`/`clippy -D warnings`/`cargo test --workspace`（326 passed / 2 ignored）/`xtask check-deps` 全绿。代码已合入 `main`（`f3165c9`），待批次收口同步 `HANDOFF.md` 后置 `done`。
