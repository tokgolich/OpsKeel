---
id: T018
title: "opskeel-policy 策略引擎、审批队列与非生产无人值守模式"
owner: antigravity
status: review
write_scope:
  - crates/opskeel-policy/
  - outputs/T018/
workspace: agent/<agent>/T018
depends_on: []
spec:
sensitivity: none
lease_until:
reviewer:
---

## 背景与目标
依据已锁定[能力与策略契约](../docs/20261212-capability-policy-contract.md)（§5、§8、§17）与 [ADR-001](../docs/20261216-adr-001-safety-rules-and-preview.md)（§2.2），实现 `opskeel-policy`：默认安全判定矩阵、TOML 规则加载与防越界校验、非生产「无人值守免审批模式」及内存审批队列。

**依赖准入（已于 2026-12-21 获用户确认）**：
- 本任务按契约 §5.2 解析 `~/.opskeel/policy.toml`，已获准新增依赖 **`toml` `1.2.3+spec-1.1.0`**（2026-12-21 实测：`MIT OR Apache-2.0`，约 57.8 KB，GitHub `toml-rs/toml` 1,104 Stars，最近推送 2026-12-17）；其余仅使用已确认的 `opskeel-core`、`serde`、`serde_json`、`thiserror`、`tokio`、`time`、`uuid`。

**实施范围**：
1. 默认判定矩阵（契约 §5.1）：
   - 完整实现「风险 L0–L4 ×（人工 / 自动）×（Dev/Test / Staging / Prod/Unknown）」矩阵；
   - `Environment::Unknown` 一律按 `Prod` 判定，`Principal::Cli` 无论 `tty` 与否一律按自动主体；
   - 生产/未标注 L4 离散调用对所有主体硬拒绝；自动主体在生产/未标注默认只读（L2 拒绝，仅可按连接规则放宽至 L2 需审批，L3/L4 永不放开）。
2. TOML 规则引擎与越界校验（契约 §5.2、用例 #12）：
   - 加载并校验 `policy.toml`（先匹配收紧规则再匹配放宽规则，支持按 `connection`/`environment`/`principal`/`capability`/`risk`/`risk_reason` 匹配）；
   - 硬校验禁止任何规则将「自动 · 生产/未标注 · L3/L4」或「任意环境 · L4」改为放行（或越界放宽），越界配置加载即报错拒绝生效。
3. 非生产显式「无人值守免审批模式（Unattended Mode）」（ADR-001 §2.2）：
   - 仅限显式标注 `Dev`/`Test`（及策略显式允许的 `Staging`）连接、按任务/会话显式开启（默认关闭、不跨连接继承），限 L0–L3；
   - 严禁对 `Prod` 或 `Unknown` 生效，严禁放宽任何 L4；返回显式区分标记（如 `PolicyOutcome::AllowUnattended`）供上层审计记 `unattended`；支持随时一键撤销/中止标志。
4. 审批队列（契约 §8、用例 #6/#7）：
   - 实现 `ApprovalRequest` 与 `ApprovalQueue`：支持桌面审批端注册/在线状态检测（桌面未运行时需审批请求直接 `Deny`）、默认 5 分钟超时落 `Expired`、参数哈希 `params_hash` 原子校验、生产/未标注 L3（及允许确认的 L4）强制手输连接名复核、`Approve` / `Deny` / `DenyWithReason`（原子消费一次，防重复批准或过期复用）。

**架构约束**：严禁依赖除 `opskeel-core` 以外的内部 crate（受 `xtask check-deps` 守护）；`Cargo.lock` 由 Lead 合并时同步。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [x] 完成目标功能/交付物并实测验证（不修改 `write_scope` 以外的已有文件，共享锁文件同步除外）
- [x] `toml` 依赖已获用户确认后再引入；策略矩阵全组合（5 风险 × 5 环境 × 5 主体类别）表驱动单元测试全部通过
- [x] 越界规则校验覆盖契约用例 #12（企图放宽「自动·生产·L3」或「任意·L4」或对 prod/unknown 开启无人值守均拒绝加载/拒绝生效）
- [x] 审批队列测试覆盖超时（返回过期）、参数哈希篡改复核失败、生产 L3 连接名输错拒绝、重复批准拦截与桌面未运行直接拒绝
- [x] `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo run -p xtask -- check-deps` 全绿，摘要存入 `outputs/T018/acceptance-run.txt`
- [ ] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板）

## 进度记录（owner 追加）
- 2026-12-21｜antigravity｜初始化建卡，待认领。
- 2026-12-21｜antigravity｜在分支 `agent/antigravity/T018` 完成 `opskeel-policy` 全部实现与验证：① 实现 §5.1 默认判定矩阵（`matrix.rs`，覆盖 5 风险 × 5 环境 × 5 主体类别、`Unknown→Prod`、`Cli→Automated`、生产/未标注 L4 硬拒绝与自动生产默认只读）；② 实现 §5.2 `policy.toml` 解析、先收紧后放宽优先级与加载期静态越界校验（`config.rs`、`engine.rs`，引入已批准的 `toml` 锁定至 `1.2.3+spec-1.1.0`，覆盖契约用例 #12）；③ 实现 ADR-001 §2.2 非生产显式无人值守模式（`unattended.rs`，限 `Dev`/`Test` 及策略允许 `Staging`、限 L0–L3、返回 `PolicyOutcome::AllowUnattended`、不跨连接继承、支持原子一键中止与全局急停）；④ 实现 §8 内存 `ApprovalQueue`（`approval.rs`，桌面在线 RAII 检测、默认 5 分钟超时落 `Expired`、`params_hash` 批准期与执行前双阶段原子校验、生产/未标注 L3 与允许确认的 L4 手输连接名复核及一次性消费回执）；⑤ 编写 24 个测试（含 150 组全矩阵表驱动测试、14 类越界拒载与 16 并发审批竞争测试），全仓 `fmt`/`clippy -D warnings`/`cargo test --workspace`（125 passed）/ `xtask check-deps` 全绿，摘要已写入 `outputs/T018/acceptance-run.txt`，待 Reviewer 独立审查。建议合并后由 Lead 同步 `HANDOFF.md` 看板状态。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
- 2026-12-21｜verifier-2（独立隔离工作区核验，消息板 #23）｜已独立检出 `a5959f72` 核验 `write_scope`、已批准 `toml` 依赖边界、150 组策略矩阵全覆盖、14 类越界拒载与无人值守三层边界及内存审批队列并发/超时/哈希/连接名复核；实跑 `fmt` / `clippy -D warnings` / `cargo test --workspace`（125/125，其中 `opskeel-policy` 24/24）/ `xtask check-deps` 全绿。代码已合入 `main`（`8e250e1`），待本批次收尾同步 `HANDOFF.md` 后勾选 DoD 并置 `done`。
