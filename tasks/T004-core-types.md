---
id: T004
title: opsward-core 核心类型（契约第 3 节）
owner: claude-subagent
status: in-progress
write_scope:
  - crates/opsward-core/
  - Cargo.lock
  - outputs/T004/
workspace: agent/claude-subagent/T004
depends_on: [T003]
sensitivity: none
lease_until: 2026-12-13T14:00+08:00
reviewer: 用户
---

## 背景与目标
按已锁定的契约 `docs/20261212-capability-policy-contract.md` 第 3 节，在 `opsward-core` 中实现全部共享类型，供 T005（风险分级）、T006（审计存储）及后续 policy / dispatch 使用。

范围：
- `CapabilityId`（点分小写校验，非法 id 构造失败）、`CapabilitySpec`、`Domain`、`Effect`、`ResultKind`。
- `Capability` trait（async-trait）、`InvokeCtx`、`Principal`、`Environment`（`Unknown` 的判定等级等同 `Prod`，提供方法表达这一点）、`ConnectionRef`。
- `RiskLevel`（L0~L4，可比较大小，提供“取最高”“升一级（封顶 L4）”）、`RiskReason`、`ParseOutcome`、`RiskAssessment`（`Failed` 时等级至少 L3 的构造约束）。
- `Decision`、`Preview`、`Output`、`CapError`（thiserror）。
- ID 统一使用 `uuid::Uuid` v7。
- 需要跨进程传递的类型实现 serde 序列化；`InvokeCtx.deadline` 等不可序列化字段按需处理并注明。
- **不实现**：策略矩阵、风险解析、审计存储、任何 I/O。

依赖：只允许 serde（derive）、serde_json、thiserror、async-trait、uuid（v7、serde）、schemars（契约第 15 节已确认）。声明在 `crates/opsward-core/Cargo.toml`，不改根 `Cargo.toml`。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [ ] 契约第 3 节全部类型均已实现，命名与语义一致；如有必须调整的地方，写在留言区交 Lead 修订契约，不擅自改语义
- [ ] 单元测试覆盖：CapabilityId 校验、RiskLevel 排序与升级封顶、Unknown 环境按 Prod 判定、ParseOutcome::Failed 的等级下限、主要类型的 serde 往返
- [ ] `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo run -p xtask -- check-deps` 全部通过，输出摘要存 `outputs/T004/acceptance-run.txt`
- [ ] 公开类型都有中文文档注释，说明职责与安全相关约束
- [ ] 不修改 `write_scope` 以外的已有文件
- [ ] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板，见项目 AGENTS.md 验收章节）

## 进度记录（owner 追加）
- 2026-12-12（claude-subagent，会话 2）：前任实例因网络中断（ECONNRESET）停止于建好 worktree 之后，本实例接续；worktree 经 Lead 授权由 Worker 自建。接续时 `git status` 核对：仅本卡 `status: claimed → in-progress` 一处未提交改动（前任留下，予以保留），`crates/opsward-core` 仍为 T003 骨架，与 Lead 核实的现场一致。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
