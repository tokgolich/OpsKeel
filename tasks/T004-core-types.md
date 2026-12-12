---
id: T004
title: opsward-core 核心类型（契约第 3 节）
owner: claude-subagent
status: done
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
- [x] 契约第 3 节全部类型均已实现，命名与语义一致；如有必须调整的地方，写在留言区交 Lead 修订契约，不擅自改语义
- [x] 单元测试覆盖：CapabilityId 校验、RiskLevel 排序与升级封顶、Unknown 环境按 Prod 判定、ParseOutcome::Failed 的等级下限、主要类型的 serde 往返
- [x] `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo run -p xtask -- check-deps` 全部通过，输出摘要存 `outputs/T004/acceptance-run.txt`
- [x] 公开类型都有中文文档注释，说明职责与安全相关约束
- [x] 不修改 `write_scope` 以外的已有文件
- [x] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板，见项目 AGENTS.md 验收章节）

## 进度记录（owner 追加）
- 2026-12-12（claude-subagent，会话 2）：前任实例因网络中断（ECONNRESET）停止于建好 worktree 之后，本实例接续；worktree 经 Lead 授权由 Worker 自建。接续时 `git status` 核对：仅本卡 `status: claimed → in-progress` 一处未提交改动（前任留下，予以保留），`crates/opsward-core` 仍为 T003 骨架，与 Lead 核实的现场一致。

- 2026-12-12 15:30（claude-subagent，会话 2）：实现完成，交 review。
  - 实现：`crates/opsward-core/src/` 下 `capability.rs`（CapabilityId、CapabilitySpec、Domain、Effect、ResultKind、Capability trait）、`ctx.rs`（InvokeCtx、Principal、Environment、ConnectionRef）、`risk.rs`（RiskLevel、RiskReason、ParseOutcome、RiskAssessment）、`decision.rs`（Decision）、`output.rs`（Preview、PreviewDetail、Output、OutputBody、FileEntry、FileKind）、`error.rs`（CapError、CapabilityIdError）；`lib.rs` 统一再导出，并再导出 `Uuid`、`Value`、`Schema`、`JsonSchema`。
  - 自检（实跑，详见 `outputs/T004/acceptance-run.txt`）：`cargo fmt --all --check` 通过；`cargo clippy --workspace --all-targets -- -D warnings` 通过（0 告警）；`cargo test --workspace` 通过，共 47 个测试（opsward-core 28 个），0 失败；`cargo run -p xtask -- check-deps` 通过（15 个成员）。未使用任何 `#[allow]`。
  - T003 占位常量 `CRATE_NAME`、`INTERNAL_DEPS` 保留：其余 11 个 crate 与 cli、app 的 `INTERNAL_DEPS` 引用了 `opsward_core::CRATE_NAME`，按要求不改其他 crate。
  - 新增依赖（均写在 `crates/opsward-core/Cargo.toml`，未改根 `Cargo.toml`；版本为 `cargo add` 取得的 crates.io 当前稳定版，与契约第 15 节表格一致）：

    | 名称 | 版本 | 协议 | 用途 |
    |---|---|---|---|
    | serde（features = derive） | 1.0.230 | MIT OR Apache-2.0 | 类型序列化 |
    | serde_json | 1.0.157 | MIT OR Apache-2.0 | 能力参数 / JSON 结果的 `Value` |
    | thiserror | 2.0.21 | MIT OR Apache-2.0 | `CapError`、`CapabilityIdError` |
    | async-trait | 0.1.92 | MIT OR Apache-2.0 | `Capability` 异步 trait |
    | uuid（features = v7, serde） | 1.29.3 | MIT OR Apache-2.0 | 调用 / 会话 / 连接 ID |
    | schemars | 1.2.3 | MIT | `CapabilitySpec.params_schema` |

    `Cargo.lock` 仅新增 3 个包：async-trait、schemars_derive、serde_derive_internals（其余依赖如 serde、uuid、getrandom、dyn-clone、ref-cast 已因 T003 的 tauri 等依赖存在于锁文件中，复用现有版本）。

- 2026-12-12 16:10｜claude-code（Lead 代改，经用户确认）｜按留言区第 1、2、4、5 条的用户决策修改：RiskReason 改为理由码 + 说明（RiskCode 封闭枚举）；CLI 一律按自动主体；InvokeCtx 字段私有、新增 InvokeRequest（入口无法指定环境）。复跑 fmt / clippy / test（49 个）/ check-deps 全部通过，见 `outputs/T004/acceptance-run.txt` 末节。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

- 2026-12-12（claude-subagent → Lead）：契约第 3 节实现中的待确认点（均未擅自改语义，按最贴近契约的方式实现）：
  1. `RiskAssessment` 字段改为私有 + getter：契约草案写的是 `pub` 字段，但“`Failed` 时至少 L3”的构造约束要求外部不能直接改字段；反序列化也走同一校正（Failed 且低于 L3 时静默提升到 L3，不报错）。等级只能经 `escalate` / `raise_to` 上调，不提供降级。请确认该形状可被 T005 接受。
  2. `RiskReason`：契约未定义结构，实现为字符串新类型（serde 透明）。但 5.2 规则示例 `risk_reason = "full_table_scan"` 暗示需要机器可匹配的理由码，建议 Lead 决定是否改为 `{ code, message }`（会影响 T005 与策略规则）。
  3. `Preview` / `Output` 契约只给名字，我按第 7 节预览方式与 `ResultKind` 做了最小结构（`Preview{summary, affected, detail: PreviewDetail}`、`Output{body: OutputBody, rows_affected}`）；`ResultKind::Stream` 暂无对应的 `OutputBody`（流式需要异步运行时 / 通道，超出本任务允许依赖），建议后续任务补齐。
  4. 交互式 CLI（`Principal::Cli{tty:true}`）的人工 / 自动归属：5.1 说“人工指 `Principal::Human`”，第 12 节说“`tty=false` 时按自动主体判定”，二者有歧义。`Principal::is_automated()` 目前按第 12 节实现（tty=true 视为人工）。安全侧的另一种选择是 CLI 一律按自动，请 Lead 定。
  5. `InvokeCtx` 字段按契约保持 `pub`；`deadline: Instant` 不可序列化，故 `InvokeCtx` 整体不实现 serde，跨进程传“剩余时长”后用 `InvokeCtx::new` 在接收端重建（已写在文档注释）。“environment 调用方不能自填”目前只靠 Dispatcher 约定保证，类型层未强制。
  6. `CapabilityId` 校验规则：≥2 段、每段 `[a-z][a-z0-9_]*`（第 14 节有 `db.list_connections` 等带下划线的 id，所以允许下划线）。提醒：MCP 工具名把 `.` 换成 `_`，`a.b_c` 与 `a_b.c` 会映射到同一工具名，注册中心需做冲突检查（建议由后续注册中心任务处理）。`CapabilitySpec.domain` 与 id 首段是否必须一致，契约未规定，未做校验。
  7. `CapabilitySpec.params_schema` 的类型 `JsonSchema` 实现为 `schemars::Schema`（schemars 1.x）；`default_timeout: Duration` 序列化为 serde 默认的 `{secs, nanos}`。
  8. T003 占位常量 `CRATE_NAME`、`INTERNAL_DEPS` 保留（其他 crate 引用了 `opsward_core::CRATE_NAME`）。
- 2026-12-12｜claude-code（Lead）｜答复：第 1 条（私有字段 + getter）接受；第 2 条改为理由码 + 说明；第 4 条 CLI 一律按自动；第 5 条类型层面强制（InvokeRequest）；第 3 条 Stream 输出结构留待引入异步流时再定；第 6 条 MCP 工具名冲突检查放到注册中心任务；第 7 条 Duration 序列化格式接受。均已同步契约。

## 复查结论（Reviewer 填写）
- 复查人：用户（2026-12-12 口头确认“确认吧”，由 claude-code 代为记录）｜Lead 独立核验：重跑 fmt / clippy -D warnings / test（49 个）/ check-deps；核对改动均在 write_scope 内、日志只追加、无 `#[allow]`。
- 结论：通过。DoD 由 Lead 合并后在 main 完成。
- 2026-12-12｜claude-code（Lead）｜已合并到 main（52bc0ed），main 上复跑 49 个测试通过；DoD：契约已同步（0090116）、HANDOFF 第 14 条与任务表已更新、AGENTS.md 无需改动（无新模块或命令）。
