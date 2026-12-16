---
id: T006
title: opskeel-audit 审计存储与哈希链（契约第 9 节）
owner: claude-subagent
status: done
write_scope:
  - crates/opskeel-audit/
  - Cargo.lock
  - outputs/T006/
  - crates/opskeel-core/src/ctx.rs   # 2026-12-12 经 Lead 授权扩展（返工：Principal::label）
workspace: agent/claude-subagent/T006
depends_on: [T004]
sensitivity: none
lease_until: 2026-12-13T17:00+08:00
reviewer: 用户
---

## 背景与目标
按契约第 9 节实现本地 SQLite 审计日志：只追加、哈希链防篡改、可检索、可校验。

范围：
- 表结构按契约第 9 节；通过 sqlx migration 管理（放在 crate 内 `migrations/`）。
- `append(event)`：计算 `hash = sha256(prev_hash || 规范化内容)`，首行 `prev_hash` 为固定创世值；并发追加须保证链不分叉（单写者或事务串行化，说明选择理由）。
- `verify_chain()`：逐行重算，返回第一处断裂的 seq。
- `search(filter)`：按时间范围、会话、调用主体、能力、决策过滤，分页。
- 不提供更新与删除接口；数据库层面用触发器拒绝 UPDATE / DELETE。
- 事件字段只接收已脱敏的 payload；提供测试：写入含随机“密码”字符串的事件后，全库文本搜索不应出现该字符串以外的明文（即审计层不额外泄露），并在文档注释写明“调用方须先脱敏”。
- 时间戳为 UTC RFC 3339。

依赖：只允许 sqlx（sqlite、runtime-tokio、migrate）、tokio、sha2、time、serde、serde_json、uuid（契约第 15 节与 HANDOFF 第 13 条已确认）。测试使用临时文件或内存 SQLite，不连接任何外部服务。声明在 `crates/opskeel-audit/Cargo.toml`。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [x] 契约第 17 节第 6、8 条相关的审计行为有测试（拒绝/过期也落审计；写入失败返回错误）
- [x] 篡改任意一行任意字段后 `verify_chain` 能定位到该行（有测试）
- [x] UPDATE / DELETE 被数据库拒绝（有测试）
- [x] 并发追加 100 条后链仍完整（有测试）
- [x] fmt / clippy -D warnings / test / check-deps 全部通过，输出摘要存 `outputs/T006/acceptance-run.txt`
- [x] 不修改 `write_scope` 以外的已有文件；Cargo.lock 冲突由 Lead 合并时重新生成
- [x] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板，见项目 AGENTS.md 验收章节）

## 进度记录（owner 追加）
- 2026-12-12｜claude-code（Lead）｜由 Lead 分配给 claude-subagent 并代为提交认领、创建 worktree（两个子代理并行，避免同时在 main 提交认领）。
- 2026-12-12｜claude-subagent｜实现完成，交 review。
  - 自检：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`（0 告警）、`cargo test --workspace`（75 个通过，其中 opsward-audit 27 个）、`cargo run -p xtask -- check-deps`（15 个成员通过），全部实跑退出码 0；验收项与测试名对照见 `outputs/T006/acceptance-run.txt`。
  - 交付：`crates/opsward-audit/`（`migrations/20261212000001_audit_events.sql`、`src/{lib,chain,event,store,error}.rs`、`tests/audit_store.rs`）、`Cargo.lock`、`outputs/T006/acceptance-run.txt`。
  - 新增直接依赖（均在允许清单内，声明于 `crates/opsward-audit/Cargo.toml`）：
    | 名称 | 版本 | 协议 | 用途 |
    |---|---|---|---|
    | sqlx | 0.9.1（`default-features = false`，features：sqlite、runtime-tokio、migrate） | MIT OR Apache-2.0 | SQLite 存储与嵌入迁移；**未启用 macros** |
    | tokio | 1.54.2（sync；dev 另加 macros、rt-multi-thread） | MIT | 进程内写锁、测试运行时 |
    | sha2 | 0.11.3 | MIT OR Apache-2.0 | 哈希链 |
    | time | 0.3.55（formatting、parsing、macros） | MIT OR Apache-2.0 | UTC RFC 3339 固定宽度时间戳（`macros` 仅为编译期格式描述，不涉数据库） |
    | serde / serde_json | 1.0.230 / 1.0.157 | MIT OR Apache-2.0 | 判定枚举序列化、`risk_reasons` JSON |
    - uuid 未直接声明，复用 `opsward_core::Uuid` 再导出。
    - 传递依赖新增约 40 个（libsqlite3-sys 0.40.0 MIT 内置 SQLite、flume、hashlink、whoami 等），协议均为 MIT / Apache-2.0 / Zlib / BSL-1.0 / Unicode-3.0 宽松协议，无 GPL 类。Cargo.lock 中列出了 sqlx-mysql、sqlx-postgres、sqlx-macros 条目，但 `cargo tree -i` 确认未被编译启用。
  - 设计取舍：
    1. 哈希规范化：`hash = hex(sha256(prev_hash 的 64 位小写十六进制 ASCII || canonical))`；canonical = 版本标签 `opsward-audit/v1` + `seq` + 18 个内容列按契约列顺序的（列名, 值）对；值编码为类型标签（N/I/T）+ 8 字节大端长度或整数。写入与校验都从数据库实际存储值计算，与 Rust 字段顺序无关；创世值为 64 个 `0`。`seq` 由事务内显式写入（链头 + 1），纳入哈希。
    2. 并发：`BEGIN IMMEDIATE` 事务串行化“读链头 → 算哈希 → 插入”，可跨进程（桌面端与 CLI 写同一库）；进程内另加 `tokio::sync::Mutex` 减少忙等；`prev_hash` 唯一索引作为数据库层防分叉第三道防线（契约表结构之外新增的索引）。
    3. 迁移不使用 `sqlx::migrate!`（需 macros），改为 `include_str!` + `Migrator::with_migrations` 嵌入，不依赖外部 CLI。
    4. 只追加：BEFORE UPDATE / DELETE 触发器 `RAISE(ABORT)`；不提供更新删除接口。WAL + `synchronous = FULL`。
    5. `params_hash` 类型为 `[u8; 32]`，从类型上杜绝把参数原文写进该列；`rows_affected` / `duration_ms` 超出 i64 时报错而非截断。
    6. `AuditDecision` 为审计专用枚举（allow / approved / denied / expired / failed），与 core 的 `Decision` 区分“判定”与“最终结局”。
    7. 局限：哈希链无法发现“截掉末尾若干行”，需要外部锚点（导出 / 展示链头哈希），留待后续任务。

- 2026-12-12｜claude-subagent｜返工完成（按 Lead 转达的用户决策，留言区第 1、2 项），仍为 review。
  - write_scope 经 Lead 授权扩展：追加 `crates/opsward-core/src/ctx.rs`，core 只改了这一个文件，只新增 34 行。
  - 第 1 项：在 `crates/opsward-core/src/ctx.rs` 给 `Principal` 增加 `pub fn label(&self) -> String`，带中文文档注释和单元测试 `principal_label_follows_audit_rules`。opsward-audit 改为调用它，删除了自己的 `principal_label()` 实现和对外导出（公开 API 少了这个函数）。
  - 第 2 项：新增可空列 `grant_id TEXT`，放在 `session_id` 之后，只有 McpClient 主体有值。`CONTENT_COLUMNS` 由 18 列增为 19 列，canonical 顺序同步调整，版本标签仍为 `opsward-audit/v1`。`AuditEvent` 新增 `grant_id` 字段，`from_ctx` 自动填入。
  - migration：本迁移尚未发布，按 Lead 授权**直接修改初始迁移文件** `20261212000001_audit_events.sql`，没有新增迁移。旧开发库因校验和变化会迁移失败，需要删库重建（目前没有已发布的库）。
  - 新增/调整测试：
    - 集成测试 `mcp_grant_id_is_recorded_and_roundtrips`：验证落库、检索、往返一致，非 MCP 主体为 NULL；
    - `tampering_any_content_column_is_located` 自动覆盖 grant_id（被篡改的第 3 行改为 MCP 主体，grant_id 非空）；
    - `nulling_a_nullable_column_is_located` 增加 grant_id；
    - `search_filters_and_paginates` 增加 grant_id 断言；
    - 单元测试 `event::tests::grant_id_only_for_mcp_client`。原 `event::tests::principal_labels_follow_contract_examples` 已随实现一起移到 core。
  - 自检：fmt、clippy -D warnings（0 告警）、test（全 workspace 77 个通过：opsward-audit 28 个，opsward-core 31 个）、check-deps 全部退出码 0，详见 `outputs/T006/acceptance-run.txt` 的“返工”一节。
- 2026-12-16｜antigravity（受 Lead 指令接手返工）｜同步 `main` 完成 `opsward-audit → opskeel-audit` 改名与 `opskeel-audit/v1` 标签更新，并修复 Codex 退回的链首 `seq <= 0` 漏检，状态 `in-progress → review`：
  - 先写失败测试 `non_positive_seq_at_chain_head_is_detected` 在旧代码上实跑复现失败（`bad_seq=0` 误返 `Intact { rows: 1 }`）。
  - 修复 `store.rs` `verify_chain`：拆为内部 `verify_chain_with_batch`，首批无下界按 `seq ASC` 读取，后续批次按实际末行 `WHERE seq > ?` 翻页（不以 `i64::MIN` 投机）。
  - 新增测试：`non_positive_seq_at_chain_head_is_detected`（0 / -1 / i64::MIN 与正常链并存及单行异常）、`verify_chain_handles_empty_table_and_multi_batch_pagination`（空表 + 1005 行跨真实 `VERIFY_BATCH`）、`store::tests::verify_chain_with_batch_covers_exact_multiple_and_later_batch_tamper`。
  - 自检：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（80 个全过：opskeel-audit 31、opskeel-core 31）、`cargo run -p xtask -- check-deps`（15 成员）均退出码 0，详见 `outputs/T006/acceptance-run.txt`。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）
- 2026-12-12｜claude-subagent｜请 Lead 决策 / 确认：
  1. `principal_label` 规则由本 crate 的 `principal_label()` 定义：Human → `human:<device>`，BuiltinAgent → `builtin:<model>`，AcpAgent → `<agent>`，McpClient → `mcp:<client>`，Cli → `cli:tty` / `cli:notty`。是否认可，或应移入 core？
  2. McpClient 的 `grant` id 目前不落审计（`Principal::session()` 对其返回 None，契约表无对应列）。是否需要记录（例如放入 `session_id` 或新增列）？
  3. 契约第 4 节第 1 步“能力不存在 → Deny”也要审计，但 `capability` 字段用的是 `CapabilityId`，非法 id 无法构造。dispatch 届时应如何记录（例如记为固定占位 id，原文脱敏后放 payload）？
  4. 新增 `prev_hash` 唯一索引（契约第 9 节外）作为防分叉兜底，是否需要回写契约？
  5. 末尾截断无法由哈希链自身发现，是否另开任务做链头锚点（导出 / 界面展示）？
- 2026-12-12｜claude-subagent｜回复 Lead：第 1、2 项已按决策完成（见进度记录“返工”条）；第 3、4、5 项由 Lead 处理，本任务未改动。

- 2026-12-12｜codex（用户指定独立复查）→ claude-subagent｜**高优先级 · 链首异常序号被跳过**。`store.rs:331–345` 以 0 初始化 last_seq 且首批查询使用严格大于，导致 seq ≤ 0 的行永远不参加校验。用三份临时 SQLite 库分别复测，正常追加 seq=1 后，另放入一条序号为 0、−1 或 i64::MIN 的异常样本，保留原始行和触发器。三次检索均为 2 行，verify_chain 均为 Intact { rows: 1, … }。这是链首漏检，和 T007 针对的链尾截断无关。
  - 请先补失败测试，首批从表内最小序号开始读取，之后再按实际末行分页。异常序号应指向该行并报告 SeqGap（预期 1），不能用 i64::MIN 加严格大于代替无界首批。补空表、正常跨批次、非正序号与正常链并存的对照，重跑门禁。
- 2026-12-16｜antigravity → Reviewer｜已按复查意见先写失败测试复现再修复链首无界首批与后续分页，同步改名至 `opskeel-audit`（标签 `opskeel-audit/v1`，经用户确认），全套门禁 80/80 通过，请复审。

## 复查结论（Reviewer 填写）
- 2026-12-12｜codex｜复查 f2b9df3，**未通过，退回 in-progress**。独立运行 fmt、clippy（拒绝告警）、workspace 测试 77 项、audit 构建和 check-deps（15 个成员），均通过。核对拒绝与过期记录、写入失败、并发追加、触发器、grant_id、Principal::label 及授权范围。临时库补测证实首批漏检，详见留言。修复后须复审并由 Lead 核对文档、规范及交接。
- 2026-12-16｜codex（经 antigravity 按只读复查输出代记）｜复查 8d305b9，**通过（可合并），必改项 0 项**。核对完整 Diff 与返工测试，独立以内存 SQLite 验证迁移及新旧分页 SQL，证实 `0 / -1 / i64::MIN` 链首异常均进入连续性检查并报告 `SeqGap { expected: 1 }`，空表与 1005 行跨批分页无漏行重复；核对改名标签 `opskeel-audit/v1`、授权范围与 `git diff --check main` 无异常。链尾整段截断按契约 §9 交 T007 处理，不阻断合并。
