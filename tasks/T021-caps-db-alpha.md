---
id: T021
title: "opskeel-caps v0.1-alpha 数据库只读能力与最小估算预览"
owner: antigravity
status: review
write_scope:
  - crates/opskeel-caps/
  - outputs/T021/
workspace: agent/<agent>/T021
depends_on: [T020]
spec:
sensitivity: none
lease_until:
reviewer:
---

## 背景与目标
依据已锁定[能力与策略契约](../docs/20261212-capability-policy-contract.md)（§2、§3、§6.4、§7、§14）、[ADR-001](../docs/20261216-adr-001-safety-rules-and-preview.md)（§2.3）与[产品规划](../docs/product-roadmap.md)（`v0.1-alpha`），实现 `opskeel-caps` 首批数据库能力，并满足 `v0.1-alpha`「开放只读查库 + 写语句走最小只读估算预览以跑通审批/拒绝闭环（实际写库延至 `v0.1.x`）」的切口要求。

**关键架构约束（防踩 `xtask check-deps` 红灯）**：
- 按契约 §2 与 `crates/xtask/src/main.rs`，`opskeel-caps` **只允许依赖 `opskeel-core` 与 `opskeel-conn`**，严禁直接依赖 `opskeel-vault`、`opskeel-risk` 或 `opskeel-audit`；
- 因此 SQL 风险评估须通过**依赖倒置 trait**（在 `opskeel-caps` 定义 `SqlRiskAssessor` trait，由 `opskeel-dispatch` 注入 `opskeel-risk` 实现，单测中可注入桩实现），绝不违规增加内部依赖！

**实施范围**：
1. 能力注册辅助与 4 项 `v0.1-alpha` 数据库能力（参数结构体均派生 `schemars::JsonSchema` 生成精确 Schema）：
   - `db.list_connections`（`Effect::Read`，`ResultKind::Json`/`Table`）：返回安全连接摘要，不含凭据；
   - `db.schema`（`Effect::Read`，`ResultKind::Json`）：返回指定连接的库/表/列/索引结构；
   - `db.explain`（`Effect::Read`，`ResultKind::Table`/`Text`）：执行只读 `EXPLAIN` 并返回计划与估算行数；
   - `db.query`（`Effect::Read` 基础声明，写语句经 `assess` 动态升级风险等级）：
     - `assess()`：调用注入的 `SqlRiskAssessor` 对 SQL 按方言分级；
     - 自动防护（契约 §6.4、用例 #3）：非 `Human` 主体发起无 `LIMIT` 的 `SELECT` 时，执行层自动附加 `LIMIT 500`（可配置），并在输出标记截断提示；
     - `preview()`（ADR-001 §2.3）：对写语句执行带 5 秒超时的只读 `EXPLAIN` 估算影响行数（不开启生产写事务回滚），超时或估算失败返回「无法预览」标记；
     - `v0.1-alpha` 只读执行门控：`execute()` 仅放行只读查询；若写语句即使经审批进入 `execute()`，在 `v0.1-alpha` 明确返回安全拒绝提示「`v0.1-alpha` 阶段仅开放只读执行，写库将在 `v0.1.x` 开放」（保障场景 C4 人工看估算预览后拒绝闭环，同时避免提前裸写）。

**依赖约束**：仅使用已确认依赖（`opskeel-core`、`opskeel-conn`、`async-trait`、`schemars`、`serde`、`serde_json`、`thiserror`、`tokio`）；`Cargo.lock` 由 Lead 合并时同步。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [x] 完成目标功能/交付物并实测验证（不修改 `write_scope` 以外的已有文件，共享锁文件同步除外）
- [x] `db.list_connections`、`db.schema`、`db.explain`、`db.query` 四项能力的 `CapabilitySpec`、JSON Schema 生成、评估、预览与执行单测完整通过
- [x] 覆盖自动主体无 `LIMIT` `SELECT` 自动附加 `LIMIT 500` 并返回截断提示（契约用例 #3），以及写语句 `EXPLAIN` 最小估算预览与 `v0.1-alpha` 写执行安全门控
- [x] 严格遵守 `xtask check-deps`（`opskeel-caps` 绝不依赖 `opskeel-vault`、`opskeel-risk`、`opskeel-audit`）
- [x] `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo run -p xtask -- check-deps` 全绿，摘要存入 `outputs/T021/acceptance-run.txt`
- [ ] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板）

## 进度记录（owner 追加）
- 2026-12-21｜antigravity｜初始化建卡，待认领。
- 2026-12-21｜antigravity（caps-dev）｜在分支 `agent/antigravity/T021` 完成 `opskeel-caps` 首批 4 项 `v0.1-alpha` 数据库能力（`db.list_connections`、`db.schema`、`db.explain`、`db.query`）、依赖倒置 `SqlRiskAssessor` 与 `DbBackend`、方言感知只读守卫与自动主体 `LIMIT 500` 注入、写语句 ≤5s 只读 `EXPLAIN` 估算预览及 `v0.1-alpha` 写执行硬门控；经协调者授权（板 #43）在 `opskeel-conn` 最小追加无凭据 `DbConnectionManager::from_local_sqlite` 以在 `opskeel-caps` 端到端实测真实本地 SQLite。全工作区 `fmt --check`、`clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（41 套件 251 passed / 0 failed / 2 ignored，含 `opskeel-caps` 单测 14 + 本地 SQLite 集成测试 4）与 `cargo run -p xtask -- check-deps` 全绿，摘要已存入 `outputs/T021/acceptance-run.txt`，待 Reviewer（verifier-2）独立复查。
- 2026-12-21｜antigravity（caps-dev）｜按 verifier-2 复审意见（板 #45）完成 3 项词法边界修复与回归测试补齐：① `detect_write_or_lock_inside_query` 放行紧跟 `(` 的标准只读标量函数 `REPLACE(...)` / `INSERT(...)` 同时继续拦截 `REPLACE INTO` / 可写 CTE，并补 SQLite 端到端执行与 `preview()` 非写断言；② `contains_forbidden_explain_analyze` 封堵 `EXPLAIN FORMAT=ANALYZE` / `ANALYSE` / `(ANALYZE)` 跳过风险；③ `split_statements` 与 `tokenize_statement` 共用 `scan_sqlite_bracket_ident_end` 支持 SQLite `[...]` 方括号标识符。复跑全工作区 `fmt --check`、`clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（41 套件 253 passed / 0 failed / 2 ignored，含 `opskeel-caps` 单测 16 + 本地 SQLite 集成测试 4）与 `cargo run -p xtask -- check-deps` 全绿，已刷新 `outputs/T021/acceptance-run.txt`，提交待 verifier-2 复审。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）
- 2026-12-21｜antigravity（caps-dev）｜记录协调者特别授权（板 #43）：因 `xtask check-deps` 禁止 `opskeel-caps`（含 `dev-dependencies`）直接依赖 `opskeel-vault` 而 `DbConnectionManager` 原构造器均依赖 `Arc<Vault<S>>`，经 `@coordinator` 批准方案 A：① 仅在 `crates/opskeel-conn/src/manager.rs`（及 `lib.rs` 导出）最小追加不含凭据、不暴露 `Vault` 的 `DbConnectionManager::from_local_sqlite` + `LocalSqliteEntry`（严格沿用既有 `SQLITE_OPEN_READONLY` 与路径安全校验，未改动 T020 其他逻辑）；② 在 `crates/opskeel-caps/Cargo.toml` `[dev-dependencies]` 复用 workspace 已锁定 `sqlx 0.9.1`（`sqlite` + `runtime-tokio`）构建本地临时 `.sqlite` 测试夹具；③ 在 `opskeel-caps` 再导出 `DbConnectionManager` / `DbEngine` / `DbPoolConfig` / `ConnError` 等非凭据类型，便于下游 T022（`opskeel-dispatch` 不直接依赖 `opskeel-conn`）无缝组装。

## 复查结论（Reviewer 填写）
- 2026-12-21｜verifier-2（首轮退回 #45 → 复审通过 #47）｜首轮捕获 `SELECT REPLACE(...)`/MySQL `INSERT(...)` 标量函数误判 `DmlWrite`、`EXPLAIN FORMAT=ANALYZE` 词法跳过与 SQLite `[...]` 方括号标识符切分三处边界；Author 于 `b36e5e5b` 全部修复并补齐回归与真实 SQLite 端到端测试。复审逐项核验 `write_scope`（含协调者 #43 授权的 `opskeel-conn` 最小无凭据只读 SQLite 工厂）、零新增外部依赖、依赖倒置及 `fmt`/`clippy -D warnings`/`cargo test --workspace`（253 passed / 2 ignored）/`xtask check-deps` 全绿。代码已合入 `main`，待本批次收尾同步 `HANDOFF.md` 后勾选 DoD 并置 `done`。
