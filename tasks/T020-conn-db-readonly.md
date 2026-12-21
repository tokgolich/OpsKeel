---
id: T020
title: "opskeel-conn 数据库连接层（SQLite/MySQL/PG 只读优先）"
owner: antigravity
status: review
write_scope:
  - crates/opskeel-conn/
  - outputs/T020/
workspace: agent/<agent>/T020
depends_on: [T017]
spec:
sensitivity: none
lease_until:
reviewer:
---

## 背景与目标
依据已锁定[能力与策略契约](../docs/20261212-capability-policy-contract.md)（§2、§11）、[ADR-001](../docs/20261216-adr-001-safety-rules-and-preview.md)（§2.3、§2.4）与[产品规划](../docs/product-roadmap.md)（`v0.1-alpha`），实现 `opskeel-conn` 的首批数据库连接层，支撑 SQLite、MySQL、PostgreSQL 的只读优先连接、表结构查询、只读 SQL 执行与 `EXPLAIN` 估算。

**实施范围**：
1. 凭据安全组装与零泄露（契约 §11、用例 #11）：
   - 依赖 `opskeel-core` 与 `opskeel-vault`；建连时按 `ConnectionRef` 从 `opskeel-vault` 读取元数据与钥匙串凭据，组装 `sqlx` 连接选项后立即丢弃明文变量；
   - 统一清洗底层驱动错误（映射为安全 `ConnError`），确保任何连接失败、认证失败、超时或 SQL 报错中都不回显密码或带口令的 DSN。
2. 按引擎只读保护（ADR-001 §2.4）：
   - **SQLite**：使用 `SQLITE_OPEN_READ_ONLY` 只读打开模式（硬防止写入，不可被后续 SQL 改回）；
   - **MySQL**：连接建立后在会话层设置 `SET SESSION TRANSACTION READ ONLY`（作为辅助防护，同时文档明示第一道防线为只读账号）；
   - **PostgreSQL**：连接选项设置 `default_transaction_read_only=on`。
3. 统一数据库查询原语（供 `opskeel-caps` 消费，且绝不向上层暴露凭据）：
   - `list_connections()`（转发安全摘要）；
   - `query_readonly(conn_ref, sql, timeout, max_rows)`（返回列元数据 + 结构化行数据 + 耗时 + 是否触发上限）；
   - `explain_readonly(conn_ref, sql, timeout)`（强制默认 ≤ 5 秒超时，解析并返回执行计划与可选估算行数 `estimated_rows`）；
   - `inspect_schema(conn_ref, filter)`（读取库、表、列类型、可空性、主键与索引元数据，覆盖 SQLite / MySQL / PostgreSQL）。
4. 沙箱测试规范（`AGENTS.md` §3.4 最高红线）：
   - 默认单测使用临时本地 SQLite 文件（零外部依赖，CI 100% 可跑）；
   - MySQL / PostgreSQL 集成测试仅面向本地 `dev/` Docker 沙箱（通过环境变量显式开启 `#[ignore]` 集成用例，严禁任何真实生产或内网地址入仓）。

**依赖约束**：仅使用已确认依赖（`opskeel-core`、`opskeel-vault`、`sqlx`（`runtime-tokio` + `sqlite`/`mysql`/`postgres`）、`tokio`、`thiserror`、`serde`、`serde_json`、`time`、`uuid`）；`Cargo.lock` 由 Lead 合并时同步。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [x] 完成目标功能/交付物并实测验证（不修改 `write_scope` 以外的已有文件，共享锁文件同步除外）
- [x] 本地 SQLite 端到端测试通过：只读打开拒绝写语句、`query_readonly`、`explain_readonly`、`inspect_schema`、超时中断全部验证通过
- [x] 凭据泄露防护测试通过：注入随机高熵密码触发各类建连/查询错误，全文断言错误文本与 `Debug` 输出不含密码（契约用例 #11）
- [x] MySQL / PostgreSQL 驱动适配与只读会话选项代码完整，并附 `dev/` 本地容器沙箱集成测试（可按 `dev/README.md` 复现）
- [x] `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo run -p xtask -- check-deps` 全绿，摘要存入 `outputs/T020/acceptance-run.txt`
- [ ] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板）

## 进度记录（owner 追加）
- 2026-12-21｜antigravity｜初始化建卡，待认领。
- 2026-12-21｜antigravity（conn-dev）｜在分支 `agent/antigravity/T020` 完成 `opskeel-conn` 首批只读数据库连接层实现与自测：① 基于 `opskeel-vault` 最小作用域读取凭据、结构化组装 `sqlx` 选项后立即丢弃明文，统一清洗驱动错误为安全 `ConnError` 并通过类型擦除的 `DbConnectionManager` 与手写 `Debug` 阻断凭据外泄；② 按引擎启用只读保护（SQLite `SQLITE_OPEN_READONLY` + 拒 `file:` URI、MySQL `after_connect` `SET SESSION TRANSACTION READ ONLY` + 只读事务、PostgreSQL `new_without_pgpass()` + `default_transaction_read_only=on` + `BEGIN TRANSACTION READ ONLY`）及方言感知单语句校验；③ 实现 `list_connections`、`query_readonly`（含 SQLite `progress_handler` 真中断超时与单连接池复原）、`explain_readonly`（强制 ≤ 5s 超时、封堵注释混淆 `EXPLAIN ANALYZE`、解析三引擎可选 `estimated_rows`）、`inspect_schema`（三引擎库/表/视图/列/主键/索引探测）；④ 编写 `sqlite_e2e`（6 项）、`secret_leak`（4 项，含本机 `127.0.0.1` 模拟异常协议帧回显密码拦截）与 `sandbox_mysql_pg`（2 项 `#[ignore]` 本地容器测试）；⑤ `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（171 passed / 0 failed / 2 ignored，含 `opskeel-conn` 27 passed / 2 ignored）、`cargo run -p xtask -- check-deps` 全绿，摘要已落盘 `outputs/T020/acceptance-run.txt`。DoD 提议（待 Lead 合并时统一刷新）：活文档正文与规范入口无新增违规依赖，合并后在 `HANDOFF.md` 同步 T020 状态与 `opskeel-conn` 进度。
- 2026-12-21｜antigravity（conn-dev）｜按 `verifier-1` 独立审查意见（#34）完成全部 3 项阻断修复与 2 项优化：① 三引擎查询主路径改用 `sqlx::query(...).try_map(...)` 零新增依赖流式早停（读到第 `max_rows + 1` 行即中断行流并标 `truncated = true`），新增 SQLite 无界无限递归 CTE `max_rows = 5` 毫秒级早停与单池复用测试；② 分离 `pool.acquire()` 与查询主体超时并为引擎级中断预留 `ENGINE_CANCEL_GRACE` 宽限，强超时或清理失败立即 `close_on_drop` + `close` 销毁脏连接，`inspect_sqlite_schema` 同步安装/卸载 `progress_handler`，补齐 `max_connections = 1` 超时后立即调用 `inspect_schema` 与 `query_readonly` 的无污染回归测试；③ 全量方言化 `explain.rs` 词法与注释解析（MySQL 不跳过 `/*!...*/` 可执行版本注释且 1295 回退显式拒 `/*!`；PG `EXPLAIN (...)` 词法匹配闭合 `)` 并同时拦截 `ANALYZE`/`ANALYSE`；块注释嵌套仅限 PG、`#` 行注释仅限 MySQL，补齐全部绕过单测）；④ `decode.rs` `try_get_raw` 错误统一套 `sanitize_message`，`schema.rs` `wildcard_match` 改为 Unicode `char` 匹配并补中文表名通配单测；⑤ 复跑 `fmt` / `clippy -D warnings` / `cargo test --workspace`（37 套件共 172 passed / 0 failed / 2 ignored，其中 `opskeel-conn` 28 passed / 2 ignored）/ `xtask check-deps` 全绿并刷新 `outputs/T020/acceptance-run.txt`。
- 2026-12-21｜antigravity（conn-dev）｜按 `verifier-1` 复审意见（#38）在 `strip_safe_explain_prefix` 出口补齐无 `EXPLAIN` 前缀的 `ANALYZE`/`ANALYSE`/`/*!...*/`/`FORMAT=`/`(ANALYZE)` 兜底拒绝（封堵 MySQL 降级路径拼出 `EXPLAIN ANALYZE`，同时保持合法括号子查询放行），补充 `build_explain_sql` 与 `build_mysql_fallback_explain_sql` 拦截单测，全量 `fmt`/`clippy`/`cargo test --workspace`（172 passed / 0 failed / 2 ignored）/`check-deps` 复跑全绿。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
- 2026-12-21｜verifier-1（首轮退回 #34 → 二轮补强 #38 → 终审通过 #40）｜首轮捕获流式 `max_rows` 早停、超时竞态连接池污染与 `explain.rs` 3 处方言词法绕过，二轮补堵无 `EXPLAIN` 前缀裸 `ANALYZE`/`/*!` 触发 MySQL 降级拼出 `EXPLAIN ANALYZE` 的隐蔽绕过。终审独立核验 `99c9e689` 覆盖全量单测与集成测试（`opskeel-conn` 28 passed + 2 ignored 本地容器沙箱测试）、`fmt`/`clippy -D warnings`/`cargo test --workspace`/`xtask check-deps` 全绿。代码已合入 `main`（`f67b525`），待本批次收尾同步 `HANDOFF.md` 后勾选 DoD 并置 `done`。
