---
id: T031
title: "opskeel-caps 完整开源能力集（写库与回滚SQL/导入导出/Redis/SSH/SFTP）"
owner: antigravity
status: review
write_scope:
  - crates/opskeel-caps/
  - outputs/T031/
workspace: agent/<agent>/T031
depends_on: [T028]
spec:
sensitivity: none
lease_until:
reviewer: reviewer-2
---

## 背景与目标
依据[能力与策略契约](../docs/20261212-capability-policy-contract.md)（§6、§7、§14）、[ADR-001](../docs/20261216-adr-001-safety-rules-and-preview.md)（§2.3）、[ADR-002](../docs/20261216-adr-002-session-model-and-terminal-boundary.md)（§2.4）与[产品规划](../docs/product-roadmap.md)（`v0.1-beta` & `v0.1.x`），在 `opskeel-caps` 补齐首次开源完整 MVP 的全部能力。前置依赖 `T028`（`opskeel-conn`）。

**架构与依赖红线**：
- 严守 `xtask check-deps`：`opskeel-caps` **只允许依赖 `opskeel-core` 与 `opskeel-conn`**，继续通过依赖倒置 trait（扩展 `ShellRiskAssessor` 与 `RedisRiskAssessor`，与现有 `SqlRiskAssessor` 一致）交由 `opskeel-dispatch` 注入 `opskeel-risk`；严禁依赖 `opskeel-vault`、`opskeel-risk` 或 `opskeel-audit`；不新增未批准依赖。

**实施范围**：
1. **数据库写能力、回滚 SQL 草稿与导入导出**：
   - 升级 `db.query`：解除 `v0.1-alpha` 只读硬门控（已由 `Dispatcher` 策略/审批/哈希复核守护后方进入 `execute`）：
     - 生产/未标注环境预览沿用带 5s 超时的只读 `EXPLAIN` 估算（不开启生产写事务回滚）；开发/测试环境支持经 `preview_dml_in_tx` 事务内试跑抽样前后差异并回滚；
     - 对单表主键有界 `UPDATE`/`DELETE` 生成带并发值校验条件的**回滚 SQL 草稿**（ADR-001 §2.3：多表 JOIN、无主键、超行数上限一律明确标明不可自动生成，补偿 SQL 仅作草稿绝不自动执行）；
   - 新增 `db.edit_rows`（`Effect::Write`：按主键生成参数化/有界 `UPDATE`，附前后差异预览与回滚 SQL 草稿）；
   - 新增 `db.export`（`Effect::Read`：支持 CSV/JSON/SQL 导出及可选敏感列脱敏开关）与 `db.import`（`Effect::Write`：解析导入语句/数据生成影响预览并经审批执行）。
2. **Redis 能力集（`redis.*`）**：
   - `redis.scan`（`Effect::Read`：强制 `SCAN` + `COUNT` 上限）；
   - `redis.get`（`Effect::Read`：返回键类型、TTL、值及 JSON/Gzip/Base64 解码视图，并支持慢查/大 Key 只读诊断选项）；
   - `redis.command`（`Effect::Write`/`Exec` 按 `RedisRiskAssessor` 分级；遇 `KEYS *` 按契约 §6.3 自动改写为受限 `SCAN` 并返回提示；批量删除提供 `PreviewDetail::KeySample` 预览）。
3. **服务器与 SFTP 能力集（`ssh.*` / `sftp.*`）**：
   - `ssh.exec`（`Effect::Exec`：经 `ShellRiskAssessor` 分级，`preview()` 返回 `PreviewDetail::Command` 含完整命令、主机、用户、工作目录且绝不执行）；
   - `ssh.tail_log`（`Effect::Read`：行数与字节上限 + 可选关键词过滤）；
   - `sftp.list`（`Effect::Read`：`OutputBody::FileList`）、`sftp.read`（`Effect::Read`：字节上限防大文件 OOM）、`sftp.write`（`Effect::Write`：读取远端原文件生成 `PreviewDetail::Diff` 统一差异预览后再写）。
4. 更新便捷注册辅助（`mvp_capabilities(...)`）及向 `opskeel-dispatch` 再导出必要的非凭据连接管理类型，补齐本地 SQLite + 嵌入式 `127.0.0.1` SSH/SFTP 测试服务器 + Redis 桩/解码全量集成测试。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [ ] 完成目标功能/交付物并实测验证（不修改 `write_scope` 以外的已有文件，共享锁文件同步除外）
- [ ] 全部 15+ 项 MVP 能力（`db.list_connections`/`schema`/`explain`/`query`/`edit_rows`/`export`/`import`、`redis.scan`/`get`/`command`、`ssh.exec`/`tail_log`、`sftp.list`/`read`/`write`）均带合法 `JsonSchema`、风险评估与预览测试
- [ ] 覆盖回滚 SQL 草稿生成与并发值校验条件、多表/无主键明确标注不可自动生成、非生产 DML 事务试跑零副作用、`KEYS *` 改写提示与 `sftp.write` 统一 diff 预览
- [ ] 严格遵守 `xtask check-deps`（`opskeel-caps` 仅依赖 `opskeel-core` 与 `opskeel-conn`）
- [ ] `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo run -p xtask -- check-deps` 全绿，摘要存入 `outputs/T031/acceptance-run.txt`
- [ ] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板）

## 进度记录（owner 追加）
- 2026-12-22｜antigravity｜初始化建卡，待认领。
- 2026-12-22｜antigravity｜分支 `agent/antigravity/T031` 完成全部 15 项 MVP 能力实现（升级 `db.query` 受控写与环境分层预览/回滚 SQL 草稿；新增 `db.edit_rows`/`db.export`/`db.import`、`redis.scan`/`get`/`command`、`ssh.exec`/`tail_log`、`sftp.list`/`read`/`write`；扩展 `ShellRiskAssessor`/`RedisRiskAssessor` 与三域后端抽象；全量再导出 `opskeel-conn` 非凭据连接与会话类型；补齐 39 项 `opskeel-caps` 测试）。`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（421 passed, 0 failed）、`cargo run -p xtask -- check-deps` 全绿，摘要已写入 `outputs/T031/acceptance-run.txt`，待 Reviewer 复查。
- 2026-12-22｜antigravity｜按 Reviewer 意见修复 7 项阻断缺陷与 3 项非阻断建议：`ssh.exec` 命令分组与 `workdir` 风险评估、`db.export` 子串级与 JSON 嵌套递归脱敏、独立 `path_risk.rs` 对齐 `opskeel-risk/src/paths.rs` 覆盖相对 `.ssh` 与常见凭据材料、MySQL `DELETE` 回滚草稿补 `FROM DUAL`、`query.rs` `\nLIMIT` 注释防护与 `rows_affected` 校验、`sql_guard.rs` 顶层 `LIMIT`/`OFFSET` 与前导括号拦截、`db.edit_rows` 写后真实快照与 0 行过滤，以及 `schema` 控制字符校验与通配 `DEL` 预览提示。新增 7 项回归测试，复跑全仓 `fmt`/`clippy`/`check-deps`/`cargo test --workspace`（428 passed, 0 failed，其中 `opskeel-caps` 46 passed）全绿，提请二次复查。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
- 2026-12-22｜reviewer-2｜独立审查通过（分支 `agent/antigravity/T031`，Commit `dc9714932d3c34a8759a9eccf7fe633be387c7c1`，见看板 #97）。首轮发现的 7 项安全/回滚缺陷及 3 项建议已逐条闭环并补齐回归测试，全仓 `fmt`/`clippy --locked`/`cargo test --locked --workspace`（428 passed, 0 failed，含 `opskeel-caps` 46 passed）/`xtask check-deps` 均独立实跑通过；已合入本地 `main`，待本里程碑 DoD 同步后翻为 `done`。
