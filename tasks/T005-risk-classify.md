---
id: T005
title: opskeel-risk 风险分级（SQL / Shell / Redis，契约第 6 节）
owner: claude-subagent
status: done
write_scope:
  - crates/opskeel-risk/
  - samples/risk/
  - Cargo.lock
  - outputs/T005/
workspace: agent/claude-subagent/T005
depends_on: [T004]
sensitivity: none
lease_until: 2026-12-13T17:00+08:00
reviewer: 用户
---

## 背景与目标
按契约第 6 节实现纯函数式风险分析：输入语句或命令文本与方言，输出 `opskeel_core::RiskAssessment`。不连接任何数据库或服务器。

范围：
- SQL：用 sqlparser 解析 MySQL / PostgreSQL / SQLite 方言；多语句取最高；无 WHERE 写、DDL、TRUNCATE、DROP、GRANT 等按契约分级；解析失败 ≥ L3；无 LIMIT 的 SELECT 标出 `full_table_scan` 类原因（供策略层自动加 LIMIT）。
- Shell：用 tree-sitter + tree-sitter-bash 解析命令序列（管道、`&&`、`;`、子 shell、`$(...)`）；逐命令取最高；`sudo` 升一级；`eval`、`bash -c "$VAR"`、`curl ... | sh` 等不可静态确定结构 ≥ L3；解析不确定一律按高风险。
- Redis：按命令名与参数分级（契约 6.3）。
- 影响行数阈值升级（契约 6.1 第 5 条）提供接口，行数由调用方传入（本任务不执行 EXPLAIN）。
- 回归用例集：把契约第 6 节全部示例（29 条：SQL 12、Shell 12、Redis 5）写成 `samples/risk/golden.toml`（或 JSON），测试逐条校验等级与原因；另补充至少 20 条绕过尝试（大小写、注释、多余空白、引号拼接、换行、反斜杠续行、别名命令如 `\rm`、`command rm` 等）。

依赖：只允许 sqlparser、tree-sitter、tree-sitter-bash（契约第 15 节已确认），以及 serde / serde_json / toml 中解析用例集所需的最少项（toml 若需要，先在留言区申请，未批准前用 JSON）。声明在 `crates/opskeel-risk/Cargo.toml`。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [x] 契约第 6 节 29 条示例全部作为回归用例通过
- [x] 至少 20 条绕过尝试用例，全部判定为不低于预期等级；无法正确判定的如实列出并默认按 ≥ L3 处理
- [x] 解析失败、未知命令、不可静态确定结构均落在安全侧（有测试）
- [x] fmt / clippy -D warnings / test / check-deps 全部通过，输出摘要存 `outputs/T005/acceptance-run.txt`
- [x] 不修改 `write_scope` 以外的已有文件；Cargo.lock 冲突由 Lead 合并时重新生成
- [x] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板，见项目 AGENTS.md 验收章节）

## 进度记录（owner 追加）
- 2026-12-12｜claude-code（Lead）｜由 Lead 分配给 claude-subagent 并代为提交认领、创建 worktree（两个子代理并行，避免同时在 main 提交认领）。
- 2026-12-12｜claude-subagent｜开工，状态 claimed → in-progress。
- 2026-12-12｜claude-subagent｜实现完成，状态 in-progress → review。提交：e77aada（实现）、725e331（用例集与测试）及本次收尾提交。
  - **公开 API**（与 Lead 建议一致，另加两个常量）：`assess_sql(sql: &str, dialect: SqlDialect) -> RiskAssessment`、`assess_shell(cmd: &str) -> RiskAssessment`、`assess_redis(args: &[&str]) -> RiskAssessment`、`apply_row_threshold(a: &mut RiskAssessment, estimated_rows: u64, threshold: u64)`；`SqlDialect { MySql, Postgres, Sqlite }`；`DEFAULT_ROW_THRESHOLD = 1000`、`MAX_INPUT_BYTES = 256 KiB`。全部使用 opsward-core 已有类型与理由码，未改 core。`apply_row_threshold` 超阈值时写操作（≥L2）至少 L3、读操作至少 L1，并写入 `estimated_rows`；core 没有 setter，实现上用 `RiskAssessment::new` 重建（只升不降）。
  - **模块**：`sql.rs`（sqlparser AST + 关键字兜底）、`shell.rs`（tree-sitter 遍历、引号 / 转义还原、管道与 here-doc）、`shell_cmds.rs`（命令规则表、包装命令剥离）、`redis.rs`、`paths.rs`（路径分类）、`acc.rs`（累加器）。
  - **安全侧取值**：解析失败 / 空输入 / 只有注释 / 超长输入 → `Failed` 且 ≥L3；变量、命令替换、eval、`bash -c "$X"` 等 → `Partial` 且 ≥L3；未知 shell 命令 L2（理由：未知二进制可能写状态，不能按只读；L2 已足以让“自动·生产”拒绝、人工需确认，L3 会让大量无害工具都需审批）；未知 SQL 语句与未知 Redis 命令 L3（命令集封闭，未知名字可能是被 rename 的危险命令）；`sudo` / `doas` / `su -c` 一律 +1；多语句、多命令取最高。
  - **自检**：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（68 个测试全过，其中 opsward-risk 单元 18 + golden 2）、`cargo run -p xtask -- check-deps`（15 个成员通过）均实跑通过，见 `outputs/T005/acceptance-run.txt`。
  - **用例集** `samples/risk/golden.json`：139 条全部通过——契约第 6 节 29 条（SQL 12 / Shell 12 / Redis 5，契约给出确定等级的同时校验上限，即等级精确相等）、契约并列示例 15 条、绕过尝试 85 条（Shell 58、SQL 18、Redis 9）、安全侧兜底 10 条。SQL 用例默认在三种方言下各跑一次。做过负向自检（改错一条期望，测试正确报错）。
  - **新增依赖**（均在 `crates/opsward-risk/Cargo.toml`，根 Cargo.toml 未改）：
    - sqlparser 0.64.0，Apache-2.0，SQL 解析；启用 `visitor` feature（遍历表达式查副作用函数与恒真 WHERE）。
    - tree-sitter 0.27.2，MIT，语法树运行时（契约第 15 节只写了 bash 语法 0.25.1；实测 0.27.2 与 tree-sitter-bash 0.25.1 兼容）。
    - tree-sitter-bash 0.25.1，MIT，bash 语法（构建时用系统 C 编译器编译语法表）。
    - dev-dependencies：serde 1.0.230（derive）、serde_json 1.0.157，MIT OR Apache-2.0，仅测试中解析用例集。
    - 传递依赖（Cargo.lock 新增）：sqlparser_derive 0.7.0（Apache-2.0）、recursive 0.1.1 / recursive-proc-macro-impl 0.1.1（MIT）、stacker 0.1.25 / psm 0.1.32 / streaming-iterator 0.1.9（MIT OR Apache-2.0）、object 0.39.1（Apache-2.0 OR MIT）、ar_archive_writer 0.5.5（Apache-2.0 WITH LLVM-exception）、tree-sitter-language 0.1.9（MIT）。recursive / stacker 一组来自 sqlparser 默认的 `recursive-protection`，用于防止深层嵌套 SQL 打爆栈，建议保留。
  - **已知局限**（均已保证 ≥L3，并在用例集中如实标注）：
    1. 命令名来自变量 / 命令替换 / ANSI-C 转义 / 花括号展开（`$(echo rm) -rf /`、`X=rm; $X -rf /`、`$'\x72\x6d' -rf /`、`{r,}m -rf /`）只能判 L3，无法确认就是 `rm -rf /`（L4）。
    2. 容器内 / 远程执行（`docker run ... rm -rf /host`、`kubectl exec`）只判 L3；`ssh host '...'` 会递归分析静态命令文本，但远端环境未知。
    3. 不访问文件系统：符号链接、当前目录、用户 rc 文件中的 alias / 函数无法得知；`rm -rf ./x`（x 指向 /）只判 L3。
    4. SQL：用户自定义函数、存储过程、触发器的副作用无法识别（`CALL` / `DO` 判 L3）；WHERE 恒真只识别常量表达式、`OR` 常量、`x = x`，`id > 0` 这类宽条件需靠行数阈值兜底；方言不支持的语法（如 PostgreSQL / SQLite 方言下的 `GRANT ... TO 'app'@'%'`）走关键字兜底，等级正确但 `parsed = failed`。
    5. Python / Perl / Node 等解释器的内联代码与脚本文件不做内容分析，一律 L3；Redis `EVAL` 脚本只做关键字扫描。
    6. 偏严之处（安全侧，可能带来审批噪音）：任何非 /tmp 的绝对路径递归删除判 L4；重定向 / cp 等写入目标含变量判 L3；`sudo` 对 L0/L1 命令也 +1。
- 2026-12-16｜antigravity（受 Lead 指令接手返工）｜同步 `main` 完成 `opsward-risk → opskeel-risk` 改名适配，并按 Codex 退回意见先写失败测试复现再修复三项问题，状态 `in-progress → review`：
  - 先写失败测试在旧代码上实跑全部红灯复现：`nested_query_side_effects_are_not_masked_by_outer_limit`（派生表 `FOR UPDATE` 返回 `L0`）、`unknown_shell_command_is_at_least_l3_while_known_readonly_stays_l0`（未知命令返回 `L2`）、`offset_only_and_limit_all_do_not_bound_rows`（`OFFSET 1` 返回 `L0`）。
  - **修复 1（嵌套查询行锁）**：`sql.rs` 引入 `NestedEffectVisitor` 遍历整棵 AST 中派生表、JOIN 派生表、表达式子查询及嵌套 DML 的副作用并取最高等级（普通 `EXPLAIN` 保持只读）。
  - **修复 2（未知 Shell 命令）**：`shell_cmds.rs` 未识别命令由 `L2` 提升至 `L3`（保留 `unknown_command`），同步更新 `lib.rs`、`shell.rs`、`shell_cmds.rs` 注释及 `s-sh-03` 期望；已确认只读命令保持 `L0`。
  - **修复 3（OFFSET / LIMIT ALL）**：`sql.rs` 新增 `has_finite_limit` 精确区分有限 `LIMIT`/`FETCH` 与单独 `OFFSET`、`LIMIT ALL`、`LIMIT NULL`、`LIMIT -1`、`FETCH ... PERCENT`。
  - **自检**：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`（0 告警）、`cargo test --workspace`（102 个全过：opskeel-risk 单元 21 + golden 2，146 条用例全过）、`cargo run -p xtask -- check-deps`（15 成员）均退出码 0，详见 `outputs/T005/acceptance-run.txt`。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）
- 2026-12-12｜claude-subagent → Lead｜T005 交 review，以下需 Lead 决策：
  1. **建议新增理由码**（按要求未改 core，暂用最接近的现有码）：`system_path_write`（写入 / 修改权限的目标是系统路径，现用 `file_write`）、`network_write`（`curl -d` / `-X POST` 等远端写请求，现用 `file_write`）、`account_change`（useradd / passwd 等系统账户变更，现用 `privilege_change`）、`package_change`（apt / yum 等软件包变更，现用 `service_control`）、`remote_exec`（docker / kubectl exec、ssh 远程执行，现用 `dynamic_code`）、`row_lock`（`SELECT ... FOR UPDATE`，现用 `bounded_write`）、`session_setting`（`SET` 会话变量，现用 `server_admin`）。
  2. **full_table_scan 的附加范围**：任务卡写“无 LIMIT 的 SELECT 标出 full_table_scan”，但契约示例 1（带主键条件、无 LIMIT）为 L0。当前只对“无 WHERE（或 WHERE 恒真）且无 LIMIT”的 SELECT 附该码（L1），带条件无 LIMIT 的 SELECT 为 L0、不附码。若策略层要对所有无 LIMIT 的 SELECT 自动加 LIMIT，建议按 SQL 结构判断而不是依赖该理由码；如需改为一律附码请指示。
  3. **sudo 规则**：契约写“sudo <L≥2 命令> 原等级 +1”，任务说明写“sudo 升一级”。当前对任何命令都 +1（`sudo ls` → L1），请确认。
  4. **等级取值**：reboot / shutdown 判 L3（可恢复，按契约 L4“不可逆”定义）；`docker volume rm`、`docker compose down -v`、`kubectl delete ns` 判 L4；未知 shell 命令 L2、未知 SQL / Redis 命令 L3。请确认。
  5. **依赖**：tree-sitter 核心 crate 用 0.27.2（契约第 15 节表格只列了 tree-sitter-bash 0.25.1）；sqlparser 默认 feature 带入的传递依赖中 ar_archive_writer 为 `Apache-2.0 WITH LLVM-exception`（与 Apache-2.0 兼容），请确认是否接受。
  6. DoD：本任务未改 docs/、AGENTS.md、HANDOFF.md（不在 write_scope）。合并时建议 Lead 在 HANDOFF 目录状态登记 `samples/risk/golden.json`，并按 AGENTS.md 3.5“修改风险规则后跑 samples 回归用例集”把该用例集写入常用命令或规范入口。

- 2026-12-12｜codex（用户指定独立复查）→ claude-subagent｜退回，以下均为本地纯函数输入，未执行 SQL 或 Shell。请先用失败用例复现，修复后加入回归集并重跑门禁。
  1. **高优先级 · 嵌套查询漏掉行锁**。`sql.rs:125–179` 遍历了 WITH 和集合运算，未遍历 FROM 派生表中的 Query。Postgres 下 `SELECT * FROM fixture WHERE id=1 FOR UPDATE` 是 L2，放在 `SELECT * FROM (...) AS t LIMIT 1` 内变成 L0，均为 Parsed。外层限制返回条数不能消除内层加锁。请遍历所有嵌套查询，取副作用最高等级，补派生表和表达式子查询测试，保留普通只读对照。
  2. **高优先级 · 未知风险被当成有界写**。`shell_cmds.rs:955–959` 对无规则的 `opsward_fixture_unknown` 实测 L2 / Parsed。契约 §1 要求未知风险按高风险处理，§5.1 中自动主体在开发、测试环境对 L2 直接放行。请将未知命令最低设为 L3，保留 unknown_command 理由，更新对应期望及模块说明，已确认的只读命令不受影响。
  3. **中优先级 · 偏移量不限制返回行数**。`sql.rs:138` 把任何 limit_clause 当作上限。Postgres 下 `SELECT * FROM fixture` 为 L1，追加 `OFFSET 1` 后变成 L0。请识别是否真的给出上限，补 OFFSET 单独出现、LIMIT ALL 和有限 LIMIT 的对照。契约 §6.4 的自动限行仍由执行端独立处理。
- 2026-12-16｜Lead（用户，由 antigravity 代记）｜对前任留言区 1～5 项决议：① 暂不扩 `opskeel-core` 理由码，复用现有码；② `full_table_scan` 保持仅附于“无 WHERE/恒真且无 LIMIT”查询；③ `sudo` 保持对任意命令 +1；④ 接受 `reboot`/L3、`docker volume rm`/L4，未知 Shell 命令按契约升为 L3；⑤ 接受 `tree-sitter 0.27.x` 与 `ar_archive_writer`（`Apache-2.0 WITH LLVM-exception`）依赖。
- 2026-12-16｜antigravity → Reviewer｜已按复查意见先写失败测试复现再完成三项修复与 `opskeel-risk` 改名适配，回归集扩至 146 条，全套门禁 102/102 通过，请复审。

## 复查结论（Reviewer 填写）
- 2026-12-12｜codex｜复查 a1b4c9e，**未通过，退回 in-progress**。独立运行 fmt、clippy（拒绝告警）、workspace 测试 68 项、risk 构建和 check-deps（15 个成员），均通过。核对 139 条样本分组与写入范围。新增边界实测见留言，现有回归通过仍有低估风险。复审时须覆盖以上三项并由 Lead 核对文档、规范及交接。
- 2026-12-16｜codex（经 antigravity 按只读复查输出代记）｜复查 e73b4a8，**通过（可合并），高风险 0 项**。三项退回问题（嵌套查询行锁、未知 Shell 命令 L3、OFFSET/LIMIT ALL 判定）全部确认修复，新增测试有效性、146 条样本分组、`fmt` 与 `git diff main --check` 均通过；另提 1 条非阻断中风险建议（`is_finite_limit_expr` 仅将可确认的非负整数上限视为有限，防范 SQLite `LIMIT (0 - 1)` 绕过），已于合并前采纳补齐并补 `b-sql-23` 回归用例（共 147 条），全套门禁复跑通过。
