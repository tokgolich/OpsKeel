---
id: T005
title: opsward-risk 风险分级（SQL / Shell / Redis，契约第 6 节）
owner: claude-subagent
status: in-progress
write_scope:
  - crates/opsward-risk/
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
按契约第 6 节实现纯函数式风险分析：输入语句或命令文本与方言，输出 `opsward_core::RiskAssessment`。不连接任何数据库或服务器。

范围：
- SQL：用 sqlparser 解析 MySQL / PostgreSQL / SQLite 方言；多语句取最高；无 WHERE 写、DDL、TRUNCATE、DROP、GRANT 等按契约分级；解析失败 ≥ L3；无 LIMIT 的 SELECT 标出 `full_table_scan` 类原因（供策略层自动加 LIMIT）。
- Shell：用 tree-sitter + tree-sitter-bash 解析命令序列（管道、`&&`、`;`、子 shell、`$(...)`）；逐命令取最高；`sudo` 升一级；`eval`、`bash -c "$VAR"`、`curl ... | sh` 等不可静态确定结构 ≥ L3；解析不确定一律按高风险。
- Redis：按命令名与参数分级（契约 6.3）。
- 影响行数阈值升级（契约 6.1 第 5 条）提供接口，行数由调用方传入（本任务不执行 EXPLAIN）。
- 回归用例集：把契约第 6 节全部示例（29 条：SQL 12、Shell 12、Redis 5）写成 `samples/risk/golden.toml`（或 JSON），测试逐条校验等级与原因；另补充至少 20 条绕过尝试（大小写、注释、多余空白、引号拼接、换行、反斜杠续行、别名命令如 `\rm`、`command rm` 等）。

依赖：只允许 sqlparser、tree-sitter、tree-sitter-bash（契约第 15 节已确认），以及 serde / serde_json / toml 中解析用例集所需的最少项（toml 若需要，先在留言区申请，未批准前用 JSON）。声明在 `crates/opsward-risk/Cargo.toml`。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [ ] 契约第 6 节 29 条示例全部作为回归用例通过
- [ ] 至少 20 条绕过尝试用例，全部判定为不低于预期等级；无法正确判定的如实列出并默认按 ≥ L3 处理
- [ ] 解析失败、未知命令、不可静态确定结构均落在安全侧（有测试）
- [ ] fmt / clippy -D warnings / test / check-deps 全部通过，输出摘要存 `outputs/T005/acceptance-run.txt`
- [ ] 不修改 `write_scope` 以外的已有文件；Cargo.lock 冲突由 Lead 合并时重新生成
- [ ] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板，见项目 AGENTS.md 验收章节）

## 进度记录（owner 追加）
- 2026-12-12｜claude-code（Lead）｜由 Lead 分配给 claude-subagent 并代为提交认领、创建 worktree（两个子代理并行，避免同时在 main 提交认领）。
- 2026-12-12｜claude-subagent｜开工，状态 claimed → in-progress。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
