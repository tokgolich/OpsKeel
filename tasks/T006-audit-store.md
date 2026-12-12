---
id: T006
title: opsward-audit 审计存储与哈希链（契约第 9 节）
owner: claude-subagent
status: in-progress
write_scope:
  - crates/opsward-audit/
  - Cargo.lock
  - outputs/T006/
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

依赖：只允许 sqlx（sqlite、runtime-tokio、migrate）、tokio、sha2、time、serde、serde_json、uuid（契约第 15 节与 HANDOFF 第 13 条已确认）。测试使用临时文件或内存 SQLite，不连接任何外部服务。声明在 `crates/opsward-audit/Cargo.toml`。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [ ] 契约第 17 节第 6、8 条相关的审计行为有测试（拒绝/过期也落审计；写入失败返回错误）
- [ ] 篡改任意一行任意字段后 `verify_chain` 能定位到该行（有测试）
- [ ] UPDATE / DELETE 被数据库拒绝（有测试）
- [ ] 并发追加 100 条后链仍完整（有测试）
- [ ] fmt / clippy -D warnings / test / check-deps 全部通过，输出摘要存 `outputs/T006/acceptance-run.txt`
- [ ] 不修改 `write_scope` 以外的已有文件；Cargo.lock 冲突由 Lead 合并时重新生成
- [ ] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板，见项目 AGENTS.md 验收章节）

## 进度记录（owner 追加）
- 2026-12-12｜claude-code（Lead）｜由 Lead 分配给 claude-subagent 并代为提交认领、创建 worktree（两个子代理并行，避免同时在 main 提交认领）。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
