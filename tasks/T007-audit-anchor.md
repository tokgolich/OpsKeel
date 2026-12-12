---
id: T007
title: 审计链头外部锚点（防链尾截断）
owner:
status: todo
write_scope:
  - crates/opsward-audit/src/anchor.rs
  - crates/opsward-audit/tests/anchor.rs
  - outputs/T007/
workspace: agent/<agent>/T007
depends_on: [T006]
sensitivity: none
lease_until:
reviewer: 用户
---

## 背景与目标
T006 的哈希链能发现任意一行被改动或中间行被删除，但**发现不了链尾若干行被整段删除**（删掉末尾 N 行后，剩下的链依然自洽）。需要一个存放在审计库之外的锚点，记录“某时刻链头的 seq 与 hash”，校验时比对。

范围：
- 锚点数据：`{ seq, hash, rows, created_at }`，可序列化为 JSON。
- `export_anchor(store) -> Anchor`：读取当前链头生成锚点。
- `verify_against_anchor(store, &Anchor)`：校验库中仍存在该 seq 且 hash 一致、行数不少于锚点；否则返回明确的截断错误（含缺失的 seq 范围）。
- 锚点写入审计库之外的文件（路径由调用方给出），写入采用“先写临时文件再原子改名”。
- 界面展示与定时导出由后续 app 任务接入，本任务只提供库函数并在文档注释说明用法。

依赖：不新增依赖（复用 T006 已有的 serde / serde_json / time / tokio）。若需要在 `lib.rs` 中导出 `anchor` 模块，在留言区申请由 Lead 代改或扩展 write_scope。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [ ] 删除链尾 1 行、N 行后，`verify_against_anchor` 均能发现并给出缺失范围（有测试）
- [ ] 正常追加新行后，旧锚点仍校验通过（有测试）
- [ ] 锚点文件原子写入（有测试或说明）
- [ ] fmt / clippy -D warnings / test / check-deps 全部通过，输出摘要存 `outputs/T007/acceptance-run.txt`
- [ ] 不修改 `write_scope` 以外的已有文件
- [ ] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板，见项目 AGENTS.md 验收章节）

## 进度记录（owner 追加）

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
