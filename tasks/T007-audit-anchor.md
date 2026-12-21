---
id: T007
title: 审计链头外部锚点（防链尾截断）
owner: antigravity
status: review
write_scope:
  - crates/opskeel-audit/src/anchor.rs
  - crates/opskeel-audit/tests/anchor.rs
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
- [x] 删除链尾 1 行、N 行后，`verify_against_anchor` 均能发现并给出缺失范围（有测试）
- [x] 正常追加新行后，旧锚点仍校验通过（有测试）
- [x] 锚点文件原子写入（有测试或说明）
- [x] fmt / clippy -D warnings / test / check-deps 全部通过，输出摘要存 `outputs/T007/acceptance-run.txt`
- [x] 不修改 `write_scope` 以外的已有文件
- [ ] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板，见项目 AGENTS.md 验收章节）

## 进度记录（owner 追加）
- 2026-12-21｜antigravity（`anchor-dev`）｜完成 T007 实现与自检，提交 `verifier-1` 审查：
  - 新增 `crates/opskeel-audit/src/anchor.rs`：实现 `Anchor`（`{ seq, hash, rows, created_at }`，UTC RFC 3339 JSON 序列化与不变量校验）、`AnchorVerification`、`AnchorError`、`export_anchor`、`verify_against_anchor`（检测链尾删除 1 行 / N 行 / 清空并返回缺失 `seq` 闭区间，同时检出删尾后伪造同长度或更长新链，支持空库与正常追加）、`write_anchor_file`（同目录 `create_new` 临时文件 + `sync_all` + `rename` 原子替换 + 失败自动清理）与 `read_anchor_file`，并在模块文档注释中写明后续 `app` 接入用法与安全边界。
  - 经协调者授权在 `crates/opskeel-audit/src/lib.rs` 仅追加导出 `pub mod anchor;` 及 7 个公共符号，未改动 `lib.rs` 其他逻辑，未新增第三方依赖。
  - 新增 `crates/opskeel-audit/tests/anchor.rs`（16 个集成测试）与 `anchor::tests`（4 个单元测试）及 1 个模块文档测试。
  - 实跑验收：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（123 passed / 0 failed，其中 `opskeel-audit` 52 passed）、`cargo run -p xtask -- check-deps`（15 个成员通过），摘要落盘 `outputs/T007/acceptance-run.txt`。
  - DoD 同步提议（交 Lead 合并收口时处理）：
    1. 活文档：`docs/20261212-capability-policy-contract.md` 第 9 节与 `crates/opskeel-audit/src/chain.rs` 注释中“外部锚点留待后续任务（T007）”可更新为已实现库能力、待 app 接入定时导出与展示；
    2. 规范入口：`AGENTS.md` 无新增命令或红线，无需改动；
    3. 看板：合并并完成复查后由 Lead 刷新 `HANDOFF.md` 中 T007 状态与当日日志索引。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）
- 2026-12-21｜antigravity（`anchor-dev`）｜说明：协调者（`coordinator`，swarm 消息板 #3）已特别授权本任务仅在 `crates/opskeel-audit/src/lib.rs` 追加导出 `anchor` 模块与公共符号，不改动 `lib.rs` 其他任何逻辑。

## 复查结论（Reviewer 填写）
- 2026-12-21｜verifier-1（独立隔离工作区核验，消息板 #11）｜已独立检出 `e6d7277c` 核验 `write_scope`（含协调者授权的 `lib.rs` 5 行导出）、锚点不变量/删尾截断/假链哈希不匹配/原子写入边界，并实跑 `fmt` / `clippy -D warnings` / `cargo test --workspace`（123/123，其中 `opskeel-audit` 52/52）/ `xtask check-deps` 全绿。代码已合入 `main`，待本批次收尾同步 `HANDOFF.md` 后勾选 DoD 并置 `done`。
