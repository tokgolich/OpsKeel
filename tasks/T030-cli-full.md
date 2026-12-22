---
id: T030
title: "opskeel-cli 命令行入口完整实现（db/redis/ssh/sftp/audit 及 --json）"
owner: antigravity
status: done
write_scope:
  - cli/
  - outputs/T030/
workspace: agent/<agent>/T030
depends_on: []
spec:
sensitivity: none
lease_until:
reviewer: reviewer-2
---

## 背景与目标
依据[能力与策略契约](../docs/20261212-capability-policy-contract.md)（§1、§5.1、§12）与[产品规划](../docs/product-roadmap.md)（`v0.1.x`），将命令行工具 `cli/`（二进制名 `opskeel`）从骨架升级为完整可用的 CLI 入口，使全部命令与桌面端、内置 Agent、MCP 共用同一套策略引擎、脱敏层与审计日志。

**架构与安全红线**：
- 严守 `xtask check-deps`：`opskeel-cli` **只能依赖内部 crate `opskeel-core` 与 `opskeel-dispatch`**，严禁直接依赖 `caps`/`conn`/`vault`/`audit`/`mcp`；
- 按决策 #14 与契约 §5.1：**CLI 无论是否连接 tty，一律按自动主体 `Principal::Cli { tty }` 判定**（`tty` 仅用于审计标签 `cli:tty` / `cli:notty`），绝不允许绕过生产只读；无桌面端审批通道在线时，任何需审批请求经 `Dispatcher` 直接拒绝并返回明确非零退出码；
- 不新增未批准依赖（复用已有的 `clap 4.6`、`opskeel-core`、`opskeel-dispatch` 及工作区已锁定的 `tokio`、`serde`、`serde_json`、`uuid`）。

**实施范围**：
1. 完整 `clap` 子命令树（`opskeel <domain> <action> --conn <名称或ID> [参数] [--json] [--data-dir <目录>] [--timeout-secs <秒>]`）：
   - `opskeel db list` / `schema` / `query <SQL>` / `explain <SQL>` / `export` / `import` / `edit-rows`
   - `opskeel redis scan` / `get <KEY>` / `command <ARGS...>`
   - `opskeel ssh exec <COMMAND>` / `tail-log <PATH>`
   - `opskeel sftp list <PATH>` / `read <PATH>` / `write <PATH>`
   - `opskeel audit search` / `verify` / `anchor-export` / `anchor-verify`
   - `opskeel mcp grants`（经 `opskeel-dispatch` 门面只读查看授权状态）
2. 统一通过 `opskeel-dispatch` 按连接名解析 `ConnectionRef` 并调用 `Dispatcher::invoke`（入口不传环境、自动脱敏与限行、先审计后返回）；人类可读表格/文本渲染与 `--json` 稳定结构化输出（含 `invocation_id`、脱敏后内容、错误码）；清晰区分退出码（成功 0 / 参数或连接不存在 2 / 策略或无桌面拒绝 3 / 执行或审计故障 4）。
3. 编写端到端 CLI 集成测试（以临时 `--data-dir` + 本地 SQLite 生产标记沙箱实测：`db list`、`db schema`、`db query` 只读成功且脱敏限行、`db query` 生产写语句被拒返回退出码 3 且审计留痕 `cli:notty`、`--json` 输出合法、审计 `verify` 通过、无凭据泄露）。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [x] 完成目标功能/交付物并实测验证（不修改 `write_scope` 以外的已有文件，共享锁文件同步除外）
- [x] 完整子命令树 `clap` 校验通过，所有命令固定以 `Principal::Cli { tty }` 经 `Dispatcher` 执行（无论 tty 与否均按自动主体判定）
- [x] 端到端集成测试覆盖本地 SQLite 生产标记沙箱：`db list`/`schema`/`query` 只读脱敏限行、生产写拒执行退出码 3 且写审计、`--json` 输出与 `audit verify` 通过
- [x] `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo run -p xtask -- check-deps` 全绿，摘要存入 `outputs/T030/acceptance-run.txt`
- [x] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板）

## 进度记录（owner 追加）
- 2026-12-22｜antigravity｜初始化建卡，待认领。
- 2026-12-22｜antigravity｜在分支 `agent/antigravity/T030` 完成 `opskeel-cli` 完整子命令树（`db`/`redis`/`ssh`/`sftp`/`audit`/`mcp` 共 6 域 19 动作与全局 `--json`/`--data-dir`/`--timeout-secs`）、`Principal::Cli { tty }` 自动主体统一经 `Dispatcher` 调度、人类表格与 `--json` 机器可读输出、0/2/3/4 退出码映射及本地 SQLite 生产标记沙箱端到端测试；全仓 `fmt`/`clippy`/`test`（308 passed, 0 failed, 2 ignored）与 `xtask check-deps` 全绿，实跑记录写入 `outputs/T030/acceptance-run.txt`，待独立复查。
- 2026-12-22｜antigravity｜按复审意见（板 #80）逐项修复并加固：① `rfc3339::parse_rfc3339` 增设 `is_ascii()` 守卫消除非 ASCII 多字节切片 panic；② `open_dispatcher` 改用 `symlink_metadata` 确保悬空软链/目录/权限受限/非法 `policy.toml` 一律 fail-closed 返回退出码 3；③ `read_bounded_utf8` 改用单句柄 `File::open` + `Read::take(max + 1)` 限长读入防 TOCTOU 与 FIFO/设备 OOM；④ 补齐 `PrincipalKindArg` snake_case 别名、跨平台缺失锚点路径及全套回归测试。复验全仓 `fmt`/`clippy`/`test`（309 passed, 0 failed, 2 ignored）与 `xtask check-deps` 全绿，已刷新 `outputs/T030/acceptance-run.txt` 提请复查。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
- 2026-12-22｜reviewer-2（首轮退回 #80 → 复审通过 #84）｜首轮拦截非 ASCII 时间戳切片 panic、`policy.toml` `Path::exists()` fail-open 及 `read_bounded_utf8` TOCTOU/FIFO OOM 3 项阻断缺陷；Author 于 `07843f5d` 全部修复并补齐全套回归。复审独立核验 `write_scope`、0 `unsafe`/0 `#[allow]`、跨平台 `IsTerminal` 自动主体边界与 `fmt`/`clippy -D warnings`/`cargo test --workspace`（309 passed / 2 ignored）/`xtask check-deps` 全绿。代码已合入 `main`，待批次收口同步 `HANDOFF.md` 后置 `done`。
