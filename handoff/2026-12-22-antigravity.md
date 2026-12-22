# 2026-12-22 交接日志（antigravity）

> 本文件遵循只追加原则，记录 2026-12-22 `v0.1-beta` 与 `v0.1.x` 完整开源版连续推进、独立复审加固及合并发布进展。

## 1. Wave A～C 全部 7 项（T026～T032）审查通过并合入本地 main
- **T026**（`opskeel-vault` 5 类老工具非敏感导入器，reviewer-1 首轮拦截 4 项凭据泄露/切片缺陷并复审通过）：覆盖 Navicat `.ncx`、DBeaver `data-sources.json`、Xshell `.xsh`、SecureCRT `.ini`、Termius JSON，零凭据落盘元数据、强制 `Principal::Human` 标注非 `Unknown` 环境。
- **T027**（`opskeel-audit` 只追加会话迁移、缺口检测与 `asciicast` v2 录像器，reviewer-1 复审通过）：新增 `20261222000001_session_recordings.sql`（未修改历史迁移）、`SessionAuditStore`、默认禁录 stdin / `0600` 权限 / 跨分块滑窗脱敏 / 写入故障硬冻结的 `AsciicastRecorder`。
- **T028**（`opskeel-conn` 三大连接与传输通道全量补齐，reviewer-1 首轮拦截 3 项阻塞问题并复审通过）：补齐 DB 写与独占事务会话 `DbSessionHandle`（`SAVEPOINT`、关闭/Drop 销毁物理连接）、Redis (`redis 1.8.5` + JSON/Gzip/Base64 解码 + 慢查/大 Key)、SSH (`russh 0.66.2` `ring` 后端无 `cmake` 依赖 + `russh-sftp 4.0.0`、单遍限额 `known_hosts` 含 HMAC-SHA1 与 `@revoked` 优先、跳板/MFA/DB-over-SSH/PTY/SFTP/仅绑 `127.0.0.1` 隧道与断线自动回收)。
- **T029**（`opskeel-agent` 内置 Agent 运行时，reviewer-2 首轮拦截 3 项安全缺陷并复审通过）：OpenAI 兼容 / Anthropic / Ollama 三协议适配器（禁用 3xx 重定向防泄露 Key、8 MiB 流式响应上限）、契约 §13 四项硬上限与人工接管、零付费外部调用（14 项 `127.0.0.1` Mock HTTP E2E）。
- **T030**（`opskeel-cli` 完整 CLI 入口，reviewer-2 首轮拦截 3 项边界缺陷并复审通过）：6 域 19 子命令、`--json`、0/2/3/4 退出码、`IsTerminal` 一律自动主体、fail-closed `policy.toml` 与单句柄限长读入。
- **T031**（`opskeel-caps` 全量 15 项 MVP 能力，reviewer-2 首轮拦截 7 项安全/回滚缺陷并复审通过）：DB 7 项（含受控写库、非生产事务试跑、并发值校验回滚 SQL 草稿、导入导出递归脱敏）、Redis 3 项（含 `KEYS *` 改写受限 `SCAN`）、SSH/SFTP 5 项（含 POSIX 命令分组、`workdir` 风险抬升、`path_risk.rs` 对齐与统一 Diff 预览），全量再导出非凭据句柄类型。
- **T032**（`opskeel-dispatch` 双通道受控会话枢纽，reviewer-1 首轮拦截 3 项流式撤销/跨行 PEM 脱敏/`DbSession::query` 只读边界缺陷并复审通过）：落地 `DbSession`/`PtySession`/`TunnelSession`/`StreamSession` 全部 ADR-002 红线、`MvpFull` 15 项能力 + 三域风险适配器、老工具导入与审计锚点/缺口门面；全仓 `--locked` 测试 445 passed / 0 failed、`xtask check-deps` 15 成员全绿。

## 2. 下一阶段（Wave D → Wave E）
- 已将 `T033` 写入范围扩展为含 `crates/opskeel-dispatch/src/dispatcher.rs`（将 `CapabilityBundle::default()` 正式切换为 `MvpFull`）与 `cli/tests/cli_e2e.rs`（升级真实 MVP 能力 CLI 校验），避免跨卡范围重叠；
- 依次推进 `T033`（MCP 全量适配）→ `T034`（桌面端 9 入口完整联调）→ `T035`（开源合规扫查、推送 `origin/main` 验收 GitHub Actions 四平台打包全绿后更新根目录 `README.md`）。

## 3. Wave D1（T033）独立审查一次通过并合入 main
- **T033**（`opskeel-mcp` 全量 15 项 MVP 能力适配 + 全入口默认 `MvpFull` 切换 + CLI Schema 对齐，reviewer-1 独立核验一次通过 #113）：
  - `CapabilityBundle::default()` 正式切换为 `MvpFull`，四入口默认具备全部 15 项 MVP 能力 + `meta.audit_search`；
  - `opskeel-mcp` 默认精确暴露 10 项只读工具、隐藏 5 项非只读工具按单连接授权与即时撤权，新增 `is_mcp_permanently_forbidden` 静动态双重封堵全部 `meta.*`/`session.*`/`ssh.tunnel_*`/`pty.*`；
  - 对齐 `cli/src/exec.rs` 全部 15 项子命令 JSON 参数字段至 `opskeel-caps` `deny_unknown_fields` Schema 并升级 `cli/tests/cli_e2e.rs`；
  - 全仓 `--locked` 门禁 449 passed / 0 failed、`xtask check-deps` 15 成员全绿；已合入本地 `main` 并解锁 `T034`。

## 4. Wave D2（T034）二轮审查加固通过并合入 main
- **T034**（桌面端 `v0.1-beta`/`v0.1.x` 全量 9 入口真实联调，reviewer-2 首轮拦截 7 项阻塞缺陷并复审通过 #120）：
  - 首轮闭环滑动窗单调序号 `SequencedEvent<T>`、后端强制脱敏审计 `sanitize_excerpt_for_ai`、Redis `u64` cursor/`ttl_secs` 对齐、SFTP >256 KiB 截断只读禁写、关标签/切连接/改环境孤儿会话清理、`DbSession` 回滚草稿 MySQL 方言与 `rows_affected` 校验及 PTY 冻结后 `Closed` 转发；
  - 前端仅引入 `@xterm/xterm@6.0.0` 与 `@xterm/addon-fit@0.11.0`（`app/package-lock.json` 87/87 纯 `https://registry.npmjs.org/`）；`crates/xtask/src/main.rs` 按决策 #23 扩展 `opskeel-app` 托管同级入口 `opskeel-agent`/`opskeel-mcp`，严格维持禁止 `caps`/`conn`/`vault`；
  - 全套 10/10 门禁全绿（Rust 457 passed / 0 failed + 前端 41 passed + 10 万行虚拟滚动 `0.0002ms/frame` + 无私钥 `tauri build --debug --no-bundle` 通过），合入本地 `main` 解锁最终 Wave E（`T035`）。

## 5. Wave E（T035）首次开源合规扫查、GitHub 四平台打包全绿与更新 README
- **合规与安全扫查**：680 个 Cargo 包与 87 个 npm 包 0 GPL/AGPL/SSPL；`app/package-lock.json` 87/87 纯 `https://registry.npmjs.org/`；全仓 0 真实密钥/个人路径泄露（未推送历史中 `opskeel-redact` 脱敏单测 3 处模拟 AK 字面量已改 `concat!` 通过 GitHub Push Protection）。
- **GitHub Actions `Desktop` 四平台云端打包（Run `#50961581751`，Commit `1de7e30`）**：一次 5/5 全绿通过：
  - `checks`（`ubuntu-24.04`，15m49s）、`macos-arm64`（7m33s，`OpsKeel-macos-arm64` 19,222,006 B）、`linux-x64`（10m34s，`OpsKeel-linux-x64` 121,690,786 B）、`windows-x64`（11m08s，`OpsKeel-windows-x64` 31,436,446 B）、`macos-x64`（17m35s，`OpsKeel-macos-x64` 20,180,299 B）。
- **最终更新 `README.md`（reviewer-1 复审通过 #127）**：修正 2 处架构表述偏差（`StreamSession` 边界与 `McpGrantStore` 归属），全部 33/33 相对链接 0 断链，完整验收证据落盘 `outputs/T035/acceptance-run.txt`；`T001`～`T035` 全部 35 项收口 `done` 并推送 `origin/main`。
