---
id: T028
title: "opskeel-conn 连接层全量补齐（DB写与事务会话/Redis/SSH跳板MFA/SFTP/PTY/端口转发）"
owner: antigravity
status: done
write_scope:
  - crates/opskeel-conn/
  - outputs/T028/
workspace: agent/<agent>/T028
depends_on: []
spec:
sensitivity: none
lease_until:
reviewer: reviewer-1
---

## 背景与目标
依据 [ADR-001](../docs/20261216-adr-001-safety-rules-and-preview.md)（§2.3）、[ADR-002](../docs/20261216-adr-002-session-model-and-terminal-boundary.md)（§2.1–§2.3）与[产品规划](../docs/product-roadmap.md)（`v0.1-beta` & `v0.1.x`），在现有只读 `opskeel-conn` 基础上补齐完整 MVP 所需的三大连接与会话传输通道：**数据库受控写/事务会话**、**Redis 通道与值解码/诊断**、**SSH/跳板/MFA/DB-over-SSH/PTY/SFTP/端口转发/日志通道**。

**已确认依赖（T002 选型，2026-12-22 实测）**：
- `redis` `1.8.5`（`BSD-3-Clause`，仅启 `tokio-comp` 等精简特性）
- `russh` `0.66.2`（`Apache-2.0`）
- `russh-sftp` `4.0.0`（`Apache-2.0`）
- 复用 `Cargo.lock` 已有 `flate2`、`base64`；内部依赖严守仅 `opskeel-core` 与 `opskeel-vault`（受 `xtask check-deps` 守护），0 `unsafe` / 0 `#[allow]`。

**实施范围**：
1. **数据库受控写执行与事务会话（`db_write.rs` / `db_session.rs`）**：
   - 保留原有只读连接池零退化，新增可写连接构造（仅限经上层审批/显式放行的写路径调用）；
   - 实现 `execute_write(conn_ref, sql, timeout)`（返回 `rows_affected`）；
   - 实现非生产事务试跑抽样预览 `preview_dml_in_tx`（事务内试跑前后行差异后强制 `ROLLBACK`，带 5s 超时；若位于已开启的 `DbSession` 内则严格仅用 `SAVEPOINT` / `ROLLBACK TO SAVEPOINT`，绝不整事务回滚！）；
   - 实现 `DbSessionHandle`（独占单连接：`begin`、`query`、`execute`、`savepoint`、`rollback_to_savepoint`、`commit`、`rollback`、`cancel`、切换目标/超时/Drop 时自动回滚未提交事务并清理句柄）；
   - 实现单表主键有界行快照读取（供上层生成带并发值校验的回滚 SQL 草稿）及流式分批导出读取原语。
2. **Redis 连接层与值解码/诊断（`redis.rs`）**：
   - 基于 `redis 1.8.5` 从 `opskeel-vault` 组装连接（即取即弃明文、错误清洗防泄露密码）；
   - 实现 `redis_scan`（强制分批 `SCAN` + `COUNT` 上限）、`redis_get`（按 `string`/`hash`/`list`/`set`/`zset`/`stream` 类型读取，内置 `decode_value` 支持自动/按需 JSON 美化、Gzip `flate2` 解压与 Base64 解码）、`redis_command`（执行受控命令并清洗错误）、`redis_diagnostics`（`SLOWLOG GET` 慢查与有界 `SCAN` + `MEMORY USAGE`/`STRLEN` 大 Key 抽样诊断）。
3. **SSH 传输、跳板/MFA、PTY、SFTP、端口转发与 DB-over-SSH（`ssh/` 子模块）**：
   - 基于 `russh 0.66.2` 与 `russh-sftp 4.0.0` 实现：
     - `known_hosts` 主机密钥严格校验（未知/变更密钥默认拒绝并返回指纹供人工确认）；
     - 认证方式：密码（钥匙串）、私钥文件（含口令钥匙串）、`ssh-agent`、`keyboard-interactive` / MFA/OTP 回调支持（兼容经堡垒机标准 SSH 网关登录）；
     - `ProxyJump` 多级跳板链路与 **DB over SSH 隧道**（将数据库 TCP 连接经跳板安全转发到本地临时环回口，断线自动回收）；
     - 离散 `ssh_exec(conn_ref, command, timeout)` 与单机日志 `ssh_tail_log(conn_ref, path, lines, grep, timeout)`；
     - 交互式 `PtyChannel`（`open_pty(cols, rows)`、双向字节流 `write_input`/`recv_output`/`resize`/`close`）；
     - SFTP 客户端（`sftp_list`、`sftp_read` 有字节上限、`sftp_write`）；
     - 托管端口转发 `TunnelHandle`（本地转发默认**强制仅绑定 `127.0.0.1`**，禁止默认 `0.0.0.0`，支持停止/Drop 确定性关闭监听与释放端口）。
4. **测试覆盖（绝不连真实生产或内网）**：
   - 本地 SQLite 文件实测 `execute_write`、`DbSessionHandle`（`BEGIN`/`SAVEPOINT`/回滚/提交/Drop 自动回滚）、`preview_dml_in_tx` 零副作用；
   - Redis 协议/解码/错误清洗单测（含 Gzip+JSON 嵌套解码、随机密码零泄露）及本地 `127.0.0.1` 沙箱 `#[ignore]` 集成测试；
   - 基于 `russh::server` 在本机 `127.0.0.1` 启动**真实内存嵌入式 SSH/SFTP 测试服务器**，端到端实测 `known_hosts` 校验、`ssh_exec`、PTY 双向交互、SFTP 读写、本地端口转发绑定 `127.0.0.1` 与关闭回收、凭据零泄露（全在 CI 零外部依赖直接运行通过！）。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [x] 完成目标功能/交付物并实测验证（不修改 `write_scope` 以外的已有文件，共享锁文件同步除外）
- [x] SQLite 实测通过 `execute_write`、`DbSession` 事务/SAVEPOINT/Drop 自动回滚与 `preview_dml_in_tx` 零副作用
- [x] Redis 连接层、`decode_value`（JSON/Gzip/Base64）与错误零凭据泄露单测通过（另附 `127.0.0.1` 沙箱集成测试）
- [x] 本机 `127.0.0.1` 嵌入式 `russh` 服务器端到端实测通过：`known_hosts` 拒绝未知/篡改密钥、`ssh_exec`、PTY 交互、SFTP 列表/读写、本地端口转发仅绑 `127.0.0.1` 与断线确定性清理
- [x] `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo run -p xtask -- check-deps` 全绿，摘要存入 `outputs/T028/acceptance-run.txt`
- [x] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板）

## 进度记录（owner 追加）
- 2026-12-22｜antigravity｜初始化建卡，待认领。
- 2026-12-22｜antigravity｜在分支 `agent/antigravity/T028` 完成 `opskeel-conn` 全量三大连接通道补齐（DB 受控写与独占事务会话 `db_write.rs`/`db_session.rs`、Redis 连接/解码/诊断 `redis.rs`、SSH/跳板/MFA/PTY/SFTP/端口转发/DB-over-SSH `ssh/` 子模块及共享类型擦除 `vault_bridge.rs`），引入已批准跨平台精简依赖（`redis 1.8.5`、`russh 0.66.2` `ring` 后端、`russh-sftp 4.0.0` 及既有 `flate2`/`base64`，0 `unsafe`/0 `#[allow]`），补齐本地 SQLite 写/事务/预览、本机 RESP 与 `russh::server`+`russh_sftp::server` 端到端集成测试；四项门禁（`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace` 全仓 326 passed / 0 failed / 3 ignored、`cargo run -p xtask -- check-deps`）全绿，验收摘要已存入 `outputs/T028/acceptance-run.txt`，提交待复查（验收复选框保留未勾选）。
- 2026-12-22｜antigravity｜按 `@reviewer-1` #90 复查意见完成全部 3 项阻塞问题与 2 项非阻塞建议修复并补齐回归测试：`known_hosts.rs` 改为内存限额单遍解析（内置纯 Rust HMAC-SHA1、`*`/`?`/`!`、Tab 容错与 `@revoked` 最高优先级）、`db_session.rs` 关闭/Drop 一律销毁物理连接（读写先尽力 `ROLLBACK`）、`ssh/auth.rs`+`tunnel.rs` 接入全跳板链断线广播即时回收端口与 10s 转发建连超时、`db_write.rs` 落盘导出有界通道+MySQL/PG 只读事务与超时保护及自动采样失败优雅降级；全仓门禁复验全绿（330 passed / 0 failed / 3 ignored，`opskeel-conn` 60 passed），验收摘要已刷新。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
- 2026-12-22｜reviewer-1（首轮退回 #90 → 复审通过 #92）｜首轮拦截 `known_hosts` `@revoked` 绕过与 `|1|...` 降级、`DbSessionHandle` 脏连接回池及远端 SSH 断线未自动回收本地端口 3 项阻塞问题；Author 于 `c0359f6e` 全部修复并补齐 RFC 2202 HMAC-SHA1/通配否定、物理连接销毁及直连/跳板断线自动回收 E2E 回归，同时关闭 2 项非阻塞建议。复审独立核验 `write_scope`、三端跨平台条件编译、`russh 0.66.2` `ring` 后端、0 `unsafe`/0 `#[allow]` 及全仓 `fmt`/`clippy -D warnings`/`cargo test --workspace`（330 passed / 3 ignored）/`xtask check-deps` 全绿。代码已合入 `main`（`8103149`），待批次收口同步 `HANDOFF.md` 后置 `done`。
