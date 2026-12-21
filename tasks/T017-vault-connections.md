---
id: T017
title: "opskeel-vault 系统钥匙串凭据隔离与连接元数据管理"
owner: antigravity
status: review
write_scope:
  - crates/opskeel-vault/
  - outputs/T017/
workspace: agent/<agent>/T017
depends_on: []
spec:
sensitivity: none
lease_until:
reviewer:
---

## 背景与目标
依据已锁定[能力与策略契约](../docs/20261212-capability-policy-contract.md)（§2、§5.2、§11）、[ADR-001](../docs/20261216-adr-001-safety-rules-and-preview.md)（§2.2）与[产品规划](../docs/product-roadmap.md)（`v0.1-alpha`），实现 `opskeel-vault`：系统钥匙串凭据隔离存储、连接元数据 SQLite 存储、环境标签权限守卫与 `~/.ssh/config` 只读导入器。

**实施范围**：
1. 凭据隔离层（契约 §11）：
   - 定义 `SecretStore` trait，提供 `keyring`（4.2.0，已在契约 §15 确认）生产实现与内存 `InMemorySecretStore` 测试实现（确保无桌面钥匙串的 Linux CI 也能完整跑单测）；
   - 凭据值封装在自定义敏感包装类型（`Debug` 固定输出 `[REDACTED]`、不实现明文 `Display`/`Serialize`），任何错误消息与日志绝不含密码/私钥。
2. 连接元数据存储（本地 SQLite / `sqlx`，带可追踪 `migrations/`）：
   - 存储 `ConnectionRecord`：`id: Uuid`（v7）、`name`、`kind`（`Sqlite | Mysql | Postgres | Redis | Ssh`）、非敏感连接参数（`host`/`port`/`database`/`username`/`file_path`/`ssh_options`）、`environment: Environment`（默认 `Environment::Unknown`）、`has_secret: bool`、时间戳；
   - 提供安全摘要视图 `ConnectionSummary` 与内部读取接口（供 `opskeel-conn` / `opskeel-dispatch` 使用）。
3. 环境标签权限守卫与批量标注（ADR-001 §2.2）：
   - `set_environment` 与 `batch_set_environment` 强制接收 `&Principal`，**仅允许 `Principal::Human`**，非人工主体（Agent/MCP/ACP/CLI）调用一律拒绝并返回安全错误；
   - 批量标注或降级（`Unknown`/`Prod` → `Dev`/`Test`/`Staging`）返回完整受影响连接变更清单供上层二次确认与写审计。
4. `~/.ssh/config` 只读解析导入：支持常见 `Host` / `HostName` / `Port` / `User` / `IdentityFile` / `ProxyJump` 字段解析（仅保存路径摘要，绝不读取私钥文件内容），默认标记 `Environment::Unknown` 并支持传入规则预览批量标环境。

**依赖约束**：仅使用已在契约 §15 / T002 确认的依赖（`opskeel-core`、`keyring`、`sqlx`、`serde`、`serde_json`、`thiserror`、`time`、`uuid`、`tokio`）；`Cargo.lock` 由 Lead 合并时同步；严禁依赖除 `opskeel-core` 以外的内部 crate（受 `xtask check-deps` 守护）。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [x] 完成目标功能/交付物并实测验证（不修改 `write_scope` 以外的已有文件，共享锁文件同步除外）
- [x] 凭据读写、删除与隔离单测通过；随机合成密码全文检索 `Debug`/`Display`/错误链/SQLite 库文件均无明文（覆盖契约用例 #11 的 vault 侧要求）
- [x] 环境标签修改权限单测覆盖全部 5 种 `Principal`，非 `Human` 主体全部硬拒绝；批量标注/降级输出完整影响清单
- [x] `~/.ssh/config` 导入单测覆盖多 Host、通配符忽略、注释、跳板字段与不读取私钥正文
- [x] `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo run -p xtask -- check-deps` 全绿，摘要存入 `outputs/T017/acceptance-run.txt`
- [ ] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板）

## 进度记录（owner 追加）
- 2026-12-21｜antigravity｜初始化建卡，待认领。
- 2026-12-21｜antigravity（vault-dev）｜在分支 `agent/antigravity/T017` 完成 `opskeel-vault` 实现：① `SecretString` / `ResolvedConnection` 防泄露包装（`Debug` 输出 `[REDACTED]`，无 `Display`/`Serialize`）及 `SecretStore`（`keyring` 4.2.0 `KeyringSecretStore` + `InMemorySecretStore`）；② 本地 SQLite 连接元数据存储（嵌入迁移 `migrations/20261221000001_connections.sql`、`ConnectionRecord`/`ConnectionSummary`/`Vault`）；③ 环境标签修改权限守卫（仅 `Principal::Human`，含预览与批量/降级完整清单）；④ `~/.ssh/config` 只读解析导入与按规则批量预标预览（不读私钥正文）。实跑 `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（124 passed，其中 `opskeel-vault` 23 passed 含 3 个编译期防泄露 doctest）、`cargo run -p xtask -- check-deps`（15 个成员符合契约）全绿，摘要写入 `outputs/T017/acceptance-run.txt`，待 Reviewer 复查。建议 Lead 合并后同步 `HANDOFF.md` 阶段状态与当日交接索引。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
- 2026-12-21｜verifier-1（独立隔离工作区核验，消息板 #13）｜已独立检出 `6230b0ef` 核验 `write_scope`、已确认依赖边界、凭据防泄露（含 3 个 `compile_fail` doctest 与磁盘 SQLite 字节断言）、5 类主体环境权限矩阵及 `~/.ssh/config` 只读解析；实跑 `fmt` / `clippy -D warnings` / `cargo test --workspace`（124/124，其中 `opskeel-vault` 23/23）/ `xtask check-deps` 全绿。代码已合入 `main`，待本批次收尾同步 `HANDOFF.md` 后勾选 DoD 并置 `done`。
