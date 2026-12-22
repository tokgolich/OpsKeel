---
id: T026
title: "opskeel-vault 老工具连接配置导入器（Navicat/DBeaver/Xshell/SecureCRT/Termius）"
owner: antigravity
status: done
write_scope:
  - crates/opskeel-vault/src/importers.rs
  - crates/opskeel-vault/src/lib.rs
  - crates/opskeel-vault/tests/importers.rs
  - outputs/T026/
workspace: agent/<agent>/T026
depends_on: []
spec:
sensitivity: none
lease_until:
reviewer: reviewer-1
---

## 背景与目标
依据 [ADR-002](../docs/20261216-adr-002-session-model-and-terminal-boundary.md)（§2.3）与[产品规划](../docs/product-roadmap.md)（`v0.1-beta`），在 `opskeel-vault` 中补齐主流存量运维工具的非敏感连接配置导入器，降低老用户迁入 OpsKeel 的首日摩擦，同时严守凭据隔离与环境标签权限红线。

**实施范围**：
1. 在 `crates/opskeel-vault/src/importers.rs` 实现 5 种老工具非敏感连接解析器（纯 Rust 解析、不新增外部依赖、不读取私钥正文、不解密或把明文密码写入元数据）：
   - **Navicat**（`.ncx` XML 导出格式：解析 MySQL / PostgreSQL / SQLite 连接名、主机、端口、用户名、默认库/文件路径、SSH 跳板摘要，明文/加密密码字段仅标记 `has_imported_secret_hint` 交由用户确认另存钥匙串，绝不落盘元数据）；
   - **DBeaver**（`data-sources.json` JSON 格式：解析 `connections` 中 MySQL/PG/SQLite/Redis 连接名、driver/provider、host/port/database/user/url）；
   - **Xshell**（`.xsh` INI 格式：解析 Host、Port、UserName、PublicKey/IdentityFile 路径摘要、Proxy/Jump 摘要）；
   - **SecureCRT**（`.ini` 会话文件格式：解析 `Hostname`、`[SSH2] Port`、`Username`、IdentityFile 路径摘要）；
   - **Termius**（JSON 导出格式：解析 hosts/groups 中的 label、address、port、username、ssh_key 名称摘要）。
2. 提供统一导入门面 `parse_legacy_import(format, content)` 与 `preview_legacy_import`（复用现有 `EnvironmentTagRule` 规则预标环境、默认 `Environment::Unknown`，返回完整受影响连接清单供人工二次确认并写审计）；`import_legacy_connections` 强制校验只有 `Principal::Human` 可在导入时赋予非 `Unknown` 环境标签。
3. 在 `crates/opskeel-vault/src/lib.rs` 导出 `importers` 公共 API，在 `crates/opskeel-vault/tests/importers.rs` 编写全面集成测试（覆盖 5 种工具脱敏样本、畸形文件安全报错、密码字段绝不进元数据/Debug/错误、非 `Human` 主体禁止导入预设非生产环境标签）。

**依赖约束**：不新增任何第三方依赖，内部依赖仅 `opskeel-core`。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [x] 完成目标功能/交付物并实测验证（不修改 `write_scope` 以外的已有文件）
- [x] Navicat / DBeaver / Xshell / SecureCRT / Termius 五类脱敏样本解析与边界异常测试全部通过
- [x] 安全断言：样本中即使含密码字段也绝不出现在 `ConnectionRecord`/`ConnectionSummary`/`Debug`/错误文本或 SQLite 字节中；非 `Human` 禁止批量赋予非 `Unknown` 环境
- [x] `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo run -p xtask -- check-deps` 全绿，摘要存入 `outputs/T026/acceptance-run.txt`
- [x] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板）

## 进度记录（owner 追加）
- 2026-12-22｜antigravity｜初始化建卡，待认领。
- 2026-12-22｜antigravity｜在分支 `agent/antigravity/T026` 完成 5 类老工具（Navicat/DBeaver/Xshell/SecureCRT/Termius）纯 Rust 非敏感配置解析器、统一门面（`parse_legacy_import` / `preview_legacy_import` / `import_legacy_connections`）及全面集成测试（`tests/importers.rs` 9 项 + 单元测试 3 项）；全工作区 `fmt`/`clippy`/`test`（311 passed，vault 35 passed）/ `xtask check-deps` 全绿，实跑摘要落盘 `outputs/T026/acceptance-run.txt`，提交待复查。
- 2026-12-22｜antigravity｜按 `@reviewer-1`（#79）全部 4 项复查意见完成修复并补充 4 项专项回归测试（DBeaver JDBC 子协议与 SQLite 分号参数凭据防泄露、`strip_prefix_ci` 多字节 UTF-8 安全切片、`warnings`/`skipped` 统一脱敏防回显内联私钥、Navicat `.ncx` XML `conn_depth` 嵌套层级与子元素敏感属性扫描），同步将 `parse_legacy_import_file` 加固为单句柄 `Read::take` 限长读取；全工作区 `fmt`/`clippy`/`test`（315 passed，vault 39 passed）/ `xtask check-deps` 全绿，重新提交复查。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
- 2026-12-22｜reviewer-1（首轮退回 #79 → 复审通过 #86）｜首轮拦截 DBeaver JDBC 子协议与 SQLite 分号参数凭据泄露、`strip_prefix_ci` 多字节 UTF-8 越界 panic、告警文案未脱敏及 Navicat XML 嵌套层级 4 项问题；Author 于 `17ce80fa` 全部修复并补齐专项回归（含磁盘 SQLite 字节断言与单句柄限长读取）。复审独立核验 `write_scope`、0 新增依赖、0 `unsafe`/0 `#[allow]` 及全仓 `fmt`/`clippy -D warnings`/`cargo test --workspace`（315 passed / 2 ignored）/`xtask check-deps` 全绿。代码已合入 `main`，待批次收口同步 `HANDOFF.md` 后置 `done`。
