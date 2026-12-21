---
id: T025
title: "桌面端 v0.1-alpha 后端真实联调（连接/只读SQL/审批/审计/MCP授权）"
owner: antigravity
status: done
write_scope:
  - app/src-tauri/Cargo.toml
  - app/src-tauri/src/
  - app/src/App.tsx
  - app/src/styles.css
  - app/src/bridge/
  - app/src/features/
  - app/src/shell/
  - outputs/T025/
workspace: agent/<agent>/T025
depends_on: [T022, T024]
spec:
sensitivity: none
lease_until:
reviewer:
---

## 背景与目标
依据已确认的[桌面前端框架详细设计](../docs/frontend-shell.md)（§3–§7）、[产品规划](../docs/product-roadmap.md)（`v0.1-alpha` 场景 C4）与[能力与策略契约](../docs/20261212-capability-policy-contract.md)（§8、§12），打通 OpsKeel 桌面端 `v0.1-alpha` 前后端真实联调：让用户能在桌面端管理连接、对本地沙箱数据库执行只读 SQL 与 `EXPLAIN`、在需审批写操作上查看最小只读估算预览并审批/拒绝、检索审计日志与核对链状态，以及查看/撤销 MCP 客户端授权。

**架构红线（`xtask check-deps`）**：
- `opskeel-app` **只允许直接依赖内部 crate `opskeel-core` 与 `opskeel-dispatch`**，严禁直接依赖 `opskeel-caps`、`opskeel-conn`、`opskeel-vault`、`opskeel-audit` 等；一切后端能力、连接管理、审批、审计与 MCP 授权必须经 `opskeel-dispatch` 门面调用。
- 绝不向 WebView 暴露明文凭据；偏好存储、URL、调试日志与错误详情不接收密钥或审批原文；保留 `T014` 更新器与 `T024` 9 入口外壳（未接入的 `v0.1-beta`/`v0.1.x` 入口如 SSH 终端/SFTP/AI 助手继续诚实显示未接入状态，绝不伪造数据）。
- 不新增未批准的前端或 Rust 第三方依赖（仅复用工作区已确认的 `opskeel-core`、`opskeel-dispatch`、`serde`、`serde_json`、`tokio`、`uuid`、`tauri` 等）。

**实施范围**：
1. Rust 桌面适配层（`app/src-tauri/src/`）：
   - 新增桌面应用状态 `AppState`（初始化本地 SQLite 存储目录 + `Dispatcher` 一键装配工厂 + 注册桌面端在线审批句柄 `DesktopApproverHandle`，启动时自动确保审批队列感知桌面在线，应用退出时安全释放）；
   - 注册安全 Tauri commands（全部以 `Principal::Human { device }` 调用，入口不传环境）：
     - `invoke_capability(capability_id, target_id, params, timeout_ms)`（统一走 `Dispatcher::invoke`，返回带 `invocation_id`、结果与脱敏/截断元信息的结构化响应，审计写入失败返回阻断错误码触发前端全局阻断告警）；
     - 连接管理 commands（列表摘要、新建/编辑/删除非敏感连接元数据、写入钥匙串凭据且绝不回传明文、人工修改/批量标注环境标签并返回变更清单、`~/.ssh/config` 导入预览与导入）；
     - 审批队列 commands（列出待审批快照与剩余毫秒、查询单条待审批详情含真实原文与 `params_hash` 与预览、提交 `approve`/`deny`/`deny_with_reason` 含生产 L3 手输连接名）；
     - 审计与链状态 commands（经 `meta.audit_search` 检索、查询链校验结果 `verify_chain`）；
     - 最小 MCP 客户端授权 commands（列出现有授权、授予只读/单连接授权、即时撤销授权）；
   - 编写 Rust 侧集成测试（直接针对桌面适配服务层用本地 SQLite 生产标记沙箱实测：连接管理 → 只读查库 → 写语句触发审批与最小只读估算预览 → 拒绝后数据未变 → 审计按 `invocation_id` 完整可查 → 审计失败阻断告警 → MCP 授权撤销生效；覆盖 B1～B3、C1～C4）。
2. 前端真实桥接与首批 5 个功能页接通（`app/src/bridge/`、`app/src/features/`、`app/src/shell/`、`app/src/App.tsx`）：
   - `app/src/bridge/`：在 Tauri 桌面态接通上述真实 commands（纯浏览器预览模式仍保持明确预览提示、绝不报错崩溃也不伪造数据），按 `targetRef` + `revision` 丢弃过期异步响应（防切换目标串数据，覆盖 B2/B3）；
   - 首批真实接通 5 个入口（其余入口诚实标注待 `v0.1-beta`/`v0.1.x` 接入）：
     1. **工作台 & 连接管理**：真实连接列表、类型/环境筛选、新建/编辑/删除、安全录入凭据（已有凭据仅标「已配置」）、手动改环境标签二次确认弹窗、`~/.ssh/config` 导入向导；
     2. **数据库（SQL 查询 / 表结构 / 执行计划）**：读取真实 `db.schema` 树、执行 `db.query` / `db.explain`、`Cmd/Ctrl+Enter` 单次提交防重复、展示真实表格/截断提示与 `invocation_id` 跳转审计；
     3. **操作审批**：真实待办角标、倒计时（由后端剩余毫秒驱动）、完整原文/风险理由/估算预览、人工确认/拒绝/拒绝并说明理由、生产 L3 手输连接名校验（无默认回车批准）；
     4. **审计日志**：经 `meta.audit_search` 真实筛选分页、按 `invocation_id` 查看脱敏详情、展示真实链校验状态，审计写失败时展示固定阻断横幅「审计写入失败，无法确认最终状态。请核对后再操作。」；
     5. **MCP 访问**：真实查看、新建只读授权与一键撤销客户端授权；
   - 将 `T014` `canRestart` 回调接到真实审批/活跃请求态（有待处理审批或执行中查询时阻止静默重启，停在 `ready-to-restart` 等待用户确认！）。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [x] 完成目标功能/交付物并实测验证（不修改 `write_scope` 以外的已有文件，共享锁文件同步除外）
- [x] Rust 桌面适配层端到端集成测试覆盖本地 SQLite 生产标记沙箱全闭环（场景 C4、B1～B3、C1～C3 后端不变量与零明文凭据泄露）
- [x] 前端桥接与逻辑单测覆盖 `revision` 防串数据、审计写失败全局阻断态、`T014` `test:updater`（10/10）与 `T024` `shell.test.mjs`（10/10）全绿
- [x] 严格遵守 `xtask check-deps`（`opskeel-app` 仅依赖 `opskeel-core` 与 `opskeel-dispatch`），不新增未批准依赖，无 `TAURI_SIGNING_PRIVATE_KEY` 环境下可编译调试桌面端
- [x] `npm --prefix app run typecheck`、`npm --prefix app run test:updater`、`node --test app/src/shell/__tests__/shell.test.mjs`、`npm --prefix app run build`、`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo run -p xtask -- check-deps`、`npm --prefix app run tauri -- build --debug --no-bundle` 全部通过，验收摘要存入 `outputs/T025/acceptance-run.txt`
- [x] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板）

## 进度记录（owner 追加）
- 2026-12-21｜antigravity｜初始化建卡，待认领。
- 2026-12-21｜antigravity｜完成 T025 Rust 桌面适配层（`DesktopBackend`/`AppState`、24 个安全 Tauri commands、轻量审批变更推送、端到端 SQLite 生产沙箱集成测试覆盖 C4/B1/C1/C2/C3）、前端桥接层与 `RevisionGuard` 防串数据守卫、首批 5 入口真实联调（工作台/连接管理+SSH 导入+环境标签二次确认、数据库 SQL/表结构/EXPLAIN、操作审批含倒计时/原文/预览/L3 手输连接名、审计日志分页+链校验+固定全局阻断告警横幅、MCP 访问只读授权与一键撤销）及 T014 `canRestart` 联调；无私钥环境下全套前后端门禁与 `tauri build --debug --no-bundle` 均通过，验收摘要已写入 `outputs/T025/acceptance-run.txt`，提交分支 `agent/antigravity/T025` 待 Reviewer 复审。
- 2026-12-21｜antigravity｜根据初审 #63 意见完成全部 3 项修复与回归单测：① 审批页拆分 `listAnchorMs` / `detailAnchorMs` 独立倒计时锚点，补齐 `createLatestRequestGuard` 与卸载守卫防快速切卡覆写原文，并在审批页与根部 `App` 补齐到期自动刷新以释放过期角标与 T014 `canRestart`；② 为 Rust `UpdateConnectionInput` 的 6 个 `Option<Option<T>>` 字段新增 `deserialize_double_option` 并补齐端到端回归测试；③ 目标连接元数据/环境标签变更时递增 `revision` 清空旧结果并重载结构，`runAuditSearch` 增加乱序请求序号守卫，`runDatabaseSql`/`explainDatabaseSql` 显式处理 `unavailable` 分支，并将 `ResultKind` 对齐 Rust `snake_case`。无私钥环境下全套 10 项门禁重跑全绿（Rust 287 passed + 前端 29 passed），已刷新验收摘要重新提审。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
- 2026-12-22｜verifier-2（首轮退回 #63 → 复审通过 #65）｜首轮交叉审计拦截审批页倒计时重复扣减与快速切卡竞态、`serde` `Option<Option<T>>` 无法清空可选字段及连接变更未递增 `revision` / 审计乱序 3 项中危缺陷；Author 于 `cb8a7c5f` 全部修复并补齐前后端单测。复审在无私钥环境下独立实跑全部 10 项门禁全绿；合入 `main`（`a4030b4`）后经终局全仓融合回归（含 `T023` MCP Server 共 15 成员与 `target/debug/opskeel-app` 构建）全部通过，同步 `HANDOFF.md` 后置 `done`。
