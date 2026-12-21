---
id: T024
title: "桌面端 9 入口浅/深/跟随系统离线外壳与外观设置"
owner: antigravity
status: review
write_scope:
  - app/src/App.tsx
  - app/src/styles.css
  - app/src/shell/
  - app/src/bridge/
  - app/src/features/
  - outputs/T024/
workspace: agent/<agent>/T024
depends_on: [T010, T014]
spec:
sensitivity: none
lease_until:
reviewer:
---

## 背景与目标
依据已确认的[桌面前端框架详细设计](../docs/frontend-shell.md)（第 1–7 节）、[桌面 UI 基线](../docs/ui-design.md)（T008 首批 9 入口默认浅色，不因 V6 扩充首发范围）及[产品规划](../docs/product-roadmap.md)（`v0.1-alpha`），交付第一张可操作桌面外壳实施卡（验收 A1～A4），并无缝集成 `T014` 已落地的更新检查组件（`app/src/updater/`）。

**实施范围**：
1. 职责清晰的前端目录分层（`frontend-shell.md` §3，不新增未批准 npm 依赖，首批采用 React 自带状态与 CSS 变量实现）：
   - `app/src/shell/`：左侧 9 入口导航（工作台、连接管理、数据库、服务器、AI 助手、操作审批、审计日志、MCP 访问、设置与本地用户）、53px 顶栏（当前位置、快速访问、主题快捷切换、通知、AI 侧栏开关）、26px 底栏（安全状态、工作区、真实版本）、响应式宽屏/窄屏折叠与 AI 侧栏并排/覆盖切换（遵循 §2 精确断点：1390/1360/1151/1030/1001/800）；
   - 外观与白名单持久化（`PreferencesV1`）：首次启动默认浅色（即使系统为深色），支持浅色 / 深色 / 跟随系统三选一，首帧前读取校验白名单偏好，损坏或不可写时安全降级本次会话生效并提示；
   - 键盘导航与快速访问（`Cmd/Ctrl+K` 快速访问搜索已有页面与本地操作、`Cmd/Ctrl+N` 新建连接、`Cmd/Ctrl+,` 设置、`Cmd/Ctrl+Shift+L` 切主题、`Esc` 逐层关闭与焦点还原，弹窗焦点循环）；
   - `app/src/bridge/`：集中封装运行时检测（`isTauri`）、版本读取（`getVersion`）、`Resource<T>` / `ShellState` / `Workspace` 类型边界；业务组件不直调 Tauri API；
   - `app/src/features/`：完整落地 9 个一级入口及设置 7 分区（外观、通用、AI 与模型、安全与策略、编辑器与终端、快捷键、关于）的离线外壳布局；未接入真实后端的服务明确显示「尚未接入」/数据来源状态，**严禁伪造连接、查询结果、审批数量或模型响应**；
   - 更新器无缝迁移集成：将 `T014` 的 `useUpdater` / `<UpdateBanner />` / `<UpdateCheckControl />` 接入外壳顶栏通知区与「设置 → 关于 OpsKeel」页，保持 `T014` 既有更新单测全部绿灯。
2. `app/src/App.tsx` 与 `app/src/styles.css`：切换到新桌面外壳与浅/深双主题样式变量（严格遵循 `frontend-shell.md` §2 色值与 13px/1.55 行高基线）。

**依赖与安全约束**：不修改 `app/package.json`（不新增第三方依赖），不修改 `app/src/updater/`、`app/src-tauri/`；路由与 URL 不含敏感信息；`localStorage` 只存白名单外观偏好。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [x] 完成目标功能/交付物并实测验证（不修改 `write_scope` 以外的已有文件）
- [x] 覆盖 `frontend-shell.md` §6 用例 A1（首次浅色/切深色/跟随系统/损坏偏好兜底）与 A2（双主题 × 1200×800 与 800×600 遍历 9 入口与设置 7 分区，无全窗口横向溢出）
- [x] 覆盖用例 A3（AI 侧栏在 1029/1030 与 1389/1390 断点正确切换覆盖/并排并还原焦点与导航偏好）与 A4（浏览器预览与桌面端快速访问、键盘导航、无伪造成功状态）
- [x] `T014` 更新组件完整迁入外壳顶栏与「设置 → 关于」且 `npm --prefix app run test:updater`（10/10）持续通过
- [x] `npm --prefix app run typecheck`、`npm --prefix app run build`、`cargo test --locked --workspace`、`cargo run --locked -p xtask -- check-deps` 全绿，验收摘要与实测验证记录存入 `outputs/T024/acceptance-run.txt`
- [ ] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板）

## 进度记录（owner 追加）
- 2026-12-21｜antigravity｜初始化建卡，待认领。
- 2026-12-21｜antigravity｜在分支 `agent/antigravity/T024` 完成 `app/src/bridge/`、`app/src/shell/`、`app/src/features/`、`app/src/App.tsx` 与 `app/src/styles.css` 实施，集成 T014 更新器组件；已通过 `typecheck`、`test:updater`（10/10）、`shell.test.mjs`（10/10）、`build`、`cargo test --locked --workspace`、`xtask check-deps` 及 Headless Chrome A1～A4 实测（详见 `outputs/T024/acceptance-run.txt`），待 Reviewer 独立复查。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
- 2026-12-21｜verifier-2（独立隔离工作区核验，消息板 #36）｜已独立检出 `4700f55d` 核验 `write_scope`（零新增依赖、零触碰 `updater/` 与 `src-tauri/`）、架构边界（业务组件零直调 `@tauri-apps/*`、仅 6 键白名单 `localStorage`、路由安全过滤）、浅深 15 项配色与精确断点 `1390/1360/1151/1030/1001/800`、键盘与焦点循环、9 入口与 7 设置分区无伪造数据、实看 5 张双主题多尺寸截图及 T014 更新器无缝集成；实跑 `typecheck`、`test:updater`（10/10）、`shell.test.mjs`（10/10）、`build`、`cargo test --locked --workspace`（202/202）与 `xtask check-deps` 全绿。代码已合入 `main`，待本批次收尾同步 `HANDOFF.md` 后勾选 DoD 并置 `done`。
