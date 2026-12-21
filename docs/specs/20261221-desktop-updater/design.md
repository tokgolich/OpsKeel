# 技术设计：桌面端检查更新与 GitHub Release 自动发布

> 规格驱动开发第 2 步｜创建：2026-12-21｜关联规格：`docs/specs/20261221-desktop-updater/spec.md`
> 经用户确认 `spec.md` 与本文后，运行 `spec.py confirm-design docs/specs/20261221-desktop-updater` 记录确认，再认领任务卡编码实现。

- **状态**：已确认（草稿 → 已确认）
- **确认人 / 日期**：用户 / 2026-12-21
- **基于规格指纹**：sha256:cc15226b7da47882（由 spec.py confirm-design 写入，勿手改）

## 1. 方案概述
采用 **Tauri 2 官方静态清单更新机制（`tauri-plugin-updater` + `tauri-plugin-process`）+ GitHub Releases 作为托管源 + 独立 Release 构建工作流**：
- **配置分离避免污染日常 CI**：`app/src-tauri/tauri.conf.json` 配置 `plugins.updater`（HTTPS `endpoints` 与内置 Minisign 公钥 `pubkey`），但保持 `bundle.createUpdaterArtifacts: false`；新增仅发布时生效的覆盖配置 `app/src-tauri/tauri.release.conf.json`（开启 `createUpdaterArtifacts: true`）。由此保障普通 `desktop.yml` 与本地开发构建无需私钥即可通过（满足 AC-5）。
- **客户端受控更新状态机**：Rust 端在 `app/src-tauri/src/lib.rs` 注册插件并在 `app/src-tauri/src/updater.rs` 封装纯逻辑守卫（端点 HTTPS 校验、状态/配置检查与单测）；`capabilities/default.json` 仅授予最小权限；前端独立模块 `app/src/updater/` 实现「启动静默检查 + 手动检查 + 人工确认后下载进度 + 安装与重启 + 稍后提醒 + 安全降级」（满足 AC-1～AC-4）。
- **独立发布流水线**：新增 `.github/workflows/release.yml`，与只读 `desktop.yml` 彻底隔离。先执行版本一致性校验、密钥存在性检查与完整 `checks` 门禁（满足 AC-6），全部通过后再并行打包四平台安装包、签名文件及合并 `latest.json` 并发布为**草稿 Release**（满足 AC-7）。

## 2. 备选方案与取舍
| 方案 | 优点 | 缺点 | 结论 |
|---|---|---|---|
| **A. Tauri 2 官方插件 + GitHub Releases 静态 `latest.json` + 独立 `release.yml`** | 零自建服务器成本；官方原生维护且内置 Minisign 验签；与现有 GitHub 公开仓天然整合；后续可通过 `endpoints` 列表低成本追加备用镜像 | 国内直连 GitHub 偶发超时（可后续配备用镜像）；不含系统级公证/代码签名 | **采纳** |
| **B. 自建动态更新后端（如 Cloudflare Workers + R2）** | 国内访问可控，可做按地区/比例灰度放量 | 需引入额外云账号、域名、密钥与运维成本，超出开源起步期范围 | 否决（保留未来在 `endpoints` 前置镜像的扩展口） |
| **C. 在现有 `.github/workflows/desktop.yml` 直接增加 Release 权限** | 少维护一份 YAML 文件 | 会扩大日常 CI 权限面（违背最小权限原则），且 `createUpdaterArtifacts: true` 会导致无私钥的日常构建/PR 失败 | 否决 |
| **D. 仅检查 GitHub API 弹窗跳转浏览器手动下载** | 无需引入插件与签名密钥 | 无法满足用户「点击后自动下载并安装」的体验诉求，跨平台安装步骤繁琐 | 否决（仅作为 `.deb` 等不支持自更新场景的降级提示） |

## 3. 接口契约
### 3.1 Tauri 构建与插件配置
- `app/src-tauri/tauri.conf.json`（新增 `plugins.updater`，保持 `bundle.createUpdaterArtifacts: false`）：
  ```json
  "plugins": {
    "updater": {
      "pubkey": "<由维护者通过 tauri signer generate 生成的公开公钥>",
      "endpoints": [
        "https://github.com/tokgolich/OpsKeel/releases/latest/download/latest.json"
      ]
    }
  }
  ```
- `app/src-tauri/tauri.release.conf.json`（仅发布工作流通过 `--config` 叠加）：
  ```json
  {
    "bundle": {
      "createUpdaterArtifacts": true
    }
  }
  ```
- `app/src-tauri/capabilities/default.json`（最小权限原则，仅限主窗口 `main`）：
  - 保留 `core:default`；
  - 仅追加 `updater:allow-check`、`updater:allow-download`、`updater:allow-install`、`updater:allow-download-and-install`、`process:allow-restart`（不授予 `fs:*`、`shell:*` 或无边界 `http:*`）。

### 3.2 Rust 端接口（`app/src-tauri/src/updater.rs`）
- `pub fn validate_updater_endpoints(endpoints: &[&str]) -> Result<(), UpdaterConfigError>`：构建期测试与启动自检使用，强制每个端点均为 `https://` 且非空（除显式 `#[cfg(test)]` 注入的本地回环测试外禁止 `http://`）。
- 插件注册：在 `app/src-tauri/src/lib.rs` 中注册 `tauri_plugin_updater::Builder::new().build()` 与 `tauri_plugin_process::init()`；保留 `internal_crates()` 与 `xtask check-deps` 约束不变。

### 3.3 前端模块接口（`app/src/updater/`）
为确保后续接入 [frontend-shell.md](../../frontend-shell.md) 9 入口外壳时零返工，更新逻辑与 UI 独立封装：
- `useUpdater(options?: { autoCheckOnMount?: boolean; canRestart?: () => boolean })`：
  - 状态机 `UpdaterState`：`idle` | `unsupported`（纯浏览器模式）| `checking` | `up-to-date` | `available`（含 `version`、`currentVersion`、`date`、`body`）| `downloading`（含 `downloaded`、`total`、`percent`）| `ready-to-restart` | `error`（含用户可读 `message` 与可重试标记）；
  - 操作方法：`checkNow()`、`downloadAndInstall()`、`restartNow()`、`dismissForSession()`；
  - 行为约束：
    - `autoCheckOnMount`（默认 `true`）仅调用 `check()`，遇到网络错误或超时静默落回 `idle` 不弹错误条；
    - 仅用户显式触发 `downloadAndInstall()` 后才调用 `update.downloadAndInstall(onEvent)`；
    - 下载安装完成后，若 `canRestart` 返回 `false`（预留给未来活跃审批/未提交事务拦截），停在 `ready-to-restart` 等待用户手工点重启，否则允许用户确认或自动调用 `relaunch()`。
- `<UpdateBanner />` / `<UpdateCheckControl />`：先挂载于当前 [App.tsx](../../../app/src/App.tsx) 验证端到端闭环，后续直接迁入顶栏通知与「设置 → 关于」。

### 3.4 GitHub Release 工作流契约（`.github/workflows/release.yml`）
- 触发条件：`push.tags: ["v*.*.*"]` 与 `workflow_dispatch`（可选 `release_tag` 参数，禁止覆盖已有正式 Release）。
- 权限分级：顶层默认 `permissions: { contents: read }`；仅最终发布/构建 job 声明 `contents: write`。
- Job 拓扑：
  1. `preflight`（`ubuntu-24.04`，`contents: read`）：
     - 校验版本一致性：Tag 去掉 `v` 前缀后必须同时等于根 `Cargo.toml`、`app/package.json`、`app/src-tauri/tauri.conf.json` 的版本号；
     - 校验 `TAURI_SIGNING_PRIVATE_KEY` Secret 非空（仅检测存在性，严禁回显值）；
     - 校验 `tauri.conf.json` 中 `plugins.updater.pubkey` 非占位符且所有 `endpoints` 为 HTTPS；
     - 运行全套质量检查：`npm --prefix app ci`、`typecheck`、`build`、`cargo fmt --all --check`、`cargo clippy --locked --workspace --all-targets -- -D warnings`、`cargo test --locked --workspace`、`cargo run --locked -p xtask -- check-deps`。
  2. `release`（`needs: [preflight]`，`contents: write`，4 平台矩阵与 `desktop.yml` 保持一致：`ubuntu-24.04` + `NO_STRIP: 'true'`、`windows-2022`、`macos-15`、`macos-15-intel`）：
     - 调用 SHA 锁定的 `tauri-apps/tauri-action@2bdb93444bec41549fade7826d20ae1631b599eb # action-v1.0.1`；
     - 参数：`projectPath: app`、`releaseDraft: true`、`uploadUpdaterJson: true`、`updaterJsonPreferNsis: true`、`uploadUpdaterSignatures: true`、`args: "--config src-tauri/tauri.release.conf.json -- --locked"`；
     - 自动上传 4 平台安装包、`.sig` 文件及聚合后的 `latest.json` 到同一草稿 Release。

## 4. 数据结构与存储
- **无新增本地持久化敏感存储**：不写入本地数据库，也不把私钥/令牌写入任何配置或前端存储。
- **会话级状态**：「稍后提醒」仅保留在当前运行内存态，下次重启可再次提示；不修改 `frontend-shell.md` 已约定的白名单外观持久化集合。
- **远端静态清单 `latest.json`**（由 `tauri-action` 生成并上传至 GitHub Releases）：包含 `version`、`notes`、`pub_date` 与 `platforms`（`darwin-aarch64`、`darwin-x86_64`、`windows-x86_64`、`linux-x86_64` 各自的 `url` 与 Minisign `signature`）。

## 5. 边界与异常
- **纯浏览器预览（`!isTauri()`）**：跳过插件调用，状态置为 `unsupported`，按钮显示「仅桌面端支持检查更新」，绝不抛未捕获异常。
- **离线 / DNS 失败 / GitHub 超时或 403 限流**：`check()` 设置合理超时（如 10 秒，利用 `timeout` 选项），静默检查失败不弹窗；手动检查展示友好错误提示并附 GitHub Releases 手动查看链接与「重试」按钮。
- **公钥未配置或仍为占位值**：`preflight` 阶段直接拦断发布；客户端开发态若 `pubkey` 异常导致插件初始化或验签失败，安全报错并保持当前版本可用。
- **篡改包 / 非法签名 / HTTP 降级**：Tauri updater 插件在安装前强制按内置 `pubkey` 验证 Minisign 签名，校验失败直接中止并清理临时文件；Rust 单元测试额外守护配置端点必须是 `https://`。
- **并发点击防重入**：状态处于 `checking` 或 `downloading` 时禁用重复触发按钮，避免并发下载或重复安装冲突。
- **Linux 包格式差异**：`.AppImage` 走内置自更新；通过 `.deb` 安装时，若运行期检测到不可自更新或安装失败，提示用户前往 GitHub Releases 下载新 `.deb` 包。
- **网络环境与代理**：遵守系统代理/环境变量；未来国内直连不稳定时，可在 `endpoints` 数组前追加官方镜像源，无需改动核心逻辑。

## 6. 测试策略（逐条对应 AC）
| 验收标准 | 测试方式（单元 / 集成 / 端到端 / 手工） | 测试位置 |
|---|---|---|
| AC-1 | 单元测试（前端状态机验证 `check()` 发现高版本后仅进入 `available`、不调用 `downloadAndInstall`）+ 本地模拟 `latest.json` 桌面联调 | `app/src/updater/__tests__/`（或前端测试）与 `outputs/T014/acceptance-run.txt` |
| AC-2 | 单元测试（验证进度回调、`downloading → ready-to-restart` / `relaunch` 与 `dismissForSession` 状态转移）+ 本地测试密钥签包端到端升级演练 | `app/src/updater/` 测试与 `outputs/T014/acceptance-run.txt` |
| AC-3 | 单元测试（覆盖无更新、`!isTauri()` 预览态、网络超时/异常静默降级与手动检查错误提示） | `app/src/updater/` 测试与 `outputs/T014/acceptance-run.txt` |
| AC-4 | Rust 单元测试（验证非 HTTPS 端点被拒绝）+ 集成测试/实测（使用错误公钥或篡改字节的更新包验证验签失败后拒绝安装） | `app/src-tauri/src/updater.rs`（`#[cfg(test)]`）与 `outputs/T014/acceptance-run.txt` |
| AC-5 | 自动化命令验证（在未设置 `TAURI_SIGNING_PRIVATE_KEY` 环境下跑完 `typecheck`、`build`、`cargo fmt --check`、`clippy -D warnings`、`cargo test --workspace`、`xtask check-deps`、`tauri build --debug --no-bundle`） | `outputs/T014/acceptance-run.txt` |
| AC-6 | 静态 lint（`actionlint`）+ 本地脚本/工作流逻辑自测（模拟版本号错配、空 Secret、占位公钥均返回非零退出码） | `.github/workflows/release.yml` 校验与 `outputs/T015/acceptance-run.txt` |
| AC-7 | `actionlint` 与 SHA/权限审查 + 首次演练（推送预发/测试标签或 `workflow_dispatch` 验证草稿 Release 含 4 平台安装包、`.sig` 与合并后的 `latest.json`） | `docs/desktop-release.md` 演练清单与 `outputs/T015/acceptance-run.txt` |

## 7. 风险与回滚
- **主要风险**：
  1. **私钥遗失**：若遗失 `TAURI_SIGNING_PRIVATE_KEY`，已安装旧版客户端无法自动升级到新公钥签发的版本（只能让用户手动覆盖安装一次过渡版）。缓解：在 `docs/desktop-release.md` 中要求维护者将私钥与口令做离线加密备份。
  2. **无系统公证/代码签名**：macOS Sequoia 及 Windows SmartScreen 可能提示未验证开发者。缓解：在发布说明与文档明确告知测试阶段预期行为，待正式对外推广前单独规划证书接入。
  3. **多平台矩阵竞态写 `latest.json`**：4 个并行 runner 同时向同一草稿 Release 上传并更新 `latest.json` 时，偶发 GitHub API 并发冲突。缓解：为 `tauri-action` 开启 `retryAttempts: 3`，并在发布后人工核对草稿 Release 的 `latest.json` 含全部 4 个平台键再点 Publish。
- **回滚步骤**：
  - **发布流回滚**：由于默认创建草稿 Release，核验发现异常直接删除草稿即可，对线上用户零影响；若已公开的版本存在严重缺陷，立即在 GitHub Releases 删除或标记为 Pre-release（使 `/releases/latest/download/latest.json` 回退指向前一稳定版本），必要时发布更高补丁号修复版。
  - **客户端回滚**：回退 T014 提交即可恢复骨架态，且不涉及本地数据库 schema 迁移，零历史数据兼容包袱。

## 8. 任务拆分
> 每个任务一张任务卡（`tasks/T<序号>-<简称>.md`），frontmatter 写 `spec: docs/specs/20261221-desktop-updater`，`write_scope` 彼此不重叠且不与在途任务冲突。注：按 `HANDOFF.md` 约定，`Cargo.lock` 与 `app/package-lock.json` 等共享锁文件由 Lead 合并时统筹同步。

| 任务 | 内容 | write_scope | 依赖 |
|---|---|---|---|
| T014 | 桌面端接入 Tauri 2 官方更新器与交互升级组件（含最小权限、配置分离、防篡改校验与单测） | `app/src-tauri/Cargo.toml`、`app/src-tauri/tauri.conf.json`、`app/src-tauri/tauri.release.conf.json`、`app/src-tauri/capabilities/default.json`、`app/src-tauri/src/lib.rs`、`app/src-tauri/src/updater.rs`、`app/package.json`、`app/src/App.tsx`、`app/src/styles.css`、`app/src/updater/`、`outputs/T014/` | — |
| T015 | 新增 GitHub Release 四平台签包发布工作流（含版本一致性与门禁校验、`latest.json` 聚合）与发布运维手册 | `.github/workflows/release.yml`、`docs/desktop-release.md`、`outputs/T015/` | T014 |
