---
id: T003
title: Tauri 2 + Rust 工程骨架与本地测试环境
owner: claude-subagent
status: done
write_scope:
  - Cargo.toml
  - Cargo.lock
  - crates/
  - app/
  - cli/
  - dev/
  - rust-toolchain.toml
  - outputs/T003/
workspace: agent/claude-subagent/T003
depends_on: [T001]
sensitivity: none
lease_until: 2026-12-13T12:30+08:00
reviewer: 用户
---

## 背景与目标
> 2026-12-12 Lead 补充：T001 契约已由用户确认锁定（T001 任务卡本身待用户复查），本任务可开工。crate 划分以契约第 2 节为准。

在 T001 契约经用户确认、前端框架与开源协议拍板后，搭建可运行的最小工程：cargo workspace（核心 crate 按契约划分）、Tauri 2 客户端空壳、CLI 空壳，以及 `dev/` 下用 docker compose 起本地 MySQL / PostgreSQL / Redis / sshd 的测试环境（只含占位凭据）。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [x] `cargo fmt --check`、`cargo clippy`、`cargo test` 全部通过（附实跑输出摘要）
- [x] Tauri 客户端可在本机启动并显示空白主窗口（附截图路径）
- [x] `dev/` 本地测试环境可一键启动，凭据均为占位值，不含任何真实地址
- [x] 新增依赖逐个列出必要性、协议与体积，并已获用户确认
- [x] 不修改 `write_scope` 以外的已有文件；需要更新的常用命令以留言形式交 Lead 写入 `AGENTS.md`
- [x] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板，见项目 AGENTS.md 验收章节）

## 进度记录（owner 追加）

### 2026-12-12 claude-subagent
- 认领：main 上提交 `e292b21`（作者已核对为 claude-subagent）。**经 Lead 授权由 Worker 自建 worktree**：`git worktree add .worktrees/T003 -b agent/claude-subagent/T003`，状态 claimed → in-progress → review。
- 交付物（均在 write_scope 内）：
  - 根 `Cargo.toml`（workspace，edition 2024，`resolver = "3"`，内部 crate 统一在 `[workspace.dependencies]` 声明 path 依赖，`unsafe_code = "forbid"`）、`Cargo.lock`、`rust-toolchain.toml`（stable + clippy + rustfmt）。
  - `crates/` 12 个 crate：每个只有 `lib.rs` 占位（职责文档 + `CRATE_NAME` / `INTERNAL_DEPS` 常量 + 冒烟测试），无业务类型、无重依赖。依赖方向：core 无内部依赖；vault/risk/policy/audit/redact → core；conn → core、vault；caps → core、conn；dispatch → core、vault、risk、policy、audit、redact、caps；agent/mcp/acp → core、dispatch。
    - `INTERNAL_DEPS` 引用各依赖的 `CRATE_NAME`，原因是 Rust 1.100 的 `cargo::unused_dependencies` 会对骨架阶段未使用的 path 依赖告警；这样做没有压 lint，也没有加 `#[allow]`。
    - 说明：契约没有写明 conn / caps 是否依赖 vault。按“明文凭据只在连接层内部组装”的原则，我设为 conn → vault；caps 的白名单允许 vault，但目前没有实际依赖。如需调整，请 Lead 在契约中明确。
  - `crates/xtask`（新增的第 13 个 workspace 成员，`publish = false`，只作工程自检，不属于产品 crate）：`cargo run -p xtask -- check-deps` 用 `cargo tree --workspace --edges normal,build,dev --target all --depth 1` 读取每个成员的直接依赖，再与白名单比对。入口（opsward-agent/mcp/acp/cli/app）只允许 core、dispatch，直接依赖 caps/conn 时报专门的错误；新增成员未在白名单登记也会报错。单元测试 `workspace_follows_contract_dependency_direction` 对真实 workspace 执行同一检查，并纳入 `cargo test --workspace`。负向实测：临时给 opsward-agent 加 `zz = { package = "opsward-caps" }`（重命名依赖），check-deps 报 1 处违规、exit=1；恢复后通过。
  - `cli/`：包名 `opsward-cli`，二进制 `opsward`，只依赖 core、dispatch、clap；`opsward --version` 输出 `opsward 0.1.0`（有集成测试）。
  - `app/`：Vite + React + TS 前端（npm），页面显示“OpsWard（维卫）— 工程骨架”，并通过 `@tauri-apps/api` 读取版本（有加载、浏览器预览、报错三种状态）。`app/src-tauri/` 包名 `opsward-app`，只依赖 core、dispatch、tauri；窗口标题 “OpsWard”；identifier `dev.opsward.app`；CSP 收紧为 `default-src 'self'`；capability 只开 `core:default`。图标是脚本生成的纯色占位图（深蓝底、白色盾形），非第三方素材，已删除 android/ios 图标。
  - `dev/docker-compose.yml` + `dev/README.md`：MySQL 8.4、PostgreSQL 16、Redis 7、linuxserver/openssh-server。端口全部绑定 `127.0.0.1`（3306/5432/6379/2222），凭据 `test` / `change-me`，与 `.env.example` 一致。
- 自检（worktree 内实跑，完整输出见 `outputs/T003/acceptance-run.txt`）：
  - `cargo fmt --all --check`：通过
  - `cargo clippy --workspace --all-targets -- -D warnings`：通过，0 告警（含 cargo 清单级告警）
  - `cargo test --workspace`：通过，共 20 个测试（12 个 crate 冒烟测试、xtask 5 个、cli 2 个、app 1 个），0 失败
  - `cargo run -p xtask -- check-deps`：通过（15 个成员）
  - `npm --prefix app ci`：通过（28 个包）；`npm --prefix app run build`（`tsc -b && vite build`）：通过
  - `cargo build -p opsward-app`：通过
  - 启动：`cargo tauri build --debug --no-bundle` 后运行 `target/debug/opsward-app`，窗口正常显示，IPC 读到版本 v0.1.0。用 `screencapture -l <窗口ID>` 只截该窗口，截图为 `outputs/T003/app-window.png`，截图后已关闭进程。另外实测 `cargo tauri dev`：Vite 在 127.0.0.1:1420 就绪，窗口可拉起，验证后已关闭。
  - **dev/ 环境未实际启动**：本机没有 Docker，待安装 Docker 后验证。
- 新增依赖清单（都在 Lead 允许的范围内，没有引入 sqlx、russh 等重依赖）：

  | 类别 | 依赖 | 版本 | 协议 | 用途 |
  |---|---|---|---|---|
  | Rust | clap（features: derive） | 4.6.10 | MIT OR Apache-2.0 | CLI 参数解析（opsward-cli） |
  | Rust | tauri | 2.13.0 | Apache-2.0 OR MIT | 桌面端运行时（opsward-app） |
  | Rust（build） | tauri-build | 2.8.0 | Apache-2.0 OR MIT | Tauri 构建脚本 |
  | npm | react / react-dom | 19.3.1 / 19.3.1 | MIT | 前端 UI |
  | npm | @tauri-apps/api | 2.13.0 | Apache-2.0 OR MIT | 前端调用 Tauri（读取版本） |
  | npm（dev） | vite | 8.4.2 | MIT | 前端开发服务器与构建 |
  | npm（dev） | @vitejs/plugin-react | 6.3.1 | MIT | Vite 的 React 插件 |
  | npm（dev） | typescript | 7.0.2 | Apache-2.0 | 类型检查（`tsc -b`） |
  | npm（dev） | @types/react / @types/react-dom | 19.3.3 / 19.3.0 | MIT | React 类型 |
  | npm（dev） | @tauri-apps/cli | 2.13.0 | Apache-2.0 OR MIT | `npm run tauri` |

  - 传递依赖：`Cargo.lock` 共 418 个第三方 crate（全平台），没有 GPL / AGPL。有 5 个 MPL-2.0 crate（cssparser、cssparser-macros、dtoa-short、selectors、option-ext，经 tauri / dirs 引入）；r-efi 为 `MIT OR Apache-2.0 OR LGPL-2.1-or-later`，可选 MIT。npm 锁文件共 83 个包，其中 12 个 MPL-2.0（lightningcss 及其各平台二进制，经 vite 引入，只在构建期使用）。MPL-2.0 是文件级弱 copyleft，作为未修改的依赖使用时与 Apache-2.0 兼容，请用户知悉并确认。
  - 体积：`app/node_modules` 约 93 MB；首次全量编译后 `target/` 约 2.8 GB（主要是 Tauri 的调试产物，不入库）。

- 2026-12-12 12:50｜claude-code（Lead 代改，经用户确认）｜① xtask 白名单去掉 opsward-caps → opsward-vault（能力层不接触凭据）；② `app/package-lock.json` 下载地址由 npmmirror 改为 registry.npmjs.org（83 处），用官方源 `npm ci` 校验通过；复跑 fmt / clippy -D warnings / test / check-deps / 前端 build 均通过。`.gitignore` 的 `build/` 不在本任务 write_scope，合并后由 Lead 在 main 修正。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

- 2026-12-12 claude-subagent → Lead：
  1. **dev/ 本地测试环境待安装 Docker 后验证**（compose 文件只写好、未实际启动）。
  2. 请把以下常用命令写入 `AGENTS.md` 3.1“常用命令”（所有命令在仓库根执行；如果 `~/.cargo/bin` 不在 PATH，先执行 `export PATH="$HOME/.cargo/bin:$PATH"`）：
     - 安装前端依赖：`npm --prefix app ci`
     - 桌面端开发：`cd app && cargo tauri dev`（或 `npm --prefix app run tauri dev`；Vite 固定在 127.0.0.1:1420）
     - 只跑前端：`npm --prefix app run dev`
     - 格式检查：`cargo fmt --all --check`
     - Lint：`cargo clippy --workspace --all-targets -- -D warnings`，前端类型检查 `npm --prefix app run typecheck`
     - 测试：`cargo test --workspace`（已包含依赖方向守护测试）
     - 依赖方向检查：`cargo run -p xtask -- check-deps`
     - 构建：`cargo build --workspace`；前端 `npm --prefix app run build`；桌面端打包 `cd app && cargo tauri build`（调试版、不打包：`cargo tauri build --debug --no-bundle`）
     - CLI：`cargo run -p opsward-cli -- --version`
     - 本地测试环境：`docker compose -f dev/docker-compose.yml up -d` / `down`
  3. 需要 Lead 或用户决策：
     - (a) 新增 `crates/xtask` 作为第 13 个 workspace 成员（工具 crate，不发布），是否接受，并请在契约第 2 节补登记。
     - (b) 契约没有写明 conn → vault、caps → vault 是否允许；我目前按 conn → vault 实现，caps 的白名单预留了 vault。请确认。
     - (c) 确认上述依赖清单，以及传递依赖中的 MPL-2.0 包。
     - (d) `.gitignore` 第 9 行的 `build/` 规则会忽略任何名为 build 的目录，后续如果要在源码中建 `build/` 目录会被误忽略（本任务没有受影响，仅提示）。
     - (e) `app/package-lock.json` 中的 `resolved` 地址是本机 npm 配置的镜像 `registry.npmmirror.com`（公开镜像，不含凭据）。如需改为官方源，请 Lead 决定。另外 npm 11 默认没有执行 fsevents 的 install 脚本，不影响构建；`npm audit` 因镜像不支持而未能运行。

## 复查结论（Reviewer 填写）
- 复查人：用户（2026-12-12 口头确认，由 claude-code 代为记录）｜Lead 独立核验：重跑 cargo test（20 个测试通过）、clippy -D warnings、check-deps、前端构建；查看截图 `outputs/T003/app-window.png`；核对 71 个改动文件均在 write_scope 内、无构建产物与敏感文件入库。
- 结论：**除 Docker 项外通过**。`dev/` 一键启动因本机无 Docker 未验证，该项不勾；待安装 Docker 验证后置 `done`。依赖清单与 MPL-2.0 传递依赖经用户确认接受；xtask 作为第 13 个成员接受。
- 2026-12-12｜claude-code（Lead）｜已合并到 main（8014bd3），DoD 三项由 Lead 完成：AGENTS.md 目录树与常用命令、契约第 2 节登记 xtask 与 vault 依赖规则、HANDOFF 更新；`.gitignore` 的 `build/` 改为 `/build/`。剩余未勾项：Docker 测试环境一键启动。
- 2026-12-12｜claude-code（Lead）｜Docker 项补验：在用户的局域网 Linux Docker 主机（Docker 29.1.3、Compose 2.40.3，经已配置的守护进程代理拉镜像）执行 `docker compose up -d --wait`，四个服务均 healthy，仅监听 127.0.0.1；用占位凭据实测 MySQL 8.4.13、PostgreSQL 16.16 查询成功，Redis SET/GET 成功，sshd 返回 OpenSSH 横幅；随后 `down -v` 并删除临时目录。全部验收项通过，置 done。
