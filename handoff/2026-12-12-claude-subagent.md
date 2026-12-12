# 2026-12-12 claude-subagent 交接日志

## T003 工程骨架（分支 `agent/claude-subagent/T003`，worktree `.worktrees/T003`，经 Lead 授权自建）

- **任务**：T003-project-scaffold。搭建 cargo workspace、12 个核心 crate 骨架与依赖方向守护、CLI 空壳、Tauri 2 + React 客户端空壳，以及 dev/ 本地测试环境。当前状态：review。
- **改动文件**：`Cargo.toml`、`Cargo.lock`、`rust-toolchain.toml`、`crates/opsward-*`（12 个）、`crates/xtask`、`cli/`、`app/`（含 `src-tauri/`、`package-lock.json`）、`dev/docker-compose.yml`、`dev/README.md`、`outputs/T003/acceptance-run.txt`、`outputs/T003/app-window.png`、`tasks/T003-project-scaffold.md`（进度与留言），以及本日志。
- **已验证**：以下命令均实跑通过：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`（0 告警）、`cargo test --workspace`（20 个测试）、`cargo run -p xtask -- check-deps`（另做了负向注入实测，能正确报违规）、`npm --prefix app ci`、`npm --prefix app run build`、`cargo build -p opsward-app`、`cargo tauri build --debug --no-bundle`、`cargo tauri dev`。桌面端窗口截图见 `outputs/T003/app-window.png`（只截了该窗口）。
- **未验证 / 风险**：dev/ 的 docker compose 没有实际启动（本机无 Docker）；Windows / Linux 构建未验证；`npm audit` 因镜像不支持未运行；存在 MPL-2.0 传递依赖（Rust 5 个、npm 12 个），需要用户确认；`package-lock.json` 的 resolved 地址指向 npmmirror 镜像。
- **下一步**：等用户复查。安装 Docker 后验证 dev/ 环境。后续任务按契约第 3 节起在 opsward-core 中实现核心类型。
- **需 Lead 决策**：见任务卡留言区 (a)～(e)：xtask 作为第 13 个成员、conn/caps → vault 的依赖方向、依赖清单与 MPL-2.0、`.gitignore` 中的 `build/` 规则、npm 镜像源。另请把常用命令写入 AGENTS.md 3.1。
