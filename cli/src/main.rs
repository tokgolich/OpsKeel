//! OpsKeel（维卫）命令行二进制入口：`opskeel <domain> <action> [参数] [--json]`。
//!
//! 使用 Rust 标准库 [`std::io::IsTerminal`] 跨平台检测交互终端（macOS / Linux / Windows），
//! 仅用于审计主体标签（`cli:tty` / `cli:notty`）；无论 tty 与否一律按自动主体 `Principal::Cli`
//! 经 `opskeel-dispatch` 执行。

use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let tty = io::stdin().is_terminal() && io::stdout().is_terminal();
    let outcome = opskeel_cli::run_args(std::env::args_os(), tty).await;

    if !outcome.stdout.is_empty() {
        let _ = io::stdout().write_all(outcome.stdout.as_bytes());
    }
    if !outcome.stderr.is_empty() {
        let _ = io::stderr().write_all(outcome.stderr.as_bytes());
    }

    ExitCode::from(outcome.exit_code)
}
