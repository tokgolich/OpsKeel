//! `opskeel-cli`：OpsKeel（维卫）命令行入口库。
//!
//! 依据已锁定[能力与策略契约](../docs/20261212-capability-policy-contract.md)（§1、§5.1、§12）实现：
//! - 严格遵守 `xtask check-deps` 依赖方向：仅依赖内部 crate `opskeel-core` 与 `opskeel-dispatch`；
//! - 全部能力调用均以自动主体 `Principal::Cli { tty }` 经 `Dispatcher::invoke` 执行，
//!   `tty` 仅作审计标签（`cli:tty` / `cli:notty`），绝不绕过生产只读或审批队列；
//! - 提供人类友好表格/文本与 `--json` 机器可读输出，并严格区分退出码（0 / 2 / 3 / 4）。

pub mod cli;
pub mod config;
pub mod error;
pub mod exec;
pub mod format;
pub mod rfc3339;

use std::ffi::OsString;

use clap::Parser;
use clap::error::ErrorKind;

use crate::cli::Cli;
use crate::config::{open_dispatcher, resolve_data_paths, resolve_timeout};
use crate::error::{CliError, EXIT_ARG_OR_CONN, EXIT_OK};
use crate::exec::execute_command;
use crate::format::render_error;

/// 本 crate 的包名。
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// 本 crate 直接依赖的内部 crate（受 `xtask check-deps` 严格守护）。
pub const INTERNAL_DEPS: &[&str] = &[opskeel_core::CRATE_NAME, opskeel_dispatch::CRATE_NAME];

/// 一次 CLI 调用的捕获结果（供 `main.rs` 写出标准流及端到端测试直接核验）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutcome {
    /// 进程退出码（0 / 2 / 3 / 4）。
    pub exit_code: u8,
    /// 标准输出内容（成功结果，或 `--json` 模式下的结构化错误 JSON）。
    pub stdout: String,
    /// 标准错误内容（非 `--json` 模式下的可读错误或参数帮助）。
    pub stderr: String,
}

/// 解析参数并在持久数据目录上运行单次 CLI 命令。
///
/// `tty` 须由调用方通过标准库 `std::io::IsTerminal` 实测传入，仅用于审计主体标签，绝不放宽策略。
pub async fn run_args<I, T>(args: I, tty: bool) -> RunOutcome
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let raw_args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let json_requested = raw_args
        .iter()
        .take_while(|arg| arg.to_str() != Some("--"))
        .any(|arg| arg.to_str() == Some("--json"));

    let parsed = match Cli::try_parse_from(&raw_args) {
        Ok(cli) => cli,
        Err(err) => {
            return match err.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => RunOutcome {
                    exit_code: EXIT_OK,
                    stdout: err.to_string(),
                    stderr: String::new(),
                },
                _ => {
                    if json_requested {
                        let cli_err = CliError::InvalidArg(err.to_string().trim().to_owned());
                        RunOutcome {
                            exit_code: EXIT_ARG_OR_CONN,
                            stdout: format!("{}\n", render_error(&cli_err, true)),
                            stderr: String::new(),
                        }
                    } else {
                        RunOutcome {
                            exit_code: EXIT_ARG_OR_CONN,
                            stdout: String::new(),
                            stderr: err.to_string(),
                        }
                    }
                }
            };
        }
    };

    run_parsed(&parsed, tty).await
}

/// 执行已通过 `clap` 解析的 [`Cli`] 命令，并在返回前安全关闭 `Dispatcher` 底层资源。
pub async fn run_parsed(cli: &Cli, tty: bool) -> RunOutcome {
    let result = async {
        let timeout = resolve_timeout(cli.timeout_secs)?;
        let paths = resolve_data_paths(cli.data_dir.as_deref())?;
        let dispatcher = open_dispatcher(&paths).await?;
        let exec_res = execute_command(&dispatcher, &cli.command, timeout, tty).await;
        dispatcher.shutdown().await;
        let output = exec_res?;
        output.render(cli.json)
    }
    .await;

    match result {
        Ok(rendered) => {
            let stdout = if rendered.is_empty() || rendered.ends_with('\n') {
                rendered
            } else {
                format!("{rendered}\n")
            };
            RunOutcome {
                exit_code: EXIT_OK,
                stdout,
                stderr: String::new(),
            }
        }
        Err(err) => {
            let rendered = render_error(&err, cli.json);
            if cli.json {
                RunOutcome {
                    exit_code: err.exit_code(),
                    stdout: format!("{rendered}\n"),
                    stderr: String::new(),
                }
            } else {
                RunOutcome {
                    exit_code: err.exit_code(),
                    stdout: String::new(),
                    stderr: format!("{rendered}\n"),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smoke_crate_identity() {
        assert_eq!(CRATE_NAME, "opskeel-cli");
        assert_eq!(INTERNAL_DEPS, &["opskeel-core", "opskeel-dispatch"]);
    }
}
