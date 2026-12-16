//! OpsKeel（维卫）命令行入口：`opskeel <domain> <action> --conn <名称> [参数] [--json]`。
//!
//! 当前为 T003 工程骨架，只提供 `--version` / `--help`；
//! 子命令由后续任务接入，且只能经 `opskeel-dispatch` 调用能力。

use clap::Parser;

/// OpsKeel（维卫）：AI 原生的开发运维工作台命令行。
#[derive(Debug, Parser)]
#[command(name = "opskeel", version, about, long_about = None)]
struct Cli {}

fn main() {
    let _cli = Cli::parse();
    println!(
        "OpsKeel（维卫）— 工程骨架（{} / {}），子命令尚未接入，见 `opskeel --help`。",
        opskeel_core::CRATE_NAME,
        opskeel_dispatch::CRATE_NAME
    );
}

#[cfg(test)]
mod tests {
    use super::Cli;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }
}
