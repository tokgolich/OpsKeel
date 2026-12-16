//! 冒烟测试：编译出的 `opskeel` 二进制支持 `--version`。

use std::process::Command;

#[test]
fn version_flag_prints_name_and_version() {
    let output = Command::new(env!("CARGO_BIN_EXE_opskeel"))
        .arg("--version")
        .output()
        .expect("无法启动 opskeel 二进制");
    assert!(output.status.success(), "退出码异常：{:?}", output.status);
    let stdout = String::from_utf8(output.stdout).expect("输出不是 UTF-8");
    assert_eq!(
        stdout.trim(),
        format!("opskeel {}", env!("CARGO_PKG_VERSION"))
    );
}
