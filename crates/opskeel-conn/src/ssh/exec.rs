//! 离散 SSH 命令执行（`ssh_exec`）与安全单机日志尾部读取（`ssh_tail_log`）。
//!
//! 安全约束（ADR-002 §2.2）：
//! - 面向内置 Agent / MCP / ACP / CLI 的受控离散命令执行，带输出字节上限与严格超时；
//! - `ssh_tail_log` 对路径与 grep 关键字强制 POSIX 单引号转义，彻底杜绝 Shell 命令注入。

use std::time::{Duration, Instant};

use russh::ChannelMsg;
use serde::{Deserialize, Serialize};

use crate::error::{ConnError, duration_to_ms, sanitize_message};
use crate::ssh::auth::SshClientSession;

/// `ssh_exec` 默认输出字节上限（1 MiB）。
pub const DEFAULT_SSH_EXEC_MAX_BYTES: usize = 1024 * 1024;

/// `ssh_exec` 输出字节硬上限（16 MiB）。
pub const HARD_MAX_SSH_EXEC_BYTES: usize = 16 * 1024 * 1024;

/// `ssh_tail_log` 默认读取行数。
pub const DEFAULT_TAIL_LOG_LINES: usize = 100;

/// `ssh_tail_log` 读取行数硬上限。
pub const HARD_MAX_TAIL_LOG_LINES: usize = 5_000;

/// 离散 `ssh_exec` 执行结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshExecResult {
    /// 标准输出文本（UTF-8 容错解码）。
    pub stdout: String,
    /// 标准错误文本（UTF-8 容错解码）。
    pub stderr: String,
    /// 远端进程退出码（若服务端下发了 `ExitStatus`）。
    pub exit_code: Option<u32>,
    /// 若被信号终止，对应的信号名。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
    /// 输出是否因超过字节上限被截断。
    pub truncated: bool,
    /// 执行耗时（毫秒）。
    pub duration_ms: u64,
}

/// 单机日志读取请求（`ssh_tail_log`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshTailLogRequest {
    /// 远端日志文件路径（必填，禁止换行符或空字节）。
    pub path: String,
    /// 读取尾部行数（默认 100，钳制在 `1..=5000`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lines: Option<usize>,
    /// 可选固定子串过滤关键字（走 `grep -F --` 防正则注入）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grep: Option<String>,
    /// 执行超时。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<Duration>,
    /// 输出字节上限（默认 1 MiB）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
}

impl SshTailLogRequest {
    /// 以默认行数（100 行）构造日志尾部读取请求。
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            lines: None,
            grep: None,
            timeout: None,
            max_bytes: None,
        }
    }
}

/// `ssh_tail_log` 返回结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshTailLogResult {
    /// 目标日志路径。
    pub path: String,
    /// 按行拆分后的日志内容。
    pub lines: Vec<String>,
    /// 原始输出文本。
    pub raw_output: String,
    /// 是否因字节上限截断。
    pub truncated: bool,
    /// 执行耗时（毫秒）。
    pub duration_ms: u64,
}

/// POSIX 单引号安全转义：将 `'` 替换为 `'\''`，确保参数无法逃逸引号注入任意命令。
pub fn posix_single_quote(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('\'');
    for ch in input.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// 安全构造 `ssh_tail_log` 远端命令（严禁未转义拼接，校验无 `\0`/`\n`/`\r` 控制字符）。
pub fn build_tail_log_command(
    path: &str,
    lines: usize,
    grep: Option<&str>,
) -> Result<String, ConnError> {
    let trimmed_path = path.trim();
    if trimmed_path.is_empty() {
        return Err(ConnError::InvalidInput {
            detail: "日志文件路径不能为空".into(),
        });
    }
    if trimmed_path.contains('\0') || trimmed_path.contains('\n') || trimmed_path.contains('\r') {
        return Err(ConnError::InvalidInput {
            detail: "日志文件路径不得包含空字节或换行符".into(),
        });
    }
    if lines == 0 {
        return Err(ConnError::InvalidInput {
            detail: "lines 必须大于 0".into(),
        });
    }
    let bounded_lines = lines.min(HARD_MAX_TAIL_LOG_LINES);
    let quoted_path = posix_single_quote(trimmed_path);

    if let Some(pat) = grep.filter(|s| !s.is_empty()) {
        if pat.contains('\0') || pat.contains('\n') || pat.contains('\r') {
            return Err(ConnError::InvalidInput {
                detail: "grep 关键字不得包含空字节或换行符".into(),
            });
        }
        let quoted_pat = posix_single_quote(pat);
        Ok(format!(
            "tail -n {bounded_lines} -- {quoted_path} | grep -F -- {quoted_pat}"
        ))
    } else {
        Ok(format!("tail -n {bounded_lines} -- {quoted_path}"))
    }
}

/// 在已建立的 SSH 会话上执行单条离散命令，受超时与输出字节上限双重约束。
pub(crate) async fn exec_command_on_session(
    session: &SshClientSession,
    command: &str,
    timeout: Duration,
    max_bytes: usize,
) -> Result<SshExecResult, ConnError> {
    if command.trim().is_empty() {
        return Err(ConnError::InvalidInput {
            detail: "SSH 命令不能为空".into(),
        });
    }
    if timeout.is_zero() {
        return Err(ConnError::InvalidInput {
            detail: "timeout 必须大于 0".into(),
        });
    }
    let cap = max_bytes.clamp(1, HARD_MAX_SSH_EXEC_BYTES);
    let started = Instant::now();

    let run = async {
        let mut channel = session.handle().channel_open_session().await.map_err(|e| {
            ConnError::SshChannelFailed {
                detail: sanitize_message(&e.to_string(), &[]),
            }
        })?;

        channel
            .exec(true, command)
            .await
            .map_err(|e| ConnError::SshChannelFailed {
                detail: sanitize_message(&e.to_string(), &[]),
            })?;

        let mut stdout_buf: Vec<u8> = Vec::new();
        let mut stderr_buf: Vec<u8> = Vec::new();
        let mut exit_code: Option<u32> = None;
        let mut signal: Option<String> = None;
        let mut truncated = false;

        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    append_bounded(&mut stdout_buf, &data, cap, &mut truncated);
                }
                ChannelMsg::ExtendedData { data, ext: 1 } => {
                    append_bounded(&mut stderr_buf, &data, cap, &mut truncated);
                }
                ChannelMsg::ExitStatus { exit_status } => {
                    exit_code = Some(exit_status);
                }
                ChannelMsg::ExitSignal { signal_name, .. } => {
                    signal = Some(format!("{signal_name:?}"));
                }
                ChannelMsg::Close => break,
                _ => {}
            }
        }

        let _ = channel.close().await;
        Ok::<SshExecResult, ConnError>(SshExecResult {
            stdout: String::from_utf8_lossy(&stdout_buf).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_buf).into_owned(),
            exit_code,
            signal,
            truncated,
            duration_ms: duration_to_ms(started.elapsed()),
        })
    };

    match tokio::time::timeout(timeout, run).await {
        Ok(res) => res,
        Err(_) => Err(ConnError::Timeout {
            operation: "ssh_exec",
            timeout_ms: duration_to_ms(timeout),
        }),
    }
}

/// 在已建立的 SSH 会话上读取单机日志尾部并可选过滤关键字。
pub(crate) async fn tail_log_on_session(
    session: &SshClientSession,
    request: &SshTailLogRequest,
    default_timeout: Duration,
) -> Result<SshTailLogResult, ConnError> {
    let lines_n = request.lines.unwrap_or(DEFAULT_TAIL_LOG_LINES);
    let has_grep = request.grep.as_deref().is_some_and(|s| !s.is_empty());
    let cmd = build_tail_log_command(&request.path, lines_n, request.grep.as_deref())?;
    let timeout = request.timeout.unwrap_or(default_timeout);
    let max_bytes = request.max_bytes.unwrap_or(DEFAULT_SSH_EXEC_MAX_BYTES);

    let exec_res = exec_command_on_session(session, &cmd, timeout, max_bytes).await?;

    // `grep` 未匹配任何行时退出码为 1 且 stderr 为空，属于正常空结果而非故障。
    if let Some(code) = exec_res.exit_code
        && code != 0
    {
        let grep_no_match = has_grep && code == 1 && exec_res.stderr.trim().is_empty();
        if !grep_no_match {
            let err_msg = if exec_res.stderr.trim().is_empty() {
                format!("读取日志失败，退出码 {code}")
            } else {
                sanitize_message(exec_res.stderr.trim(), &[])
            };
            return Err(ConnError::SshChannelFailed { detail: err_msg });
        }
    }

    let lines: Vec<String> = exec_res.stdout.lines().map(str::to_owned).collect();
    Ok(SshTailLogResult {
        path: request.path.clone(),
        lines,
        raw_output: exec_res.stdout,
        truncated: exec_res.truncated,
        duration_ms: exec_res.duration_ms,
    })
}

fn append_bounded(buf: &mut Vec<u8>, chunk: &[u8], cap: usize, truncated: &mut bool) {
    if buf.len() >= cap {
        if !chunk.is_empty() {
            *truncated = true;
        }
        return;
    }
    let remaining = cap - buf.len();
    if chunk.len() > remaining {
        buf.extend_from_slice(&chunk[..remaining]);
        *truncated = true;
    } else {
        buf.extend_from_slice(chunk);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tail_log_command_safely_escapes_shell_injection_attempts() {
        let cmd = build_tail_log_command(
            "/var/log/app's; rm -rf / $(id).log",
            50,
            Some("ERR'OR; whoami"),
        )
        .unwrap();
        assert_eq!(
            cmd,
            "tail -n 50 -- '/var/log/app'\\''s; rm -rf / $(id).log' | grep -F -- 'ERR'\\''OR; whoami'"
        );

        assert!(build_tail_log_command("", 10, None).is_err());
        assert!(build_tail_log_command("/var/log/a\nb", 10, None).is_err());
        assert!(build_tail_log_command("/var/log/a", 0, None).is_err());
        assert!(build_tail_log_command("/var/log/a", 10, Some("x\ny")).is_err());
    }
}
