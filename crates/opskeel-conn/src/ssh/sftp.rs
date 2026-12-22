//! 基于 `russh-sftp 4.0.0` 的受控 SFTP 客户端原语（`sftp_list`、`sftp_read`、`sftp_write`）。
//!
//! 安全约束：
//! - `sftp_read` 强制分块读取并在 `max_bytes + 1` 处早停截断，防止超大文件耗尽客户端内存；
//! - 所有 SFTP 错误均经 [`sanitize_message`] 脱敏清洗。

use std::time::{Duration, Instant};

use opskeel_core::{FileEntry, FileKind};
use russh_sftp::client::{Config as SftpClientConfig, SftpSession};
use russh_sftp::protocol::{FileType as SftpFileType, OpenFlags};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::error::{ConnError, duration_to_ms, sanitize_message};
use crate::ssh::auth::SshClientSession;

/// `sftp_read` 默认读取字节上限（1 MiB）。
pub const DEFAULT_SFTP_READ_MAX_BYTES: usize = 1024 * 1024;

/// `sftp_read` 硬读取字节上限（16 MiB）。
pub const HARD_MAX_SFTP_READ_BYTES: usize = 16 * 1024 * 1024;

/// 单个 SFTP 目录条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SftpEntry {
    /// 文件或目录名。
    pub name: String,
    /// 拼接后的远端路径。
    pub path: String,
    /// 文件类型（与 `opskeel-core` [`FileKind`] 对齐）。
    pub kind: FileKind,
    /// 文件大小（字节，目录或服务端未返回时为 `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// POSIX 权限位（若服务端返回）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<u32>,
    /// 修改时间（Unix 秒，若服务端返回）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_unix: Option<u32>,
}

impl SftpEntry {
    /// 转换为 `opskeel-core` 的 [`FileEntry`]（供 `opskeel-caps` 组装 `OutputBody::FileList`）。
    pub fn into_file_entry(self) -> FileEntry {
        FileEntry {
            path: self.path,
            kind: self.kind,
            size: self.size,
        }
    }
}

/// `sftp_list` 返回结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SftpListResult {
    /// 目标目录路径。
    pub path: String,
    /// 按名称排序后的目录条目列表。
    pub entries: Vec<SftpEntry>,
    /// 执行耗时（毫秒）。
    pub duration_ms: u64,
}

/// `sftp_read` 返回结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SftpReadResult {
    /// 目标文件路径。
    pub path: String,
    /// 实际读入的原始字节（长度不超过生效的 `max_bytes`）。
    pub content: Vec<u8>,
    /// 实际读取字节数。
    pub bytes_read: usize,
    /// 是否因超过 `max_bytes` 触发早停截断。
    pub truncated: bool,
    /// 远端文件声明总大小（若 `fstat` 可用）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_size: Option<u64>,
    /// 执行耗时（毫秒）。
    pub duration_ms: u64,
}

impl SftpReadResult {
    /// 将读取到的字节以 UTF-8 容错方式转为文本。
    pub fn content_utf8_lossy(&self) -> String {
        String::from_utf8_lossy(&self.content).into_owned()
    }
}

/// `sftp_write` 返回结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SftpWriteResult {
    /// 目标文件路径。
    pub path: String,
    /// 实际写入的字节数。
    pub bytes_written: usize,
    /// 执行耗时（毫秒）。
    pub duration_ms: u64,
}

async fn open_sftp_session(
    session: &SshClientSession,
    timeout: Duration,
) -> Result<SftpSession, ConnError> {
    let channel =
        session
            .handle()
            .channel_open_session()
            .await
            .map_err(|e| ConnError::SftpFailed {
                detail: sanitize_message(&e.to_string(), &[]),
            })?;

    channel
        .request_subsystem(true, "sftp")
        .await
        .map_err(|e| ConnError::SftpFailed {
            detail: sanitize_message(&e.to_string(), &[]),
        })?;

    let cfg = SftpClientConfig {
        request_timeout_secs: timeout.as_secs().max(1),
        ..Default::default()
    };

    SftpSession::new_with_config(channel.into_stream(), cfg)
        .await
        .map_err(|e| ConnError::SftpFailed {
            detail: sanitize_message(&e.to_string(), &[]),
        })
}

/// 列出远端目录内容。
pub(crate) async fn sftp_list_on_session(
    session: &SshClientSession,
    path: &str,
    timeout: Duration,
) -> Result<SftpListResult, ConnError> {
    let trimmed = validate_sftp_path(path)?;
    if timeout.is_zero() {
        return Err(ConnError::InvalidInput {
            detail: "timeout 必须大于 0".into(),
        });
    }
    let started = Instant::now();

    let run = async {
        let sftp = open_sftp_session(session, timeout).await?;
        let read_dir = sftp
            .read_dir(trimmed)
            .await
            .map_err(|e| ConnError::SftpFailed {
                detail: sanitize_message(&e.to_string(), &[]),
            })?;

        let mut entries: Vec<SftpEntry> = read_dir
            .map(|entry| {
                let meta = entry.metadata();
                let kind = match entry.file_type() {
                    SftpFileType::File => FileKind::File,
                    SftpFileType::Dir => FileKind::Dir,
                    SftpFileType::Symlink => FileKind::Symlink,
                    SftpFileType::Other => FileKind::Other,
                };
                SftpEntry {
                    name: entry.file_name(),
                    path: entry.path(),
                    kind,
                    size: meta.size,
                    permissions: meta.permissions,
                    modified_unix: meta.mtime,
                }
            })
            .collect();
        entries.sort_by(|a, b| a.name.cmp(&b.name));

        let _ = sftp.close().await;
        Ok::<SftpListResult, ConnError>(SftpListResult {
            path: trimmed.to_owned(),
            entries,
            duration_ms: duration_to_ms(started.elapsed()),
        })
    };

    match tokio::time::timeout(timeout, run).await {
        Ok(res) => res,
        Err(_) => Err(ConnError::Timeout {
            operation: "sftp_list",
            timeout_ms: duration_to_ms(timeout),
        }),
    }
}

/// 读取远端文件内容（严格受 `max_bytes` 字节上限约束，超出立即早停并标 `truncated = true`）。
pub(crate) async fn sftp_read_on_session(
    session: &SshClientSession,
    path: &str,
    max_bytes: usize,
    timeout: Duration,
) -> Result<SftpReadResult, ConnError> {
    let trimmed = validate_sftp_path(path)?;
    if max_bytes == 0 {
        return Err(ConnError::InvalidInput {
            detail: "max_bytes 必须大于 0".into(),
        });
    }
    if timeout.is_zero() {
        return Err(ConnError::InvalidInput {
            detail: "timeout 必须大于 0".into(),
        });
    }
    let cap = max_bytes.min(HARD_MAX_SFTP_READ_BYTES);
    let started = Instant::now();

    let run = async {
        let sftp = open_sftp_session(session, timeout).await?;
        let mut file = sftp
            .open(trimmed)
            .await
            .map_err(|e| ConnError::SftpFailed {
                detail: sanitize_message(&e.to_string(), &[]),
            })?;
        let total_size = file.metadata().await.ok().and_then(|m| m.size);

        let mut content = Vec::with_capacity(cap.min(64 * 1024));
        let mut chunk = vec![0u8; 32 * 1024];
        let mut truncated = false;

        loop {
            let read_n = file
                .read(&mut chunk)
                .await
                .map_err(|e| ConnError::SftpFailed {
                    detail: sanitize_message(&e.to_string(), &[]),
                })?;
            if read_n == 0 {
                break;
            }
            if content.len().saturating_add(read_n) > cap {
                let take = cap.saturating_sub(content.len());
                content.extend_from_slice(&chunk[..take]);
                truncated = true;
                break;
            }
            content.extend_from_slice(&chunk[..read_n]);
        }

        let _ = file.shutdown().await;
        let _ = sftp.close().await;

        let bytes_read = content.len();
        Ok::<SftpReadResult, ConnError>(SftpReadResult {
            path: trimmed.to_owned(),
            content,
            bytes_read,
            truncated,
            total_size,
            duration_ms: duration_to_ms(started.elapsed()),
        })
    };

    match tokio::time::timeout(timeout, run).await {
        Ok(res) => res,
        Err(_) => Err(ConnError::Timeout {
            operation: "sftp_read",
            timeout_ms: duration_to_ms(timeout),
        }),
    }
}

/// 写入远端文件（不存在则创建、存在则截断覆写）。
pub(crate) async fn sftp_write_on_session(
    session: &SshClientSession,
    path: &str,
    content: &[u8],
    timeout: Duration,
) -> Result<SftpWriteResult, ConnError> {
    let trimmed = validate_sftp_path(path)?;
    if timeout.is_zero() {
        return Err(ConnError::InvalidInput {
            detail: "timeout 必须大于 0".into(),
        });
    }
    let started = Instant::now();

    let run = async {
        let sftp = open_sftp_session(session, timeout).await?;
        let mut file = sftp
            .open_with_flags(
                trimmed,
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
            )
            .await
            .map_err(|e| ConnError::SftpFailed {
                detail: sanitize_message(&e.to_string(), &[]),
            })?;

        file.write_all(content)
            .await
            .map_err(|e| ConnError::SftpFailed {
                detail: sanitize_message(&e.to_string(), &[]),
            })?;
        file.flush().await.map_err(|e| ConnError::SftpFailed {
            detail: sanitize_message(&e.to_string(), &[]),
        })?;
        let _ = file.shutdown().await;
        let _ = sftp.close().await;

        Ok::<SftpWriteResult, ConnError>(SftpWriteResult {
            path: trimmed.to_owned(),
            bytes_written: content.len(),
            duration_ms: duration_to_ms(started.elapsed()),
        })
    };

    match tokio::time::timeout(timeout, run).await {
        Ok(res) => res,
        Err(_) => Err(ConnError::Timeout {
            operation: "sftp_write",
            timeout_ms: duration_to_ms(timeout),
        }),
    }
}

fn validate_sftp_path(path: &str) -> Result<&str, ConnError> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(ConnError::InvalidInput {
            detail: "SFTP 路径不能为空".into(),
        });
    }
    if trimmed.contains('\0') {
        return Err(ConnError::InvalidInput {
            detail: "SFTP 路径不得包含空字节".into(),
        });
    }
    Ok(trimmed)
}
