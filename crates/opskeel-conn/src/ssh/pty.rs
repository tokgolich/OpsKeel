//! 交互式 SSH 伪终端通道 [`PtyChannel`]（ADR-002 §2.2）。
//!
//! 职责：
//! - 打开带终端尺寸（`cols`, `rows`）与 `TERM` 类型的远程 PTY Shell 通道；
//! - 提供非阻塞并发友好的双向字节流接口：`write_input`、`recv_output` / `recv_event`、`resize`、`close`；
//! - 关闭或 `Drop` 时确定性关闭通道并断开底层 SSH 会话链，不遗留僵尸连接。

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use opskeel_core::{ConnectionRef, Uuid};
use russh::client::Msg as ClientMsg;
use russh::{ChannelMsg, ChannelReadHalf, ChannelWriteHalf};
use tokio::sync::Mutex;

use crate::error::{ConnError, duration_to_ms, sanitize_message};
use crate::ssh::auth::{SshClientSession, SshConnectOptions};

/// 打开交互式 PTY 会话的配置参数。
#[derive(Debug, Clone)]
pub struct PtyOpenOptions {
    /// 终端列数（必须 > 0，默认 80）。
    pub cols: u32,
    /// 终端行数（必须 > 0，默认 24）。
    pub rows: u32,
    /// `TERM` 终端类型（默认 `"xterm-256color"`）。
    pub term: String,
    /// 建立通道与请求 PTY/Shell 的超时（默认使用管理器配置）。
    pub open_timeout: Option<Duration>,
    /// 底层 SSH 连接与认证选项（主机密钥策略、MFA 回调等）。
    pub connect: SshConnectOptions,
}

impl PtyOpenOptions {
    /// 以指定终端尺寸与默认 `xterm-256color` 构造 PTY 打开选项。
    pub fn new(cols: u32, rows: u32) -> Self {
        Self {
            cols,
            rows,
            term: "xterm-256color".into(),
            open_timeout: None,
            connect: SshConnectOptions::default(),
        }
    }
}

impl Default for PtyOpenOptions {
    fn default() -> Self {
        Self::new(80, 24)
    }
}

/// PTY 通道读侧事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PtyEvent {
    /// 终端输出字节块。
    Output(Vec<u8>),
    /// 扩展数据块（如 stderr，ext = 1）。
    ExtendedData {
        /// SSH 扩展数据类型码。
        ext: u32,
        /// 字节数据。
        data: Vec<u8>,
    },
    /// 远端 Shell 退出码。
    ExitStatus(u32),
    /// 远端通道 EOF 或已关闭。
    Closed,
}

/// 交互式 SSH PTY 双向通道句柄。
pub struct PtyChannel {
    session_id: Uuid,
    connection_ref: ConnectionRef,
    write_half: ChannelWriteHalf<ClientMsg>,
    read_half: Mutex<ChannelReadHalf>,
    closed: AtomicBool,
    session: Arc<Mutex<Option<SshClientSession>>>,
}

impl fmt::Debug for PtyChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PtyChannel")
            .field("session_id", &self.session_id)
            .field("connection_ref", &self.connection_ref)
            .field("closed", &self.closed.load(Ordering::Relaxed))
            .finish()
    }
}

impl PtyChannel {
    pub(crate) async fn open_on_session(
        connection_ref: ConnectionRef,
        session: SshClientSession,
        options: &PtyOpenOptions,
        default_timeout: Duration,
    ) -> Result<Self, ConnError> {
        if options.cols == 0 || options.rows == 0 {
            session.disconnect().await;
            return Err(ConnError::InvalidInput {
                detail: "PTY 尺寸 cols 与 rows 必须均大于 0".into(),
            });
        }
        let timeout = options.open_timeout.unwrap_or(default_timeout);
        if timeout.is_zero() {
            session.disconnect().await;
            return Err(ConnError::InvalidInput {
                detail: "timeout 必须大于 0".into(),
            });
        }

        let open_res = tokio::time::timeout(timeout, async {
            let channel = session.handle().channel_open_session().await.map_err(|e| {
                ConnError::SshChannelFailed {
                    detail: sanitize_message(&e.to_string(), &[]),
                }
            })?;

            channel
                .request_pty(true, &options.term, options.cols, options.rows, 0, 0, &[])
                .await
                .map_err(|e| ConnError::SshChannelFailed {
                    detail: sanitize_message(&e.to_string(), &[]),
                })?;

            channel
                .request_shell(true)
                .await
                .map_err(|e| ConnError::SshChannelFailed {
                    detail: sanitize_message(&e.to_string(), &[]),
                })?;

            Ok::<_, ConnError>(channel)
        })
        .await;

        let channel = match open_res {
            Ok(Ok(ch)) => ch,
            Ok(Err(err)) => {
                session.disconnect().await;
                return Err(err);
            }
            Err(_) => {
                session.disconnect().await;
                return Err(ConnError::Timeout {
                    operation: "open_pty",
                    timeout_ms: duration_to_ms(timeout),
                });
            }
        };

        let (read_half, write_half) = channel.split();
        Ok(Self {
            session_id: Uuid::now_v7(),
            connection_ref,
            write_half,
            read_half: Mutex::new(read_half),
            closed: AtomicBool::new(false),
            session: Arc::new(Mutex::new(Some(session))),
        })
    }

    /// 会话 ID（UUID v7）。
    pub fn session_id(&self) -> Uuid {
        self.session_id
    }

    /// 关联的连接引用。
    pub fn connection_ref(&self) -> ConnectionRef {
        self.connection_ref
    }

    /// 通道是否已关闭。
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    /// 向远端 PTY 写入输入字节流。
    pub async fn write_input(&self, data: &[u8]) -> Result<(), ConnError> {
        if self.is_closed() {
            return Err(ConnError::SessionClosed {
                detail: "PTY 通道已关闭".into(),
            });
        }
        if data.is_empty() {
            return Ok(());
        }
        self.write_half
            .data_bytes(data.to_vec())
            .await
            .map_err(|e| ConnError::SshChannelFailed {
                detail: sanitize_message(&e.to_string(), &[]),
            })
    }

    /// 接收下一条 PTY 事件（输出、扩展输出、退出码或关闭）。
    pub async fn recv_event(&self) -> Result<PtyEvent, ConnError> {
        let mut reader = self.read_half.lock().await;
        loop {
            match reader.wait().await {
                Some(ChannelMsg::Data { data }) => return Ok(PtyEvent::Output(data.to_vec())),
                Some(ChannelMsg::ExtendedData { data, ext }) => {
                    return Ok(PtyEvent::ExtendedData {
                        ext,
                        data: data.to_vec(),
                    });
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => {
                    return Ok(PtyEvent::ExitStatus(exit_status));
                }
                Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                    self.closed.store(true, Ordering::Relaxed);
                    return Ok(PtyEvent::Closed);
                }
                Some(_) => {
                    // 忽略 Success / WindowAdjusted 等控制消息，继续等待实际数据或关闭事件。
                }
            }
        }
    }

    /// 接收下一块终端输出字节（收到 EOF/Close 时返回 `Ok(None)`）。
    pub async fn recv_output(&self) -> Result<Option<Vec<u8>>, ConnError> {
        loop {
            match self.recv_event().await? {
                PtyEvent::Output(bytes) | PtyEvent::ExtendedData { data: bytes, .. } => {
                    return Ok(Some(bytes));
                }
                PtyEvent::ExitStatus(_) => continue,
                PtyEvent::Closed => return Ok(None),
            }
        }
    }

    /// 调整远端 PTY 终端窗口尺寸。
    pub async fn resize(&self, cols: u32, rows: u32) -> Result<(), ConnError> {
        if self.is_closed() {
            return Err(ConnError::SessionClosed {
                detail: "PTY 通道已关闭，无法调整尺寸".into(),
            });
        }
        if cols == 0 || rows == 0 {
            return Err(ConnError::InvalidInput {
                detail: "PTY 尺寸 cols 与 rows 必须均大于 0".into(),
            });
        }
        self.write_half
            .window_change(cols, rows, 0, 0)
            .await
            .map_err(|e| ConnError::SshChannelFailed {
                detail: sanitize_message(&e.to_string(), &[]),
            })
    }

    /// 显式关闭 PTY 通道并断开底层 SSH 会话（幂等）。
    pub async fn close(&self) -> Result<(), ConnError> {
        if !self.closed.swap(true, Ordering::SeqCst) {
            let _ = self.write_half.eof().await;
            let _ = self.write_half.close().await;
            let session = { self.session.lock().await.take() };
            if let Some(sess) = session {
                sess.disconnect().await;
            }
        }
        Ok(())
    }
}

impl Drop for PtyChannel {
    fn drop(&mut self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            let session_arc = Arc::clone(&self.session);
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let sess = session_arc.lock().await.take();
                    if let Some(s) = sess {
                        s.disconnect().await;
                    }
                });
            }
        }
    }
}
