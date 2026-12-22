//! 托管 SSH 本地端口转发 [`TunnelHandle`] 与 DB-over-SSH 环回隧道 [`DbTunnelHandle`]。
//!
//! 安全约束（ADR-002 §2.1）：
//! - 本地转发默认**强制仅绑定 `127.0.0.1`**，禁止默认 `0.0.0.0` 或任意非环回地址（除非调用方显式置 `allow_non_loopback = true`）；
//! - `stop()` 与 `Drop` 均确定性中止监听任务与全部子连接转发任务，立即释放本地端口并断开底层 SSH 会话。

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use opskeel_core::Uuid;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::{AbortHandle, JoinHandle};

use crate::error::{ConnError, sanitize_message};
use crate::ssh::auth::SshClientSession;
use crate::types::DbEndpointOverride;

/// 单条入站转发连接向远端打开 `direct-tcpip` 通道的超时上限。
const DIRECT_TCPIP_OPEN_TIMEOUT: Duration = Duration::from_secs(10);

async fn wait_session_disconnected(disconnect_rx: &mut watch::Receiver<bool>) {
    loop {
        if *disconnect_rx.borrow() {
            return;
        }
        if disconnect_rx.changed().await.is_err() {
            return;
        }
    }
}

/// 本地端口转发规格（`ssh -L` 语义）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalForwardSpec {
    /// 本地绑定主机；`None` 默认强制 `"127.0.0.1"`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_host: Option<String>,
    /// 本地监听端口（`0` 表示由操作系统分配临时端口）。
    pub local_port: u16,
    /// 远端目标主机（从 SSH 服务端视角可达的地址）。
    pub remote_host: String,
    /// 远端目标端口。
    pub remote_port: u16,
    /// 是否显式允许绑定非环回地址（默认 `false`，安全红线禁止默认 `0.0.0.0`）。
    #[serde(default)]
    pub allow_non_loopback: bool,
}

impl LocalForwardSpec {
    /// 构造默认仅绑定 `127.0.0.1` 的本地端口转发规格。
    pub fn loopback(local_port: u16, remote_host: impl Into<String>, remote_port: u16) -> Self {
        Self {
            bind_host: Some("127.0.0.1".into()),
            local_port,
            remote_host: remote_host.into(),
            remote_port,
            allow_non_loopback: false,
        }
    }
}

/// 校验并解析本地监听绑定地址：默认强制 `127.0.0.1`，拒绝非环回地址（含 `0.0.0.0`、`::`）除非显式开启。
pub fn resolve_tunnel_bind_addr(spec: &LocalForwardSpec) -> Result<SocketAddr, ConnError> {
    if spec.remote_host.trim().is_empty() {
        return Err(ConnError::InvalidInput {
            detail: "远端目标主机 remote_host 不能为空".into(),
        });
    }
    if spec.remote_port == 0 {
        return Err(ConnError::InvalidInput {
            detail: "远端目标端口 remote_port 必须大于 0".into(),
        });
    }

    let raw_bind = spec
        .bind_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("127.0.0.1");

    let ip: IpAddr = if raw_bind.eq_ignore_ascii_case("localhost") {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        raw_bind
            .parse::<IpAddr>()
            .map_err(|_| ConnError::TunnelBindRejected {
                addr: raw_bind.to_owned(),
                reason: "本地绑定地址必须是合法 IP（默认推荐 127.0.0.1）".into(),
            })?
    };

    if !ip.is_loopback() && !spec.allow_non_loopback {
        return Err(ConnError::TunnelBindRejected {
            addr: raw_bind.to_owned(),
            reason:
                "默认仅允许绑定本机环回地址（127.0.0.1 / ::1），禁止默认绑定 0.0.0.0 或非环回网卡"
                    .into(),
        });
    }

    Ok(SocketAddr::new(ip, spec.local_port))
}

/// 托管本地端口转发句柄（支持确定性 `stop()` 与 `Drop` 端口回收）。
pub struct TunnelHandle {
    tunnel_id: Uuid,
    local_addr: SocketAddr,
    remote_host: String,
    remote_port: u16,
    active: Arc<AtomicBool>,
    stop_tx: Option<watch::Sender<bool>>,
    accept_task: Option<JoinHandle<()>>,
    child_aborts: Arc<StdMutex<Vec<AbortHandle>>>,
    session: Arc<SshClientSession>,
}

impl fmt::Debug for TunnelHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelHandle")
            .field("tunnel_id", &self.tunnel_id)
            .field("local_addr", &self.local_addr)
            .field("remote_host", &self.remote_host)
            .field("remote_port", &self.remote_port)
            .field("active", &self.is_active())
            .finish()
    }
}

impl TunnelHandle {
    pub(crate) async fn start(
        session: SshClientSession,
        spec: &LocalForwardSpec,
    ) -> Result<Self, ConnError> {
        let bind_addr = match resolve_tunnel_bind_addr(spec) {
            Ok(addr) => addr,
            Err(err) => {
                session.disconnect().await;
                return Err(err);
            }
        };

        let listener = match TcpListener::bind(bind_addr).await {
            Ok(l) => l,
            Err(err) => {
                session.disconnect().await;
                return Err(ConnError::TunnelBindRejected {
                    addr: bind_addr.to_string(),
                    reason: sanitize_message(&err.to_string(), &[]),
                });
            }
        };

        let local_addr = listener
            .local_addr()
            .map_err(|e| ConnError::SshChannelFailed {
                detail: sanitize_message(&e.to_string(), &[]),
            })?;

        let session = Arc::new(session);
        let active = Arc::new(AtomicBool::new(true));
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let child_aborts: Arc<StdMutex<Vec<AbortHandle>>> = Arc::new(StdMutex::new(Vec::new()));

        let remote_host = spec.remote_host.trim().to_owned();
        let remote_port = spec.remote_port;

        let task_session = Arc::clone(&session);
        let mut disconnect_rx = session.subscribe_disconnect();
        let task_active = Arc::clone(&active);
        let task_aborts = Arc::clone(&child_aborts);
        let task_remote_host = remote_host.clone();

        let accept_task = tokio::spawn(async move {
            loop {
                if task_session.is_closed() {
                    break;
                }
                tokio::select! {
                    biased;
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    () = wait_session_disconnected(&mut disconnect_rx) => {
                        // 远端 SSH 或任一 ProxyJump 跳板断线时，无需等待新入站连接，立即回收本地监听端口。
                        break;
                    }
                    accepted = listener.accept() => {
                        let Ok((mut tcp_stream, peer_addr)) = accepted else {
                            break;
                        };
                        let _ = tcp_stream.set_nodelay(true);
                        let sess = Arc::clone(&task_session);
                        let r_host = task_remote_host.clone();
                        let child_handle = tokio::spawn(async move {
                            let open_res = tokio::time::timeout(
                                DIRECT_TCPIP_OPEN_TIMEOUT,
                                sess.handle().channel_open_direct_tcpip(
                                    r_host,
                                    u32::from(remote_port),
                                    peer_addr.ip().to_string(),
                                    u32::from(peer_addr.port()),
                                ),
                            )
                            .await;
                            let Ok(Ok(channel)) = open_res else {
                                return;
                            };
                            let mut ssh_stream = channel.into_stream();
                            let _ = tokio::io::copy_bidirectional(&mut tcp_stream, &mut ssh_stream).await;
                        });
                        if let Ok(mut guard) = task_aborts.lock() {
                            guard.retain(|h| !h.is_finished());
                            guard.push(child_handle.abort_handle());
                        }
                    }
                }
            }

            // 退出循环时显式丢弃监听器并立即中止全部子转发任务，确保端口确定性回收。
            drop(listener);
            if let Ok(mut guard) = task_aborts.lock() {
                for abort_h in guard.drain(..) {
                    abort_h.abort();
                }
            }
            task_active.store(false, Ordering::SeqCst);
        });

        Ok(Self {
            tunnel_id: Uuid::now_v7(),
            local_addr,
            remote_host,
            remote_port,
            active,
            stop_tx: Some(stop_tx),
            accept_task: Some(accept_task),
            child_aborts,
            session,
        })
    }

    /// 隧道唯一 ID（UUID v7）。
    pub fn tunnel_id(&self) -> Uuid {
        self.tunnel_id
    }

    /// 实际绑定的本地监听地址（默认为 `127.0.0.1:<port>`）。
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// 实际绑定的本地端口。
    pub fn local_port(&self) -> u16 {
        self.local_addr.port()
    }

    /// 远端目标主机。
    pub fn remote_host(&self) -> &str {
        &self.remote_host
    }

    /// 远端目标端口。
    pub fn remote_port(&self) -> u16 {
        self.remote_port
    }

    /// 隧道当前是否仍处于活跃监听状态。
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed) && !self.session.is_closed()
    }

    /// 确定性关闭隧道：停止监听、中止全部活动转发连接、等待端口完全释放并断开底层 SSH 会话。
    pub async fn stop(&mut self) {
        self.active.store(false, Ordering::SeqCst);
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(true);
        }
        if let Ok(mut guard) = self.child_aborts.lock() {
            for abort_h in guard.drain(..) {
                abort_h.abort();
            }
        }
        if let Some(handle) = self.accept_task.take() {
            let abort_h = handle.abort_handle();
            if tokio::time::timeout(Duration::from_millis(500), handle)
                .await
                .is_err()
            {
                abort_h.abort();
            }
        }
        self.session.disconnect().await;
    }
}

impl Drop for TunnelHandle {
    fn drop(&mut self) {
        self.active.store(false, Ordering::SeqCst);
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(true);
        }
        if let Ok(mut guard) = self.child_aborts.lock() {
            for abort_h in guard.drain(..) {
                abort_h.abort();
            }
        }
        if let Some(handle) = self.accept_task.take() {
            handle.abort();
        }
        let session = Arc::clone(&self.session);
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                session.disconnect().await;
            });
        }
    }
}

/// 专用于 DB-over-SSH / Redis-over-SSH 的本地临时环回转发隧道句柄（严格绑定 `127.0.0.1:0`）。
#[derive(Debug)]
pub struct DbTunnelHandle {
    inner: TunnelHandle,
}

impl DbTunnelHandle {
    pub(crate) async fn start(
        session: SshClientSession,
        remote_db_host: &str,
        remote_db_port: u16,
    ) -> Result<Self, ConnError> {
        let spec = LocalForwardSpec::loopback(0, remote_db_host, remote_db_port);
        let inner = TunnelHandle::start(session, &spec).await?;
        Ok(Self { inner })
    }

    /// 隧道 ID。
    pub fn tunnel_id(&self) -> Uuid {
        self.inner.tunnel_id()
    }

    /// 本地监听地址（始终为 `127.0.0.1:<ephemeral_port>`）。
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr()
    }

    /// 本地监听端口。
    pub fn local_port(&self) -> u16 {
        self.inner.local_port()
    }

    /// 远端数据库主机。
    pub fn remote_host(&self) -> &str {
        self.inner.remote_host()
    }

    /// 远端数据库端口。
    pub fn remote_port(&self) -> u16 {
        self.inner.remote_port()
    }

    /// 生成供 `DbConnectionManager` / `RedisConnectionManager` 使用的本地环回端点覆写。
    pub fn endpoint_override(&self) -> DbEndpointOverride {
        DbEndpointOverride::loopback(self.inner.local_port())
    }

    /// 隧道是否处于活跃状态。
    pub fn is_active(&self) -> bool {
        self.inner.is_active()
    }

    /// 显式关闭隧道并确定性释放端口。
    pub async fn stop(&mut self) {
        self.inner.stop().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_bind_defaults_to_loopback_and_rejects_wildcard() {
        let default_spec = LocalForwardSpec {
            bind_host: None,
            local_port: 0,
            remote_host: "10.0.0.5".into(),
            remote_port: 3306,
            allow_non_loopback: false,
        };
        let addr = resolve_tunnel_bind_addr(&default_spec).unwrap();
        assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));

        for forbidden in ["0.0.0.0", "::", "192.168.1.10"] {
            let bad = LocalForwardSpec {
                bind_host: Some(forbidden.into()),
                local_port: 0,
                remote_host: "10.0.0.5".into(),
                remote_port: 3306,
                allow_non_loopback: false,
            };
            assert!(
                matches!(
                    resolve_tunnel_bind_addr(&bad),
                    Err(ConnError::TunnelBindRejected { .. })
                ),
                "默认策略应拒绝绑定非环回地址 {forbidden}"
            );
        }

        // 显式开启 allow_non_loopback 时允许指定地址。
        let explicit = LocalForwardSpec {
            bind_host: Some("0.0.0.0".into()),
            local_port: 15432,
            remote_host: "10.0.0.5".into(),
            remote_port: 5432,
            allow_non_loopback: true,
        };
        assert_eq!(
            resolve_tunnel_bind_addr(&explicit).unwrap(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 15432)
        );
    }
}
