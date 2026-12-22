//! SSH 建连、认证状态机（密码/私钥/`ssh-agent`/`keyboard-interactive` MFA）与 `ProxyJump` 多级跳板链路。
//!
//! 安全约束（契约 §11、ADR-002 §2.3）：
//! - 每个跳板与目标主机均独立执行 [`HostKeyPolicy`] 主机密钥严格校验；
//! - 凭据仅在建连瞬时经 [`VaultBridge::resolve_for_connect`] 解析，认证结束或失败后立即丢弃明文，
//!   并将全部底层错误经 [`sanitize_message`] 清洗（含密码、私钥口令与 MFA 一次性响应）；
//! - `ssh-agent` 同时兼容 Unix（`SSH_AUTH_SOCK`）与 Windows（OpenSSH Named Pipe / Pageant），零 `unsafe`。

use std::collections::HashSet;
use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use opskeel_core::{ConnectionRef, Uuid};
use opskeel_vault::{ConnectionKind, ConnectionRecord, ResolvedConnection, SecretString};
use russh::client::{self, AuthResult, DisconnectReason, KeyboardInteractiveAuthResponse};
use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::AgentClient;
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate, load_secret_key};
use russh::{Disconnect, MethodKind, MethodSet};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::error::{ConnError, duration_to_ms, sanitize_message};
use crate::ssh::known_hosts::{HostKeyPolicy, verify_host_key};
use crate::vault_bridge::VaultBridge;

/// `ProxyJump` 最大跳板级数（防止循环配置导致无限递归建连）。
pub const MAX_PROXY_JUMP_HOPS: usize = 8;

/// 单条 `keyboard-interactive` / MFA 质询提示。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshAuthPrompt {
    /// 服务端提示文本（如 `"Verification code:"`、`"(OTP) Token:"`）。
    pub prompt: String,
    /// 终端是否允许回显用户输入。
    pub echo: bool,
}

/// 一次完整的 `keyboard-interactive` / MFA 质询上下文（供 GUI 或堡垒机登录回调响应）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshMfaChallenge {
    /// 目标主机名或 IP。
    pub host: String,
    /// 目标端口。
    pub port: u16,
    /// 登录用户名。
    pub username: String,
    /// 质询名称。
    pub name: String,
    /// 服务端下发的说明文本。
    pub instructions: String,
    /// 按顺序需要回答的提示项列表。
    pub prompts: Vec<SshAuthPrompt>,
}

/// `keyboard-interactive` / MFA / OTP 交互认证回调接口（兼容经堡垒机标准 SSH 网关登录）。
pub trait SshMfaCallback: Send + Sync {
    /// 根据服务端发来的质询返回与 `challenge.prompts` 一一对应的应答列表。
    fn respond<'a>(
        &'a self,
        challenge: SshMfaChallenge,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, ConnError>> + Send + 'a>>;
}

/// 单次 SSH 连接的可选运行参数（主机密钥策略、MFA 回调、agent 开关与超时覆写）。
#[derive(Clone)]
pub struct SshConnectOptions {
    /// 主机密钥校验策略（默认 [`HostKeyPolicy::Strict`]）。
    pub host_key_policy: HostKeyPolicy,
    /// 可选 `keyboard-interactive` / MFA 回调处理器。
    pub mfa_callback: Option<Arc<dyn SshMfaCallback>>,
    /// 是否允许尝试本机 `ssh-agent`（默认 `true`；若连接设置 `identities_only = true` 且配置了私钥文件则自动跳过）。
    pub enable_ssh_agent: bool,
    /// 可选建连超时覆写。
    pub connect_timeout: Option<Duration>,
}

impl Default for SshConnectOptions {
    fn default() -> Self {
        Self {
            host_key_policy: HostKeyPolicy::default(),
            mfa_callback: None,
            enable_ssh_agent: true,
            connect_timeout: None,
        }
    }
}

impl fmt::Debug for SshConnectOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshConnectOptions")
            .field("host_key_policy", &self.host_key_policy)
            .field("has_mfa_callback", &self.mfa_callback.is_some())
            .field("enable_ssh_agent", &self.enable_ssh_agent)
            .field("connect_timeout", &self.connect_timeout)
            .finish()
    }
}

/// `russh` 客户端事件处理器：专注执行 `known_hosts` 严格主机密钥校验并即时广播断线通知。
pub(crate) struct OpsKeelClientHandler {
    host: String,
    port: u16,
    policy: HostKeyPolicy,
    reject_error: Arc<StdMutex<Option<ConnError>>>,
    disconnect_tx: watch::Sender<bool>,
}

impl OpsKeelClientHandler {
    fn new(
        host: String,
        port: u16,
        policy: HostKeyPolicy,
        reject_error: Arc<StdMutex<Option<ConnError>>>,
        disconnect_tx: watch::Sender<bool>,
    ) -> Self {
        Self {
            host,
            port,
            policy,
            reject_error,
            disconnect_tx,
        }
    }
}

impl Drop for OpsKeelClientHandler {
    fn drop(&mut self) {
        // 兜底广播断线：即使底层传输异常中止未回调 `disconnected`，也能立即唤醒端口转发监听回收端口。
        let _ = self.disconnect_tx.send(true);
    }
}

impl client::Handler for OpsKeelClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let pubkey = server_public_key.public_key();
        match verify_host_key(&self.host, self.port, &pubkey, &self.policy) {
            Ok(()) => Ok(true),
            Err(err) => {
                if let Ok(mut guard) = self.reject_error.lock() {
                    *guard = Some(err);
                }
                Ok(false)
            }
        }
    }

    async fn disconnected(
        &mut self,
        reason: DisconnectReason<Self::Error>,
    ) -> Result<(), Self::Error> {
        let _ = self.disconnect_tx.send(true);
        match reason {
            DisconnectReason::ReceivedDisconnect(_) => Ok(()),
            DisconnectReason::Error(err) => Err(err),
        }
    }
}

/// 已完成认证的 SSH 客户端会话（含前置 `ProxyJump` 跳板句柄保活链与统一断线通知通道）。
pub(crate) struct SshClientSession {
    target: client::Handle<OpsKeelClientHandler>,
    jump_handles: Vec<client::Handle<OpsKeelClientHandler>>,
    disconnect_rx: watch::Receiver<bool>,
    host: String,
    port: u16,
}

impl fmt::Debug for SshClientSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshClientSession")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("jump_hops", &self.jump_handles.len())
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl SshClientSession {
    pub(crate) fn handle(&self) -> &client::Handle<OpsKeelClientHandler> {
        &self.target
    }

    pub(crate) fn is_closed(&self) -> bool {
        *self.disconnect_rx.borrow()
            || self.target.is_closed()
            || self.jump_handles.iter().any(client::Handle::is_closed)
    }

    /// 订阅整条 SSH 会话链（含目标与全部 `ProxyJump` 跳板）的断线通知。
    pub(crate) fn subscribe_disconnect(&self) -> watch::Receiver<bool> {
        self.disconnect_rx.clone()
    }

    pub(crate) async fn disconnect(&self) {
        let _ = self
            .target
            .disconnect(Disconnect::ByApplication, "closed", "en")
            .await;
        for hop in self.jump_handles.iter().rev() {
            let _ = hop
                .disconnect(Disconnect::ByApplication, "closed", "en")
                .await;
        }
    }
}

/// 单个解析后的 SSH 目标/跳板节点描述。
struct HopTarget {
    host: String,
    port: u16,
    username: String,
    identity_file: Option<String>,
    identities_only: bool,
    password: Option<SecretString>,
    ssh_passphrase: Option<SecretString>,
    token: Option<SecretString>,
}

impl HopTarget {
    fn from_resolved(resolved: ResolvedConnection, fallback_user: &str) -> Result<Self, ConnError> {
        let host = resolved
            .record
            .host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ConnError::InvalidConfig {
                detail: format!("SSH 连接 '{}' 缺少 host", resolved.record.name),
            })?
            .to_owned();
        let port = resolved.record.port.unwrap_or(22);
        let username = resolved
            .record
            .username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| fallback_user.to_owned());
        let identity_file = resolved
            .record
            .ssh_options
            .as_ref()
            .and_then(|o| o.identity_file.clone());
        let identities_only = resolved
            .record
            .ssh_options
            .as_ref()
            .and_then(|o| o.identities_only)
            .unwrap_or(false);

        Ok(Self {
            host,
            port,
            username,
            identity_file,
            identities_only,
            password: resolved.password,
            ssh_passphrase: resolved.ssh_passphrase,
            token: resolved.token,
        })
    }

    fn secret_slices(&self) -> Vec<&str> {
        let mut out = Vec::new();
        if let Some(p) = self.password.as_ref()
            && !p.is_empty()
        {
            out.push(p.expose_secret());
        }
        if let Some(p) = self.ssh_passphrase.as_ref()
            && !p.is_empty()
        {
            out.push(p.expose_secret());
        }
        if let Some(t) = self.token.as_ref()
            && !t.is_empty()
        {
            out.push(t.expose_secret());
        }
        out
    }
}

/// 解析出的单个 `ProxyJump` 条目（`[user@]host[:port]`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedJumpSpec {
    pub(crate) raw: String,
    pub(crate) username: Option<String>,
    pub(crate) host: String,
    pub(crate) port: Option<u16>,
}

/// 解析 OpenSSH `ProxyJump` 配置（支持逗号分隔多级跳板、IPv6 `[::1]:2222`、`none` 忽略）。
pub(crate) fn parse_proxy_jump_specs(raw: &str) -> Result<Vec<ParsedJumpSpec>, ConnError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    for segment in trimmed.split(',') {
        let item = segment.trim();
        if item.is_empty() || item.eq_ignore_ascii_case("none") {
            continue;
        }
        let (username, host_port) = match item.rsplit_once('@') {
            Some((u, hp)) if !u.trim().is_empty() => (Some(u.trim().to_owned()), hp.trim()),
            Some(_) => {
                return Err(ConnError::InvalidConfig {
                    detail: format!("ProxyJump 跳板项 '{item}' 用户名为空"),
                });
            }
            None => (None, item),
        };

        let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
            let Some((h, after_bracket)) = rest.split_once(']') else {
                return Err(ConnError::InvalidConfig {
                    detail: format!("ProxyJump 跳板项 '{item}' 缺少闭合 ']'"),
                });
            };
            let p = if after_bracket.is_empty() {
                None
            } else if let Some(p_str) = after_bracket.strip_prefix(':') {
                let parsed = p_str.parse::<u16>().map_err(|_| ConnError::InvalidConfig {
                    detail: format!("ProxyJump 跳板项 '{item}' 端口非法"),
                })?;
                if parsed == 0 {
                    return Err(ConnError::InvalidConfig {
                        detail: format!("ProxyJump 跳板项 '{item}' 端口不能为 0"),
                    });
                }
                Some(parsed)
            } else {
                return Err(ConnError::InvalidConfig {
                    detail: format!("ProxyJump 跳板项 '{item}' 格式非法"),
                });
            };
            (h.to_owned(), p)
        } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
            if h.contains(':') {
                // 裸 IPv6 地址（无端口）
                (host_port.to_owned(), None)
            } else {
                let parsed = p_str.parse::<u16>().map_err(|_| ConnError::InvalidConfig {
                    detail: format!("ProxyJump 跳板项 '{item}' 端口非法"),
                })?;
                if parsed == 0 {
                    return Err(ConnError::InvalidConfig {
                        detail: format!("ProxyJump 跳板项 '{item}' 端口不能为 0"),
                    });
                }
                (h.to_owned(), Some(parsed))
            }
        } else {
            (host_port.to_owned(), None)
        };

        if host.is_empty() {
            return Err(ConnError::InvalidConfig {
                detail: format!("ProxyJump 跳板项 '{item}' 缺少主机地址"),
            });
        }

        out.push(ParsedJumpSpec {
            raw: item.to_owned(),
            username,
            host,
            port,
        });
    }

    if out.len() > MAX_PROXY_JUMP_HOPS {
        return Err(ConnError::InvalidConfig {
            detail: format!(
                "ProxyJump 跳板级数（{}）超过安全上限（{MAX_PROXY_JUMP_HOPS}）",
                out.len()
            ),
        });
    }

    Ok(out)
}

/// 经由 `VaultBridge` 解析连接及可选 `ProxyJump` 多级跳板链并完成连接与认证。
pub(crate) async fn connect_ssh_session(
    vault: &Arc<dyn VaultBridge>,
    conn_ref: ConnectionRef,
    default_timeout: Duration,
    keepalive_interval: Option<Duration>,
    options: &SshConnectOptions,
) -> Result<SshClientSession, ConnError> {
    let connect_timeout = options.connect_timeout.unwrap_or(default_timeout);
    if connect_timeout.is_zero() {
        return Err(ConnError::InvalidInput {
            detail: "timeout 必须大于 0".into(),
        });
    }

    let resolved_target = vault.resolve_for_connect(conn_ref).await?;
    if resolved_target.record.kind != ConnectionKind::Ssh {
        let kind = resolved_target.record.kind;
        let id = resolved_target.record.id;
        drop(resolved_target);
        return Err(ConnError::UnsupportedKind {
            connection_id: id,
            kind,
            expected: "ssh",
        });
    }

    let fallback_user = default_local_username();
    let mut visited_ids = HashSet::new();
    visited_ids.insert(resolved_target.record.id);

    let mut hop_chain: Vec<HopTarget> = Vec::new();
    if let Some(proxy_jump) = resolved_target
        .record
        .ssh_options
        .as_ref()
        .and_then(|o| o.proxy_jump.as_deref())
    {
        let target_user = resolved_target
            .record
            .username
            .as_deref()
            .unwrap_or(&fallback_user);
        expand_proxy_jump_chain(
            vault,
            proxy_jump,
            target_user,
            &mut visited_ids,
            &mut hop_chain,
        )
        .await?;
    }

    let target_hop = HopTarget::from_resolved(resolved_target, &fallback_user)?;
    let target_host = target_hop.host.clone();
    let target_port = target_hop.port;
    hop_chain.push(target_hop);

    let mut russh_cfg = client::Config {
        inactivity_timeout: None,
        keepalive_interval,
        keepalive_max: 3,
        nodelay: true,
        ..Default::default()
    };
    if keepalive_interval.is_none() {
        russh_cfg.keepalive_interval = Some(Duration::from_secs(30));
    }
    let russh_cfg = Arc::new(russh_cfg);

    let (disconnect_tx, disconnect_rx) = watch::channel(false);
    let mut established: Vec<client::Handle<OpsKeelClientHandler>> =
        Vec::with_capacity(hop_chain.len());

    for (idx, hop) in hop_chain.into_iter().enumerate() {
        let connect_res = if idx == 0 {
            connect_direct_hop(
                &russh_cfg,
                hop,
                connect_timeout,
                options,
                disconnect_tx.clone(),
            )
            .await
        } else {
            let prev = &established[idx - 1];
            connect_chained_hop(
                prev,
                &russh_cfg,
                hop,
                connect_timeout,
                options,
                disconnect_tx.clone(),
            )
            .await
        };

        match connect_res {
            Ok(handle) => established.push(handle),
            Err(err) => {
                for prev in established.iter().rev() {
                    let _ = prev
                        .disconnect(Disconnect::ByApplication, "jump_failed", "en")
                        .await;
                }
                return Err(err);
            }
        }
    }

    // 释放建连局部发送端，仅由每个活跃 hop 的 Handler 持有发送端；任意一跳断线或 Drop 均立刻触发通知。
    drop(disconnect_tx);

    let target = established
        .pop()
        .ok_or_else(|| ConnError::SshConnectFailed {
            detail: "SSH 会话链构建结果为空".into(),
        })?;

    Ok(SshClientSession {
        target,
        jump_handles: established,
        disconnect_rx,
        host: target_host,
        port: target_port,
    })
}

fn expand_proxy_jump_chain<'a>(
    vault: &'a Arc<dyn VaultBridge>,
    proxy_jump: &'a str,
    fallback_user: &'a str,
    visited_ids: &'a mut HashSet<Uuid>,
    out: &'a mut Vec<HopTarget>,
) -> Pin<Box<dyn Future<Output = Result<(), ConnError>> + Send + 'a>> {
    Box::pin(async move {
        let specs = parse_proxy_jump_specs(proxy_jump)?;
        if specs.is_empty() {
            return Ok(());
        }

        let all_records = vault.list_connections().await?;
        for spec in specs {
            if out.len() >= MAX_PROXY_JUMP_HOPS {
                return Err(ConnError::InvalidConfig {
                    detail: format!(
                        "ProxyJump 嵌套跳板总级数超过安全上限（{MAX_PROXY_JUMP_HOPS}）"
                    ),
                });
            }

            // 优先匹配 Vault 中保存的 SSH 连接（按连接名或 ssh_options.host_alias），复用其凭据与私钥配置。
            let matched = find_ssh_record_for_jump(&all_records, &spec);
            if let Some(rec) = matched {
                if !visited_ids.insert(rec.id) {
                    return Err(ConnError::InvalidConfig {
                        detail: format!("ProxyJump 检测到循环跳板引用：'{}'", rec.name),
                    });
                }
                let resolved = vault.resolve_for_connect(rec.connection_ref()).await?;
                if let Some(nested_jump) = resolved
                    .record
                    .ssh_options
                    .as_ref()
                    .and_then(|o| o.proxy_jump.as_deref())
                {
                    let nested_user = resolved
                        .record
                        .username
                        .as_deref()
                        .unwrap_or(fallback_user)
                        .to_owned();
                    expand_proxy_jump_chain(vault, nested_jump, &nested_user, visited_ids, out)
                        .await?;
                }
                let mut hop = HopTarget::from_resolved(resolved, fallback_user)?;
                if let Some(override_user) = spec.username {
                    hop.username = override_user;
                }
                if let Some(override_port) = spec.port {
                    hop.port = override_port;
                }
                out.push(hop);
            } else {
                out.push(HopTarget {
                    host: spec.host,
                    port: spec.port.unwrap_or(22),
                    username: spec.username.unwrap_or_else(|| fallback_user.to_owned()),
                    identity_file: None,
                    identities_only: false,
                    password: None,
                    ssh_passphrase: None,
                    token: None,
                });
            }
        }
        Ok(())
    })
}

fn find_ssh_record_for_jump<'a>(
    records: &'a [ConnectionRecord],
    spec: &ParsedJumpSpec,
) -> Option<&'a ConnectionRecord> {
    records.iter().find(|r| {
        if r.kind != ConnectionKind::Ssh {
            return false;
        }
        if r.name == spec.raw || r.name == spec.host {
            return true;
        }
        r.ssh_options
            .as_ref()
            .and_then(|o| o.host_alias.as_deref())
            .is_some_and(|alias| alias == spec.raw || alias == spec.host)
    })
}

async fn connect_direct_hop(
    russh_cfg: &Arc<client::Config>,
    hop: HopTarget,
    timeout: Duration,
    options: &SshConnectOptions,
    disconnect_tx: watch::Sender<bool>,
) -> Result<client::Handle<OpsKeelClientHandler>, ConnError> {
    let secrets = hop.secret_slices();
    let reject_error = Arc::new(StdMutex::new(None));
    let handler = OpsKeelClientHandler::new(
        hop.host.clone(),
        hop.port,
        options.host_key_policy.clone(),
        Arc::clone(&reject_error),
        disconnect_tx,
    );

    let tcp = match tokio::time::timeout(timeout, TcpStream::connect((hop.host.as_str(), hop.port)))
        .await
    {
        Ok(Ok(stream)) => {
            let _ = stream.set_nodelay(true);
            stream
        }
        Ok(Err(err)) => {
            let msg = sanitize_message(&err.to_string(), &secrets);
            drop(secrets);
            drop(hop);
            return Err(ConnError::SshConnectFailed { detail: msg });
        }
        Err(_) => {
            drop(secrets);
            drop(hop);
            return Err(ConnError::Timeout {
                operation: "ssh_connect",
                timeout_ms: duration_to_ms(timeout),
            });
        }
    };

    let mut handle = match tokio::time::timeout(
        timeout,
        client::connect_stream(Arc::clone(russh_cfg), tcp, handler),
    )
    .await
    {
        Ok(Ok(h)) => h,
        Ok(Err(err)) => {
            if let Ok(mut guard) = reject_error.lock()
                && let Some(host_key_err) = guard.take()
            {
                drop(secrets);
                drop(hop);
                return Err(host_key_err);
            }
            let msg = sanitize_message(&err.to_string(), &secrets);
            drop(secrets);
            drop(hop);
            return Err(ConnError::SshConnectFailed { detail: msg });
        }
        Err(_) => {
            drop(secrets);
            drop(hop);
            return Err(ConnError::Timeout {
                operation: "ssh_connect",
                timeout_ms: duration_to_ms(timeout),
            });
        }
    };

    drop(secrets);
    authenticate_hop(&mut handle, hop, timeout, options).await?;
    Ok(handle)
}

async fn connect_chained_hop(
    prev: &client::Handle<OpsKeelClientHandler>,
    russh_cfg: &Arc<client::Config>,
    hop: HopTarget,
    timeout: Duration,
    options: &SshConnectOptions,
    disconnect_tx: watch::Sender<bool>,
) -> Result<client::Handle<OpsKeelClientHandler>, ConnError> {
    let secrets = hop.secret_slices();
    let reject_error = Arc::new(StdMutex::new(None));
    let handler = OpsKeelClientHandler::new(
        hop.host.clone(),
        hop.port,
        options.host_key_policy.clone(),
        Arc::clone(&reject_error),
        disconnect_tx,
    );

    let channel = match tokio::time::timeout(
        timeout,
        prev.channel_open_direct_tcpip(hop.host.clone(), u32::from(hop.port), "127.0.0.1", 0),
    )
    .await
    {
        Ok(Ok(ch)) => ch,
        Ok(Err(err)) => {
            let msg = sanitize_message(&err.to_string(), &secrets);
            drop(secrets);
            drop(hop);
            return Err(ConnError::SshConnectFailed {
                detail: format!("经跳板机转发至下一跳失败：{msg}"),
            });
        }
        Err(_) => {
            drop(secrets);
            drop(hop);
            return Err(ConnError::Timeout {
                operation: "ssh_proxy_jump",
                timeout_ms: duration_to_ms(timeout),
            });
        }
    };

    let mut handle = match tokio::time::timeout(
        timeout,
        client::connect_stream(Arc::clone(russh_cfg), channel.into_stream(), handler),
    )
    .await
    {
        Ok(Ok(h)) => h,
        Ok(Err(err)) => {
            if let Ok(mut guard) = reject_error.lock()
                && let Some(host_key_err) = guard.take()
            {
                drop(secrets);
                drop(hop);
                return Err(host_key_err);
            }
            let msg = sanitize_message(&err.to_string(), &secrets);
            drop(secrets);
            drop(hop);
            return Err(ConnError::SshConnectFailed { detail: msg });
        }
        Err(_) => {
            drop(secrets);
            drop(hop);
            return Err(ConnError::Timeout {
                operation: "ssh_proxy_jump",
                timeout_ms: duration_to_ms(timeout),
            });
        }
    };

    drop(secrets);
    authenticate_hop(&mut handle, hop, timeout, options).await?;
    Ok(handle)
}

/// 在单个 SSH 句柄上按顺序执行多因素兼容认证：私钥文件 → `ssh-agent` → 密码 → `keyboard-interactive`/MFA。
async fn authenticate_hop(
    handle: &mut client::Handle<OpsKeelClientHandler>,
    hop: HopTarget,
    timeout: Duration,
    options: &SshConnectOptions,
) -> Result<(), ConnError> {
    let mut authenticated = false;
    let mut allowed_methods: Option<MethodSet> = None;
    let mut last_reason: Option<String> = None;
    let mut mfa_secret_bufs: Vec<String> = Vec::new();

    // 1. 私钥文件认证（含可选 Vault 私钥口令解密）。
    if let Some(ref key_path_raw) = hop.identity_file {
        let key_path = expand_tilde_path(key_path_raw);
        let passphrase = hop.ssh_passphrase.as_ref().map(SecretString::expose_secret);
        let loaded = load_secret_key(&key_path, passphrase);
        match loaded {
            Ok(private_key) => {
                let hash_alg = if private_key.algorithm().is_rsa() {
                    handle
                        .best_supported_rsa_hash()
                        .await
                        .ok()
                        .flatten()
                        .flatten()
                } else {
                    None
                };
                let auth_fut = handle.authenticate_publickey(
                    &hop.username,
                    PrivateKeyWithHashAlg::new(Arc::new(private_key), hash_alg),
                );
                match tokio::time::timeout(timeout, auth_fut).await {
                    Ok(Ok(AuthResult::Success)) => {
                        authenticated = true;
                    }
                    Ok(Ok(AuthResult::Failure {
                        remaining_methods,
                        partial_success,
                    })) => {
                        if partial_success {
                            allowed_methods = Some(remaining_methods);
                        } else {
                            last_reason = Some("私钥认证被服务端拒绝".into());
                        }
                    }
                    Ok(Err(err)) => {
                        let secrets = hop.secret_slices();
                        last_reason = Some(sanitize_message(&err.to_string(), &secrets));
                    }
                    Err(_) => {
                        drop(hop);
                        return Err(ConnError::Timeout {
                            operation: "ssh_auth",
                            timeout_ms: duration_to_ms(timeout),
                        });
                    }
                }
            }
            Err(err) => {
                let secrets = hop.secret_slices();
                last_reason = Some(format!(
                    "加载私钥 '{}' 失败：{}",
                    key_path.display(),
                    sanitize_message(&err.to_string(), &secrets)
                ));
            }
        }
    }

    // 2. ssh-agent 认证（跨平台：Unix SSH_AUTH_SOCK / Windows OpenSSH Named Pipe 与 Pageant）。
    let skip_agent = hop.identities_only && hop.identity_file.is_some();
    let agent_allowed = allowed_methods
        .as_ref()
        .is_none_or(|m| m.contains(&MethodKind::PublicKey));
    if !authenticated && options.enable_ssh_agent && !skip_agent && agent_allowed {
        match try_authenticate_via_ssh_agent(handle, &hop.username, timeout).await {
            Ok(Some(AuthResult::Success)) => {
                authenticated = true;
            }
            Ok(Some(AuthResult::Failure {
                remaining_methods,
                partial_success,
            })) => {
                if partial_success {
                    allowed_methods = Some(remaining_methods);
                }
            }
            Ok(None) => {}
            Err(err) => {
                let secrets = hop.secret_slices();
                last_reason = Some(sanitize_message(&err.to_string(), &secrets));
            }
        }
    }

    // 3. 密码认证（Vault Password 槽位）。
    let pwd_allowed = allowed_methods
        .as_ref()
        .is_none_or(|m| m.contains(&MethodKind::Password));
    if !authenticated
        && pwd_allowed
        && let Some(pwd) = hop.password.as_ref()
    {
        let auth_fut = handle.authenticate_password(&hop.username, pwd.expose_secret());
        match tokio::time::timeout(timeout, auth_fut).await {
            Ok(Ok(AuthResult::Success)) => {
                authenticated = true;
            }
            Ok(Ok(AuthResult::Failure {
                remaining_methods,
                partial_success,
            })) => {
                if partial_success {
                    allowed_methods = Some(remaining_methods);
                } else {
                    last_reason = Some("密码认证未通过（凭据细节已隐藏）".into());
                }
            }
            Ok(Err(err)) => {
                let secrets = hop.secret_slices();
                last_reason = Some(sanitize_message(&err.to_string(), &secrets));
            }
            Err(_) => {
                drop(hop);
                return Err(ConnError::Timeout {
                    operation: "ssh_auth",
                    timeout_ms: duration_to_ms(timeout),
                });
            }
        }
    }

    // 4. keyboard-interactive / MFA / OTP 交互认证（支持多因素 partial_success 后继续完成第二因素）。
    let ki_allowed = allowed_methods
        .as_ref()
        .is_none_or(|m| m.contains(&MethodKind::KeyboardInteractive));
    let should_try_ki = !authenticated
        && ki_allowed
        && (options.mfa_callback.is_some() || hop.password.is_some() || allowed_methods.is_some());
    if should_try_ki {
        let ki_res = authenticate_keyboard_interactive(
            handle,
            &hop,
            timeout,
            options.mfa_callback.as_ref(),
            &mut mfa_secret_bufs,
        )
        .await;
        match ki_res {
            Ok(true) => {
                authenticated = true;
            }
            Ok(false) => {
                last_reason = Some("keyboard-interactive / MFA 认证未通过".into());
            }
            Err(err) => {
                let mut all_secrets: Vec<&str> = hop.secret_slices();
                for s in &mfa_secret_bufs {
                    if !s.is_empty() {
                        all_secrets.push(s.as_str());
                    }
                }
                let cleaned = match err {
                    ConnError::Timeout { .. } => err,
                    other => ConnError::SshAuthFailed {
                        detail: sanitize_message(&other.to_string(), &all_secrets),
                    },
                };
                drop(all_secrets);
                mfa_secret_bufs.clear();
                drop(hop);
                return Err(cleaned);
            }
        }
    }

    let mut all_secrets: Vec<&str> = hop.secret_slices();
    for s in &mfa_secret_bufs {
        if !s.is_empty() {
            all_secrets.push(s.as_str());
        }
    }
    let final_err = if authenticated {
        None
    } else {
        let detail = last_reason
            .map(|r| sanitize_message(&r, &all_secrets))
            .unwrap_or_else(|| "所有已配置的 SSH 认证方式均未通过（凭据细节已隐藏）".into());
        Some(ConnError::SshAuthFailed { detail })
    };

    drop(all_secrets);
    mfa_secret_bufs.clear();
    drop(hop);

    match final_err {
        None => Ok(()),
        Some(err) => Err(err),
    }
}

async fn authenticate_keyboard_interactive(
    handle: &mut client::Handle<OpsKeelClientHandler>,
    hop: &HopTarget,
    timeout: Duration,
    mfa_callback: Option<&Arc<dyn SshMfaCallback>>,
    mfa_secret_bufs: &mut Vec<String>,
) -> Result<bool, ConnError> {
    let mut response = match tokio::time::timeout(
        timeout,
        handle.authenticate_keyboard_interactive_start(&hop.username, None),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(err)) => {
            let secrets = hop.secret_slices();
            return Err(ConnError::SshAuthFailed {
                detail: sanitize_message(&err.to_string(), &secrets),
            });
        }
        Err(_) => {
            return Err(ConnError::Timeout {
                operation: "ssh_auth_mfa",
                timeout_ms: duration_to_ms(timeout),
            });
        }
    };

    let mut used_vault_password = false;
    for _round in 0..8 {
        match response {
            KeyboardInteractiveAuthResponse::Success => return Ok(true),
            KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
            KeyboardInteractiveAuthResponse::InfoRequest {
                name,
                instructions,
                prompts,
            } => {
                let answers = if prompts.is_empty() {
                    Vec::new()
                } else if let Some(cb) = mfa_callback {
                    let challenge = SshMfaChallenge {
                        host: hop.host.clone(),
                        port: hop.port,
                        username: hop.username.clone(),
                        name,
                        instructions,
                        prompts: prompts
                            .iter()
                            .map(|p| SshAuthPrompt {
                                prompt: p.prompt.clone(),
                                echo: p.echo,
                            })
                            .collect(),
                    };
                    let resp = cb.respond(challenge).await?;
                    if resp.len() != prompts.len() {
                        return Err(ConnError::SshAuthFailed {
                            detail: format!(
                                "MFA 回调返回的应答数量（{}）与服务端提示数量（{}）不一致",
                                resp.len(),
                                prompts.len()
                            ),
                        });
                    }
                    mfa_secret_bufs.extend(resp.iter().cloned());
                    resp
                } else if !used_vault_password
                    && prompts.len() == 1
                    && !prompts[0].echo
                    && prompts[0].prompt.to_ascii_lowercase().contains("password")
                    && let Some(pwd) = hop.password.as_ref()
                {
                    used_vault_password = true;
                    vec![pwd.expose_secret().to_owned()]
                } else {
                    return Err(ConnError::SshAuthFailed {
                        detail: "服务端要求 keyboard-interactive / MFA 验证，但未提供 MFA 回调"
                            .into(),
                    });
                };

                response = match tokio::time::timeout(
                    timeout,
                    handle.authenticate_keyboard_interactive_respond(answers),
                )
                .await
                {
                    Ok(Ok(r)) => r,
                    Ok(Err(err)) => {
                        let secrets = hop.secret_slices();
                        return Err(ConnError::SshAuthFailed {
                            detail: sanitize_message(&err.to_string(), &secrets),
                        });
                    }
                    Err(_) => {
                        return Err(ConnError::Timeout {
                            operation: "ssh_auth_mfa",
                            timeout_ms: duration_to_ms(timeout),
                        });
                    }
                };
            }
        }
    }

    Err(ConnError::SshAuthFailed {
        detail: "keyboard-interactive / MFA 质询轮次超过安全上限（8 轮）".into(),
    })
}

async fn try_authenticate_via_ssh_agent(
    handle: &mut client::Handle<OpsKeelClientHandler>,
    username: &str,
    timeout: Duration,
) -> Result<Option<AuthResult>, ConnError> {
    let Some(mut agent) = connect_platform_ssh_agent().await else {
        return Ok(None);
    };

    if let Some(binding) = handle.agent_session_binding() {
        let _ = tokio::time::timeout(timeout, agent.bind_session(binding, false)).await;
    }

    let identities = match tokio::time::timeout(timeout, agent.request_identities()).await {
        Ok(Ok(ids)) => ids,
        _ => return Ok(None),
    };

    let rsa_hash = handle
        .best_supported_rsa_hash()
        .await
        .ok()
        .flatten()
        .flatten();

    for identity in identities {
        let res = match identity {
            AgentIdentity::PublicKey { key, .. } => {
                let hash_alg = if key.algorithm().is_rsa() {
                    rsa_hash
                } else {
                    None
                };
                tokio::time::timeout(
                    timeout,
                    handle.authenticate_publickey_with(username, key, hash_alg, &mut agent),
                )
                .await
            }
            AgentIdentity::Certificate { certificate, .. } => {
                let hash_alg = if certificate.algorithm().is_rsa() {
                    rsa_hash
                } else {
                    None
                };
                tokio::time::timeout(
                    timeout,
                    handle.authenticate_certificate_with(
                        username,
                        certificate,
                        hash_alg,
                        &mut agent,
                    ),
                )
                .await
            }
        };

        match res {
            Ok(Ok(AuthResult::Success)) => return Ok(Some(AuthResult::Success)),
            Ok(Ok(
                partial @ AuthResult::Failure {
                    partial_success: true,
                    ..
                },
            )) => return Ok(Some(partial)),
            Ok(Ok(AuthResult::Failure { .. })) => continue,
            Ok(Err(_)) | Err(_) => continue,
        }
    }

    Ok(None)
}

#[cfg(unix)]
async fn connect_platform_ssh_agent()
-> Option<AgentClient<Box<dyn russh::keys::agent::client::AgentStream + Send + Unpin>>> {
    AgentClient::connect_env()
        .await
        .ok()
        .map(AgentClient::dynamic)
}

#[cfg(windows)]
async fn connect_platform_ssh_agent()
-> Option<AgentClient<Box<dyn russh::keys::agent::client::AgentStream + Send + Unpin>>> {
    if let Ok(client) = AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent").await {
        return Some(client.dynamic());
    }
    AgentClient::connect_pageant()
        .await
        .ok()
        .map(AgentClient::dynamic)
}

#[cfg(not(any(unix, windows)))]
async fn connect_platform_ssh_agent()
-> Option<AgentClient<Box<dyn russh::keys::agent::client::AgentStream + Send + Unpin>>> {
    None
}

fn expand_tilde_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
        && let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(trimmed)
}

fn default_local_username() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "root".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_proxy_jump_supports_multi_hop_ipv6_and_none() {
        assert!(parse_proxy_jump_specs("none").unwrap().is_empty());
        assert!(parse_proxy_jump_specs("  ").unwrap().is_empty());

        let hops = parse_proxy_jump_specs("ops@bastion.internal:2222, [::1]:2200, hop3").unwrap();
        assert_eq!(hops.len(), 3);
        assert_eq!(hops[0].username.as_deref(), Some("ops"));
        assert_eq!(hops[0].host, "bastion.internal");
        assert_eq!(hops[0].port, Some(2222));

        assert_eq!(hops[1].username, None);
        assert_eq!(hops[1].host, "::1");
        assert_eq!(hops[1].port, Some(2200));

        assert_eq!(hops[2].host, "hop3");
        assert_eq!(hops[2].port, None);

        assert!(parse_proxy_jump_specs("@badhost").is_err());
        assert!(parse_proxy_jump_specs("host:0").is_err());
    }
}
