//! SSH 连接管理器 [`SshConnectionManager`] 与传输/跳板/MFA/PTY/SFTP/端口转发统一入口。
//!
//! 安全约束（契约 §2、§11；ADR-002 §2.1–§2.3）：
//! - 通过 [`VaultBridge`] 对 `Vault<S>` 做类型擦除，`opskeel-caps` 无需依赖 `opskeel-vault`；
//! - 默认启用严格 `known_hosts` 校验（[`HostKeyPolicy::Strict`]），未知或变更主机密钥拒绝并返回 SHA-256 指纹；
//! - 支持密码、私钥文件（含口令）、`ssh-agent`、`keyboard-interactive`/MFA 与 `ProxyJump` 多级跳板；
//! - 端口转发默认强制仅绑定 `127.0.0.1`，停止/Drop 确定性回收监听端口。

pub mod auth;
pub mod exec;
pub mod known_hosts;
pub mod pty;
pub mod sftp;
pub mod tunnel;

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use opskeel_core::ConnectionRef;
use opskeel_vault::{ConnectionKind, ConnectionSummary, SecretStore, Vault};
use russh::keys::PublicKey;

use crate::error::ConnError;
use crate::vault_bridge::VaultBridge;

pub use auth::{SshAuthPrompt, SshConnectOptions, SshMfaCallback, SshMfaChallenge};
pub use exec::{
    DEFAULT_SSH_EXEC_MAX_BYTES, DEFAULT_TAIL_LOG_LINES, HARD_MAX_SSH_EXEC_BYTES,
    HARD_MAX_TAIL_LOG_LINES, SshExecResult, SshTailLogRequest, SshTailLogResult,
    build_tail_log_command, posix_single_quote,
};
pub use known_hosts::{
    HostKeyInfo, HostKeyPolicy, HostKeyVerifier, default_known_hosts_path,
    public_key_fingerprint_sha256, record_known_host, verify_host_key, verify_known_hosts_file,
};
pub use pty::{PtyChannel, PtyEvent, PtyOpenOptions};
pub use sftp::{
    DEFAULT_SFTP_READ_MAX_BYTES, HARD_MAX_SFTP_READ_BYTES, SftpEntry, SftpListResult,
    SftpReadResult, SftpWriteResult,
};
pub use tunnel::{DbTunnelHandle, LocalForwardSpec, TunnelHandle, resolve_tunnel_bind_addr};

/// SSH 连接管理器默认配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshConfig {
    /// SSH TCP 建连、握手与认证超时（默认 15 秒）。
    pub connect_timeout: Duration,
    /// 离散命令与 SFTP 默认超时（默认 30 秒）。
    pub default_op_timeout: Duration,
    /// 可选 SSH keepalive 周期（默认 30 秒）。
    pub keepalive_interval: Option<Duration>,
    /// 默认 `known_hosts` 文件路径（`None` 时自动定位 `~/.ssh/known_hosts`）。
    pub known_hosts_path: Option<PathBuf>,
    /// 离散 `ssh_exec` 默认输出字节上限（默认 1 MiB）。
    pub default_exec_max_bytes: usize,
    /// `sftp_read` 默认读取字节上限（默认 1 MiB）。
    pub default_sftp_read_max_bytes: usize,
    /// 默认是否尝试本机 `ssh-agent`（默认 `true`）。
    pub enable_ssh_agent: bool,
}

impl Default for SshConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(15),
            default_op_timeout: Duration::from_secs(30),
            keepalive_interval: Some(Duration::from_secs(30)),
            known_hosts_path: None,
            default_exec_max_bytes: DEFAULT_SSH_EXEC_MAX_BYTES,
            default_sftp_read_max_bytes: DEFAULT_SFTP_READ_MAX_BYTES,
            enable_ssh_agent: true,
        }
    }
}

/// 类型擦除的 SSH / SFTP / PTY / 端口转发连接管理器（绝不向 `opskeel-caps` 暴露 `Vault<S>` 泛型或明文凭据）。
pub struct SshConnectionManager {
    vault: Arc<dyn VaultBridge>,
    config: SshConfig,
}

impl fmt::Debug for SshConnectionManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshConnectionManager")
            .field("config", &self.config)
            .finish()
    }
}

impl SshConnectionManager {
    /// 使用默认配置创建 SSH 连接管理器。
    pub fn new<S: SecretStore + 'static>(vault: Arc<Vault<S>>) -> Self {
        Self::with_config(vault, SshConfig::default())
    }

    /// 使用自定义配置创建 SSH 连接管理器。
    pub fn with_config<S: SecretStore + 'static>(vault: Arc<Vault<S>>, config: SshConfig) -> Self {
        Self { vault, config }
    }

    /// 获取当前 SSH 配置。
    pub fn config(&self) -> &SshConfig {
        &self.config
    }

    /// 列出 Vault 中全部连接摘要（不含凭据）。
    pub async fn list_connections(&self) -> Result<Vec<ConnectionSummary>, ConnError> {
        Ok(self.vault.list_summaries().await?)
    }

    /// 仅列出 SSH 连接的安全摘要。
    pub async fn list_ssh_connections(&self) -> Result<Vec<ConnectionSummary>, ConnError> {
        let all = self.vault.list_summaries().await?;
        Ok(all
            .into_iter()
            .filter(|s| s.kind == ConnectionKind::Ssh)
            .collect())
    }

    /// 获取单个连接的安全摘要。
    pub async fn get_connection_summary(
        &self,
        conn_ref: ConnectionRef,
    ) -> Result<ConnectionSummary, ConnError> {
        Ok(self.vault.get_summary(conn_ref).await?)
    }

    /// 生成基于当前管理器配置的默认 [`SshConnectOptions`]（继承 `known_hosts_path` 与 `enable_ssh_agent`）。
    pub fn default_connect_options(&self) -> SshConnectOptions {
        SshConnectOptions {
            host_key_policy: HostKeyPolicy::Strict {
                known_hosts_path: self.config.known_hosts_path.clone(),
            },
            mfa_callback: None,
            enable_ssh_agent: self.config.enable_ssh_agent,
            connect_timeout: Some(self.config.connect_timeout),
        }
    }

    /// 在目标主机上执行离散命令 `ssh_exec`。
    pub async fn ssh_exec(
        &self,
        conn_ref: ConnectionRef,
        command: &str,
        timeout: Option<Duration>,
    ) -> Result<SshExecResult, ConnError> {
        let connect_opts = self.default_connect_options();
        self.ssh_exec_with_options(conn_ref, command, timeout, None, &connect_opts)
            .await
    }

    /// 使用自定义连接选项（如 MFA 回调、自定义 `known_hosts` 策略、输出字节上限）执行离散命令。
    pub async fn ssh_exec_with_options(
        &self,
        conn_ref: ConnectionRef,
        command: &str,
        timeout: Option<Duration>,
        max_bytes: Option<usize>,
        connect_options: &SshConnectOptions,
    ) -> Result<SshExecResult, ConnError> {
        let effective_timeout = timeout.unwrap_or(self.config.default_op_timeout);
        let effective_max_bytes = max_bytes.unwrap_or(self.config.default_exec_max_bytes);
        let session = auth::connect_ssh_session(
            &self.vault,
            conn_ref,
            self.config.connect_timeout,
            self.config.keepalive_interval,
            connect_options,
        )
        .await?;

        let res = exec::exec_command_on_session(
            &session,
            command,
            effective_timeout,
            effective_max_bytes,
        )
        .await;
        session.disconnect().await;
        res
    }

    /// 安全读取远端单机日志尾部（可选固定子串 `grep`，严防命令注入）。
    pub async fn ssh_tail_log(
        &self,
        conn_ref: ConnectionRef,
        request: &SshTailLogRequest,
    ) -> Result<SshTailLogResult, ConnError> {
        let connect_opts = self.default_connect_options();
        self.ssh_tail_log_with_options(conn_ref, request, &connect_opts)
            .await
    }

    /// 使用自定义连接选项读取远端单机日志尾部。
    pub async fn ssh_tail_log_with_options(
        &self,
        conn_ref: ConnectionRef,
        request: &SshTailLogRequest,
        connect_options: &SshConnectOptions,
    ) -> Result<SshTailLogResult, ConnError> {
        let session = auth::connect_ssh_session(
            &self.vault,
            conn_ref,
            self.config.connect_timeout,
            self.config.keepalive_interval,
            connect_options,
        )
        .await?;

        let res =
            exec::tail_log_on_session(&session, request, self.config.default_op_timeout).await;
        session.disconnect().await;
        res
    }

    /// 打开交互式 SSH 伪终端通道 [`PtyChannel`]（仅限人工 GUI 准入后调用）。
    pub async fn open_pty(
        &self,
        conn_ref: ConnectionRef,
        mut options: PtyOpenOptions,
    ) -> Result<PtyChannel, ConnError> {
        // 若调用方未在 options.connect 中指定自定义 known_hosts_path，则继承管理器配置。
        if let HostKeyPolicy::Strict {
            known_hosts_path: ref mut p,
        } = options.connect.host_key_policy
            && p.is_none()
        {
            *p = self.config.known_hosts_path.clone();
        }
        let session = auth::connect_ssh_session(
            &self.vault,
            conn_ref,
            self.config.connect_timeout,
            self.config.keepalive_interval,
            &options.connect,
        )
        .await?;

        PtyChannel::open_on_session(conn_ref, session, &options, self.config.default_op_timeout)
            .await
    }

    /// 通过 SFTP 列出远端目录内容。
    pub async fn sftp_list(
        &self,
        conn_ref: ConnectionRef,
        path: &str,
        timeout: Option<Duration>,
    ) -> Result<SftpListResult, ConnError> {
        let connect_opts = self.default_connect_options();
        self.sftp_list_with_options(conn_ref, path, timeout, &connect_opts)
            .await
    }

    /// 使用自定义连接选项通过 SFTP 列出远端目录。
    pub async fn sftp_list_with_options(
        &self,
        conn_ref: ConnectionRef,
        path: &str,
        timeout: Option<Duration>,
        connect_options: &SshConnectOptions,
    ) -> Result<SftpListResult, ConnError> {
        let effective_timeout = timeout.unwrap_or(self.config.default_op_timeout);
        let session = auth::connect_ssh_session(
            &self.vault,
            conn_ref,
            self.config.connect_timeout,
            self.config.keepalive_interval,
            connect_options,
        )
        .await?;
        let res = sftp::sftp_list_on_session(&session, path, effective_timeout).await;
        session.disconnect().await;
        res
    }

    /// 通过 SFTP 有界读取远端文件（默认上限 1 MiB，硬上限 16 MiB）。
    pub async fn sftp_read(
        &self,
        conn_ref: ConnectionRef,
        path: &str,
        max_bytes: Option<usize>,
        timeout: Option<Duration>,
    ) -> Result<SftpReadResult, ConnError> {
        let connect_opts = self.default_connect_options();
        self.sftp_read_with_options(conn_ref, path, max_bytes, timeout, &connect_opts)
            .await
    }

    /// 使用自定义连接选项通过 SFTP 有界读取远端文件。
    pub async fn sftp_read_with_options(
        &self,
        conn_ref: ConnectionRef,
        path: &str,
        max_bytes: Option<usize>,
        timeout: Option<Duration>,
        connect_options: &SshConnectOptions,
    ) -> Result<SftpReadResult, ConnError> {
        let effective_timeout = timeout.unwrap_or(self.config.default_op_timeout);
        let effective_max = max_bytes.unwrap_or(self.config.default_sftp_read_max_bytes);
        let session = auth::connect_ssh_session(
            &self.vault,
            conn_ref,
            self.config.connect_timeout,
            self.config.keepalive_interval,
            connect_options,
        )
        .await?;
        let res =
            sftp::sftp_read_on_session(&session, path, effective_max, effective_timeout).await;
        session.disconnect().await;
        res
    }

    /// 通过 SFTP 写入远端文件。
    pub async fn sftp_write(
        &self,
        conn_ref: ConnectionRef,
        path: &str,
        content: &[u8],
        timeout: Option<Duration>,
    ) -> Result<SftpWriteResult, ConnError> {
        let connect_opts = self.default_connect_options();
        self.sftp_write_with_options(conn_ref, path, content, timeout, &connect_opts)
            .await
    }

    /// 使用自定义连接选项通过 SFTP 写入远端文件。
    pub async fn sftp_write_with_options(
        &self,
        conn_ref: ConnectionRef,
        path: &str,
        content: &[u8],
        timeout: Option<Duration>,
        connect_options: &SshConnectOptions,
    ) -> Result<SftpWriteResult, ConnError> {
        let effective_timeout = timeout.unwrap_or(self.config.default_op_timeout);
        let session = auth::connect_ssh_session(
            &self.vault,
            conn_ref,
            self.config.connect_timeout,
            self.config.keepalive_interval,
            connect_options,
        )
        .await?;
        let res = sftp::sftp_write_on_session(&session, path, content, effective_timeout).await;
        session.disconnect().await;
        res
    }

    /// 建立受托管的本地端口转发隧道 [`TunnelHandle`]（默认强制仅绑定 `127.0.0.1`）。
    pub async fn open_local_tunnel(
        &self,
        conn_ref: ConnectionRef,
        spec: &LocalForwardSpec,
    ) -> Result<TunnelHandle, ConnError> {
        let connect_opts = self.default_connect_options();
        self.open_local_tunnel_with_options(conn_ref, spec, &connect_opts)
            .await
    }

    /// 使用自定义连接选项建立本地端口转发隧道。
    pub async fn open_local_tunnel_with_options(
        &self,
        conn_ref: ConnectionRef,
        spec: &LocalForwardSpec,
        connect_options: &SshConnectOptions,
    ) -> Result<TunnelHandle, ConnError> {
        // 先校验绑定地址合法性（例如默认拒绝 0.0.0.0），在建连前快速失败。
        let _ = resolve_tunnel_bind_addr(spec)?;
        let session = auth::connect_ssh_session(
            &self.vault,
            conn_ref,
            self.config.connect_timeout,
            self.config.keepalive_interval,
            connect_options,
        )
        .await?;
        TunnelHandle::start(session, spec).await
    }

    /// 建立专用于 DB-over-SSH / Redis-over-SSH 的本地临时环回转发隧道（强制绑定 `127.0.0.1:0`）。
    pub async fn open_db_tunnel(
        &self,
        ssh_conn_ref: ConnectionRef,
        remote_db_host: &str,
        remote_db_port: u16,
    ) -> Result<DbTunnelHandle, ConnError> {
        let connect_opts = self.default_connect_options();
        self.open_db_tunnel_with_options(
            ssh_conn_ref,
            remote_db_host,
            remote_db_port,
            &connect_opts,
        )
        .await
    }

    /// 使用自定义连接选项建立 DB-over-SSH 本地环回隧道。
    pub async fn open_db_tunnel_with_options(
        &self,
        ssh_conn_ref: ConnectionRef,
        remote_db_host: &str,
        remote_db_port: u16,
        connect_options: &SshConnectOptions,
    ) -> Result<DbTunnelHandle, ConnError> {
        let session = auth::connect_ssh_session(
            &self.vault,
            ssh_conn_ref,
            self.config.connect_timeout,
            self.config.keepalive_interval,
            connect_options,
        )
        .await?;
        DbTunnelHandle::start(session, remote_db_host, remote_db_port).await
    }

    /// 在人工核验指纹后将主机公钥写入配置的 `known_hosts` 文件。
    pub fn trust_host_key(
        &self,
        host: &str,
        port: u16,
        pubkey: &PublicKey,
        override_path: Option<&Path>,
    ) -> Result<(), ConnError> {
        let target = override_path.or(self.config.known_hosts_path.as_deref());
        record_known_host(host, port, pubkey, target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn ssh_manager_and_handles_are_send_sync() {
        assert_send_sync::<SshConnectionManager>();
        assert_send_sync::<PtyChannel>();
        assert_send_sync::<TunnelHandle>();
        assert_send_sync::<DbTunnelHandle>();
    }
}
