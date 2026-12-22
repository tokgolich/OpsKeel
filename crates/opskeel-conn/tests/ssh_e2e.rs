//! SSH / SFTP / PTY / ProxyJump / 托管本地端口转发 端到端集成测试（T028）。
//!
//! 全部测试仅在本机 `127.0.0.1:0` 上启动内存嵌入式 `russh::server` + `russh_sftp::server`
//! 实例，密钥均由运行时确定性种子动态生成（仓库中零硬编码私钥），绝不连接任何真实或外部主机。

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use opskeel_conn::{
    ConnError, HostKeyPolicy, HostKeyRejectReason, LocalForwardSpec, PtyOpenOptions, SshAuthPrompt,
    SshConfig, SshConnectOptions, SshConnectionManager, SshMfaCallback, SshMfaChallenge,
    SshTailLogRequest, public_key_fingerprint_sha256,
};
use opskeel_core::{FileKind, Uuid};
use opskeel_vault::{
    ConnectionKind, ConnectionRecord, InMemorySecretStore, NewConnection, SecretKind, SecretString,
    SshOptions, Vault,
};
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::ssh_key::{Cipher, Kdf, LineEnding};
use russh::keys::{PrivateKey, PublicKey};
use russh::server::{
    Auth, ChannelOpenHandle, Config as ServerConfig, Handler as ServerHandler, Msg, Response,
    Session, VerifiedPublicKey,
};
use russh::{Channel, ChannelId, MethodKind, MethodSet, Pty};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, SftpString, Status,
    StatusCode, Version,
};
use russh_sftp::server::Handler as SftpServerHandler;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::AbortHandle;

/// 临时测试目录守卫（Drop 自动清理）。
struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("opskeel-conn-ssh-{tag}-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// 根据唯一测试种子动态生成 Ed25519 私钥，确保仓库中不出现任何私钥 PEM 字面量。
fn make_test_ed25519_key(seed_tag: u8) -> PrivateKey {
    let mut seed = [0u8; 32];
    for (idx, slot) in seed.iter_mut().enumerate() {
        *slot = seed_tag
            .wrapping_mul(31)
            .wrapping_add(idx as u8)
            .wrapping_add(7);
    }
    PrivateKey::from(Ed25519Keypair::from_seed(&seed))
}

/// 生成高熵复杂测试密码（含 `@/?#&`），用于校验零泄露。
fn make_high_entropy_secret(prefix: &str) -> (String, String) {
    let core = format!("{}{}", Uuid::now_v7().simple(), Uuid::now_v7().simple());
    let full = format!("{prefix}@{core}/?#&");
    (full, core)
}

fn assert_no_secret_leak(label: &str, err: &ConnError, secret: &str, core: &str) {
    let disp = err.to_string();
    let dbg = format!("{err:?}");
    let cap_disp = err.to_cap_error().to_string();
    let cap_dbg = format!("{:?}", err.to_cap_error());
    for (kind, text) in [
        ("ConnError Display", disp.as_str()),
        ("ConnError Debug", dbg.as_str()),
        ("CapError Display", cap_disp.as_str()),
        ("CapError Debug", cap_dbg.as_str()),
    ] {
        assert!(
            !text.contains(secret),
            "[{label}] {kind} 泄露完整凭据：{text}"
        );
        assert!(
            !text.contains(core),
            "[{label}] {kind} 泄露凭据核心段：{text}"
        );
    }
}

/// 内存虚拟文件系统的单节点定义。
#[derive(Clone)]
enum MemFsNode {
    Dir,
    File(Vec<u8>),
}

/// 嵌入式测试 SSH/SFTP 服务器运行时策略与观测状态。
#[derive(Clone)]
struct MockSshPolicy {
    label: String,
    expected_user: String,
    expected_password: Option<String>,
    expected_pubkey: Option<PublicKey>,
    expected_mfa_code: Option<String>,
    require_pubkey_then_mfa: bool,
    allow_loopback_forward: bool,
    files: Arc<StdMutex<BTreeMap<String, MemFsNode>>>,
    pty_init: Arc<StdMutex<Option<(String, u32, u32)>>>,
    pty_resizes: Arc<StdMutex<Vec<(u32, u32)>>>,
}

impl MockSshPolicy {
    fn with_password(label: &str, user: &str, password: &str) -> Self {
        Self {
            label: label.to_owned(),
            expected_user: user.to_owned(),
            expected_password: Some(password.to_owned()),
            expected_pubkey: None,
            expected_mfa_code: None,
            require_pubkey_then_mfa: false,
            allow_loopback_forward: true,
            files: Arc::new(StdMutex::new(default_mem_fs())),
            pty_init: Arc::new(StdMutex::new(None)),
            pty_resizes: Arc::new(StdMutex::new(Vec::new())),
        }
    }
}

fn default_mem_fs() -> BTreeMap<String, MemFsNode> {
    let mut fs = BTreeMap::new();
    fs.insert("/".into(), MemFsNode::Dir);
    fs.insert("/workspace".into(), MemFsNode::Dir);
    fs.insert("/workspace/sub".into(), MemFsNode::Dir);
    fs.insert(
        "/workspace/alpha.txt".into(),
        MemFsNode::File(b"alpha-content".to_vec()),
    );
    fs.insert(
        "/workspace/big.dat".into(),
        MemFsNode::File(vec![b'X'; 128 * 1024]),
    );
    fs.insert(
        "/var/log/app.log".into(),
        MemFsNode::File(
            b"2026-12-22 INFO boot ok\n2026-12-22 WARN cache miss\n2026-12-22 ERROR db timeout\n2026-12-22 INFO recovered\n2026-12-22 ERROR disk full\n"
                .to_vec(),
        ),
    );
    fs
}

/// 已启动的本机嵌入式 SSH/SFTP 服务器句柄（Drop/stop 自动中止监听与全部活跃连接）。
struct EmbeddedSshServer {
    port: u16,
    host_pubkey: PublicKey,
    policy: MockSshPolicy,
    abort_handle: AbortHandle,
    active_conns: Arc<StdMutex<Vec<AbortHandle>>>,
}

impl EmbeddedSshServer {
    async fn start(host_key: PrivateKey, policy: MockSshPolicy) -> Self {
        Self::start_on_addr(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            host_key,
            policy,
        )
        .await
    }

    async fn start_on_addr(
        bind_addr: SocketAddr,
        host_key: PrivateKey,
        policy: MockSshPolicy,
    ) -> Self {
        let listener = TcpListener::bind(bind_addr)
            .await
            .expect("bind loopback ssh server");
        let port = listener.local_addr().expect("local_addr").port();
        let host_pubkey = host_key.public_key().clone();

        let cfg = Arc::new(ServerConfig {
            auth_rejection_time: Duration::from_millis(5),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            keys: vec![host_key],
            inactivity_timeout: Some(Duration::from_secs(30)),
            nodelay: true,
            ..Default::default()
        });

        let task_policy = policy.clone();
        let active_conns: Arc<StdMutex<Vec<AbortHandle>>> = Arc::new(StdMutex::new(Vec::new()));
        let conns_for_accept = Arc::clone(&active_conns);
        let join = tokio::spawn(async move {
            while let Ok((stream, _peer)) = listener.accept().await {
                let conn_cfg = Arc::clone(&cfg);
                let handler = MockSshSessionHandler::new(task_policy.clone());
                let conn_task = tokio::spawn(async move {
                    if let Ok((_handle, session)) =
                        russh::server::start_stream(conn_cfg, stream, handler).await
                    {
                        let _ = session.await;
                    }
                });
                if let Ok(mut guard) = conns_for_accept.lock() {
                    guard.retain(|h| !h.is_finished());
                    guard.push(conn_task.abort_handle());
                }
            }
        });

        Self {
            port,
            host_pubkey,
            policy,
            abort_handle: join.abort_handle(),
            active_conns,
        }
    }

    fn stop(self) {
        self.abort_handle.abort();
        if let Ok(mut guard) = self.active_conns.lock() {
            for h in guard.drain(..) {
                h.abort();
            }
        }
    }
}

impl Drop for EmbeddedSshServer {
    fn drop(&mut self) {
        self.abort_handle.abort();
        if let Ok(mut guard) = self.active_conns.lock() {
            for h in guard.drain(..) {
                h.abort();
            }
        }
    }
}

struct MockSshSessionHandler {
    policy: MockSshPolicy,
    authed_user: String,
    pubkey_verified: bool,
    channels: Arc<AsyncMutex<HashMap<ChannelId, Channel<Msg>>>>,
    pty_channels: HashMap<ChannelId, bool>,
}

impl MockSshSessionHandler {
    fn new(policy: MockSshPolicy) -> Self {
        Self {
            policy,
            authed_user: String::new(),
            pubkey_verified: false,
            channels: Arc::new(AsyncMutex::new(HashMap::new())),
            pty_channels: HashMap::new(),
        }
    }
}

impl ServerHandler for MockSshSessionHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == self.policy.expected_user
            && self.policy.expected_password.as_deref() == Some(password)
        {
            self.authed_user = user.to_owned();
            return Ok(Auth::Accept);
        }
        Ok(Auth::reject())
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let key_ok = user == self.policy.expected_user
            && self
                .policy
                .expected_pubkey
                .as_ref()
                .is_some_and(|expected| expected.key_data() == key.public_key.key_data());
        if !key_ok {
            return Ok(Auth::reject());
        }
        self.authed_user = user.to_owned();
        self.pubkey_verified = true;
        if self.policy.require_pubkey_then_mfa {
            let mut next = MethodSet::empty();
            next.push(MethodKind::KeyboardInteractive);
            return Ok(Auth::Reject {
                proceed_with_methods: Some(next),
                partial_success: true,
            });
        }
        Ok(Auth::Accept)
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        if user != self.policy.expected_user {
            return Ok(Auth::reject());
        }
        if self.policy.require_pubkey_then_mfa && !self.pubkey_verified {
            return Ok(Auth::reject());
        }
        let Some(expected_code) = self.policy.expected_mfa_code.as_deref() else {
            return Ok(Auth::reject());
        };
        match response {
            None => Ok(Auth::Partial {
                name: Cow::Borrowed("OpsKeel Bastion MFA"),
                instructions: Cow::Borrowed("Enter one-time verification code"),
                prompts: Cow::Owned(vec![(Cow::Borrowed("Verification code:"), false)]),
            }),
            Some(mut resp) => {
                let first = resp.next();
                let ok = first
                    .as_deref()
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .is_some_and(|code| code == expected_code);
                if ok {
                    self.authed_user = user.to_owned();
                    Ok(Auth::Accept)
                } else {
                    Ok(Auth::reject())
                }
            }
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.lock().await.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let is_loopback = host_to_connect == "127.0.0.1" || host_to_connect == "localhost";
        if !self.policy.allow_loopback_forward || !is_loopback {
            drop(reply);
            return Ok(());
        }
        let Ok(port) = u16::try_from(port_to_connect) else {
            drop(reply);
            return Ok(());
        };
        let Ok(mut upstream) = TcpStream::connect(("127.0.0.1", port)).await else {
            drop(reply);
            return Ok(());
        };
        reply.accept().await;
        tokio::spawn(async move {
            let mut ssh_stream = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut ssh_stream, &mut upstream).await;
        });
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        let cmd = String::from_utf8_lossy(data).trim().to_owned();

        let (stdout, stderr, exit_code) = if cmd == "whoami_node" {
            (
                format!("node={}:user={}\n", self.policy.label, self.authed_user),
                "diag-ok\n".to_owned(),
                0_u32,
            )
        } else if cmd == "emit_large" {
            ("A".repeat(4096), String::new(), 0_u32)
        } else if cmd == "fail_cmd" {
            (
                String::new(),
                "fatal: permission denied\n".to_owned(),
                42_u32,
            )
        } else if cmd.starts_with("tail -n ") {
            emulate_tail_command(&cmd, &self.policy.files)
        } else {
            (format!("ran:{cmd}\n"), String::new(), 0_u32)
        };

        if !stdout.is_empty() {
            session.data(channel, stdout.into_bytes())?;
        }
        if !stderr.is_empty() {
            session.extended_data(channel, 1, stderr.into_bytes())?;
        }
        session.exit_status_request(channel, exit_code)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Ok(mut guard) = self.policy.pty_init.lock() {
            *guard = Some((term.to_owned(), col_width, row_height));
        }
        self.pty_channels.insert(channel, true);
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.pty_channels.insert(channel, true);
        session.channel_success(channel)?;
        session.data(channel, b"PTY-READY\r\n".as_slice())?;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Ok(mut guard) = self.policy.pty_resizes.lock() {
            guard.push((col_width, row_height));
        }
        session.channel_success(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.pty_channels.get(&channel).copied().unwrap_or(false) {
            let text = String::from_utf8_lossy(data);
            if text.trim() == "exit" {
                session.data(channel, b"BYE\r\n".as_slice())?;
                session.exit_status_request(channel, 0)?;
                session.eof(channel)?;
                session.close(channel)?;
            } else {
                session.data(channel, format!("ECHO:{text}").into_bytes())?;
            }
        }
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name != "sftp" {
            session.channel_failure(channel_id)?;
            return Ok(());
        }
        let maybe_channel = self.channels.lock().await.remove(&channel_id);
        let Some(channel) = maybe_channel else {
            session.channel_failure(channel_id)?;
            return Ok(());
        };
        session.channel_success(channel_id)?;
        let sftp_handler = MemorySftpHandler::new(Arc::clone(&self.policy.files));
        russh_sftp::server::run(channel.into_stream(), sftp_handler).await;
        Ok(())
    }
}

/// 解析 `tail -n <N> -- '<path>' [| grep -F -- '<pat>']` 并基于内存文件系统返回模拟结果。
fn emulate_tail_command(
    cmd: &str,
    files: &Arc<StdMutex<BTreeMap<String, MemFsNode>>>,
) -> (String, String, u32) {
    let rest = cmd.trim_start_matches("tail -n ");
    let Some((num_str, after_num)) = rest.split_once(" -- ") else {
        return (String::new(), "bad tail syntax\n".into(), 2);
    };
    let n: usize = num_str.trim().parse().unwrap_or(100);
    let (path_quoted, grep_pat) = match after_num.split_once(" | grep -F -- ") {
        Some((p, g)) => (p.trim(), Some(unquote_posix(g.trim()))),
        None => (after_num.trim(), None),
    };
    let path = unquote_posix(path_quoted);

    let guard = files.lock().expect("lock mem fs");
    let Some(MemFsNode::File(bytes)) = guard.get(&path) else {
        return (
            String::new(),
            format!("tail: cannot open '{path}': No such file\n"),
            1,
        );
    };
    let content = String::from_utf8_lossy(bytes);
    let all_lines: Vec<&str> = content.lines().collect();
    let start = all_lines.len().saturating_sub(n);
    let tail_slice = &all_lines[start..];

    if let Some(pat) = grep_pat {
        let matched: Vec<&str> = tail_slice
            .iter()
            .copied()
            .filter(|line| line.contains(pat.as_str()))
            .collect();
        if matched.is_empty() {
            (String::new(), String::new(), 1)
        } else {
            (format!("{}\n", matched.join("\n")), String::new(), 0)
        }
    } else {
        (format!("{}\n", tail_slice.join("\n")), String::new(), 0)
    }
}

fn unquote_posix(s: &str) -> String {
    let inner = s
        .strip_prefix('\'')
        .and_then(|x| x.strip_suffix('\''))
        .unwrap_or(s);
    inner.replace("'\\''", "'")
}

/// 基于内存 `BTreeMap` 的嵌入式 SFTP 服务端处理器。
struct MemorySftpHandler {
    files: Arc<StdMutex<BTreeMap<String, MemFsNode>>>,
    next_id: u64,
    open_dirs: HashMap<String, (String, bool)>,
    open_files: HashMap<String, String>,
}

impl MemorySftpHandler {
    fn new(files: Arc<StdMutex<BTreeMap<String, MemFsNode>>>) -> Self {
        Self {
            files,
            next_id: 1,
            open_dirs: HashMap::new(),
            open_files: HashMap::new(),
        }
    }

    fn alloc_handle(&mut self, prefix: &str) -> String {
        let id = self.next_id;
        self.next_id += 1;
        format!("{prefix}-{id}")
    }

    fn make_attrs(node: &MemFsNode) -> FileAttributes {
        match node {
            MemFsNode::Dir => FileAttributes {
                size: Some(0),
                permissions: Some(0o040755),
                mtime: Some(1_700_000_000),
                ..Default::default()
            },
            MemFsNode::File(bytes) => FileAttributes {
                size: Some(bytes.len() as u64),
                permissions: Some(0o100644),
                mtime: Some(1_700_000_123),
                ..Default::default()
            },
        }
    }
}

impl SftpServerHandler for MemorySftpHandler {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        let p = String::from_utf8_lossy(path.as_bytes()).into_owned();
        let normalized = if p.is_empty() || p == "." {
            "/".into()
        } else {
            p
        };
        Ok(Name {
            id,
            files: vec![File::dummy(normalized)],
        })
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, Self::Error> {
        let dir = String::from_utf8_lossy(path.as_bytes())
            .trim_end_matches('/')
            .to_owned();
        let key = if dir.is_empty() { "/".to_owned() } else { dir };
        let is_dir = {
            let guard = self.files.lock().expect("lock mem fs");
            matches!(guard.get(&key), Some(MemFsNode::Dir))
        };
        if !is_dir {
            return Err(StatusCode::NoSuchFile);
        }
        let handle = self.alloc_handle("dir");
        self.open_dirs.insert(handle.clone(), (key, false));
        Ok(Handle {
            id,
            handle: SftpHandle::from(handle),
        })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        let Some((dir, done)) = self.open_dirs.get_mut(&key) else {
            return Err(StatusCode::Failure);
        };
        if *done {
            return Err(StatusCode::Eof);
        }
        *done = true;

        let prefix = if dir == "/" {
            "/".to_owned()
        } else {
            format!("{dir}/")
        };
        let guard = self.files.lock().expect("lock mem fs");
        let mut out = Vec::new();
        for (path, node) in guard.iter() {
            if let Some(rest) = path.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                out.push(File::new(rest.to_owned(), Self::make_attrs(node)));
            }
        }
        Ok(Name { id, files: out })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let path = String::from_utf8_lossy(filename.as_bytes()).into_owned();
        {
            let mut guard = self.files.lock().expect("lock mem fs");
            if pflags.contains(OpenFlags::WRITE) || pflags.contains(OpenFlags::CREATE) {
                if pflags.contains(OpenFlags::TRUNCATE) || !guard.contains_key(&path) {
                    guard.insert(path.clone(), MemFsNode::File(Vec::new()));
                }
            } else if !matches!(guard.get(&path), Some(MemFsNode::File(_))) {
                return Err(StatusCode::NoSuchFile);
            }
        }
        let handle = self.alloc_handle("file");
        self.open_files.insert(handle.clone(), path);
        Ok(Handle {
            id,
            handle: SftpHandle::from(handle),
        })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        let Some(path) = self.open_files.get(&key) else {
            return Err(StatusCode::Failure);
        };
        let guard = self.files.lock().expect("lock mem fs");
        let Some(MemFsNode::File(bytes)) = guard.get(path) else {
            return Err(StatusCode::NoSuchFile);
        };
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        if start >= bytes.len() {
            return Err(StatusCode::Eof);
        }
        let end = start.saturating_add(len as usize).min(bytes.len());
        Ok(Data {
            id,
            data: bytes[start..end].to_vec(),
        })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        let Some(path) = self.open_files.get(&key) else {
            return Err(StatusCode::Failure);
        };
        let mut guard = self.files.lock().expect("lock mem fs");
        let Some(MemFsNode::File(bytes)) = guard.get_mut(path) else {
            return Err(StatusCode::NoSuchFile);
        };
        let start = usize::try_from(offset).map_err(|_| StatusCode::Failure)?;
        let end = start.saturating_add(data.len());
        if bytes.len() < end {
            bytes.resize(end, 0);
        }
        bytes[start..end].copy_from_slice(&data);
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "ok".into(),
            language_tag: "en-US".into(),
        })
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        let Some(path) = self.open_files.get(&key) else {
            return Err(StatusCode::Failure);
        };
        let guard = self.files.lock().expect("lock mem fs");
        let Some(node) = guard.get(path) else {
            return Err(StatusCode::NoSuchFile);
        };
        Ok(Attrs {
            id,
            attrs: Self::make_attrs(node),
        })
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let key = String::from_utf8_lossy(path.as_bytes()).into_owned();
        let guard = self.files.lock().expect("lock mem fs");
        let Some(node) = guard.get(&key) else {
            return Err(StatusCode::NoSuchFile);
        };
        Ok(Attrs {
            id,
            attrs: Self::make_attrs(node),
        })
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        self.stat(id, path).await
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        self.open_dirs.remove(&key);
        self.open_files.remove(&key);
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "ok".into(),
            language_tag: "en-US".into(),
        })
    }
}

/// 测试用 `keyboard-interactive` / MFA 回调实现。
struct StaticMfaCallback {
    code: String,
    seen_challenges: Arc<StdMutex<Vec<SshMfaChallenge>>>,
}

impl SshMfaCallback for StaticMfaCallback {
    fn respond<'a>(
        &'a self,
        challenge: SshMfaChallenge,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, ConnError>> + Send + 'a>> {
        Box::pin(async move {
            let count = challenge.prompts.len();
            if let Ok(mut guard) = self.seen_challenges.lock() {
                guard.push(challenge);
            }
            Ok(vec![self.code.clone(); count])
        })
    }
}

async fn new_vault_and_manager(
    known_hosts_path: PathBuf,
) -> (Arc<Vault<InMemorySecretStore>>, SshConnectionManager) {
    let vault = Arc::new(Vault::open_in_memory().await.expect("in-memory vault"));
    let mgr = SshConnectionManager::with_config(
        Arc::clone(&vault),
        SshConfig {
            connect_timeout: Duration::from_secs(5),
            default_op_timeout: Duration::from_secs(5),
            keepalive_interval: Some(Duration::from_secs(30)),
            known_hosts_path: Some(known_hosts_path),
            enable_ssh_agent: false,
            ..SshConfig::default()
        },
    );
    (vault, mgr)
}

async fn create_ssh_conn(
    vault: &Vault<InMemorySecretStore>,
    name: &str,
    port: u16,
    username: &str,
    password: Option<&str>,
    ssh_options: Option<SshOptions>,
) -> ConnectionRecord {
    let mut input = NewConnection::network(name, ConnectionKind::Ssh, "127.0.0.1", Some(port));
    input.username = Some(username.to_owned());
    input.ssh_options = ssh_options;
    let secret = password.map(SecretString::new);
    vault
        .create_connection(input, secret.as_ref())
        .await
        .expect("create ssh conn")
}

#[tokio::test]
async fn known_hosts_strict_rejects_unknown_and_changed_and_accepts_trusted_key() {
    let dir = TempTestDir::new("known-hosts");
    let kh_path = dir.file("known_hosts");

    let key_v1 = make_test_ed25519_key(1);
    let key_v2 = make_test_ed25519_key(2);
    let policy = MockSshPolicy::with_password("kh-node", "ops", "kh-pass-01");
    let server_v1 = EmbeddedSshServer::start(key_v1, policy.clone()).await;
    let port = server_v1.port;
    let fp_v1 = public_key_fingerprint_sha256(&server_v1.host_pubkey);

    let (vault, mgr) = new_vault_and_manager(kh_path.clone()).await;
    let rec = create_ssh_conn(&vault, "kh-ssh", port, "ops", Some("kh-pass-01"), None).await;

    // 1. 首次连接未录入 known_hosts：必须拒绝并返回算法与 SHA-256 指纹。
    let err_unknown = mgr
        .ssh_exec(rec.connection_ref(), "whoami_node", None)
        .await
        .expect_err("unknown host key must be rejected");
    match err_unknown {
        ConnError::SshHostKeyUntrusted {
            host,
            port: err_port,
            algorithm,
            fingerprint,
            reason,
        } => {
            assert_eq!(host, "127.0.0.1");
            assert_eq!(err_port, port);
            assert_eq!(algorithm, "ssh-ed25519");
            assert_eq!(fingerprint, fp_v1);
            assert_eq!(reason, HostKeyRejectReason::Unknown);
        }
        other => panic!("期望 SshHostKeyUntrusted(Unknown)，实际：{other:?}"),
    }

    // 2. 人工核验指纹后录入信任，再次连接成功执行命令。
    mgr.trust_host_key("127.0.0.1", port, &server_v1.host_pubkey, None)
        .expect("trust host key");
    let ok_res = mgr
        .ssh_exec(rec.connection_ref(), "whoami_node", None)
        .await
        .expect("trusted host must succeed");
    assert_eq!(ok_res.stdout.trim(), "node=kh-node:user=ops");
    assert_eq!(ok_res.exit_code, Some(0));

    // 3. 服务端更换主机密钥后（模拟 MITM/重装），严格校验必须拦截并报告 Changed + 新指纹。
    server_v1.stop();
    let server_v2 = EmbeddedSshServer::start(key_v2, policy).await;
    let fp_v2 = public_key_fingerprint_sha256(&server_v2.host_pubkey);
    // 将旧密钥写入新端口条目，再连新密钥服务端触发 Changed。
    let old_key = make_test_ed25519_key(1).public_key().clone();
    mgr.trust_host_key("127.0.0.1", server_v2.port, &old_key, None)
        .expect("record old key on server_v2 port");

    let rec2 = create_ssh_conn(
        &vault,
        "kh-ssh-mitm",
        server_v2.port,
        "ops",
        Some("kh-pass-01"),
        None,
    )
    .await;

    let err_changed = mgr
        .ssh_exec(rec2.connection_ref(), "whoami_node", None)
        .await
        .expect_err("changed host key must be rejected");
    match err_changed {
        ConnError::SshHostKeyUntrusted {
            fingerprint,
            reason,
            ..
        } => {
            assert_eq!(fingerprint, fp_v2);
            assert!(matches!(
                reason,
                HostKeyRejectReason::Changed { line: Some(_) }
            ));
        }
        other => panic!("期望 SshHostKeyUntrusted(Changed)，实际：{other:?}"),
    }
}

#[tokio::test]
async fn auth_supports_password_encrypted_key_mfa_and_never_leaks_secrets() {
    let dir = TempTestDir::new("auth-matrix");
    let kh_path = dir.file("known_hosts");

    // 构造运行时加密 Ed25519 客户端私钥（带高熵口令）。
    let client_key = make_test_ed25519_key(11);
    let client_pub = client_key.public_key().clone();
    let (passphrase, pass_core) = make_high_entropy_secret("KeyPass");
    let encrypted_key = client_key
        .encrypt_with(
            Cipher::Aes256Ctr,
            Kdf::Bcrypt {
                salt: vec![0x5a; 16],
                rounds: 4,
            },
            0x1234_5678,
            &passphrase,
        )
        .expect("encrypt runtime test key");
    let key_pem = encrypted_key
        .to_openssh(LineEnding::LF)
        .expect("encode encrypted openssh key");
    let key_file_path = dir.file("id_ed25519_enc");
    std::fs::write(&key_file_path, key_pem.as_bytes()).expect("write temp key file");

    let (real_pw, _pw_core) = make_high_entropy_secret("RealPw");
    let (wrong_pw, wrong_pw_core) = make_high_entropy_secret("WrongPw");
    let (wrong_passphrase, wrong_pass_core) = make_high_entropy_secret("BadPass");
    let (mfa_code, _mfa_core) = make_high_entropy_secret("OtpOk");
    let (wrong_mfa_code, wrong_mfa_core) = make_high_entropy_secret("OtpBad");

    // A. 密码认证 + 错密码零泄露
    let pw_server = EmbeddedSshServer::start(
        make_test_ed25519_key(12),
        MockSshPolicy::with_password("pw-node", "ops", &real_pw),
    )
    .await;
    let (vault, mgr) = new_vault_and_manager(kh_path.clone()).await;
    mgr.trust_host_key("127.0.0.1", pw_server.port, &pw_server.host_pubkey, None)
        .expect("trust pw server");

    let pw_rec = create_ssh_conn(
        &vault,
        "pw-ssh",
        pw_server.port,
        "ops",
        Some(&wrong_pw),
        None,
    )
    .await;

    let err_pw = mgr
        .ssh_exec(pw_rec.connection_ref(), "whoami_node", None)
        .await
        .expect_err("wrong password must fail");
    assert!(matches!(err_pw, ConnError::SshAuthFailed { .. }));
    assert_no_secret_leak("ssh-wrong-password", &err_pw, &wrong_pw, &wrong_pw_core);
    let mgr_dbg = format!("{mgr:?}");
    assert!(
        !mgr_dbg.contains(&wrong_pw_core),
        "SshConnectionManager Debug 不得泄露口令"
    );

    vault
        .set_secret(
            pw_rec.connection_ref(),
            SecretKind::Password,
            &SecretString::new(&real_pw),
        )
        .await
        .expect("set real pw");
    let ok_pw = mgr
        .ssh_exec(pw_rec.connection_ref(), "whoami_node", None)
        .await
        .expect("password auth succeeds");
    assert_eq!(ok_pw.stdout.trim(), "node=pw-node:user=ops");

    // B. 加密私钥 + keyboard-interactive MFA 双因素（partial_success）+ 口令/OTP 零泄露
    let mut mfa_policy = MockSshPolicy::with_password("mfa-bastion", "secops", "unused");
    mfa_policy.expected_password = None;
    mfa_policy.expected_pubkey = Some(client_pub);
    mfa_policy.expected_mfa_code = Some(mfa_code.clone());
    mfa_policy.require_pubkey_then_mfa = true;

    let mfa_server = EmbeddedSshServer::start(make_test_ed25519_key(13), mfa_policy).await;
    mgr.trust_host_key("127.0.0.1", mfa_server.port, &mfa_server.host_pubkey, None)
        .expect("trust mfa server");

    let mfa_rec = create_ssh_conn(
        &vault,
        "mfa-ssh",
        mfa_server.port,
        "secops",
        None,
        Some(SshOptions {
            identity_file: Some(key_file_path.to_string_lossy().into_owned()),
            identities_only: Some(true),
            ..Default::default()
        }),
    )
    .await;

    // B1. 错误私钥口令：必须失败且绝不泄露口令
    vault
        .set_secret(
            mfa_rec.connection_ref(),
            SecretKind::SshPassphrase,
            &SecretString::new(&wrong_passphrase),
        )
        .await
        .expect("set wrong passphrase");
    let err_bad_pass = mgr
        .ssh_exec(mfa_rec.connection_ref(), "whoami_node", None)
        .await
        .expect_err("wrong passphrase must fail");
    assert!(matches!(err_bad_pass, ConnError::SshAuthFailed { .. }));
    assert_no_secret_leak(
        "ssh-bad-passphrase",
        &err_bad_pass,
        &wrong_passphrase,
        &wrong_pass_core,
    );

    // B2. 正确私钥口令但未提供 MFA 回调：私钥 partial_success 后因缺 MFA 回调被拒绝
    vault
        .set_secret(
            mfa_rec.connection_ref(),
            SecretKind::SshPassphrase,
            &SecretString::new(&passphrase),
        )
        .await
        .expect("set valid passphrase");
    let err_no_mfa = mgr
        .ssh_exec(mfa_rec.connection_ref(), "whoami_node", None)
        .await
        .expect_err("missing MFA callback must fail");
    assert!(matches!(err_no_mfa, ConnError::SshAuthFailed { .. }));
    assert_no_secret_leak("ssh-no-mfa-cb", &err_no_mfa, &passphrase, &pass_core);

    // B3. 提供错误 MFA 一次性码：失败且 OTP 零泄露
    let seen_bad = Arc::new(StdMutex::new(Vec::new()));
    let mut bad_opts = mgr.default_connect_options();
    bad_opts.mfa_callback = Some(Arc::new(StaticMfaCallback {
        code: wrong_mfa_code.clone(),
        seen_challenges: Arc::clone(&seen_bad),
    }));
    let err_bad_otp = mgr
        .ssh_exec_with_options(
            mfa_rec.connection_ref(),
            "whoami_node",
            None,
            None,
            &bad_opts,
        )
        .await
        .expect_err("wrong OTP must fail");
    assert!(matches!(err_bad_otp, ConnError::SshAuthFailed { .. }));
    assert_no_secret_leak(
        "ssh-bad-otp",
        &err_bad_otp,
        &wrong_mfa_code,
        &wrong_mfa_core,
    );

    // B4. 提供正确加密私钥 + 正确 MFA 回调：两因素全部通过！
    let seen_ok = Arc::new(StdMutex::new(Vec::new()));
    let mut ok_opts = mgr.default_connect_options();
    ok_opts.mfa_callback = Some(Arc::new(StaticMfaCallback {
        code: mfa_code,
        seen_challenges: Arc::clone(&seen_ok),
    }));
    let ok_mfa = mgr
        .ssh_exec_with_options(
            mfa_rec.connection_ref(),
            "whoami_node",
            None,
            None,
            &ok_opts,
        )
        .await
        .expect("pubkey + MFA must succeed");
    assert_eq!(ok_mfa.stdout.trim(), "node=mfa-bastion:user=secops");

    let challenges = seen_ok.lock().expect("lock challenges");
    assert_eq!(challenges.len(), 1);
    assert_eq!(challenges[0].name, "OpsKeel Bastion MFA");
    assert_eq!(
        challenges[0].prompts,
        vec![SshAuthPrompt {
            prompt: "Verification code:".into(),
            echo: false,
        }]
    );
}

#[tokio::test]
async fn proxy_jump_multi_hop_chains_bastion_to_target_and_enforces_known_hosts() {
    let dir = TempTestDir::new("proxy-jump");
    let kh_path = dir.file("known_hosts");

    let bastion = EmbeddedSshServer::start(
        make_test_ed25519_key(21),
        MockSshPolicy::with_password("bastion-hop", "jumpuser", "bastion-pw"),
    )
    .await;
    let target = EmbeddedSshServer::start(
        make_test_ed25519_key(22),
        MockSshPolicy::with_password("target-node", "appuser", "target-pw"),
    )
    .await;

    let (vault, mgr) = new_vault_and_manager(kh_path).await;

    let _bastion_rec = create_ssh_conn(
        &vault,
        "bastion",
        bastion.port,
        "jumpuser",
        Some("bastion-pw"),
        None,
    )
    .await;

    let target_rec = create_ssh_conn(
        &vault,
        "target",
        target.port,
        "appuser",
        Some("target-pw"),
        Some(SshOptions {
            proxy_jump: Some("bastion".into()),
            ..Default::default()
        }),
    )
    .await;

    // 仅信任跳板机、尚未信任目标机：第二跳仍须执行严格 known_hosts 校验并拒绝。
    mgr.trust_host_key("127.0.0.1", bastion.port, &bastion.host_pubkey, None)
        .expect("trust bastion");
    let err_hop2 = mgr
        .ssh_exec(target_rec.connection_ref(), "whoami_node", None)
        .await
        .expect_err("untrusted second hop must be rejected");
    match err_hop2 {
        ConnError::SshHostKeyUntrusted {
            port,
            fingerprint,
            reason,
            ..
        } => {
            assert_eq!(port, target.port);
            assert_eq!(
                fingerprint,
                public_key_fingerprint_sha256(&target.host_pubkey)
            );
            assert_eq!(reason, HostKeyRejectReason::Unknown);
        }
        other => panic!("期望目标机 SshHostKeyUntrusted，实际：{other:?}"),
    }

    // 信任目标机后，经 ProxyJump 成功连接并执行命令。
    mgr.trust_host_key("127.0.0.1", target.port, &target.host_pubkey, None)
        .expect("trust target");
    let jumped = mgr
        .ssh_exec(target_rec.connection_ref(), "whoami_node", None)
        .await
        .expect("proxy jump ssh_exec must succeed");
    assert_eq!(jumped.stdout.trim(), "node=target-node:user=appuser");
    assert_eq!(jumped.exit_code, Some(0));
}

#[tokio::test]
async fn ssh_exec_truncation_and_tail_log_filtering() {
    let dir = TempTestDir::new("exec-tail");
    let kh_path = dir.file("known_hosts");

    let server = EmbeddedSshServer::start(
        make_test_ed25519_key(31),
        MockSshPolicy::with_password("exec-node", "ops", "exec-pw"),
    )
    .await;
    let (vault, mgr) = new_vault_and_manager(kh_path).await;
    mgr.trust_host_key("127.0.0.1", server.port, &server.host_pubkey, None)
        .expect("trust exec server");

    let rec = create_ssh_conn(
        &vault,
        "exec-ssh",
        server.port,
        "ops",
        Some("exec-pw"),
        None,
    )
    .await;

    // 1. 常规输出 + stderr + 退出码
    let ok = mgr
        .ssh_exec(rec.connection_ref(), "whoami_node", None)
        .await
        .expect("exec ok");
    assert_eq!(ok.stdout.trim(), "node=exec-node:user=ops");
    assert_eq!(ok.stderr.trim(), "diag-ok");
    assert_eq!(ok.exit_code, Some(0));
    assert!(!ok.truncated);

    // 2. 非零退出码
    let failed = mgr
        .ssh_exec(rec.connection_ref(), "fail_cmd", None)
        .await
        .expect("non-zero exec returns result");
    assert_eq!(failed.exit_code, Some(42));
    assert!(failed.stderr.contains("permission denied"));

    // 3. 输出字节上限截断
    let opts = mgr.default_connect_options();
    let bounded = mgr
        .ssh_exec_with_options(rec.connection_ref(), "emit_large", None, Some(128), &opts)
        .await
        .expect("bounded exec");
    assert_eq!(bounded.stdout.len(), 128);
    assert!(bounded.truncated);

    // 4. ssh_tail_log：尾部 N 行、grep 命中、grep 无匹配空结果（不报错）、不存在文件报错
    let mut tail_req = SshTailLogRequest::new("/var/log/app.log");
    tail_req.lines = Some(2);
    let tail_res = mgr
        .ssh_tail_log(rec.connection_ref(), &tail_req)
        .await
        .expect("tail last 2");
    assert_eq!(tail_res.lines.len(), 2);
    assert!(tail_res.lines[0].contains("recovered"));
    assert!(tail_res.lines[1].contains("disk full"));

    let mut grep_req = SshTailLogRequest::new("/var/log/app.log");
    grep_req.lines = Some(10);
    grep_req.grep = Some("ERROR".into());
    let grep_res = mgr
        .ssh_tail_log(rec.connection_ref(), &grep_req)
        .await
        .expect("tail grep ERROR");
    assert_eq!(grep_res.lines.len(), 2);
    assert!(grep_res.lines.iter().all(|l| l.contains("ERROR")));

    let mut empty_grep = SshTailLogRequest::new("/var/log/app.log");
    empty_grep.grep = Some("NO_SUCH_PATTERN_XYZ".into());
    let empty_res = mgr
        .ssh_tail_log(rec.connection_ref(), &empty_grep)
        .await
        .expect("grep exit 1 with empty stderr must return empty result");
    assert!(empty_res.lines.is_empty());

    let missing_err = mgr
        .ssh_tail_log(
            rec.connection_ref(),
            &SshTailLogRequest::new("/var/log/missing.log"),
        )
        .await
        .expect_err("missing log file must fail");
    assert!(matches!(missing_err, ConnError::SshChannelFailed { .. }));
}

#[tokio::test]
async fn pty_channel_supports_bidirectional_io_resize_and_clean_close() {
    let dir = TempTestDir::new("pty");
    let kh_path = dir.file("known_hosts");

    let server = EmbeddedSshServer::start(
        make_test_ed25519_key(41),
        MockSshPolicy::with_password("pty-node", "ops", "pty-pw"),
    )
    .await;
    let (vault, mgr) = new_vault_and_manager(kh_path).await;
    mgr.trust_host_key("127.0.0.1", server.port, &server.host_pubkey, None)
        .expect("trust pty server");

    let rec = create_ssh_conn(&vault, "pty-ssh", server.port, "ops", Some("pty-pw"), None).await;

    let mut pty_opts = PtyOpenOptions::new(120, 40);
    pty_opts.connect = mgr.default_connect_options();
    let pty = mgr
        .open_pty(rec.connection_ref(), pty_opts)
        .await
        .expect("open_pty");
    assert_eq!(pty.connection_ref(), rec.connection_ref());
    assert!(!pty.is_closed());

    // 接收初始欢迎横幅
    let banner = tokio::time::timeout(Duration::from_secs(3), pty.recv_output())
        .await
        .expect("banner timeout")
        .expect("banner recv")
        .expect("banner bytes");
    assert_eq!(String::from_utf8_lossy(&banner), "PTY-READY\r\n");

    // 双向交互写入与回显
    pty.write_input(b"ping-terminal\n")
        .await
        .expect("write_input");
    let echoed = tokio::time::timeout(Duration::from_secs(3), pty.recv_output())
        .await
        .expect("echo timeout")
        .expect("echo recv")
        .expect("echo bytes");
    assert_eq!(String::from_utf8_lossy(&echoed), "ECHO:ping-terminal\n");

    // 窗口 resize 通知并校验服务端记录
    pty.resize(160, 50).await.expect("resize pty");
    for _ in 0..20 {
        if server
            .policy
            .pty_resizes
            .lock()
            .expect("lock resizes")
            .contains(&(160, 50))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        *server.policy.pty_init.lock().expect("lock pty_init"),
        Some(("xterm-256color".into(), 120, 40))
    );
    assert!(
        server
            .policy
            .pty_resizes
            .lock()
            .expect("lock resizes")
            .contains(&(160, 50))
    );

    // 关闭 PTY 并校验关闭后拒绝写入
    pty.close().await.expect("close pty");
    assert!(pty.is_closed());
    let err_after_close = pty
        .write_input(b"after-close")
        .await
        .expect_err("write after close must fail");
    assert!(matches!(err_after_close, ConnError::SessionClosed { .. }));
}

#[tokio::test]
async fn sftp_list_read_bounded_truncation_and_write_roundtrip() {
    let dir = TempTestDir::new("sftp");
    let kh_path = dir.file("known_hosts");

    let server = EmbeddedSshServer::start(
        make_test_ed25519_key(51),
        MockSshPolicy::with_password("sftp-node", "ops", "sftp-pw"),
    )
    .await;
    let (vault, mgr) = new_vault_and_manager(kh_path).await;
    mgr.trust_host_key("127.0.0.1", server.port, &server.host_pubkey, None)
        .expect("trust sftp server");

    let rec = create_ssh_conn(
        &vault,
        "sftp-ssh",
        server.port,
        "ops",
        Some("sftp-pw"),
        None,
    )
    .await;

    // 1. sftp_list
    let listed = mgr
        .sftp_list(rec.connection_ref(), "/workspace", None)
        .await
        .expect("sftp_list");
    let names: Vec<&str> = listed.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["alpha.txt", "big.dat", "sub"]);
    assert_eq!(listed.entries[0].kind, FileKind::File);
    assert_eq!(listed.entries[0].size, Some(13));
    assert_eq!(listed.entries[2].kind, FileKind::Dir);
    let core_entry = listed.entries[0].clone().into_file_entry();
    assert_eq!(core_entry.kind, FileKind::File);

    // 2. sftp_write + sftp_read 完整往返
    let payload = b"OpsKeel SFTP roundtrip payload \xe4\xb8\xad\xe6\x96\x87\n";
    let written = mgr
        .sftp_write(
            rec.connection_ref(),
            "/workspace/written.txt",
            payload,
            None,
        )
        .await
        .expect("sftp_write");
    assert_eq!(written.bytes_written, payload.len());

    let read_back = mgr
        .sftp_read(rec.connection_ref(), "/workspace/written.txt", None, None)
        .await
        .expect("sftp_read");
    assert_eq!(read_back.content, payload);
    assert_eq!(read_back.bytes_read, payload.len());
    assert!(!read_back.truncated);
    assert_eq!(read_back.total_size, Some(payload.len() as u64));

    // 3. sftp_read 有字节上限早停截断（远端 128 KiB 文件，限制读 4096 字节）
    let truncated = mgr
        .sftp_read(rec.connection_ref(), "/workspace/big.dat", Some(4096), None)
        .await
        .expect("bounded sftp_read");
    assert_eq!(truncated.bytes_read, 4096);
    assert_eq!(truncated.content.len(), 4096);
    assert!(truncated.truncated);
    assert_eq!(truncated.total_size, Some(128 * 1024));
}

/// 启动一个本机 TCP echo 服务（仅绑 `127.0.0.1:0`），用于验证 SSH 隧道双向转发。
async fn start_loopback_echo_service() -> (u16, AbortHandle) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind echo listener");
    let port = listener.local_addr().expect("echo addr").port();
    let join = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let mut reply = b"ECHO:".to_vec();
                    reply.extend_from_slice(&buf[..n]);
                    if stream.write_all(&reply).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (port, join.abort_handle())
}

#[tokio::test]
async fn local_tunnel_and_db_tunnel_enforce_loopback_forward_tcp_and_reclaim_port() {
    let dir = TempTestDir::new("tunnel");
    let kh_path = dir.file("known_hosts");

    let (echo_port, echo_abort) = start_loopback_echo_service().await;
    let server = EmbeddedSshServer::start(
        make_test_ed25519_key(61),
        MockSshPolicy::with_password("tunnel-node", "ops", "tunnel-pw"),
    )
    .await;
    let (vault, mgr) = new_vault_and_manager(kh_path).await;
    mgr.trust_host_key("127.0.0.1", server.port, &server.host_pubkey, None)
        .expect("trust tunnel server");

    let rec = create_ssh_conn(
        &vault,
        "tunnel-ssh",
        server.port,
        "ops",
        Some("tunnel-pw"),
        None,
    )
    .await;

    // 1. 禁止默认绑定 0.0.0.0（在建连前快速失败）
    let bad_spec = LocalForwardSpec {
        bind_host: Some("0.0.0.0".into()),
        local_port: 0,
        remote_host: "127.0.0.1".into(),
        remote_port: echo_port,
        allow_non_loopback: false,
    };
    let rejected = mgr
        .open_local_tunnel(rec.connection_ref(), &bad_spec)
        .await
        .expect_err("0.0.0.0 bind must be rejected by default");
    assert!(matches!(rejected, ConnError::TunnelBindRejected { .. }));

    // 2. 默认 bind_host = None 强制绑定 127.0.0.1，转发真实 TCP 流量，stop() 后确定性回收端口
    let spec = LocalForwardSpec {
        bind_host: None,
        local_port: 0,
        remote_host: "127.0.0.1".into(),
        remote_port: echo_port,
        allow_non_loopback: false,
    };
    let mut tunnel = mgr
        .open_local_tunnel(rec.connection_ref(), &spec)
        .await
        .expect("open_local_tunnel");
    assert_eq!(tunnel.local_addr().ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert!(tunnel.is_active());
    let tunnel_port = tunnel.local_port();

    {
        let mut client = TcpStream::connect(("127.0.0.1", tunnel_port))
            .await
            .expect("connect via tunnel");
        client
            .write_all(b"hello-via-ssh-tunnel")
            .await
            .expect("write to tunnel");
        let mut buf = [0u8; 64];
        let n = client.read(&mut buf).await.expect("read from tunnel");
        assert_eq!(&buf[..n], b"ECHO:hello-via-ssh-tunnel");
    }

    tunnel.stop().await;
    assert!(!tunnel.is_active());
    // 确定性端口回收验证：stop() 返回后立即重新绑定同一本地端口必须成功。
    let rebound = TcpListener::bind(("127.0.0.1", tunnel_port))
        .await
        .expect("port must be reclaimed deterministically after stop()");
    drop(rebound);

    // 3. DB-over-SSH 环回隧道：endpoint_override 指向 127.0.0.1 + Drop 后确定性回收端口
    let db_tunnel = mgr
        .open_db_tunnel(rec.connection_ref(), "127.0.0.1", echo_port)
        .await
        .expect("open_db_tunnel");
    let ep = db_tunnel.endpoint_override();
    assert_eq!(ep.host, "127.0.0.1");
    assert_eq!(ep.port, db_tunnel.local_port());

    {
        let mut client = TcpStream::connect((ep.host.as_str(), ep.port))
            .await
            .expect("connect via db tunnel");
        client
            .write_all(b"db-over-ssh-wire")
            .await
            .expect("write db tunnel");
        let mut buf = [0u8; 64];
        let n = client.read(&mut buf).await.expect("read db tunnel");
        assert_eq!(&buf[..n], b"ECHO:db-over-ssh-wire");
    }

    let db_port = db_tunnel.local_port();
    drop(db_tunnel);

    // Drop 中止监听任务后短暂轮询确认端口已被确定性释放。
    let mut reclaimed = false;
    for _ in 0..25 {
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", db_port)).await {
            drop(listener);
            reclaimed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        reclaimed,
        "Drop DbTunnelHandle 后本地端口 {db_port} 必须被确定性回收"
    );

    echo_abort.abort();
}

#[tokio::test]
async fn host_key_policy_in_options_inherits_manager_known_hosts_path() {
    let dir = TempTestDir::new("inherit-kh");
    let kh_path = dir.file("known_hosts");
    let server = EmbeddedSshServer::start(
        make_test_ed25519_key(71),
        MockSshPolicy::with_password("inherit-node", "ops", "pw"),
    )
    .await;
    let (vault, mgr) = new_vault_and_manager(kh_path).await;
    mgr.trust_host_key("127.0.0.1", server.port, &server.host_pubkey, None)
        .expect("trust");

    let rec = create_ssh_conn(&vault, "inherit-ssh", server.port, "ops", Some("pw"), None).await;

    // 显式使用默认 HostKeyPolicy::Strict { known_hosts_path: None }，open_pty 应自动继承管理器路径。
    let pty_opts = PtyOpenOptions {
        cols: 80,
        rows: 24,
        term: "xterm-256color".into(),
        open_timeout: Some(Duration::from_secs(5)),
        connect: SshConnectOptions {
            host_key_policy: HostKeyPolicy::Strict {
                known_hosts_path: None,
            },
            enable_ssh_agent: false,
            ..SshConnectOptions::default()
        },
    };
    let pty = mgr
        .open_pty(rec.connection_ref(), pty_opts)
        .await
        .expect("open_pty inherits manager known_hosts_path");
    pty.close().await.expect("close");
}

#[tokio::test]
async fn tunnel_auto_reclaims_loopback_port_on_remote_ssh_disconnect() {
    let dir = TempTestDir::new("tunnel-remote-drop");
    let kh_path = dir.file("known_hosts");

    let (echo_port, echo_abort) = start_loopback_echo_service().await;
    let (vault, mgr) = new_vault_and_manager(kh_path).await;

    // 场景 A：直连 SSH 远端突然断线，不调用 stop()/drop() 也必须自动回收本地监听端口。
    let direct_server = EmbeddedSshServer::start(
        make_test_ed25519_key(81),
        MockSshPolicy::with_password("drop-node", "ops", "drop-pw"),
    )
    .await;
    mgr.trust_host_key(
        "127.0.0.1",
        direct_server.port,
        &direct_server.host_pubkey,
        None,
    )
    .expect("trust direct server");
    let direct_rec = create_ssh_conn(
        &vault,
        "drop-direct",
        direct_server.port,
        "ops",
        Some("drop-pw"),
        None,
    )
    .await;

    let spec = LocalForwardSpec::loopback(0, "127.0.0.1", echo_port);
    let direct_tunnel = mgr
        .open_local_tunnel(direct_rec.connection_ref(), &spec)
        .await
        .expect("open direct tunnel");
    let direct_local_port = direct_tunnel.local_port();
    assert!(direct_tunnel.is_active());

    {
        let mut client = TcpStream::connect(("127.0.0.1", direct_local_port))
            .await
            .expect("connect direct tunnel before disconnect");
        client.write_all(b"before-drop").await.unwrap();
        let mut buf = [0u8; 32];
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ECHO:before-drop");
    }

    // 强制关闭远端 SSH 服务端，刻意保持 direct_tunnel 存活（不调 stop 也不 drop）。
    direct_server.stop();

    let mut direct_reclaimed = false;
    for _ in 0..50 {
        if !direct_tunnel.is_active()
            && let Ok(listener) = TcpListener::bind(("127.0.0.1", direct_local_port)).await
        {
            drop(listener);
            direct_reclaimed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        direct_reclaimed,
        "远端 SSH 断线后即使未调用 stop()/drop()，本地端口 {direct_local_port} 仍必须自动回收"
    );
    drop(direct_tunnel);

    // 场景 B：ProxyJump 多级跳板链路中跳板机断线，同样触发本地端口自动回收。
    let bastion = EmbeddedSshServer::start(
        make_test_ed25519_key(82),
        MockSshPolicy::with_password("drop-bastion", "jump", "jump-pw"),
    )
    .await;
    let target = EmbeddedSshServer::start(
        make_test_ed25519_key(83),
        MockSshPolicy::with_password("drop-target", "app", "app-pw"),
    )
    .await;
    mgr.trust_host_key("127.0.0.1", bastion.port, &bastion.host_pubkey, None)
        .expect("trust bastion");
    mgr.trust_host_key("127.0.0.1", target.port, &target.host_pubkey, None)
        .expect("trust target");

    let _bastion_rec = create_ssh_conn(
        &vault,
        "drop-bastion",
        bastion.port,
        "jump",
        Some("jump-pw"),
        None,
    )
    .await;
    let target_rec = create_ssh_conn(
        &vault,
        "drop-target",
        target.port,
        "app",
        Some("app-pw"),
        Some(SshOptions {
            proxy_jump: Some("drop-bastion".into()),
            ..Default::default()
        }),
    )
    .await;

    let jump_tunnel = mgr
        .open_local_tunnel(target_rec.connection_ref(), &spec)
        .await
        .expect("open jumped tunnel");
    let jump_local_port = jump_tunnel.local_port();
    assert!(jump_tunnel.is_active());

    {
        let mut client = TcpStream::connect(("127.0.0.1", jump_local_port))
            .await
            .expect("connect jumped tunnel");
        client.write_all(b"via-jump").await.unwrap();
        let mut buf = [0u8; 32];
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ECHO:via-jump");
    }

    // 仅断开跳板机（目标机仍存活），刻意保持 jump_tunnel 不调用 stop()/drop()。
    bastion.stop();

    let mut jump_reclaimed = false;
    for _ in 0..50 {
        if !jump_tunnel.is_active()
            && let Ok(listener) = TcpListener::bind(("127.0.0.1", jump_local_port)).await
        {
            drop(listener);
            jump_reclaimed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        jump_reclaimed,
        "ProxyJump 跳板断线后即使未调用 stop()/drop()，本地端口 {jump_local_port} 仍必须自动回收"
    );
    drop(jump_tunnel);
    target.stop();
    echo_abort.abort();
}
