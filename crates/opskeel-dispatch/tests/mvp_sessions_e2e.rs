//! T032 端到端集成测试集：`opskeel-dispatch` 双通道受控会话管辖与全量 15+ MVP 能力合龙。
//!
//! 严格遵守 `AGENTS.md` §3.4 与跨平台约束（macOS / Linux / Windows）：
//! - 数据库测试均使用 `std::env::temp_dir()` 下的隔离临时 SQLite 文件；
//! - SSH / SFTP / PTY / 端口转发 / 日志流测试均使用本机 `127.0.0.1:0` 内存嵌入式 `russh::server` + `russh_sftp::server`
//!   （运行时种子动态生成 Ed25519 主机密钥 + 严格 `known_hosts` 校验，仓库零私钥字面量）；
//! - Redis 测试使用本机 `127.0.0.1:0` 轻量纯 Rust RESP2 内存服务器；
//! - Unix 权限 `0o600` 校验均包在 `#[cfg(unix)]` 中。

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use opskeel_audit::{
    AuditDecision, AuditFilter, AuditStore, GapReason, SessionAuditStore, SessionFilter,
    SessionIntegrity, SessionStartedEvent, SessionType,
};
use opskeel_core::{
    CapabilityId, ConnectionRef, Environment, InvokeRequest, OutputBody, PreviewDetail, Principal,
    RiskCode, RiskLevel, Uuid,
};
use opskeel_dispatch::{
    ApprovalAction, ApprovalError, CAP_DB_EDIT_ROWS, CAP_DB_EXPLAIN, CAP_DB_EXPORT, CAP_DB_IMPORT,
    CAP_DB_LIST_CONNECTIONS, CAP_DB_QUERY, CAP_DB_SCHEMA, CAP_META_AUDIT_SEARCH,
    CAP_META_IMPORT_LEGACY, CAP_REDIS_COMMAND, CAP_REDIS_GET, CAP_REDIS_SCAN, CAP_SESSION_DB_OPEN,
    CAP_SESSION_DB_QUERY, CAP_SESSION_PTY_CAPTURE_AI, CAP_SESSION_PTY_OPEN,
    CAP_SESSION_STREAM_CLOSE, CAP_SESSION_STREAM_OPEN, CAP_SESSION_TUNNEL_OPEN, CAP_SFTP_LIST,
    CAP_SFTP_READ, CAP_SFTP_WRITE, CAP_SSH_EXEC, CAP_SSH_TAIL_LOG, CapabilityBundle,
    ConnectionKind, DbSessionOpenOptions, DispatchError, Dispatcher, DispatcherConfig,
    EnvironmentRule, EnvironmentRuleMatcher, HostKeyPolicy, LegacyImportFormat, LocalForwardSpec,
    NewConnection, PtyAdmissionConfirmation, PtySessionEvent, PtySessionOpenOptions, SecretKind,
    SecretString, SshConfig, SshConnectOptions, StreamEvent, StreamSessionOpenOptions,
    UpdateConnection,
};
use russh::keys::PrivateKey;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::server::{
    Auth, ChannelOpenHandle, Config as ServerConfig, Handler as ServerHandler, Msg, Session,
};
use russh::{Channel, ChannelId, Pty};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, SftpString, Status,
    StatusCode, Version,
};
use russh_sftp::server::Handler as SftpServerHandler;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{Connection, SqliteConnection};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::AbortHandle;

// ========================================================================= 公共测试夹具

struct TempSandbox {
    dir: PathBuf,
}

impl TempSandbox {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("opskeel-dispatch-t032-{tag}-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("create temp sandbox dir");
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
}

impl Drop for TempSandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn human() -> Principal {
    Principal::Human {
        device: "desktop-t032".into(),
    }
}

fn all_automated_principals(mcp_grant_id: Uuid) -> Vec<Principal> {
    vec![
        Principal::BuiltinAgent {
            session: Uuid::now_v7(),
            model: "test-model".into(),
        },
        Principal::McpClient {
            client: "cursor".into(),
            grant: mcp_grant_id,
        },
        Principal::AcpAgent {
            session: Uuid::now_v7(),
            agent: "codex".into(),
        },
        Principal::Cli { tty: true },
        Principal::Cli { tty: false },
    ]
}

fn req(principal: Principal, target: Option<ConnectionRef>) -> InvokeRequest {
    InvokeRequest {
        principal,
        target,
        parent: None,
        timeout: Duration::from_secs(10),
    }
}

fn sha256_file_hex(path: &Path) -> String {
    let bytes = std::fs::read(path).expect("read file for sha256");
    let digest = Sha256::digest(&bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

async fn seed_sqlite(path: &Path) {
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let mut conn = SqliteConnection::connect(&url)
        .await
        .expect("open temp sqlite");
    sqlx::query(
        "CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL,
            status INTEGER NOT NULL,
            password TEXT NOT NULL
        )",
    )
    .execute(&mut conn)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO users (id, username, status, password) VALUES
            (1, 'alice', 1, 'AliceSecret#111'),
            (2, 'bob', 1, 'BobSecret#222'),
            (3, 'carol', 1, 'CarolSecret#333')",
    )
    .execute(&mut conn)
    .await
    .unwrap();
    conn.close().await.unwrap();
}

async fn register_sqlite(
    dispatcher: &Dispatcher,
    name: &str,
    path: &Path,
    env: Environment,
) -> ConnectionRef {
    let rec = dispatcher
        .create_connection(
            NewConnection::sqlite(name, path.to_string_lossy().into_owned()),
            None,
        )
        .await
        .unwrap();
    let conn_ref = rec.connection_ref();
    if env != Environment::Unknown {
        dispatcher
            .set_connection_environment(&human(), conn_ref, env)
            .await
            .unwrap();
    }
    conn_ref
}

// ========================================================================= 嵌入式本机 SSH / SFTP / PTY / Tunnel 服务器

#[derive(Clone)]
enum MemFsNode {
    Dir,
    File(Vec<u8>),
}

#[derive(Clone)]
struct MockSshState {
    user: String,
    password: String,
    files: Arc<StdMutex<BTreeMap<String, MemFsNode>>>,
    connect_count: Arc<AtomicUsize>,
    pty_closed_count: Arc<AtomicUsize>,
    pty_resizes: Arc<StdMutex<Vec<(u32, u32)>>>,
}

impl MockSshState {
    fn new(user: &str, password: &str) -> Self {
        let mut files = BTreeMap::new();
        files.insert("/".into(), MemFsNode::Dir);
        files.insert("/workspace".into(), MemFsNode::Dir);
        files.insert(
            "/workspace/config.toml".into(),
            MemFsNode::File(b"mode = \"old\"\nport = 8080\n".to_vec()),
        );
        files.insert(
            "/var/log/app.log".into(),
            MemFsNode::File(
                b"2026-12-22 INFO boot ok\n2026-12-22 WARN token=sk-abcdefghijklmnopqrstuvwxyz123456\n2026-12-22 INFO ready\n"
                    .to_vec(),
            ),
        );
        Self {
            user: user.to_owned(),
            password: password.to_owned(),
            files: Arc::new(StdMutex::new(files)),
            connect_count: Arc::new(AtomicUsize::new(0)),
            pty_closed_count: Arc::new(AtomicUsize::new(0)),
            pty_resizes: Arc::new(StdMutex::new(Vec::new())),
        }
    }

    fn append_file(&self, path: &str, extra: &str) {
        let mut guard = self.files.lock().unwrap();
        if let Some(MemFsNode::File(bytes)) = guard.get_mut(path) {
            bytes.extend_from_slice(extra.as_bytes());
        } else {
            guard.insert(path.to_owned(), MemFsNode::File(extra.as_bytes().to_vec()));
        }
    }
}

struct EmbeddedSshServer {
    port: u16,
    known_hosts_path: PathBuf,
    state: MockSshState,
    abort_handle: AbortHandle,
    active_conns: Arc<StdMutex<Vec<AbortHandle>>>,
}

impl EmbeddedSshServer {
    async fn start(sandbox: &TempSandbox, seed_tag: u8, user: &str, password: &str) -> Self {
        let mut seed = [0u8; 32];
        for (i, slot) in seed.iter_mut().enumerate() {
            *slot = seed_tag
                .wrapping_mul(29)
                .wrapping_add(i as u8)
                .wrapping_add(11);
        }
        let host_key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
        let host_pubkey_openssh = host_key
            .public_key()
            .to_openssh()
            .expect("encode host pubkey");

        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind loopback ssh server");
        let port = listener.local_addr().unwrap().port();

        let known_hosts_path = sandbox.path(&format!("known_hosts_{seed_tag}"));
        let kh_line = format!("[127.0.0.1]:{port} {host_pubkey_openssh}\n");
        std::fs::write(&known_hosts_path, kh_line).expect("write known_hosts");

        let cfg = Arc::new(ServerConfig {
            auth_rejection_time: Duration::from_millis(5),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            keys: vec![host_key],
            inactivity_timeout: Some(Duration::from_secs(30)),
            nodelay: true,
            ..Default::default()
        });

        let state = MockSshState::new(user, password);
        let task_state = state.clone();
        let active_conns: Arc<StdMutex<Vec<AbortHandle>>> = Arc::new(StdMutex::new(Vec::new()));
        let conns_for_accept = Arc::clone(&active_conns);

        let join = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                task_state.connect_count.fetch_add(1, Ordering::SeqCst);
                let conn_cfg = Arc::clone(&cfg);
                let handler = MockSshHandler {
                    state: task_state.clone(),
                    channels: Arc::new(AsyncMutex::new(HashMap::new())),
                    pty_channels: HashMap::new(),
                };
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
            known_hosts_path,
            state,
            abort_handle: join.abort_handle(),
            active_conns,
        }
    }

    fn connect_options(&self) -> SshConnectOptions {
        SshConnectOptions {
            host_key_policy: HostKeyPolicy::Strict {
                known_hosts_path: Some(self.known_hosts_path.clone()),
            },
            mfa_callback: None,
            enable_ssh_agent: false,
            connect_timeout: Some(Duration::from_secs(5)),
        }
    }

    fn ssh_config(&self) -> SshConfig {
        SshConfig {
            known_hosts_path: Some(self.known_hosts_path.clone()),
            enable_ssh_agent: false,
            connect_timeout: Duration::from_secs(5),
            default_op_timeout: Duration::from_secs(5),
            ..SshConfig::default()
        }
    }

    async fn register_conn(
        &self,
        dispatcher: &Dispatcher,
        name: &str,
        env: Environment,
    ) -> ConnectionRef {
        let mut input =
            NewConnection::network(name, ConnectionKind::Ssh, "127.0.0.1", Some(self.port));
        input.username = Some(self.state.user.clone());
        let rec = dispatcher
            .create_connection(input, Some(&SecretString::new(self.state.password.clone())))
            .await
            .unwrap();
        let conn_ref = rec.connection_ref();
        if env != Environment::Unknown {
            dispatcher
                .set_connection_environment(&human(), conn_ref, env)
                .await
                .unwrap();
        }
        conn_ref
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

struct MockSshHandler {
    state: MockSshState,
    channels: Arc<AsyncMutex<HashMap<ChannelId, Channel<Msg>>>>,
    pty_channels: HashMap<ChannelId, bool>,
}

impl ServerHandler for MockSshHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == self.state.user && password == self.state.password {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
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
        if host_to_connect != "127.0.0.1" && host_to_connect != "localhost" {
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
        let (stdout, stderr, code) = if cmd.starts_with("tail -n ") {
            emulate_tail(&cmd, &self.state.files)
        } else {
            (format!("EXEC_OK:{cmd}\n"), String::new(), 0_u32)
        };
        if !stdout.is_empty() {
            session.data(channel, stdout.into_bytes())?;
        }
        if !stderr.is_empty() {
            session.extended_data(channel, 1, stderr.into_bytes())?;
        }
        session.exit_status_request(channel, code)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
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
        session.data(channel, b"PTY-WELCOME\r\n".as_slice())?;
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
        self.state
            .pty_resizes
            .lock()
            .unwrap()
            .push((col_width, row_height));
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
                session.data(channel, b"PTY-BYE\r\n".as_slice())?;
                session.exit_status_request(channel, 0)?;
                session.eof(channel)?;
                session.close(channel)?;
            } else if text.trim() == "burst" {
                let burst = format!("{}\r\n", "X".repeat(1200));
                session.data(channel, burst.into_bytes())?;
            } else {
                session.data(channel, format!("ECHO:{text}").into_bytes())?;
            }
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.pty_channels.remove(&channel).is_some() {
            self.state.pty_closed_count.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.pty_channels.remove(&channel).is_some() {
            self.state.pty_closed_count.fetch_add(1, Ordering::SeqCst);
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
        let Some(channel) = self.channels.lock().await.remove(&channel_id) else {
            session.channel_failure(channel_id)?;
            return Ok(());
        };
        session.channel_success(channel_id)?;
        let handler = MemSftp {
            files: Arc::clone(&self.state.files),
            next_id: 1,
            open_dirs: HashMap::new(),
            open_files: HashMap::new(),
        };
        russh_sftp::server::run(channel.into_stream(), handler).await;
        Ok(())
    }
}

fn emulate_tail(
    cmd: &str,
    files: &Arc<StdMutex<BTreeMap<String, MemFsNode>>>,
) -> (String, String, u32) {
    let rest = cmd.trim_start_matches("tail -n ");
    let Some((num_str, after)) = rest.split_once(" -- ") else {
        return (String::new(), "bad tail".into(), 2);
    };
    let n: usize = num_str.trim().parse().unwrap_or(100);
    let (path_q, grep_q) = match after.split_once(" | grep -F -- ") {
        Some((p, g)) => (p.trim(), Some(unquote_posix(g.trim()))),
        None => (after.trim(), None),
    };
    let path = unquote_posix(path_q);
    let guard = files.lock().unwrap();
    let Some(MemFsNode::File(bytes)) = guard.get(&path) else {
        return (String::new(), format!("tail: no such file {path}\n"), 1);
    };
    let content = String::from_utf8_lossy(bytes);
    let all: Vec<&str> = content.lines().collect();
    let start = all.len().saturating_sub(n);
    let slice = &all[start..];
    if let Some(pat) = grep_q {
        let matched: Vec<&str> = slice.iter().copied().filter(|l| l.contains(&pat)).collect();
        if matched.is_empty() {
            (String::new(), String::new(), 1)
        } else {
            (format!("{}\n", matched.join("\n")), String::new(), 0)
        }
    } else {
        (format!("{}\n", slice.join("\n")), String::new(), 0)
    }
}

fn unquote_posix(s: &str) -> String {
    s.strip_prefix('\'')
        .and_then(|x| x.strip_suffix('\''))
        .unwrap_or(s)
        .replace("'\\''", "'")
}

struct MemSftp {
    files: Arc<StdMutex<BTreeMap<String, MemFsNode>>>,
    next_id: u64,
    open_dirs: HashMap<String, (String, bool)>,
    open_files: HashMap<String, String>,
}

impl MemSftp {
    fn alloc(&mut self, prefix: &str) -> String {
        let id = self.next_id;
        self.next_id += 1;
        format!("{prefix}-{id}")
    }

    fn attrs(node: &MemFsNode) -> FileAttributes {
        match node {
            MemFsNode::Dir => FileAttributes {
                size: Some(0),
                permissions: Some(0o040755),
                ..Default::default()
            },
            MemFsNode::File(b) => FileAttributes {
                size: Some(b.len() as u64),
                permissions: Some(0o100644),
                ..Default::default()
            },
        }
    }
}

impl SftpServerHandler for MemSftp {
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
        Ok(Name {
            id,
            files: vec![File::dummy(if p.is_empty() || p == "." {
                "/".into()
            } else {
                p
            })],
        })
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, Self::Error> {
        let raw = String::from_utf8_lossy(path.as_bytes())
            .trim_end_matches('/')
            .to_owned();
        let key = if raw.is_empty() { "/".into() } else { raw };
        let ok = matches!(self.files.lock().unwrap().get(&key), Some(MemFsNode::Dir));
        if !ok {
            return Err(StatusCode::NoSuchFile);
        }
        let handle = self.alloc("d");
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
        let guard = self.files.lock().unwrap();
        let mut out = Vec::new();
        for (p, node) in guard.iter() {
            if let Some(rest) = p.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                out.push(File::new(rest.to_owned(), Self::attrs(node)));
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
            let mut guard = self.files.lock().unwrap();
            if pflags.contains(OpenFlags::WRITE) || pflags.contains(OpenFlags::CREATE) {
                if pflags.contains(OpenFlags::TRUNCATE) || !guard.contains_key(&path) {
                    guard.insert(path.clone(), MemFsNode::File(Vec::new()));
                }
            } else if !matches!(guard.get(&path), Some(MemFsNode::File(_))) {
                return Err(StatusCode::NoSuchFile);
            }
        }
        let handle = self.alloc("f");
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
        let guard = self.files.lock().unwrap();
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
        let mut guard = self.files.lock().unwrap();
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
        let guard = self.files.lock().unwrap();
        let Some(node) = guard.get(path) else {
            return Err(StatusCode::NoSuchFile);
        };
        Ok(Attrs {
            id,
            attrs: Self::attrs(node),
        })
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let key = String::from_utf8_lossy(path.as_bytes()).into_owned();
        let guard = self.files.lock().unwrap();
        let Some(node) = guard.get(&key) else {
            return Err(StatusCode::NoSuchFile);
        };
        Ok(Attrs {
            id,
            attrs: Self::attrs(node),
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

// ========================================================================= 轻量本机 RESP2 Redis 测试服务器

struct EmbeddedRedisServer {
    port: u16,
    abort_handle: AbortHandle,
    seen_raw_keys_cmd: Arc<AtomicBool>,
}

impl EmbeddedRedisServer {
    async fn start(expected_password: String) -> Self {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind loopback redis server");
        let port = listener.local_addr().unwrap().port();
        let store: Arc<StdMutex<BTreeMap<String, String>>> =
            Arc::new(StdMutex::new(BTreeMap::from([
                (
                    "session:1".into(),
                    r#"{"user":"alice","token":"sk-abcdefghijklmnopqrstuvwxyz123456"}"#.into(),
                ),
                ("session:2".into(), "plain-value".into()),
                ("app:version".into(), "0.1.0".into()),
            ])));
        let seen_raw_keys_cmd = Arc::new(AtomicBool::new(false));
        let keys_flag = Arc::clone(&seen_raw_keys_cmd);

        let join = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st = Arc::clone(&store);
                let pwd = expected_password.clone();
                let kf = Arc::clone(&keys_flag);
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut reader = BufReader::new(r);
                    let mut authed = pwd.is_empty();
                    while let Some(args) = read_resp_command(&mut reader).await {
                        if args.is_empty() {
                            continue;
                        }
                        let cmd = args[0].to_ascii_uppercase();
                        if cmd == "AUTH" {
                            let pass = args.last().map(String::as_str).unwrap_or("");
                            if pass == pwd {
                                authed = true;
                                let _ = w.write_all(b"+OK\r\n").await;
                            } else {
                                let _ = w.write_all(b"-WRONGPASS invalid password\r\n").await;
                            }
                            continue;
                        }
                        if !authed {
                            let _ = w.write_all(b"-NOAUTH Authentication required.\r\n").await;
                            continue;
                        }
                        match cmd.as_str() {
                            "PING" => {
                                let _ = w.write_all(b"+PONG\r\n").await;
                            }
                            "SELECT" => {
                                let _ = w.write_all(b"+OK\r\n").await;
                            }
                            "KEYS" => {
                                kf.store(true, Ordering::SeqCst);
                                let _ = w.write_all(b"-ERR KEYS should not be sent\r\n").await;
                            }
                            "SCAN" => {
                                let mut pattern: Option<&str> = None;
                                let mut i = 2;
                                while i + 1 < args.len() {
                                    if args[i].eq_ignore_ascii_case("MATCH") {
                                        pattern = Some(args[i + 1].as_str());
                                    }
                                    i += 2;
                                }
                                let keys: Vec<String> = {
                                    let g = st.lock().unwrap();
                                    g.keys()
                                        .filter(|k| match pattern {
                                            None | Some("*") => true,
                                            Some(p) => {
                                                let prefix = p.trim_end_matches('*');
                                                k.starts_with(prefix)
                                            }
                                        })
                                        .cloned()
                                        .collect()
                                };
                                let mut resp = format!("*2\r\n$1\r\n0\r\n*{}\r\n", keys.len());
                                for k in keys {
                                    resp.push_str(&format!("${}\r\n{k}\r\n", k.len()));
                                }
                                let _ = w.write_all(resp.as_bytes()).await;
                            }
                            "TYPE" => {
                                let k = args.get(1).map(String::as_str).unwrap_or("");
                                let exists = st.lock().unwrap().contains_key(k);
                                if exists {
                                    let _ = w.write_all(b"+string\r\n").await;
                                } else {
                                    let _ = w.write_all(b"+none\r\n").await;
                                }
                            }
                            "TTL" => {
                                let k = args.get(1).map(String::as_str).unwrap_or("");
                                let exists = st.lock().unwrap().contains_key(k);
                                if exists {
                                    let _ = w.write_all(b":-1\r\n").await;
                                } else {
                                    let _ = w.write_all(b":-2\r\n").await;
                                }
                            }
                            "GET" => {
                                let k = args.get(1).map(String::as_str).unwrap_or("");
                                let val = st.lock().unwrap().get(k).cloned();
                                match val {
                                    Some(v) => {
                                        let resp = format!("${}\r\n{v}\r\n", v.len());
                                        let _ = w.write_all(resp.as_bytes()).await;
                                    }
                                    None => {
                                        let _ = w.write_all(b"$-1\r\n").await;
                                    }
                                }
                            }
                            "SET" => {
                                if let (Some(k), Some(v)) = (args.get(1), args.get(2)) {
                                    st.lock().unwrap().insert(k.clone(), v.clone());
                                    let _ = w.write_all(b"+OK\r\n").await;
                                } else {
                                    let _ = w.write_all(b"-ERR wrong args\r\n").await;
                                }
                            }
                            "DEL" => {
                                let removed = {
                                    let mut removed = 0usize;
                                    let mut g = st.lock().unwrap();
                                    for k in args.iter().skip(1) {
                                        if g.remove(k).is_some() {
                                            removed += 1;
                                        }
                                    }
                                    removed
                                };
                                let resp = format!(":{removed}\r\n");
                                let _ = w.write_all(resp.as_bytes()).await;
                            }
                            _ => {
                                let _ = w.write_all(b"-ERR unknown command\r\n").await;
                            }
                        }
                    }
                });
            }
        });

        Self {
            port,
            abort_handle: join.abort_handle(),
            seen_raw_keys_cmd,
        }
    }
}

impl Drop for EmbeddedRedisServer {
    fn drop(&mut self) {
        self.abort_handle.abort();
    }
}

async fn read_resp_command<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Option<Vec<String>> {
    let mut line = String::new();
    let n = reader.read_line(&mut line).await.ok()?;
    if n == 0 {
        return None;
    }
    let trimmed = line.trim();
    let count: usize = trimmed.strip_prefix('*')?.parse().ok()?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let mut len_line = String::new();
        if reader.read_line(&mut len_line).await.ok()? == 0 {
            return None;
        }
        let byte_len: usize = len_line.trim().strip_prefix('$')?.parse().ok()?;
        let mut buf = vec![0u8; byte_len + 2];
        reader.read_exact(&mut buf).await.ok()?;
        out.push(String::from_utf8_lossy(&buf[..byte_len]).into_owned());
    }
    Some(out)
}

// ========================================================================= 1. MvpFull 默认装配与 AlphaReadOnly 显式兼容

#[tokio::test]
async fn mvp_bundle_registers_all_16_capabilities_and_preserves_alpha_explicit_opt_in() {
    // T033 起全入口默认能力集正式切换为 MvpFull（15 项 MVP 能力 + meta.audit_search = 16 项）
    assert_eq!(CapabilityBundle::default(), CapabilityBundle::MvpFull);
    let default_dispatcher = Dispatcher::open_in_memory(DispatcherConfig::default())
        .await
        .unwrap();
    assert_eq!(
        default_dispatcher.capability_bundle(),
        CapabilityBundle::MvpFull
    );
    let default_ids: Vec<String> = default_dispatcher
        .list_capabilities()
        .into_iter()
        .map(|s| s.id.as_str().to_owned())
        .collect();
    assert_eq!(
        default_ids.len(),
        16,
        "Default 应直接装配全部 15 项 MVP 能力 + meta.audit_search"
    );

    // 显式保留 alpha_readonly() 构造器，仅装配 4 项 alpha 只读能力 + meta.audit_search = 5 项
    let alpha = Dispatcher::open_in_memory(DispatcherConfig::alpha_readonly())
        .await
        .unwrap();
    assert_eq!(alpha.capability_bundle(), CapabilityBundle::AlphaReadOnly);
    let alpha_ids: Vec<String> = alpha
        .list_capabilities()
        .into_iter()
        .map(|s| s.id.as_str().to_owned())
        .collect();
    assert_eq!(alpha_ids.len(), 5);
    assert!(alpha_ids.contains(&CAP_DB_LIST_CONNECTIONS.to_owned()));
    assert!(alpha_ids.contains(&CAP_DB_SCHEMA.to_owned()));
    assert!(alpha_ids.contains(&CAP_DB_EXPLAIN.to_owned()));
    assert!(alpha_ids.contains(&CAP_DB_QUERY.to_owned()));
    assert!(alpha_ids.contains(&CAP_META_AUDIT_SEARCH.to_owned()));
    assert!(!alpha_ids.contains(&CAP_SSH_EXEC.to_owned()));

    // MvpFull 档位（与 Default 一致）一键注册全部 15 项 MVP 能力 + meta.audit_search = 16 项
    let mvp = Dispatcher::open_in_memory(DispatcherConfig::mvp())
        .await
        .unwrap();
    assert_eq!(mvp.capability_bundle(), CapabilityBundle::MvpFull);
    let mvp_ids: Vec<String> = mvp
        .list_capabilities()
        .into_iter()
        .map(|s| s.id.as_str().to_owned())
        .collect();
    assert_eq!(
        default_ids, mvp_ids,
        "Default 与 mvp() 注册能力集必须完全一致"
    );
    assert_eq!(
        mvp_ids.len(),
        16,
        "应注册全部 15 项 MVP 能力 + meta.audit_search"
    );
    for expected in [
        CAP_DB_LIST_CONNECTIONS,
        CAP_DB_SCHEMA,
        CAP_DB_EXPLAIN,
        CAP_DB_QUERY,
        CAP_DB_EDIT_ROWS,
        CAP_DB_EXPORT,
        CAP_DB_IMPORT,
        CAP_REDIS_SCAN,
        CAP_REDIS_GET,
        CAP_REDIS_COMMAND,
        CAP_SSH_EXEC,
        CAP_SSH_TAIL_LOG,
        CAP_SFTP_LIST,
        CAP_SFTP_READ,
        CAP_SFTP_WRITE,
        CAP_META_AUDIT_SEARCH,
    ] {
        assert!(
            mvp_ids.iter().any(|id| id == expected),
            "MvpFull 缺少能力 {expected}"
        );
    }

    // MCP 默认只读可见集合：仅暴露只读能力，绝不暴露写/执行能力与 meta.audit_search / session.* / ssh.tunnel_*
    let visible = mvp.mcp_visible_capabilities("cursor", None);
    let vis_ids: Vec<&str> = visible.iter().map(|s| s.id.as_str()).collect();
    for should_hide in [
        CAP_DB_EDIT_ROWS,
        CAP_DB_IMPORT,
        CAP_REDIS_COMMAND,
        CAP_SSH_EXEC,
        CAP_SFTP_WRITE,
        CAP_META_AUDIT_SEARCH,
    ] {
        assert!(
            !vis_ids.contains(&should_hide),
            "MCP 默认工具列表不得暴露 {should_hide}"
        );
    }
    for should_show in [
        CAP_DB_LIST_CONNECTIONS,
        CAP_DB_SCHEMA,
        CAP_DB_EXPLAIN,
        CAP_DB_QUERY,
        CAP_DB_EXPORT,
        CAP_REDIS_SCAN,
        CAP_REDIS_GET,
        CAP_SSH_TAIL_LOG,
        CAP_SFTP_LIST,
        CAP_SFTP_READ,
    ] {
        assert!(
            vis_ids.contains(&should_show),
            "MCP 默认工具列表应暴露只读能力 {should_show}"
        );
    }
}

// ========================================================================= 2. 全部 4 类会话的主体隔离测试

#[tokio::test]
async fn session_principal_isolation_hard_denies_all_automated_principals_with_audit() {
    let sandbox = TempSandbox::new("principal-iso");
    let db_path = sandbox.path("iso.sqlite");
    seed_sqlite(&db_path).await;

    let dispatcher = Dispatcher::open_in_memory(DispatcherConfig::mvp())
        .await
        .unwrap();
    let db_conn = register_sqlite(&dispatcher, "dev-db", &db_path, Environment::Dev).await;
    let ssh_rec = dispatcher
        .create_connection(
            NewConnection::network("dev-ssh", ConnectionKind::Ssh, "127.0.0.1", Some(22)),
            None,
        )
        .await
        .unwrap();
    let ssh_conn = ssh_rec.connection_ref();
    dispatcher
        .set_connection_environment(&human(), ssh_conn, Environment::Dev)
        .await
        .unwrap();

    let ro_grant = dispatcher
        .grant_mcp_read_only("cursor", None, None, None)
        .unwrap();

    // 人工先打开一个合法的 DbSession，用于证明自动主体即使拿到 session_id 也无法操纵
    let human_db_sess = dispatcher
        .sessions()
        .open_db_session(&human(), db_conn, DbSessionOpenOptions::read_write())
        .await
        .unwrap();

    let fake_sid = Uuid::now_v7();
    let automated = all_automated_principals(ro_grant.id);
    assert_eq!(automated.len(), 5);

    for principal in &automated {
        // --- DbSession 全套接口一律硬拒 ---
        let e1 = dispatcher
            .sessions()
            .open_db_session(principal, db_conn, DbSessionOpenOptions::read_only())
            .await
            .expect_err("自动主体禁止打开 DbSession");
        assert!(matches!(
            e1,
            DispatchError::SessionPrincipalDenied {
                session_type: SessionType::Db,
                ..
            }
        ));
        assert!(e1.is_denied());

        assert!(matches!(
            dispatcher
                .sessions()
                .list_db_sessions(principal)
                .await
                .unwrap_err(),
            DispatchError::SessionPrincipalDenied {
                session_type: SessionType::Db,
                ..
            }
        ));
        assert!(matches!(
            dispatcher
                .sessions()
                .begin_tx(principal, human_db_sess.session_id)
                .await
                .unwrap_err(),
            DispatchError::SessionPrincipalDenied {
                session_type: SessionType::Db,
                ..
            }
        ));
        assert!(matches!(
            dispatcher
                .sessions()
                .query(principal, human_db_sess.session_id, "SELECT 1", None, None)
                .await
                .unwrap_err(),
            DispatchError::SessionPrincipalDenied {
                session_type: SessionType::Db,
                ..
            }
        ));
        assert!(matches!(
            dispatcher
                .sessions()
                .execute(
                    principal,
                    human_db_sess.session_id,
                    "UPDATE users SET status = 0 WHERE id = 1",
                    None,
                )
                .await
                .unwrap_err(),
            DispatchError::SessionPrincipalDenied {
                session_type: SessionType::Db,
                ..
            }
        ));
        assert!(matches!(
            dispatcher
                .sessions()
                .close_db_session(principal, human_db_sess.session_id)
                .await
                .unwrap_err(),
            DispatchError::SessionPrincipalDenied {
                session_type: SessionType::Db,
                ..
            }
        ));

        // --- PtySession 全套接口一律硬拒（严禁任何自动主体写 PTY 或截屏） ---
        assert!(matches!(
            dispatcher
                .sessions()
                .open_pty_session(principal, ssh_conn, PtySessionOpenOptions::default())
                .await
                .unwrap_err(),
            DispatchError::SessionPrincipalDenied {
                session_type: SessionType::Pty,
                ..
            }
        ));
        assert!(matches!(
            dispatcher
                .sessions()
                .write_pty(principal, fake_sid, b"id\n")
                .await
                .unwrap_err(),
            DispatchError::SessionPrincipalDenied {
                session_type: SessionType::Pty,
                ..
            }
        ));
        assert!(matches!(
            dispatcher
                .sessions()
                .resize_pty(principal, fake_sid, 100, 30)
                .await
                .unwrap_err(),
            DispatchError::SessionPrincipalDenied {
                session_type: SessionType::Pty,
                ..
            }
        ));
        assert!(matches!(
            dispatcher
                .sessions()
                .capture_terminal_for_ai(principal, fake_sid, "screen output")
                .await
                .unwrap_err(),
            DispatchError::SessionPrincipalDenied {
                session_type: SessionType::Pty,
                ..
            }
        ));
        assert!(matches!(
            dispatcher
                .sessions()
                .close_pty_session(principal, fake_sid)
                .await
                .unwrap_err(),
            DispatchError::SessionPrincipalDenied {
                session_type: SessionType::Pty,
                ..
            }
        ));

        // --- TunnelSession 全套接口一律硬拒（MCP 永不可见/不可调用） ---
        assert!(matches!(
            dispatcher
                .sessions()
                .open_tunnel(
                    principal,
                    ssh_conn,
                    LocalForwardSpec::loopback(0, "127.0.0.1", 5432),
                    None,
                )
                .await
                .unwrap_err(),
            DispatchError::SessionPrincipalDenied {
                session_type: SessionType::Tunnel,
                ..
            }
        ));
        assert!(matches!(
            dispatcher
                .sessions()
                .list_tunnels(principal)
                .await
                .unwrap_err(),
            DispatchError::SessionPrincipalDenied {
                session_type: SessionType::Tunnel,
                ..
            }
        ));
        assert!(matches!(
            dispatcher
                .sessions()
                .close_tunnel(principal, fake_sid)
                .await
                .unwrap_err(),
            DispatchError::SessionPrincipalDenied {
                session_type: SessionType::Tunnel,
                ..
            }
        ));
        assert!(matches!(
            dispatcher
                .sessions()
                .close_all_tunnels(principal)
                .await
                .unwrap_err(),
            DispatchError::SessionPrincipalDenied {
                session_type: SessionType::Tunnel,
                ..
            }
        ));
    }

    // 核验全部 5 种自动主体对 3 类会话的拒绝均已写入主审计日志（decision = Denied）
    for cap_id in [
        CAP_SESSION_DB_OPEN,
        CAP_SESSION_PTY_OPEN,
        CAP_SESSION_TUNNEL_OPEN,
    ] {
        let page = dispatcher
            .search_audit(&AuditFilter {
                capability: Some(CapabilityId::new(cap_id).unwrap()),
                decision: Some(AuditDecision::Denied),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(
            page.records.len() >= 5,
            "能力 {cap_id} 应至少记录 5 条自动主体拒绝审计，实际 {}",
            page.records.len()
        );
    }

    dispatcher
        .sessions()
        .close_db_session(&human(), human_db_sess.session_id)
        .await
        .unwrap();
    dispatcher.shutdown().await;
}

// ========================================================================= 3. DbSession 事务 + SAVEPOINT 预览 + 关闭自动回滚

#[tokio::test]
async fn db_session_lifecycle_savepoint_preview_preserves_uncommitted_and_closes_with_auto_rollback()
 {
    let sandbox = TempSandbox::new("db-session-tx");
    let db_path = sandbox.path("tx.sqlite");
    seed_sqlite(&db_path).await;

    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig::mvp())
            .await
            .unwrap(),
    );
    let test_conn = register_sqlite(&dispatcher, "test-tx-db", &db_path, Environment::Test).await;

    // 1) 打开读写 DbSession 并开启事务
    let sess = dispatcher
        .sessions()
        .open_db_session(&human(), test_conn, DbSessionOpenOptions::read_write())
        .await
        .unwrap();
    assert!(!sess.in_transaction);

    let active_list = dispatcher
        .sessions()
        .list_db_sessions(&human())
        .await
        .unwrap();
    assert_eq!(active_list.len(), 1);

    let sess = dispatcher
        .sessions()
        .begin_tx(&human(), sess.session_id)
        .await
        .unwrap();
    assert!(sess.in_transaction);

    // 2) 在事务内执行一条 L2 有界写（Test + Human + L2 直接放行）：插入第 4 行 dave（未提交）
    let ins = dispatcher
        .sessions()
        .execute(
            &human(),
            sess.session_id,
            "INSERT INTO users (id, username, status, password) VALUES (4, 'dave', 1, 'DavePass!444')",
            None,
        )
        .await
        .unwrap();
    assert_eq!(ins.result.rows_affected, 1);

    // 确认事务内已可见第 4 行
    let count_q = dispatcher
        .sessions()
        .query(
            &human(),
            sess.session_id,
            "SELECT COUNT(*) FROM users",
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(count_q.result.rows[0][0], json!(4));

    // 3) 显式调用事务内 SAVEPOINT 预览：应预览到 4 行受影响、used_savepoint == true，且不破坏前序未提交 INSERT！
    let sp_preview = dispatcher
        .sessions()
        .preview_db_session_dml(&human(), sess.session_id, "UPDATE users SET status = 0")
        .await
        .unwrap();
    assert!(
        sp_preview.used_savepoint,
        "已开事务内非生产预览必须使用 SAVEPOINT"
    );
    assert!(!sp_preview.readonly_explain_only);
    let prev = sp_preview.preview.expect("应返回 DML 试跑预览");
    assert_eq!(prev.affected, Some(4), "应包含尚未提交的第 4 行 dave");
    assert!(matches!(prev.detail, PreviewDetail::RowSample { .. }));

    // 核验 SAVEPOINT 试跑回滚后，前序未提交的 dave 完好存在且 status 仍为 1！
    let after_sp = dispatcher
        .sessions()
        .query(
            &human(),
            sess.session_id,
            "SELECT username, status FROM users WHERE id = 4",
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(after_sp.result.rows.len(), 1);
    assert_eq!(after_sp.result.rows[0][0], json!("dave"));
    assert_eq!(after_sp.result.rows[0][1], json!(1));

    // 4) 在已开事务内执行 L3 无 WHERE 更新（触发审批队列 + 自动 SAVEPOINT 预览），人工先拒绝！
    let mut desktop = dispatcher.register_desktop_approver();
    let d_reject = Arc::clone(&dispatcher);
    let reject_task = tokio::spawn(async move {
        let card = desktop.next_request().await.expect("收到 L3 审批卡片");
        assert_eq!(card.assessment.level(), RiskLevel::L3);
        let card_prev = card
            .preview
            .as_ref()
            .expect("L3 卡片应带 SAVEPOINT 试跑预览");
        assert_eq!(card_prev.affected, Some(4));
        assert!(card_prev.summary.contains("SAVEPOINT"));
        d_reject
            .resolve_approval(
                card.invocation_id,
                ApprovalAction::Deny {
                    approver: "human:desktop-t032".into(),
                },
            )
            .unwrap();
        desktop
    });

    let denied_l3 = dispatcher
        .sessions()
        .execute(
            &human(),
            sess.session_id,
            "UPDATE users SET status = 0",
            None,
        )
        .await
        .expect_err("人工拒绝 L3 应返回 ApprovalDenied");
    assert!(matches!(denied_l3, DispatchError::ApprovalDenied { .. }));
    let desktop = reject_task.await.unwrap();

    // 关键红线验证：L3 预览 + 拒绝后，同事务内前序未提交的 INSERT (dave) 依然完好存在！
    let still_there = dispatcher
        .sessions()
        .query(
            &human(),
            sess.session_id,
            "SELECT username, status FROM users WHERE id = 4",
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(still_there.result.rows.len(), 1);
    assert_eq!(still_there.result.rows[0][0], json!("dave"));
    assert_eq!(still_there.result.rows[0][1], json!(1));

    // 5) 不调用 commit_tx，直接关闭 DbSession → 必须自动回滚全部未提交事务！
    dispatcher
        .sessions()
        .close_db_session(&human(), sess.session_id)
        .await
        .unwrap();
    drop(desktop);

    // 另发起离散只读查询核验数据库：行数仍为初始 3 行，dave 已被自动回滚！
    let verify_out = dispatcher
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": "SELECT COUNT(*) FROM users"}),
            req(human(), Some(test_conn)),
        )
        .await
        .unwrap();
    match verify_out.output.body {
        OutputBody::Table { rows, .. } => assert_eq!(rows[0][0], json!(3)),
        other => panic!("期望 Table，实际：{other:?}"),
    }

    // 6) 再次打开会话验证 commit_tx 持久化与 rollback_tx / cancel_active_query
    let s2 = dispatcher
        .sessions()
        .open_db_session(&human(), test_conn, DbSessionOpenOptions::read_write())
        .await
        .unwrap();
    dispatcher
        .sessions()
        .begin_tx(&human(), s2.session_id)
        .await
        .unwrap();
    dispatcher
        .sessions()
        .execute(
            &human(),
            s2.session_id,
            "UPDATE users SET status = 9 WHERE id = 1",
            None,
        )
        .await
        .unwrap();
    dispatcher
        .sessions()
        .commit_tx(&human(), s2.session_id)
        .await
        .unwrap();
    dispatcher
        .sessions()
        .cancel_active_query(&human(), s2.session_id)
        .await
        .unwrap();

    // 核验提交已持久化
    let after_commit = dispatcher
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": "SELECT status FROM users WHERE id = 1"}),
            req(human(), Some(test_conn)),
        )
        .await
        .unwrap();
    match after_commit.output.body {
        OutputBody::Table { rows, .. } => assert_eq!(rows[0][0], json!(9)),
        other => panic!("期望 Table，实际：{other:?}"),
    }

    // 核验会话审计完整性（2 个 DbSession 均配对 session_started + session_closed）
    let integrity = dispatcher.check_session_integrity().await.unwrap();
    assert!(
        integrity.is_all_intact(),
        "会话完整性应全部 Intact：{integrity:?}"
    );
    assert_eq!(integrity.sessions.len(), 2);
}

// ========================================================================= 4. DbSession 生产 L4 硬拒 & L3 连接名审批

#[tokio::test]
async fn db_session_prod_hard_denies_l4_and_requires_connection_name_for_l3_with_readonly_explain()
{
    let sandbox = TempSandbox::new("db-session-prod");
    let db_path = sandbox.path("prod.sqlite");
    seed_sqlite(&db_path).await;

    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig::mvp())
            .await
            .unwrap(),
    );
    let prod_conn = register_sqlite(&dispatcher, "orders-prod", &db_path, Environment::Prod).await;

    let sess = dispatcher
        .sessions()
        .open_db_session(&human(), prod_conn, DbSessionOpenOptions::read_write())
        .await
        .unwrap();

    // 1) 生产 L4 (DROP TABLE) 即使人工在会话中也必须硬拒绝并落审计！
    let drop_err = dispatcher
        .sessions()
        .execute(&human(), sess.session_id, "DROP TABLE users", None)
        .await
        .expect_err("生产 DbSession 内执行 L4 DROP TABLE 必须硬拒绝");
    assert!(matches!(drop_err, DispatchError::Denied { .. }));

    // 1b) 严禁直接发送裸 TCL 语句（含带注释前缀），防止绕过 begin_tx/commit_tx 导致事务状态漂移
    for raw_tcl in [
        "BEGIN",
        "/* bypass */ COMMIT",
        "-- comment\nROLLBACK",
        "SAVEPOINT s1",
    ] {
        let tcl_err = dispatcher
            .sessions()
            .execute(&human(), sess.session_id, raw_tcl, None)
            .await
            .expect_err("裸 TCL 语句必须被会话层拒绝");
        assert!(
            matches!(tcl_err, DispatchError::InvalidParams { .. }),
            "期望 InvalidParams，实际：{tcl_err:?}"
        );
    }

    // 2) 生产环境预览严禁走写事务试跑，只走只读 EXPLAIN
    let prod_prev = dispatcher
        .sessions()
        .preview_db_session_dml(&human(), sess.session_id, "UPDATE users SET status = 0")
        .await
        .unwrap();
    assert!(prod_prev.readonly_explain_only);
    assert!(!prod_prev.used_savepoint);

    // 3) 生产 L3 (无 WHERE UPDATE) 走审批队列，必须二次输入正确连接名 "orders-prod"
    let mut desktop = dispatcher.register_desktop_approver();
    let d_approve = Arc::clone(&dispatcher);
    let approve_task = tokio::spawn(async move {
        let card = desktop.next_request().await.expect("收到生产 L3 审批卡片");
        assert_eq!(card.environment, Environment::Prod);
        assert_eq!(card.assessment.level(), RiskLevel::L3);
        assert!(card.requires_connection_name());
        // 验证生产预览仅为只读 EXPLAIN 文本，绝非写事务 RowSample
        let prev = card
            .preview
            .as_ref()
            .expect("生产 L3 应有只读 EXPLAIN 预览");
        assert!(matches!(prev.detail, PreviewDetail::Text { .. }));
        assert!(prev.summary.contains("EXPLAIN"));

        // 缺少连接名 → 队列拒绝批准
        let missing_err = d_approve
            .resolve_approval(
                card.invocation_id,
                ApprovalAction::Approve {
                    approver: "human:desktop-t032".into(),
                    params_hash: card.params_hash,
                    confirmed_connection_name: None,
                },
            )
            .expect_err("生产 L3 缺少连接名确认应失败");
        assert!(matches!(
            missing_err,
            DispatchError::Approval(ApprovalError::ConnectionNameMismatch { provided: None, .. })
        ));

        // 填错连接名 → 队列拒绝批准
        let wrong_err = d_approve
            .resolve_approval(
                card.invocation_id,
                ApprovalAction::Approve {
                    approver: "human:desktop-t032".into(),
                    params_hash: card.params_hash,
                    confirmed_connection_name: Some("wrong-db".into()),
                },
            )
            .expect_err("生产 L3 填错连接名应失败");
        assert!(matches!(
            wrong_err,
            DispatchError::Approval(ApprovalError::ConnectionNameMismatch { .. })
        ));

        // 填入正确连接名 → 批准
        d_approve
            .resolve_approval(
                card.invocation_id,
                ApprovalAction::Approve {
                    approver: "human:desktop-t032".into(),
                    params_hash: card.params_hash,
                    confirmed_connection_name: Some("orders-prod".into()),
                },
            )
            .unwrap();
    });

    let exec_out = dispatcher
        .sessions()
        .execute(
            &human(),
            sess.session_id,
            "UPDATE users SET status = 0",
            None,
        )
        .await
        .expect("提供正确连接名确认后生产 L3 应执行成功");
    approve_task.await.unwrap();
    assert_eq!(exec_out.decision, AuditDecision::Approved);
    assert_eq!(exec_out.result.rows_affected, 3);

    dispatcher
        .sessions()
        .close_db_session(&human(), sess.session_id)
        .await
        .unwrap();
}

// ========================================================================= 5. DbSession 目标连接变更/删除与空闲超时自动回滚

#[tokio::test]
async fn db_session_closes_and_rolls_back_on_connection_change_and_idle_timeout() {
    let sandbox = TempSandbox::new("db-session-invalidate");
    let db_path = sandbox.path("inv.sqlite");
    seed_sqlite(&db_path).await;

    let dispatcher = Dispatcher::open_in_memory(DispatcherConfig::mvp())
        .await
        .unwrap();
    let conn = register_sqlite(&dispatcher, "dev-inv", &db_path, Environment::Dev).await;

    // 1) 空闲超时自动回滚与清理
    let short_sess = dispatcher
        .sessions()
        .open_db_session(
            &human(),
            conn,
            DbSessionOpenOptions::read_write().with_idle_timeout(Duration::from_millis(40)),
        )
        .await
        .unwrap();
    dispatcher
        .sessions()
        .begin_tx(&human(), short_sess.session_id)
        .await
        .unwrap();
    dispatcher
        .sessions()
        .execute(
            &human(),
            short_sess.session_id,
            "UPDATE users SET status = 77 WHERE id = 1",
            None,
        )
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(80)).await;
    let cleaned = dispatcher.sessions().cleanup_expired_db_sessions().await;
    assert_eq!(cleaned, 1);

    // 超时后数据必须已自动回滚（status 仍为 1）
    let check1 = dispatcher
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": "SELECT status FROM users WHERE id = 1"}),
            req(human(), Some(conn)),
        )
        .await
        .unwrap();
    match check1.output.body {
        OutputBody::Table { rows, .. } => assert_eq!(rows[0][0], json!(1)),
        other => panic!("期望 Table，实际：{other:?}"),
    }

    // 2) 目标连接更新或删除时自动回滚并关闭活跃 DbSession
    let sess2 = dispatcher
        .sessions()
        .open_db_session(&human(), conn, DbSessionOpenOptions::read_write())
        .await
        .unwrap();
    dispatcher
        .sessions()
        .begin_tx(&human(), sess2.session_id)
        .await
        .unwrap();
    dispatcher
        .sessions()
        .execute(
            &human(),
            sess2.session_id,
            "UPDATE users SET status = 88 WHERE id = 2",
            None,
        )
        .await
        .unwrap();

    // 更新连接元数据（重命名）→ 自动失效连接池并关闭/回滚该连接的活跃 DbSession
    dispatcher
        .update_connection(
            conn,
            UpdateConnection {
                name: Some("dev-inv-renamed".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    assert!(
        dispatcher
            .sessions()
            .list_db_sessions(&human())
            .await
            .unwrap()
            .is_empty(),
        "连接变更后旧 DbSession 应已自动关闭清理"
    );

    let check2 = dispatcher
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": "SELECT status FROM users WHERE id = 2"}),
            req(human(), Some(conn)),
        )
        .await
        .unwrap();
    match check2.output.body {
        OutputBody::Table { rows, .. } => assert_eq!(rows[0][0], json!(1)),
        other => panic!("期望 Table，实际：{other:?}"),
    }

    let report = dispatcher.check_session_integrity().await.unwrap();
    assert!(report.is_all_intact());
    assert_eq!(report.sessions.len(), 2);
}

// ========================================================================= 6. PtySession 准入、双向交互、脱敏录像 SHA-256 与单向截屏送 AI

#[tokio::test]
async fn pty_session_admission_control_redacted_recording_sha256_and_capture_for_ai() {
    let sandbox = TempSandbox::new("pty-full");
    let ssh_pwd = format!("SshPtyPass!{}", Uuid::now_v7().simple());
    let server = EmbeddedSshServer::start(&sandbox, 1, "ops", &ssh_pwd).await;

    let rec_dir = sandbox.path("recordings");
    let config = DispatcherConfig {
        ssh_config: server.ssh_config(),
        recordings_dir: Some(rec_dir.clone()),
        ..DispatcherConfig::mvp()
    };
    let dispatcher = Dispatcher::open_in_memory(config).await.unwrap();

    let staging_conn = server
        .register_conn(&dispatcher, "staging-app", Environment::Staging)
        .await;
    let prod_conn = server
        .register_conn(&dispatcher, "prod-app", Environment::Prod)
        .await;
    let unknown_conn = server
        .register_conn(&dispatcher, "unknown-app", Environment::Unknown)
        .await;

    // 1) Staging 未确认准入 → 硬拒
    let stg_err = dispatcher
        .sessions()
        .open_pty_session(
            &human(),
            staging_conn,
            PtySessionOpenOptions::new(100, 30).with_connect_options(server.connect_options()),
        )
        .await
        .expect_err("Staging 未确认准入必须拒绝");
    assert!(matches!(
        stg_err,
        DispatchError::PtyAdmissionRequired { .. }
    ));

    // 2) Prod 与 Unknown 缺确认或连接名不匹配 → 一律硬拒
    for (c_ref, bad_admission) in [
        (prod_conn, PtyAdmissionConfirmation::default()),
        (prod_conn, PtyAdmissionConfirmation::staging_confirmed()),
        (
            prod_conn,
            PtyAdmissionConfirmation::prod_confirmed("wrong-name"),
        ),
        (unknown_conn, PtyAdmissionConfirmation::staging_confirmed()),
    ] {
        let err = dispatcher
            .sessions()
            .open_pty_session(
                &human(),
                c_ref,
                PtySessionOpenOptions::new(100, 30)
                    .with_connect_options(server.connect_options())
                    .with_admission(bad_admission),
            )
            .await
            .expect_err("生产/未标注缺准入或连接名不匹配必须硬拒绝");
        assert!(matches!(err, DispatchError::PtyAdmissionRequired { .. }));
    }
    assert_eq!(
        server.state.connect_count.load(Ordering::SeqCst),
        0,
        "准入拦截前不得发起真实 SSH 建连"
    );

    // 3) Prod 提供完整准入确认（admission_confirmed + 正确连接名）→ 建连成功
    let mut opened = dispatcher
        .sessions()
        .open_pty_session(
            &human(),
            prod_conn,
            PtySessionOpenOptions::new(100, 30)
                .with_connect_options(server.connect_options())
                .with_admission(PtyAdmissionConfirmation::prod_confirmed("prod-app")),
        )
        .await
        .expect("完成生产准入确认后应成功建立 PTY 会话");

    let sid = opened.info.session_id;
    assert!(!opened.info.record_stdin, "默认严禁开启 stdin 录制");
    assert!(!opened.info.frozen);

    // 接收初始欢迎横幅
    let mut collected_out = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !collected_out.contains("PTY-WELCOME") && tokio::time::Instant::now() < deadline {
        if let Ok(Ok(PtySessionEvent::Output(bytes))) =
            tokio::time::timeout(Duration::from_millis(500), opened.events.recv()).await
        {
            collected_out.push_str(&String::from_utf8_lossy(&bytes));
        }
    }
    assert!(collected_out.contains("PTY-WELCOME"));

    // 4) 人工发送包含明文敏感 Token 与 CLI 口令的命令并测试 resize_pty
    let secret_token = "sk-abcdefghijklmnopqrstuvwxyz123456";
    let cli_pass = "MySqlInlineSecret!9988";
    dispatcher
        .sessions()
        .resize_pty(&human(), sid, 120, 40)
        .await
        .unwrap();
    let cmd_line = format!("export API_KEY={secret_token} && mysql -u root -p{cli_pass}\n");
    dispatcher
        .sessions()
        .write_pty(&human(), sid, cmd_line.as_bytes())
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !collected_out.contains("ECHO:") && tokio::time::Instant::now() < deadline {
        if let Ok(Ok(PtySessionEvent::Output(bytes))) =
            tokio::time::timeout(Duration::from_millis(500), opened.events.recv()).await
        {
            collected_out.push_str(&String::from_utf8_lossy(&bytes));
        }
    }
    assert!(collected_out.contains("ECHO:"));

    // 5) 单向脱敏截屏送 AI（capture_terminal_for_ai）：强脱敏 + 体量裁剪 + 落审计
    let mut huge_snippet = format!("$ mysql -u admin -p{cli_pass}\nAPI_KEY={secret_token}\n");
    for i in 0..260 {
        huge_snippet.push_str(&format!("log line {i:03} ok\n"));
    }
    let capture = dispatcher
        .sessions()
        .capture_terminal_for_ai(&human(), sid, &huge_snippet)
        .await
        .expect("人工发起终端截屏送 AI 应成功");
    assert!(
        !capture.redacted_text.contains(secret_token),
        "截屏不得泄露 API Key"
    );
    assert!(
        !capture.redacted_text.contains(cli_pass),
        "截屏不得泄露 mysql -p 口令"
    );
    assert!(capture.redaction_stats.value_redactions >= 2);
    assert!(capture.truncated, "超 200 行截屏应触发体量裁剪");
    assert!(capture.truncation_summary.is_some());

    // 核验主审计留存了 session.pty_capture_ai 且绝不含明文凭据
    let cap_audits = dispatcher
        .search_audit(&AuditFilter {
            capability: Some(CapabilityId::new(CAP_SESSION_PTY_CAPTURE_AI).unwrap()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(cap_audits.records.len(), 1);
    assert!(
        !cap_audits.records[0]
            .event
            .payload_redacted
            .contains(secret_token)
    );
    assert!(
        !cap_audits.records[0]
            .event
            .payload_redacted
            .contains(cli_pass)
    );

    // 6) 关闭 PTY 会话：封口录像并核验 asciicast 内容脱敏、Unix 0600 权限、真实磁盘 SHA-256 与审计配对
    let summary = dispatcher
        .sessions()
        .close_pty_session(&human(), sid)
        .await
        .unwrap()
        .expect("正常关闭 PTY 应返回 RecordingSummary");
    assert_eq!(summary.recording_path, opened.info.recording_path);
    assert_eq!(summary.sha256_hex.len(), 64);
    assert!(!summary.record_stdin);

    let wait_close = tokio::time::Instant::now() + Duration::from_secs(2);
    while server.state.pty_closed_count.load(Ordering::SeqCst) == 0
        && tokio::time::Instant::now() < wait_close
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(server.state.pty_closed_count.load(Ordering::SeqCst) >= 1);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&summary.recording_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "Unix 下 PTY 录像文件权限必须为 0600");
    }

    let disk_sha = sha256_file_hex(&summary.recording_path);
    assert_eq!(disk_sha, summary.sha256_hex);

    let cast_text = std::fs::read_to_string(&summary.recording_path).unwrap();
    assert!(cast_text.contains("\"version\":2"));
    assert!(cast_text.contains("PTY-WELCOME"));
    assert!(
        !cast_text.contains(secret_token),
        "录像文件必须脱敏 API Key：{cast_text}"
    );
    assert!(
        !cast_text.contains(cli_pass),
        "录像文件必须脱敏 CLI 口令：{cast_text}"
    );
    assert!(
        !cast_text.contains(&ssh_pwd),
        "录像文件绝不得包含 SSH 登录密码"
    );

    // 核验 SessionAuditStore 配对完整且无篡改
    let report = dispatcher.check_session_integrity().await.unwrap();
    assert!(
        report.is_all_intact(),
        "PTY 会话审计完整性应为 Intact：{report:?}"
    );
    let entry = report.get(sid).expect("应存在该 PTY 会话审计条目");
    assert_eq!(
        entry.summary.recording_sha256.as_deref(),
        Some(summary.sha256_hex.as_str())
    );
    assert!(entry.summary.started_seq.is_some());
    assert!(entry.summary.closed_seq.is_some());
}

// ========================================================================= 7. PTY 录像初始化失败直接拒绝建连

#[tokio::test]
async fn pty_session_refuses_connect_when_recording_init_fails_or_session_audit_unavailable() {
    let sandbox = TempSandbox::new("pty-init-fail");
    let server = EmbeddedSshServer::start(&sandbox, 2, "ops", "Pass#InitFail9").await;

    // 跨平台 100% 确定性触发录像目录创建失败：把 recordings_dir 指向已存在的普通文件
    let blocker_file = sandbox.path("not-a-directory.txt");
    std::fs::write(&blocker_file, b"file-occupying-path").unwrap();

    let config = DispatcherConfig {
        ssh_config: server.ssh_config(),
        recordings_dir: Some(blocker_file),
        ..DispatcherConfig::mvp()
    };
    let dispatcher = Dispatcher::open_in_memory(config).await.unwrap();
    let dev_conn = server
        .register_conn(&dispatcher, "dev-box", Environment::Dev)
        .await;

    let err = dispatcher
        .sessions()
        .open_pty_session(
            &human(),
            dev_conn,
            PtySessionOpenOptions::new(80, 24).with_connect_options(server.connect_options()),
        )
        .await
        .expect_err("录像初始化失败必须直接拒绝建连，绝不降级为无录像终端");
    assert!(
        matches!(err, DispatchError::PtyRecordingInitFailed { .. }),
        "期望 PtyRecordingInitFailed，实际：{err:?}"
    );
    assert_eq!(
        server.state.connect_count.load(Ordering::SeqCst),
        0,
        "录像初始化失败后绝不得发起远端 SSH 建连"
    );
    assert!(
        dispatcher
            .search_session_audit(&SessionFilter::default())
            .await
            .unwrap()
            .is_empty(),
        "录像初始化失败时不应残留孤儿 session_started"
    );

    // 场景 2：session_started 审计存储不可用（已关闭）时同样直接拒绝建连，并清理刚创建的空录像文件
    let valid_rec_dir = sandbox.path("recordings-audit-fail");
    let vault = Arc::new(opskeel_vault::Vault::open_in_memory().await.unwrap());
    let audit = Arc::new(AuditStore::open_in_memory().await.unwrap());
    let broken_session_audit = Arc::new(SessionAuditStore::open_in_memory().await.unwrap());
    broken_session_audit.close().await;

    let d_broken = Dispatcher::assemble_stack(
        vault,
        audit,
        Some(broken_session_audit),
        DispatcherConfig {
            ssh_config: server.ssh_config(),
            recordings_dir: Some(valid_rec_dir.clone()),
            ..DispatcherConfig::mvp()
        },
    )
    .unwrap();
    let dev_conn2 = server
        .register_conn(&d_broken, "dev-box-audit-fail", Environment::Dev)
        .await;

    let audit_err = d_broken
        .sessions()
        .open_pty_session(
            &human(),
            dev_conn2,
            PtySessionOpenOptions::new(80, 24).with_connect_options(server.connect_options()),
        )
        .await
        .expect_err("session_started 审计写失败必须直接拒绝建连");
    assert!(
        matches!(
            audit_err,
            DispatchError::AuditFailure {
                stage: "session_started",
                ..
            }
        ),
        "期望 AuditFailure(session_started)，实际：{audit_err:?}"
    );
    assert_eq!(
        server.state.connect_count.load(Ordering::SeqCst),
        0,
        "session_started 写失败后绝不得发起远端 SSH 建连"
    );
    let residual_casts: Vec<_> = std::fs::read_dir(&valid_rec_dir)
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert!(
        residual_casts.is_empty(),
        "session_started 失败后应清理残余空录像文件：{residual_casts:?}"
    );
}

// ========================================================================= 8. TunnelSession 仅绑 127.0.0.1、转发连通与关闭/shutdown 端口回收

#[tokio::test]
async fn tunnel_session_enforces_loopback_forwards_traffic_and_reclaims_ports_on_close_and_shutdown()
 {
    let sandbox = TempSandbox::new("tunnel-full");
    let server = EmbeddedSshServer::start(&sandbox, 4, "ops", "Pass#Tunnel4").await;

    // 启动本机回环 TCP Echo 服务作为远端转发目标
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    let config = DispatcherConfig {
        ssh_config: server.ssh_config(),
        ..DispatcherConfig::mvp()
    };
    let dispatcher = Dispatcher::open_in_memory(config).await.unwrap();
    let ssh_conn = server
        .register_conn(&dispatcher, "jump-host", Environment::Staging)
        .await;

    // 1) 未显式允许非环回时，尝试绑定 0.0.0.0 必须硬拒并落审计
    let bad_spec = LocalForwardSpec {
        bind_host: Some("0.0.0.0".into()),
        local_port: 0,
        remote_host: "127.0.0.1".into(),
        remote_port: echo_port,
        allow_non_loopback: false,
    };
    let bind_err = dispatcher
        .sessions()
        .open_tunnel(&human(), ssh_conn, bad_spec, Some(server.connect_options()))
        .await
        .expect_err("默认必须拒绝绑定 0.0.0.0");
    assert!(matches!(bind_err, DispatchError::TunnelBindRejected { .. }));

    // 2) bind_host = None 默认强制绑定 127.0.0.1 并成功转发 TCP 流量
    let spec1 = LocalForwardSpec {
        bind_host: None,
        local_port: 0,
        remote_host: "127.0.0.1".into(),
        remote_port: echo_port,
        allow_non_loopback: false,
    };
    let t1 = dispatcher
        .sessions()
        .open_tunnel(&human(), ssh_conn, spec1, Some(server.connect_options()))
        .await
        .expect("建立默认环回端口转发应成功");
    assert_eq!(t1.local_addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));

    // 通过本地转发端口收发数据验证真实转发连通
    let mut client = TcpStream::connect(t1.local_addr).await.unwrap();
    client.write_all(b"opskeel-tunnel-ping").await.unwrap();
    let mut reply = [0u8; 19];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"opskeel-tunnel-ping");
    drop(client);

    assert_eq!(
        dispatcher
            .sessions()
            .list_tunnels(&human())
            .await
            .unwrap()
            .len(),
        1
    );

    // 3) close_tunnel 确定性回收本地端口（关闭后实测无法再 TCP 连接）
    let port1_addr = t1.local_addr;
    dispatcher
        .sessions()
        .close_tunnel(&human(), t1.session_id)
        .await
        .unwrap();
    assert!(
        TcpStream::connect(port1_addr).await.is_err(),
        "close_tunnel 后本地监听端口必须确定性回收不可再连"
    );

    // 4) 再开两条隧道，调用 Dispatcher::shutdown() 确定性回收全部端口并补全 session_closed
    let t2 = dispatcher
        .sessions()
        .open_tunnel(
            &human(),
            ssh_conn,
            LocalForwardSpec::loopback(0, "127.0.0.1", echo_port),
            Some(server.connect_options()),
        )
        .await
        .unwrap();
    let t3 = dispatcher
        .sessions()
        .open_tunnel(
            &human(),
            ssh_conn,
            LocalForwardSpec::loopback(0, "127.0.0.1", echo_port),
            Some(server.connect_options()),
        )
        .await
        .unwrap();
    assert_eq!(
        dispatcher
            .sessions()
            .list_tunnels(&human())
            .await
            .unwrap()
            .len(),
        2
    );

    // 验证会话完整审计（先调用 sessions().shutdown() 再查审计，最后 dispatcher.shutdown()）
    dispatcher.sessions().shutdown().await;
    assert!(
        TcpStream::connect(t2.local_addr).await.is_err(),
        "shutdown 后 t2 监听端口必须已回收"
    );
    assert!(
        TcpStream::connect(t3.local_addr).await.is_err(),
        "shutdown 后 t3 监听端口必须已回收"
    );

    let integrity = dispatcher.check_session_integrity().await.unwrap();
    assert!(integrity.is_all_intact());
    assert_eq!(integrity.sessions.len(), 3);

    dispatcher.shutdown().await;
    echo_task.abort();
}

// ========================================================================= 10. StreamSession 人工持续流与自动主体有界脱敏流

#[tokio::test]
async fn stream_session_human_live_follow_and_automated_bounded_redacted_stream() {
    let sandbox = TempSandbox::new("stream-full");
    let server = EmbeddedSshServer::start(&sandbox, 5, "ops", "Pass#Stream5").await;

    let config = DispatcherConfig {
        ssh_config: server.ssh_config(),
        ..DispatcherConfig::mvp()
    };
    let dispatcher = Dispatcher::open_in_memory(config).await.unwrap();
    let dev_conn = server
        .register_conn(&dispatcher, "dev-log-host", Environment::Dev)
        .await;
    let prod_conn = server
        .register_conn(&dispatcher, "prod-log-host", Environment::Prod)
        .await;

    // 1) 人工持续流：收到原文初始行 + 动态追加的新行，再手动 close_stream 清理
    let mut human_opts = StreamSessionOpenOptions::new("/var/log/app.log");
    human_opts.poll_interval = Some(Duration::from_millis(30));
    human_opts.connect_options = Some(server.connect_options());

    let mut human_stream = dispatcher
        .sessions()
        .open_stream(&human(), dev_conn, human_opts)
        .await
        .unwrap();
    let first = tokio::time::timeout(Duration::from_secs(3), human_stream.events.recv())
        .await
        .unwrap()
        .unwrap();
    match first {
        StreamEvent::Lines { lines, .. } => {
            assert!(
                lines
                    .iter()
                    .any(|l| l.contains("sk-abcdefghijklmnopqrstuvwxyz123456"))
            );
        }
        other => panic!("期望 Lines，实际：{other:?}"),
    }

    // 动态向远端日志文件追加一行
    server
        .state
        .append_file("/var/log/app.log", "2026-12-22 INFO live-appended-line\n");
    let second = tokio::time::timeout(Duration::from_secs(3), human_stream.events.recv())
        .await
        .unwrap()
        .unwrap();
    match second {
        StreamEvent::Lines { lines, .. } => {
            assert!(lines.iter().any(|l| l.contains("live-appended-line")));
        }
        other => panic!("期望增量 Lines，实际：{other:?}"),
    }

    dispatcher
        .sessions()
        .close_stream(&human(), human_stream.info.session_id)
        .await
        .unwrap();

    // 2) 自动主体（BuiltinAgent）：强制有界（max_lines = 2）+ 强制脱敏（不得泄露 sk-...）+ 自动结束落审计
    let agent = Principal::BuiltinAgent {
        session: Uuid::now_v7(),
        model: "test-agent".into(),
    };
    let mut agent_opts = StreamSessionOpenOptions::new("/var/log/app.log");
    agent_opts.poll_interval = Some(Duration::from_millis(25));
    agent_opts.max_lines = Some(2);
    agent_opts.max_duration = Some(Duration::from_secs(3));
    agent_opts.connect_options = Some(server.connect_options());

    let mut agent_stream = dispatcher
        .sessions()
        .open_stream(&agent, dev_conn, agent_opts)
        .await
        .unwrap();
    assert!(agent_stream.info.bounded_automated);
    assert_eq!(agent_stream.info.max_lines, Some(2));

    let mut collected_agent_lines = Vec::new();
    let mut saw_closed_truncated = false;
    while let Ok(Some(ev)) =
        tokio::time::timeout(Duration::from_secs(3), agent_stream.events.recv()).await
    {
        match ev {
            StreamEvent::Lines { lines, .. } => collected_agent_lines.extend(lines),
            StreamEvent::Closed { truncated, .. } => {
                saw_closed_truncated = truncated;
                break;
            }
            StreamEvent::Error { detail } => panic!("不应报错：{detail}"),
        }
    }
    assert!(
        saw_closed_truncated,
        "自动主体日志流达行数上限必须截断并自动结束"
    );
    assert_eq!(collected_agent_lines.len(), 2);
    for line in &collected_agent_lines {
        assert!(
            !line.contains("sk-abcdefghijklmnopqrstuvwxyz123456"),
            "自动主体日志流必须脱敏敏感 Token：{line}"
        );
    }

    // 3) 策略拦截：生产环境下自动主体尝试打开 /etc/shadow 或相对凭据路径（.ssh/id_rsa、.env）必须硬拒绝！
    for sensitive_path in ["/etc/shadow", ".ssh/id_rsa", ".env", ".env.production"] {
        let mut sensitive_opts = StreamSessionOpenOptions::new(sensitive_path);
        sensitive_opts.connect_options = Some(server.connect_options());
        let sensitive_err = dispatcher
            .sessions()
            .open_stream(&agent, prod_conn, sensitive_opts)
            .await
            .expect_err("生产环境自动主体读取凭据路径必须被策略硬拒绝");
        assert!(
            sensitive_err.is_denied(),
            "路径 `{sensitive_path}` 应被硬拒，实际：{sensitive_err:?}"
        );
    }

    // 4) MCP 未授权拒绝 + 只读 MCP 授权尝试流式读取高敏感凭据路径（升档 ≥ L2）也必须被拒绝！
    let fake_mcp = Principal::McpClient {
        client: "cursor".into(),
        grant: Uuid::now_v7(),
    };
    let mcp_err = dispatcher
        .sessions()
        .open_stream(
            &fake_mcp,
            dev_conn,
            StreamSessionOpenOptions::new("/var/log/app.log"),
        )
        .await
        .expect_err("无效 MCP 授权打开日志流必须被拒绝");
    assert!(matches!(mcp_err, DispatchError::McpUnauthorized { .. }));

    let ro_grant = dispatcher
        .grant_mcp_read_only("cursor-ro", Some(dev_conn), None, None)
        .unwrap();
    let ro_mcp = Principal::McpClient {
        client: "cursor-ro".into(),
        grant: ro_grant.id,
    };
    let mut cred_opts = StreamSessionOpenOptions::new(".ssh/id_rsa");
    cred_opts.connect_options = Some(server.connect_options());
    let ro_cred_err = dispatcher
        .sessions()
        .open_stream(&ro_mcp, dev_conn, cred_opts)
        .await
        .expect_err("只读 MCP 授权尝试读取凭据路径 .ssh/id_rsa 必须被非只读边界拒绝");
    assert!(matches!(ro_cred_err, DispatchError::McpUnauthorized { .. }));

    let integrity = dispatcher.check_session_integrity().await.unwrap();
    assert!(integrity.is_all_intact());
    assert_eq!(integrity.sessions.len(), 2);
}

// ========================================================================= 11. MvpFull 端到端：受控写库回滚草稿 + Redis + SSH + SFTP + 零凭据泄露

#[tokio::test]
async fn mvp_full_db_write_rollback_draft_redis_ssh_and_sftp_e2e_with_zero_secret_leak() {
    let sandbox = TempSandbox::new("mvp-full-e2e");
    let db_path = sandbox.path("mvp.sqlite");
    seed_sqlite(&db_path).await;

    let redis_pwd = format!("RedisSec#{}!", Uuid::now_v7().simple());
    let ssh_pwd = format!("SshSec#{}!", Uuid::now_v7().simple());
    let redis_srv = EmbeddedRedisServer::start(redis_pwd.clone()).await;
    let ssh_srv = EmbeddedSshServer::start(&sandbox, 6, "ops", &ssh_pwd).await;

    let config = DispatcherConfig {
        ssh_config: ssh_srv.ssh_config(),
        ..DispatcherConfig::mvp()
    };
    let dispatcher = Arc::new(Dispatcher::open_in_memory(config).await.unwrap());

    let db_test = register_sqlite(&dispatcher, "mvp-test-db", &db_path, Environment::Test).await;
    let db_prod = register_sqlite(&dispatcher, "mvp-prod-db", &db_path, Environment::Prod).await;

    let redis_test_rec = dispatcher
        .create_connection(
            NewConnection::network(
                "mvp-test-redis",
                ConnectionKind::Redis,
                "127.0.0.1",
                Some(redis_srv.port),
            ),
            Some(&SecretString::new(redis_pwd.clone())),
        )
        .await
        .unwrap();
    let redis_test = redis_test_rec.connection_ref();
    dispatcher
        .set_connection_environment(&human(), redis_test, Environment::Test)
        .await
        .unwrap();

    let redis_prod_rec = dispatcher
        .create_connection(
            NewConnection::network(
                "mvp-prod-redis",
                ConnectionKind::Redis,
                "127.0.0.1",
                Some(redis_srv.port),
            ),
            Some(&SecretString::new(redis_pwd.clone())),
        )
        .await
        .unwrap();
    let redis_prod = redis_prod_rec.connection_ref();
    dispatcher
        .set_connection_environment(&human(), redis_prod, Environment::Prod)
        .await
        .unwrap();

    let ssh_dev = ssh_srv
        .register_conn(&dispatcher, "mvp-dev-ssh", Environment::Dev)
        .await;
    let ssh_prod = ssh_srv
        .register_conn(&dispatcher, "mvp-prod-ssh", Environment::Prod)
        .await;

    // --- A. 真实受控 db.query 写库 + 回滚 SQL 草稿验证 ---
    // Test + Human + L2 单表主键有界 UPDATE：直接执行并返回含并发值校验条件的回滚 SQL 草稿！
    let write_out = dispatcher
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": "UPDATE users SET status = 2 WHERE id = 1"}),
            req(human(), Some(db_test)),
        )
        .await
        .expect("MvpFull 下 Test 人工有界 UPDATE 应成功执行");
    assert_eq!(write_out.output.rows_affected, Some(1));
    let write_json = match &write_out.output.body {
        OutputBody::Json { value } => value.clone(),
        other => panic!("写库应返回 Json（含回滚草稿），实际：{other:?}"),
    };
    let rollback_stmts = write_json["rollback_draft"]["statements"]
        .as_array()
        .expect("单表主键有界 UPDATE 应生成回滚 SQL 草稿");
    assert_eq!(rollback_stmts.len(), 1);
    let rollback_sql = rollback_stmts[0].as_str().unwrap();
    assert!(rollback_sql.contains("UPDATE"));
    assert!(
        rollback_sql.contains("\"status\" = 1") || rollback_sql.contains("status = 1"),
        "回滚草稿应恢复旧值：{rollback_sql}"
    );
    assert!(
        rollback_sql.contains("\"status\" = 2") || rollback_sql.contains("status = 2"),
        "回滚草稿必须携带并发值校验条件：{rollback_sql}"
    );
    // 实测经受控通道执行该回滚 SQL 草稿，确认精准把 id=1 的 status 恢复回 1
    let rb_out = dispatcher
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": rollback_sql}),
            req(human(), Some(db_test)),
        )
        .await
        .expect("经受控通道执行回滚草稿应成功");
    assert_eq!(rb_out.output.rows_affected, Some(1));
    let verify_rb = dispatcher
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": "SELECT status FROM users WHERE id = 1"}),
            req(human(), Some(db_test)),
        )
        .await
        .unwrap();
    match verify_rb.output.body {
        OutputBody::Table { rows, .. } => assert_eq!(rows[0][0], json!(1)),
        other => panic!("期望 Table，实际：{other:?}"),
    }

    // 生产 L4 写（DROP TABLE）在 MvpFull 下仍对人工硬拒绝
    let prod_drop = dispatcher
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": "DROP TABLE users"}),
            req(human(), Some(db_prod)),
        )
        .await
        .expect_err("生产 L4 DROP TABLE 必须硬拒绝");
    assert!(matches!(prod_drop, DispatchError::Denied { .. }));

    // --- B. Redis 全量 3 项能力端到端（redis.scan / redis.get / redis.command + KEYS 改写 + FLUSHALL L4 硬拒） ---
    let scan_out = dispatcher
        .invoke(
            CAP_REDIS_SCAN,
            json!({"pattern": "session:*", "count": 50}),
            req(human(), Some(redis_test)),
        )
        .await
        .expect("redis.scan 应成功");
    let scan_text = serde_json::to_string(&scan_out.output).unwrap();
    assert!(scan_text.contains("session:1"));
    assert!(scan_text.contains("session:2"));

    // 自动主体调 redis.get：JSON 中敏感 token 必须被脱敏！
    let agent = Principal::BuiltinAgent {
        session: Uuid::now_v7(),
        model: "mvp-agent".into(),
    };
    let get_out = dispatcher
        .invoke(
            CAP_REDIS_GET,
            json!({"key": "session:1", "decode_mode": "auto"}),
            req(agent.clone(), Some(redis_test)),
        )
        .await
        .expect("redis.get 应成功");
    let get_text = serde_json::to_string(&get_out.output).unwrap();
    assert!(
        !get_text.contains("sk-abcdefghijklmnopqrstuvwxyz123456"),
        "自动主体读取 Redis 敏感值必须脱敏：{get_text}"
    );

    // redis.command KEYS * → 自动改写为受限 SCAN，服务端绝不收到原生 KEYS！
    let keys_out = dispatcher
        .invoke(
            CAP_REDIS_COMMAND,
            json!({"args": ["KEYS", "session:*"]}),
            req(human(), Some(redis_test)),
        )
        .await
        .expect("redis.command KEYS * 应改写为 SCAN 执行");
    assert!(
        !redis_srv.seen_raw_keys_cmd.load(Ordering::SeqCst),
        "服务端绝不得收到原生 KEYS 命令"
    );
    let keys_text = serde_json::to_string(&keys_out.output).unwrap();
    assert!(keys_text.contains("SCAN"));

    // redis.command FLUSHALL 在 Prod 下硬拒绝 L4！
    let flush_err = dispatcher
        .invoke(
            CAP_REDIS_COMMAND,
            json!({"args": ["FLUSHALL"]}),
            req(human(), Some(redis_prod)),
        )
        .await
        .expect_err("生产 FLUSHALL 必须硬拒绝 L4");
    assert!(matches!(flush_err, DispatchError::Denied { .. }));

    // --- C. SSH & SFTP 全量 5 项能力端到端 ---
    let exec_out = dispatcher
        .invoke(
            CAP_SSH_EXEC,
            json!({"command": "echo hello-mvp"}),
            req(human(), Some(ssh_dev)),
        )
        .await
        .expect("Dev ssh.exec 应成功");
    match exec_out.output.body {
        OutputBody::Text { text, .. } => assert!(text.contains("EXEC_OK:echo hello-mvp")),
        other => panic!("期望 Text，实际：{other:?}"),
    }

    // 生产 rm -rf / → L4 硬拒绝
    let rm_err = dispatcher
        .invoke(
            CAP_SSH_EXEC,
            json!({"command": "rm -rf /"}),
            req(human(), Some(ssh_prod)),
        )
        .await
        .expect_err("生产 rm -rf / 必须硬拒绝");
    assert!(matches!(rm_err, DispatchError::Denied { .. }));

    // ssh.tail_log 自动主体读取日志：敏感 Token 必须被脱敏
    let tail_out = dispatcher
        .invoke(
            CAP_SSH_TAIL_LOG,
            json!({"path": "/var/log/app.log", "lines": 10}),
            req(agent.clone(), Some(ssh_dev)),
        )
        .await
        .expect("ssh.tail_log 应成功");
    let tail_text = serde_json::to_string(&tail_out.output).unwrap();
    assert!(tail_text.contains("boot ok"));
    assert!(!tail_text.contains("sk-abcdefghijklmnopqrstuvwxyz123456"));

    // sftp.list / sftp.read / sftp.write（带 Unified Diff 预览 + 审批落盘 + 回读一致）
    let list_out = dispatcher
        .invoke(
            CAP_SFTP_LIST,
            json!({"path": "/workspace"}),
            req(human(), Some(ssh_dev)),
        )
        .await
        .expect("sftp.list 应成功");
    match list_out.output.body {
        OutputBody::FileList { entries } => {
            assert!(entries.iter().any(|e| e.path.ends_with("config.toml")));
        }
        other => panic!("期望 FileList，实际：{other:?}"),
    }

    // Staging / Prod 或人工在 Prod 执行 sftp.write 触发审批与 Diff 预览
    let mut desktop = dispatcher.register_desktop_approver();
    let d_approve = Arc::clone(&dispatcher);
    let approve_sftp = tokio::spawn(async move {
        let card = desktop
            .next_request()
            .await
            .expect("收到 sftp.write 审批卡片");
        let prev = card
            .preview
            .as_ref()
            .expect("sftp.write 必须展示 Unified Diff 预览");
        match &prev.detail {
            PreviewDetail::Diff { unified } => {
                assert!(unified.contains("-mode = \"old\""));
                assert!(unified.contains("+mode = \"new\""));
            }
            other => panic!("期望 Diff 预览，实际：{other:?}"),
        }
        d_approve
            .resolve_approval(
                card.invocation_id,
                ApprovalAction::Approve {
                    approver: "human:desktop-t032".into(),
                    params_hash: card.params_hash,
                    confirmed_connection_name: None,
                },
            )
            .unwrap();
    });

    let write_sftp = dispatcher
        .invoke(
            CAP_SFTP_WRITE,
            json!({"path": "/workspace/config.toml", "content": "mode = \"new\"\nport = 8080\n"}),
            req(human(), Some(ssh_prod)),
        )
        .await
        .expect("批准后 sftp.write 应落盘成功");
    approve_sftp.await.unwrap();
    assert_eq!(write_sftp.decision, AuditDecision::Approved);

    let read_back = dispatcher
        .invoke(
            CAP_SFTP_READ,
            json!({"path": "/workspace/config.toml"}),
            req(human(), Some(ssh_prod)),
        )
        .await
        .expect("sftp.read 回读应成功");
    match read_back.output.body {
        OutputBody::Text { text, .. } => assert!(text.contains("mode = \"new\"")),
        other => panic!("期望 Text，实际：{other:?}"),
    }

    // 核验全部审计日志中绝无 Redis 或 SSH 明文密码泄露
    let audits = dispatcher
        .search_audit(&AuditFilter {
            limit: 200,
            ..Default::default()
        })
        .await
        .unwrap();
    for rec in &audits.records {
        let serialized = format!("{rec:?}");
        assert!(!serialized.contains(&redis_pwd), "审计泄露 Redis 密码");
        assert!(!serialized.contains(&ssh_pwd), "审计泄露 SSH 密码");
    }
    assert!(dispatcher.verify_audit_chain().await.unwrap().is_intact());
}

// ========================================================================= 12. 老工具导入门面（5 类格式 + 仅 Human + 审计 + 零凭据泄露）

#[tokio::test]
async fn legacy_import_facade_enforces_human_audits_and_never_leaks_secrets() {
    let dispatcher = Dispatcher::open_in_memory(DispatcherConfig::mvp())
        .await
        .unwrap();
    let ro_grant = dispatcher
        .grant_mcp_read_only("cursor", None, None, None)
        .unwrap();

    let leaked_pwd = format!("LegacyPlainPwd#{}!", Uuid::now_v7().simple());
    let dbeaver_json = format!(
        r#"{{
            "connections": {{
                "pg-prod-1": {{
                    "provider": "postgresql",
                    "name": "orders-prod-pg",
                    "configuration": {{
                        "host": "10.0.10.20",
                        "port": "5432",
                        "database": "orders",
                        "user": "readonly",
                        "password": "{leaked_pwd}"
                    }}
                }},
                "mysql-dev-1": {{
                    "provider": "mysql",
                    "name": "dev-local-mysql",
                    "configuration": {{
                        "host": "127.0.0.1",
                        "port": "3306",
                        "database": "app_dev",
                        "user": "devuser"
                    }}
                }}
            }}
        }}"#
    );

    let rules = vec![EnvironmentRule {
        name: "dev prefix".into(),
        matcher: EnvironmentRuleMatcher::AliasPattern {
            pattern: "dev-*".into(),
        },
        target: Environment::Dev,
    }];

    // 1) 预览：匹配规则预判为 Dev，未命中保持安全默认 Unknown（按生产保守处理）；原密码立即丢弃
    let preview = dispatcher
        .parse_and_preview_legacy_import(LegacyImportFormat::DbeaverJson, &dbeaver_json, &rules)
        .unwrap();
    assert_eq!(preview.items.len(), 2);
    assert_eq!(preview.secret_hint_count, 1);
    assert!(preview.requires_confirmation);
    let preview_serialized = serde_json::to_string(&preview).unwrap();
    assert!(
        !preview_serialized.contains(&leaked_pwd),
        "预演结果绝不得泄露原文件密码"
    );

    let selections = preview.to_selections();
    let unknown_only = preview.to_unknown_selections();

    // 2) 全部非 Human 自动主体一律硬拒（即使目标全为 Unknown 也不允许自动导入！）
    for principal in all_automated_principals(ro_grant.id) {
        let err = dispatcher
            .import_legacy_connections(&principal, &unknown_only)
            .await
            .expect_err("自动主体严禁执行老工具连接导入");
        assert!(matches!(err, DispatchError::Denied { .. }));
    }
    assert!(
        dispatcher.list_connections().await.unwrap().is_empty(),
        "被拒的自动导入不得向 Vault 写入任何连接"
    );

    // 3) 人工正式导入成功写入 Vault、写只追加审计、返回凭据补录提示且零密码泄露
    let report = dispatcher
        .import_legacy_connections(&human(), &selections)
        .await
        .expect("人工正式导入应成功");
    assert_eq!(report.imported.len(), 2);
    assert_eq!(report.pending_secret_hints.len(), 1);
    let report_json = serde_json::to_string(&report).unwrap();
    assert!(
        !report_json.contains(&leaked_pwd),
        "导入报告绝不得泄露原文件密码"
    );

    // 确认 Vault 中连接环境映射正确
    let pg = dispatcher
        .find_connection_by_name("orders-prod-pg")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pg.environment, Environment::Unknown);
    assert!(!pg.has_secret);
    let mysql = dispatcher
        .find_connection_by_name("dev-local-mysql")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(mysql.environment, Environment::Dev);

    // 核验只追加审计（5 条自动主体拒绝 + 1 条人工成功），且审计零密码泄露
    let audits = dispatcher
        .search_audit(&AuditFilter {
            capability: Some(CapabilityId::new(CAP_META_IMPORT_LEGACY).unwrap()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(audits.records.len(), 6);
    for rec in &audits.records {
        assert!(!format!("{rec:?}").contains(&leaked_pwd));
    }

    // 顺手校验其余 4 种格式（Navicat / Xshell / SecureCRT / Termius）均可通过门面解析
    let navicat_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
        <Connections Ver="1.1">
            <Connection ConnectionName="nav-pg" ConnType="PGSQL" Host="127.0.0.1" Port="5432" UserName="pg" Password="HEXPASSWORD" />
        </Connections>"#;
    assert_eq!(
        dispatcher
            .parse_legacy_import(LegacyImportFormat::NavicatNcx, navicat_xml)
            .unwrap()
            .entries
            .len(),
        1
    );

    let xshell_ini = "[CONNECTION]\nHost=10.1.2.3\nPort=22\n[CONNECTION:AUTHENTICATION]\nUserName=ops\nPassword=SecretXsh\n";
    assert_eq!(
        dispatcher
            .parse_legacy_import(LegacyImportFormat::XshellXsh, xshell_ini)
            .unwrap()
            .entries
            .len(),
        1
    );

    let crt_ini = "S:\"Hostname\"=10.1.2.4\nD:\"Port\"=00000016\nS:\"Username\"=admin\n";
    assert_eq!(
        dispatcher
            .parse_legacy_import(LegacyImportFormat::SecureCrtIni, crt_ini)
            .unwrap()
            .entries
            .len(),
        1
    );

    let termius_json =
        r#"{"hosts":[{"label":"term-prod","address":"10.1.2.5","port":22,"username":"root"}]}"#;
    assert_eq!(
        dispatcher
            .parse_legacy_import(LegacyImportFormat::TermiusJson, termius_json)
            .unwrap()
            .entries
            .len(),
        1
    );
}

// ========================================================================= 13. 共享 SQLite 审计库：审计锚点与会话缺口/录像篡改检测

#[tokio::test]
async fn audit_anchor_and_session_integrity_gap_and_tamper_detection_on_shared_sqlite() {
    let sandbox = TempSandbox::new("shared-audit-integrity");
    let vault_db = sandbox.path("vault.db");
    let audit_db = sandbox.path("audit.db");
    let sqlite_data = sandbox.path("data.sqlite");
    seed_sqlite(&sqlite_data).await;

    let server = EmbeddedSshServer::start(&sandbox, 7, "ops", "Pass#Audit7").await;
    let config = DispatcherConfig {
        ssh_config: server.ssh_config(),
        ..DispatcherConfig::mvp()
    };

    let dispatcher = Dispatcher::open_with_memory_secrets(&vault_db, &audit_db, config)
        .await
        .unwrap();
    let db_conn = register_sqlite(&dispatcher, "shared-db", &sqlite_data, Environment::Dev).await;
    let ssh_conn = server
        .register_conn(&dispatcher, "shared-ssh", Environment::Dev)
        .await;

    // 1) 执行离散调用 + 导出并验证审计锚点（同时覆盖 verify_audit_anchor 别名）
    dispatcher
        .invoke(
            CAP_DB_QUERY,
            json!({"sql": "SELECT 1"}),
            req(human(), Some(db_conn)),
        )
        .await
        .unwrap();
    let anchor = dispatcher.export_audit_anchor().await.unwrap();
    assert!(anchor.rows >= 1);
    let verified = dispatcher.verify_audit_anchor(&anchor).await.unwrap();
    assert_eq!(verified.current_rows, anchor.rows);

    // 2) 打开并正常关闭一个 PTY 会话（生成有效录像 + 同库 session_audit_events）
    let opened = dispatcher
        .sessions()
        .open_pty_session(
            &human(),
            ssh_conn,
            PtySessionOpenOptions::new(80, 24).with_connect_options(server.connect_options()),
        )
        .await
        .unwrap();
    let pty_sid = opened.info.session_id;
    let rec_summary = dispatcher
        .sessions()
        .close_pty_session(&human(), pty_sid)
        .await
        .unwrap()
        .unwrap();

    // 确认此时会话链与完整性全部完好
    assert!(
        dispatcher
            .verify_session_audit_chain()
            .await
            .unwrap()
            .is_intact()
    );
    assert!(
        dispatcher
            .check_session_integrity()
            .await
            .unwrap()
            .is_all_intact()
    );

    // 3) 直接向同一个共享 audit.db 的 session_audit_events 写入一条孤儿 session_started（模拟客户端强杀崩溃）
    let crash_sid = Uuid::now_v7();
    let direct_session_store = SessionAuditStore::open(&audit_db).await.unwrap();
    direct_session_store
        .record_session_started(&SessionStartedEvent::new(
            crash_sid,
            SessionType::Db,
            &human(),
            Some(db_conn.id),
            Environment::Prod,
        ))
        .await
        .unwrap();
    direct_session_store.close().await;

    // 通过 Dispatcher 门面查询不完整会话与完整性报告：必须识别崩溃缺口 MissingSessionClosed！
    let incomplete = dispatcher
        .search_session_audit(&SessionFilter {
            only_incomplete: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(incomplete.len(), 1);
    assert_eq!(incomplete[0].session_id, crash_sid);

    let report_gap = dispatcher.check_session_integrity().await.unwrap();
    assert!(!report_gap.is_all_intact());
    assert!(report_gap.chain.is_intact());
    let crash_entry = report_gap.get(crash_sid).unwrap();
    assert!(matches!(
        crash_entry.integrity,
        SessionIntegrity::IncompleteGap {
            reason: GapReason::MissingSessionClosed,
            ..
        }
    ));

    // 4) 篡改磁盘录像文件内容 → check_session_integrity 必须标为 RecordingTampered！
    let mut rec_bytes = std::fs::read(&rec_summary.recording_path).unwrap();
    rec_bytes.extend_from_slice(b"\n# tampered");
    std::fs::write(&rec_summary.recording_path, rec_bytes).unwrap();

    let report_tamper = dispatcher.check_session_integrity().await.unwrap();
    let pty_entry = report_tamper.get(pty_sid).unwrap();
    assert!(
        pty_entry.integrity.is_recording_tampered(),
        "篡改录像文件必须检测出 RecordingTampered：{:?}",
        pty_entry.integrity
    );

    // 同时验证主审计表（audit_events）与会话审计表（session_audit_events）在同一 audit.db 和睦共存
    let main_reopen = AuditStore::open(&audit_db).await.unwrap();
    assert!(main_reopen.verify_chain().await.unwrap().is_intact());
    main_reopen.close().await;

    dispatcher.shutdown().await;
}

// ========================================================================= 14. 补测：更改连接密码/删除连接同步失效活跃连接池与会话

#[tokio::test]
async fn secret_rotation_and_delete_connection_invalidate_cached_pools_and_active_sessions() {
    let sandbox = TempSandbox::new("secret-invalidate");
    let server = EmbeddedSshServer::start(&sandbox, 8, "ops", "OldPass#888").await;

    let config = DispatcherConfig {
        ssh_config: server.ssh_config(),
        ..DispatcherConfig::mvp()
    };
    let dispatcher = Dispatcher::open_in_memory(config).await.unwrap();
    let ssh_conn = server
        .register_conn(&dispatcher, "rot-ssh", Environment::Dev)
        .await;

    let opened = dispatcher
        .sessions()
        .open_pty_session(
            &human(),
            ssh_conn,
            PtySessionOpenOptions::new(80, 24).with_connect_options(server.connect_options()),
        )
        .await
        .unwrap();
    let sid = opened.info.session_id;
    assert_eq!(
        dispatcher
            .sessions()
            .list_pty_sessions(&human())
            .await
            .unwrap()
            .len(),
        1
    );

    // 轮换凭据 → 活跃 PTY 会话自动封口关闭并回收，下一次建连将使用新凭据（服务端旧密码会拒绝）
    dispatcher
        .set_connection_secret(
            ssh_conn,
            SecretKind::Password,
            &SecretString::new("NewWrongPass#999"),
        )
        .await
        .unwrap();
    assert!(
        dispatcher
            .sessions()
            .list_pty_sessions(&human())
            .await
            .unwrap()
            .is_empty(),
        "更新凭据后旧 PTY 会话必须已自动关闭回收"
    );

    // 用新密码（与服务端旧密码不匹配）再次调用 ssh.exec 必须因认证失败而报错，证明未复用旧凭据缓存
    let auth_err = dispatcher
        .invoke(
            CAP_SSH_EXEC,
            json!({"command": "echo hi"}),
            req(human(), Some(ssh_conn)),
        )
        .await
        .expect_err("凭据变更后不应继续使用旧凭据认证成功");
    assert!(matches!(auth_err, DispatchError::Execution(_)));
    assert!(
        !auth_err.to_string().contains("NewWrongPass#999"),
        "错误中绝不可泄露新密码"
    );
    assert!(
        !auth_err.to_string().contains("OldPass#888"),
        "错误中绝不可泄露旧密码"
    );

    // 会话审计完整
    let pty_entry = dispatcher
        .check_single_session_integrity(sid)
        .await
        .unwrap()
        .unwrap();
    assert!(pty_entry.integrity.is_intact());
    assert_eq!(
        pty_entry.summary.close_reason.as_deref(),
        Some("secret_updated")
    );

    dispatcher.shutdown().await;
    // shutdown() 应释放 PTY 元数据映射，避免长期运行无限增长
    let post_shutdown_cap = dispatcher
        .sessions()
        .capture_terminal_for_ai(&human(), sid, "after shutdown")
        .await
        .expect_err("shutdown 后历史 PTY 元数据应已清理");
    assert!(matches!(
        post_shutdown_cap,
        DispatchError::SessionNotFound { .. }
    ));
}

// ========================================================================= 14. 回归测试：StreamSession MCP TOCTOU 审批中撤销 + 运行中零延迟即时撤销 + 路径规整/越权关闭审计

#[tokio::test]
async fn stream_session_mcp_revocation_blocks_post_approval_and_terminates_live_stream() {
    let sandbox = TempSandbox::new("stream-mcp-revoke");
    let server = EmbeddedSshServer::start(&sandbox, 11, "ops", "Pass#StreamRev11").await;
    server.state.append_file(
        "/etc/nginx/nginx.conf",
        "worker_processes auto;\nerror_log /var/log/nginx/error.log;\n",
    );
    server
        .state
        .append_file("/var/log/live.log", "2026-12-22 INFO boot-ok\n");

    let config = DispatcherConfig {
        ssh_config: server.ssh_config(),
        ..DispatcherConfig::mvp()
    };
    let dispatcher = Arc::new(Dispatcher::open_in_memory(config).await.unwrap());
    let dev_conn = server
        .register_conn(&dispatcher, "dev-rev", Environment::Dev)
        .await;
    let prod_conn = server
        .register_conn(&dispatcher, "prod-rev", Environment::Prod)
        .await;

    // A) 审批等待期间撤销 MCP 授权 → 即使桌面端点击批准，建流前 TOCTOU 复核仍必须硬拒绝并写 Denied 审计！
    let prod_grant = dispatcher
        .grant_mcp_read_only("cursor-toctou", Some(prod_conn), None, None)
        .unwrap();
    let mcp_toctou = Principal::McpClient {
        client: "cursor-toctou".into(),
        grant: prod_grant.id,
    };

    let mut desktop = dispatcher.register_desktop_approver();
    let d_approve = Arc::clone(&dispatcher);
    let revoke_and_approve = tokio::spawn(async move {
        let card = desktop
            .next_request()
            .await
            .expect("收到 Prod L1 日志流审批卡");
        assert_eq!(card.environment, Environment::Prod);
        assert_eq!(card.assessment.level(), RiskLevel::L1);

        // 批准之前撤销该 MCP 授权！
        assert!(d_approve.revoke_mcp_grant(prod_grant.id));

        d_approve
            .resolve_approval(
                card.invocation_id,
                ApprovalAction::Approve {
                    approver: "human:desktop-toctou".into(),
                    params_hash: card.params_hash,
                    confirmed_connection_name: None,
                },
            )
            .unwrap();
    });

    let mut prod_opts = StreamSessionOpenOptions::new("/etc/nginx/nginx.conf");
    prod_opts.connect_options = Some(server.connect_options());
    let toctou_err = dispatcher
        .sessions()
        .open_stream(&mcp_toctou, prod_conn, prod_opts)
        .await
        .expect_err("审批等待期间 MCP 授权被撤销后必须阻断建流");
    revoke_and_approve.await.unwrap();
    assert!(
        matches!(toctou_err, DispatchError::McpUnauthorized { .. }),
        "期望 McpUnauthorized，实际：{toctou_err:?}"
    );

    let denied_audits = dispatcher
        .search_audit(&AuditFilter {
            capability: Some(CapabilityId::new(CAP_SESSION_STREAM_OPEN).unwrap()),
            decision: Some(AuditDecision::Denied),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        !denied_audits.records.is_empty(),
        "审批后 MCP 撤销拦截必须写入 Denied 主审计"
    );

    // B) 运行中撤销 MCP 授权 → 即使轮询间隔长达 5 秒，也必须在毫秒级立即中止流并写 session_closed(mcp_grant_revoked)
    let live_grant = dispatcher
        .grant_mcp_read_only("cursor-live", Some(dev_conn), None, None)
        .unwrap();
    let mcp_live = Principal::McpClient {
        client: "cursor-live".into(),
        grant: live_grant.id,
    };
    let mut live_opts = StreamSessionOpenOptions::new("/var/log/live.log");
    live_opts.poll_interval = Some(Duration::from_secs(5));
    live_opts.max_duration = Some(Duration::from_secs(30));
    live_opts.max_lines = Some(50);
    live_opts.connect_options = Some(server.connect_options());

    let mut opened = dispatcher
        .sessions()
        .open_stream(&mcp_live, dev_conn, live_opts)
        .await
        .expect("有效 MCP 只读授权在 Dev 打开普通日志流应成功");
    let live_sid = opened.info.session_id;

    // 收到首帧日志
    let first = tokio::time::timeout(Duration::from_secs(3), opened.events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(first, StreamEvent::Lines { .. }));

    // 同时测试另一自动主体尝试越权关闭他人流必须被拒且写主审计
    let other_agent = Principal::BuiltinAgent {
        session: Uuid::now_v7(),
        model: "other-agent".into(),
    };
    let unauth_close = dispatcher
        .sessions()
        .close_stream(&other_agent, live_sid)
        .await
        .expect_err("其他自动主体不得关闭他人日志流");
    assert!(unauth_close.is_denied());
    let close_denied_audits = dispatcher
        .search_audit(&AuditFilter {
            capability: Some(CapabilityId::new(CAP_SESSION_STREAM_CLOSE).unwrap()),
            decision: Some(AuditDecision::Denied),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(close_denied_audits.records.len(), 1);

    // 远端追加新日志并立即撤销 MCP 授权（远短于 5s 轮询周期）
    server
        .state
        .append_file("/var/log/live.log", "2026-12-22 INFO AFTER_REVOKE_LEAK\n");
    assert!(dispatcher.revoke_mcp_grant(live_grant.id));

    let closed_ev = tokio::time::timeout(Duration::from_secs(2), opened.events.recv())
        .await
        .expect("撤销 MCP 授权后活跃流必须在 2 秒内立即终止（无需等 5s 轮询周期）")
        .expect("应收到 Closed 事件");
    match closed_ev {
        StreamEvent::Closed { reason, .. } => {
            assert_eq!(reason, "mcp_grant_revoked");
        }
        other => panic!("撤销后不得再推送日志行，期望 Closed(mcp_grant_revoked)，实际：{other:?}"),
    }

    let entry = dispatcher
        .check_single_session_integrity(live_sid)
        .await
        .unwrap()
        .expect("应存在已关闭流会话审计");
    assert!(entry.integrity.is_intact());
    assert_eq!(
        entry.summary.close_reason.as_deref(),
        Some("mcp_grant_revoked")
    );

    // C) 尾部 `..` 路径规整与 `/dev/<device>` 设备路径升档回归
    let ro_dev_grant = dispatcher
        .grant_mcp_read_only("cursor-paths", Some(dev_conn), None, None)
        .unwrap();
    let mcp_paths = Principal::McpClient {
        client: "cursor-paths".into(),
        grant: ro_dev_grant.id,
    };
    for bypass_path in ["/etc/shadow/x/..", ".ssh/id_rsa/sub/.."] {
        let mut opts = StreamSessionOpenOptions::new(bypass_path);
        opts.connect_options = Some(server.connect_options());
        let err = dispatcher
            .sessions()
            .open_stream(&mcp_paths, dev_conn, opts)
            .await
            .expect_err("尾部 `..` 路径规整后命中凭据文件必须被只读 MCP 边界拒绝");
        assert!(
            matches!(err, DispatchError::McpUnauthorized { .. }),
            "路径 `{bypass_path}` 期望 McpUnauthorized，实际：{err:?}"
        );
    }
    // `/dev/sda` 在 Prod 对自动主体应升档至 L1（离线桌面端拒绝，绝不按 L0 静默放行）
    let mut dev_opts = StreamSessionOpenOptions::new("/dev/sda");
    dev_opts.connect_options = Some(server.connect_options());
    let dev_err = dispatcher
        .sessions()
        .open_stream(&other_agent, prod_conn, dev_opts)
        .await
        .expect_err("Prod 自动主体读取 /dev/sda 必须升档触发审批（桌面离线拒绝）");
    assert!(matches!(dev_err, DispatchError::DesktopOffline { .. }));
}

// ========================================================================= 15. 回归测试：StreamSession 自动主体多行与跨轮询 PEM 私钥块零泄露脱敏

#[tokio::test]
async fn stream_session_redacts_multiline_and_cross_poll_pem_private_keys_for_automated_principals()
{
    let sandbox = TempSandbox::new("stream-pem-redact");
    let server = EmbeddedSshServer::start(&sandbox, 12, "ops", "Pass#Pem12").await;

    // 构造包含完整多行加密 RSA PEM（含 Proc-Type / DEK-Info / 空行 / 短尾行）
    // 以及跨轮询切分的 OpenSSH PEM 私钥前半段的日志文件
    let initial_log = [
        "2026-12-22 INFO start-pem-test",
        "-----BEGIN RSA PRIVATE KEY-----",
        "Proc-Type: 4,ENCRYPTED",
        "DEK-Info: AES-128-CBC,0123456789ABCDEF",
        "",
        "MIIEowIBAAKCAQEAFirstSecretBodyLineAlpha0123456789",
        "SecondSecretBodyLineBeta9876543210",
        "aB9z==",
        "-----END RSA PRIVATE KEY-----",
        "2026-12-22 INFO mid-marker-ok",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "b3BlbnNzaC1rZXktdjEAAAAACmF1dG9zZWNyZXQ=",
        "",
    ]
    .join("\n");
    server.state.append_file("/var/log/pem.log", &initial_log);

    let config = DispatcherConfig {
        ssh_config: server.ssh_config(),
        ..DispatcherConfig::mvp()
    };
    let dispatcher = Dispatcher::open_in_memory(config).await.unwrap();
    let dev_conn = server
        .register_conn(&dispatcher, "dev-pem", Environment::Dev)
        .await;

    let agent = Principal::BuiltinAgent {
        session: Uuid::now_v7(),
        model: "pem-guard-agent".into(),
    };
    let mut opts = StreamSessionOpenOptions::new("/var/log/pem.log");
    opts.poll_interval = Some(Duration::from_millis(25));
    opts.max_lines = Some(50);
    opts.max_duration = Some(Duration::from_secs(5));
    opts.connect_options = Some(server.connect_options());

    let mut stream = dispatcher
        .sessions()
        .open_stream(&agent, dev_conn, opts)
        .await
        .unwrap();

    // 第 1 批：应收到起始行、折叠后的 [已脱敏:private_key]、中间标记与第 2 个 PEM 折叠标记
    let mut all_lines = Vec::new();
    let mut total_redactions = 0usize;
    let first = tokio::time::timeout(Duration::from_secs(3), stream.events.recv())
        .await
        .unwrap()
        .unwrap();
    match first {
        StreamEvent::Lines {
            lines,
            redaction_stats,
            ..
        } => {
            total_redactions += redaction_stats.value_redactions;
            all_lines.extend(lines);
        }
        other => panic!("期望首批 Lines，实际：{other:?}"),
    }

    // 第 2 批（跨轮询边界）：追加第 2 把 PEM 的剩余私钥正文、短尾行、END 行以及结束正常日志行
    let second_chunk = [
        "CrossPollSecretBodyLineGamma55555",
        "xy12==",
        "-----END OPENSSH PRIVATE KEY-----",
        "2026-12-22 INFO after-cross-poll-ok",
        "",
    ]
    .join("\n");
    server.state.append_file("/var/log/pem.log", &second_chunk);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !all_lines.iter().any(|l| l.contains("after-cross-poll-ok"))
        && tokio::time::Instant::now() < deadline
    {
        if let Ok(Some(StreamEvent::Lines {
            lines,
            redaction_stats,
            ..
        })) = tokio::time::timeout(Duration::from_millis(500), stream.events.recv()).await
        {
            total_redactions += redaction_stats.value_redactions;
            all_lines.extend(lines);
        }
    }

    dispatcher
        .sessions()
        .close_stream(&agent, stream.info.session_id)
        .await
        .unwrap();

    assert!(
        all_lines.iter().any(|l| l.contains("start-pem-test")),
        "正常起始日志行应保留：{all_lines:?}"
    );
    assert!(
        all_lines.iter().any(|l| l.contains("mid-marker-ok")),
        "两把 PEM 之间的正常日志行应保留：{all_lines:?}"
    );
    assert!(
        all_lines.iter().any(|l| l.contains("after-cross-poll-ok")),
        "跨轮询 PEM 结束后的正常日志行应恢复输出：{all_lines:?}"
    );
    assert!(
        all_lines
            .iter()
            .filter(|l| l.contains("[已脱敏:private_key]"))
            .count()
            >= 2,
        "两段多行 PEM 私钥块均应折叠为 [已脱敏:private_key]：{all_lines:?}"
    );
    assert!(total_redactions >= 2);

    let joined_out = all_lines.join("\n");
    for forbidden in [
        "Proc-Type",
        "DEK-Info",
        "0123456789ABCDEF",
        "MIIEowIBAAKCAQEAFirstSecretBodyLineAlpha",
        "SecondSecretBodyLineBeta",
        "aB9z==",
        "b3BlbnNzaC1rZXktdjE",
        "CrossPollSecretBodyLineGamma",
        "xy12==",
        "END RSA PRIVATE KEY",
        "END OPENSSH PRIVATE KEY",
    ] {
        assert!(
            !joined_out.contains(forbidden),
            "自动主体日志流绝不可泄露 PEM 私钥片断 `{forbidden}`，实际输出：\n{joined_out}"
        );
    }
}

// ========================================================================= 16. 回归测试：DbSession::query 只读边界 + 裸 TCL 全变体拦截 + 行阈值单次记因

#[tokio::test]
async fn db_session_query_blocks_writes_returning_and_session_state_mutations_plus_raw_tcl() {
    let sandbox = TempSandbox::new("db-query-readonly-guard");
    let db_path = sandbox.path("guard.sqlite");
    seed_sqlite(&db_path).await;

    let mut cfg = DispatcherConfig::mvp();
    cfg.row_threshold = 2; // 3 行表在 Staging 环境触发审批、非生产预览与 RowsOverThreshold，验证不重复记因
    let dispatcher = Arc::new(Dispatcher::open_in_memory(cfg).await.unwrap());
    let conn = register_sqlite(
        &dispatcher,
        "staging-guard-db",
        &db_path,
        Environment::Staging,
    )
    .await;

    let sess = dispatcher
        .sessions()
        .open_db_session(&human(), conn, DbSessionOpenOptions::read_write())
        .await
        .unwrap();

    // 1) DbSession::query() 必须硬拒绝任何写语句（含 RETURNING *）与篡改会话只读态语句，并落 Denied 审计
    for forbidden_in_query in [
        "DELETE FROM users WHERE id = 1 RETURNING *",
        "UPDATE users SET status = 9 WHERE id = 1 RETURNING *",
        "INSERT INTO users (id, name, email, status) VALUES (99, 'x', 'x@e.com', 1) RETURNING *",
        "UPDATE users SET status = 9 WHERE id = 1",
        "SET SESSION TRANSACTION READ WRITE",
        "SET default_transaction_read_only = off",
        "PRAGMA query_only = 0",
    ] {
        let err = dispatcher
            .sessions()
            .query(&human(), sess.session_id, forbidden_in_query, None, None)
            .await
            .expect_err("DbSession::query() 必须硬拒绝写/RETURNING/会话态修改语句");
        assert!(
            matches!(err, DispatchError::Denied { .. }),
            "SQL `{forbidden_in_query}` 期望 Denied，实际：{err:?}"
        );
    }

    let query_denied_audits = dispatcher
        .search_audit(&AuditFilter {
            capability: Some(CapabilityId::new(CAP_SESSION_DB_QUERY).unwrap()),
            decision: Some(AuditDecision::Denied),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        query_denied_audits.records.len(),
        7,
        "7 次越界 query() 调用均应写入 Denied 主审计"
    );

    // 2) 确认数据库记录完好无损（上述 RETURNING * 写语句未落库）
    let verify_q = dispatcher
        .sessions()
        .query(
            &human(),
            sess.session_id,
            "SELECT id, status FROM users ORDER BY id LIMIT 10",
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(verify_q.result.row_count, 3);
    assert_eq!(verify_q.result.rows[0][1], json!(1));

    // 3) 裸 TCL 语句（含 PostgreSQL ABORT、PREPARE TRANSACTION、前导括号变体、XA）在 query/execute 均被拒绝
    for raw_tcl in [
        "ABORT",
        "PREPARE TRANSACTION 'tx_2pc'",
        "(BEGIN)",
        "(/* trick */ ABORT)",
        "START TRANSACTION",
        "XA START 'x1'",
    ] {
        let q_err = dispatcher
            .sessions()
            .query(&human(), sess.session_id, raw_tcl, None, None)
            .await
            .expect_err("query() 必须拒绝裸 TCL");
        assert!(
            matches!(q_err, DispatchError::InvalidParams { .. }),
            "query `{raw_tcl}` 期望 InvalidParams，实际：{q_err:?}"
        );

        let e_err = dispatcher
            .sessions()
            .execute(&human(), sess.session_id, raw_tcl, None)
            .await
            .expect_err("execute() 必须拒绝裸 TCL");
        assert!(
            matches!(e_err, DispatchError::InvalidParams { .. }),
            "execute `{raw_tcl}` 期望 InvalidParams，实际：{e_err:?}"
        );
    }

    // 4) execute() 亦禁止裸改会话只读/事务模式
    for state_mut in [
        "SET SESSION TRANSACTION READ WRITE",
        "SET default_transaction_read_only = off",
        "PRAGMA query_only = 0",
    ] {
        let err = dispatcher
            .sessions()
            .execute(&human(), sess.session_id, state_mut, None)
            .await
            .expect_err("execute() 应拒绝裸改会话只读/事务态");
        assert!(matches!(err, DispatchError::InvalidParams { .. }));
    }

    // 5) 非阻塞优化回归：超行阈值写操作（3 行 > row_threshold 2）只追加一次 RowsOverThreshold 理由
    let mut desktop = dispatcher.register_desktop_approver();
    let d_approve = Arc::clone(&dispatcher);
    let approve_task = tokio::spawn(async move {
        let card = tokio::time::timeout(Duration::from_secs(5), desktop.next_request())
            .await
            .expect("应在 5 秒内收到 Staging 审批卡")
            .expect("收到 Staging 审批卡");
        let threshold_hits = card
            .assessment
            .reasons()
            .iter()
            .filter(|r| r.code() == RiskCode::RowsOverThreshold)
            .count();
        assert_eq!(
            threshold_hits,
            1,
            "RowsOverThreshold 不得重复追加：{:?}",
            card.assessment.reasons()
        );
        d_approve
            .resolve_approval(
                card.invocation_id,
                ApprovalAction::Approve {
                    approver: "human:desktop-threshold".into(),
                    params_hash: card.params_hash,
                    confirmed_connection_name: None,
                },
            )
            .unwrap();
    });

    let exec_out = dispatcher
        .sessions()
        .execute(
            &human(),
            sess.session_id,
            "UPDATE users SET status = 2 WHERE id >= 1",
            None,
        )
        .await
        .unwrap();
    approve_task.await.unwrap();
    assert_eq!(exec_out.result.rows_affected, 3);
    assert_eq!(
        exec_out
            .assessment
            .reasons()
            .iter()
            .filter(|r| r.code() == RiskCode::RowsOverThreshold)
            .count(),
        1
    );

    dispatcher
        .sessions()
        .close_db_session(&human(), sess.session_id)
        .await
        .unwrap();
}
