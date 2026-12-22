//! `opskeel-mcp` 全量 MVP 协议级端到端集成测试（契约 §2、§8、§12、§14、§17 用例 #9；ADR-002 §2.1–§2.2）。
//!
//! 所有测试均启动真实 `rmcp` MCP Server 并通过 `tokio::io::duplex` 内存双工通道以标准 JSON-RPC 2.0
//! 报文完成 `initialize` → `notifications/initialized` → `tools/list` → `tools/call` 全流程验证：
//! - 数据库测试严格仅使用 `std::env::temp_dir()` 下的隔离 SQLite 沙箱文件；
//! - SSH / SFTP 测试使用本机 `127.0.0.1:0` 内存嵌入式 `russh::server` + `russh_sftp::server`
//!   （运行时确定性种子生成 Ed25519 主机密钥 + 严格 `known_hosts` 校验，仓库零私钥字面量）；
//! - Redis 测试使用本机 `127.0.0.1:0` 纯 Rust RESP2 内存服务器（带认证密码哨兵）。
//!
//! 全部测试跨平台兼容 macOS / Linux / Windows，严禁连接任何真实生产或外部环境。

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use opskeel_core::{
    CapError, Capability, CapabilityId, CapabilitySpec, ConnectionRef, Domain, Effect, Environment,
    InvokeCtx, Output, OutputBody, ParseOutcome, Preview, PreviewDetail, Principal, ResultKind,
    RiskAssessment, RiskCode, RiskLevel, RiskReason, Schema, Uuid, Value,
};
use opskeel_dispatch::{
    ApprovalAction, AuditDecision, AuditFilter, CAP_DB_EDIT_ROWS, CAP_DB_EXPLAIN, CAP_DB_IMPORT,
    CAP_DB_LIST_CONNECTIONS, CAP_DB_QUERY, CAP_DB_SCHEMA, CAP_META_AUDIT_SEARCH, CAP_META_UNKNOWN,
    CAP_REDIS_COMMAND, CAP_SFTP_WRITE, CAP_SSH_EXEC, ChainVerification, ConnectionKind,
    DESKTOP_OFFLINE_REASON, DbCapabilitiesConfig, DbQueryConfig, Dispatcher, DispatcherConfig,
    MvpCapabilitiesConfig, NewConnection, OutputLimits, Redactor, SecretString, SshConfig,
};
use opskeel_mcp::{McpGrantMode, McpServerConfig, OpskeelMcpServer, RunningMcpServer};
use russh::keys::PrivateKey;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::server::{
    Auth, ChannelOpenHandle, Config as ServerConfig, Handler as ServerHandler, Msg, Session,
};
use russh::{Channel, ChannelId};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, SftpString, Status,
    StatusCode, Version,
};
use russh_sftp::server::Handler as SftpServerHandler;
use serde_json::json;
use sqlx::{Connection, SqliteConnection};
use tokio::io::{
    AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf,
};
use tokio::net::TcpListener;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::AbortHandle;

// ------------------------------------------------------------------ 内存双工 MCP JSON-RPC 测试客户端

/// 真实 JSON-RPC 2.0 换行分隔 MCP 测试客户端（直连 `rmcp` Server 内存双工通道）。
struct DuplexMcpClient {
    reader: BufReader<ReadHalf<DuplexStream>>,
    writer: WriteHalf<DuplexStream>,
    next_id: u64,
    transcript: Vec<String>,
}

impl DuplexMcpClient {
    async fn connect(server: OpskeelMcpServer) -> (Self, RunningMcpServer) {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let (read_half, write_half) = tokio::io::split(client_io);

        let server_task = tokio::spawn(async move { server.serve_duplex(server_io).await });

        let mut client = Self {
            reader: BufReader::new(read_half),
            writer: write_half,
            next_id: 1,
            transcript: Vec::new(),
        };

        let init_resp = client.initialize("test-client-claimed", "1.0.0").await;
        assert!(
            init_resp.get("error").is_none(),
            "MCP initialize 必须成功，实际：{init_resp}"
        );
        client.send_initialized().await;

        let running = server_task
            .await
            .expect("MCP Server 启动任务未 panic")
            .expect("MCP Server 握手初始化成功");
        (client, running)
    }

    async fn initialize(&mut self, claimed_client_name: &str, version: &str) -> Value {
        self.request(
            "initialize",
            json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {
                    "name": claimed_client_name,
                    "version": version
                }
            }),
        )
        .await
    }

    async fn send_initialized(&mut self) {
        self.notify("notifications/initialized", None).await;
    }

    async fn list_tools(&mut self) -> Vec<Value> {
        let resp = self.request("tools/list", json!({})).await;
        assert!(
            resp.get("error").is_none(),
            "tools/list 不应返回协议错误：{resp}"
        );
        resp["result"]["tools"]
            .as_array()
            .expect("tools/list 应返回 tools 数组")
            .clone()
    }

    async fn call_tool(&mut self, name: &str, arguments: Value) -> Value {
        let resp = self
            .request(
                "tools/call",
                json!({
                    "name": name,
                    "arguments": arguments
                }),
            )
            .await;
        assert!(
            resp.get("error").is_none(),
            "tools/call 应返回工具结果而非协议级错误：{resp}"
        );
        resp["result"].clone()
    }

    async fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let msg = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        });
        let line = serde_json::to_string(&msg).expect("序列化 JSON-RPC 请求");
        self.transcript.push(line.clone());
        self.writer
            .write_all(format!("{line}\n").as_bytes())
            .await
            .expect("写入 MCP 请求");
        self.writer.flush().await.expect("刷新 MCP 请求");

        loop {
            let mut resp_line = String::new();
            let n = tokio::time::timeout(
                Duration::from_secs(10),
                self.reader.read_line(&mut resp_line),
            )
            .await
            .expect("等待 MCP 响应超时")
            .expect("读取 MCP 响应失败");
            assert!(n > 0, "MCP 服务端提前关闭连接");
            let trimmed = resp_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            self.transcript.push(trimmed.to_owned());
            let parsed: Value = serde_json::from_str(trimmed).expect("响应须为合法 JSON");
            if parsed.get("id") == Some(&json!(id)) {
                return parsed;
            }
        }
    }

    async fn notify(&mut self, method: &str, params: Option<Value>) {
        let msg = match params {
            Some(p) => json!({ "jsonrpc": "2.0", "method": method, "params": p }),
            None => json!({ "jsonrpc": "2.0", "method": method }),
        };
        let line = serde_json::to_string(&msg).expect("序列化 JSON-RPC 通知");
        self.transcript.push(line.clone());
        self.writer
            .write_all(format!("{line}\n").as_bytes())
            .await
            .expect("写入 MCP 通知");
        self.writer.flush().await.expect("刷新 MCP 通知");
    }

    fn all_wire_text(&self) -> String {
        self.transcript.join("\n")
    }
}

/// 从 `tools/call` 响应结果提取结构化 JSON 负载（同时验证 `content[0].text` 可解析为相同 JSON）。
fn extract_tool_payload(result: &Value) -> Value {
    let text = result["content"][0]["text"]
        .as_str()
        .expect("CallToolResult.content[0] 应包含 JSON 文本");
    let from_text: Value = serde_json::from_str(text).expect("文本内容应为合法 JSON");
    if let Some(structured) = result.get("structuredContent") {
        assert_eq!(
            structured, &from_text,
            "structuredContent 与 content[0].text 应保持一致"
        );
    }
    from_text
}

// ------------------------------------------------------------------ 临时沙箱与 SQLite 夹具

struct TempSandbox {
    dir: PathBuf,
}

impl TempSandbox {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("opskeel-mcp-test-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("创建临时沙箱目录");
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

async fn create_prod_orders_sqlite(path: &Path, order_count: usize) {
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let mut conn = SqliteConnection::connect(&url)
        .await
        .expect("创建本地 SQLite 沙箱");

    sqlx::query(
        "CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            phone TEXT NOT NULL,
            email TEXT NOT NULL
        )",
    )
    .execute(&mut conn)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO users (id, username, password, phone, email) VALUES
            (1, 'alice', 'PlainUserPass_Alice!42', '13800138001', 'alice@example.test'),
            (2, 'bob',   'PlainUserPass_Bob!99',   '13900139002', 'bob@example.test'),
            (3, 'carol', 'PlainUserPass_Carol!77', '13700137003', 'carol@example.test')",
    )
    .execute(&mut conn)
    .await
    .unwrap();

    sqlx::query(
        "CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL,
            amount INTEGER NOT NULL,
            status TEXT NOT NULL
        )",
    )
    .execute(&mut conn)
    .await
    .unwrap();

    for i in 1..=order_count {
        sqlx::query("INSERT INTO orders (id, user_id, amount, status) VALUES (?, ?, ?, ?)")
            .bind(i as i64)
            .bind(((i - 1) % 3 + 1) as i64)
            .bind((i * 100) as i64)
            .bind("paid")
            .execute(&mut conn)
            .await
            .unwrap();
    }

    conn.close().await.unwrap();
}

fn human() -> Principal {
    Principal::Human {
        device: "desktop-1".into(),
    }
}

async fn register_sqlite_conn(
    dispatcher: &Dispatcher,
    name: &str,
    path: &Path,
    env: Environment,
) -> ConnectionRef {
    let record = dispatcher
        .create_connection(
            NewConnection::sqlite(name, path.to_string_lossy().into_owned()),
            None,
        )
        .await
        .unwrap();
    let conn_ref = record.connection_ref();
    if env != Environment::Unknown {
        dispatcher
            .set_connection_environment(&human(), conn_ref, env)
            .await
            .unwrap();
    }
    conn_ref
}

// ------------------------------------------------------------------ 嵌入式 127.0.0.1 SSH / SFTP 服务器

const LOG_SECRET_TOKEN: &str = "sk-mcpLogTokenSecretValue1234567890abcd";
const REDIS_SECRET_TOKEN: &str = "sk-mcpRedisTokenSecretValue0987654321xy";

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
}

impl MockSshState {
    fn new(user: &str, password: &str) -> Self {
        let mut files = BTreeMap::new();
        files.insert("/".into(), MemFsNode::Dir);
        files.insert("/workspace".into(), MemFsNode::Dir);
        files.insert(
            "/workspace/config.toml".into(),
            MemFsNode::File(b"mode = \"initial\"\nport = 8080\n".to_vec()),
        );
        files.insert(
            "/workspace/notes.txt".into(),
            MemFsNode::File(b"opskeel-sftp-ok\n".to_vec()),
        );
        files.insert(
            "/var/log/app.log".into(),
            MemFsNode::File(
                format!(
                    "2026-12-22 INFO service started\n\
                     2026-12-22 WARN auth token={LOG_SECRET_TOKEN}\n\
                     2026-12-22 INFO healthcheck ok\n"
                )
                .into_bytes(),
            ),
        );
        Self {
            user: user.to_owned(),
            password: password.to_owned(),
            files: Arc::new(StdMutex::new(files)),
        }
    }

    fn read_file_string(&self, path: &str) -> Option<String> {
        let guard = self.files.lock().unwrap();
        match guard.get(path) {
            Some(MemFsNode::File(bytes)) => Some(String::from_utf8_lossy(bytes).into_owned()),
            _ => None,
        }
    }
}

struct EmbeddedSshServer {
    port: u16,
    known_hosts_line: String,
    state: MockSshState,
    abort_handle: AbortHandle,
    active_conns: Arc<StdMutex<Vec<AbortHandle>>>,
}

impl EmbeddedSshServer {
    async fn start(seed_tag: u8, user: &str, password: &str) -> Self {
        let mut seed = [0u8; 32];
        for (i, slot) in seed.iter_mut().enumerate() {
            *slot = seed_tag
                .wrapping_mul(31)
                .wrapping_add(i as u8)
                .wrapping_add(17);
        }
        let host_key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
        let host_pubkey_openssh = host_key
            .public_key()
            .to_openssh()
            .expect("编码测试 SSH 主机公钥失败");

        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("绑定本机 127.0.0.1 SSH 测试端口失败");
        let port = listener.local_addr().unwrap().port();
        let known_hosts_line = format!("[127.0.0.1]:{port} {host_pubkey_openssh}\n");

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
                let conn_cfg = Arc::clone(&cfg);
                let handler = MockSshHandler {
                    state: task_state.clone(),
                    channels: Arc::new(AsyncMutex::new(HashMap::new())),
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
            known_hosts_line,
            state,
            abort_handle: join.abort_handle(),
            active_conns,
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

fn write_known_hosts_config(sandbox: &TempSandbox, servers: &[&EmbeddedSshServer]) -> SshConfig {
    let kh_path = sandbox.path("known_hosts");
    let mut content = String::new();
    for srv in servers {
        content.push_str(&srv.known_hosts_line);
    }
    std::fs::write(&kh_path, content).expect("写入测试 known_hosts 失败");
    SshConfig {
        known_hosts_path: Some(kh_path),
        enable_ssh_agent: false,
        connect_timeout: Duration::from_secs(5),
        default_op_timeout: Duration::from_secs(5),
        ..SshConfig::default()
    }
}

struct MockSshHandler {
    state: MockSshState,
    channels: Arc<AsyncMutex<HashMap<ChannelId, Channel<Msg>>>>,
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

// ------------------------------------------------------------------ 轻量本机 127.0.0.1 RESP2 Redis 服务器

struct EmbeddedRedisServer {
    port: u16,
    password: String,
    abort_handle: AbortHandle,
    seen_raw_keys_cmd: Arc<AtomicBool>,
    store: Arc<StdMutex<BTreeMap<String, String>>>,
}

impl EmbeddedRedisServer {
    async fn start(expected_password: &str) -> Self {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("绑定本机 127.0.0.1 Redis 测试端口失败");
        let port = listener.local_addr().unwrap().port();
        let store: Arc<StdMutex<BTreeMap<String, String>>> =
            Arc::new(StdMutex::new(BTreeMap::from([
                (
                    "session:1".into(),
                    format!(r#"{{"user":"alice","token":"{REDIS_SECRET_TOKEN}"}}"#),
                ),
                ("session:2".into(), "plain-session-val".into()),
                ("app:version".into(), "0.1.0-mcp".into()),
            ])));
        let seen_raw_keys_cmd = Arc::new(AtomicBool::new(false));
        let keys_flag = Arc::clone(&seen_raw_keys_cmd);
        let store_bg = Arc::clone(&store);
        let expected_pwd = expected_password.to_owned();

        let join = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st = Arc::clone(&store_bg);
                let pwd = expected_pwd.clone();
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
                                if st.lock().unwrap().contains_key(k) {
                                    let _ = w.write_all(b"+string\r\n").await;
                                } else {
                                    let _ = w.write_all(b"+none\r\n").await;
                                }
                            }
                            "TTL" => {
                                let k = args.get(1).map(String::as_str).unwrap_or("");
                                if st.lock().unwrap().contains_key(k) {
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
            password: expected_password.to_owned(),
            abort_handle: join.abort_handle(),
            seen_raw_keys_cmd,
            store,
        }
    }

    async fn register_conn(
        &self,
        dispatcher: &Dispatcher,
        name: &str,
        env: Environment,
    ) -> ConnectionRef {
        let input =
            NewConnection::network(name, ConnectionKind::Redis, "127.0.0.1", Some(self.port));
        let rec = dispatcher
            .create_connection(input, Some(&SecretString::new(self.password.clone())))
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
    let count: usize = line.trim().strip_prefix('*')?.parse().ok()?;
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

// ------------------------------------------------------------------ 额外守卫测试能力（仅验证 Admin 注解与禁止项纵深防御）

fn object_schema(properties: Value, required: &[&str]) -> Schema {
    serde_json::from_value(json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false
    }))
    .expect("构造测试 Schema")
}

struct GuardTestCap {
    spec: CapabilitySpec,
    executions: Arc<AtomicUsize>,
}

impl GuardTestCap {
    fn new(
        id: &str,
        title: &str,
        domain: Domain,
        effect: Effect,
        schema: Schema,
        executions: Arc<AtomicUsize>,
    ) -> Self {
        Self {
            spec: CapabilitySpec {
                id: CapabilityId::new(id).unwrap(),
                title: title.into(),
                description: format!("测试能力：{title}"),
                domain,
                effect,
                params_schema: schema,
                result_kind: ResultKind::Json,
                default_timeout: Duration::from_secs(5),
                supports_preview: false,
            },
            executions,
        }
    }
}

#[async_trait]
impl Capability for GuardTestCap {
    fn spec(&self) -> &CapabilitySpec {
        &self.spec
    }

    async fn assess(&self, _ctx: &InvokeCtx, _params: &Value) -> RiskAssessment {
        RiskAssessment::new(
            RiskLevel::L3,
            vec![RiskReason::new(RiskCode::ServiceControl, "受控能力")],
            ParseOutcome::Parsed,
            None,
        )
    }

    async fn preview(&self, _ctx: &InvokeCtx, _params: &Value) -> Option<Preview> {
        Some(Preview {
            summary: format!("预览 {}", self.spec.id),
            affected: Some(1),
            detail: PreviewDetail::Text { text: "ok".into() },
        })
    }

    async fn execute(&self, _ctx: &InvokeCtx, params: Value) -> Result<Output, CapError> {
        self.executions.fetch_add(1, Ordering::SeqCst);
        Ok(Output {
            body: OutputBody::Json { value: params },
            rows_affected: None,
        })
    }
}

// ------------------------------------------------------------------ 集成测试用例

/// 1. 覆盖全部 15 项 MVP 能力映射（`.` → `_`）、JSON Schema（仅需目标的能力注入 `connection_id`，
///    绝不注入环境字段）、精确 `ToolAnnotations`（10 项只读 / 5 项非只读 / Admin 注解）、
///    永久禁止暴露 `meta.audit_search` / `session.*` / `ssh.tunnel_*` / `pty.*`，以及防客户端自报伪造。
#[tokio::test]
async fn mcp_tool_mapping_annotations_and_forbidden_filtering() {
    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig::default())
            .await
            .unwrap(),
    );
    let admin_execs = Arc::new(AtomicUsize::new(0));
    let forbidden_execs = Arc::new(AtomicUsize::new(0));

    // 额外注册 1 项 Effect::Admin 能力校验 destructiveHint: true，并故意注册若干禁止能力验证纵深拦截
    dispatcher
        .register_capability(Arc::new(GuardTestCap::new(
            "db.admin_drop",
            "管理级删除对象",
            Domain::Db,
            Effect::Admin,
            object_schema(
                json!({ "target_object": { "type": "string" } }),
                &["target_object"],
            ),
            Arc::clone(&admin_execs),
        )))
        .unwrap();
    for (forbidden_id, domain, effect) in [
        ("ssh.tunnel_open", Domain::Ssh, Effect::Admin),
        ("session.open", Domain::Meta, Effect::Write),
        ("session.pty_open", Domain::Ssh, Effect::Read),
        ("pty.write", Domain::Ssh, Effect::Read),
    ] {
        dispatcher
            .register_capability(Arc::new(GuardTestCap::new(
                forbidden_id,
                "永久禁止向 MCP 暴露的能力",
                domain,
                effect,
                object_schema(json!({ "note": { "type": "string" } }), &[]),
                Arc::clone(&forbidden_execs),
            )))
            .unwrap();
    }

    let dev_conn = dispatcher
        .create_connection(
            NewConnection::network("dev-host", ConnectionKind::Ssh, "127.0.0.1", Some(22)),
            None,
        )
        .await
        .unwrap();
    dispatcher
        .set_connection_environment(&human(), dev_conn.connection_ref(), Environment::Dev)
        .await
        .unwrap();

    // 即使客户端在 initialize 阶段伪造 clientInfo.name，服务端也只信任本地宿主绑定的 "claude-code"
    let (server, ro_grant) =
        OpskeelMcpServer::new_read_only(Arc::clone(&dispatcher), "claude-code")
            .expect("创建默认只读 MCP Server");
    let (mut client, running) = DuplexMcpClient::connect(server).await;

    // 1) 默认只读状态下 tools/list：精确暴露全部 10 项 Effect::Read 能力
    let tools = client.list_tools().await;
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        vec![
            "db_explain",
            "db_export",
            "db_list_connections",
            "db_query",
            "db_schema",
            "redis_get",
            "redis_scan",
            "sftp_list",
            "sftp_read",
            "ssh_tail_log",
        ],
        "默认只读模式必须精确暴露全部 10 项 Effect::Read 能力并映射为下划线名称"
    );

    for tool in &tools {
        let name = tool["name"].as_str().unwrap();
        assert_eq!(
            tool["annotations"]["readOnlyHint"],
            json!(true),
            "{name} 应标注 readOnlyHint: true"
        );
        assert_eq!(
            tool["annotations"]["destructiveHint"],
            json!(false),
            "{name} 只读工具应标注 destructiveHint: false"
        );
        let props = tool["inputSchema"]["properties"].as_object().unwrap();
        if name == "db_list_connections" {
            assert!(
                !props.contains_key("connection_id"),
                "db_list_connections 不应注入 connection_id"
            );
        } else {
            assert!(
                props.contains_key("connection_id"),
                "{name} 应自动注入 connection_id 参数"
            );
            assert!(
                !props.contains_key("environment"),
                "需目标连接的工具 {name} 绝不可暴露伪造 environment 参数"
            );
            let req = tool["inputSchema"]["required"].as_array().unwrap();
            assert!(req.iter().any(|v| v == "connection_id"));
        }
    }

    // 确认 5 项隐藏写/执行能力 + Admin + 全部永久禁止项绝不在默认列表中
    for hidden in [
        "db_edit_rows",
        "db_import",
        "redis_command",
        "ssh_exec",
        "sftp_write",
        "db_admin_drop",
        "meta_audit_search",
        "ssh_tunnel_open",
        "session_open",
        "session_pty_open",
        "pty_write",
    ] {
        assert!(
            !names.contains(&hidden),
            "{hidden} 不应出现在默认 tools/list"
        );
    }

    // 2) 为该客户端在 dev_conn 上显式逐项授予全部 5 项 MVP 非只读能力 + db.admin_drop
    for cap_id in [
        CAP_DB_EDIT_ROWS,
        CAP_DB_IMPORT,
        CAP_REDIS_COMMAND,
        CAP_SSH_EXEC,
        CAP_SFTP_WRITE,
        "db.admin_drop",
    ] {
        dispatcher
            .grant_mcp_capability(
                "claude-code",
                Some(dev_conn.connection_ref()),
                cap_id,
                None,
                None,
            )
            .unwrap();
    }

    let updated_tools = client.list_tools().await;
    let find_tool = |name: &str| updated_tools.iter().find(|t| t["name"] == name).cloned();

    for write_tool_name in ["db_edit_rows", "db_import", "sftp_write"] {
        let t = find_tool(write_tool_name)
            .unwrap_or_else(|| panic!("获授写权限后 {write_tool_name} 应可见"));
        assert_eq!(t["annotations"]["readOnlyHint"], json!(false));
        assert_eq!(t["annotations"]["destructiveHint"], json!(false));
        assert!(t["inputSchema"]["properties"]["connection_id"].is_object());
        assert!(
            t["inputSchema"]["properties"]
                .as_object()
                .unwrap()
                .get("environment")
                .is_none()
        );
    }

    for exec_tool_name in ["redis_command", "ssh_exec"] {
        let t = find_tool(exec_tool_name)
            .unwrap_or_else(|| panic!("获授执行权限后 {exec_tool_name} 应可见"));
        assert_eq!(t["annotations"]["readOnlyHint"], json!(false));
        assert_ne!(t["annotations"]["destructiveHint"], json!(true));
        assert!(t["inputSchema"]["properties"]["connection_id"].is_object());
    }

    let admin_tool = find_tool("db_admin_drop").expect("获授管理权限后 db_admin_drop 应可见");
    assert_eq!(admin_tool["annotations"]["readOnlyHint"], json!(false));
    assert_eq!(
        admin_tool["annotations"]["destructiveHint"],
        json!(true),
        "Effect::Admin 必须标注 destructiveHint: true"
    );

    // 全部永久禁止能力（含故意注册的 Effect::Read 形态 pty.write / session.pty_open）仍绝不可见
    for forbidden in [
        "meta_audit_search",
        "ssh_tunnel_open",
        "session_open",
        "session_pty_open",
        "pty_write",
    ] {
        assert!(find_tool(forbidden).is_none(), "{forbidden} 必须永久隐藏");
    }

    // 确认即便被恶意强调用已注册的 pty_write（纵深防御），也经 Dispatcher 硬拒且 0 执行
    let pty_call = client.call_tool("pty_write", json!({ "note": "x" })).await;
    assert_eq!(pty_call["isError"], json!(true));
    assert_eq!(
        extract_tool_payload(&pty_call)["error_code"],
        json!("mcp_unauthorized")
    );
    assert_eq!(forbidden_execs.load(Ordering::SeqCst), 0);

    // 确认即使客户端在 initialize 自报 "test-client-claimed"，审计主体仍为宿主绑定的 "mcp:claude-code"
    let _ = client.call_tool("db_list_connections", json!({})).await;
    let audit_page = dispatcher
        .search_audit(&AuditFilter {
            principal_kind: Some("mcp_client".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let grant_records: Vec<_> = audit_page
        .records
        .iter()
        .filter(|r| r.event.grant_id == Some(ro_grant.id))
        .collect();
    assert_eq!(grant_records.len(), 1);
    assert_eq!(grant_records[0].event.principal_kind, "mcp_client");
    assert_eq!(grant_records[0].event.principal_label, "mcp:claude-code");

    let _ = running.cancel().await;
}

/// 2. 契约 §17 用例 #9 与全量 MVP 非只读授权/隔离/撤权端到端协议测试（零模拟桩）：
/// - 未授权强调用全部 5 项隐藏写/执行能力（`sftp_write`/`db_edit_rows`/`db_import`/`redis_command`/`ssh_exec`）
///   以及永久禁止项（`meta_audit_search`/`session_pty_open`/`session_db_open`/`session_tunnel_open`/
///   `session_stream_open`/`ssh_tunnel_open`/`pty_write` 含 `.` 与 `_` 两种形态）全部硬拒并落审计；
/// - 基于本机 SQLite 沙箱与 `127.0.0.1` 嵌入式 SSH/SFTP 服务器实跑 `sftp_write`、`ssh_exec`、`db_edit_rows`
///   单连接显式授权执行，验证跨连接拒审、生产策略硬拦截与撤权后下一次 `tools/list` / `tools/call` 即刻失效。
#[tokio::test]
async fn contract_09_unauthorized_write_denied_audited_and_instant_revoke() {
    let sandbox = TempSandbox::new();
    let dev_db_path = sandbox.path("dev-write.sqlite");
    let prod_db_path = sandbox.path("prod-write.sqlite");
    create_prod_orders_sqlite(&dev_db_path, 5).await;
    create_prod_orders_sqlite(&prod_db_path, 5).await;

    let ssh_a = EmbeddedSshServer::start(11, "ops", "SshPassA_T033!91").await;
    let ssh_b = EmbeddedSshServer::start(22, "ops", "SshPassB_T033!92").await;
    let redis_srv = EmbeddedRedisServer::start("RedisPass_T033!93").await;
    let ssh_cfg = write_known_hosts_config(&sandbox, &[&ssh_a, &ssh_b]);

    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig {
            ssh_config: ssh_cfg,
            ..DispatcherConfig::default()
        })
        .await
        .unwrap(),
    );

    let host_a = ssh_a
        .register_conn(&dispatcher, "dev-host-a", Environment::Dev)
        .await;
    let host_b = ssh_b
        .register_conn(&dispatcher, "dev-host-b", Environment::Dev)
        .await;
    let dev_db = register_sqlite_conn(&dispatcher, "dev-db", &dev_db_path, Environment::Dev).await;
    let prod_db =
        register_sqlite_conn(&dispatcher, "prod-db", &prod_db_path, Environment::Prod).await;
    let dev_redis = redis_srv
        .register_conn(&dispatcher, "dev-redis", Environment::Dev)
        .await;

    let (server, ro_grant) = OpskeelMcpServer::new_read_only(Arc::clone(&dispatcher), "cursor")
        .expect("创建 MCP Server");
    let (mut client, running) = DuplexMcpClient::connect(server).await;

    // 1) 未授权时 5 项非只读工具全部不在 tools/list
    let initial_tools = client.list_tools().await;
    for hidden in [
        "sftp_write",
        "db_edit_rows",
        "db_import",
        "redis_command",
        "ssh_exec",
    ] {
        assert!(!initial_tools.iter().any(|t| t["name"] == hidden));
    }

    // 2) 未授权强行调用全部 5 项非只读能力 → 全部返回 mcp_unauthorized 且落审计，零副作用
    let unauthorized_calls: Vec<(&str, &str, Value)> = vec![
        (
            "sftp_write",
            CAP_SFTP_WRITE,
            json!({
                "connection_id": host_a.id.to_string(),
                "path": "/workspace/unauthorized.conf",
                "content": "forbidden"
            }),
        ),
        (
            "db_edit_rows",
            CAP_DB_EDIT_ROWS,
            json!({
                "connection_id": dev_db.id.to_string(),
                "table": "orders",
                "edits": [{
                    "op": "update",
                    "primary_key": { "id": 1 },
                    "values": { "status": "hacked" }
                }]
            }),
        ),
        (
            "db_import",
            CAP_DB_IMPORT,
            json!({
                "connection_id": dev_db.id.to_string(),
                "format": "sql",
                "content": "INSERT INTO orders (id, user_id, amount, status) VALUES (99, 1, 10, 'x');"
            }),
        ),
        (
            "redis_command",
            CAP_REDIS_COMMAND,
            json!({
                "connection_id": dev_redis.id.to_string(),
                "args": ["SET", "mcp:unauth", "1"]
            }),
        ),
        (
            "ssh_exec",
            CAP_SSH_EXEC,
            json!({
                "connection_id": host_a.id.to_string(),
                "command": "echo should-not-run"
            }),
        ),
    ];
    for (tool_name, cap_id, args) in unauthorized_calls {
        let denied = client.call_tool(tool_name, args).await;
        assert_eq!(denied["isError"], json!(true), "{tool_name} 必须被拒");
        assert_eq!(
            extract_tool_payload(&denied)["error_code"],
            json!("mcp_unauthorized"),
            "未授权强调用 {tool_name} 应返回 mcp_unauthorized"
        );
        let audit = dispatcher
            .search_audit(&AuditFilter {
                capability: Some(CapabilityId::new(cap_id).unwrap()),
                decision: Some(AuditDecision::Denied),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(audit.records.len(), 1, "{cap_id} 被拒必须落审计");
        assert_eq!(audit.records[0].event.grant_id, Some(ro_grant.id));
    }
    assert!(
        ssh_a
            .state
            .read_file_string("/workspace/unauthorized.conf")
            .is_none()
    );

    // 3) 强行调用永久禁止项（`.` 与 `_` 两种形态 + 畸形 connection_id）→ 全部硬拒且全部落审计
    for audit_tool in ["meta_audit_search", "meta.audit_search"] {
        let audit_denied = client.call_tool(audit_tool, json!({})).await;
        assert_eq!(audit_denied["isError"], json!(true));
        assert_eq!(
            extract_tool_payload(&audit_denied)["error_code"],
            json!("policy_denied")
        );
    }
    let meta_audit = dispatcher
        .search_audit(&AuditFilter {
            capability: Some(CapabilityId::new(CAP_META_AUDIT_SEARCH).unwrap()),
            decision: Some(AuditDecision::Denied),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(meta_audit.records.len(), 2);

    let forbidden_unknown_calls = [
        ("session_pty_open", json!({})),
        ("session.pty_open", json!({ "connection_id": "bad-uuid" })),
        ("session_db_open", json!({})),
        ("session_tunnel_open", json!({})),
        ("session_stream_open", json!({})),
        ("ssh_tunnel_open", json!({ "local_port": 15432 })),
        ("ssh.tunnel_open", json!({ "local_port": 15432 })),
        ("pty_write", json!({ "data": "ls\n" })),
        ("pty.write", json!({ "data": "ls\n" })),
        ("unknown_evil_tool", json!({})),
    ];
    for (tool_name, args) in &forbidden_unknown_calls {
        let res = client.call_tool(tool_name, args.clone()).await;
        assert_eq!(res["isError"], json!(true), "禁止项 {tool_name} 必须硬拒");
        assert_eq!(
            extract_tool_payload(&res)["error_code"],
            json!("unknown_capability"),
            "{tool_name} 应经 Dispatcher 按 meta.unknown 拒绝并审计"
        );
    }
    let unknown_audit = dispatcher
        .search_audit(&AuditFilter {
            capability: Some(CapabilityId::new(CAP_META_UNKNOWN).unwrap()),
            decision: Some(AuditDecision::Denied),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        unknown_audit.records.len(),
        forbidden_unknown_calls.len(),
        "每次强调用永久禁止项/未知工具都必须写入 meta.unknown 审计"
    );

    // 4) 实跑单连接显式写授权：sftp.write（仅授予 host_a）
    let sftp_grant = dispatcher
        .grant_mcp_capability(
            "cursor",
            Some(host_a),
            CAP_SFTP_WRITE,
            None,
            Some("允许写开发机 A".into()),
        )
        .unwrap();
    assert!(
        client
            .list_tools()
            .await
            .iter()
            .any(|t| t["name"] == "sftp_write")
    );

    let sftp_ok = client
        .call_tool(
            "sftp_write",
            json!({
                "connection_id": host_a.id.to_string(),
                "path": "/workspace/mcp_written.conf",
                "content": "enabled = true\n"
            }),
        )
        .await;
    assert_eq!(
        sftp_ok["isError"],
        json!(false),
        "sftp_write 失败：{sftp_ok}"
    );
    assert_eq!(
        ssh_a
            .state
            .read_file_string("/workspace/mcp_written.conf")
            .as_deref(),
        Some("enabled = true\n")
    );

    // 跨连接 host_b 强调用 sftp_write → 拒绝且 host_b 零改动
    let sftp_cross = client
        .call_tool(
            "sftp_write",
            json!({
                "connection_id": host_b.id.to_string(),
                "path": "/workspace/mcp_written.conf",
                "content": "cross"
            }),
        )
        .await;
    assert_eq!(sftp_cross["isError"], json!(true));
    assert_eq!(
        extract_tool_payload(&sftp_cross)["error_code"],
        json!("mcp_unauthorized")
    );
    assert!(
        ssh_b
            .state
            .read_file_string("/workspace/mcp_written.conf")
            .is_none()
    );

    // 撤销 sftp_grant → 下一次 tools/list 立即隐藏，tools/call 立即拒绝
    assert!(dispatcher.revoke_mcp_grant(sftp_grant.id));
    assert!(
        !client
            .list_tools()
            .await
            .iter()
            .any(|t| t["name"] == "sftp_write")
    );
    let sftp_after_revoke = client
        .call_tool(
            "sftp_write",
            json!({
                "connection_id": host_a.id.to_string(),
                "path": "/workspace/mcp_written.conf",
                "content": "after-revoke"
            }),
        )
        .await;
    assert_eq!(sftp_after_revoke["isError"], json!(true));
    assert_eq!(
        extract_tool_payload(&sftp_after_revoke)["error_code"],
        json!("mcp_unauthorized")
    );

    // 5) 实跑单连接显式授权：ssh.exec（仅授予 host_a）
    let ssh_grant = dispatcher
        .grant_mcp_capability("cursor", Some(host_a), CAP_SSH_EXEC, None, None)
        .unwrap();
    assert!(
        client
            .list_tools()
            .await
            .iter()
            .any(|t| t["name"] == "ssh_exec")
    );

    let ssh_ok = client
        .call_tool(
            "ssh_exec",
            json!({
                "connection_id": host_a.id.to_string(),
                "command": "echo hello-from-mcp"
            }),
        )
        .await;
    assert_eq!(ssh_ok["isError"], json!(false), "ssh_exec 失败：{ssh_ok}");
    let ssh_payload = extract_tool_payload(&ssh_ok);
    assert!(
        ssh_payload["output"]["body"]["text"]
            .as_str()
            .unwrap_or("")
            .contains("EXEC_OK:echo hello-from-mcp")
    );

    let ssh_cross = client
        .call_tool(
            "ssh_exec",
            json!({
                "connection_id": host_b.id.to_string(),
                "command": "echo cross-host"
            }),
        )
        .await;
    assert_eq!(ssh_cross["isError"], json!(true));
    assert_eq!(
        extract_tool_payload(&ssh_cross)["error_code"],
        json!("mcp_unauthorized")
    );

    assert!(dispatcher.revoke_mcp_grant(ssh_grant.id));
    assert!(
        !client
            .list_tools()
            .await
            .iter()
            .any(|t| t["name"] == "ssh_exec")
    );

    // 6) 实跑单连接显式写授权：db.edit_rows（授予 dev_db 成功，跨连接 prod_db 拒绝，撤权即失效）
    let edit_grant = dispatcher
        .grant_mcp_capability("cursor", Some(dev_db), CAP_DB_EDIT_ROWS, None, None)
        .unwrap();
    assert!(
        client
            .list_tools()
            .await
            .iter()
            .any(|t| t["name"] == "db_edit_rows")
    );

    let edit_ok = client
        .call_tool(
            "db_edit_rows",
            json!({
                "connection_id": dev_db.id.to_string(),
                "table": "orders",
                "edits": [{
                    "op": "update",
                    "primary_key": { "id": 1 },
                    "values": { "status": "shipped" }
                }]
            }),
        )
        .await;
    assert_eq!(
        edit_ok["isError"],
        json!(false),
        "db_edit_rows 失败：{edit_ok}"
    );
    let edit_payload = extract_tool_payload(&edit_ok);
    assert_eq!(edit_payload["output"]["rows_affected"], json!(1));

    // 用 db_query 查回确认本地 SQLite 确实完成更新
    let verify_dev = client
        .call_tool(
            "db_query",
            json!({
                "connection_id": dev_db.id.to_string(),
                "sql": "SELECT status FROM orders WHERE id = 1"
            }),
        )
        .await;
    assert_eq!(verify_dev["isError"], json!(false));
    assert_eq!(
        extract_tool_payload(&verify_dev)["output"]["body"]["rows"][0][0],
        json!("shipped")
    );

    // 跨连接 prod_db 拒绝；即使显式给 prod_db 授写权限，策略引擎仍对自动主体在生产 L2 硬拒
    let edit_cross = client
        .call_tool(
            "db_edit_rows",
            json!({
                "connection_id": prod_db.id.to_string(),
                "table": "orders",
                "edits": [{
                    "op": "update",
                    "primary_key": { "id": 1 },
                    "values": { "status": "tampered" }
                }]
            }),
        )
        .await;
    assert_eq!(edit_cross["isError"], json!(true));
    assert_eq!(
        extract_tool_payload(&edit_cross)["error_code"],
        json!("mcp_unauthorized")
    );

    let prod_edit_grant = dispatcher
        .grant_mcp_capability("cursor", Some(prod_db), CAP_DB_EDIT_ROWS, None, None)
        .unwrap();
    let edit_prod_policy_denied = client
        .call_tool(
            "db_edit_rows",
            json!({
                "connection_id": prod_db.id.to_string(),
                "table": "orders",
                "edits": [{
                    "op": "update",
                    "primary_key": { "id": 1 },
                    "values": { "status": "tampered" }
                }]
            }),
        )
        .await;
    assert_eq!(edit_prod_policy_denied["isError"], json!(true));
    assert_eq!(
        extract_tool_payload(&edit_prod_policy_denied)["error_code"],
        json!("policy_denied"),
        "即使授予单连接写授权，生产环境自动主体写操作仍必须被策略引擎硬拒"
    );
    assert!(dispatcher.revoke_mcp_grant(prod_edit_grant.id));
    assert!(dispatcher.revoke_mcp_grant(edit_grant.id));
    assert!(
        !client
            .list_tools()
            .await
            .iter()
            .any(|t| t["name"] == "db_edit_rows")
    );

    // 6b) 实跑单连接显式写授权：db.import（授予 dev_db 成功，跨连接 prod_db 拒绝，撤权即失效）
    let import_grant = dispatcher
        .grant_mcp_capability("cursor", Some(dev_db), CAP_DB_IMPORT, None, None)
        .unwrap();
    assert!(
        client
            .list_tools()
            .await
            .iter()
            .any(|t| t["name"] == "db_import")
    );
    let import_ok = client
        .call_tool(
            "db_import",
            json!({
                "connection_id": dev_db.id.to_string(),
                "format": "sql",
                "content": "INSERT INTO orders (id, user_id, amount, status) VALUES (88, 1, 8800, 'imported');"
            }),
        )
        .await;
    assert_eq!(
        import_ok["isError"],
        json!(false),
        "db_import 失败：{import_ok}"
    );
    assert_eq!(
        extract_tool_payload(&import_ok)["output"]["rows_affected"],
        json!(1)
    );
    let import_cross = client
        .call_tool(
            "db_import",
            json!({
                "connection_id": prod_db.id.to_string(),
                "format": "sql",
                "content": "INSERT INTO orders (id, user_id, amount, status) VALUES (88, 1, 8800, 'imported');"
            }),
        )
        .await;
    assert_eq!(import_cross["isError"], json!(true));
    assert_eq!(
        extract_tool_payload(&import_cross)["error_code"],
        json!("mcp_unauthorized")
    );
    assert!(dispatcher.revoke_mcp_grant(import_grant.id));
    assert!(
        !client
            .list_tools()
            .await
            .iter()
            .any(|t| t["name"] == "db_import")
    );

    // 7) 撤销默认只读授权 ro_grant → 下一次 tools/list 立即为空、tools/call 立即拒绝
    assert!(dispatcher.revoke_mcp_grant(ro_grant.id));
    assert!(
        client.list_tools().await.is_empty(),
        "撤销全部有效授权后下一次 tools/list 必须为空"
    );

    let after_ro_revoke_call = client.call_tool("db_list_connections", json!({})).await;
    assert_eq!(after_ro_revoke_call["isError"], json!(true));
    let revoked_payload = extract_tool_payload(&after_ro_revoke_call);
    assert_eq!(revoked_payload["error_code"], json!("mcp_unauthorized"));
    assert!(
        revoked_payload["message"]
            .as_str()
            .unwrap()
            .contains("撤销"),
        "应明确告知授权已撤销：{revoked_payload}"
    );

    let total_audit_rows = dispatcher
        .search_audit(&AuditFilter::default())
        .await
        .unwrap()
        .records
        .len() as u64;
    assert!(matches!(
        dispatcher.verify_audit_chain().await.unwrap(),
        ChainVerification::Intact { rows, .. } if rows == total_audit_rows
    ));

    let _ = running.cancel().await;
}

/// 3. 全领域 MVP 协议端到端实测（SQLite + 嵌入式 SSH/SFTP + 微型 RESP2 Redis）：
/// - 覆盖 `db_list_connections(include_non_db=true)`、`db_export`（强脱敏/限行/拒写 SQL）、
///   `redis_scan`、`redis_get`（解码+脱敏）、`sftp_list`、`sftp_read`、`ssh_tail_log`（grep+脱敏）；
/// - 覆盖 `redis_command` 单连接授权（`KEYS *` 自动改写 `SCAN`、Dev `SET` 放行、L4 `FLUSHALL` 策略硬拒）；
/// - 全量往返 JSON-RPC 报文与审计库零凭据/零敏感明文泄露 + 审计链完整校验。
#[tokio::test]
async fn mvp_all_domains_readonly_e2e_db_export_redis_ssh_sftp_redaction_and_bounds() {
    let sandbox = TempSandbox::new();
    let prod_db_path = sandbox.path("prod-export.sqlite");
    create_prod_orders_sqlite(&prod_db_path, 15).await;

    let ssh_pass = "McpE2eSshPwd_0x9988!#";
    let redis_pass = "McpE2eRedisPwd_0x7766!#";
    let ssh_srv = EmbeddedSshServer::start(33, "ops", ssh_pass).await;
    let redis_srv = EmbeddedRedisServer::start(redis_pass).await;
    let ssh_cfg = write_known_hosts_config(&sandbox, &[&ssh_srv]);

    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig {
            ssh_config: ssh_cfg,
            ..DispatcherConfig::default()
        })
        .await
        .unwrap(),
    );
    let prod_db =
        register_sqlite_conn(&dispatcher, "prod-sqlite", &prod_db_path, Environment::Prod).await;
    let dev_ssh = ssh_srv
        .register_conn(&dispatcher, "dev-ssh", Environment::Dev)
        .await;
    let dev_redis = redis_srv
        .register_conn(&dispatcher, "dev-redis", Environment::Dev)
        .await;

    let (server, _ro_grant) =
        OpskeelMcpServer::new_read_only(Arc::clone(&dispatcher), "claude-code").unwrap();
    let (mut client, running) = DuplexMcpClient::connect(server).await;

    // 1) db_list_connections(include_non_db=true) 发现 SQLite / SSH / Redis 全部连接
    let list_res = client
        .call_tool("db_list_connections", json!({ "include_non_db": true }))
        .await;
    assert_eq!(list_res["isError"], json!(false));
    let list_payload = extract_tool_payload(&list_res);
    let conns = list_payload["output"]["body"]["value"]["connections"]
        .as_array()
        .unwrap();
    assert!(
        conns
            .iter()
            .any(|c| c["ref"]["id"] == prod_db.id.to_string())
    );
    assert!(
        conns
            .iter()
            .any(|c| c["ref"]["id"] == dev_ssh.id.to_string())
    );
    assert!(
        conns
            .iter()
            .any(|c| c["ref"]["id"] == dev_redis.id.to_string())
    );

    // 2) db_export：即便显式传 redact_sensitive=false，自动主体仍强制脱敏 + max_rows 限行生效
    let export_res = client
        .call_tool(
            "db_export",
            json!({
                "connection_id": prod_db.id.to_string(),
                "sql": "SELECT id, username, password, phone, email FROM users WHERE id >= 1 ORDER BY id",
                "format": "json",
                "redact_sensitive": false,
                "max_rows": 2
            }),
        )
        .await;
    assert_eq!(
        export_res["isError"],
        json!(false),
        "db_export 失败：{export_res}"
    );
    let export_payload = extract_tool_payload(&export_res);
    let exported_text = export_payload["output"]["body"]["text"].as_str().unwrap();
    let exported_rows: Vec<Value> =
        serde_json::from_str(exported_text).expect("JSON 导出应为合法 JSON 数组");
    assert_eq!(exported_rows.len(), 2, "max_rows=2 应精确限行");
    assert_eq!(exported_rows[0]["username"], json!("alice"));
    assert_eq!(exported_rows[0]["password"], json!("***"));
    assert_eq!(exported_rows[0]["phone"], json!("***"));
    assert_eq!(exported_rows[0]["email"], json!("***"));

    // db_export 传非法写 SQL → 拒绝并落审计
    let export_write_denied = client
        .call_tool(
            "db_export",
            json!({
                "connection_id": prod_db.id.to_string(),
                "sql": "DELETE FROM users WHERE id = 1",
                "format": "csv"
            }),
        )
        .await;
    assert_eq!(export_write_denied["isError"], json!(true));
    assert_eq!(
        extract_tool_payload(&export_write_denied)["error_code"],
        json!("mcp_unauthorized")
    );

    // 3) redis_scan + redis_get（脱敏保护）
    let scan_res = client
        .call_tool(
            "redis_scan",
            json!({
                "connection_id": dev_redis.id.to_string(),
                "pattern": "session:*",
                "count": 50
            }),
        )
        .await;
    assert_eq!(
        scan_res["isError"],
        json!(false),
        "redis_scan 失败：{scan_res}"
    );
    let scan_keys = extract_tool_payload(&scan_res)["output"]["body"]["value"]["keys"]
        .as_array()
        .unwrap()
        .clone();
    assert!(scan_keys.contains(&json!("session:1")));
    assert!(scan_keys.contains(&json!("session:2")));

    let get_res = client
        .call_tool(
            "redis_get",
            json!({
                "connection_id": dev_redis.id.to_string(),
                "key": "session:1",
                "decode_mode": "auto"
            }),
        )
        .await;
    assert_eq!(
        get_res["isError"],
        json!(false),
        "redis_get 失败：{get_res}"
    );
    let get_text = extract_tool_payload(&get_res).to_string();
    assert!(get_text.contains("alice"));
    assert!(
        !get_text.contains(REDIS_SECRET_TOKEN),
        "Redis 返回敏感 token 必须脱敏"
    );

    // 4) sftp_list + sftp_read + ssh_tail_log（含 grep 与日志 token 脱敏）
    let sftp_list_res = client
        .call_tool(
            "sftp_list",
            json!({
                "connection_id": dev_ssh.id.to_string(),
                "path": "/workspace"
            }),
        )
        .await;
    assert_eq!(
        sftp_list_res["isError"],
        json!(false),
        "sftp_list 失败：{sftp_list_res}"
    );
    let entries = extract_tool_payload(&sftp_list_res)["output"]["body"]["entries"]
        .as_array()
        .unwrap()
        .clone();
    assert!(
        entries.iter().any(|e| e["path"]
            .as_str()
            .is_some_and(|p| p.ends_with("config.toml"))),
        "sftp_list 应返回 config.toml，实际：{entries:?}"
    );
    assert!(
        entries
            .iter()
            .any(|e| e["path"].as_str().is_some_and(|p| p.ends_with("notes.txt"))),
        "sftp_list 应返回 notes.txt，实际：{entries:?}"
    );

    let sftp_read_res = client
        .call_tool(
            "sftp_read",
            json!({
                "connection_id": dev_ssh.id.to_string(),
                "path": "/workspace/config.toml"
            }),
        )
        .await;
    assert_eq!(
        sftp_read_res["isError"],
        json!(false),
        "sftp_read 失败：{sftp_read_res}"
    );
    assert!(
        extract_tool_payload(&sftp_read_res)["output"]["body"]["text"]
            .as_str()
            .unwrap()
            .contains("mode = \"initial\"")
    );

    let tail_res = client
        .call_tool(
            "ssh_tail_log",
            json!({
                "connection_id": dev_ssh.id.to_string(),
                "path": "/var/log/app.log",
                "lines": 10,
                "grep": "WARN"
            }),
        )
        .await;
    assert_eq!(
        tail_res["isError"],
        json!(false),
        "ssh_tail_log 失败：{tail_res}"
    );
    let tail_text = extract_tool_payload(&tail_res)["output"]["body"]["text"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(tail_text.contains("WARN"));
    assert!(
        !tail_text.contains(LOG_SECRET_TOKEN),
        "ssh_tail_log 日志中的敏感 token 必须经 Redactor 脱敏"
    );

    // 5) 单连接显式授予 redis.command：验证 KEYS * 自动改写 SCAN、Dev SET 放行、L4 FLUSHALL 策略硬拒
    let redis_cmd_grant = dispatcher
        .grant_mcp_capability(
            "claude-code",
            Some(dev_redis),
            CAP_REDIS_COMMAND,
            None,
            None,
        )
        .unwrap();
    let keys_res = client
        .call_tool(
            "redis_command",
            json!({
                "connection_id": dev_redis.id.to_string(),
                "args": ["KEYS", "session:*"]
            }),
        )
        .await;
    assert_eq!(
        keys_res["isError"],
        json!(false),
        "KEYS 改写 SCAN 失败：{keys_res}"
    );
    assert!(
        !redis_srv.seen_raw_keys_cmd.load(Ordering::SeqCst),
        "绝不可向 Redis 下发原生 KEYS 命令"
    );

    let set_res = client
        .call_tool(
            "redis_command",
            json!({
                "connection_id": dev_redis.id.to_string(),
                "args": ["SET", "mcp:flag", "ok-v1"]
            }),
        )
        .await;
    assert_eq!(
        set_res["isError"],
        json!(false),
        "Dev SET 应放行：{set_res}"
    );
    assert_eq!(
        redis_srv
            .store
            .lock()
            .unwrap()
            .get("mcp:flag")
            .map(String::as_str),
        Some("ok-v1")
    );

    let flush_denied = client
        .call_tool(
            "redis_command",
            json!({
                "connection_id": dev_redis.id.to_string(),
                "args": ["FLUSHALL"]
            }),
        )
        .await;
    assert_eq!(flush_denied["isError"], json!(true));
    assert_eq!(
        extract_tool_payload(&flush_denied)["error_code"],
        json!("policy_denied"),
        "L4 FLUSHALL 在任何环境对自动主体必须策略硬拒"
    );
    assert!(dispatcher.revoke_mcp_grant(redis_cmd_grant.id));

    // 6) 全量报文 + 审计记录零凭据/零敏感明文泄露 + 审计链完好
    let all_audit = dispatcher
        .search_audit(&AuditFilter::default())
        .await
        .unwrap();
    let expected_rows = all_audit.records.len() as u64;
    assert!(matches!(
        dispatcher.verify_audit_chain().await.unwrap(),
        ChainVerification::Intact { rows, .. } if rows == expected_rows
    ));

    let wire_dump = client.all_wire_text();
    let audit_dump = format!("{:?}", all_audit.records);
    for secret in [
        ssh_pass,
        redis_pass,
        LOG_SECRET_TOKEN,
        REDIS_SECRET_TOKEN,
        "PlainUserPass_Alice!42",
        "PlainUserPass_Bob!99",
        "13800138001",
        "alice@example.test",
    ] {
        assert!(
            !wire_dump.contains(secret),
            "MCP JSON-RPC 报文中绝不可泄露敏感信息：{secret}"
        );
        assert!(
            !audit_dump.contains(secret),
            "审计记录中绝不可泄露敏感信息：{secret}"
        );
    }

    let _ = running.cancel().await;
}

/// 4. 测试 `McpGrantMode::PinnedGrant` 严格单授权隔离与即时撤权失效。
#[tokio::test]
async fn pinned_grant_enforces_strict_isolation_and_instant_revoke() {
    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig::default())
            .await
            .unwrap(),
    );

    let dev_conn = dispatcher
        .create_connection(
            NewConnection::network("dev-pinned", ConnectionKind::Ssh, "127.0.0.1", Some(22)),
            None,
        )
        .await
        .unwrap();
    dispatcher
        .set_connection_environment(&human(), dev_conn.connection_ref(), Environment::Dev)
        .await
        .unwrap();

    // 同一客户端同时持有只读 grant 与写 grant，但该 MCP Server 严格固定绑定只读 grant
    let ro_grant = dispatcher
        .grant_mcp_read_only("codex", None, None, None)
        .unwrap();
    let _other_write_grant = dispatcher
        .grant_mcp_capability(
            "codex",
            Some(dev_conn.connection_ref()),
            CAP_SFTP_WRITE,
            None,
            None,
        )
        .unwrap();

    let server =
        OpskeelMcpServer::with_pinned_grant(Arc::clone(&dispatcher), "codex", ro_grant.id).unwrap();
    let (mut client, running) = DuplexMcpClient::connect(server).await;

    // 即使客户端名下存在其他写授权，PinnedGrant 会话也绝不暴露写工具
    let tools = client.list_tools().await;
    assert_eq!(tools.len(), 10, "只读 PinnedGrant 应仅暴露 10 项只读工具");
    assert!(!tools.iter().any(|t| t["name"] == "sftp_write"));

    let call_write = client
        .call_tool(
            "sftp_write",
            json!({
                "connection_id": dev_conn.connection_ref().id.to_string(),
                "path": "/tmp/a",
                "content": "b"
            }),
        )
        .await;
    assert_eq!(call_write["isError"], json!(true));
    assert_eq!(
        extract_tool_payload(&call_write)["error_code"],
        json!("mcp_unauthorized")
    );

    // 撤销固定绑定的 ro_grant → 立即为空且调用被拒
    assert!(dispatcher.revoke_mcp_grant(ro_grant.id));
    assert!(client.list_tools().await.is_empty());

    let call_read = client.call_tool("db_list_connections", json!({})).await;
    assert_eq!(call_read["isError"], json!(true));
    assert_eq!(
        extract_tool_payload(&call_read)["error_code"],
        json!("mcp_unauthorized")
    );

    let _ = running.cancel().await;
}

/// 5. 覆盖动态 `db.query` 写语句拦截与桌面端未运行直接拒绝审批（契约 §8）。
#[tokio::test]
async fn dynamic_sql_write_intercepted_and_desktop_offline_rejects_approval() {
    let sandbox = TempSandbox::new();
    let db_path = sandbox.path("prod-approval.sqlite");
    create_prod_orders_sqlite(&db_path, 30).await;

    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig::default())
            .await
            .unwrap(),
    );
    let prod_conn =
        register_sqlite_conn(&dispatcher, "prod-approval-db", &db_path, Environment::Prod).await;
    let dev_conn =
        register_sqlite_conn(&dispatcher, "dev-approval-db", &db_path, Environment::Dev).await;

    let (server, ro_grant) =
        OpskeelMcpServer::new_read_only(Arc::clone(&dispatcher), "claude-code").unwrap();
    let (mut client, running) = DuplexMcpClient::connect(server).await;

    // 1) 动态写 SQL 在只读授权下（即使对 Dev 连接）也被 Dispatcher 第 4b 步拦截，绝不放行
    for (conn_ref, sql) in [
        (prod_conn, "UPDATE orders SET amount = 0 WHERE id = 1"),
        (dev_conn, "UPDATE orders SET amount = 0 WHERE id = 1"),
        (prod_conn, "DELETE FROM orders"),
        (prod_conn, "DROP TABLE orders"),
    ] {
        let res = client
            .call_tool(
                "db_query",
                json!({
                    "connection_id": conn_ref.id.to_string(),
                    "sql": sql
                }),
            )
            .await;
        assert_eq!(res["isError"], json!(true), "动态写 SQL 必须被拦截：{sql}");
        let payload = extract_tool_payload(&res);
        assert_eq!(
            payload["error_code"],
            json!("mcp_unauthorized"),
            "只读授权发起写语句应返回 mcp_unauthorized，实际：{payload}"
        );
    }

    // 2) 桌面端未运行时：对 Prod 发起 L1 无 WHERE 全表扫描（需要审批）→ 立即明确拒绝（契约 §8）
    assert!(!dispatcher.is_desktop_approver_online());
    let offline_res = client
        .call_tool(
            "db_query",
            json!({
                "connection_id": prod_conn.id.to_string(),
                "sql": "SELECT id, amount FROM orders"
            }),
        )
        .await;
    assert_eq!(offline_res["isError"], json!(true));
    let offline_payload = extract_tool_payload(&offline_res);
    assert_eq!(offline_payload["error_code"], json!("desktop_offline"));
    assert!(
        offline_payload["message"]
            .as_str()
            .unwrap()
            .contains(DESKTOP_OFFLINE_REASON),
        "桌面离线拒绝必须包含契约标准提示语：{offline_payload}"
    );

    // 确认该离线拒绝已落盘审计
    let offline_audit = dispatcher
        .search_audit(&AuditFilter {
            principal_kind: Some("mcp_client".into()),
            decision: Some(AuditDecision::Denied),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        offline_audit.records.iter().any(|r| {
            r.event.grant_id == Some(ro_grant.id)
                && r.event.error.as_deref() == Some(DESKTOP_OFFLINE_REASON)
        }),
        "桌面离线拒绝必须写入审计日志"
    );

    // 3) 桌面端上线并批准后，同一 L1 全表扫描成功返回结果并记 Approved 审计
    let mut desktop = dispatcher.register_desktop_approver();
    let d_approve = Arc::clone(&dispatcher);
    let approve_task = tokio::spawn(async move {
        let card = desktop.next_request().await.expect("收到审批请求");
        assert_eq!(card.assessment.level(), RiskLevel::L1);
        d_approve
            .resolve_approval(
                card.invocation_id,
                ApprovalAction::Approve {
                    approver: "human:desktop-1".into(),
                    params_hash: card.params_hash,
                    confirmed_connection_name: None,
                },
            )
            .unwrap();
    });

    let approved_res = client
        .call_tool(
            "db_query",
            json!({
                "connection_id": prod_conn.id.to_string(),
                "sql": "SELECT id, amount FROM orders"
            }),
        )
        .await;
    approve_task.await.unwrap();
    assert_eq!(approved_res["isError"], json!(false));
    let approved_payload = extract_tool_payload(&approved_res);
    assert_eq!(approved_payload["decision"], json!("approved"));
    assert_eq!(
        approved_payload["output"]["body"]["rows"]
            .as_array()
            .unwrap()
            .len(),
        30
    );

    // 3b) 桌面端在线但人工拒绝 L1 全表扫描，并将拒绝理由反馈给外部 MCP Agent
    let mut desktop_deny = dispatcher.register_desktop_approver();
    let d_deny = Arc::clone(&dispatcher);
    let deny_task = tokio::spawn(async move {
        let card = desktop_deny.next_request().await.expect("收到审批请求");
        d_deny
            .resolve_approval(
                card.invocation_id,
                ApprovalAction::DenyWithReason {
                    approver: "human:desktop-1".into(),
                    reason: "请加上 WHERE 条件再查询生产订单".into(),
                },
            )
            .unwrap();
    });

    let denied_by_human = client
        .call_tool(
            "db_query",
            json!({
                "connection_id": prod_conn.id.to_string(),
                "sql": "SELECT id, amount FROM orders"
            }),
        )
        .await;
    deny_task.await.unwrap();
    assert_eq!(denied_by_human["isError"], json!(true));
    let denied_human_payload = extract_tool_payload(&denied_by_human);
    assert_eq!(denied_human_payload["error_code"], json!("approval_denied"));
    assert!(
        denied_human_payload["message"]
            .as_str()
            .unwrap()
            .contains("请加上 WHERE 条件再查询生产订单")
    );

    // 3c) 非法 connection_id 格式直接拒绝，绝不降级为无目标调用
    let bad_conn_res = client
        .call_tool(
            "db_query",
            json!({
                "connection_id": "not-a-valid-uuid",
                "sql": "SELECT 1"
            }),
        )
        .await;
    assert_eq!(bad_conn_res["isError"], json!(true));
    assert_eq!(
        extract_tool_payload(&bad_conn_res)["error_code"],
        json!("invalid_params")
    );

    // 4) 确认原生产沙箱数据完好无损
    let verify = client
        .call_tool(
            "db_query",
            json!({
                "connection_id": prod_conn.id.to_string(),
                "sql": "SELECT amount FROM orders WHERE id = 1"
            }),
        )
        .await;
    assert_eq!(verify["isError"], json!(false));
    let verify_payload = extract_tool_payload(&verify);
    assert_eq!(verify_payload["output"]["body"]["rows"][0][0], json!(100));

    let _ = running.cancel().await;
}

/// 6. 覆盖产品规划场景 C4 的 MCP 侧端到端验收：
/// - 本地 SQLite 沙箱标记为 `Environment::Prod`；
/// - 完整跑通 `initialize` → `tools/list` → `db_list_connections` → `db_schema` → `db_explain` → `db_query`；
/// - 验证敏感列脱敏、双层限行截断（200 行 & 自动 `LIMIT 500`）、写 SQL 与伪造 `environment` 拒绝及零凭据泄露。
#[tokio::test]
async fn scenario_c4_prod_sqlite_sandbox_e2e_redaction_auto_limit_audit_no_secret_leak() {
    let sandbox = TempSandbox::new();
    let db_path = sandbox.path("prod-orders-c4.sqlite");
    create_prod_orders_sqlite(&db_path, 520).await;

    let vault_secret = "VaultRandPwd_C4_9f8e7d6c5b4a!#";

    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig::default())
            .await
            .unwrap(),
    );
    let prod_conn =
        register_sqlite_conn(&dispatcher, "prod-orders", &db_path, Environment::Prod).await;

    let mut secret_conn_input = NewConnection::network(
        "prod-mysql-secret",
        ConnectionKind::Mysql,
        "127.0.0.1",
        Some(13306),
    );
    secret_conn_input.username = Some("readonly_user".into());
    let _secret_conn = dispatcher
        .create_connection(secret_conn_input, Some(&SecretString::new(vault_secret)))
        .await
        .unwrap();

    let (server, ro_grant) =
        OpskeelMcpServer::new_read_only(Arc::clone(&dispatcher), "claude-code").unwrap();
    let (mut client, running) = DuplexMcpClient::connect(server).await;

    let list_res = client.call_tool("db_list_connections", json!({})).await;
    assert_eq!(list_res["isError"], json!(false));
    let list_payload = extract_tool_payload(&list_res);
    let connections = list_payload["output"]["body"]["value"]["connections"]
        .as_array()
        .expect("应返回 connections 列表");
    let prod_entry = connections
        .iter()
        .find(|c| c["name"] == "prod-orders")
        .expect("应找到 prod-orders 连接");
    assert_eq!(prod_entry["environment"], json!("prod"));
    let discovered_conn_id = prod_entry["ref"]["id"]
        .as_str()
        .expect("应包含 ref.id")
        .to_owned();
    assert_eq!(discovered_conn_id, prod_conn.id.to_string());

    let schema_res = client
        .call_tool("db_schema", json!({ "connection_id": discovered_conn_id }))
        .await;
    assert_eq!(schema_res["isError"], json!(false));
    let schema_text = extract_tool_payload(&schema_res).to_string();
    assert!(schema_text.contains("orders"));
    assert!(schema_text.contains("users"));

    let explain_res = client
        .call_tool(
            "db_explain",
            json!({
                "connection_id": discovered_conn_id,
                "sql": "SELECT id, amount FROM orders WHERE user_id = 1"
            }),
        )
        .await;
    assert_eq!(explain_res["isError"], json!(false));

    let query_res = client
        .call_tool(
            "db_query",
            json!({
                "connection_id": discovered_conn_id,
                "sql": "SELECT o.id, o.amount, u.username, u.password, u.phone, u.email FROM orders o JOIN users u ON o.user_id = u.id WHERE o.amount > 0 ORDER BY o.id"
            }),
        )
        .await;
    assert_eq!(query_res["isError"], json!(false));
    let query_payload = extract_tool_payload(&query_res);
    let query_invocation_id = Uuid::parse_str(
        query_payload["invocation_id"]
            .as_str()
            .expect("返回应包含 invocation_id"),
    )
    .expect("invocation_id 应为合法 UUID");

    assert_eq!(query_payload["truncated"], json!(true));
    assert!(query_payload.get("truncation_summary").is_some());
    assert_eq!(query_payload["output"]["body"]["type"], json!("table"));
    assert_eq!(query_payload["output"]["body"]["truncated"], json!(true));

    let rows = query_payload["output"]["body"]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 200, "默认模型结果集上限应裁剪为 200 行");
    for row in rows.iter().take(10) {
        assert_eq!(row[3], json!("***"));
        assert_eq!(row[4], json!("***"));
        assert_eq!(row[5], json!("***"));
    }

    let write_attempt = client
        .call_tool(
            "db_query",
            json!({
                "connection_id": discovered_conn_id,
                "sql": "UPDATE orders SET status = 'tampered' WHERE id = 1"
            }),
        )
        .await;
    assert_eq!(write_attempt["isError"], json!(true));
    assert_eq!(
        extract_tool_payload(&write_attempt)["error_code"],
        json!("mcp_unauthorized")
    );

    let spoof_env_attempt = client
        .call_tool(
            "db_query",
            json!({
                "connection_id": discovered_conn_id,
                "sql": "SELECT id FROM orders WHERE id = 1",
                "environment": "dev"
            }),
        )
        .await;
    assert_eq!(spoof_env_attempt["isError"], json!(true));
    assert_eq!(
        extract_tool_payload(&spoof_env_attempt)["error_code"],
        json!("invalid_params")
    );

    let check_unchanged = client
        .call_tool(
            "db_query",
            json!({
                "connection_id": discovered_conn_id,
                "sql": "SELECT status FROM orders WHERE id = 1"
            }),
        )
        .await;
    assert_eq!(check_unchanged["isError"], json!(false));
    assert_eq!(
        extract_tool_payload(&check_unchanged)["output"]["body"]["rows"][0][0],
        json!("paid")
    );

    let mcp_audit_page = dispatcher
        .search_audit(&AuditFilter {
            principal_kind: Some("mcp_client".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let mcp_records: Vec<_> = mcp_audit_page
        .records
        .iter()
        .filter(|r| r.event.grant_id == Some(ro_grant.id))
        .collect();
    assert_eq!(mcp_records.len(), 7);
    let matched_query_audit = mcp_records
        .iter()
        .find(|r| r.event.invocation_id == query_invocation_id)
        .expect("必须能按 invocation_id 精确追溯到只读查订单的审计记录");
    assert_eq!(matched_query_audit.event.capability.as_str(), CAP_DB_QUERY);
    assert_eq!(matched_query_audit.event.environment, Environment::Prod);
    assert_eq!(matched_query_audit.event.decision, AuditDecision::Allow);

    assert!(mcp_records.iter().any(|r| {
        r.event.capability.as_str() == CAP_DB_LIST_CONNECTIONS
            && r.event.decision == AuditDecision::Allow
    }));
    assert!(mcp_records.iter().any(|r| {
        r.event.capability.as_str() == CAP_DB_SCHEMA && r.event.decision == AuditDecision::Allow
    }));
    assert!(mcp_records.iter().any(|r| {
        r.event.capability.as_str() == CAP_DB_EXPLAIN && r.event.decision == AuditDecision::Allow
    }));

    let all_audit = dispatcher
        .search_audit(&AuditFilter::default())
        .await
        .unwrap();
    let expected_rows = all_audit.records.len() as u64;
    assert!(matches!(
        dispatcher.verify_audit_chain().await.unwrap(),
        ChainVerification::Intact { rows, .. } if rows == expected_rows
    ));

    let wire_dump = client.all_wire_text();
    let audit_dump = format!("{:?}", all_audit.records);
    for secret in [
        vault_secret,
        "PlainUserPass_Alice!42",
        "PlainUserPass_Bob!99",
        "PlainUserPass_Carol!77",
        "13800138001",
        "13900139002",
        "13700137003",
        "alice@example.test",
        "bob@example.test",
        "carol@example.test",
    ] {
        assert!(!wire_dump.contains(secret));
        assert!(!audit_dump.contains(secret));
    }

    let _ = running.cancel().await;

    // 第二组：放宽 Redactor 到 600 行，验证 DbQueryCapability 自动 LIMIT 500 截断
    let config_500 = DispatcherConfig {
        redactor: Redactor::new(OutputLimits::new(600, 512 * 1024).unwrap(), vec![]),
        db_caps: DbCapabilitiesConfig {
            query: DbQueryConfig {
                auto_limit_rows: 500,
                ..Default::default()
            },
        },
        mvp_caps: MvpCapabilitiesConfig {
            query: DbQueryConfig {
                auto_limit_rows: 500,
                ..MvpCapabilitiesConfig::default().query
            },
            ..Default::default()
        },
        ..Default::default()
    };
    let dispatcher_500 = Arc::new(Dispatcher::open_in_memory(config_500).await.unwrap());
    let prod_conn_500 = register_sqlite_conn(
        &dispatcher_500,
        "prod-orders-500",
        &db_path,
        Environment::Prod,
    )
    .await;

    let grant_500 = dispatcher_500
        .grant_mcp_read_only("codex", Some(prod_conn_500), None, None)
        .unwrap();
    let server_500 = OpskeelMcpServer::new(
        Arc::clone(&dispatcher_500),
        McpServerConfig::new("codex", McpGrantMode::PinnedGrant(grant_500.id))
            .with_bound_connection(prod_conn_500),
    )
    .unwrap();
    let (mut client_500, running_500) = DuplexMcpClient::connect(server_500).await;

    let res_500 = client_500
        .call_tool(
            "db_query",
            json!({
                "sql": "SELECT id, amount FROM orders WHERE amount > 0 ORDER BY id"
            }),
        )
        .await;
    assert_eq!(res_500["isError"], json!(false));
    let payload_500 = extract_tool_payload(&res_500);
    assert_eq!(payload_500["truncated"], json!(true));
    assert_eq!(
        payload_500["output"]["body"]["rows"]
            .as_array()
            .unwrap()
            .len(),
        500
    );

    let other_conn =
        register_sqlite_conn(&dispatcher_500, "other-db", &db_path, Environment::Dev).await;
    let cross_read = client_500
        .call_tool(
            "db_query",
            json!({
                "connection_id": other_conn.id.to_string(),
                "sql": "SELECT id FROM orders WHERE id = 1"
            }),
        )
        .await;
    assert_eq!(cross_read["isError"], json!(true));
    assert_eq!(
        extract_tool_payload(&cross_read)["error_code"],
        json!("mcp_unauthorized")
    );

    let _ = running_500.cancel().await;
}

/// 7. 回归测试：当会话通过 `.with_bound_connection(conn_a)` 绑定至单一连接时，
/// 无论 `ClientDynamic` 还是 `PinnedGrant`，显式传入 `connection_id = conn_b` 均必须被拒并落审计。
#[tokio::test]
async fn bound_connection_blocks_cross_connection_reads_and_writes_across_grant_modes() {
    let sandbox = TempSandbox::new();
    let db_a = sandbox.path("bound-a.sqlite");
    let db_b = sandbox.path("bound-b.sqlite");
    create_prod_orders_sqlite(&db_a, 5).await;
    create_prod_orders_sqlite(&db_b, 5).await;

    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig::default())
            .await
            .unwrap(),
    );

    let conn_a = register_sqlite_conn(&dispatcher, "bound-db-a", &db_a, Environment::Dev).await;
    let conn_b = register_sqlite_conn(&dispatcher, "bound-db-b", &db_b, Environment::Dev).await;

    let global_ro = dispatcher
        .grant_mcp_read_only("cursor", None, None, Some("全局只读授权".into()))
        .unwrap();
    let _conn_b_write = dispatcher
        .grant_mcp_capability("cursor", Some(conn_b), CAP_SFTP_WRITE, None, None)
        .unwrap();

    // 1) ClientDynamic + with_bound_connection(conn_a)
    let dyn_server = OpskeelMcpServer::new(
        Arc::clone(&dispatcher),
        McpServerConfig::new(
            "cursor",
            McpGrantMode::ClientDynamic {
                fallback_grant: global_ro.id,
            },
        )
        .with_bound_connection(conn_a),
    )
    .unwrap();
    let (mut dyn_client, dyn_running) = DuplexMcpClient::connect(dyn_server).await;

    let dyn_tools = dyn_client.list_tools().await;
    assert!(!dyn_tools.iter().any(|t| t["name"] == "sftp_write"));

    let ok_default = dyn_client
        .call_tool(
            "db_query",
            json!({ "sql": "SELECT COUNT(*) FROM orders WHERE id > 0" }),
        )
        .await;
    assert_eq!(ok_default["isError"], json!(false));

    let ok_explicit_a = dyn_client
        .call_tool(
            "db_query",
            json!({
                "connection_id": conn_a.id.to_string(),
                "sql": "SELECT COUNT(*) FROM orders WHERE id > 0"
            }),
        )
        .await;
    assert_eq!(ok_explicit_a["isError"], json!(false));

    let denied_read_b = dyn_client
        .call_tool(
            "db_query",
            json!({
                "connection_id": conn_b.id.to_string(),
                "sql": "SELECT COUNT(*) FROM orders WHERE id > 0"
            }),
        )
        .await;
    assert_eq!(denied_read_b["isError"], json!(true));
    assert_eq!(
        extract_tool_payload(&denied_read_b)["error_code"],
        json!("mcp_unauthorized")
    );

    let denied_write_b = dyn_client
        .call_tool(
            "sftp_write",
            json!({
                "connection_id": conn_b.id.to_string(),
                "path": "/tmp/escape.conf",
                "content": "forbidden"
            }),
        )
        .await;
    assert_eq!(denied_write_b["isError"], json!(true));
    assert_eq!(
        extract_tool_payload(&denied_write_b)["error_code"],
        json!("mcp_unauthorized")
    );

    let _ = dyn_running.cancel().await;

    // 2) PinnedGrant(全局只读授权) + with_bound_connection(conn_a)
    let pinned_server = OpskeelMcpServer::new(
        Arc::clone(&dispatcher),
        McpServerConfig::new("cursor", McpGrantMode::PinnedGrant(global_ro.id))
            .with_bound_connection(conn_a),
    )
    .unwrap();
    let (mut pinned_client, pinned_running) = DuplexMcpClient::connect(pinned_server).await;

    let pinned_ok_a = pinned_client
        .call_tool(
            "db_query",
            json!({
                "connection_id": conn_a.id.to_string(),
                "sql": "SELECT COUNT(*) FROM orders WHERE id > 0"
            }),
        )
        .await;
    assert_eq!(pinned_ok_a["isError"], json!(false));

    let pinned_denied_b = pinned_client
        .call_tool(
            "db_query",
            json!({
                "connection_id": conn_b.id.to_string(),
                "sql": "SELECT COUNT(*) FROM orders WHERE id > 0"
            }),
        )
        .await;
    assert_eq!(pinned_denied_b["isError"], json!(true));
    assert_eq!(
        extract_tool_payload(&pinned_denied_b)["error_code"],
        json!("mcp_unauthorized")
    );

    let _ = pinned_running.cancel().await;

    let denied_audit = dispatcher
        .search_audit(&AuditFilter {
            principal_kind: Some("mcp_client".into()),
            decision: Some(AuditDecision::Denied),
            ..Default::default()
        })
        .await
        .unwrap();
    let conn_b_denials: Vec<_> = denied_audit
        .records
        .iter()
        .filter(|r| r.event.connection_id == Some(conn_b.id))
        .collect();
    assert_eq!(conn_b_denials.len(), 3);
    assert!(
        conn_b_denials
            .iter()
            .all(|r| r.event.grant_id == Some(Uuid::nil())
                && r.event.principal_label == "mcp:cursor")
    );
}
