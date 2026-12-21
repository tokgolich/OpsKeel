//! `opskeel-mcp` 协议级端到端集成测试（契约 §2、§8、§12、§17 用例 #9 与产品规划场景 C4）。
//!
//! 所有测试均启动真实 `rmcp` MCP Server 并通过 `tokio::io::duplex` 内存双工通道以标准 JSON-RPC 2.0
//! 报文完成 `initialize` → `notifications/initialized` → `tools/list` → `tools/call` 全流程验证；
//! 数据库测试严格仅使用本机临时目录内的 SQLite 沙箱文件，严禁连接真实生产或外部环境。

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use opskeel_core::{
    CapError, Capability, CapabilityId, CapabilitySpec, ConnectionRef, Domain, Effect, Environment,
    InvokeCtx, Output, OutputBody, ParseOutcome, Preview, PreviewDetail, Principal, ResultKind,
    RiskAssessment, RiskCode, RiskLevel, RiskReason, Schema, Uuid, Value,
};
use opskeel_dispatch::{
    ApprovalAction, AuditDecision, AuditFilter, CAP_DB_EXPLAIN, CAP_DB_LIST_CONNECTIONS,
    CAP_DB_QUERY, CAP_DB_SCHEMA, CAP_META_AUDIT_SEARCH, CAP_META_UNKNOWN, ChainVerification,
    ConnectionKind, DESKTOP_OFFLINE_REASON, DbCapabilitiesConfig, DbQueryConfig, Dispatcher,
    DispatcherConfig, NewConnection, OutputLimits, Redactor, SecretString,
};
use opskeel_mcp::{McpGrantMode, McpServerConfig, OpskeelMcpServer, RunningMcpServer};
use serde_json::json;
use sqlx::{Connection, SqliteConnection};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf};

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
            // 跳过服务端主动下发的无 id 通知（如有）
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

// ------------------------------------------------------------------ 临时 SQLite 沙箱夹具

struct TempSandbox {
    dir: PathBuf,
}

impl TempSandbox {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("opskeel-mcp-test-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("创建临时沙箱目录");
        Self { dir }
    }

    fn db_path(&self, name: &str) -> PathBuf {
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

// ------------------------------------------------------------------ 测试专用模拟能力（不触碰 opskeel-caps）

fn object_schema(properties: Value, required: &[&str]) -> Schema {
    serde_json::from_value(json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false
    }))
    .expect("构造测试 Schema")
}

struct SimulatedCapConfig<'a> {
    id: &'a str,
    title: &'a str,
    domain: Domain,
    effect: Effect,
    risk_level: RiskLevel,
    risk_code: RiskCode,
    schema: Schema,
}

struct SimulatedCap {
    spec: CapabilitySpec,
    risk_level: RiskLevel,
    risk_code: RiskCode,
    executions: Arc<AtomicUsize>,
}

impl SimulatedCap {
    fn new(cfg: SimulatedCapConfig<'_>, executions: Arc<AtomicUsize>) -> Self {
        Self {
            spec: CapabilitySpec {
                id: CapabilityId::new(cfg.id).unwrap(),
                title: cfg.title.into(),
                description: format!("测试能力：{}", cfg.title),
                domain: cfg.domain,
                effect: cfg.effect,
                params_schema: cfg.schema,
                result_kind: ResultKind::Json,
                default_timeout: Duration::from_secs(5),
                supports_preview: cfg.effect != Effect::Read,
            },
            risk_level: cfg.risk_level,
            risk_code: cfg.risk_code,
            executions,
        }
    }
}

#[async_trait]
impl Capability for SimulatedCap {
    fn spec(&self) -> &CapabilitySpec {
        &self.spec
    }

    async fn assess(&self, _ctx: &InvokeCtx, _params: &Value) -> RiskAssessment {
        RiskAssessment::new(
            self.risk_level,
            vec![RiskReason::new(self.risk_code, "测试模拟风险")],
            ParseOutcome::Parsed,
            Some(1),
        )
    }

    async fn preview(&self, _ctx: &InvokeCtx, params: &Value) -> Option<Preview> {
        Some(Preview {
            summary: format!("预览 {}", self.spec.id),
            affected: Some(1),
            detail: PreviewDetail::Text {
                text: params.to_string(),
            },
        })
    }

    async fn execute(&self, _ctx: &InvokeCtx, params: Value) -> Result<Output, CapError> {
        self.executions.fetch_add(1, Ordering::SeqCst);
        Ok(Output {
            body: OutputBody::Json {
                value: json!({
                    "executed": self.spec.id.as_str(),
                    "params": params
                }),
            },
            rows_affected: Some(1),
        })
    }
}

fn sftp_write_cap(executions: Arc<AtomicUsize>) -> Arc<dyn Capability> {
    Arc::new(SimulatedCap::new(
        SimulatedCapConfig {
            id: "sftp.write",
            title: "写入远端文件",
            domain: Domain::Sftp,
            effect: Effect::Write,
            risk_level: RiskLevel::L2,
            risk_code: RiskCode::FileWrite,
            schema: object_schema(
                json!({
                    "path": { "type": "string" },
                    "content": { "type": "string" }
                }),
                &["path", "content"],
            ),
        },
        executions,
    ))
}

fn db_admin_drop_cap(executions: Arc<AtomicUsize>) -> Arc<dyn Capability> {
    Arc::new(SimulatedCap::new(
        SimulatedCapConfig {
            id: "db.admin_drop",
            title: "管理级删除对象",
            domain: Domain::Db,
            effect: Effect::Admin,
            risk_level: RiskLevel::L3,
            risk_code: RiskCode::Ddl,
            schema: object_schema(
                json!({ "target_object": { "type": "string" } }),
                &["target_object"],
            ),
        },
        executions,
    ))
}

fn ssh_exec_cap(executions: Arc<AtomicUsize>) -> Arc<dyn Capability> {
    Arc::new(SimulatedCap::new(
        SimulatedCapConfig {
            id: "ssh.exec",
            title: "执行远端命令",
            domain: Domain::Ssh,
            effect: Effect::Exec,
            risk_level: RiskLevel::L2,
            risk_code: RiskCode::FileWrite,
            schema: object_schema(json!({ "command": { "type": "string" } }), &["command"]),
        },
        executions,
    ))
}

fn forbidden_tunnel_cap(executions: Arc<AtomicUsize>) -> Arc<dyn Capability> {
    Arc::new(SimulatedCap::new(
        SimulatedCapConfig {
            id: "ssh.tunnel_open",
            title: "开启端口转发",
            domain: Domain::Ssh,
            effect: Effect::Admin,
            risk_level: RiskLevel::L3,
            risk_code: RiskCode::ServiceControl,
            schema: object_schema(
                json!({ "local_port": { "type": "integer" } }),
                &["local_port"],
            ),
        },
        executions,
    ))
}

fn forbidden_session_cap(executions: Arc<AtomicUsize>) -> Arc<dyn Capability> {
    Arc::new(SimulatedCap::new(
        SimulatedCapConfig {
            id: "session.open",
            title: "开启人工交互终端",
            domain: Domain::Ssh,
            effect: Effect::Write,
            risk_level: RiskLevel::L3,
            risk_code: RiskCode::ServiceControl,
            schema: object_schema(json!({ "kind": { "type": "string" } }), &["kind"]),
        },
        executions,
    ))
}

// ------------------------------------------------------------------ 集成测试用例

/// 覆盖：工具名 `.` → `_`、注解（`readOnlyHint`/`destructiveHint`）、Schema 自动生成、
/// 默认只读过滤、禁止暴露 `meta.audit_search` / `ssh.tunnel_*` / `session.*`，以及防客户端自报伪造。
#[tokio::test]
async fn mcp_tool_mapping_annotations_and_forbidden_filtering() {
    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig::default())
            .await
            .unwrap(),
    );
    let write_execs = Arc::new(AtomicUsize::new(0));
    let admin_execs = Arc::new(AtomicUsize::new(0));
    let exec_execs = Arc::new(AtomicUsize::new(0));
    let forbidden_execs = Arc::new(AtomicUsize::new(0));

    dispatcher
        .register_capability(sftp_write_cap(Arc::clone(&write_execs)))
        .unwrap();
    dispatcher
        .register_capability(db_admin_drop_cap(Arc::clone(&admin_execs)))
        .unwrap();
    dispatcher
        .register_capability(ssh_exec_cap(Arc::clone(&exec_execs)))
        .unwrap();
    dispatcher
        .register_capability(forbidden_tunnel_cap(Arc::clone(&forbidden_execs)))
        .unwrap();
    dispatcher
        .register_capability(forbidden_session_cap(Arc::clone(&forbidden_execs)))
        .unwrap();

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

    // 1) 默认只读状态下 tools/list：仅含 4 个 db.* 只读工具，且全部 readOnlyHint: true
    let tools = client.list_tools().await;
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        vec!["db_explain", "db_list_connections", "db_query", "db_schema",],
        "默认只读模式只能暴露 Effect::Read 能力并映射为下划线名称"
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
            "{name} 只读工具不应标注 destructiveHint: true"
        );
        if name == "db_list_connections" {
            assert!(
                tool["inputSchema"]["properties"]
                    .get("connection_id")
                    .is_none()
            );
        } else {
            assert!(
                tool["inputSchema"]["properties"]["connection_id"].is_object(),
                "{name} 应自动注入 connection_id 参数"
            );
            let req = tool["inputSchema"]["required"].as_array().unwrap();
            assert!(req.iter().any(|v| v == "connection_id"));
        }
    }

    // 确认禁止暴露项绝不在列表中
    for hidden in [
        "meta_audit_search",
        "ssh_tunnel_open",
        "session_open",
        "sftp_write",
        "db_admin_drop",
        "ssh_exec",
    ] {
        assert!(
            !names.contains(&hidden),
            "{hidden} 不应出现在默认 tools/list"
        );
    }

    // 2) 为该客户端在 dev_conn 上显式授予 sftp.write（Write）与 db.admin_drop（Admin）
    dispatcher
        .grant_mcp_capability(
            "claude-code",
            Some(dev_conn.connection_ref()),
            "sftp.write",
            None,
            None,
        )
        .unwrap();
    dispatcher
        .grant_mcp_capability(
            "claude-code",
            Some(dev_conn.connection_ref()),
            "db.admin_drop",
            None,
            None,
        )
        .unwrap();

    let updated_tools = client.list_tools().await;
    let find_tool = |name: &str| updated_tools.iter().find(|t| t["name"] == name).cloned();

    let sftp_tool = find_tool("sftp_write").expect("获授写权限后 sftp_write 应可见");
    assert_eq!(sftp_tool["annotations"]["readOnlyHint"], json!(false));
    assert_eq!(sftp_tool["annotations"]["destructiveHint"], json!(false));

    let admin_tool = find_tool("db_admin_drop").expect("获授管理权限后 db_admin_drop 应可见");
    assert_eq!(admin_tool["annotations"]["readOnlyHint"], json!(false));
    assert_eq!(
        admin_tool["annotations"]["destructiveHint"],
        json!(true),
        "Effect::Admin 必须标注 destructiveHint: true"
    );

    // 未获授权的 ssh.exec 与明令禁止的 meta/tunnel/session 仍不可见
    assert!(find_tool("ssh_exec").is_none());
    assert!(find_tool("meta_audit_search").is_none());
    assert!(find_tool("ssh_tunnel_open").is_none());
    assert!(find_tool("session_open").is_none());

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

/// 契约 §17 用例 #9 端到端协议测试：
/// - 未授权调用 `sftp_write` / `meta_audit_search` / `ssh_tunnel_open` / 未注册工具均被拒并落审计；
/// - 精细授权仅对绑定连接生效，跨连接复用被拒；
/// - 撤权后下一次 `tools/list` 与 `tools/call` 立即失效。
#[tokio::test]
async fn contract_09_unauthorized_write_denied_audited_and_instant_revoke() {
    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig::default())
            .await
            .unwrap(),
    );
    let write_execs = Arc::new(AtomicUsize::new(0));
    let forbidden_execs = Arc::new(AtomicUsize::new(0));
    dispatcher
        .register_capability(sftp_write_cap(Arc::clone(&write_execs)))
        .unwrap();
    dispatcher
        .register_capability(forbidden_tunnel_cap(Arc::clone(&forbidden_execs)))
        .unwrap();
    dispatcher
        .register_capability(forbidden_session_cap(Arc::clone(&forbidden_execs)))
        .unwrap();

    let host_a = dispatcher
        .create_connection(
            NewConnection::network("dev-host-a", ConnectionKind::Ssh, "127.0.0.1", Some(22)),
            None,
        )
        .await
        .unwrap();
    dispatcher
        .set_connection_environment(&human(), host_a.connection_ref(), Environment::Dev)
        .await
        .unwrap();
    let host_b = dispatcher
        .create_connection(
            NewConnection::network("dev-host-b", ConnectionKind::Ssh, "127.0.0.1", Some(2222)),
            None,
        )
        .await
        .unwrap();
    dispatcher
        .set_connection_environment(&human(), host_b.connection_ref(), Environment::Dev)
        .await
        .unwrap();

    let (server, ro_grant) = OpskeelMcpServer::new_read_only(Arc::clone(&dispatcher), "cursor")
        .expect("创建 MCP Server");
    let (mut client, running) = DuplexMcpClient::connect(server).await;

    // 1) 未授权时 sftp_write 不在 tools/list
    let initial_tools = client.list_tools().await;
    assert!(!initial_tools.iter().any(|t| t["name"] == "sftp_write"));

    // 2) 强行调用 sftp_write → 经 Dispatcher 拒绝并落审计（用例 #9）
    let denied = client
        .call_tool(
            "sftp_write",
            json!({
                "connection_id": host_a.connection_ref().id.to_string(),
                "path": "/tmp/app.conf",
                "content": "hello"
            }),
        )
        .await;
    assert_eq!(denied["isError"], json!(true));
    let denied_payload = extract_tool_payload(&denied);
    assert_eq!(denied_payload["error_code"], json!("mcp_unauthorized"));
    assert_eq!(write_execs.load(Ordering::SeqCst), 0);

    // 同时验证强行调用禁止能力（meta_audit_search / ssh_tunnel_open / session_open）与未知能力均被拒且留痕
    let audit_denied = client.call_tool("meta_audit_search", json!({})).await;
    assert_eq!(audit_denied["isError"], json!(true));
    assert_eq!(
        extract_tool_payload(&audit_denied)["error_code"],
        json!("policy_denied")
    );

    let tunnel_denied = client
        .call_tool(
            "ssh_tunnel_open",
            json!({
                "connection_id": host_a.connection_ref().id.to_string(),
                "local_port": 15432
            }),
        )
        .await;
    assert_eq!(tunnel_denied["isError"], json!(true));
    assert_eq!(
        extract_tool_payload(&tunnel_denied)["error_code"],
        json!("mcp_unauthorized")
    );

    let session_denied = client
        .call_tool(
            "session_open",
            json!({
                "connection_id": host_a.connection_ref().id.to_string(),
                "kind": "pty"
            }),
        )
        .await;
    assert_eq!(session_denied["isError"], json!(true));
    assert_eq!(
        extract_tool_payload(&session_denied)["error_code"],
        json!("mcp_unauthorized")
    );
    assert_eq!(forbidden_execs.load(Ordering::SeqCst), 0);

    let unknown_denied = client.call_tool("unknown_evil_tool", json!({})).await;
    assert_eq!(unknown_denied["isError"], json!(true));
    assert_eq!(
        extract_tool_payload(&unknown_denied)["error_code"],
        json!("unknown_capability")
    );

    // 查审计库确认用例 #9 拒绝与未知能力均已完整记录
    let sftp_audit = dispatcher
        .search_audit(&AuditFilter {
            capability: Some(CapabilityId::new("sftp.write").unwrap()),
            decision: Some(AuditDecision::Denied),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(sftp_audit.records.len(), 1);
    assert_eq!(sftp_audit.records[0].event.principal_kind, "mcp_client");
    assert_eq!(sftp_audit.records[0].event.grant_id, Some(ro_grant.id));

    let unknown_audit = dispatcher
        .search_audit(&AuditFilter {
            capability: Some(CapabilityId::new(CAP_META_UNKNOWN).unwrap()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(unknown_audit.records.len(), 1);
    assert_eq!(unknown_audit.records[0].event.grant_id, Some(ro_grant.id));

    let meta_audit = dispatcher
        .search_audit(&AuditFilter {
            capability: Some(CapabilityId::new(CAP_META_AUDIT_SEARCH).unwrap()),
            decision: Some(AuditDecision::Denied),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(meta_audit.records.len(), 1);

    // 3) 按「cursor × host_a × sftp.write」显式授权
    let write_grant = dispatcher
        .grant_mcp_capability(
            "cursor",
            Some(host_a.connection_ref()),
            "sftp.write",
            None,
            Some("仅允许写开发机 A".into()),
        )
        .unwrap();

    // 下一次 tools/list 立即出现 sftp_write
    let after_grant_tools = client.list_tools().await;
    assert!(after_grant_tools.iter().any(|t| t["name"] == "sftp_write"));

    // 对 host_a 执行成功
    let ok = client
        .call_tool(
            "sftp_write",
            json!({
                "connection_id": host_a.connection_ref().id.to_string(),
                "path": "/tmp/app.conf",
                "content": "ok"
            }),
        )
        .await;
    assert_eq!(ok["isError"], json!(false));
    assert_eq!(write_execs.load(Ordering::SeqCst), 1);

    // 审计记录到的是精确的 write_grant.id
    let write_ok_audit = dispatcher
        .search_audit(&AuditFilter {
            principal_kind: Some("mcp_client".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let write_grant_records: Vec<_> = write_ok_audit
        .records
        .iter()
        .filter(|r| r.event.grant_id == Some(write_grant.id))
        .collect();
    assert_eq!(write_grant_records.len(), 1);
    assert_eq!(write_grant_records[0].event.decision, AuditDecision::Allow);

    // 对未授权的 host_b 强行调用 → 拒绝（绝不跨连接复用写授权）
    let cross_conn = client
        .call_tool(
            "sftp_write",
            json!({
                "connection_id": host_b.connection_ref().id.to_string(),
                "path": "/tmp/app.conf",
                "content": "cross"
            }),
        )
        .await;
    assert_eq!(cross_conn["isError"], json!(true));
    assert_eq!(
        extract_tool_payload(&cross_conn)["error_code"],
        json!("mcp_unauthorized")
    );
    assert_eq!(write_execs.load(Ordering::SeqCst), 1);

    // 4) 立即撤销 write_grant → 下一次 tools/list 隐藏、下一次 tools/call 立即拒绝
    assert!(dispatcher.revoke_mcp_grant(write_grant.id));
    let after_write_revoke_tools = client.list_tools().await;
    assert!(
        !after_write_revoke_tools
            .iter()
            .any(|t| t["name"] == "sftp_write"),
        "撤销写授权后下一次 tools/list 必须立即隐藏 sftp_write"
    );

    let after_write_revoke_call = client
        .call_tool(
            "sftp_write",
            json!({
                "connection_id": host_a.connection_ref().id.to_string(),
                "path": "/tmp/app.conf",
                "content": "after-revoke"
            }),
        )
        .await;
    assert_eq!(after_write_revoke_call["isError"], json!(true));
    assert_eq!(
        extract_tool_payload(&after_write_revoke_call)["error_code"],
        json!("mcp_unauthorized")
    );
    assert_eq!(write_execs.load(Ordering::SeqCst), 1);

    // 5) 撤销默认只读授权 ro_grant → 下一次 tools/list 立即为空、下一次 tools/call 立即拒绝
    assert!(dispatcher.revoke_mcp_grant(ro_grant.id));
    let after_ro_revoke_tools = client.list_tools().await;
    assert!(
        after_ro_revoke_tools.is_empty(),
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

/// 测试 `McpGrantMode::PinnedGrant` 严格单授权隔离与即时撤权失效。
#[tokio::test]
async fn pinned_grant_enforces_strict_isolation_and_instant_revoke() {
    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig::default())
            .await
            .unwrap(),
    );
    let write_execs = Arc::new(AtomicUsize::new(0));
    dispatcher
        .register_capability(sftp_write_cap(Arc::clone(&write_execs)))
        .unwrap();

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
            "sftp.write",
            None,
            None,
        )
        .unwrap();

    let server =
        OpskeelMcpServer::with_pinned_grant(Arc::clone(&dispatcher), "codex", ro_grant.id).unwrap();
    let (mut client, running) = DuplexMcpClient::connect(server).await;

    // 即使客户端名下存在其他写授权，PinnedGrant 会话也绝不暴露写工具
    let tools = client.list_tools().await;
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
    assert_eq!(write_execs.load(Ordering::SeqCst), 0);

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

/// 覆盖动态 `db.query` 写语句拦截与桌面端未运行直接拒绝审批（契约 §8）。
#[tokio::test]
async fn dynamic_sql_write_intercepted_and_desktop_offline_rejects_approval() {
    let sandbox = TempSandbox::new();
    let db_path = sandbox.db_path("prod-approval.sqlite");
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

/// 覆盖产品规划 `v0.1-alpha` 场景 C4 的 MCP 侧端到端验收：
/// - 本地 SQLite 沙箱标记为 `Environment::Prod`；
/// - 完整跑通 `initialize` → `tools/list` → `db_list_connections` → `db_schema` → `db_explain` → `db_query`；
/// - 验证敏感列（`password` / `phone` / `email`）全部脱敏为 `***`；
/// - 验证无 `LIMIT` 查询双层限行截断（默认 200 行脱敏上限 & 自动 `LIMIT 500` 上限）；
/// - 验证写 SQL 与伪造 `environment` 均被拒绝且生产数据无变更；
/// - 验证审计日志按 `principal_kind = mcp_client`、`grant_id` 与 `invocation_id` 完整可查且哈希链完好；
/// - 验证全部 JSON-RPC 往返报文与审计记录零凭据泄露。
#[tokio::test]
async fn scenario_c4_prod_sqlite_sandbox_e2e_redaction_auto_limit_audit_no_secret_leak() {
    let sandbox = TempSandbox::new();
    let db_path = sandbox.db_path("prod-orders-c4.sqlite");
    create_prod_orders_sqlite(&db_path, 520).await;

    let vault_secret = "VaultRandPwd_C4_9f8e7d6c5b4a!#";

    // ===== 第一组：默认配置（Redactor 200 行上限 + 自动 LIMIT 500）=====
    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig::default())
            .await
            .unwrap(),
    );
    let prod_conn =
        register_sqlite_conn(&dispatcher, "prod-orders", &db_path, Environment::Prod).await;

    // 额外登记一条带随机高熵密码的邻接连接，验证列连接、报错与审计全程零凭据泄露（契约用例 #11）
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

    // 1) db_list_connections 获取连接 ref.id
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

    // 2) db_schema 查看表结构
    let schema_res = client
        .call_tool("db_schema", json!({ "connection_id": discovered_conn_id }))
        .await;
    assert_eq!(schema_res["isError"], json!(false));
    let schema_payload = extract_tool_payload(&schema_res);
    let schema_text = schema_payload.to_string();
    assert!(schema_text.contains("orders"));
    assert!(schema_text.contains("users"));

    // 3) db_explain 查看执行计划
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

    // 4) db_query 带 WHERE、无 LIMIT 联表查订单 + 敏感列（L0 直接放行；命中 520 行 → 自动限行 + 脱敏为 ***）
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

    assert_eq!(
        query_payload["truncated"],
        json!(true),
        "必须标记结果已截断"
    );
    assert!(
        query_payload.get("truncation_summary").is_some(),
        "应返回体量裁剪统计摘要"
    );
    assert_eq!(query_payload["output"]["body"]["type"], json!("table"));
    assert_eq!(query_payload["output"]["body"]["truncated"], json!(true));

    let columns: Vec<&str> = query_payload["output"]["body"]["columns"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap())
        .collect();
    assert_eq!(
        columns,
        vec!["id", "amount", "username", "password", "phone", "email"]
    );

    let rows = query_payload["output"]["body"]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 200, "默认模型结果集上限应裁剪为 200 行");
    for row in rows.iter().take(10) {
        assert_eq!(row[3], json!("***"), "password 列必须脱敏为 ***");
        assert_eq!(row[4], json!("***"), "phone 列必须脱敏为 ***");
        assert_eq!(row[5], json!("***"), "email 列必须脱敏为 ***");
    }
    assert!(
        query_payload["redaction_stats"]["masked_values"]
            .as_u64()
            .unwrap()
            >= 600,
        "脱敏统计应记录全部敏感单元格脱敏次数"
    );

    // 5) 尝试写 SQL 与伪造 environment 字段 → 全部被拒，数据零变更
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

    // 确认生产沙箱订单状态完全未变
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

    // 6) 校验审计日志按 principal_kind = mcp_client、grant_id 与 invocation_id 完整可查，且哈希链完整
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
    assert_eq!(
        mcp_records.len(),
        7,
        "应完整记录 list/schema/explain/query/write_deny/spoof_env_deny/verify 共 7 条 MCP 审计"
    );

    let matched_query_audit = mcp_records
        .iter()
        .find(|r| r.event.invocation_id == query_invocation_id)
        .expect("必须能按 invocation_id 精确追溯到只读查订单的审计记录");
    assert_eq!(matched_query_audit.event.capability.as_str(), CAP_DB_QUERY);
    assert_eq!(matched_query_audit.event.environment, Environment::Prod);
    assert_eq!(matched_query_audit.event.principal_kind, "mcp_client");
    assert_eq!(matched_query_audit.event.principal_label, "mcp:claude-code");
    assert_eq!(matched_query_audit.event.grant_id, Some(ro_grant.id));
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
    assert!(mcp_records.iter().any(|r| {
        r.event.capability.as_str() == CAP_DB_QUERY
            && r.event.decision == AuditDecision::Denied
            && r.event.payload_redacted.contains("UPDATE orders")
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

    // 7) 零凭据与零敏感明文泄露全文核验（覆盖全部 JSON-RPC 往返报文 + 全部审计记录）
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
        assert!(
            !wire_dump.contains(secret),
            "MCP JSON-RPC 往返报文中绝不可出现敏感明文或凭据：{secret}"
        );
        assert!(
            !audit_dump.contains(secret),
            "审计日志中绝不可出现敏感明文或凭据：{secret}"
        );
    }

    let _ = running.cancel().await;

    // ===== 第二组：放宽 Redactor 到 600 行，验证 DbQueryCapability 自动 LIMIT 500 截断 =====
    let config_500 = DispatcherConfig {
        redactor: Redactor::new(OutputLimits::new(600, 512 * 1024).unwrap(), vec![]),
        db_caps: DbCapabilitiesConfig {
            query: DbQueryConfig {
                auto_limit_rows: 500,
                ..Default::default()
            },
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

    // 绑定单连接会话时，省略 connection_id 自动命中 prod_conn_500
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
    assert_eq!(payload_500["output"]["body"]["truncated"], json!(true));
    assert_eq!(
        payload_500["output"]["body"]["rows"]
            .as_array()
            .unwrap()
            .len(),
        500,
        "无 LIMIT 查询必须由 DbQueryCapability 自动附加 LIMIT 500 截断"
    );

    // 绑定单连接会话时，若客户端强行传入其他 connection_id，仍交由 Dispatcher 拒绝并落审计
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

/// 回归测试：当会话通过 `.with_bound_connection(conn_a)` 绑定至单一连接时，
/// 无论 `ClientDynamic`（即使客户端持有全局只读授权与 `conn_b` 写授权）还是 `PinnedGrant`（全局只读授权），
/// 显式传入 `connection_id = conn_b` 均必须被 `Dispatcher` 拒绝返回 `mcp_unauthorized` 并写入审计。
#[tokio::test]
async fn bound_connection_blocks_cross_connection_reads_and_writes_across_grant_modes() {
    let sandbox = TempSandbox::new();
    let db_a = sandbox.db_path("bound-a.sqlite");
    let db_b = sandbox.db_path("bound-b.sqlite");
    create_prod_orders_sqlite(&db_a, 5).await;
    create_prod_orders_sqlite(&db_b, 5).await;

    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig::default())
            .await
            .unwrap(),
    );
    let write_execs = Arc::new(AtomicUsize::new(0));
    dispatcher
        .register_capability(sftp_write_cap(Arc::clone(&write_execs)))
        .unwrap();

    let conn_a = register_sqlite_conn(&dispatcher, "bound-db-a", &db_a, Environment::Dev).await;
    let conn_b = register_sqlite_conn(&dispatcher, "bound-db-b", &db_b, Environment::Dev).await;

    // 客户端同时持有全局只读授权（connection = None）与 conn_b 的显式写授权
    let global_ro = dispatcher
        .grant_mcp_read_only("cursor", None, None, Some("全局只读授权".into()))
        .unwrap();
    let _conn_b_write = dispatcher
        .grant_mcp_capability("cursor", Some(conn_b), "sftp.write", None, None)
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

    // tools/list 仅按 conn_a 过滤，不暴露仅授予 conn_b 的 sftp_write
    let dyn_tools = dyn_client.list_tools().await;
    assert!(!dyn_tools.iter().any(|t| t["name"] == "sftp_write"));

    // 省略 connection_id 或显式传 conn_a 均成功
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

    // 显式传 conn_b 读查询 → 必须被拒（即使持有全局只读授权！）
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

    // 显式传 conn_b 写调用 → 必须被拒（即使客户端在 McpGrantStore 中持有 conn_b 的写授权！）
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
    assert_eq!(write_execs.load(Ordering::SeqCst), 0);

    let _ = dyn_running.cancel().await;

    // 2) PinnedGrant(全局只读授权) + with_bound_connection(conn_a) 同样封堵对 conn_b 的越界调用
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

    // 确认 3 次越界调用（ClientDynamic 读/写 + PinnedGrant 读）全部落审计且标记 Denied、归属 conn_b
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
    assert_eq!(
        conn_b_denials.len(),
        3,
        "3 次跨连接越界调用均必须写入审计并记录目标连接 conn_b"
    );
    assert!(
        conn_b_denials
            .iter()
            .all(|r| r.event.grant_id == Some(Uuid::nil())
                && r.event.principal_label == "mcp:cursor")
    );
}
