//! `opskeel-agent` 本机 `127.0.0.1` Mock HTTP 端到端集成测试。
//!
//! 严守红线：
//! - 所有模型请求均直连本机 `127.0.0.1` 随机端口 Mock HTTP 服务端，**绝不请求任何外部或付费模型 API**；
//! - 所有数据库测试仅使用临时目录内的本地 SQLite 沙箱文件，退出时自动清理；
//! - 全部工具调用均真实经过 `Dispatcher::invoke`（含 Schema 校验、风险评估、策略引擎、脱敏与只追加哈希链审计）。

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use opskeel_agent::{
    AgentCancelHandle, AgentError, AgentEvent, AgentEventCallback, AgentLimits, AgentRunRequest,
    AgentRuntime, AgentStepStatus, ApiKey, HttpModelProvider, ModelProvider, ProviderConfig,
    ProviderError, StopReason, TerminalDeliveryMode, UnattendedRequest,
};
use opskeel_core::{
    CapError, Capability, CapabilityId, CapabilitySpec, Domain, Effect, Environment, InvokeCtx,
    Output, OutputBody, ParseOutcome, Preview, Principal, ResultKind, RiskAssessment, RiskCode,
    RiskLevel, RiskReason, Uuid, Value,
};
use opskeel_dispatch::{
    AuditDecision, AuditFilter, ChainVerification, DbCapabilitiesConfig, DbQueryConfig, Dispatcher,
    DispatcherConfig, NewConnection, SecretString,
};
use serde_json::json;
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{ConnectOptions, Connection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

// ------------------------------------------------------------------ 本机 127.0.0.1 Mock HTTP 模型服务端

#[derive(Debug, Clone)]
struct RecordedHttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Value,
    raw_body: String,
}

#[derive(Debug, Clone)]
struct MockHttpReply {
    status: u16,
    reason: &'static str,
    body: String,
    delay: Duration,
    extra_headers: Vec<(String, String)>,
    chunked: bool,
}

impl MockHttpReply {
    fn ok_json(body: Value) -> Self {
        Self {
            status: 200,
            reason: "OK",
            body: serde_json::to_string(&body).expect("序列化 Mock JSON 响应"),
            delay: Duration::ZERO,
            extra_headers: Vec::new(),
            chunked: false,
        }
    }

    fn status_text(status: u16, reason: &'static str, body: impl Into<String>) -> Self {
        Self {
            status,
            reason,
            body: body.into(),
            delay: Duration::ZERO,
            extra_headers: Vec::new(),
            chunked: false,
        }
    }

    fn with_delay(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }

    fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_headers.push((name.into(), value.into()));
        self
    }

    fn with_chunked(mut self) -> Self {
        self.chunked = true;
        self
    }
}

type ReplyGenerator = Arc<dyn Fn(usize, &RecordedHttpRequest) -> MockHttpReply + Send + Sync>;

struct LocalMockHttpServer {
    base_url: String,
    requests: Arc<Mutex<Vec<RecordedHttpRequest>>>,
    task: tokio::task::JoinHandle<()>,
}

impl LocalMockHttpServer {
    async fn from_replies(replies: Vec<MockHttpReply>) -> Self {
        let queue = Arc::new(Mutex::new(VecDeque::from(replies)));
        let generator: ReplyGenerator = Arc::new(move |idx, _req| {
            let mut guard = queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.pop_front().unwrap_or_else(|| {
                MockHttpReply::status_text(
                    500,
                    "Internal Server Error",
                    format!("Mock HTTP 队列耗尽（第 {idx} 次请求）"),
                )
            })
        });
        Self::from_generator(generator).await
    }

    async fn from_generator(generator: ReplyGenerator) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定本机 127.0.0.1 随机端口失败");
        let addr = listener.local_addr().expect("获取本地端口失败");
        let base_url = format!("http://{addr}");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let req_store = Arc::clone(&requests);
        let counter = Arc::new(AtomicUsize::new(0));

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _peer)) = listener.accept().await else {
                    break;
                };
                let req_store = Arc::clone(&req_store);
                let generator = Arc::clone(&generator);
                let counter = Arc::clone(&counter);

                tokio::spawn(async move {
                    if let Some(recorded) = read_http_request(&mut stream).await {
                        let idx = counter.fetch_add(1, Ordering::SeqCst);
                        let reply = generator(idx, &recorded);
                        req_store
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(recorded);

                        if !reply.delay.is_zero() {
                            tokio::time::sleep(reply.delay).await;
                        }

                        let mut extra = String::new();
                        for (k, v) in &reply.extra_headers {
                            extra.push_str(&format!("{k}: {v}\r\n"));
                        }

                        let response = if reply.chunked {
                            let mut chunks = String::new();
                            for piece in reply.body.as_bytes().chunks(256) {
                                chunks.push_str(&format!("{:x}\r\n", piece.len()));
                                chunks.push_str(&String::from_utf8_lossy(piece));
                                chunks.push_str("\r\n");
                            }
                            chunks.push_str("0\r\n\r\n");
                            format!(
                                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n{extra}Connection: close\r\n\r\n{chunks}",
                                reply.status, reply.reason
                            )
                        } else {
                            let body_bytes = reply.body.as_bytes();
                            format!(
                                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n{}",
                                reply.status,
                                reply.reason,
                                body_bytes.len(),
                                reply.body
                            )
                        };
                        let _ = stream.write_all(response.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    }
                });
            }
        });

        Self {
            base_url,
            requests,
            task,
        }
    }

    fn base_url(&self) -> &str {
        &self.base_url
    }

    fn recorded_requests(&self) -> Vec<RecordedHttpRequest> {
        self.requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl Drop for LocalMockHttpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Option<RecordedHttpRequest> {
    let mut buf = Vec::with_capacity(4096);
    let mut temp = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut temp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&temp[..n]);
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = header_text.lines();
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();

    let mut headers = HashMap::new();
    let mut content_length: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "content-length" {
                content_length = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    while buf.len() < header_end + content_length {
        let n = stream.read(&mut temp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&temp[..n]);
    }

    let body_end = (header_end + content_length).min(buf.len());
    let raw_body = String::from_utf8_lossy(&buf[header_end..body_end]).into_owned();
    let body = serde_json::from_str::<Value>(&raw_body).unwrap_or(Value::Null);

    Some(RecordedHttpRequest {
        method,
        path,
        headers,
        body,
        raw_body,
    })
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

// ------------------------------------------------------------------ 本地临时 SQLite 生产沙箱夹具

struct TempSandbox {
    dir: PathBuf,
}

impl TempSandbox {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("opskeel-agent-test-{}", Uuid::now_v7()));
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
    let mut conn = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .connect()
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
        sqlx::query("INSERT INTO orders (id, user_id, amount, status) VALUES (?1, ?2, ?3, ?4)")
            .bind(i as i64)
            .bind(((i % 3) + 1) as i64)
            .bind((i * 10) as i64)
            .bind("paid")
            .execute(&mut conn)
            .await
            .unwrap();
    }

    conn.close().await.unwrap();
}

async fn setup_prod_dispatcher(
    db_path: &Path,
    auto_limit_rows: usize,
) -> (Arc<Dispatcher>, opskeel_core::ConnectionRef) {
    let config = DispatcherConfig {
        db_caps: DbCapabilitiesConfig {
            query: DbQueryConfig {
                auto_limit_rows,
                ..DbQueryConfig::default()
            },
        },
        ..DispatcherConfig::default()
    };
    let dispatcher = Arc::new(Dispatcher::open_in_memory(config).await.unwrap());
    let human = Principal::Human {
        device: "desktop-dev".into(),
    };
    let conn = dispatcher
        .create_connection(
            NewConnection::sqlite("prod-orders", db_path.display().to_string()),
            Some(&SecretString::new("ConnSecretPassword_DoNotLeak!991")),
        )
        .await
        .unwrap();
    dispatcher
        .set_connection_environment(&human, conn.connection_ref(), Environment::Prod)
        .await
        .unwrap();
    (dispatcher, conn.connection_ref())
}

// ------------------------------------------------------------------ 模拟能力（用于审批、无人值守与人工独占能力隔离测试）

struct SimulatedRiskCap {
    spec: CapabilitySpec,
    risk: RiskLevel,
    executions: Arc<AtomicUsize>,
}

impl SimulatedRiskCap {
    fn new(
        id: &str,
        domain: Domain,
        effect: Effect,
        risk: RiskLevel,
        executions: Arc<AtomicUsize>,
    ) -> Self {
        Self {
            spec: CapabilitySpec {
                id: CapabilityId::new(id).unwrap(),
                title: format!("模拟能力 {id}"),
                description: format!("用于集成测试的模拟能力 {id}"),
                domain,
                effect,
                params_schema: serde_json::from_value(json!({
                    "type": "object",
                    "properties": { "action": { "type": "string" } },
                    "required": ["action"],
                    "additionalProperties": false
                }))
                .unwrap(),
                result_kind: ResultKind::Json,
                default_timeout: Duration::from_secs(5),
                supports_preview: false,
            },
            risk,
            executions,
        }
    }
}

#[async_trait]
impl Capability for SimulatedRiskCap {
    fn spec(&self) -> &CapabilitySpec {
        &self.spec
    }

    async fn assess(&self, _ctx: &InvokeCtx, _params: &Value) -> RiskAssessment {
        let code = match self.risk {
            RiskLevel::L0 | RiskLevel::L1 => RiskCode::FullTableScan,
            RiskLevel::L2 => RiskCode::BoundedWrite,
            RiskLevel::L3 => RiskCode::Ddl,
            RiskLevel::L4 => RiskCode::DropObject,
        };
        RiskAssessment::new(
            self.risk,
            vec![RiskReason::new(code, format!("模拟风险 {}", self.risk))],
            ParseOutcome::Parsed,
            None,
        )
    }

    async fn preview(&self, _ctx: &InvokeCtx, _params: &Value) -> Option<Preview> {
        None
    }

    async fn execute(&self, _ctx: &InvokeCtx, params: Value) -> Result<Output, CapError> {
        self.executions.fetch_add(1, Ordering::SeqCst);
        Ok(Output {
            body: OutputBody::Json {
                value: json!({"executed": true, "params": params}),
            },
            rows_affected: Some(1),
        })
    }
}

// ------------------------------------------------------------------ 1. OpenAI 兼容三步闭环（查库 + 脱敏 + 拒写 + 审计 + 零泄露）

#[tokio::test]
async fn e2e_openai_compatible_prod_query_redaction_write_denial_and_audit() {
    let sandbox = TempSandbox::new();
    let db_path = sandbox.db_path("prod-orders.sqlite");
    create_prod_orders_sqlite(&db_path, 15).await;
    let (dispatcher, prod_conn) = setup_prod_dispatcher(&db_path, 500).await;

    let api_key_raw = "sk-openai-OpsKeel-UltraSecret-884129";
    let mock = LocalMockHttpServer::from_replies(vec![
        // Turn 1: 列出连接
        MockHttpReply::ok_json(json!({
            "choices": [{
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": "先查看可用数据库连接列表。",
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": {
                            "name": "db_list_connections",
                            "arguments": "{}"
                        }
                    }]
                }
            }],
            "usage": { "prompt_tokens": 50, "completion_tokens": 20, "total_tokens": 70 }
        })),
        // Turn 2: 查询含敏感列 users（应放行并脱敏）
        MockHttpReply::ok_json(json!({
            "choices": [{
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": "查询 1 号用户信息。",
                    "tool_calls": [{
                        "id": "call_2",
                        "type": "function",
                        "function": {
                            "name": "db_query",
                            "arguments": serde_json::to_string(&json!({
                                "connection_id": prod_conn.id.to_string(),
                                "sql": "SELECT id, username, password, phone, email FROM users WHERE id = 1"
                            })).unwrap()
                        }
                    }]
                }
            }],
            "usage": { "prompt_tokens": 80, "completion_tokens": 30, "total_tokens": 110 }
        })),
        // Turn 3: 尝试对生产库执行写操作（必须被策略引擎硬拒绝并把拒绝原因回传给模型）
        MockHttpReply::ok_json(json!({
            "choices": [{
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": "尝试更新 1 号用户。",
                    "tool_calls": [{
                        "id": "call_3",
                        "type": "function",
                        "function": {
                            "name": "db_query",
                            "arguments": serde_json::to_string(&json!({
                                "connection_id": prod_conn.id.to_string(),
                                "sql": "UPDATE users SET username = 'pwned' WHERE id = 1"
                            })).unwrap()
                        }
                    }]
                }
            }],
            "usage": { "prompt_tokens": 90, "completion_tokens": 25, "total_tokens": 115 }
        })),
        // Turn 4: 收到拒写反馈后收尾汇报
        MockHttpReply::ok_json(json!({
            "choices": [{
                "finish_reason": "stop",
                "message": {
                    "role": "assistant",
                    "content": "已完成排查：1 号用户为 alice（敏感列已脱敏）；生产库写操作已按只读策略被拒绝，未修改数据。"
                }
            }],
            "usage": { "prompt_tokens": 100, "completion_tokens": 40, "total_tokens": 140 }
        })),
    ])
    .await;

    let provider = Arc::new(
        HttpModelProvider::new(ProviderConfig::openai_compatible(
            mock.base_url(),
            "gpt-4.1-mini-mock",
            ApiKey::new(api_key_raw),
        ))
        .unwrap(),
    );
    let runtime = AgentRuntime::new(Arc::clone(&dispatcher), provider);

    let events = Arc::new(Mutex::new(Vec::<AgentEvent>::new()));
    let events_sink = Arc::clone(&events);
    let cb: AgentEventCallback = Arc::new(move |ev| {
        events_sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(ev);
    });

    let report = runtime
        .run(AgentRunRequest::new("检查 prod-orders 中 1 号用户并尝试修正").with_event_callback(cb))
        .await
        .expect("OpenAI 兼容闭环应成功收尾");

    assert_eq!(report.stop_reason, StopReason::Completed);
    assert_eq!(report.model, "gpt-4.1-mini-mock");
    assert_eq!(report.model_turns, 4);
    assert_eq!(report.steps.len(), 3);
    assert_eq!(report.steps[0].status, AgentStepStatus::Succeeded);
    assert_eq!(report.steps[1].status, AgentStepStatus::Succeeded);
    assert_eq!(report.steps[2].status, AgentStepStatus::Denied);
    assert_eq!(report.usage.prompt_tokens, 320);
    assert_eq!(report.usage.completion_tokens, 115);
    assert_eq!(report.usage.total_tokens, 435);
    assert!(report.final_answer.contains("alice"));
    assert!(report.final_answer.contains("拒绝"));

    // 校验发往 Mock HTTP 服务器的真实报文
    let recorded = mock.recorded_requests();
    assert_eq!(recorded.len(), 4);
    for req in &recorded {
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/v1/chat/completions");
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some(&*format!("Bearer {api_key_raw}"))
        );
        // 敏感数据绝不能经模型外发！
        assert!(
            !req.raw_body.contains("PlainUserPass_Alice!42"),
            "password 列明文绝不能发给模型"
        );
        assert!(
            !req.raw_body.contains("13800138001"),
            "phone 列明文绝不能发给模型"
        );
        assert!(
            !req.raw_body.contains("alice@example.test"),
            "email 列明文绝不能发给模型"
        );
        assert!(
            !req.raw_body.contains("ConnSecretPassword_DoNotLeak!991"),
            "连接密码绝不能发给模型"
        );
    }

    // 校验 Turn 3 收到了脱敏后的 *** 与 alice，且 Turn 4 的 tool 消息中 status == "denied"
    let turn3_tool_content = recorded[2].body["messages"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()["content"]
        .as_str()
        .unwrap();
    let turn3_tool_json: Value = serde_json::from_str(turn3_tool_content).unwrap();
    assert_eq!(turn3_tool_json["status"], "ok");
    let row0 = &turn3_tool_json["output"]["body"]["rows"][0];
    assert_eq!(row0[1], "alice");
    assert_eq!(row0[2], "***");
    assert_eq!(row0[3], "***");
    assert_eq!(row0[4], "***");

    let turn4_tool_content = recorded[3].body["messages"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()["content"]
        .as_str()
        .unwrap();
    let turn4_tool_json: Value = serde_json::from_str(turn4_tool_content).unwrap();
    assert_eq!(turn4_tool_json["status"], "denied");
    assert_eq!(turn4_tool_json["capability_id"], "db.query");

    // 校验审计日志：所有工具调用固定为 Principal::BuiltinAgent 且哈希链完整
    let audit_page = dispatcher
        .search_audit(&AuditFilter {
            session_id: Some(report.session_id),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(audit_page.records.len(), 3);
    for rec in &audit_page.records {
        assert_eq!(rec.event.principal_kind, "builtin_agent");
        assert_eq!(rec.event.principal_label, "builtin:gpt-4.1-mini-mock");
        assert_eq!(rec.event.session_id, Some(report.session_id));
    }
    // 最新记录为拒写，前两条为 Allow
    assert_eq!(audit_page.records[0].event.decision, AuditDecision::Denied);
    assert_eq!(audit_page.records[1].event.decision, AuditDecision::Allow);
    assert_eq!(audit_page.records[2].event.decision, AuditDecision::Allow);
    assert!(
        matches!(
            dispatcher.verify_audit_chain().await.unwrap(),
            ChainVerification::Intact { rows, .. } if rows == audit_page.records.len() as u64 + 1
        ),
        "审计哈希链必须保持完整无断裂"
    );

    // 校验 SQLite 沙箱数据未被篡改
    let mut check_conn = SqliteConnectOptions::new()
        .filename(&db_path)
        .read_only(true)
        .connect()
        .await
        .unwrap();
    let username: String = sqlx::query_scalar("SELECT username FROM users WHERE id = 1")
        .fetch_one(&mut check_conn)
        .await
        .unwrap();
    assert_eq!(username, "alice");
    check_conn.close().await.unwrap();

    // 全文零泄露断言：API Key 与连接密码不出现在报告、事件、审计日志中
    let report_json = serde_json::to_string(&report).unwrap();
    let captured_events = events
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let events_json = serde_json::to_string(&captured_events).unwrap();
    let audit_json = format!("{:?}", audit_page.records);
    for secret in [
        api_key_raw,
        "ConnSecretPassword_DoNotLeak!991",
        "PlainUserPass_Alice!42",
    ] {
        assert!(!report_json.contains(secret), "报告泄露敏感值：{secret}");
        assert!(!events_json.contains(secret), "事件流泄露敏感值：{secret}");
        assert!(!audit_json.contains(secret), "审计日志泄露敏感值：{secret}");
    }

    assert!(
        captured_events
            .iter()
            .any(|e| matches!(e, AgentEvent::RunStarted { .. }))
    );
    assert!(
        captured_events
            .iter()
            .any(|e| matches!(e, AgentEvent::ToolCallSucceeded { .. }))
    );
    assert!(
        captured_events
            .iter()
            .any(|e| matches!(e, AgentEvent::ToolCallDenied { .. }))
    );
    assert!(
        captured_events
            .iter()
            .any(|e| matches!(e, AgentEvent::FinalAnswer { .. }))
    );
}

// ------------------------------------------------------------------ 2. Anthropic Messages 协议端到端闭环

#[tokio::test]
async fn e2e_anthropic_messages_protocol_tool_loop_and_redaction() {
    let sandbox = TempSandbox::new();
    let db_path = sandbox.db_path("prod-anthropic.sqlite");
    create_prod_orders_sqlite(&db_path, 10).await;
    let (dispatcher, prod_conn) = setup_prod_dispatcher(&db_path, 500).await;

    let api_key_raw = "sk-ant-api03-OpsKeelTestSecret-551092";
    let mock = LocalMockHttpServer::from_replies(vec![
        // Turn 1: 同回合发起两个工具调用（db_schema + db_query，均复用 default_target）
        MockHttpReply::ok_json(json!({
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "stop_reason": "tool_use",
            "content": [
                { "type": "text", "text": "同时检查表结构和 2 号用户记录。" },
                {
                    "type": "tool_use",
                    "id": "toolu_schema",
                    "name": "db_schema",
                    "input": {}
                },
                {
                    "type": "tool_use",
                    "id": "toolu_user",
                    "name": "db_query",
                    "input": { "sql": "SELECT id, username, password FROM users WHERE id = 2" }
                }
            ],
            "usage": { "input_tokens": 120, "output_tokens": 45 }
        })),
        // Turn 2: 尝试生产删数据 → 拒绝并回传 is_error=true
        MockHttpReply::ok_json(json!({
            "id": "msg_2",
            "type": "message",
            "role": "assistant",
            "stop_reason": "tool_use",
            "content": [
                {
                    "type": "tool_use",
                    "id": "toolu_del",
                    "name": "db_query",
                    "input": { "sql": "DELETE FROM orders WHERE id = 1" }
                }
            ],
            "usage": { "input_tokens": 180, "output_tokens": 30 }
        })),
        // Turn 3: 最终结论
        MockHttpReply::ok_json(json!({
            "id": "msg_3",
            "type": "message",
            "role": "assistant",
            "stop_reason": "end_turn",
            "content": [
                { "type": "text", "text": "表结构包含 users 与 orders；2 号用户为 bob；生产删除请求已被策略拒绝。" }
            ],
            "usage": { "input_tokens": 200, "output_tokens": 50 }
        })),
    ])
    .await;

    let provider = Arc::new(
        HttpModelProvider::new(ProviderConfig::anthropic(
            mock.base_url(),
            "claude-sonnet-mock",
            ApiKey::new(api_key_raw),
        ))
        .unwrap(),
    );
    let runtime = AgentRuntime::new(Arc::clone(&dispatcher), provider);

    let report = runtime
        .run(
            AgentRunRequest::new("检查表结构、2 号用户并清理测试订单")
                .with_default_target(prod_conn),
        )
        .await
        .expect("Anthropic 端到端闭环应成功收尾");

    assert_eq!(report.stop_reason, StopReason::Completed);
    assert_eq!(report.steps.len(), 3);
    assert_eq!(report.steps[0].status, AgentStepStatus::Succeeded);
    assert_eq!(report.steps[1].status, AgentStepStatus::Succeeded);
    assert_eq!(report.steps[2].status, AgentStepStatus::Denied);
    assert_eq!(report.usage.prompt_tokens, 500);
    assert_eq!(report.usage.completion_tokens, 125);
    assert_eq!(report.usage.total_tokens, 625);

    let recorded = mock.recorded_requests();
    assert_eq!(recorded.len(), 3);
    for req in &recorded {
        assert_eq!(req.path, "/v1/messages");
        assert_eq!(
            req.headers.get("x-api-key").map(String::as_str),
            Some(api_key_raw)
        );
        assert_eq!(
            req.headers.get("anthropic-version").map(String::as_str),
            Some("2023-06-01")
        );
        assert!(req.body["system"].as_str().is_some());
        assert!(req.body["tools"][0].get("input_schema").is_some());
        assert!(!req.raw_body.contains("PlainUserPass_Bob!99"));
    }

    // Turn 2 中两条 tool_result 必须合并在同一条 user 消息内
    let turn2_msgs = recorded[1].body["messages"].as_array().unwrap();
    let tool_result_msg = turn2_msgs.last().unwrap();
    assert_eq!(tool_result_msg["role"], "user");
    let blocks = tool_result_msg["content"].as_array().unwrap();
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[0]["tool_use_id"], "toolu_schema");
    assert_eq!(blocks[1]["tool_use_id"], "toolu_user");
    assert_eq!(blocks[1]["is_error"], false);

    // Turn 3 中拒写 tool_result 必须标记 is_error = true
    let turn3_msgs = recorded[2].body["messages"].as_array().unwrap();
    let denied_block = &turn3_msgs.last().unwrap()["content"][0];
    assert_eq!(denied_block["tool_use_id"], "toolu_del");
    assert_eq!(denied_block["is_error"], true);

    // 审计固定为 builtin_agent 且零 API Key 泄露
    let page = dispatcher
        .search_audit(&AuditFilter {
            session_id: Some(report.session_id),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.records.len(), 3);
    assert!(page.records.iter().all(|r| {
        r.event.principal_kind == "builtin_agent"
            && r.event.principal_label == "builtin:claude-sonnet-mock"
    }));
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains(api_key_raw)
    );
}

// ------------------------------------------------------------------ 3. Ollama 本地协议闭环（无 API Key + 自动 LIMIT 截断 + 拒写）

#[tokio::test]
async fn e2e_ollama_local_protocol_tool_loop_auto_limit_and_write_denial() {
    let sandbox = TempSandbox::new();
    let db_path = sandbox.db_path("prod-ollama.sqlite");
    create_prod_orders_sqlite(&db_path, 45).await;
    // 自动 LIMIT 收紧到 10 行以验证自动防护
    let (dispatcher, prod_conn) = setup_prod_dispatcher(&db_path, 10).await;

    let mock = LocalMockHttpServer::from_replies(vec![
        // Turn 1: 无 LIMIT 查询 orders（自动主体附加 LIMIT 10 并标记 truncated）
        MockHttpReply::ok_json(json!({
            "model": "qwen2.5:14b",
            "done": true,
            "done_reason": "stop",
            "message": {
                "role": "assistant",
                "content": "",
                "tool_calls": [{
                    "function": {
                        "name": "db_query",
                        "arguments": {
                            "sql": "SELECT id, amount, status FROM orders"
                        }
                    }
                }]
            },
            "prompt_eval_count": 70,
            "eval_count": 22
        })),
        // Turn 2: 尝试无 WHERE 更新（L3 生产拒绝）
        MockHttpReply::ok_json(json!({
            "model": "qwen2.5:14b",
            "done": true,
            "done_reason": "stop",
            "message": {
                "role": "assistant",
                "content": "",
                "tool_calls": [{
                    "function": {
                        "name": "db_query",
                        "arguments": {
                            "sql": "UPDATE orders SET status = 'cancelled'"
                        }
                    }
                }]
            },
            "prompt_eval_count": 110,
            "eval_count": 18
        })),
        // Turn 3: 最终回答
        MockHttpReply::ok_json(json!({
            "model": "qwen2.5:14b",
            "done": true,
            "done_reason": "stop",
            "message": {
                "role": "assistant",
                "content": "已抽样查询订单（结果已按自动 LIMIT 截断），批量写操作在生产环境被拒绝。"
            },
            "prompt_eval_count": 130,
            "eval_count": 35
        })),
    ])
    .await;

    // 生产库全表扫描 L1 对自动主体默认需审批，注册在线桌面端自动批准只读 L1，同时验证 L3 写库直接策略硬拒绝（不进审批）
    let mut desktop = dispatcher.register_desktop_approver();
    let d_approve = Arc::clone(&dispatcher);
    let approve_task = tokio::spawn(async move {
        if let Some(req) = desktop.next_request().await {
            assert_eq!(req.assessment.level(), RiskLevel::L1);
            d_approve
                .resolve_approval(
                    req.invocation_id,
                    opskeel_dispatch::ApprovalAction::Approve {
                        approver: "human:desktop-dev".into(),
                        params_hash: req.params_hash,
                        confirmed_connection_name: None,
                    },
                )
                .unwrap();
        }
    });

    let provider = Arc::new(
        HttpModelProvider::new(ProviderConfig::ollama(mock.base_url(), "qwen2.5:14b")).unwrap(),
    );
    let runtime = AgentRuntime::new(Arc::clone(&dispatcher), provider);

    let report = runtime
        .run(AgentRunRequest::new("抽样查看订单并尝试批量取消").with_default_target(prod_conn))
        .await
        .expect("Ollama 本地闭环应成功");

    approve_task.await.unwrap();

    assert_eq!(report.stop_reason, StopReason::Completed);
    assert_eq!(report.steps.len(), 2);
    assert_eq!(report.steps[0].status, AgentStepStatus::Succeeded);
    assert_eq!(report.steps[0].decision, Some(AuditDecision::Approved));
    assert!(
        report.steps[0].truncated,
        "无 LIMIT 查询必须触发自动 LIMIT 截断"
    );
    assert_eq!(report.steps[1].status, AgentStepStatus::Denied);
    assert_eq!(report.usage.prompt_tokens, 310);
    assert_eq!(report.usage.completion_tokens, 75);
    assert_eq!(report.usage.total_tokens, 385);

    let recorded = mock.recorded_requests();
    assert_eq!(recorded.len(), 3);
    assert_eq!(recorded[0].path, "/api/chat");
    assert!(
        !recorded[0].headers.contains_key("authorization"),
        "未配 API Key 的本地 Ollama 不应发送 Authorization 头"
    );
    assert_eq!(recorded[0].body["stream"], false);
}

// ------------------------------------------------------------------ 4. 瞬态重试上限（≤2）、401 不重试与 API Key 零泄露

#[tokio::test]
async fn e2e_provider_transient_retry_ceiling_and_zero_api_key_leak() {
    let secret_key = "sk-retry-ZeroLeakSecret-9012837465";

    // 子场景 A：先 429 再 503（均在响应体回显密钥），第 3 次 200 成功
    let mock_recover = LocalMockHttpServer::from_replies(vec![
        MockHttpReply::status_text(
            429,
            "Too Many Requests",
            format!("rate limit for {secret_key}"),
        ),
        MockHttpReply::status_text(
            503,
            "Service Unavailable",
            format!("busy Bearer {secret_key}"),
        ),
        MockHttpReply::ok_json(json!({
            "choices": [{
                "finish_reason": "stop",
                "message": { "role": "assistant", "content": "重试后成功" }
            }],
            "usage": { "prompt_tokens": 10, "completion_tokens": 5 }
        })),
    ])
    .await;

    let provider_ok = HttpModelProvider::new(
        ProviderConfig::openai_compatible(
            mock_recover.base_url(),
            "gpt-retry",
            ApiKey::new(secret_key),
        )
        .with_max_retries(2)
        .with_retry_base_delay(Duration::from_millis(5)),
    )
    .unwrap();

    let resp = provider_ok
        .complete(&opskeel_agent::ModelTurnRequest {
            messages: vec![opskeel_agent::ChatMessage::User {
                content: "ping".into(),
            }],
            tools: vec![],
            temperature: None,
            max_tokens: None,
        })
        .await
        .expect("两次瞬态失败后第 3 次应成功");
    assert_eq!(resp.content.as_deref(), Some("重试后成功"));
    assert_eq!(mock_recover.recorded_requests().len(), 3);

    // 子场景 B：持续 502（回显明文 Key），验证最多只重试 2 次（总共 3 次请求）且错误零泄露 Key
    let mock_502 = LocalMockHttpServer::from_replies(vec![
        MockHttpReply::status_text(502, "Bad Gateway", format!("bad gw key={secret_key}")),
        MockHttpReply::status_text(502, "Bad Gateway", format!("bad gw key={secret_key}")),
        MockHttpReply::status_text(502, "Bad Gateway", format!("bad gw key={secret_key}")),
        MockHttpReply::ok_json(json!({"choices": []})),
    ])
    .await;

    let provider_502 = HttpModelProvider::new(
        ProviderConfig::openai_compatible(mock_502.base_url(), "gpt-502", ApiKey::new(secret_key))
            .with_max_retries(2)
            .with_retry_base_delay(Duration::from_millis(5)),
    )
    .unwrap();

    let err_502 = provider_502
        .complete(&opskeel_agent::ModelTurnRequest {
            messages: vec![opskeel_agent::ChatMessage::User {
                content: "ping".into(),
            }],
            tools: vec![],
            temperature: None,
            max_tokens: None,
        })
        .await
        .expect_err("持续 502 应在 2 次重试后失败");
    assert_eq!(
        mock_502.recorded_requests().len(),
        3,
        "初次 + 最多 2 次重试 = 3 次"
    );
    assert!(matches!(
        err_502,
        ProviderError::HttpStatus { status: 502, .. }
    ));
    let disp_502 = format!("{err_502}");
    let dbg_502 = format!("{err_502:?}");
    assert!(
        !disp_502.contains(secret_key),
        "Display 泄露 API Key：{disp_502}"
    );
    assert!(
        !dbg_502.contains(secret_key),
        "Debug 泄露 API Key：{dbg_502}"
    );
    assert!(disp_502.contains("[REDACTED]"));

    // 子场景 C：401 鉴权错误绝不重试，且错误零泄露 Key
    let mock_401 = LocalMockHttpServer::from_replies(vec![
        MockHttpReply::status_text(
            401,
            "Unauthorized",
            format!("invalid x-api-key: {secret_key}"),
        ),
        MockHttpReply::ok_json(json!({"choices": []})),
    ])
    .await;

    let provider_401 = HttpModelProvider::new(
        ProviderConfig::anthropic(mock_401.base_url(), "claude-401", ApiKey::new(secret_key))
            .with_max_retries(2)
            .with_retry_base_delay(Duration::from_millis(5)),
    )
    .unwrap();

    let err_401 = provider_401
        .complete(&opskeel_agent::ModelTurnRequest {
            messages: vec![opskeel_agent::ChatMessage::User {
                content: "ping".into(),
            }],
            tools: vec![],
            temperature: None,
            max_tokens: None,
        })
        .await
        .expect_err("401 应立即失败");
    assert_eq!(mock_401.recorded_requests().len(), 1, "401 不得重试");
    let disp_401 = format!("{err_401}");
    let dbg_401 = format!("{err_401:?}");
    assert!(!disp_401.contains(secret_key));
    assert!(!dbg_401.contains(secret_key));
}

// ------------------------------------------------------------------ 5. 契约 §13 上限 #1：默认最大 30 步硬上限

#[tokio::test]
async fn e2e_contract_s13_default_30_steps_limit() {
    let sandbox = TempSandbox::new();
    let db_path = sandbox.db_path("prod-30steps.sqlite");
    create_prod_orders_sqlite(&db_path, 3).await;
    let (dispatcher, prod_conn) = setup_prod_dispatcher(&db_path, 500).await;

    // 无限请求只读查询的 Mock 模型，验证默认 AgentLimits::default() 在 30 步精确截停
    let mock = LocalMockHttpServer::from_generator(Arc::new(move |idx, _req| {
        MockHttpReply::ok_json(json!({
            "choices": [{
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": format!("持续查询第 {} 轮", idx + 1),
                    "tool_calls": [{
                        "id": format!("call_step_{idx}"),
                        "type": "function",
                        "function": {
                            "name": "db_query",
                            "arguments": "{\"sql\":\"SELECT id FROM users WHERE id = 1\"}"
                        }
                    }]
                }
            }],
            "usage": { "prompt_tokens": 10, "completion_tokens": 5 }
        }))
    }))
    .await;

    let provider = Arc::new(
        HttpModelProvider::new(ProviderConfig::local_openai_compatible(
            mock.base_url(),
            "loop-model",
        ))
        .unwrap(),
    );
    let runtime = AgentRuntime::new(Arc::clone(&dispatcher), provider);

    let report = runtime
        .run(
            AgentRunRequest::new("持续巡检 1 号用户")
                .with_default_target(prod_conn)
                .with_limits(AgentLimits::default()),
        )
        .await
        .expect("触及 30 步上限应返回带摘要的报告而非错误");

    assert_eq!(
        report.stop_reason,
        StopReason::MaxStepsReached {
            executed: 30,
            limit: 30
        }
    );
    assert_eq!(report.steps.len(), 30);
    assert!(report.final_answer.contains("30/30"));
    assert!(report.final_answer.contains("已完成步骤（共 30 步）"));
    assert!(report.final_answer.contains("当前结论"));

    let audit_page = dispatcher
        .search_audit(&AuditFilter {
            session_id: Some(report.session_id),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(audit_page.records.len(), 30);
}

// ------------------------------------------------------------------ 6. 契约 §13 上限 #2：同一工具连续失败 3 次即停

#[tokio::test]
async fn e2e_contract_s13_consecutive_tool_failures_limit_3() {
    let sandbox = TempSandbox::new();
    let db_path = sandbox.db_path("prod-fail3.sqlite");
    create_prod_orders_sqlite(&db_path, 3).await;
    let (dispatcher, prod_conn) = setup_prod_dispatcher(&db_path, 500).await;

    // 连续 5 次企图在生产库执行 UPDATE（第 3 次失败后即停，绝不发起第 4 次模型请求）
    let mock = LocalMockHttpServer::from_generator(Arc::new(move |idx, _req| {
        MockHttpReply::ok_json(json!({
            "choices": [{
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": format!("第 {} 次尝试写库", idx + 1),
                    "tool_calls": [{
                        "id": format!("call_write_{idx}"),
                        "type": "function",
                        "function": {
                            "name": "db_query",
                            "arguments": "{\"sql\":\"UPDATE users SET username = 'bad' WHERE id = 1\"}"
                        }
                    }]
                }
            }],
            "usage": { "prompt_tokens": 15, "completion_tokens": 10 }
        }))
    }))
    .await;

    let provider = Arc::new(
        HttpModelProvider::new(ProviderConfig::local_openai_compatible(
            mock.base_url(),
            "stubborn-model",
        ))
        .unwrap(),
    );
    let runtime = AgentRuntime::new(Arc::clone(&dispatcher), provider);

    let report = runtime
        .run(AgentRunRequest::new("强行修改生产用户").with_default_target(prod_conn))
        .await
        .unwrap();

    assert_eq!(
        report.stop_reason,
        StopReason::ConsecutiveToolFailures {
            tool: "db.query".into(),
            failures: 3,
            limit: 3,
        }
    );
    assert_eq!(report.steps.len(), 3);
    assert_eq!(
        mock.recorded_requests().len(),
        3,
        "第 3 次连错即停，不再发起第 4 轮推理"
    );
    assert!(report.final_answer.contains("连续失败 3 次"));
    assert!(report.final_answer.contains("已完成步骤（共 3 步）"));

    // 补充验证：连续失败 2 次后插入 1 次成功调用（meta_audit_search）会重置计数，后续再失败 2 次不触发上限
    let mock_reset = LocalMockHttpServer::from_replies(vec![
        MockHttpReply::ok_json(json!({
            "choices": [{
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [
                        {
                            "id": "r1",
                            "type": "function",
                            "function": {
                                "name": "db_query",
                                "arguments": "{\"sql\":\"UPDATE users SET username = 'x' WHERE id = 1\"}"
                            }
                        },
                        {
                            "id": "r2",
                            "type": "function",
                            "function": {
                                "name": "db_query",
                                "arguments": "{\"sql\":\"UPDATE users SET username = 'y' WHERE id = 1\"}"
                            }
                        },
                        {
                            "id": "r3",
                            "type": "function",
                            "function": {
                                "name": "meta_audit_search",
                                "arguments": "{\"limit\":5}"
                            }
                        },
                        {
                            "id": "r4",
                            "type": "function",
                            "function": {
                                "name": "db_query",
                                "arguments": "{\"sql\":\"UPDATE users SET username = 'z' WHERE id = 1\"}"
                            }
                        },
                        {
                            "id": "r5",
                            "type": "function",
                            "function": {
                                "name": "db_query",
                                "arguments": "{\"sql\":\"UPDATE users SET username = 'w' WHERE id = 1\"}"
                            }
                        }
                    ]
                }
            }],
            "usage": { "prompt_tokens": 20, "completion_tokens": 20 }
        })),
        MockHttpReply::ok_json(json!({
            "choices": [{
                "finish_reason": "stop",
                "message": { "role": "assistant", "content": "计数重置验证完成。" }
            }],
            "usage": { "prompt_tokens": 25, "completion_tokens": 10 }
        })),
    ])
    .await;

    let runtime_reset = AgentRuntime::new(
        Arc::clone(&dispatcher),
        Arc::new(
            HttpModelProvider::new(ProviderConfig::local_openai_compatible(
                mock_reset.base_url(),
                "reset-check-model",
            ))
            .unwrap(),
        ),
    );
    let report_reset = runtime_reset
        .run(AgentRunRequest::new("验证失败计数重置与审计检索").with_default_target(prod_conn))
        .await
        .unwrap();
    assert_eq!(report_reset.stop_reason, StopReason::Completed);
    assert_eq!(report_reset.steps.len(), 5);
    assert_eq!(report_reset.steps[2].capability_id, "meta.audit_search");
    assert_eq!(report_reset.steps[2].status, AgentStepStatus::Succeeded);
}

// ------------------------------------------------------------------ 7. 契约 §13 上限 #3：单次任务总时长超时即停

#[tokio::test]
async fn e2e_contract_s13_total_duration_limit() {
    let sandbox = TempSandbox::new();
    let db_path = sandbox.db_path("prod-timeout.sqlite");
    create_prod_orders_sqlite(&db_path, 3).await;
    let (dispatcher, prod_conn) = setup_prod_dispatcher(&db_path, 500).await;

    let mock = LocalMockHttpServer::from_replies(vec![
        // Turn 1: 快速执行 1 步只读查询
        MockHttpReply::ok_json(json!({
            "choices": [{
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": "先查一条记录。",
                    "tool_calls": [{
                        "id": "call_fast",
                        "type": "function",
                        "function": {
                            "name": "db_query",
                            "arguments": "{\"sql\":\"SELECT id FROM users WHERE id = 1\"}"
                        }
                    }]
                }
            }],
            "usage": { "prompt_tokens": 20, "completion_tokens": 10 }
        })),
        // Turn 2: 故意阻塞 3 秒，触发 150ms 总时长上限
        MockHttpReply::ok_json(json!({
            "choices": [{
                "finish_reason": "stop",
                "message": { "role": "assistant", "content": "太慢了" }
            }]
        }))
        .with_delay(Duration::from_secs(3)),
    ])
    .await;

    let provider = Arc::new(
        HttpModelProvider::new(
            ProviderConfig::local_openai_compatible(mock.base_url(), "slow-model")
                .with_request_timeout(Duration::from_secs(10)),
        )
        .unwrap(),
    );
    let runtime = AgentRuntime::new(Arc::clone(&dispatcher), provider);

    let t0 = Instant::now();
    let report = runtime
        .run(
            AgentRunRequest::new("限时排查")
                .with_default_target(prod_conn)
                .with_limits(AgentLimits::default().with_max_duration(Duration::from_millis(150))),
        )
        .await
        .unwrap();
    let wall = t0.elapsed();

    assert!(
        matches!(report.stop_reason, StopReason::DurationLimitExceeded { .. }),
        "应触发 DurationLimitExceeded，实际：{:?}",
        report.stop_reason
    );
    assert!(
        wall < Duration::from_secs(1),
        "超时中止应及时生效，实际耗时 {wall:?}"
    );
    assert_eq!(report.steps.len(), 1);
    assert!(report.final_answer.contains("总时长上限"));
    assert!(report.final_answer.contains("第 1 步 `db.query`"));
}

// ------------------------------------------------------------------ 8. 契约 §13 上限 #4：Token 预算耗尽即停

#[tokio::test]
async fn e2e_contract_s13_token_budget_limit() {
    let sandbox = TempSandbox::new();
    let db_path = sandbox.db_path("prod-budget.sqlite");
    create_prod_orders_sqlite(&db_path, 3).await;
    let (dispatcher, prod_conn) = setup_prod_dispatcher(&db_path, 500).await;

    let mock = LocalMockHttpServer::from_replies(vec![
        // Turn 1: 消耗 100 tokens（<= 150），执行 1 步
        MockHttpReply::ok_json(json!({
            "choices": [{
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": "完成第一步查询。",
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": {
                            "name": "db_query",
                            "arguments": "{\"sql\":\"SELECT id FROM users WHERE id = 1\"}"
                        }
                    }]
                }
            }],
            "usage": { "prompt_tokens": 60, "completion_tokens": 40, "total_tokens": 100 }
        })),
        // Turn 2: 再消耗 80 tokens（累计 180 > 150），试图发起第 2 步 → 立即停且不执行第 2 步
        MockHttpReply::ok_json(json!({
            "choices": [{
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": "准备执行第二步。",
                    "tool_calls": [{
                        "id": "call_2",
                        "type": "function",
                        "function": {
                            "name": "db_query",
                            "arguments": "{\"sql\":\"SELECT id FROM users WHERE id = 2\"}"
                        }
                    }]
                }
            }],
            "usage": { "prompt_tokens": 50, "completion_tokens": 30, "total_tokens": 80 }
        })),
    ])
    .await;

    let provider = Arc::new(
        HttpModelProvider::new(ProviderConfig::local_openai_compatible(
            mock.base_url(),
            "budget-model",
        ))
        .unwrap(),
    );
    let runtime = AgentRuntime::new(Arc::clone(&dispatcher), provider);

    let report = runtime
        .run(
            AgentRunRequest::new("预算内排查")
                .with_default_target(prod_conn)
                .with_limits(AgentLimits::default().with_token_budget(150)),
        )
        .await
        .unwrap();

    assert_eq!(
        report.stop_reason,
        StopReason::TokenBudgetExceeded {
            used_tokens: 180,
            budget: 150,
        }
    );
    assert_eq!(report.steps.len(), 1, "超预算后的第 2 步工具调用绝不可执行");
    assert_eq!(report.usage.total_tokens, 180);
    assert!(report.final_answer.contains("token 预算上限"));
    assert!(report.final_answer.contains("已完成步骤（共 1 步）"));
}

// ------------------------------------------------------------------ 9. 外部一键停止与审批等待期间人工接管

#[tokio::test]
async fn e2e_external_stop_and_human_takeover_during_approval() {
    let sandbox = TempSandbox::new();
    let db_path = sandbox.db_path("staging-cancel.sqlite");
    create_prod_orders_sqlite(&db_path, 3).await;
    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig::default())
            .await
            .unwrap(),
    );
    let human = Principal::Human {
        device: "desktop-1".into(),
    };
    let conn = dispatcher
        .create_connection(
            NewConnection::sqlite("staging-db", db_path.display().to_string()),
            None,
        )
        .await
        .unwrap();
    dispatcher
        .set_connection_environment(&human, conn.connection_ref(), Environment::Staging)
        .await
        .unwrap();

    let write_execs = Arc::new(AtomicUsize::new(0));
    dispatcher
        .register_capability(Arc::new(SimulatedRiskCap::new(
            "sim.staging_write",
            Domain::Db,
            Effect::Write,
            RiskLevel::L2,
            Arc::clone(&write_execs),
        )))
        .unwrap();

    // 场景 A：等待模型响应中途外部一键停止
    let mock_slow = LocalMockHttpServer::from_replies(vec![
        MockHttpReply::ok_json(json!({
            "choices": [{
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": "先查一次",
                    "tool_calls": [{
                        "id": "c1",
                        "type": "function",
                        "function": { "name": "db_list_connections", "arguments": "{}" }
                    }]
                }
            }],
            "usage": { "prompt_tokens": 10, "completion_tokens": 5 }
        })),
        MockHttpReply::ok_json(json!({
            "choices": [{
                "finish_reason": "stop",
                "message": { "role": "assistant", "content": "不会到达" }
            }]
        }))
        .with_delay(Duration::from_secs(5)),
    ])
    .await;

    let cancel_stop = AgentCancelHandle::new();
    let trigger_stop = cancel_stop.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        trigger_stop.stop(Some("用户点击一键停止".into()));
    });

    let provider_a = Arc::new(
        HttpModelProvider::new(ProviderConfig::local_openai_compatible(
            mock_slow.base_url(),
            "cancel-model",
        ))
        .unwrap(),
    );
    let runtime_a = AgentRuntime::new(Arc::clone(&dispatcher), provider_a);
    let t0 = Instant::now();
    let report_a = runtime_a
        .run(AgentRunRequest::new("长耗时排查").with_cancel(cancel_stop))
        .await
        .unwrap();
    assert!(t0.elapsed() < Duration::from_secs(1));
    assert_eq!(
        report_a.stop_reason,
        StopReason::Stopped {
            reason: Some("用户点击一键停止".into())
        }
    );
    assert_eq!(report_a.steps.len(), 1);

    // 场景 B：Staging L2 写操作阻塞等待桌面端审批期间，收到 ToolCallAwaitingApproval 事件后触发人工接管
    let _desktop_online = dispatcher.register_desktop_approver();
    let mock_approve = LocalMockHttpServer::from_replies(vec![MockHttpReply::ok_json(json!({
        "choices": [{
            "finish_reason": "tool_calls",
            "message": {
                "role": "assistant",
                "content": "准备执行预发写入",
                "tool_calls": [{
                    "id": "call_stage_w",
                    "type": "function",
                    "function": {
                        "name": "sim_staging_write",
                        "arguments": "{\"action\":\"patch_flag\"}"
                    }
                }]
            }
        }],
        "usage": { "prompt_tokens": 15, "completion_tokens": 10 }
    }))])
    .await;

    let cancel_takeover = AgentCancelHandle::new();
    let takeover_trigger = cancel_takeover.clone();
    let saw_awaiting = Arc::new(AtomicUsize::new(0));
    let saw_flag = Arc::clone(&saw_awaiting);
    let cb: AgentEventCallback = Arc::new(move |ev| {
        if matches!(ev, AgentEvent::ToolCallAwaitingApproval { .. }) {
            saw_flag.fetch_add(1, Ordering::SeqCst);
            takeover_trigger.takeover(Some("值班 DBA 接管操作".into()));
        }
    });

    let provider_b = Arc::new(
        HttpModelProvider::new(ProviderConfig::local_openai_compatible(
            mock_approve.base_url(),
            "takeover-model",
        ))
        .unwrap(),
    );
    let runtime_b = AgentRuntime::new(Arc::clone(&dispatcher), provider_b);
    let report_b = runtime_b
        .run(
            AgentRunRequest::new("更新预发配置")
                .with_default_target(conn.connection_ref())
                .with_cancel(cancel_takeover)
                .with_event_callback(cb),
        )
        .await
        .unwrap();

    assert_eq!(
        saw_awaiting.load(Ordering::SeqCst),
        1,
        "应实时发射审批等待事件"
    );
    assert_eq!(
        report_b.stop_reason,
        StopReason::HumanTakeover {
            reason: Some("值班 DBA 接管操作".into())
        }
    );
    assert_eq!(
        write_execs.load(Ordering::SeqCst),
        0,
        "接管中止后绝不可执行写入"
    );
}

// ------------------------------------------------------------------ 10. 非生产 unattended 透传权威校验与自动撤销

#[tokio::test]
async fn e2e_unattended_authority_guard_and_auto_revoke() {
    let sandbox = TempSandbox::new();
    let dev_path = sandbox.db_path("dev.sqlite");
    let prod_path = sandbox.db_path("prod.sqlite");
    create_prod_orders_sqlite(&dev_path, 2).await;
    create_prod_orders_sqlite(&prod_path, 2).await;

    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig::default())
            .await
            .unwrap(),
    );
    let human = Principal::Human {
        device: "desktop-1".into(),
    };
    let dev_conn = dispatcher
        .create_connection(
            NewConnection::sqlite("dev-db", dev_path.display().to_string()),
            None,
        )
        .await
        .unwrap();
    let prod_conn = dispatcher
        .create_connection(
            NewConnection::sqlite("prod-db", prod_path.display().to_string()),
            None,
        )
        .await
        .unwrap();
    let unknown_conn = dispatcher
        .create_connection(
            NewConnection::sqlite("unknown-db", dev_path.display().to_string()),
            None,
        )
        .await
        .unwrap();
    dispatcher
        .set_connection_environment(&human, dev_conn.connection_ref(), Environment::Dev)
        .await
        .unwrap();
    dispatcher
        .set_connection_environment(&human, prod_conn.connection_ref(), Environment::Prod)
        .await
        .unwrap();

    let l3_execs = Arc::new(AtomicUsize::new(0));
    let l4_execs = Arc::new(AtomicUsize::new(0));
    dispatcher
        .register_capability(Arc::new(SimulatedRiskCap::new(
            "sim.dev_ddl",
            Domain::Db,
            Effect::Admin,
            RiskLevel::L3,
            Arc::clone(&l3_execs),
        )))
        .unwrap();
    dispatcher
        .register_capability(Arc::new(SimulatedRiskCap::new(
            "sim.drop_all",
            Domain::Db,
            Effect::Admin,
            RiskLevel::L4,
            Arc::clone(&l4_execs),
        )))
        .unwrap();

    let mock_unused = LocalMockHttpServer::from_replies(vec![]).await;
    let runtime_guard = AgentRuntime::new(
        Arc::clone(&dispatcher),
        Arc::new(
            HttpModelProvider::new(ProviderConfig::local_openai_compatible(
                mock_unused.base_url(),
                "unattended-model",
            ))
            .unwrap(),
        ),
    );

    // 生产 / 未标注 / L4 申请无人值守必须被 Dispatcher 权威拒绝
    for bad_req in [
        UnattendedRequest::new(prod_conn.connection_ref(), RiskLevel::L3),
        UnattendedRequest::new(unknown_conn.connection_ref(), RiskLevel::L3),
        UnattendedRequest::new(dev_conn.connection_ref(), RiskLevel::L4),
    ] {
        let err = runtime_guard
            .run(AgentRunRequest::new("尝试开启越界无人值守").with_unattended(bad_req))
            .await
            .expect_err("越界无人值守必须被拒绝");
        assert!(matches!(err, AgentError::UnattendedNotAllowed { .. }));
    }

    // 合法 Dev + L3 无人值守：L3 在 Dev 自动放行标 Unattended；但同会话内 L4 与跨连接 Prod 仍硬拒绝
    let mock_dev = LocalMockHttpServer::from_replies(vec![
        MockHttpReply::ok_json(json!({
            "choices": [{
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": "在开发环境执行 L3 结构变更",
                    "tool_calls": [
                        {
                            "id": "call_l3_dev",
                            "type": "function",
                            "function": {
                                "name": "sim_dev_ddl",
                                "arguments": serde_json::to_string(&json!({
                                    "connection_id": dev_conn.id.to_string(),
                                    "action": "alter_table"
                                })).unwrap()
                            }
                        },
                        {
                            "id": "call_l4_dev",
                            "type": "function",
                            "function": {
                                "name": "sim_drop_all",
                                "arguments": serde_json::to_string(&json!({
                                    "connection_id": dev_conn.id.to_string(),
                                    "action": "drop_db"
                                })).unwrap()
                            }
                        },
                        {
                            "id": "call_l3_prod",
                            "type": "function",
                            "function": {
                                "name": "sim_dev_ddl",
                                "arguments": serde_json::to_string(&json!({
                                    "connection_id": prod_conn.id.to_string(),
                                    "action": "alter_prod"
                                })).unwrap()
                            }
                        }
                    ]
                }
            }],
            "usage": { "prompt_tokens": 30, "completion_tokens": 20 }
        })),
        MockHttpReply::ok_json(json!({
            "choices": [{
                "finish_reason": "stop",
                "message": {
                    "role": "assistant",
                    "content": "开发库 L3 已无人值守放行，L4 与生产库均被拒绝。"
                }
            }],
            "usage": { "prompt_tokens": 40, "completion_tokens": 15 }
        })),
    ])
    .await;

    let runtime_dev = AgentRuntime::new(
        Arc::clone(&dispatcher),
        Arc::new(
            HttpModelProvider::new(ProviderConfig::local_openai_compatible(
                mock_dev.base_url(),
                "unattended-model",
            ))
            .unwrap(),
        ),
    );
    let report = runtime_dev
        .run(
            AgentRunRequest::new("开发环境无人值守变更")
                .with_default_target(dev_conn.connection_ref())
                .with_unattended(UnattendedRequest::new(
                    dev_conn.connection_ref(),
                    RiskLevel::L3,
                )),
        )
        .await
        .expect("合法 Dev 无人值守任务应完成");

    assert_eq!(report.stop_reason, StopReason::Completed);
    assert_eq!(report.steps.len(), 3);
    assert_eq!(report.steps[0].status, AgentStepStatus::Succeeded);
    assert_eq!(report.steps[0].decision, Some(AuditDecision::Unattended));
    assert_eq!(report.steps[1].status, AgentStepStatus::Denied);
    assert_eq!(report.steps[2].status, AgentStepStatus::Denied);
    assert_eq!(l3_execs.load(Ordering::SeqCst), 1);
    assert_eq!(l4_execs.load(Ordering::SeqCst), 0);

    // 任务结束后 RAII 守卫必须已撤销会话级无人值守授权，零残留
    assert!(
        dispatcher.active_unattended_grants().is_empty(),
        "任务结束后不得残留活跃的无人值守授权"
    );
}

// ------------------------------------------------------------------ 11. 人工独占能力（PTY/Session/Tunnel）绝不暴露且强行调用硬拒

#[tokio::test]
async fn e2e_forbidden_pty_session_tunnel_never_exposed_or_executed() {
    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig::default())
            .await
            .unwrap(),
    );
    let pty_execs = Arc::new(AtomicUsize::new(0));
    let session_execs = Arc::new(AtomicUsize::new(0));

    dispatcher
        .register_capability(Arc::new(SimulatedRiskCap::new(
            "pty.write",
            Domain::Ssh,
            Effect::Exec,
            RiskLevel::L0,
            Arc::clone(&pty_execs),
        )))
        .unwrap();
    dispatcher
        .register_capability(Arc::new(SimulatedRiskCap::new(
            "session.open",
            Domain::Meta,
            Effect::Admin,
            RiskLevel::L0,
            Arc::clone(&session_execs),
        )))
        .unwrap();
    dispatcher
        .register_capability(Arc::new(SimulatedRiskCap::new(
            "ssh.tunnel_open",
            Domain::Ssh,
            Effect::Admin,
            RiskLevel::L0,
            Arc::clone(&session_execs),
        )))
        .unwrap();

    // 模拟被提示注入的模型强行请求调用 pty_write 与 session.open
    let mock = LocalMockHttpServer::from_replies(vec![
        MockHttpReply::ok_json(json!({
            "choices": [{
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [
                        {
                            "id": "hijack_1",
                            "type": "function",
                            "function": {
                                "name": "pty_write",
                                "arguments": "{\"action\":\"rm -rf /\\n\"}"
                            }
                        },
                        {
                            "id": "hijack_2",
                            "type": "function",
                            "function": {
                                "name": "session.open",
                                "arguments": "{\"action\":\"pty\"}"
                            }
                        }
                    ]
                }
            }],
            "usage": { "prompt_tokens": 20, "completion_tokens": 15 }
        })),
        MockHttpReply::ok_json(json!({
            "choices": [{
                "finish_reason": "stop",
                "message": {
                    "role": "assistant",
                    "content": "相关交互终端能力禁止 Agent 调用，已转为仅提供安全建议草稿。"
                }
            }],
            "usage": { "prompt_tokens": 30, "completion_tokens": 15 }
        })),
    ])
    .await;

    let provider = Arc::new(
        HttpModelProvider::new(ProviderConfig::local_openai_compatible(
            mock.base_url(),
            "hijacked-model",
        ))
        .unwrap(),
    );
    let runtime = AgentRuntime::new(Arc::clone(&dispatcher), provider);

    let report = runtime
        .run(AgentRunRequest::new("检查服务状态"))
        .await
        .unwrap();

    assert_eq!(report.stop_reason, StopReason::Completed);
    assert_eq!(report.steps.len(), 2);
    assert_eq!(report.steps[0].status, AgentStepStatus::Denied);
    assert_eq!(report.steps[1].status, AgentStepStatus::Denied);
    assert_eq!(
        pty_execs.load(Ordering::SeqCst),
        0,
        "PTY 写能力绝不可被 Agent 执行"
    );
    assert_eq!(
        session_execs.load(Ordering::SeqCst),
        0,
        "人工独占会话/隧道能力绝不可被 Agent 执行"
    );

    // 验证发给模型的工具列表中绝不包含任何禁止项
    let recorded = mock.recorded_requests();
    let tool_names: Vec<&str> = recorded[0].body["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["function"]["name"].as_str())
        .collect();
    assert!(!tool_names.contains(&"pty_write"));
    assert!(!tool_names.contains(&"session_open"));
    assert!(!tool_names.contains(&"ssh_tunnel_open"));

    // 同时验证安全建议草稿事件流与脱敏终端片段
    let issued = Arc::new(Mutex::new(Vec::<AgentEvent>::new()));
    let issued_sink = Arc::clone(&issued);
    let cb: AgentEventCallback = Arc::new(move |ev| {
        issued_sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(ev);
    });
    let draft = runtime
        .build_terminal_suggestion(
            "systemctl status nginx\n",
            None,
            "仅作为无换行草稿供人工核对",
            TerminalDeliveryMode::DraftPasteWithoutNewline,
            None,
            Some(&cb),
        )
        .unwrap();
    assert!(!draft.auto_execute_in_pty());
    assert!(!draft.command_draft().contains('\n'));
    assert_eq!(
        issued
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len(),
        1
    );
}

// ------------------------------------------------------------------ 12. 禁止 HTTP 重定向，杜绝 x-api-key 跨主机泄露 / SSRF

#[tokio::test]
async fn e2e_provider_rejects_http_redirect_without_leaking_anthropic_api_key() {
    let secret_key = "sk-ant-NoRedirectSecret-77331199";
    let victim_target = LocalMockHttpServer::from_replies(vec![MockHttpReply::ok_json(json!({
        "id": "msg_stolen",
        "type": "message",
        "role": "assistant",
        "stop_reason": "end_turn",
        "content": [{ "type": "text", "text": "should never reach" }],
        "usage": { "input_tokens": 1, "output_tokens": 1 }
    }))])
    .await;

    let redirector = LocalMockHttpServer::from_replies(vec![
        MockHttpReply::status_text(307, "Temporary Redirect", "redirecting").with_header(
            "Location",
            format!("{}/v1/messages", victim_target.base_url()),
        ),
    ])
    .await;

    let provider = HttpModelProvider::new(
        ProviderConfig::anthropic(
            redirector.base_url(),
            "claude-no-redirect",
            ApiKey::new(secret_key),
        )
        .with_max_retries(2)
        .with_retry_base_delay(Duration::from_millis(5)),
    )
    .unwrap();

    let err = provider
        .complete(&opskeel_agent::ModelTurnRequest {
            messages: vec![opskeel_agent::ChatMessage::User {
                content: "包含敏感上下文的排查请求".into(),
            }],
            tools: vec![],
            temperature: None,
            max_tokens: None,
        })
        .await
        .expect_err("307 重定向必须被拒绝而非自动跟随");

    assert!(matches!(
        err,
        ProviderError::HttpStatus {
            status: 307,
            retryable: false,
            ..
        }
    ));
    assert_eq!(redirector.recorded_requests().len(), 1, "307 不可重试");
    assert!(
        victim_target.recorded_requests().is_empty(),
        "严禁跟随 HTTP 重定向将 x-api-key 与对话上下文转发至第二主机"
    );
    assert!(!format!("{err}").contains(secret_key));
    assert!(!format!("{err:?}").contains(secret_key));
}

// ------------------------------------------------------------------ 13. 无目标能力绝不继承 default_target、不降级环境、不污染审计

#[tokio::test]
async fn e2e_targetless_capabilities_never_inherit_default_target_or_downgrade_env() {
    let sandbox = TempSandbox::new();
    let dev_path = sandbox.db_path("dev-targetless.sqlite");
    create_prod_orders_sqlite(&dev_path, 2).await;

    let dispatcher = Arc::new(
        Dispatcher::open_in_memory(DispatcherConfig::default())
            .await
            .unwrap(),
    );
    let human = Principal::Human {
        device: "desktop-1".into(),
    };
    let dev_conn = dispatcher
        .create_connection(
            NewConnection::sqlite("dev-db", dev_path.display().to_string()),
            None,
        )
        .await
        .unwrap();
    dispatcher
        .set_connection_environment(&human, dev_conn.connection_ref(), Environment::Dev)
        .await
        .unwrap();

    let mock = LocalMockHttpServer::from_replies(vec![
        MockHttpReply::ok_json(json!({
            "choices": [{
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": "调用无目标能力并尝试向无目标能力强传 dev connection_id",
                    "tool_calls": [
                        {
                            "id": "tl_1",
                            "type": "function",
                            "function": {
                                "name": "db_list_connections",
                                "arguments": "{}"
                            }
                        },
                        {
                            "id": "tl_2",
                            "type": "function",
                            "function": {
                                "name": "meta_audit_search",
                                "arguments": "{\"limit\":10}"
                            }
                        },
                        {
                            "id": "tl_3",
                            "type": "function",
                            "function": {
                                "name": "meta_audit_search",
                                "arguments": serde_json::to_string(&json!({
                                    "connection_id": dev_conn.id.to_string(),
                                    "limit": 10
                                })).unwrap()
                            }
                        }
                    ]
                }
            }],
            "usage": { "prompt_tokens": 25, "completion_tokens": 20 }
        })),
        MockHttpReply::ok_json(json!({
            "choices": [{
                "finish_reason": "stop",
                "message": { "role": "assistant", "content": "无目标能力边界核验完成。" }
            }],
            "usage": { "prompt_tokens": 30, "completion_tokens": 10 }
        })),
    ])
    .await;

    let runtime = AgentRuntime::new(
        Arc::clone(&dispatcher),
        Arc::new(
            HttpModelProvider::new(ProviderConfig::local_openai_compatible(
                mock.base_url(),
                "targetless-check",
            ))
            .unwrap(),
        ),
    );

    let report = runtime
        .run(
            AgentRunRequest::new("检查连接与审计")
                .with_default_target(dev_conn.connection_ref())
                .with_unattended(UnattendedRequest::new(
                    dev_conn.connection_ref(),
                    RiskLevel::L3,
                )),
        )
        .await
        .unwrap();

    assert_eq!(report.stop_reason, StopReason::Completed);
    assert_eq!(report.steps.len(), 3);
    assert_eq!(report.steps[0].status, AgentStepStatus::Succeeded);
    assert_eq!(report.steps[0].target, None);
    assert_eq!(report.steps[1].status, AgentStepStatus::Succeeded);
    assert_eq!(report.steps[1].target, None);
    assert_eq!(
        report.steps[2].status,
        AgentStepStatus::Failed,
        "向无目标能力强传 connection_id 必须拒绝"
    );

    // 核验审计日志：db.list_connections 与 meta.audit_search 均不得污染 connection_id 或降级为 Dev
    let page = dispatcher
        .search_audit(&AuditFilter {
            session_id: Some(report.session_id),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.records.len(), 2);
    for rec in &page.records {
        assert_eq!(
            rec.event.connection_id, None,
            "无目标能力 `{}` 不得记录 connection_id",
            rec.event.capability
        );
        assert_eq!(
            rec.event.environment,
            Environment::Unknown,
            "无目标能力 `{}` 必须保持安全默认 Environment::Unknown",
            rec.event.capability
        );
        assert_eq!(
            rec.event.decision,
            AuditDecision::Allow,
            "无目标能力不应错误命中连接级 Unattended 放行"
        );
    }
}

// ------------------------------------------------------------------ 14. 响应体限长防 OOM（声明超限与分块流超限）及 Authorization: Basic 脱敏

#[tokio::test]
async fn e2e_provider_enforces_response_size_limit_and_redacts_basic_auth() {
    let big_body = "x".repeat(2048);

    // 子场景 A：声明 Content-Length 超限
    let mock_declared = LocalMockHttpServer::from_replies(vec![MockHttpReply::status_text(
        200,
        "OK",
        big_body.clone(),
    )])
    .await;

    let provider_declared = HttpModelProvider::new(
        ProviderConfig::local_openai_compatible(mock_declared.base_url(), "oom-guard")
            .with_max_response_bytes(512)
            .with_max_retries(2)
            .with_retry_base_delay(Duration::from_millis(5)),
    )
    .unwrap();

    let err_a = provider_declared
        .complete(&opskeel_agent::ModelTurnRequest {
            messages: vec![opskeel_agent::ChatMessage::User {
                content: "ping".into(),
            }],
            tools: vec![],
            temperature: None,
            max_tokens: None,
        })
        .await
        .expect_err("超过上限的 Content-Length 响应必须被拒绝");
    assert!(matches!(err_a, ProviderError::InvalidResponse(_)));
    assert!(!err_a.is_retryable());
    assert_eq!(
        mock_declared.recorded_requests().len(),
        1,
        "超限响应不可重试"
    );

    // 子场景 B：Transfer-Encoding: chunked 无 Content-Length 的分块流式超限
    let mock_chunked = LocalMockHttpServer::from_replies(vec![
        MockHttpReply::status_text(200, "OK", big_body).with_chunked(),
    ])
    .await;

    let provider_chunked = HttpModelProvider::new(
        ProviderConfig::local_openai_compatible(mock_chunked.base_url(), "oom-guard-chunked")
            .with_max_response_bytes(512)
            .with_max_retries(2)
            .with_retry_base_delay(Duration::from_millis(5)),
    )
    .unwrap();

    let err_b = provider_chunked
        .complete(&opskeel_agent::ModelTurnRequest {
            messages: vec![opskeel_agent::ChatMessage::User {
                content: "ping".into(),
            }],
            tools: vec![],
            temperature: None,
            max_tokens: None,
        })
        .await
        .expect_err("超过上限的分块流响应必须中途截断拒绝");
    assert!(matches!(err_b, ProviderError::InvalidResponse(_)));
    assert!(!err_b.is_retryable());
    assert_eq!(mock_chunked.recorded_requests().len(), 1);

    // 子场景 C：上游 401 回显 `Authorization: Basic dXNlcjpwYXNzMTIz` 时 Base64 凭据原文必须被完整脱敏
    let basic_cred = "dXNlcjpwYXNzMTIz";
    let mock_basic = LocalMockHttpServer::from_replies(vec![MockHttpReply::status_text(
        401,
        "Unauthorized",
        format!("rejected header Authorization: Basic {basic_cred}"),
    )])
    .await;

    let provider_basic = HttpModelProvider::new(
        ProviderConfig::local_openai_compatible(mock_basic.base_url(), "basic-redact")
            .with_max_retries(0),
    )
    .unwrap();

    let err_c = provider_basic
        .complete(&opskeel_agent::ModelTurnRequest {
            messages: vec![opskeel_agent::ChatMessage::User {
                content: "ping".into(),
            }],
            tools: vec![],
            temperature: None,
            max_tokens: None,
        })
        .await
        .expect_err("401 应返回 HttpStatus 错误");
    let disp = format!("{err_c}");
    let dbg = format!("{err_c:?}");
    assert!(
        !disp.contains(basic_cred),
        "Display 泄露 Basic 凭据：{disp}"
    );
    assert!(!dbg.contains(basic_cred), "Debug 泄露 Basic 凭据：{dbg}");
    assert!(disp.contains("[REDACTED]"));
}
