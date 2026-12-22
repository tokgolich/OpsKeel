//! `opskeel-app` 桌面适配层端到端集成测试。
//!
//! 严格遵守 `AGENTS.md` §3.4：仅使用临时目录内的本地 SQLite 沙箱与本地虚拟配置，
//! 严禁连接真实生产环境或使用真实凭据。

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use opskeel_agent::{ProviderProtocol, TerminalDeliveryMode};
use opskeel_core::{
    ConnectionRef, Environment, InvokeRequest, OutputBody, Principal, RiskLevel, Uuid,
};
use opskeel_dispatch::{
    Anchor, AuditDecision, CAP_DB_EDIT_ROWS, CAP_DB_EXPLAIN, CAP_DB_EXPORT, CAP_DB_IMPORT,
    CAP_DB_QUERY, CAP_DB_SCHEMA, ConnectionKind, DbSessionMode, DispatchError, DispatcherConfig,
    EnvironmentRule, EnvironmentRuleMatcher, LegacyImportFormat, LegacyImportSelection, SecretKind,
    SessionIntegrity,
};
use serde_json::json;
use sqlx::{Connection, SqliteConnection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::backend::{ApprovalEventSink, DesktopBackend, DesktopEventSinks};
use crate::dto::{
    AgentRunEventDto, AgentRunFinishedDto, AgentRunStatusDto, ApprovalChangedEvent,
    ApprovalDecisionInput, AuditAnchorVerifyDto, AuditChainStatusDto, AuditSearchInput,
    BatchSetEnvironmentInput, BuildTerminalSuggestionInput, CreateConnectionInput,
    DbSessionExecuteInput, DbSessionPreviewInput, DbSessionQueryInput, DbSessionSavepointInput,
    DeleteConnectionSecretInput, EnvironmentUpdateEntry, ExportAuditAnchorInput,
    GrantMcpCapabilityInput, GrantMcpReadOnlyInput, ImportLegacyConnectionsInput,
    ImportSshEntriesInput, InvokeCapabilityInput, ListMcpGrantsInput, OpenDbSessionInput,
    OpenPtySessionInput, PreviewEnvironmentChangesInput, PreviewLegacyImportInput,
    ResolveApprovalInput, SaveModelProviderInput, SetConnectionEnvironmentInput,
    SetConnectionSecretInput, SshConfigPreviewInput, StartAgentRunInput, UpdateConnectionInput,
    VerifyAuditAnchorInput,
};
use crate::error::AUDIT_WRITE_FAILED_MESSAGE;

struct TempSandbox {
    dir: PathBuf,
}

impl TempSandbox {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("opskeel-app-t025-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("创建临时沙箱目录失败");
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

async fn seed_orders_sqlite(path: &Path, order_count: usize) {
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let mut conn = SqliteConnection::connect(&url)
        .await
        .expect("创建本地沙箱 SQLite 失败");

    sqlx::query(
        "CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            email TEXT NOT NULL
        )",
    )
    .execute(&mut conn)
    .await
    .expect("创建 users 表失败");

    sqlx::query(
        "INSERT INTO users (id, username, password, email) VALUES
            (1, 'alice', 'PlainSecretPass_Alice!42', 'alice@sandbox.local'),
            (2, 'bob', 'PlainSecretPass_Bob!99', 'bob@sandbox.local')",
    )
    .execute(&mut conn)
    .await
    .expect("插入 users 样本失败");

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
    .expect("创建 orders 表失败");

    for i in 1..=order_count {
        sqlx::query("INSERT INTO orders (id, user_id, amount, status) VALUES (?, ?, ?, ?)")
            .bind(i as i64)
            .bind(((i - 1) % 2 + 1) as i64)
            .bind((i * 10) as i64)
            .bind("paid")
            .execute(&mut conn)
            .await
            .expect("插入 orders 样本失败");
    }

    conn.close().await.expect("关闭沙箱 SQLite 连接失败");
}

async fn wait_for_pending_approval(
    backend: &DesktopBackend,
    timeout: Duration,
) -> crate::dto::ApprovalSummaryDto {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let snapshot = backend.list_pending_approvals();
        if let Some(first) = snapshot.items.into_iter().next() {
            return first;
        }
        assert!(tokio::time::Instant::now() < deadline, "等待待审批卡片超时");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

#[test]
fn depends_only_on_allowed_desktop_host_crates() {
    assert_eq!(
        crate::internal_crates(),
        [
            "opskeel-core",
            "opskeel-dispatch",
            "opskeel-agent",
            "opskeel-mcp"
        ]
    );
}

#[test]
fn invoke_capability_input_forbids_frontend_environment_field() {
    let tampered = json!({
        "capabilityId": "db.query",
        "targetId": Uuid::now_v7().to_string(),
        "params": { "sql": "SELECT 1" },
        "environment": "dev"
    });
    let parsed: Result<InvokeCapabilityInput, _> = serde_json::from_value(tampered);
    assert!(
        parsed.is_err(),
        "InvokeCapabilityInput 必须拒绝前端传入 environment 字段"
    );

    let create_tampered = json!({
        "name": "fake-dev",
        "kind": "sqlite",
        "filePath": "/tmp/a.sqlite",
        "environment": "dev"
    });
    let create_parsed: Result<CreateConnectionInput, _> = serde_json::from_value(create_tampered);
    assert!(
        create_parsed.is_err(),
        "CreateConnectionInput 必须拒绝前端直接指定 environment 字段"
    );
}

/// 场景 C4 + B1 完整闭环：本地 SQLite 生产标记沙箱 -> 凭据零泄露 -> 只读查库/表结构/EXPLAIN ->
/// 外部 MCP 只读查库（脱敏与限行）-> 人工有界写进入审批并带只读估算预览 -> 拒绝后数据未变 ->
/// `meta.audit_search` 按 `invocation_id` 完整可查且哈希链完好。
#[tokio::test]
async fn e2e_c4_prod_sandbox_readonly_mcp_approval_deny_audit_and_zero_secret_leak() {
    let sandbox = TempSandbox::new();
    let sample_db = sandbox.path("prod-orders.sqlite");
    seed_orders_sqlite(&sample_db, 260).await;

    let vault_db = sandbox.path("vault.sqlite");
    let audit_db = sandbox.path("audit.sqlite");
    let events: Arc<Mutex<Vec<ApprovalChangedEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_clone = Arc::clone(&events);
    let sink: ApprovalEventSink = Arc::new(move |ev| {
        events_clone.lock().unwrap().push(ev);
    });

    let backend = Arc::new(
        DesktopBackend::open_with_memory_secrets(
            &vault_db,
            &audit_db,
            "desktop-c4-test",
            DispatcherConfig::default(),
            Some(sink),
        )
        .await
        .expect("初始化 DesktopBackend 失败"),
    );

    let status = backend.runtime_status();
    assert!(status.desktop_approver_online, "启动后桌面审批应在线");
    assert_eq!(status.pending_approval_count, 0);
    assert!(status.capabilities.iter().any(|c| c.id == CAP_DB_QUERY));
    assert!(status.capabilities.iter().any(|c| c.id == CAP_DB_SCHEMA));
    assert!(status.capabilities.iter().any(|c| c.id == CAP_DB_EXPLAIN));

    // 1. 创建本地 SQLite 沙箱连接：新建固定为 Unknown（未标注 · 按生产处理）
    let created = backend
        .create_connection(CreateConnectionInput {
            name: "prod-orders-sandbox".to_owned(),
            kind: ConnectionKind::Sqlite,
            host: None,
            port: None,
            database: None,
            username: None,
            file_path: Some(sample_db.to_string_lossy().into_owned()),
            ssh_options: None,
            password: None,
        })
        .await
        .expect("创建 SQLite 沙箱连接失败");
    assert_eq!(created.environment, Environment::Unknown);
    assert_eq!(created.effective_environment, Environment::Prod);
    assert!(!created.has_secret);

    // 2. 验证凭据安全写入与零明文泄露（用带哨兵值的网络连接校验）
    let secret_sentinel = "OPSKEEL_SENTINEL_SECRET_NEVER_LEAK_98765!";
    let net_conn = backend
        .create_connection(CreateConnectionInput {
            name: "sandbox-pg-meta".to_owned(),
            kind: ConnectionKind::Postgres,
            host: Some("127.0.0.1".to_owned()),
            port: Some(5432),
            database: Some("sandbox".to_owned()),
            username: Some("readonly_user".to_owned()),
            file_path: None,
            ssh_options: None,
            password: Some(secret_sentinel.to_owned()),
        })
        .await
        .expect("创建网络元数据连接失败");
    assert!(net_conn.has_secret);

    let updated_secret = backend
        .set_connection_secret(SetConnectionSecretInput {
            connection_id: net_conn.connection_ref.clone(),
            kind: SecretKind::Token,
            secret: format!("{secret_sentinel}-token"),
        })
        .await
        .expect("写入额外凭据槽位失败");
    assert!(updated_secret.has_secret);

    let listed_json = serde_json::to_string(&backend.list_connections().await.unwrap()).unwrap();
    assert!(
        !listed_json.contains(secret_sentinel),
        "连接列表严禁泄露任何明文凭据"
    );

    // 测试更新非敏感元数据和清理凭据槽位
    let renamed = backend
        .update_connection(UpdateConnectionInput {
            connection_id: net_conn.connection_ref.clone(),
            name: Some("sandbox-pg-renamed".to_owned()),
            host: None,
            port: None,
            database: None,
            username: None,
            file_path: None,
            ssh_options: None,
        })
        .await
        .expect("更新非敏感元数据失败");
    assert_eq!(renamed.name, "sandbox-pg-renamed");
    let _ = backend
        .delete_connection_secret(DeleteConnectionSecretInput {
            connection_id: net_conn.connection_ref.clone(),
            kind: SecretKind::Token,
        })
        .await
        .expect("删除凭据槽位失败");

    // 3. 人工预演并显式标注 SQLite 沙箱为 Prod（遵循 ADR-001 §2.2）
    let plan = backend
        .preview_environment_changes(PreviewEnvironmentChangesInput {
            updates: vec![EnvironmentUpdateEntry {
                connection_id: created.connection_ref.clone(),
                target: Environment::Prod,
            }],
        })
        .await
        .expect("预演环境变更失败");
    assert_eq!(plan.changed_count, 1);
    assert_eq!(plan.prod_downgrade_count, 0);

    let env_change = backend
        .set_connection_environment(SetConnectionEnvironmentInput {
            connection_id: created.connection_ref.clone(),
            target: Environment::Prod,
        })
        .await
        .expect("修改环境标签为 Prod 失败");
    assert!(env_change.changed);
    assert_eq!(env_change.to, Environment::Prod);

    // 4. 桌面端人工读取表结构、执行只读 SQL 查询与 EXPLAIN
    let schema_res = backend
        .invoke_capability(InvokeCapabilityInput {
            capability_id: CAP_DB_SCHEMA.to_owned(),
            target_id: Some(created.connection_ref.clone()),
            params: json!({}),
            timeout_ms: None,
        })
        .await
        .expect("db.schema 应成功返回沙箱结构");
    let schema_json = serde_json::to_string(&schema_res.output).unwrap();
    assert!(schema_json.contains("orders"));
    assert!(schema_json.contains("users"));

    let query_res = backend
        .invoke_capability(InvokeCapabilityInput {
            capability_id: CAP_DB_QUERY.to_owned(),
            target_id: Some(created.connection_ref.clone()),
            params: json!({
                "sql": "SELECT id, user_id, amount, status FROM orders ORDER BY id LIMIT 5"
            }),
            timeout_ms: Some(5_000),
        })
        .await
        .expect("桌面端人工只读查库应直接放行");
    assert_eq!(query_res.decision, AuditDecision::Allow);
    assert_eq!(query_res.risk_level, RiskLevel::L0);
    match &query_res.output.body {
        OutputBody::Table { columns, rows, .. } => {
            assert_eq!(columns, &["id", "user_id", "amount", "status"]);
            assert_eq!(rows.len(), 5);
            assert_eq!(rows[0][2], json!(10));
        }
        other => panic!("期望 Table 输出，实际：{other:?}"),
    }

    let explain_res = backend
        .invoke_capability(InvokeCapabilityInput {
            capability_id: CAP_DB_EXPLAIN.to_owned(),
            target_id: Some(created.connection_ref.clone()),
            params: json!({
                "sql": "SELECT id, amount FROM orders WHERE id = 1"
            }),
            timeout_ms: Some(5_000),
        })
        .await
        .expect("db.explain 应成功返回只读执行计划");
    match &explain_res.output.body {
        OutputBody::Text { text, .. } => {
            assert!(text.contains("EXPLAIN"));
        }
        other => panic!("期望 Text 输出，实际：{other:?}"),
    }

    // 5. 颁发单连接只读 MCP 授权，验证外部只读 Agent 查库脱敏、限量且主体区分清晰
    let mcp_grant = backend
        .grant_mcp_read_only(GrantMcpReadOnlyInput {
            client: "claude-code".to_owned(),
            connection_id: Some(created.connection_ref.clone()),
            expires_in_minutes: Some(60),
            note: Some("C4 场景只读验收".to_owned()),
        })
        .await
        .expect("创建只读 MCP 授权失败");
    assert!(mcp_grant.active);
    assert!(!mcp_grant.includes_non_read);

    let conn_ref = ConnectionRef::new(Uuid::parse_str(&created.connection_ref).unwrap());
    let mcp_principal = Principal::McpClient {
        client: "claude-code".to_owned(),
        grant: mcp_grant.id,
    };

    // 5a. MCP L0 有界查询 users（含 password 列）-> 直接放行且必须脱敏
    let mcp_users = backend
        .dispatcher()
        .invoke(
            CAP_DB_QUERY,
            json!({ "sql": "SELECT id, username, password FROM users ORDER BY id LIMIT 2" }),
            InvokeRequest {
                principal: mcp_principal.clone(),
                target: Some(conn_ref),
                parent: None,
                timeout: Duration::from_secs(10),
            },
        )
        .await
        .expect("MCP 有界只读查询应放行");
    let mcp_users_json = serde_json::to_string(&mcp_users.output).unwrap();
    assert!(
        !mcp_users_json.contains("PlainSecretPass_Alice!42"),
        "发给外部 MCP Agent 的 password 列必须脱敏"
    );

    // 5b. MCP 无 LIMIT 全表扫描 orders（L1 on Prod -> 需桌面端审批 -> 批准后返回截断结果）
    let backend_for_mcp = Arc::clone(&backend);
    let mcp_scan_task = tokio::spawn(async move {
        backend_for_mcp
            .dispatcher()
            .invoke(
                CAP_DB_QUERY,
                json!({ "sql": "SELECT * FROM orders" }),
                InvokeRequest {
                    principal: mcp_principal,
                    target: Some(conn_ref),
                    parent: None,
                    timeout: Duration::from_secs(10),
                },
            )
            .await
    });
    let mcp_card = wait_for_pending_approval(&backend, Duration::from_secs(3)).await;
    assert_eq!(mcp_card.principal_kind, "mcp_client");
    assert_eq!(mcp_card.risk_level, RiskLevel::L1);
    backend
        .resolve_approval(ResolveApprovalInput {
            invocation_id: mcp_card.invocation_id.clone(),
            decision: ApprovalDecisionInput::Approve,
            params_hash: Some(mcp_card.params_hash.clone()),
            confirmed_connection_name: None,
            reason: None,
        })
        .expect("批准 MCP L1 全表扫描失败");
    let mcp_scan_res = mcp_scan_task
        .await
        .unwrap()
        .expect("MCP 批准后查询应返回脱敏截断结果");
    assert!(mcp_scan_res.truncated, "超过默认 200 行应标记截断");

    // 6. 桌面端人工发起有界写语句 UPDATE orders -> 进审批并展示只读 EXPLAIN 估算预览 -> 拒绝 -> 数据未变
    let backend_for_write = Arc::clone(&backend);
    let conn_id_for_write = created.connection_ref.clone();
    let write_task = tokio::spawn(async move {
        backend_for_write
            .invoke_capability(InvokeCapabilityInput {
                capability_id: CAP_DB_QUERY.to_owned(),
                target_id: Some(conn_id_for_write),
                params: json!({
                    "sql": "UPDATE orders SET amount = 9999 WHERE id = 1"
                }),
                timeout_ms: Some(10_000),
            })
            .await
    });

    let write_summary = wait_for_pending_approval(&backend, Duration::from_secs(3)).await;
    assert_eq!(write_summary.principal_kind, "human");
    assert_eq!(write_summary.risk_level, RiskLevel::L2);
    assert!(write_summary.remaining_ms > 0);
    assert!(
        write_summary.has_preview,
        "有界 UPDATE 应附带只读 EXPLAIN 预览"
    );
    // 列表摘要 JSON 绝不含 exactPayload
    let summary_json = serde_json::to_string(&write_summary).unwrap();
    assert!(!summary_json.contains("exactPayload"));

    // 详情页获取完整原文与预览
    let write_detail = backend
        .get_approval_detail(&write_summary.invocation_id)
        .expect("获取待审批详情失败");
    assert_eq!(
        write_detail.exact_payload,
        "UPDATE orders SET amount = 9999 WHERE id = 1"
    );
    assert!(write_detail.preview.is_some());

    // 人工拒绝并说明原因
    let resolved = backend
        .resolve_approval(ResolveApprovalInput {
            invocation_id: write_summary.invocation_id.clone(),
            decision: ApprovalDecisionInput::DenyWithReason,
            params_hash: None,
            confirmed_connection_name: None,
            reason: Some("生产环境演示拒绝写库".to_owned()),
        })
        .expect("提交拒绝决定失败");
    assert_eq!(resolved.decision, ApprovalDecisionInput::DenyWithReason);

    let write_err = write_task
        .await
        .unwrap()
        .expect_err("拒绝后写调用必须返回错误");
    assert_eq!(write_err.code, "APPROVAL_DENIED");
    assert!(!write_err.audit_blocked);

    // 核验数据库数据未发生任何变更
    let recheck = backend
        .invoke_capability(InvokeCapabilityInput {
            capability_id: CAP_DB_QUERY.to_owned(),
            target_id: Some(created.connection_ref.clone()),
            params: json!({ "sql": "SELECT amount FROM orders WHERE id = 1" }),
            timeout_ms: Some(5_000),
        })
        .await
        .expect("复查数据失败");
    match recheck.output.body {
        OutputBody::Table { rows, .. } => assert_eq!(rows[0][0], json!(10), "拒绝后数据不得变化"),
        other => panic!("期望 Table 输出，实际：{other:?}"),
    }

    // 7. 经 meta.audit_search 检索审计：验证可按 invocation_id 完整追溯，主体区分清晰，且哈希链完整
    let audit_page = backend
        .search_audit(AuditSearchInput {
            limit: Some(100),
            ..Default::default()
        })
        .await
        .expect("经 meta.audit_search 检索审计失败");
    let audit_json = serde_json::to_string(&audit_page).unwrap();
    assert!(
        !audit_json.contains(secret_sentinel),
        "审计检索结果严禁出现明文凭据"
    );

    let human_query_audit = audit_page
        .records
        .iter()
        .find(|r| r.invocation_id.to_string() == query_res.invocation_id)
        .expect("应按 invocation_id 找到人工只读查询审计记录");
    assert_eq!(human_query_audit.principal_kind, "human");
    assert_eq!(human_query_audit.decision, AuditDecision::Allow);

    let mcp_query_audit = audit_page
        .records
        .iter()
        .find(|r| r.invocation_id == mcp_users.invocation_id)
        .expect("应按 invocation_id 找到 MCP 查询审计记录");
    assert_eq!(mcp_query_audit.principal_kind, "mcp_client");
    assert_eq!(mcp_query_audit.grant_id, Some(mcp_grant.id));

    let denied_write_audit = audit_page
        .records
        .iter()
        .find(|r| r.invocation_id.to_string() == write_summary.invocation_id)
        .expect("应按 invocation_id 找到被拒绝的写操作审计记录");
    assert_eq!(denied_write_audit.decision, AuditDecision::Denied);
    assert_eq!(
        denied_write_audit.approver.as_deref(),
        Some("human:desktop-c4-test")
    );

    let chain = backend.verify_audit_chain().await.expect("链校验不应报错");
    assert!(
        matches!(chain, AuditChainStatusDto::Intact { rows, .. } if rows >= 7),
        "审计哈希链应完整，实际：{chain:?}"
    );
    assert!(!events.lock().unwrap().is_empty(), "应触发轻量审批变更通知");

    backend.shutdown().await;
    assert!(
        !backend.runtime_status().desktop_approver_online,
        "退出清理后桌面审批句柄应立即离线"
    );
}

/// 场景 C1：生产 L3 连接名输错拦阻、参数哈希不匹配拦阻、重复审批拦阻、生产 L4 直接硬拒绝。
#[tokio::test]
async fn e2e_c1_prod_l3_name_guard_hash_guard_and_l4_hard_deny() {
    let sandbox = TempSandbox::new();
    let sample_db = sandbox.path("prod-c1.sqlite");
    seed_orders_sqlite(&sample_db, 5).await;

    let backend = Arc::new(
        DesktopBackend::open_in_memory("desktop-c1", DispatcherConfig::default(), None)
            .await
            .expect("初始化内存后端失败"),
    );

    let conn = backend
        .create_connection(CreateConnectionInput {
            name: "prod-billing-db".to_owned(),
            kind: ConnectionKind::Sqlite,
            host: None,
            port: None,
            database: None,
            username: None,
            file_path: Some(sample_db.to_string_lossy().into_owned()),
            ssh_options: None,
            password: None,
        })
        .await
        .unwrap();
    backend
        .set_connection_environment(SetConnectionEnvironmentInput {
            connection_id: conn.connection_ref.clone(),
            target: Environment::Prod,
        })
        .await
        .unwrap();

    // 1. 生产 L4（DROP TABLE）直接拒绝，绝不进入审批队列
    let drop_err = backend
        .invoke_capability(InvokeCapabilityInput {
            capability_id: CAP_DB_QUERY.to_owned(),
            target_id: Some(conn.connection_ref.clone()),
            params: json!({ "sql": "DROP TABLE orders" }),
            timeout_ms: Some(5_000),
        })
        .await
        .expect_err("生产环境 L4 DROP TABLE 必须硬拒绝");
    assert_eq!(drop_err.code, "POLICY_DENIED");
    assert_eq!(backend.list_pending_approvals().items.len(), 0);

    // 2. 生产 L3（无 WHERE 的 UPDATE）进入审批并要求手输连接名
    let backend_bg = Arc::clone(&backend);
    let conn_id = conn.connection_ref.clone();
    let l3_task = tokio::spawn(async move {
        backend_bg
            .invoke_capability(InvokeCapabilityInput {
                capability_id: CAP_DB_QUERY.to_owned(),
                target_id: Some(conn_id),
                params: json!({ "sql": "UPDATE orders SET status = 'cancelled'" }),
                timeout_ms: Some(10_000),
            })
            .await
    });

    let card = wait_for_pending_approval(&backend, Duration::from_secs(3)).await;
    assert_eq!(card.risk_level, RiskLevel::L3);
    assert!(card.requires_connection_name, "生产 L3 必须要求手输连接名");

    // 2a. 输错连接名 -> CONNECTION_NAME_MISMATCH，请求保持待审不批准
    let wrong_name_err = backend
        .resolve_approval(ResolveApprovalInput {
            invocation_id: card.invocation_id.clone(),
            decision: ApprovalDecisionInput::Approve,
            params_hash: Some(card.params_hash.clone()),
            confirmed_connection_name: Some("wrong-db-name".to_owned()),
            reason: None,
        })
        .expect_err("输错连接名必须被拦阻");
    assert_eq!(wrong_name_err.code, "CONNECTION_NAME_MISMATCH");

    // 2b. 哈希不匹配 -> PARAMS_HASH_MISMATCH
    let bad_hash = "0".repeat(64);
    let hash_err = backend
        .resolve_approval(ResolveApprovalInput {
            invocation_id: card.invocation_id.clone(),
            decision: ApprovalDecisionInput::Approve,
            params_hash: Some(bad_hash),
            confirmed_connection_name: Some("prod-billing-db".to_owned()),
            reason: None,
        })
        .expect_err("哈希不匹配必须被拦阻");
    assert_eq!(hash_err.code, "PARAMS_HASH_MISMATCH");

    // 2c. 正常拒绝 -> 成功，再次处理返回 APPROVAL_ALREADY_RESOLVED
    backend
        .resolve_approval(ResolveApprovalInput {
            invocation_id: card.invocation_id.clone(),
            decision: ApprovalDecisionInput::Deny,
            params_hash: None,
            confirmed_connection_name: None,
            reason: None,
        })
        .expect("拒绝 L3 请求应成功");

    let dup_err = backend
        .resolve_approval(ResolveApprovalInput {
            invocation_id: card.invocation_id.clone(),
            decision: ApprovalDecisionInput::Deny,
            params_hash: None,
            confirmed_connection_name: None,
            reason: None,
        })
        .expect_err("重复审批/拒绝必须被拦截");
    assert_eq!(dup_err.code, "APPROVAL_ALREADY_RESOLVED");

    let l3_res = l3_task.await.unwrap().expect_err("被拒请求应返回错误");
    assert_eq!(l3_res.code, "APPROVAL_DENIED");
    assert_eq!(backend.list_resolved_approvals().len(), 1);

    backend.shutdown().await;
}

/// 场景 C2：审计写入失败硬阻断结果返回 + 审计链篡改可被 `verify_audit_chain` 真实识别。
#[tokio::test]
async fn e2e_c2_audit_write_failure_hard_blocks_and_tamper_breaks_chain() {
    let sandbox = TempSandbox::new();
    let sample_db = sandbox.path("c2-data.sqlite");
    seed_orders_sqlite(&sample_db, 3).await;

    let vault_db = sandbox.path("c2-vault.sqlite");
    let audit_db = sandbox.path("c2-audit.sqlite");

    let backend = DesktopBackend::open_with_memory_secrets(
        &vault_db,
        &audit_db,
        "desktop-c2",
        DispatcherConfig::default(),
        None,
    )
    .await
    .unwrap();

    let conn = backend
        .create_connection(CreateConnectionInput {
            name: "c2-sqlite".to_owned(),
            kind: ConnectionKind::Sqlite,
            host: None,
            port: None,
            database: None,
            username: None,
            file_path: Some(sample_db.to_string_lossy().into_owned()),
            ssh_options: None,
            password: None,
        })
        .await
        .unwrap();

    // 先跑一次正常只读查库，确认基线写审计成功
    let ok = backend
        .invoke_capability(InvokeCapabilityInput {
            capability_id: CAP_DB_QUERY.to_owned(),
            target_id: Some(conn.connection_ref.clone()),
            params: json!({ "sql": "SELECT id FROM orders LIMIT 1" }),
            timeout_ms: Some(5_000),
        })
        .await
        .expect("基线查库应成功");
    assert_eq!(ok.audit_seq, 1);

    // 注入可控审计写入故障（模拟磁盘满/只读故障）
    let audit_url = format!("sqlite://{}", audit_db.display());
    {
        let mut raw = SqliteConnection::connect(&audit_url).await.unwrap();
        sqlx::query(
            "CREATE TRIGGER test_fail_audit_insert
             BEFORE INSERT ON audit_events
             BEGIN
                 SELECT RAISE(ABORT, 'simulated audit disk full');
             END",
        )
        .execute(&mut raw)
        .await
        .unwrap();
        raw.close().await.unwrap();
    }

    // 即使只读查询本身可执行成功，审计写失败必须硬阻断结果返回并返回标准全局阻断错误
    let blocked = backend
        .invoke_capability(InvokeCapabilityInput {
            capability_id: CAP_DB_QUERY.to_owned(),
            target_id: Some(conn.connection_ref.clone()),
            params: json!({ "sql": "SELECT id FROM orders LIMIT 1" }),
            timeout_ms: Some(5_000),
        })
        .await
        .expect_err("审计写失败必须阻断结果返回");
    assert_eq!(blocked.code, "AUDIT_WRITE_FAILED");
    assert!(blocked.audit_blocked);
    assert!(!blocked.retryable);
    assert_eq!(blocked.message, AUDIT_WRITE_FAILED_MESSAGE);

    // 移除故障触发器后恢复正常，且链依然完整
    {
        let mut raw = SqliteConnection::connect(&audit_url).await.unwrap();
        sqlx::query("DROP TRIGGER test_fail_audit_insert")
            .execute(&mut raw)
            .await
            .unwrap();
        raw.close().await.unwrap();
    }
    let recovered = backend
        .invoke_capability(InvokeCapabilityInput {
            capability_id: CAP_DB_QUERY.to_owned(),
            target_id: Some(conn.connection_ref.clone()),
            params: json!({ "sql": "SELECT id FROM orders LIMIT 1" }),
            timeout_ms: Some(5_000),
        })
        .await
        .expect("故障恢复后应正常执行");
    assert_eq!(recovered.audit_seq, 2);
    assert!(matches!(
        backend.verify_audit_chain().await.unwrap(),
        AuditChainStatusDto::Intact { rows: 2, .. }
    ));

    // 篡改审计表内容，确认 verify_audit_chain 报告 Broken 而绝不假报完整
    {
        let mut raw = SqliteConnection::connect(&audit_url).await.unwrap();
        sqlx::query("DROP TRIGGER IF EXISTS audit_events_reject_update")
            .execute(&mut raw)
            .await
            .unwrap();
        sqlx::query("UPDATE audit_events SET payload_redacted = 'tampered' WHERE seq = 1")
            .execute(&mut raw)
            .await
            .unwrap();
        raw.close().await.unwrap();
    }
    let broken = backend.verify_audit_chain().await.unwrap();
    assert!(
        matches!(broken, AuditChainStatusDto::Broken { seq: 1, .. }),
        "篡改后必须报告 Broken，实际：{broken:?}"
    );

    backend.shutdown().await;
}

/// 场景 C3：MCP 一键撤权即时生效、`~/.ssh/config` 只读导入预览与批量环境标注。
#[tokio::test]
async fn e2e_c3_mcp_instant_revoke_ssh_import_and_batch_env_change() {
    let sandbox = TempSandbox::new();
    let sample_db = sandbox.path("c3-data.sqlite");
    seed_orders_sqlite(&sample_db, 2).await;

    let backend = DesktopBackend::open_in_memory("desktop-c3", DispatcherConfig::default(), None)
        .await
        .unwrap();

    let conn = backend
        .create_connection(CreateConnectionInput {
            name: "c3-sqlite".to_owned(),
            kind: ConnectionKind::Sqlite,
            host: None,
            port: None,
            database: None,
            username: None,
            file_path: Some(sample_db.to_string_lossy().into_owned()),
            ssh_options: None,
            password: None,
        })
        .await
        .unwrap();

    // 1. 颁发 MCP 只读授权 -> 可用 -> 一键撤销 -> 下一次调用即刻拒绝
    let grant = backend
        .grant_mcp_read_only(GrantMcpReadOnlyInput {
            client: "cursor".to_owned(),
            connection_id: Some(conn.connection_ref.clone()),
            expires_in_minutes: None,
            note: Some("C3 撤权验证".to_owned()),
        })
        .await
        .unwrap();

    let overview = backend.list_mcp_grants(ListMcpGrantsInput {
        client: Some("cursor".to_owned()),
        active_only: true,
    });
    assert_eq!(overview.grants.len(), 1);
    assert!(
        !overview
            .visible_capabilities
            .iter()
            .any(|c| c.id == "meta.audit_search"),
        "MCP 可见工具目录绝不能暴露 meta.audit_search"
    );

    let conn_ref = ConnectionRef::new(Uuid::parse_str(&conn.connection_ref).unwrap());
    let mcp_principal = Principal::McpClient {
        client: "cursor".to_owned(),
        grant: grant.id,
    };

    backend
        .dispatcher()
        .invoke(
            CAP_DB_QUERY,
            json!({ "sql": "SELECT id FROM orders LIMIT 1" }),
            InvokeRequest {
                principal: mcp_principal.clone(),
                target: Some(conn_ref),
                parent: None,
                timeout: Duration::from_secs(5),
            },
        )
        .await
        .expect("撤权前 MCP 只读调用应成功");

    assert!(backend.revoke_mcp_grant(&grant.id.to_string()).unwrap());
    let revoked_err = backend
        .dispatcher()
        .invoke(
            CAP_DB_QUERY,
            json!({ "sql": "SELECT id FROM orders LIMIT 1" }),
            InvokeRequest {
                principal: mcp_principal,
                target: Some(conn_ref),
                parent: None,
                timeout: Duration::from_secs(5),
            },
        )
        .await
        .expect_err("撤权后下一次调用必须立刻被拒");
    assert!(matches!(revoked_err, DispatchError::McpUnauthorized { .. }));

    // 2. `~/.ssh/config` 导入预览与导入 + 批量环境标签修改
    let ssh_cfg_path = sandbox.path("ssh_config");
    let fake_key_path = sandbox.path("id_ed25519_unreadable");
    std::fs::write(
        &fake_key_path,
        "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE_KEY_BODY\n",
    )
    .unwrap();
    std::fs::write(
        &ssh_cfg_path,
        format!(
            "Host *\n  User ops\n\nHost dev-box\n  HostName 127.0.0.1\n  Port 2222\n  IdentityFile {}\n\nHost prod-box\n  HostName 127.0.0.1\n  Port 2223\n",
            fake_key_path.display()
        ),
    )
    .unwrap();

    let preview = backend
        .preview_ssh_config_import(SshConfigPreviewInput {
            path: Some(ssh_cfg_path.to_string_lossy().into_owned()),
            rules: vec![EnvironmentRule {
                name: "dev 前缀".to_owned(),
                matcher: EnvironmentRuleMatcher::AliasPattern {
                    pattern: "dev-*".to_owned(),
                },
                target: Environment::Dev,
            }],
        })
        .expect("解析测试 ssh_config 失败");
    assert_eq!(preview.items.len(), 2);
    assert!(preview.skipped_patterns.contains(&"*".to_owned()));
    let preview_json = serde_json::to_string(&preview).unwrap();
    assert!(
        !preview_json.contains("FAKE_KEY_BODY"),
        "SSH 导入预览绝不读取私钥内容"
    );

    let entries = preview.items.into_iter().map(|i| i.entry).collect();
    let imported = backend
        .import_ssh_entries(ImportSshEntriesInput { entries })
        .await
        .expect("批量导入 SSH 条目失败");
    assert_eq!(imported.len(), 2);
    assert!(
        imported
            .iter()
            .all(|c| c.environment == Environment::Unknown),
        "导入后默认环境必须全部为 Unknown"
    );

    let batch_plan = backend
        .batch_set_connection_environment(BatchSetEnvironmentInput {
            updates: vec![
                EnvironmentUpdateEntry {
                    connection_id: imported[0].connection_ref.clone(),
                    target: Environment::Dev,
                },
                EnvironmentUpdateEntry {
                    connection_id: imported[1].connection_ref.clone(),
                    target: Environment::Prod,
                },
            ],
        })
        .await
        .expect("批量修改环境标签失败");
    assert_eq!(batch_plan.changed_count, 2);
    assert_eq!(batch_plan.prod_downgrade_count, 1);

    backend.shutdown().await;
}

/// 回归测试：`UpdateConnectionInput` 双层 `Option<Option<T>>` 反序列化必须区分
/// 「显式传 `null`（清空字段）」与「省略字段（保留原值）」。
#[tokio::test]
async fn update_connection_double_option_clears_explicit_null_and_preserves_omitted_fields() {
    let backend =
        DesktopBackend::open_in_memory("desktop-patch", DispatcherConfig::default(), None)
            .await
            .expect("初始化内存后端失败");

    let created = backend
        .create_connection(CreateConnectionInput {
            name: "sandbox-pg-patch".to_owned(),
            kind: ConnectionKind::Postgres,
            host: Some("127.0.0.1".to_owned()),
            port: Some(5432),
            database: Some("orders_db".to_owned()),
            username: Some("readonly_user".to_owned()),
            file_path: None,
            ssh_options: None,
            password: None,
        })
        .await
        .expect("创建测试连接失败");

    // 显式清空 database 与 port，同时省略 host 与 username
    let patch_json = json!({
        "connectionId": created.connection_ref,
        "database": null,
        "port": null
    });
    let parsed: UpdateConnectionInput =
        serde_json::from_value(patch_json).expect("反序列化 UpdateConnectionInput 失败");
    assert_eq!(
        parsed.database,
        Some(None),
        "显式 null 必须反序列化为 Some(None)"
    );
    assert_eq!(
        parsed.port,
        Some(None),
        "显式 null 必须反序列化为 Some(None)"
    );
    assert_eq!(parsed.host, None, "省略字段必须保持外层 None");
    assert_eq!(parsed.username, None, "省略字段必须保持外层 None");

    let updated = backend
        .update_connection(parsed)
        .await
        .expect("执行 update_connection 清空可选字段失败");
    assert_eq!(updated.database, None, "database 应已被清空");
    assert_eq!(updated.port, None, "port 应已被清空");
    assert_eq!(
        updated.host.as_deref(),
        Some("127.0.0.1"),
        "省略的 host 应保持原值"
    );
    assert_eq!(
        updated.username.as_deref(),
        Some("readonly_user"),
        "省略的 username 应保持原值"
    );

    backend.shutdown().await;
}

/// T034 端到端测试 1：DbSession 事务 / SAVEPOINT / 写前预览与回滚 SQL 草稿 / 活跃负载防重启，
/// 以及全量 MVP 能力 `db.edit_rows` / `db.export`（敏感列脱敏）/ `db.import`。
#[tokio::test]
async fn e2e_t034_db_session_tx_savepoint_rollback_draft_and_mvp_db_caps() {
    let sandbox = TempSandbox::new();
    let sample_db = sandbox.path("dev-orders.sqlite");
    seed_orders_sqlite(&sample_db, 10).await;

    let backend = Arc::new(
        DesktopBackend::open_with_memory_secrets(
            sandbox.path("vault.sqlite"),
            sandbox.path("audit.sqlite"),
            "desktop-t034-db",
            DispatcherConfig::default(),
            None,
        )
        .await
        .expect("初始化 DesktopBackend 失败"),
    );

    let conn = backend
        .create_connection(CreateConnectionInput {
            name: "dev-orders-sandbox".to_owned(),
            kind: ConnectionKind::Sqlite,
            host: None,
            port: None,
            database: None,
            username: None,
            file_path: Some(sample_db.to_string_lossy().into_owned()),
            ssh_options: None,
            password: None,
        })
        .await
        .expect("创建 SQLite 沙箱连接失败");

    // 显式人工标注为 Dev 环境，开启读写与 SAVEPOINT 预览测试
    backend
        .set_connection_environment(SetConnectionEnvironmentInput {
            connection_id: conn.connection_ref.clone(),
            target: Environment::Dev,
        })
        .await
        .expect("切换为 Dev 环境失败");

    // 1. 打开 DbSession 并显式 BEGIN
    let session = backend
        .open_db_session(OpenDbSessionInput {
            connection_id: conn.connection_ref.clone(),
            mode: Some(DbSessionMode::ReadWrite),
            idle_timeout_ms: None,
        })
        .await
        .expect("打开 DbSession 失败");
    let sid = session.session_id.to_string();
    assert!(!session.in_transaction);

    let began = backend
        .db_session_begin_tx(&sid)
        .await
        .expect("开启事务失败");
    assert!(began.in_transaction);

    // 活跃事务必须进入 active_workload_status 阻断更新器自动重启
    let workload = backend.active_workload_status().await;
    assert_eq!(workload.active_db_session_count, 1);
    assert_eq!(workload.active_db_transaction_count, 1);
    assert!(workload.total_blocking_count >= 1);

    // 2. SAVEPOINT 无副作用写前预览 + 生成回滚 SQL 草稿
    let preview = backend
        .db_session_preview_dml(DbSessionPreviewInput {
            session_id: sid.clone(),
            sql: "UPDATE orders SET amount = 999 WHERE id = 1".to_owned(),
        })
        .await
        .expect("DbSession DML 预览失败");
    assert!(preview.used_savepoint, "已开事务内预览必须使用 SAVEPOINT");
    assert!(!preview.readonly_explain_only);
    assert!(
        preview.rollback_draft.available,
        "单表小批量 UPDATE 应生成回滚草稿"
    );
    assert!(preview.rollback_draft.notice.contains("绝不自动执行"));
    assert!(
        preview
            .rollback_draft
            .statements
            .iter()
            .any(|s| s.contains("UPDATE") && s.contains("10"))
    );

    // 3. 创建 SAVEPOINT -> 执行写操作（透出预览与回滚草稿）-> 回滚到 SAVEPOINT 验证原值不变
    backend
        .db_session_savepoint(DbSessionSavepointInput {
            session_id: sid.clone(),
            name: "sp_check".to_owned(),
        })
        .await
        .expect("创建 SAVEPOINT 失败");

    let exec_res = backend
        .db_session_execute(DbSessionExecuteInput {
            session_id: sid.clone(),
            sql: "UPDATE orders SET amount = 888 WHERE id = 1".to_owned(),
            timeout_ms: None,
        })
        .await
        .expect("事务内执行 UPDATE 失败");
    assert_eq!(exec_res.result.rows_affected, 1);
    assert!(exec_res.rollback_draft.available);

    let after_update = backend
        .db_session_query(DbSessionQueryInput {
            session_id: sid.clone(),
            sql: "SELECT amount FROM orders WHERE id = 1".to_owned(),
            timeout_ms: None,
            max_rows: Some(10),
        })
        .await
        .expect("事务内查询失败");
    assert_eq!(after_update.result.rows[0][0], json!(888));

    backend
        .db_session_rollback_to_savepoint(DbSessionSavepointInput {
            session_id: sid.clone(),
            name: "sp_check".to_owned(),
        })
        .await
        .expect("回滚到 SAVEPOINT 失败");

    let after_sp_rollback = backend
        .db_session_query(DbSessionQueryInput {
            session_id: sid.clone(),
            sql: "SELECT amount FROM orders WHERE id = 1".to_owned(),
            timeout_ms: None,
            max_rows: Some(10),
        })
        .await
        .expect("回滚 SAVEPOINT 后查询失败");
    assert_eq!(after_sp_rollback.result.rows[0][0], json!(10));

    let rolled = backend
        .db_session_rollback_tx(&sid)
        .await
        .expect("回滚事务失败");
    assert!(!rolled.in_transaction);

    backend
        .close_db_session(&sid)
        .await
        .expect("关闭 DbSession 失败");
    let workload_after = backend.active_workload_status().await;
    assert_eq!(workload_after.active_db_session_count, 0);
    assert_eq!(workload_after.active_db_transaction_count, 0);

    // 4. 离散全量能力联调：db.edit_rows（带回滚草稿）、db.export（敏感列脱敏）与 db.import
    let edit_out = backend
        .invoke_capability(InvokeCapabilityInput {
            capability_id: CAP_DB_EDIT_ROWS.to_owned(),
            target_id: Some(conn.connection_ref.clone()),
            params: json!({
                "table": "orders",
                "edits": [
                    {
                        "op": "update",
                        "primary_key": { "id": 2 },
                        "values": { "status": "refunded" }
                    }
                ]
            }),
            timeout_ms: Some(10_000),
        })
        .await
        .expect("db.edit_rows 应成功");
    let OutputBody::Json { value: edit_json } = edit_out.output.body else {
        panic!("db.edit_rows 应返回 Json 输出");
    };
    assert_eq!(edit_json["rollback_draft"]["available"], json!(true));

    let export_out = backend
        .invoke_capability(InvokeCapabilityInput {
            capability_id: CAP_DB_EXPORT.to_owned(),
            target_id: Some(conn.connection_ref.clone()),
            params: json!({
                "sql": "SELECT id, username, password, email FROM users ORDER BY id",
                "format": "csv",
                "redact_sensitive": true
            }),
            timeout_ms: Some(10_000),
        })
        .await
        .expect("db.export 应成功");
    let OutputBody::Text { text: csv_text, .. } = export_out.output.body else {
        panic!("db.export 应返回 Text 输出");
    };
    assert!(
        !csv_text.contains("PlainSecretPass_Alice!42"),
        "开启脱敏导出时 password 列不得出现明文"
    );

    let import_out = backend
        .invoke_capability(InvokeCapabilityInput {
            capability_id: CAP_DB_IMPORT.to_owned(),
            target_id: Some(conn.connection_ref.clone()),
            params: json!({
                "format": "json",
                "table": "orders",
                "content": "[{\"id\": 99, \"user_id\": 1, \"amount\": 500, \"status\": \"pending\"}]"
            }),
            timeout_ms: Some(10_000),
        })
        .await
        .expect("db.import 应成功");
    let OutputBody::Json { value: import_json } = import_out.output.body else {
        panic!("db.import 应返回 Json");
    };
    assert_eq!(import_json["rows_affected"], json!(1));

    backend.shutdown().await;
}

/// T034 端到端测试 2：PTY 准入拦截、录像防路径穿越读取与篡改检测，以及终端建议命令安全边界。
#[tokio::test]
async fn e2e_t034_pty_admission_guard_recording_traversal_protection_and_suggestion_boundary() {
    let sandbox = TempSandbox::new();
    let rec_dir = sandbox.path("recordings");
    std::fs::create_dir_all(&rec_dir).expect("创建录像目录失败");

    let cfg = DispatcherConfig {
        recordings_dir: Some(rec_dir.clone()),
        ..DispatcherConfig::default()
    };

    let backend = Arc::new(
        DesktopBackend::open_with_memory_secrets(
            sandbox.path("vault.sqlite"),
            sandbox.path("audit.sqlite"),
            "desktop-t034-pty",
            cfg,
            None,
        )
        .await
        .expect("初始化 DesktopBackend 失败"),
    );

    // 1. 生产/未标注 SSH 连接打开 PTY 未完成准入或连接名不匹配：必须硬拒绝
    let ssh_conn = backend
        .create_connection(CreateConnectionInput {
            name: "prod-bastion-sandbox".to_owned(),
            kind: ConnectionKind::Ssh,
            host: Some("127.0.0.1".to_owned()),
            port: Some(22222),
            database: None,
            username: Some("ops".to_owned()),
            file_path: None,
            ssh_options: None,
            password: None,
        })
        .await
        .expect("创建测试 SSH 连接失败");

    let no_admit = backend
        .open_pty_session(OpenPtySessionInput {
            connection_id: ssh_conn.connection_ref.clone(),
            cols: Some(80),
            rows: Some(24),
            term: None,
            admission_confirmed: false,
            confirmed_connection_name: None,
            record_stdin: false,
            stdin_risk_acknowledged: false,
        })
        .await
        .expect_err("未标注/生产环境缺少准入确认必须拒绝打开 PTY");
    assert_eq!(no_admit.code, "PTY_ADMISSION_REQUIRED");

    let wrong_name = backend
        .open_pty_session(OpenPtySessionInput {
            connection_id: ssh_conn.connection_ref.clone(),
            cols: Some(80),
            rows: Some(24),
            term: None,
            admission_confirmed: true,
            confirmed_connection_name: Some("wrong-name".to_owned()),
            record_stdin: false,
            stdin_risk_acknowledged: false,
        })
        .await
        .expect_err("生产/未标注环境连接名手输不一致必须拒绝打开 PTY");
    assert_eq!(wrong_name.code, "PTY_ADMISSION_REQUIRED");

    // 2. read_pty_recording 防路径穿越测试：非法路径字符被 UUID 校验拦截
    let bad_id = backend
        .read_pty_recording("../../etc/passwd")
        .await
        .expect_err("非法路径串必须被拒绝");
    assert_eq!(bad_id.code, "INVALID_INPUT");

    // 向同一 audit.sqlite 登记一个越界路径会话与一个合法录像会话，核验双重防线
    let audit_db_path = sandbox.path("audit.sqlite");
    let session_store = opskeel_dispatch::SessionAuditStore::open(&audit_db_path)
        .await
        .expect("打开会话审计库失败");

    // 2a. 构造录像目录之外的敏感测试文件并恶意登记其路径 -> 必须被 PATH_TRAVERSAL_BLOCKED 拦截
    let outside_secret = sandbox.path("outside-secret.txt");
    std::fs::write(&outside_secret, "TOP_SECRET_OUTSIDE_RECORDINGS_DIR").unwrap();
    let escaped_sid = Uuid::now_v7();
    let started_ev = opskeel_dispatch::SessionStartedEvent::new(
        escaped_sid,
        opskeel_dispatch::SessionType::Pty,
        &backend.human_principal(),
        None,
        Environment::Prod,
    )
    .with_recording(outside_secret.clone(), false);
    session_store
        .record_session_started(&started_ev)
        .await
        .unwrap();

    let traversal_err = backend
        .read_pty_recording(&escaped_sid.to_string())
        .await
        .expect_err("目录外登记路径必须被 PATH_TRAVERSAL_BLOCKED 拦截");
    assert_eq!(traversal_err.code, "PATH_TRAVERSAL_BLOCKED");

    // 2b. 构造合法录像目录内文件（通过真实 AsciicastRecorder 或匹配哈希登记）并验证完整读取 + 篡改识别
    let valid_sid = Uuid::now_v7();
    let valid_cast = rec_dir.join(format!("{valid_sid}.cast"));
    let cast_body =
        "{\"version\":2,\"width\":80,\"height\":24}\n[0.1,\"o\",\"hello opskeel\\r\\n\"]\n";
    std::fs::write(&valid_cast, cast_body).unwrap();
    // 使用 SessionAuditStore 的完整性报告确认缺失关闭与正常闭合差异
    let started_valid = opskeel_dispatch::SessionStartedEvent::new(
        valid_sid,
        opskeel_dispatch::SessionType::Pty,
        &backend.human_principal(),
        None,
        Environment::Dev,
    )
    .with_recording(valid_cast.clone(), false);
    session_store
        .record_session_started(&started_valid)
        .await
        .unwrap();

    let read_ok = backend
        .read_pty_recording(&valid_sid.to_string())
        .await
        .expect("受信任录像目录内的合法录像应可读取");
    assert!(read_ok.content.contains("hello opskeel"));
    assert!(
        matches!(read_ok.integrity, SessionIntegrity::IncompleteGap { .. }),
        "缺少 session_closed 时必须诚实标注 IncompleteGap，不得显示完整可信"
    );

    // 追加伪造错误哈希的 session_closed 后，核验 check_session_integrity 标出 RecordingTampered
    let fake_hash = "0".repeat(64);
    let closed_tampered = opskeel_dispatch::SessionClosedEvent::new(
        valid_sid,
        opskeel_dispatch::SessionType::Pty,
        &backend.human_principal(),
        None,
        Environment::Dev,
        1200,
        "user_closed",
    )
    .with_recording(valid_cast.clone(), fake_hash, false);
    session_store
        .record_session_closed(&closed_tampered)
        .await
        .unwrap();
    session_store.close().await;

    let integrity_report = backend
        .check_session_integrity()
        .await
        .expect("检查会话完整性失败");
    assert!(!integrity_report.all_intact);
    assert_eq!(integrity_report.tampered_count, 1);
    assert!(integrity_report.incomplete_gap_count >= 1);

    // 3. ADR-002 §2.2 终端建议命令交界：无换行草稿拒绝内嵌换行，且 auto_execute_in_pty 恒为 false
    let multiline_err = backend
        .build_terminal_suggestion(BuildTerminalSuggestionInput {
            raw_command: "ls -la\nrm -rf /tmp/x".to_owned(),
            target_id: Some(ssh_conn.connection_ref.clone()),
            rationale: "检查目录".to_owned(),
            delivery_mode: TerminalDeliveryMode::DraftPasteWithoutNewline,
        })
        .expect_err("无换行草稿粘贴模式必须拒绝包含内嵌换行符的命令");
    assert_eq!(multiline_err.code, "INVALID_INPUT");

    let safe_suggestion = backend
        .build_terminal_suggestion(BuildTerminalSuggestionInput {
            raw_command: "systemctl status nginx\r\n".to_owned(),
            target_id: Some(ssh_conn.connection_ref.clone()),
            rationale: "只读查看服务状态".to_owned(),
            delivery_mode: TerminalDeliveryMode::DraftPasteWithoutNewline,
        })
        .expect("单行建议命令应成功构造");
    assert_eq!(safe_suggestion.command_draft(), "systemctl status nginx");
    assert!(!safe_suggestion.auto_execute_in_pty());

    backend.shutdown().await;
}

/// 启动仅监听 `127.0.0.1` 的本机 Mock OpenAI HTTP 服务（两轮：首轮工具调用，次轮最终回答；零外部付费请求）。
async fn spawn_mock_openai_server(captured_bodies: Arc<Mutex<Vec<String>>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("绑定本机 Mock HTTP 端口失败");
    let addr = listener.local_addr().expect("读取本机地址失败");

    tokio::spawn(async move {
        let mut turn = 0usize;
        while let Ok((mut stream, _)) = listener.accept().await {
            turn += 1;
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let mut content_len: Option<usize> = None;
            let mut header_end: Option<usize> = None;

            loop {
                let n = match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                raw.extend_from_slice(&buf[..n]);
                if header_end.is_none()
                    && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let headers_text = String::from_utf8_lossy(&raw[..pos]);
                    for line in headers_text.lines() {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse::<usize>().ok();
                        }
                    }
                }
                if let Some(hend) = header_end {
                    let needed = content_len.unwrap_or(0);
                    if raw.len() >= hend + needed {
                        break;
                    }
                }
            }

            let body_text = header_end
                .map(|hend| String::from_utf8_lossy(&raw[hend..]).into_owned())
                .unwrap_or_default();
            captured_bodies.lock().unwrap().push(body_text);

            let resp_json = if turn == 1 {
                json!({
                    "id": "chatcmpl-mock-1",
                    "choices": [{
                        "index": 0,
                        "finish_reason": "tool_calls",
                        "message": {
                            "role": "assistant",
                            "content": "先查询 users 表只读样本。",
                            "tool_calls": [{
                                "id": "call_mock_1",
                                "type": "function",
                                "function": {
                                    "name": "db_query",
                                    "arguments": "{\"sql\":\"SELECT id, username, password FROM users ORDER BY id LIMIT 2\"}"
                                }
                            }]
                        }
                    }],
                    "usage": { "prompt_tokens": 40, "completion_tokens": 20, "total_tokens": 60 }
                })
            } else {
                json!({
                    "id": "chatcmpl-mock-2",
                    "choices": [{
                        "index": 0,
                        "finish_reason": "stop",
                        "message": {
                            "role": "assistant",
                            "content": "已完成 users 表只读排查，共检测到 2 条用户记录（敏感密码列已脱敏）。"
                        }
                    }],
                    "usage": { "prompt_tokens": 80, "completion_tokens": 30, "total_tokens": 110 }
                })
            };

            let body = resp_json.to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
            if turn >= 2 {
                break;
            }
        }
    });

    format!("http://{addr}")
}

/// T034 端到端测试 3：内置 Agent 本机 `127.0.0.1` Mock HTTP 闭环、BYOK 凭据零回显与生产无人值守拦截。
#[tokio::test]
async fn e2e_t034_builtin_agent_local_mock_http_and_byok_zero_secret_leak() {
    let sandbox = TempSandbox::new();
    let sample_db = sandbox.path("agent-orders.sqlite");
    seed_orders_sqlite(&sample_db, 5).await;

    let captured_http_bodies = Arc::new(Mutex::new(Vec::<String>::new()));
    let mock_url = spawn_mock_openai_server(Arc::clone(&captured_http_bodies)).await;

    let agent_events = Arc::new(Mutex::new(Vec::<AgentRunEventDto>::new()));
    let agent_finished = Arc::new(Mutex::new(Vec::<AgentRunFinishedDto>::new()));
    let ev_clone = Arc::clone(&agent_events);
    let fin_clone = Arc::clone(&agent_finished);

    let sinks = DesktopEventSinks {
        agent_event: Some(Arc::new(move |ev| {
            ev_clone.lock().unwrap().push(ev);
        })),
        agent_finished: Some(Arc::new(move |fin| {
            fin_clone.lock().unwrap().push(fin);
        })),
        ..DesktopEventSinks::default()
    };

    let backend = Arc::new(
        DesktopBackend::open_with_memory_secrets_and_sinks(
            sandbox.path("vault.sqlite"),
            sandbox.path("audit.sqlite"),
            "desktop-t034-agent",
            DispatcherConfig::default(),
            sinks,
        )
        .await
        .expect("初始化带事件回调的 DesktopBackend 失败"),
    );

    let sentinel_api_key = "sk-OPSKEEL-BYOK-SENTINEL-NEVER-ECHO-884422";
    let saved_provider = backend
        .save_model_provider(SaveModelProviderInput {
            id: None,
            name: "Local Mock OpenAI".to_owned(),
            protocol: ProviderProtocol::OpenAiCompatible,
            base_url: mock_url,
            model: "mock-gpt-opskeel".to_owned(),
            api_key: Some(sentinel_api_key.to_owned()),
            clear_api_key: false,
            anthropic_version: None,
            default_max_tokens: Some(1024),
            request_timeout_ms: Some(10_000),
            max_retries: Some(1),
            set_active: true,
        })
        .expect("保存 BYOK 提供方失败");

    assert!(saved_provider.has_api_key);
    assert!(saved_provider.is_active);
    let provider_json = serde_json::to_string(&backend.list_model_providers()).unwrap();
    assert!(
        !provider_json.contains(sentinel_api_key),
        "前端提供方视图绝不可回显明文 API Key"
    );
    let persisted_file =
        std::fs::read_to_string(sandbox.path("agent-providers.json")).unwrap_or_default();
    assert!(
        !persisted_file.contains(sentinel_api_key),
        "磁盘非敏感 JSON 配置文件绝不可写入明文 API Key"
    );

    // 建库连接并设为 Dev（便于内置 Agent 只读工具无需额外审批即可跑通自动闭环），另建一个 Prod 连接测试无人值守拦截
    let dev_conn = backend
        .create_connection(CreateConnectionInput {
            name: "dev-agent-sqlite".to_owned(),
            kind: ConnectionKind::Sqlite,
            host: None,
            port: None,
            database: None,
            username: None,
            file_path: Some(sample_db.to_string_lossy().into_owned()),
            ssh_options: None,
            password: None,
        })
        .await
        .unwrap();
    backend
        .set_connection_environment(SetConnectionEnvironmentInput {
            connection_id: dev_conn.connection_ref.clone(),
            target: Environment::Dev,
        })
        .await
        .unwrap();

    let prod_conn = backend
        .create_connection(CreateConnectionInput {
            name: "prod-agent-blocked".to_owned(),
            kind: ConnectionKind::Sqlite,
            host: None,
            port: None,
            database: None,
            username: None,
            file_path: Some(sample_db.to_string_lossy().into_owned()),
            ssh_options: None,
            password: None,
        })
        .await
        .unwrap();

    // 生产/未标注环境严禁开启无人值守免审批模式
    let unattended_prod_err = backend
        .start_agent_run(StartAgentRunInput {
            goal: "检查生产库".to_owned(),
            provider_id: Some(saved_provider.id.clone()),
            default_target_id: Some(prod_conn.connection_ref.clone()),
            system_prompt_extra: None,
            unattended: true,
            unattended_max_risk: Some(RiskLevel::L2),
            max_steps: Some(5),
            max_duration_ms: Some(15_000),
            token_budget: None,
        })
        .await
        .expect_err("生产/未标注连接开启无人值守必须硬拒绝");
    assert_eq!(unattended_prod_err.code, "POLICY_DENIED");

    // 启动正常只读排查任务
    let started = backend
        .start_agent_run(StartAgentRunInput {
            goal: "查询 users 表样本并总结".to_owned(),
            provider_id: Some(saved_provider.id.clone()),
            default_target_id: Some(dev_conn.connection_ref.clone()),
            system_prompt_extra: None,
            unattended: false,
            unattended_max_risk: None,
            max_steps: Some(5),
            max_duration_ms: Some(15_000),
            token_budget: Some(10_000),
        })
        .await
        .expect("启动内置 Agent 失败");

    // 等待任务完成
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let done = agent_finished.lock().unwrap().len();
        if done > 0 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "等待内置 Agent Mock HTTP 完成超时"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let detail = backend
        .get_agent_run(&started.run_id)
        .expect("查询 Agent 运行详情失败");
    assert_eq!(detail.summary.status, AgentRunStatusDto::Completed);
    assert_eq!(detail.steps.len(), 1);
    assert!(
        detail
            .final_answer
            .as_deref()
            .unwrap_or_default()
            .contains("只读排查")
    );
    assert!(!agent_events.lock().unwrap().is_empty());

    // 校验发给模型 HTTP 请求体绝不含明文用户密码（已由 Dispatcher 脱敏层处理）
    let all_http = captured_http_bodies.lock().unwrap().join("\n");
    assert!(
        !all_http.contains("PlainSecretPass_Alice!42"),
        "发给模型的工具结果必须已脱敏，严禁发送数据库明文密码"
    );

    // 校验审计库已记录 Principal::BuiltinAgent 调用
    let audit_page = backend
        .search_audit(AuditSearchInput {
            principal_kind: Some("builtin_agent".to_owned()),
            limit: Some(20),
            ..AuditSearchInput::default()
        })
        .await
        .expect("检索内置 Agent 审计失败");
    assert!(
        audit_page
            .records
            .iter()
            .any(|r| r.capability == CAP_DB_QUERY && r.principal_kind == "builtin_agent")
    );

    backend.shutdown().await;
}

/// T034 端到端测试 4：5 类老工具导入零凭据回显、审计外部锚点导出校验、MCP 单连接写授权与永禁项拦截。
#[tokio::test]
async fn e2e_t034_legacy_importers_audit_anchor_and_mcp_write_grants() {
    let sandbox = TempSandbox::new();
    let sample_db = sandbox.path("mcp-write.sqlite");
    seed_orders_sqlite(&sample_db, 5).await;

    let backend = Arc::new(
        DesktopBackend::open_with_memory_secrets(
            sandbox.path("vault.sqlite"),
            sandbox.path("audit.sqlite"),
            "desktop-t034-full",
            DispatcherConfig::default(),
            None,
        )
        .await
        .expect("初始化 DesktopBackend 失败"),
    );

    let secret_pw = "LEGACY_PLAINTEXT_SENTINEL_776655!";
    let cases: &[(LegacyImportFormat, String)] = &[
        (
            LegacyImportFormat::NavicatNcx,
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<Connections Ver="1.1">
  <Connection ConnectionName="nav-mysql-dev" ConnType="MYSQL" Host="127.0.0.1" Port="3306" UserName="dev" Password="{secret_pw}" />
</Connections>"#
            ),
        ),
        (
            LegacyImportFormat::DbeaverJson,
            format!(
                r#"{{
  "connections": {{
    "pg-1": {{
      "provider": "postgresql",
      "driver": "postgres-jdbc",
      "name": "dbeaver-pg-test",
      "configuration": {{
        "host": "127.0.0.1",
        "port": "5432",
        "database": "appdb",
        "user": "tester",
        "password": "{secret_pw}"
      }}
    }}
  }}
}}"#
            ),
        ),
        (
            LegacyImportFormat::XshellXsh,
            format!(
                "[CONNECTION]\nProtocol=SSH\nHost=127.0.0.1\nPort=2222\n[CONNECTION:AUTHENTICATION]\nUserName=ops\nPassword={secret_pw}\n"
            ),
        ),
        (
            LegacyImportFormat::SecureCrtIni,
            format!(
                "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=127.0.0.2\nD:\"Port\"=000008ae\nS:\"Username\"=ops\nS:\"Password V2\"={secret_pw}\n"
            ),
        ),
        (
            LegacyImportFormat::TermiusJson,
            format!(
                r#"{{"hosts":[{{"label":"termius-prod-ssh","address":"127.0.0.1","port":22,"username":"ops","password":"{secret_pw}"}}]}}"#
            ),
        ),
    ];

    let mut all_selections = Vec::new();
    for (fmt, content) in cases {
        let preview = backend
            .preview_legacy_import(PreviewLegacyImportInput {
                format: *fmt,
                content: Some(content.clone()),
                file_path: None,
                rules: Vec::new(),
            })
            .expect("解析老工具配置失败");
        assert!(
            !preview.items.is_empty(),
            "{fmt} 应至少解析出 1 条非敏感连接"
        );
        let preview_json = serde_json::to_string(&preview).unwrap();
        assert!(
            !preview_json.contains(secret_pw),
            "{fmt} 预览绝不得回显明文密码"
        );
        for item in &preview.items {
            assert!(item.entry.has_imported_secret_hint);
            all_selections.push(LegacyImportSelection::from_entry(item.entry.clone()));
        }
    }

    let import_resp = backend
        .import_legacy_connections(ImportLegacyConnectionsInput {
            selections: all_selections,
        })
        .await
        .expect("批量导入 5 类老工具连接失败");
    assert_eq!(import_resp.imported.len(), 5);
    assert_eq!(import_resp.pending_secret_hints.len(), 5);
    let import_json = serde_json::to_string(&import_resp).unwrap();
    assert!(!import_json.contains(secret_pw));

    // 2. 审计外部锚点导出、追加新事件后校验通过，以及伪造截断锚点识别
    let anchor_file = sandbox.path("audit-anchor.json");
    let exported = backend
        .export_audit_anchor(ExportAuditAnchorInput {
            path: Some(anchor_file.to_string_lossy().into_owned()),
        })
        .await
        .expect("导出外部锚点失败");
    assert!(anchor_file.exists());
    assert!(exported.anchor.seq >= 1);

    // 触发一次新的审计记录
    let _ = backend
        .search_audit(AuditSearchInput::default())
        .await
        .unwrap();

    let verified = backend
        .verify_audit_anchor(VerifyAuditAnchorInput {
            anchor: None,
            path: Some(anchor_file.to_string_lossy().into_owned()),
        })
        .await
        .expect("从外部文件校验锚点失败");
    match verified {
        AuditAnchorVerifyDto::Intact {
            appended_rows,
            current_seq,
            anchor_seq,
            ..
        } => {
            assert!(current_seq > anchor_seq);
            assert!(appended_rows >= 1);
        }
        other => panic!("正常追加后的锚点校验应为 Intact，实际：{other:?}"),
    }

    // 构造 seq 超前的假锚点模拟链尾截断检测
    let future_anchor = Anchor {
        seq: exported.anchor.seq + 50,
        rows: (exported.anchor.seq + 50) as u64,
        hash: "a".repeat(64),
        created_at: exported.anchor.created_at,
    };
    let truncated_verify = backend
        .verify_audit_anchor(VerifyAuditAnchorInput {
            anchor: Some(future_anchor),
            path: None,
        })
        .await
        .expect("截断锚点校验应返回结构化 Truncated 状态");
    assert!(matches!(
        truncated_verify,
        AuditAnchorVerifyDto::Truncated { .. }
    ));

    // 3. MCP 单连接写授权、永禁项拦截与即时撤销
    let db_conn = backend
        .create_connection(CreateConnectionInput {
            name: "dev-mcp-write-db".to_owned(),
            kind: ConnectionKind::Sqlite,
            host: None,
            port: None,
            database: None,
            username: None,
            file_path: Some(sample_db.to_string_lossy().into_owned()),
            ssh_options: None,
            password: None,
        })
        .await
        .unwrap();

    for forbidden in [
        "meta.audit_search",
        "ssh.tunnel_open",
        "session.open",
        "pty.write",
    ] {
        let err = backend
            .grant_mcp_capability(GrantMcpCapabilityInput {
                client: "cursor".to_owned(),
                connection_id: Some(db_conn.connection_ref.clone()),
                capability_id: forbidden.to_owned(),
                write_mode: true,
                expires_in_minutes: Some(30),
                note: None,
            })
            .await
            .expect_err("MCP 永禁能力必须被严格拒绝授权");
        assert_eq!(err.code, "MCP_CAPABILITY_FORBIDDEN");
    }

    let missing_conn_err = backend
        .grant_mcp_capability(GrantMcpCapabilityInput {
            client: "cursor".to_owned(),
            connection_id: None,
            capability_id: CAP_DB_EDIT_ROWS.to_owned(),
            write_mode: true,
            expires_in_minutes: Some(30),
            note: None,
        })
        .await
        .expect_err("写授权未绑定单一连接必须被拒绝");
    assert_eq!(missing_conn_err.code, "INVALID_INPUT");

    let write_grant = backend
        .grant_mcp_capability(GrantMcpCapabilityInput {
            client: "cursor".to_owned(),
            connection_id: Some(db_conn.connection_ref.clone()),
            capability_id: CAP_DB_EDIT_ROWS.to_owned(),
            write_mode: true,
            expires_in_minutes: Some(30),
            note: Some("沙箱临时行编辑".to_owned()),
        })
        .await
        .expect("单连接 MCP 写授权应成功");
    assert!(write_grant.includes_non_read);
    assert!(write_grant.active);

    let overview = backend.list_mcp_grants(ListMcpGrantsInput::default());
    assert!(overview.visible_capabilities.len() >= 10);
    assert!(
        overview
            .all_capabilities
            .iter()
            .any(|c| c.id == CAP_DB_EDIT_ROWS && c.requires_write_grant)
    );
    assert!(
        overview
            .all_capabilities
            .iter()
            .any(|c| c.id == "meta.audit_search" && c.permanently_forbidden)
    );

    assert!(
        backend
            .revoke_mcp_grant(&write_grant.id.to_string())
            .unwrap()
    );

    backend.shutdown().await;
}

/// T034 回归测试 1（对应审查 #2）：通用摘录脱敏送 AI 强制经 `opskeel-redact` 脱敏裁剪并写入主审计哈希链，
/// 明文凭据绝不进入返回值或审计库，且内部能力 `session.sanitize_excerpt_for_ai` 永不暴露给 MCP 与内置 Agent。
#[tokio::test]
async fn regression_t034_sanitize_excerpt_for_ai_redacts_secrets_and_audits() {
    let sandbox = TempSandbox::new();
    let backend = Arc::new(
        DesktopBackend::open_with_memory_secrets(
            sandbox.path("vault.sqlite"),
            sandbox.path("audit.sqlite"),
            "desktop-t034-sanitize",
            DispatcherConfig::default(),
            None,
        )
        .await
        .expect("初始化 DesktopBackend 失败"),
    );

    let ssh_conn = backend
        .create_connection(CreateConnectionInput {
            name: "sandbox-log-host".to_owned(),
            kind: ConnectionKind::Ssh,
            host: Some("127.0.0.1".to_owned()),
            port: Some(22),
            database: None,
            username: Some("ops".to_owned()),
            file_path: None,
            ssh_options: None,
            password: None,
        })
        .await
        .expect("创建测试 SSH 连接失败");

    let secret_bearer = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0In0.sigSECRET999";
    let secret_key = "sk-proj-TestSecretKeyValue998877665544332211";
    let raw_log = format!(
        "2026-12-22 ERROR auth failed Authorization: Bearer {secret_bearer}\n\
         config dump api_key={secret_key} password=SuperSecretDbPass!2026\n"
    );

    let out = backend
        .sanitize_excerpt_for_ai(crate::dto::SanitizeExcerptForAiInput {
            connection_id: Some(ssh_conn.connection_ref.clone()),
            source_kind: "service_log".to_owned(),
            raw_excerpt: raw_log,
        })
        .await
        .expect("sanitize_excerpt_for_ai 应成功脱敏并写主审计");

    assert!(out.audit_seq > 0, "必须成功写入主审计并返回序号");
    assert!(
        !out.redacted_text.contains(secret_bearer),
        "脱敏输出绝不能泄露 Bearer JWT 原文：{}",
        out.redacted_text
    );
    assert!(
        !out.redacted_text.contains(secret_key),
        "脱敏输出绝不能泄露 API Key 原文：{}",
        out.redacted_text
    );
    assert!(
        !out.redacted_text.contains("SuperSecretDbPass!2026"),
        "脱敏输出绝不能泄露明文密码：{}",
        out.redacted_text
    );
    assert!(out.redaction_stats.value_redactions >= 1);

    // 验证主审计库可按 invocation_id 查到该记录，且审计载荷及磁盘文件均不含任何明文凭据
    let audit_page = backend
        .search_audit(AuditSearchInput {
            capability: Some(crate::backend_sessions::CAP_SESSION_SANITIZE_EXCERPT_AI.to_owned()),
            limit: Some(10),
            ..AuditSearchInput::default()
        })
        .await
        .expect("检索主审计失败");
    assert!(
        audit_page
            .records
            .iter()
            .any(|r| r.invocation_id.to_string() == out.invocation_id),
        "主审计应记录 sanitize_excerpt_for_ai 调用"
    );
    let audit_bytes = std::fs::read(sandbox.path("audit.sqlite")).expect("读取审计库文件失败");
    assert!(
        !audit_bytes
            .windows(secret_key.len())
            .any(|w| w == secret_key.as_bytes()),
        "主审计 SQLite 文件中绝不能出现任何明文 API Key"
    );

    // 验证 MCP 与内置 Agent 均不可见也不可授权该内部能力
    let mcp_overview = backend.list_mcp_grants(ListMcpGrantsInput::default());
    assert!(
        !mcp_overview
            .visible_capabilities
            .iter()
            .any(|c| c.id == crate::backend_sessions::CAP_SESSION_SANITIZE_EXCERPT_AI)
    );
    let agent_tools = opskeel_agent::build_agent_tools(backend.dispatcher(), None);
    assert!(
        !agent_tools.iter().any(|t| t.capability_id.as_str()
            == crate::backend_sessions::CAP_SESSION_SANITIZE_EXCERPT_AI)
    );

    backend.shutdown().await;
}

/// T034 回归测试 2（对应审查 #6）：ADR-001 合规 `DbSession` 回滚 SQL 草稿（MySQL 反引号与 `schema.table`、
/// `DELETE` 带 `WHERE NOT EXISTS` 含 MySQL `FROM DUAL`、拒绝复杂多表/无 `WHERE`/`LIMIT`/无主键表、
/// 校验实际 `rows_affected == 0` 与预览行数失配）。
#[tokio::test]
async fn regression_t034_db_session_rollback_draft_adr001_mysql_dialect_and_rows_check() {
    use crate::backend_sessions::{build_session_rollback_draft, parse_simple_dml_target};
    use opskeel_core::{Preview, PreviewDetail, Value};
    use opskeel_dispatch::DbEngine;

    // 1. 严格拒绝复杂多表 JOIN / UPDATE ... FROM / DELETE ... USING / 顶层 LIMIT / 无 WHERE / 多语句
    for bad_sql in [
        "UPDATE orders SET status = 'done'",
        "DELETE FROM orders",
        "UPDATE orders o JOIN users u ON o.uid = u.id SET o.status = 'x' WHERE u.id = 1",
        "UPDATE orders SET status = 'x' FROM users WHERE orders.uid = users.id",
        "DELETE FROM orders USING users WHERE orders.uid = users.id",
        "DELETE FROM orders WHERE id > 0 LIMIT 5",
        "UPDATE orders SET status = 'x' WHERE id = 1; DROP TABLE orders;",
    ] {
        assert!(
            parse_simple_dml_target(DbEngine::Mysql, bad_sql).is_err(),
            "应拒绝不安全/复杂 DML：{bad_sql}"
        );
    }

    // 2. MySQL DELETE：反引号 + schema.table 拆段 + FROM DUAL + WHERE NOT EXISTS 主键并发防覆盖
    let delete_preview = Preview {
        summary: "预计删除 1 行".into(),
        affected: Some(1),
        detail: PreviewDetail::RowSample {
            columns: vec!["id".into(), "name".into(), "note".into()],
            before: vec![vec![json!(7), json!("alice"), Value::Null]],
            after: vec![],
        },
    };
    let mysql_del = build_session_rollback_draft(
        DbEngine::Mysql,
        "DELETE FROM `shop`.`orders` WHERE `id` = 7;",
        &["id".to_owned()],
        Some(&delete_preview),
        false,
        Some(1),
    );
    assert!(mysql_del.available, "MySQL 单表主键 DELETE 应生成回滚草稿");
    assert_eq!(
        mysql_del.statements[0],
        "INSERT INTO `shop`.`orders` (`id`, `name`, `note`) SELECT 7, 'alice', NULL FROM DUAL WHERE NOT EXISTS (SELECT 1 FROM `shop`.`orders` WHERE `id` = 7);"
    );

    // 3. Postgres DELETE：双引号 + schema.table 拆段 + 无 FROM DUAL + WHERE NOT EXISTS
    let pg_del = build_session_rollback_draft(
        DbEngine::Postgres,
        "DELETE FROM public.orders WHERE id = 7",
        &["id".to_owned()],
        Some(&delete_preview),
        false,
        Some(1),
    );
    assert!(pg_del.available);
    assert_eq!(
        pg_del.statements[0],
        "INSERT INTO \"public\".\"orders\" (\"id\", \"name\", \"note\") SELECT 7, 'alice', NULL WHERE NOT EXISTS (SELECT 1 FROM \"public\".\"orders\" WHERE \"id\" = 7);"
    );

    // 4. 真实影响 0 行 或 与预览行数失配 或 无主键表：一律返回 available = false
    let zero_rows = build_session_rollback_draft(
        DbEngine::Sqlite,
        "DELETE FROM orders WHERE id = 7",
        &["id".to_owned()],
        Some(&delete_preview),
        false,
        Some(0),
    );
    assert!(!zero_rows.available);
    assert!(zero_rows.statements.is_empty());

    let mismatch_rows = build_session_rollback_draft(
        DbEngine::Sqlite,
        "DELETE FROM orders WHERE id = 7",
        &["id".to_owned()],
        Some(&delete_preview),
        false,
        Some(2),
    );
    assert!(!mismatch_rows.available);
    assert!(mismatch_rows.statements.is_empty());

    let no_pk = build_session_rollback_draft(
        DbEngine::Sqlite,
        "DELETE FROM orders WHERE id = 7",
        &[],
        Some(&delete_preview),
        false,
        Some(1),
    );
    assert!(!no_pk.available);

    // 5. 端到端真实 SQLite DbSession：无主键表更新 & 影响 0 行更新 均严拒生成误导草稿
    let sandbox = TempSandbox::new();
    let sqlite_path = sandbox.path("rollback_guard.sqlite");
    let pool = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new()
            .filename(&sqlite_path)
            .create_if_missing(true),
    )
    .await
    .unwrap();
    sqlx::query("CREATE TABLE with_pk (id INTEGER PRIMARY KEY, val TEXT NOT NULL);")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO with_pk (id, val) VALUES (1, 'v1');")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("CREATE TABLE no_pk_tbl (code TEXT NOT NULL, val TEXT NOT NULL);")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO no_pk_tbl (code, val) VALUES ('k1', 'v1');")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    let backend = Arc::new(
        DesktopBackend::open_with_memory_secrets(
            sandbox.path("vault.sqlite"),
            sandbox.path("audit.sqlite"),
            "desktop-t034-rollback-guard",
            DispatcherConfig::default(),
            None,
        )
        .await
        .unwrap(),
    );
    let conn = backend
        .create_connection(CreateConnectionInput {
            name: "dev-rollback-sqlite".to_owned(),
            kind: ConnectionKind::Sqlite,
            host: None,
            port: None,
            database: None,
            username: None,
            file_path: Some(sqlite_path.to_string_lossy().into_owned()),
            ssh_options: None,
            password: None,
        })
        .await
        .unwrap();
    backend
        .set_connection_environment(SetConnectionEnvironmentInput {
            connection_id: conn.connection_ref.clone(),
            target: Environment::Dev,
        })
        .await
        .unwrap();

    let sess = backend
        .open_db_session(OpenDbSessionInput {
            connection_id: conn.connection_ref.clone(),
            mode: Some(DbSessionMode::ReadWrite),
            idle_timeout_ms: None,
        })
        .await
        .unwrap();
    let sid = sess.session_id.to_string();

    // 无主键表更新：必须标为不可自动生成可靠回滚 SQL
    let no_pk_exec = backend
        .db_session_execute(DbSessionExecuteInput {
            session_id: sid.clone(),
            sql: "UPDATE no_pk_tbl SET val = 'v2' WHERE code = 'k1'".to_owned(),
            timeout_ms: None,
        })
        .await
        .unwrap();
    assert!(!no_pk_exec.rollback_draft.available);
    assert!(no_pk_exec.rollback_draft.message.contains("无主键"));

    // 影响 0 行更新：必须标为不可用（不生成误导草稿）
    let zero_exec = backend
        .db_session_execute(DbSessionExecuteInput {
            session_id: sid.clone(),
            sql: "UPDATE with_pk SET val = 'v9' WHERE id = 999999".to_owned(),
            timeout_ms: None,
        })
        .await
        .unwrap();
    assert_eq!(zero_exec.result.rows_affected, 0);
    assert!(!zero_exec.rollback_draft.available);
    assert!(zero_exec.rollback_draft.statements.is_empty());

    // 主键表 DELETE：应生成带 WHERE NOT EXISTS 的补偿草稿
    let del_exec = backend
        .db_session_execute(DbSessionExecuteInput {
            session_id: sid.clone(),
            sql: "DELETE FROM with_pk WHERE id = 1".to_owned(),
            timeout_ms: None,
        })
        .await
        .unwrap();
    assert_eq!(del_exec.result.rows_affected, 1);
    assert!(del_exec.rollback_draft.available);
    assert!(del_exec.rollback_draft.statements[0].contains("WHERE NOT EXISTS"));

    backend.close_db_session(&sid).await.unwrap();
    backend.shutdown().await;
}

/// T034 回归测试 3（对应审查 #7）：PTY 事件转发器在收到 `RecordingFrozen` 后绝不提前退出，
/// 紧随其后的 `Closed { reason, recording_summary }` 终态事件必须完整到达前端回调。
#[tokio::test]
async fn regression_t034_pty_forwarder_delivers_closed_after_recording_frozen() {
    use crate::backend_sessions::spawn_pty_event_forwarder;
    use opskeel_dispatch::{PtySessionEvent, RecordingSummary};

    let (tx, rx) = tokio::sync::broadcast::channel::<PtySessionEvent>(16);
    let captured = Arc::new(std::sync::Mutex::new(
        Vec::<crate::dto::PtyEventPayloadDto>::new(),
    ));
    let captured_clone = Arc::clone(&captured);

    let handle = spawn_pty_event_forwarder(
        "sess-freeze-test".to_owned(),
        rx,
        Some(Arc::new(move |dto| {
            captured_clone.lock().unwrap().push(dto);
        })),
    );

    tx.send(PtySessionEvent::Output(b"hello".to_vec())).unwrap();
    tx.send(PtySessionEvent::RecordingFrozen {
        reason: "disk full".to_owned(),
    })
    .unwrap();
    tx.send(PtySessionEvent::Closed {
        reason: "recording frozen shutdown".to_owned(),
        recording_summary: Some(RecordingSummary {
            recording_path: PathBuf::from("test.cast"),
            sha256_hex: "deadbeef".to_owned(),
            duration_ms: 120,
            bytes_written: 64,
            record_stdin: false,
        }),
    })
    .unwrap();

    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("转发任务应在收到 Closed 后及时退出")
        .unwrap();

    let events = captured.lock().unwrap();
    assert_eq!(
        events.len(),
        3,
        "必须完整转发 Output + RecordingFrozen + Closed 全部 3 条事件"
    );
    assert_eq!(events[0].kind, "output");
    assert_eq!(events[1].kind, "recording_frozen");
    assert_eq!(events[2].kind, "closed");
    assert!(events[2].recording_summary.is_some());
}
