//! `opskeel-app` 桌面适配层端到端集成测试。
//!
//! 严格遵守 `AGENTS.md` §3.4：仅使用临时目录内的本地 SQLite 沙箱与本地虚拟配置，
//! 严禁连接真实生产环境或使用真实凭据。

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use opskeel_core::{
    ConnectionRef, Environment, InvokeRequest, OutputBody, Principal, RiskLevel, Uuid,
};
use opskeel_dispatch::{
    AuditDecision, CAP_DB_EXPLAIN, CAP_DB_QUERY, CAP_DB_SCHEMA, ConnectionKind, DispatchError,
    DispatcherConfig, EnvironmentRule, EnvironmentRuleMatcher, SecretKind,
};
use serde_json::json;
use sqlx::{Connection, SqliteConnection};

use crate::backend::{ApprovalEventSink, DesktopBackend};
use crate::dto::{
    ApprovalChangedEvent, ApprovalDecisionInput, AuditChainStatusDto, AuditSearchInput,
    BatchSetEnvironmentInput, CreateConnectionInput, DeleteConnectionSecretInput,
    EnvironmentUpdateEntry, GrantMcpReadOnlyInput, ImportSshEntriesInput, InvokeCapabilityInput,
    ListMcpGrantsInput, PreviewEnvironmentChangesInput, ResolveApprovalInput,
    SetConnectionEnvironmentInput, SetConnectionSecretInput, SshConfigPreviewInput,
    UpdateConnectionInput,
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
fn depends_only_on_core_and_dispatch() {
    assert_eq!(
        crate::internal_crates(),
        ["opskeel-core", "opskeel-dispatch"]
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
