//! `opskeel` CLI 端到端集成测试（临时 `--data-dir` + 本地 SQLite 生产标记沙箱）。
//!
//! 覆盖验证：
//! 1. 真实 `opskeel` 二进制子进程：`db list`、`db schema`、`db explain`、`db query`（人类与 `--json`）；
//! 2. 生产标记与未标注 SQLite 沙箱：只读 L0 脱敏 + 200 行自动限行截断、全表扫描 L1 无桌面审批拒执行（退出码 3）、
//!    写语句（L2/L3/L4）策略硬拒绝（退出码 3）且数据库零修改、审计准确落 `cli:notty` 且无凭据泄露；
//! 3. `tty = true` 与 `tty = false` 一律按自动主体 `Principal::Cli { tty }` 判定（绝不按 `Human` 放行，
//!    审计分别记录 `cli:tty` 与 `cli:notty`）；
//! 4. `audit search` / `audit verify`（完整通过与篡改后退出码 4）/ `audit anchor-export` / `audit anchor-verify`；
//! 5. `mcp grants` 只读查看（空态、有效过滤、`--all`、`--client`）；
//! 6. 退出码 2（参数/连接不存在/缺失文件/Schema 校验失败）、退出码 3（策略越界 `policy.toml` / 策略拒绝 / 无桌面拒绝）、
//!    退出码 4（审计链断裂 / 未知能力经 `Dispatcher` 落 `meta.unknown` 审计），并覆盖全部已注册 MVP 扩展能力。

use std::path::{Path, PathBuf};
use std::process::{Command, Output as ProcessOutput};
use std::time::Duration;

use clap::Parser;
use opskeel_cli::cli::{Cli, DomainCommand, McpAction, McpGrantsArgs};
use opskeel_cli::config::DataPaths;
use opskeel_cli::error::{
    CliError, EXIT_ARG_OR_CONN, EXIT_EXEC_OR_AUDIT, EXIT_OK, EXIT_POLICY_OR_APPROVAL,
};
use opskeel_cli::exec::execute_command;
use opskeel_cli::format::render_error;
use opskeel_core::{Environment, InvokeRequest, Principal, Uuid, Value};
use opskeel_dispatch::{
    CAP_META_UNKNOWN, ConnectionKind, Dispatcher, DispatcherConfig, NewConnection, SecretString,
};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

const SENTINEL_CONN_SECRET: &str = "OPSKEEL_SENTINEL_SECRET_NEVER_LEAK_T030!";
const SENTINEL_JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
const SENTINEL_INLINE_PASS: &str = "INLINE_SQL_SECRET_T030_98765!";

/// 带自动清理的临时沙箱目录（跨平台兼容 macOS / Linux / Windows）。
struct SandboxDir {
    path: PathBuf,
}

impl SandboxDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("opskeel-cli-{tag}-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("创建临时沙箱目录失败");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn child(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for SandboxDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct CliSandbox {
    _root: SandboxDir,
    data_dir: PathBuf,
    biz_db_path: PathBuf,
    prod_conn_id: Uuid,
    anchor_path: PathBuf,
}

impl CliSandbox {
    async fn setup(tag: &str) -> Self {
        let root = SandboxDir::new(tag);
        let data_dir = root.child("data");
        std::fs::create_dir_all(&data_dir).expect("创建 data_dir 失败");
        let biz_db_path = root.child("business.sqlite3");
        let anchor_path = root.child("external-anchor.json");

        seed_business_sqlite(&biz_db_path).await;

        let paths = DataPaths::from_dir(data_dir.clone());
        let dispatcher = Dispatcher::open_with_memory_secrets(
            &paths.vault_db,
            &paths.audit_db,
            DispatcherConfig::default(),
        )
        .await
        .expect("初始化沙箱 Dispatcher 失败");

        let human = Principal::Human {
            device: "test-desktop".into(),
        };

        let prod = dispatcher
            .create_connection(
                NewConnection::sqlite("prod-sqlite", biz_db_path.to_string_lossy().to_string()),
                None,
            )
            .await
            .expect("创建 prod-sqlite 失败");
        dispatcher
            .set_connection_environment(&human, prod.connection_ref(), Environment::Prod)
            .await
            .expect("设置 prod-sqlite 为生产环境失败");

        let dev = dispatcher
            .create_connection(
                NewConnection::sqlite("dev-sqlite", biz_db_path.to_string_lossy().to_string()),
                None,
            )
            .await
            .expect("创建 dev-sqlite 失败");
        dispatcher
            .set_connection_environment(&human, dev.connection_ref(), Environment::Dev)
            .await
            .expect("设置 dev-sqlite 为开发环境失败");

        // 未标注连接保持 Environment::Unknown（契约 §1 强制按生产判定）
        dispatcher
            .create_connection(
                NewConnection::sqlite(
                    "unlabeled-sqlite",
                    biz_db_path.to_string_lossy().to_string(),
                ),
                None,
            )
            .await
            .expect("创建 unlabeled-sqlite 失败");

        // 附加带哨兵密码的网络连接元数据（验证输出与审计零泄露）
        let sentinel_secret = SecretString::new(SENTINEL_CONN_SECRET);
        let mut net_conn = NewConnection::network(
            "prod-mysql-sentinel",
            ConnectionKind::Mysql,
            "127.0.0.1",
            Some(3306),
        );
        net_conn.username = Some("readonly_user".into());
        net_conn.database = Some("shop".into());
        dispatcher
            .create_connection(net_conn, Some(&sentinel_secret))
            .await
            .expect("创建哨兵连接失败");

        dispatcher.shutdown().await;

        Self {
            _root: root,
            data_dir,
            biz_db_path,
            prod_conn_id: prod.id,
            anchor_path,
        }
    }

    /// 启动真实编译出的 `opskeel` 二进制（无 tty 管道，`OPSKEEL_MEMORY_SECRETS=1`）。
    fn run_bin(&self, args: &[&str]) -> ProcessOutput {
        Command::new(env!("CARGO_BIN_EXE_opskeel"))
            .env("OPSKEEL_MEMORY_SECRETS", "1")
            .env_remove("OPSKEEL_DATA_DIR")
            .arg("--data-dir")
            .arg(&self.data_dir)
            .args(args)
            .output()
            .expect("启动 opskeel 二进制失败")
    }
}

async fn seed_business_sqlite(db_path: &Path) {
    let opts = SqliteConnectOptions::new()
        .filename(db_path)
        .create_if_missing(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .expect("打开业务沙箱 SQLite 失败");

    sqlx::query(
        "CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            password TEXT NOT NULL,
            api_token TEXT NOT NULL,
            note TEXT NOT NULL
        )",
    )
    .execute(&pool)
    .await
    .expect("建 users 表失败");

    sqlx::query("CREATE INDEX idx_users_name ON users(name)")
        .execute(&pool)
        .await
        .expect("建索引失败");

    sqlx::query(
        "CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL,
            amount INTEGER NOT NULL
        )",
    )
    .execute(&pool)
    .await
    .expect("建 orders 表失败");

    let mut tx = pool.begin().await.expect("开启事务失败");
    for i in 1..=230_i64 {
        let name = format!("user-{i}");
        let password = format!("SECRET_PASS_T030_ROW_{i}");
        let token = format!("tok_secret_t030_{i}");
        let note = if i == 1 {
            format!("bearer {SENTINEL_JWT}")
        } else {
            format!("normal note {i}")
        };
        sqlx::query(
            "INSERT INTO users (id, name, password, api_token, note) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(i)
        .bind(name)
        .bind(password)
        .bind(token)
        .bind(note)
        .execute(&mut *tx)
        .await
        .expect("插入 users 测试行失败");
    }
    sqlx::query("INSERT INTO orders (id, user_id, amount) VALUES (1, 1, 9900)")
        .execute(&mut *tx)
        .await
        .expect("插入 orders 测试行失败");
    tx.commit().await.expect("提交事务失败");
    pool.close().await;
}

fn parse_stdout_json(out: &ProcessOutput) -> Value {
    let text = String::from_utf8(out.stdout.clone()).expect("stdout 应为合法 UTF-8");
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("stdout 不是合法 JSON：{e}\n原始内容：\n{text}"))
}

fn assert_no_secret_leak(out: &ProcessOutput) {
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !combined.contains(SENTINEL_CONN_SECRET),
        "输出泄露了连接哨兵密码！"
    );
    assert!(
        !combined.contains("SECRET_PASS_T030_ROW_"),
        "输出泄露了 password 列原文！"
    );
    assert!(
        !combined.contains("tok_secret_t030_"),
        "输出泄露了 api_token 列原文！"
    );
    assert!(!combined.contains(SENTINEL_JWT), "输出泄露了 JWT 原文！");
    assert!(
        !combined.contains(SENTINEL_INLINE_PASS),
        "输出泄露了内联 SQL 密码原文！"
    );
}

#[tokio::test]
async fn e2e_prod_sqlite_sandbox_readonly_redaction_write_deny_and_audit() {
    let sb = CliSandbox::setup("prod-sandbox").await;

    // 1. db list（--json + 人类表格，核验零凭据泄露）
    let list_json_out = sb.run_bin(&["db", "list", "--json"]);
    assert_eq!(
        list_json_out.status.code(),
        Some(i32::from(EXIT_OK)),
        "db list 失败：{}",
        String::from_utf8_lossy(&list_json_out.stderr)
    );
    assert_no_secret_leak(&list_json_out);
    let list_val = parse_stdout_json(&list_json_out);
    assert_eq!(list_val["ok"], true);
    assert_eq!(list_val["command"], "db.list_connections");
    assert!(list_val["invocation_id"].as_str().is_some());
    assert!(list_val["audit_seq"].as_i64().is_some());
    let conns = list_val["output"]["body"]["value"]["connections"]
        .as_array()
        .expect("connections 应为数组");
    assert!(
        conns
            .iter()
            .any(|c| c["name"] == "prod-sqlite" && c["environment"] == "prod")
    );
    assert!(
        conns
            .iter()
            .any(|c| c["name"] == "unlabeled-sqlite" && c["effective_environment"] == "prod")
    );

    let list_human = sb.run_bin(&["db", "list", "--env", "prod", "--kind", "sqlite"]);
    assert_eq!(list_human.status.code(), Some(i32::from(EXIT_OK)));
    assert_no_secret_leak(&list_human);
    let list_text = String::from_utf8_lossy(&list_human.stdout);
    assert!(list_text.contains("prod-sqlite"));
    assert!(list_text.contains("unlabeled-sqlite"));
    assert!(!list_text.contains("dev-sqlite"));

    // 2. db schema（分别按连接名和按 UUID 解析 ConnectionRef）
    let schema_by_name = sb.run_bin(&["db", "schema", "--conn", "prod-sqlite", "--json"]);
    assert_eq!(schema_by_name.status.code(), Some(i32::from(EXIT_OK)));
    let schema_val = parse_stdout_json(&schema_by_name);
    assert_eq!(schema_val["ok"], true);
    assert_eq!(schema_val["command"], "db.schema");
    let tables = schema_val["output"]["body"]["value"]["databases"][0]["tables"]
        .as_array()
        .expect("tables 应为数组");
    assert!(tables.iter().any(|t| t["name"] == "users"));
    assert!(tables.iter().any(|t| t["name"] == "orders"));

    let prod_id_str = sb.prod_conn_id.to_string();
    let schema_by_uuid = sb.run_bin(&[
        "db",
        "schema",
        "--conn",
        &prod_id_str,
        "--table-pattern",
        "users",
    ]);
    assert_eq!(schema_by_uuid.status.code(), Some(i32::from(EXIT_OK)));
    let schema_human = String::from_utf8_lossy(&schema_by_uuid.stdout);
    assert!(schema_human.contains("users"));
    assert!(schema_human.contains("idx_users_name"));

    // 3. db explain（只读执行计划）
    let explain_out = sb.run_bin(&[
        "db",
        "explain",
        "--conn",
        "prod-sqlite",
        "SELECT id, name FROM users WHERE id = 1",
        "--json",
    ]);
    assert_eq!(explain_out.status.code(), Some(i32::from(EXIT_OK)));
    let explain_val = parse_stdout_json(&explain_out);
    assert_eq!(explain_val["ok"], true);
    assert_eq!(explain_val["command"], "db.explain");
    assert_eq!(explain_val["risk_level"], "L0");

    // 4. db query 只读（生产 L0，返回 230 行 → 自动脱敏 password/api_token/JWT + 自动 200 行限行截断）
    let query_json_out = sb.run_bin(&[
        "db",
        "query",
        "--conn",
        "prod-sqlite",
        "SELECT id, name, password, api_token, note FROM users WHERE id >= 1 ORDER BY id",
        "--json",
    ]);
    assert_eq!(query_json_out.status.code(), Some(i32::from(EXIT_OK)));
    assert_no_secret_leak(&query_json_out);
    let query_val = parse_stdout_json(&query_json_out);
    assert_eq!(query_val["ok"], true);
    assert_eq!(query_val["command"], "db.query");
    assert_eq!(query_val["decision"], "allow");
    assert_eq!(query_val["risk_level"], "L0");
    assert_eq!(query_val["truncated"], true);
    assert!(query_val["truncation_summary"].is_object());
    assert_eq!(query_val["truncation_summary"]["original_rows"], 230);
    assert_eq!(query_val["truncation_summary"]["kept_rows"], 200);
    assert!(
        query_val["redaction_stats"]["masked_values"]
            .as_u64()
            .unwrap_or(0)
            >= 400
    );
    assert!(
        query_val["redaction_stats"]["value_redactions"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );

    let rows = query_val["output"]["body"]["rows"]
        .as_array()
        .expect("rows 应为数组");
    assert_eq!(rows.len(), 200, "自动主体必须受 200 行上限限行");
    assert_eq!(rows[0][0], 1);
    assert_eq!(rows[0][1], "user-1");
    assert_eq!(rows[0][2], "***");
    assert_eq!(rows[0][3], "***");
    assert!(
        rows[0][4].as_str().unwrap_or("").contains("[已脱敏:"),
        "JWT 应被值内容脱敏，实际：{:?}",
        rows[0][4]
    );

    // 人类可读输出同样脱敏与截断提示
    let query_human_out = sb.run_bin(&[
        "db",
        "query",
        "--conn",
        "prod-sqlite",
        "SELECT id, name, password FROM users WHERE id <= 2 ORDER BY id",
    ]);
    assert_eq!(query_human_out.status.code(), Some(i32::from(EXIT_OK)));
    assert_no_secret_leak(&query_human_out);
    let query_human = String::from_utf8_lossy(&query_human_out.stdout);
    assert!(query_human.contains("user-1"));
    assert!(query_human.contains("***"));
    assert!(query_human.contains("[脱敏]"));

    // 5. dev-sqlite 无 WHERE 全表扫描（L1）→ 自动主体开发环境放行，自动附加 LIMIT 并限行脱敏
    let dev_scan = sb.run_bin(&[
        "db",
        "query",
        "--conn",
        "dev-sqlite",
        "SELECT id, name, password FROM users",
        "--json",
    ]);
    assert_eq!(dev_scan.status.code(), Some(i32::from(EXIT_OK)));
    assert_no_secret_leak(&dev_scan);
    let dev_val = parse_stdout_json(&dev_scan);
    assert_eq!(dev_val["risk_level"], "L1");
    assert_eq!(dev_val["truncated"], true);

    // 6. prod-sqlite 无 WHERE 全表扫描（L1）→ 生产 L1 需审批，无桌面审批在线 → 退出码 3
    let prod_scan = sb.run_bin(&[
        "db",
        "query",
        "--conn",
        "prod-sqlite",
        "SELECT * FROM users",
        "--json",
    ]);
    assert_eq!(
        prod_scan.status.code(),
        Some(i32::from(EXIT_POLICY_OR_APPROVAL))
    );
    let prod_scan_val = parse_stdout_json(&prod_scan);
    assert_eq!(prod_scan_val["ok"], false);
    assert_eq!(prod_scan_val["exit_code"], EXIT_POLICY_OR_APPROVAL);
    assert_eq!(prod_scan_val["error"]["code"], "desktop_offline");

    // 7. 生产写语句（L2 / L3 / L4 及未标注连接写语句）→ 策略硬拒绝，退出码 3，审计记录 cli:notty
    let prod_write_sql = format!(
        "UPDATE users SET name = 'hacked', password = '{SENTINEL_INLINE_PASS}' WHERE id = 1"
    );
    let write_l2 = sb.run_bin(&[
        "db",
        "query",
        "--conn",
        "prod-sqlite",
        &prod_write_sql,
        "--json",
    ]);
    assert_eq!(
        write_l2.status.code(),
        Some(i32::from(EXIT_POLICY_OR_APPROVAL))
    );
    assert_no_secret_leak(&write_l2);
    let write_l2_val = parse_stdout_json(&write_l2);
    assert_eq!(write_l2_val["ok"], false);
    assert_eq!(write_l2_val["exit_code"], EXIT_POLICY_OR_APPROVAL);
    assert_eq!(write_l2_val["error"]["code"], "policy_denied");

    let write_l3 = sb.run_bin(&[
        "db",
        "query",
        "--conn",
        "prod-sqlite",
        "UPDATE users SET name = 'hacked-all'",
    ]);
    assert_eq!(
        write_l3.status.code(),
        Some(i32::from(EXIT_POLICY_OR_APPROVAL))
    );
    assert!(
        String::from_utf8_lossy(&write_l3.stderr).contains("退出码 3"),
        "人类模式错误应写 stderr 并标明退出码 3"
    );

    let write_unknown_env = sb.run_bin(&[
        "db",
        "query",
        "--conn",
        "unlabeled-sqlite",
        "DELETE FROM users WHERE id = 1",
        "--json",
    ]);
    assert_eq!(
        write_unknown_env.status.code(),
        Some(i32::from(EXIT_POLICY_OR_APPROVAL)),
        "未标注环境必须按生产判定并拒绝自动主体写操作"
    );

    // 直接校验底层 SQLite 业务库未被任何被拒写语句改动
    let opts = SqliteConnectOptions::new().filename(&sb.biz_db_path);
    let check_pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .expect("直连业务库核验失败");
    let (row_name, row_pass): (String, String) =
        sqlx::query_as("SELECT name, password FROM users WHERE id = 1")
            .fetch_one(&check_pool)
            .await
            .expect("读取 users 第 1 行失败");
    assert_eq!(row_name, "user-1");
    assert_eq!(row_pass, "SECRET_PASS_T030_ROW_1");
    let (total_users,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
        .fetch_one(&check_pool)
        .await
        .expect("统计 users 行数失败");
    assert_eq!(total_users, 230);
    check_pool.close().await;

    // 8. audit search：验证被拒写操作记录了 cli:notty 且无内联明文密码泄露
    let audit_denied = sb.run_bin(&[
        "audit",
        "search",
        "--principal-kind",
        "cli",
        "--capability",
        "db.query",
        "--decision",
        "denied",
        "--limit",
        "20",
        "--json",
    ]);
    assert_eq!(audit_denied.status.code(), Some(i32::from(EXIT_OK)));
    assert_no_secret_leak(&audit_denied);
    let denied_val = parse_stdout_json(&audit_denied);
    assert_eq!(denied_val["ok"], true);
    let denied_records = denied_val["records"].as_array().expect("records 应为数组");
    assert!(
        denied_records.len() >= 4,
        "应记录至少 4 条被拒 db.query 审计，实际：{}",
        denied_records.len()
    );
    for rec in denied_records {
        assert_eq!(rec["principal_kind"], "cli");
        assert_eq!(rec["principal_label"], "cli:notty");
        assert_eq!(rec["decision"], "denied");
    }

    // 审计分页测试（--limit + --before-seq）
    let page1 = sb.run_bin(&["audit", "search", "--limit", "2", "--json"]);
    assert_eq!(page1.status.code(), Some(i32::from(EXIT_OK)));
    let page1_val = parse_stdout_json(&page1);
    let cursor = page1_val["next_cursor"]
        .as_i64()
        .expect("记录超过 2 条时应返回 next_cursor");
    let cursor_str = cursor.to_string();
    let page2 = sb.run_bin(&[
        "audit",
        "search",
        "--limit",
        "2",
        "--before-seq",
        &cursor_str,
        "--json",
    ]);
    assert_eq!(page2.status.code(), Some(i32::from(EXIT_OK)));
    let page2_val = parse_stdout_json(&page2);
    let page2_first_seq = page2_val["records"][0]["seq"].as_i64().unwrap();
    assert!(page2_first_seq < cursor);

    // 9. audit verify + anchor-export + 追加新审计 + anchor-verify
    let verify_ok = sb.run_bin(&["audit", "verify", "--json"]);
    assert_eq!(verify_ok.status.code(), Some(i32::from(EXIT_OK)));
    let verify_ok_val = parse_stdout_json(&verify_ok);
    assert_eq!(verify_ok_val["ok"], true);
    assert_eq!(verify_ok_val["intact"], true);
    let rows_before_anchor = verify_ok_val["rows"].as_u64().unwrap();
    assert!(rows_before_anchor >= 8);

    let anchor_path_str = sb.anchor_path.to_string_lossy().to_string();
    let anchor_exp = sb.run_bin(&[
        "audit",
        "anchor-export",
        "--output",
        &anchor_path_str,
        "--json",
    ]);
    assert_eq!(anchor_exp.status.code(), Some(i32::from(EXIT_OK)));
    let anchor_exp_val = parse_stdout_json(&anchor_exp);
    assert_eq!(anchor_exp_val["anchor"]["rows"], rows_before_anchor);

    // 追加 1 条新审计，再校验外部锚点（应识别 appended_rows == 1）
    let extra_list = sb.run_bin(&["db", "list", "--json"]);
    assert_eq!(extra_list.status.code(), Some(i32::from(EXIT_OK)));

    let anchor_ver = sb.run_bin(&["audit", "anchor-verify", &anchor_path_str, "--json"]);
    assert_eq!(anchor_ver.status.code(), Some(i32::from(EXIT_OK)));
    let anchor_ver_val = parse_stdout_json(&anchor_ver);
    assert_eq!(anchor_ver_val["verified"], true);
    assert_eq!(anchor_ver_val["appended_rows"], 1);

    // 10. mcp grants（只读查看）
    let grants_out = sb.run_bin(&["mcp", "grants", "--json"]);
    assert_eq!(grants_out.status.code(), Some(i32::from(EXIT_OK)));
    let grants_val = parse_stdout_json(&grants_out);
    assert_eq!(grants_val["ok"], true);
    assert_eq!(grants_val["command"], "mcp.grants");
    assert_eq!(grants_val["count"], 0);
}

#[tokio::test]
async fn tty_true_is_still_automated_and_logged_as_cli_tty() {
    let sb = CliSandbox::setup("tty-guard").await;
    let paths = DataPaths::from_dir(sb.data_dir.clone());
    let dispatcher = Dispatcher::open_with_memory_secrets(
        &paths.vault_db,
        &paths.audit_db,
        DispatcherConfig::default(),
    )
    .await
    .expect("打开沙箱 Dispatcher 失败");

    // 模拟交互式终端 tty = true 对生产执行写操作：依然必须按自动主体硬拒绝（退出码 3）！
    let write_cli = Cli::try_parse_from([
        "opskeel",
        "--json",
        "db",
        "query",
        "--conn",
        "prod-sqlite",
        "UPDATE users SET name = 'tty-bypass' WHERE id = 1",
    ])
    .expect("解析写命令失败");
    let write_err = execute_command(
        &dispatcher,
        &write_cli.command,
        Duration::from_secs(10),
        true,
    )
    .await
    .expect_err("即使 tty=true，生产写操作也必须被拒绝");
    assert_eq!(write_err.exit_code(), EXIT_POLICY_OR_APPROVAL);
    let write_json: Value =
        serde_json::from_str(&render_error(&write_err, true)).expect("错误 JSON 应合法");
    assert_eq!(write_json["ok"], false);
    assert_eq!(write_json["error"]["code"], "policy_denied");

    // 模拟交互式终端 tty = true 执行生产只读查询：放行但仍强制脱敏（区别于 Human 原值）！
    let read_cli = Cli::try_parse_from([
        "opskeel",
        "--json",
        "db",
        "query",
        "--conn",
        "prod-sqlite",
        "SELECT id, password FROM users WHERE id = 1",
    ])
    .expect("解析读命令失败");
    let read_out = execute_command(
        &dispatcher,
        &read_cli.command,
        Duration::from_secs(10),
        true,
    )
    .await
    .expect("生产 L0 只读应放行");
    let read_str = read_out.render_json().expect("渲染 JSON 失败");
    assert!(!read_str.contains("SECRET_PASS_T030_ROW_1"));
    let read_json: Value = serde_json::from_str(&read_str).expect("输出应为合法 JSON");
    assert_eq!(read_json["output"]["body"]["rows"][0][1], "***");

    // 审计日志中这两次调用必须标注为 cli:tty
    let audit_cli = Cli::try_parse_from([
        "opskeel",
        "--json",
        "audit",
        "search",
        "--principal-kind",
        "cli",
        "--limit",
        "10",
    ])
    .expect("解析审计检索失败");
    let audit_out = execute_command(
        &dispatcher,
        &audit_cli.command,
        Duration::from_secs(10),
        false,
    )
    .await
    .expect("audit search 失败");
    let audit_json: Value = serde_json::from_str(&audit_out.render_json().unwrap()).unwrap();
    let records = audit_json["records"].as_array().unwrap();
    assert_eq!(records.len(), 2);
    assert!(records.iter().all(|r| r["principal_label"] == "cli:tty"));

    dispatcher.shutdown().await;
}

#[tokio::test]
async fn exit_codes_for_args_missing_conn_policy_violation_tampered_audit_and_mvp_caps() {
    let sb = CliSandbox::setup("exit-codes").await;

    // 退出码 2：连接名不存在
    let bad_conn = sb.run_bin(&[
        "db",
        "query",
        "--conn",
        "no-such-conn",
        "SELECT 1",
        "--json",
    ]);
    assert_eq!(bad_conn.status.code(), Some(i32::from(EXIT_ARG_OR_CONN)));
    let bad_conn_val = parse_stdout_json(&bad_conn);
    assert_eq!(bad_conn_val["ok"], false);
    assert_eq!(bad_conn_val["exit_code"], EXIT_ARG_OR_CONN);
    assert_eq!(bad_conn_val["error"]["code"], "connection_not_found");

    // 退出码 2：合法 UUID 但不存在（经 Dispatcher 落审计后返回 target_not_found）
    let missing_uuid = Uuid::now_v7().to_string();
    let bad_uuid = sb.run_bin(&["db", "query", "--conn", &missing_uuid, "SELECT 1", "--json"]);
    assert_eq!(bad_uuid.status.code(), Some(i32::from(EXIT_ARG_OR_CONN)));
    let bad_uuid_val = parse_stdout_json(&bad_uuid);
    assert_eq!(bad_uuid_val["error"]["code"], "target_not_found");

    // 退出码 2：参数非法（--timeout-secs 0、clap 缺少必填 SQL、锚点文件不存在）
    let zero_timeout = sb.run_bin(&["--timeout-secs", "0", "db", "list", "--json"]);
    assert_eq!(
        zero_timeout.status.code(),
        Some(i32::from(EXIT_ARG_OR_CONN))
    );
    let missing_sql = sb.run_bin(&["db", "query", "--conn", "prod-sqlite", "--json"]);
    assert_eq!(missing_sql.status.code(), Some(i32::from(EXIT_ARG_OR_CONN)));
    let missing_sql_val = parse_stdout_json(&missing_sql);
    assert_eq!(missing_sql_val["error"]["code"], "invalid_argument");

    let missing_anchor_path = sb.data_dir.join("missing-anchor.json");
    let missing_anchor_str = missing_anchor_path.to_string_lossy().to_string();
    let missing_anchor = sb.run_bin(&["audit", "anchor-verify", &missing_anchor_str, "--json"]);
    assert_eq!(
        missing_anchor.status.code(),
        Some(i32::from(EXIT_ARG_OR_CONN))
    );

    // 退出码 2：含多字节中文的非法 RFC 3339 时间戳绝不能 panic，须返回合法 --json 错误
    let non_ascii_ts = sb.run_bin(&[
        "audit",
        "search",
        "--since",
        "2026-12-22T10:00:1中",
        "--json",
    ]);
    assert_eq!(
        non_ascii_ts.status.code(),
        Some(i32::from(EXIT_ARG_OR_CONN))
    );
    let non_ascii_val = parse_stdout_json(&non_ascii_ts);
    assert_eq!(non_ascii_val["ok"], false);
    assert_eq!(non_ascii_val["error"]["code"], "invalid_argument");

    // 退出码 2：非 UTF-8 本地导入文件返回 invalid_argument
    let bad_utf8_file = sb.data_dir.join("bad-utf8.sql");
    std::fs::write(&bad_utf8_file, [0xff_u8, 0xfe, 0x00, 0x80]).expect("写入非 UTF-8 夹具失败");
    let bad_utf8_str = bad_utf8_file.to_string_lossy().to_string();
    let bad_utf8_out = sb.run_bin(&[
        "db",
        "import",
        "--conn",
        "prod-sqlite",
        "--input",
        &bad_utf8_str,
        "--json",
    ]);
    assert_eq!(
        bad_utf8_out.status.code(),
        Some(i32::from(EXIT_ARG_OR_CONN))
    );
    let bad_utf8_val = parse_stdout_json(&bad_utf8_out);
    assert_eq!(bad_utf8_val["ok"], false);
    assert_eq!(bad_utf8_val["error"]["code"], "invalid_argument");

    // 真实已注册 MVP 扩展能力 CLI 端到端校验（默认已装配 MvpFull 全部 15 项能力）
    // 1) db export（生产带 WHERE 且 --limit <= 1000 为 L0 脱敏导出 → 退出码 0；同时验证 --output 落盘与 dev --table 导出）
    let export_file = sb.data_dir.join("prod-users-export.json");
    let export_file_str = export_file.to_string_lossy().to_string();
    let export_prod_ok = sb.run_bin(&[
        "db",
        "export",
        "--conn",
        "prod-sqlite",
        "--sql",
        "SELECT id, name, password, api_token, note FROM users WHERE id <= 3 ORDER BY id",
        "--format",
        "json",
        "--limit",
        "10",
        "--output",
        &export_file_str,
        "--json",
    ]);
    assert_eq!(
        export_prod_ok.status.code(),
        Some(i32::from(EXIT_OK)),
        "生产有界只读 db export 应返回退出码 0，stderr={}\nstdout={}",
        String::from_utf8_lossy(&export_prod_ok.stderr),
        String::from_utf8_lossy(&export_prod_ok.stdout)
    );
    assert_no_secret_leak(&export_prod_ok);
    let export_val = parse_stdout_json(&export_prod_ok);
    assert_eq!(export_val["ok"], true);
    assert_eq!(export_val["command"], "db.export");
    assert_eq!(export_val["risk_level"], "L0");
    let exported_text = export_val["output"]["body"]["text"]
        .as_str()
        .expect("db.export 应返回文本导出结果");
    let exported_rows: Vec<Value> =
        serde_json::from_str(exported_text).expect("JSON 导出内容应为合法数组");
    assert_eq!(exported_rows.len(), 3);
    assert_eq!(exported_rows[0]["name"], "user-1");
    assert_eq!(exported_rows[0]["password"], "***");
    assert_eq!(exported_rows[0]["api_token"], "***");
    let file_text = std::fs::read_to_string(&export_file).expect("读取导出文件失败");
    assert!(!file_text.contains("SECRET_PASS_T030_ROW_"));
    assert!(!file_text.contains(SENTINEL_JWT));

    // dev-sqlite 经 --table + --limit 导出（L1 自动主体开发环境放行且强制脱敏）→ 退出码 0
    let export_dev_table = sb.run_bin(&[
        "db",
        "export",
        "--conn",
        "dev-sqlite",
        "--table",
        "users",
        "--format",
        "csv",
        "--limit",
        "5",
        "--json",
    ]);
    assert_eq!(export_dev_table.status.code(), Some(i32::from(EXIT_OK)));
    assert_no_secret_leak(&export_dev_table);
    let dev_csv = parse_stdout_json(&export_dev_table)["output"]["body"]["text"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(dev_csv.starts_with("id,name,password,api_token,note"));
    assert_eq!(dev_csv.lines().count(), 6, "表头 + 5 行限行");

    // prod-sqlite 经 --table 无 WHERE 导出（L1 生产需桌面审批，无桌面在线 → 退出码 3）
    let export_prod_scan = sb.run_bin(&[
        "db",
        "export",
        "--conn",
        "prod-sqlite",
        "--table",
        "users",
        "--format",
        "csv",
        "--json",
    ]);
    assert_eq!(
        export_prod_scan.status.code(),
        Some(i32::from(EXIT_POLICY_OR_APPROVAL))
    );
    assert_eq!(
        parse_stdout_json(&export_prod_scan)["error"]["code"],
        "desktop_offline"
    );

    // 2) db edit-rows 与 db import 在生产连接被策略硬拒（退出码 3）且审计留痕 cli:notty
    let edit_rows_prod = sb.run_bin(&[
        "db",
        "edit-rows",
        "--conn",
        "prod-sqlite",
        "--table",
        "users",
        "--changes",
        r#"[{"op":"update","primary_key":{"id":1},"values":{"name":"hacked"}}]"#,
        "--json",
    ]);
    assert_eq!(
        edit_rows_prod.status.code(),
        Some(i32::from(EXIT_POLICY_OR_APPROVAL)),
        "生产 db edit-rows 必须被策略硬拒返回退出码 3，stdout={}",
        String::from_utf8_lossy(&edit_rows_prod.stdout)
    );
    assert_eq!(
        parse_stdout_json(&edit_rows_prod)["error"]["code"],
        "policy_denied"
    );

    // 非法 edits Schema 仍返回参数错误（退出码 2）并写审计
    let edit_rows_bad_schema = sb.run_bin(&[
        "db",
        "edit-rows",
        "--conn",
        "prod-sqlite",
        "--table",
        "users",
        "--changes",
        r#"[{"bad_field":1}]"#,
        "--json",
    ]);
    assert_eq!(
        edit_rows_bad_schema.status.code(),
        Some(i32::from(EXIT_ARG_OR_CONN))
    );
    assert_eq!(
        parse_stdout_json(&edit_rows_bad_schema)["error"]["code"],
        "invalid_params"
    );

    let seed_sql = sb.data_dir.join("seed-import.sql");
    std::fs::write(
        &seed_sql,
        "INSERT INTO orders (id, user_id, amount) VALUES (2, 1, 100);",
    )
    .expect("写入导入夹具失败");
    let seed_sql_str = seed_sql.to_string_lossy().to_string();

    let import_prod = sb.run_bin(&[
        "db",
        "import",
        "--conn",
        "prod-sqlite",
        "--input",
        &seed_sql_str,
        "--format",
        "sql",
        "--json",
    ]);
    assert_eq!(
        import_prod.status.code(),
        Some(i32::from(EXIT_POLICY_OR_APPROVAL)),
        "生产 db import 必须被策略硬拒返回退出码 3，stdout={}",
        String::from_utf8_lossy(&import_prod.stdout)
    );
    assert_eq!(
        parse_stdout_json(&import_prod)["error"]["code"],
        "policy_denied"
    );

    // 3) 跨连接类型（对 SQLite 连接调用 redis / ssh / sftp）：
    //    能力 assess 判定连接类型不匹配返回 ParseFailed(L3)，在 Prod 硬拒 policy_denied（退出码 3），
    //    在 Dev 无桌面审批时返回 desktop_offline（退出码 3），且全部写入各自能力的 cli:notty 审计。
    let cross_kind_prod_commands: Vec<(&str, Vec<&str>)> = vec![
        (
            "redis.scan",
            vec![
                "redis",
                "scan",
                "--conn",
                "prod-sqlite",
                "--pattern",
                "u:*",
                "--json",
            ],
        ),
        (
            "redis.get",
            vec![
                "redis",
                "get",
                "--conn",
                "prod-sqlite",
                "u:1",
                "--decode",
                "--json",
            ],
        ),
        (
            "redis.command",
            vec![
                "redis",
                "command",
                "--conn",
                "prod-sqlite",
                "GET",
                "u:1",
                "--json",
            ],
        ),
        (
            "ssh.exec",
            vec!["ssh", "exec", "--conn", "prod-sqlite", "uname -a", "--json"],
        ),
        (
            "ssh.tail_log",
            vec![
                "ssh",
                "tail-log",
                "--conn",
                "prod-sqlite",
                "/var/log/app.log",
                "--lines",
                "20",
                "--json",
            ],
        ),
        (
            "sftp.list",
            vec![
                "sftp",
                "list",
                "--conn",
                "prod-sqlite",
                "/var/log",
                "--json",
            ],
        ),
        (
            "sftp.read",
            vec![
                "sftp",
                "read",
                "--conn",
                "prod-sqlite",
                "/etc/hosts",
                "--json",
            ],
        ),
        (
            "sftp.write",
            vec![
                "sftp",
                "write",
                "--conn",
                "prod-sqlite",
                "/tmp/x.txt",
                "--content",
                "hi",
                "--json",
            ],
        ),
    ];
    for (cap_id, argv) in &cross_kind_prod_commands {
        let out = sb.run_bin(argv);
        assert_eq!(
            out.status.code(),
            Some(i32::from(EXIT_POLICY_OR_APPROVAL)),
            "跨连接类型调用 {cap_id} ({argv:?}) 在生产连接应返回退出码 3，实际：{:?}\nstdout={}\nstderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let val = parse_stdout_json(&out);
        assert_eq!(val["ok"], false);
        assert_eq!(val["error"]["code"], "policy_denied");
    }

    // 在 dev-sqlite（非生产）上验证跨连接类型 L3 行为：
    // - ssh.exec（supports_preview=true）跨连接无法预览按契约 §7 由 L3 升档 L4 → policy_denied（退出码 3）；
    // - ssh.tail_log（supports_preview=false）L3 进入审批，无桌面审批在线 → desktop_offline（退出码 3）。
    let cross_kind_dev_exec =
        sb.run_bin(&["ssh", "exec", "--conn", "dev-sqlite", "uname -a", "--json"]);
    assert_eq!(
        cross_kind_dev_exec.status.code(),
        Some(i32::from(EXIT_POLICY_OR_APPROVAL))
    );
    assert_eq!(
        parse_stdout_json(&cross_kind_dev_exec)["error"]["code"],
        "policy_denied"
    );

    let cross_kind_dev_tail = sb.run_bin(&[
        "ssh",
        "tail-log",
        "--conn",
        "dev-sqlite",
        "/var/log/app.log",
        "--lines",
        "10",
        "--json",
    ]);
    assert_eq!(
        cross_kind_dev_tail.status.code(),
        Some(i32::from(EXIT_POLICY_OR_APPROVAL))
    );
    assert_eq!(
        parse_stdout_json(&cross_kind_dev_tail)["error"]["code"],
        "desktop_offline"
    );

    // 确认 db.edit_rows / db.import / redis.* / ssh.* / sftp.* 拒绝记录均准确写入 cli:notty 审计
    for cap_id in [
        "db.edit_rows",
        "db.import",
        "redis.scan",
        "redis.get",
        "redis.command",
        "ssh.exec",
        "ssh.tail_log",
        "sftp.list",
        "sftp.read",
        "sftp.write",
    ] {
        let audit_out = sb.run_bin(&[
            "audit",
            "search",
            "--capability",
            cap_id,
            "--decision",
            "denied",
            "--limit",
            "10",
            "--json",
        ]);
        assert_eq!(audit_out.status.code(), Some(i32::from(EXIT_OK)));
        let val = parse_stdout_json(&audit_out);
        let recs = val["records"].as_array().expect("records 应为数组");
        assert!(!recs.is_empty(), "能力 {cap_id} 的拒审调用必须写入审计日志");
        assert!(
            recs.iter().all(|r| r["principal_label"] == "cli:notty"),
            "CLI 非交互管道调用审计必须标注 cli:notty"
        );
    }

    // 4) 保留真正的未知能力断言：经 Dispatcher::invoke 拒绝记入 meta.unknown 并映射为退出码 4
    {
        let paths = DataPaths::from_dir(sb.data_dir.clone());
        let dispatcher = Dispatcher::open_with_memory_secrets(
            &paths.vault_db,
            &paths.audit_db,
            DispatcherConfig::default(),
        )
        .await
        .expect("打开沙箱 Dispatcher 失败");
        let unknown_err = dispatcher
            .invoke(
                "ghost.nonexistent_cap",
                serde_json::json!({}),
                InvokeRequest {
                    principal: Principal::Cli { tty: false },
                    target: None,
                    parent: None,
                    timeout: Duration::from_secs(5),
                },
            )
            .await
            .expect_err("未知能力必须被 Dispatcher 拒绝");
        let cli_err = CliError::from(unknown_err);
        assert_eq!(cli_err.exit_code(), EXIT_EXEC_OR_AUDIT);
        assert_eq!(cli_err.error_code(), "unknown_capability");
        dispatcher.shutdown().await;
    }

    let unknown_audit = sb.run_bin(&[
        "audit",
        "search",
        "--capability",
        CAP_META_UNKNOWN,
        "--limit",
        "20",
        "--json",
    ]);
    assert_eq!(unknown_audit.status.code(), Some(i32::from(EXIT_OK)));
    let unknown_val = parse_stdout_json(&unknown_audit);
    assert_eq!(unknown_val["count"].as_u64(), Some(1));

    // 退出码 4：先导出外部锚点，再模拟链尾截断，`audit anchor-verify` 必须检出截断并返回退出码 4
    let anchor_str = sb.anchor_path.to_string_lossy().to_string();
    let exp_out = sb.run_bin(&["audit", "anchor-export", "--output", &anchor_str, "--json"]);
    assert_eq!(exp_out.status.code(), Some(i32::from(EXIT_OK)));

    let audit_db = sb.data_dir.join("audit.sqlite3");
    truncate_last_audit_row(&audit_db).await;
    let anchor_trunc = sb.run_bin(&["audit", "anchor-verify", &anchor_str, "--json"]);
    assert_eq!(
        anchor_trunc.status.code(),
        Some(i32::from(EXIT_EXEC_OR_AUDIT))
    );
    let trunc_val = parse_stdout_json(&anchor_trunc);
    assert_eq!(trunc_val["ok"], false);
    assert_eq!(trunc_val["error"]["code"], "audit_chain_truncated");

    // 退出码 4：篡改审计库哈希后 `audit verify` 必须检出断裂并返回退出码 4
    tamper_audit_hash(&audit_db).await;
    let verify_broken = sb.run_bin(&["audit", "verify", "--json"]);
    assert_eq!(
        verify_broken.status.code(),
        Some(i32::from(EXIT_EXEC_OR_AUDIT))
    );
    let broken_val = parse_stdout_json(&verify_broken);
    assert_eq!(broken_val["ok"], false);
    assert_eq!(broken_val["error"]["code"], "audit_chain_broken");

    // 退出码 3：越界 policy.toml（企图放宽自动 · 生产 · L3）必须拒绝生效并返回退出码 3（契约用例 #12）
    let policy_sb = SandboxDir::new("bad-policy");
    let bad_policy = r#"
[[rule]]
name = "非法放宽生产L3"
match = { environment = "prod", principal = "cli", risk = "L3" }
decision = "allow"
"#;
    std::fs::write(policy_sb.child("policy.toml"), bad_policy).expect("写入 policy.toml 失败");
    let bad_policy_out = Command::new(env!("CARGO_BIN_EXE_opskeel"))
        .env("OPSKEEL_MEMORY_SECRETS", "1")
        .arg("--data-dir")
        .arg(policy_sb.path())
        .args(["db", "list", "--json"])
        .output()
        .expect("启动 opskeel 失败");
    assert_eq!(
        bad_policy_out.status.code(),
        Some(i32::from(EXIT_POLICY_OR_APPROVAL))
    );
    let bad_policy_val = parse_stdout_json(&bad_policy_out);
    assert_eq!(bad_policy_val["error"]["code"], "policy_config_error");

    // 退出码 3（fail-closed）：policy.toml 为语法非法 TOML、目录或悬空软链时均绝不可静默回退
    let syntax_err_sb = SandboxDir::new("syntax-policy");
    std::fs::write(
        syntax_err_sb.child("policy.toml"),
        "[[rule]\nnot valid toml",
    )
    .expect("写入非法 TOML 失败");
    let syntax_out = Command::new(env!("CARGO_BIN_EXE_opskeel"))
        .env("OPSKEEL_MEMORY_SECRETS", "1")
        .arg("--data-dir")
        .arg(syntax_err_sb.path())
        .args(["db", "list", "--json"])
        .output()
        .expect("启动 opskeel 失败");
    assert_eq!(
        syntax_out.status.code(),
        Some(i32::from(EXIT_POLICY_OR_APPROVAL))
    );
    assert_eq!(
        parse_stdout_json(&syntax_out)["error"]["code"],
        "policy_config_error"
    );

    let dir_policy_sb = SandboxDir::new("dir-policy");
    std::fs::create_dir(dir_policy_sb.child("policy.toml")).expect("创建 policy.toml 目录失败");
    let dir_policy_out = Command::new(env!("CARGO_BIN_EXE_opskeel"))
        .env("OPSKEEL_MEMORY_SECRETS", "1")
        .arg("--data-dir")
        .arg(dir_policy_sb.path())
        .args(["db", "list", "--json"])
        .output()
        .expect("启动 opskeel 失败");
    assert_eq!(
        dir_policy_out.status.code(),
        Some(i32::from(EXIT_POLICY_OR_APPROVAL))
    );
    assert_eq!(
        parse_stdout_json(&dir_policy_out)["error"]["code"],
        "policy_config_error"
    );

    #[cfg(unix)]
    {
        let dangling_sb = SandboxDir::new("dangling-policy");
        std::os::unix::fs::symlink(
            dangling_sb.child("does-not-exist.toml"),
            dangling_sb.child("policy.toml"),
        )
        .expect("创建悬空软链失败");
        let dangling_out = Command::new(env!("CARGO_BIN_EXE_opskeel"))
            .env("OPSKEEL_MEMORY_SECRETS", "1")
            .arg("--data-dir")
            .arg(dangling_sb.path())
            .args(["db", "list", "--json"])
            .output()
            .expect("启动 opskeel 失败");
        assert_eq!(
            dangling_out.status.code(),
            Some(i32::from(EXIT_POLICY_OR_APPROVAL)),
            "悬空 policy.toml 软链必须 fail-closed 拒执行"
        );
        assert_eq!(
            parse_stdout_json(&dangling_out)["error"]["code"],
            "policy_config_error"
        );
    }
}

#[tokio::test]
async fn mcp_grants_readonly_filters_active_revoked_and_client() {
    let dispatcher = Dispatcher::open_in_memory(DispatcherConfig::default())
        .await
        .expect("打开内存 Dispatcher 失败");

    let g1 = dispatcher
        .grant_mcp_read_only("cursor", None, None, Some("开发只读".into()))
        .expect("创建 cursor 授权失败");
    let _g2 = dispatcher
        .grant_mcp_read_only("claude-code", None, None, Some("分析只读".into()))
        .expect("创建 claude-code 授权失败");
    assert!(dispatcher.revoke_mcp_grant(g1.id));

    // 默认仅展示当前有效授权（排除已撤销的 cursor）
    let active_cmd = DomainCommand::Mcp {
        action: McpAction::Grants(McpGrantsArgs {
            client: None,
            all: false,
        }),
    };
    let active_out = execute_command(&dispatcher, &active_cmd, Duration::from_secs(5), false)
        .await
        .expect("mcp grants 执行失败");
    let active_json: Value = serde_json::from_str(&active_out.render_json().unwrap()).unwrap();
    assert_eq!(active_json["count"], 1);
    assert_eq!(active_json["grants"][0]["client"], "claude-code");

    // --all --client cursor 展示已撤销记录
    let all_cursor_cmd = DomainCommand::Mcp {
        action: McpAction::Grants(McpGrantsArgs {
            client: Some("cursor".into()),
            all: true,
        }),
    };
    let cursor_out = execute_command(&dispatcher, &all_cursor_cmd, Duration::from_secs(5), false)
        .await
        .expect("mcp grants --all 执行失败");
    let cursor_json: Value = serde_json::from_str(&cursor_out.render_json().unwrap()).unwrap();
    assert_eq!(cursor_json["count"], 1);
    assert_eq!(cursor_json["grants"][0]["revoked"], true);
    let cursor_human = cursor_out.render_human();
    assert!(cursor_human.contains("cursor"));
    assert!(cursor_human.contains("revoked"));

    // 顺带验证 Cli::command() 可对帮助子命令正常解析
    let _ = <Cli as clap::CommandFactory>::command();
    dispatcher.shutdown().await;
}

/// 模拟外部绕过触发器删除审计库最后一行（链尾截断），用于实测 `audit anchor-verify` 检出截断。
async fn truncate_last_audit_row(audit_db: &Path) {
    let opts = SqliteConnectOptions::new().filename(audit_db);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .expect("打开审计 SQLite 失败");

    drop_audit_triggers(&pool).await;
    sqlx::query("DELETE FROM audit_events WHERE seq = (SELECT MAX(seq) FROM audit_events)")
        .execute(&pool)
        .await
        .expect("截断最后一行审计失败");
    pool.close().await;
}

/// 模拟外部恶意绕过只追加触发器篡改审计表第 1 行哈希，用于实测 `audit verify` 断裂检出。
async fn tamper_audit_hash(audit_db: &Path) {
    let opts = SqliteConnectOptions::new().filename(audit_db);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .expect("打开审计 SQLite 失败");

    drop_audit_triggers(&pool).await;
    sqlx::query("UPDATE audit_events SET hash = '0000000000000000000000000000000000000000000000000000000000000000' WHERE seq = 1")
        .execute(&pool)
        .await
        .expect("篡改第 1 行哈希失败");

    pool.close().await;
}

async fn drop_audit_triggers(pool: &sqlx::SqlitePool) {
    let triggers: Vec<(String,)> = sqlx::query_as(
        "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit_events'",
    )
    .fetch_all(pool)
    .await
    .expect("查询审计触发器失败");

    for (name,) in triggers {
        let escaped = name.replace('"', "\"\"");
        let drop_sql = format!("DROP TRIGGER IF EXISTS \"{escaped}\"");
        sqlx::query(sqlx::AssertSqlSafe(drop_sql))
            .execute(pool)
            .await
            .expect("删除触发器失败");
    }
}
