//! MySQL / PostgreSQL 本地 Docker 沙箱集成测试（默认 `#[ignore]`）。
//!
//! 复现步骤（详见 `dev/README.md`）：
//! 1. 启动本地沙箱：`docker compose -f dev/docker-compose.yml up -d`
//! 2. 导出本地环境变量（仅允许指向 `127.0.0.1` / `localhost` / `::1`）：
//!    ```bash
//!    export OPSKEEL_TEST_MYSQL_URL="mysql://test:change-me@127.0.0.1:3306/opskeel_test"
//!    export OPSKEEL_TEST_PG_URL="postgres://test:change-me@127.0.0.1:5432/opskeel_test"
//!    ```
//! 3. 运行被忽略的沙箱测试：
//!    ```bash
//!    cargo test -p opskeel-conn --test sandbox_mysql_pg -- --ignored --nocapture
//!    ```
//!
//! 最高安全红线（`AGENTS.md` §3.4）：本测试在发起任何网络建连前都会校验目标主机必须为本机回环地址，
//! 严禁指向任何真实生产或内网数据库。

use std::sync::Arc;
use std::time::Duration;

use opskeel_conn::{ConnError, ConnectionKind, DbConnectionManager, DbEngine, SchemaFilter};
use opskeel_core::Uuid;
use opskeel_vault::{NewConnection, SecretString, Vault};
use serde_json::json;

#[derive(Debug)]
struct ParsedLocalDsn {
    host: String,
    port: u16,
    username: String,
    password: String,
    database: String,
}

/// 解析本机沙箱连接串并强制断言目标为本机回环地址（`127.0.0.1` / `localhost` / `::1`）。
fn parse_and_guard_local_dsn(env_var: &str, default_port: u16) -> ParsedLocalDsn {
    let raw = std::env::var(env_var)
        .unwrap_or_else(|_| panic!("请先按 dev/README.md 启动本地容器并设置环境变量 {env_var}"));
    let after_scheme = raw
        .split_once("://")
        .map(|(_, rest)| rest)
        .expect("DSN 必须包含 scheme://");
    let (userinfo, host_and_path) = after_scheme
        .rsplit_once('@')
        .expect("DSN 必须包含 user:password@host");
    let (username, password) = userinfo
        .split_once(':')
        .expect("DSN 必须包含 user:password");
    let (host_port, path_and_query) = host_and_path
        .split_once('/')
        .expect("DSN 必须包含 /database");
    let database = path_and_query.split('?').next().unwrap_or("").to_owned();
    assert!(!database.is_empty(), "DSN 必须指定测试数据库名");

    let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
        let (h, p_part) = rest.split_once(']').expect("合法 IPv6 主机格式");
        let p = p_part
            .strip_prefix(':')
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(default_port);
        (h.to_owned(), p)
    } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
        (h.to_owned(), p_str.parse::<u16>().unwrap_or(default_port))
    } else {
        (host_port.to_owned(), default_port)
    };

    assert!(
        matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1"),
        "安全红线拦截：{env_var} 只能指向本机回环地址（127.0.0.1/localhost/::1），禁止连接 '{host}'"
    );

    ParsedLocalDsn {
        host,
        port,
        username: username.to_owned(),
        password: password.to_owned(),
        database,
    }
}

#[tokio::test]
#[ignore = "需要本地运行 dev/docker-compose.yml MySQL 8.4 容器并设置 OPSKEEL_TEST_MYSQL_URL"]
async fn sandbox_mysql_readonly_query_explain_schema_and_auth_redaction() {
    let dsn = parse_and_guard_local_dsn("OPSKEEL_TEST_MYSQL_URL", 3306);

    let vault = Arc::new(Vault::open_in_memory().await.unwrap());
    let mut input = NewConnection::network(
        "dev-mysql",
        ConnectionKind::Mysql,
        &dsn.host,
        Some(dsn.port),
    );
    input.username = Some(dsn.username.clone());
    input.database = Some(dsn.database.clone());
    let rec = vault
        .create_connection(input, Some(&SecretString::new(&dsn.password)))
        .await
        .unwrap();

    let manager = DbConnectionManager::new(Arc::clone(&vault));
    let conn_ref = rec.connection_ref();

    // 1. 只读查询校验。
    let res = manager
        .query_readonly(conn_ref, "SELECT 1 AS ok, DATABASE() AS db", None, None)
        .await
        .expect("mysql select 1");
    assert_eq!(res.engine, DbEngine::Mysql);
    assert_eq!(res.row_count, 1);
    assert_eq!(res.rows[0][0], json!(1));
    assert_eq!(res.rows[0][1], json!(dsn.database));

    // 2. 会话只读防护：尝试写操作必须被拒绝（SET SESSION TRANSACTION READ ONLY）。
    let write_err = manager
        .query_readonly(
            conn_ref,
            "CREATE TABLE opskeel_ro_guard_should_fail (id INT PRIMARY KEY)",
            None,
            None,
        )
        .await
        .expect_err("mysql readonly session must reject DDL/write");
    assert!(
        matches!(
            write_err,
            ConnError::ReadOnlyViolation {
                engine: DbEngine::Mysql,
                ..
            }
        ),
        "期望 MySQL ReadOnlyViolation，实际得到 {write_err:?}"
    );

    // 3. 只读 EXPLAIN。
    let plan = manager
        .explain_readonly(
            conn_ref,
            "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA",
            Some(Duration::from_secs(5)),
        )
        .await
        .expect("mysql explain");
    assert_eq!(plan.engine, DbEngine::Mysql);
    assert!(!plan.raw_text.is_empty());

    // 4. Schema 探测。
    let schema = manager
        .inspect_schema(
            conn_ref,
            Some(&SchemaFilter {
                database: Some(dsn.database.clone()),
                ..Default::default()
            }),
        )
        .await
        .expect("mysql inspect_schema");
    assert_eq!(schema.engine, DbEngine::Mysql);
    assert_eq!(schema.databases.len(), 1);
    assert_eq!(schema.databases[0].name, dsn.database);

    // 5. 错误高熵密码触发认证失败且零泄露。
    let wrong_pwd = format!("WrongMySql!@_{}", Uuid::now_v7().simple());
    let mut bad_input = NewConnection::network(
        "dev-mysql-bad",
        ConnectionKind::Mysql,
        &dsn.host,
        Some(dsn.port),
    );
    bad_input.username = Some(dsn.username);
    bad_input.database = Some(dsn.database);
    let bad_rec = vault
        .create_connection(bad_input, Some(&SecretString::new(&wrong_pwd)))
        .await
        .unwrap();
    let auth_err = manager
        .query_readonly(bad_rec.connection_ref(), "SELECT 1", None, None)
        .await
        .expect_err("wrong mysql password must fail");
    assert!(matches!(
        auth_err,
        ConnError::AuthFailed {
            engine: DbEngine::Mysql,
            ..
        }
    ));
    assert!(!format!("{auth_err}").contains(&wrong_pwd));
    assert!(!format!("{auth_err:?}").contains(&wrong_pwd));

    manager.close().await;
}

#[tokio::test]
#[ignore = "需要本地运行 dev/docker-compose.yml PostgreSQL 16 容器并设置 OPSKEEL_TEST_PG_URL"]
async fn sandbox_postgres_readonly_query_explain_schema_and_auth_redaction() {
    let dsn = parse_and_guard_local_dsn("OPSKEEL_TEST_PG_URL", 5432);

    let vault = Arc::new(Vault::open_in_memory().await.unwrap());
    let mut input = NewConnection::network(
        "dev-pg",
        ConnectionKind::Postgres,
        &dsn.host,
        Some(dsn.port),
    );
    input.username = Some(dsn.username.clone());
    input.database = Some(dsn.database.clone());
    let rec = vault
        .create_connection(input, Some(&SecretString::new(&dsn.password)))
        .await
        .unwrap();

    let manager = DbConnectionManager::new(Arc::clone(&vault));
    let conn_ref = rec.connection_ref();

    // 1. 只读查询校验并确认 default_transaction_read_only = on。
    let res = manager
        .query_readonly(
            conn_ref,
            "SELECT 1 AS ok, current_database() AS db, current_setting('default_transaction_read_only') AS ro",
            None,
            None,
        )
        .await
        .expect("pg select 1");
    assert_eq!(res.engine, DbEngine::Postgres);
    assert_eq!(res.row_count, 1);
    assert_eq!(res.rows[0][0], json!(1));
    assert_eq!(res.rows[0][1], json!(dsn.database));
    assert_eq!(res.rows[0][2], json!("on"));

    // 2. 只读事务保护：写操作必须被拒绝（SQLSTATE 25006）。
    let write_err = manager
        .query_readonly(
            conn_ref,
            "CREATE TABLE opskeel_ro_guard_should_fail (id INT PRIMARY KEY)",
            None,
            None,
        )
        .await
        .expect_err("pg readonly connection must reject DDL/write");
    assert!(
        matches!(
            write_err,
            ConnError::ReadOnlyViolation {
                engine: DbEngine::Postgres,
                ..
            }
        ),
        "期望 Postgres ReadOnlyViolation，实际得到 {write_err:?}"
    );

    // 3. 只读 EXPLAIN (FORMAT JSON) 与 estimated_rows 解析。
    let plan = manager
        .explain_readonly(
            conn_ref,
            "SELECT generate_series(1, 10) AS n",
            Some(Duration::from_secs(5)),
        )
        .await
        .expect("pg explain");
    assert_eq!(plan.engine, DbEngine::Postgres);
    assert!(plan.estimated_rows.is_some());
    assert!(!plan.raw_text.is_empty());

    // 4. Schema 探测。
    let schema = manager
        .inspect_schema(
            conn_ref,
            Some(&SchemaFilter {
                database: Some("public".into()),
                ..Default::default()
            }),
        )
        .await
        .expect("pg inspect_schema");
    assert_eq!(schema.engine, DbEngine::Postgres);
    assert_eq!(schema.databases.len(), 1);
    assert_eq!(schema.databases[0].name, "public");

    // 5. 错误高熵密码触发认证失败且零泄露。
    let wrong_pwd = format!("WrongPg!@_{}", Uuid::now_v7().simple());
    let mut bad_input = NewConnection::network(
        "dev-pg-bad",
        ConnectionKind::Postgres,
        &dsn.host,
        Some(dsn.port),
    );
    bad_input.username = Some(dsn.username);
    bad_input.database = Some(dsn.database);
    let bad_rec = vault
        .create_connection(bad_input, Some(&SecretString::new(&wrong_pwd)))
        .await
        .unwrap();
    let auth_err = manager
        .query_readonly(bad_rec.connection_ref(), "SELECT 1", None, None)
        .await
        .expect_err("wrong pg password must fail");
    assert!(matches!(
        auth_err,
        ConnError::AuthFailed {
            engine: DbEngine::Postgres,
            ..
        }
    ));
    assert!(!format!("{auth_err}").contains(&wrong_pwd));
    assert!(!format!("{auth_err:?}").contains(&wrong_pwd));

    manager.close().await;
}
