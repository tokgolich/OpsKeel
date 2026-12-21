//! 凭据零泄露专项测试（契约 §11、§17 用例 #11）。
//!
//! 注入高熵随机密码（含 URL / DSN 敏感特殊字符），覆盖：
//! 1. 不存在的 SQLite 文件与 SQLite 写/语法错误；
//! 2. MySQL / PostgreSQL 连接本机 `127.0.0.1` 不可达端口触发 `ConnectFailed`；
//! 3. 启动仅监听 `127.0.0.1` 的模拟 MySQL / PostgreSQL TCP 服务端，故意在错误协议帧中回显
//!    明文密码、URL 编码密码与带口令 DSN，验证真实 `sqlx` 驱动报错经 `ConnError` 清洗后
//!    `Display`、`Debug`、`CapError` 与 `DbConnectionManager` 的 `Debug` 全文零泄露；
//! 4. `sanitize_message` 单元级多模式混合脱敏验证。
//!
//! 严守 `AGENTS.md` §3.4 红线：所有网络测试严格仅绑定 `127.0.0.1` 临时端口，绝不触碰任何外部或内网地址。

use std::sync::Arc;
use std::time::Duration;

use opskeel_conn::{
    ConnError, ConnectionKind, DbConnectionManager, DbEngine, DbPoolConfig, REDACTED,
    sanitize_message,
};
use opskeel_core::Uuid;
use opskeel_vault::{NewConnection, SecretKind, SecretString, Vault};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// 生成包含随机高熵令牌与 URI 特殊字符的测试密码，同时返回高熵核心片段用于防部分泄露断言。
fn generate_high_entropy_secret() -> (String, String) {
    let token = format!("{}{}", Uuid::now_v7().simple(), Uuid::now_v7().simple());
    let password = format!("OpsK33l!@:{token}/?=#&'\"");
    (password, token)
}

fn assert_no_secret_leak(
    context: &str,
    err: &ConnError,
    manager: &DbConnectionManager,
    full_secret: &str,
    entropy_core: &str,
) {
    let cap_err = err.to_cap_error();
    let samples = [
        ("ConnError Display", format!("{err}")),
        ("ConnError Debug", format!("{err:?}")),
        ("CapError Display", format!("{cap_err}")),
        ("CapError Debug", format!("{cap_err:?}")),
        ("Manager Debug", format!("{manager:?}")),
    ];

    for (label, text) in samples {
        assert!(
            !text.contains(full_secret),
            "[{context}] {label} 泄露完整密码：{text}"
        );
        assert!(
            !text.contains(entropy_core),
            "[{context}] {label} 泄露高熵密码核心段：{text}"
        );
    }
}

/// 申请一个本机 `127.0.0.1` 临时端口并立即释放，得到可复现的本机不可达端口。
async fn closed_loopback_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback ephemeral port");
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

/// 构造一个 MySQL 协议 ERR 包（带 packet header + 0xff + 2 字节错误码 + `#` + 5 字节 SQLSTATE + 消息）。
fn build_mysql_err_packet(seq_id: u8, err_code: u16, sql_state: &[u8; 5], msg: &str) -> Vec<u8> {
    let mut payload = Vec::with_capacity(9 + msg.len());
    payload.push(0xff);
    payload.extend_from_slice(&err_code.to_le_bytes());
    payload.push(b'#');
    payload.extend_from_slice(sql_state);
    payload.extend_from_slice(msg.as_bytes());

    let len = payload.len();
    let mut packet = Vec::with_capacity(4 + len);
    packet.push((len & 0xff) as u8);
    packet.push(((len >> 8) & 0xff) as u8);
    packet.push(((len >> 16) & 0xff) as u8);
    packet.push(seq_id);
    packet.extend_from_slice(&payload);
    packet
}

/// 构造一个 PostgreSQL v3 ErrorResponse 帧（`'E'` + len + 字段列表 + `\0`）。
fn build_pg_error_packet(sql_state: &str, message: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(b'S');
    body.extend_from_slice(b"FATAL\0");
    body.push(b'C');
    body.extend_from_slice(sql_state.as_bytes());
    body.push(0);
    body.push(b'M');
    body.extend_from_slice(message.as_bytes());
    body.push(0);
    body.push(0);

    let len = (body.len() + 4) as u32;
    let mut packet = Vec::with_capacity(1 + len as usize);
    packet.push(b'E');
    packet.extend_from_slice(&len.to_be_bytes());
    packet.extend_from_slice(&body);
    packet
}

#[tokio::test]
async fn high_entropy_secrets_never_leak_across_connect_and_query_errors() {
    let (secret, core) = generate_high_entropy_secret();
    let (token_secret, token_core) = generate_high_entropy_secret();

    let vault = Arc::new(Vault::open_in_memory().await.unwrap());
    let manager = DbConnectionManager::with_config(
        Arc::clone(&vault),
        DbPoolConfig {
            connect_timeout: Duration::from_secs(2),
            default_query_timeout: Duration::from_secs(2),
            ..Default::default()
        },
    );

    // 1. SQLite 不存在文件（Vault 附加高熵凭据槽位，确保路径报错和 Debug 均不泄露）。
    let missing_path = std::env::temp_dir()
        .join(format!("opskeel-nonexistent-{}.db", Uuid::now_v7()))
        .to_string_lossy()
        .to_string();
    let sqlite_rec = vault
        .create_connection(
            NewConnection::sqlite("missing-sqlite", missing_path),
            Some(&SecretString::new(&secret)),
        )
        .await
        .unwrap();
    vault
        .set_secret(
            sqlite_rec.connection_ref(),
            SecretKind::Token,
            &SecretString::new(&token_secret),
        )
        .await
        .unwrap();

    let err = manager
        .query_readonly(sqlite_rec.connection_ref(), "SELECT 1", None, None)
        .await
        .expect_err("missing sqlite file should fail");
    assert_no_secret_leak("sqlite-missing", &err, &manager, &secret, &core);
    assert_no_secret_leak(
        "sqlite-missing-token",
        &err,
        &manager,
        &token_secret,
        &token_core,
    );

    // 2. MySQL 连接本机不可达端口。
    let dead_mysql_port = closed_loopback_port().await;
    let mut mysql_input = NewConnection::network(
        "dead-mysql",
        ConnectionKind::Mysql,
        "127.0.0.1",
        Some(dead_mysql_port),
    );
    mysql_input.username = Some("ops_ro".into());
    mysql_input.database = Some("opskeel_test".into());
    let mysql_rec = vault
        .create_connection(mysql_input, Some(&SecretString::new(&secret)))
        .await
        .unwrap();

    let mysql_err = manager
        .query_readonly(mysql_rec.connection_ref(), "SELECT 1", None, None)
        .await
        .expect_err("closed loopback mysql port should fail");
    assert!(
        matches!(
            mysql_err,
            ConnError::ConnectFailed {
                engine: DbEngine::Mysql,
                ..
            } | ConnError::Timeout { .. }
        ),
        "意外的错误类型：{mysql_err:?}"
    );
    assert_no_secret_leak("mysql-closed-port", &mysql_err, &manager, &secret, &core);

    // 3. PostgreSQL 连接本机不可达端口。
    let dead_pg_port = closed_loopback_port().await;
    let mut pg_input = NewConnection::network(
        "dead-pg",
        ConnectionKind::Postgres,
        "127.0.0.1",
        Some(dead_pg_port),
    );
    pg_input.username = Some("ops_ro".into());
    pg_input.database = Some("opskeel_test".into());
    let pg_rec = vault
        .create_connection(pg_input, Some(&SecretString::new(&secret)))
        .await
        .unwrap();

    let pg_err = manager
        .query_readonly(pg_rec.connection_ref(), "SELECT 1", None, None)
        .await
        .expect_err("closed loopback pg port should fail");
    assert!(
        matches!(
            pg_err,
            ConnError::ConnectFailed {
                engine: DbEngine::Postgres,
                ..
            } | ConnError::Timeout { .. }
        ),
        "意外的错误类型：{pg_err:?}"
    );
    assert_no_secret_leak("pg-closed-port", &pg_err, &manager, &secret, &core);

    manager.close().await;
}

#[tokio::test]
async fn hostile_loopback_mysql_server_echoing_password_is_completely_sanitized() {
    let (secret, core) = generate_high_entropy_secret();

    // 场景 A：模拟 MySQL 认证失败（1045）且恶意回显明文密码和带口令 DSN。
    let listener_auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_auth = listener_auth.local_addr().unwrap().port();
    let secret_for_auth = secret.clone();
    let server_auth = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener_auth.accept().await {
            let hostile_msg = format!(
                "Access denied for user 'ops_ro'@'127.0.0.1' using password='{secret_for_auth}' \
                 dsn=mysql://ops_ro:{secret_for_auth}@127.0.0.1:{port_auth}/opskeel_test"
            );
            let pkt = build_mysql_err_packet(0, 1045, b"28000", &hostile_msg);
            let _ = sock.write_all(&pkt).await;
            let _ = sock.shutdown().await;
        }
    });

    // 场景 B：模拟非认证 MySQL 协议错误（1105）恶意回显密码。
    let listener_gen = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_gen = listener_gen.local_addr().unwrap().port();
    let secret_for_gen = secret.clone();
    let server_gen = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener_gen.accept().await {
            let hostile_msg = format!(
                "Unknown handshake error for mysql://ops_ro:{secret_for_gen}@127.0.0.1:{port_gen}/db \
                 pwd={secret_for_gen}"
            );
            let pkt = build_mysql_err_packet(0, 1105, b"HY000", &hostile_msg);
            let _ = sock.write_all(&pkt).await;
            let _ = sock.shutdown().await;
        }
    });

    let vault = Arc::new(Vault::open_in_memory().await.unwrap());
    let manager = DbConnectionManager::with_config(
        Arc::clone(&vault),
        DbPoolConfig {
            connect_timeout: Duration::from_secs(3),
            ..Default::default()
        },
    );

    let mut auth_conn = NewConnection::network(
        "hostile-mysql-auth",
        ConnectionKind::Mysql,
        "127.0.0.1",
        Some(port_auth),
    );
    auth_conn.username = Some("ops_ro".into());
    auth_conn.database = Some("opskeel_test".into());
    let auth_rec = vault
        .create_connection(auth_conn, Some(&SecretString::new(&secret)))
        .await
        .unwrap();

    let auth_err = manager
        .query_readonly(auth_rec.connection_ref(), "SELECT 1", None, None)
        .await
        .expect_err("hostile mysql auth server must fail");
    assert!(
        matches!(
            auth_err,
            ConnError::AuthFailed {
                engine: DbEngine::Mysql,
                ..
            }
        ),
        "期望 AuthFailed，实际得到 {auth_err:?}"
    );
    assert_no_secret_leak("hostile-mysql-auth", &auth_err, &manager, &secret, &core);

    let mut gen_conn = NewConnection::network(
        "hostile-mysql-gen",
        ConnectionKind::Mysql,
        "127.0.0.1",
        Some(port_gen),
    );
    gen_conn.username = Some("ops_ro".into());
    gen_conn.database = Some("opskeel_test".into());
    let gen_rec = vault
        .create_connection(gen_conn, Some(&SecretString::new(&secret)))
        .await
        .unwrap();

    let gen_err = manager
        .query_readonly(gen_rec.connection_ref(), "SELECT 1", None, None)
        .await
        .expect_err("hostile mysql generic error server must fail");
    assert_no_secret_leak("hostile-mysql-gen", &gen_err, &manager, &secret, &core);

    let _ = server_auth.await;
    let _ = server_gen.await;
    manager.close().await;
}

#[tokio::test]
async fn hostile_loopback_postgres_server_echoing_password_is_completely_sanitized() {
    let (secret, core) = generate_high_entropy_secret();

    // 模拟 PostgreSQL 服务端：拒绝 SSL（回 'N'）后读取 StartupMessage，返回携带明文密码的 ErrorResponse。
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let secret_for_srv = secret.clone();
    let server = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 512];
            if let Ok(n) = sock.read(&mut buf).await
                && n == 8
                && buf[4..8] == [0x04, 0xd2, 0x16, 0x2f]
            {
                // SSLRequest (80877103) -> 回复 'N' 降级明文握手，随后读真正的 StartupMessage。
                let _ = sock.write_all(b"N").await;
                let _ = sock.read(&mut buf).await;
            }
            let hostile_msg = format!(
                "password authentication failed for user \"ops_ro\" with password='{secret_for_srv}' \
                 postgres://ops_ro:{secret_for_srv}@127.0.0.1:{port}/opskeel_test"
            );
            let pkt = build_pg_error_packet("28P01", &hostile_msg);
            let _ = sock.write_all(&pkt).await;
            let _ = sock.shutdown().await;
        }
    });

    let vault = Arc::new(Vault::open_in_memory().await.unwrap());
    let manager = DbConnectionManager::with_config(
        Arc::clone(&vault),
        DbPoolConfig {
            connect_timeout: Duration::from_secs(3),
            ..Default::default()
        },
    );

    let mut pg_conn = NewConnection::network(
        "hostile-pg-auth",
        ConnectionKind::Postgres,
        "127.0.0.1",
        Some(port),
    );
    pg_conn.username = Some("ops_ro".into());
    pg_conn.database = Some("opskeel_test".into());
    let pg_rec = vault
        .create_connection(pg_conn, Some(&SecretString::new(&secret)))
        .await
        .unwrap();

    let err = manager
        .query_readonly(pg_rec.connection_ref(), "SELECT 1", None, None)
        .await
        .expect_err("hostile pg server must fail");
    assert!(
        matches!(
            err,
            ConnError::AuthFailed {
                engine: DbEngine::Postgres,
                ..
            }
        ),
        "期望 Postgres AuthFailed，实际得到 {err:?}"
    );
    assert_no_secret_leak("hostile-pg-auth", &err, &manager, &secret, &core);

    let _ = server.await;
    manager.close().await;
}

#[test]
fn sanitize_message_covers_dsn_and_special_character_passwords() {
    let (secret, core) = generate_high_entropy_secret();
    let sample = format!(
        "driver error: postgres://admin:{secret}@127.0.0.1:5432/opskeel_test?sslmode=prefer \
         and mysql://root:AnotherPwd#99@127.0.0.1:3306/app \
         password=\"{secret}\" secret={core}"
    );
    let cleaned = sanitize_message(&sample, &[&secret]);
    assert!(!cleaned.contains(&secret));
    assert!(!cleaned.contains(&core));
    assert!(!cleaned.contains("AnotherPwd#99"));
    assert!(cleaned.contains(REDACTED));
}
