//! Redis 连接层集成测试：
//! 1. `decode_value`（JSON / Gzip / Base64 / 嵌套组合 / Gzip 炸弹防 OOM / 二进制回退）；
//! 2. 本机 `127.0.0.1` 恶意回显模拟 Redis RESP 服务端：高熵密码零泄露验证（认证失败与命令失败）；
//! 3. 本机 `127.0.0.1` 轻量内存 RESP 测试服务端：CI 零外部依赖端到端实测
//!    `redis_scan`、`redis_get`（string/hash/list/set/zset/stream + Gzip+JSON 解码）、
//!    `redis_command` 与 `redis_diagnostics`（SLOWLOG + 有界 SCAN 大 Key 诊断）；
//! 4. 附 `#[ignore]` 的本机 `127.0.0.1` 沙箱容器实测用例（严守回环地址红线）。

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use flate2::Compression;
use flate2::write::GzEncoder;
use opskeel_conn::{
    ConnError, ConnectionKind, DecodeStep, MAX_DECOMPRESSED_BYTES, RedisConnectionManager,
    RedisDiagnosticsRequest, RedisGetRequest, RedisKeyPayload, RedisKeyType, RedisPoolConfig,
    RedisScanRequest, ValueDecodeMode, decode_value,
};
use opskeel_core::Uuid;
use opskeel_vault::{NewConnection, SecretString, Vault};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn generate_high_entropy_secret() -> (String, String) {
    let core = format!("{}{}", Uuid::now_v7().simple(), Uuid::now_v7().simple());
    let pwd = format!("R3d!s:@{core}/?#&");
    (pwd, core)
}

fn assert_no_redis_secret_leak(
    ctx: &str,
    err: &ConnError,
    mgr: &RedisConnectionManager,
    full_secret: &str,
    core: &str,
) {
    let cap_err = err.to_cap_error();
    let texts = [
        ("ConnError Display", format!("{err}")),
        ("ConnError Debug", format!("{err:?}")),
        ("CapError Display", format!("{cap_err}")),
        ("CapError Debug", format!("{cap_err:?}")),
        ("RedisManager Debug", format!("{mgr:?}")),
    ];
    for (label, text) in texts {
        assert!(
            !text.contains(full_secret),
            "[{ctx}] {label} 泄露完整密码：{text}"
        );
        assert!(
            !text.contains(core),
            "[{ctx}] {label} 泄露密码核心段：{text}"
        );
    }
}

/// 读取一条 RESP 数组命令（`*<n>\r\n$<len>\r\n<arg>\r\n...`）。
async fn read_resp_command<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> Option<Vec<Vec<u8>>> {
    let mut header = String::new();
    let n = reader.read_line(&mut header).await.ok()?;
    if n == 0 {
        return None;
    }
    let trimmed = header.trim();
    if let Some(count_str) = trimmed.strip_prefix('*') {
        let count: usize = count_str.parse().ok()?;
        let mut args = Vec::with_capacity(count);
        for _ in 0..count {
            let mut len_line = String::new();
            reader.read_line(&mut len_line).await.ok()?;
            let len: usize = len_line.trim().strip_prefix('$')?.parse().ok()?;
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf).await.ok()?;
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).await.ok()?;
            args.push(buf);
        }
        Some(args)
    } else {
        Some(
            trimmed
                .split_whitespace()
                .map(|s| s.as_bytes().to_vec())
                .collect(),
        )
    }
}

fn resp_bulk(bytes: &[u8]) -> Vec<u8> {
    let mut out = format!("${}\r\n", bytes.len()).into_bytes();
    out.extend_from_slice(bytes);
    out.extend_from_slice(b"\r\n");
    out
}

#[test]
fn decode_value_matrix_covers_json_gzip_base64_and_bomb_protection() {
    // 1. Gzip + JSON 嵌套解码
    let raw_json = br#"{"service":"opskeel","ok":true,"items":[1,2,3]}"#;
    let gz = gzip_bytes(raw_json);
    let d1 = decode_value(&gz, ValueDecodeMode::Auto);
    assert_eq!(
        d1.steps,
        vec![DecodeStep::GzipDecompressed, DecodeStep::JsonFormatted]
    );
    assert_eq!(
        d1.json_value,
        Some(json!({"service": "opskeel", "ok": true, "items": [1, 2, 3]}))
    );

    // 2. Base64 -> Gzip -> JSON 三层自动解码
    let b64_gz = STANDARD.encode(&gz);
    let d2 = decode_value(b64_gz.as_bytes(), ValueDecodeMode::Auto);
    assert_eq!(
        d2.steps,
        vec![
            DecodeStep::Base64Decoded,
            DecodeStep::GzipDecompressed,
            DecodeStep::JsonFormatted
        ]
    );
    assert_eq!(d2.json_value, d1.json_value);

    // 3. Raw 模式不做任何变换
    let d_raw = decode_value(b64_gz.as_bytes(), ValueDecodeMode::Raw);
    assert!(d_raw.steps.is_empty());
    assert_eq!(d_raw.text, b64_gz);

    // 4. 显式 Base64 解码普通文本
    let plain_b64 = STANDARD.encode(b"token_payload_v1");
    let d_b64 = decode_value(plain_b64.as_bytes(), ValueDecodeMode::Base64);
    assert_eq!(d_b64.steps, vec![DecodeStep::Base64Decoded]);
    assert_eq!(d_b64.text, "token_payload_v1");

    // 5. Gzip 炸弹拦截
    let huge = vec![b'Z'; MAX_DECOMPRESSED_BYTES + 1024];
    let bomb = gzip_bytes(&huge);
    let d_bomb = decode_value(&bomb, ValueDecodeMode::Gzip);
    assert!(
        d_bomb
            .warning
            .as_deref()
            .is_some_and(|w| w.contains("超过安全上限"))
    );
}

#[tokio::test]
async fn hostile_loopback_redis_server_echoing_password_never_leaks_secret() {
    let (secret, core) = generate_high_entropy_secret();

    // 场景 A：恶意 Redis 服务端在 AUTH 报错帧中直接回显明文密码和带口令 URL。
    let listener_auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_auth = listener_auth.local_addr().unwrap().port();
    let secret_a = secret.clone();
    let srv_auth = tokio::spawn(async move {
        if let Ok((sock, _)) = listener_auth.accept().await {
            let (rd, mut wr) = sock.into_split();
            let mut reader = BufReader::new(rd);
            if read_resp_command(&mut reader).await.is_some() {
                let err_line = format!(
                    "-WRONGPASS invalid password='{secret_a}' url=redis://default:{secret_a}@127.0.0.1:{port_auth}/0\r\n"
                );
                let _ = wr.write_all(err_line.as_bytes()).await;
            }
        }
    });

    // 场景 B：AUTH 通过，但后续命令报错回显密码片段。
    let listener_cmd = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_cmd = listener_cmd.local_addr().unwrap().port();
    let secret_b = secret.clone();
    let srv_cmd = tokio::spawn(async move {
        if let Ok((sock, _)) = listener_cmd.accept().await {
            let (rd, mut wr) = sock.into_split();
            let mut reader = BufReader::new(rd);
            while let Some(args) = read_resp_command(&mut reader).await {
                let cmd = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
                if cmd == "AUTH" || cmd == "SELECT" {
                    let _ = wr.write_all(b"+OK\r\n").await;
                } else {
                    let err_line = format!(
                        "-ERR synthetic failure password=\"{secret_b}\" redis://ops:{secret_b}@127.0.0.1:{port_cmd}/0\r\n"
                    );
                    let _ = wr.write_all(err_line.as_bytes()).await;
                    break;
                }
            }
        }
    });

    let vault = Arc::new(Vault::open_in_memory().await.unwrap());
    let mgr = RedisConnectionManager::with_config(
        Arc::clone(&vault),
        RedisPoolConfig {
            connect_timeout: Duration::from_secs(3),
            default_command_timeout: Duration::from_secs(3),
            ..Default::default()
        },
    );

    let rec_a = vault
        .create_connection(
            NewConnection::network(
                "hostile-redis-auth",
                ConnectionKind::Redis,
                "127.0.0.1",
                Some(port_auth),
            ),
            Some(&SecretString::new(&secret)),
        )
        .await
        .unwrap();
    let err_a = mgr
        .redis_command(rec_a.connection_ref(), &["PING".into()], None)
        .await
        .expect_err("auth must fail");
    assert!(matches!(err_a, ConnError::RedisAuthFailed { .. }));
    assert_no_redis_secret_leak("redis-auth-leak", &err_a, &mgr, &secret, &core);

    let rec_b = vault
        .create_connection(
            NewConnection::network(
                "hostile-redis-cmd",
                ConnectionKind::Redis,
                "127.0.0.1",
                Some(port_cmd),
            ),
            Some(&SecretString::new(&secret)),
        )
        .await
        .unwrap();
    let err_b = mgr
        .redis_command(rec_b.connection_ref(), &["GET".into(), "k".into()], None)
        .await
        .expect_err("command must fail");
    assert!(matches!(err_b, ConnError::RedisCommandFailed { .. }));
    assert_no_redis_secret_leak("redis-cmd-leak", &err_b, &mgr, &secret, &core);

    let _ = srv_auth.await;
    let _ = srv_cmd.await;
}

#[tokio::test]
async fn embedded_loopback_resp_server_verifies_scan_get_all_types_command_and_diagnostics() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let gz_json_payload = gzip_bytes(br#"{"env":"test","score":99}"#);

    let server_task = tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                break;
            };
            let gz_clone = gz_json_payload.clone();
            tokio::spawn(async move {
                let (rd, mut wr) = sock.into_split();
                let mut reader = BufReader::new(rd);
                while let Some(args) = read_resp_command(&mut reader).await {
                    let cmd = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
                    let arg1 = args
                        .get(1)
                        .map(|b| String::from_utf8_lossy(b).into_owned())
                        .unwrap_or_default();

                    let resp: Vec<u8> = match cmd.as_str() {
                        "AUTH" | "SELECT" => b"+OK\r\n".to_vec(),
                        "PING" => b"+PONG\r\n".to_vec(),
                        "SCAN" => {
                            let mut buf = b"*2\r\n$1\r\n0\r\n*6\r\n".to_vec();
                            for k in ["k:str", "k:hash", "k:list", "k:set", "k:zset", "k:stream"] {
                                buf.extend_from_slice(&resp_bulk(k.as_bytes()));
                            }
                            buf
                        }
                        "TYPE" => match arg1.as_str() {
                            "k:str" => b"+string\r\n".to_vec(),
                            "k:hash" => b"+hash\r\n".to_vec(),
                            "k:list" => b"+list\r\n".to_vec(),
                            "k:set" => b"+set\r\n".to_vec(),
                            "k:zset" => b"+zset\r\n".to_vec(),
                            "k:stream" => b"+stream\r\n".to_vec(),
                            _ => b"+none\r\n".to_vec(),
                        },
                        "TTL" => b":300\r\n".to_vec(),
                        "GET" => resp_bulk(&gz_clone),
                        "HLEN" => b":1\r\n".to_vec(),
                        "HSCAN" => {
                            let mut buf = b"*2\r\n$1\r\n0\r\n*2\r\n".to_vec();
                            buf.extend_from_slice(&resp_bulk(b"profile"));
                            buf.extend_from_slice(&resp_bulk(br#"{"name":"ops"}"#));
                            buf
                        }
                        "LLEN" => b":2\r\n".to_vec(),
                        "LRANGE" => {
                            let mut buf = b"*2\r\n".to_vec();
                            buf.extend_from_slice(&resp_bulk(b"item-1"));
                            buf.extend_from_slice(&resp_bulk(b"item-2"));
                            buf
                        }
                        "SCARD" => b":2\r\n".to_vec(),
                        "SSCAN" => {
                            let mut buf = b"*2\r\n$1\r\n0\r\n*2\r\n".to_vec();
                            buf.extend_from_slice(&resp_bulk(b"alpha"));
                            buf.extend_from_slice(&resp_bulk(b"beta"));
                            buf
                        }
                        "ZCARD" => b":1\r\n".to_vec(),
                        "ZRANGE" => {
                            let mut buf = b"*2\r\n".to_vec();
                            buf.extend_from_slice(&resp_bulk(b"alice"));
                            buf.extend_from_slice(&resp_bulk(b"42.5"));
                            buf
                        }
                        "XLEN" => b":1\r\n".to_vec(),
                        "XRANGE" => {
                            let mut buf = b"*1\r\n*2\r\n".to_vec();
                            buf.extend_from_slice(&resp_bulk(b"1700000000000-0"));
                            buf.extend_from_slice(b"*2\r\n");
                            buf.extend_from_slice(&resp_bulk(b"event"));
                            buf.extend_from_slice(&resp_bulk(b"deployed"));
                            buf
                        }
                        "SLOWLOG" => {
                            let mut buf =
                                b"*1\r\n*6\r\n:10\r\n:1700000100\r\n:25000\r\n*2\r\n".to_vec();
                            buf.extend_from_slice(&resp_bulk(b"SMEMBERS"));
                            buf.extend_from_slice(&resp_bulk(b"k:set"));
                            buf.extend_from_slice(&resp_bulk(b"127.0.0.1:44123"));
                            buf.extend_from_slice(&resp_bulk(b"ops-cli"));
                            buf
                        }
                        "MEMORY" => {
                            let key = args
                                .get(2)
                                .map(|b| String::from_utf8_lossy(b).into_owned())
                                .unwrap_or_default();
                            let bytes = if key == "k:list" { 65_536 } else { 128 };
                            format!(":{bytes}\r\n").into_bytes()
                        }
                        "STRLEN" => b":64\r\n".to_vec(),
                        _ => b"+OK\r\n".to_vec(),
                    };

                    if wr.write_all(&resp).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let vault = Arc::new(Vault::open_in_memory().await.unwrap());
    let rec = vault
        .create_connection(
            NewConnection::network("mock-redis", ConnectionKind::Redis, "127.0.0.1", Some(port)),
            Some(&SecretString::new("test-secret-pass")),
        )
        .await
        .unwrap();
    let conn_ref = rec.connection_ref();
    let mgr = RedisConnectionManager::new(Arc::clone(&vault));

    // 1. redis_command
    let ping = mgr
        .redis_command(conn_ref, &["PING".into()], None)
        .await
        .expect("PING ok");
    assert_eq!(ping.command, "PING");
    assert_eq!(ping.value, json!("PONG"));

    // 2. redis_scan
    let scan = mgr
        .redis_scan(
            conn_ref,
            &RedisScanRequest {
                pattern: Some("k:*".into()),
                count: Some(50),
                ..Default::default()
            },
        )
        .await
        .expect("SCAN ok");
    assert!(scan.finished);
    assert_eq!(scan.keys.len(), 6);

    // 3. redis_get 覆盖全部 6 种类型与 Gzip+JSON 自动解码
    let g_str = mgr
        .redis_get(conn_ref, &RedisGetRequest::new("k:str"))
        .await
        .unwrap();
    assert_eq!(g_str.key_type, RedisKeyType::String);
    assert_eq!(g_str.ttl_secs, 300);
    match g_str.payload {
        RedisKeyPayload::String { value } => {
            assert_eq!(
                value.steps,
                vec![DecodeStep::GzipDecompressed, DecodeStep::JsonFormatted]
            );
            assert_eq!(value.json_value, Some(json!({"env": "test", "score": 99})));
        }
        other => panic!("expected String payload, got {other:?}"),
    }

    let g_hash = mgr
        .redis_get(conn_ref, &RedisGetRequest::new("k:hash"))
        .await
        .unwrap();
    assert!(matches!(
        g_hash.payload,
        RedisKeyPayload::Hash { total_len: 1, .. }
    ));

    let g_list = mgr
        .redis_get(conn_ref, &RedisGetRequest::new("k:list"))
        .await
        .unwrap();
    assert!(matches!(
        g_list.payload,
        RedisKeyPayload::List { total_len: 2, .. }
    ));

    let g_set = mgr
        .redis_get(conn_ref, &RedisGetRequest::new("k:set"))
        .await
        .unwrap();
    assert!(matches!(
        g_set.payload,
        RedisKeyPayload::Set { total_len: 2, .. }
    ));

    let g_zset = mgr
        .redis_get(conn_ref, &RedisGetRequest::new("k:zset"))
        .await
        .unwrap();
    assert!(matches!(
        g_zset.payload,
        RedisKeyPayload::ZSet { total_len: 1, .. }
    ));

    let g_stream = mgr
        .redis_get(conn_ref, &RedisGetRequest::new("k:stream"))
        .await
        .unwrap();
    assert!(matches!(
        g_stream.payload,
        RedisKeyPayload::Stream { total_len: 1, .. }
    ));

    // 4. redis_diagnostics（慢查 + 按内存降序大 Key）
    let diag = mgr
        .redis_diagnostics(conn_ref, &RedisDiagnosticsRequest::default())
        .await
        .expect("diagnostics ok");
    assert_eq!(diag.slowlog.len(), 1);
    assert_eq!(diag.slowlog[0].id, 10);
    assert_eq!(diag.slowlog[0].duration_us, 25_000);
    assert_eq!(diag.sampled_keys, 6);
    assert!(diag.scan_completed);
    assert_eq!(diag.big_keys[0].key, "k:list");
    assert_eq!(diag.big_keys[0].memory_bytes, Some(65_536));

    server_task.abort();
}

#[tokio::test]
#[ignore = "需要本地运行 dev/docker-compose.yml Redis 容器并设置 OPSKEEL_TEST_REDIS_URL（仅限 127.0.0.1/localhost/::1）"]
async fn sandbox_local_redis_e2e() {
    let raw_url = std::env::var("OPSKEEL_TEST_REDIS_URL")
        .unwrap_or_else(|_| "redis://127.0.0.1:6379/0".into());
    let after_scheme = raw_url
        .split_once("://")
        .map(|(_, rest)| rest)
        .expect("Redis URL 必须含 scheme://");
    let (auth_part, host_path) = match after_scheme.rsplit_once('@') {
        Some((a, h)) => (Some(a), h),
        None => (None, after_scheme),
    };
    let (host_port, db_part) = host_path.split_once('/').unwrap_or((host_path, "0"));
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h.to_owned(), p.parse::<u16>().unwrap_or(6379)),
        None => (host_port.to_owned(), 6379),
    };
    assert!(
        matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1"),
        "安全红线拦截：OPSKEEL_TEST_REDIS_URL 仅允许指向本机环回地址，禁止连接 '{host}'"
    );

    let (username, password) = match auth_part {
        Some(a) => match a.split_once(':') {
            Some((u, p)) => (
                (!u.is_empty()).then(|| u.to_owned()),
                (!p.is_empty()).then(|| p.to_owned()),
            ),
            None => (None, Some(a.to_owned())),
        },
        None => (None, None),
    };

    let vault = Arc::new(Vault::open_in_memory().await.unwrap());
    let mut input = NewConnection::network("dev-redis", ConnectionKind::Redis, host, Some(port));
    input.username = username;
    input.database = Some(db_part.to_owned());
    let secret = password.as_deref().map(SecretString::new);
    let rec = vault
        .create_connection(input, secret.as_ref())
        .await
        .unwrap();

    let mgr = RedisConnectionManager::new(Arc::clone(&vault));
    let conn_ref = rec.connection_ref();
    let ping = mgr
        .redis_command(conn_ref, &["PING".into()], None)
        .await
        .expect("sandbox PING");
    assert_eq!(ping.value, json!("PONG"));

    let key = format!("opskeel:sandbox:{}", Uuid::now_v7().simple());
    let _ = mgr
        .redis_command(
            conn_ref,
            &[
                "SET".into(),
                key.clone(),
                r#"{"sandbox":true}"#.into(),
                "EX".into(),
                "60".into(),
            ],
            None,
        )
        .await
        .unwrap();
    let got = mgr
        .redis_get(conn_ref, &RedisGetRequest::new(&key))
        .await
        .unwrap();
    assert_eq!(got.key_type, RedisKeyType::String);

    let diag = mgr
        .redis_diagnostics(conn_ref, &RedisDiagnosticsRequest::default())
        .await
        .unwrap();
    assert!(diag.sampled_keys >= 1);

    let _ = mgr
        .redis_command(conn_ref, &["DEL".into(), key], None)
        .await;
}
