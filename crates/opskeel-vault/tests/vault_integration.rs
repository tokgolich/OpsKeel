use std::collections::hash_map::RandomState;
use std::error::Error;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use opskeel_core::{ConnectionRef, Environment, Principal, Uuid};
use opskeel_vault::{
    ConnectionKind, ConnectionStore, EnvironmentRule, EnvironmentRuleMatcher, InMemorySecretStore,
    KeyringSecretStore, NewConnection, SecretKind, SecretStore, SecretString, SshOptions, Vault,
    VaultError, parse_ssh_config_file, preview_ssh_import_environments,
};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("opskeel-vault-{prefix}-{}", Uuid::now_v7()));
        fs::create_dir_all(&path).expect("创建临时测试目录失败");
        Self { path }
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(entries) = fs::read_dir(&self.path) {
                for entry in entries.flatten() {
                    let _ = fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o600));
                }
            }
        }
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// 使用系统随机源（RandomState）+ UUID v7 合成每次运行都不同的高熵随机密码。
fn generate_high_entropy_secret(tag: &str) -> String {
    let mut parts = Vec::with_capacity(4);
    for i in 0..4u64 {
        let state = RandomState::new();
        let mut hasher = state.build_hasher();
        hasher.write(tag.as_bytes());
        hasher.write_u64(i);
        hasher.write(Uuid::now_v7().as_bytes());
        parts.push(format!("{:016x}", hasher.finish()));
    }
    format!("OpSk_{tag}_{}", parts.join(""))
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn assert_error_chain_free_of(err: &dyn Error, secret: &str) {
    let mut current: Option<&dyn Error> = Some(err);
    while let Some(e) = current {
        let disp = format!("{e}");
        let dbg = format!("{e:?}");
        assert!(!disp.contains(secret), "错误 Display 泄露凭据：{disp}");
        assert!(!dbg.contains(secret), "错误 Debug 泄露凭据：{dbg}");
        current = e.source();
    }
}

fn read_all_sqlite_bytes(db_path: &Path) -> Vec<u8> {
    let mut all = Vec::new();
    for suffix in ["", "-wal", "-shm"] {
        let p = if suffix.is_empty() {
            db_path.to_path_buf()
        } else {
            PathBuf::from(format!("{}{suffix}", db_path.display()))
        };
        if let Ok(bytes) = fs::read(&p) {
            all.extend_from_slice(&bytes);
        }
    }
    all
}

struct FailingSecretStore {
    fail_writes: AtomicBool,
    inner: InMemorySecretStore,
}

impl FailingSecretStore {
    fn new(fail_writes: bool) -> Self {
        Self {
            fail_writes: AtomicBool::new(fail_writes),
            inner: InMemorySecretStore::new(),
        }
    }
}

impl SecretStore for FailingSecretStore {
    fn set_secret(
        &self,
        conn: ConnectionRef,
        kind: SecretKind,
        secret: &SecretString,
    ) -> Result<(), VaultError> {
        if self.fail_writes.load(Ordering::SeqCst) {
            return Err(VaultError::KeyringUnavailable {
                detail: "模拟钥匙串已锁定".into(),
            });
        }
        self.inner.set_secret(conn, kind, secret)
    }

    fn get_secret(
        &self,
        conn: ConnectionRef,
        kind: SecretKind,
    ) -> Result<Option<SecretString>, VaultError> {
        self.inner.get_secret(conn, kind)
    }

    fn delete_secret(&self, conn: ConnectionRef, kind: SecretKind) -> Result<bool, VaultError> {
        self.inner.delete_secret(conn, kind)
    }
}

fn all_automated_principals() -> Vec<(&'static str, Principal)> {
    vec![
        (
            "builtin_agent",
            Principal::BuiltinAgent {
                session: Uuid::now_v7(),
                model: "gpt-test".into(),
            },
        ),
        (
            "acp_agent",
            Principal::AcpAgent {
                session: Uuid::now_v7(),
                agent: "claude-code".into(),
            },
        ),
        (
            "mcp_client",
            Principal::McpClient {
                client: "cursor".into(),
                grant: Uuid::now_v7(),
            },
        ),
        ("cli", Principal::Cli { tty: true }),
        ("cli", Principal::Cli { tty: false }),
    ]
}

fn human_principal() -> Principal {
    Principal::Human {
        device: "desktop-mac".into(),
    }
}

/// 覆盖契约用例 #11 的 vault 侧要求：
/// 随机高熵密码、私钥口令与 Token 在 Debug / Display / JSON / 错误链 / 磁盘 SQLite 文件中均零明文。
#[tokio::test]
async fn random_high_entropy_secrets_never_leak_into_debug_json_errors_or_sqlite_file() {
    let dir = TempDir::new("leak-check");
    let db_path = dir.join("vault.db");

    let raw_password = generate_high_entropy_secret("dbpwd");
    let raw_passphrase = generate_high_entropy_secret("sshpass");
    let raw_token = generate_high_entropy_secret("tok");
    let secret_pwd = SecretString::new(raw_password.clone());
    let secret_pass = SecretString::new(raw_passphrase.clone());
    let secret_tok = SecretString::new(raw_token.clone());

    let vault = Vault::open_with_secrets(&db_path, InMemorySecretStore::new())
        .await
        .unwrap();

    let mut conn_in =
        NewConnection::network("prod-mysql", ConnectionKind::Mysql, "127.0.0.1", Some(3306));
    conn_in.database = Some("billing".into());
    conn_in.username = Some("ops_ro".into());

    let created = vault
        .create_connection(conn_in, Some(&secret_pwd))
        .await
        .unwrap();
    assert!(created.has_secret);
    assert_eq!(created.environment, Environment::Unknown);

    let after_pass = vault
        .set_secret(
            created.connection_ref(),
            SecretKind::SshPassphrase,
            &secret_pass,
        )
        .await
        .unwrap();
    assert!(after_pass.has_secret);

    let after_tok = vault
        .set_secret(created.connection_ref(), SecretKind::Token, &secret_tok)
        .await
        .unwrap();
    assert!(after_tok.has_secret);

    // 读取建连视图：可按需还原明文，但 Debug 彻底脱敏
    let resolved = vault
        .resolve_for_connect(created.connection_ref())
        .await
        .unwrap();
    assert_eq!(
        resolved.password.as_ref().map(SecretString::expose_secret),
        Some(raw_password.as_str())
    );
    assert_eq!(
        resolved
            .ssh_passphrase
            .as_ref()
            .map(SecretString::expose_secret),
        Some(raw_passphrase.as_str())
    );
    assert_eq!(
        resolved.token.as_ref().map(SecretString::expose_secret),
        Some(raw_token.as_str())
    );

    let summary = vault.get_summary(created.connection_ref()).await.unwrap();
    let record_json = serde_json::to_string(&created).unwrap();
    let summary_json = serde_json::to_string(&summary).unwrap();
    assert!(summary_json.contains("\"ref\""));

    let text_surfaces = [
        format!("{secret_pwd:?}"),
        format!("{secret_pwd:#?}"),
        format!("{secret_pass:?}"),
        format!("{secret_tok:?}"),
        format!("{resolved:?}"),
        format!("{resolved:#?}"),
        format!("{vault:?}"),
        format!("{created:?}"),
        format!("{summary:?}"),
        record_json,
        summary_json,
    ];
    for needle in [&raw_password, &raw_passphrase, &raw_token] {
        for surface in &text_surfaces {
            assert!(
                !surface.contains(needle),
                "检测到敏感凭据明文泄露到文本视图：{surface}"
            );
        }
    }

    // 扫描磁盘上的真实 SQLite 库文件（含 WAL/SHM），确保字节层面绝无明文密码
    let disk_bytes = read_all_sqlite_bytes(&db_path);
    assert!(!disk_bytes.is_empty(), "SQLite 数据库文件应已落盘");
    assert!(
        contains_bytes(&disk_bytes, b"prod-mysql"),
        "应能在 SQLite 文件中找到非敏感连接名以确认扫描有效"
    );
    for needle in [&raw_password, &raw_passphrase, &raw_token] {
        assert!(
            !contains_bytes(&disk_bytes, needle.as_bytes()),
            "SQLite 磁盘文件中检测到明文凭据！"
        );
    }

    // 逐槽位删除凭据：只要仍有任一槽位，has_secret 保持 true；全部删除后变 false
    let r1 = vault
        .delete_secret(created.connection_ref(), SecretKind::Password)
        .await
        .unwrap();
    assert!(r1.has_secret);
    let r2 = vault
        .delete_secret(created.connection_ref(), SecretKind::SshPassphrase)
        .await
        .unwrap();
    assert!(r2.has_secret);
    let r3 = vault
        .delete_secret(created.connection_ref(), SecretKind::Token)
        .await
        .unwrap();
    assert!(!r3.has_secret);

    // 重新写入密码后删除连接，确认钥匙串条目同步清理
    vault
        .set_secret(created.connection_ref(), SecretKind::Password, &secret_pwd)
        .await
        .unwrap();
    assert!(
        vault
            .delete_connection(created.connection_ref())
            .await
            .unwrap()
    );
    assert_eq!(
        vault
            .secrets()
            .get_password(created.connection_ref())
            .unwrap(),
        None
    );

    vault.close().await;
}

/// 钥匙串写入失败时：新建连接元数据自动回滚，且错误链绝不泄露随机密码。
#[tokio::test]
async fn create_connection_rolls_back_metadata_and_never_leaks_secret_on_keyring_failure() {
    let secret_raw = generate_high_entropy_secret("failpwd");
    let secret = SecretString::new(secret_raw.clone());

    let store = ConnectionStore::open_in_memory().await.unwrap();
    let vault = Vault::new(store, FailingSecretStore::new(true));

    let err = vault
        .create_connection(
            NewConnection::network("fail-pg", ConnectionKind::Postgres, "127.0.0.1", Some(5432)),
            Some(&secret),
        )
        .await
        .unwrap_err();

    assert!(matches!(err, VaultError::KeyringUnavailable { .. }));
    assert_error_chain_free_of(&err, &secret_raw);
    assert!(vault.list_connections().await.unwrap().is_empty());
}

/// 覆盖全部 5 类 Principal（含 Cli tty=true/false 共 6 种实例）的环境标签权限矩阵。
#[tokio::test]
async fn environment_change_permission_matrix_covers_all_five_principals() {
    let vault = Vault::open_in_memory().await.unwrap();
    let c1 = vault
        .create_connection(NewConnection::sqlite("orders-db", "/tmp/orders.db"), None)
        .await
        .unwrap();
    let c2 = vault
        .create_connection(
            NewConnection::network(
                "cache-redis",
                ConnectionKind::Redis,
                "127.0.0.1",
                Some(6379),
            ),
            None,
        )
        .await
        .unwrap();

    // 所有 4 类非人工主体（含 Cli tty=true 与 tty=false）对全部环境变更与预演接口一律硬拒绝
    for (expected_kind, principal) in all_automated_principals() {
        let e1 = vault
            .set_environment(&principal, c1.connection_ref(), Environment::Dev)
            .await
            .unwrap_err();
        assert!(
            matches!(
                &e1,
                VaultError::PermissionDenied { principal_kind, .. } if principal_kind == expected_kind
            ),
            "主体 {principal:?} 应被硬拒绝，实际错误：{e1:?}"
        );

        // 即使是“升为 Prod”或“保持 Unknown”，非人工主体同样一律拒绝
        let e2 = vault
            .set_environment(&principal, c1.connection_ref(), Environment::Prod)
            .await
            .unwrap_err();
        assert!(matches!(e2, VaultError::PermissionDenied { .. }));

        let e3 = vault
            .batch_set_environment(
                &principal,
                &[
                    (c1.connection_ref(), Environment::Dev),
                    (c2.connection_ref(), Environment::Test),
                ],
            )
            .await
            .unwrap_err();
        assert!(matches!(e3, VaultError::PermissionDenied { .. }));

        let e4 = vault
            .batch_set_environment_uniform(
                &principal,
                &[c1.connection_ref(), c2.connection_ref()],
                Environment::Dev,
            )
            .await
            .unwrap_err();
        assert!(matches!(e4, VaultError::PermissionDenied { .. }));

        let e5 = vault
            .preview_environment_changes(&principal, &[(c1.connection_ref(), Environment::Dev)])
            .await
            .unwrap_err();
        assert!(matches!(e5, VaultError::PermissionDenied { .. }));
    }

    // 确认所有被拒调用后，数据库仍维持初始安全默认 Environment::Unknown
    assert_eq!(
        vault
            .resolve_environment(c1.connection_ref())
            .await
            .unwrap(),
        Environment::Unknown
    );
    assert_eq!(
        vault
            .resolve_environment(c2.connection_ref())
            .await
            .unwrap(),
        Environment::Unknown
    );

    // Principal::Human 可预演并执行单条与批量变更，且完整输出降级与影响清单
    let human = human_principal();

    // 先把 c1 标为 Prod，c2 保持 Unknown
    let item_prod = vault
        .set_environment(&human, c1.connection_ref(), Environment::Prod)
        .await
        .unwrap();
    assert_eq!(item_prod.from, Environment::Unknown);
    assert_eq!(item_prod.to, Environment::Prod);
    assert!(item_prod.changed);
    assert!(!item_prod.is_downgrade);
    assert!(!item_prod.leaves_prod_protection);

    let c3 = vault
        .create_connection(
            NewConnection::network(
                "stage-pg",
                ConnectionKind::Postgres,
                "127.0.0.1",
                Some(5432),
            ),
            None,
        )
        .await
        .unwrap();
    vault
        .set_environment(&human, c3.connection_ref(), Environment::Staging)
        .await
        .unwrap();

    let c4 = vault
        .create_connection(
            NewConnection::network("dev-mysql", ConnectionKind::Mysql, "127.0.0.1", Some(3306)),
            None,
        )
        .await
        .unwrap();
    vault
        .set_environment(&human, c4.connection_ref(), Environment::Dev)
        .await
        .unwrap();

    let batch = vec![
        (c1.connection_ref(), Environment::Dev), // Prod -> Dev：离开生产保护 + 降级
        (c2.connection_ref(), Environment::Staging), // Unknown -> Staging：离开生产保护 + 降级
        (c3.connection_ref(), Environment::Test), // Staging -> Test：降级（非生产）
        (c4.connection_ref(), Environment::Dev), // Dev -> Dev：未变更
    ];

    // 预演不改库
    let preview = vault
        .preview_environment_changes(&human, &batch)
        .await
        .unwrap();
    assert_eq!(preview.items.len(), 4);
    assert_eq!(preview.changed_count, 3);
    assert_eq!(preview.downgrade_count, 3);
    assert_eq!(preview.prod_downgrade_count, 2);
    assert!(preview.requires_confirmation);
    assert_eq!(
        vault
            .resolve_environment(c1.connection_ref())
            .await
            .unwrap(),
        Environment::Prod
    );

    // 真正执行批量变更
    let applied = vault.batch_set_environment(&human, &batch).await.unwrap();
    assert_eq!(applied, preview);
    assert!(applied.items[0].leaves_prod_protection && applied.items[0].is_downgrade);
    assert!(applied.items[1].leaves_prod_protection && applied.items[1].is_downgrade);
    assert!(!applied.items[2].leaves_prod_protection && applied.items[2].is_downgrade);
    assert!(!applied.items[3].changed && !applied.items[3].is_downgrade);

    assert_eq!(
        vault
            .resolve_environment(c1.connection_ref())
            .await
            .unwrap(),
        Environment::Dev
    );
    assert_eq!(
        vault
            .resolve_environment(c2.connection_ref())
            .await
            .unwrap(),
        Environment::Staging
    );
    assert_eq!(
        vault
            .resolve_environment(c3.connection_ref())
            .await
            .unwrap(),
        Environment::Test
    );

    // 批次包含重复连接 id 时拒绝
    let dup_err = vault
        .batch_set_environment(
            &human,
            &[
                (c1.connection_ref(), Environment::Prod),
                (c1.connection_ref(), Environment::Test),
            ],
        )
        .await
        .unwrap_err();
    assert!(matches!(dup_err, VaultError::InvalidInput(_)));
    assert_eq!(
        vault
            .resolve_environment(c1.connection_ref())
            .await
            .unwrap(),
        Environment::Dev
    );
}

/// 端到端测试 `~/.ssh/config` 只读导入：
/// 多 Host、通配符忽略、注释、跳板字段、规则预标、不读取私钥正文（含不可读/不存在私钥文件）。
#[tokio::test]
async fn ssh_config_file_import_never_reads_private_key_content_and_supports_rule_preview() {
    let dir = TempDir::new("ssh-import");
    let db_path = dir.join("vault.db");

    // 准备一个含高熵假私钥内容的真实文件，验证导入流程绝不读取其正文
    let key_secret_marker = generate_high_entropy_secret("privkey");
    let real_key_path = dir.join("id_prod_ed25519");
    fs::write(
        &real_key_path,
        format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{key_secret_marker}\n-----END OPENSSH PRIVATE KEY-----\n"
        ),
    )
    .unwrap();

    // 准备一个不存在的私钥路径与一个无读权限的私钥文件（Unix 下 chmod 000），验证不会尝试打开
    let missing_key_path = dir.join("does_not_exist_key");
    let unreadable_key_path = dir.join("unreadable_key");
    fs::write(&unreadable_key_path, "MUST_NEVER_BE_OPENED").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&unreadable_key_path, fs::Permissions::from_mode(0o000)).unwrap();
    }

    let config_path = dir.join("ssh_config");
    let config_text = format!(
        r#"
# 测试 SSH 配置（全行注释与行内注释）
Host prod-web-01 prod-web-02 *.prod.corp
    HostName 10.10.1.11
    Port 2222 # 自定义 SSH 端口
    User ops
    IdentityFile "{}"
    ProxyJump bastion-prod.example.com
    IdentitiesOnly yes

Host dev-sandbox
    HostName 10.20.3.4
    User developer
    IdentityFile "{}"
    ProxyJump none

Host test-unreadable-key
    HostName test-01.internal
    IdentityFile "{}"

Host *.corp !prod-web-01
    User ignored-wildcard-user

Host *
    Port 22
    User fallback-ops
"#,
        real_key_path.display(),
        missing_key_path.display(),
        unreadable_key_path.display(),
    );
    fs::write(&config_path, config_text).unwrap();

    let parsed = parse_ssh_config_file(&config_path).unwrap();
    assert_eq!(parsed.entries.len(), 4);
    assert!(parsed.skipped_patterns.contains(&"*.prod.corp".to_owned()));
    assert!(parsed.skipped_patterns.contains(&"*.corp".to_owned()));
    assert!(parsed.skipped_patterns.contains(&"!prod-web-01".to_owned()));
    assert!(parsed.skipped_patterns.contains(&"*".to_owned()));

    // 验证全部条目默认标记为 Environment::Unknown 且保留跳板机与路径摘要
    for entry in &parsed.entries {
        assert_eq!(entry.default_environment, Environment::Unknown);
    }
    assert_eq!(parsed.entries[0].alias, "prod-web-01");
    assert_eq!(
        parsed.entries[0].proxy_jump.as_deref(),
        Some("bastion-prod.example.com")
    );
    assert_eq!(
        parsed.entries[0].identity_file.as_deref(),
        Some(real_key_path.to_string_lossy().as_ref())
    );
    assert_eq!(parsed.entries[2].alias, "dev-sandbox");
    assert_eq!(parsed.entries[2].proxy_jump, None);
    assert_eq!(parsed.entries[3].alias, "test-unreadable-key");
    assert_eq!(parsed.entries[3].user.as_deref(), Some("fallback-ops"));

    // 按规则预览批量标环境
    let rules = vec![
        EnvironmentRule {
            name: "10.10 网段标为生产".into(),
            matcher: EnvironmentRuleMatcher::Ipv4Cidr {
                cidr: "10.10.0.0/16".into(),
            },
            target: Environment::Prod,
        },
        EnvironmentRule {
            name: "dev-* 别名标为开发".into(),
            matcher: EnvironmentRuleMatcher::AliasPattern {
                pattern: "dev-*".into(),
            },
            target: Environment::Dev,
        },
        EnvironmentRule {
            name: "test-* 主机名标为测试".into(),
            matcher: EnvironmentRuleMatcher::HostPattern {
                pattern: "test-*.internal".into(),
            },
            target: Environment::Test,
        },
    ];
    let preview = preview_ssh_import_environments(&parsed.entries, &rules);
    assert_eq!(preview[0].suggested_environment, Environment::Prod);
    assert!(!preview[0].is_downgrade_from_default);
    assert_eq!(preview[1].suggested_environment, Environment::Prod);
    assert_eq!(preview[2].suggested_environment, Environment::Dev);
    assert!(preview[2].is_downgrade_from_default);
    assert_eq!(preview[3].suggested_environment, Environment::Test);
    assert!(preview[3].is_downgrade_from_default);

    // 写入磁盘 SQLite：导入后全部保持安全默认 Environment::Unknown
    let vault = Vault::open_with_secrets(&db_path, InMemorySecretStore::new())
        .await
        .unwrap();
    let imported = vault.import_ssh_entries(&parsed.entries).await.unwrap();
    assert_eq!(imported.len(), 4);
    for rec in &imported {
        assert_eq!(rec.kind, ConnectionKind::Ssh);
        assert_eq!(rec.environment, Environment::Unknown);
        assert!(!rec.has_secret);
    }

    // 人工确认后按规则预览结果批量标环境
    let updates: Vec<(ConnectionRef, Environment)> = imported
        .iter()
        .zip(&preview)
        .map(|(rec, item)| (rec.connection_ref(), item.suggested_environment))
        .collect();
    let plan = vault
        .batch_set_environment(&human_principal(), &updates)
        .await
        .unwrap();
    assert_eq!(plan.changed_count, 4);
    assert_eq!(plan.downgrade_count, 2);
    assert_eq!(plan.prod_downgrade_count, 2);
    assert!(plan.requires_confirmation);

    // 全文与 SQLite 磁盘文件字节断言：绝不出现私钥正文
    let parsed_json = serde_json::to_string(&parsed).unwrap();
    let imported_json = serde_json::to_string(&imported).unwrap();
    assert!(!parsed_json.contains(&key_secret_marker));
    assert!(!imported_json.contains(&key_secret_marker));
    assert!(!parsed_json.contains("BEGIN OPENSSH PRIVATE KEY"));
    assert!(!imported_json.contains("BEGIN OPENSSH PRIVATE KEY"));

    let disk_bytes = read_all_sqlite_bytes(&db_path);
    assert!(!contains_bytes(&disk_bytes, key_secret_marker.as_bytes()));
    assert!(!contains_bytes(&disk_bytes, b"BEGIN OPENSSH PRIVATE KEY"));
    assert!(!contains_bytes(&disk_bytes, b"MUST_NEVER_BE_OPENED"));

    vault.close().await;
}

/// 验证全部 5 种连接类型与关键参数校验及 `KeyringSecretStore` 构造边界。
#[tokio::test]
async fn all_five_connection_kinds_and_validation_rules() {
    let vault = Vault::open_in_memory().await.unwrap();

    let mut sqlite = NewConnection::sqlite("local-sqlite", "/tmp/local.db");
    sqlite.database = None;
    let mut mysql = NewConnection::network(
        "local-mysql",
        ConnectionKind::Mysql,
        "127.0.0.1",
        Some(3306),
    );
    mysql.database = Some("shop".into());
    mysql.username = Some("root".into());
    let mut pg = NewConnection::network(
        "local-pg",
        ConnectionKind::Postgres,
        "127.0.0.1",
        Some(5432),
    );
    pg.database = Some("analytics".into());
    pg.username = Some("postgres".into());
    let mut redis = NewConnection::network(
        "local-redis",
        ConnectionKind::Redis,
        "127.0.0.1",
        Some(6379),
    );
    redis.database = Some("0".into());
    let mut ssh = NewConnection::network("local-ssh", ConnectionKind::Ssh, "127.0.0.1", Some(2222));
    ssh.username = Some("ops".into());
    ssh.ssh_options = Some(SshOptions {
        identity_file: Some("~/.ssh/id_ed25519".into()),
        proxy_jump: Some("bastion".into()),
        identities_only: Some(true),
        host_alias: Some("local-ssh".into()),
    });

    for input in [sqlite, mysql, pg, redis, ssh] {
        let rec = vault.create_connection(input, None).await.unwrap();
        let fetched = vault.get_connection(rec.connection_ref()).await.unwrap();
        assert_eq!(fetched, rec);
    }

    let summaries = vault.list_summaries().await.unwrap();
    assert_eq!(summaries.len(), 5);

    // 非法字段组合被拒绝
    let mut bad_sqlite = NewConnection::sqlite("bad-sqlite", "/tmp/x.db");
    bad_sqlite.host = Some("127.0.0.1".into());
    assert!(matches!(
        vault.create_connection(bad_sqlite, None).await,
        Err(VaultError::InvalidInput(_))
    ));

    let bad_port = NewConnection::network("bad-port", ConnectionKind::Mysql, "127.0.0.1", Some(0));
    assert!(matches!(
        vault.create_connection(bad_port, None).await,
        Err(VaultError::InvalidInput(_))
    ));

    // KeyringSecretStore 构造校验（不触碰真实系统钥匙串）
    let default_kr = KeyringSecretStore::new();
    assert_eq!(default_kr.service(), opskeel_vault::DEFAULT_KEYRING_SERVICE);
    assert!(KeyringSecretStore::with_service("   ").is_err());
    assert_eq!(
        KeyringSecretStore::with_service("dev.opskeel.custom")
            .unwrap()
            .service(),
        "dev.opskeel.custom"
    );
}

/// 验证 SQLite 持久化重开迁移幂等、孤立凭据防护、更新与批写入原子回滚。
#[tokio::test]
async fn persistence_reopen_orphan_secret_guard_and_batch_rollback() {
    let dir = TempDir::new("reopen");
    let db_path = dir.join("connections.db");

    let created_id;
    let expected_record;
    {
        let vault = Vault::open_with_secrets(&db_path, InMemorySecretStore::new())
            .await
            .unwrap();
        let mut ssh =
            NewConnection::network("bastion-1", ConnectionKind::Ssh, "10.0.0.1", Some(22));
        ssh.username = Some("ops".into());
        ssh.ssh_options = Some(SshOptions {
            identity_file: Some("~/.ssh/id_bastion".into()),
            proxy_jump: None,
            identities_only: Some(true),
            host_alias: Some("bastion-1".into()),
        });
        let rec = vault
            .create_connection(ssh, Some(&SecretString::new("temp-pwd")))
            .await
            .unwrap();
        vault
            .set_environment(&human_principal(), rec.connection_ref(), Environment::Prod)
            .await
            .unwrap();
        let reloaded = vault.get_connection(rec.connection_ref()).await.unwrap();
        created_id = reloaded.id;
        expected_record = reloaded;

        // 不存在的连接写入或删除凭据直接报错，且绝不向 SecretStore 写入孤立凭据
        let ghost = ConnectionRef::generate();
        let ghost_pwd = SecretString::new("ghost-secret");
        assert!(matches!(
            vault.set_secret(ghost, SecretKind::Password, &ghost_pwd).await,
            Err(VaultError::ConnectionNotFound { id }) if id == ghost.id
        ));
        assert_eq!(vault.secrets().get_password(ghost).unwrap(), None);

        // 批量新建遇到与库内重名时整批回滚
        let err = vault
            .connections()
            .create_connections_batch(vec![
                NewConnection::sqlite("batch-fresh", "/tmp/fresh.db"),
                NewConnection::sqlite("bastion-1", "/tmp/dup.db"),
            ])
            .await
            .unwrap_err();
        assert!(matches!(err, VaultError::DuplicateName { name } if name == "bastion-1"));
        assert!(vault.find_by_name("batch-fresh").await.unwrap().is_none());

        vault.close().await;
    }

    // 重开同一 SQLite 文件，验证迁移幂等与所有字段完整还原
    let reopened = ConnectionStore::open(&db_path).await.unwrap();
    let loaded = reopened
        .get_connection(ConnectionRef::new(created_id))
        .await
        .unwrap();
    assert_eq!(loaded, expected_record);
    assert_eq!(loaded.environment, Environment::Prod);
    assert!(loaded.has_secret);
    reopened.close().await;
}

/// 验证 SSH 配置的否定通配符排除、省略 HostName 回退为别名以及缺失文件报错。
#[test]
fn ssh_config_negation_fallback_hostname_and_missing_file() {
    let cfg = r#"
Host bare-host.example.com
    User bare-user

Host dev-isolated
    HostName 10.20.0.99

Host * !dev-isolated
    Port 2222
    User inherited-user
"#;
    let parsed = opskeel_vault::parse_ssh_config(cfg);
    assert_eq!(parsed.entries.len(), 2);

    let bare = &parsed.entries[0];
    assert_eq!(bare.alias, "bare-host.example.com");
    assert_eq!(bare.host_name, "bare-host.example.com");
    assert_eq!(bare.port, Some(2222));
    assert_eq!(bare.user.as_deref(), Some("bare-user"));

    let isolated = &parsed.entries[1];
    assert_eq!(isolated.alias, "dev-isolated");
    assert_eq!(isolated.host_name, "10.20.0.99");
    // 命中 !dev-isolated 否定模式，不继承 Port 2222 与 User inherited-user
    assert_eq!(isolated.port, None);
    assert_eq!(isolated.user, None);

    let dir = TempDir::new("missing-ssh");
    let missing_file = dir.join("no_such_config");
    assert!(matches!(
        parse_ssh_config_file(&missing_file),
        Err(VaultError::SshConfig(_))
    ));
}
