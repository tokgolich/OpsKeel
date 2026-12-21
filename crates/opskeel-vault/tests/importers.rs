use std::collections::hash_map::RandomState;
use std::error::Error;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};

use opskeel_core::{Environment, Principal, Uuid};
use opskeel_vault::{
    ConnectionKind, EnvironmentRuleMatcher, EnvironmentTagRule, InMemorySecretStore,
    LegacyImportFormat, LegacyImportSelection, SecretKind, SecretString, Vault, VaultError,
    import_legacy_connections, parse_and_preview_legacy_import, parse_legacy_import,
    parse_legacy_import_file, preview_legacy_import,
};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("opskeel-importers-{prefix}-{}", Uuid::now_v7()));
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

/// 使用系统随机源 + UUID v7 生成每次运行唯一的高熵随机密码，用于严格零泄露断言。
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
    format!("OpSkImp_{tag}_{}", parts.join(""))
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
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

fn assert_text_free_of(surface_name: &str, text: &str, secrets: &[&str]) {
    for secret in secrets {
        assert!(
            !text.contains(secret),
            "视图 '{surface_name}' 检测到敏感凭据泄露！"
        );
    }
}

fn human_principal() -> Principal {
    Principal::Human {
        device: "desktop-mac".into(),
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

#[test]
fn navicat_ncx_parses_mysql_pg_sqlite_redis_ssh_jump_and_hides_secrets() {
    let db_pwd = generate_high_entropy_secret("nav_db");
    let ssh_pwd = generate_high_entropy_secret("nav_ssh");
    let ssh_phrase = generate_high_entropy_secret("nav_phrase");

    let ncx = format!(
        "\u{feff}<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!-- Navicat 脱敏导出样本 -->
<Connections Ver=\"1.1\">
  <Folder Name=\"ProdCore\">
    <Connection ConnectionName=\"prod-orders &amp; billing\" ConnType=\"MYSQL\"
        Host=\"10.10.1.20\" Port=\"3306\" Database=\"orders\" UserName=\"ops_ro\"
        SavePassword=\"true\" Password=\"{db_pwd}\"
        SSH=\"true\" SSH_Host=\"bastion-prod.example.com\" SSH_Port=\"2222\"
        SSH_UserName=\"jump\" SSH_PrivateKey=\"~/.ssh/id_navicat_ed25519\"
        SSH_SavePassword=\"true\" SSH_Password=\"{ssh_pwd}\" SSH_PassPhrase=\"{ssh_phrase}\" />
    <Connection ConnectionName=\"analytics-pg\" ConnType=\"PGSQL\"
        Host=\"10.10.2.30\" Port=\"5432\" Database=\"analytics\" UserName=\"pg_ro\"
        SavePassword=\"false\" Password=\"\" />
  </Folder>
  <Connection ConnectionName=\"local-ledger\" ConnType=\"SQLITE\"
      DatabaseFileName=\"/var/data/ledger.sqlite\" />
  <Connection ConnectionName=\"cache-redis\" ConnType=\"REDIS\"
      Host=\"10.20.3.40\" Port=\"6379\" Database=\"0\" Password=\"{db_pwd}\" />
  <Connection ConnectionName=\"legacy-oracle\" ConnType=\"ORA\"
      Host=\"10.99.0.1\" Port=\"1521\" />
  <Connection>
    <ConnectionName>dev-child-elem</ConnectionName>
    <ConnType>MARIADB</ConnType>
    <Host>10.20.4.15</Host>
    <Port>3307</Port>
    <Database>sandbox</Database>
    <UserName>dev_user</UserName>
    <Password>{db_pwd}</Password>
  </Connection>
</Connections>"
    );

    let parsed = parse_legacy_import(LegacyImportFormat::NavicatNcx, &ncx).unwrap();
    assert_eq!(parsed.format, LegacyImportFormat::NavicatNcx);
    assert_eq!(parsed.entries.len(), 5);
    assert_eq!(parsed.skipped.len(), 1);
    assert!(parsed.skipped[0].contains("legacy-oracle"));

    // 1. MySQL with SSH tunnel + secrets
    let mysql = &parsed.entries[0];
    assert_eq!(mysql.name, "prod-orders & billing");
    assert_eq!(mysql.kind, ConnectionKind::Mysql);
    assert_eq!(mysql.source_group.as_deref(), Some("ProdCore"));
    assert_eq!(mysql.host.as_deref(), Some("10.10.1.20"));
    assert_eq!(mysql.port, Some(3306));
    assert_eq!(mysql.database.as_deref(), Some("orders"));
    assert_eq!(mysql.username.as_deref(), Some("ops_ro"));
    assert_eq!(
        mysql.ssh_jump.as_deref(),
        Some("jump@bastion-prod.example.com:2222")
    );
    assert_eq!(
        mysql.identity_file.as_deref(),
        Some("~/.ssh/id_navicat_ed25519")
    );
    assert!(mysql.has_imported_secret_hint);
    assert_eq!(mysql.default_environment, Environment::Unknown);

    // 2. PostgreSQL without password (SavePassword=false, Password="" -> 无误报)
    let pg = &parsed.entries[1];
    assert_eq!(pg.name, "analytics-pg");
    assert_eq!(pg.kind, ConnectionKind::Postgres);
    assert_eq!(pg.host.as_deref(), Some("10.10.2.30"));
    assert_eq!(pg.port, Some(5432));
    assert!(!pg.has_imported_secret_hint);

    // 3. SQLite
    let sqlite = &parsed.entries[2];
    assert_eq!(sqlite.name, "local-ledger");
    assert_eq!(sqlite.kind, ConnectionKind::Sqlite);
    assert_eq!(sqlite.host, None);
    assert_eq!(sqlite.port, None);
    assert_eq!(sqlite.file_path.as_deref(), Some("/var/data/ledger.sqlite"));
    assert!(!sqlite.has_imported_secret_hint);

    // 4. Redis
    let redis = &parsed.entries[3];
    assert_eq!(redis.kind, ConnectionKind::Redis);
    assert_eq!(redis.database.as_deref(), Some("0"));
    assert!(redis.has_imported_secret_hint);

    // 5. Child-element MariaDB
    let maria = &parsed.entries[4];
    assert_eq!(maria.name, "dev-child-elem");
    assert_eq!(maria.kind, ConnectionKind::Mysql);
    assert_eq!(maria.port, Some(3307));
    assert!(maria.has_imported_secret_hint);

    let json = serde_json::to_string(&parsed).unwrap();
    let dbg = format!("{parsed:?}");
    let secrets = [db_pwd.as_str(), ssh_pwd.as_str(), ssh_phrase.as_str()];
    assert_text_free_of("navicat_json", &json, &secrets);
    assert_text_free_of("navicat_debug", &dbg, &secrets);
}

#[test]
fn dbeaver_json_parses_mysql_pg_sqlite_redis_urls_and_ssh_tunnel() {
    let mysql_pwd = generate_high_entropy_secret("dbv_mysql");
    let ssh_pwd = generate_high_entropy_secret("dbv_ssh");
    let pg_url_pwd = generate_high_entropy_secret("dbv_pgurl");
    let redis_pwd = generate_high_entropy_secret("dbv_redis");
    let query_pwd = generate_high_entropy_secret("dbv_qpwd");
    let semi_pwd = generate_high_entropy_secret("dbv_spwd");

    let json_text = format!(
        r#"{{
  "connections": {{
    "01-mysql": {{
      "provider": "mysql",
      "driver": "mysql8",
      "name": "prod-mysql-main",
      "folder": "Production",
      "save-password": true,
      "configuration": {{
        "host": "10.10.1.10",
        "port": "3306",
        "database": "shop",
        "user": "shop_ro",
        "password": "{mysql_pwd}",
        "type": "dev",
        "url": "jdbc:mysql://10.10.1.10:3306/shop?useSSL=true&password={query_pwd}",
        "handlers": {{
          "ssh_tunnel": {{
            "type": "TUNNEL",
            "enabled": true,
            "properties": {{
              "host": "bastion-prod.corp",
              "port": 22,
              "user": "opsjump",
              "keyPath": "~/.ssh/id_dbeaver_jump",
              "password": "{ssh_pwd}"
            }}
          }}
        }}
      }}
    }},
    "02-pg-url-only": {{
      "provider": "postgresql",
      "driver": "postgres-jdbc",
      "name": "staging-pg-url",
      "configuration": {{
        "url": "jdbc:postgresql://pg_user:{pg_url_pwd}@10.30.2.10:5432/analytics?sslmode=require"
      }}
    }},
    "03-sqlite": {{
      "provider": "sqlite",
      "driver": "sqlite_jdbc",
      "name": "dev-local-sqlite",
      "save-password": false,
      "configuration": {{
        "url": "jdbc:sqlite:file:/tmp/dev-sample.sqlite?mode=ro"
      }}
    }},
    "04-redis": {{
      "provider": "redis",
      "driver": "redis",
      "name": "session-redis",
      "configuration": {{
        "url": "redis://:{redis_pwd}@10.20.9.9:6379/2"
      }}
    }},
    "05-semi-param": {{
      "provider": "mysql",
      "driver": "mariadb",
      "name": "ledger-mariadb",
      "configuration": {{
        "url": "jdbc:mariadb://10.20.8.8:3306/ledger;password={semi_pwd}"
      }}
    }},
    "06-unsupported": {{
      "provider": "oracle",
      "driver": "oracle_thin",
      "name": "legacy-ora",
      "configuration": {{
        "host": "10.99.9.9",
        "port": "1521"
      }}
    }}
  }}
}}"#
    );

    let parsed = parse_legacy_import(LegacyImportFormat::DbeaverJson, &json_text).unwrap();
    assert_eq!(parsed.entries.len(), 5);
    assert_eq!(parsed.skipped.len(), 1);
    assert!(parsed.skipped[0].contains("legacy-ora"));

    // 即使 DBeaver configuration.type = "dev"，也必须严格默认 Environment::Unknown
    let mysql = &parsed.entries[0];
    assert_eq!(mysql.name, "prod-mysql-main");
    assert_eq!(mysql.kind, ConnectionKind::Mysql);
    assert_eq!(mysql.source_group.as_deref(), Some("Production"));
    assert_eq!(mysql.host.as_deref(), Some("10.10.1.10"));
    assert_eq!(mysql.port, Some(3306));
    assert_eq!(mysql.database.as_deref(), Some("shop"));
    assert_eq!(mysql.username.as_deref(), Some("shop_ro"));
    assert_eq!(
        mysql.ssh_jump.as_deref(),
        Some("opsjump@bastion-prod.corp:22")
    );
    assert_eq!(
        mysql.identity_file.as_deref(),
        Some("~/.ssh/id_dbeaver_jump")
    );
    assert!(mysql.has_imported_secret_hint);
    assert_eq!(mysql.default_environment, Environment::Unknown);

    // PG 从 URL 提取 host/port/db/user，并探测 URL 内嵌密码
    let pg = &parsed.entries[1];
    assert_eq!(pg.kind, ConnectionKind::Postgres);
    assert_eq!(pg.host.as_deref(), Some("10.30.2.10"));
    assert_eq!(pg.port, Some(5432));
    assert_eq!(pg.database.as_deref(), Some("analytics"));
    assert_eq!(pg.username.as_deref(), Some("pg_user"));
    assert!(pg.has_imported_secret_hint);

    // SQLite 无密码无误报
    let sqlite = &parsed.entries[2];
    assert_eq!(sqlite.kind, ConnectionKind::Sqlite);
    assert_eq!(sqlite.file_path.as_deref(), Some("/tmp/dev-sample.sqlite"));
    assert!(!sqlite.has_imported_secret_hint);

    // Redis URL 提取 db 2 且识别冒号后密码
    let redis = &parsed.entries[3];
    assert_eq!(redis.kind, ConnectionKind::Redis);
    assert_eq!(redis.host.as_deref(), Some("10.20.9.9"));
    assert_eq!(redis.port, Some(6379));
    assert_eq!(redis.database.as_deref(), Some("2"));
    assert_eq!(redis.username, None);
    assert!(redis.has_imported_secret_hint);

    // 分号参数中的密码同样被隔离且不混入 database 字段
    let maria = &parsed.entries[4];
    assert_eq!(maria.kind, ConnectionKind::Mysql);
    assert_eq!(maria.database.as_deref(), Some("ledger"));
    assert!(maria.has_imported_secret_hint);

    let serialized = serde_json::to_string(&parsed).unwrap();
    let dbg = format!("{parsed:?}");
    let secrets = [
        mysql_pwd.as_str(),
        ssh_pwd.as_str(),
        pg_url_pwd.as_str(),
        redis_pwd.as_str(),
        query_pwd.as_str(),
        semi_pwd.as_str(),
    ];
    assert_text_free_of("dbeaver_json", &serialized, &secrets);
    assert_text_free_of("dbeaver_debug", &dbg, &secrets);
}

#[test]
fn xshell_xsh_parses_ssh_keys_proxy_never_reads_key_file_and_skips_non_ssh() {
    let dir = TempDir::new("xshell");
    let key_body_secret = generate_high_entropy_secret("xsh_keybody");
    let login_pwd = generate_high_entropy_secret("xsh_pwd");
    let key_phrase = generate_high_entropy_secret("xsh_phrase");
    let proxy_pwd = generate_high_entropy_secret("xsh_proxypwd");

    // 构造一个不可读（chmod 000）的假私钥文件，验证解析文件时绝不打开它
    let key_path = dir.join("id_xshell_ed25519");
    fs::write(
        &key_path,
        format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{key_body_secret}\n-----END OPENSSH PRIVATE KEY-----\n"
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o000)).unwrap();
    }

    let xsh_path = dir.join("prod-app.xsh");
    let xsh_content = format!(
        "[SessionInfo]
Version=7.0
Name=prod-app-01

[CONNECTION]
Protocol=SSH
Host=10.10.5.12
Port=2222

[CONNECTION:AUTHENTICATION]
Method=Public Key
UserName=deploy
PublicKey={}
Password={login_pwd}
Passphrase={key_phrase}

[CONNECTION:PROXY]
Host=bastion-prod.internal
Port=2200
UserName=jump
Password={proxy_pwd}
",
        key_path.display()
    );
    fs::write(&xsh_path, &xsh_content).unwrap();

    let parsed = parse_legacy_import_file(LegacyImportFormat::XshellXsh, &xsh_path).unwrap();
    assert_eq!(parsed.entries.len(), 1);
    let entry = &parsed.entries[0];
    assert_eq!(entry.name, "prod-app-01");
    assert_eq!(entry.kind, ConnectionKind::Ssh);
    assert_eq!(entry.host.as_deref(), Some("10.10.5.12"));
    assert_eq!(entry.port, Some(2222));
    assert_eq!(entry.username.as_deref(), Some("deploy"));
    assert_eq!(
        entry.identity_file.as_deref(),
        Some(key_path.to_string_lossy().as_ref())
    );
    assert_eq!(
        entry.ssh_jump.as_deref(),
        Some("jump@bastion-prod.internal:2200")
    );
    assert!(entry.has_imported_secret_hint);
    assert_eq!(entry.default_environment, Environment::Unknown);

    let json = serde_json::to_string(&parsed).unwrap();
    let dbg = format!("{parsed:?}");
    let secrets = [
        key_body_secret.as_str(),
        login_pwd.as_str(),
        key_phrase.as_str(),
        proxy_pwd.as_str(),
    ];
    assert_text_free_of("xshell_json", &json, &secrets);
    assert_text_free_of("xshell_debug", &dbg, &secrets);

    // 非 SSH 协议（TELNET）安全跳过
    let telnet = "[CONNECTION]\nProtocol=TELNET\nHost=10.0.0.1\nPort=23\n";
    let skipped = parse_legacy_import(LegacyImportFormat::XshellXsh, telnet).unwrap();
    assert!(skipped.entries.is_empty());
    assert_eq!(skipped.skipped.len(), 1);
}

#[test]
fn securecrt_ini_parses_typed_dword_and_plain_ini_formats() {
    let crt_pwd = generate_high_entropy_secret("crt_pwd");

    // 1. 原生 SecureCRT 类型前缀格式（含 8 位十六进制 DWORD 端口 0x08ae = 2222）
    let native_ini = format!(
        r#"S:"Session Name"=prod-edge-gw
S:"Protocol Name"=SSH2
S:"Hostname"=10.10.6.30
D:"[SSH2] Port"=000008ae
S:"Username"=ops_admin
S:"Identity Filename V2"=/Users/ops/.ssh/id_crt_ed25519
S:"SSH2 Authentications V2"=publickey,keyboard-interactive,password
S:"Firewall Name"=bastion-prod
S:"Password V2"=02:{crt_pwd}
"#
    );
    let parsed = parse_legacy_import(LegacyImportFormat::SecureCrtIni, &native_ini).unwrap();
    assert_eq!(parsed.entries.len(), 1);
    let e = &parsed.entries[0];
    assert_eq!(e.name, "prod-edge-gw");
    assert_eq!(e.kind, ConnectionKind::Ssh);
    assert_eq!(e.host.as_deref(), Some("10.10.6.30"));
    assert_eq!(e.port, Some(2222));
    assert_eq!(e.username.as_deref(), Some("ops_admin"));
    assert_eq!(
        e.identity_file.as_deref(),
        Some("/Users/ops/.ssh/id_crt_ed25519")
    );
    assert_eq!(e.ssh_jump.as_deref(), Some("bastion-prod"));
    assert!(e.has_imported_secret_hint);
    assert_eq!(e.default_environment, Environment::Unknown);

    let json = serde_json::to_string(&parsed).unwrap();
    assert_text_free_of("securecrt_json", &json, &[crt_pwd.as_str()]);
    assert_text_free_of(
        "securecrt_debug",
        &format!("{parsed:?}"),
        &[crt_pwd.as_str()],
    );

    // 2. 无密码且带 SSH2 Authentications V2=publickey,password 时不应误报 has_imported_secret_hint
    let clean_native = r#"S:"Protocol Name"=SSH2
S:"Hostname"=10.20.6.31
D:"[SSH2] Port"=00000016
S:"Username"=dev
S:"SSH2 Authentications V2"=publickey,password
S:"Password V2"=
"#;
    let clean_parsed = parse_legacy_import(LegacyImportFormat::SecureCrtIni, clean_native).unwrap();
    assert_eq!(clean_parsed.entries[0].port, Some(22));
    assert!(!clean_parsed.entries[0].has_imported_secret_hint);

    // 3. 常规 INI 分节写法
    let plain_ini = r#"[Session]
Name=dev-crt-box
Hostname=10.20.6.40
Username=developer
IdentityFile=~/.ssh/id_dev

[SSH2]
Port=2200
"#;
    let plain_parsed = parse_legacy_import(LegacyImportFormat::SecureCrtIni, plain_ini).unwrap();
    assert_eq!(plain_parsed.entries.len(), 1);
    assert_eq!(plain_parsed.entries[0].name, "dev-crt-box");
    assert_eq!(plain_parsed.entries[0].host.as_deref(), Some("10.20.6.40"));
    assert_eq!(plain_parsed.entries[0].port, Some(2200));
    assert_eq!(
        plain_parsed.entries[0].username.as_deref(),
        Some("developer")
    );
    assert_eq!(
        plain_parsed.entries[0].identity_file.as_deref(),
        Some("~/.ssh/id_dev")
    );
    assert!(!plain_parsed.entries[0].has_imported_secret_hint);

    // 4. 非 SSH 会话跳过
    let serial_ini = "S:\"Protocol Name\"=Serial\nS:\"Hostname\"=COM1\n";
    let skipped = parse_legacy_import(LegacyImportFormat::SecureCrtIni, serial_ini).unwrap();
    assert!(skipped.entries.is_empty());
    assert_eq!(skipped.skipped.len(), 1);
}

#[test]
fn termius_json_parses_hosts_groups_keys_identities_and_chains() {
    let host_pwd = generate_high_entropy_secret("term_hostpwd");
    let key_pem_secret = generate_high_entropy_secret("term_pem");
    let key_phrase = generate_high_entropy_secret("term_phrase");
    let ident_pwd = generate_high_entropy_secret("term_identpwd");

    let termius = format!(
        r#"{{
  "ssh_keys": [
    {{
      "id": "key-prod-1",
      "label": "prod-ed25519",
      "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n{key_pem_secret}\n-----END OPENSSH PRIVATE KEY-----",
      "passphrase": "{key_phrase}"
    }}
  ],
  "identities": [
    {{
      "id": "ident-stage",
      "username": "stage_ops",
      "password": "{ident_pwd}",
      "ssh_key_id": "key-prod-1"
    }}
  ],
  "groups": [
    {{
      "id": "grp-prod",
      "label": "Production",
      "groups": [
        {{
          "id": "grp-prod-api",
          "label": "API",
          "hosts": [
            {{
              "id": "h-nested-1",
              "label": "prod-api-nested",
              "address": "10.10.7.11",
              "port": 2222,
              "username": "ops",
              "ssh_key": "key-prod-1",
              "chain": ["h-bastion"]
            }}
          ]
        }}
      ]
    }}
  ],
  "hosts": [
    {{
      "id": "h-bastion",
      "label": "bastion-prod",
      "address": "10.10.7.1",
      "port": 22,
      "username": "jump",
      "ssh_key": "bastion-key"
    }},
    {{
      "id": "h-stage",
      "label": "stage-worker",
      "address": "10.30.7.20",
      "ssh_config": {{
        "port": "2202",
        "identity_id": "ident-stage",
        "password": "{host_pwd}"
      }},
      "group_id": "grp-prod"
    }},
    {{
      "id": "h-nested-1",
      "label": "prod-api-nested",
      "address": "10.10.7.11",
      "port": 2222,
      "username": "ops",
      "ssh_key": "key-prod-1",
      "chain": ["h-bastion"]
    }}
  ]
}}"#
    );

    let parsed = parse_legacy_import(LegacyImportFormat::TermiusJson, &termius).unwrap();
    // h-nested-1 出现在顶层 hosts 与 groups[].hosts 中，按 id 去重后总计 3 条
    assert_eq!(parsed.entries.len(), 3);

    let bastion = &parsed.entries[0];
    assert_eq!(bastion.name, "bastion-prod");
    assert_eq!(bastion.host.as_deref(), Some("10.10.7.1"));
    assert_eq!(bastion.port, Some(22));
    assert_eq!(bastion.username.as_deref(), Some("jump"));
    assert_eq!(bastion.identity_file.as_deref(), Some("bastion-key"));
    assert!(!bastion.has_imported_secret_hint);

    let stage = &parsed.entries[1];
    assert_eq!(stage.name, "stage-worker");
    assert_eq!(stage.source_group.as_deref(), Some("Production"));
    assert_eq!(stage.port, Some(2202));
    assert_eq!(stage.username.as_deref(), Some("stage_ops"));
    assert_eq!(stage.identity_file.as_deref(), Some("prod-ed25519"));
    assert!(stage.has_imported_secret_hint);

    let nested = &parsed.entries[2];
    assert_eq!(nested.name, "prod-api-nested");
    assert_eq!(nested.source_group.as_deref(), Some("Production/API"));
    assert_eq!(nested.identity_file.as_deref(), Some("prod-ed25519"));
    assert_eq!(nested.ssh_jump.as_deref(), Some("bastion-prod"));
    assert!(nested.has_imported_secret_hint);

    let json = serde_json::to_string(&parsed).unwrap();
    let dbg = format!("{parsed:?}");
    let secrets = [
        host_pwd.as_str(),
        key_pem_secret.as_str(),
        key_phrase.as_str(),
        ident_pwd.as_str(),
        "BEGIN OPENSSH PRIVATE KEY",
    ];
    assert_text_free_of("termius_json", &json, &secrets);
    assert_text_free_of("termius_debug", &dbg, &secrets);
}

#[test]
fn malformed_inputs_and_inline_pem_fail_safely_without_leaking_secrets() {
    let secret = generate_high_entropy_secret("malformed_sec");

    let malformed_cases: Vec<(LegacyImportFormat, String)> = vec![
        // Navicat 畸形 XML / XXE / 错位闭合 / 未闭合属性引号
        (LegacyImportFormat::NavicatNcx, "   ".into()),
        (
            LegacyImportFormat::NavicatNcx,
            format!("<NotConnections Password=\"{secret}\"/>"),
        ),
        (
            LegacyImportFormat::NavicatNcx,
            format!(
                "<Connections><Connection ConnectionName=\"a\" Password=\"{secret}</Connections>"
            ),
        ),
        (
            LegacyImportFormat::NavicatNcx,
            format!("<Connections><Folder><Connection Password=\"{secret}\"/></Connections>"),
        ),
        (
            LegacyImportFormat::NavicatNcx,
            format!(
                "<!DOCTYPE foo [<!ENTITY xxe \"{secret}\">]><Connections><Connection ConnectionName=\"a\"/></Connections>"
            ),
        ),
        (
            LegacyImportFormat::NavicatNcx,
            format!(
                "<Connections><Connection ConnectionName=\"a\" Password=\"{secret}&evil;\"/></Connections>"
            ),
        ),
        // DBeaver 畸形 JSON / 缺 connections
        (
            LegacyImportFormat::DbeaverJson,
            format!("{{\"connections\": {{\"a\": {{\"password\": \"{secret}\", "),
        ),
        (
            LegacyImportFormat::DbeaverJson,
            format!("{{\"other\": \"{secret}\"}}"),
        ),
        (
            LegacyImportFormat::DbeaverJson,
            format!("{{\"connections\": [\"{secret}\"]}}"),
        ),
        // Xshell 畸形 INI / 缺 Host
        (
            LegacyImportFormat::XshellXsh,
            format!("[CONNECTION\nHost=10.0.0.1\nPassword={secret}\n"),
        ),
        (
            LegacyImportFormat::XshellXsh,
            format!("[CONNECTION]\nnot_a_kv_line_{secret}\n"),
        ),
        (
            LegacyImportFormat::XshellXsh,
            format!("[CONNECTION]\nPort=22\nPassword={secret}\n"),
        ),
        // SecureCRT 畸形行 / 缺 Hostname
        (
            LegacyImportFormat::SecureCrtIni,
            format!("S:\"Unclosed={secret}\n"),
        ),
        (
            LegacyImportFormat::SecureCrtIni,
            format!("S:\"Protocol Name\"=SSH2\nS:\"Password V2\"={secret}\n"),
        ),
        // Termius 畸形 JSON / 缺 hosts 与 groups
        (
            LegacyImportFormat::TermiusJson,
            format!("{{\"hosts\": [{{\"password\": \"{secret}\""),
        ),
        (
            LegacyImportFormat::TermiusJson,
            format!("{{\"secret\": \"{secret}\"}}"),
        ),
        (
            LegacyImportFormat::TermiusJson,
            format!("{{\"hosts\": \"{secret}\"}}"),
        ),
    ];

    for (format, payload) in malformed_cases {
        let err = parse_legacy_import(format, &payload)
            .expect_err(&format!("{format} 畸形样本必须返回错误"));
        assert!(
            matches!(err, VaultError::InvalidInput(_)),
            "{format} 应返回 InvalidInput，实际：{err:?}"
        );
        assert_error_chain_free_of(&err, &secret);
    }

    // 内联 PEM 私钥放入密钥路径字段时：必须被安全丢弃、置 secret hint 且绝不泄露私钥正文
    let pem_payload = format!(
        "[CONNECTION]\nHost=10.10.8.8\n[CONNECTION:AUTHENTICATION]\nPublicKey=-----BEGIN OPENSSH PRIVATE KEY----- {secret} -----END OPENSSH PRIVATE KEY-----\n"
    );
    let parsed_pem = parse_legacy_import(LegacyImportFormat::XshellXsh, &pem_payload).unwrap();
    assert_eq!(parsed_pem.entries.len(), 1);
    assert_eq!(parsed_pem.entries[0].identity_file, None);
    assert!(parsed_pem.entries[0].has_imported_secret_hint);
    assert!(!parsed_pem.warnings.is_empty());
    let pem_json = serde_json::to_string(&parsed_pem).unwrap();
    assert_text_free_of(
        "pem_stripped",
        &pem_json,
        &[secret.as_str(), "BEGIN OPENSSH PRIVATE KEY"],
    );
}

#[tokio::test]
async fn all_five_importers_zero_secret_leak_into_metadata_json_debug_and_sqlite_bytes() {
    let dir = TempDir::new("zero-leak");
    let db_path = dir.join("vault.db");
    let vault = Vault::open_with_secrets(&db_path, InMemorySecretStore::new())
        .await
        .unwrap();

    let s_nav = generate_high_entropy_secret("e2e_nav");
    let s_nav_ssh = generate_high_entropy_secret("e2e_navssh");
    let s_dbv = generate_high_entropy_secret("e2e_dbv");
    let s_xsh = generate_high_entropy_secret("e2e_xsh");
    let s_crt = generate_high_entropy_secret("e2e_crt");
    let s_term = generate_high_entropy_secret("e2e_term");
    let s_term_pem = generate_high_entropy_secret("e2e_termpem");

    let all_secrets = [
        s_nav.as_str(),
        s_nav_ssh.as_str(),
        s_dbv.as_str(),
        s_xsh.as_str(),
        s_crt.as_str(),
        s_term.as_str(),
        s_term_pem.as_str(),
        "BEGIN OPENSSH PRIVATE KEY",
    ];

    let fixtures: Vec<(LegacyImportFormat, String)> = vec![
        (
            LegacyImportFormat::NavicatNcx,
            format!(
                r#"<Connections Ver="1.1">
                    <Connection ConnectionName="prod-nav-mysql" ConnType="MYSQL" Host="10.10.1.11" Port="3306" Database="billing" UserName="ops" Password="{s_nav}" SSH="true" SSH_Host="bastion-prod" SSH_Password="{s_nav_ssh}" />
                </Connections>"#
            ),
        ),
        (
            LegacyImportFormat::DbeaverJson,
            format!(
                r#"{{"connections": {{"pg1": {{"provider": "postgresql", "driver": "postgres-jdbc", "name": "dev-dbv-pg", "configuration": {{"host": "10.20.1.12", "port": 5432, "database": "app", "user": "dev", "password": "{s_dbv}"}}}}}}}}"#
            ),
        ),
        (
            LegacyImportFormat::XshellXsh,
            format!(
                "[SessionInfo]\nName=prod-xsh-ssh\n[CONNECTION]\nProtocol=SSH\nHost=10.10.1.13\nPort=22\nProxy=bastion-prod\n[CONNECTION:AUTHENTICATION]\nUserName=ops\nPassword={s_xsh}\nPublicKey=~/.ssh/id_xsh\n"
            ),
        ),
        (
            LegacyImportFormat::SecureCrtIni,
            format!(
                "S:\"Session Name\"=staging-crt-ssh\nS:\"Protocol Name\"=SSH2\nS:\"Hostname\"=stage-01.internal\nD:\"[SSH2] Port\"=00000016\nS:\"Username\"=ops\nS:\"Password V2\"=02:{s_crt}\n"
            ),
        ),
        (
            LegacyImportFormat::TermiusJson,
            format!(
                r#"{{"ssh_keys": [{{"id": "k1", "label": "term-key", "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n{s_term_pem}\n-----END OPENSSH PRIVATE KEY-----"}}], "hosts": [{{"label": "unmapped-termius", "address": "192.168.50.10", "port": 2222, "username": "ops", "password": "{s_term}", "ssh_key": "k1"}}]}}"#
            ),
        ),
    ];

    let rules = vec![
        EnvironmentTagRule {
            name: "生产跳板机归属生产".into(),
            matcher: EnvironmentRuleMatcher::ProxyJumpPattern {
                pattern: "bastion-prod*".into(),
            },
            target: Environment::Prod,
        },
        EnvironmentTagRule {
            name: "10.20 网段归属开发".into(),
            matcher: EnvironmentRuleMatcher::Ipv4Cidr {
                cidr: "10.20.0.0/16".into(),
            },
            target: Environment::Dev,
        },
        EnvironmentTagRule {
            name: "stage-* 主机名归属预发".into(),
            matcher: EnvironmentRuleMatcher::HostPattern {
                pattern: "stage-*.internal".into(),
            },
            target: Environment::Staging,
        },
    ];

    let mut all_selections = Vec::new();
    for (format, content) in &fixtures {
        let parsed = parse_legacy_import(*format, content).unwrap();
        let preview = preview_legacy_import(&parsed, &rules);
        assert_eq!(preview.secret_hint_count, 1);
        assert!(preview.requires_confirmation);

        assert_text_free_of(
            "parsed_json",
            &serde_json::to_string(&parsed).unwrap(),
            &all_secrets,
        );
        assert_text_free_of("parsed_debug", &format!("{parsed:?}"), &all_secrets);
        assert_text_free_of(
            "preview_json",
            &serde_json::to_string(&preview).unwrap(),
            &all_secrets,
        );
        assert_text_free_of("preview_debug", &format!("{preview:?}"), &all_secrets);

        all_selections.extend(preview.to_selections());
    }

    let report = import_legacy_connections(&vault, &human_principal(), &all_selections)
        .await
        .unwrap();
    assert_eq!(report.imported.len(), 5);
    assert_eq!(report.summaries.len(), 5);
    assert_eq!(report.pending_secret_hints.len(), 5);

    // 核对各条目标环境与变更统计
    assert_eq!(report.imported[0].environment, Environment::Prod);
    assert_eq!(report.imported[1].environment, Environment::Dev);
    assert_eq!(report.imported[2].environment, Environment::Prod);
    assert_eq!(report.imported[3].environment, Environment::Staging);
    assert_eq!(report.imported[4].environment, Environment::Unknown);

    assert_eq!(report.environment_changes.items.len(), 5);
    assert_eq!(report.environment_changes.changed_count, 4);
    assert_eq!(report.environment_changes.downgrade_count, 2); // Dev + Staging
    assert_eq!(report.environment_changes.prod_downgrade_count, 2);
    assert!(report.environment_changes.requires_confirmation);

    // 所有导入记录的 has_secret 均为 false（绝不隐式落盘旧密码）
    for rec in &report.imported {
        assert!(!rec.has_secret);
    }

    // 全部文本与序列化视图零泄露
    assert_text_free_of(
        "report_json",
        &serde_json::to_string(&report).unwrap(),
        &all_secrets,
    );
    assert_text_free_of("report_debug", &format!("{report:?}"), &all_secrets);
    assert_text_free_of("vault_debug", &format!("{vault:?}"), &all_secrets);

    // 扫描磁盘上的真实 SQLite 文件（含 WAL/SHM），验证字节级零泄露
    let disk_bytes = read_all_sqlite_bytes(&db_path);
    assert!(!disk_bytes.is_empty());
    for expected_name in [
        "prod-nav-mysql",
        "dev-dbv-pg",
        "prod-xsh-ssh",
        "staging-crt-ssh",
        "unmapped-termius",
    ] {
        assert!(
            contains_bytes(&disk_bytes, expected_name.as_bytes()),
            "SQLite 文件应包含非敏感连接名 {expected_name} 以验证扫描有效"
        );
    }
    for secret in &all_secrets {
        assert!(
            !contains_bytes(&disk_bytes, secret.as_bytes()),
            "SQLite 磁盘文件中检测到敏感凭据泄露！"
        );
    }

    // 人工确认后可依据 pending_secret_hints 将新密码另存至系统钥匙串，仍绝不进入 SQLite
    let replacement_pwd = generate_high_entropy_secret("human_keyring_pwd");
    let first_hint = &report.pending_secret_hints[0];
    let updated = vault
        .set_secret(
            first_hint.connection_ref,
            SecretKind::Password,
            &SecretString::new(replacement_pwd.clone()),
        )
        .await
        .unwrap();
    assert!(updated.has_secret);
    let disk_after = read_all_sqlite_bytes(&db_path);
    assert!(!contains_bytes(&disk_after, replacement_pwd.as_bytes()));

    vault.close().await;
}

#[tokio::test]
async fn non_human_principals_cannot_assign_non_unknown_environments_during_import() {
    let vault = Vault::open_in_memory().await.unwrap();

    let termius = r#"{
      "hosts": [
        { "label": "dev-app-01", "address": "10.20.0.11", "port": 22, "username": "dev" },
        { "label": "prod-app-01", "address": "10.10.0.11", "port": 22, "username": "ops" }
      ]
    }"#;
    let rules = vec![
        EnvironmentTagRule {
            name: "dev-* 归属开发".into(),
            matcher: EnvironmentRuleMatcher::AliasPattern {
                pattern: "dev-*".into(),
            },
            target: Environment::Dev,
        },
        EnvironmentTagRule {
            name: "prod-* 归属生产".into(),
            matcher: EnvironmentRuleMatcher::AliasPattern {
                pattern: "prod-*".into(),
            },
            target: Environment::Prod,
        },
    ];

    let preview =
        parse_and_preview_legacy_import(LegacyImportFormat::TermiusJson, termius, &rules).unwrap();
    assert_eq!(preview.tagged_count, 2);
    assert_eq!(preview.downgrade_count, 1);
    assert_eq!(preview.prod_downgrade_count, 1);

    let tagged_selections = preview.to_selections();
    // 即使只尝试赋予 Prod / Staging / Test / Dev 中任意非 Unknown 环境，所有非 Human 主体均必须被硬拒绝
    for (expected_kind, principal) in all_automated_principals() {
        let err = vault
            .import_legacy_connections(&principal, &tagged_selections)
            .await
            .unwrap_err();
        assert!(
            matches!(
                &err,
                VaultError::PermissionDenied { principal_kind, .. } if principal_kind == expected_kind
            ),
            "自动主体 {principal:?} 尝试带环境标签导入应被硬拒绝，实际：{err:?}"
        );

        // 即使仅把单条连接标为 Prod，非 Human 主体也禁止在导入时赋予非 Unknown 环境
        let prod_only = vec![LegacyImportSelection::with_environment(
            preview.items[1].entry.clone(),
            Environment::Prod,
        )];
        let err_prod = import_legacy_connections(&vault, &principal, &prod_only)
            .await
            .unwrap_err();
        assert!(matches!(err_prod, VaultError::PermissionDenied { .. }));
    }

    // 所有被拒调用后 SQLite 中必须保持 0 条记录（未留半截导入）
    assert!(vault.list_connections().await.unwrap().is_empty());

    // 非 Human 主体若严格保持默认 Environment::Unknown（按生产判定），允许导入非敏感元数据
    let cli_principal = Principal::Cli { tty: false };
    let unknown_selections = preview.to_unknown_selections();
    let ok_report = vault
        .import_legacy_connections(&cli_principal, &unknown_selections)
        .await
        .unwrap();
    assert_eq!(ok_report.imported.len(), 2);
    assert_eq!(ok_report.environment_changes.changed_count, 0);
    assert_eq!(ok_report.environment_changes.downgrade_count, 0);
    for rec in &ok_report.imported {
        assert_eq!(rec.environment, Environment::Unknown);
        assert_eq!(rec.effective_environment(), Environment::Prod);
    }

    // 重名导入必须原子回滚，不破坏既有记录
    let dup_err = vault
        .import_legacy_connections(&human_principal(), &tagged_selections)
        .await
        .unwrap_err();
    assert!(matches!(dup_err, VaultError::DuplicateName { .. }));
    assert_eq!(vault.list_connections().await.unwrap().len(), 2);

    // 空选区导入返回空报告且不报错
    let empty_report = vault
        .import_legacy_connections(&cli_principal, &[])
        .await
        .unwrap();
    assert!(empty_report.imported.is_empty());
    assert!(empty_report.summaries.is_empty());
    assert!(empty_report.environment_changes.items.is_empty());
    assert!(empty_report.pending_secret_hints.is_empty());

    vault.close().await;
}

#[test]
fn edge_cases_ipv6_url_termius_array_invalid_port_no_echo_and_file_errors() {
    let secret = generate_high_entropy_secret("port_shift");

    // 1. DBeaver IPv6 URL + 非法端口不得回显可能错位的敏感值
    let dbv = format!(
        r#"{{
  "connections": {{
    "v6": {{
      "provider": "postgresql",
      "driver": "postgres-jdbc",
      "name": "ipv6-pg",
      "configuration": {{
        "url": "jdbc:postgresql://[::1]:5433/metrics",
        "port": "{secret}"
      }}
    }}
  }}
}}"#
    );
    let parsed_dbv = parse_legacy_import(LegacyImportFormat::DbeaverJson, &dbv).unwrap();
    assert_eq!(parsed_dbv.entries.len(), 1);
    assert_eq!(parsed_dbv.entries[0].host.as_deref(), Some("::1"));
    assert_eq!(parsed_dbv.entries[0].port, Some(5433));
    assert!(!parsed_dbv.warnings.is_empty());
    assert_text_free_of(
        "dbeaver_warnings",
        &serde_json::to_string(&parsed_dbv).unwrap(),
        &[secret.as_str()],
    );

    // 2. Termius 顶层数组格式 + 非 SSH 跳过
    let termius_arr = r#"[
      { "label": "jump-box", "address": "10.10.9.1", "port": 22, "username": "ops", "ssh_key": { "label": "ops-key" } },
      { "label": "old-telnet", "address": "10.10.9.2", "protocol": "telnet" }
    ]"#;
    let parsed_arr = parse_legacy_import(LegacyImportFormat::TermiusJson, termius_arr).unwrap();
    assert_eq!(parsed_arr.entries.len(), 1);
    assert_eq!(
        parsed_arr.entries[0].identity_file.as_deref(),
        Some("ops-key")
    );
    assert_eq!(parsed_arr.skipped.len(), 1);

    // 3. Xshell 直连 Proxy 写法（无 [CONNECTION:PROXY] 节）
    let xsh_direct_proxy = "[CONNECTION]\nHost=10.10.9.10\nProxy=bastion-direct\n";
    let parsed_xsh = parse_legacy_import(LegacyImportFormat::XshellXsh, xsh_direct_proxy).unwrap();
    assert_eq!(parsed_xsh.entries[0].name, "10.10.9.10");
    assert_eq!(
        parsed_xsh.entries[0].ssh_jump.as_deref(),
        Some("bastion-direct")
    );

    // 4. 文件读取边界：不存在的路径与目录路径均返回安全 InvalidInput
    let dir = TempDir::new("file-err");
    assert!(matches!(
        parse_legacy_import_file(LegacyImportFormat::NavicatNcx, dir.join("missing.ncx")),
        Err(VaultError::InvalidInput(_))
    ));
    assert!(matches!(
        parse_legacy_import_file(LegacyImportFormat::NavicatNcx, &dir.path),
        Err(VaultError::InvalidInput(_))
    ));
}

#[tokio::test]
async fn dbeaver_jdbc_subprotocol_sqlite_semicolon_and_non_slash_url_never_leak_secrets() {
    let dir = TempDir::new("dbeaver-url-sec");
    let db_path = dir.join("vault.db");
    let vault = Vault::open_with_secrets(&db_path, InMemorySecretStore::new())
        .await
        .unwrap();

    let s_rep = generate_high_entropy_secret("rep");
    let s_lb = generate_high_entropy_secret("lb");
    let s_sqlite_semi = generate_high_entropy_secret("sqlite_semi");
    let s_sqlite_hex = generate_high_entropy_secret("sqlite_hex");
    let s_malformed = generate_high_entropy_secret("malformed_url");
    let s_auth_semi = generate_high_entropy_secret("auth_semi");

    let payload = format!(
        r#"{{
  "connections": {{
    "01-repl": {{
      "provider": "mysql",
      "driver": "mysql8",
      "name": "mysql-repl",
      "configuration": {{
        "url": "jdbc:mysql:replication://rep_user:{s_rep}@db1.internal:3306,db2.internal:3306/app"
      }}
    }},
    "02-lb": {{
      "provider": "mysql",
      "driver": "mysql8",
      "name": "mysql-lb",
      "configuration": {{
        "url": "jdbc:mysql:loadbalance://lb_user:{s_lb}@db3.internal:3307/orders?useSSL=true"
      }}
    }},
    "03-sqlite-semi": {{
      "provider": "sqlite",
      "driver": "sqlite_jdbc",
      "name": "sqlite-semi",
      "configuration": {{
        "url": "jdbc:sqlite:/tmp/app.db;password={s_sqlite_semi}"
      }}
    }},
    "04-sqlite-hexkey": {{
      "provider": "sqlite",
      "driver": "sqlite_jdbc",
      "name": "sqlite-hexkey",
      "configuration": {{
        "url": "jdbc:sqlite:file:/tmp/enc.db;cipher=sqlcipher;hexkey={s_sqlite_hex}?mode=ro"
      }}
    }},
    "05-bad-noslash-with-host": {{
      "provider": "mysql",
      "driver": "mysql8",
      "name": "mysql-bad-url-fallback",
      "configuration": {{
        "host": "10.20.0.9",
        "port": 3306,
        "url": "jdbc:mysql:weird_no_slashes/user:{s_malformed}@db9.internal:3306/app"
      }}
    }},
    "06-bad-noslash-no-host": {{
      "provider": "mysql",
      "driver": "mysql8",
      "name": "mysql-bad-url-skipped",
      "configuration": {{
        "url": "jdbc:mysql:weird_no_slashes/user:{s_malformed}@db9.internal:3306/app"
      }}
    }},
    "07-auth-semi": {{
      "provider": "mysql",
      "driver": "mysql8",
      "name": "mysql-auth-semi",
      "configuration": {{
        "url": "jdbc:mysql://10.20.0.10:3306;password={s_auth_semi}"
      }}
    }}
  }}
}}"#
    );

    let parsed = parse_legacy_import(LegacyImportFormat::DbeaverJson, &payload).unwrap();
    // 第 6 条既无显式 host 又被非 '//' URL 硬拦截，安全跳过；其余 6 条成功解析
    assert_eq!(parsed.entries.len(), 6);

    let repl = &parsed.entries[0];
    assert_eq!(repl.name, "mysql-repl");
    assert_eq!(repl.host.as_deref(), Some("db1.internal"));
    assert_eq!(repl.port, Some(3306));
    assert_eq!(repl.database.as_deref(), Some("app"));
    assert_eq!(repl.username.as_deref(), Some("rep_user"));
    assert!(repl.has_imported_secret_hint);

    let lb = &parsed.entries[1];
    assert_eq!(lb.host.as_deref(), Some("db3.internal"));
    assert_eq!(lb.port, Some(3307));
    assert_eq!(lb.database.as_deref(), Some("orders"));
    assert_eq!(lb.username.as_deref(), Some("lb_user"));
    assert!(lb.has_imported_secret_hint);

    let sq1 = &parsed.entries[2];
    assert_eq!(sq1.file_path.as_deref(), Some("/tmp/app.db"));
    assert!(sq1.has_imported_secret_hint);

    let sq2 = &parsed.entries[3];
    assert_eq!(sq2.file_path.as_deref(), Some("/tmp/enc.db"));
    assert!(sq2.has_imported_secret_hint);

    let fallback = &parsed.entries[4];
    assert_eq!(fallback.host.as_deref(), Some("10.20.0.9"));
    assert_eq!(fallback.database, None);
    assert_eq!(fallback.username, None);
    assert!(fallback.has_imported_secret_hint);

    let auth_semi = &parsed.entries[5];
    assert_eq!(auth_semi.host.as_deref(), Some("10.20.0.10"));
    assert_eq!(auth_semi.port, Some(3306));
    assert_eq!(auth_semi.database, None);
    assert!(auth_semi.has_imported_secret_hint);

    let selections: Vec<LegacyImportSelection> = parsed
        .entries
        .iter()
        .cloned()
        .map(LegacyImportSelection::from_entry)
        .collect();
    let report = vault
        .import_legacy_connections(&human_principal(), &selections)
        .await
        .unwrap();
    assert_eq!(report.imported.len(), 6);
    assert_eq!(report.pending_secret_hints.len(), 6);

    let secrets = [
        s_rep.as_str(),
        s_lb.as_str(),
        s_sqlite_semi.as_str(),
        s_sqlite_hex.as_str(),
        s_malformed.as_str(),
        s_auth_semi.as_str(),
    ];
    assert_text_free_of(
        "parsed_json",
        &serde_json::to_string(&parsed).unwrap(),
        &secrets,
    );
    assert_text_free_of(
        "report_json",
        &serde_json::to_string(&report).unwrap(),
        &secrets,
    );

    let disk_bytes = read_all_sqlite_bytes(&db_path);
    assert!(contains_bytes(&disk_bytes, b"mysql-repl"));
    for secret in &secrets {
        assert!(
            !contains_bytes(&disk_bytes, secret.as_bytes()),
            "SQLite 磁盘文件检测到 DBeaver URL 凭据泄露！"
        );
    }

    vault.close().await;
}

#[test]
fn dbeaver_non_ascii_utf8_sqlite_url_does_not_panic() {
    let secret = generate_high_entropy_secret("utf8_sqlite");
    let payload = format!(
        r#"{{
  "connections": {{
    "cn1": {{
      "provider": "sqlite",
      "driver": "sqlite_jdbc",
      "name": "cn-local",
      "configuration": {{
        "url": "jdbc:sqlite:本地数据.sqlite"
      }}
    }},
    "cn2": {{
      "provider": "sqlite",
      "driver": "sqlite_jdbc",
      "name": "cn-nested",
      "configuration": {{
        "url": "jdbc:sqlite:中文目录/财务报表.db;password={secret}?mode=ro"
      }}
    }},
    "cn3": {{
      "provider": "sqlite",
      "driver": "sqlite_jdbc",
      "name": "cn-non-jdbc-prefix",
      "configuration": {{
        "database": "/data/正常.db",
        "url": "本地:无标准前缀"
      }}
    }}
  }}
}}"#
    );

    let parsed = parse_legacy_import(LegacyImportFormat::DbeaverJson, &payload).unwrap();
    assert_eq!(parsed.entries.len(), 3);
    assert_eq!(
        parsed.entries[0].file_path.as_deref(),
        Some("本地数据.sqlite")
    );
    assert!(!parsed.entries[0].has_imported_secret_hint);

    assert_eq!(
        parsed.entries[1].file_path.as_deref(),
        Some("中文目录/财务报表.db")
    );
    assert!(parsed.entries[1].has_imported_secret_hint);

    assert_eq!(
        parsed.entries[2].file_path.as_deref(),
        Some("/data/正常.db")
    );
    assert_text_free_of(
        "utf8_sqlite_json",
        &serde_json::to_string(&parsed).unwrap(),
        &[secret.as_str()],
    );
}

#[test]
fn warnings_and_skipped_messages_never_echo_inline_pem_or_secrets() {
    let secret = generate_high_entropy_secret("diag_pem");
    let pem =
        format!("-----BEGIN OPENSSH PRIVATE KEY----- {secret} -----END OPENSSH PRIVATE KEY-----");
    let secrets = [secret.as_str(), "BEGIN OPENSSH PRIVATE KEY"];

    // 1. DBeaver：非对象键、缺 name 回退 conn_key（含 PEM）、不支持 driver（含 PEM）
    let dbeaver = format!(
        r#"{{
  "connections": {{
    "{pem}": "not-an-object",
    "a-{pem}": {{
      "provider": "mysql",
      "configuration": {{ "host": "10.0.0.1" }}
    }},
    "unsupported-pem-driver": {{
      "name": "ora-conn",
      "driver": "{pem}",
      "configuration": {{ "host": "10.0.0.2" }}
    }}
  }}
}}"#
    );
    let p_dbv = parse_legacy_import(LegacyImportFormat::DbeaverJson, &dbeaver).unwrap();
    assert!(p_dbv.entries.is_empty());
    assert!(!p_dbv.warnings.is_empty());
    assert!(!p_dbv.skipped.is_empty());
    assert_text_free_of(
        "dbeaver_diag_json",
        &serde_json::to_string(&p_dbv).unwrap(),
        &secrets,
    );
    assert_text_free_of("dbeaver_diag_debug", &format!("{p_dbv:?}"), &secrets);

    // 2. Termius：非 SSH 主机的 label 与 protocol 含内联 PEM
    let termius = format!(
        r#"{{"hosts": [{{"label": "{pem}", "protocol": "{pem}", "address": "10.0.0.3"}}]}}"#
    );
    let p_term = parse_legacy_import(LegacyImportFormat::TermiusJson, &termius).unwrap();
    assert!(p_term.entries.is_empty());
    assert_eq!(p_term.skipped.len(), 1);
    assert_text_free_of(
        "termius_diag_json",
        &serde_json::to_string(&p_term).unwrap(),
        &secrets,
    );
    assert_text_free_of("termius_diag_debug", &format!("{p_term:?}"), &secrets);

    // 3. Navicat：不支持 ConnType 与 ConnectionName 含内联 PEM
    let navicat = format!(
        r#"<Connections Ver="1.1"><Connection ConnectionName="{pem}" ConnType="{pem}" /></Connections>"#
    );
    let p_nav = parse_legacy_import(LegacyImportFormat::NavicatNcx, &navicat).unwrap();
    assert!(p_nav.entries.is_empty());
    assert_eq!(p_nav.skipped.len(), 1);
    assert_text_free_of(
        "navicat_diag_json",
        &serde_json::to_string(&p_nav).unwrap(),
        &secrets,
    );

    // 4. Xshell / SecureCRT：非 SSH Protocol 含控制字符或凭据片段
    let xsh = format!("[CONNECTION]\nProtocol=telnet://u:{secret}@10.0.0.4\nHost=10.0.0.4\n");
    let p_xsh = parse_legacy_import(LegacyImportFormat::XshellXsh, &xsh).unwrap();
    assert_eq!(p_xsh.skipped.len(), 1);
    assert_text_free_of(
        "xshell_diag_json",
        &serde_json::to_string(&p_xsh).unwrap(),
        &secrets,
    );

    let crt =
        format!("S:\"Protocol Name\"=telnet://u:{secret}@10.0.0.5\nS:\"Hostname\"=10.0.0.5\n");
    let p_crt = parse_legacy_import(LegacyImportFormat::SecureCrtIni, &crt).unwrap();
    assert_eq!(p_crt.skipped.len(), 1);
    assert_text_free_of(
        "securecrt_diag_json",
        &serde_json::to_string(&p_crt).unwrap(),
        &secrets,
    );
}

#[test]
fn navicat_nested_child_elements_preserve_folder_stack_and_detect_self_closing_secrets() {
    let ssh_attr_secret = generate_high_entropy_secret("nav_child_attr");
    let ssh_elem_secret = generate_high_entropy_secret("nav_child_elem");

    let ncx = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Connections Ver="1.1">
  <Folder Name="Prod">
    <Connection ConnectionName="nested-db-1" ConnType="MYSQL" Host="10.10.1.1" Port="3306">
      <Folder><Sub>x</Sub></Folder>
      <SSH Host="bastion-prod" Port="2222" UserName="jump" Password="{ssh_attr_secret}" />
    </Connection>
    <Connection ConnectionName="after-nested-db-2" ConnType="PGSQL" Host="10.10.1.2" Port="5432" />
    <Connection ConnectionName="ssh-child-elem-db-3" ConnType="MYSQL" Host="10.10.1.3" Port="3306">
      <SSH>
        <Host>bastion-2.internal</Host>
        <Port>22</Port>
        <UserName>opsjump</UserName>
        <Password>{ssh_elem_secret}</Password>
      </SSH>
    </Connection>
  </Folder>
</Connections>"#
    );

    let parsed = parse_legacy_import(LegacyImportFormat::NavicatNcx, &ncx).unwrap();
    assert_eq!(parsed.entries.len(), 3);

    let e1 = &parsed.entries[0];
    assert_eq!(e1.name, "nested-db-1");
    assert_eq!(e1.source_group.as_deref(), Some("Prod"));
    assert_eq!(e1.ssh_jump.as_deref(), Some("jump@bastion-prod:2222"));
    assert!(e1.has_imported_secret_hint);

    // 关键回归断言：第一条连接内的 <Folder><Sub>x</Sub></Folder> 绝不能误弹外层 folder_stack
    let e2 = &parsed.entries[1];
    assert_eq!(e2.name, "after-nested-db-2");
    assert_eq!(e2.source_group.as_deref(), Some("Prod"));
    assert!(!e2.has_imported_secret_hint);

    let e3 = &parsed.entries[2];
    assert_eq!(e3.name, "ssh-child-elem-db-3");
    assert_eq!(e3.source_group.as_deref(), Some("Prod"));
    assert_eq!(
        e3.ssh_jump.as_deref(),
        Some("opsjump@bastion-2.internal:22")
    );
    assert!(e3.has_imported_secret_hint);

    let secrets = [ssh_attr_secret.as_str(), ssh_elem_secret.as_str()];
    assert_text_free_of(
        "nav_nested_json",
        &serde_json::to_string(&parsed).unwrap(),
        &secrets,
    );
    assert_text_free_of("nav_nested_debug", &format!("{parsed:?}"), &secrets);
}
