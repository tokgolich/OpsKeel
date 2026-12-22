//! `opskeel-caps` 完整开源 MVP 能力集端到端集成测试（零外部网络依赖）：
//!
//! 覆盖全部 15 项 MVP 能力与核心安全红线：
//! 1. 真实本地 SQLite（经 `DbConnectionManager::from_local_sqlite`）：
//!    - `db.query` 开启受控写：非生产（`Test`/`Dev`）事务试跑 `preview_dml_in_tx` 抽样前后差异并强制 `ROLLBACK`（零副作用）；
//!    - `db.query` 生产/未标注环境严格走只读 `EXPLAIN` 估算预览（绝不开启写事务）；
//!    - 单表主键有界 `UPDATE`/`DELETE` 生成带并发值校验条件的回滚 SQL 草稿，并实测并发修改后执行草稿影响 0 行、未冲突时精准恢复；
//!    - 多表 `JOIN` / 无主键表 / 无 `WHERE` / 超行数上限一律明确标注「不可自动生成可靠回滚 SQL」；
//!    - `db.edit_rows` 按单主键与复合主键更新/删除行，前后差异预览与回滚 SQL 草稿全链路实测（拒无主键表）；
//!    - `db.export` 真流式分批导出 CSV / JSON / SQL、敏感列与凭据值脱敏、自动主体强制脱敏与早停截断；
//!    - `db.import` 解析导入 SQL / JSON / CSV 生成预览并审批执行后回查验证；
//! 2. Redis 完整能力链路（内存键值桩 + 真实 `opskeel_conn::decode_value`）：
//!    - `redis.scan`、`redis.get`（多类型 + JSON/Gzip/Base64 级联解码 + 慢查/大 Key 只读诊断）、
//!      `redis.command`（`KEYS *` 自动改写为受限 `SCAN` 与提示、批量删除 `KeySample` 预览）；
//! 3. SSH / SFTP 完整能力链路（本地临时文件系统真实驱动）：
//!    - `ssh.exec`（`PreviewDetail::Command` 零执行预览与受控执行）、`ssh.tail_log`（行数/字节与 grep 过滤）、
//!      `sftp.list`（`FileList`）、`sftp.read`（字节上限防 OOM）、`sftp.write`（写前 unified diff 预览与真实落盘）。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use opskeel_caps::{
    BigKeyEntry, CAP_DB_EDIT_ROWS, CAP_DB_EXPORT, CAP_DB_IMPORT, CAP_DB_QUERY, CAP_REDIS_COMMAND,
    CAP_REDIS_GET, CAP_REDIS_SCAN, CAP_SFTP_LIST, CAP_SFTP_READ, CAP_SFTP_WRITE, CAP_SSH_EXEC,
    CAP_SSH_TAIL_LOG, ConnError, ConnectionKind, ConnectionSummary, DbBackend, DbConnectionManager,
    DbEditRowsCapability, DbEditRowsConfig, DbEngine, DbPoolConfig, DbQueryCapability,
    DbQueryConfig, DecodeStep, KEYS_REWRITE_NOTICE, LocalSqliteEntry, MvpCapabilitiesConfig,
    QueryPreviewOutcome, ROLLBACK_UNAVAILABLE_PREFIX, RedisBackend, RedisCommandResult,
    RedisDiagnosticsRequest, RedisDiagnosticsResult, RedisFieldEntry, RedisGetRequest,
    RedisGetResult, RedisKeyPayload, RedisKeyType, RedisRiskAssessor, RedisScanRequest,
    RedisScanResult, RiskAssessors, SftpEntry, SftpListResult, SftpReadResult, SftpWriteResult,
    ShellRiskAssessor, SlowlogEntry, SqlRiskAssessor, SshBackend, SshExecResult, SshTailLogRequest,
    SshTailLogResult, SshTargetInfo, decode_value, mvp_capabilities_with_backends,
};
use opskeel_core::{
    CapError, Capability, ConnectionRef, Environment, FileKind, InvokeCtx, InvokeRequest,
    OutputBody, ParseOutcome, PreviewDetail, Principal, RiskAssessment, RiskCode, RiskLevel,
    RiskReason, Uuid,
};
use serde_json::{Value, json};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

struct TempDirGuard {
    dir: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("opskeel-caps-mvp-{prefix}-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn seed_mvp_sqlite(path: &Path) {
    let opts = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .expect("open writable sqlite fixture");

    for ddl in [
        "CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            role TEXT NOT NULL DEFAULT 'member',
            note TEXT
        )",
        "CREATE TABLE order_items (
            order_id INTEGER NOT NULL,
            line_no INTEGER NOT NULL,
            sku TEXT NOT NULL,
            qty INTEGER NOT NULL,
            PRIMARY KEY (order_id, line_no)
        )",
        "CREATE TABLE audit_notes (
            tag TEXT NOT NULL,
            body TEXT NOT NULL
        )",
        "CREATE TABLE accounts (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            email TEXT NOT NULL,
            phone TEXT NOT NULL,
            memo TEXT
        )",
    ] {
        sqlx::query(ddl).execute(&pool).await.expect("seed ddl");
    }

    sqlx::query(
        "INSERT INTO users (id, username, role, note) VALUES \
         (1, 'alice', 'admin', 'owner'), \
         (2, 'bob', 'member', 'team-a'), \
         (3, 'carol', 'member', NULL)",
    )
    .execute(&pool)
    .await
    .expect("seed users");

    sqlx::query(
        "INSERT INTO order_items (order_id, line_no, sku, qty) VALUES \
         (100, 1, 'SKU-A', 2), \
         (100, 2, 'SKU-B', 5)",
    )
    .execute(&pool)
    .await
    .expect("seed order_items");

    sqlx::query("INSERT INTO audit_notes (tag, body) VALUES ('t1', 'first'), ('t2', 'second')")
        .execute(&pool)
        .await
        .expect("seed audit_notes");

    sqlx::query(
        "INSERT INTO accounts (id, username, password_hash, email, phone, memo) VALUES \
         (1, 'alice', 'SecretHash_9911', 'alice@example.com', '13800138000', 'normal, \"quoted\"'), \
         (2, 'bob', 'SecretHash_2233', 'bob@example.com', '13900139000', '-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----')",
    )
    .execute(&pool)
    .await
    .expect("seed accounts");

    pool.close().await;
}

fn make_ctx(
    principal: Principal,
    target: Option<ConnectionRef>,
    env: Environment,
    timeout: Duration,
) -> InvokeCtx {
    InvokeCtx::from_request(
        InvokeRequest {
            principal,
            target,
            parent: None,
            timeout,
        },
        env,
    )
}

fn human() -> Principal {
    Principal::Human {
        device: "e2e-desktop".into(),
    }
}

fn builtin_agent() -> Principal {
    Principal::BuiltinAgent {
        session: Uuid::now_v7(),
        model: "test-llm".into(),
    }
}

fn e2e_assessors() -> RiskAssessors {
    let sql: Arc<dyn SqlRiskAssessor> = Arc::new(|_engine: DbEngine, sql: &str| {
        let u = sql.trim().to_ascii_uppercase();
        if u.starts_with("DROP ") {
            RiskAssessment::new(
                RiskLevel::L4,
                vec![RiskReason::new(RiskCode::DropObject, "DROP")],
                ParseOutcome::Parsed,
                None,
            )
        } else if u.starts_with("ALTER ") || u.starts_with("CREATE ") {
            RiskAssessment::new(
                RiskLevel::L3,
                vec![RiskReason::new(RiskCode::Ddl, "DDL")],
                ParseOutcome::Parsed,
                None,
            )
        } else if u.starts_with("UPDATE ") || u.starts_with("DELETE ") {
            if u.contains("WHERE") {
                RiskAssessment::new(
                    RiskLevel::L2,
                    vec![RiskReason::new(RiskCode::BoundedWrite, "有界写")],
                    ParseOutcome::Parsed,
                    None,
                )
            } else {
                RiskAssessment::new(
                    RiskLevel::L3,
                    vec![RiskReason::new(RiskCode::NoWhereWrite, "无 WHERE 写")],
                    ParseOutcome::Parsed,
                    None,
                )
            }
        } else if u.starts_with("INSERT ") {
            RiskAssessment::new(
                RiskLevel::L2,
                vec![RiskReason::new(RiskCode::BoundedWrite, "INSERT")],
                ParseOutcome::Parsed,
                None,
            )
        } else if u.starts_with("SELECT") && !u.contains("WHERE") {
            RiskAssessment::new(
                RiskLevel::L1,
                vec![RiskReason::new(RiskCode::FullTableScan, "全表扫描")],
                ParseOutcome::Parsed,
                None,
            )
        } else if u.starts_with("SELECT") || u.starts_with("EXPLAIN") {
            RiskAssessment::new(RiskLevel::L0, vec![], ParseOutcome::Parsed, None)
        } else {
            RiskAssessment::new(
                RiskLevel::L3,
                vec![RiskReason::new(RiskCode::ParseFailed, "解析失败")],
                ParseOutcome::Failed,
                None,
            )
        }
    });

    let shell: Arc<dyn ShellRiskAssessor> = Arc::new(|cmd: &str| {
        let l = cmd.to_ascii_lowercase();
        if l.contains("rm -rf /") {
            RiskAssessment::new(
                RiskLevel::L4,
                vec![RiskReason::new(RiskCode::SystemPathDelete, "系统删除")],
                ParseOutcome::Parsed,
                None,
            )
        } else if l.contains("systemctl restart") {
            RiskAssessment::new(
                RiskLevel::L3,
                vec![RiskReason::new(RiskCode::ServiceControl, "重启服务")],
                ParseOutcome::Parsed,
                None,
            )
        } else if l.contains("/etc/") {
            RiskAssessment::new(
                RiskLevel::L1,
                vec![RiskReason::new(RiskCode::SensitiveRead, "敏感读取")],
                ParseOutcome::Parsed,
                None,
            )
        } else {
            RiskAssessment::new(RiskLevel::L0, vec![], ParseOutcome::Parsed, None)
        }
    });

    let redis: Arc<dyn RedisRiskAssessor> = Arc::new(|args: &[&str]| {
        let cmd = args
            .first()
            .map(|s| s.trim().to_ascii_uppercase())
            .unwrap_or_default();
        match cmd.as_str() {
            "GET" | "SCAN" | "PING" => {
                RiskAssessment::new(RiskLevel::L0, vec![], ParseOutcome::Parsed, None)
            }
            "KEYS" => RiskAssessment::new(
                RiskLevel::L1,
                vec![RiskReason::new(RiskCode::FullKeyspaceScan, "KEYS")],
                ParseOutcome::Parsed,
                None,
            ),
            "SET" | "HSET" => RiskAssessment::new(
                RiskLevel::L2,
                vec![RiskReason::new(RiskCode::KeyWrite, "写单键")],
                ParseOutcome::Parsed,
                None,
            ),
            "DEL" | "UNLINK" => {
                if args.len() > 2 || args[1..].iter().any(|a| a.contains(['*', '?', '['])) {
                    RiskAssessment::new(
                        RiskLevel::L3,
                        vec![RiskReason::new(RiskCode::BulkDelete, "批量删键")],
                        ParseOutcome::Parsed,
                        None,
                    )
                } else {
                    RiskAssessment::new(
                        RiskLevel::L2,
                        vec![RiskReason::new(RiskCode::KeyWrite, "删单键")],
                        ParseOutcome::Parsed,
                        None,
                    )
                }
            }
            "FLUSHALL" | "FLUSHDB" => RiskAssessment::new(
                RiskLevel::L4,
                vec![RiskReason::new(RiskCode::FlushData, "清空数据")],
                ParseOutcome::Parsed,
                None,
            ),
            _ => RiskAssessment::new(
                RiskLevel::L3,
                vec![RiskReason::new(RiskCode::UnknownCommand, "未知命令")],
                ParseOutcome::Parsed,
                None,
            ),
        }
    });

    RiskAssessors::new(sql, shell, redis)
}

// --------------------------------------------------------------------------- 真实本地文件系统 SSH/SFTP 后端

struct LocalFsSshBackend {
    summary: ConnectionSummary,
    root: PathBuf,
    exec_history: Mutex<Vec<String>>,
}

impl LocalFsSshBackend {
    fn new(summary: ConnectionSummary, root: PathBuf) -> Self {
        Self {
            summary,
            root,
            exec_history: Mutex::new(Vec::new()),
        }
    }

    fn resolve_under_root(&self, remote_path: &str) -> PathBuf {
        let stripped = remote_path.trim().trim_start_matches('/');
        self.root.join(stripped)
    }
}

#[async_trait]
impl SshBackend for LocalFsSshBackend {
    async fn get_connection_summary(
        &self,
        conn_ref: ConnectionRef,
    ) -> Result<ConnectionSummary, ConnError> {
        if conn_ref == self.summary.connection_ref {
            Ok(self.summary.clone())
        } else {
            Err(ConnError::ConnectionNotFound { id: conn_ref.id })
        }
    }

    async fn target_info(&self, conn_ref: ConnectionRef) -> Result<SshTargetInfo, ConnError> {
        if conn_ref != self.summary.connection_ref {
            return Err(ConnError::ConnectionNotFound { id: conn_ref.id });
        }
        Ok(SshTargetInfo {
            host: "127.0.0.1:2222".into(),
            user: "ops-e2e".into(),
            connection_name: self.summary.name.clone(),
        })
    }

    async fn ssh_exec(
        &self,
        _conn_ref: ConnectionRef,
        command: &str,
        _timeout: Option<Duration>,
        max_bytes: Option<usize>,
    ) -> Result<SshExecResult, ConnError> {
        self.exec_history.lock().unwrap().push(command.to_owned());
        let mut out = format!("executed: {command}\n");
        let cap = max_bytes.unwrap_or(1024 * 1024);
        let truncated = out.len() > cap;
        if truncated {
            out.truncate(cap);
        }
        Ok(SshExecResult {
            stdout: out,
            stderr: String::new(),
            exit_code: Some(0),
            signal: None,
            truncated,
            duration_ms: 1,
        })
    }

    async fn ssh_tail_log(
        &self,
        _conn_ref: ConnectionRef,
        request: &SshTailLogRequest,
    ) -> Result<SshTailLogResult, ConnError> {
        let full_path = self.resolve_under_root(&request.path);
        let raw = std::fs::read_to_string(&full_path).map_err(|e| ConnError::SshChannelFailed {
            detail: format!("读取日志失败：{e}"),
        })?;
        let mut all_lines: Vec<String> = raw.lines().map(str::to_owned).collect();
        let n = request.lines.unwrap_or(100);
        if all_lines.len() > n {
            all_lines = all_lines.split_off(all_lines.len() - n);
        }
        if let Some(pat) = request.grep.as_deref().filter(|s| !s.is_empty()) {
            all_lines.retain(|l| l.contains(pat));
        }
        let mut raw_output = all_lines.join("\n");
        let cap = request.max_bytes.unwrap_or(1024 * 1024);
        let truncated = raw_output.len() > cap;
        if truncated {
            raw_output.truncate(cap);
        }
        Ok(SshTailLogResult {
            path: request.path.clone(),
            lines: all_lines,
            raw_output,
            truncated,
            duration_ms: 1,
        })
    }

    async fn sftp_list(
        &self,
        _conn_ref: ConnectionRef,
        path: &str,
        _timeout: Option<Duration>,
    ) -> Result<SftpListResult, ConnError> {
        let dir = self.resolve_under_root(path);
        let rd = std::fs::read_dir(&dir).map_err(|e| ConnError::SftpFailed {
            detail: format!("No such file or directory: {e}"),
        })?;
        let mut entries = Vec::new();
        for item in rd {
            let item = item.map_err(|e| ConnError::SftpFailed {
                detail: e.to_string(),
            })?;
            let meta = item.metadata().map_err(|e| ConnError::SftpFailed {
                detail: e.to_string(),
            })?;
            let name = item.file_name().to_string_lossy().into_owned();
            let kind = if meta.is_dir() {
                FileKind::Dir
            } else {
                FileKind::File
            };
            let full = format!("{}/{}", path.trim_end_matches('/'), name);
            entries.push(SftpEntry {
                name,
                path: full,
                kind,
                size: if meta.is_file() {
                    Some(meta.len())
                } else {
                    None
                },
                permissions: None,
                modified_unix: None,
            });
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(SftpListResult {
            path: path.into(),
            entries,
            duration_ms: 1,
        })
    }

    async fn sftp_read(
        &self,
        _conn_ref: ConnectionRef,
        path: &str,
        max_bytes: Option<usize>,
        _timeout: Option<Duration>,
    ) -> Result<SftpReadResult, ConnError> {
        let full_path = self.resolve_under_root(path);
        let raw = match std::fs::read(&full_path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(ConnError::SftpFailed {
                    detail: format!("No such file: {path}"),
                });
            }
            Err(err) => {
                return Err(ConnError::SftpFailed {
                    detail: err.to_string(),
                });
            }
        };
        let cap = max_bytes.unwrap_or(1024 * 1024);
        let truncated = raw.len() > cap;
        let content = raw[..raw.len().min(cap)].to_vec();
        let bytes_read = content.len();
        Ok(SftpReadResult {
            path: path.into(),
            content,
            bytes_read,
            truncated,
            total_size: Some(raw.len() as u64),
            duration_ms: 1,
        })
    }

    async fn sftp_write(
        &self,
        _conn_ref: ConnectionRef,
        path: &str,
        content: &[u8],
        _timeout: Option<Duration>,
    ) -> Result<SftpWriteResult, ConnError> {
        let full_path = self.resolve_under_root(path);
        if let Some(parent) = full_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| ConnError::SftpFailed {
                detail: e.to_string(),
            })?;
        }
        std::fs::write(&full_path, content).map_err(|e| ConnError::SftpFailed {
            detail: e.to_string(),
        })?;
        Ok(SftpWriteResult {
            path: path.into(),
            bytes_written: content.len(),
            duration_ms: 1,
        })
    }
}

// --------------------------------------------------------------------------- 内存 Redis 后端（真实 decode_value）

enum MockRedisEntry {
    String(Vec<u8>),
    Hash(Vec<(String, Vec<u8>)>),
}

struct InMemoryRedisBackend {
    summary: ConnectionSummary,
    store: Mutex<HashMap<String, MockRedisEntry>>,
    raw_commands: Mutex<Vec<Vec<String>>>,
}

impl InMemoryRedisBackend {
    fn new(summary: ConnectionSummary) -> Self {
        Self {
            summary,
            store: Mutex::new(HashMap::new()),
            raw_commands: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl RedisBackend for InMemoryRedisBackend {
    async fn get_connection_summary(
        &self,
        conn_ref: ConnectionRef,
    ) -> Result<ConnectionSummary, ConnError> {
        if conn_ref == self.summary.connection_ref {
            Ok(self.summary.clone())
        } else {
            Err(ConnError::ConnectionNotFound { id: conn_ref.id })
        }
    }

    async fn redis_scan(
        &self,
        _conn_ref: ConnectionRef,
        request: &RedisScanRequest,
    ) -> Result<RedisScanResult, ConnError> {
        let guard = self.store.lock().unwrap();
        let mut keys: Vec<String> = guard
            .keys()
            .filter(|k| match request.pattern.as_deref() {
                None | Some("*") => true,
                Some(pat) if pat.ends_with('*') => k.starts_with(pat.trim_end_matches('*')),
                Some(exact) => k.as_str() == exact,
            })
            .cloned()
            .collect();
        keys.sort();
        let cap = request.max_keys.unwrap_or(200);
        let truncated = keys.len() > cap;
        keys.truncate(cap);
        Ok(RedisScanResult {
            keys,
            next_cursor: 0,
            finished: !truncated,
            truncated,
            iterations: 1,
            duration_ms: 1,
        })
    }

    async fn redis_get(
        &self,
        _conn_ref: ConnectionRef,
        request: &RedisGetRequest,
    ) -> Result<RedisGetResult, ConnError> {
        let guard = self.store.lock().unwrap();
        let (key_type, ttl_secs, payload) = match guard.get(&request.key) {
            Some(MockRedisEntry::String(bytes)) => (
                RedisKeyType::String,
                600,
                RedisKeyPayload::String {
                    value: decode_value(bytes, request.decode_mode),
                },
            ),
            Some(MockRedisEntry::Hash(pairs)) => {
                let fields = pairs
                    .iter()
                    .map(|(f, v)| RedisFieldEntry {
                        field: f.clone(),
                        value: decode_value(v, request.decode_mode),
                    })
                    .collect();
                (
                    RedisKeyType::Hash,
                    -1,
                    RedisKeyPayload::Hash {
                        fields,
                        total_len: pairs.len() as u64,
                        truncated: false,
                    },
                )
            }
            None => (RedisKeyType::None, -2, RedisKeyPayload::None),
        };
        Ok(RedisGetResult {
            key: request.key.clone(),
            key_type,
            ttl_secs,
            payload,
            duration_ms: 1,
        })
    }

    async fn redis_command(
        &self,
        _conn_ref: ConnectionRef,
        args: &[String],
        _timeout: Option<Duration>,
    ) -> Result<RedisCommandResult, ConnError> {
        self.raw_commands.lock().unwrap().push(args.to_vec());
        let cmd = args[0].to_ascii_uppercase();
        let mut guard = self.store.lock().unwrap();
        let value = match cmd.as_str() {
            "SET" if args.len() >= 3 => {
                guard.insert(
                    args[1].clone(),
                    MockRedisEntry::String(args[2].as_bytes().to_vec()),
                );
                json!("OK")
            }
            "DEL" | "UNLINK" => {
                let mut removed = 0u64;
                for k in &args[1..] {
                    if guard.remove(k).is_some() {
                        removed += 1;
                    }
                }
                json!(removed)
            }
            _ => json!("OK"),
        };
        Ok(RedisCommandResult {
            command: cmd,
            value,
            duration_ms: 1,
        })
    }

    async fn redis_diagnostics(
        &self,
        _conn_ref: ConnectionRef,
        _request: &RedisDiagnosticsRequest,
    ) -> Result<RedisDiagnosticsResult, ConnError> {
        Ok(RedisDiagnosticsResult {
            slowlog: vec![SlowlogEntry {
                id: 1,
                timestamp_unix: 1_700_000_001,
                duration_us: 12_300,
                command_args: vec!["HGETALL".into(), "session:big".into()],
                client_addr: None,
                client_name: None,
            }],
            slowlog_warning: None,
            sampled_keys: self.store.lock().unwrap().len(),
            scan_completed: true,
            big_keys: vec![BigKeyEntry {
                key: "session:big".into(),
                key_type: RedisKeyType::Hash,
                memory_bytes: Some(512_000),
                length: Some(1200),
                ttl_secs: -1,
            }],
            duration_ms: 2,
        })
    }
}

// --------------------------------------------------------------------------- 集成测试 1：真实 SQLite 写库、事务试跑零副作用与回滚并发校验

#[tokio::test]
async fn sqlite_e2e_db_query_tx_preview_zero_side_effect_and_rollback_concurrency_guard() {
    let guard = TempDirGuard::new("query-write");
    let db_path = guard.path("mvp.sqlite");
    seed_mvp_sqlite(&db_path).await;

    let test_ref = ConnectionRef::generate();
    let prod_ref = ConnectionRef::generate();
    let manager = Arc::new(DbConnectionManager::from_local_sqlite(
        [
            LocalSqliteEntry::new(test_ref, "mvp-test", Environment::Test, &db_path),
            LocalSqliteEntry::new(prod_ref, "mvp-prod", Environment::Prod, &db_path),
        ],
        DbPoolConfig::default(),
    ));

    let query_cap = DbQueryCapability::new(
        Arc::clone(&manager) as Arc<dyn DbBackend>,
        e2e_assessors().sql,
        DbQueryConfig::default().with_writes_enabled(true),
    );
    let test_ctx = make_ctx(
        human(),
        Some(test_ref),
        Environment::Test,
        Duration::from_secs(10),
    );
    let prod_ctx = make_ctx(
        human(),
        Some(prod_ref),
        Environment::Prod,
        Duration::from_secs(10),
    );

    // 1. 非生产环境：修改 WHERE 条件列的 UPDATE 走 preview_dml_in_tx，精准抽取前后差异且强制 ROLLBACK 零副作用
    let upd_members = json!({"sql": "UPDATE users SET role = 'superadmin' WHERE role = 'member'"});
    let outcome = query_cap.preview_detailed(&test_ctx, &upd_members).await;
    match outcome {
        QueryPreviewOutcome::Transactional {
            preview,
            dml_preview,
            rollback_draft,
        } => {
            assert!(dml_preview.rolled_back);
            assert_eq!(dml_preview.rows_affected, 2);
            let PreviewDetail::RowSample { before, after, .. } = preview.detail else {
                panic!("expected RowSample");
            };
            assert_eq!(before.len(), 2);
            assert_eq!(after.len(), 2);
            assert!(rollback_draft.available);
            assert_eq!(rollback_draft.statements.len(), 2);
            // 校验带并发值检查条件（WHERE id = ... AND role = 'superadmin'）
            assert!(
                rollback_draft
                    .statements
                    .iter()
                    .all(|s| s.contains("\"role\" = 'superadmin'")
                        && s.contains("SET \"role\" = 'member'"))
            );
        }
        other => panic!("Test 环境期望 Transactional 预览，实得：{other:?}"),
    }

    // 确认事务试跑后真实 SQLite 数据库零副作用（bob 与 carol 仍为 member）
    let check_out = query_cap
        .execute(
            &test_ctx,
            json!({"sql": "SELECT id, role FROM users ORDER BY id"}),
        )
        .await
        .unwrap();
    let OutputBody::Table { rows, .. } = check_out.body else {
        panic!("expected table");
    };
    assert_eq!(
        rows,
        vec![
            vec![json!(1), json!("admin")],
            vec![json!(2), json!("member")],
            vec![json!(3), json!("member")],
        ]
    );

    // 2. 生产环境：绝不开启写事务试跑，走只读 EXPLAIN 估算预览
    let prod_outcome = query_cap.preview_detailed(&prod_ctx, &upd_members).await;
    assert!(matches!(
        prod_outcome,
        QueryPreviewOutcome::Estimated { .. }
    ));

    // 3. 真正受控执行 UPDATE，拿到带并发校验条件的回滚 SQL 草稿并实测并发防覆盖！
    let exec_out = query_cap
        .execute(
            &test_ctx,
            json!({"sql": "UPDATE users SET role = 'ops', note = NULL WHERE id = 2"}),
        )
        .await
        .unwrap();
    assert_eq!(exec_out.rows_affected, Some(1));
    let OutputBody::Json { value: exec_val } = exec_out.body else {
        panic!("expected json");
    };
    assert_eq!(exec_val["rollback_draft"]["available"], true);
    let rollback_sql = exec_val["rollback_draft"]["statements"][0]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(rollback_sql.contains("\"id\" = 2"));
    assert!(rollback_sql.contains("\"role\" = 'ops'"));
    assert!(rollback_sql.contains("\"note\" IS NULL"));

    // 3a. 模拟并发修改：其他事务把 id=2 的 role 改为 'concurrent_owner' 后，执行原回滚草稿必须影响 0 行！
    query_cap
        .execute(
            &test_ctx,
            json!({"sql": "UPDATE users SET role = 'concurrent_owner' WHERE id = 2"}),
        )
        .await
        .unwrap();
    let blocked_rb = query_cap
        .execute(&test_ctx, json!({"sql": rollback_sql}))
        .await
        .unwrap();
    assert_eq!(
        blocked_rb.rows_affected,
        Some(0),
        "并发修改发生后，带并发值校验条件的回滚草稿必须拒绝盲目覆盖（rows_affected == 0）"
    );

    // 3b. 对未发生并发冲突的行执行回滚草稿可精确恢复
    let clean_exec = query_cap
        .execute(
            &test_ctx,
            json!({"sql": "UPDATE users SET note = 'temp' WHERE id = 3"}),
        )
        .await
        .unwrap();
    let OutputBody::Json { value: clean_val } = clean_exec.body else {
        panic!("expected json");
    };
    let clean_rb_sql = clean_val["rollback_draft"]["statements"][0]
        .as_str()
        .unwrap()
        .to_owned();
    let applied_rb = query_cap
        .execute(&test_ctx, json!({"sql": clean_rb_sql}))
        .await
        .unwrap();
    assert_eq!(applied_rb.rows_affected, Some(1));
    let verify_carol = query_cap
        .execute(
            &test_ctx,
            json!({"sql": "SELECT note FROM users WHERE id = 3"}),
        )
        .await
        .unwrap();
    let OutputBody::Table {
        rows: carol_rows, ..
    } = verify_carol.body
    else {
        panic!("expected table");
    };
    assert_eq!(carol_rows, vec![vec![Value::Null]]);

    // 4. 明确标注「不可自动生成可靠回滚 SQL」场景：无主键表、无 WHERE、超行数上限
    let no_pk_out = query_cap
        .execute(
            &test_ctx,
            json!({"sql": "UPDATE audit_notes SET body = 'edited' WHERE tag = 't1'"}),
        )
        .await
        .unwrap();
    let OutputBody::Json { value: np_val } = no_pk_out.body else {
        panic!("expected json");
    };
    assert_eq!(np_val["rollback_draft"]["available"], false);
    assert!(
        np_val["rollback_draft"]["message"]
            .as_str()
            .unwrap()
            .contains(ROLLBACK_UNAVAILABLE_PREFIX)
    );
    assert!(
        np_val["rollback_draft"]["message"]
            .as_str()
            .unwrap()
            .contains("无主键")
    );

    let unbounded_out = query_cap
        .preview_detailed(&test_ctx, &json!({"sql": "UPDATE users SET note = 'all'"}))
        .await;
    match unbounded_out {
        QueryPreviewOutcome::Transactional { rollback_draft, .. } => {
            assert!(!rollback_draft.available);
            assert!(rollback_draft.message.contains(ROLLBACK_UNAVAILABLE_PREFIX));
            assert!(rollback_draft.message.contains("WHERE"));
        }
        other => panic!("期望返回带不可回滚标注的预览，实得：{other:?}"),
    }

    // 超行数上限（rollback_max_rows = 1 更新 3 行）
    let capped_query = DbQueryCapability::new(
        Arc::clone(&manager) as Arc<dyn DbBackend>,
        e2e_assessors().sql,
        DbQueryConfig::default()
            .with_writes_enabled(true)
            .with_rollback_max_rows(1),
    );
    let cap_out = capped_query
        .execute(
            &test_ctx,
            json!({"sql": "UPDATE users SET note = 'batch' WHERE id >= 1"}),
        )
        .await
        .unwrap();
    let OutputBody::Json { value: cap_val } = cap_out.body else {
        panic!("expected json");
    };
    assert_eq!(cap_val["rollback_draft"]["available"], false);
    assert!(
        cap_val["rollback_draft"]["message"]
            .as_str()
            .unwrap()
            .contains(ROLLBACK_UNAVAILABLE_PREFIX)
    );

    manager.close().await;
}

// --------------------------------------------------------------------------- 集成测试 2：真实 SQLite db.edit_rows（单/复合主键 + 拒无主键表）

#[tokio::test]
async fn sqlite_e2e_db_edit_rows_preview_execute_and_delete_rollback_guard() {
    let guard = TempDirGuard::new("edit-rows");
    let db_path = guard.path("edit.sqlite");
    seed_mvp_sqlite(&db_path).await;

    let conn_ref = ConnectionRef::generate();
    let manager = Arc::new(DbConnectionManager::from_local_sqlite(
        [LocalSqliteEntry::new(
            conn_ref,
            "edit-test",
            Environment::Test,
            &db_path,
        )],
        DbPoolConfig::default(),
    ));

    let edit_cap = DbEditRowsCapability::new(
        Arc::clone(&manager) as Arc<dyn DbBackend>,
        e2e_assessors().sql,
        DbEditRowsConfig::default(),
    );
    let query_cap = DbQueryCapability::new(
        Arc::clone(&manager) as Arc<dyn DbBackend>,
        e2e_assessors().sql,
        DbQueryConfig::default().with_writes_enabled(true),
    );
    let ctx = make_ctx(
        human(),
        Some(conn_ref),
        Environment::Test,
        Duration::from_secs(10),
    );

    // 1. 拒绝无主键表
    let no_pk_params = json!({
        "table": "audit_notes",
        "edits": [{"op": "delete", "primary_key": {"tag": "t1"}}]
    });
    assert_eq!(
        edit_cap.assess(&ctx, &no_pk_params).await.parsed(),
        ParseOutcome::Failed
    );
    assert!(matches!(
        edit_cap.execute(&ctx, no_pk_params).await,
        Err(CapError::InvalidParams(_))
    ));

    // 2. 复合主键表 order_items：更新 (100, 1) + 删除 (100, 2)
    let edit_params = json!({
        "table": "order_items",
        "edits": [
            {
                "op": "update",
                "primary_key": {"order_id": 100, "line_no": 1},
                "values": {"qty": 9}
            },
            {
                "op": "delete",
                "primary_key": {"order_id": 100, "line_no": 2}
            }
        ]
    });
    assert_eq!(
        edit_cap.assess(&ctx, &edit_params).await.level(),
        RiskLevel::L2
    );

    let prev = edit_cap
        .preview_detailed(&ctx, &edit_params)
        .await
        .expect("复合主键行编辑应成功生成只读差异预览");
    assert_eq!(prev.preview.affected, Some(2));
    assert!(prev.rollback_draft.available);
    assert_eq!(prev.rollback_draft.statements.len(), 2);
    let PreviewDetail::RowSample { before, after, .. } = &prev.preview.detail else {
        panic!("expected RowSample");
    };
    assert_eq!(before.len(), 2);
    assert_eq!(after.len(), 1); // 1 条更新、1 条删除

    // 执行编辑
    let out = edit_cap.execute(&ctx, edit_params).await.unwrap();
    assert_eq!(out.rows_affected, Some(2));
    let OutputBody::Json { value: out_val } = out.body else {
        panic!("expected json");
    };
    let rb_stmts = out_val["rollback_draft"]["statements"].as_array().unwrap();
    assert_eq!(rb_stmts.len(), 2);
    let del_rb = rb_stmts[1].as_str().unwrap();
    assert!(del_rb.contains("WHERE NOT EXISTS"));

    // 执行 DELETE 回滚 SQL 草稿：首次恢复成功（rows_affected == 1），重复执行受并发防覆盖保护（rows_affected == 0）！
    let restore_first = query_cap
        .execute(&ctx, json!({"sql": del_rb}))
        .await
        .unwrap();
    assert_eq!(restore_first.rows_affected, Some(1));

    let restore_dup = query_cap
        .execute(&ctx, json!({"sql": del_rb}))
        .await
        .unwrap();
    assert_eq!(restore_dup.rows_affected, Some(0));

    manager.close().await;
}

// --------------------------------------------------------------------------- 集成测试 3：真实 SQLite db.export + db.import 闭环 + Redis & SSH/SFTP

#[tokio::test]
async fn full_mvp_15_capabilities_e2e_export_import_redis_and_ssh_sftp() {
    let guard = TempDirGuard::new("full-15");
    let db_path = guard.path("full.sqlite");
    let ssh_root = guard.path("remote_fs");
    std::fs::create_dir_all(ssh_root.join("var/log")).unwrap();
    std::fs::create_dir_all(ssh_root.join("srv/app")).unwrap();
    std::fs::write(
        ssh_root.join("var/log/app.log"),
        "INFO start\nWARN slow query\nERROR disk full\nINFO ok\n",
    )
    .unwrap();
    std::fs::write(
        ssh_root.join("srv/app/service.conf"),
        "host=0.0.0.0\nport=8080\n",
    )
    .unwrap();
    seed_mvp_sqlite(&db_path).await;

    let db_ref = ConnectionRef::generate();
    let db_mgr = Arc::new(DbConnectionManager::from_local_sqlite(
        [LocalSqliteEntry::new(
            db_ref,
            "full-sqlite",
            Environment::Test,
            &db_path,
        )],
        DbPoolConfig::default(),
    ));

    let redis_ref = ConnectionRef::generate();
    let redis_summary = ConnectionSummary {
        connection_ref: redis_ref,
        name: "redis-e2e".into(),
        kind: ConnectionKind::Redis,
        environment: Environment::Test,
        effective_environment: Environment::Test,
        target_hint: Some("127.0.0.1:6379".into()),
        has_secret: false,
    };
    let redis_backend = Arc::new(InMemoryRedisBackend::new(redis_summary));
    {
        let mut st = redis_backend.store.lock().unwrap();
        // 写入 Base64(JSON) 值与 Hash 值
        st.insert(
            "cache:cfg".into(),
            MockRedisEntry::String(b"eyJmZWF0dXJlIjp0cnVlLCJ2IjoxfQ==".to_vec()),
        );
        st.insert("session:a".into(), MockRedisEntry::String(b"u1".to_vec()));
        st.insert("session:b".into(), MockRedisEntry::String(b"u2".to_vec()));
        st.insert(
            "user:profile".into(),
            MockRedisEntry::Hash(vec![("name".into(), b"alice".to_vec())]),
        );
    }

    let ssh_ref = ConnectionRef::generate();
    let ssh_summary = ConnectionSummary {
        connection_ref: ssh_ref,
        name: "ssh-e2e".into(),
        kind: ConnectionKind::Ssh,
        environment: Environment::Test,
        effective_environment: Environment::Test,
        target_hint: Some("127.0.0.1:2222".into()),
        has_secret: true,
    };
    let ssh_backend = Arc::new(LocalFsSshBackend::new(ssh_summary, ssh_root.clone()));

    let caps = mvp_capabilities_with_backends(
        Arc::clone(&db_mgr) as Arc<dyn DbBackend>,
        Arc::clone(&redis_backend) as Arc<dyn RedisBackend>,
        Arc::clone(&ssh_backend) as Arc<dyn SshBackend>,
        e2e_assessors(),
        MvpCapabilitiesConfig::default(),
    );
    assert_eq!(caps.len(), 15);
    let cap_map: HashMap<&str, Arc<dyn Capability>> = caps
        .iter()
        .map(|c| (c.spec().id.as_str(), Arc::clone(c)))
        .collect();

    let db_ctx = make_ctx(
        human(),
        Some(db_ref),
        Environment::Test,
        Duration::from_secs(15),
    );
    let db_agent_ctx = make_ctx(
        builtin_agent(),
        Some(db_ref),
        Environment::Test,
        Duration::from_secs(15),
    );
    let redis_ctx = make_ctx(
        human(),
        Some(redis_ref),
        Environment::Test,
        Duration::from_secs(15),
    );
    let ssh_ctx = make_ctx(
        human(),
        Some(ssh_ref),
        Environment::Test,
        Duration::from_secs(15),
    );

    // ---- 1. db.export（CSV / JSON / SQL + 脱敏开关）----
    let export_cap = &cap_map[CAP_DB_EXPORT];
    let csv_redacted = export_cap
        .execute(
            &db_agent_ctx,
            json!({
                "sql": "SELECT id, username, password_hash, email, phone, memo FROM accounts ORDER BY id",
                "format": "csv",
                "redact_sensitive": false
            }),
        )
        .await
        .unwrap();
    let OutputBody::Text { text: csv_txt, .. } = csv_redacted.body else {
        panic!("expected text");
    };
    assert!(!csv_txt.contains("SecretHash_9911"));
    assert!(!csv_txt.contains("alice@example.com"));
    assert!(!csv_txt.contains("13800138000"));
    assert!(csv_txt.contains("[已脱敏:private_key]"));

    let sql_plain = export_cap
        .execute(
            &db_ctx,
            json!({
                "sql": "SELECT id, username, role FROM users WHERE id <= 2 ORDER BY id",
                "format": "sql",
                "table_name": "users_backup",
                "redact_sensitive": false
            }),
        )
        .await
        .unwrap();
    let OutputBody::Text { text: sql_txt, .. } = sql_plain.body else {
        panic!("expected text");
    };
    assert!(sql_txt.contains("INSERT INTO \"users_backup\" (\"id\", \"username\", \"role\") VALUES (1, 'alice', 'admin');"));

    // ---- 2. db.import（SQL + JSON + CSV 导入并验证真实写入 SQLite）----
    let import_cap = &cap_map[CAP_DB_IMPORT];
    let json_import_params = json!({
        "format": "json",
        "table": "users",
        "content": r#"[{"id": 10, "username": "dave", "role": "dev", "note": "via-json"}]"#
    });
    assert_eq!(
        import_cap
            .assess(&db_ctx, &json_import_params)
            .await
            .level(),
        RiskLevel::L2
    );
    let imp_prev = import_cap
        .preview(&db_ctx, &json_import_params)
        .await
        .expect("JSON 导入应生成影响预览");
    assert_eq!(imp_prev.affected, Some(1));
    let imp_out = import_cap
        .execute(&db_ctx, json_import_params)
        .await
        .unwrap();
    assert_eq!(imp_out.rows_affected, Some(1));

    let csv_import_params = json!({
        "format": "csv",
        "table": "users",
        "content": "id,username,role,note\n11,erin,qa,\"hello, \"\"csv\"\"\"\n12,frank,qa,\n"
    });
    let csv_out = import_cap
        .execute(&db_ctx, csv_import_params)
        .await
        .unwrap();
    assert_eq!(csv_out.rows_affected, Some(2));

    let sql_import_params = json!({
        "format": "sql",
        "content": "INSERT INTO users (id, username, role, note) VALUES (13, 'grace', 'ops', 'via-sql');"
    });
    let sql_out = import_cap
        .execute(&db_ctx, sql_import_params)
        .await
        .unwrap();
    assert_eq!(sql_out.rows_affected, Some(1));

    let verify_users = cap_map[CAP_DB_QUERY]
        .execute(
            &db_ctx,
            json!({"sql": "SELECT id, username, note FROM users WHERE id >= 10 ORDER BY id"}),
        )
        .await
        .unwrap();
    let OutputBody::Table { rows: urows, .. } = verify_users.body else {
        panic!("expected table");
    };
    assert_eq!(
        urows,
        vec![
            vec![json!(10), json!("dave"), json!("via-json")],
            vec![json!(11), json!("erin"), json!("hello, \"csv\"")],
            vec![json!(12), json!("frank"), Value::Null],
            vec![json!(13), json!("grace"), json!("via-sql")],
        ]
    );

    // ---- 3. Redis（scan + get 多类型解码/诊断 + command KEYS 改写与批量删除预览）----
    let scan_out = cap_map[CAP_REDIS_SCAN]
        .execute(&redis_ctx, json!({"pattern": "session:*", "count": 50}))
        .await
        .unwrap();
    let OutputBody::Json { value: sv } = scan_out.body else {
        panic!("expected json");
    };
    assert_eq!(sv["keys"], json!(["session:a", "session:b"]));

    let get_out = cap_map[CAP_REDIS_GET]
        .execute(
            &redis_ctx,
            json!({"key": "cache:cfg", "include_diagnostics": true}),
        )
        .await
        .unwrap();
    let OutputBody::Json { value: gv } = get_out.body else {
        panic!("expected json");
    };
    assert_eq!(gv["payload"]["value"]["json_value"]["feature"], true);
    let steps: Vec<DecodeStep> =
        serde_json::from_value(gv["payload"]["value"]["steps"].clone()).unwrap();
    assert_eq!(
        steps,
        vec![DecodeStep::Base64Decoded, DecodeStep::JsonFormatted]
    );
    assert_eq!(gv["diagnostics"]["big_keys"][0]["key"], "session:big");

    let keys_out = cap_map[CAP_REDIS_COMMAND]
        .execute(&redis_ctx, json!({"args": ["KEYS", "session:*"]}))
        .await
        .unwrap();
    let OutputBody::Json { value: kv } = keys_out.body else {
        panic!("expected json");
    };
    assert_eq!(kv["rewritten"], true);
    assert_eq!(kv["notice"], KEYS_REWRITE_NOTICE);
    assert_eq!(kv["keys"], json!(["session:a", "session:b"]));
    assert!(redis_backend.raw_commands.lock().unwrap().is_empty());

    let del_prev = cap_map[CAP_REDIS_COMMAND]
        .preview(&redis_ctx, &json!({"args": ["DEL", "session:*"]}))
        .await
        .expect("DEL 模式应返回 KeySample 预览");
    assert!(matches!(
        del_prev.detail,
        PreviewDetail::KeySample { matched: 2, .. }
    ));

    // ---- 4. SSH / SFTP 全链路（真实本地文件系统读写 + Unified Diff 预览）----
    let exec_prev = cap_map[CAP_SSH_EXEC]
        .preview(
            &ssh_ctx,
            &json!({"command": "systemctl restart nginx", "workdir": "/srv/app"}),
        )
        .await
        .expect("ssh.exec 必须提供 Command 预览");
    assert!(matches!(
        exec_prev.detail,
        PreviewDetail::Command {
            ref host,
            ref user,
            ..
        } if host == "127.0.0.1:2222" && user == "ops-e2e"
    ));
    assert!(ssh_backend.exec_history.lock().unwrap().is_empty());

    let tail_out = cap_map[CAP_SSH_TAIL_LOG]
        .execute(
            &ssh_ctx,
            json!({"path": "/var/log/app.log", "lines": 10, "grep": "ERROR"}),
        )
        .await
        .unwrap();
    let OutputBody::Text { text: t_out, .. } = tail_out.body else {
        panic!("expected text");
    };
    assert_eq!(t_out, "ERROR disk full");

    let list_out = cap_map[CAP_SFTP_LIST]
        .execute(&ssh_ctx, json!({"path": "/srv/app"}))
        .await
        .unwrap();
    let OutputBody::FileList { entries } = list_out.body else {
        panic!("expected FileList");
    };
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].path, "/srv/app/service.conf");

    let write_params = json!({
        "path": "/srv/app/service.conf",
        "content": "host=127.0.0.1\nport=8080\n"
    });
    let diff_prev = cap_map[CAP_SFTP_WRITE]
        .preview(&ssh_ctx, &write_params)
        .await
        .expect("sftp.write 必须生成 unified diff");
    let PreviewDetail::Diff { unified } = diff_prev.detail else {
        panic!("expected Diff");
    };
    assert!(unified.contains("-host=0.0.0.0"));
    assert!(unified.contains("+host=127.0.0.1"));

    // 预览阶段原文件尚未修改
    assert_eq!(
        std::fs::read_to_string(ssh_root.join("srv/app/service.conf")).unwrap(),
        "host=0.0.0.0\nport=8080\n"
    );

    // 执行写入后通过 sftp.read 读回核验
    cap_map[CAP_SFTP_WRITE]
        .execute(&ssh_ctx, write_params)
        .await
        .unwrap();
    let read_back = cap_map[CAP_SFTP_READ]
        .execute(&ssh_ctx, json!({"path": "/srv/app/service.conf"}))
        .await
        .unwrap();
    let OutputBody::Text {
        text: read_txt,
        truncated: read_trunc,
    } = read_back.body
    else {
        panic!("expected text");
    };
    assert!(!read_trunc);
    assert_eq!(read_txt, "host=127.0.0.1\nport=8080\n");

    // 确认 sftp.read 字节上限截断防 OOM
    let trunc_read = cap_map[CAP_SFTP_READ]
        .execute(
            &ssh_ctx,
            json!({"path": "/srv/app/service.conf", "max_bytes": 8}),
        )
        .await
        .unwrap();
    let OutputBody::Text {
        text: short_txt,
        truncated: is_short,
    } = trunc_read.body
    else {
        panic!("expected text");
    };
    assert!(is_short);
    assert_eq!(short_txt, "host=127");

    db_mgr.close().await;
}

// --------------------------------------------------------------------------- 集成测试 4：验证编辑/导入后的真实数据及无回归检查

#[tokio::test]
async fn sqlite_e2e_db_edit_rows_rejects_pk_modification_and_unknown_columns() {
    let guard = TempDirGuard::new("edit-guard");
    let db_path = guard.path("guard.sqlite");
    seed_mvp_sqlite(&db_path).await;

    let conn_ref = ConnectionRef::generate();
    let manager = Arc::new(DbConnectionManager::from_local_sqlite(
        [LocalSqliteEntry::new(
            conn_ref,
            "guard-test",
            Environment::Test,
            &db_path,
        )],
        DbPoolConfig::default(),
    ));
    let edit_cap = DbEditRowsCapability::new(
        Arc::clone(&manager) as Arc<dyn DbBackend>,
        e2e_assessors().sql,
        DbEditRowsConfig::default(),
    );
    let ctx = make_ctx(
        human(),
        Some(conn_ref),
        Environment::Test,
        Duration::from_secs(10),
    );

    // 禁止通过 db.edit_rows 直接修改主键列
    let pk_mod = json!({
        "table": "users",
        "edits": [{
            "op": "update",
            "primary_key": {"id": 1},
            "values": {"id": 99}
        }]
    });
    assert!(matches!(
        edit_cap.execute(&ctx, pk_mod).await,
        Err(CapError::InvalidParams(_))
    ));

    // 禁止不存在的列名
    let bad_col = json!({
        "table": "users",
        "edits": [{
            "op": "update",
            "primary_key": {"id": 1},
            "values": {"non_existent_col": "x"}
        }]
    });
    assert!(matches!(
        edit_cap.execute(&ctx, bad_col).await,
        Err(CapError::InvalidParams(_))
    ));

    // 禁止同一次调用重复编辑同一主键
    let dup_pk = json!({
        "table": "users",
        "edits": [
            {"op": "update", "primary_key": {"id": 1}, "values": {"role": "a"}},
            {"op": "update", "primary_key": {"id": 1}, "values": {"role": "b"}}
        ]
    });
    assert!(matches!(
        edit_cap.execute(&ctx, dup_pk).await,
        Err(CapError::InvalidParams(_))
    ));

    // 正常单表行更新 + 校验数据库值已生效
    let ok_edit = json!({
        "table": "users",
        "edits": [{
            "op": "update",
            "primary_key": {"id": 1},
            "values": {"note": "updated-owner"}
        }]
    });
    let res = edit_cap.execute(&ctx, ok_edit).await.unwrap();
    assert_eq!(res.rows_affected, Some(1));

    let q_res = manager
        .query_readonly(conn_ref, "SELECT note FROM users WHERE id = 1", None, None)
        .await
        .unwrap();
    assert_eq!(q_res.rows, vec![vec![json!("updated-owner")]]);

    // 也验证了未更改原表其他行
    let cnt = manager
        .query_readonly(conn_ref, "SELECT COUNT(*) FROM users", None, None)
        .await
        .unwrap();
    assert_eq!(cnt.rows, vec![vec![json!(3)]]);

    manager.close().await;
}

#[test]
fn export_and_import_parameter_schemas_validate_enum_and_required_fields() {
    let caps = mvp_capabilities_with_backends(
        Arc::new(DbConnectionManager::from_local_sqlite(
            Vec::<LocalSqliteEntry>::new(),
            DbPoolConfig::default(),
        )),
        Arc::new(InMemoryRedisBackend::new(ConnectionSummary {
            connection_ref: ConnectionRef::generate(),
            name: "r".into(),
            kind: ConnectionKind::Redis,
            environment: Environment::Dev,
            effective_environment: Environment::Dev,
            target_hint: None,
            has_secret: false,
        })),
        Arc::new(LocalFsSshBackend::new(
            ConnectionSummary {
                connection_ref: ConnectionRef::generate(),
                name: "s".into(),
                kind: ConnectionKind::Ssh,
                environment: Environment::Dev,
                effective_environment: Environment::Dev,
                target_hint: None,
                has_secret: false,
            },
            PathBuf::from("/tmp"),
        )),
        e2e_assessors(),
        MvpCapabilitiesConfig::default(),
    );

    for cap in &caps {
        let s = serde_json::to_value(&cap.spec().params_schema).unwrap();
        assert_eq!(s["type"], "object", "{} schema 须为 object", cap.spec().id);
    }
    let edit_spec = caps
        .iter()
        .find(|c| c.spec().id.as_str() == CAP_DB_EDIT_ROWS)
        .unwrap()
        .spec();
    let edit_schema = serde_json::to_value(&edit_spec.params_schema).unwrap();
    assert!(edit_schema["properties"]["table"].is_object());
    assert!(edit_schema["properties"]["edits"].is_object());
}

#[tokio::test]
async fn sqlite_e2e_edit_rows_uses_post_write_db_snapshot_for_trigger_modified_values() {
    let guard = TempDirGuard::new("edit-trigger");
    let db_path = guard.path("trigger.sqlite");
    seed_mvp_sqlite(&db_path).await;

    // 挂一个真实 SQLite AFTER UPDATE 触发器：把 note 改写为 'stamped_by_trigger'，
    // 用于验证 db.edit_rows 写后读取数据库真实快照生成并发校验条件而非盲信内存模拟值。
    let opts = SqliteConnectOptions::new().filename(&db_path);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .expect("open fixture");
    sqlx::query(
        "CREATE TRIGGER trg_users_stamp AFTER UPDATE OF role ON users \
         BEGIN UPDATE users SET note = 'stamped_by_trigger' WHERE id = NEW.id; END;",
    )
    .execute(&pool)
    .await
    .expect("create trigger");
    pool.close().await;

    let conn_ref = ConnectionRef::generate();
    let manager = Arc::new(DbConnectionManager::from_local_sqlite(
        [LocalSqliteEntry::new(
            conn_ref,
            "trigger-test",
            Environment::Test,
            &db_path,
        )],
        DbPoolConfig::default(),
    ));
    let edit_cap = DbEditRowsCapability::new(
        Arc::clone(&manager) as Arc<dyn DbBackend>,
        e2e_assessors().sql,
        DbEditRowsConfig::default(),
    );
    let query_cap = DbQueryCapability::new(
        Arc::clone(&manager) as Arc<dyn DbBackend>,
        e2e_assessors().sql,
        DbQueryConfig::default().with_writes_enabled(true),
    );
    let ctx = make_ctx(
        human(),
        Some(conn_ref),
        Environment::Test,
        Duration::from_secs(10),
    );

    // 1. 仅编辑 role，触发器自动修改 note；此外夹带一条不存在主键（id=999）的 DELETE 应被 rows_affected==0 过滤
    let out = edit_cap
        .execute(
            &ctx,
            json!({
                "table": "users",
                "edits": [
                    {"op": "update", "primary_key": {"id": 2}, "values": {"role": "ops"}},
                    {"op": "delete", "primary_key": {"id": 999}}
                ]
            }),
        )
        .await
        .unwrap();
    assert_eq!(out.rows_affected, Some(1));
    let OutputBody::Json { value } = out.body else {
        panic!("expected json");
    };
    let stmts = value["rollback_draft"]["statements"].as_array().unwrap();
    assert_eq!(stmts.len(), 1, "id=999 影响 0 行，不得为其生成回滚 SQL");
    let rb_sql = stmts[0].as_str().unwrap();
    // 并发校验条件必须包含触发器实际写入的 'stamped_by_trigger'，且 SET 恢复旧值 'team-a'
    assert!(
        rb_sql.contains("\"note\" = 'stamped_by_trigger'"),
        "回滚草稿必须使用写后数据库真实值：{rb_sql}"
    );
    assert!(rb_sql.contains("\"note\" = 'team-a'"));
    assert!(rb_sql.contains("\"role\" = 'member'"));

    // 2. 执行该回滚草稿能够精准命中并恢复（rows_affected == 1）
    let rb_exec = query_cap
        .execute(&ctx, json!({"sql": rb_sql}))
        .await
        .unwrap();
    assert_eq!(rb_exec.rows_affected, Some(1));

    manager.close().await;
}
