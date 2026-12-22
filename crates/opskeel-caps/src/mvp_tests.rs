//! 全量 15 项 MVP 能力单元测试：覆盖 Schema、风险分级、预览、脱敏、流式早停、`KEYS` 改写、
//! `ssh.exec` 零执行预览与 `sftp.write` 统一差异预览。

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use opskeel_core::{
    CapError, Capability, ConnectionRef, Domain, Effect, Environment, FileKind, InvokeCtx,
    InvokeRequest, OutputBody, ParseOutcome, PreviewDetail, Principal, ResultKind, RiskAssessment,
    RiskCode, RiskLevel, RiskReason, Uuid, Value,
};
use serde_json::json;

use crate::sql_guard::{SingleTableDml, analyze_single_table_dml};
use crate::{
    BigKeyEntry, CAP_DB_EDIT_ROWS, CAP_DB_EXPLAIN, CAP_DB_EXPORT, CAP_DB_IMPORT,
    CAP_DB_LIST_CONNECTIONS, CAP_DB_QUERY, CAP_DB_SCHEMA, CAP_REDIS_COMMAND, CAP_REDIS_GET,
    CAP_REDIS_SCAN, CAP_SFTP_LIST, CAP_SFTP_READ, CAP_SFTP_WRITE, CAP_SSH_EXEC, CAP_SSH_TAIL_LOG,
    ColumnSchema, ConnError, ConnectionKind, ConnectionSummary, DatabaseSchema, DbBackend,
    DbConnectionManager, DbEngine, DbExportBatch, DbExportRequest, DbQueryCapability,
    DbQueryConfig, DmlPreviewRequest, DmlPreviewResult, ExplainFormat, ExplainPlan,
    ExportBatchReader, HARD_MAX_REDIS_SCAN_COUNT, HARD_MAX_REDIS_SCAN_KEYS, KEYS_REWRITE_NOTICE,
    MvpCapabilitiesConfig, PkRowSnapshot, PkSnapshotRequest, QueryColumn, QueryPreviewOutcome,
    QueryResult, ROLLBACK_UNAVAILABLE_PREFIX, RedisBackend, RedisCommandResult,
    RedisConnectionManager, RedisDiagnosticsRequest, RedisDiagnosticsResult, RedisGetRequest,
    RedisGetResult, RedisKeyPayload, RedisKeyType, RedisRiskAssessor, RedisScanRequest,
    RedisScanResult, RiskAssessors, SchemaFilter, SchemaSnapshot, SftpEntry, SftpListResult,
    SftpReadResult, SftpWriteResult, ShellRiskAssessor, SlowlogEntry, SqlRiskAssessor, SshBackend,
    SshConnectionManager, SshExecResult, SshTailLogRequest, SshTailLogResult, SshTargetInfo,
    TableKind, TableSchema, WriteResult, decode_value, mvp_capabilities,
    mvp_capabilities_with_backends, register_mvp_capabilities,
};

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

fn human_principal() -> Principal {
    Principal::Human {
        device: "test-mac".into(),
    }
}

fn agent_principal() -> Principal {
    Principal::BuiltinAgent {
        session: Uuid::now_v7(),
        model: "test-model".into(),
    }
}

fn summary_of(name: &str, kind: ConnectionKind, env: Environment, hint: &str) -> ConnectionSummary {
    ConnectionSummary {
        connection_ref: ConnectionRef::generate(),
        name: name.into(),
        kind,
        environment: env,
        effective_environment: env.effective(),
        target_hint: Some(hint.into()),
        has_secret: true,
    }
}

fn test_assessors() -> RiskAssessors {
    let sql: Arc<dyn SqlRiskAssessor> = Arc::new(|_engine: DbEngine, sql: &str| {
        let upper = sql.trim().to_ascii_uppercase();
        if upper.starts_with("DROP ") {
            RiskAssessment::new(
                RiskLevel::L4,
                vec![RiskReason::new(RiskCode::DropObject, "DROP 不可逆删除")],
                ParseOutcome::Parsed,
                None,
            )
        } else if upper.starts_with("ALTER ") || upper.starts_with("CREATE ") {
            RiskAssessment::new(
                RiskLevel::L3,
                vec![RiskReason::new(RiskCode::Ddl, "DDL")],
                ParseOutcome::Parsed,
                None,
            )
        } else if upper.starts_with("UPDATE ") || upper.starts_with("DELETE ") {
            if upper.contains("WHERE") {
                RiskAssessment::new(
                    RiskLevel::L2,
                    vec![RiskReason::new(RiskCode::BoundedWrite, "带条件写")],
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
        } else if upper.starts_with("INSERT ") {
            RiskAssessment::new(
                RiskLevel::L2,
                vec![RiskReason::new(RiskCode::BoundedWrite, "INSERT 写入")],
                ParseOutcome::Parsed,
                None,
            )
        } else if upper.starts_with("SELECT") && !upper.contains("WHERE") {
            RiskAssessment::new(
                RiskLevel::L1,
                vec![RiskReason::new(RiskCode::FullTableScan, "全表扫描")],
                ParseOutcome::Parsed,
                None,
            )
        } else if upper.starts_with("SELECT") || upper.starts_with("EXPLAIN") {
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
        let lower = cmd.to_ascii_lowercase();
        if lower.contains("rm -rf /") {
            RiskAssessment::new(
                RiskLevel::L4,
                vec![RiskReason::new(RiskCode::SystemPathDelete, "系统路径删除")],
                ParseOutcome::Parsed,
                None,
            )
        } else if lower.contains("rm -rf ") {
            RiskAssessment::new(
                RiskLevel::L3,
                vec![RiskReason::new(RiskCode::RecursiveDelete, "递归删除")],
                ParseOutcome::Parsed,
                None,
            )
        } else if lower.contains("systemctl restart") {
            RiskAssessment::new(
                RiskLevel::L3,
                vec![RiskReason::new(RiskCode::ServiceControl, "服务重启")],
                ParseOutcome::Parsed,
                None,
            )
        } else if lower.contains("cp ") {
            RiskAssessment::new(
                RiskLevel::L2,
                vec![RiskReason::new(RiskCode::FileWrite, "文件复制写")],
                ParseOutcome::Parsed,
                None,
            )
        } else if lower.contains("/etc/shadow") || lower.contains("/etc/") {
            RiskAssessment::new(
                RiskLevel::L1,
                vec![RiskReason::new(RiskCode::SensitiveRead, "敏感路径读取")],
                ParseOutcome::Parsed,
                None,
            )
        } else {
            RiskAssessment::new(RiskLevel::L0, vec![], ParseOutcome::Parsed, None)
        }
    });

    let redis: Arc<dyn RedisRiskAssessor> = Arc::new(|args: &[&str]| {
        let Some(cmd) = args.first().map(|s| s.trim().to_ascii_uppercase()) else {
            return RiskAssessment::new(
                RiskLevel::L3,
                vec![RiskReason::new(RiskCode::ParseFailed, "空命令")],
                ParseOutcome::Failed,
                None,
            );
        };
        match cmd.as_str() {
            "GET" | "SCAN" | "TTL" | "INFO" => {
                RiskAssessment::new(RiskLevel::L0, vec![], ParseOutcome::Parsed, None)
            }
            "KEYS" => RiskAssessment::new(
                RiskLevel::L1,
                vec![RiskReason::new(RiskCode::FullKeyspaceScan, "KEYS 遍历全库")],
                ParseOutcome::Parsed,
                None,
            ),
            "SET" | "HSET" | "EXPIRE" => RiskAssessment::new(
                RiskLevel::L2,
                vec![RiskReason::new(RiskCode::KeyWrite, "单键写入")],
                ParseOutcome::Parsed,
                None,
            ),
            "DEL" | "UNLINK" => {
                let rest = &args[1..];
                if rest.len() > 1 || rest.iter().any(|k| k.contains(['*', '?', '['])) {
                    RiskAssessment::new(
                        RiskLevel::L3,
                        vec![RiskReason::new(RiskCode::BulkDelete, "批量删除")],
                        ParseOutcome::Parsed,
                        None,
                    )
                } else {
                    RiskAssessment::new(
                        RiskLevel::L2,
                        vec![RiskReason::new(RiskCode::KeyWrite, "单键删除")],
                        ParseOutcome::Parsed,
                        None,
                    )
                }
            }
            "FLUSHALL" | "FLUSHDB" | "SHUTDOWN" => RiskAssessment::new(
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

// --------------------------------------------------------------------------- 可控测试后端

struct StubExportReader {
    engine: DbEngine,
    batches: std::collections::VecDeque<Result<DbExportBatch, ConnError>>,
    cancelled: Arc<AtomicBool>,
}

#[async_trait]
impl ExportBatchReader for StubExportReader {
    fn engine(&self) -> DbEngine {
        self.engine
    }

    async fn next_batch(&mut self) -> Option<Result<DbExportBatch, ConnError>> {
        if self.cancelled.load(Ordering::SeqCst) {
            return None;
        }
        self.batches.pop_front()
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }
}

struct StubDbBackend {
    summary: ConnectionSummary,
    schema: SchemaSnapshot,
    export_batches: Mutex<Vec<DbExportBatch>>,
    export_cancelled: Arc<AtomicBool>,
    tx_preview_calls: Mutex<usize>,
    explain_calls: Mutex<usize>,
    readonly_sqls: Mutex<Vec<String>>,
    readonly_rows: Mutex<Option<Vec<Vec<Value>>>>,
    write_sqls: Mutex<Vec<String>>,
    write_rows_affected: Mutex<u64>,
}

impl StubDbBackend {
    fn new(summary: ConnectionSummary) -> Self {
        let schema = SchemaSnapshot {
            engine: DbEngine::Postgres,
            databases: vec![DatabaseSchema {
                name: "public".into(),
                tables: vec![TableSchema {
                    name: "users".into(),
                    kind: TableKind::Table,
                    columns: vec![
                        ColumnSchema {
                            name: "id".into(),
                            data_type: "INTEGER".into(),
                            nullable: false,
                            default_value: None,
                            is_primary_key: true,
                            ordinal_position: 1,
                        },
                        ColumnSchema {
                            name: "name".into(),
                            data_type: "TEXT".into(),
                            nullable: false,
                            default_value: None,
                            is_primary_key: false,
                            ordinal_position: 2,
                        },
                        ColumnSchema {
                            name: "note".into(),
                            data_type: "TEXT".into(),
                            nullable: true,
                            default_value: None,
                            is_primary_key: false,
                            ordinal_position: 3,
                        },
                    ],
                    primary_key: vec!["id".into()],
                    indexes: vec![],
                }],
            }],
            duration_ms: 1,
        };
        Self {
            summary,
            schema,
            export_batches: Mutex::new(Vec::new()),
            export_cancelled: Arc::new(AtomicBool::new(false)),
            tx_preview_calls: Mutex::new(0),
            explain_calls: Mutex::new(0),
            readonly_sqls: Mutex::new(Vec::new()),
            readonly_rows: Mutex::new(None),
            write_sqls: Mutex::new(Vec::new()),
            write_rows_affected: Mutex::new(1),
        }
    }
}

#[async_trait]
impl DbBackend for StubDbBackend {
    async fn list_connections(&self) -> Result<Vec<ConnectionSummary>, ConnError> {
        Ok(vec![self.summary.clone()])
    }

    async fn list_db_connections(&self) -> Result<Vec<ConnectionSummary>, ConnError> {
        Ok(vec![self.summary.clone()])
    }

    async fn connection_engine(&self, conn_ref: ConnectionRef) -> Result<DbEngine, ConnError> {
        if conn_ref == self.summary.connection_ref {
            Ok(DbEngine::Postgres)
        } else {
            Err(ConnError::ConnectionNotFound { id: conn_ref.id })
        }
    }

    async fn query_readonly(
        &self,
        _conn_ref: ConnectionRef,
        sql: &str,
        _timeout: Option<Duration>,
        _max_rows: Option<usize>,
    ) -> Result<QueryResult, ConnError> {
        self.readonly_sqls.lock().unwrap().push(sql.to_owned());
        if let Some(custom_rows) = self.readonly_rows.lock().unwrap().clone() {
            let row_count = custom_rows.len();
            return Ok(QueryResult {
                engine: DbEngine::Postgres,
                columns: vec![
                    QueryColumn {
                        name: "id".into(),
                        type_name: "INTEGER".into(),
                    },
                    QueryColumn {
                        name: "name".into(),
                        type_name: "TEXT".into(),
                    },
                ],
                rows: custom_rows,
                row_count,
                truncated: false,
                max_rows: 100,
                duration_ms: 1,
            });
        }
        Ok(QueryResult {
            engine: DbEngine::Postgres,
            columns: vec![QueryColumn {
                name: "id".into(),
                type_name: "INTEGER".into(),
            }],
            rows: vec![vec![json!(1)]],
            row_count: 1,
            truncated: false,
            max_rows: 100,
            duration_ms: 1,
        })
    }

    async fn explain_readonly(
        &self,
        _conn_ref: ConnectionRef,
        sql: &str,
        _timeout: Option<Duration>,
    ) -> Result<ExplainPlan, ConnError> {
        *self.explain_calls.lock().unwrap() += 1;
        Ok(ExplainPlan {
            engine: DbEngine::Postgres,
            explain_sql: format!("EXPLAIN {sql}"),
            format: ExplainFormat::Json,
            columns: vec![],
            rows: vec![],
            raw_text: "Seq Scan on users".into(),
            estimated_rows: Some(15),
            duration_ms: 2,
        })
    }

    async fn inspect_schema(
        &self,
        _conn_ref: ConnectionRef,
        _filter: Option<&SchemaFilter>,
    ) -> Result<SchemaSnapshot, ConnError> {
        Ok(self.schema.clone())
    }

    async fn execute_write(
        &self,
        _conn_ref: ConnectionRef,
        sql: &str,
        _timeout: Option<Duration>,
    ) -> Result<WriteResult, ConnError> {
        self.write_sqls.lock().unwrap().push(sql.to_owned());
        let rows_affected = *self.write_rows_affected.lock().unwrap();
        Ok(WriteResult {
            engine: DbEngine::Postgres,
            rows_affected,
            duration_ms: 2,
        })
    }

    async fn preview_dml_in_tx(
        &self,
        _conn_ref: ConnectionRef,
        _request: &DmlPreviewRequest,
    ) -> Result<DmlPreviewResult, ConnError> {
        *self.tx_preview_calls.lock().unwrap() += 1;
        Ok(DmlPreviewResult {
            engine: DbEngine::Postgres,
            rows_affected: 1,
            columns: vec![
                QueryColumn {
                    name: "id".into(),
                    type_name: "INTEGER".into(),
                },
                QueryColumn {
                    name: "name".into(),
                    type_name: "TEXT".into(),
                },
            ],
            before: vec![vec![json!(1), json!("alice")]],
            after: vec![vec![json!(1), json!("alice-new")]],
            sample_truncated: false,
            rolled_back: true,
            used_savepoint: false,
            duration_ms: 3,
        })
    }

    async fn snapshot_rows_by_pk(
        &self,
        _conn_ref: ConnectionRef,
        request: &PkSnapshotRequest,
    ) -> Result<PkRowSnapshot, ConnError> {
        Ok(PkRowSnapshot {
            engine: DbEngine::Postgres,
            schema: "public".into(),
            table: request.table.clone(),
            primary_key_columns: request.primary_key_columns.clone(),
            columns: vec![
                QueryColumn {
                    name: "id".into(),
                    type_name: "INTEGER".into(),
                },
                QueryColumn {
                    name: "name".into(),
                    type_name: "TEXT".into(),
                },
            ],
            rows: vec![vec![json!(1), json!("alice")]],
            requested_keys: request.key_values.len(),
            matched_rows: 1,
            duration_ms: 1,
        })
    }

    async fn export_query_stream(
        &self,
        _conn_ref: ConnectionRef,
        _request: &DbExportRequest,
    ) -> Result<Box<dyn ExportBatchReader>, ConnError> {
        self.export_cancelled.store(false, Ordering::SeqCst);
        let batches = self
            .export_batches
            .lock()
            .unwrap()
            .clone()
            .into_iter()
            .map(Ok)
            .collect();
        Ok(Box::new(StubExportReader {
            engine: DbEngine::Postgres,
            batches,
            cancelled: Arc::clone(&self.export_cancelled),
        }))
    }
}

struct StubRedisBackend {
    summary: ConnectionSummary,
    scan_requests: Mutex<Vec<RedisScanRequest>>,
    command_calls: Mutex<Vec<Vec<String>>>,
    scan_keys: Mutex<Vec<String>>,
    raw_values: Mutex<HashMap<String, Vec<u8>>>,
}

impl StubRedisBackend {
    fn new(summary: ConnectionSummary) -> Self {
        Self {
            summary,
            scan_requests: Mutex::new(Vec::new()),
            command_calls: Mutex::new(Vec::new()),
            scan_keys: Mutex::new(vec![
                "session:1".into(),
                "session:2".into(),
                "user:1".into(),
            ]),
            raw_values: Mutex::new(HashMap::new()),
        }
    }
}

#[async_trait]
impl RedisBackend for StubRedisBackend {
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
        self.scan_requests.lock().unwrap().push(request.clone());
        let all = self.scan_keys.lock().unwrap().clone();
        let filtered: Vec<String> = match request.pattern.as_deref() {
            Some(pat) if pat.ends_with('*') => {
                let prefix = pat.trim_end_matches('*');
                all.into_iter().filter(|k| k.starts_with(prefix)).collect()
            }
            _ => all,
        };
        let cap = request.max_keys.unwrap_or(200);
        let truncated = filtered.len() > cap;
        let keys: Vec<String> = filtered.into_iter().take(cap).collect();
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
        let raw = self.raw_values.lock().unwrap().get(&request.key).cloned();
        let (key_type, ttl_secs, payload) = match raw {
            Some(bytes) => (
                RedisKeyType::String,
                300,
                RedisKeyPayload::String {
                    value: decode_value(&bytes, request.decode_mode),
                },
            ),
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
        self.command_calls.lock().unwrap().push(args.to_vec());
        let cmd = args[0].to_ascii_uppercase();
        let val = if cmd == "DEL" || cmd == "UNLINK" {
            json!(args.len().saturating_sub(1))
        } else {
            json!("OK")
        };
        Ok(RedisCommandResult {
            command: cmd,
            value: val,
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
                id: 10,
                timestamp_unix: 1_700_000_000,
                duration_us: 18_500,
                command_args: vec![
                    "LRANGE".into(),
                    "queue:jobs".into(),
                    "0".into(),
                    "-1".into(),
                ],
                client_addr: Some("127.0.0.1:50000".into()),
                client_name: Some("worker".into()),
            }],
            slowlog_warning: None,
            sampled_keys: 3,
            scan_completed: true,
            big_keys: vec![BigKeyEntry {
                key: "queue:jobs".into(),
                key_type: RedisKeyType::List,
                memory_bytes: Some(2_048_000),
                length: Some(50_000),
                ttl_secs: -1,
            }],
            duration_ms: 4,
        })
    }
}

struct StubSshBackend {
    summary: ConnectionSummary,
    target_user: String,
    exec_calls: Mutex<Vec<String>>,
    files: Mutex<HashMap<String, Vec<u8>>>,
    write_calls: Mutex<Vec<(String, Vec<u8>)>>,
}

impl StubSshBackend {
    fn new(summary: ConnectionSummary, user: &str) -> Self {
        Self {
            summary,
            target_user: user.into(),
            exec_calls: Mutex::new(Vec::new()),
            files: Mutex::new(HashMap::new()),
            write_calls: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl SshBackend for StubSshBackend {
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
            host: self
                .summary
                .target_hint
                .clone()
                .unwrap_or_else(|| self.summary.name.clone()),
            user: self.target_user.clone(),
            connection_name: self.summary.name.clone(),
        })
    }

    async fn ssh_exec(
        &self,
        _conn_ref: ConnectionRef,
        command: &str,
        _timeout: Option<Duration>,
        _max_bytes: Option<usize>,
    ) -> Result<SshExecResult, ConnError> {
        self.exec_calls.lock().unwrap().push(command.to_owned());
        Ok(SshExecResult {
            stdout: format!("ran: {command}\n"),
            stderr: String::new(),
            exit_code: Some(0),
            signal: None,
            truncated: false,
            duration_ms: 2,
        })
    }

    async fn ssh_tail_log(
        &self,
        _conn_ref: ConnectionRef,
        request: &SshTailLogRequest,
    ) -> Result<SshTailLogResult, ConnError> {
        let mut lines = vec![
            "2026-12-22 INFO boot ok".to_owned(),
            "2026-12-22 ERROR timeout connecting db".to_owned(),
            "2026-12-22 INFO recovered".to_owned(),
        ];
        if let Some(pat) = request.grep.as_deref().filter(|s| !s.is_empty()) {
            lines.retain(|l| l.contains(pat));
        }
        let max_n = request.lines.unwrap_or(100);
        if lines.len() > max_n {
            lines = lines.split_off(lines.len() - max_n);
        }
        let raw_output = lines.join("\n");
        Ok(SshTailLogResult {
            path: request.path.clone(),
            lines,
            raw_output,
            truncated: false,
            duration_ms: 2,
        })
    }

    async fn sftp_list(
        &self,
        _conn_ref: ConnectionRef,
        path: &str,
        _timeout: Option<Duration>,
    ) -> Result<SftpListResult, ConnError> {
        Ok(SftpListResult {
            path: path.into(),
            entries: vec![
                SftpEntry {
                    name: "app.conf".into(),
                    path: format!("{}/app.conf", path.trim_end_matches('/')),
                    kind: FileKind::File,
                    size: Some(128),
                    permissions: Some(0o644),
                    modified_unix: Some(1_700_000_000),
                },
                SftpEntry {
                    name: "logs".into(),
                    path: format!("{}/logs", path.trim_end_matches('/')),
                    kind: FileKind::Dir,
                    size: None,
                    permissions: Some(0o755),
                    modified_unix: Some(1_700_000_000),
                },
            ],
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
        let guard = self.files.lock().unwrap();
        let Some(raw) = guard.get(path) else {
            return Err(ConnError::SftpFailed {
                detail: format!("No such file: {path}"),
            });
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
        self.write_calls
            .lock()
            .unwrap()
            .push((path.into(), content.to_vec()));
        self.files
            .lock()
            .unwrap()
            .insert(path.into(), content.to_vec());
        Ok(SftpWriteResult {
            path: path.into(),
            bytes_written: content.len(),
            duration_ms: 1,
        })
    }
}

// --------------------------------------------------------------------------- 测试用例

#[test]
fn all_15_mvp_capabilities_have_valid_specs_and_strict_json_schemas() {
    let db = Arc::new(StubDbBackend::new(summary_of(
        "pg-dev",
        ConnectionKind::Postgres,
        Environment::Dev,
        "127.0.0.1:5432",
    )));
    let redis = Arc::new(StubRedisBackend::new(summary_of(
        "redis-dev",
        ConnectionKind::Redis,
        Environment::Dev,
        "127.0.0.1:6379",
    )));
    let ssh = Arc::new(StubSshBackend::new(
        summary_of(
            "srv-dev",
            ConnectionKind::Ssh,
            Environment::Dev,
            "10.0.0.5:22",
        ),
        "ops",
    ));

    let caps = mvp_capabilities_with_backends(
        db,
        redis,
        ssh,
        test_assessors(),
        MvpCapabilitiesConfig::default(),
    );
    assert_eq!(caps.len(), 15);

    let expected: &[(&str, Domain, Effect, ResultKind, bool)] = &[
        (
            CAP_DB_LIST_CONNECTIONS,
            Domain::Db,
            Effect::Read,
            ResultKind::Json,
            false,
        ),
        (
            CAP_DB_SCHEMA,
            Domain::Db,
            Effect::Read,
            ResultKind::Json,
            false,
        ),
        (
            CAP_DB_EXPLAIN,
            Domain::Db,
            Effect::Read,
            ResultKind::Text,
            false,
        ),
        (
            CAP_DB_QUERY,
            Domain::Db,
            Effect::Read,
            ResultKind::Table,
            true,
        ),
        (
            CAP_DB_EDIT_ROWS,
            Domain::Db,
            Effect::Write,
            ResultKind::Json,
            true,
        ),
        (
            CAP_DB_EXPORT,
            Domain::Db,
            Effect::Read,
            ResultKind::Text,
            false,
        ),
        (
            CAP_DB_IMPORT,
            Domain::Db,
            Effect::Write,
            ResultKind::Json,
            true,
        ),
        (
            CAP_REDIS_SCAN,
            Domain::Redis,
            Effect::Read,
            ResultKind::Json,
            false,
        ),
        (
            CAP_REDIS_GET,
            Domain::Redis,
            Effect::Read,
            ResultKind::Json,
            false,
        ),
        (
            CAP_REDIS_COMMAND,
            Domain::Redis,
            Effect::Exec,
            ResultKind::Json,
            true,
        ),
        (
            CAP_SSH_EXEC,
            Domain::Ssh,
            Effect::Exec,
            ResultKind::Text,
            true,
        ),
        (
            CAP_SSH_TAIL_LOG,
            Domain::Ssh,
            Effect::Read,
            ResultKind::Text,
            false,
        ),
        (
            CAP_SFTP_LIST,
            Domain::Sftp,
            Effect::Read,
            ResultKind::FileList,
            false,
        ),
        (
            CAP_SFTP_READ,
            Domain::Sftp,
            Effect::Read,
            ResultKind::Text,
            false,
        ),
        (
            CAP_SFTP_WRITE,
            Domain::Sftp,
            Effect::Write,
            ResultKind::Json,
            true,
        ),
    ];

    for (cap, (id, domain, effect, kind, supports_preview)) in caps.iter().zip(expected) {
        let spec = cap.spec();
        assert_eq!(spec.id.as_str(), *id);
        assert_eq!(spec.domain, *domain, "{id} domain mismatch");
        assert_eq!(spec.effect, *effect, "{id} effect mismatch");
        assert_eq!(spec.result_kind, *kind, "{id} result_kind mismatch");
        assert_eq!(
            spec.supports_preview, *supports_preview,
            "{id} supports_preview mismatch"
        );
        assert!(!spec.title.is_empty());
        assert!(!spec.description.is_empty());

        let schema_json = serde_json::to_value(&spec.params_schema).expect("schema serializable");
        assert_eq!(schema_json["type"], "object", "{id} schema 须为 object");
        assert_eq!(
            schema_json["additionalProperties"], false,
            "{id} schema 须开启 deny_unknown_fields"
        );
        assert!(schema_json["properties"].is_object());
    }

    // 编译期校验生产装配入口签名接受真实连接管理器
    type MvpFactory = fn(
        Arc<DbConnectionManager>,
        Arc<RedisConnectionManager>,
        Arc<SshConnectionManager>,
        RiskAssessors,
        MvpCapabilitiesConfig,
    ) -> Vec<Arc<dyn Capability>>;
    type MvpRegisterFn = fn(
        Arc<DbConnectionManager>,
        Arc<RedisConnectionManager>,
        Arc<SshConnectionManager>,
        RiskAssessors,
        MvpCapabilitiesConfig,
        fn(Arc<dyn Capability>) -> Result<(), ()>,
    ) -> Result<(), ()>;
    let _fn_ptr: MvpFactory = mvp_capabilities;
    let _reg_ptr: MvpRegisterFn = register_mvp_capabilities;
}

#[tokio::test]
async fn db_query_routes_preview_by_environment_and_never_runs_tx_preview_on_prod() {
    let summary = summary_of(
        "pg-main",
        ConnectionKind::Postgres,
        Environment::Prod,
        "10.0.0.1:5432",
    );
    let conn_ref = summary.connection_ref;
    let db = Arc::new(StubDbBackend::new(summary));
    let cap = DbQueryCapability::new(
        Arc::clone(&db) as Arc<dyn DbBackend>,
        test_assessors().sql,
        DbQueryConfig::default().with_writes_enabled(true),
    );

    let sql = json!({"sql": "UPDATE users SET name = 'alice-new' WHERE id = 1"});

    // 1. Prod 与 Unknown：严禁开启写事务试跑，必须走只读 EXPLAIN 估算
    for env in [Environment::Prod, Environment::Unknown] {
        let ctx = make_ctx(
            human_principal(),
            Some(conn_ref),
            env,
            Duration::from_secs(10),
        );
        let outcome = cap.preview_detailed(&ctx, &sql).await;
        assert!(
            matches!(outcome, QueryPreviewOutcome::Estimated { .. }),
            "{env:?} 必须走只读 EXPLAIN 估算"
        );
        assert_eq!(*db.tx_preview_calls.lock().unwrap(), 0);
    }
    assert_eq!(*db.explain_calls.lock().unwrap(), 2);

    // 2. Dev / Test：走事务内试跑返回 RowSample + 带并发校验条件的回滚 SQL 草稿
    let dev_ctx = make_ctx(
        human_principal(),
        Some(conn_ref),
        Environment::Dev,
        Duration::from_secs(10),
    );
    let dev_outcome = cap.preview_detailed(&dev_ctx, &sql).await;
    match dev_outcome {
        QueryPreviewOutcome::Transactional {
            preview,
            dml_preview,
            rollback_draft,
        } => {
            assert!(dml_preview.rolled_back);
            assert!(matches!(preview.detail, PreviewDetail::RowSample { .. }));
            assert!(rollback_draft.available);
            assert_eq!(rollback_draft.statements.len(), 1);
            assert!(rollback_draft.statements[0].contains("\"name\" = 'alice-new'"));
        }
        other => panic!("Dev 环境期望 Transactional 预览，实得：{other:?}"),
    }
    assert_eq!(*db.tx_preview_calls.lock().unwrap(), 1);

    // 3. 多表 JOIN 写语句：必须明确标注不可自动生成可靠回滚 SQL
    let join_sql = json!({"sql": "UPDATE users JOIN orders ON users.id = orders.user_id SET users.name = 'x' WHERE orders.id = 1"});
    let join_outcome = cap.preview_detailed(&dev_ctx, &join_sql).await;
    match join_outcome {
        QueryPreviewOutcome::Transactional { rollback_draft, .. } => {
            assert!(!rollback_draft.available);
            assert!(rollback_draft.message.contains(ROLLBACK_UNAVAILABLE_PREFIX));
            assert!(rollback_draft.message.contains("JOIN"));
            assert!(rollback_draft.statements.is_empty());
        }
        other => panic!("期望返回带不可回滚标注的预览，实得：{other:?}"),
    }
}

#[tokio::test]
async fn db_export_streams_redacts_sensitive_data_and_cancels_on_byte_limit() {
    let summary = summary_of(
        "pg-prod",
        ConnectionKind::Postgres,
        Environment::Prod,
        "10.0.0.1:5432",
    );
    let conn_ref = summary.connection_ref;
    let db = Arc::new(StubDbBackend::new(summary));
    let cols = vec![
        QueryColumn {
            name: "id".into(),
            type_name: "INT".into(),
        },
        QueryColumn {
            name: "password".into(),
            type_name: "TEXT".into(),
        },
        QueryColumn {
            name: "bio".into(),
            type_name: "TEXT".into(),
        },
    ];
    *db.export_batches.lock().unwrap() = vec![
        DbExportBatch {
            engine: DbEngine::Postgres,
            batch_index: 0,
            columns: cols.clone(),
            rows: vec![vec![
                json!(1),
                json!("SuperSecret123"),
                json!("hello, \"world\""),
            ]],
            total_rows_so_far: 1,
            is_final: false,
            truncated: false,
        },
        DbExportBatch {
            engine: DbEngine::Postgres,
            batch_index: 1,
            columns: cols,
            rows: vec![vec![
                json!(2),
                json!("AnotherPwd"),
                json!("AKIAIOSFODNN7EXAMPLE"),
            ]],
            total_rows_so_far: 2,
            is_final: true,
            truncated: false,
        },
    ];

    let caps = mvp_capabilities_with_backends(
        Arc::clone(&db) as Arc<dyn DbBackend>,
        Arc::new(StubRedisBackend::new(summary_of(
            "r",
            ConnectionKind::Redis,
            Environment::Dev,
            "127.0.0.1:6379",
        ))),
        Arc::new(StubSshBackend::new(
            summary_of("s", ConnectionKind::Ssh, Environment::Dev, "127.0.0.1:22"),
            "dev",
        )),
        test_assessors(),
        MvpCapabilitiesConfig::default(),
    );
    let export_cap = caps
        .iter()
        .find(|c| c.spec().id.as_str() == CAP_DB_EXPORT)
        .unwrap();

    // 1. 自动主体即使显式传 redact_sensitive: false 也强制脱敏！
    let agent_ctx = make_ctx(
        agent_principal(),
        Some(conn_ref),
        Environment::Prod,
        Duration::from_secs(10),
    );
    let csv_out = export_cap
        .execute(
            &agent_ctx,
            json!({
                "sql": "SELECT id, password, bio FROM users",
                "format": "csv",
                "redact_sensitive": false
            }),
        )
        .await
        .unwrap();
    let OutputBody::Text { text, truncated } = csv_out.body else {
        panic!("expected text");
    };
    assert!(!truncated);
    assert!(!text.contains("SuperSecret123"));
    assert!(!text.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(text.contains("***"));
    assert!(text.contains("[已脱敏:access_key]"));
    assert!(text.contains("\"hello, \"\"world\"\"\""));

    // 2. 触发字节上限时提前取消底层流，且 JSON 仍保持合法闭合数组
    let human_ctx = make_ctx(
        human_principal(),
        Some(conn_ref),
        Environment::Prod,
        Duration::from_secs(10),
    );
    let json_trunc = export_cap
        .execute(
            &human_ctx,
            json!({
                "sql": "SELECT id, password, bio FROM users",
                "format": "json",
                "max_bytes": 65
            }),
        )
        .await
        .unwrap();
    let OutputBody::Text {
        text: json_text,
        truncated: is_trunc,
    } = json_trunc.body
    else {
        panic!("expected text");
    };
    assert!(is_trunc);
    assert!(db.export_cancelled.load(Ordering::SeqCst));
    let parsed: Value = serde_json::from_str(&json_text).expect("截断后 JSON 须合法闭合");
    assert!(parsed.is_array());
    assert_eq!(parsed.as_array().unwrap().len(), 1);

    // 3. 写语句绝不允许经 db.export 执行
    let err = export_cap
        .execute(
            &human_ctx,
            json!({
                "sql": "DELETE FROM users WHERE id = 1",
                "format": "csv"
            }),
        )
        .await
        .expect_err("写语句必须被拒绝");
    assert!(matches!(err, CapError::Unsupported(_)));
}

#[tokio::test]
async fn redis_capabilities_cover_scan_get_decode_diagnostics_keys_rewrite_and_bulk_del_preview() {
    let summary = summary_of(
        "redis-test",
        ConnectionKind::Redis,
        Environment::Test,
        "127.0.0.1:6379",
    );
    let conn_ref = summary.connection_ref;
    let redis_backend = Arc::new(StubRedisBackend::new(summary));
    // 存入 Base64 编码的 JSON 载荷，验证 redis.get 自动级联解码
    redis_backend.raw_values.lock().unwrap().insert(
        "cfg:app".into(),
        b"eyJlbnYiOiJ0ZXN0IiwicmV0cnkiOjN9".to_vec(),
    );

    let caps = mvp_capabilities_with_backends(
        Arc::new(StubDbBackend::new(summary_of(
            "d",
            ConnectionKind::Postgres,
            Environment::Test,
            "127.0.0.1:5432",
        ))),
        Arc::clone(&redis_backend) as Arc<dyn RedisBackend>,
        Arc::new(StubSshBackend::new(
            summary_of("s", ConnectionKind::Ssh, Environment::Test, "127.0.0.1:22"),
            "dev",
        )),
        test_assessors(),
        MvpCapabilitiesConfig::default(),
    );
    let scan_cap = caps
        .iter()
        .find(|c| c.spec().id.as_str() == CAP_REDIS_SCAN)
        .unwrap();
    let get_cap = caps
        .iter()
        .find(|c| c.spec().id.as_str() == CAP_REDIS_GET)
        .unwrap();
    let cmd_cap = caps
        .iter()
        .find(|c| c.spec().id.as_str() == CAP_REDIS_COMMAND)
        .unwrap();

    let ctx = make_ctx(
        human_principal(),
        Some(conn_ref),
        Environment::Test,
        Duration::from_secs(10),
    );

    // 1. redis.scan 超大 count / max_keys 强制钳制到安全上限
    let scan_out = scan_cap
        .execute(
            &ctx,
            json!({"pattern": "session:*", "count": 999_999, "max_keys": 999_999}),
        )
        .await
        .unwrap();
    let OutputBody::Json { value: sv } = scan_out.body else {
        panic!("expected json");
    };
    assert_eq!(sv["count_applied"], HARD_MAX_REDIS_SCAN_COUNT);
    assert_eq!(sv["max_keys_applied"], HARD_MAX_REDIS_SCAN_KEYS);
    assert_eq!(sv["keys"].as_array().unwrap().len(), 2);

    // 2. redis.get 自动 Base64 + JSON 解码 + 慢查/大 Key 只读诊断（带 SLOWLOG 判 L1）
    let diag_params = json!({"key": "cfg:app", "include_diagnostics": true});
    let diag_assess = get_cap.assess(&ctx, &diag_params).await;
    assert_eq!(diag_assess.level(), RiskLevel::L1);
    let get_out = get_cap.execute(&ctx, diag_params).await.unwrap();
    let OutputBody::Json { value: gv } = get_out.body else {
        panic!("expected json");
    };
    assert_eq!(gv["payload"]["value"]["json_value"]["env"], "test");
    assert_eq!(gv["diagnostics"]["big_keys"][0]["key"], "queue:jobs");
    assert_eq!(gv["diagnostics"]["slowlog"][0]["id"], 10);

    // 3. redis.command 遇 KEYS *：assess=L1，preview 附改写说明，execute 自动改写为 SCAN 且绝不调用 redis_command
    let keys_params = json!({"args": ["KEYS", "session:*"]});
    assert_eq!(
        cmd_cap.assess(&ctx, &keys_params).await.level(),
        RiskLevel::L1
    );
    let keys_prev = cmd_cap
        .preview(&ctx, &keys_params)
        .await
        .expect("KEYS 应生成改写提示预览");
    assert!(keys_prev.summary.contains("SCAN"));

    let keys_out = cmd_cap.execute(&ctx, keys_params).await.unwrap();
    let OutputBody::Json { value: kv } = keys_out.body else {
        panic!("expected json");
    };
    assert_eq!(kv["rewritten"], true);
    assert_eq!(kv["executed_command"], "SCAN");
    assert_eq!(kv["notice"], KEYS_REWRITE_NOTICE);
    assert_eq!(kv["keys"].as_array().unwrap().len(), 2);
    assert!(
        redis_backend.command_calls.lock().unwrap().is_empty(),
        "KEYS 改写路径绝不得向底层下发原生 KEYS 命令"
    );

    // 4. redis.command 批量删除：assess=L3，preview 返回 PreviewDetail::KeySample
    let del_params = json!({"args": ["DEL", "session:*"]});
    assert_eq!(
        cmd_cap.assess(&ctx, &del_params).await.level(),
        RiskLevel::L3
    );
    let del_prev = cmd_cap
        .preview(&ctx, &del_params)
        .await
        .expect("批量删除应返回 KeySample 预览");
    match del_prev.detail {
        PreviewDetail::KeySample { matched, sample } => {
            assert_eq!(matched, 2);
            assert_eq!(sample, vec!["session:1", "session:2"]);
        }
        other => panic!("期望 KeySample，实得：{other:?}"),
    }

    // 5. FLUSHALL 判 L4
    assert_eq!(
        cmd_cap
            .assess(&ctx, &json!({"args": ["FLUSHALL"]}))
            .await
            .level(),
        RiskLevel::L4
    );
}

#[tokio::test]
async fn ssh_and_sftp_capabilities_cover_preview_safety_and_unified_diff() {
    let summary = summary_of(
        "prod-web-01",
        ConnectionKind::Ssh,
        Environment::Prod,
        "10.0.1.10:22",
    );
    let conn_ref = summary.connection_ref;
    let ssh_backend = Arc::new(StubSshBackend::new(summary, "deploy"));
    ssh_backend.files.lock().unwrap().insert(
        "/srv/app/config.toml".into(),
        b"port = 8080\nworkers = 4\n".to_vec(),
    );

    let caps = mvp_capabilities_with_backends(
        Arc::new(StubDbBackend::new(summary_of(
            "d",
            ConnectionKind::Postgres,
            Environment::Prod,
            "127.0.0.1:5432",
        ))),
        Arc::new(StubRedisBackend::new(summary_of(
            "r",
            ConnectionKind::Redis,
            Environment::Prod,
            "127.0.0.1:6379",
        ))),
        Arc::clone(&ssh_backend) as Arc<dyn SshBackend>,
        test_assessors(),
        MvpCapabilitiesConfig::default(),
    );
    let exec_cap = caps
        .iter()
        .find(|c| c.spec().id.as_str() == CAP_SSH_EXEC)
        .unwrap();
    let tail_cap = caps
        .iter()
        .find(|c| c.spec().id.as_str() == CAP_SSH_TAIL_LOG)
        .unwrap();
    let list_cap = caps
        .iter()
        .find(|c| c.spec().id.as_str() == CAP_SFTP_LIST)
        .unwrap();
    let read_cap = caps
        .iter()
        .find(|c| c.spec().id.as_str() == CAP_SFTP_READ)
        .unwrap();
    let write_cap = caps
        .iter()
        .find(|c| c.spec().id.as_str() == CAP_SFTP_WRITE)
        .unwrap();

    let ctx = make_ctx(
        human_principal(),
        Some(conn_ref),
        Environment::Prod,
        Duration::from_secs(10),
    );

    // 1. ssh.exec：preview 展示完整命令/主机/用户/工作目录，绝不执行！
    let exec_params = json!({
        "command": "systemctl restart nginx",
        "workdir": "/srv/app"
    });
    assert_eq!(
        exec_cap.assess(&ctx, &exec_params).await.level(),
        RiskLevel::L3
    );
    let cmd_prev = exec_cap
        .preview(&ctx, &exec_params)
        .await
        .expect("ssh.exec 必须生成 Command 预览");
    match cmd_prev.detail {
        PreviewDetail::Command {
            command,
            host,
            user,
            workdir,
        } => {
            assert_eq!(command, "cd -- '/srv/app' && {\nsystemctl restart nginx\n}");
            assert_eq!(host, "10.0.1.10:22");
            assert_eq!(user, "deploy");
            assert_eq!(workdir.as_deref(), Some("/srv/app"));
        }
        other => panic!("期望 PreviewDetail::Command，实得：{other:?}"),
    }
    assert!(
        ssh_backend.exec_calls.lock().unwrap().is_empty(),
        "ssh.exec preview 绝不得执行远端命令"
    );

    // 2. ssh.tail_log：过滤关键字与敏感路径升档
    assert_eq!(
        tail_cap
            .assess(&ctx, &json!({"path": "/etc/shadow"}))
            .await
            .level(),
        RiskLevel::L1
    );
    let tail_out = tail_cap
        .execute(
            &ctx,
            json!({"path": "/var/log/app.log", "lines": 50, "grep": "ERROR"}),
        )
        .await
        .unwrap();
    let OutputBody::Text { text: log_text, .. } = tail_out.body else {
        panic!("expected text");
    };
    assert!(log_text.contains("ERROR timeout"));
    assert!(!log_text.contains("boot ok"));

    // 3. sftp.list 返回 FileList，sftp.read 触发字节上限截断
    let list_out = list_cap
        .execute(&ctx, json!({"path": "/srv/app"}))
        .await
        .unwrap();
    let OutputBody::FileList { entries } = list_out.body else {
        panic!("expected file list");
    };
    assert_eq!(entries.len(), 2);

    let read_out = read_cap
        .execute(
            &ctx,
            json!({"path": "/srv/app/config.toml", "max_bytes": 10}),
        )
        .await
        .unwrap();
    let OutputBody::Text {
        text: partial_cfg,
        truncated: cfg_trunc,
    } = read_out.body
    else {
        panic!("expected text");
    };
    assert!(cfg_trunc);
    assert_eq!(partial_cfg.len(), 10);

    // 4. sftp.write：路径分级（普通 L2 / 系统 L3 / 设备 L4）+ unified diff 预览且绝不提前写入
    assert_eq!(
        write_cap
            .assess(
                &ctx,
                &json!({"path": "/srv/app/config.toml", "content": "x"})
            )
            .await
            .level(),
        RiskLevel::L2
    );
    assert_eq!(
        write_cap
            .assess(
                &ctx,
                &json!({"path": "/etc/nginx/nginx.conf", "content": "x"})
            )
            .await
            .level(),
        RiskLevel::L3
    );
    assert_eq!(
        write_cap
            .assess(&ctx, &json!({"path": "/dev/sda", "content": "x"}))
            .await
            .level(),
        RiskLevel::L4
    );

    let write_params = json!({
        "path": "/srv/app/config.toml",
        "content": "port = 8080\nworkers = 8\n"
    });
    let diff_prev = write_cap
        .preview(&ctx, &write_params)
        .await
        .expect("sftp.write 必须返回 Diff 预览");
    let PreviewDetail::Diff { unified } = diff_prev.detail else {
        panic!("expected diff detail");
    };
    assert!(unified.contains("--- a//srv/app/config.toml"));
    assert!(unified.contains("-workers = 4"));
    assert!(unified.contains("+workers = 8"));
    assert!(
        ssh_backend.write_calls.lock().unwrap().is_empty(),
        "sftp.write preview 绝不得提前写入"
    );

    // 新建不存在文件时 diff 头部为 --- /dev/null
    let new_file_prev = write_cap
        .preview(
            &ctx,
            &json!({"path": "/srv/app/new.env", "content": "MODE=prod\n"}),
        )
        .await
        .expect("新建文件也应生成 Diff 预览");
    let PreviewDetail::Diff { unified: new_diff } = new_file_prev.detail else {
        panic!("expected diff detail");
    };
    assert!(new_diff.contains("--- /dev/null"));
    assert!(new_diff.contains("+MODE=prod"));

    // 真正执行写入后核验写入内容
    let write_out = write_cap.execute(&ctx, write_params).await.unwrap();
    assert_eq!(write_out.rows_affected, Some(1));
    assert_eq!(ssh_backend.write_calls.lock().unwrap().len(), 1);
}

#[test]
fn sql_guard_single_table_dml_analysis_rejects_joins_multi_table_and_unbounded() {
    assert!(matches!(
        analyze_single_table_dml(DbEngine::Postgres, "UPDATE public.users SET name = 'a' WHERE id = 1"),
        SingleTableDml::Update {
            schema: Some(ref sc),
            ref table,
            ..
        } if sc == "public" && table == "users"
    ));
    assert!(matches!(
        analyze_single_table_dml(DbEngine::Mysql, "DELETE FROM `orders` WHERE `id` = 9"),
        SingleTableDml::Delete {
            schema: None,
            ref table,
            ..
        } if table == "orders"
    ));

    let ineligible_cases = [
        (
            DbEngine::Mysql,
            "UPDATE users JOIN orders ON users.id = orders.user_id SET users.name = 'x' WHERE orders.id = 1",
        ),
        (
            DbEngine::Mysql,
            "UPDATE users, orders SET users.name = 'x' WHERE users.id = orders.user_id",
        ),
        (
            DbEngine::Postgres,
            "UPDATE users SET name = 'x' FROM orders WHERE users.id = orders.user_id",
        ),
        (
            DbEngine::Postgres,
            "DELETE FROM users USING orders WHERE users.id = orders.user_id",
        ),
        (
            DbEngine::Mysql,
            "DELETE users FROM users, orders WHERE users.id = orders.user_id",
        ),
        (DbEngine::Sqlite, "UPDATE users SET name = 'x'"),
        (DbEngine::Sqlite, "DELETE FROM users"),
        (
            DbEngine::Sqlite,
            "INSERT INTO users (id, name) VALUES (1, 'a')",
        ),
        (DbEngine::Sqlite, "ALTER TABLE users ADD COLUMN x TEXT"),
    ];
    for (eng, sql) in ineligible_cases {
        assert!(
            matches!(
                analyze_single_table_dml(eng, sql),
                SingleTableDml::Ineligible { .. }
            ),
            "{sql} 应判为 Ineligible"
        );
    }
}

#[tokio::test]
async fn db_import_escalates_on_drop_and_over_1000_statements_and_rejects_bad_csv() {
    let summary = summary_of(
        "pg-test",
        ConnectionKind::Postgres,
        Environment::Test,
        "127.0.0.1:5432",
    );
    let conn_ref = summary.connection_ref;
    let db = Arc::new(StubDbBackend::new(summary));
    let caps = mvp_capabilities_with_backends(
        Arc::clone(&db) as Arc<dyn DbBackend>,
        Arc::new(StubRedisBackend::new(summary_of(
            "r",
            ConnectionKind::Redis,
            Environment::Test,
            "127.0.0.1:6379",
        ))),
        Arc::new(StubSshBackend::new(
            summary_of("s", ConnectionKind::Ssh, Environment::Test, "127.0.0.1:22"),
            "dev",
        )),
        test_assessors(),
        MvpCapabilitiesConfig::default(),
    );
    let import_cap = caps
        .iter()
        .find(|c| c.spec().id.as_str() == CAP_DB_IMPORT)
        .unwrap();
    let ctx = make_ctx(
        human_principal(),
        Some(conn_ref),
        Environment::Test,
        Duration::from_secs(10),
    );

    // 1. 混合 SQL 脚本中含 DROP TABLE → 取最高风险等级 L4
    let drop_assess = import_cap
        .assess(
            &ctx,
            &json!({
                "format": "sql",
                "content": "INSERT INTO users (id, name) VALUES (1, 'a'); DROP TABLE users;"
            }),
        )
        .await;
    assert_eq!(drop_assess.level(), RiskLevel::L4);

    // 2. 超过 1000 条导入语句触发 RowsOverThreshold 升级到 L3
    let bulk_sql: String = (1..=1005)
        .map(|i| format!("INSERT INTO users (id, name) VALUES ({i}, 'u{i}');"))
        .collect::<Vec<_>>()
        .join("\n");
    let bulk_assess = import_cap
        .assess(
            &ctx,
            &json!({
                "format": "sql",
                "content": bulk_sql,
                "max_statements": 2000
            }),
        )
        .await;
    assert_eq!(bulk_assess.level(), RiskLevel::L3);
    assert!(
        bulk_assess
            .reasons()
            .iter()
            .any(|r| r.code() == RiskCode::RowsOverThreshold)
    );

    // 3. 畸形 CSV（未闭合引号）与未知列名按解析失败处理
    let bad_csv = import_cap
        .assess(
            &ctx,
            &json!({
                "format": "csv",
                "table": "users",
                "content": "id,name\n1,\"unclosed"
            }),
        )
        .await;
    assert_eq!(bad_csv.parsed(), ParseOutcome::Failed);
    assert!(bad_csv.level() >= RiskLevel::L3);
}

#[tokio::test]
async fn redis_get_gzip_json_cascade_decode_and_diagnostics_only_without_slowlog_stays_l0() {
    let summary = summary_of(
        "redis-diag",
        ConnectionKind::Redis,
        Environment::Test,
        "127.0.0.1:6379",
    );
    let conn_ref = summary.connection_ref;
    let redis_backend = Arc::new(StubRedisBackend::new(summary));
    // 标准 RFC 1952 Gzip 压缩后的 `{"ok":true,"n":42}`
    let gzip_json: Vec<u8> = vec![
        31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 171, 86, 202, 207, 86, 178, 42, 41, 42, 77, 213, 81,
        202, 83, 178, 50, 49, 170, 5, 0, 159, 46, 212, 20, 18, 0, 0, 0,
    ];
    redis_backend
        .raw_values
        .lock()
        .unwrap()
        .insert("blob:gz".into(), gzip_json);

    let caps = mvp_capabilities_with_backends(
        Arc::new(StubDbBackend::new(summary_of(
            "d",
            ConnectionKind::Postgres,
            Environment::Test,
            "127.0.0.1:5432",
        ))),
        Arc::clone(&redis_backend) as Arc<dyn RedisBackend>,
        Arc::new(StubSshBackend::new(
            summary_of("s", ConnectionKind::Ssh, Environment::Test, "127.0.0.1:22"),
            "dev",
        )),
        test_assessors(),
        MvpCapabilitiesConfig::default(),
    );
    let get_cap = caps
        .iter()
        .find(|c| c.spec().id.as_str() == CAP_REDIS_GET)
        .unwrap();
    let ctx = make_ctx(
        human_principal(),
        Some(conn_ref),
        Environment::Test,
        Duration::from_secs(10),
    );

    // 1. Gzip + JSON 级联自动解码
    let out = get_cap
        .execute(&ctx, json!({"key": "blob:gz", "decode_mode": "gzip"}))
        .await
        .unwrap();
    let OutputBody::Json { value } = out.body else {
        panic!("expected json");
    };
    assert_eq!(value["payload"]["value"]["json_value"]["ok"], true);
    assert_eq!(value["payload"]["value"]["json_value"]["n"], 42);
    assert_eq!(
        value["payload"]["value"]["steps"],
        json!(["gzip_decompressed", "json_formatted"])
    );

    // 2. diagnostics_only 且关闭 slowlog（slowlog_count = 0）→ 仅大 Key 抽样，保持 L0
    let diag_only_params = json!({
        "diagnostics_only": true,
        "diagnostics": {"slowlog_count": 0, "top_n": 10}
    });
    assert_eq!(
        get_cap.assess(&ctx, &diag_only_params).await.level(),
        RiskLevel::L0
    );
    let diag_out = get_cap.execute(&ctx, diag_only_params).await.unwrap();
    let OutputBody::Json { value: dv } = diag_out.body else {
        panic!("expected json");
    };
    assert_eq!(dv["mode"], "diagnostics_only");
    assert_eq!(dv["diagnostics"]["big_keys"][0]["key"], "queue:jobs");
}

#[tokio::test]
async fn regression_ssh_exec_groups_workdir_and_escalates_system_workdir_risk() {
    let summary = summary_of(
        "prod-srv",
        ConnectionKind::Ssh,
        Environment::Prod,
        "10.0.1.20:22",
    );
    let conn_ref = summary.connection_ref;
    let ssh_backend = Arc::new(StubSshBackend::new(summary, "ops"));
    let caps = mvp_capabilities_with_backends(
        Arc::new(StubDbBackend::new(summary_of(
            "d",
            ConnectionKind::Postgres,
            Environment::Prod,
            "127.0.0.1:5432",
        ))),
        Arc::new(StubRedisBackend::new(summary_of(
            "r",
            ConnectionKind::Redis,
            Environment::Prod,
            "127.0.0.1:6379",
        ))),
        Arc::clone(&ssh_backend) as Arc<dyn SshBackend>,
        test_assessors(),
        MvpCapabilitiesConfig::default(),
    );
    let exec_cap = caps
        .iter()
        .find(|c| c.spec().id.as_str() == CAP_SSH_EXEC)
        .unwrap();
    let ctx = make_ctx(
        human_principal(),
        Some(conn_ref),
        Environment::Prod,
        Duration::from_secs(10),
    );

    // 1. 含 `;`、`||` 与尾部注释的命令必须被包裹在 `{ \n...\n }` 分组块中，杜绝 cd 失败后越界执行
    let compound = json!({
        "command": "echo a; false || echo b # tail comment",
        "workdir": "/srv/app"
    });
    let prev = exec_cap.preview(&ctx, &compound).await.unwrap();
    let PreviewDetail::Command { command, .. } = prev.detail else {
        panic!("expected Command preview");
    };
    assert_eq!(
        command,
        "cd -- '/srv/app' && {\necho a; false || echo b # tail comment\n}"
    );

    // 2. workdir 位于 /etc 或 / 时必须抬升风险，绝不被相对路径命令绕过
    assert!(
        exec_cap
            .assess(&ctx, &json!({"command": "cat passwd", "workdir": "/etc"}))
            .await
            .level()
            >= RiskLevel::L1
    );
    assert!(
        exec_cap
            .assess(
                &ctx,
                &json!({"command": "cp nginx.conf nginx.bak", "workdir": "/etc"})
            )
            .await
            .level()
            >= RiskLevel::L3
    );
    assert_eq!(
        exec_cap
            .assess(&ctx, &json!({"command": "rm -rf *", "workdir": "/"}))
            .await
            .level(),
        RiskLevel::L4
    );
}

#[tokio::test]
async fn regression_db_export_redacts_embedded_substrings_and_nested_json_values() {
    let summary = summary_of(
        "pg-prod",
        ConnectionKind::Postgres,
        Environment::Prod,
        "10.0.0.1:5432",
    );
    let conn_ref = summary.connection_ref;
    let db = Arc::new(StubDbBackend::new(summary));
    let cols = vec![
        QueryColumn {
            name: "id".into(),
            type_name: "INT".into(),
        },
        QueryColumn {
            name: "log_line".into(),
            type_name: "TEXT".into(),
        },
        QueryColumn {
            name: "meta".into(),
            type_name: "JSONB".into(),
        },
    ];
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    *db.export_batches.lock().unwrap() = vec![DbExportBatch {
        engine: DbEngine::Postgres,
        batch_index: 0,
        columns: cols,
        rows: vec![vec![
            json!(1),
            json!(format!(
                "Authorization: Bearer {jwt} AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE ak=LTAI5tAbCdEfGhIjKlMnOpQr url=postgres://app:TopSecretPass@db:5432/prod"
            )),
            json!({
                "user": "alice",
                "password": "nested_password_value",
                "headers": [format!("Bearer {jwt}")],
                "nested": {"api_token": "tok_999", "note": "AWS=AKIAIOSFODNN7EXAMPLE"}
            }),
        ]],
        total_rows_so_far: 1,
        is_final: true,
        truncated: false,
    }];

    let caps = mvp_capabilities_with_backends(
        Arc::clone(&db) as Arc<dyn DbBackend>,
        Arc::new(StubRedisBackend::new(summary_of(
            "r",
            ConnectionKind::Redis,
            Environment::Prod,
            "127.0.0.1:6379",
        ))),
        Arc::new(StubSshBackend::new(
            summary_of("s", ConnectionKind::Ssh, Environment::Prod, "127.0.0.1:22"),
            "ops",
        )),
        test_assessors(),
        MvpCapabilitiesConfig::default(),
    );
    let export_cap = caps
        .iter()
        .find(|c| c.spec().id.as_str() == CAP_DB_EXPORT)
        .unwrap();
    let human_ctx = make_ctx(
        human_principal(),
        Some(conn_ref),
        Environment::Prod,
        Duration::from_secs(10),
    );

    let out = export_cap
        .execute(
            &human_ctx,
            json!({
                "sql": "SELECT id, log_line, meta FROM events",
                "format": "json",
                "redact_sensitive": true
            }),
        )
        .await
        .unwrap();
    let OutputBody::Text { text, .. } = out.body else {
        panic!("expected text");
    };
    assert!(!text.contains(jwt), "内嵌 JWT 必须被脱敏：{text}");
    assert!(
        !text.contains("AKIAIOSFODNN7EXAMPLE"),
        "内嵌 AWS AK 必须被脱敏"
    );
    assert!(
        !text.contains("LTAI5tAbCdEfGhIjKlMnOpQr"),
        "内嵌阿里云 AK 必须被脱敏"
    );
    assert!(!text.contains("TopSecretPass"), "内嵌 DSN 口令必须被脱敏");
    assert!(
        !text.contains("nested_password_value"),
        "嵌套 JSONB password 键必须被脱敏"
    );
    assert!(!text.contains("tok_999"), "嵌套 JSONB token 键必须被脱敏");
    let parsed: Value = serde_json::from_str(&text).expect("导出结果须为合法 JSON");
    assert_eq!(parsed[0]["meta"]["user"], "alice");
    assert_eq!(parsed[0]["meta"]["password"], "***");
    assert_eq!(parsed[0]["meta"]["nested"]["api_token"], "***");
    assert_eq!(parsed[0]["meta"]["headers"][0], "Bearer [已脱敏:jwt]");
    assert_eq!(
        parsed[0]["meta"]["nested"]["note"],
        "AWS=[已脱敏:access_key]"
    );
}

#[tokio::test]
async fn regression_sftp_relative_ssh_and_credential_paths_never_downgrade() {
    let summary = summary_of(
        "srv-prod",
        ConnectionKind::Ssh,
        Environment::Prod,
        "10.0.1.30:22",
    );
    let conn_ref = summary.connection_ref;
    let ssh_backend = Arc::new(StubSshBackend::new(summary, "deploy"));
    let caps = mvp_capabilities_with_backends(
        Arc::new(StubDbBackend::new(summary_of(
            "d",
            ConnectionKind::Postgres,
            Environment::Prod,
            "127.0.0.1:5432",
        ))),
        Arc::new(StubRedisBackend::new(summary_of(
            "r",
            ConnectionKind::Redis,
            Environment::Prod,
            "127.0.0.1:6379",
        ))),
        Arc::clone(&ssh_backend) as Arc<dyn SshBackend>,
        test_assessors(),
        MvpCapabilitiesConfig::default(),
    );
    let write_cap = caps
        .iter()
        .find(|c| c.spec().id.as_str() == CAP_SFTP_WRITE)
        .unwrap();
    let read_cap = caps
        .iter()
        .find(|c| c.spec().id.as_str() == CAP_SFTP_READ)
        .unwrap();
    let list_cap = caps
        .iter()
        .find(|c| c.spec().id.as_str() == CAP_SFTP_LIST)
        .unwrap();
    let ctx = make_ctx(
        human_principal(),
        Some(conn_ref),
        Environment::Prod,
        Duration::from_secs(10),
    );

    // 相对 $HOME 路径写入 .ssh/authorized_keys 与 ./.ssh/authorized_keys 均须判为 L3
    for rel_write in [
        ".ssh/authorized_keys",
        "./.ssh/authorized_keys",
        ".aws/credentials",
    ] {
        assert_eq!(
            write_cap
                .assess(
                    &ctx,
                    &json!({"path": rel_write, "content": "ssh-ed25519 AAAA"})
                )
                .await
                .level(),
            RiskLevel::L3,
            "{rel_write} 写入必须判 L3"
        );
    }

    // 相对路径与凭据材料读取均须至少 L1 SensitiveRead
    for sens_read in [
        ".ssh/config",
        ".env.production",
        ".ssh/id_ecdsa",
        ".ssh/id_dsa",
        "/proc/self/environ",
        ".pgpass",
        ".netrc",
        ".git-credentials",
        ".aws/credentials",
        ".kube/config",
        ".docker/config.json",
    ] {
        let a = read_cap.assess(&ctx, &json!({"path": sens_read})).await;
        assert_eq!(a.level(), RiskLevel::L1, "{sens_read} 读取应判 L1");
        assert!(
            a.reasons()
                .iter()
                .any(|r| r.code() == RiskCode::SensitiveRead)
        );
    }

    assert_eq!(
        list_cap
            .assess(&ctx, &json!({"path": ".ssh"}))
            .await
            .level(),
        RiskLevel::L1
    );
}

#[tokio::test]
async fn regression_db_query_newline_limit_top_level_limit_rejection_and_rows_affected_mismatch() {
    let summary = summary_of(
        "pg-test",
        ConnectionKind::Postgres,
        Environment::Test,
        "127.0.0.1:5432",
    );
    let conn_ref = summary.connection_ref;
    let db = Arc::new(StubDbBackend::new(summary));
    let cap = DbQueryCapability::new(
        Arc::clone(&db) as Arc<dyn DbBackend>,
        test_assessors().sql,
        DbQueryConfig::default().with_writes_enabled(true),
    );
    let ctx = make_ctx(
        human_principal(),
        Some(conn_ref),
        Environment::Test,
        Duration::from_secs(10),
    );

    // 1. 含顶层 LIMIT / OFFSET 的 UPDATE / DELETE 与前导括号均拒生成自动回滚 SQL
    for ineligible in [
        "DELETE FROM users WHERE id >= 1 LIMIT 1",
        "UPDATE users SET name = 'x' WHERE id >= 1 LIMIT 1",
        "DELETE FROM users WHERE id >= 1 ORDER BY id LIMIT 1 OFFSET 0",
        "(DELETE FROM users WHERE id = 1)",
    ] {
        assert!(
            matches!(
                analyze_single_table_dml(DbEngine::Mysql, ineligible),
                SingleTableDml::Ineligible { .. }
            ),
            "{ineligible} 必须判为 Ineligible"
        );
    }

    // 2. WHERE 尾部含单行注释 `-- comment` 时，预览与写前快照 SQL 必须换行前置 `\nLIMIT`
    let commented_sql = json!({"sql": "UPDATE users SET name = 'x' WHERE id = 1 -- trailing"});
    let _ = cap.preview_detailed(&ctx, &commented_sql).await;
    {
        let sqls = db.readonly_sqls.lock().unwrap();
        assert!(
            sqls.iter().any(|s| s.contains("\nLIMIT ")),
            "主键锚定查询必须以换行前置 LIMIT：{sqls:?}"
        );
    }
    db.readonly_sqls.lock().unwrap().clear();

    // 3. DELETE 实际 rows_affected == 0（并发已被删）→ 返回空草稿绝不误复活
    *db.readonly_rows.lock().unwrap() = Some(vec![
        vec![json!(1), json!("alice")],
        vec![json!(2), json!("bob")],
    ]);
    *db.write_rows_affected.lock().unwrap() = 0;
    let zero_out = cap
        .execute(
            &ctx,
            json!({"sql": "DELETE FROM users WHERE id IN (1, 2) -- clean"}),
        )
        .await
        .unwrap();
    let OutputBody::Json { value: zv } = zero_out.body else {
        panic!("expected json");
    };
    assert_eq!(zv["rollback_draft"]["available"], true);
    assert!(
        zv["rollback_draft"]["statements"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        db.readonly_sqls
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.contains("\nLIMIT ")),
        "写前快照查询必须以换行前置 LIMIT"
    );

    // 4. 写前快照 2 行但实际 rows_affected == 1（并发失配）→ 拒绝盲目生成回滚草稿
    *db.write_rows_affected.lock().unwrap() = 1;
    let mismatch_out = cap
        .execute(&ctx, json!({"sql": "DELETE FROM users WHERE id IN (1, 2)"}))
        .await
        .unwrap();
    let OutputBody::Json { value: mv } = mismatch_out.body else {
        panic!("expected json");
    };
    assert_eq!(mv["rollback_draft"]["available"], false);
    assert!(
        mv["rollback_draft"]["message"]
            .as_str()
            .unwrap()
            .contains(ROLLBACK_UNAVAILABLE_PREFIX)
    );
    assert!(
        mv["rollback_draft"]["statements"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn regression_db_edit_rows_skips_zero_affected_delete_to_avoid_resurrection() {
    let summary = summary_of(
        "pg-test",
        ConnectionKind::Postgres,
        Environment::Test,
        "127.0.0.1:5432",
    );
    let conn_ref = summary.connection_ref;
    let db = Arc::new(StubDbBackend::new(summary));
    // 写前快照命中 id=1，但真正 DELETE 时返回 rows_affected = 0（并发已被其他事务删除）
    *db.write_rows_affected.lock().unwrap() = 0;

    let caps = mvp_capabilities_with_backends(
        Arc::clone(&db) as Arc<dyn DbBackend>,
        Arc::new(StubRedisBackend::new(summary_of(
            "r",
            ConnectionKind::Redis,
            Environment::Test,
            "127.0.0.1:6379",
        ))),
        Arc::new(StubSshBackend::new(
            summary_of("s", ConnectionKind::Ssh, Environment::Test, "127.0.0.1:22"),
            "ops",
        )),
        test_assessors(),
        MvpCapabilitiesConfig::default(),
    );
    let edit_cap = caps
        .iter()
        .find(|c| c.spec().id.as_str() == CAP_DB_EDIT_ROWS)
        .unwrap();
    let ctx = make_ctx(
        human_principal(),
        Some(conn_ref),
        Environment::Test,
        Duration::from_secs(10),
    );

    let out = edit_cap
        .execute(
            &ctx,
            json!({
                "table": "users",
                "edits": [{"op": "delete", "primary_key": {"id": 1}}]
            }),
        )
        .await
        .unwrap();
    assert_eq!(out.rows_affected, Some(0));
    let OutputBody::Json { value } = out.body else {
        panic!("expected json");
    };
    assert_eq!(value["rollback_draft"]["available"], true);
    assert!(
        value["rollback_draft"]["statements"]
            .as_array()
            .unwrap()
            .is_empty(),
        "并发已删行（rows_affected == 0）绝不可生成 INSERT 复活草稿"
    );
}
