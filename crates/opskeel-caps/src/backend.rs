//! 三域连接执行后端抽象（[`DbBackend`]、[`RedisBackend`]、[`SshBackend`]）与 `opskeel-conn` 标准实现。
//!
//! 职责：
//! - 生产路径直接注入 `Arc<DbConnectionManager>`、`Arc<RedisConnectionManager>` 与 `Arc<SshConnectionManager>`；
//! - 单元测试与离线集成验证可注入可控测试后端，彻底覆盖三引擎方言、超时、错误清洗、脱敏与协议边界；
//! - 严禁在本模块任何 trait 中暴露明文凭据或底层驱动连接句柄（契约 §2、§11）。

use std::time::Duration;

use async_trait::async_trait;
use opskeel_conn::{
    ConnError, ConnectionKind, ConnectionSummary, DbConnectionManager, DbEngine, DbExportBatch,
    DbExportRequest, DbExportStream, DmlPreviewRequest, DmlPreviewResult, ExplainPlan,
    PkRowSnapshot, PkSnapshotRequest, QueryResult, RedisCommandResult, RedisConnectionManager,
    RedisDiagnosticsRequest, RedisDiagnosticsResult, RedisGetRequest, RedisGetResult,
    RedisScanRequest, RedisScanResult, SchemaFilter, SchemaSnapshot, SftpListResult,
    SftpReadResult, SftpWriteResult, SshConnectionManager, SshExecResult, SshTailLogRequest,
    SshTailLogResult, WriteResult,
};
use opskeel_core::ConnectionRef;

/// 数据库只读流式导出读取器抽象（封装 [`DbExportStream`]，便于生产真流式消费与离线测试注入）。
#[async_trait]
pub trait ExportBatchReader: Send {
    /// 返回目标数据库引擎。
    fn engine(&self) -> DbEngine;

    /// 拉取下一批次结果；返回 `None` 表示导出流结束。
    async fn next_batch(&mut self) -> Option<Result<DbExportBatch, ConnError>>;

    /// 主动取消底层流式读取并释放数据库连接。
    fn cancel(&self);
}

#[async_trait]
impl ExportBatchReader for DbExportStream {
    fn engine(&self) -> DbEngine {
        DbExportStream::engine(self)
    }

    async fn next_batch(&mut self) -> Option<Result<DbExportBatch, ConnError>> {
        DbExportStream::next_batch(self).await
    }

    fn cancel(&self) {
        DbExportStream::cancel(self);
    }
}

/// 数据库能力依赖的连接后端抽象（涵盖只读、受控写、非生产事务试跑、主键快照与流式导出，绝不含凭据）。
#[async_trait]
pub trait DbBackend: Send + Sync {
    /// 列出全部已配置连接的安全摘要（不含凭据）。
    async fn list_connections(&self) -> Result<Vec<ConnectionSummary>, ConnError>;

    /// 仅列出关系型数据库连接（SQLite / MySQL / PostgreSQL）的安全摘要。
    async fn list_db_connections(&self) -> Result<Vec<ConnectionSummary>, ConnError>;

    /// 解析指定连接对应的关系型数据库引擎（供 SQL 风险分析与方言词法扫描使用）。
    async fn connection_engine(&self, conn_ref: ConnectionRef) -> Result<DbEngine, ConnError>;

    /// 在只读保护下执行单条 SQL 查询。
    async fn query_readonly(
        &self,
        conn_ref: ConnectionRef,
        sql: &str,
        timeout: Option<Duration>,
        max_rows: Option<usize>,
    ) -> Result<QueryResult, ConnError>;

    /// 在只读保护下执行 `EXPLAIN`（强制超时 ≤ 5 秒，严禁 `EXPLAIN ANALYZE`）。
    async fn explain_readonly(
        &self,
        conn_ref: ConnectionRef,
        sql: &str,
        timeout: Option<Duration>,
    ) -> Result<ExplainPlan, ConnError>;

    /// 探测数据库结构元数据（库/Schema、表/视图、列、主键与索引）。
    async fn inspect_schema(
        &self,
        conn_ref: ConnectionRef,
        filter: Option<&SchemaFilter>,
    ) -> Result<SchemaSnapshot, ConnError>;

    /// 获取单个连接的安全摘要（不含凭据）；默认从 `list_connections` 检索。
    async fn get_connection_summary(
        &self,
        conn_ref: ConnectionRef,
    ) -> Result<ConnectionSummary, ConnError> {
        let all = self.list_connections().await?;
        all.into_iter()
            .find(|s| s.connection_ref == conn_ref)
            .ok_or(ConnError::ConnectionNotFound { id: conn_ref.id })
    }

    /// 在受控可写连接池上执行单条写 SQL 语句，返回受影响行数与耗时。
    async fn execute_write(
        &self,
        _conn_ref: ConnectionRef,
        _sql: &str,
        _timeout: Option<Duration>,
    ) -> Result<WriteResult, ConnError> {
        Err(ConnError::InvalidConfig {
            detail: "当前数据库后端未启用写执行原语".into(),
        })
    }

    /// 非生产环境下在独立事务内试跑单条 DML 抽样前后行差异并强制 `ROLLBACK`（超时 ≤ 5 秒）。
    async fn preview_dml_in_tx(
        &self,
        _conn_ref: ConnectionRef,
        _request: &DmlPreviewRequest,
    ) -> Result<DmlPreviewResult, ConnError> {
        Err(ConnError::PreviewUnavailable {
            detail: "当前数据库后端未启用事务试跑 DML 预览".into(),
        })
    }

    /// 单表主键有界行快照读取（运行于只读连接池，供生成带并发值校验条件的回滚 SQL 草稿）。
    async fn snapshot_rows_by_pk(
        &self,
        _conn_ref: ConnectionRef,
        _request: &PkSnapshotRequest,
    ) -> Result<PkRowSnapshot, ConnError> {
        Err(ConnError::InvalidConfig {
            detail: "当前数据库后端未启用主键行快照原语".into(),
        })
    }

    /// 在只读连接池上启动流式分批导出读取流（有界批处理防 OOM）。
    async fn export_query_stream(
        &self,
        _conn_ref: ConnectionRef,
        _request: &DbExportRequest,
    ) -> Result<Box<dyn ExportBatchReader>, ConnError> {
        Err(ConnError::InvalidConfig {
            detail: "当前数据库后端未启用流式导出原语".into(),
        })
    }
}

#[async_trait]
impl DbBackend for DbConnectionManager {
    async fn list_connections(&self) -> Result<Vec<ConnectionSummary>, ConnError> {
        DbConnectionManager::list_connections(self).await
    }

    async fn list_db_connections(&self) -> Result<Vec<ConnectionSummary>, ConnError> {
        DbConnectionManager::list_db_connections(self).await
    }

    async fn connection_engine(&self, conn_ref: ConnectionRef) -> Result<DbEngine, ConnError> {
        DbConnectionManager::connection_engine(self, conn_ref).await
    }

    async fn query_readonly(
        &self,
        conn_ref: ConnectionRef,
        sql: &str,
        timeout: Option<Duration>,
        max_rows: Option<usize>,
    ) -> Result<QueryResult, ConnError> {
        DbConnectionManager::query_readonly(self, conn_ref, sql, timeout, max_rows).await
    }

    async fn explain_readonly(
        &self,
        conn_ref: ConnectionRef,
        sql: &str,
        timeout: Option<Duration>,
    ) -> Result<ExplainPlan, ConnError> {
        DbConnectionManager::explain_readonly(self, conn_ref, sql, timeout).await
    }

    async fn inspect_schema(
        &self,
        conn_ref: ConnectionRef,
        filter: Option<&SchemaFilter>,
    ) -> Result<SchemaSnapshot, ConnError> {
        DbConnectionManager::inspect_schema(self, conn_ref, filter).await
    }

    async fn get_connection_summary(
        &self,
        conn_ref: ConnectionRef,
    ) -> Result<ConnectionSummary, ConnError> {
        DbConnectionManager::get_connection_summary(self, conn_ref).await
    }

    async fn execute_write(
        &self,
        conn_ref: ConnectionRef,
        sql: &str,
        timeout: Option<Duration>,
    ) -> Result<WriteResult, ConnError> {
        DbConnectionManager::execute_write(self, conn_ref, sql, timeout).await
    }

    async fn preview_dml_in_tx(
        &self,
        conn_ref: ConnectionRef,
        request: &DmlPreviewRequest,
    ) -> Result<DmlPreviewResult, ConnError> {
        DbConnectionManager::preview_dml_in_tx(self, conn_ref, request).await
    }

    async fn snapshot_rows_by_pk(
        &self,
        conn_ref: ConnectionRef,
        request: &PkSnapshotRequest,
    ) -> Result<PkRowSnapshot, ConnError> {
        DbConnectionManager::snapshot_rows_by_pk(self, conn_ref, request).await
    }

    async fn export_query_stream(
        &self,
        conn_ref: ConnectionRef,
        request: &DbExportRequest,
    ) -> Result<Box<dyn ExportBatchReader>, ConnError> {
        let stream = DbConnectionManager::export_query_stream(self, conn_ref, request).await?;
        Ok(Box::new(stream))
    }
}

/// Redis 能力依赖的连接后端抽象（绝不含凭据）。
#[async_trait]
pub trait RedisBackend: Send + Sync {
    /// 获取单个连接的安全摘要，并由调用方确认目标类型为 [`ConnectionKind::Redis`]。
    async fn get_connection_summary(
        &self,
        conn_ref: ConnectionRef,
    ) -> Result<ConnectionSummary, ConnError>;

    /// 强制有界分批 `SCAN` 扫描匹配键（绝不下发阻塞 `KEYS`）。
    async fn redis_scan(
        &self,
        conn_ref: ConnectionRef,
        request: &RedisScanRequest,
    ) -> Result<RedisScanResult, ConnError>;

    /// 按键类型安全读取单个 Redis Key 并应用值解码模式。
    async fn redis_get(
        &self,
        conn_ref: ConnectionRef,
        request: &RedisGetRequest,
    ) -> Result<RedisGetResult, ConnError>;

    /// 执行受控 Redis 命令并返回结构化 JSON 结果。
    async fn redis_command(
        &self,
        conn_ref: ConnectionRef,
        args: &[String],
        timeout: Option<Duration>,
    ) -> Result<RedisCommandResult, ConnError>;

    /// 执行只读慢查日志（`SLOWLOG GET`）与有界抽样大 Key 诊断。
    async fn redis_diagnostics(
        &self,
        conn_ref: ConnectionRef,
        request: &RedisDiagnosticsRequest,
    ) -> Result<RedisDiagnosticsResult, ConnError>;
}

#[async_trait]
impl RedisBackend for RedisConnectionManager {
    async fn get_connection_summary(
        &self,
        conn_ref: ConnectionRef,
    ) -> Result<ConnectionSummary, ConnError> {
        RedisConnectionManager::get_connection_summary(self, conn_ref).await
    }

    async fn redis_scan(
        &self,
        conn_ref: ConnectionRef,
        request: &RedisScanRequest,
    ) -> Result<RedisScanResult, ConnError> {
        RedisConnectionManager::redis_scan(self, conn_ref, request).await
    }

    async fn redis_get(
        &self,
        conn_ref: ConnectionRef,
        request: &RedisGetRequest,
    ) -> Result<RedisGetResult, ConnError> {
        RedisConnectionManager::redis_get(self, conn_ref, request).await
    }

    async fn redis_command(
        &self,
        conn_ref: ConnectionRef,
        args: &[String],
        timeout: Option<Duration>,
    ) -> Result<RedisCommandResult, ConnError> {
        RedisConnectionManager::redis_command(self, conn_ref, args, timeout).await
    }

    async fn redis_diagnostics(
        &self,
        conn_ref: ConnectionRef,
        request: &RedisDiagnosticsRequest,
    ) -> Result<RedisDiagnosticsResult, ConnError> {
        RedisConnectionManager::redis_diagnostics(self, conn_ref, request).await
    }
}

/// SSH 目标连接的非敏感展示信息（供 `ssh.exec` 审批预览展示主机与登录用户，绝不含凭据）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshTargetInfo {
    /// 目标主机地址或连接标识（如 `10.0.0.12:22` 或连接名）。
    pub host: String,
    /// 远端登录用户名（若摘要未提供则使用安全占位标识）。
    pub user: String,
    /// 连接名称。
    pub connection_name: String,
}

impl SshTargetInfo {
    /// 从安全连接摘要推导非敏感主机与用户展示信息。
    pub fn from_summary(summary: &ConnectionSummary) -> Self {
        let hint = summary
            .target_hint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let (user, host) = match hint {
            Some(h) => {
                if let Some((u, rest)) = h.split_once('@') {
                    let u = u.trim();
                    let rest = rest.trim();
                    (
                        if u.is_empty() {
                            "(连接配置用户)".to_owned()
                        } else {
                            u.to_owned()
                        },
                        if rest.is_empty() {
                            summary.name.clone()
                        } else {
                            rest.to_owned()
                        },
                    )
                } else {
                    ("(连接配置用户)".to_owned(), h.to_owned())
                }
            }
            None => ("(连接配置用户)".to_owned(), summary.name.clone()),
        };
        Self {
            host,
            user,
            connection_name: summary.name.clone(),
        }
    }
}

/// SSH 与 SFTP 能力依赖的连接后端抽象（绝不含凭据）。
#[async_trait]
pub trait SshBackend: Send + Sync {
    /// 获取单个连接的安全摘要，用于校验目标类型为 [`ConnectionKind::Ssh`]。
    async fn get_connection_summary(
        &self,
        conn_ref: ConnectionRef,
    ) -> Result<ConnectionSummary, ConnError>;

    /// 解析目标主机与用户名供 `ssh.exec` 预览展示（绝不触发网络执行或泄露凭据）。
    async fn target_info(&self, conn_ref: ConnectionRef) -> Result<SshTargetInfo, ConnError> {
        let summary = self.get_connection_summary(conn_ref).await?;
        if summary.kind != ConnectionKind::Ssh {
            return Err(ConnError::UnsupportedKind {
                connection_id: conn_ref.id,
                kind: summary.kind,
                expected: "ssh",
            });
        }
        Ok(SshTargetInfo::from_summary(&summary))
    }

    /// 执行离散远端 Shell 命令（受超时与输出字节上限双重约束）。
    async fn ssh_exec(
        &self,
        conn_ref: ConnectionRef,
        command: &str,
        timeout: Option<Duration>,
        max_bytes: Option<usize>,
    ) -> Result<SshExecResult, ConnError>;

    /// 安全读取远端单机日志尾部（可选固定子串 `grep` 过滤）。
    async fn ssh_tail_log(
        &self,
        conn_ref: ConnectionRef,
        request: &SshTailLogRequest,
    ) -> Result<SshTailLogResult, ConnError>;

    /// 通过 SFTP 列出远端目录内容。
    async fn sftp_list(
        &self,
        conn_ref: ConnectionRef,
        path: &str,
        timeout: Option<Duration>,
    ) -> Result<SftpListResult, ConnError>;

    /// 通过 SFTP 有界读取远端文件内容（防大文件 OOM）。
    async fn sftp_read(
        &self,
        conn_ref: ConnectionRef,
        path: &str,
        max_bytes: Option<usize>,
        timeout: Option<Duration>,
    ) -> Result<SftpReadResult, ConnError>;

    /// 通过 SFTP 写入远端文件。
    async fn sftp_write(
        &self,
        conn_ref: ConnectionRef,
        path: &str,
        content: &[u8],
        timeout: Option<Duration>,
    ) -> Result<SftpWriteResult, ConnError>;
}

#[async_trait]
impl SshBackend for SshConnectionManager {
    async fn get_connection_summary(
        &self,
        conn_ref: ConnectionRef,
    ) -> Result<ConnectionSummary, ConnError> {
        SshConnectionManager::get_connection_summary(self, conn_ref).await
    }

    async fn ssh_exec(
        &self,
        conn_ref: ConnectionRef,
        command: &str,
        timeout: Option<Duration>,
        max_bytes: Option<usize>,
    ) -> Result<SshExecResult, ConnError> {
        let opts = self.default_connect_options();
        SshConnectionManager::ssh_exec_with_options(
            self, conn_ref, command, timeout, max_bytes, &opts,
        )
        .await
    }

    async fn ssh_tail_log(
        &self,
        conn_ref: ConnectionRef,
        request: &SshTailLogRequest,
    ) -> Result<SshTailLogResult, ConnError> {
        SshConnectionManager::ssh_tail_log(self, conn_ref, request).await
    }

    async fn sftp_list(
        &self,
        conn_ref: ConnectionRef,
        path: &str,
        timeout: Option<Duration>,
    ) -> Result<SftpListResult, ConnError> {
        SshConnectionManager::sftp_list(self, conn_ref, path, timeout).await
    }

    async fn sftp_read(
        &self,
        conn_ref: ConnectionRef,
        path: &str,
        max_bytes: Option<usize>,
        timeout: Option<Duration>,
    ) -> Result<SftpReadResult, ConnError> {
        SshConnectionManager::sftp_read(self, conn_ref, path, max_bytes, timeout).await
    }

    async fn sftp_write(
        &self,
        conn_ref: ConnectionRef,
        path: &str,
        content: &[u8],
        timeout: Option<Duration>,
    ) -> Result<SftpWriteResult, ConnError> {
        SshConnectionManager::sftp_write(self, conn_ref, path, content, timeout).await
    }
}
