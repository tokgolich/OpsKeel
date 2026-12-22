//! 数据库连接层统一公共数据类型（不含任何明文凭据）。

use std::fmt;
use std::time::Duration;

use opskeel_core::{OutputBody, Preview, PreviewDetail, Value};
use opskeel_vault::ConnectionKind;
use serde::{Deserialize, Serialize};

/// 关系型数据库引擎类型（当前支持 SQLite / MySQL / PostgreSQL）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DbEngine {
    /// 本地 SQLite 文件。
    Sqlite,
    /// MySQL / MariaDB。
    Mysql,
    /// PostgreSQL。
    Postgres,
}

impl DbEngine {
    /// 规范名称。
    pub fn as_str(self) -> &'static str {
        match self {
            DbEngine::Sqlite => "sqlite",
            DbEngine::Mysql => "mysql",
            DbEngine::Postgres => "postgres",
        }
    }

    /// 从 [`ConnectionKind`] 尝试转换为关系型数据库引擎。
    pub fn from_connection_kind(kind: ConnectionKind) -> Option<Self> {
        match kind {
            ConnectionKind::Sqlite => Some(DbEngine::Sqlite),
            ConnectionKind::Mysql => Some(DbEngine::Mysql),
            ConnectionKind::Postgres => Some(DbEngine::Postgres),
            ConnectionKind::Redis | ConnectionKind::Ssh => None,
        }
    }
}

impl fmt::Display for DbEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 只读连接池与查询默认配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbPoolConfig {
    /// 单连接池最大连接数（默认 4）。
    pub max_connections: u32,
    /// 建连与获取连接超时（默认 10 秒）。
    pub connect_timeout: Duration,
    /// 空闲连接回收时间（默认 5 分钟）。
    pub idle_timeout: Duration,
    /// `query_readonly` 默认超时（默认 30 秒）。
    pub default_query_timeout: Duration,
    /// `explain_readonly` 默认超时（默认 5 秒，强制不超过 5 秒，ADR-001 §2.3）。
    pub default_explain_timeout: Duration,
    /// `inspect_schema` 默认超时（默认 15 秒）。
    pub default_schema_timeout: Duration,
    /// `query_readonly` 默认最大返回行数（默认 500，契约 §6.4）。
    pub default_max_rows: usize,
    /// 单次查询允许的最大行数硬上限（默认 10_000，防止 OOM）。
    pub hard_max_rows: usize,
}

/// `explain_readonly` 的硬超时上限（5 秒，依据 ADR-001 §2.3）。
pub const MAX_EXPLAIN_TIMEOUT: Duration = Duration::from_secs(5);

impl Default for DbPoolConfig {
    fn default() -> Self {
        Self {
            max_connections: 4,
            connect_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(300),
            default_query_timeout: Duration::from_secs(30),
            default_explain_timeout: MAX_EXPLAIN_TIMEOUT,
            default_schema_timeout: Duration::from_secs(15),
            default_max_rows: 500,
            hard_max_rows: 10_000,
        }
    }
}

/// 查询结果列元数据。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryColumn {
    /// 列名。
    pub name: String,
    /// 引擎声明的列类型名（如 `INTEGER`、`VARCHAR`、`INT8`）。
    pub type_name: String,
}

/// `query_readonly` 返回的结构化查询结果。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueryResult {
    /// 执行该查询的数据库引擎。
    pub engine: DbEngine,
    /// 列元数据列表。
    pub columns: Vec<QueryColumn>,
    /// 行数据（与 `columns` 按列序一一对应）。
    pub rows: Vec<Vec<Value>>,
    /// 实际返回的行数（等于 `rows.len()`）。
    pub row_count: usize,
    /// 是否触发了 `max_rows` 截断上限。
    pub truncated: bool,
    /// 本次生效的行数上限。
    pub max_rows: usize,
    /// 端到端执行耗时（毫秒）。
    pub duration_ms: u64,
}

impl QueryResult {
    /// 转换为 `opskeel-core` 的表格输出 [`OutputBody::Table`]（供 `opskeel-caps` 直接组装 `Output`）。
    pub fn into_output_body(self) -> OutputBody {
        OutputBody::Table {
            columns: self.columns.into_iter().map(|c| c.name).collect(),
            rows: self.rows,
            truncated: self.truncated,
        }
    }
}

/// 执行计划格式类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplainFormat {
    /// 表格行形态（例如 SQLite `EXPLAIN QUERY PLAN` 或 MySQL 传统 `EXPLAIN`）。
    Table,
    /// JSON 文档形态（例如 PostgreSQL `EXPLAIN (FORMAT JSON)`、MySQL `EXPLAIN FORMAT=JSON`）。
    Json,
    /// 纯文本形态。
    Text,
}

/// `explain_readonly` 返回的执行计划与可选影响行数估算。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExplainPlan {
    /// 目标数据库引擎。
    pub engine: DbEngine,
    /// 实际下发给数据库的只读 EXPLAIN SQL。
    pub explain_sql: String,
    /// 执行计划格式。
    pub format: ExplainFormat,
    /// 执行计划原始列元数据。
    pub columns: Vec<QueryColumn>,
    /// 执行计划原始行数据。
    pub rows: Vec<Vec<Value>>,
    /// 便于展示与日志预览的格式化文本。
    pub raw_text: String,
    /// 解析出的可选估算行数（SQLite 通常为 `None`，MySQL/PG 尽最大努力提取）。
    pub estimated_rows: Option<u64>,
    /// 执行耗时（毫秒）。
    pub duration_ms: u64,
}

/// `inspect_schema` 过滤条件。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaFilter {
    /// 可选数据库/Schema 名称（SQLite 默认 `main`；MySQL 默认连接配置的 `database` 或排除系统库；PG 对应 schema 名）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    /// 可选表名过滤（支持 `*`/`%` 通配符；不含通配符时按大小写不敏感子串匹配）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_pattern: Option<String>,
    /// 是否包含视图（默认 `true`）。
    #[serde(default = "default_true")]
    pub include_views: bool,
    /// 是否包含系统库 / 系统 Schema（默认 `false`）。
    #[serde(default)]
    pub include_system_schemas: bool,
}

fn default_true() -> bool {
    true
}

impl Default for SchemaFilter {
    fn default() -> Self {
        Self {
            database: None,
            table_pattern: None,
            include_views: true,
            include_system_schemas: false,
        }
    }
}

/// 数据库表对象种类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TableKind {
    /// 普通表。
    Table,
    /// 视图。
    View,
}

/// `inspect_schema` 返回的完整结构快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaSnapshot {
    /// 目标数据库引擎。
    pub engine: DbEngine,
    /// 命中的库/Schema 列表。
    pub databases: Vec<DatabaseSchema>,
    /// 探测耗时（毫秒）。
    pub duration_ms: u64,
}

/// 单个数据库或 Schema 下的全部表结构。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseSchema {
    /// 库名或 Schema 名。
    pub name: String,
    /// 表与视图定义列表。
    pub tables: Vec<TableSchema>,
}

/// 单张表（或视图）的列、主键与索引元数据。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSchema {
    /// 表名。
    pub name: String,
    /// 表或视图类型。
    pub kind: TableKind,
    /// 按字段顺序排列的列定义。
    pub columns: Vec<ColumnSchema>,
    /// 按主键序号排列的主键列名列表（无主键时为空）。
    pub primary_key: Vec<String>,
    /// 该表上的全部索引定义。
    pub indexes: Vec<IndexSchema>,
}

/// 单列元数据。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnSchema {
    /// 列名。
    pub name: String,
    /// 引擎数据类型字符串（如 `INTEGER`、`varchar(64)`、`timestamp with time zone`）。
    pub data_type: String,
    /// 是否允许为 `NULL`。
    pub nullable: bool,
    /// 列默认值表达式（若存在）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_value: Option<String>,
    /// 是否属于主键。
    pub is_primary_key: bool,
    /// 列位置（从 1 开始）。
    pub ordinal_position: u32,
}

/// 索引元数据。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexSchema {
    /// 索引名称。
    pub name: String,
    /// 按索引内顺序排列的列名列表。
    pub columns: Vec<String>,
    /// 是否唯一索引。
    pub unique: bool,
    /// 是否为主键索引。
    pub is_primary: bool,
}

/// 事务试跑 DML 预览的硬超时上限（5 秒，依据 ADR-001 §2.3）。
pub const MAX_PREVIEW_TIMEOUT: Duration = Duration::from_secs(5);

/// DML 事务试跑预览的默认抽样行数上限。
pub const DEFAULT_PREVIEW_SAMPLE_LIMIT: usize = 20;

/// DML 事务试跑预览的抽样行数硬上限。
pub const HARD_MAX_PREVIEW_SAMPLE_LIMIT: usize = 100;

/// 单表主键行快照读取默认行数上限（供上层生成回滚 SQL 草稿）。
pub const DEFAULT_PK_SNAPSHOT_MAX_ROWS: usize = 200;

/// 单表主键行快照读取硬行数上限。
pub const HARD_MAX_PK_SNAPSHOT_ROWS: usize = 1_000;

/// 流式分批导出默认单批行数。
pub const DEFAULT_EXPORT_BATCH_SIZE: usize = 500;

/// 流式分批导出单批行数硬上限。
pub const HARD_MAX_EXPORT_BATCH_SIZE: usize = 5_000;

/// 流式分批导出默认总行数硬上限。
pub const DEFAULT_EXPORT_MAX_ROWS: usize = 100_000;

/// 数据库/Redis 连接目标端点覆写（专用于 DB-over-SSH / Redis-over-SSH 本地环回转发隧道）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbEndpointOverride {
    /// 覆写后的连接主机（通常为 `"127.0.0.1"`）。
    pub host: String,
    /// 覆写后的连接端口（本地隧道监听端口）。
    pub port: u16,
}

impl DbEndpointOverride {
    /// 构造指向本机 `127.0.0.1:<port>` 转发隧道的端点覆写。
    pub fn loopback(port: u16) -> Self {
        Self {
            host: "127.0.0.1".into(),
            port,
        }
    }
}

/// 受控数据库写执行结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteResult {
    /// 目标数据库引擎。
    pub engine: DbEngine,
    /// 受影响行数。
    pub rows_affected: u64,
    /// 端到端执行耗时（毫秒）。
    pub duration_ms: u64,
}

/// 非生产 DML 事务试跑抽样预览请求（ADR-001 §2.3、ADR-002 §2.1）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmlPreviewRequest {
    /// 待试跑的单条 DML SQL（仅允许 `INSERT` / `UPDATE` / `DELETE` / `REPLACE` / `MERGE`）。
    pub sql: String,
    /// 可选的前后差异抽样 `SELECT` 语句；未提供时对单表 `UPDATE` / `DELETE` 自动构造有界抽样查询。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_select_sql: Option<String>,
    /// 抽样行数上限（默认 20，硬上限 100）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_limit: Option<usize>,
    /// 试跑超时（默认 5 秒，强制不超过 5 秒）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<Duration>,
}

impl DmlPreviewRequest {
    /// 以默认抽样上限与 5 秒超时构造预览请求。
    pub fn new(sql: impl Into<String>) -> Self {
        Self {
            sql: sql.into(),
            sample_select_sql: None,
            sample_limit: None,
            timeout: None,
        }
    }
}

/// 非生产 DML 事务试跑抽样预览结果。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DmlPreviewResult {
    /// 目标数据库引擎。
    pub engine: DbEngine,
    /// 试跑得到的受影响行数。
    pub rows_affected: u64,
    /// 抽样列元数据。
    pub columns: Vec<QueryColumn>,
    /// 修改前抽样行。
    pub before: Vec<Vec<Value>>,
    /// 修改后抽样行。
    pub after: Vec<Vec<Value>>,
    /// 抽样是否因 `sample_limit` 截断。
    pub sample_truncated: bool,
    /// 是否已确认回滚（始终为 `true`；回滚失败时会直接报错并销毁连接）。
    pub rolled_back: bool,
    /// 是否通过已开事务内的 `SAVEPOINT` / `ROLLBACK TO SAVEPOINT` 完成（绝不整事务回滚）。
    pub used_savepoint: bool,
    /// 执行耗时（毫秒）。
    pub duration_ms: u64,
}

impl DmlPreviewResult {
    /// 转换为 `opskeel-core` 审批预览对象 [`Preview`]（[`PreviewDetail::RowSample`]）。
    pub fn into_preview(self) -> Preview {
        let mode_note = if self.used_savepoint {
            "（事务会话内 SAVEPOINT 试跑并已回滚至保存点）"
        } else {
            "（独立事务内试跑并已强制回滚）"
        };
        Preview {
            summary: format!("预计影响 {} 行{mode_note}", self.rows_affected),
            affected: Some(self.rows_affected),
            detail: PreviewDetail::RowSample {
                columns: self.columns.into_iter().map(|c| c.name).collect(),
                before: self.before,
                after: self.after,
            },
        }
    }
}

/// 有状态 SQL 会话（`DbSessionHandle`）打开模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DbSessionMode {
    /// 只读会话（使用只读连接池，禁止写操作）。
    ReadOnly,
    /// 受控读写会话（仅限经上层策略放行后由人工打开）。
    ReadWrite,
}

/// 单表主键有界行快照读取请求（供上层生成带并发值校验的回滚 SQL 草稿，ADR-001 §2.3）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PkSnapshotRequest {
    /// 可选库/Schema 名（SQLite 默认 `main`，MySQL/PG 默认当前库/Schema）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    /// 目标单表名称。
    pub table: String,
    /// 主键列名（支持单列或复合主键；须与表实际主键一致，无主键表一律拒绝）。
    pub primary_key_columns: Vec<String>,
    /// 待快照的主键值元组列表（每项长度须与 `primary_key_columns` 一致）。
    pub key_values: Vec<Vec<Value>>,
    /// 可选限定返回列；为空则读取表全部列。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub columns: Option<Vec<String>>,
    /// 最大允许快照行数（默认 200，硬上限 1000）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rows: Option<usize>,
    /// 查询超时（默认 5 秒）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<Duration>,
}

/// 单表主键有界行快照结果。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PkRowSnapshot {
    /// 目标数据库引擎。
    pub engine: DbEngine,
    /// 实际解析的库/Schema 名。
    pub schema: String,
    /// 目标表名。
    pub table: String,
    /// 已校验的主键列名列表。
    pub primary_key_columns: Vec<String>,
    /// 返回的列元数据。
    pub columns: Vec<QueryColumn>,
    /// 命中的行旧值快照。
    pub rows: Vec<Vec<Value>>,
    /// 请求的主键元组数量。
    pub requested_keys: usize,
    /// 实际命中的行数。
    pub matched_rows: usize,
    /// 执行耗时（毫秒）。
    pub duration_ms: u64,
}

/// 数据库只读流式分批导出请求（供上层 `db.export` 消费与逐批脱敏）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbExportRequest {
    /// 只读单条查询 SQL。
    pub sql: String,
    /// 每批行数（默认 500，硬上限 5000）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_size: Option<usize>,
    /// 总导出行数上限（默认 100_000）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rows: Option<usize>,
    /// 整次导出超时（默认 60 秒）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<Duration>,
}

impl DbExportRequest {
    /// 以默认批次与行数上限构造只读流式导出请求。
    pub fn new(sql: impl Into<String>) -> Self {
        Self {
            sql: sql.into(),
            batch_size: None,
            max_rows: None,
            timeout: None,
        }
    }
}

/// 流式分批导出产生的单个数据批次。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DbExportBatch {
    /// 数据库引擎。
    pub engine: DbEngine,
    /// 从 0 递增的批次序号。
    pub batch_index: usize,
    /// 列元数据。
    pub columns: Vec<QueryColumn>,
    /// 本批次行数据。
    pub rows: Vec<Vec<Value>>,
    /// 截至本批次累计导出的总行数。
    pub total_rows_so_far: usize,
    /// 是否为最后一个批次。
    pub is_final: bool,
    /// 是否因命中 `max_rows` 截断上限而提前终止。
    pub truncated: bool,
}
