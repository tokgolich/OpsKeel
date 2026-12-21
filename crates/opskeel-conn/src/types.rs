//! 数据库连接层统一公共数据类型（不含任何明文凭据）。

use std::fmt;
use std::time::Duration;

use opskeel_core::{OutputBody, Value};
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
