//! `opskeel` 命令行参数与完整子命令树定义（`clap 4.6`）。
//!
//! 覆盖全部 6 个领域子命令：
//! - `db`：`list` / `schema` / `query` / `explain` / `edit-rows` / `export` / `import`
//! - `redis`：`scan` / `get` / `command`
//! - `ssh`：`exec` / `tail-log`
//! - `sftp`：`list` / `read` / `write`
//! - `audit`：`search` / `verify` / `anchor-export` / `anchor-verify`
//! - `mcp`：`grants`（只读查看授权状态）
//!
//! 安全约束：不暴露任何修改环境标签、自报主体或读取明文凭据的命令行参数。

use std::path::PathBuf;

use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};
use opskeel_core::Uuid;
use opskeel_dispatch::AuditDecision;

/// OpsKeel（维卫）：AI 原生的开发运维工作台命令行。
///
/// 全部能力调用均以自动主体 `Principal::Cli` 经统一策略引擎、脱敏层与审计哈希链执行，
/// 不提供绕过生产只读或跳过审批的开关。
#[derive(Debug, Parser)]
#[command(name = "opskeel", version, about, long_about = None)]
pub struct Cli {
    /// 以稳定机器可读 JSON 格式输出（含 invocation_id、结果、脱敏与截断信息及结构化错误）。
    #[arg(long, global = true)]
    pub json: bool,

    /// 本地数据目录（默认读取 OPSKEEL_DATA_DIR 或平台应用数据目录，含 vault.sqlite3 / audit.sqlite3 / 可选 policy.toml）。
    #[arg(long, value_name = "DIR", global = true)]
    pub data_dir: Option<PathBuf>,

    /// 单次调用超时上限（秒，默认 30，最大 600）。
    #[arg(long, value_name = "SECS", global = true)]
    pub timeout_secs: Option<u64>,

    /// 要执行的领域命令。
    #[command(subcommand)]
    pub command: DomainCommand,
}

/// 一级领域子命令。
#[derive(Debug, Subcommand)]
pub enum DomainCommand {
    /// 关系型数据库能力（MySQL / PostgreSQL / SQLite）。
    Db {
        /// 数据库动作。
        #[command(subcommand)]
        action: Box<DbAction>,
    },
    /// Redis 能力。
    Redis {
        /// Redis 动作。
        #[command(subcommand)]
        action: RedisAction,
    },
    /// SSH 远程命令与日志读取能力。
    Ssh {
        /// SSH 动作。
        #[command(subcommand)]
        action: SshAction,
    },
    /// SFTP 远端文件浏览与读写能力。
    Sftp {
        /// SFTP 动作。
        #[command(subcommand)]
        action: SftpAction,
    },
    /// 本地审计日志检索、哈希链校验与外部锚点管理。
    Audit {
        /// 审计动作。
        #[command(subcommand)]
        action: Box<AuditAction>,
    },
    /// 外部 MCP 授权状态只读查看。
    Mcp {
        /// MCP 动作。
        #[command(subcommand)]
        action: McpAction,
    },
}

// ========================================================================= db

/// `opskeel db <action>` 子命令。
#[derive(Debug, Subcommand)]
pub enum DbAction {
    /// 列出已配置的数据库连接安全摘要（不含明文凭据）。
    List(DbListArgs),
    /// 查看目标数据库的库/Schema、表/视图、列、主键与索引结构。
    Schema(DbSchemaArgs),
    /// 在目标数据库执行 SQL（自动主体生产默认只读，无 LIMIT 的 SELECT 自动限行并脱敏）。
    Query(DbQueryArgs),
    /// 查看单条 SQL 的只读 EXPLAIN 执行计划（强制 ≤ 5 秒，禁止 EXPLAIN ANALYZE）。
    Explain(DbExplainArgs),
    /// 按主键受控编辑表格行数据（写能力，需策略放行/预览审批）。
    EditRows(DbEditRowsArgs),
    /// 导出查询或整表数据（支持 CSV / JSON / SQL 与脱敏选项）。
    Export(DbExportArgs),
    /// 受控导入 SQL / CSV / JSON 数据（写能力，需策略放行/预览审批）。
    Import(DbImportArgs),
}

/// 连接环境过滤参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum EnvFilterArg {
    /// 开发环境。
    Dev,
    /// 测试环境。
    Test,
    /// 预发环境。
    Staging,
    /// 生产环境（含按生产判定的未标注连接）。
    Prod,
    /// 仅未标注连接。
    Unknown,
}

impl EnvFilterArg {
    /// 转为能力参数使用的 snake_case 文本。
    pub const fn as_str(self) -> &'static str {
        match self {
            EnvFilterArg::Dev => "dev",
            EnvFilterArg::Test => "test",
            EnvFilterArg::Staging => "staging",
            EnvFilterArg::Prod => "prod",
            EnvFilterArg::Unknown => "unknown",
        }
    }
}

/// 连接类型过滤参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum KindFilterArg {
    /// 本地 SQLite。
    Sqlite,
    /// MySQL / MariaDB。
    Mysql,
    /// PostgreSQL。
    Postgres,
    /// Redis。
    Redis,
    /// SSH 主机。
    Ssh,
}

impl KindFilterArg {
    /// 转为能力参数使用的 snake_case 文本。
    pub const fn as_str(self) -> &'static str {
        match self {
            KindFilterArg::Sqlite => "sqlite",
            KindFilterArg::Mysql => "mysql",
            KindFilterArg::Postgres => "postgres",
            KindFilterArg::Redis => "redis",
            KindFilterArg::Ssh => "ssh",
        }
    }
}

/// `opskeel db list` 参数。
#[derive(Debug, Clone, Args)]
pub struct DbListArgs {
    /// 是否包含非关系型连接（Redis / SSH）。
    #[arg(long)]
    pub include_non_db: bool,

    /// 按环境过滤（dev / test / staging / prod / unknown）。
    #[arg(long, value_enum)]
    pub env: Option<EnvFilterArg>,

    /// 按连接类型过滤（sqlite / mysql / postgres / redis / ssh）。
    #[arg(long, value_enum)]
    pub kind: Option<KindFilterArg>,
}

/// `opskeel db schema` 参数。
#[derive(Debug, Clone, Args)]
pub struct DbSchemaArgs {
    /// 目标连接名称或 UUID。
    #[arg(long, value_name = "CONN")]
    pub conn: String,

    /// 可选指定库名或 Schema 名。
    #[arg(long)]
    pub database: Option<String>,

    /// 可选表名过滤模式（支持 `*` / `%` 通配符）。
    #[arg(long)]
    pub table_pattern: Option<String>,

    /// 排除视图（默认包含视图）。
    #[arg(long)]
    pub no_views: bool,

    /// 包含系统库 / 系统 Schema（默认排除）。
    #[arg(long)]
    pub include_system_schemas: bool,
}

/// `opskeel db query` 参数。
#[derive(Debug, Clone, Args)]
pub struct DbQueryArgs {
    /// 目标连接名称或 UUID。
    #[arg(long, value_name = "CONN")]
    pub conn: String,

    /// 待执行的 SQL 语句。
    #[arg(value_name = "SQL")]
    pub sql: String,

    /// 可选最大返回行数（必须 > 0；自动主体同时受系统上限保护）。
    #[arg(long)]
    pub max_rows: Option<usize>,

    /// 可选单次查询超时（毫秒，必须 > 0）。
    #[arg(long)]
    pub timeout_ms: Option<u64>,
}

/// `opskeel db explain` 参数。
#[derive(Debug, Clone, Args)]
pub struct DbExplainArgs {
    /// 目标连接名称或 UUID。
    #[arg(long, value_name = "CONN")]
    pub conn: String,

    /// 待分析的单条 SQL 语句。
    #[arg(value_name = "SQL")]
    pub sql: String,

    /// 可选超时上限（毫秒，必须 > 0，底层钳制 ≤ 5000 ms）。
    #[arg(long)]
    pub timeout_ms: Option<u64>,
}

/// `opskeel db edit-rows` 参数。
#[derive(Debug, Clone, Args)]
#[command(group(
    ArgGroup::new("changes_source")
        .required(true)
        .args(["changes", "changes_file"])
))]
pub struct DbEditRowsArgs {
    /// 目标连接名称或 UUID。
    #[arg(long, value_name = "CONN")]
    pub conn: String,

    /// 目标表名。
    #[arg(long)]
    pub table: String,

    /// 可选库名或 Schema 名。
    #[arg(long)]
    pub database: Option<String>,

    /// 行变更 JSON（内联字符串，如 `[{"pk":{"id":1},"set":{"status":0}}]`）。
    #[arg(long, value_name = "JSON")]
    pub changes: Option<String>,

    /// 从本地 JSON 文件读取行变更定义。
    #[arg(long, value_name = "FILE")]
    pub changes_file: Option<PathBuf>,
}

/// `db export` / `db import` 支持的数据格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DbDataFormat {
    /// CSV 格式。
    Csv,
    /// JSON 格式。
    Json,
    /// SQL 格式。
    Sql,
}

impl DbDataFormat {
    /// 转为小写格式名。
    pub const fn as_str(self) -> &'static str {
        match self {
            DbDataFormat::Csv => "csv",
            DbDataFormat::Json => "json",
            DbDataFormat::Sql => "sql",
        }
    }
}

/// `opskeel db export` 参数。
#[derive(Debug, Clone, Args)]
#[command(group(
    ArgGroup::new("export_source")
        .required(true)
        .args(["table", "sql"])
))]
pub struct DbExportArgs {
    /// 目标连接名称或 UUID。
    #[arg(long, value_name = "CONN")]
    pub conn: String,

    /// 导出目标表名（与 `--sql` 二选一）。
    #[arg(long)]
    pub table: Option<String>,

    /// 导出查询 SQL（与 `--table` 二选一）。
    #[arg(long)]
    pub sql: Option<String>,

    /// 导出格式（默认 csv）。
    #[arg(long, value_enum, default_value_t = DbDataFormat::Csv)]
    pub format: DbDataFormat,

    /// 最大导出行数。
    #[arg(long)]
    pub limit: Option<usize>,

    /// 关闭能力内置的额外导出脱敏开关（注意：CLI 为自动主体，Dispatcher 脱敏层仍强制生效）。
    #[arg(long)]
    pub no_export_redact: bool,

    /// 可选写出结果到本地文件路径（不指定则打印到标准输出）。
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,
}

/// `opskeel db import` 参数。
#[derive(Debug, Clone, Args)]
pub struct DbImportArgs {
    /// 目标连接名称或 UUID。
    #[arg(long, value_name = "CONN")]
    pub conn: String,

    /// 待导入的本地文件路径。
    #[arg(short, long, value_name = "FILE")]
    pub input: PathBuf,

    /// 导入数据格式（默认 sql）。
    #[arg(long, value_enum, default_value_t = DbDataFormat::Sql)]
    pub format: DbDataFormat,

    /// 目标表名（导入 CSV / JSON 时指定）。
    #[arg(long)]
    pub table: Option<String>,
}

// ========================================================================= redis

/// `opskeel redis <action>` 子命令。
#[derive(Debug, Subcommand)]
pub enum RedisAction {
    /// 按游标与模式安全扫描 Redis 键（强制 SCAN，绝不无界 KEYS）。
    Scan(RedisScanArgs),
    /// 读取指定 Redis 键的类型、TTL 与值（支持可选解码视图）。
    Get(RedisGetArgs),
    /// 执行 Redis 命令（按命令风险分级；写命令须策略放行/审批）。
    Command(RedisCommandArgs),
}

/// `opskeel redis scan` 参数。
#[derive(Debug, Clone, Args)]
pub struct RedisScanArgs {
    /// 目标连接名称或 UUID。
    #[arg(long, value_name = "CONN")]
    pub conn: String,

    /// 键匹配模式（默认 `*`）。
    #[arg(long, default_value = "*")]
    pub pattern: String,

    /// SCAN 起始游标（默认 `0`）。
    #[arg(long, default_value_t = 0)]
    pub cursor: u64,

    /// 单次 SCAN 数量提示上限（默认 100）。
    #[arg(long, default_value_t = 100)]
    pub count: u64,
}

/// `opskeel redis get` 参数。
#[derive(Debug, Clone, Args)]
pub struct RedisGetArgs {
    /// 目标连接名称或 UUID。
    #[arg(long, value_name = "CONN")]
    pub conn: String,

    /// 目标键名。
    #[arg(value_name = "KEY")]
    pub key: String,

    /// 尝试对值做 JSON / Gzip / Base64 只读解码视图。
    #[arg(long)]
    pub decode: bool,
}

/// `opskeel redis command` 参数。
#[derive(Debug, Clone, Args)]
pub struct RedisCommandArgs {
    /// 目标连接名称或 UUID。
    #[arg(long, value_name = "CONN")]
    pub conn: String,

    /// Redis 命令及参数列表（第一个词为命令名，如 `GET user:1`；含 `-` 开头参数时请置于 `--` 之后）。
    #[arg(value_name = "ARGS", required = true, num_args = 1..)]
    pub args: Vec<String>,
}

// ========================================================================= ssh

/// `opskeel ssh <action>` 子命令。
#[derive(Debug, Subcommand)]
pub enum SshAction {
    /// 在远端主机执行离散 Shell 命令（经树形 Shell 风险分析与策略判定）。
    Exec(SshExecArgs),
    /// 只读查看远端日志文件尾部并支持关键词过滤。
    TailLog(SshTailLogArgs),
}

/// `opskeel ssh exec` 参数。
#[derive(Debug, Clone, Args)]
pub struct SshExecArgs {
    /// 目标连接名称或 UUID。
    #[arg(long, value_name = "CONN")]
    pub conn: String,

    /// 待执行的远端 Shell 命令原文。
    #[arg(value_name = "COMMAND")]
    pub command: String,

    /// 可选远端工作目录。
    #[arg(long)]
    pub workdir: Option<String>,

    /// 可选命令执行超时（毫秒，必须 > 0）。
    #[arg(long)]
    pub timeout_ms: Option<u64>,
}

/// `opskeel ssh tail-log` 参数。
#[derive(Debug, Clone, Args)]
pub struct SshTailLogArgs {
    /// 目标连接名称或 UUID。
    #[arg(long, value_name = "CONN")]
    pub conn: String,

    /// 远端日志文件路径。
    #[arg(value_name = "PATH")]
    pub path: String,

    /// 读取尾部行数（默认 200）。
    #[arg(long, default_value_t = 200)]
    pub lines: u32,

    /// 可选关键词过滤。
    #[arg(long)]
    pub grep: Option<String>,

    /// 可选最大读取字节数上限。
    #[arg(long)]
    pub max_bytes: Option<usize>,
}

// ========================================================================= sftp

/// `opskeel sftp <action>` 子命令。
#[derive(Debug, Subcommand)]
pub enum SftpAction {
    /// 列出远端目录内容。
    List(SftpListArgs),
    /// 只读读取远端文件内容（带大小上限防 OOM）。
    Read(SftpReadArgs),
    /// 写入远端文件（写能力，支持差异预览与审批）。
    Write(SftpWriteArgs),
}

/// `opskeel sftp list` 参数。
#[derive(Debug, Clone, Args)]
pub struct SftpListArgs {
    /// 目标连接名称或 UUID。
    #[arg(long, value_name = "CONN")]
    pub conn: String,

    /// 远端目录路径。
    #[arg(value_name = "PATH")]
    pub path: String,
}

/// `opskeel sftp read` 参数。
#[derive(Debug, Clone, Args)]
pub struct SftpReadArgs {
    /// 目标连接名称或 UUID。
    #[arg(long, value_name = "CONN")]
    pub conn: String,

    /// 远端文件路径。
    #[arg(value_name = "PATH")]
    pub path: String,

    /// 可选最大读取字节数上限。
    #[arg(long)]
    pub max_bytes: Option<usize>,
}

/// `opskeel sftp write` 参数。
#[derive(Debug, Clone, Args)]
#[command(group(
    ArgGroup::new("write_source")
        .required(true)
        .args(["content", "from_file"])
))]
pub struct SftpWriteArgs {
    /// 目标连接名称或 UUID。
    #[arg(long, value_name = "CONN")]
    pub conn: String,

    /// 远端目标文件路径。
    #[arg(value_name = "PATH")]
    pub path: String,

    /// 直接指定写入文本内容（与 `--from-file` 二选一）。
    #[arg(long)]
    pub content: Option<String>,

    /// 从本地文件读取待写入内容（与 `--content` 二选一）。
    #[arg(long, value_name = "FILE")]
    pub from_file: Option<PathBuf>,
}

// ========================================================================= audit

/// `opskeel audit <action>` 子命令。
#[derive(Debug, Subcommand)]
pub enum AuditAction {
    /// 按条件检索本地审计日志（从新到旧游标分页）。
    Search(AuditSearchArgs),
    /// 逐行重算校验本地审计哈希链完整性。
    Verify,
    /// 导出当前审计链头外部锚点（防范链尾截断）。
    AnchorExport(AuditAnchorExportArgs),
    /// 对照外部锚点文件校验审计库是否遭到链尾截断或篡改。
    AnchorVerify(AuditAnchorVerifyArgs),
}

/// 审计主体类别过滤参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PrincipalKindArg {
    /// 桌面端人工操作。
    Human,
    /// 内置 Agent。
    #[value(alias = "builtin_agent")]
    BuiltinAgent,
    /// ACP 外部 Agent。
    #[value(alias = "acp_agent")]
    AcpAgent,
    /// MCP 外部客户端。
    #[value(alias = "mcp_client")]
    McpClient,
    /// 命令行入口。
    Cli,
}

impl PrincipalKindArg {
    /// 转为审计库存储的 `principal_kind` 文本。
    pub const fn as_str(self) -> &'static str {
        match self {
            PrincipalKindArg::Human => "human",
            PrincipalKindArg::BuiltinAgent => "builtin_agent",
            PrincipalKindArg::AcpAgent => "acp_agent",
            PrincipalKindArg::McpClient => "mcp_client",
            PrincipalKindArg::Cli => "cli",
        }
    }
}

/// 审计判定结果过滤参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AuditDecisionArg {
    /// 策略直接放行。
    Allow,
    /// 经人工审批放行。
    Approved,
    /// 非生产无人值守放行。
    Unattended,
    /// 拒绝。
    Denied,
    /// 审批超时。
    Expired,
    /// 判定前失败。
    Failed,
}

impl AuditDecisionArg {
    /// 转为 [`AuditDecision`]。
    pub const fn to_audit_decision(self) -> AuditDecision {
        match self {
            AuditDecisionArg::Allow => AuditDecision::Allow,
            AuditDecisionArg::Approved => AuditDecision::Approved,
            AuditDecisionArg::Unattended => AuditDecision::Unattended,
            AuditDecisionArg::Denied => AuditDecision::Denied,
            AuditDecisionArg::Expired => AuditDecision::Expired,
            AuditDecisionArg::Failed => AuditDecision::Failed,
        }
    }
}

/// `opskeel audit search` 参数。
#[derive(Debug, Clone, Args)]
pub struct AuditSearchArgs {
    /// 起始时间（含，RFC 3339，如 `2026-12-22T00:00:00Z`）。
    #[arg(long)]
    pub since: Option<String>,

    /// 结束时间（不含，RFC 3339）。
    #[arg(long)]
    pub until: Option<String>,

    /// 按会话 UUID 过滤。
    #[arg(long)]
    pub session_id: Option<Uuid>,

    /// 按调用主体类别过滤。
    #[arg(long, value_enum)]
    pub principal_kind: Option<PrincipalKindArg>,

    /// 按能力 ID 过滤（如 `db.query`、`meta.unknown`）。
    #[arg(long)]
    pub capability: Option<String>,

    /// 按最终判定结果过滤。
    #[arg(long, value_enum)]
    pub decision: Option<AuditDecisionArg>,

    /// 分页游标：仅返回 `seq` 小于此值的更早记录。
    #[arg(long)]
    pub before_seq: Option<i64>,

    /// 每页返回条数（默认 50，范围 1..=1000）。
    #[arg(long, default_value_t = 50)]
    pub limit: u32,
}

/// `opskeel audit anchor-export` 参数。
#[derive(Debug, Clone, Args)]
pub struct AuditAnchorExportArgs {
    /// 可选将锚点原子写入指定独立路径（建议位于审计库目录之外）；省略则输出到标准输出。
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,
}

/// `opskeel audit anchor-verify` 参数。
#[derive(Debug, Clone, Args)]
pub struct AuditAnchorVerifyArgs {
    /// 外部锚点 JSON 文件路径。
    #[arg(value_name = "ANCHOR_FILE")]
    pub anchor_file: PathBuf,
}

// ========================================================================= mcp

/// `opskeel mcp <action>` 子命令（CLI 仅提供只读查看，不开放授权写入或撤销）。
#[derive(Debug, Subcommand)]
pub enum McpAction {
    /// 只读查看当前 MCP 客户端授权记录。
    Grants(McpGrantsArgs),
}

/// `opskeel mcp grants` 参数。
#[derive(Debug, Clone, Args)]
pub struct McpGrantsArgs {
    /// 可选按 MCP 客户端名过滤（如 `cursor`、`claude-code`）。
    #[arg(long)]
    pub client: Option<String>,

    /// 显示全部记录（含已撤销与已过期授权；默认仅显示当前有效授权）。
    #[arg(long)]
    pub all: bool,
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, Parser};

    use super::*;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_all_required_subcommands_with_global_flags() {
        let cases: &[&[&str]] = &[
            &[
                "opskeel",
                "db",
                "list",
                "--include-non-db",
                "--env",
                "prod",
                "--kind",
                "sqlite",
                "--json",
            ],
            &[
                "opskeel",
                "db",
                "schema",
                "--conn",
                "prod-db",
                "--table-pattern",
                "users*",
                "--no-views",
            ],
            &[
                "opskeel",
                "--json",
                "--data-dir",
                "/tmp/d",
                "--timeout-secs",
                "15",
                "db",
                "query",
                "--conn",
                "prod-db",
                "SELECT 1",
                "--max-rows",
                "10",
            ],
            &[
                "opskeel",
                "db",
                "explain",
                "--conn",
                "prod-db",
                "SELECT * FROM users",
                "--timeout-ms",
                "2000",
            ],
            &[
                "opskeel",
                "db",
                "edit-rows",
                "--conn",
                "dev-db",
                "--table",
                "users",
                "--changes",
                r#"[{"pk":{"id":1},"set":{"name":"a"}}]"#,
            ],
            &[
                "opskeel", "db", "export", "--conn", "prod-db", "--table", "users", "--format",
                "csv", "--limit", "100",
            ],
            &[
                "opskeel",
                "db",
                "import",
                "--conn",
                "dev-db",
                "--input",
                "/tmp/seed.sql",
                "--format",
                "sql",
            ],
            &[
                "opskeel",
                "redis",
                "scan",
                "--conn",
                "cache",
                "--pattern",
                "user:*",
                "--cursor",
                "0",
                "--count",
                "50",
            ],
            &[
                "opskeel", "redis", "get", "--conn", "cache", "user:1", "--decode",
            ],
            &[
                "opskeel", "redis", "command", "--conn", "cache", "HGETALL", "user:1",
            ],
            &[
                "opskeel",
                "ssh",
                "exec",
                "--conn",
                "web-1",
                "systemctl status nginx",
                "--workdir",
                "/srv",
            ],
            &[
                "opskeel",
                "ssh",
                "tail-log",
                "--conn",
                "web-1",
                "/var/log/nginx/error.log",
                "--lines",
                "50",
                "--grep",
                "502",
            ],
            &["opskeel", "sftp", "list", "--conn", "web-1", "/var/log"],
            &[
                "opskeel",
                "sftp",
                "read",
                "--conn",
                "web-1",
                "/etc/hosts",
                "--max-bytes",
                "4096",
            ],
            &[
                "opskeel",
                "sftp",
                "write",
                "--conn",
                "web-1",
                "/tmp/a.txt",
                "--content",
                "hello",
            ],
            &[
                "opskeel",
                "audit",
                "search",
                "--principal-kind",
                "cli",
                "--decision",
                "denied",
                "--limit",
                "20",
            ],
            &[
                "opskeel",
                "audit",
                "search",
                "--principal-kind",
                "builtin_agent",
            ],
            &[
                "opskeel",
                "audit",
                "search",
                "--principal-kind",
                "acp_agent",
            ],
            &[
                "opskeel",
                "audit",
                "search",
                "--principal-kind",
                "mcp_client",
            ],
            &["opskeel", "audit", "verify", "--json"],
            &[
                "opskeel",
                "audit",
                "anchor-export",
                "--output",
                "/tmp/anchor.json",
            ],
            &["opskeel", "audit", "anchor-verify", "/tmp/anchor.json"],
            &["opskeel", "mcp", "grants", "--client", "cursor", "--all"],
        ];

        for argv in cases {
            let parsed = Cli::try_parse_from(*argv);
            assert!(parsed.is_ok(), "解析命令 {argv:?} 失败：{:?}", parsed.err());
        }
    }
}
