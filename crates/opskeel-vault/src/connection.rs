//! 连接元数据模型、安全摘要视图与环境标签变更清单。
//!
//! 安全约束（契约 §11、ADR-001 §2.2）：
//! - [`ConnectionRecord`]、[`ConnectionSummary`]、[`NewConnection`]、[`UpdateConnection`] 均**不含任何明文凭据**；
//! - [`NewConnection`] 与 [`UpdateConnection`] 刻意**不含 `environment` 字段**，新建连接固定为
//!   `Environment::Unknown`（按生产判定），任何环境修改必须走经 `Principal::Human` 守卫的
//!   `set_environment` / `batch_set_environment`；
//! - [`ResolvedConnection`] 仅用于连接层建连瞬时组装，刻意不实现 `Serialize` / `Display`，
//!   且 `Debug` 对凭据固定输出 `[REDACTED]`。

use std::fmt;

use opskeel_core::{ConnectionRef, Environment, Uuid};
use serde::{Deserialize, Serialize};
use time::format_description::BorrowedFormatItem;
use time::macros::format_description;
use time::{OffsetDateTime, PrimitiveDateTime, UtcOffset};

use crate::error::VaultError;
use crate::secret::SecretString;

/// 统一的 UTC RFC 3339 时间格式（6 位微秒，与 `opskeel-audit` 一致）。
const TS_FORMAT: &[BorrowedFormatItem<'static>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:6]Z");

/// 返回按微秒截断的当前 UTC 时间，确保写入 SQLite 后往返完全一致。
pub(crate) fn now_utc_micros() -> OffsetDateTime {
    let now = OffsetDateTime::now_utc();
    let truncated_nanos = (now.nanosecond() / 1_000) * 1_000;
    now.replace_nanosecond(truncated_nanos).unwrap_or(now)
}

/// 将 UTC 时间格式化为 RFC 3339 固定宽度文本。
pub fn format_ts(ts: OffsetDateTime) -> Result<String, VaultError> {
    ts.to_offset(UtcOffset::UTC)
        .format(TS_FORMAT)
        .map_err(|e| VaultError::InvalidInput(format!("时间戳无法格式化：{e}")))
}

/// 解析数据库或 JSON 中的 UTC RFC 3339 文本。
pub fn parse_ts(s: &str) -> Option<OffsetDateTime> {
    PrimitiveDateTime::parse(s, TS_FORMAT)
        .ok()
        .map(|p| p.assume_utc())
}

pub(crate) mod ts_serde {
    use serde::{Deserialize, Deserializer, Serializer, de};
    use time::OffsetDateTime;

    use super::{format_ts, parse_ts};

    pub fn serialize<S>(ts: &OffsetDateTime, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let text = format_ts(*ts).map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(&text)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<OffsetDateTime, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        parse_ts(&s).ok_or_else(|| de::Error::custom(format!("非法 UTC RFC 3339 时间戳：{s}")))
    }
}

/// 支持的连接类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionKind {
    /// 本地 SQLite 数据库文件。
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

impl ConnectionKind {
    /// 全部连接类型。
    pub const ALL: [ConnectionKind; 5] = [
        ConnectionKind::Sqlite,
        ConnectionKind::Mysql,
        ConnectionKind::Postgres,
        ConnectionKind::Redis,
        ConnectionKind::Ssh,
    ];

    /// 数据库与配置中的规范文本取值。
    pub fn as_str(self) -> &'static str {
        match self {
            ConnectionKind::Sqlite => "sqlite",
            ConnectionKind::Mysql => "mysql",
            ConnectionKind::Postgres => "postgres",
            ConnectionKind::Redis => "redis",
            ConnectionKind::Ssh => "ssh",
        }
    }

    /// 从规范文本解析连接类型。
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }

    /// 常见默认端口（SQLite 为 `None`）。
    pub fn default_port(self) -> Option<u16> {
        match self {
            ConnectionKind::Sqlite => None,
            ConnectionKind::Mysql => Some(3306),
            ConnectionKind::Postgres => Some(5432),
            ConnectionKind::Redis => Some(6379),
            ConnectionKind::Ssh => Some(22),
        }
    }
}

impl fmt::Display for ConnectionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// SSH 非敏感附加选项。
///
/// 安全约束：仅存路径摘要（如 `identity_file`）与跳板配置，**严禁保存私钥正文、密码或口令**。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshOptions {
    /// 私钥文件路径摘要（绝不读取或存入私钥正文）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_file: Option<String>,
    /// 跳板机配置（对应 `~/.ssh/config` 的 `ProxyJump`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_jump: Option<String>,
    /// 是否仅使用显式指定的私钥（对应 `IdentitiesOnly`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identities_only: Option<bool>,
    /// 导入来源的原始 Host 别名。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_alias: Option<String>,
}

impl SshOptions {
    /// 校验 SSH 附加选项不含多行内容或 PEM 私钥头。
    pub(crate) fn validate(&self) -> Result<(), VaultError> {
        validate_optional_safe_text("ssh_options.identity_file", self.identity_file.as_deref())?;
        validate_optional_safe_text("ssh_options.proxy_jump", self.proxy_jump.as_deref())?;
        validate_optional_safe_text("ssh_options.host_alias", self.host_alias.as_deref())?;
        Ok(())
    }
}

/// 本地 SQLite 中持久化的连接元数据记录（不含任何明文凭据）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionRecord {
    /// 连接 id（UUID v7）。
    pub id: Uuid,
    /// 连接名称（全局唯一、人类可读）。
    pub name: String,
    /// 连接类型。
    pub kind: ConnectionKind,
    /// 主机地址（网络连接必填；SQLite 为 `None`）。
    pub host: Option<String>,
    /// 端口（可选；SQLite 为 `None`）。
    pub port: Option<u16>,
    /// 默认数据库名或 Redis DB 编号等非敏感标识。
    pub database: Option<String>,
    /// 登录用户名（非敏感）。
    pub username: Option<String>,
    /// SQLite 本地文件路径（仅 SQLite 使用）。
    pub file_path: Option<String>,
    /// SSH 非敏感附加选项（仅 SSH 使用）。
    pub ssh_options: Option<SshOptions>,
    /// 环境标签；默认 `Environment::Unknown`（按生产判定）。
    pub environment: Environment,
    /// 是否已在系统钥匙串保存凭据（布尔状态标记）。
    pub has_secret: bool,
    /// 创建时间（UTC）。
    #[serde(with = "ts_serde")]
    pub created_at: OffsetDateTime,
    /// 最近更新时间（UTC）。
    #[serde(with = "ts_serde")]
    pub updated_at: OffsetDateTime,
}

impl ConnectionRecord {
    /// 转为连接引用（只含 UUID v7）。
    pub fn connection_ref(&self) -> ConnectionRef {
        ConnectionRef::new(self.id)
    }

    /// 策略判定时应使用的生效环境（`Unknown` 映射为 `Prod`）。
    pub fn effective_environment(&self) -> Environment {
        self.environment.effective()
    }

    /// 生成对外暴露的安全摘要视图（绝不含凭据）。
    pub fn to_summary(&self) -> ConnectionSummary {
        let target_hint = match self.kind {
            ConnectionKind::Sqlite => self.file_path.clone(),
            ConnectionKind::Mysql
            | ConnectionKind::Postgres
            | ConnectionKind::Redis
            | ConnectionKind::Ssh => self.host.as_ref().map(|host| match self.port {
                Some(port) => format!("{host}:{port}"),
                None => host.clone(),
            }),
        };
        ConnectionSummary {
            connection_ref: self.connection_ref(),
            name: self.name.clone(),
            kind: self.kind,
            environment: self.environment,
            effective_environment: self.environment.effective(),
            target_hint,
            has_secret: self.has_secret,
        }
    }
}

/// 面向 GUI、内置 Agent、MCP、CLI 的安全连接摘要视图（绝不含凭据）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionSummary {
    /// 连接引用（JSON 序列化字段名为 `ref`，与桌面前端契约一致）。
    #[serde(rename = "ref")]
    pub connection_ref: ConnectionRef,
    /// 连接名称。
    pub name: String,
    /// 连接类型。
    pub kind: ConnectionKind,
    /// 原始环境标签（未标注为 `Environment::Unknown`）。
    pub environment: Environment,
    /// 策略生效环境（`Unknown` 映射为 `Prod`）。
    pub effective_environment: Environment,
    /// 非敏感目标提示（如 `host:port` 或 SQLite 文件路径）。
    pub target_hint: Option<String>,
    /// 是否已配置凭据（仅布尔状态）。
    pub has_secret: bool,
}

/// 新建连接的非敏感参数输入。
///
/// 安全约束：刻意不包含 `environment` 与明文凭据字段；新建连接默认标记为 `Environment::Unknown`
/// （按生产处理），环境标签变更必须由 `Principal::Human` 经环境守卫接口完成。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewConnection {
    /// 连接名称（全局唯一、非空）。
    pub name: String,
    /// 连接类型。
    pub kind: ConnectionKind,
    /// 主机地址（SQLite 必须为 `None`，其余类型必填）。
    pub host: Option<String>,
    /// 端口（SQLite 必须为 `None`，其余类型可选，1..=65535）。
    pub port: Option<u16>,
    /// 默认数据库名 / Redis 库编号（非敏感）。
    pub database: Option<String>,
    /// 登录用户名（非敏感）。
    pub username: Option<String>,
    /// SQLite 本地文件路径（SQLite 必填，其余类型必须为 `None`）。
    pub file_path: Option<String>,
    /// SSH 附加非敏感选项（仅 SSH 可选）。
    pub ssh_options: Option<SshOptions>,
}

impl NewConnection {
    /// 构造本地 SQLite 连接元数据输入。
    pub fn sqlite(name: impl Into<String>, file_path: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: ConnectionKind::Sqlite,
            host: None,
            port: None,
            database: None,
            username: None,
            file_path: Some(file_path.into()),
            ssh_options: None,
        }
    }

    /// 构造网络型连接（MySQL / PostgreSQL / Redis / SSH）元数据输入。
    pub fn network(
        name: impl Into<String>,
        kind: ConnectionKind,
        host: impl Into<String>,
        port: Option<u16>,
    ) -> Self {
        Self {
            name: name.into(),
            kind,
            host: Some(host.into()),
            port,
            database: None,
            username: None,
            file_path: None,
            ssh_options: None,
        }
    }

    /// 校验字段合法性与类型一致性，返回规整后的非敏感字段。
    pub(crate) fn validate_and_normalize(self) -> Result<Self, VaultError> {
        let name = normalize_required_name(&self.name)?;
        validate_kind_fields(
            self.kind,
            self.host.as_deref(),
            self.port,
            self.database.as_deref(),
            self.username.as_deref(),
            self.file_path.as_deref(),
            self.ssh_options.as_ref(),
        )?;
        Ok(Self {
            name,
            kind: self.kind,
            host: trim_opt(self.host),
            port: self.port,
            database: trim_opt(self.database),
            username: trim_opt(self.username),
            file_path: trim_opt(self.file_path),
            ssh_options: self.ssh_options,
        })
    }
}

/// 更新既有连接的非敏感字段输入（不包含 `environment` 与凭据，防止绕过环境权限守卫）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateConnection {
    /// 新的连接名称（`Some` 时更新）。
    pub name: Option<String>,
    /// 新的主机地址（外层 `Some` 表示更新，内层 `Option` 表示设为值或清空）。
    pub host: Option<Option<String>>,
    /// 新的端口。
    pub port: Option<Option<u16>>,
    /// 新的默认数据库名。
    pub database: Option<Option<String>>,
    /// 新的登录用户名。
    pub username: Option<Option<String>>,
    /// 新的 SQLite 文件路径。
    pub file_path: Option<Option<String>>,
    /// 新的 SSH 附加选项。
    pub ssh_options: Option<Option<SshOptions>>,
}

/// 仅供连接层（`opskeel-conn`）建连瞬时使用的完整视图：连接元数据 + 可选钥匙串凭据。
///
/// 安全约束（契约 §11）：
/// - 刻意**不实现** `Serialize`、`Display`；
/// - `Debug` 对所有凭据字段固定输出 `[REDACTED]`；
/// - 连接层在组装底层连接选项后应立即丢弃该结构。
///
/// 编译期防泄露保证（无法被序列化输出给外部入口或模型）：
/// ```compile_fail
/// use opskeel_vault::ResolvedConnection;
/// fn cannot_serialize(c: &ResolvedConnection) -> String {
///     serde_json::to_string(c).unwrap()
/// }
/// ```
pub struct ResolvedConnection {
    /// 非敏感连接元数据。
    pub record: ConnectionRecord,
    /// 主登录密码（若钥匙串存在）。
    pub password: Option<SecretString>,
    /// SSH 私钥口令（若钥匙串存在）。
    pub ssh_passphrase: Option<SecretString>,
    /// 访问令牌（若钥匙串存在）。
    pub token: Option<SecretString>,
}

impl fmt::Debug for ResolvedConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedConnection")
            .field("record", &self.record)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field(
                "ssh_passphrase",
                &self.ssh_passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// 计算环境保护严格度等级：
/// - `Dev` / `Test` → 1
/// - `Staging` → 2
/// - `Prod` / `Unknown` → 3（契约 §1：`Unknown` 一律按 `Prod` 判定）
pub fn environment_strictness_rank(env: Environment) -> u8 {
    match env.effective() {
        Environment::Dev | Environment::Test => 1,
        Environment::Staging => 2,
        Environment::Prod | Environment::Unknown => 3,
    }
}

/// 判断环境标签变更是否构成保护等级降级。
///
/// 典型场景：`Unknown`/`Prod` → `Dev`/`Test`/`Staging`（脱离生产级保护），以及 `Staging` → `Dev`/`Test`。
pub fn is_environment_downgrade(from: Environment, to: Environment) -> bool {
    environment_strictness_rank(to) < environment_strictness_rank(from)
}

/// 单条连接的环境标签变更条目（供上层二次确认展示与审计留痕，ADR-001 §2.2）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentChangeItem {
    /// 目标连接引用。
    pub connection_ref: ConnectionRef,
    /// 连接名称。
    pub connection_name: String,
    /// 连接类型。
    pub kind: ConnectionKind,
    /// 变更前环境标签。
    pub from: Environment,
    /// 变更后环境标签。
    pub to: Environment,
    /// 是否实际发生变更（`from != to`）。
    pub changed: bool,
    /// 是否属于保护等级降级。
    pub is_downgrade: bool,
    /// 是否脱离生产/未标注保护等级（`Unknown`/`Prod` → `Dev`/`Test`/`Staging`）。
    pub leaves_prod_protection: bool,
}

impl EnvironmentChangeItem {
    pub(crate) fn from_record(record: &ConnectionRecord, to: Environment) -> Self {
        let from = record.environment;
        let changed = from != to;
        let is_downgrade = is_environment_downgrade(from, to);
        let leaves_prod_protection = from.is_prod_like() && !to.is_prod_like();
        Self {
            connection_ref: record.connection_ref(),
            connection_name: record.name.clone(),
            kind: record.kind,
            from,
            to,
            changed,
            is_downgrade,
            leaves_prod_protection,
        }
    }
}

/// 批量（或单条）环境标签变更的完整影响清单（ADR-001 §2.2）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentChangePlan {
    /// 按请求顺序排列的全部受影响连接明细（含降级与未变项，绝不省略）。
    pub items: Vec<EnvironmentChangeItem>,
    /// 实际发生环境标签变化的连接数量。
    pub changed_count: usize,
    /// 属于保护等级降级的连接数量。
    pub downgrade_count: usize,
    /// 脱离生产/未标注保护等级（`Unknown`/`Prod` → 非生产）的连接数量。
    pub prod_downgrade_count: usize,
    /// 是否要求人工二次确认（存在任意实际变更或降级时为 `true`）。
    pub requires_confirmation: bool,
}

impl EnvironmentChangePlan {
    pub(crate) fn from_items(items: Vec<EnvironmentChangeItem>) -> Self {
        let changed_count = items.iter().filter(|i| i.changed).count();
        let downgrade_count = items.iter().filter(|i| i.is_downgrade).count();
        let prod_downgrade_count = items.iter().filter(|i| i.leaves_prod_protection).count();
        let requires_confirmation = changed_count > 0 || downgrade_count > 0;
        Self {
            items,
            changed_count,
            downgrade_count,
            prod_downgrade_count,
            requires_confirmation,
        }
    }
}

pub(crate) fn normalize_required_name(raw: &str) -> Result<String, VaultError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(VaultError::InvalidInput("连接名称不能为空".into()));
    }
    validate_safe_single_line("name", trimmed)?;
    Ok(trimmed.to_owned())
}

pub(crate) fn trim_opt(opt: Option<String>) -> Option<String> {
    opt.and_then(|s| {
        let t = s.trim();
        if t.is_empty() {
            None
        } else {
            Some(t.to_owned())
        }
    })
}

pub(crate) fn validate_safe_single_line(field: &str, value: &str) -> Result<(), VaultError> {
    if value.contains('\n') || value.contains('\r') || value.contains('\0') {
        return Err(VaultError::InvalidInput(format!(
            "字段 '{field}' 不得包含换行符或空字节"
        )));
    }
    if value.contains("-----BEGIN") && value.contains("PRIVATE KEY") {
        return Err(VaultError::InvalidInput(format!(
            "字段 '{field}' 禁止写入私钥正文（请仅保存路径摘要或使用系统钥匙串）"
        )));
    }
    Ok(())
}

pub(crate) fn validate_optional_safe_text(
    field: &str,
    value: Option<&str>,
) -> Result<(), VaultError> {
    if let Some(v) = value {
        validate_safe_single_line(field, v)?;
    }
    Ok(())
}

pub(crate) fn validate_kind_fields(
    kind: ConnectionKind,
    host: Option<&str>,
    port: Option<u16>,
    database: Option<&str>,
    username: Option<&str>,
    file_path: Option<&str>,
    ssh_options: Option<&SshOptions>,
) -> Result<(), VaultError> {
    validate_optional_safe_text("host", host)?;
    validate_optional_safe_text("database", database)?;
    validate_optional_safe_text("username", username)?;
    validate_optional_safe_text("file_path", file_path)?;
    if let Some(opts) = ssh_options {
        opts.validate()?;
    }

    if let Some(p) = port
        && p == 0
    {
        return Err(VaultError::InvalidInput(
            "端口号必须在 1..=65535 之间".into(),
        ));
    }

    match kind {
        ConnectionKind::Sqlite => {
            if file_path.map(str::trim).unwrap_or("").is_empty() {
                return Err(VaultError::InvalidInput(
                    "SQLite 连接必须提供非空的 file_path".into(),
                ));
            }
            if host.map(str::trim).is_some_and(|h| !h.is_empty()) || port.is_some() {
                return Err(VaultError::InvalidInput(
                    "SQLite 连接不得设置 host 或 port".into(),
                ));
            }
            if ssh_options.is_some() {
                return Err(VaultError::InvalidInput(
                    "SQLite 连接不得设置 ssh_options".into(),
                ));
            }
        }
        ConnectionKind::Mysql | ConnectionKind::Postgres | ConnectionKind::Redis => {
            if host.map(str::trim).unwrap_or("").is_empty() {
                return Err(VaultError::InvalidInput(format!(
                    "{kind} 连接必须提供非空的 host"
                )));
            }
            if file_path.map(str::trim).is_some_and(|p| !p.is_empty()) {
                return Err(VaultError::InvalidInput(format!(
                    "{kind} 连接不得设置 file_path"
                )));
            }
            if ssh_options.is_some() {
                return Err(VaultError::InvalidInput(format!(
                    "{kind} 连接不得设置 ssh_options"
                )));
            }
        }
        ConnectionKind::Ssh => {
            if host.map(str::trim).unwrap_or("").is_empty() {
                return Err(VaultError::InvalidInput(
                    "SSH 连接必须提供非空的 host".into(),
                ));
            }
            if file_path.map(str::trim).is_some_and(|p| !p.is_empty()) {
                return Err(VaultError::InvalidInput(
                    "SSH 连接不得设置 file_path".into(),
                ));
            }
        }
    }
    Ok(())
}

/// 将 `Environment` 转为数据库规范文本。
pub(crate) fn env_as_str(env: Environment) -> &'static str {
    match env {
        Environment::Dev => "dev",
        Environment::Test => "test",
        Environment::Staging => "staging",
        Environment::Prod => "prod",
        Environment::Unknown => "unknown",
    }
}

/// 从数据库规范文本解析 `Environment`。
pub(crate) fn parse_env(s: &str) -> Option<Environment> {
    match s {
        "dev" => Some(Environment::Dev),
        "test" => Some(Environment::Test),
        "staging" => Some(Environment::Staging),
        "prod" => Some(Environment::Prod),
        "unknown" => Some(Environment::Unknown),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn downgrade_classification_matches_adr001() {
        assert!(is_environment_downgrade(
            Environment::Unknown,
            Environment::Dev
        ));
        assert!(is_environment_downgrade(
            Environment::Unknown,
            Environment::Test
        ));
        assert!(is_environment_downgrade(
            Environment::Unknown,
            Environment::Staging
        ));
        assert!(is_environment_downgrade(
            Environment::Prod,
            Environment::Dev
        ));
        assert!(is_environment_downgrade(
            Environment::Prod,
            Environment::Test
        ));
        assert!(is_environment_downgrade(
            Environment::Prod,
            Environment::Staging
        ));
        assert!(is_environment_downgrade(
            Environment::Staging,
            Environment::Dev
        ));
        assert!(is_environment_downgrade(
            Environment::Staging,
            Environment::Test
        ));

        assert!(!is_environment_downgrade(
            Environment::Unknown,
            Environment::Prod
        ));
        assert!(!is_environment_downgrade(
            Environment::Prod,
            Environment::Unknown
        ));
        assert!(!is_environment_downgrade(
            Environment::Dev,
            Environment::Prod
        ));
        assert!(!is_environment_downgrade(
            Environment::Dev,
            Environment::Test
        ));
        assert!(!is_environment_downgrade(
            Environment::Test,
            Environment::Dev
        ));
        assert!(!is_environment_downgrade(
            Environment::Prod,
            Environment::Prod
        ));
    }

    #[test]
    fn pem_private_key_in_metadata_is_rejected() {
        let mut conn = NewConnection::network("bad-ssh", ConnectionKind::Ssh, "10.0.0.1", Some(22));
        conn.ssh_options = Some(SshOptions {
            identity_file: Some("-----BEGIN OPENSSH PRIVATE KEY-----".into()),
            ..Default::default()
        });
        assert!(matches!(
            conn.validate_and_normalize(),
            Err(VaultError::InvalidInput(_))
        ));
    }
}
