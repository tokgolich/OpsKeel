//! 老工具连接配置只读解析、规则预演与受控导入（T026、ADR-002 §2.3、ADR-001 §2.2）。
//!
//! 支持 5 类主流存量运维工具的非敏感连接导出格式（纯 Rust 解析、零新增第三方依赖）：
//! - **Navicat**（`.ncx` XML）：MySQL / MariaDB / PostgreSQL / SQLite / Redis 及 SSH 跳板摘要；
//! - **DBeaver**（`data-sources.json` JSON）：MySQL / PostgreSQL / SQLite / Redis 及可选 SSH 隧道摘要；
//! - **Xshell**（`.xsh` INI）：SSH 主机、端口、用户名、公钥/私钥路径摘要及代理/跳板摘要；
//! - **SecureCRT**（`.ini` 会话文件）：支持原生 `S:`/`D:` 类型前缀及常规 INI 格式的 SSH 会话；
//! - **Termius**（JSON 导出）：`hosts` / `groups` / `ssh_keys` / `identities` 非敏感摘要。
//!
//! 安全约束：
//! - **绝不读取任何私钥文件正文**，且主动丢弃混入配置中的内联 PEM / PuTTY 私钥块；
//! - **绝不解密、保存或回显任何明文/加密密码、口令或 Token**：一旦在源配置中检测到凭据字段，
//!   仅置 `has_imported_secret_hint = true` 提示人工补录或确认另存系统钥匙串，原始值立即丢弃，
//!   绝不进入元数据、JSON、`Debug`、告警、错误文本或 SQLite 文件；
//! - 所有解析出的条目默认 `Environment::Unknown`（按生产判定）；
//! - 复用现有 [`EnvironmentTagRule`]（即 [`EnvironmentRule`]）生成完整受影响连接预演清单；
//! - [`import_legacy_connections`] 强制校验仅 `Principal::Human` 可在导入时赋予非 `Unknown` 环境标签，
//!   非人工主体尝试赋予任意非 `Unknown` 环境时在写库前即硬拒绝且不落盘任何记录。

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::net::Ipv4Addr;
use std::path::Path;

use opskeel_core::{ConnectionRef, Environment, Principal};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::connection::{
    ConnectionKind, ConnectionRecord, ConnectionSummary, EnvironmentChangeItem,
    EnvironmentChangePlan, NewConnection, SshOptions, is_environment_downgrade,
    validate_safe_single_line,
};
use crate::error::VaultError;
use crate::secret::SecretStore;
use crate::ssh_config::{EnvironmentRule, EnvironmentRuleMatcher};
use crate::store::{ConnectionStore, ensure_human_for_environment_change};
use crate::vault::Vault;

/// 复用既有环境预标规则类型（与 [`EnvironmentRule`] 完全等价）。
pub type EnvironmentTagRule = EnvironmentRule;

/// 单个老工具配置文件的大小上限（8 MiB），防止误传超大文件造成内存压力。
const MAX_LEGACY_IMPORT_BYTES: usize = 8 * 1024 * 1024;

/// XML / JSON 嵌套深度上限，防止畸形输入导致深递归。
const MAX_NESTING_DEPTH: usize = 32;

/// 支持的老工具连接配置格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LegacyImportFormat {
    /// Navicat `.ncx` XML 导出格式。
    NavicatNcx,
    /// DBeaver `data-sources.json` JSON 格式。
    DbeaverJson,
    /// Xshell `.xsh` INI 会话文件格式。
    XshellXsh,
    /// SecureCRT `.ini` 会话文件格式。
    SecureCrtIni,
    /// Termius JSON 导出格式。
    TermiusJson,
}

impl LegacyImportFormat {
    /// 全部支持的老工具导入格式。
    pub const ALL: [LegacyImportFormat; 5] = [
        LegacyImportFormat::NavicatNcx,
        LegacyImportFormat::DbeaverJson,
        LegacyImportFormat::XshellXsh,
        LegacyImportFormat::SecureCrtIni,
        LegacyImportFormat::TermiusJson,
    ];

    /// 规范文本标识。
    pub fn as_str(self) -> &'static str {
        match self {
            LegacyImportFormat::NavicatNcx => "navicat_ncx",
            LegacyImportFormat::DbeaverJson => "dbeaver_json",
            LegacyImportFormat::XshellXsh => "xshell_xsh",
            LegacyImportFormat::SecureCrtIni => "secure_crt_ini",
            LegacyImportFormat::TermiusJson => "termius_json",
        }
    }

    /// 按规范名或常用别名解析格式（忽略大小写）。
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "navicat" | "navicat_ncx" | "ncx" => Some(LegacyImportFormat::NavicatNcx),
            "dbeaver" | "dbeaver_json" | "data-sources.json" => {
                Some(LegacyImportFormat::DbeaverJson)
            }
            "xshell" | "xshell_xsh" | "xsh" => Some(LegacyImportFormat::XshellXsh),
            "securecrt" | "secure_crt" | "secure_crt_ini" | "securecrt_ini" => {
                Some(LegacyImportFormat::SecureCrtIni)
            }
            "termius" | "termius_json" => Some(LegacyImportFormat::TermiusJson),
            _ => None,
        }
    }
}

impl fmt::Display for LegacyImportFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 从老工具配置解析出的单条非敏感连接候选条目。
///
/// 安全约束：
/// - 绝不包含明文/加密密码、私钥口令、Token 或私钥正文；
/// - 若原配置中存在凭据字段，仅以 `has_imported_secret_hint = true` 提示人工补录或确认另存钥匙串；
/// - `default_environment` 固定为 `Environment::Unknown`（按生产判定）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyImportEntry {
    /// 来源老工具格式。
    pub source_format: LegacyImportFormat,
    /// 来源分组 / 文件夹名称（可选，非敏感）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_group: Option<String>,
    /// 连接名称。
    pub name: String,
    /// 映射后的连接类型。
    pub kind: ConnectionKind,
    /// 主机地址（SQLite 为 `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// 端口号（可选，1..=65535；SQLite 为 `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// 默认数据库名或 Redis DB 编号（非敏感）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    /// 登录用户名（非敏感）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// SQLite 本地文件路径（仅 SQLite 使用）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    /// SSH 跳板 / 隧道摘要（如 `jump@bastion.example.com:22`，绝不含凭据）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_jump: Option<String>,
    /// SSH 私钥/公钥路径或名称摘要（绝不读取文件正文、绝不含 PEM 私钥内容）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_file: Option<String>,
    /// 源配置中是否检测到密码/口令/密钥凭据字段（仅布尔提示，绝不落盘凭据原文）。
    pub has_imported_secret_hint: bool,
    /// 导入默认环境：始终为 `Environment::Unknown`。
    pub default_environment: Environment,
}

impl LegacyImportEntry {
    /// 转换为 [`NewConnection`] 供写入本地连接元数据存储（默认环境固定为 `Environment::Unknown`）。
    ///
    /// 说明：`ConnectionStore` 仅允许 `ConnectionKind::Ssh` 携带 `ssh_options`，
    /// 数据库 over SSH 跳板摘要保留在 [`LegacyImportEntry::ssh_jump`] / [`LegacyImportEntry::identity_file`]
    /// 供预演与后续跳板绑定使用。
    pub fn to_new_connection(&self) -> NewConnection {
        match self.kind {
            ConnectionKind::Sqlite => NewConnection::sqlite(
                self.name.clone(),
                self.file_path.clone().unwrap_or_default(),
            ),
            ConnectionKind::Mysql | ConnectionKind::Postgres | ConnectionKind::Redis => {
                let mut conn = NewConnection::network(
                    self.name.clone(),
                    self.kind,
                    self.host.clone().unwrap_or_default(),
                    self.port,
                );
                conn.database = self.database.clone();
                conn.username = self.username.clone();
                conn
            }
            ConnectionKind::Ssh => {
                let mut conn = NewConnection::network(
                    self.name.clone(),
                    ConnectionKind::Ssh,
                    self.host.clone().unwrap_or_default(),
                    self.port,
                );
                conn.username = self.username.clone();
                conn.ssh_options = Some(SshOptions {
                    identity_file: self.identity_file.clone(),
                    proxy_jump: self.ssh_jump.clone(),
                    identities_only: None,
                    host_alias: Some(self.name.clone()),
                });
                conn
            }
        }
    }
}

/// 统一老工具配置解析结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyImportParseResult {
    /// 来源格式。
    pub format: LegacyImportFormat,
    /// 解析出的非敏感连接候选条目（均默认 `Environment::Unknown`）。
    pub entries: Vec<LegacyImportEntry>,
    /// 被跳过的条目说明（例如不支持的数据库/协议类型，绝不含凭据）。
    pub skipped: Vec<String>,
    /// 非致命告警（例如非法端口、丢弃内联私钥提示等，绝不含凭据）。
    pub warnings: Vec<String>,
}

/// 单条老工具导入候选结合环境预标规则后的预演明细。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyImportPreviewItem {
    /// 解析出的非敏感连接条目。
    pub entry: LegacyImportEntry,
    /// 导入默认环境（固定为 `Environment::Unknown`）。
    pub default_environment: Environment,
    /// 按规则预标的建议环境（未命中任何规则时保持 `Environment::Unknown`）。
    pub suggested_environment: Environment,
    /// 命中的首条规则名称。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_rule: Option<String>,
    /// 相对默认 `Unknown` 是否构成保护等级降级（如 `Unknown` -> `Dev`/`Test`/`Staging`）。
    pub is_downgrade_from_default: bool,
    /// 是否脱离生产/未标注保护等级。
    pub leaves_prod_protection: bool,
}

/// 老工具导入的完整受影响连接预演清单（纯计算、不改库，供人工二次确认与审计展示）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyImportPreview {
    /// 来源格式。
    pub format: LegacyImportFormat,
    /// 按解析顺序排列的全部受影响连接明细（绝不省略）。
    pub items: Vec<LegacyImportPreviewItem>,
    /// 解析阶段被跳过的条目说明。
    pub skipped: Vec<String>,
    /// 解析阶段的非致命告警。
    pub warnings: Vec<String>,
    /// 预计赋予非 `Unknown` 环境的条目数。
    pub tagged_count: usize,
    /// 相对默认 `Unknown` 构成保护等级降级的条目数。
    pub downgrade_count: usize,
    /// 脱离生产/未标注保护等级的条目数。
    pub prod_downgrade_count: usize,
    /// 含原工具凭据提示、需人工补录或确认另存钥匙串的条目数。
    pub secret_hint_count: usize,
    /// 是否需要人工二次确认（存在任意非 `Unknown` 预标、降级或凭据补录提示时为 `true`）。
    pub requires_confirmation: bool,
}

impl LegacyImportPreview {
    /// 将预演清单按建议环境转为待导入选择项（赋予非 `Unknown` 环境时仅限 `Principal::Human`）。
    pub fn to_selections(&self) -> Vec<LegacyImportSelection> {
        self.items
            .iter()
            .map(LegacyImportSelection::from_preview_item)
            .collect()
    }

    /// 将预演清单转为全部保持安全默认 `Environment::Unknown` 的待导入选择项。
    pub fn to_unknown_selections(&self) -> Vec<LegacyImportSelection> {
        self.items
            .iter()
            .map(|item| LegacyImportSelection::from_entry(item.entry.clone()))
            .collect()
    }
}

/// 单条待落库的老工具导入项（含目标环境选择）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyImportSelection {
    /// 非敏感连接条目。
    pub entry: LegacyImportEntry,
    /// 导入时赋予的目标环境（默认 `Environment::Unknown`；非 `Unknown` 仅限 `Principal::Human`）。
    pub target_environment: Environment,
}

impl LegacyImportSelection {
    /// 构造保持默认 `Environment::Unknown` 的导入项。
    pub fn from_entry(entry: LegacyImportEntry) -> Self {
        Self {
            entry,
            target_environment: Environment::Unknown,
        }
    }

    /// 按预演项的建议环境构造导入项。
    pub fn from_preview_item(item: &LegacyImportPreviewItem) -> Self {
        Self {
            entry: item.entry.clone(),
            target_environment: item.suggested_environment,
        }
    }

    /// 显式指定目标环境（非 `Unknown` 仅允许由 `Principal::Human` 执行导入）。
    pub fn with_environment(entry: LegacyImportEntry, target_environment: Environment) -> Self {
        Self {
            entry,
            target_environment,
        }
    }
}

/// 单条需要人工后续补录或确认另存钥匙串的凭据提示项（不含任何凭据内容）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacySecretHintItem {
    /// 已导入连接引用。
    pub connection_ref: ConnectionRef,
    /// 连接名称。
    pub connection_name: String,
    /// 连接类型。
    pub kind: ConnectionKind,
    /// 来源老工具格式。
    pub source_format: LegacyImportFormat,
}

/// 老工具批量导入结果报告（供 UI 反馈与审计留痕）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyImportReport {
    /// 已落库的非敏感连接记录（`has_secret` 均为 `false`）。
    pub imported: Vec<ConnectionRecord>,
    /// 对应的安全连接摘要列表。
    pub summaries: Vec<ConnectionSummary>,
    /// 导入时的完整环境标签变更清单（按请求顺序，绝不省略）。
    pub environment_changes: EnvironmentChangePlan,
    /// 源配置中检测到凭据提示、需人工后续补录或确认另存系统钥匙串的连接清单。
    pub pending_secret_hints: Vec<LegacySecretHintItem>,
}

/// 统一只读解析入口：从内存文本解析指定老工具格式的非敏感连接配置（零磁盘访问）。
pub fn parse_legacy_import(
    format: LegacyImportFormat,
    content: &str,
) -> Result<LegacyImportParseResult, VaultError> {
    if content.len() > MAX_LEGACY_IMPORT_BYTES {
        return Err(VaultError::InvalidInput(format!(
            "导入内容超过大小上限（{} 字节）",
            MAX_LEGACY_IMPORT_BYTES
        )));
    }
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    if content.trim().is_empty() {
        return Err(VaultError::InvalidInput(format!(
            "{format} 导入内容为空，无法解析连接配置"
        )));
    }

    match format {
        LegacyImportFormat::NavicatNcx => parse_navicat_ncx(content),
        LegacyImportFormat::DbeaverJson => parse_dbeaver_json(content),
        LegacyImportFormat::XshellXsh => parse_xshell_xsh(content),
        LegacyImportFormat::SecureCrtIni => parse_securecrt_ini(content),
        LegacyImportFormat::TermiusJson => parse_termius_json(content),
    }
}

/// 只读加载磁盘上的老工具导出文件并解析（绝不读取任何关联私钥文件正文）。
pub fn parse_legacy_import_file(
    format: LegacyImportFormat,
    path: impl AsRef<Path>,
) -> Result<LegacyImportParseResult, VaultError> {
    let path = path.as_ref();
    let file = File::open(path).map_err(|e| {
        VaultError::InvalidInput(format!("无法访问导入文件 '{}'：{e}", path.display()))
    })?;
    let meta = file.metadata().map_err(|e| {
        VaultError::InvalidInput(format!("无法获取导入文件元信息 '{}'：{e}", path.display()))
    })?;
    if !meta.is_file() {
        return Err(VaultError::InvalidInput(format!(
            "导入路径 '{}' 不是普通文件",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    file.take(MAX_LEGACY_IMPORT_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            VaultError::InvalidInput(format!("无法读取导入文件 '{}'：{e}", path.display()))
        })?;
    if buf.len() > MAX_LEGACY_IMPORT_BYTES {
        return Err(VaultError::InvalidInput(format!(
            "导入文件 '{}' 超过大小上限（{} 字节）",
            path.display(),
            MAX_LEGACY_IMPORT_BYTES
        )));
    }
    let content = String::from_utf8(buf).map_err(|_| {
        VaultError::InvalidInput(format!(
            "导入文件 '{}' 不是有效的 UTF-8 文本",
            path.display()
        ))
    })?;
    parse_legacy_import(format, &content)
}

/// 复用既有 [`EnvironmentTagRule`]（即 [`EnvironmentRule`]）对解析结果进行纯只读预演，
/// 默认保持 `Environment::Unknown`，输出完整受影响连接清单供人工二次确认与审计。
pub fn preview_legacy_import(
    parsed: &LegacyImportParseResult,
    rules: &[EnvironmentTagRule],
) -> LegacyImportPreview {
    let mut items = Vec::with_capacity(parsed.entries.len());
    for entry in &parsed.entries {
        let matched = rules.iter().find(|rule| rule_matches(entry, &rule.matcher));
        let (suggested_environment, matched_rule) = match matched {
            Some(rule) => (rule.target, Some(rule.name.clone())),
            None => (Environment::Unknown, None),
        };
        let is_downgrade_from_default =
            is_environment_downgrade(Environment::Unknown, suggested_environment);
        let leaves_prod_protection =
            Environment::Unknown.is_prod_like() && !suggested_environment.is_prod_like();
        items.push(LegacyImportPreviewItem {
            entry: entry.clone(),
            default_environment: Environment::Unknown,
            suggested_environment,
            matched_rule,
            is_downgrade_from_default,
            leaves_prod_protection,
        });
    }

    let tagged_count = items
        .iter()
        .filter(|i| i.suggested_environment != Environment::Unknown)
        .count();
    let downgrade_count = items.iter().filter(|i| i.is_downgrade_from_default).count();
    let prod_downgrade_count = items.iter().filter(|i| i.leaves_prod_protection).count();
    let secret_hint_count = items
        .iter()
        .filter(|i| i.entry.has_imported_secret_hint)
        .count();
    let requires_confirmation = tagged_count > 0 || downgrade_count > 0 || secret_hint_count > 0;

    LegacyImportPreview {
        format: parsed.format,
        items,
        skipped: parsed.skipped.clone(),
        warnings: parsed.warnings.clone(),
        tagged_count,
        downgrade_count,
        prod_downgrade_count,
        secret_hint_count,
        requires_confirmation,
    }
}

/// 便捷入口：一次性完成老工具配置解析与环境规则预演（纯只读、不写库）。
pub fn parse_and_preview_legacy_import(
    format: LegacyImportFormat,
    content: &str,
    rules: &[EnvironmentTagRule],
) -> Result<LegacyImportPreview, VaultError> {
    let parsed = parse_legacy_import(format, content)?;
    Ok(preview_legacy_import(&parsed, rules))
}

/// 受控批量导入老工具非敏感连接元数据，并按权限守卫应用目标环境标签。
///
/// 安全约束：
/// - 任意条目指定了非 `Environment::Unknown` 的目标环境时，**写库前**即强制校验 `Principal::Human`，
///   非人工主体（`BuiltinAgent`、`AcpAgent`、`McpClient`、`Cli` 含 tty/notty）一律硬拒绝且零落库；
/// - 绝不向 SQLite 或钥匙串写入任何导入源中的明文/加密密码（`has_secret` 一律初始化为 `false`，
///   含凭据提示的条目记录在 [`LegacyImportReport::pending_secret_hints`] 交由人工补录或确认另存钥匙串）；
/// - 返回完整 [`EnvironmentChangePlan`] 供上层审计留痕。
pub async fn import_legacy_connections<S: SecretStore>(
    vault: &Vault<S>,
    principal: &Principal,
    selections: &[LegacyImportSelection],
) -> Result<LegacyImportReport, VaultError> {
    import_legacy_connections_to_store(vault.connections(), principal, selections).await
}

/// 直接向 [`ConnectionStore`] 受控批量导入老工具非敏感连接元数据。
pub async fn import_legacy_connections_to_store(
    store: &ConnectionStore,
    principal: &Principal,
    selections: &[LegacyImportSelection],
) -> Result<LegacyImportReport, VaultError> {
    let assigns_non_unknown = selections
        .iter()
        .any(|sel| sel.target_environment != Environment::Unknown);
    if assigns_non_unknown {
        ensure_human_for_environment_change(principal)?;
    }

    if selections.is_empty() {
        return Ok(LegacyImportReport {
            imported: Vec::new(),
            summaries: Vec::new(),
            environment_changes: EnvironmentChangePlan::from_items(Vec::new()),
            pending_secret_hints: Vec::new(),
        });
    }

    // 预校验并转换为 NewConnection（确保不含私钥正文、空字段或非法端口）
    let mut inputs = Vec::with_capacity(selections.len());
    for sel in selections {
        let conn = sel.entry.to_new_connection().validate_and_normalize()?;
        inputs.push(conn);
    }

    // 第一步：原子批量写入非敏感元数据（均默认 Environment::Unknown、has_secret = false）
    let created = store.create_connections_batch(inputs).await?;

    // 第二步：若存在非 Unknown 目标环境，经 Principal::Human 守卫原子批量标环境
    let (imported, environment_changes) = if assigns_non_unknown {
        let updates: Vec<(ConnectionRef, Environment)> = created
            .iter()
            .zip(selections)
            .map(|(rec, sel)| (rec.connection_ref(), sel.target_environment))
            .collect();

        let plan = match store.batch_set_environment(principal, &updates).await {
            Ok(plan) => plan,
            Err(err) => {
                // 防御性回滚：环境变更失败时清理本批次新建记录，避免残留半截状态
                for rec in &created {
                    let _ = store.delete_connection(rec.connection_ref()).await;
                }
                return Err(err);
            }
        };

        let mut refreshed = Vec::with_capacity(created.len());
        for rec in &created {
            refreshed.push(store.get_connection(rec.connection_ref()).await?);
        }
        (refreshed, plan)
    } else {
        let items: Vec<EnvironmentChangeItem> = created
            .iter()
            .map(|rec| EnvironmentChangeItem::from_record(rec, Environment::Unknown))
            .collect();
        (created, EnvironmentChangePlan::from_items(items))
    };

    let summaries = imported.iter().map(ConnectionRecord::to_summary).collect();
    let pending_secret_hints = imported
        .iter()
        .zip(selections)
        .filter(|(_, sel)| sel.entry.has_imported_secret_hint)
        .map(|(rec, sel)| LegacySecretHintItem {
            connection_ref: rec.connection_ref(),
            connection_name: rec.name.clone(),
            kind: rec.kind,
            source_format: sel.entry.source_format,
        })
        .collect();

    Ok(LegacyImportReport {
        imported,
        summaries,
        environment_changes,
        pending_secret_hints,
    })
}

impl<S: SecretStore> Vault<S> {
    /// 顶层门面便捷方法：受控批量导入老工具非敏感连接元数据。
    pub async fn import_legacy_connections(
        &self,
        principal: &Principal,
        selections: &[LegacyImportSelection],
    ) -> Result<LegacyImportReport, VaultError> {
        import_legacy_connections(self, principal, selections).await
    }
}

// ============================================================================
// 环境规则匹配（与 ssh_config.rs 语义对齐）
// ============================================================================

fn rule_matches(entry: &LegacyImportEntry, matcher: &EnvironmentRuleMatcher) -> bool {
    match matcher {
        EnvironmentRuleMatcher::AliasPattern { pattern } => glob_match_ci(pattern, &entry.name),
        EnvironmentRuleMatcher::HostPattern { pattern } => entry
            .host
            .as_deref()
            .is_some_and(|host| glob_match_ci(pattern, host)),
        EnvironmentRuleMatcher::Ipv4Cidr { cidr } => entry
            .host
            .as_deref()
            .is_some_and(|host| ipv4_in_cidr(host, cidr)),
        EnvironmentRuleMatcher::ProxyJumpPattern { pattern } => entry
            .ssh_jump
            .as_deref()
            .is_some_and(|jump| glob_match_ci(pattern, jump)),
    }
}

/// 迭代式双指针通配符匹配（`*` 匹配任意长度、`?` 匹配单字符，大小写不敏感，无指数回溯）。
fn glob_match_ci(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().map(|c| c.to_ascii_lowercase()).collect();
    let t: Vec<char> = text.chars().map(|c| c.to_ascii_lowercase()).collect();

    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(star) = star_idx {
            pi = star + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn ipv4_in_cidr(host: &str, cidr: &str) -> bool {
    let Ok(ip) = host.parse::<Ipv4Addr>() else {
        return false;
    };
    let Some((net_str, prefix_str)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(net) = net_str.parse::<Ipv4Addr>() else {
        return false;
    };
    let Ok(prefix) = prefix_str.parse::<u32>() else {
        return false;
    };
    if prefix > 32 {
        return false;
    }
    if prefix == 0 {
        return true;
    }
    let mask = !0u32 << (32 - prefix);
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

// ============================================================================
// 共享安全校验、敏感字段探测与辅助函数
// ============================================================================

/// 判断值是否疑似包含内联私钥正文（PEM / PuTTY PPK 等）。
fn looks_like_private_key_material(value: &str) -> bool {
    let upper = value.to_ascii_uppercase();
    (upper.contains("-----BEGIN") && upper.contains("PRIVATE KEY"))
        || upper.contains("PUTTY-USER-KEY-FILE-")
        || upper.contains("OPENSSH PRIVATE KEY")
}

/// 判断字段名是否代表密码/口令/令牌等敏感凭据值（排除布尔标记与认证方式名）。
fn is_secret_field_name(key: &str) -> bool {
    let compact: String = key
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if compact.is_empty() {
        return false;
    }

    // 显式排除保存开关、提示开关与认证方法列表等非凭据元数据键
    const NON_SECRET_PATTERNS: &[&str] = &[
        "savepassword",
        "storepassword",
        "rememberpassword",
        "promptpassword",
        "promptforpassword",
        "askpassword",
        "usepassword",
        "haspassword",
        "encryptpassword",
        "authentications",
        "authenmethod",
        "authmethod",
        "authenticationmethod",
        "passwordexpire",
        "passwordpolicy",
    ];
    if NON_SECRET_PATTERNS.iter().any(|pat| compact.contains(pat)) {
        return false;
    }

    const SECRET_EXACT_OR_SUFFIX: &[&str] = &[
        "password",
        "passwordv2",
        "passwd",
        "pwd",
        "passphrase",
        "passphrasev2",
        "secret",
        "token",
        "apikey",
        "credential",
        "credentials",
        "privatekeycontent",
        "privatekeyvalue",
        "privkeyvalue",
        "keycontent",
        "keyvalue",
        "privatekeybody",
        "sshprivatekeycontent",
    ];

    SECRET_EXACT_OR_SUFFIX
        .iter()
        .any(|pat| compact == *pat || compact.ends_with(pat))
        || compact.starts_with("password")
        || compact.starts_with("passphrase")
        || compact.starts_with("secret")
}

/// 判断文本是否疑似携带内联 URL 凭据（如 `user:pass@`、`password=`、`://`）或私钥材料。
fn looks_like_inline_credential_or_uri(value: &str) -> bool {
    if looks_like_private_key_material(value) || value.contains("://") {
        return true;
    }
    if let Some((before_at, _)) = value.rsplit_once('@')
        && before_at.contains(':')
    {
        return true;
    }
    let lower = value.to_ascii_lowercase();
    const INLINE_SECRET_MARKERS: &[&str] = &[
        "password=",
        "passwd=",
        "pwd=",
        "passphrase=",
        "secret=",
        "token=",
        "apikey=",
        "api_key=",
        "hexkey=",
    ];
    INLINE_SECRET_MARKERS.iter().any(|pat| lower.contains(pat))
}

/// 将外部文本清洗为可安全写入 `warnings` / `skipped` 的诊断标签：
/// 命中内联私钥、凭据片段、控制字符或超长时替换为固定占位符，绝不回显原文。
fn safe_diagnostic_label<'a>(raw: &'a str, secret_hint: Option<&mut bool>) -> &'a str {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "<unnamed>";
    }
    if looks_like_inline_credential_or_uri(trimmed) {
        if let Some(flag) = secret_hint {
            *flag = true;
        }
        return "<redacted-secret>";
    }
    if trimmed.len() > 64 || trimmed.chars().any(char::is_control) {
        return "<sanitized>";
    }
    trimmed
}

/// 清洗单行非敏感文本：剔除多行内容、空字节与内联私钥材料（绝不在告警中回显原文）。
fn sanitize_optional_text(
    raw: Option<String>,
    field_label: &str,
    warnings: &mut Vec<String>,
    secret_hint: &mut bool,
) -> Option<String> {
    let value = raw?;
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if looks_like_private_key_material(trimmed) {
        *secret_hint = true;
        warnings.push(format!(
            "{field_label} 检测到内联私钥内容，出于安全策略已丢弃（仅允许保存路径或名称摘要）"
        ));
        return None;
    }
    if validate_safe_single_line(field_label, trimmed).is_err() {
        warnings.push(format!("{field_label} 包含非法控制字符或换行符，已忽略"));
        return None;
    }
    Some(trimmed.to_owned())
}

/// 解析非空端口文本（1..=65535），错误时不回显原始输入文本以防列错位泄露敏感值。
fn parse_port_str(raw: &str, context: &str, warnings: &mut Vec<String>) -> Option<u16> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.parse::<u16>() {
        Ok(port) if port > 0 => Some(port),
        _ => {
            warnings.push(format!("{context} 端口号非法（须为 1..=65535），已忽略"));
            None
        }
    }
}

/// 解析 JSON 中的端口号（支持数字或字符串，绝不回显原始值）。
fn parse_port_json(val: &Value, context: &str, warnings: &mut Vec<String>) -> Option<u16> {
    match val {
        Value::Null => None,
        Value::Number(n) => match n.as_u64().and_then(|v| u16::try_from(v).ok()) {
            Some(p) if p > 0 => Some(p),
            _ => {
                warnings.push(format!("{context} 端口号非法（须为 1..=65535），已忽略"));
                None
            }
        },
        Value::String(s) => parse_port_str(s, context, warnings),
        _ => {
            warnings.push(format!("{context} 端口字段类型非法，已忽略"));
            None
        }
    }
}

/// 安全解析 JSON：若语法非法，仅报告行号、列号与错误类别，绝不回显输入文本片段。
fn parse_json_sanitized(format_label: &str, content: &str) -> Result<Value, VaultError> {
    serde_json::from_str::<Value>(content).map_err(|err| {
        VaultError::InvalidInput(format!(
            "{format_label} JSON 解析失败（第 {} 行，第 {} 列，类别：{:?}）",
            err.line(),
            err.column(),
            err.classify()
        ))
    })
}

fn parse_bool_flag(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn format_ssh_jump(user: Option<&str>, host: Option<&str>, port: Option<u16>) -> Option<String> {
    let host = host.map(str::trim).filter(|s| !s.is_empty())?;
    let mut out = String::new();
    if !host.contains('@')
        && let Some(u) = user.map(str::trim).filter(|s| !s.is_empty())
    {
        out.push_str(u);
        out.push('@');
    }
    out.push_str(host);
    // 若 host 已带端口（例如 host:22 或 [::1]:22），不重复拼接
    let host_has_port = if host.starts_with('[') {
        host.contains("]:")
    } else {
        host.contains(':')
    };
    if !host_has_port && let Some(p) = port {
        out.push(':');
        out.push_str(&p.to_string());
    }
    Some(out)
}

fn is_placeholder_none(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    lower.is_empty() || matches!(lower.as_str(), "none" | "null" | "global" | "0" | "false")
}

/// 递归扫描 JSON 值中是否存在非空敏感字段（仅返回布尔值，绝不复制原文）。
fn json_contains_secret_hint(value: &Value, depth: usize) -> bool {
    if depth > MAX_NESTING_DEPTH {
        return false;
    }
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if is_secret_field_name(k) {
                    if json_value_non_empty_secret(v) {
                        return true;
                    }
                    continue;
                }
                if k.eq_ignore_ascii_case("private_key") || k.eq_ignore_ascii_case("privateKey") {
                    if json_value_non_empty_secret(v) {
                        return true;
                    }
                    continue;
                }
                if json_contains_secret_hint(v, depth + 1) {
                    return true;
                }
            }
            false
        }
        Value::Array(items) => items
            .iter()
            .any(|item| json_contains_secret_hint(item, depth + 1)),
        Value::String(s) => looks_like_private_key_material(s),
        _ => false,
    }
}

fn json_value_non_empty_secret(value: &Value) -> bool {
    match value {
        Value::String(s) => !s.trim().is_empty(),
        Value::Number(_) => true,
        Value::Array(arr) => !arr.is_empty(),
        Value::Object(map) => !map.is_empty(),
        Value::Bool(_) | Value::Null => false,
    }
}

fn json_str(map: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(val) = map.get(*key) {
            match val {
                Value::String(s) if !s.trim().is_empty() => return Some(s.trim().to_owned()),
                Value::Number(n) => return Some(n.to_string()),
                _ => {}
            }
        }
    }
    None
}

// ============================================================================
// 1. Navicat `.ncx` XML 解析器（纯 Rust，禁 DOCTYPE/XXE）
// ============================================================================

#[derive(Default)]
struct NavicatRawConn {
    name: Option<String>,
    conn_type: Option<String>,
    host: Option<String>,
    port: Option<String>,
    database: Option<String>,
    username: Option<String>,
    file_path: Option<String>,
    ssh_enabled: Option<bool>,
    ssh_host: Option<String>,
    ssh_port: Option<String>,
    ssh_user: Option<String>,
    ssh_identity_file: Option<String>,
    has_secret_hint: bool,
    group: Option<String>,
}

impl NavicatRawConn {
    fn apply_field(&mut self, key: &str, value: &str, warnings: &mut Vec<String>) {
        let trimmed = value.trim();
        let key_lower = key.to_ascii_lowercase();

        if is_secret_field_name(key) {
            if !trimmed.is_empty() {
                self.has_secret_hint = true;
            }
            return;
        }

        if trimmed.is_empty() {
            return;
        }

        match key_lower.as_str() {
            "connectionname" | "name" => {
                if self.name.is_none() {
                    self.name = Some(trimmed.to_owned());
                }
            }
            "conntype" | "type" | "connectiontype" => {
                if self.conn_type.is_none() {
                    self.conn_type = Some(trimmed.to_owned());
                }
            }
            "host" | "hostname" | "server" => {
                if self.host.is_none() {
                    self.host = Some(trimmed.to_owned());
                }
            }
            "port" => {
                if self.port.is_none() {
                    self.port = Some(trimmed.to_owned());
                }
            }
            "database" | "initialdatabase" | "defaultdatabase" | "databasename" => {
                if self.database.is_none() {
                    self.database = Some(trimmed.to_owned());
                }
            }
            "username" | "user" => {
                if self.username.is_none() {
                    self.username = Some(trimmed.to_owned());
                }
            }
            "databasefilename" | "filename" | "filepath" | "sqlitefile" => {
                if self.file_path.is_none() {
                    self.file_path = Some(trimmed.to_owned());
                }
            }
            "ssh" | "usessh" | "ssh_enabled" => {
                self.ssh_enabled = parse_bool_flag(trimmed);
            }
            "ssh_host" | "sshhost" => {
                if self.ssh_host.is_none() {
                    self.ssh_host = Some(trimmed.to_owned());
                }
            }
            "ssh_port" | "sshport" => {
                if self.ssh_port.is_none() {
                    self.ssh_port = Some(trimmed.to_owned());
                }
            }
            "ssh_username" | "ssh_user" | "sshusername" | "sshuser" => {
                if self.ssh_user.is_none() {
                    self.ssh_user = Some(trimmed.to_owned());
                }
            }
            "ssh_privatekey" | "ssh_publickey" | "ssh_keyfile" | "ssh_identityfile"
            | "sshprivatekey" | "sshpublickey" => {
                if looks_like_private_key_material(trimmed) {
                    self.has_secret_hint = true;
                    warnings
                        .push("Navicat SSH 密钥字段检测到内联私钥正文，出于安全策略已丢弃".into());
                } else if self.ssh_identity_file.is_none() {
                    self.ssh_identity_file = Some(trimmed.to_owned());
                }
            }
            _ => {
                if looks_like_private_key_material(trimmed) {
                    self.has_secret_hint = true;
                    warnings.push("Navicat 配置字段检测到内联私钥正文，出于安全策略已丢弃".into());
                }
            }
        }
    }

    fn finalize(
        self,
        index: usize,
        entries: &mut Vec<LegacyImportEntry>,
        skipped: &mut Vec<String>,
        warnings: &mut Vec<String>,
    ) {
        let Some(raw_type) = self.conn_type.as_deref() else {
            skipped.push(format!("Navicat 第 {index} 条连接缺少 ConnType，已跳过"));
            return;
        };

        let kind = match raw_type.trim().to_ascii_uppercase().as_str() {
            "MYSQL" | "MARIADB" => ConnectionKind::Mysql,
            "PGSQL" | "POSTGRESQL" | "POSTGRES" => ConnectionKind::Postgres,
            "SQLITE" | "SQLITE3" => ConnectionKind::Sqlite,
            "REDIS" => ConnectionKind::Redis,
            other => {
                let safe_label = self
                    .name
                    .as_deref()
                    .map(|s| safe_diagnostic_label(s, None))
                    .unwrap_or("<unnamed>");
                let safe_type = safe_diagnostic_label(other, None);
                skipped.push(format!(
                    "Navicat 连接 '{safe_label}' 类型 '{safe_type}' 暂不支持，已跳过"
                ));
                return;
            }
        };

        let mut secret_hint = self.has_secret_hint;
        let group = sanitize_optional_text(self.group, "Navicat 分组", warnings, &mut secret_hint);

        let ssh_active = self.ssh_enabled.unwrap_or(self.ssh_host.is_some());
        let (ssh_jump, identity_file) = if ssh_active {
            let jump_host = sanitize_optional_text(
                self.ssh_host,
                "Navicat SSH_Host",
                warnings,
                &mut secret_hint,
            );
            let jump_user = sanitize_optional_text(
                self.ssh_user,
                "Navicat SSH_UserName",
                warnings,
                &mut secret_hint,
            );
            let jump_port = self
                .ssh_port
                .as_deref()
                .and_then(|p| parse_port_str(p, "Navicat SSH_Port", warnings));
            let jump = format_ssh_jump(jump_user.as_deref(), jump_host.as_deref(), jump_port);
            let id_file = sanitize_optional_text(
                self.ssh_identity_file,
                "Navicat SSH 密钥路径",
                warnings,
                &mut secret_hint,
            );
            (jump, id_file)
        } else {
            (None, None)
        };

        match kind {
            ConnectionKind::Sqlite => {
                let file_raw = self.file_path.or(self.database);
                let Some(file_path) = sanitize_optional_text(
                    file_raw,
                    "Navicat SQLite FileName",
                    warnings,
                    &mut secret_hint,
                ) else {
                    warnings.push(format!(
                        "Navicat 第 {index} 条 SQLite 连接缺少有效文件路径，已跳过"
                    ));
                    return;
                };
                let name_raw = self.name.or_else(|| Some(file_path.clone()));
                let Some(name) = sanitize_optional_text(
                    name_raw,
                    "Navicat ConnectionName",
                    warnings,
                    &mut secret_hint,
                ) else {
                    warnings.push(format!("Navicat 第 {index} 条连接名称非法，已跳过"));
                    return;
                };
                entries.push(LegacyImportEntry {
                    source_format: LegacyImportFormat::NavicatNcx,
                    source_group: group,
                    name,
                    kind: ConnectionKind::Sqlite,
                    host: None,
                    port: None,
                    database: None,
                    username: None,
                    file_path: Some(file_path),
                    ssh_jump,
                    identity_file,
                    has_imported_secret_hint: secret_hint,
                    default_environment: Environment::Unknown,
                });
            }
            ConnectionKind::Mysql | ConnectionKind::Postgres | ConnectionKind::Redis => {
                let Some(host) =
                    sanitize_optional_text(self.host, "Navicat Host", warnings, &mut secret_hint)
                else {
                    warnings.push(format!(
                        "Navicat 第 {index} 条 {kind} 连接缺少有效主机地址，已跳过"
                    ));
                    return;
                };
                let name_raw = self.name.or_else(|| Some(host.clone()));
                let Some(name) = sanitize_optional_text(
                    name_raw,
                    "Navicat ConnectionName",
                    warnings,
                    &mut secret_hint,
                ) else {
                    warnings.push(format!("Navicat 第 {index} 条连接名称非法，已跳过"));
                    return;
                };
                let port = self
                    .port
                    .as_deref()
                    .and_then(|p| parse_port_str(p, &format!("Navicat 连接 '{name}'"), warnings));
                let database = sanitize_optional_text(
                    self.database,
                    "Navicat Database",
                    warnings,
                    &mut secret_hint,
                );
                let username = sanitize_optional_text(
                    self.username,
                    "Navicat UserName",
                    warnings,
                    &mut secret_hint,
                );

                entries.push(LegacyImportEntry {
                    source_format: LegacyImportFormat::NavicatNcx,
                    source_group: group,
                    name,
                    kind,
                    host: Some(host),
                    port,
                    database,
                    username,
                    file_path: None,
                    ssh_jump,
                    identity_file,
                    has_imported_secret_hint: secret_hint,
                    default_environment: Environment::Unknown,
                });
            }
            ConnectionKind::Ssh => {}
        }
    }
}

struct XmlScanner<'a> {
    src: &'a str,
    pos: usize,
    line: usize,
}

impl<'a> XmlScanner<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            line: 1,
        }
    }

    fn remaining(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn advance_bytes(&mut self, n: usize) {
        let slice = &self.src[self.pos..self.pos + n];
        self.line += slice.bytes().filter(|&b| b == b'\n').count();
        self.pos += n;
    }

    fn skip_ws(&mut self) {
        while let Some(ch) = self.remaining().chars().next() {
            if ch.is_ascii_whitespace() {
                self.advance_bytes(ch.len_utf8());
            } else {
                break;
            }
        }
    }

    fn parse_name(&mut self) -> Result<&'a str, VaultError> {
        let start = self.pos;
        let rem = self.remaining();
        let mut iter = rem.char_indices();
        match iter.next() {
            Some((_, ch)) if ch.is_ascii_alphabetic() || ch == '_' || ch == ':' => {}
            _ => {
                return Err(VaultError::InvalidInput(format!(
                    "Navicat .ncx XML 第 {} 行标签或属性名非法",
                    self.line
                )));
            }
        }
        let mut len = rem.chars().next().map_or(0, char::len_utf8);
        for (idx, ch) in iter {
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | ':') {
                len = idx + ch.len_utf8();
            } else {
                break;
            }
        }
        self.advance_bytes(len);
        Ok(&self.src[start..start + len])
    }

    fn parse_quoted_attr_value(&mut self) -> Result<String, VaultError> {
        let quote = match self.remaining().chars().next() {
            Some('"') => '"',
            Some('\'') => '\'',
            _ => {
                return Err(VaultError::InvalidInput(format!(
                    "Navicat .ncx XML 第 {} 行属性值缺少引号",
                    self.line
                )));
            }
        };
        let start_line = self.line;
        self.advance_bytes(1);
        let val_start = self.pos;
        let Some(rel_end) = self.remaining().find(quote) else {
            return Err(VaultError::InvalidInput(format!(
                "Navicat .ncx XML 第 {start_line} 行属性值引号未闭合"
            )));
        };
        let raw_val = &self.src[val_start..val_start + rel_end];
        self.advance_bytes(rel_end + 1);
        decode_xml_entities(raw_val, start_line)
    }
}

fn decode_xml_entities(raw: &str, line: usize) -> Result<String, VaultError> {
    if !raw.contains('&') {
        return Ok(raw.to_owned());
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after_amp = &rest[amp_idx + 1..];
        let Some(semi_idx) = after_amp.find(';') else {
            return Err(VaultError::InvalidInput(format!(
                "Navicat .ncx XML 第 {line} 行包含未闭合的实体引用"
            )));
        };
        let entity = &after_amp[..semi_idx];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if entity.starts_with('#') => {
                let code = if let Some(hex) = entity
                    .strip_prefix("#x")
                    .or_else(|| entity.strip_prefix("#X"))
                {
                    u32::from_str_radix(hex, 16).ok()
                } else {
                    entity[1..].parse::<u32>().ok()
                };
                let ch = code.filter(|&c| c != 0).and_then(char::from_u32);
                let Some(decoded) = ch else {
                    return Err(VaultError::InvalidInput(format!(
                        "Navicat .ncx XML 第 {line} 行包含非法字符实体引用"
                    )));
                };
                out.push(decoded);
            }
            _ => {
                return Err(VaultError::InvalidInput(format!(
                    "Navicat .ncx XML 第 {line} 行包含不支持的实体引用"
                )));
            }
        }
        rest = &after_amp[semi_idx + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn apply_navicat_child_attrs(
    conn: &mut NavicatRawConn,
    tag_name: &str,
    attrs: &[(String, String)],
    warnings: &mut Vec<String>,
) {
    let is_ssh_tag = tag_name.eq_ignore_ascii_case("ssh");
    let tag_is_secret = is_secret_field_name(tag_name);
    for (k, v) in attrs {
        let trimmed = v.trim();
        if is_secret_field_name(k) || (tag_is_secret && !trimmed.is_empty()) {
            if !trimmed.is_empty() {
                conn.has_secret_hint = true;
            }
            continue;
        }
        if looks_like_private_key_material(trimmed) {
            conn.has_secret_hint = true;
            warnings.push("Navicat 子元素属性检测到内联私钥正文，出于安全策略已丢弃".into());
            continue;
        }
        if is_ssh_tag {
            match k.to_ascii_lowercase().as_str() {
                "host" | "hostname" => conn.apply_field("SSH_Host", trimmed, warnings),
                "port" => conn.apply_field("SSH_Port", trimmed, warnings),
                "username" | "user" => conn.apply_field("SSH_UserName", trimmed, warnings),
                "privatekey" | "publickey" | "keyfile" | "identityfile" => {
                    conn.apply_field("SSH_PrivateKey", trimmed, warnings)
                }
                "enabled" | "use" => conn.apply_field("SSH", trimmed, warnings),
                _ => conn.apply_field(k, trimmed, warnings),
            }
        } else {
            conn.apply_field(k, trimmed, warnings);
        }
    }
}

fn parse_navicat_ncx(content: &str) -> Result<LegacyImportParseResult, VaultError> {
    let mut scanner = XmlScanner::new(content);
    let mut stack: Vec<String> = Vec::new();
    let mut folder_stack: Vec<(String, usize)> = Vec::new();
    let mut root_seen = false;
    let mut root_closed = false;

    let mut current_conn: Option<NavicatRawConn> = None;
    let mut conn_depth: Option<usize> = None;
    let mut current_child_field: Option<(String, usize)> = None;
    let mut current_child_text = String::new();
    let mut conn_count: usize = 0;

    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    let mut warnings = Vec::new();

    while !scanner.is_eof() {
        let rem = scanner.remaining();
        if let Some(lt_idx) = rem.find('<') {
            if lt_idx > 0 {
                let text = &rem[..lt_idx];
                let text_line = scanner.line;
                scanner.advance_bytes(lt_idx);
                if current_child_field
                    .as_ref()
                    .is_some_and(|(_, depth)| *depth + 1 == stack.len())
                {
                    let decoded = decode_xml_entities(text, text_line)?;
                    current_child_text.push_str(&decoded);
                } else if !text.trim().is_empty() && (!root_seen || root_closed) {
                    return Err(VaultError::InvalidInput(format!(
                        "Navicat .ncx XML 第 {text_line} 行根元素之外存在多余文本"
                    )));
                }
            }
        } else {
            let tail = rem.trim();
            if !tail.is_empty() {
                return Err(VaultError::InvalidInput(format!(
                    "Navicat .ncx XML 第 {} 行末尾存在未包裹文本",
                    scanner.line
                )));
            }
            break;
        }

        let tag_line = scanner.line;
        let rem = scanner.remaining();

        // XML 注释
        if rem.starts_with("<!--") {
            scanner.advance_bytes(4);
            let Some(end_idx) = scanner.remaining().find("-->") else {
                return Err(VaultError::InvalidInput(format!(
                    "Navicat .ncx XML 第 {tag_line} 行注释未闭合"
                )));
            };
            scanner.advance_bytes(end_idx + 3);
            continue;
        }

        // XML 声明 / 处理指令
        if rem.starts_with("<?") {
            scanner.advance_bytes(2);
            let Some(end_idx) = scanner.remaining().find("?>") else {
                return Err(VaultError::InvalidInput(format!(
                    "Navicat .ncx XML 第 {tag_line} 行处理指令未闭合"
                )));
            };
            scanner.advance_bytes(end_idx + 2);
            continue;
        }

        // CDATA 段
        if rem.starts_with("<![CDATA[") {
            scanner.advance_bytes(9);
            let Some(end_idx) = scanner.remaining().find("]]>") else {
                return Err(VaultError::InvalidInput(format!(
                    "Navicat .ncx XML 第 {tag_line} 行 CDATA 未闭合"
                )));
            };
            if current_child_field
                .as_ref()
                .is_some_and(|(_, depth)| *depth + 1 == stack.len())
            {
                current_child_text.push_str(&scanner.remaining()[..end_idx]);
            }
            scanner.advance_bytes(end_idx + 3);
            continue;
        }

        // 安全策略：禁止 DOCTYPE / ENTITY 声明，彻底免疫 XXE 与实体膨胀
        if rem.starts_with("<!") {
            return Err(VaultError::InvalidInput(format!(
                "Navicat .ncx XML 第 {tag_line} 行包含禁止的 DTD/实体声明"
            )));
        }

        // 闭合标签 </Name>
        if rem.starts_with("</") {
            scanner.advance_bytes(2);
            let close_name = scanner.parse_name()?;
            scanner.skip_ws();
            if !scanner.remaining().starts_with('>') {
                return Err(VaultError::InvalidInput(format!(
                    "Navicat .ncx XML 第 {tag_line} 行闭合标签缺少 '>'"
                )));
            }
            scanner.advance_bytes(1);

            let Some(open_name) = stack.pop() else {
                return Err(VaultError::InvalidInput(format!(
                    "Navicat .ncx XML 第 {tag_line} 行存在多余的闭合标签"
                )));
            };
            if open_name != close_name {
                return Err(VaultError::InvalidInput(format!(
                    "Navicat .ncx XML 第 {tag_line} 行标签闭合不匹配"
                )));
            }

            if let Some(d) = conn_depth {
                if stack.len() == d {
                    conn_depth = None;
                    current_child_field = None;
                    current_child_text.clear();
                    if let Some(conn) = current_conn.take() {
                        conn_count += 1;
                        conn.finalize(conn_count, &mut entries, &mut skipped, &mut warnings);
                    }
                } else if current_child_field
                    .as_ref()
                    .is_some_and(|(_, depth)| *depth == stack.len())
                {
                    if let Some((field_name, _)) = current_child_field.take()
                        && let Some(conn) = current_conn.as_mut()
                    {
                        let parent_is_ssh = stack
                            .last()
                            .is_some_and(|parent| parent.eq_ignore_ascii_case("ssh"));
                        let mapped_field = if parent_is_ssh {
                            match field_name.to_ascii_lowercase().as_str() {
                                "host" | "hostname" => "SSH_Host",
                                "port" => "SSH_Port",
                                "username" | "user" => "SSH_UserName",
                                "privatekey" | "publickey" | "keyfile" | "identityfile" => {
                                    "SSH_PrivateKey"
                                }
                                _ => field_name.as_str(),
                            }
                        } else {
                            field_name.as_str()
                        };
                        conn.apply_field(mapped_field, &current_child_text, &mut warnings);
                    }
                    current_child_text.clear();
                }
            } else if (close_name.eq_ignore_ascii_case("folder")
                || close_name.eq_ignore_ascii_case("group"))
                && folder_stack
                    .last()
                    .is_some_and(|(_, depth)| *depth == stack.len())
            {
                let _ = folder_stack.pop();
            }

            if stack.is_empty() {
                root_closed = true;
            }
            continue;
        }

        // 开始标签 <Name ...> 或自闭合标签 <Name .../>
        if root_closed {
            return Err(VaultError::InvalidInput(format!(
                "Navicat .ncx XML 第 {tag_line} 行不允许存在多个根元素"
            )));
        }
        scanner.advance_bytes(1);
        let tag_name = scanner.parse_name()?.to_owned();

        let mut attrs: Vec<(String, String)> = Vec::new();
        let self_closing;
        loop {
            scanner.skip_ws();
            let rem_attr = scanner.remaining();
            if rem_attr.starts_with("/>") {
                scanner.advance_bytes(2);
                self_closing = true;
                break;
            }
            if rem_attr.starts_with('>') {
                scanner.advance_bytes(1);
                self_closing = false;
                break;
            }
            if rem_attr.is_empty() {
                return Err(VaultError::InvalidInput(format!(
                    "Navicat .ncx XML 第 {tag_line} 行开始标签未闭合"
                )));
            }

            let attr_name = scanner.parse_name()?.to_owned();
            scanner.skip_ws();
            if !scanner.remaining().starts_with('=') {
                return Err(VaultError::InvalidInput(format!(
                    "Navicat .ncx XML 第 {} 行属性缺少 '='",
                    scanner.line
                )));
            }
            scanner.advance_bytes(1);
            scanner.skip_ws();
            let attr_val = scanner.parse_quoted_attr_value()?;
            attrs.push((attr_name, attr_val));

            // XML 1.0 要求属性之间以空白或标签结束符分隔
            let next_ch = scanner.remaining().chars().next();
            if !matches!(next_ch, Some(c) if c.is_ascii_whitespace() || c == '>' || c == '/') {
                return Err(VaultError::InvalidInput(format!(
                    "Navicat .ncx XML 第 {} 行属性之间缺少空白分隔",
                    scanner.line
                )));
            }
        }

        if !root_seen {
            if !tag_name.eq_ignore_ascii_case("connections") {
                return Err(VaultError::InvalidInput(
                    "Navicat .ncx XML 根元素必须为 <Connections>".into(),
                ));
            }
            root_seen = true;
        }

        if conn_depth.is_some() {
            if let Some(conn) = current_conn.as_mut() {
                apply_navicat_child_attrs(conn, &tag_name, &attrs, &mut warnings);
            }
            if !self_closing {
                current_child_field = Some((tag_name.clone(), stack.len()));
                current_child_text.clear();
            }
        } else if tag_name.eq_ignore_ascii_case("connection") {
            let group_path = if folder_stack.is_empty() {
                None
            } else {
                let parts: Vec<&str> = folder_stack.iter().map(|(n, _)| n.as_str()).collect();
                Some(parts.join("/"))
            };
            let mut raw = NavicatRawConn {
                group: group_path,
                ..Default::default()
            };
            for (k, v) in &attrs {
                raw.apply_field(k, v, &mut warnings);
            }
            if self_closing {
                conn_count += 1;
                raw.finalize(conn_count, &mut entries, &mut skipped, &mut warnings);
            } else {
                current_conn = Some(raw);
                conn_depth = Some(stack.len());
            }
        } else if (tag_name.eq_ignore_ascii_case("folder")
            || tag_name.eq_ignore_ascii_case("group"))
            && !self_closing
        {
            let folder_name = attrs
                .iter()
                .find(|(k, _)| {
                    k.eq_ignore_ascii_case("name")
                        || k.eq_ignore_ascii_case("foldername")
                        || k.eq_ignore_ascii_case("label")
                })
                .map(|(_, v)| v.trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "folder".to_owned());
            folder_stack.push((folder_name, stack.len()));
        }

        if !self_closing {
            if stack.len() >= MAX_NESTING_DEPTH {
                return Err(VaultError::InvalidInput(
                    "Navicat .ncx XML 嵌套层级超过安全上限".into(),
                ));
            }
            stack.push(tag_name);
        } else if stack.is_empty() {
            root_closed = true;
        }
    }

    if !root_seen {
        return Err(VaultError::InvalidInput(
            "Navicat .ncx XML 缺少 <Connections> 根元素".into(),
        ));
    }
    if !stack.is_empty() {
        return Err(VaultError::InvalidInput(
            "Navicat .ncx XML 存在未闭合的标签".into(),
        ));
    }

    Ok(LegacyImportParseResult {
        format: LegacyImportFormat::NavicatNcx,
        entries,
        skipped,
        warnings,
    })
}

// ============================================================================
// 2. DBeaver `data-sources.json` 解析器
// ============================================================================

#[derive(Default)]
struct ParsedUrlParts {
    kind_hint: Option<ConnectionKind>,
    host: Option<String>,
    port: Option<u16>,
    database: Option<String>,
    file_path: Option<String>,
    username: Option<String>,
    has_secret_hint: bool,
}

fn strip_network_authority_prefix(after_colon: &str) -> Option<&str> {
    if let Some(rest) = after_colon.strip_prefix("//") {
        return Some(rest);
    }
    // 支持 JDBC 子协议前缀，如 `jdbc:mysql:replication://...`、`jdbc:mysql:loadbalance://...`
    if let Some((subproto, rest)) = after_colon.split_once("://")
        && !subproto.is_empty()
        && subproto
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'.'))
    {
        return Some(rest);
    }
    None
}

fn parse_dbeaver_url(raw_url: &str, warnings: &mut Vec<String>) -> ParsedUrlParts {
    let mut parts = ParsedUrlParts::default();
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return parts;
    }

    let without_jdbc = strip_prefix_ci(trimmed, "jdbc:").unwrap_or(trimmed);
    let Some((scheme_raw, after_colon)) = without_jdbc.split_once(':') else {
        if looks_like_inline_credential_or_uri(trimmed) {
            parts.has_secret_hint = true;
        }
        return parts;
    };
    let scheme = scheme_raw.to_ascii_lowercase();

    match scheme.as_str() {
        "sqlite" | "sqlite3" => {
            parts.kind_hint = Some(ConnectionKind::Sqlite);
            let (before_query, query) = split_url_query(after_colon);
            scan_url_query_params(query, &mut parts);

            let (before_semi, semi_params) = match before_query.split_once(';') {
                Some((p, s)) => (p, s),
                None => (before_query, ""),
            };
            scan_url_delimited_params(semi_params, ';', &mut parts);

            let path_part = strip_prefix_ci(before_semi, "file:").unwrap_or(before_semi);
            let normalized = if let Some(rest) = path_part.strip_prefix("///") {
                format!("/{rest}")
            } else if let Some(rest) = path_part.strip_prefix("//") {
                rest.to_owned()
            } else {
                path_part.to_owned()
            };
            let clean_path = normalized.trim();
            if !clean_path.is_empty() {
                if looks_like_inline_credential_or_uri(clean_path) {
                    parts.has_secret_hint = true;
                    warnings
                        .push("DBeaver SQLite URL 路径片段疑似包含凭据或非法 URI，已忽略".into());
                } else {
                    parts.file_path = Some(clean_path.to_owned());
                }
            }
            return parts;
        }
        "mysql" | "mariadb" => parts.kind_hint = Some(ConnectionKind::Mysql),
        "postgresql" | "postgres" | "pgsql" => parts.kind_hint = Some(ConnectionKind::Postgres),
        "redis" | "rediss" => parts.kind_hint = Some(ConnectionKind::Redis),
        _ => {
            if looks_like_inline_credential_or_uri(after_colon) {
                parts.has_secret_hint = true;
            }
            return parts;
        }
    }

    let Some(rest) = strip_network_authority_prefix(after_colon) else {
        // 非标准 `//` 或 `<subproto>://` 网络结构一律硬拒绝提取主机/库名，防止残串夹带密码落盘
        let (before_q, query) = split_url_query(after_colon);
        scan_url_query_params(query, &mut parts);
        if let Some((_, semi)) = before_q.split_once(';') {
            scan_url_delimited_params(semi, ';', &mut parts);
        }
        if looks_like_inline_credential_or_uri(after_colon) {
            parts.has_secret_hint = true;
        }
        warnings
            .push("DBeaver URL 不是标准 '//' 网络结构，出于安全策略已跳过主机与库名解析".into());
        return parts;
    };

    let (before_query, query) = split_url_query(rest);
    scan_url_query_params(query, &mut parts);

    let (authority_raw, path_after_slash) = match before_query.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (before_query, None),
    };

    // authority 末尾本身也可能紧跟分号参数（如 `host:3306;password=SECRET`）
    let (authority, auth_semi) = match authority_raw.split_once(';') {
        Some((a, s)) => (a, s),
        None => (authority_raw, ""),
    };
    scan_url_delimited_params(auth_semi, ';', &mut parts);

    if let Some(db_raw) = path_after_slash {
        let (db_segment, semi_params) = match db_raw.split_once(';') {
            Some((d, p)) => (d, p),
            None => (db_raw, ""),
        };
        if !semi_params.is_empty() {
            scan_url_delimited_params(semi_params, ';', &mut parts);
        }
        let db = db_segment.trim_matches('/');
        if !db.is_empty() {
            if looks_like_inline_credential_or_uri(db) {
                parts.has_secret_hint = true;
                warnings.push("DBeaver URL 库名片段疑似包含凭据或非法 URI，已忽略".into());
            } else {
                parts.database = Some(db.to_owned());
            }
        }
    }

    let host_port_list = if let Some((userinfo, hostport)) = authority.rsplit_once('@') {
        if let Some((user, pass)) = userinfo.split_once(':') {
            let clean_user = user.trim();
            if !clean_user.is_empty() && !looks_like_inline_credential_or_uri(clean_user) {
                parts.username = Some(clean_user.to_owned());
            }
            if !pass.trim().is_empty() {
                parts.has_secret_hint = true;
            }
        } else {
            let clean_user = userinfo.trim();
            if !clean_user.is_empty() && !looks_like_inline_credential_or_uri(clean_user) {
                parts.username = Some(clean_user.to_owned());
            }
        }
        hostport
    } else {
        authority
    };

    // JDBC URL 支持逗号分隔多节点，取首个节点作为主连接地址
    let first_node = host_port_list
        .split(',')
        .next()
        .unwrap_or(host_port_list)
        .trim();
    if first_node.is_empty() {
        return parts;
    }

    let (candidate_host, candidate_port) = if let Some(bracket_rest) = first_node.strip_prefix('[')
    {
        if let Some((ipv6, tail)) = bracket_rest.split_once(']') {
            let h = if ipv6.is_empty() { None } else { Some(ipv6) };
            let p = tail
                .strip_prefix(':')
                .and_then(|port_raw| parse_port_str(port_raw, "DBeaver URL", warnings));
            (h, p)
        } else {
            (None, None)
        }
    } else if let Some((host, port_raw)) = first_node.rsplit_once(':') {
        let h = Some(host.trim()).filter(|s| !s.is_empty());
        let p = parse_port_str(port_raw, "DBeaver URL", warnings);
        (h, p)
    } else {
        (Some(first_node), None)
    };

    if let Some(host) = candidate_host {
        if looks_like_inline_credential_or_uri(host) || host.contains('@') {
            parts.has_secret_hint = true;
            warnings.push("DBeaver URL 主机片段疑似包含凭据，已忽略".into());
        } else {
            parts.host = Some(host.to_owned());
            parts.port = candidate_port;
        }
    }

    parts
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let prefix_bytes = prefix.as_bytes();
    let head = s.as_bytes().get(..prefix_bytes.len())?;
    if head.eq_ignore_ascii_case(prefix_bytes) {
        s.get(prefix_bytes.len()..)
    } else {
        None
    }
}

fn split_url_query(s: &str) -> (&str, &str) {
    let without_frag = s.split('#').next().unwrap_or(s);
    match without_frag.split_once('?') {
        Some((before, q)) => (before, q),
        None => (without_frag, ""),
    }
}

fn scan_url_query_params(query: &str, parts: &mut ParsedUrlParts) {
    scan_url_delimited_params(query, '&', parts);
}

fn scan_url_delimited_params(params: &str, delimiter: char, parts: &mut ParsedUrlParts) {
    if params.is_empty() {
        return;
    }
    for pair in params.split(delimiter) {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if is_secret_field_name(key)
            || key.eq_ignore_ascii_case("key")
            || key.eq_ignore_ascii_case("hexkey")
        {
            if !val.is_empty() {
                parts.has_secret_hint = true;
            }
        } else if (key.eq_ignore_ascii_case("user") || key.eq_ignore_ascii_case("username"))
            && !val.is_empty()
            && !looks_like_inline_credential_or_uri(val)
            && parts.username.is_none()
        {
            parts.username = Some(val.to_owned());
        }
    }
}

fn classify_dbeaver_kind(
    provider: Option<&str>,
    driver: Option<&str>,
    url_hint: Option<ConnectionKind>,
) -> Option<ConnectionKind> {
    for candidate in [provider, driver].into_iter().flatten() {
        let lower = candidate.to_ascii_lowercase();
        if lower.contains("mysql") || lower.contains("mariadb") {
            return Some(ConnectionKind::Mysql);
        }
        if lower.contains("postgres") || lower.contains("pgsql") {
            return Some(ConnectionKind::Postgres);
        }
        if lower.contains("sqlite") {
            return Some(ConnectionKind::Sqlite);
        }
        if lower.contains("redis") || lower.contains("valkey") {
            return Some(ConnectionKind::Redis);
        }
    }
    url_hint
}

fn extract_dbeaver_ssh_tunnel(
    config: &Map<String, Value>,
    warnings: &mut Vec<String>,
    secret_hint: &mut bool,
) -> (Option<String>, Option<String>) {
    let Some(handlers) = config.get("handlers").and_then(Value::as_object) else {
        return (None, None);
    };
    let Some(tunnel) = handlers
        .get("ssh_tunnel")
        .or_else(|| handlers.get("ssh"))
        .and_then(Value::as_object)
    else {
        return (None, None);
    };
    if tunnel.get("enabled").and_then(Value::as_bool) == Some(false) {
        return (None, None);
    }
    if json_contains_secret_hint(&Value::Object(tunnel.clone()), 0) {
        *secret_hint = true;
    }

    let props = tunnel
        .get("properties")
        .and_then(Value::as_object)
        .unwrap_or(tunnel);
    let jump_host = sanitize_optional_text(
        json_str(props, &["host", "hostName", "hostname"]),
        "DBeaver SSH 隧道 host",
        warnings,
        secret_hint,
    );
    let jump_user = sanitize_optional_text(
        json_str(props, &["user", "userName", "username"]),
        "DBeaver SSH 隧道 user",
        warnings,
        secret_hint,
    );
    let jump_port = props
        .get("port")
        .and_then(|v| parse_port_json(v, "DBeaver SSH 隧道", warnings));
    let id_file = sanitize_optional_text(
        json_str(props, &["keyPath", "identityFile", "privateKeyPath"]),
        "DBeaver SSH 隧道密钥路径",
        warnings,
        secret_hint,
    );
    (
        format_ssh_jump(jump_user.as_deref(), jump_host.as_deref(), jump_port),
        id_file,
    )
}

fn parse_dbeaver_json(content: &str) -> Result<LegacyImportParseResult, VaultError> {
    let root = parse_json_sanitized("DBeaver data-sources.json", content)?;
    let Some(root_obj) = root.as_object() else {
        return Err(VaultError::InvalidInput(
            "DBeaver data-sources.json 顶层必须为 JSON 对象".into(),
        ));
    };
    let Some(connections_val) = root_obj.get("connections") else {
        return Err(VaultError::InvalidInput(
            "DBeaver data-sources.json 缺少 'connections' 对象".into(),
        ));
    };
    let Some(connections_map) = connections_val.as_object() else {
        return Err(VaultError::InvalidInput(
            "DBeaver data-sources.json 的 'connections' 字段必须为 JSON 对象".into(),
        ));
    };

    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    let mut warnings = Vec::new();

    for (idx, (conn_key, conn_val)) in connections_map.iter().enumerate() {
        let entry_idx = idx + 1;
        let Some(conn_obj) = conn_val.as_object() else {
            let safe_key = safe_diagnostic_label(conn_key, None);
            warnings.push(format!(
                "DBeaver 第 {entry_idx} 条连接项 '{safe_key}' 不是 JSON 对象，已跳过"
            ));
            continue;
        };

        let mut secret_hint = json_contains_secret_hint(conn_val, 0);
        let config = conn_obj
            .get("configuration")
            .and_then(Value::as_object)
            .unwrap_or(conn_obj);

        let provider = json_str(conn_obj, &["provider"]);
        let driver = json_str(conn_obj, &["driver"]);
        let url_parts = config
            .get("url")
            .and_then(Value::as_str)
            .map(|u| parse_dbeaver_url(u, &mut warnings))
            .unwrap_or_default();
        if url_parts.has_secret_hint {
            secret_hint = true;
        }

        let name_raw = json_str(conn_obj, &["name"]).or_else(|| Some(conn_key.clone()));
        let Some(name) =
            sanitize_optional_text(name_raw, "DBeaver 连接名", &mut warnings, &mut secret_hint)
        else {
            warnings.push(format!("DBeaver 第 {entry_idx} 条连接项名称非法，已跳过"));
            continue;
        };

        let Some(kind) =
            classify_dbeaver_kind(provider.as_deref(), driver.as_deref(), url_parts.kind_hint)
        else {
            let desc = driver
                .as_deref()
                .or(provider.as_deref())
                .unwrap_or("unknown");
            let safe_name = safe_diagnostic_label(&name, Some(&mut secret_hint));
            let safe_desc = safe_diagnostic_label(desc, Some(&mut secret_hint));
            skipped.push(format!(
                "DBeaver 连接 '{safe_name}' 驱动/提供方 '{safe_desc}' 暂不支持，已跳过"
            ));
            continue;
        };

        let group = sanitize_optional_text(
            json_str(conn_obj, &["folder"]),
            "DBeaver folder",
            &mut warnings,
            &mut secret_hint,
        );
        let (ssh_jump, identity_file) =
            extract_dbeaver_ssh_tunnel(config, &mut warnings, &mut secret_hint);

        match kind {
            ConnectionKind::Sqlite => {
                let raw_path =
                    json_str(config, &["database", "file", "filePath"]).or(url_parts.file_path);
                let Some(file_path) = sanitize_optional_text(
                    raw_path,
                    "DBeaver SQLite 文件路径",
                    &mut warnings,
                    &mut secret_hint,
                ) else {
                    warnings.push(format!(
                        "DBeaver SQLite 连接 '{name}' 缺少有效文件路径，已跳过"
                    ));
                    continue;
                };
                entries.push(LegacyImportEntry {
                    source_format: LegacyImportFormat::DbeaverJson,
                    source_group: group,
                    name,
                    kind: ConnectionKind::Sqlite,
                    host: None,
                    port: None,
                    database: None,
                    username: None,
                    file_path: Some(file_path),
                    ssh_jump,
                    identity_file,
                    has_imported_secret_hint: secret_hint,
                    default_environment: Environment::Unknown,
                });
            }
            ConnectionKind::Mysql | ConnectionKind::Postgres | ConnectionKind::Redis => {
                let raw_host = json_str(config, &["host", "server", "hostName"]).or(url_parts.host);
                let Some(host) = sanitize_optional_text(
                    raw_host,
                    "DBeaver host",
                    &mut warnings,
                    &mut secret_hint,
                ) else {
                    warnings.push(format!(
                        "DBeaver {kind} 连接 '{name}' 缺少有效主机地址，已跳过"
                    ));
                    continue;
                };
                let port = config
                    .get("port")
                    .and_then(|v| {
                        parse_port_json(v, &format!("DBeaver 连接 '{name}'"), &mut warnings)
                    })
                    .or(url_parts.port);
                let database = sanitize_optional_text(
                    json_str(config, &["database", "databaseName"]).or(url_parts.database),
                    "DBeaver database",
                    &mut warnings,
                    &mut secret_hint,
                );
                let username = sanitize_optional_text(
                    json_str(config, &["user", "username", "userName"]).or(url_parts.username),
                    "DBeaver user",
                    &mut warnings,
                    &mut secret_hint,
                );
                entries.push(LegacyImportEntry {
                    source_format: LegacyImportFormat::DbeaverJson,
                    source_group: group,
                    name,
                    kind,
                    host: Some(host),
                    port,
                    database,
                    username,
                    file_path: None,
                    ssh_jump,
                    identity_file,
                    has_imported_secret_hint: secret_hint,
                    default_environment: Environment::Unknown,
                });
            }
            ConnectionKind::Ssh => {}
        }
    }

    Ok(LegacyImportParseResult {
        format: LegacyImportFormat::DbeaverJson,
        entries,
        skipped,
        warnings,
    })
}

// ============================================================================
// 3. Xshell `.xsh` INI 解析器
// ============================================================================

fn parse_xshell_xsh(content: &str) -> Result<LegacyImportParseResult, VaultError> {
    let mut current_section = String::new();
    let mut saw_any_section_or_kv = false;

    let mut name: Option<String> = None;
    let mut protocol: Option<String> = None;
    let mut host: Option<String> = None;
    let mut port_raw: Option<String> = None;
    let mut username: Option<String> = None;
    let mut identity_file: Option<String> = None;
    let mut direct_proxy: Option<String> = None;
    let mut proxy_enabled: Option<bool> = None;
    let mut proxy_host: Option<String> = None;
    let mut proxy_port_raw: Option<String> = None;
    let mut proxy_user: Option<String> = None;
    let mut has_secret_hint = false;

    let mut warnings = Vec::new();
    let mut skipped = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            if !line.ends_with(']') || line.len() < 3 {
                return Err(VaultError::InvalidInput(format!(
                    "Xshell .xsh 第 {line_no} 行节标题格式非法"
                )));
            }
            current_section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            saw_any_section_or_kv = true;
            continue;
        }

        let Some((raw_key, raw_val)) = line.split_once('=') else {
            return Err(VaultError::InvalidInput(format!(
                "Xshell .xsh 第 {line_no} 行不是有效的键值对"
            )));
        };
        let key = raw_key.trim();
        if key.is_empty() {
            return Err(VaultError::InvalidInput(format!(
                "Xshell .xsh 第 {line_no} 行键名为空"
            )));
        }
        saw_any_section_or_kv = true;

        let val = unquote_ini_value(raw_val.trim());
        let key_lower = key.to_ascii_lowercase();

        if is_secret_field_name(key) {
            if !val.is_empty() {
                has_secret_hint = true;
            }
            continue;
        }

        if val.is_empty() {
            continue;
        }

        if looks_like_private_key_material(&val) {
            has_secret_hint = true;
            warnings.push(format!(
                "Xshell .xsh 第 {line_no} 行检测到内联私钥正文，出于安全策略已丢弃"
            ));
            continue;
        }

        match current_section.as_str() {
            "sessioninfo" => match key_lower.as_str() {
                "name" | "sessionname" | "title" if name.is_none() => name = Some(val),
                _ => {}
            },
            "connection" | "" => match key_lower.as_str() {
                "name" | "sessionname" | "title" if name.is_none() => name = Some(val),
                "protocol" if protocol.is_none() => protocol = Some(val),
                "host" | "hostname" if host.is_none() => host = Some(val),
                "port" if port_raw.is_none() => port_raw = Some(val),
                "username" | "user" if username.is_none() => username = Some(val),
                "publickey" | "identityfile" | "userkey" | "keyfile" | "privatekey"
                    if identity_file.is_none() && !is_placeholder_none(&val) =>
                {
                    identity_file = Some(val);
                }
                "proxy" | "proxyjump" | "jumphost" | "jump"
                    if direct_proxy.is_none() && !is_placeholder_none(&val) =>
                {
                    direct_proxy = Some(val);
                }
                _ => {}
            },
            "connection:authentication" | "authentication" => match key_lower.as_str() {
                "username" | "user" if username.is_none() => username = Some(val),
                "publickey" | "identityfile" | "userkey" | "keyfile" | "privatekey"
                    if identity_file.is_none() && !is_placeholder_none(&val) =>
                {
                    identity_file = Some(val);
                }
                _ => {}
            },
            "connection:proxy" | "proxy" | "connection:ssh:proxy" => match key_lower.as_str() {
                "enabled" | "useproxy" => proxy_enabled = parse_bool_flag(&val),
                "proxytype" => {
                    if val == "0" || val.eq_ignore_ascii_case("none") {
                        proxy_enabled = Some(false);
                    }
                }
                "proxy" | "proxyjump" | "jumphost"
                    if direct_proxy.is_none() && !is_placeholder_none(&val) =>
                {
                    direct_proxy = Some(val);
                }
                "host" | "hostname" if proxy_host.is_none() && !is_placeholder_none(&val) => {
                    proxy_host = Some(val);
                }
                "port" if proxy_port_raw.is_none() => proxy_port_raw = Some(val),
                "username" | "user" if proxy_user.is_none() => proxy_user = Some(val),
                _ => {}
            },
            _ => {
                // 兼容部分 Xshell 变体节名
                if key_lower == "identityfile"
                    && identity_file.is_none()
                    && !is_placeholder_none(&val)
                {
                    identity_file = Some(val);
                }
            }
        }
    }

    if !saw_any_section_or_kv {
        return Err(VaultError::InvalidInput(
            "Xshell .xsh 不包含有效的 INI 会话配置".into(),
        ));
    }

    if let Some(proto) = protocol.as_deref() {
        let upper = proto.trim().to_ascii_uppercase();
        if !matches!(upper.as_str(), "SSH" | "SSH2" | "SSH1" | "SFTP") {
            let safe_proto = safe_diagnostic_label(proto, None);
            skipped.push(format!("Xshell 会话协议 '{safe_proto}' 非 SSH，已跳过"));
            return Ok(LegacyImportParseResult {
                format: LegacyImportFormat::XshellXsh,
                entries: Vec::new(),
                skipped,
                warnings,
            });
        }
    }

    let Some(clean_host) =
        sanitize_optional_text(host, "Xshell Host", &mut warnings, &mut has_secret_hint)
    else {
        return Err(VaultError::InvalidInput(
            "Xshell .xsh 缺少有效 Host 字段".into(),
        ));
    };

    let clean_name =
        sanitize_optional_text(name, "Xshell Name", &mut warnings, &mut has_secret_hint)
            .unwrap_or_else(|| clean_host.clone());
    let port = port_raw
        .as_deref()
        .and_then(|p| parse_port_str(p, "Xshell Port", &mut warnings));
    let clean_user = sanitize_optional_text(
        username,
        "Xshell UserName",
        &mut warnings,
        &mut has_secret_hint,
    );
    let clean_identity = sanitize_optional_text(
        identity_file,
        "Xshell PublicKey/IdentityFile",
        &mut warnings,
        &mut has_secret_hint,
    );

    let ssh_jump = if proxy_enabled == Some(false) {
        None
    } else if proxy_host.is_some() {
        let p_host = sanitize_optional_text(
            proxy_host,
            "Xshell Proxy Host",
            &mut warnings,
            &mut has_secret_hint,
        );
        let p_user = sanitize_optional_text(
            proxy_user,
            "Xshell Proxy UserName",
            &mut warnings,
            &mut has_secret_hint,
        );
        let p_port = proxy_port_raw
            .as_deref()
            .and_then(|p| parse_port_str(p, "Xshell Proxy Port", &mut warnings));
        format_ssh_jump(p_user.as_deref(), p_host.as_deref(), p_port)
    } else {
        sanitize_optional_text(
            direct_proxy,
            "Xshell Proxy/Jump",
            &mut warnings,
            &mut has_secret_hint,
        )
    };

    Ok(LegacyImportParseResult {
        format: LegacyImportFormat::XshellXsh,
        entries: vec![LegacyImportEntry {
            source_format: LegacyImportFormat::XshellXsh,
            source_group: None,
            name: clean_name,
            kind: ConnectionKind::Ssh,
            host: Some(clean_host),
            port,
            database: None,
            username: clean_user,
            file_path: None,
            ssh_jump,
            identity_file: clean_identity,
            has_imported_secret_hint: has_secret_hint,
            default_environment: Environment::Unknown,
        }],
        skipped,
        warnings,
    })
}

fn unquote_ini_value(raw: &str) -> String {
    if raw.len() >= 2
        && ((raw.starts_with('"') && raw.ends_with('"'))
            || (raw.starts_with('\'') && raw.ends_with('\'')))
    {
        raw[1..raw.len() - 1].trim().to_owned()
    } else {
        raw.to_owned()
    }
}

// ============================================================================
// 4. SecureCRT `.ini` 会话文件解析器
// ============================================================================

/// 解析 SecureCRT DWORD 端口值：
/// - 原生 SecureCRT 固定输出 8 位十六进制（如 `00000016` = 22、`000008ae` = 2222）；
/// - 也兼容 `0x` 前缀或简写十进制端口（如 `2222`）。
fn parse_securecrt_port(raw: &str, is_dword: bool, warnings: &mut Vec<String>) -> Option<u16> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let parsed_u32 = if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else if is_dword {
        let is_eight_hex = trimmed.len() == 8 && trimmed.chars().all(|c| c.is_ascii_hexdigit());
        let has_hex_letter = trimmed.chars().any(|c| matches!(c, 'a'..='f' | 'A'..='F'));
        if is_eight_hex || has_hex_letter {
            u32::from_str_radix(trimmed, 16).ok()
        } else {
            trimmed.parse::<u32>().ok()
        }
    } else {
        trimmed.parse::<u32>().ok()
    };

    match parsed_u32.and_then(|v| u16::try_from(v).ok()) {
        Some(p) if p > 0 => Some(p),
        _ => {
            warnings.push("SecureCRT [SSH2] Port 端口号非法（须为 1..=65535），已忽略".into());
            None
        }
    }
}

enum SecureCrtLine {
    Section(String),
    Entry {
        key: String,
        value: String,
        is_dword: bool,
    },
}

fn parse_securecrt_line(line: &str, line_no: usize) -> Result<SecureCrtLine, VaultError> {
    if line.starts_with('[') {
        if !line.ends_with(']') || line.len() < 3 {
            return Err(VaultError::InvalidInput(format!(
                "SecureCRT .ini 第 {line_no} 行节标题格式非法"
            )));
        }
        return Ok(SecureCrtLine::Section(
            line[1..line.len() - 1].trim().to_ascii_lowercase(),
        ));
    }

    // 原生 SecureCRT 类型前缀格式：S:"Key"=Value / D:"Key"=00000016 / B:"Key"=... / Z:"Key"=...
    let bytes = line.as_bytes();
    if bytes.len() >= 3
        && matches!(bytes[0].to_ascii_uppercase(), b'S' | b'D' | b'B' | b'Z')
        && bytes[1] == b':'
    {
        let is_dword = bytes[0].eq_ignore_ascii_case(&b'D');
        let rest = &line[2..];
        let Some(after_open) = rest.strip_prefix('"') else {
            return Err(VaultError::InvalidInput(format!(
                "SecureCRT .ini 第 {line_no} 行键名缺少起始引号"
            )));
        };
        let Some(close_quote) = after_open.find('"') else {
            return Err(VaultError::InvalidInput(format!(
                "SecureCRT .ini 第 {line_no} 行键名引号未闭合"
            )));
        };
        let key = after_open[..close_quote].trim().to_owned();
        let after_quote = after_open[close_quote + 1..].trim_start();
        let Some(raw_val) = after_quote.strip_prefix('=') else {
            return Err(VaultError::InvalidInput(format!(
                "SecureCRT .ini 第 {line_no} 行缺少 '=' 分隔符"
            )));
        };
        if key.is_empty() {
            return Err(VaultError::InvalidInput(format!(
                "SecureCRT .ini 第 {line_no} 行键名为空"
            )));
        }
        return Ok(SecureCrtLine::Entry {
            key,
            value: raw_val.trim().to_owned(),
            is_dword,
        });
    }

    // 兼容普通 INI 键值对（支持带引号键名如 "[SSH2] Port"=2222）
    let Some((raw_key, raw_val)) = line.split_once('=') else {
        return Err(VaultError::InvalidInput(format!(
            "SecureCRT .ini 第 {line_no} 行不是有效的配置条目"
        )));
    };
    let key = unquote_ini_value(raw_key.trim());
    if key.is_empty() {
        return Err(VaultError::InvalidInput(format!(
            "SecureCRT .ini 第 {line_no} 行键名为空"
        )));
    }
    Ok(SecureCrtLine::Entry {
        key,
        value: unquote_ini_value(raw_val.trim()),
        is_dword: false,
    })
}

fn parse_securecrt_ini(content: &str) -> Result<LegacyImportParseResult, VaultError> {
    let mut current_section = String::new();
    let mut saw_any_entry = false;

    let mut name: Option<String> = None;
    let mut protocol: Option<String> = None;
    let mut hostname: Option<String> = None;
    let mut port: Option<u16> = None;
    let mut username: Option<String> = None;
    let mut identity_file: Option<String> = None;
    let mut ssh_jump: Option<String> = None;
    let mut has_secret_hint = false;

    let mut warnings = Vec::new();
    let mut skipped = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        match parse_securecrt_line(line, line_no)? {
            SecureCrtLine::Section(sec) => {
                current_section = sec;
                saw_any_entry = true;
            }
            SecureCrtLine::Entry {
                key,
                value,
                is_dword,
            } => {
                saw_any_entry = true;
                if is_secret_field_name(&key) {
                    if !value.is_empty() && !is_placeholder_none(&value) {
                        has_secret_hint = true;
                    }
                    continue;
                }
                if value.is_empty() {
                    continue;
                }
                if looks_like_private_key_material(&value) {
                    has_secret_hint = true;
                    warnings.push(format!(
                        "SecureCRT .ini 第 {line_no} 行检测到内联私钥正文，出于安全策略已丢弃"
                    ));
                    continue;
                }

                let key_lower = key.to_ascii_lowercase();
                let scoped_key = if current_section.is_empty() || key_lower.starts_with('[') {
                    key_lower.clone()
                } else {
                    format!("[{current_section}] {key_lower}")
                };
                let in_general_section = matches!(
                    current_section.as_str(),
                    "" | "session" | "connection" | "ssh2" | "ssh1" | "ssh"
                );

                match scoped_key.as_str() {
                    "[ssh2] port" | "[ssh1] port" | "[ssh] port" | "port" if port.is_none() => {
                        port = parse_securecrt_port(&value, is_dword, &mut warnings);
                    }
                    _ if in_general_section => match key_lower.as_str() {
                        "session name" | "name" | "title" if name.is_none() => name = Some(value),
                        "protocol name" | "protocol" if protocol.is_none() => {
                            protocol = Some(value)
                        }
                        "hostname" | "host" | "[ssh2] hostname" if hostname.is_none() => {
                            hostname = Some(value);
                        }
                        "port" if port.is_none() => {
                            port = parse_securecrt_port(&value, is_dword, &mut warnings);
                        }
                        "username" | "user" | "[ssh2] username" if username.is_none() => {
                            username = Some(value);
                        }
                        "identity filename v2"
                        | "identity filename"
                        | "identityfile"
                        | "identity file"
                        | "[ssh2] identity filename v2"
                        | "[ssh2] identity filename"
                        | "[ssh2] identityfile"
                        | "publickey"
                        | "public key file"
                            if identity_file.is_none() && !is_placeholder_none(&value) =>
                        {
                            identity_file = Some(value);
                        }
                        "firewall name" | "proxyjump" | "jumphost" | "session proxy"
                            if ssh_jump.is_none() && !is_placeholder_none(&value) =>
                        {
                            ssh_jump = Some(value);
                        }
                        _ => {}
                    },
                    _ => {}
                }
            }
        }
    }

    if !saw_any_entry {
        return Err(VaultError::InvalidInput(
            "SecureCRT .ini 不包含有效的会话配置".into(),
        ));
    }

    if let Some(proto) = protocol.as_deref() {
        let upper = proto.trim().to_ascii_uppercase();
        if !matches!(upper.as_str(), "SSH2" | "SSH1" | "SSH") {
            let safe_proto = safe_diagnostic_label(proto, None);
            skipped.push(format!("SecureCRT 会话协议 '{safe_proto}' 非 SSH，已跳过"));
            return Ok(LegacyImportParseResult {
                format: LegacyImportFormat::SecureCrtIni,
                entries: Vec::new(),
                skipped,
                warnings,
            });
        }
    }

    let Some(clean_host) = sanitize_optional_text(
        hostname,
        "SecureCRT Hostname",
        &mut warnings,
        &mut has_secret_hint,
    ) else {
        return Err(VaultError::InvalidInput(
            "SecureCRT .ini 缺少有效 Hostname 字段".into(),
        ));
    };

    let clean_name =
        sanitize_optional_text(name, "SecureCRT Name", &mut warnings, &mut has_secret_hint)
            .unwrap_or_else(|| clean_host.clone());
    let clean_user = sanitize_optional_text(
        username,
        "SecureCRT Username",
        &mut warnings,
        &mut has_secret_hint,
    );
    let clean_identity = sanitize_optional_text(
        identity_file,
        "SecureCRT IdentityFile",
        &mut warnings,
        &mut has_secret_hint,
    );
    let clean_jump = sanitize_optional_text(
        ssh_jump,
        "SecureCRT Firewall/Jump",
        &mut warnings,
        &mut has_secret_hint,
    );

    Ok(LegacyImportParseResult {
        format: LegacyImportFormat::SecureCrtIni,
        entries: vec![LegacyImportEntry {
            source_format: LegacyImportFormat::SecureCrtIni,
            source_group: None,
            name: clean_name,
            kind: ConnectionKind::Ssh,
            host: Some(clean_host),
            port,
            database: None,
            username: clean_user,
            file_path: None,
            ssh_jump: clean_jump,
            identity_file: clean_identity,
            has_imported_secret_hint: has_secret_hint,
            default_environment: Environment::Unknown,
        }],
        skipped,
        warnings,
    })
}

// ============================================================================
// 5. Termius JSON 解析器
// ============================================================================

struct TermiusKeySummary {
    label: String,
    has_secret_hint: bool,
}

struct TermiusIdentitySummary {
    username: Option<String>,
    ssh_key: Option<String>,
    has_secret_hint: bool,
}

#[derive(Default)]
struct TermiusLookups {
    groups: HashMap<String, String>,
    host_groups: HashMap<String, String>,
    ssh_keys: HashMap<String, TermiusKeySummary>,
    identities: HashMap<String, TermiusIdentitySummary>,
    host_labels: HashMap<String, String>,
}

fn build_termius_lookups(root: &Map<String, Value>) -> TermiusLookups {
    let mut lookups = TermiusLookups::default();

    if let Some(groups) = root.get("groups").and_then(Value::as_array) {
        collect_termius_group_labels(
            groups,
            None,
            &mut lookups.groups,
            &mut lookups.host_groups,
            0,
        );
    }

    for keys_field in ["ssh_keys", "keys"] {
        if let Some(keys) = root.get(keys_field).and_then(Value::as_array) {
            for item in keys {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                let Some(id) = json_str(obj, &["id", "uuid"]) else {
                    continue;
                };
                let label = json_str(obj, &["label", "name", "path", "file"])
                    .filter(|s| !looks_like_private_key_material(s))
                    .unwrap_or_else(|| id.clone());
                let has_secret_hint = json_contains_secret_hint(item, 0);
                lookups.ssh_keys.insert(
                    id,
                    TermiusKeySummary {
                        label,
                        has_secret_hint,
                    },
                );
            }
        }
    }

    if let Some(idents) = root.get("identities").and_then(Value::as_array) {
        for item in idents {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let Some(id) = json_str(obj, &["id", "uuid"]) else {
                continue;
            };
            let username = json_str(obj, &["username", "user"]);
            let mut has_secret_hint = json_contains_secret_hint(item, 0);
            let ssh_key =
                resolve_termius_key_from_obj(obj, &lookups.ssh_keys, &mut has_secret_hint);
            lookups.identities.insert(
                id,
                TermiusIdentitySummary {
                    username,
                    ssh_key,
                    has_secret_hint,
                },
            );
        }
    }

    if let Some(hosts) = root.get("hosts").and_then(Value::as_array) {
        for item in hosts {
            if let Some(obj) = item.as_object()
                && let Some(id) = json_str(obj, &["id", "uuid"])
                && let Some(label) = json_str(obj, &["label", "name", "address"])
            {
                lookups.host_labels.insert(id, label);
            }
        }
    }

    lookups
}

fn collect_termius_group_labels(
    groups: &[Value],
    parent_path: Option<&str>,
    out_groups: &mut HashMap<String, String>,
    out_host_groups: &mut HashMap<String, String>,
    depth: usize,
) {
    if depth > MAX_NESTING_DEPTH {
        return;
    }
    for group in groups {
        let Some(obj) = group.as_object() else {
            continue;
        };
        let label = json_str(obj, &["label", "name"]);
        let full_path = match (parent_path, label.as_deref()) {
            (Some(p), Some(l)) => Some(format!("{p}/{l}")),
            (None, Some(l)) => Some(l.to_owned()),
            (Some(p), None) => Some(p.to_owned()),
            (None, None) => None,
        };
        if let Some(path) = full_path.as_ref() {
            if let Some(id) = json_str(obj, &["id", "uuid"]) {
                out_groups.insert(id, path.clone());
            }
            if let Some(hosts) = obj.get("hosts").and_then(Value::as_array) {
                for host in hosts {
                    if let Some(hid) = host.as_object().and_then(|o| json_str(o, &["id", "uuid"])) {
                        out_host_groups.insert(hid, path.clone());
                    }
                }
            }
        }
        for child_key in ["groups", "subgroups", "children"] {
            if let Some(children) = obj.get(child_key).and_then(Value::as_array) {
                collect_termius_group_labels(
                    children,
                    full_path.as_deref(),
                    out_groups,
                    out_host_groups,
                    depth + 1,
                );
            }
        }
    }
}

fn resolve_termius_key_from_obj(
    obj: &Map<String, Value>,
    keys: &HashMap<String, TermiusKeySummary>,
    secret_hint: &mut bool,
) -> Option<String> {
    for field in [
        "ssh_key",
        "sshKey",
        "ssh_key_id",
        "sshKeyId",
        "key",
        "key_name",
        "identity_file",
        "identityFile",
    ] {
        let Some(val) = obj.get(field) else {
            continue;
        };
        match val {
            Value::String(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if looks_like_private_key_material(trimmed) {
                    *secret_hint = true;
                    continue;
                }
                if let Some(found) = keys.get(trimmed) {
                    if found.has_secret_hint {
                        *secret_hint = true;
                    }
                    return Some(found.label.clone());
                }
                return Some(trimmed.to_owned());
            }
            Value::Object(key_obj) => {
                if json_contains_secret_hint(val, 0) {
                    *secret_hint = true;
                }
                if let Some(label) = json_str(key_obj, &["label", "name", "path", "file"])
                    && !looks_like_private_key_material(&label)
                {
                    return Some(label);
                }
                if let Some(id) = json_str(key_obj, &["id", "uuid"])
                    && let Some(found) = keys.get(&id)
                {
                    if found.has_secret_hint {
                        *secret_hint = true;
                    }
                    return Some(found.label.clone());
                }
            }
            _ => {}
        }
    }
    None
}

fn resolve_termius_jump(
    obj: &Map<String, Value>,
    ssh_cfg: Option<&Map<String, Value>>,
    lookups: &TermiusLookups,
) -> Option<String> {
    for source in [Some(obj), ssh_cfg].into_iter().flatten() {
        if let Some(direct) = json_str(source, &["proxy_jump", "proxyJump", "jump_host", "bastion"])
            && !is_placeholder_none(&direct)
        {
            return Some(lookups.host_labels.get(&direct).cloned().unwrap_or(direct));
        }
        if let Some(chain) = source.get("chain").and_then(Value::as_array) {
            let hops: Vec<String> = chain
                .iter()
                .filter_map(|v| match v {
                    Value::String(s) if !s.trim().is_empty() => Some(
                        lookups
                            .host_labels
                            .get(s.trim())
                            .cloned()
                            .unwrap_or_else(|| s.trim().to_owned()),
                    ),
                    Value::Object(o) => json_str(o, &["label", "name", "address"]),
                    _ => None,
                })
                .collect();
            if !hops.is_empty() {
                return Some(hops.join(","));
            }
        }
    }
    None
}

fn parse_termius_host(
    host_val: &Value,
    enclosing_group: Option<&str>,
    lookups: &TermiusLookups,
    entries: &mut Vec<LegacyImportEntry>,
    skipped: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    let Some(obj) = host_val.as_object() else {
        warnings.push("Termius hosts 中存在非 JSON 对象条目，已跳过".into());
        return;
    };

    if let Some(proto) = json_str(obj, &["protocol", "type"]) {
        let lower = proto.to_ascii_lowercase();
        if !matches!(lower.as_str(), "ssh" | "ssh2" | "sftp" | "host") {
            let raw_label = json_str(obj, &["label", "name"]).unwrap_or_else(|| "<unnamed>".into());
            let safe_label = safe_diagnostic_label(&raw_label, None);
            let safe_proto = safe_diagnostic_label(&proto, None);
            skipped.push(format!(
                "Termius 主机 '{safe_label}' 协议/类型 '{safe_proto}' 非 SSH，已跳过"
            ));
            return;
        }
    }

    let ssh_cfg = obj
        .get("ssh_config")
        .or_else(|| obj.get("ssh"))
        .and_then(Value::as_object);

    let mut secret_hint = json_contains_secret_hint(host_val, 0);

    let raw_address = json_str(obj, &["address", "hostname", "host", "ip"])
        .or_else(|| ssh_cfg.and_then(|c| json_str(c, &["address", "hostname", "host"])));
    let Some(host) =
        sanitize_optional_text(raw_address, "Termius address", warnings, &mut secret_hint)
    else {
        warnings.push("Termius 主机条目缺少有效 address，已跳过".into());
        return;
    };

    let raw_label = json_str(obj, &["label", "name", "title"]).or_else(|| Some(host.clone()));
    let Some(name) = sanitize_optional_text(raw_label, "Termius label", warnings, &mut secret_hint)
    else {
        warnings.push("Termius 主机条目 label 非法，已跳过".into());
        return;
    };

    let port = obj
        .get("port")
        .or_else(|| ssh_cfg.and_then(|c| c.get("port")))
        .and_then(|v| parse_port_json(v, &format!("Termius 主机 '{name}'"), warnings));

    // 解析关联 identity（若存在）
    let identity_ref = json_str(obj, &["identity_id", "identityId", "identity"])
        .or_else(|| ssh_cfg.and_then(|c| json_str(c, &["identity_id", "identityId", "identity"])));
    let resolved_identity = identity_ref
        .as_deref()
        .and_then(|id| lookups.identities.get(id));
    if let Some(ident) = resolved_identity
        && ident.has_secret_hint
    {
        secret_hint = true;
    }

    let raw_user = json_str(obj, &["username", "user"])
        .or_else(|| ssh_cfg.and_then(|c| json_str(c, &["username", "user"])))
        .or_else(|| resolved_identity.and_then(|i| i.username.clone()));
    let username = sanitize_optional_text(raw_user, "Termius username", warnings, &mut secret_hint);

    let raw_key = resolve_termius_key_from_obj(obj, &lookups.ssh_keys, &mut secret_hint)
        .or_else(|| {
            ssh_cfg
                .and_then(|c| resolve_termius_key_from_obj(c, &lookups.ssh_keys, &mut secret_hint))
        })
        .or_else(|| resolved_identity.and_then(|i| i.ssh_key.clone()));
    let identity_file =
        sanitize_optional_text(raw_key, "Termius ssh_key", warnings, &mut secret_hint);

    let raw_group = enclosing_group
        .map(str::to_owned)
        .or_else(|| {
            let g = json_str(obj, &["group", "group_id", "groupId"])?;
            Some(lookups.groups.get(&g).cloned().unwrap_or(g))
        })
        .or_else(|| {
            let hid = json_str(obj, &["id", "uuid"])?;
            lookups.host_groups.get(&hid).cloned()
        });
    let source_group =
        sanitize_optional_text(raw_group, "Termius group", warnings, &mut secret_hint);

    let raw_jump = resolve_termius_jump(obj, ssh_cfg, lookups);
    let ssh_jump =
        sanitize_optional_text(raw_jump, "Termius proxy_jump", warnings, &mut secret_hint);

    entries.push(LegacyImportEntry {
        source_format: LegacyImportFormat::TermiusJson,
        source_group,
        name,
        kind: ConnectionKind::Ssh,
        host: Some(host),
        port,
        database: None,
        username,
        file_path: None,
        ssh_jump,
        identity_file,
        has_imported_secret_hint: secret_hint,
        default_environment: Environment::Unknown,
    });
}

struct TermiusWalkCtx<'a> {
    lookups: &'a TermiusLookups,
    seen_host_ids: &'a mut HashSet<String>,
    entries: &'a mut Vec<LegacyImportEntry>,
    skipped: &'a mut Vec<String>,
    warnings: &'a mut Vec<String>,
}

fn walk_termius_groups(
    groups: &[Value],
    parent_path: Option<&str>,
    ctx: &mut TermiusWalkCtx<'_>,
    depth: usize,
) {
    if depth > MAX_NESTING_DEPTH {
        ctx.warnings
            .push("Termius groups 嵌套层级超过安全上限，已截断深层分组".into());
        return;
    }
    for group in groups {
        let Some(obj) = group.as_object() else {
            ctx.warnings
                .push("Termius groups 中存在非 JSON 对象条目，已跳过".into());
            continue;
        };
        let label = json_str(obj, &["label", "name"]);
        let full_path = match (parent_path, label.as_deref()) {
            (Some(p), Some(l)) => Some(format!("{p}/{l}")),
            (None, Some(l)) => Some(l.to_owned()),
            (Some(p), None) => Some(p.to_owned()),
            (None, None) => None,
        };
        if let Some(hosts) = obj.get("hosts").and_then(Value::as_array) {
            for host in hosts {
                if let Some(id) = host.as_object().and_then(|o| json_str(o, &["id", "uuid"]))
                    && !ctx.seen_host_ids.insert(id)
                {
                    continue;
                }
                parse_termius_host(
                    host,
                    full_path.as_deref(),
                    ctx.lookups,
                    ctx.entries,
                    ctx.skipped,
                    ctx.warnings,
                );
            }
        }
        for child_key in ["groups", "subgroups", "children"] {
            if let Some(children) = obj.get(child_key).and_then(Value::as_array) {
                walk_termius_groups(children, full_path.as_deref(), ctx, depth + 1);
            }
        }
    }
}

fn parse_termius_json(content: &str) -> Result<LegacyImportParseResult, VaultError> {
    let root = parse_json_sanitized("Termius JSON", content)?;
    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    let mut warnings = Vec::new();

    match &root {
        Value::Object(root_obj) => {
            let has_hosts = root_obj.contains_key("hosts");
            let has_groups = root_obj.contains_key("groups");
            if !has_hosts && !has_groups {
                return Err(VaultError::InvalidInput(
                    "Termius JSON 顶层对象必须包含 'hosts' 或 'groups' 数组".into(),
                ));
            }
            if let Some(h) = root_obj.get("hosts")
                && !h.is_array()
            {
                return Err(VaultError::InvalidInput(
                    "Termius JSON 的 'hosts' 字段必须为数组".into(),
                ));
            }
            if let Some(g) = root_obj.get("groups")
                && !g.is_array()
            {
                return Err(VaultError::InvalidInput(
                    "Termius JSON 的 'groups' 字段必须为数组".into(),
                ));
            }

            let lookups = build_termius_lookups(root_obj);
            let mut seen_host_ids: HashSet<String> = HashSet::new();

            if let Some(hosts) = root_obj.get("hosts").and_then(Value::as_array) {
                for host in hosts {
                    if let Some(id) = host.as_object().and_then(|o| json_str(o, &["id", "uuid"]))
                        && !seen_host_ids.insert(id)
                    {
                        continue;
                    }
                    parse_termius_host(
                        host,
                        None,
                        &lookups,
                        &mut entries,
                        &mut skipped,
                        &mut warnings,
                    );
                }
            }
            if let Some(groups) = root_obj.get("groups").and_then(Value::as_array) {
                let mut ctx = TermiusWalkCtx {
                    lookups: &lookups,
                    seen_host_ids: &mut seen_host_ids,
                    entries: &mut entries,
                    skipped: &mut skipped,
                    warnings: &mut warnings,
                };
                walk_termius_groups(groups, None, &mut ctx, 0);
            }
        }
        Value::Array(hosts) => {
            let lookups = TermiusLookups::default();
            for host in hosts {
                parse_termius_host(
                    host,
                    None,
                    &lookups,
                    &mut entries,
                    &mut skipped,
                    &mut warnings,
                );
            }
        }
        _ => {
            return Err(VaultError::InvalidInput(
                "Termius JSON 顶层必须为对象或主机数组".into(),
            ));
        }
    }

    Ok(LegacyImportParseResult {
        format: LegacyImportFormat::TermiusJson,
        entries,
        skipped,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_field_detector_avoids_boolean_and_auth_method_false_positives() {
        assert!(is_secret_field_name("Password"));
        assert!(is_secret_field_name("SSH_Password"));
        assert!(is_secret_field_name("SSH_PassPhrase"));
        assert!(is_secret_field_name("Password V2"));
        assert!(is_secret_field_name("proxy_password"));
        assert!(is_secret_field_name("access_token"));
        assert!(is_secret_field_name("api_key"));

        assert!(!is_secret_field_name("SavePassword"));
        assert!(!is_secret_field_name("save-password"));
        assert!(!is_secret_field_name("SSH_SavePassword"));
        assert!(!is_secret_field_name("SSH2 Authentications V2"));
        assert!(!is_secret_field_name("SSH_AuthenMethod"));
        assert!(!is_secret_field_name("PublicKey"));
        assert!(!is_secret_field_name("IdentityFile"));
        assert!(!is_secret_field_name("ssh_key"));
    }

    #[test]
    fn securecrt_dword_and_decimal_port_parsing() {
        let mut warnings = Vec::new();
        assert_eq!(
            parse_securecrt_port("00000016", true, &mut warnings),
            Some(22)
        );
        assert_eq!(
            parse_securecrt_port("000008ae", true, &mut warnings),
            Some(2222)
        );
        assert_eq!(
            parse_securecrt_port("0x0016", true, &mut warnings),
            Some(22)
        );
        assert_eq!(
            parse_securecrt_port("2222", true, &mut warnings),
            Some(2222)
        );
        assert_eq!(
            parse_securecrt_port("2200", false, &mut warnings),
            Some(2200)
        );
        assert!(warnings.is_empty());

        assert_eq!(parse_securecrt_port("00000000", true, &mut warnings), None);
        assert_eq!(warnings.len(), 1);
    }

    #[test]
    fn legacy_import_format_parse_aliases() {
        assert_eq!(
            LegacyImportFormat::parse("navicat"),
            Some(LegacyImportFormat::NavicatNcx)
        );
        assert_eq!(
            LegacyImportFormat::parse("dbeaver_json"),
            Some(LegacyImportFormat::DbeaverJson)
        );
        assert_eq!(
            LegacyImportFormat::parse("xsh"),
            Some(LegacyImportFormat::XshellXsh)
        );
        assert_eq!(
            LegacyImportFormat::parse("SecureCRT"),
            Some(LegacyImportFormat::SecureCrtIni)
        );
        assert_eq!(
            LegacyImportFormat::parse("termius"),
            Some(LegacyImportFormat::TermiusJson)
        );
        assert_eq!(LegacyImportFormat::parse("unknown"), None);
    }
}
