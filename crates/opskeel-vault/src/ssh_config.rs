//! `~/.ssh/config` 只读解析导入器与按规则预标环境（T017、ADR-001 §2.2）。
//!
//! 安全约束：
//! - 只读解析配置文件本身；对 `IdentityFile` 仅保存路径摘要，**绝不打开、读取或检查私钥文件内容**；
//! - 跳过全部通配符/否定 `Host` 项（含 `*`、`?`、`!`），将其记录在 `skipped_patterns` 供人工知情，
//!   同时按 OpenSSH 习惯把匹配的通配符块作为具体主机的缺省回退（显式配置优先）；
//! - 跳过 `Match` 条件块与 `Include` 指令（绝不隐式遍历外部文件），写入 `warnings`；
//! - 所有导入条目默认 `Environment::Unknown`（按生产判定）；按规则预标仅生成预览清单，
//!   落地环境标签仍必须由 `Principal::Human` 经环境守卫接口确认执行。

use std::collections::HashMap;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use opskeel_core::Environment;
use serde::{Deserialize, Serialize};

use crate::connection::{
    ConnectionKind, NewConnection, SshOptions, is_environment_downgrade, validate_safe_single_line,
};
use crate::error::VaultError;

/// 读取单个 SSH 配置文件的大小上限（4 MiB），防止误传超大文件。
const MAX_SSH_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

/// 从 `~/.ssh/config` 解析出的单条具体 SSH 主机条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshConfigEntry {
    /// 配置中的 `Host` 别名（用作默认连接名）。
    pub alias: String,
    /// 实际连接主机地址（若未显式写 `HostName`，按 OpenSSH 语义回退为 `alias`）。
    pub host_name: String,
    /// 端口（显式配置或继承自匹配的通配符块）。
    pub port: Option<u16>,
    /// 登录用户名。
    pub user: Option<String>,
    /// 私钥文件路径摘要（绝不读取文件正文）。
    pub identity_file: Option<String>,
    /// 跳板机配置（`ProxyJump none` 规整为 `None`）。
    pub proxy_jump: Option<String>,
    /// 是否仅使用显式指定的私钥（`IdentitiesOnly`）。
    pub identities_only: Option<bool>,
    /// 导入默认环境：始终为 `Environment::Unknown`。
    pub default_environment: Environment,
}

impl SshConfigEntry {
    /// 转换为 [`NewConnection`] 供写入连接元数据存储（默认环境为 `Environment::Unknown`）。
    pub fn to_new_connection(&self) -> NewConnection {
        let mut conn = NewConnection::network(
            self.alias.clone(),
            ConnectionKind::Ssh,
            self.host_name.clone(),
            self.port,
        );
        conn.username = self.user.clone();
        conn.ssh_options = Some(SshOptions {
            identity_file: self.identity_file.clone(),
            proxy_jump: self.proxy_jump.clone(),
            identities_only: self.identities_only,
            host_alias: Some(self.alias.clone()),
        });
        conn
    }
}

/// 解析 `~/.ssh/config` 的完整结果。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshConfigParseResult {
    /// 解析出的具体 SSH 主机列表（按出现顺序去重，均默认 `Environment::Unknown`）。
    pub entries: Vec<SshConfigEntry>,
    /// 被跳过而不作为具体连接导入的通配符/否定 `Host` 模式（如 `*`、`*.internal`、`!bastion`）。
    pub skipped_patterns: Vec<String>,
    /// 非致命告警（例如忽略的 `Match` / `Include` 块、非法端口号等）。
    pub warnings: Vec<String>,
}

/// 导入时按规则预标环境的单条规则（仅生成预览，不直接修改数据库）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentRule {
    /// 规则名称（在预览清单中说明命中依据）。
    pub name: String,
    /// 匹配条件。
    pub matcher: EnvironmentRuleMatcher,
    /// 命中后的建议环境。
    pub target: Environment,
}

/// 批量预标环境的匹配条件。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EnvironmentRuleMatcher {
    /// 按 `Host` 别名通配符匹配（支持 `*` / `?`，忽略大小写）。
    AliasPattern {
        /// 通配符表达式（如 `dev-*`、`*-staging`）。
        pattern: String,
    },
    /// 按 `HostName` 通配符匹配（支持 `*` / `?`，忽略大小写）。
    HostPattern {
        /// 通配符表达式（如 `*.dev.example.com`）。
        pattern: String,
    },
    /// 按 IPv4 CIDR 网段匹配（如 `10.20.0.0/16`）。
    Ipv4Cidr {
        /// CIDR 文本。
        cidr: String,
    },
    /// 按 `ProxyJump` 跳板机通配符匹配（支持 `*` / `?`，忽略大小写）。
    ProxyJumpPattern {
        /// 通配符表达式（如 `bastion-prod*`）。
        pattern: String,
    },
}

/// 单条 SSH 导入项结合规则预标后的预览结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshImportPreviewItem {
    /// 解析出的 SSH 条目。
    pub entry: SshConfigEntry,
    /// 导入默认环境（固定为 `Environment::Unknown`）。
    pub default_environment: Environment,
    /// 按规则预标的建议环境（未命中任何规则时保持 `Environment::Unknown`）。
    pub suggested_environment: Environment,
    /// 命中的首条规则名称。
    pub matched_rule: Option<String>,
    /// 相对默认 `Unknown` 是否构成保护降级（如预标为 `Dev`/`Test`/`Staging`）。
    pub is_downgrade_from_default: bool,
}

/// 推导当前用户默认 `~/.ssh/config` 路径（不访问磁盘、不读取文件）。
pub fn default_ssh_config_path() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(|home| PathBuf::from(home).join(".ssh").join("config"))
}

/// 只读加载并解析指定路径的 SSH 配置文件（绝不打开或读取任何 `IdentityFile` 私钥文件）。
pub fn parse_ssh_config_file(path: impl AsRef<Path>) -> Result<SshConfigParseResult, VaultError> {
    let path = path.as_ref();
    let meta = fs::metadata(path).map_err(|e| {
        VaultError::SshConfig(format!("无法访问配置文件 '{}'：{e}", path.display()))
    })?;
    if !meta.is_file() {
        return Err(VaultError::SshConfig(format!(
            "路径 '{}' 不是普通文件",
            path.display()
        )));
    }
    if meta.len() > MAX_SSH_CONFIG_BYTES {
        return Err(VaultError::SshConfig(format!(
            "配置文件 '{}' 超过大小上限（{} 字节）",
            path.display(),
            MAX_SSH_CONFIG_BYTES
        )));
    }
    let content = fs::read_to_string(path).map_err(|e| {
        VaultError::SshConfig(format!("无法读取配置文件 '{}'：{e}", path.display()))
    })?;
    Ok(parse_ssh_config(&content))
}

#[derive(Debug, Default, Clone)]
struct PartialOptions {
    host_name: Option<String>,
    port: Option<u16>,
    user: Option<String>,
    identity_file: Option<String>,
    proxy_jump: Option<ProxyJumpValue>,
    identities_only: Option<bool>,
}

#[derive(Debug, Clone)]
enum ProxyJumpValue {
    None,
    Jump(String),
}

impl PartialOptions {
    fn merge_defaults(&mut self, defaults: &PartialOptions) {
        if self.host_name.is_none() {
            self.host_name = defaults.host_name.clone();
        }
        if self.port.is_none() {
            self.port = defaults.port;
        }
        if self.user.is_none() {
            self.user = defaults.user.clone();
        }
        if self.identity_file.is_none() {
            self.identity_file = defaults.identity_file.clone();
        }
        if self.proxy_jump.is_none() {
            self.proxy_jump = defaults.proxy_jump.clone();
        }
        if self.identities_only.is_none() {
            self.identities_only = defaults.identities_only;
        }
    }
}

#[derive(Debug, Clone)]
struct HostBlock {
    patterns: Vec<String>,
    options: PartialOptions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SectionState {
    Global,
    Host(usize),
    Match,
}

/// 只读解析 SSH config 文本内容（纯内存操作，零磁盘访问）。
pub fn parse_ssh_config(content: &str) -> SshConfigParseResult {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut blocks: Vec<HostBlock> = vec![HostBlock {
        patterns: vec!["*".to_owned()],
        options: PartialOptions::default(),
    }];
    let mut state = SectionState::Global;
    let mut skipped_patterns: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let cleaned = strip_inline_comment(raw_line).trim();
        if cleaned.is_empty() {
            continue;
        }

        let Some((key, raw_value)) = split_directive(cleaned) else {
            warnings.push(format!("第 {line_no} 行无法识别为配置指令，已忽略"));
            continue;
        };

        let key_lower = key.to_ascii_lowercase();
        match key_lower.as_str() {
            "host" => {
                let patterns = split_ssh_tokens(raw_value);
                if patterns.is_empty() {
                    warnings.push(format!("第 {line_no} 行 Host 缺少模式，已忽略"));
                    state = SectionState::Match;
                    continue;
                }
                for pat in &patterns {
                    if is_wildcard_or_negated(pat) && !skipped_patterns.contains(pat) {
                        skipped_patterns.push(pat.clone());
                    }
                }
                blocks.push(HostBlock {
                    patterns,
                    options: PartialOptions::default(),
                });
                state = SectionState::Host(blocks.len() - 1);
            }
            "match" => {
                warnings.push(format!("第 {line_no} 行遇到条件块 Match，已跳过该块内指令"));
                state = SectionState::Match;
            }
            "include" => {
                warnings.push(format!(
                    "第 {line_no} 行遇到 Include 指令，出于只读隔离策略不自动递归读取外部文件"
                ));
            }
            _ => {
                let block_idx = match state {
                    SectionState::Global => 0,
                    SectionState::Host(i) => i,
                    SectionState::Match => continue,
                };
                apply_directive(
                    &mut blocks[block_idx].options,
                    &key_lower,
                    raw_value,
                    line_no,
                    &mut warnings,
                );
            }
        }
    }

    // 收集全部具体（非通配符、非否定）Host 别名，保持首次出现顺序
    let mut concrete_order: Vec<String> = Vec::new();
    let mut concrete_map: HashMap<String, PartialOptions> = HashMap::new();

    for block in blocks.iter().skip(1) {
        let has_concrete = block.patterns.iter().any(|p| !is_wildcard_or_negated(p));
        if !has_concrete {
            continue;
        }
        for pat in &block.patterns {
            if is_wildcard_or_negated(pat) {
                continue;
            }
            if validate_safe_single_line("Host", pat).is_err() {
                warnings.push(format!("跳过包含非法字符的 Host 别名：{pat:?}"));
                continue;
            }
            if !concrete_map.contains_key(pat) {
                concrete_order.push(pat.clone());
            }
            let acc = concrete_map.entry(pat.clone()).or_default();
            acc.merge_defaults(&block.options);
        }
    }

    // 将匹配的通配符块与全局块（blocks[0]）作为未显式设置字段的回退默认值
    let mut entries = Vec::with_capacity(concrete_order.len());
    for alias in concrete_order {
        let mut opts = concrete_map.remove(&alias).unwrap_or_default();
        // 先应用文件中出现的通配符 Host 块（跳过索引 0 的全局块），最后应用全局块
        for block in blocks.iter().skip(1) {
            if block.patterns.iter().any(|p| is_wildcard_or_negated(p))
                && host_matches_patterns(&alias, &block.patterns)
            {
                opts.merge_defaults(&block.options);
            }
        }
        opts.merge_defaults(&blocks[0].options);

        let host_name = opts.host_name.unwrap_or_else(|| alias.clone());
        let proxy_jump = match opts.proxy_jump {
            Some(ProxyJumpValue::Jump(v)) => Some(v),
            Some(ProxyJumpValue::None) | None => None,
        };

        entries.push(SshConfigEntry {
            alias,
            host_name,
            port: opts.port,
            user: opts.user,
            identity_file: opts.identity_file,
            proxy_jump,
            identities_only: opts.identities_only,
            default_environment: Environment::Unknown,
        });
    }

    SshConfigParseResult {
        entries,
        skipped_patterns,
        warnings,
    }
}

/// 按传入规则为导入的 SSH 条目生成批量标环境预览（纯计算，不修改任何数据库）。
///
/// 规则按顺序匹配，命中首条即生效；未命中任何规则的条目维持 `Environment::Unknown`。
pub fn preview_ssh_import_environments(
    entries: &[SshConfigEntry],
    rules: &[EnvironmentRule],
) -> Vec<SshImportPreviewItem> {
    entries
        .iter()
        .map(|entry| {
            let matched = rules.iter().find(|rule| rule_matches(entry, &rule.matcher));
            let (suggested_environment, matched_rule) = match matched {
                Some(rule) => (rule.target, Some(rule.name.clone())),
                None => (Environment::Unknown, None),
            };
            SshImportPreviewItem {
                entry: entry.clone(),
                default_environment: Environment::Unknown,
                suggested_environment,
                matched_rule,
                is_downgrade_from_default: is_environment_downgrade(
                    Environment::Unknown,
                    suggested_environment,
                ),
            }
        })
        .collect()
}

fn rule_matches(entry: &SshConfigEntry, matcher: &EnvironmentRuleMatcher) -> bool {
    match matcher {
        EnvironmentRuleMatcher::AliasPattern { pattern } => glob_match_ci(pattern, &entry.alias),
        EnvironmentRuleMatcher::HostPattern { pattern } => glob_match_ci(pattern, &entry.host_name),
        EnvironmentRuleMatcher::Ipv4Cidr { cidr } => ipv4_in_cidr(&entry.host_name, cidr),
        EnvironmentRuleMatcher::ProxyJumpPattern { pattern } => entry
            .proxy_jump
            .as_deref()
            .is_some_and(|jump| glob_match_ci(pattern, jump)),
    }
}

fn apply_directive(
    opts: &mut PartialOptions,
    key_lower: &str,
    raw_value: &str,
    line_no: usize,
    warnings: &mut Vec<String>,
) {
    let value = unquote_value(raw_value.trim());
    if value.is_empty() {
        return;
    }
    match key_lower {
        "hostname" if opts.host_name.is_none() => {
            if validate_safe_single_line("HostName", &value).is_ok() {
                opts.host_name = Some(value);
            } else {
                warnings.push(format!("第 {line_no} 行 HostName 包含非法内容，已忽略"));
            }
        }
        "port" if opts.port.is_none() => match value.parse::<u16>() {
            Ok(p) if p > 0 => opts.port = Some(p),
            _ => warnings.push(format!(
                "第 {line_no} 行 Port 取值非法（'{value}'），已忽略"
            )),
        },
        "user" if opts.user.is_none() => {
            if validate_safe_single_line("User", &value).is_ok() {
                opts.user = Some(value);
            } else {
                warnings.push(format!("第 {line_no} 行 User 包含非法内容，已忽略"));
            }
        }
        "identityfile" if opts.identity_file.is_none() => {
            // 仅记录路径摘要，绝不访问磁盘或读取私钥正文
            if validate_safe_single_line("IdentityFile", &value).is_ok() {
                opts.identity_file = Some(value);
            } else {
                warnings.push(format!("第 {line_no} 行 IdentityFile 包含非法内容，已忽略"));
            }
        }
        "proxyjump" if opts.proxy_jump.is_none() => {
            if value.eq_ignore_ascii_case("none") {
                opts.proxy_jump = Some(ProxyJumpValue::None);
            } else if validate_safe_single_line("ProxyJump", &value).is_ok() {
                opts.proxy_jump = Some(ProxyJumpValue::Jump(value));
            } else {
                warnings.push(format!("第 {line_no} 行 ProxyJump 包含非法内容，已忽略"));
            }
        }
        "identitiesonly" if opts.identities_only.is_none() => {
            match value.to_ascii_lowercase().as_str() {
                "yes" | "true" => opts.identities_only = Some(true),
                "no" | "false" => opts.identities_only = Some(false),
                _ => warnings.push(format!(
                    "第 {line_no} 行 IdentitiesOnly 取值非法（'{value}'），已忽略"
                )),
            }
        }
        _ => {
            // 其余 OpenSSH 选项（ServerAliveInterval、ForwardAgent 等）及重复键安全忽略
        }
    }
}

fn strip_inline_comment(line: &str) -> &str {
    let mut in_quotes = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn split_directive(line: &str) -> Option<(&str, &str)> {
    let mut key_end = None;
    for (idx, ch) in line.char_indices() {
        if ch.is_whitespace() || ch == '=' {
            key_end = Some(idx);
            break;
        }
    }
    let end = key_end?;
    let key = &line[..end];
    if key.is_empty() {
        return None;
    }
    let mut rest = line[end..].trim_start();
    if let Some(after_eq) = rest.strip_prefix('=') {
        rest = after_eq.trim_start();
    }
    if rest.is_empty() {
        return None;
    }
    Some((key, rest))
}

fn split_ssh_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;

    for ch in input.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn unquote_value(val: &str) -> String {
    if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
        val[1..val.len() - 1].to_owned()
    } else {
        val.to_owned()
    }
}

fn is_wildcard_or_negated(pattern: &str) -> bool {
    pattern.starts_with('!') || pattern.contains('*') || pattern.contains('?')
}

/// 按 OpenSSH `Host` 模式语义匹配：命中任意否定 `!pat` 则不匹配；否则命中任一正向模式即匹配。
fn host_matches_patterns(host: &str, patterns: &[String]) -> bool {
    let mut positive_matched = false;
    for pat in patterns {
        if let Some(neg) = pat.strip_prefix('!') {
            if glob_match_ci(neg, host) {
                return false;
            }
        } else if glob_match_ci(pat, host) {
            positive_matched = true;
        }
    }
    positive_matched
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multi_host_comments_wildcards_and_proxy_jump() {
        let cfg = r#"
# 顶部注释与全局默认值
ServerAliveInterval 60

Host prod-api prod-worker *.prod.internal
    HostName 10.10.1.10
    Port 2222 # 行内注释
    User deploy
    IdentityFile "~/.ssh/id_prod ed25519"
    ProxyJump bastion-prod
    IdentitiesOnly yes

Host dev-box
    HostName=10.20.0.15
    User = developer
    ProxyJump none

Host staging-only
    HostName 10.30.0.8

Host *.internal
    User internal-fallback

Match host prod-api exec "test -f /tmp/x"
    User should-be-ignored

Include ~/.ssh/config.d/*

Host *
    Port 2200
    User global-user
    IdentityFile ~/.ssh/id_default
"#;

        let parsed = parse_ssh_config(cfg);
        assert_eq!(parsed.entries.len(), 4);
        assert!(
            parsed
                .skipped_patterns
                .contains(&"*.prod.internal".to_owned())
        );
        assert!(parsed.skipped_patterns.contains(&"*.internal".to_owned()));
        assert!(parsed.skipped_patterns.contains(&"*".to_owned()));
        assert!(parsed.warnings.iter().any(|w| w.contains("Match")));
        assert!(parsed.warnings.iter().any(|w| w.contains("Include")));

        let prod_api = &parsed.entries[0];
        assert_eq!(prod_api.alias, "prod-api");
        assert_eq!(prod_api.host_name, "10.10.1.10");
        assert_eq!(prod_api.port, Some(2222));
        assert_eq!(prod_api.user.as_deref(), Some("deploy"));
        assert_eq!(
            prod_api.identity_file.as_deref(),
            Some("~/.ssh/id_prod ed25519")
        );
        assert_eq!(prod_api.proxy_jump.as_deref(), Some("bastion-prod"));
        assert_eq!(prod_api.identities_only, Some(true));
        assert_eq!(prod_api.default_environment, Environment::Unknown);

        let prod_worker = &parsed.entries[1];
        assert_eq!(prod_worker.alias, "prod-worker");
        assert_eq!(prod_worker.proxy_jump.as_deref(), Some("bastion-prod"));

        let dev_box = &parsed.entries[2];
        assert_eq!(dev_box.alias, "dev-box");
        assert_eq!(dev_box.host_name, "10.20.0.15");
        assert_eq!(dev_box.port, Some(2200)); // 继承自 Host *
        assert_eq!(dev_box.user.as_deref(), Some("developer"));
        assert_eq!(dev_box.proxy_jump, None); // ProxyJump none
        assert_eq!(dev_box.identity_file.as_deref(), Some("~/.ssh/id_default"));

        let staging = &parsed.entries[3];
        assert_eq!(staging.alias, "staging-only");
        assert_eq!(staging.user.as_deref(), Some("global-user"));
    }

    #[test]
    fn preview_environment_rules_matches_alias_cidr_and_jump() {
        let cfg = r#"
Host prod-web
    HostName 10.10.1.20
    ProxyJump bastion-prod

Host dev-node
    HostName 10.20.5.9

Host unmapped-box
    HostName 192.168.100.5
"#;
        let parsed = parse_ssh_config(cfg);
        let rules = vec![
            EnvironmentRule {
                name: "生产跳板机归属生产".into(),
                matcher: EnvironmentRuleMatcher::ProxyJumpPattern {
                    pattern: "bastion-prod*".into(),
                },
                target: Environment::Prod,
            },
            EnvironmentRule {
                name: "10.20 网段归属开发".into(),
                matcher: EnvironmentRuleMatcher::Ipv4Cidr {
                    cidr: "10.20.0.0/16".into(),
                },
                target: Environment::Dev,
            },
        ];

        let preview = preview_ssh_import_environments(&parsed.entries, &rules);
        assert_eq!(preview.len(), 3);

        assert_eq!(preview[0].suggested_environment, Environment::Prod);
        assert_eq!(
            preview[0].matched_rule.as_deref(),
            Some("生产跳板机归属生产")
        );
        assert!(!preview[0].is_downgrade_from_default);

        assert_eq!(preview[1].suggested_environment, Environment::Dev);
        assert_eq!(
            preview[1].matched_rule.as_deref(),
            Some("10.20 网段归属开发")
        );
        assert!(preview[1].is_downgrade_from_default);

        assert_eq!(preview[2].suggested_environment, Environment::Unknown);
        assert_eq!(preview[2].matched_rule, None);
        assert!(!preview[2].is_downgrade_from_default);
    }

    #[test]
    fn glob_and_cidr_edge_cases() {
        assert!(glob_match_ci("*.prod.internal", "API.PROD.INTERNAL"));
        assert!(glob_match_ci("db-?-east", "db-1-east"));
        assert!(!glob_match_ci("db-?-east", "db-12-east"));
        assert!(ipv4_in_cidr("10.20.30.40", "10.20.0.0/16"));
        assert!(!ipv4_in_cidr("10.21.0.1", "10.20.0.0/16"));
        assert!(ipv4_in_cidr("1.2.3.4", "0.0.0.0/0"));
        assert!(ipv4_in_cidr("10.0.0.1", "10.0.0.1/32"));
        assert!(!ipv4_in_cidr("not-an-ip", "10.0.0.0/8"));
    }
}
