//! 列名脱敏规则与连接级列覆盖规则（契约 §10.1、§10.3）。
//!
//! 优先级（从高到低）：
//! 1. 连接级“同连接 + 精确表名 + 列名”规则；
//! 2. 连接级“同连接 + 任意表（`table = None`）+ 列名”规则；
//! 3. 默认列名规则（命中敏感列名返回 `Mask`）；
//! 4. 无匹配（不做列级掩码，仍执行值内容正则/高熵脱敏）。
//!
//! 若同优先级下存在多条冲突规则，按安全侧优先取更严格动作：`Hide > Mask > Keep`。

use opskeel_core::{ConnectionRef, Uuid};
use serde::{Deserialize, Serialize};

use crate::error::RedactError;
use crate::limits::OutputLimits;

/// 列名掩码替换值（契约 §10.1）。
pub const MASK_PLACEHOLDER: &str = "***";

/// 连接级列覆盖动作（契约 §10.3）。
///
/// 排序按安全严格度递增：`Keep < Mask < Hide`，用于同优先级冲突时按默认安全侧裁决。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColumnAction {
    /// 保留：覆盖默认列名规则，不将列值整体替换为 `***`（仍受值内容正则兜底保护）。
    Keep,
    /// 掩码：保留列结构，将非空值替换为 `***`。
    Mask,
    /// 完全隐藏：从表格列或 JSON 对象中彻底移除该列/字段。
    Hide,
}

/// 单条连接级列覆盖规则（契约 §10.3）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionColumnRule {
    /// 规则所属目标连接 ID。
    pub connection_id: Uuid,
    /// 可选表名；为 `None` 时对该连接下的全部表/结果生效。
    pub table: Option<String>,
    /// 目标列名（匹配时不区分大小写，兼容反引号/双引号与 `table.column` 形式）。
    pub column: String,
    /// 覆盖动作。
    pub action: ColumnAction,
}

impl ConnectionColumnRule {
    /// 构造一条连接级列覆盖规则。
    pub fn new(
        connection_id: Uuid,
        table: Option<impl Into<String>>,
        column: impl Into<String>,
        action: ColumnAction,
    ) -> Self {
        Self {
            connection_id,
            table: table.map(Into::into),
            column: column.into(),
            action,
        }
    }

    /// 构造并校验一条连接级列覆盖规则（拒绝空列名）。
    pub fn try_new(
        connection_id: Uuid,
        table: Option<impl Into<String>>,
        column: impl Into<String>,
        action: ColumnAction,
    ) -> Result<Self, RedactError> {
        let rule = Self::new(connection_id, table, column, action);
        rule.validate()?;
        Ok(rule)
    }

    /// 使用 [`ConnectionRef`] 构造规则。
    pub fn for_ref(
        connection: ConnectionRef,
        table: Option<impl Into<String>>,
        column: impl Into<String>,
        action: ColumnAction,
    ) -> Self {
        Self::new(connection.id, table, column, action)
    }

    /// 校验规则合法性。
    pub fn validate(&self) -> Result<(), RedactError> {
        if normalize_identifier(&self.column).is_empty() {
            return Err(RedactError::EmptyColumnName);
        }
        Ok(())
    }
}

/// 单次输出脱敏的目标上下文（连接 ID 与可选表名）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputContext {
    /// 目标连接 ID（无连接目标如 Meta 能力时为 `None`）。
    pub connection_id: Option<Uuid>,
    /// 可选表名（用于匹配指定表级的覆盖规则）。
    pub table: Option<String>,
}

impl OutputContext {
    /// 空上下文（不匹配任何连接级规则）。
    pub fn none() -> Self {
        Self::default()
    }

    /// 指定目标连接 ID 的上下文。
    pub fn for_connection(connection_id: Uuid) -> Self {
        Self {
            connection_id: Some(connection_id),
            table: None,
        }
    }

    /// 指定目标 [`ConnectionRef`] 的上下文。
    pub fn for_ref(connection: ConnectionRef) -> Self {
        Self::for_connection(connection.id)
    }

    /// 附加表名。
    pub fn with_table(mut self, table: impl Into<String>) -> Self {
        self.table = Some(table.into());
        self
    }
}

/// 传给 [`crate::redact_output`] 的连接级规则、上下文与体量配置集合。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionRules {
    /// 当前输出所属目标连接 ID。
    pub connection_id: Option<Uuid>,
    /// 当前输出所属表名（可选）。
    pub table: Option<String>,
    /// 连接级列覆盖规则列表（可包含多连接规则，执行时严格按 `connection_id` 过滤）。
    pub rules: Vec<ConnectionColumnRule>,
    /// 非人工主体输出的体量裁剪上限（默认 200 行 / 64 KB）。
    pub limits: OutputLimits,
}

impl ConnectionRules {
    /// 无连接规则、默认体量上限（200 行 / 64 KB）。
    pub fn none() -> Self {
        Self::default()
    }

    /// 为指定连接构造规则上下文。
    pub fn for_connection(connection_id: Uuid, rules: Vec<ConnectionColumnRule>) -> Self {
        Self {
            connection_id: Some(connection_id),
            table: None,
            rules,
            limits: OutputLimits::default(),
        }
    }

    /// 为指定 [`ConnectionRef`] 构造规则上下文。
    pub fn for_ref(connection: ConnectionRef, rules: Vec<ConnectionColumnRule>) -> Self {
        Self::for_connection(connection.id, rules)
    }

    /// 附加表名上下文。
    pub fn with_table(mut self, table: impl Into<String>) -> Self {
        self.table = Some(table.into());
        self
    }

    /// 覆盖体量裁剪上限。
    pub fn with_limits(mut self, limits: OutputLimits) -> Self {
        self.limits = limits;
        self
    }

    /// 提取为 [`OutputContext`]。
    pub fn context(&self) -> OutputContext {
        OutputContext {
            connection_id: self.connection_id,
            table: self.table.clone(),
        }
    }
}

/// 解析后的列处理策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EffectiveColumnPolicy {
    /// 完全隐藏该列/字段。
    Hide,
    /// 掩码该列/字段的值为 `***`。
    Mask,
    /// 显式保留（跳过默认列名掩码，但仍对值做敏感内容正则扫描）。
    Keep,
    /// 默认未命中敏感列名（保留列，对值做敏感内容正则扫描）。
    Normal,
}

/// 结合连接级规则与默认列名规则，计算某列的最终策略。
pub(crate) fn resolve_column_policy(
    raw_column: &str,
    ctx: &OutputContext,
    rules: &[ConnectionColumnRule],
) -> EffectiveColumnPolicy {
    if let Some(action) = match_connection_rule(raw_column, ctx, rules) {
        return match action {
            ColumnAction::Hide => EffectiveColumnPolicy::Hide,
            ColumnAction::Mask => EffectiveColumnPolicy::Mask,
            ColumnAction::Keep => EffectiveColumnPolicy::Keep,
        };
    }

    if is_sensitive_column(raw_column) {
        EffectiveColumnPolicy::Mask
    } else {
        EffectiveColumnPolicy::Normal
    }
}

/// 匹配连接级列覆盖规则。
///
/// 精确表级匹配优先级高于连接全局（`table = None`）匹配；同优先级下 `Hide > Mask > Keep`。
pub(crate) fn match_connection_rule(
    raw_column: &str,
    ctx: &OutputContext,
    rules: &[ConnectionColumnRule],
) -> Option<ColumnAction> {
    let conn_id = ctx.connection_id?;
    let (implied_table, bare_col) = split_table_and_column(raw_column);
    if bare_col.is_empty() {
        return None;
    }

    let effective_table = ctx
        .table
        .as_deref()
        .map(normalize_identifier)
        .filter(|s| !s.is_empty())
        .or(implied_table);

    let mut table_match: Option<ColumnAction> = None;
    let mut conn_wide_match: Option<ColumnAction> = None;

    for rule in rules {
        if rule.connection_id != conn_id {
            continue;
        }
        let (_, rule_col) = split_table_and_column(&rule.column);
        if rule_col.is_empty() || rule_col != bare_col {
            continue;
        }

        match rule.table.as_deref().map(normalize_identifier) {
            Some(ref rule_table) if !rule_table.is_empty() => {
                if let Some(ref cur_table) = effective_table
                    && table_name_matches(rule_table, cur_table)
                {
                    table_match = Some(match table_match {
                        Some(prev) => prev.max(rule.action),
                        None => rule.action,
                    });
                }
            }
            _ => {
                conn_wide_match = Some(match conn_wide_match {
                    Some(prev) => prev.max(rule.action),
                    None => rule.action,
                });
            }
        }
    }

    table_match.or(conn_wide_match)
}

/// 判断列名是否命中默认敏感列名规则（契约 §10.1）。
///
/// 规则：
/// - 大小写不敏感；
/// - 自动去除引号/反引号与 `schema.table.` 前缀（只检查最终列名，避免表名误伤普通列）；
/// - 识别 `_`、`-`、空格、camelCase、PascalCase 变体；
/// - 覆盖 `password|passwd|pwd|secret|token|api_key|private_key|salt|id_card|ssn|phone|mobile|email`
///   及常见等价凭据/PII 变体。
pub fn is_sensitive_column(column: &str) -> bool {
    let (_, bare_raw) = split_table_and_column_preserve_case(column);
    if bare_raw.is_empty() {
        return false;
    }

    // 常见中文敏感列名直接匹配。
    if matches_chinese_sensitive(&bare_raw) {
        return true;
    }

    let tokens = tokenize_identifier(&bare_raw);
    if tokens.is_empty() {
        return false;
    }

    // 1. 单词精确匹配。
    for tok in &tokens {
        if is_sensitive_single_token(tok) {
            return true;
        }
        if is_sensitive_compound_token(tok) {
            return true;
        }
    }

    // 2. 相邻双词组合匹配（如 api_key / apiKey / private-key / idCard / e_mail）。
    for pair in tokens.windows(2) {
        if is_sensitive_token_pair(&pair[0], &pair[1]) {
            return true;
        }
    }

    false
}

fn matches_chinese_sensitive(bare: &str) -> bool {
    const CN_KEYWORDS: &[&str] = &[
        "密码",
        "口令",
        "私钥",
        "密钥",
        "身份证",
        "手机号",
        "手机号码",
        "联系电话",
        "邮箱",
        "电子邮箱",
    ];
    CN_KEYWORDS.iter().any(|kw| bare.contains(kw))
}

fn is_sensitive_single_token(tok: &str) -> bool {
    matches!(
        tok,
        "password"
            | "passwords"
            | "passwd"
            | "pwd"
            | "passphrase"
            | "secret"
            | "secrets"
            | "token"
            | "tokens"
            | "salt"
            | "ssn"
            | "phone"
            | "phones"
            | "telephone"
            | "cellphone"
            | "mobile"
            | "mobiles"
            | "email"
            | "emails"
            | "credential"
            | "credentials"
            | "apikey"
            | "privatekey"
            | "privkey"
            | "secretkey"
            | "accesskey"
            | "idcard"
            | "cvv"
            | "cvc"
    )
}

fn is_sensitive_compound_token(tok: &str) -> bool {
    const COMPOUND_SUBSTRINGS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "apikey",
        "privatekey",
        "privkey",
        "secretkey",
        "accesskey",
        "idcard",
        "phonenumber",
        "mobilephone",
        "emailaddress",
        "accesstoken",
        "refreshtoken",
        "authtoken",
        "sessiontoken",
        "clientsecret",
        "appsecret",
        "jwtsecret",
    ];
    COMPOUND_SUBSTRINGS.iter().any(|sub| tok.contains(sub))
}

fn is_sensitive_token_pair(a: &str, b: &str) -> bool {
    matches!(
        (a, b),
        ("api", "key" | "keys")
            | ("private", "key" | "keys")
            | ("priv", "key" | "keys")
            | ("secret", "key" | "keys")
            | ("access", "key" | "keys")
            | ("auth", "key" | "keys")
            | ("signing", "key" | "keys")
            | ("encryption", "key" | "keys")
            | ("master", "key" | "keys")
            | ("ssh", "key" | "keys")
            | ("pem", "key" | "keys")
            | ("id", "card" | "cards")
            | ("identity", "card" | "cards")
            | ("bank", "card" | "cards")
            | ("credit", "card" | "cards")
            | ("e", "mail" | "mails")
            | ("social", "security")
            | ("national", "id")
            | ("tel", "no" | "num" | "number")
    )
}

/// 拆分 `schema.table.column` 为 `(可选表名, 列名)`，保留原始大小写供 camelCase 词元拆分使用。
fn split_table_and_column_preserve_case(raw: &str) -> (Option<String>, String) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (None, String::new());
    }

    let parts: Vec<String> = trimmed
        .split('.')
        .map(strip_wrapping_quotes)
        .filter(|s| !s.is_empty())
        .collect();

    match parts.as_slice() {
        [] => (None, String::new()),
        [col] => (None, col.clone()),
        [.., table, col] => (Some(table.clone()), col.clone()),
    }
}

/// 拆分 `schema.table.column` 为 `(可选表名, 规范化列名)`，均转为小写并去引号。
fn split_table_and_column(raw: &str) -> (Option<String>, String) {
    let (table, col) = split_table_and_column_preserve_case(raw);
    (table.map(|t| t.to_lowercase()), col.to_lowercase())
}

fn normalize_identifier(raw: &str) -> String {
    raw.trim()
        .split('.')
        .map(strip_wrapping_quotes)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(".")
        .to_lowercase()
}

fn strip_wrapping_quotes(s: &str) -> String {
    let trimmed = s.trim();
    let unquoted = trimmed
        .strip_prefix('`')
        .and_then(|v| v.strip_suffix('`'))
        .or_else(|| trimmed.strip_prefix('"').and_then(|v| v.strip_suffix('"')))
        .or_else(|| {
            trimmed
                .strip_prefix('\'')
                .and_then(|v| v.strip_suffix('\''))
        })
        .or_else(|| trimmed.strip_prefix('[').and_then(|v| v.strip_suffix(']')))
        .unwrap_or(trimmed);
    unquoted.trim().to_owned()
}

/// 表名匹配：规则含 `.`（指定 schema）时要求完整匹配；不含 `.` 时可匹配 `schema.table` 的表名段。
fn table_name_matches(rule_table: &str, current_table: &str) -> bool {
    if rule_table == current_table {
        return true;
    }
    if !rule_table.contains('.')
        && let Some((_, bare_current)) = current_table.rsplit_once('.')
    {
        return rule_table == bare_current;
    }
    false
}

/// 将标识符拆分为小写词元（支持 `_` / `-` / 空白及 camelCase / PascalCase / 字母数字边界）。
fn tokenize_identifier(ident: &str) -> Vec<String> {
    // 保留原始大小写切片以识别 camelCase 边界。
    let chars: Vec<char> = ident.chars().collect();
    let mut tokens = Vec::new();
    let mut current = String::new();

    for i in 0..chars.len() {
        let ch = chars[i];
        if !ch.is_ascii_alphanumeric() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current).to_ascii_lowercase());
            }
            continue;
        }

        if !current.is_empty() {
            let prev = chars[i - 1];
            let next = chars.get(i + 1).copied();
            let boundary = (prev.is_ascii_lowercase() && ch.is_ascii_uppercase())
                || (prev.is_ascii_uppercase()
                    && ch.is_ascii_uppercase()
                    && next.is_some_and(|n| n.is_ascii_lowercase()))
                || (prev.is_ascii_alphabetic() && ch.is_ascii_digit())
                || (prev.is_ascii_digit() && ch.is_ascii_alphabetic());

            if boundary {
                tokens.push(std::mem::take(&mut current).to_ascii_lowercase());
            }
        }
        current.push(ch);
    }

    if !current.is_empty() {
        tokens.push(current.to_ascii_lowercase());
    }
    tokens
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_sensitive_column_variants() {
        let sensitive = [
            "password",
            "PASSWORD",
            "user_password",
            "userPassword",
            "user-passwd",
            "pwd",
            "db_pwd",
            "secret",
            "clientSecret",
            "client_secret",
            "token",
            "access_token",
            "refreshToken",
            "api_key",
            "api-key",
            "apiKey",
            "APIKey",
            "apikey",
            "private_key",
            "privateKey",
            "SSHPrivateKey",
            "salt",
            "password_salt",
            "id_card",
            "id-card",
            "idCard",
            "ID_CARD_NO",
            "idcard",
            "ssn",
            "user_ssn",
            "phone",
            "phone_number",
            "phoneNumber",
            "mobile",
            "mobile_no",
            "mobilePhone",
            "email",
            "e_mail",
            "e-mail",
            "userEmail",
            "`users`.`password`",
            "public.users.email",
            "手机号",
            "密码",
        ];
        for col in sensitive {
            assert!(is_sensitive_column(col), "应判定为敏感列: {col}");
        }
    }

    #[test]
    fn non_sensitive_columns_are_not_falsely_matched() {
        let safe = [
            "id",
            "user_id",
            "username",
            "status",
            "created_at",
            "updated_at",
            "card_type",
            "primary_key",
            "foreign_key",
            "cache_key",
            "keypad",
            "tokenizer",
            "secretary",
            "asphalt",
            "password_resets.created_at",
            "users.display_name",
        ];
        for col in safe {
            assert!(!is_sensitive_column(col), "不应误判为敏感列: {col}");
        }
    }

    #[test]
    fn connection_rule_priority_and_tie_breaker() {
        let conn_a = Uuid::now_v7();
        let conn_b = Uuid::now_v7();
        let rules = vec![
            ConnectionColumnRule::new(conn_a, None::<String>, "email", ColumnAction::Keep),
            ConnectionColumnRule::new(conn_a, Some("users"), "email", ColumnAction::Hide),
            ConnectionColumnRule::new(conn_a, Some("orders"), "note", ColumnAction::Mask),
            ConnectionColumnRule::new(conn_b, Some("users"), "password", ColumnAction::Keep),
            // 同优先级冲突：Keep 与 Hide 同时存在，应按安全侧取 Hide
            ConnectionColumnRule::new(conn_a, Some("audit"), "secret", ColumnAction::Keep),
            ConnectionColumnRule::new(conn_a, Some("audit"), "secret", ColumnAction::Hide),
        ];

        // 精确表级覆盖连接全局
        let ctx_users = OutputContext::for_connection(conn_a).with_table("public.users");
        assert_eq!(
            resolve_column_policy("email", &ctx_users, &rules),
            EffectiveColumnPolicy::Hide
        );
        // 其他表走连接全局 Keep
        let ctx_other = OutputContext::for_connection(conn_a).with_table("profiles");
        assert_eq!(
            resolve_column_policy("email", &ctx_other, &rules),
            EffectiveColumnPolicy::Keep
        );
        // 不同连接不串规则：conn_b 的 password=Keep 不影响 conn_a
        assert_eq!(
            resolve_column_policy("password", &ctx_users, &rules),
            EffectiveColumnPolicy::Mask
        );
        // 非敏感列名也可由连接规则显式 Mask
        let ctx_orders = OutputContext::for_connection(conn_a).with_table("orders");
        assert_eq!(
            resolve_column_policy("note", &ctx_orders, &rules),
            EffectiveColumnPolicy::Mask
        );
        // 同优先级冲突按安全侧 Hide > Mask > Keep
        let ctx_audit = OutputContext::for_connection(conn_a).with_table("audit");
        assert_eq!(
            resolve_column_policy("secret", &ctx_audit, &rules),
            EffectiveColumnPolicy::Hide
        );
    }
}
