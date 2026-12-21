//! `policy.toml` 策略规则配置解析与静态越界校验（契约 §5.2、用例 #12）。
//!
//! 规则匹配约定：
//! - 支持按 `connection`、`environment`、`principal`、`capability`、`risk`、`risk_reason` 匹配；
//! - 各匹配维度之间为逻辑“与”（AND），同一维度的多值数组为逻辑“或”（OR），省略维度表示不限制；
//! - 规则加载阶段执行强越界校验：任何企图放宽「自动 · 生产/未标注 · L3/L4」、「任意环境 · L4」、
//!   「自动 · 生产/未标注 · L2（改为放行或未按连接限定）」或对 `prod`/`unknown`/`L4` 开启无人值守的配置，
//!   在加载时直接报错拒绝生效。

use std::fmt;
use std::path::Path;

use opskeel_core::{CapabilityId, ConnectionRef, Environment, Principal, RiskCode, RiskLevel};
use serde::{Deserialize, Serialize};

use crate::engine::PolicyInput;
use crate::error::PolicyError;
use crate::matrix::{PrincipalCategory, RuleDecision, max_allowed_decision};

/// 支持 TOML 中既写单个值（`risk = "L3"`）也写数组（`risk = ["L2", "L3"]`）的辅助包装类型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OneOrMany<T> {
    /// 单值。
    One(T),
    /// 多值列表（校验阶段要求非空）。
    Many(Vec<T>),
}

impl<T> OneOrMany<T> {
    /// 以切片形式访问全部候选值。
    pub fn as_slice(&self) -> &[T] {
        match self {
            OneOrMany::One(v) => std::slice::from_ref(v),
            OneOrMany::Many(vs) => vs.as_slice(),
        }
    }

    /// 是否为空集合。
    pub fn is_empty(&self) -> bool {
        self.as_slice().is_empty()
    }
}

/// 策略规则中的调用主体匹配器（契约 §5.2）。
///
/// 除精确匹配 5 种 [`Principal::kind`] 外，额外提供：
/// - `agent`：匹配 [`Principal::BuiltinAgent`] 与 [`Principal::AcpAgent`]（契约 §5.2 示例）；
/// - `automated`：匹配全部自动主体（`builtin_agent`、`acp_agent`、`mcp_client`、`cli`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalMatcher {
    /// 桌面端人工操作。
    Human,
    /// 内置 Agent。
    BuiltinAgent,
    /// ACP 外部 Agent。
    AcpAgent,
    /// MCP 外部客户端。
    McpClient,
    /// CLI（无论是否 tty 均按自动主体）。
    Cli,
    /// Agent 分组别名：匹配内置 Agent 与 ACP 外部 Agent。
    Agent,
    /// 全部自动主体（除 `Human` 外的所有主体）。
    Automated,
}

impl PrincipalMatcher {
    /// 判断调用主体是否命中本匹配器。
    pub fn matches(self, principal: &Principal) -> bool {
        match self {
            PrincipalMatcher::Human => matches!(principal, Principal::Human { .. }),
            PrincipalMatcher::BuiltinAgent => matches!(principal, Principal::BuiltinAgent { .. }),
            PrincipalMatcher::AcpAgent => matches!(principal, Principal::AcpAgent { .. }),
            PrincipalMatcher::McpClient => matches!(principal, Principal::McpClient { .. }),
            PrincipalMatcher::Cli => matches!(principal, Principal::Cli { .. }),
            PrincipalMatcher::Agent => matches!(
                principal,
                Principal::BuiltinAgent { .. } | Principal::AcpAgent { .. }
            ),
            PrincipalMatcher::Automated => principal.is_automated(),
        }
    }

    /// 返回本匹配器涵盖的主体归类（`Human` / `Automated`）。
    pub fn category(self) -> PrincipalCategory {
        match self {
            PrincipalMatcher::Human => PrincipalCategory::Human,
            PrincipalMatcher::BuiltinAgent
            | PrincipalMatcher::AcpAgent
            | PrincipalMatcher::McpClient
            | PrincipalMatcher::Cli
            | PrincipalMatcher::Agent
            | PrincipalMatcher::Automated => PrincipalCategory::Automated,
        }
    }
}

/// 策略规则中的能力 id 匹配器：支持精确能力 id（如 `db.query`）或领域前缀通配（如 `db.*`）。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum CapabilityMatcher {
    /// 精确匹配某个合法 [`CapabilityId`]。
    Exact(CapabilityId),
    /// 匹配某个合法领域前缀（`<prefix>.*`，如 `db.*`）。
    DomainPrefix(String),
}

impl CapabilityMatcher {
    /// 解析并校验能力匹配表达式。
    pub fn parse(raw: impl Into<String>) -> Result<Self, String> {
        let raw = raw.into();
        if let Some(prefix) = raw.strip_suffix(".*") {
            let mut chars = prefix.chars();
            let valid_first = chars.next().is_some_and(|c| c.is_ascii_lowercase());
            let valid_rest =
                chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
            if valid_first && valid_rest {
                return Ok(Self::DomainPrefix(prefix.to_owned()));
            }
            return Err(format!(
                "能力通配符 `{raw}` 不合法：前缀必须为小写字母开头的领域名，形如 db.*"
            ));
        }
        CapabilityId::new(&raw)
            .map(Self::Exact)
            .map_err(|e| e.to_string())
    }

    /// 判断目标能力 id 是否命中本匹配器。
    pub fn matches(&self, capability: &CapabilityId) -> bool {
        match self {
            CapabilityMatcher::Exact(id) => id == capability,
            CapabilityMatcher::DomainPrefix(prefix) => capability.prefix() == prefix,
        }
    }
}

impl TryFrom<String> for CapabilityMatcher {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<CapabilityMatcher> for String {
    fn from(value: CapabilityMatcher) -> Self {
        match value {
            CapabilityMatcher::Exact(id) => id.into(),
            CapabilityMatcher::DomainPrefix(prefix) => format!("{prefix}.*"),
        }
    }
}

impl fmt::Display for CapabilityMatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CapabilityMatcher::Exact(id) => f.write_str(id.as_str()),
            CapabilityMatcher::DomainPrefix(prefix) => write!(f, "{prefix}.*"),
        }
    }
}

/// 单条策略规则的匹配条件（对应 `policy.toml` 中 `[[rule]]` 的 `match` 表）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleMatch {
    /// 按连接名或连接 UUID 精确匹配（禁止使用 `*` 通配符绕过按连接限制）。
    pub connection: Option<OneOrMany<String>>,
    /// 按环境标签匹配；写 `prod` 时同时覆盖 `unknown`（未标注一律按生产判定）。
    pub environment: Option<OneOrMany<Environment>>,
    /// 按调用主体匹配。
    pub principal: Option<OneOrMany<PrincipalMatcher>>,
    /// 按能力 id 或领域前缀（如 `db.*`）匹配。
    pub capability: Option<OneOrMany<CapabilityMatcher>>,
    /// 按风险等级匹配（`L0`~`L4`）。
    pub risk: Option<OneOrMany<RiskLevel>>,
    /// 按风险理由码匹配（封闭集合 snake_case，如 `full_table_scan`、`ddl`）。
    pub risk_reason: Option<OneOrMany<RiskCode>>,
}

impl RuleMatch {
    /// 判断一次调用上下文与风险评估是否满足全部已填写的匹配条件。
    pub fn matches(&self, input: &PolicyInput<'_>) -> bool {
        let environment = input.ctx.environment();
        let principal = input.ctx.principal();
        let risk = input.assessment.level();

        if let Some(conns) = &self.connection {
            let target_id = input.ctx.target().map(|c| c.id.to_string());
            let hit = conns.as_slice().iter().any(|pattern| {
                input.connection_name.is_some_and(|name| name == pattern)
                    || target_id.as_deref().is_some_and(|id| id == pattern)
            });
            if !hit {
                return false;
            }
        }

        if let Some(envs) = &self.environment {
            let hit = envs.as_slice().iter().any(|&wanted| match wanted {
                // `Unknown` 一律按 `Prod` 判定，因此 `environment = "prod"` 的规则同样覆盖 `Unknown`
                Environment::Prod => environment.effective() == Environment::Prod,
                Environment::Unknown => environment == Environment::Unknown,
                other => environment == other,
            });
            if !hit {
                return false;
            }
        }

        if let Some(principals) = &self.principal
            && !principals.as_slice().iter().any(|m| m.matches(principal))
        {
            return false;
        }

        if let Some(caps) = &self.capability
            && !caps.as_slice().iter().any(|m| m.matches(input.capability))
        {
            return false;
        }

        if let Some(risks) = &self.risk
            && !risks.as_slice().contains(&risk)
        {
            return false;
        }

        if let Some(reasons) = &self.risk_reason
            && !reasons.as_slice().iter().any(|wanted| {
                input
                    .assessment
                    .reasons()
                    .iter()
                    .any(|r| r.code() == *wanted)
            })
        {
            return false;
        }

        true
    }

    /// 展开本匹配器可能覆盖的主体归类集合（用于加载期静态越界校验）。
    fn covered_principal_categories(&self) -> Vec<PrincipalCategory> {
        match &self.principal {
            None => PrincipalCategory::ALL.to_vec(),
            Some(list) => {
                let mut cats = Vec::new();
                for m in list.as_slice() {
                    let c = m.category();
                    if !cats.contains(&c) {
                        cats.push(c);
                    }
                }
                cats
            }
        }
    }

    /// 展开本匹配器可能覆盖的生效环境集合（`Unknown` 归一为 `Prod`）。
    fn covered_effective_environments(&self) -> Vec<Environment> {
        match &self.environment {
            None => vec![
                Environment::Dev,
                Environment::Test,
                Environment::Staging,
                Environment::Prod,
            ],
            Some(list) => {
                let mut envs = Vec::new();
                for e in list.as_slice() {
                    let eff = e.effective();
                    if !envs.contains(&eff) {
                        envs.push(eff);
                    }
                }
                envs
            }
        }
    }

    /// 展开本匹配器可能覆盖的风险等级集合。
    ///
    /// 安全约束：不依据 `risk_reason` 推断风险上限（多语句中低等级理由码可能与 L4 并存），
    /// 省略 `risk` 时视为覆盖全部 `L0..=L4`。
    fn covered_risk_levels(&self) -> Vec<RiskLevel> {
        match &self.risk {
            None => RiskLevel::ALL.to_vec(),
            Some(list) => list.as_slice().to_vec(),
        }
    }
}

/// `policy.toml` 中的单条叠加规则（`[[rule]]`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    /// 规则名称（必填，用于日志、审计与报错定位）。
    pub name: String,
    /// 匹配条件。
    #[serde(rename = "match")]
    pub matcher: RuleMatch,
    /// 命中后的策略判定。
    pub decision: RuleDecision,
    /// 可选自定义说明文案（不得含凭据）。
    #[serde(default)]
    pub reason: Option<String>,
}

/// `policy.toml` 中的非生产无人值守全局策略段（`[unattended]`，ADR-001 §2.2）。
///
/// 默认约束：
/// - `Dev` / `Test` 允许用户按连接、按任务/会话显式开启；
/// - `Staging` 默认不允许，需在策略中显式开启 `allow_staging = true` 或将连接加入 `allowed_staging_connections`；
/// - `Prod` / `Unknown` 与 `L4` 永不允许（在 TOML 中尝试开启直接加载失败）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UnattendedPolicy {
    /// 是否允许全部 `Staging` 连接显式开启无人值守模式（默认 `false`）。
    pub allow_staging: bool,
    /// 允许显式开启无人值守模式的特定 `Staging` 连接名或连接 UUID 白名单（默认空）。
    pub allowed_staging_connections: Vec<String>,
    /// 无人值守模式允许的最高风险等级（默认 `L3`，严禁设为 `L4`）。
    pub max_risk: Option<RiskLevel>,
    /// 越界防御字段：若显式配置为 `true`，加载期直接报错拒绝。
    pub allow_prod: Option<bool>,
    /// 越界防御字段：若显式配置为 `true`，加载期直接报错拒绝。
    pub allow_unknown: Option<bool>,
}

impl UnattendedPolicy {
    /// 校验 `[unattended]` 配置合法性。
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.allow_prod == Some(true) {
            return Err(PolicyError::UnattendedForbidden {
                reason: "严禁对 prod（生产）环境开启无人值守模式".into(),
            });
        }
        if self.allow_unknown == Some(true) {
            return Err(PolicyError::UnattendedForbidden {
                reason: "严禁对 unknown（未标注）环境开启无人值守模式（未标注按生产处理）".into(),
            });
        }
        if self.max_risk == Some(RiskLevel::L4) {
            return Err(PolicyError::UnattendedForbidden {
                reason: "无人值守模式严禁放宽任何 L4 毁灭级操作（上限最高为 L3）".into(),
            });
        }
        for conn in &self.allowed_staging_connections {
            if conn.trim().is_empty() || conn.trim() == "*" {
                return Err(PolicyError::UnattendedForbidden {
                    reason: format!(
                        "allowed_staging_connections 包含非法连接标识 `{conn}`（不能为空或通配符 `*`）"
                    ),
                });
            }
        }
        Ok(())
    }

    /// 生效的无人值守最高风险上限（始终不高于 `L3`）。
    pub fn effective_max_risk(&self) -> RiskLevel {
        match self.max_risk {
            Some(lvl) if lvl <= RiskLevel::L3 => lvl,
            _ => RiskLevel::L3,
        }
    }

    /// 判断目标 `Staging` 连接是否获得策略允许开启无人值守模式。
    pub fn is_staging_allowed(
        &self,
        connection_name: Option<&str>,
        target: Option<ConnectionRef>,
    ) -> bool {
        if self.allow_staging {
            return true;
        }
        let target_id = target.map(|c| c.id.to_string());
        self.allowed_staging_connections.iter().any(|allowed| {
            connection_name.is_some_and(|name| name == allowed)
                || target_id.as_deref().is_some_and(|id| id == allowed)
        })
    }
}

/// 完整的本地策略配置（对应 `~/.opskeel/policy.toml`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyConfig {
    /// 叠加规则列表（按声明顺序存储；运行时先匹配收紧/限制规则，再匹配放宽规则）。
    #[serde(rename = "rule", default)]
    pub rules: Vec<PolicyRule>,
    /// 非生产无人值守模式配置段。
    #[serde(default)]
    pub unattended: UnattendedPolicy,
}

impl PolicyConfig {
    /// 从 TOML 字符串解析并执行完整越界校验。
    pub fn from_toml_str(input: &str) -> Result<Self, PolicyError> {
        let cfg: Self = toml::from_str(input)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// 从本地 `policy.toml` 文件读取、解析并执行完整越界校验。
    pub fn from_toml_file(path: impl AsRef<Path>) -> Result<Self, PolicyError> {
        let path = path.as_ref();
        let content = std::fs::read_to_string(path).map_err(|source| PolicyError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml_str(&content)
    }

    /// 以代码构造配置并强制通过同一套越界校验。
    pub fn from_parts(
        rules: Vec<PolicyRule>,
        unattended: UnattendedPolicy,
    ) -> Result<Self, PolicyError> {
        let cfg = Self { rules, unattended };
        cfg.validate()?;
        Ok(cfg)
    }

    /// 静态校验全部规则与 `[unattended]` 段，任何越界放宽均直接报错拒绝生效。
    pub fn validate(&self) -> Result<(), PolicyError> {
        self.unattended.validate()?;
        for (idx, rule) in self.rules.iter().enumerate() {
            validate_rule(idx, rule)?;
        }
        Ok(())
    }
}

fn validate_rule(idx: usize, rule: &PolicyRule) -> Result<(), PolicyError> {
    let display_name = if rule.name.trim().is_empty() {
        format!("rule[{idx}]")
    } else {
        rule.name.clone()
    };

    if rule.name.trim().is_empty() {
        return Err(PolicyError::InvalidRule {
            rule_name: display_name,
            reason: "规则名称 `name` 不能为空".into(),
        });
    }

    if let Some(conns) = &rule.matcher.connection {
        if conns.is_empty() {
            return Err(PolicyError::InvalidRule {
                rule_name: display_name,
                reason: "match.connection 列表不能为空".into(),
            });
        }
        for c in conns.as_slice() {
            if c.trim().is_empty() || c.trim() == "*" {
                return Err(PolicyError::InvalidRule {
                    rule_name: display_name,
                    reason: format!(
                        "match.connection 包含非法连接标识 `{c}`（不能为空或使用通配符 `*`）"
                    ),
                });
            }
        }
    }

    if rule
        .matcher
        .environment
        .as_ref()
        .is_some_and(OneOrMany::is_empty)
    {
        return Err(PolicyError::InvalidRule {
            rule_name: display_name,
            reason: "match.environment 列表不能为空".into(),
        });
    }
    if rule
        .matcher
        .principal
        .as_ref()
        .is_some_and(OneOrMany::is_empty)
    {
        return Err(PolicyError::InvalidRule {
            rule_name: display_name,
            reason: "match.principal 列表不能为空".into(),
        });
    }
    if rule
        .matcher
        .capability
        .as_ref()
        .is_some_and(OneOrMany::is_empty)
    {
        return Err(PolicyError::InvalidRule {
            rule_name: display_name,
            reason: "match.capability 列表不能为空".into(),
        });
    }
    if rule.matcher.risk.as_ref().is_some_and(OneOrMany::is_empty) {
        return Err(PolicyError::InvalidRule {
            rule_name: display_name,
            reason: "match.risk 列表不能为空".into(),
        });
    }
    if rule
        .matcher
        .risk_reason
        .as_ref()
        .is_some_and(OneOrMany::is_empty)
    {
        return Err(PolicyError::InvalidRule {
            rule_name: display_name,
            reason: "match.risk_reason 列表不能为空".into(),
        });
    }

    // `deny` 是最严格判定，只能收紧或保持拒绝，永不构成越界放宽。
    if rule.decision == RuleDecision::Deny {
        return Ok(());
    }

    let has_connection_scope = rule.matcher.connection.is_some();
    let principals = rule.matcher.covered_principal_categories();
    let envs = rule.matcher.covered_effective_environments();
    let risks = rule.matcher.covered_risk_levels();

    for &principal in &principals {
        for &env in &envs {
            for &risk in &risks {
                let ceiling = max_allowed_decision(principal, env, risk, has_connection_scope);
                if rule.decision.strictness() < ceiling.strictness() {
                    let reason = explain_out_of_bounds(
                        principal,
                        env,
                        risk,
                        has_connection_scope,
                        rule.decision,
                    );
                    return Err(PolicyError::OutOfBoundsRelaxation {
                        rule_name: display_name,
                        reason,
                    });
                }
            }
        }
    }

    Ok(())
}

fn explain_out_of_bounds(
    principal: PrincipalCategory,
    env: Environment,
    risk: RiskLevel,
    has_connection_scope: bool,
    attempted: RuleDecision,
) -> String {
    match (principal, env, risk) {
        (_, Environment::Prod, RiskLevel::L4) => format!(
            "禁止将「生产/未标注 · L4」放宽为 `{}`（生产/未标注 L4 离散调用对所有主体硬拒绝）",
            attempted.as_str()
        ),
        (PrincipalCategory::Automated, _, RiskLevel::L4) => format!(
            "禁止将「自动主体 · {env:?} · L4」放宽为 `{}`（自动主体严禁放宽任何 L4）",
            attempted.as_str()
        ),
        (PrincipalCategory::Human, _, RiskLevel::L4) => format!(
            "禁止将「任意环境 · L4」改为 `{}`（非生产人工 L4 最低须保留二次输入连接名确认）",
            attempted.as_str()
        ),
        (PrincipalCategory::Automated, Environment::Prod, RiskLevel::L3) => format!(
            "禁止将「自动主体 · 生产/未标注 · L3」放宽为 `{}`（契约红线：L3 永不放开）",
            attempted.as_str()
        ),
        (PrincipalCategory::Automated, Environment::Prod, RiskLevel::L2)
            if attempted == RuleDecision::Allow =>
        {
            "禁止将「自动主体 · 生产/未标注 · L2」改为 `allow`（最高仅可按连接放宽至 `require_approval`）"
                .into()
        }
        (PrincipalCategory::Automated, Environment::Prod, RiskLevel::L2)
            if !has_connection_scope =>
        {
            "禁止全局放宽「自动主体 · 生产/未标注 · L2」至 `require_approval`（必须显式限定具体 `connection`）"
                .into()
        }
        _ => format!(
            "禁止将「{principal:?} · {env:?} · {risk}」放宽为 `{}`",
            attempted.as_str()
        ),
    }
}
