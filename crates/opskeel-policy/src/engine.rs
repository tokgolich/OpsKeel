//! 统一策略引擎：串联默认判定矩阵、`policy.toml` 叠加规则与非生产无人值守模式。
//!
//! 匹配优先级（契约 §5.2、ADR-001 §2.2）：
//! 1. 按 §5.1 默认判定矩阵得出基准结果；
//! 2. **先匹配收紧 / 限制规则**（`decision` 严格度 ≥ 基准）：`deny` 优先于 `require_approval`，
//!    命中即锁定结果，任何放宽规则与无人值守模式都无法覆盖显式收紧规则；
//! 3. 再匹配合法的**放宽规则**（加载期已做静态越界校验，运行期再做一次硬上限纵深防御）；
//! 4. 若当前结果非 `Deny` 且未被显式收紧规则锁定，再检查是否命中已激活的非生产无人值守授权，
//!    命中则返回 [`PolicyOutcome::AllowUnattended`] 供上层审计标记 `unattended`。

use std::path::Path;

use opskeel_core::{
    CapabilityId, CapabilitySpec, ConnectionRef, Decision, Environment, InvokeCtx, RiskAssessment,
    Uuid,
};
use serde::{Deserialize, Serialize};

use crate::config::PolicyConfig;
use crate::error::PolicyError;
use crate::matrix::{
    ApprovalKind, PolicyOutcome, PrincipalCategory, RuleDecision, default_matrix_outcome,
    max_allowed_decision, requires_connection_name_confirmation,
};
use crate::unattended::{
    UnattendedAbortHandle, UnattendedGrant, UnattendedGrantSummary, UnattendedRegistry,
};

/// 单次策略判定的输入参数。
#[derive(Debug, Clone, Copy)]
pub struct PolicyInput<'a> {
    /// 由 Dispatcher 构造的只读调用上下文（内含真实目标环境与主体）。
    pub ctx: &'a InvokeCtx,
    /// 被调用的能力 id。
    pub capability: &'a CapabilityId,
    /// 可选目标连接名（用于 `policy.toml` 的 `match.connection` 与 `Staging` 白名单匹配）。
    pub connection_name: Option<&'a str>,
    /// 本次参数的风险评估结论。
    pub assessment: &'a RiskAssessment,
}

impl<'a> PolicyInput<'a> {
    /// 按能力 id 与风险评估构造判定输入。
    pub fn new(
        ctx: &'a InvokeCtx,
        capability: &'a CapabilityId,
        assessment: &'a RiskAssessment,
    ) -> Self {
        Self {
            ctx,
            capability,
            connection_name: None,
            assessment,
        }
    }

    /// 按 [`CapabilitySpec`] 构造判定输入（对应契约 §4 第 5 步 `policy.decide(ctx, spec, assessment)`）。
    pub fn from_spec(
        ctx: &'a InvokeCtx,
        spec: &'a CapabilitySpec,
        assessment: &'a RiskAssessment,
    ) -> Self {
        Self::new(ctx, &spec.id, assessment)
    }

    /// 附加目标连接名。
    #[must_use]
    pub fn with_connection_name(mut self, name: &'a str) -> Self {
        self.connection_name = Some(name);
        self
    }
}

/// 策略判定来源（便于审计排障与界面展示“为什么被拒或放行”）。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum DecisionSource {
    /// 命中 §5.1 默认判定矩阵。
    DefaultMatrix,
    /// 命中 `policy.toml` 中的某条叠加规则。
    Rule {
        /// 命中的规则名称。
        name: String,
        /// 是否为收紧（或同级锁定）规则。
        tightened: bool,
    },
    /// 命中非生产显式「无人值守免审批模式」授权。
    Unattended {
        /// 命中的授权 id。
        grant_id: Uuid,
    },
}

/// 策略引擎的结构化判定输出。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEvaluation {
    /// 最终判定结果（含是否 `AllowUnattended`、是否需手输连接名等）。
    pub outcome: PolicyOutcome,
    /// 生效环境（`Unknown` 已归一为 `Prod`）。
    pub effective_environment: Environment,
    /// 判定依据来源。
    pub source: DecisionSource,
}

impl PolicyEvaluation {
    /// 转为核心 [`Decision`] 类型。
    pub fn to_decision(&self) -> Decision {
        self.outcome.to_decision()
    }
}

/// 统一策略引擎（可由 `Arc<PolicyEngine>` 在 Dispatcher 与桌面端间共享）。
#[derive(Debug)]
pub struct PolicyEngine {
    config: PolicyConfig,
    unattended: UnattendedRegistry,
}

impl Default for PolicyEngine {
    fn default() -> Self {
        Self::default_safe()
    }
}

impl PolicyEngine {
    /// 构造默认安全策略引擎（无自定义叠加规则，无人值守默认全关闭、`Staging` 禁止无人值守）。
    pub fn default_safe() -> Self {
        Self {
            config: PolicyConfig::default(),
            unattended: UnattendedRegistry::new(),
        }
    }

    /// 以已构造的 [`PolicyConfig`] 创建引擎，强制重新执行完整越界校验。
    pub fn new(config: PolicyConfig) -> Result<Self, PolicyError> {
        config.validate()?;
        Ok(Self {
            config,
            unattended: UnattendedRegistry::new(),
        })
    }

    /// 从 TOML 文本加载并校验策略引擎。
    pub fn from_toml_str(input: &str) -> Result<Self, PolicyError> {
        let config = PolicyConfig::from_toml_str(input)?;
        Ok(Self {
            config,
            unattended: UnattendedRegistry::new(),
        })
    }

    /// 从本地 `policy.toml` 文件加载并校验策略引擎。
    pub fn from_toml_file(path: impl AsRef<Path>) -> Result<Self, PolicyError> {
        let config = PolicyConfig::from_toml_file(path)?;
        Ok(Self {
            config,
            unattended: UnattendedRegistry::new(),
        })
    }

    /// 读取当前已加载的策略配置。
    pub fn config(&self) -> &PolicyConfig {
        &self.config
    }

    /// 显式开启一条非生产无人值守授权，返回一键中止句柄。
    pub fn enable_unattended(
        &self,
        grant: UnattendedGrant,
    ) -> Result<UnattendedAbortHandle, PolicyError> {
        self.unattended.enable(grant, &self.config.unattended)
    }

    /// 撤销并立即中止指定无人值守授权。
    pub fn revoke_unattended(&self, grant_id: Uuid) -> bool {
        self.unattended.revoke(grant_id)
    }

    /// 撤销并立即中止指定连接的全部无人值守授权。
    pub fn revoke_connection_unattended(&self, connection: ConnectionRef) -> usize {
        self.unattended.revoke_connection(connection)
    }

    /// 撤销并立即中止指定会话的全部无人值守授权。
    pub fn revoke_session_unattended(&self, session_id: Uuid) -> usize {
        self.unattended.revoke_session(session_id)
    }

    /// 一键急停：立即原子中止全部无人值守授权。
    pub fn abort_all_unattended(&self) -> usize {
        self.unattended.abort_all()
    }

    /// 查询当前激活的无人值守授权摘要列表。
    pub fn active_unattended_grants(&self) -> Vec<UnattendedGrantSummary> {
        self.unattended.active_grants()
    }

    /// 执行策略判定并返回包含来源与细粒度标记的 [`PolicyEvaluation`]。
    pub fn evaluate(&self, input: &PolicyInput<'_>) -> PolicyEvaluation {
        let env = input.ctx.environment();
        let effective_env = env.effective();
        let principal = input.ctx.principal();
        let principal_cat = PrincipalCategory::of(principal);
        let risk = input.assessment.level();
        let kind = ApprovalKind::for_principal(principal);
        let need_conn_name = requires_connection_name_confirmation(env, risk);

        let base = default_matrix_outcome(principal, env, risk);
        let base_rank = base.strictness();

        // 收集全部命中的规则（保留声明顺序）
        let matched: Vec<_> = self
            .config
            .rules
            .iter()
            .filter(|rule| rule.matcher.matches(input))
            .collect();

        // Pass 1：先匹配只能收紧 / 保持限制的规则（deny 永远优先，其次在 base <= RequireApproval 时匹配 require_approval）
        if let Some(deny_rule) = matched.iter().find(|r| r.decision == RuleDecision::Deny) {
            let reason = deny_rule
                .reason
                .clone()
                .unwrap_or_else(|| format!("命中策略拒绝规则：{}", deny_rule.name));
            return PolicyEvaluation {
                outcome: PolicyOutcome::Deny { reason },
                effective_environment: effective_env,
                source: DecisionSource::Rule {
                    name: deny_rule.name.clone(),
                    tightened: base_rank < RuleDecision::Deny.strictness(),
                },
            };
        }

        if base_rank <= RuleDecision::RequireApproval.strictness()
            && let Some(req_rule) = matched
                .iter()
                .find(|r| r.decision == RuleDecision::RequireApproval)
        {
            let reason = req_rule
                .reason
                .clone()
                .unwrap_or_else(|| format!("命中策略审批规则：{}", req_rule.name));
            return PolicyEvaluation {
                outcome: PolicyOutcome::RequireApproval {
                    reason,
                    kind,
                    require_connection_name: need_conn_name,
                },
                effective_environment: effective_env,
                source: DecisionSource::Rule {
                    name: req_rule.name.clone(),
                    tightened: base_rank < RuleDecision::RequireApproval.strictness(),
                },
            };
        }

        // Pass 2：无收紧规则命中时，匹配合法的放宽规则（并执行运行期硬上限纵深防御）
        let relaxed = matched
            .iter()
            .find(|r| r.decision.strictness() < base_rank)
            .and_then(|rule| {
                let ceiling = max_allowed_decision(
                    principal_cat,
                    env,
                    risk,
                    rule.matcher.connection.is_some(),
                );
                if rule.decision.strictness() < ceiling.strictness() {
                    // 纵深防御：理论上加载期已拦截，运行期绝不放过越界放宽
                    return None;
                }
                let outcome = match rule.decision {
                    RuleDecision::Allow => PolicyOutcome::Allow,
                    RuleDecision::RequireApproval => PolicyOutcome::RequireApproval {
                        reason: rule
                            .reason
                            .clone()
                            .unwrap_or_else(|| format!("命中按连接策略规则：{}", rule.name)),
                        kind,
                        require_connection_name: need_conn_name,
                    },
                    RuleDecision::Deny => unreachable!("放宽规则不可能为 Deny"),
                };
                Some((rule.name.clone(), outcome))
            });

        let (tentative_outcome, tentative_source) = match relaxed {
            Some((name, outcome)) => (
                outcome,
                DecisionSource::Rule {
                    name,
                    tightened: false,
                },
            ),
            None => (base, DecisionSource::DefaultMatrix),
        };

        // Pass 3：非生产显式无人值守模式（不覆盖 Deny，不覆盖显式收紧规则，严禁用于 Prod/Unknown 或 L4）
        if !tentative_outcome.is_deny()
            && let Some(grant_id) = self.unattended.find_matching(
                input.ctx,
                input.connection_name,
                risk,
                &self.config.unattended,
            )
        {
            return PolicyEvaluation {
                outcome: PolicyOutcome::AllowUnattended {
                    grant_id,
                    reason: format!(
                        "非生产无人值守模式自动放行（风险 {risk}，须记审计 unattended）"
                    ),
                },
                effective_environment: effective_env,
                source: DecisionSource::Unattended { grant_id },
            };
        }

        PolicyEvaluation {
            outcome: tentative_outcome,
            effective_environment: effective_env,
            source: tentative_source,
        }
    }

    /// 便捷方法：直接返回 [`opskeel_core::Decision`]。
    pub fn decide(&self, input: &PolicyInput<'_>) -> Decision {
        self.evaluate(input).to_decision()
    }
}
