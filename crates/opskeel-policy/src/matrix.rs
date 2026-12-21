//! 默认安全判定矩阵（契约 §5.1）与不可越界放宽上限。
//!
//! 判定铁律：
//! - `Environment::Unknown` 一律经 [`Environment::effective`] 按 `Prod` 判定；
//! - `Principal::Cli` 无论 `tty` 与否一律经 [`Principal::is_automated`] 按自动主体判定；
//! - 生产/未标注环境的 L4 离散调用对所有主体（含人工）硬拒绝；
//! - 自动主体在生产/未标注默认只读：L2 默认拒绝，仅可按连接规则放宽至 L2 需审批，L3/L4 永不放开；
//! - 任意环境的 L4 永不可放宽为放行；自动主体在任意环境的 L4 永不可放宽。

use opskeel_core::{Decision, Environment, Principal, RiskLevel, Uuid};
use serde::{Deserialize, Serialize};

/// 策略判定的主体归类（契约 §5.1）。
///
/// 仅 [`Principal::Human`] 为 `Human`，其余所有主体（内置 Agent、ACP、MCP、CLI）均为 `Automated`。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalCategory {
    /// 桌面端人工操作。
    Human,
    /// 自动主体（内置 Agent / ACP Agent / MCP Client / CLI）。
    Automated,
}

impl PrincipalCategory {
    /// 全部主体归类。
    pub const ALL: [PrincipalCategory; 2] =
        [PrincipalCategory::Human, PrincipalCategory::Automated];

    /// 从调用主体推导归类。
    pub fn of(principal: &Principal) -> Self {
        if principal.is_automated() {
            Self::Automated
        } else {
            Self::Human
        }
    }
}

/// 审批交互的 UI 语义区分（契约 §5.1）。
///
/// 二者均走同一审批队列，仅在桌面端文案上区分：人工自己发起叫“确认”，替自动主体拍板叫“审批”。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalKind {
    /// 人工自己发起的操作需要确认。
    Confirm,
    /// 自动主体（Agent / MCP / CLI）发起的操作需要人工审批。
    Approve,
}

impl ApprovalKind {
    /// 按调用主体确定审批文案类型。
    pub fn for_principal(principal: &Principal) -> Self {
        if principal.is_automated() {
            Self::Approve
        } else {
            Self::Confirm
        }
    }
}

/// 策略规则配置可声明的决策级别（契约 §5.2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleDecision {
    /// 放行。
    Allow,
    /// 需人工确认 / 审批。
    RequireApproval,
    /// 拒绝。
    Deny,
}

impl RuleDecision {
    /// 严格度排序值：数值越大越严格（`Allow(0) < RequireApproval(1) < Deny(2)`）。
    pub const fn strictness(self) -> u8 {
        match self {
            RuleDecision::Allow => 0,
            RuleDecision::RequireApproval => 1,
            RuleDecision::Deny => 2,
        }
    }

    /// 文本名称（供错误提示使用）。
    pub const fn as_str(self) -> &'static str {
        match self {
            RuleDecision::Allow => "allow",
            RuleDecision::RequireApproval => "require_approval",
            RuleDecision::Deny => "deny",
        }
    }
}

/// 策略引擎返回的完整判定结果。
///
/// 相比 [`opskeel_core::Decision`]，额外保留了：
/// - 提醒后放行（如人工 · 生产 · L1）；
/// - 非生产「无人值守免审批模式」放行标记（[`PolicyOutcome::AllowUnattended`]），
///   供上层 `opskeel-dispatch` 在审计中显式写入 `unattended`（契约 §9、ADR-001 §2.2）；
/// - 需审批时的文案类型（确认 / 审批）与是否强制二次输入目标连接名。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum PolicyOutcome {
    /// 常规放行（审计记 `allow`）。
    Allow,
    /// 提醒后放行（如人工 · 生产/未标注 · L1；审计记 `allow`，UI 展示提醒）。
    AllowWithNotice {
        /// 面向人工操作者的提醒说明。
        notice: String,
    },
    /// 非生产「无人值守免审批模式」自动放行（审计强制记 `unattended`）。
    AllowUnattended {
        /// 命中的无人值守授权 id（UUID v7）。
        grant_id: Uuid,
        /// 放行说明。
        reason: String,
    },
    /// 需人工确认或审批（进入审批队列）。
    RequireApproval {
        /// 需要确认 / 审批的原因。
        reason: String,
        /// UI 文案类型：人工自己发起为 `Confirm`，自动主体为 `Approve`。
        kind: ApprovalKind,
        /// 是否强制要求人工手动输入目标连接名二次复核（契约 §5.1、§8）。
        require_connection_name: bool,
    },
    /// 拒绝执行。
    Deny {
        /// 拒绝原因（不含凭据，可展示给调用方 / 模型）。
        reason: String,
    },
}

impl PolicyOutcome {
    /// 转换为核心共享类型 [`opskeel_core::Decision`]。
    pub fn to_decision(&self) -> Decision {
        match self {
            PolicyOutcome::Allow
            | PolicyOutcome::AllowWithNotice { .. }
            | PolicyOutcome::AllowUnattended { .. } => Decision::Allow,
            PolicyOutcome::RequireApproval { reason, .. } => Decision::RequireApproval {
                reason: reason.clone(),
            },
            PolicyOutcome::Deny { reason } => Decision::Deny {
                reason: reason.clone(),
            },
        }
    }

    /// 严格度排序值：`Allow* = 0 < RequireApproval = 1 < Deny = 2`。
    pub const fn strictness(&self) -> u8 {
        match self {
            PolicyOutcome::Allow
            | PolicyOutcome::AllowWithNotice { .. }
            | PolicyOutcome::AllowUnattended { .. } => 0,
            PolicyOutcome::RequireApproval { .. } => 1,
            PolicyOutcome::Deny { .. } => 2,
        }
    }

    /// 是否直接放行（含 `Allow`、`AllowWithNotice`、`AllowUnattended`）。
    pub fn is_allow(&self) -> bool {
        matches!(
            self,
            PolicyOutcome::Allow
                | PolicyOutcome::AllowWithNotice { .. }
                | PolicyOutcome::AllowUnattended { .. }
        )
    }

    /// 是否为提醒后放行。
    pub fn is_allow_with_notice(&self) -> bool {
        matches!(self, PolicyOutcome::AllowWithNotice { .. })
    }

    /// 是否为非生产无人值守模式放行（上层审计应据此记 `unattended`）。
    pub fn is_unattended(&self) -> bool {
        matches!(self, PolicyOutcome::AllowUnattended { .. })
    }

    /// 是否需要进入审批队列。
    pub fn requires_approval(&self) -> bool {
        matches!(self, PolicyOutcome::RequireApproval { .. })
    }

    /// 是否要求在审批时手动输入目标连接名二次复核。
    pub fn requires_connection_name(&self) -> bool {
        matches!(
            self,
            PolicyOutcome::RequireApproval {
                require_connection_name: true,
                ..
            }
        )
    }

    /// 是否拒绝。
    pub fn is_deny(&self) -> bool {
        matches!(self, PolicyOutcome::Deny { .. })
    }
}

/// 判断进入审批队列的操作是否必须手动输入目标连接名二次复核（契约 §5.1、§8）。
///
/// 适用范围：
/// - 生产 / 未标注（`Unknown`）环境的 L3（及任何允许确认的 L4）；
/// - 任意环境的 L4（例如非生产人工 L4）。
pub fn requires_connection_name_confirmation(environment: Environment, risk: RiskLevel) -> bool {
    matches!(
        (environment.effective(), risk),
        (Environment::Prod, RiskLevel::L3 | RiskLevel::L4) | (_, RiskLevel::L4)
    )
}

/// 计算给定「主体类别 × 环境 × 风险等级」的**最高可放宽上限**（允许的最宽松决策）。
///
/// 安全红线（契约 §5.1、§5.2、用例 #12）：
/// - 生产/未标注环境的 L4 对所有主体硬拒绝（上限 `Deny`）；
/// - 自动主体在任意环境的 L4 永不放宽（上限 `Deny`）；
/// - 人工在非生产环境的 L4 最高为需确认（上限 `RequireApproval`，严禁改为 `Allow`）；
/// - 自动主体在生产/未标注环境的 L3 永不放开（上限 `Deny`）；
/// - 自动主体在生产/未标注环境的 L2 仅可**按连接规则**放宽至需审批（有连接限定时上限 `RequireApproval`，
///   无连接限定时上限 `Deny`，且任何情况下均不可改为 `Allow`）。
pub fn max_allowed_decision(
    principal: PrincipalCategory,
    environment: Environment,
    risk: RiskLevel,
    has_connection_scope: bool,
) -> RuleDecision {
    match (principal, environment.effective(), risk) {
        // 生产 / 未标注 L4：对所有主体硬拒绝
        (_, Environment::Prod, RiskLevel::L4) => RuleDecision::Deny,
        // 自动主体 · 任意环境 L4：严禁放宽
        (PrincipalCategory::Automated, _, RiskLevel::L4) => RuleDecision::Deny,
        // 人工 · 非生产 L4：严禁改为放行，最高保持需确认（二次输入连接名）
        (PrincipalCategory::Human, _, RiskLevel::L4) => RuleDecision::RequireApproval,
        // 自动主体 · 生产 / 未标注 L3：永不放开（契约用例 #12）
        (PrincipalCategory::Automated, Environment::Prod, RiskLevel::L3) => RuleDecision::Deny,
        // 自动主体 · 生产 / 未标注 L2：默认只读拒绝，仅可按连接放宽至需审批
        (PrincipalCategory::Automated, Environment::Prod, RiskLevel::L2) => {
            if has_connection_scope {
                RuleDecision::RequireApproval
            } else {
                RuleDecision::Deny
            }
        }
        // 其余组合允许放宽至放行
        _ => RuleDecision::Allow,
    }
}

/// 按契约 §5.1 默认判定矩阵求值。
///
/// 完整覆盖 5 风险（L0–L4）× 5 环境（`Unknown` 归一为 `Prod`）× 5 主体（仅 `Human` 为人工，其余含 `Cli` 均为自动）。
pub fn default_matrix_outcome(
    principal: &Principal,
    environment: Environment,
    risk: RiskLevel,
) -> PolicyOutcome {
    let category = PrincipalCategory::of(principal);
    let effective_env = environment.effective();
    let kind = ApprovalKind::for_principal(principal);
    let need_conn_name = requires_connection_name_confirmation(environment, risk);

    match (category, effective_env, risk) {
        // ---- 人工 · 开发/测试 ----
        (PrincipalCategory::Human, Environment::Dev | Environment::Test, RiskLevel::L0)
        | (PrincipalCategory::Human, Environment::Dev | Environment::Test, RiskLevel::L1)
        | (PrincipalCategory::Human, Environment::Dev | Environment::Test, RiskLevel::L2) => {
            PolicyOutcome::Allow
        }
        (PrincipalCategory::Human, Environment::Dev | Environment::Test, RiskLevel::L3) => {
            PolicyOutcome::RequireApproval {
                reason: "开发/测试环境 L3 高风险写操作需人工确认".into(),
                kind,
                require_connection_name: need_conn_name,
            }
        }
        (PrincipalCategory::Human, Environment::Dev | Environment::Test, RiskLevel::L4) => {
            PolicyOutcome::RequireApproval {
                reason: "开发/测试环境 L4 破坏性操作需人工输入连接名二次确认".into(),
                kind,
                require_connection_name: need_conn_name,
            }
        }

        // ---- 人工 · 预发 ----
        (PrincipalCategory::Human, Environment::Staging, RiskLevel::L0 | RiskLevel::L1) => {
            PolicyOutcome::Allow
        }
        (PrincipalCategory::Human, Environment::Staging, RiskLevel::L2 | RiskLevel::L3) => {
            PolicyOutcome::RequireApproval {
                reason: format!("预发环境 {risk} 写操作需人工确认"),
                kind,
                require_connection_name: need_conn_name,
            }
        }
        (PrincipalCategory::Human, Environment::Staging, RiskLevel::L4) => {
            PolicyOutcome::RequireApproval {
                reason: "预发环境 L4 破坏性操作需人工输入连接名二次确认".into(),
                kind,
                require_connection_name: need_conn_name,
            }
        }

        // ---- 人工 · 生产 / 未标注 ----
        (PrincipalCategory::Human, Environment::Prod, RiskLevel::L0) => PolicyOutcome::Allow,
        (PrincipalCategory::Human, Environment::Prod, RiskLevel::L1) => {
            PolicyOutcome::AllowWithNotice {
                notice: "生产/未标注环境 L1 重量级只读操作，请注意查询范围与性能影响".into(),
            }
        }
        (PrincipalCategory::Human, Environment::Prod, RiskLevel::L2) => {
            PolicyOutcome::RequireApproval {
                reason: "生产/未标注环境 L2 有界写操作需人工确认".into(),
                kind,
                require_connection_name: need_conn_name,
            }
        }
        (PrincipalCategory::Human, Environment::Prod, RiskLevel::L3) => {
            PolicyOutcome::RequireApproval {
                reason: "生产/未标注环境 L3 高风险操作需人工手动输入连接名二次确认".into(),
                kind,
                require_connection_name: need_conn_name,
            }
        }
        (PrincipalCategory::Human, Environment::Prod, RiskLevel::L4) => PolicyOutcome::Deny {
            reason: "生产/未标注环境禁止 L4 不可逆破坏性离散调用".into(),
        },

        // ---- 自动 · 开发/测试 ----
        (
            PrincipalCategory::Automated,
            Environment::Dev | Environment::Test,
            RiskLevel::L0 | RiskLevel::L1 | RiskLevel::L2,
        ) => PolicyOutcome::Allow,
        (PrincipalCategory::Automated, Environment::Dev | Environment::Test, RiskLevel::L3) => {
            PolicyOutcome::RequireApproval {
                reason: "自动主体在开发/测试环境执行 L3 操作需人工审批".into(),
                kind,
                require_connection_name: need_conn_name,
            }
        }
        (PrincipalCategory::Automated, Environment::Dev | Environment::Test, RiskLevel::L4) => {
            PolicyOutcome::Deny {
                reason: "自动主体禁止执行 L4 不可逆破坏性操作".into(),
            }
        }

        // ---- 自动 · 预发 ----
        (PrincipalCategory::Automated, Environment::Staging, RiskLevel::L0) => PolicyOutcome::Allow,
        (
            PrincipalCategory::Automated,
            Environment::Staging,
            RiskLevel::L1 | RiskLevel::L2 | RiskLevel::L3,
        ) => PolicyOutcome::RequireApproval {
            reason: format!("自动主体在预发环境执行 {risk} 操作需人工审批"),
            kind,
            require_connection_name: need_conn_name,
        },
        (PrincipalCategory::Automated, Environment::Staging, RiskLevel::L4) => {
            PolicyOutcome::Deny {
                reason: "自动主体禁止执行 L4 不可逆破坏性操作".into(),
            }
        }

        // ---- 自动 · 生产 / 未标注 ----
        (PrincipalCategory::Automated, Environment::Prod, RiskLevel::L0) => PolicyOutcome::Allow,
        (PrincipalCategory::Automated, Environment::Prod, RiskLevel::L1) => {
            PolicyOutcome::RequireApproval {
                reason: "自动主体在生产/未标注环境执行 L1 重量级只读操作需人工审批".into(),
                kind,
                require_connection_name: need_conn_name,
            }
        }
        (PrincipalCategory::Automated, Environment::Prod, RiskLevel::L2) => PolicyOutcome::Deny {
            reason:
                "自动主体在生产/未标注环境默认只读，拒绝 L2 写操作（仅可按连接规则放宽至需审批）"
                    .into(),
        },
        (PrincipalCategory::Automated, Environment::Prod, RiskLevel::L3) => PolicyOutcome::Deny {
            reason: "自动主体在生产/未标注环境禁止执行 L3 高风险操作".into(),
        },
        (PrincipalCategory::Automated, Environment::Prod, RiskLevel::L4) => PolicyOutcome::Deny {
            reason: "生产/未标注环境禁止自动主体执行 L4 不可逆破坏性操作".into(),
        },

        // effective() 已将 Unknown 归一为 Prod，此处仅作穷举保护，安全侧兜底拒绝
        (_, Environment::Unknown, _) => PolicyOutcome::Deny {
            reason: "未知环境安全侧默认拒绝".into(),
        },
    }
}
