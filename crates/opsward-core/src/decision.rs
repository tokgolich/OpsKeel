//! 策略判定结果（契约 3.3）。

use serde::{Deserialize, Serialize};

/// 策略引擎对一次调用给出的判定。
///
/// 职责：Dispatcher 据此决定直接执行、进入审批队列或拒绝。
///
/// 安全约束：审批超时、审批不可用（如桌面端未运行）都应落为 `Deny`（契约第 1、8 节）；
/// `reason` 会展示给调用方（可能是模型），不得包含凭据。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum Decision {
    /// 放行。
    Allow,
    /// 需人工确认 / 审批后才能执行。
    RequireApproval {
        /// 需要审批的原因。
        reason: String,
    },
    /// 拒绝。
    Deny {
        /// 拒绝原因。
        reason: String,
    },
}

impl Decision {
    /// 是否直接放行。
    pub fn is_allow(&self) -> bool {
        matches!(self, Decision::Allow)
    }

    /// 是否拒绝。
    pub fn is_deny(&self) -> bool {
        matches!(self, Decision::Deny { .. })
    }

    /// 是否需要审批。
    pub fn requires_approval(&self) -> bool {
        matches!(self, Decision::RequireApproval { .. })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_serde_roundtrip() {
        let cases = [
            (Decision::Allow, r#"{"decision":"allow"}"#),
            (
                Decision::RequireApproval {
                    reason: "生产 L3".into(),
                },
                r#"{"decision":"require_approval","reason":"生产 L3"}"#,
            ),
            (
                Decision::Deny {
                    reason: "自动主体在生产只读".into(),
                },
                r#"{"decision":"deny","reason":"自动主体在生产只读"}"#,
            ),
        ];
        for (d, json) in cases {
            assert_eq!(serde_json::to_string(&d).unwrap(), json);
            assert_eq!(serde_json::from_str::<Decision>(json).unwrap(), d);
        }
    }

    #[test]
    fn decision_predicates() {
        assert!(Decision::Allow.is_allow());
        let d = Decision::Deny { reason: "x".into() };
        assert!(d.is_deny() && !d.is_allow() && !d.requires_approval());
        let r = Decision::RequireApproval { reason: "x".into() };
        assert!(r.requires_approval() && !r.is_deny());
    }
}
