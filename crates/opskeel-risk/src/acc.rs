//! 评估累加器：逐条语句 / 逐个命令累加等级与理由，最后生成 [`RiskAssessment`]。
//!
//! 安全约束：等级只升不降；`Partial` 结果在收尾时至少抬升到 L3（`Failed` 由 core 保证）。

use opskeel_core::{ParseOutcome, RiskAssessment, RiskCode, RiskLevel, RiskReason};

/// 累加中的评估状态。
#[derive(Debug, Clone)]
pub(crate) struct Acc {
    level: RiskLevel,
    /// 若本段命令在提权包装器下执行，按 ADR-001 §2.1 应达到的最低等级（默认每条记录严格走 `level + 1`）。
    priv_level: RiskLevel,
    reasons: Vec<RiskReason>,
    /// 仅在提权场景下补入的理由（例如非敏感路径含通配符或 `..` 跳转）。
    priv_reasons: Vec<RiskReason>,
    parsed: ParseOutcome,
}

impl Acc {
    pub(crate) fn new() -> Self {
        Self {
            level: RiskLevel::L0,
            priv_level: RiskLevel::L1,
            reasons: Vec::new(),
            priv_reasons: Vec::new(),
            parsed: ParseOutcome::Parsed,
        }
    }

    /// 记录一条理由，并把等级提升到至少 `level`；提权最低等级默认严格走 `level + 1`（上限 L4），避免静默降级。
    /// 相同理由（码 + 说明）只记一次。
    pub(crate) fn add(&mut self, level: RiskLevel, code: RiskCode, message: impl Into<String>) {
        self.add_with_priv(level, level.escalate(), code, message);
    }

    /// 记录一条理由，显式指定非提权等级与提权等级（仅用于 ADR-001 §2.1 显式分类表项）。
    pub(crate) fn add_with_priv(
        &mut self,
        level: RiskLevel,
        priv_level: RiskLevel,
        code: RiskCode,
        message: impl Into<String>,
    ) {
        self.level = self.level.at_least(level);
        self.priv_level = self.priv_level.at_least(priv_level);
        let reason = RiskReason::new(code, message);
        if !self.reasons.contains(&reason) {
            self.reasons.push(reason);
        }
    }

    /// 仅抬升提权场景的最低等级与延迟理由（非提权场景不受影响，如 `cat /var/log/*.log` vs `sudo cat /var/log/*.log`）。
    pub(crate) fn add_priv_only(
        &mut self,
        priv_level: RiskLevel,
        code: RiskCode,
        message: impl Into<String>,
    ) {
        self.priv_level = self.priv_level.at_least(priv_level);
        let reason = RiskReason::new(code, message);
        if !self.priv_reasons.contains(&reason) {
            self.priv_reasons.push(reason);
        }
    }

    /// 取消内部命令的提权 L3 豁免，强制走严格 `+1` 兜底（用于 `sh -c`、`env KEY=VAL`、`find -exec` 等）。
    pub(crate) fn disallow_priv_exemption(&mut self) {
        self.priv_level = self.priv_level.at_least(self.level.escalate());
    }

    /// 标记含无法静态确定的片段，并至少抬升到 L3（提权时 L4）。
    pub(crate) fn dynamic(&mut self, message: impl Into<String>) {
        self.mark_partial();
        self.add(RiskLevel::L3, RiskCode::DynamicCode, message);
    }

    /// 标记部分解析（不覆盖 `Failed`），同时提权最低等级至少 L4。
    pub(crate) fn mark_partial(&mut self) {
        if self.parsed == ParseOutcome::Parsed {
            self.parsed = ParseOutcome::Partial;
        }
        self.priv_level = self.priv_level.at_least(RiskLevel::L4);
    }

    /// 标记解析失败并至少抬升到 L3（提权时 L4）。
    pub(crate) fn fail(&mut self, message: impl Into<String>) {
        self.parsed = ParseOutcome::Failed;
        self.add(RiskLevel::L3, RiskCode::ParseFailed, message);
    }

    /// 按 ADR-001 §2.1 提权包装器规则结算当前子命令评估，统一附加 `privilege_escalation`。
    ///
    /// - `preserve_env == true`（如 `sudo -E`、`su -m/-p`、`run0 --setenv`）：仅允许用于纯非敏感只读，
    ///   非只读一律禁用规则 4 豁免并走严格 `+1` 兜底（且保留凭据读等更高下限）。
    pub(crate) fn apply_privilege(&mut self, wrapper: &str, preserve_env: bool) {
        if self.parsed != ParseOutcome::Parsed {
            self.level = self.level.at_least(RiskLevel::L3);
            self.priv_level = RiskLevel::L4;
        }
        let target = if preserve_env {
            if self.level == RiskLevel::L0 && self.priv_level == RiskLevel::L1 {
                RiskLevel::L1
            } else {
                self.priv_level.max(self.level.escalate())
            }
        } else {
            self.priv_level
        };
        for r in std::mem::take(&mut self.priv_reasons) {
            if !self.reasons.contains(&r) {
                self.reasons.push(r);
            }
        }
        let msg = if preserve_env {
            format!("{wrapper} 透传环境变量提权执行")
        } else {
            format!("{wrapper} 提权执行")
        };
        self.level = self.level.at_least(target);
        // 结算后若外层再次套娃提权（如 `sudo sudo ...`），仍按严格 +1 抬升。
        self.priv_level = self.level.escalate();
        let reason = RiskReason::new(RiskCode::PrivilegeEscalation, msg);
        if !self.reasons.contains(&reason) {
            self.reasons.push(reason);
        }
    }

    /// 合并另一份累加结果：等级取最高，理由合并，解析状态取更差者。
    pub(crate) fn merge(&mut self, other: Acc) {
        self.level = self.level.at_least(other.level);
        self.priv_level = self.priv_level.at_least(other.priv_level);
        for r in other.reasons {
            if !self.reasons.contains(&r) {
                self.reasons.push(r);
            }
        }
        for r in other.priv_reasons {
            if !self.priv_reasons.contains(&r) {
                self.priv_reasons.push(r);
            }
        }
        self.parsed = match (self.parsed, other.parsed) {
            (ParseOutcome::Failed, _) | (_, ParseOutcome::Failed) => ParseOutcome::Failed,
            (ParseOutcome::Partial, _) | (_, ParseOutcome::Partial) => ParseOutcome::Partial,
            _ => ParseOutcome::Parsed,
        };
    }

    /// 并入一份已完成的评估（例如 shell 中 `mysql -e` 携带的 SQL 的评估结果）。
    pub(crate) fn absorb(&mut self, a: &RiskAssessment) {
        let mut parsed = a.parsed();
        if parsed == ParseOutcome::Failed {
            // 内层解析失败对外层而言是“部分内容无法确定”，外层自身语法仍是完整的。
            parsed = ParseOutcome::Partial;
        }
        let priv_level = if parsed != ParseOutcome::Parsed {
            RiskLevel::L4
        } else {
            a.level().escalate()
        };
        let other = Acc {
            level: a.level(),
            priv_level,
            reasons: a.reasons().to_vec(),
            priv_reasons: Vec::new(),
            parsed,
        };
        self.merge(other);
    }

    /// 生成最终评估。`Partial` 时兜底抬升到 L3（正常路径上 `dynamic` 已经抬升过）。
    pub(crate) fn finish(mut self) -> RiskAssessment {
        if self.parsed == ParseOutcome::Partial && self.level < RiskLevel::L3 {
            self.add(
                RiskLevel::L3,
                RiskCode::DynamicCode,
                "部分内容无法静态确定，按高风险处理",
            );
        }
        RiskAssessment::new(self.level, self.reasons, self.parsed, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_is_raised_to_l3() {
        let mut a = Acc::new();
        a.mark_partial();
        let r = a.finish();
        assert_eq!(r.level(), RiskLevel::L3);
        assert_eq!(r.parsed(), ParseOutcome::Partial);
    }

    #[test]
    fn merge_takes_worst() {
        let mut a = Acc::new();
        a.add(RiskLevel::L1, RiskCode::SensitiveRead, "x");
        let mut b = Acc::new();
        b.fail("bad");
        a.merge(b);
        let r = a.finish();
        assert_eq!(r.level(), RiskLevel::L3);
        assert_eq!(r.parsed(), ParseOutcome::Failed);
        assert_eq!(r.reasons().len(), 2);
    }

    #[test]
    fn privilege_fallback_exemption_and_preserve_env() {
        // 默认严格 +1 兜底 + 理由去重
        let mut a = Acc::new();
        a.add(RiskLevel::L2, RiskCode::FileWrite, "w");
        a.add(RiskLevel::L2, RiskCode::FileWrite, "w");
        a.apply_privilege("sudo", false);
        let r = a.finish();
        assert_eq!(r.level(), RiskLevel::L3);
        assert_eq!(r.reasons().len(), 2);

        // 显式规则 4 豁免：L3 在无 -E 时维持 L3，带 -E 时回落 L4
        let mut ok = Acc::new();
        ok.add_with_priv(
            RiskLevel::L3,
            RiskLevel::L3,
            RiskCode::ServiceControl,
            "svc",
        );
        ok.apply_privilege("sudo", false);
        assert_eq!(ok.finish().level(), RiskLevel::L3);

        let mut env = Acc::new();
        env.add_with_priv(
            RiskLevel::L3,
            RiskLevel::L3,
            RiskCode::ServiceControl,
            "svc",
        );
        env.apply_privilege("sudo", true);
        assert_eq!(env.finish().level(), RiskLevel::L4);

        // 延迟提权理由：非提权 L0，提权 L2
        let mut glob_plain = Acc::new();
        glob_plain.add_priv_only(RiskLevel::L2, RiskCode::SensitiveRead, "glob");
        let r_plain = glob_plain.finish();
        assert_eq!(r_plain.level(), RiskLevel::L0);
        assert!(r_plain.reasons().is_empty());

        let mut glob_priv = Acc::new();
        glob_priv.add_priv_only(RiskLevel::L2, RiskCode::SensitiveRead, "glob");
        glob_priv.apply_privilege("sudo", false);
        let r_priv = glob_priv.finish();
        assert_eq!(r_priv.level(), RiskLevel::L2);
        assert_eq!(r_priv.reasons().len(), 2);
    }
}
