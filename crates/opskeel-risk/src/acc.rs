//! 评估累加器：逐条语句 / 逐个命令累加等级与理由，最后生成 [`RiskAssessment`]。
//!
//! 安全约束：等级只升不降；`Partial` 结果在收尾时至少抬升到 L3（`Failed` 由 core 保证）。

use opskeel_core::{ParseOutcome, RiskAssessment, RiskCode, RiskLevel, RiskReason};

/// 累加中的评估状态。
#[derive(Debug, Clone)]
pub(crate) struct Acc {
    level: RiskLevel,
    reasons: Vec<RiskReason>,
    parsed: ParseOutcome,
}

impl Acc {
    pub(crate) fn new() -> Self {
        Self {
            level: RiskLevel::L0,
            reasons: Vec::new(),
            parsed: ParseOutcome::Parsed,
        }
    }

    /// 记录一条理由，并把等级提升到至少 `level`。相同理由（码 + 说明）只记一次。
    pub(crate) fn add(&mut self, level: RiskLevel, code: RiskCode, message: impl Into<String>) {
        self.level = self.level.at_least(level);
        let reason = RiskReason::new(code, message);
        if !self.reasons.contains(&reason) {
            self.reasons.push(reason);
        }
    }

    /// 标记含无法静态确定的片段，并至少抬升到 L3。
    pub(crate) fn dynamic(&mut self, message: impl Into<String>) {
        self.mark_partial();
        self.add(RiskLevel::L3, RiskCode::DynamicCode, message);
    }

    /// 标记部分解析（不覆盖 `Failed`）。
    pub(crate) fn mark_partial(&mut self) {
        if self.parsed == ParseOutcome::Parsed {
            self.parsed = ParseOutcome::Partial;
        }
    }

    /// 标记解析失败并至少抬升到 L3。
    pub(crate) fn fail(&mut self, message: impl Into<String>) {
        self.parsed = ParseOutcome::Failed;
        self.add(RiskLevel::L3, RiskCode::ParseFailed, message);
    }

    /// 升一级（封顶 L4）并记录理由，用于 sudo 等场景。
    pub(crate) fn escalate(&mut self, code: RiskCode, message: impl Into<String>) {
        let lvl = self.level.escalate();
        self.add(lvl, code, message);
    }

    /// 合并另一份累加结果：等级取最高，理由合并，解析状态取更差者。
    pub(crate) fn merge(&mut self, other: Acc) {
        self.level = self.level.at_least(other.level);
        for r in other.reasons {
            if !self.reasons.contains(&r) {
                self.reasons.push(r);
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
        let mut other = Acc {
            level: a.level(),
            reasons: a.reasons().to_vec(),
            parsed: a.parsed(),
        };
        if other.parsed == ParseOutcome::Failed {
            // 内层解析失败对外层而言是“部分内容无法确定”，外层自身语法仍是完整的。
            other.parsed = ParseOutcome::Partial;
        }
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
    fn escalate_and_dedupe() {
        let mut a = Acc::new();
        a.add(RiskLevel::L2, RiskCode::FileWrite, "w");
        a.add(RiskLevel::L2, RiskCode::FileWrite, "w");
        a.escalate(RiskCode::PrivilegeEscalation, "sudo");
        let r = a.finish();
        assert_eq!(r.level(), RiskLevel::L3);
        assert_eq!(r.reasons().len(), 2);
    }
}
