//! 风险评估（契约 3.3）：风险等级、理由、解析结果与评估结论。

use std::fmt;

use serde::{Deserialize, Serialize};

/// 风险等级 L0~L4，数值越大越危险；可比较大小（`L0 < L1 < … < L4`）。
///
/// 职责：作为策略判定矩阵（契约 5.1）的行，以及审计 `risk_level` 字段。
///
/// 安全约束：多条语句 / 多个命令取最高（[`RiskLevel::highest`]）；升级只能向上且封顶 L4（[`RiskLevel::escalate`]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RiskLevel {
    /// 安全只读：小结果集查询、浏览结构、读日志尾部。
    L0,
    /// 重量级只读：可能全表扫描、大结果集、读取敏感目录。
    L1,
    /// 有界写：带明确条件的 UPDATE/DELETE、上传文件、写单个 key。
    L2,
    /// 无界或结构性写：无 WHERE 的写、DDL、批量删 key、重启服务、kill 进程。
    L3,
    /// 不可逆破坏：DROP DATABASE、FLUSHALL、rm -rf 系统路径、mkfs、dd 到设备。
    L4,
}

impl RiskLevel {
    /// 全部等级，从低到高。
    pub const ALL: [RiskLevel; 5] = [
        RiskLevel::L0,
        RiskLevel::L1,
        RiskLevel::L2,
        RiskLevel::L3,
        RiskLevel::L4,
    ];

    /// 升一级，L4 封顶（用于 `sudo`、无法预览、影响行数超阈值等场景）。
    #[must_use]
    pub fn escalate(self) -> RiskLevel {
        match self {
            RiskLevel::L0 => RiskLevel::L1,
            RiskLevel::L1 => RiskLevel::L2,
            RiskLevel::L2 => RiskLevel::L3,
            RiskLevel::L3 | RiskLevel::L4 => RiskLevel::L4,
        }
    }

    /// 取一组等级中的最高者；空集合返回 `None`（由调用方决定空输入的安全侧处理，不默认为 L0）。
    pub fn highest<I: IntoIterator<Item = RiskLevel>>(levels: I) -> Option<RiskLevel> {
        levels.into_iter().max()
    }

    /// 返回 `self` 与下限 `floor` 中较高者。
    #[must_use]
    pub fn at_least(self, floor: RiskLevel) -> RiskLevel {
        self.max(floor)
    }

    /// 文本形式 `"L0"`~`"L4"`，与审计 `risk_level` 字段一致。
    pub fn as_str(self) -> &'static str {
        match self {
            RiskLevel::L0 => "L0",
            RiskLevel::L1 => "L1",
            RiskLevel::L2 => "L2",
            RiskLevel::L3 => "L3",
            RiskLevel::L4 => "L4",
        }
    }
}

impl fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 机器可读的风险理由码（契约 6 节、5.2 节规则匹配用），序列化为 snake_case 字符串，
/// 例如策略规则 `risk_reason = "full_table_scan"`。
///
/// 这是封闭集合：新增理由码须先修订契约，再由 Lead 统一添加，避免各模块各写各的。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskCode {
    // ---- 通用 ----
    /// 解析失败或无法完整解析（安全侧兜底）。
    ParseFailed,
    /// 含无法静态确定的结构（`eval`、`bash -c "$VAR"`、动态拼接等）。
    DynamicCode,
    /// 无法执行预览，等级 +1（契约 7 节）。
    PreviewUnavailable,
    /// 预估影响行数 / key 数超过阈值（契约 6.1 第 5 条）。
    RowsOverThreshold,
    /// 未识别的命令或语句类型。
    UnknownCommand,
    // ---- SQL ----
    /// 无条件读，可能全表扫描（自动主体会被附加 LIMIT）。
    FullTableScan,
    /// 带条件的有界写。
    BoundedWrite,
    /// UPDATE / DELETE 没有 WHERE。
    NoWhereWrite,
    /// DDL（CREATE / ALTER 等结构变更）。
    Ddl,
    /// TRUNCATE 清空整表。
    Truncate,
    /// DROP 表 / 库等不可逆删除。
    DropObject,
    /// GRANT / REVOKE 等权限变更。
    PrivilegeChange,
    // ---- Shell ----
    /// 读取敏感目录或文件（如 /etc、密钥目录）。
    SensitiveRead,
    /// 有界文件写。
    FileWrite,
    /// 影响服务可用性（重启、停止服务等）。
    ServiceControl,
    /// 终止进程。
    ProcessKill,
    /// 递归删除。
    RecursiveDelete,
    /// 删除系统或数据路径。
    SystemPathDelete,
    /// 破坏磁盘或文件系统（mkfs、dd 到设备）。
    DiskDestroy,
    /// 下载并执行远程脚本（`curl ... | sh`）。
    RemoteScriptExec,
    /// 提权执行（`sudo` / `doas` / `pkexec` / `run0` / `su -c` 等，按 ADR-001 §2.1 真实子命令与目标分级，清单外默认原等级 +1）。
    PrivilegeEscalation,
    // ---- Redis ----
    /// 遍历全部键（`KEYS *`）。
    FullKeyspaceScan,
    /// 写单个 key。
    KeyWrite,
    /// 按模式批量删除。
    BulkDelete,
    /// 清空数据（FLUSHDB / FLUSHALL）。
    FlushData,
    /// 修改服务端配置或关闭服务（CONFIG SET / SHUTDOWN）。
    ServerAdmin,
}

/// 风险理由：机器可读的 [`RiskCode`] + 给人看的中文说明。
///
/// 职责：策略规则按 `code` 匹配；审批卡片与审计展示 `message`。
/// 序列化为 `{"code": "no_where_write", "message": "UPDATE 没有 WHERE 条件"}`，
/// 审计 `risk_reasons` 为其 JSON 数组。
///
/// 安全约束：`message` 会进入审计并可能展示给模型，不得包含凭据或未脱敏的数据值。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RiskReason {
    code: RiskCode,
    message: String,
}

impl RiskReason {
    /// 构造理由。
    pub fn new(code: RiskCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// 机器可读的理由码。
    pub fn code(&self) -> RiskCode {
        self.code
    }

    /// 给人看的说明。
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for RiskReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

/// 风险解析的完整程度。
///
/// 安全约束：`Failed` 时评估等级至少 L3（由 [`RiskAssessment`] 构造保证）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParseOutcome {
    /// 完整解析。
    Parsed,
    /// 部分解析（含无法静态确定的片段）。
    Partial,
    /// 解析失败。
    Failed,
}

impl ParseOutcome {
    /// 该解析结果要求的最低风险等级：`Failed` 为 L3，其余为 L0。
    pub fn floor(self) -> RiskLevel {
        match self {
            ParseOutcome::Failed => RiskLevel::L3,
            ParseOutcome::Parsed | ParseOutcome::Partial => RiskLevel::L0,
        }
    }
}

/// 能力针对一次具体参数给出的风险评估结论。
///
/// 安全约束：字段私有，只能经 [`RiskAssessment::new`]（或反序列化，走同一规则）构造，
/// 保证 `parsed == Failed` 时 `level >= L3`；等级只能通过 [`RiskAssessment::escalate`] /
/// [`RiskAssessment::raise_to`] 向上调整，不提供降级方法。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "RiskAssessmentRepr")]
pub struct RiskAssessment {
    level: RiskLevel,
    reasons: Vec<RiskReason>,
    parsed: ParseOutcome,
    estimated_rows: Option<u64>,
}

/// 反序列化中转结构：外部输入同样经过下限校正，不能绕过构造约束。
#[derive(Deserialize)]
struct RiskAssessmentRepr {
    level: RiskLevel,
    reasons: Vec<RiskReason>,
    parsed: ParseOutcome,
    estimated_rows: Option<u64>,
}

impl From<RiskAssessmentRepr> for RiskAssessment {
    fn from(r: RiskAssessmentRepr) -> Self {
        RiskAssessment::new(r.level, r.reasons, r.parsed, r.estimated_rows)
    }
}

impl RiskAssessment {
    /// 构造评估结论；`parsed == Failed` 且 `level < L3` 时自动提升到 L3（安全侧校正，不报错）。
    pub fn new(
        level: RiskLevel,
        reasons: Vec<RiskReason>,
        parsed: ParseOutcome,
        estimated_rows: Option<u64>,
    ) -> Self {
        Self {
            level: level.at_least(parsed.floor()),
            reasons,
            parsed,
            estimated_rows,
        }
    }

    /// 风险等级。
    pub fn level(&self) -> RiskLevel {
        self.level
    }

    /// 风险理由。
    pub fn reasons(&self) -> &[RiskReason] {
        &self.reasons
    }

    /// 解析完整程度。
    pub fn parsed(&self) -> ParseOutcome {
        self.parsed
    }

    /// 预估影响行数（能估算时给出，如 EXPLAIN）。
    pub fn estimated_rows(&self) -> Option<u64> {
        self.estimated_rows
    }

    /// 追加一条理由（不改变等级）。
    pub fn push_reason(&mut self, reason: RiskReason) {
        self.reasons.push(reason);
    }

    /// 等级升一级（封顶 L4）并记录理由，例如“无法预览，等级 +1”。
    pub fn escalate(&mut self, reason: RiskReason) {
        self.level = self.level.escalate();
        self.reasons.push(reason);
    }

    /// 把等级提升到至少 `floor` 并记录理由；已不低于 `floor` 时只追加理由。
    pub fn raise_to(&mut self, floor: RiskLevel, reason: RiskReason) {
        self.level = self.level.at_least(floor);
        self.reasons.push(reason);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_are_ordered() {
        assert!(RiskLevel::L0 < RiskLevel::L1);
        assert!(RiskLevel::L1 < RiskLevel::L2);
        assert!(RiskLevel::L2 < RiskLevel::L3);
        assert!(RiskLevel::L3 < RiskLevel::L4);
        let mut shuffled = vec![
            RiskLevel::L3,
            RiskLevel::L0,
            RiskLevel::L4,
            RiskLevel::L2,
            RiskLevel::L1,
        ];
        shuffled.sort();
        assert_eq!(shuffled, RiskLevel::ALL);
    }

    #[test]
    fn highest_picks_max() {
        assert_eq!(
            RiskLevel::highest([RiskLevel::L1, RiskLevel::L3, RiskLevel::L0]),
            Some(RiskLevel::L3)
        );
        assert_eq!(RiskLevel::highest([RiskLevel::L4]), Some(RiskLevel::L4));
        assert_eq!(RiskLevel::highest(Vec::new()), None);
    }

    #[test]
    fn escalate_caps_at_l4() {
        assert_eq!(RiskLevel::L0.escalate(), RiskLevel::L1);
        assert_eq!(RiskLevel::L1.escalate(), RiskLevel::L2);
        assert_eq!(RiskLevel::L2.escalate(), RiskLevel::L3);
        assert_eq!(RiskLevel::L3.escalate(), RiskLevel::L4);
        assert_eq!(RiskLevel::L4.escalate(), RiskLevel::L4);
        assert_eq!(RiskLevel::L4.escalate().escalate(), RiskLevel::L4);
    }

    #[test]
    fn at_least_and_display() {
        assert_eq!(RiskLevel::L1.at_least(RiskLevel::L3), RiskLevel::L3);
        assert_eq!(RiskLevel::L4.at_least(RiskLevel::L3), RiskLevel::L4);
        for (lvl, s) in RiskLevel::ALL.iter().zip(["L0", "L1", "L2", "L3", "L4"]) {
            assert_eq!(lvl.to_string(), s);
            assert_eq!(serde_json::to_string(lvl).unwrap(), format!("\"{s}\""));
        }
    }

    #[test]
    fn failed_parse_is_at_least_l3() {
        for lvl in RiskLevel::ALL {
            let a = RiskAssessment::new(lvl, vec![], ParseOutcome::Failed, None);
            assert!(a.level() >= RiskLevel::L3, "{lvl} + Failed 应至少 L3");
            assert_eq!(a.level(), lvl.at_least(RiskLevel::L3));
        }
        // Parsed / Partial 不改变等级。
        for parsed in [ParseOutcome::Parsed, ParseOutcome::Partial] {
            let a = RiskAssessment::new(RiskLevel::L0, vec![], parsed, None);
            assert_eq!(a.level(), RiskLevel::L0);
        }
    }

    #[test]
    fn failed_parse_floor_survives_deserialization() {
        let json = r#"{"level":"L0","reasons":[{"code":"parse_failed","message":"无法解析"}],"parsed":"failed","estimated_rows":null}"#;
        let a: RiskAssessment = serde_json::from_str(json).unwrap();
        assert_eq!(a.level(), RiskLevel::L3);
        assert_eq!(a.parsed(), ParseOutcome::Failed);
    }

    #[test]
    fn assessment_only_moves_up() {
        let mut a = RiskAssessment::new(
            RiskLevel::L2,
            vec![RiskReason::new(RiskCode::BoundedWrite, "有界写")],
            ParseOutcome::Parsed,
            Some(42),
        );
        a.escalate(RiskReason::new(
            RiskCode::PreviewUnavailable,
            "无法预览，等级 +1",
        ));
        assert_eq!(a.level(), RiskLevel::L3);
        a.raise_to(
            RiskLevel::L1,
            RiskReason::new(RiskCode::BoundedWrite, "不应降级"),
        );
        assert_eq!(a.level(), RiskLevel::L3);
        a.escalate(RiskReason::new(RiskCode::PrivilegeEscalation, "sudo"));
        a.escalate(RiskReason::new(RiskCode::PrivilegeEscalation, "再升一级"));
        assert_eq!(a.level(), RiskLevel::L4);
        assert_eq!(a.reasons().len(), 5);
        assert_eq!(a.estimated_rows(), Some(42));
    }

    #[test]
    fn risk_code_is_snake_case_and_matchable() {
        // 策略规则（契约 5.2）按 snake_case 字符串匹配理由码
        for (code, s) in [
            (RiskCode::FullTableScan, "full_table_scan"),
            (RiskCode::NoWhereWrite, "no_where_write"),
            (RiskCode::ParseFailed, "parse_failed"),
            (RiskCode::RemoteScriptExec, "remote_script_exec"),
            (RiskCode::FlushData, "flush_data"),
        ] {
            assert_eq!(serde_json::to_string(&code).unwrap(), format!("\"{s}\""));
            let back: RiskCode = serde_json::from_str(&format!("\"{s}\"")).unwrap();
            assert_eq!(back, code);
        }
        // 未登记的理由码必须反序列化失败（封闭集合）
        assert!(serde_json::from_str::<RiskCode>("\"made_up_code\"").is_err());
        let r = RiskReason::new(RiskCode::Ddl, "ALTER TABLE");
        assert_eq!(r.code(), RiskCode::Ddl);
        assert_eq!(r.message(), "ALTER TABLE");
        assert_eq!(r.to_string(), "ALTER TABLE");
    }

    #[test]
    fn assessment_serde_roundtrip() {
        let a = RiskAssessment::new(
            RiskLevel::L3,
            vec![RiskReason::new(
                RiskCode::NoWhereWrite,
                "UPDATE 没有 WHERE 条件",
            )],
            ParseOutcome::Parsed,
            Some(1000),
        );
        let json = serde_json::to_value(&a).unwrap();
        assert_eq!(json["level"], "L3");
        assert_eq!(json["reasons"][0]["code"], "no_where_write");
        assert_eq!(json["reasons"][0]["message"], "UPDATE 没有 WHERE 条件");
        assert_eq!(json["parsed"], "parsed");
        let back: RiskAssessment = serde_json::from_value(json).unwrap();
        assert_eq!(back, a);
    }
}
