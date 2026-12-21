//! 审计事件与记录（契约第 9 节）。
//!
//! 安全约束：**调用方须先脱敏**。本层原样保存传入内容，不做脱敏；
//! 不记录明文凭据与完整结果集（只有行数 `rows_affected` 与耗时 `duration_ms`）。
//! `params_hash` 只接收 32 字节哈希，不接收参数原文。

use opskeel_core::{CapabilityId, Environment, InvokeCtx, Principal, RiskLevel, RiskReason, Uuid};
use serde::{Deserialize, Serialize};
use time::format_description::BorrowedFormatItem;
use time::macros::format_description;
use time::{OffsetDateTime, UtcOffset};

use crate::chain::{Cell, from_hex32, to_hex};
use crate::error::AuditError;

/// 审计 `ts` 的固定格式：RFC 3339、UTC、`Z` 结尾、固定 6 位小数秒。
///
/// 固定宽度保证按文本比较即按时间比较（`search` 时间范围过滤依赖这一点）。
const TS_FORMAT: &[BorrowedFormatItem<'static>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:6]Z");

/// 把时间转为审计使用的 UTC RFC 3339 文本。
pub fn format_ts(ts: OffsetDateTime) -> Result<String, AuditError> {
    ts.to_offset(UtcOffset::UTC)
        .format(TS_FORMAT)
        .map_err(|e| AuditError::InvalidEvent(format!("时间戳无法格式化：{e}")))
}

fn parse_ts(s: &str) -> Option<OffsetDateTime> {
    time::PrimitiveDateTime::parse(s, TS_FORMAT)
        .ok()
        .map(|p| p.assume_utc())
}

/// 审计记录的判定结果（契约第 9 节 `decision` 列）。
///
/// 与 [`opskeel_core::Decision`] 的区别：这里记录的是**最终结局**——
/// 审批通过记为 `Approved`，非生产无人值守自动放行记为 `Unattended`（ADR-001 §2.2），
/// 审批被拒记为 `Denied`，审批超时记为 `Expired`（契约第 17 节第 6 条）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditDecision {
    /// 策略直接放行。
    Allow,
    /// 经人工审批后放行。
    Approved,
    /// 非生产「无人值守免审批模式」自动放行（严禁用于生产/未标注环境或 L4）。
    Unattended,
    /// 策略拒绝或审批被拒。
    Denied,
    /// 审批超时（按拒绝处理）。
    Expired,
    /// 流水线在判定前失败（如参数校验、目标解析失败）。
    Failed,
}

impl AuditDecision {
    /// 全部取值。
    pub const ALL: [AuditDecision; 6] = [
        AuditDecision::Allow,
        AuditDecision::Approved,
        AuditDecision::Unattended,
        AuditDecision::Denied,
        AuditDecision::Expired,
        AuditDecision::Failed,
    ];

    /// 数据库中的文本取值。
    pub fn as_str(self) -> &'static str {
        match self {
            AuditDecision::Allow => "allow",
            AuditDecision::Approved => "approved",
            AuditDecision::Unattended => "unattended",
            AuditDecision::Denied => "denied",
            AuditDecision::Expired => "expired",
            AuditDecision::Failed => "failed",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|d| d.as_str() == s)
    }
}

/// 执行结果（契约第 9 节 `outcome` 列）；未执行（被拒、超时）时为 `None`。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// 执行成功。
    Ok,
    /// 执行出错。
    Error,
}

impl Outcome {
    /// 数据库中的文本取值。
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Ok => "ok",
            Outcome::Error => "error",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "ok" => Some(Outcome::Ok),
            "error" => Some(Outcome::Error),
            _ => None,
        }
    }
}

/// MCP 授权记录 id：仅 [`Principal::McpClient`] 有值，用于审计 `grant_id`。
fn grant_of(principal: &Principal) -> Option<Uuid> {
    match principal {
        Principal::McpClient { grant, .. } => Some(*grant),
        _ => None,
    }
}

/// 一条待写入的审计事件（对应契约第 9 节除 `seq`、`prev_hash`、`hash` 外的全部列）。
///
/// 安全约束：**调用方须先脱敏**——`payload_redacted`、`error`、`approver`、`principal_label`
/// 与 `risk_reasons` 的说明文字都会原样落盘；本层不记录明文凭据与完整结果集。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    /// 调用 id。
    pub invocation_id: Uuid,
    /// 事件时间；写入时转为 UTC 并截断到微秒。
    pub ts: OffsetDateTime,
    /// 主体类别，取值同 [`Principal::kind`]。
    pub principal_kind: String,
    /// 主体标签，见 [`Principal::label`]。
    pub principal_label: String,
    /// 会话 id（Agent 类主体）。
    pub session_id: Option<Uuid>,
    /// MCP 授权记录 id（仅 `mcp_client` 主体有值）。
    pub grant_id: Option<Uuid>,
    /// 能力 id。
    pub capability: CapabilityId,
    /// 目标连接 id。
    pub connection_id: Option<Uuid>,
    /// 目标连接的环境标签（原样，不做 `effective` 转换）。
    pub environment: Environment,
    /// 脱敏后的 SQL / 命令。
    pub payload_redacted: String,
    /// 参数哈希（与审批绑定的同一哈希），以十六进制落盘。
    pub params_hash: [u8; 32],
    /// 风险等级。
    pub risk_level: RiskLevel,
    /// 风险理由，以 JSON 数组落盘。
    pub risk_reasons: Vec<RiskReason>,
    /// 最终判定。
    pub decision: AuditDecision,
    /// 审批人。
    pub approver: Option<String>,
    /// 执行结果；未执行时为 `None`。
    pub outcome: Option<Outcome>,
    /// 影响行数（不记录结果集本身）。
    pub rows_affected: Option<u64>,
    /// 耗时（毫秒）。
    pub duration_ms: Option<u64>,
    /// 错误说明（须已脱敏）。
    pub error: Option<String>,
}

impl AuditEvent {
    /// 从调用上下文构造事件：自动填入调用 id、主体类别与标签、会话、MCP 授权 id、连接、环境与当前 UTC 时间；
    /// `risk_reasons` 为空，`approver` / `outcome` / `rows_affected` / `duration_ms` / `error` 为 `None`，
    /// 调用方按需再设置公开字段。
    pub fn from_ctx(
        ctx: &InvokeCtx,
        capability: CapabilityId,
        payload_redacted: impl Into<String>,
        params_hash: [u8; 32],
        risk_level: RiskLevel,
        decision: AuditDecision,
    ) -> Self {
        let principal = ctx.principal();
        Self {
            invocation_id: ctx.invocation_id(),
            ts: OffsetDateTime::now_utc(),
            principal_kind: principal.kind().to_owned(),
            principal_label: principal.label(),
            session_id: principal.session(),
            grant_id: grant_of(principal),
            capability,
            connection_id: ctx.target().map(|t| t.id),
            environment: ctx.environment(),
            payload_redacted: payload_redacted.into(),
            params_hash,
            risk_level,
            risk_reasons: Vec::new(),
            decision,
            approver: None,
            outcome: None,
            rows_affected: None,
            duration_ms: None,
            error: None,
        }
    }

    /// 转为按 [`crate::chain::CONTENT_COLUMNS`] 顺序排列的单元格（写库与哈希共用）。
    pub(crate) fn to_cells(&self) -> Result<[Cell; 19], AuditError> {
        let opt_text = |v: Option<String>| v.map_or(Cell::Null, Cell::Text);
        let opt_int = |v: Option<u64>, name: &str| -> Result<Cell, AuditError> {
            match v {
                None => Ok(Cell::Null),
                Some(n) => i64::try_from(n).map(Cell::Int).map_err(|_| {
                    AuditError::InvalidEvent(format!("{name} 超出 SQLite INTEGER 范围"))
                }),
            }
        };
        let reasons = serde_json::to_string(&self.risk_reasons)
            .map_err(|e| AuditError::InvalidEvent(format!("risk_reasons 无法序列化：{e}")))?;
        Ok([
            Cell::Text(self.invocation_id.to_string()),
            Cell::Text(format_ts(self.ts)?),
            Cell::Text(self.principal_kind.clone()),
            Cell::Text(self.principal_label.clone()),
            opt_text(self.session_id.map(|u| u.to_string())),
            opt_text(self.grant_id.map(|u| u.to_string())),
            Cell::Text(self.capability.as_str().to_owned()),
            opt_text(self.connection_id.map(|u| u.to_string())),
            Cell::Text(environment_str(self.environment)?),
            Cell::Text(self.payload_redacted.clone()),
            Cell::Text(to_hex(&self.params_hash)),
            Cell::Text(self.risk_level.as_str().to_owned()),
            Cell::Text(reasons),
            Cell::Text(self.decision.as_str().to_owned()),
            opt_text(self.approver.clone()),
            opt_text(self.outcome.map(|o| o.as_str().to_owned())),
            opt_int(self.rows_affected, "rows_affected")?,
            opt_int(self.duration_ms, "duration_ms")?,
            opt_text(self.error.clone()),
        ])
    }

    /// 由单元格还原事件；任何一列不符合预期格式都返回 [`AuditError::Corrupt`]。
    pub(crate) fn from_cells(seq: i64, cells: [Cell; 19]) -> Result<Self, AuditError> {
        let corrupt = |col: &str, why: &str| AuditError::Corrupt {
            seq,
            detail: format!("列 {col}：{why}"),
        };
        let [
            invocation_id,
            ts,
            principal_kind,
            principal_label,
            session_id,
            grant_id,
            capability,
            connection_id,
            environment,
            payload_redacted,
            params_hash,
            risk_level,
            risk_reasons,
            decision,
            approver,
            outcome,
            rows_affected,
            duration_ms,
            error,
        ] = cells;

        let text = |c: Cell, col: &str| match c {
            Cell::Text(s) => Ok(s),
            _ => Err(corrupt(col, "应为文本")),
        };
        let opt_text = |c: Cell, col: &str| match c {
            Cell::Null => Ok(None),
            Cell::Text(s) => Ok(Some(s)),
            Cell::Int(_) => Err(corrupt(col, "应为文本或 NULL")),
        };
        let opt_u64 = |c: Cell, col: &str| match c {
            Cell::Null => Ok(None),
            Cell::Int(n) => u64::try_from(n)
                .map(Some)
                .map_err(|_| corrupt(col, "不能为负")),
            Cell::Text(_) => Err(corrupt(col, "应为整数或 NULL")),
        };
        let uuid =
            |s: String, col: &str| Uuid::parse_str(&s).map_err(|_| corrupt(col, "非法 UUID"));

        let ts_text = text(ts, "ts")?;
        let reasons_text = text(risk_reasons, "risk_reasons")?;
        let risk_text = text(risk_level, "risk_level")?;
        let env_text = text(environment, "environment")?;
        let decision_text = text(decision, "decision")?;
        Ok(Self {
            invocation_id: uuid(text(invocation_id, "invocation_id")?, "invocation_id")?,
            ts: parse_ts(&ts_text).ok_or_else(|| corrupt("ts", "非法时间戳"))?,
            principal_kind: text(principal_kind, "principal_kind")?,
            principal_label: text(principal_label, "principal_label")?,
            session_id: opt_text(session_id, "session_id")?
                .map(|s| uuid(s, "session_id"))
                .transpose()?,
            grant_id: opt_text(grant_id, "grant_id")?
                .map(|s| uuid(s, "grant_id"))
                .transpose()?,
            capability: CapabilityId::new(text(capability, "capability")?)
                .map_err(|_| corrupt("capability", "非法能力 id"))?,
            connection_id: opt_text(connection_id, "connection_id")?
                .map(|s| uuid(s, "connection_id"))
                .transpose()?,
            environment: serde_json::from_value(serde_json::Value::String(env_text))
                .map_err(|_| corrupt("environment", "未知环境"))?,
            payload_redacted: text(payload_redacted, "payload_redacted")?,
            params_hash: from_hex32(&text(params_hash, "params_hash")?)
                .ok_or_else(|| corrupt("params_hash", "应为 64 位小写十六进制"))?,
            risk_level: RiskLevel::ALL
                .into_iter()
                .find(|l| l.as_str() == risk_text)
                .ok_or_else(|| corrupt("risk_level", "未知等级"))?,
            risk_reasons: serde_json::from_str(&reasons_text)
                .map_err(|_| corrupt("risk_reasons", "非法 JSON"))?,
            decision: AuditDecision::parse(&decision_text)
                .ok_or_else(|| corrupt("decision", "未知判定"))?,
            approver: opt_text(approver, "approver")?,
            outcome: opt_text(outcome, "outcome")?
                .map(|s| Outcome::parse(&s).ok_or_else(|| corrupt("outcome", "未知结果")))
                .transpose()?,
            rows_affected: opt_u64(rows_affected, "rows_affected")?,
            duration_ms: opt_u64(duration_ms, "duration_ms")?,
            error: opt_text(error, "error")?,
        })
    }
}

/// 环境的数据库取值，与 [`Environment`] 的 serde 形式一致（`dev` / `test` / `staging` / `prod` / `unknown`）。
pub(crate) fn environment_str(env: Environment) -> Result<String, AuditError> {
    match serde_json::to_value(env) {
        Ok(serde_json::Value::String(s)) => Ok(s),
        _ => Err(AuditError::InvalidEvent("环境无法序列化为文本".into())),
    }
}

/// 已落盘的审计记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    /// 行号（从 1 开始连续递增）。
    pub seq: i64,
    /// 事件内容（`ts` 为落盘后的 UTC 微秒精度值）。
    pub event: AuditEvent,
    /// 上一行哈希；首行为 [`crate::GENESIS_HASH`]。
    pub prev_hash: String,
    /// 本行哈希。
    pub hash: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use opskeel_core::{InvokeRequest, RiskCode};
    use std::time::Duration;

    #[test]
    fn ts_is_fixed_width_utc() {
        let t = OffsetDateTime::from_unix_timestamp(0)
            .unwrap()
            .to_offset(UtcOffset::from_hms(8, 0, 0).unwrap());
        assert_eq!(format_ts(t).unwrap(), "1970-01-01T00:00:00.000000Z");
        assert_eq!(parse_ts("1970-01-01T00:00:00.000000Z"), Some(t));
    }

    #[test]
    fn grant_id_only_for_mcp_client() {
        let g = Uuid::now_v7();
        assert_eq!(
            grant_of(&Principal::McpClient {
                client: "cursor".into(),
                grant: g
            }),
            Some(g)
        );
        assert_eq!(grant_of(&Principal::Cli { tty: true }), None);
        assert_eq!(
            grant_of(&Principal::AcpAgent {
                session: g,
                agent: "claude-code".into()
            }),
            None
        );
    }

    #[test]
    fn cells_roundtrip() {
        let ctx = InvokeCtx::from_request(
            InvokeRequest {
                principal: Principal::BuiltinAgent {
                    session: Uuid::now_v7(),
                    model: "example-model".into(),
                },
                target: Some(opskeel_core::ConnectionRef::generate()),
                parent: None,
                timeout: Duration::from_secs(5),
            },
            Environment::Prod,
        );
        let mut ev = AuditEvent::from_ctx(
            &ctx,
            CapabilityId::new("db.query").unwrap(),
            "SELECT 1",
            [7u8; 32],
            RiskLevel::L1,
            AuditDecision::Allow,
        );
        ev.risk_reasons = vec![RiskReason::new(RiskCode::FullTableScan, "无条件读")];
        ev.outcome = Some(Outcome::Ok);
        ev.rows_affected = Some(3);
        ev.duration_ms = Some(12);
        ev.ts = parse_ts(&format_ts(ev.ts).unwrap()).unwrap();
        let back = AuditEvent::from_cells(1, ev.to_cells().unwrap()).unwrap();
        assert_eq!(back, ev);
        assert_eq!(back.principal_kind, "builtin_agent");
        assert_eq!(back.session_id, ctx.principal().session());
    }

    #[test]
    fn out_of_range_counts_are_rejected_not_truncated() {
        let ctx = InvokeCtx::from_request(
            InvokeRequest {
                principal: Principal::Cli { tty: false },
                target: None,
                parent: None,
                timeout: Duration::from_secs(5),
            },
            Environment::Dev,
        );
        let mut ev = AuditEvent::from_ctx(
            &ctx,
            CapabilityId::new("meta.ping").unwrap(),
            "",
            [0u8; 32],
            RiskLevel::L0,
            AuditDecision::Allow,
        );
        ev.rows_affected = Some(u64::MAX);
        assert!(matches!(ev.to_cells(), Err(AuditError::InvalidEvent(_))));
    }

    #[test]
    fn unattended_decision_roundtrips_across_str_serde_and_cells() {
        assert_eq!(AuditDecision::ALL.len(), 6);
        assert!(AuditDecision::ALL.contains(&AuditDecision::Unattended));
        assert_eq!(AuditDecision::Unattended.as_str(), "unattended");
        assert_eq!(
            AuditDecision::parse("unattended"),
            Some(AuditDecision::Unattended)
        );
        let json = serde_json::to_string(&AuditDecision::Unattended).unwrap();
        assert_eq!(json, "\"unattended\"");
        assert_eq!(
            serde_json::from_str::<AuditDecision>(&json).unwrap(),
            AuditDecision::Unattended
        );

        let ctx = InvokeCtx::from_request(
            InvokeRequest {
                principal: Principal::BuiltinAgent {
                    session: Uuid::now_v7(),
                    model: "example-model".into(),
                },
                target: Some(opskeel_core::ConnectionRef::generate()),
                parent: None,
                timeout: Duration::from_secs(10),
            },
            Environment::Test,
        );
        let mut ev = AuditEvent::from_ctx(
            &ctx,
            CapabilityId::new("db.query").unwrap(),
            "UPDATE users SET status = 0",
            [3u8; 32],
            RiskLevel::L3,
            AuditDecision::Unattended,
        );
        ev.outcome = Some(Outcome::Ok);
        ev.ts = parse_ts(&format_ts(ev.ts).unwrap()).unwrap();
        let back = AuditEvent::from_cells(1, ev.to_cells().unwrap()).unwrap();
        assert_eq!(back, ev);
        assert_eq!(back.decision, AuditDecision::Unattended);
    }
}
