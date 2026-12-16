//! 能力定义（契约 3.1）：能力 ID、静态描述、副作用分类与 `Capability` trait。

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use async_trait::async_trait;
use schemars::{JsonSchema, Schema};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ctx::InvokeCtx;
use crate::error::{CapError, CapabilityIdError};
use crate::output::{Output, Preview};
use crate::risk::RiskAssessment;

/// 能力的全局唯一标识，形如 `db.query`、`ssh.exec`、`db.list_connections`。
///
/// 职责：在注册中心、策略规则、审计日志与四个入口之间唯一指代一项能力。
///
/// 安全约束：只能经 [`CapabilityId::new`]（或 `FromStr` / 反序列化，二者走同一校验）构造，
/// 非法 id 一律构造失败，避免入口传入的任意字符串混入规则匹配与审计。
/// 格式：至少两段、以 `.` 分隔；每段以小写字母开头，只含小写字母、数字、下划线。
/// 首段为能力所属领域前缀（如 `db`、`redis`、`meta`）。
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CapabilityId(String);

impl CapabilityId {
    /// 校验并构造能力 id；不合法时返回 [`CapabilityIdError`]，错误信息中带原始输入便于排查。
    pub fn new(id: impl Into<String>) -> Result<Self, CapabilityIdError> {
        let id = id.into();
        validate_capability_id(&id)?;
        Ok(Self(id))
    }

    /// 返回 id 原文。
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// 返回首段（领域前缀），如 `db.query` → `db`。
    pub fn prefix(&self) -> &str {
        // 校验保证至少两段，split 一定有首段。
        self.0.split('.').next().unwrap_or_default()
    }
}

fn validate_capability_id(id: &str) -> Result<(), CapabilityIdError> {
    let invalid = |reason: &'static str| CapabilityIdError::Invalid {
        id: id.to_owned(),
        reason,
    };
    if id.is_empty() {
        return Err(invalid("不能为空"));
    }
    let segments: Vec<&str> = id.split('.').collect();
    if segments.len() < 2 {
        return Err(invalid("至少需要两段，以 `.` 分隔，如 db.query"));
    }
    for seg in segments {
        let mut chars = seg.chars();
        match chars.next() {
            None => return Err(invalid("存在空段（连续的 `.` 或首尾为 `.`）")),
            Some(c) if !c.is_ascii_lowercase() => {
                return Err(invalid("每段必须以小写字母开头"));
            }
            Some(_) => {}
        }
        if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
            return Err(invalid("只允许小写字母、数字与下划线"));
        }
    }
    Ok(())
}

impl TryFrom<String> for CapabilityId {
    type Error = CapabilityIdError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<CapabilityId> for String {
    fn from(value: CapabilityId) -> Self {
        value.0
    }
}

impl FromStr for CapabilityId {
    type Err = CapabilityIdError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl AsRef<str> for CapabilityId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CapabilityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// 能力所属领域。
///
/// 职责：用于界面分组、CLI 子命令（`opskeel <domain> <action>`）与策略规则匹配。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Domain {
    /// 关系型数据库（MySQL / PostgreSQL / SQLite）。
    Db,
    /// Redis。
    Redis,
    /// SSH 远程命令。
    Ssh,
    /// SFTP 文件读写。
    Sftp,
    /// HTTP 请求。
    Http,
    /// OpsKeel 自身的元能力（列连接、检索审计等）。
    Meta,
}

/// 能力的最大副作用分类（契约 3.1）。
///
/// 职责：决定 MCP 注解（`Read` → `readOnlyHint`，`Admin` → `destructiveHint`）与默认可见性。
///
/// 安全约束：这是能力**可能达到**的最大副作用，单次调用的实际风险由 [`RiskAssessment`] 决定；
/// MCP 默认只暴露 `Read` 能力，其余须按“客户端 × 连接”授权。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// 只读：查询、浏览、读取文件。
    Read,
    /// 修改数据或文件，可回滚或可预览。
    Write,
    /// 在远端执行任意命令，副作用无法静态确定。
    Exec,
    /// 影响服务可用性或结构：DDL、重启、删除。
    Admin,
}

impl Effect {
    /// 是否只读（仅 `Read` 为真）。
    pub fn is_read_only(self) -> bool {
        matches!(self, Effect::Read)
    }
}

/// 能力结果的呈现形态，界面组件按它选择渲染方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultKind {
    /// 表格（查询结果集）。
    Table,
    /// 纯文本（命令输出、日志）。
    Text,
    /// 任意 JSON。
    Json,
    /// 文件列表。
    FileList,
    /// 流式输出（如持续 tail 日志）。具体的流式 [`Output`] 形态待后续任务定义，见任务卡留言区。
    Stream,
}

/// 能力的静态描述：注册时提供，四个入口都由它自动生成界面 / 工具定义 / 子命令。
///
/// 安全约束：`description` 会原样给模型看，必须写清副作用；`effect` 必须如实填写最大副作用，
/// 不得为了提高可见性而低报。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CapabilitySpec {
    /// 全局唯一 id，点分小写。
    pub id: CapabilityId,
    /// 人类可读名称。
    pub title: String,
    /// 给模型看的说明（须写清副作用）。
    pub description: String,
    /// 所属领域。
    pub domain: Domain,
    /// 能力的最大副作用。
    pub effect: Effect,
    /// 参数的 JSON Schema，由 schemars 从参数结构体生成（见 [`CapabilitySpec::schema_of`]）。
    pub params_schema: Schema,
    /// 结果呈现形态。
    pub result_kind: ResultKind,
    /// 默认超时；Dispatcher 据此计算 [`InvokeCtx::deadline`]。
    pub default_timeout: Duration,
    /// 是否能在执行前给出影响预览。
    pub supports_preview: bool,
}

impl CapabilitySpec {
    /// 从参数结构体生成 `params_schema`。
    pub fn schema_of<T: JsonSchema>() -> Schema {
        schemars::schema_for!(T)
    }
}

/// 一项能力的实现。
///
/// 安全约束（契约第 1、4 节）：
/// - 只能由 Dispatcher 调用；`execute` 只会在策略放行（必要时审批通过）后被调用；
/// - `assess` 与 `preview` 不得产生任何副作用；
/// - 返回的 [`Output`] / [`CapError`] 中不得包含明文凭据；
/// - 参数一律视为不可信输入（可能来自模型），实现方须自行防御。
#[async_trait]
pub trait Capability: Send + Sync {
    /// 静态描述。
    fn spec(&self) -> &CapabilitySpec;

    /// 针对本次具体参数做风险评估（例如解析 SQL）。不得有副作用。
    async fn assess(&self, ctx: &InvokeCtx, params: &Value) -> RiskAssessment;

    /// 可选：执行前预览（事务内试跑后回滚、展示文件差异）。不得留下副作用。
    /// 返回 `None` 表示无法预览。
    async fn preview(&self, ctx: &InvokeCtx, params: &Value) -> Option<Preview>;

    /// 真正执行。只会被 Dispatcher 在策略放行后调用。
    async fn execute(&self, ctx: &InvokeCtx, params: Value) -> Result<Output, CapError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_ids() {
        for id in [
            "db.query",
            "ssh.exec",
            "db.list_connections",
            "meta.audit_search",
            "sftp.write",
            "http.get2",
            "db.mysql.query",
        ] {
            let parsed = CapabilityId::new(id).unwrap_or_else(|e| panic!("{id} 应合法：{e}"));
            assert_eq!(parsed.as_str(), id);
            assert_eq!(parsed.to_string(), id);
        }
        assert_eq!(CapabilityId::new("db.query").unwrap().prefix(), "db");
    }

    #[test]
    fn rejects_invalid_ids() {
        for id in [
            "",
            "db",
            "db.",
            ".query",
            "db..query",
            "DB.query",
            "db.Query",
            "db.query-all",
            "db.1query",
            "db._query",
            "db query",
            "db.query ",
            "数据库.查询",
            "db/query",
        ] {
            let err = CapabilityId::new(id).expect_err(id);
            let CapabilityIdError::Invalid { id: got, .. } = &err;
            assert_eq!(got, id);
            assert!(
                id.parse::<CapabilityId>().is_err(),
                "FromStr 也应拒绝 {id:?}"
            );
        }
    }

    #[test]
    fn serde_roundtrip_and_validation() {
        let id = CapabilityId::new("redis.scan").unwrap();
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, "\"redis.scan\"");
        let back: CapabilityId = serde_json::from_str(&json).unwrap();
        assert_eq!(back, id);
        // 反序列化同样走校验，非法 id 不能绕过构造。
        assert!(serde_json::from_str::<CapabilityId>("\"Redis.Scan\"").is_err());
        assert!(serde_json::from_str::<CapabilityId>("\"redis\"").is_err());
    }

    #[test]
    fn effect_read_only() {
        assert!(Effect::Read.is_read_only());
        assert!(!Effect::Write.is_read_only());
        assert!(!Effect::Exec.is_read_only());
        assert!(!Effect::Admin.is_read_only());
    }

    #[derive(JsonSchema, Deserialize)]
    struct QueryParams {
        sql: String,
        limit: Option<u32>,
    }

    #[test]
    fn spec_serde_roundtrip() {
        let spec = CapabilitySpec {
            id: CapabilityId::new("db.query").unwrap(),
            title: "执行 SQL".into(),
            description: "执行 SQL；写语句由风险分析升级".into(),
            domain: Domain::Db,
            effect: Effect::Read,
            params_schema: CapabilitySpec::schema_of::<QueryParams>(),
            result_kind: ResultKind::Table,
            default_timeout: Duration::from_secs(30),
            supports_preview: true,
        };
        let json = serde_json::to_value(&spec).unwrap();
        assert_eq!(json["domain"], "db");
        assert_eq!(json["effect"], "read");
        assert_eq!(json["result_kind"], "table");
        assert!(json["params_schema"]["properties"]["sql"].is_object());
        let back: CapabilitySpec = serde_json::from_value(json).unwrap();
        assert_eq!(back, spec);

        // 参数结构体本身可从 JSON 解析，与 Schema 描述一致。
        let p: QueryParams = serde_json::from_str(r#"{"sql":"select 1","limit":10}"#).unwrap();
        assert_eq!((p.sql.as_str(), p.limit), ("select 1", Some(10)));
    }

    /// 用于验证 trait 形状的最小能力：不做任何 I/O。
    struct EchoCap {
        spec: CapabilitySpec,
    }

    #[async_trait]
    impl Capability for EchoCap {
        fn spec(&self) -> &CapabilitySpec {
            &self.spec
        }
        async fn assess(&self, _ctx: &InvokeCtx, params: &Value) -> RiskAssessment {
            let parsed = if params.get("text").is_some() {
                crate::ParseOutcome::Parsed
            } else {
                crate::ParseOutcome::Failed
            };
            RiskAssessment::new(crate::RiskLevel::L0, vec![], parsed, None)
        }
        async fn preview(&self, _ctx: &InvokeCtx, _params: &Value) -> Option<Preview> {
            None
        }
        async fn execute(&self, _ctx: &InvokeCtx, params: Value) -> Result<Output, CapError> {
            let text = params
                .get("text")
                .and_then(Value::as_str)
                .ok_or_else(|| CapError::InvalidParams("缺少 text".into()))?;
            Ok(Output {
                body: crate::OutputBody::Text {
                    text: text.to_owned(),
                    truncated: false,
                },
                rows_affected: None,
            })
        }
    }

    /// 只用标准库驱动不挂起的 future（core 不引入异步运行时）。
    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        let mut fut = std::pin::pin!(fut);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match fut.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(v) => v,
            std::task::Poll::Pending => panic!("测试能力不应挂起"),
        }
    }

    #[test]
    fn capability_trait_object_works() {
        let cap: Box<dyn Capability> = Box::new(EchoCap {
            spec: CapabilitySpec {
                id: CapabilityId::new("meta.echo").unwrap(),
                title: "回显".into(),
                description: "原样返回 text，无副作用".into(),
                domain: Domain::Meta,
                effect: Effect::Read,
                params_schema: CapabilitySpec::schema_of::<QueryParams>(),
                result_kind: ResultKind::Text,
                default_timeout: Duration::from_secs(1),
                supports_preview: false,
            },
        });
        let ctx = InvokeCtx::from_request(
            crate::InvokeRequest {
                principal: crate::Principal::Cli { tty: false },
                target: None,
                parent: None,
                timeout: Duration::from_secs(1),
            },
            crate::Environment::Unknown,
        );
        assert_eq!(cap.spec().id.as_str(), "meta.echo");

        let ok = serde_json::json!({"text": "hi"});
        assert_eq!(
            block_on(cap.assess(&ctx, &ok)).level(),
            crate::RiskLevel::L0
        );
        let bad = serde_json::json!({});
        assert_eq!(
            block_on(cap.assess(&ctx, &bad)).level(),
            crate::RiskLevel::L3
        );
        assert!(block_on(cap.preview(&ctx, &ok)).is_none());

        let out = block_on(cap.execute(&ctx, ok)).unwrap();
        assert_eq!(out.kind(), ResultKind::Text);
        assert!(matches!(
            block_on(cap.execute(&ctx, bad)),
            Err(CapError::InvalidParams(_))
        ));
    }
}
