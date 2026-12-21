//! `db.schema` 能力：只读探测目标关系型数据库的库/Schema、表/视图、列、主键与索引结构。

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use opskeel_conn::SchemaFilter;
use opskeel_core::{
    CapError, Capability, CapabilityId, CapabilitySpec, Domain, Effect, InvokeCtx, JsonSchema,
    Output, OutputBody, ParseOutcome, Preview, ResultKind, RiskAssessment, RiskLevel, Value,
};
use serde::{Deserialize, Serialize};

use crate::backend::DbBackend;
use crate::risk::parse_failed_assessment;

/// `db.schema` 能力 ID。
pub const CAP_DB_SCHEMA: &str = "db.schema";

/// `db.schema` 默认超时。
pub const DEFAULT_SCHEMA_TIMEOUT: Duration = Duration::from_secs(15);

fn default_true() -> bool {
    true
}

/// `db.schema` 的调用参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DbSchemaParams {
    /// 可选库名或 Schema 名（不传则使用引擎默认库或全部非系统 Schema）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    /// 可选表名过滤模式（支持 `*` / `%` 通配符；无通配符时按大小写不敏感子串匹配）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_pattern: Option<String>,
    /// 是否包含视图（默认 `true`）。
    #[serde(default = "default_true")]
    pub include_views: bool,
    /// 是否包含系统库 / 系统 Schema（默认 `false`）。
    #[serde(default)]
    pub include_system_schemas: bool,
}

impl Default for DbSchemaParams {
    fn default() -> Self {
        Self {
            database: None,
            table_pattern: None,
            include_views: true,
            include_system_schemas: false,
        }
    }
}

impl DbSchemaParams {
    fn to_filter(&self) -> SchemaFilter {
        SchemaFilter {
            database: self.database.as_deref().map(|s| s.trim().to_owned()),
            table_pattern: self.table_pattern.as_deref().map(|s| s.trim().to_owned()),
            include_views: self.include_views,
            include_system_schemas: self.include_system_schemas,
        }
    }
}

/// `db.schema` 能力实现。
pub struct DbSchemaCapability {
    spec: CapabilitySpec,
    backend: Arc<dyn DbBackend>,
}

impl DbSchemaCapability {
    /// 构造 `db.schema` 能力。
    pub fn new(backend: Arc<dyn DbBackend>) -> Self {
        let spec = CapabilitySpec {
            id: CapabilityId::new(CAP_DB_SCHEMA).expect("static capability id is valid"),
            title: "查看数据库结构".into(),
            description:
                "只读获取目标关系型数据库的库/Schema、表/视图、列定义、主键与索引元数据，无副作用。"
                    .into(),
            domain: Domain::Db,
            effect: Effect::Read,
            params_schema: CapabilitySpec::schema_of::<DbSchemaParams>(),
            result_kind: ResultKind::Json,
            default_timeout: DEFAULT_SCHEMA_TIMEOUT,
            supports_preview: false,
        };
        Self { spec, backend }
    }
}

fn parse_params(params: &Value) -> Result<DbSchemaParams, String> {
    if !params.is_object() {
        return Err("参数必须是 JSON 对象（可为空对象 {}）".into());
    }
    let parsed: DbSchemaParams =
        serde_json::from_value(params.clone()).map_err(|e| format!("参数解析失败：{e}"))?;
    if let Some(db) = parsed.database.as_deref()
        && db.trim().is_empty()
    {
        return Err("database 不能为空白字符串（若需默认库请省略该字段）".into());
    }
    if let Some(pat) = parsed.table_pattern.as_deref()
        && pat.trim().is_empty()
    {
        return Err("table_pattern 不能为空白字符串（若需不过滤请省略该字段）".into());
    }
    Ok(parsed)
}

#[async_trait]
impl Capability for DbSchemaCapability {
    fn spec(&self) -> &CapabilitySpec {
        &self.spec
    }

    async fn assess(&self, ctx: &InvokeCtx, params: &Value) -> RiskAssessment {
        if let Err(err) = parse_params(params) {
            return parse_failed_assessment(format!("db.schema {err}"));
        }
        let Some(target) = ctx.target() else {
            return parse_failed_assessment("db.schema 缺少目标连接引用 (target)");
        };
        if let Err(err) = self.backend.connection_engine(target).await {
            return parse_failed_assessment(format!("db.schema 无法确认目标数据库方言：{err}"));
        }
        RiskAssessment::new(RiskLevel::L0, vec![], ParseOutcome::Parsed, None)
    }

    async fn preview(&self, _ctx: &InvokeCtx, _params: &Value) -> Option<Preview> {
        None
    }

    async fn execute(&self, ctx: &InvokeCtx, params: Value) -> Result<Output, CapError> {
        let remaining = ctx.remaining();
        if remaining.is_zero() {
            return Err(CapError::Timeout);
        }

        let target = ctx
            .target()
            .ok_or_else(|| CapError::InvalidParams("db.schema 必须指定目标连接 (target)".into()))?;
        let parsed = parse_params(&params).map_err(CapError::InvalidParams)?;
        let filter = parsed.to_filter();

        let snapshot = tokio::time::timeout(
            remaining,
            self.backend.inspect_schema(target, Some(&filter)),
        )
        .await
        .map_err(|_| CapError::Timeout)?
        .map_err(CapError::from)?;

        let value = serde_json::to_value(&snapshot)
            .map_err(|e| CapError::Internal(format!("序列化数据库结构失败：{e}")))?;

        Ok(Output {
            body: OutputBody::Json { value },
            rows_affected: None,
        })
    }
}
