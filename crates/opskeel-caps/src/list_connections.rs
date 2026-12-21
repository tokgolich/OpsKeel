//! `db.list_connections` 能力：列出已配置的数据库连接安全摘要（不含凭据）。

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use opskeel_conn::ConnectionKind;
use opskeel_core::{
    CapError, Capability, CapabilityId, CapabilitySpec, Domain, Effect, Environment, InvokeCtx,
    JsonSchema, Output, OutputBody, ParseOutcome, Preview, ResultKind, RiskAssessment, RiskLevel,
    Value,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::backend::DbBackend;
use crate::risk::parse_failed_assessment;

/// `db.list_connections` 能力 ID。
pub const CAP_DB_LIST_CONNECTIONS: &str = "db.list_connections";

/// `db.list_connections` 默认超时。
pub const DEFAULT_LIST_CONNECTIONS_TIMEOUT: Duration = Duration::from_secs(5);

/// 连接环境过滤值（用于 JSON Schema 生成与参数解析）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionEnvFilter {
    /// 开发环境。
    Dev,
    /// 测试环境。
    Test,
    /// 预发环境。
    Staging,
    /// 生产环境（含按生产判定的未标注连接）。
    Prod,
    /// 仅匹配原始未标注（`unknown`）的连接。
    Unknown,
}

impl ConnectionEnvFilter {
    fn matches(self, raw: Environment, effective: Environment) -> bool {
        match self {
            ConnectionEnvFilter::Unknown => raw == Environment::Unknown,
            ConnectionEnvFilter::Dev => effective == Environment::Dev,
            ConnectionEnvFilter::Test => effective == Environment::Test,
            ConnectionEnvFilter::Staging => effective == Environment::Staging,
            ConnectionEnvFilter::Prod => effective == Environment::Prod,
        }
    }
}

/// 连接类型过滤值（用于 JSON Schema 生成与参数解析）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionKindFilter {
    /// SQLite 本地文件。
    Sqlite,
    /// MySQL / MariaDB。
    Mysql,
    /// PostgreSQL。
    Postgres,
    /// Redis。
    Redis,
    /// SSH 主机。
    Ssh,
}

impl ConnectionKindFilter {
    fn to_connection_kind(self) -> ConnectionKind {
        match self {
            ConnectionKindFilter::Sqlite => ConnectionKind::Sqlite,
            ConnectionKindFilter::Mysql => ConnectionKind::Mysql,
            ConnectionKindFilter::Postgres => ConnectionKind::Postgres,
            ConnectionKindFilter::Redis => ConnectionKind::Redis,
            ConnectionKindFilter::Ssh => ConnectionKind::Ssh,
        }
    }

    fn is_relational_db(self) -> bool {
        matches!(
            self,
            ConnectionKindFilter::Sqlite
                | ConnectionKindFilter::Mysql
                | ConnectionKindFilter::Postgres
        )
    }
}

/// `db.list_connections` 的调用参数。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListConnectionsParams {
    /// 是否包含非关系型连接（Redis / SSH）；默认 `false`，仅列出 SQLite / MySQL / PostgreSQL。
    #[serde(default)]
    pub include_non_db: bool,
    /// 可选按环境过滤（`prod` 匹配生效环境为生产的连接，`unknown` 仅匹配未标注连接）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<ConnectionEnvFilter>,
    /// 可选按连接类型过滤。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<ConnectionKindFilter>,
}

/// `db.list_connections` 能力实现。
pub struct DbListConnectionsCapability {
    spec: CapabilitySpec,
    backend: Arc<dyn DbBackend>,
}

impl DbListConnectionsCapability {
    /// 构造 `db.list_connections` 能力。
    pub fn new(backend: Arc<dyn DbBackend>) -> Self {
        let spec = CapabilitySpec {
            id: CapabilityId::new(CAP_DB_LIST_CONNECTIONS).expect("static capability id is valid"),
            title: "列出数据库连接".into(),
            description: "只读列出已配置的数据库连接安全摘要（连接引用、名称、类型、环境标签与非敏感目标提示），不含任何密码或凭据，无副作用。".into(),
            domain: Domain::Db,
            effect: Effect::Read,
            params_schema: CapabilitySpec::schema_of::<ListConnectionsParams>(),
            result_kind: ResultKind::Json,
            default_timeout: DEFAULT_LIST_CONNECTIONS_TIMEOUT,
            supports_preview: false,
        };
        Self { spec, backend }
    }
}

fn parse_params(params: &Value) -> Result<ListConnectionsParams, String> {
    if !params.is_object() {
        return Err("参数必须是 JSON 对象（可为空对象 {}）".into());
    }
    serde_json::from_value(params.clone()).map_err(|e| format!("参数解析失败：{e}"))
}

#[async_trait]
impl Capability for DbListConnectionsCapability {
    fn spec(&self) -> &CapabilitySpec {
        &self.spec
    }

    async fn assess(&self, _ctx: &InvokeCtx, params: &Value) -> RiskAssessment {
        if let Err(err) = parse_params(params) {
            return parse_failed_assessment(format!("db.list_connections {err}"));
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

        let parsed = parse_params(&params).map_err(CapError::InvalidParams)?;
        let need_all =
            parsed.include_non_db || parsed.kind.is_some_and(|kind| !kind.is_relational_db());

        let fetch_fut = async {
            if need_all {
                self.backend.list_connections().await
            } else {
                self.backend.list_db_connections().await
            }
        };

        let raw_list = tokio::time::timeout(remaining, fetch_fut)
            .await
            .map_err(|_| CapError::Timeout)?
            .map_err(CapError::from)?;

        let filtered: Vec<_> = raw_list
            .into_iter()
            .filter(|summary| {
                parsed
                    .kind
                    .is_none_or(|k| summary.kind == k.to_connection_kind())
            })
            .filter(|summary| {
                parsed.environment.is_none_or(|env| {
                    env.matches(summary.environment, summary.effective_environment)
                })
            })
            .collect();

        let count = filtered.len();
        let value = json!({
            "connections": filtered,
            "count": count,
        });

        Ok(Output {
            body: OutputBody::Json { value },
            rows_affected: None,
        })
    }
}
