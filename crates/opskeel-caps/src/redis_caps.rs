//! Redis MVP 能力集：`redis.scan`、`redis.get`、`redis.command`（契约 §6.3、§7、§14）。
//!
//! 关键安全契约：
//! 1. `redis.scan`（`Effect::Read`）：强制分批 `SCAN` + `COUNT` 上限（≤ 1000）与最大键数上限（≤ 2000），
//!    绝不下发阻塞主线程的 `KEYS`；
//! 2. `redis.get`（`Effect::Read`）：多类型（string/hash/list/set/zset/stream）安全读取 + JSON/Gzip/Base64 值解码，
//!    并支持可选的慢查日志（`SLOWLOG GET`）与有界抽样大 Key 只读诊断模式；
//! 3. `redis.command`（`Effect::Exec`）：经依赖倒置 [`RedisRiskAssessor`] 按契约 §6.3 分级；
//!    - 遇 `KEYS <pattern>` 时**自动改写为受限分批 `SCAN`**，绝不下发原生 `KEYS` 并在输出中明确附改写提示；
//!    - 遇批量删除（`DEL` / `UNLINK`）时 `preview()` 返回 [`PreviewDetail::KeySample`]（含匹配键数与样本）。

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use opskeel_conn::{
    ConnectionKind, HARD_MAX_DIAG_SAMPLE_KEYS, HARD_MAX_REDIS_COLLECTION_ITEMS,
    HARD_MAX_REDIS_SCAN_COUNT, HARD_MAX_REDIS_SCAN_ITERATIONS, HARD_MAX_REDIS_SCAN_KEYS,
    HARD_MAX_SLOWLOG_ENTRIES, RedisDiagnosticsRequest, RedisGetRequest, RedisScanRequest,
    ValueDecodeMode,
};
use opskeel_core::{
    CapError, Capability, CapabilityId, CapabilitySpec, ConnectionRef, Domain, Effect, InvokeCtx,
    JsonSchema, Output, OutputBody, ParseOutcome, Preview, PreviewDetail, ResultKind,
    RiskAssessment, RiskCode, RiskLevel, RiskReason, Value,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::backend::RedisBackend;
use crate::risk::{RedisRiskAssessor, parse_failed_assessment};

/// `redis.scan` 能力 ID。
pub const CAP_REDIS_SCAN: &str = "redis.scan";

/// `redis.get` 能力 ID。
pub const CAP_REDIS_GET: &str = "redis.get";

/// `redis.command` 能力 ID。
pub const CAP_REDIS_COMMAND: &str = "redis.command";

/// Redis 能力默认超时（15 秒）。
pub const DEFAULT_REDIS_TIMEOUT: Duration = Duration::from_secs(15);

/// `KEYS` 自动改写为受限 `SCAN` 的统一提示语（契约 §6.3）。
pub const KEYS_REWRITE_NOTICE: &str =
    "为防止阻塞 Redis 主线程，已按安全策略自动将 KEYS 命令改写为受限分批 SCAN";

/// 批量删除预览中展示的样本 Key 数量上限。
const KEY_SAMPLE_PREVIEW_LIMIT: usize = 50;

/// Redis 能力集运行配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedisCapabilitiesConfig {
    /// 默认操作超时（默认 15 秒）。
    pub default_timeout: Duration,
    /// `SCAN` 默认每批 `COUNT`（默认 100，硬上限 1000）。
    pub default_scan_count: usize,
    /// `SCAN` 默认返回最大 Key 数（默认 200，硬上限 2000）。
    pub default_scan_max_keys: usize,
    /// 批量删除预览扫描超时（默认 5 秒）。
    pub preview_timeout: Duration,
}

impl Default for RedisCapabilitiesConfig {
    fn default() -> Self {
        Self {
            default_timeout: DEFAULT_REDIS_TIMEOUT,
            default_scan_count: 100,
            default_scan_max_keys: 200,
            preview_timeout: Duration::from_secs(5),
        }
    }
}

impl RedisCapabilitiesConfig {
    fn normalized(mut self) -> Self {
        if self.default_timeout.is_zero() {
            self.default_timeout = DEFAULT_REDIS_TIMEOUT;
        }
        self.default_scan_count = self.default_scan_count.clamp(1, HARD_MAX_REDIS_SCAN_COUNT);
        self.default_scan_max_keys = self
            .default_scan_max_keys
            .clamp(1, HARD_MAX_REDIS_SCAN_KEYS);
        if self.preview_timeout.is_zero() || self.preview_timeout > Duration::from_secs(5) {
            self.preview_timeout = Duration::from_secs(5);
        }
        self
    }
}

// ========================================================================= redis.scan

/// `redis.scan` 调用参数。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RedisScanParams {
    /// 起始游标（默认 0）。
    #[serde(default)]
    pub cursor: u64,
    /// 可选 `MATCH` 匹配模式（如 `"session:*"`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    /// 单批 `SCAN COUNT` 上限（必须 > 0，钳制在 `1..=1000`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<usize>,
    /// 本次最多返回的 Key 数量（必须 > 0，钳制在 `1..=2000`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_keys: Option<usize>,
    /// 最大 `SCAN` 轮数（必须 > 0，钳制在 `1..=200`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_iterations: Option<usize>,
    /// 可选超时上限（毫秒，必须 > 0）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// `redis.scan` 能力实现。
pub struct RedisScanCapability {
    spec: CapabilitySpec,
    backend: Arc<dyn RedisBackend>,
    config: RedisCapabilitiesConfig,
}

impl RedisScanCapability {
    /// 构造 `redis.scan` 能力。
    pub fn new(backend: Arc<dyn RedisBackend>, config: RedisCapabilitiesConfig) -> Self {
        let config = config.normalized();
        let spec = CapabilitySpec {
            id: CapabilityId::new(CAP_REDIS_SCAN).expect("static capability id is valid"),
            title: "分批扫描 Redis 键".into(),
            description: "使用带 COUNT 上限（≤ 1000）与总键数上限（≤ 2000）的分批 SCAN 扫描匹配模式的 Redis Key，绝不下发阻塞服务的 KEYS 命令，无副作用。".into(),
            domain: Domain::Redis,
            effect: Effect::Read,
            params_schema: CapabilitySpec::schema_of::<RedisScanParams>(),
            result_kind: ResultKind::Json,
            default_timeout: config.default_timeout,
            supports_preview: false,
        };
        Self {
            spec,
            backend,
            config,
        }
    }
}

fn parse_scan_params(params: &Value) -> Result<RedisScanParams, String> {
    if !params.is_object() {
        return Err("参数必须是 JSON 对象（可为空对象 {}）".into());
    }
    let parsed: RedisScanParams =
        serde_json::from_value(params.clone()).map_err(|e| format!("参数解析失败：{e}"))?;
    if parsed.count == Some(0) {
        return Err("count 必须大于 0".into());
    }
    if parsed.max_keys == Some(0) {
        return Err("max_keys 必须大于 0".into());
    }
    if parsed.max_iterations == Some(0) {
        return Err("max_iterations 必须大于 0".into());
    }
    if parsed.timeout_ms == Some(0) {
        return Err("timeout_ms 必须大于 0".into());
    }
    Ok(parsed)
}

#[async_trait]
impl Capability for RedisScanCapability {
    fn spec(&self) -> &CapabilitySpec {
        &self.spec
    }

    async fn assess(&self, ctx: &InvokeCtx, params: &Value) -> RiskAssessment {
        if let Err(err) = parse_scan_params(params) {
            return parse_failed_assessment(format!("redis.scan {err}"));
        }
        let Some(target) = ctx.target() else {
            return parse_failed_assessment("redis.scan 缺少目标连接引用 (target)");
        };
        if let Err(err) = ensure_redis_connection(&self.backend, target).await {
            return parse_failed_assessment(format!("redis.scan {err}"));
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
        let target = ctx.target().ok_or_else(|| {
            CapError::InvalidParams("redis.scan 必须指定目标连接 (target)".into())
        })?;
        let parsed = parse_scan_params(&params).map_err(CapError::InvalidParams)?;
        ensure_redis_connection(&self.backend, target)
            .await
            .map_err(CapError::Unsupported)?;

        let count_applied = parsed
            .count
            .unwrap_or(self.config.default_scan_count)
            .clamp(1, HARD_MAX_REDIS_SCAN_COUNT);
        let max_keys_applied = parsed
            .max_keys
            .unwrap_or(self.config.default_scan_max_keys)
            .clamp(1, HARD_MAX_REDIS_SCAN_KEYS);
        let max_iterations_applied = parsed
            .max_iterations
            .map(|n| n.clamp(1, HARD_MAX_REDIS_SCAN_ITERATIONS));
        let effective_timeout = parsed
            .timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(self.config.default_timeout)
            .min(remaining);
        if effective_timeout.is_zero() {
            return Err(CapError::Timeout);
        }

        let req = RedisScanRequest {
            cursor: parsed.cursor,
            pattern: parsed.pattern,
            count: Some(count_applied),
            max_keys: Some(max_keys_applied),
            max_iterations: max_iterations_applied,
            timeout: Some(effective_timeout),
        };
        let res = tokio::time::timeout(
            effective_timeout.saturating_add(Duration::from_millis(250)),
            self.backend.redis_scan(target, &req),
        )
        .await
        .map_err(|_| CapError::Timeout)?
        .map_err(CapError::from)?;

        let value = json!({
            "keys": res.keys,
            "next_cursor": res.next_cursor,
            "finished": res.finished,
            "truncated": res.truncated,
            "iterations": res.iterations,
            "count_applied": count_applied,
            "max_keys_applied": max_keys_applied,
            "duration_ms": res.duration_ms,
        });
        Ok(Output {
            body: OutputBody::Json { value },
            rows_affected: None,
        })
    }
}

// ========================================================================= redis.get

/// `redis.get` 值解码模式参数（与 `opskeel_conn::ValueDecodeMode` 一一对应，附加 `JsonSchema`）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RedisDecodeModeParam {
    /// 自动探测（Gzip 解压 / Base64 解码 / JSON 美化级联）。
    #[default]
    Auto,
    /// 原样返回（UTF-8 文本或二进制十六进制预览）。
    Raw,
    /// 按 JSON 解析并美化。
    Json,
    /// 按 Gzip 解压（上限 4 MiB 防炸弹，结果若是 JSON 自动美化）。
    Gzip,
    /// 按 Base64 解码（若内层为 Gzip/JSON 级联解码）。
    Base64,
}

impl From<RedisDecodeModeParam> for ValueDecodeMode {
    fn from(value: RedisDecodeModeParam) -> Self {
        match value {
            RedisDecodeModeParam::Auto => ValueDecodeMode::Auto,
            RedisDecodeModeParam::Raw => ValueDecodeMode::Raw,
            RedisDecodeModeParam::Json => ValueDecodeMode::Json,
            RedisDecodeModeParam::Gzip => ValueDecodeMode::Gzip,
            RedisDecodeModeParam::Base64 => ValueDecodeMode::Base64,
        }
    }
}

/// `redis.get` 可选的只读慢查与大 Key 诊断参数。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RedisDiagnosticsParams {
    /// `SLOWLOG GET` 拉取条数（`0` 表示跳过慢查日志；默认 20，硬上限 128）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slowlog_count: Option<usize>,
    /// 大 Key 抽样扫描模式（可选，默认全库）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_pattern: Option<String>,
    /// 大 Key 抽样最多扫描的 Key 数（默认 500，硬上限 5000）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sample_keys: Option<usize>,
    /// 单批 `SCAN COUNT`（默认 100，硬上限 1000）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_count: Option<usize>,
    /// 返回 Top N 大 Key 数量（默认 20）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_n: Option<usize>,
    /// 可选最小内存字节阈值过滤。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_memory_bytes: Option<u64>,
}

/// `redis.get` 调用参数。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RedisGetParams {
    /// 目标 Key 名称（普通读模式必填；仅在 `diagnostics_only = true` 时可省略）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// 值解码模式（默认 `auto`，支持 `raw` / `json` / `gzip` / `base64`）。
    #[serde(default)]
    pub decode_mode: RedisDecodeModeParam,
    /// 对 hash/list/set/zset/stream 类型的最大拉取条目数（必须 > 0，硬上限 2000）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_items: Option<usize>,
    /// 是否同时执行慢查日志与大 Key 只读诊断（默认 `false`）。
    #[serde(default)]
    pub include_diagnostics: bool,
    /// 是否仅执行慢查日志与大 Key 只读诊断（默认 `false`；为 `true` 时无需提供 `key`）。
    #[serde(default)]
    pub diagnostics_only: bool,
    /// 可选只读诊断细项参数。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<RedisDiagnosticsParams>,
    /// 可选超时上限（毫秒，必须 > 0）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// `redis.get` 能力实现。
pub struct RedisGetCapability {
    spec: CapabilitySpec,
    backend: Arc<dyn RedisBackend>,
    config: RedisCapabilitiesConfig,
}

impl RedisGetCapability {
    /// 构造 `redis.get` 能力。
    pub fn new(backend: Arc<dyn RedisBackend>, config: RedisCapabilitiesConfig) -> Self {
        let config = config.normalized();
        let spec = CapabilitySpec {
            id: CapabilityId::new(CAP_REDIS_GET).expect("static capability id is valid"),
            title: "读取 Redis 键与只读诊断".into(),
            description: "按数据类型安全读取单个 Redis Key（支持 string/hash/list/set/zset/stream），返回类型、TTL 与 JSON/Gzip/Base64 解码视图；并支持只读慢查日志（SLOWLOG GET）与有界大 Key 抽样诊断，无写副作用。".into(),
            domain: Domain::Redis,
            effect: Effect::Read,
            params_schema: CapabilitySpec::schema_of::<RedisGetParams>(),
            result_kind: ResultKind::Json,
            default_timeout: config.default_timeout,
            supports_preview: false,
        };
        Self {
            spec,
            backend,
            config,
        }
    }
}

fn parse_get_params(params: &Value) -> Result<RedisGetParams, String> {
    if !params.is_object() {
        return Err("参数必须是 JSON 对象".into());
    }
    let parsed: RedisGetParams =
        serde_json::from_value(params.clone()).map_err(|e| format!("参数解析失败：{e}"))?;
    if !parsed.diagnostics_only && parsed.key.as_deref().is_none_or(str::is_empty) {
        return Err("非仅诊断模式下必须提供非空 key".into());
    }
    if parsed.max_items == Some(0) {
        return Err("max_items 必须大于 0".into());
    }
    if parsed.timeout_ms == Some(0) {
        return Err("timeout_ms 必须大于 0".into());
    }
    if let Some(diag) = &parsed.diagnostics {
        if diag.max_sample_keys == Some(0) {
            return Err("diagnostics.max_sample_keys 必须大于 0".into());
        }
        if diag.scan_count == Some(0) {
            return Err("diagnostics.scan_count 必须大于 0".into());
        }
        if diag.top_n == Some(0) {
            return Err("diagnostics.top_n 必须大于 0".into());
        }
    }
    Ok(parsed)
}

#[async_trait]
impl Capability for RedisGetCapability {
    fn spec(&self) -> &CapabilitySpec {
        &self.spec
    }

    async fn assess(&self, ctx: &InvokeCtx, params: &Value) -> RiskAssessment {
        let parsed = match parse_get_params(params) {
            Ok(p) => p,
            Err(err) => return parse_failed_assessment(format!("redis.get {err}")),
        };
        let Some(target) = ctx.target() else {
            return parse_failed_assessment("redis.get 缺少目标连接引用 (target)");
        };
        if let Err(err) = ensure_redis_connection(&self.backend, target).await {
            return parse_failed_assessment(format!("redis.get {err}"));
        }

        let runs_diag = parsed.include_diagnostics || parsed.diagnostics_only;
        let fetches_slowlog = runs_diag
            && parsed
                .diagnostics
                .as_ref()
                .and_then(|d| d.slowlog_count)
                .unwrap_or(20)
                > 0;

        if fetches_slowlog {
            // 对齐 opskeel-risk：SLOWLOG GET 会返回历史命令及参数，按 L1 SensitiveRead 分级。
            RiskAssessment::new(
                RiskLevel::L1,
                vec![RiskReason::new(
                    RiskCode::SensitiveRead,
                    "Redis 诊断模式包含 SLOWLOG GET，可能输出历史命令参数",
                )],
                ParseOutcome::Parsed,
                None,
            )
        } else {
            RiskAssessment::new(RiskLevel::L0, vec![], ParseOutcome::Parsed, None)
        }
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
            .ok_or_else(|| CapError::InvalidParams("redis.get 必须指定目标连接 (target)".into()))?;
        let parsed = parse_get_params(&params).map_err(CapError::InvalidParams)?;
        ensure_redis_connection(&self.backend, target)
            .await
            .map_err(CapError::Unsupported)?;

        let effective_timeout = parsed
            .timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(self.config.default_timeout)
            .min(remaining);
        if effective_timeout.is_zero() {
            return Err(CapError::Timeout);
        }

        let get_result = if !parsed.diagnostics_only {
            let key = parsed.key.clone().unwrap_or_default();
            let req = RedisGetRequest {
                key,
                decode_mode: parsed.decode_mode.into(),
                max_items: parsed
                    .max_items
                    .map(|n| n.clamp(1, HARD_MAX_REDIS_COLLECTION_ITEMS)),
                timeout: Some(effective_timeout),
            };
            let res = tokio::time::timeout(
                effective_timeout.saturating_add(Duration::from_millis(250)),
                self.backend.redis_get(target, &req),
            )
            .await
            .map_err(|_| CapError::Timeout)?
            .map_err(CapError::from)?;
            Some(res)
        } else {
            None
        };

        let runs_diag = parsed.include_diagnostics || parsed.diagnostics_only;
        let diag_result = if runs_diag {
            let rem = ctx.remaining();
            if rem.is_zero() {
                return Err(CapError::Timeout);
            }
            let diag_timeout = effective_timeout.min(rem);
            let d = parsed.diagnostics.unwrap_or_default();
            let diag_req = RedisDiagnosticsRequest {
                slowlog_count: d
                    .slowlog_count
                    .map(|n| n.min(HARD_MAX_SLOWLOG_ENTRIES))
                    .or(Some(20)),
                key_pattern: d.key_pattern,
                max_sample_keys: d
                    .max_sample_keys
                    .map(|n| n.clamp(1, HARD_MAX_DIAG_SAMPLE_KEYS))
                    .or(Some(500)),
                scan_count: d
                    .scan_count
                    .map(|n| n.clamp(1, HARD_MAX_REDIS_SCAN_COUNT))
                    .or(Some(self.config.default_scan_count)),
                top_n: d.top_n.map(|n| n.clamp(1, 200)).or(Some(20)),
                min_memory_bytes: d.min_memory_bytes,
                timeout: Some(diag_timeout),
            };
            let res = tokio::time::timeout(
                diag_timeout.saturating_add(Duration::from_millis(250)),
                self.backend.redis_diagnostics(target, &diag_req),
            )
            .await
            .map_err(|_| CapError::Timeout)?
            .map_err(CapError::from)?;
            Some(res)
        } else {
            None
        };

        let value = match (get_result, diag_result) {
            (Some(get), None) => serde_json::to_value(&get)
                .map_err(|e| CapError::Internal(format!("序列化 Redis 读取结果失败：{e}")))?,
            (Some(get), Some(diag)) => {
                let mut val = serde_json::to_value(&get)
                    .map_err(|e| CapError::Internal(format!("序列化 Redis 读取结果失败：{e}")))?;
                if let Some(obj) = val.as_object_mut() {
                    obj.insert(
                        "diagnostics".into(),
                        serde_json::to_value(&diag).map_err(|e| {
                            CapError::Internal(format!("序列化 Redis 诊断结果失败：{e}"))
                        })?,
                    );
                }
                val
            }
            (None, Some(diag)) => json!({
                "mode": "diagnostics_only",
                "diagnostics": diag,
            }),
            (None, None) => {
                return Err(CapError::InvalidParams(
                    "必须提供 key 或开启 diagnostics_only".into(),
                ));
            }
        };

        Ok(Output {
            body: OutputBody::Json { value },
            rows_affected: None,
        })
    }
}

// ========================================================================= redis.command

/// `redis.command` 调用参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RedisCommandParams {
    /// 已拆分的 Redis 命令参数数组（`args[0]` 为命令名，如 `["SET", "k", "v"]`、`["KEYS", "user:*"]`、`["DEL", "k1", "k2"]`）。
    pub args: Vec<String>,
    /// 当 `KEYS` 自动改写为 `SCAN` 或批量删除预览扫描时的每批 `COUNT`（默认 100，硬上限 1000）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_count: Option<usize>,
    /// 当 `KEYS` 自动改写为 `SCAN` 时的最大返回键数（默认 200，硬上限 2000）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_keys: Option<usize>,
    /// 可选超时上限（毫秒，必须 > 0）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// `redis.command` 能力实现。
pub struct RedisCommandCapability {
    spec: CapabilitySpec,
    backend: Arc<dyn RedisBackend>,
    assessor: Arc<dyn RedisRiskAssessor>,
    config: RedisCapabilitiesConfig,
}

impl RedisCommandCapability {
    /// 构造 `redis.command` 能力。
    pub fn new(
        backend: Arc<dyn RedisBackend>,
        assessor: Arc<dyn RedisRiskAssessor>,
        config: RedisCapabilitiesConfig,
    ) -> Self {
        let config = config.normalized();
        let spec = CapabilitySpec {
            id: CapabilityId::new(CAP_REDIS_COMMAND).expect("static capability id is valid"),
            title: "执行 Redis 命令".into(),
            description: "执行受控 Redis 命令，经风险引擎按契约 §6.3 分级；遇 KEYS 自动改写为受限分批 SCAN 并附提示，批量删除（DEL/UNLINK）执行前提供匹配键样本预览。".into(),
            domain: Domain::Redis,
            effect: Effect::Exec,
            params_schema: CapabilitySpec::schema_of::<RedisCommandParams>(),
            result_kind: ResultKind::Json,
            default_timeout: config.default_timeout,
            supports_preview: true,
        };
        Self {
            spec,
            backend,
            assessor,
            config,
        }
    }
}

fn parse_command_params(params: &Value) -> Result<RedisCommandParams, String> {
    if !params.is_object() {
        return Err("参数必须是 JSON 对象".into());
    }
    let parsed: RedisCommandParams =
        serde_json::from_value(params.clone()).map_err(|e| format!("参数解析失败：{e}"))?;
    if parsed
        .args
        .first()
        .map(|s| s.trim())
        .is_none_or(str::is_empty)
    {
        return Err("args 不能为空且首项命令名不得为空白".into());
    }
    if parsed.scan_count == Some(0) {
        return Err("scan_count 必须大于 0".into());
    }
    if parsed.max_keys == Some(0) {
        return Err("max_keys 必须大于 0".into());
    }
    if parsed.timeout_ms == Some(0) {
        return Err("timeout_ms 必须大于 0".into());
    }
    Ok(parsed)
}

fn has_glob_chars(s: &str) -> bool {
    s.contains(['*', '?', '['])
}

#[async_trait]
impl Capability for RedisCommandCapability {
    fn spec(&self) -> &CapabilitySpec {
        &self.spec
    }

    async fn assess(&self, ctx: &InvokeCtx, params: &Value) -> RiskAssessment {
        let parsed = match parse_command_params(params) {
            Ok(p) => p,
            Err(err) => return parse_failed_assessment(format!("redis.command {err}")),
        };
        let Some(target) = ctx.target() else {
            return parse_failed_assessment("redis.command 缺少目标连接引用 (target)");
        };
        if let Err(err) = ensure_redis_connection(&self.backend, target).await {
            return parse_failed_assessment(format!("redis.command {err}"));
        }

        let refs: Vec<&str> = parsed.args.iter().map(String::as_str).collect();
        self.assessor.assess_redis(&refs)
    }

    async fn preview(&self, ctx: &InvokeCtx, params: &Value) -> Option<Preview> {
        let parsed = parse_command_params(params).ok()?;
        let target = ctx.target()?;
        let remaining = ctx.remaining();
        if remaining.is_zero() {
            return None;
        }
        let summary = self.backend.get_connection_summary(target).await.ok()?;
        if summary.kind != ConnectionKind::Redis {
            return None;
        }

        let cmd_upper = parsed.args[0].trim().to_ascii_uppercase();
        let rest = &parsed.args[1..];
        let preview_timeout = self.config.preview_timeout.min(remaining);

        // 1. KEYS 自动改写提示预览（绝不执行 KEYS）
        if cmd_upper == "KEYS" {
            let pattern = rest.first().map(String::as_str).unwrap_or("*");
            let count = parsed
                .scan_count
                .unwrap_or(self.config.default_scan_count)
                .clamp(1, HARD_MAX_REDIS_SCAN_COUNT);
            let max_keys = parsed
                .max_keys
                .unwrap_or(self.config.default_scan_max_keys)
                .clamp(1, HARD_MAX_REDIS_SCAN_KEYS);
            return Some(Preview {
                summary: format!(
                    "{KEYS_REWRITE_NOTICE}（MATCH {pattern}，COUNT {count}，上限 {max_keys} 个键）"
                ),
                affected: None,
                detail: PreviewDetail::Text {
                    text: format!(
                        "目标连接: {}\n原始命令: {}\n自动改写后: SCAN 0 MATCH {pattern} COUNT {count}（最多返回 {max_keys} 个键）\n提示: {KEYS_REWRITE_NOTICE}",
                        summary.name,
                        parsed.args.join(" ")
                    ),
                },
            });
        }

        // 2. DEL / UNLINK 批量或模式删除：返回 PreviewDetail::KeySample（契约 §7）
        if matches!(cmd_upper.as_str(), "DEL" | "UNLINK") {
            let has_pattern = rest.iter().any(|k| has_glob_chars(k));
            if has_pattern {
                let scan_count = parsed
                    .scan_count
                    .unwrap_or(self.config.default_scan_count)
                    .clamp(1, HARD_MAX_REDIS_SCAN_COUNT);
                let mut matched_total = 0u64;
                let mut sample: Vec<String> = Vec::new();
                let mut truncated = false;

                for pat in rest {
                    if has_glob_chars(pat) {
                        let scan_req = RedisScanRequest {
                            cursor: 0,
                            pattern: Some(pat.clone()),
                            count: Some(scan_count),
                            max_keys: Some(HARD_MAX_REDIS_SCAN_KEYS),
                            max_iterations: Some(50),
                            timeout: Some(preview_timeout),
                        };
                        let scan_res = tokio::time::timeout(
                            preview_timeout.saturating_add(Duration::from_millis(200)),
                            self.backend.redis_scan(target, &scan_req),
                        )
                        .await
                        .ok()?
                        .ok()?;
                        matched_total = matched_total.saturating_add(scan_res.keys.len() as u64);
                        if scan_res.truncated {
                            truncated = true;
                        }
                        for key in scan_res.keys {
                            if sample.len() < KEY_SAMPLE_PREVIEW_LIMIT {
                                sample.push(key);
                            }
                        }
                    } else {
                        matched_total = matched_total.saturating_add(1);
                        if sample.len() < KEY_SAMPLE_PREVIEW_LIMIT {
                            sample.push(pat.clone());
                        }
                    }
                }
                let trunc_note = if truncated {
                    "（仅展示前段有界 SCAN 抽样结果，实际匹配键可能更多）"
                } else {
                    ""
                };
                return Some(Preview {
                    summary: format!(
                        "{cmd_upper} 按通配模式 SCAN 抽样匹配 {matched_total} 个键{trunc_note}（注意：Redis 原生 {cmd_upper} 不展开通配符，执行时仅作用于字面键名）"
                    ),
                    affected: Some(matched_total),
                    detail: PreviewDetail::KeySample {
                        matched: matched_total,
                        sample,
                    },
                });
            }

            let count = rest.len() as u64;
            let sample: Vec<String> = rest
                .iter()
                .take(KEY_SAMPLE_PREVIEW_LIMIT)
                .cloned()
                .collect();
            return Some(Preview {
                summary: format!("将执行 {cmd_upper} 删除 {count} 个指定键"),
                affected: Some(count),
                detail: PreviewDetail::KeySample {
                    matched: count,
                    sample,
                },
            });
        }

        // 3. 其他命令展示完整待执行命令原文与目标连接（绝不执行写操作）
        let display_cmd = parsed.args.join(" ");
        Some(Preview {
            summary: format!("将在 Redis 连接 '{}' 上执行命令 {cmd_upper}", summary.name),
            affected: None,
            detail: PreviewDetail::Text {
                text: format!("目标连接: {}\n命令原文: {display_cmd}", summary.name),
            },
        })
    }

    async fn execute(&self, ctx: &InvokeCtx, params: Value) -> Result<Output, CapError> {
        let remaining = ctx.remaining();
        if remaining.is_zero() {
            return Err(CapError::Timeout);
        }
        let target = ctx.target().ok_or_else(|| {
            CapError::InvalidParams("redis.command 必须指定目标连接 (target)".into())
        })?;
        let parsed = parse_command_params(&params).map_err(CapError::InvalidParams)?;
        ensure_redis_connection(&self.backend, target)
            .await
            .map_err(CapError::Unsupported)?;

        let effective_timeout = parsed
            .timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(self.config.default_timeout)
            .min(remaining);
        if effective_timeout.is_zero() {
            return Err(CapError::Timeout);
        }

        let cmd_upper = parsed.args[0].trim().to_ascii_uppercase();

        // 契约 §6.3：遇 KEYS 命令自动改写为受限分批 SCAN 并返回提示，绝不下发原生 KEYS。
        if cmd_upper == "KEYS" {
            let pattern = parsed.args.get(1).cloned().or_else(|| Some("*".into()));
            let count_applied = parsed
                .scan_count
                .unwrap_or(self.config.default_scan_count)
                .clamp(1, HARD_MAX_REDIS_SCAN_COUNT);
            let max_keys_applied = parsed
                .max_keys
                .unwrap_or(self.config.default_scan_max_keys)
                .clamp(1, HARD_MAX_REDIS_SCAN_KEYS);

            let scan_req = RedisScanRequest {
                cursor: 0,
                pattern: pattern.clone(),
                count: Some(count_applied),
                max_keys: Some(max_keys_applied),
                max_iterations: None,
                timeout: Some(effective_timeout),
            };
            let scan_res = tokio::time::timeout(
                effective_timeout.saturating_add(Duration::from_millis(250)),
                self.backend.redis_scan(target, &scan_req),
            )
            .await
            .map_err(|_| CapError::Timeout)?
            .map_err(CapError::from)?;

            let value = json!({
                "rewritten": true,
                "original_command": "KEYS",
                "executed_command": "SCAN",
                "notice": KEYS_REWRITE_NOTICE,
                "pattern": pattern,
                "count_applied": count_applied,
                "max_keys_applied": max_keys_applied,
                "keys": scan_res.keys,
                "next_cursor": scan_res.next_cursor,
                "finished": scan_res.finished,
                "truncated": scan_res.truncated,
                "iterations": scan_res.iterations,
                "duration_ms": scan_res.duration_ms,
            });
            return Ok(Output {
                body: OutputBody::Json { value },
                rows_affected: None,
            });
        }

        let res = tokio::time::timeout(
            effective_timeout.saturating_add(Duration::from_millis(250)),
            self.backend
                .redis_command(target, &parsed.args, Some(effective_timeout)),
        )
        .await
        .map_err(|_| CapError::Timeout)?
        .map_err(CapError::from)?;

        let rows_affected = if matches!(cmd_upper.as_str(), "DEL" | "UNLINK") {
            res.value.as_u64()
        } else {
            None
        };

        let value = json!({
            "rewritten": false,
            "command": res.command,
            "value": res.value,
            "duration_ms": res.duration_ms,
        });
        Ok(Output {
            body: OutputBody::Json { value },
            rows_affected,
        })
    }
}

async fn ensure_redis_connection(
    backend: &Arc<dyn RedisBackend>,
    target: ConnectionRef,
) -> Result<(), String> {
    let summary = backend
        .get_connection_summary(target)
        .await
        .map_err(|e| format!("无法获取目标连接信息：{e}"))?;
    if summary.kind != ConnectionKind::Redis {
        return Err(format!(
            "连接 '{}' 类型为 {}，当前能力仅支持 redis 连接",
            summary.name, summary.kind
        ));
    }
    Ok(())
}
