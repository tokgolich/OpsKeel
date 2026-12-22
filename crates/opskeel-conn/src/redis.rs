//! Redis 连接管理器 [`RedisConnectionManager`]、值解码器 [`decode_value`] 与诊断原语。
//!
//! 安全约束（契约 §2、§6.3、§11）：
//! - 通过 [`VaultBridge`] 对 `Vault<S>` 做类型擦除，`opskeel-caps` 无需依赖 `opskeel-vault`；
//! - 建连时以结构化 [`redis::ConnectionInfo`] 组装主机、端口、库号与凭据，绝不拼装含密码的 URL 字符串，
//!   建连或错误处理后立即丢弃明文凭据，并经 [`sanitize_message`] 全面清洗驱动错误；
//! - `redis_scan` 强制使用带 `COUNT` 上限的分批 `SCAN`，绝不发出阻塞主线程的 `KEYS`；
//! - `decode_value` 内置 4 MiB 解压硬上限防范 Gzip 炸弹。

use std::fmt;
use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use flate2::read::GzDecoder;
use opskeel_core::{ConnectionRef, Value};
use opskeel_vault::{ConnectionKind, ConnectionSummary, ResolvedConnection, SecretStore, Vault};
use redis::{
    AsyncConnectionConfig, Client, ConnectionAddr, ConnectionInfo, ErrorKind, RedisConnectionInfo,
    RedisError, Value as RedisValue,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number};

use crate::error::{ConnError, duration_to_ms, sanitize_message};
use crate::types::DbEndpointOverride;
use crate::vault_bridge::{VaultBridge, collect_secret_slices};

/// `decode_value` 允许的最大 Gzip 解压字节数（4 MiB，防范 Gzip 炸弹 OOM）。
pub const MAX_DECOMPRESSED_BYTES: usize = 4 * 1024 * 1024;

/// `redis_scan` 单次 `SCAN COUNT` 硬上限。
pub const HARD_MAX_REDIS_SCAN_COUNT: usize = 1_000;

/// `redis_scan` 单次请求返回最大 Key 数量硬上限。
pub const HARD_MAX_REDIS_SCAN_KEYS: usize = 2_000;

/// `redis_scan` 最大迭代轮数硬上限。
pub const HARD_MAX_REDIS_SCAN_ITERATIONS: usize = 200;

/// `redis_get` 对集合类数据（hash/list/set/zset/stream）单次拉取条目硬上限。
pub const HARD_MAX_REDIS_COLLECTION_ITEMS: usize = 2_000;

/// `redis_diagnostics` 慢查日志拉取条数硬上限。
pub const HARD_MAX_SLOWLOG_ENTRIES: usize = 128;

/// `redis_diagnostics` 大 Key 抽样最大扫描 Key 数硬上限。
pub const HARD_MAX_DIAG_SAMPLE_KEYS: usize = 5_000;

/// Redis 连接与操作默认配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedisPoolConfig {
    /// 建连超时（默认 10 秒）。
    pub connect_timeout: Duration,
    /// 单次命令默认超时（默认 15 秒）。
    pub default_command_timeout: Duration,
    /// `SCAN` 默认每批 `COUNT`（默认 100）。
    pub default_scan_count: usize,
    /// `redis_scan` 默认返回最大 Key 数（默认 200）。
    pub default_scan_max_keys: usize,
    /// `redis_get` 集合类型默认最大返回元素数（默认 200）。
    pub default_collection_items: usize,
}

impl Default for RedisPoolConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            default_command_timeout: Duration::from_secs(15),
            default_scan_count: 100,
            default_scan_max_keys: 200,
            default_collection_items: 200,
        }
    }
}

/// Redis `SCAN` 请求参数（强制有界分批扫描，绝不使用 `KEYS`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedisScanRequest {
    /// 起始游标（默认 0）。
    #[serde(default)]
    pub cursor: u64,
    /// 可选 `MATCH` 通配模式（如 `"session:*"`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    /// 单批 `COUNT` 提示值（钳制在 `1..=1000`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<usize>,
    /// 本次最多收集的 Key 数量（钳制在 `1..=2000`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_keys: Option<usize>,
    /// 最大 `SCAN` 轮数（默认 50，硬上限 200，防止大键空间空转）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_iterations: Option<usize>,
    /// 操作超时。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<Duration>,
}

/// Redis `SCAN` 结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedisScanResult {
    /// 本次收集到的 Key 列表。
    pub keys: Vec<String>,
    /// 服务端返回的下一个游标（为 0 表示扫描完成）。
    pub next_cursor: u64,
    /// 是否已完成整库扫描（`next_cursor == 0`）。
    pub finished: bool,
    /// 是否因命中 `max_keys` 或 `max_iterations` 提前截断。
    pub truncated: bool,
    /// 实际执行的 `SCAN` 迭代轮数。
    pub iterations: usize,
    /// 端到端耗时（毫秒）。
    pub duration_ms: u64,
}

/// Redis 键数据类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedisKeyType {
    /// 键不存在。
    None,
    /// 字符串 / 二进制字节串。
    String,
    /// 哈希表。
    Hash,
    /// 列表。
    List,
    /// 无序集合。
    Set,
    /// 有序集合。
    ZSet,
    /// 流（Redis Stream）。
    Stream,
    /// 其他或模块自定义类型。
    Other,
}

impl RedisKeyType {
    /// 解析 Redis `TYPE` 命令返回值。
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" => Self::None,
            "string" => Self::String,
            "hash" => Self::Hash,
            "list" => Self::List,
            "set" => Self::Set,
            "zset" => Self::ZSet,
            "stream" => Self::Stream,
            _ => Self::Other,
        }
    }

    /// 规范字符串名。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::String => "string",
            Self::Hash => "hash",
            Self::List => "list",
            Self::Set => "set",
            Self::ZSet => "zset",
            Self::Stream => "stream",
            Self::Other => "other",
        }
    }
}

/// 值解码模式（供 [`decode_value`] 与 [`RedisGetRequest`] 使用）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueDecodeMode {
    /// 自动探测（Gzip 解压 / 嵌套 Base64 / JSON 美化）。
    #[default]
    Auto,
    /// 原样返回（UTF-8 文本或二进制十六进制表示）。
    Raw,
    /// 强制按 JSON 解析并美化。
    Json,
    /// 强制按 Gzip 解压（若结果是 JSON 同时美化）。
    Gzip,
    /// 强制按 Base64 解码（若结果是 Gzip/JSON 级联解码）。
    Base64,
}

/// 解码流水线实际执行的单步转换记录。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecodeStep {
    /// 完成 Gzip 解压。
    GzipDecompressed,
    /// 完成 Base64 解码。
    Base64Decoded,
    /// 完成 JSON 解析与美化。
    JsonFormatted,
}

/// Redis 原始字节经 [`decode_value`] 处理后的结构化展示结果。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecodedRedisValue {
    /// 原始字节长度。
    pub raw_len: usize,
    /// 便于展示的解码后文本（若为不可打印二进制则为 `0x...` 十六进制预览）。
    pub text: String,
    /// 当最终内容为合法 JSON 时附带的结构化 JSON 值。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json_value: Option<Value>,
    /// 最终展示是否为二进制（非有效 UTF-8 文本）。
    pub is_binary: bool,
    /// 实际生效的解码步骤顺序（例如 `[Base64Decoded, GzipDecompressed, JsonFormatted]`）。
    pub steps: Vec<DecodeStep>,
    /// 解码过程中的非致命提示（如显式指定模式但格式不匹配，或触发解压上限）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// 按指定模式对 Redis 原始字节值进行安全解码（支持 Gzip 解压、Base64 解码、JSON 美化与嵌套组合）。
///
/// 防护边界：Gzip 解压严格限制在 [`MAX_DECOMPRESSED_BYTES`]（4 MiB）以内，防止恶意 Gzip 炸弹耗尽内存。
pub fn decode_value(raw: &[u8], mode: ValueDecodeMode) -> DecodedRedisValue {
    let raw_len = raw.len();
    match mode {
        ValueDecodeMode::Raw => format_final_bytes(raw_len, raw, Vec::new(), None, false),
        ValueDecodeMode::Json => match std::str::from_utf8(raw) {
            Ok(s) => match serde_json::from_str::<Value>(s.trim()) {
                Ok(val) => DecodedRedisValue {
                    raw_len,
                    text: serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string()),
                    json_value: Some(val),
                    is_binary: false,
                    steps: vec![DecodeStep::JsonFormatted],
                    warning: None,
                },
                Err(err) => format_final_bytes(
                    raw_len,
                    raw,
                    Vec::new(),
                    Some(format!("JSON 解析失败：{err}")),
                    false,
                ),
            },
            Err(_) => format_final_bytes(
                raw_len,
                raw,
                Vec::new(),
                Some("原始字节非有效 UTF-8，无法按 JSON 解码".into()),
                false,
            ),
        },
        ValueDecodeMode::Gzip => match gunzip_bounded(raw) {
            Ok(decompressed) => {
                let mut steps = vec![DecodeStep::GzipDecompressed];
                if let Some((pretty, json_val)) = try_pretty_json_object_or_array(&decompressed) {
                    steps.push(DecodeStep::JsonFormatted);
                    return DecodedRedisValue {
                        raw_len,
                        text: pretty,
                        json_value: Some(json_val),
                        is_binary: false,
                        steps,
                        warning: None,
                    };
                }
                format_final_bytes(raw_len, &decompressed, steps, None, false)
            }
            Err(warn) => format_final_bytes(raw_len, raw, Vec::new(), Some(warn), false),
        },
        ValueDecodeMode::Base64 => match decode_base64_flexible(raw) {
            Ok(decoded) => {
                let mut steps = vec![DecodeStep::Base64Decoded];
                let mut current = decoded;
                let mut warning = None;
                if is_gzip_magic(&current) {
                    match gunzip_bounded(&current) {
                        Ok(decompressed) => {
                            steps.push(DecodeStep::GzipDecompressed);
                            current = decompressed;
                        }
                        Err(w) => warning = Some(w),
                    }
                }
                if let Some((pretty, json_val)) = try_pretty_json_object_or_array(&current) {
                    steps.push(DecodeStep::JsonFormatted);
                    return DecodedRedisValue {
                        raw_len,
                        text: pretty,
                        json_value: Some(json_val),
                        is_binary: false,
                        steps,
                        warning,
                    };
                }
                format_final_bytes(raw_len, &current, steps, warning, false)
            }
            Err(warn) => format_final_bytes(raw_len, raw, Vec::new(), Some(warn), false),
        },
        ValueDecodeMode::Auto => decode_value_auto(raw),
    }
}

fn decode_value_auto(raw: &[u8]) -> DecodedRedisValue {
    let raw_len = raw.len();
    let mut current: Vec<u8> = raw.to_vec();
    let mut steps: Vec<DecodeStep> = Vec::new();
    let mut warning: Option<String> = None;

    for _layer in 0..3 {
        if is_gzip_magic(&current) {
            match gunzip_bounded(&current) {
                Ok(decompressed) => {
                    steps.push(DecodeStep::GzipDecompressed);
                    current = decompressed;
                    continue;
                }
                Err(w) => {
                    warning = Some(w);
                    break;
                }
            }
        }

        if let Some((pretty, json_val)) = try_pretty_json_object_or_array(&current) {
            steps.push(DecodeStep::JsonFormatted);
            return DecodedRedisValue {
                raw_len,
                text: pretty,
                json_value: Some(json_val),
                is_binary: false,
                steps,
                warning,
            };
        }

        if let Some(decoded) = try_auto_base64(&current) {
            steps.push(DecodeStep::Base64Decoded);
            current = decoded;
            continue;
        }

        break;
    }

    format_final_bytes(raw_len, &current, steps, warning, false)
}

fn is_gzip_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b
}

fn gunzip_bounded(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let decoder = GzDecoder::new(bytes);
    let mut out = Vec::new();
    let limit = (MAX_DECOMPRESSED_BYTES as u64).saturating_add(1);
    decoder
        .take(limit)
        .read_to_end(&mut out)
        .map_err(|e| format!("Gzip 解压失败：{e}"))?;
    if out.len() > MAX_DECOMPRESSED_BYTES {
        return Err(format!(
            "Gzip 解压后大小超过安全上限（{} 字节），已拒绝继续解压",
            MAX_DECOMPRESSED_BYTES
        ));
    }
    Ok(out)
}

fn try_pretty_json_object_or_array(bytes: &[u8]) -> Option<(String, Value)> {
    let text = std::str::from_utf8(bytes).ok()?.trim();
    if !(text.starts_with('{') || text.starts_with('[')) {
        return None;
    }
    let val = serde_json::from_str::<Value>(text).ok()?;
    let pretty = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
    Some((pretty, val))
}

fn decode_base64_flexible(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| "原始内容非有效 UTF-8，无法按 Base64 解码".to_owned())?
        .trim();
    if text.is_empty() {
        return Err("Base64 输入为空".into());
    }
    let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    STANDARD
        .decode(&compact)
        .or_else(|_| STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| URL_SAFE.decode(&compact))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&compact))
        .map_err(|e| format!("Base64 解码失败：{e}"))
}

/// Auto 模式下谨慎探测 Base64：仅当输入符合 Base64 形态且解码结果明显有意义（Gzip 或 JSON 对象/数组）
/// 或包含显式 Base64 特征（`=` 填充 / `+` / `/` 且解码为可打印文本）时触发，避免误伤普通英文单词。
fn try_auto_base64(bytes: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(bytes).ok()?.trim();
    if text.len() < 8 || text.contains(char::is_whitespace) {
        return None;
    }
    if !text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'='))
    {
        return None;
    }
    let decoded = decode_base64_flexible(text.as_bytes()).ok()?;
    if decoded.is_empty() {
        return None;
    }
    if is_gzip_magic(&decoded) || try_pretty_json_object_or_array(&decoded).is_some() {
        return Some(decoded);
    }
    let has_b64_marker = text.ends_with('=') || text.contains('+') || text.contains('/');
    if has_b64_marker
        && let Ok(s) = std::str::from_utf8(&decoded)
        && s.len() >= 4
        && s.chars().all(|c| !c.is_control() || c.is_whitespace())
    {
        return Some(decoded);
    }
    None
}

fn format_final_bytes(
    raw_len: usize,
    bytes: &[u8],
    steps: Vec<DecodeStep>,
    warning: Option<String>,
    force_binary: bool,
) -> DecodedRedisValue {
    if !force_binary
        && let Ok(s) = std::str::from_utf8(bytes)
        && !s.bytes().any(|b| b == 0)
    {
        return DecodedRedisValue {
            raw_len,
            text: s.to_owned(),
            json_value: None,
            is_binary: false,
            steps,
            warning,
        };
    }
    DecodedRedisValue {
        raw_len,
        text: bytes_to_hex_preview(bytes, 4096),
        json_value: None,
        is_binary: true,
        steps,
        warning,
    }
}

fn bytes_to_hex_preview(bytes: &[u8], max_bytes: usize) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let show = bytes.len().min(max_bytes);
    let mut out = String::with_capacity(2 + show * 2 + 24);
    out.push_str("0x");
    for &b in &bytes[..show] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    if bytes.len() > max_bytes {
        out.push_str(&format!("... (+{} bytes)", bytes.len() - max_bytes));
    }
    out
}

/// Redis `GET` 读取请求（自动按 `TYPE` 分派支持 6 大类型并解码）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedisGetRequest {
    /// 目标 Key 名称。
    pub key: String,
    /// 值解码模式（默认 [`ValueDecodeMode::Auto`]）。
    #[serde(default)]
    pub decode_mode: ValueDecodeMode,
    /// 对 hash/list/set/zset/stream 类型的最大拉取元素数（默认 200，硬上限 2000）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_items: Option<usize>,
    /// 操作超时。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<Duration>,
}

impl RedisGetRequest {
    /// 以自动解码与默认上限构造 Key 读取请求。
    pub fn new(key: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            decode_mode: ValueDecodeMode::Auto,
            max_items: None,
            timeout: None,
        }
    }
}

/// Hash 或 Stream 中的单个字段键值对。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RedisFieldEntry {
    /// 字段名。
    pub field: String,
    /// 解码后的字段值。
    pub value: DecodedRedisValue,
}

/// ZSet 中的单个成员与分数。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RedisZSetMember {
    /// 解码后的成员值。
    pub member: DecodedRedisValue,
    /// 分数。
    pub score: f64,
}

/// Stream 中的单条消息记录。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RedisStreamEntry {
    /// Stream 消息 ID（如 `"1700000000000-0"`）。
    pub id: String,
    /// 字段列表。
    pub fields: Vec<RedisFieldEntry>,
}

/// 按 Redis 数据类型区分的结构化读取载荷。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RedisKeyPayload {
    /// Key 不存在。
    None,
    /// String 值。
    String {
        /// 解码后的值。
        value: DecodedRedisValue,
    },
    /// Hash 字段列表。
    Hash {
        /// 字段列表。
        fields: Vec<RedisFieldEntry>,
        /// 哈希总字段数。
        total_len: u64,
        /// 是否因 `max_items` 截断。
        truncated: bool,
    },
    /// List 元素列表。
    List {
        /// 元素列表。
        items: Vec<DecodedRedisValue>,
        /// 列表总长度。
        total_len: u64,
        /// 是否因 `max_items` 截断。
        truncated: bool,
    },
    /// Set 成员列表。
    Set {
        /// 成员列表。
        members: Vec<DecodedRedisValue>,
        /// 集合总基数。
        total_len: u64,
        /// 是否因 `max_items` 截断。
        truncated: bool,
    },
    /// ZSet 有序集合成员列表。
    ZSet {
        /// 成员与分数列表。
        members: Vec<RedisZSetMember>,
        /// 有序集合总基数。
        total_len: u64,
        /// 是否因 `max_items` 截断。
        truncated: bool,
    },
    /// Stream 消息列表。
    Stream {
        /// 消息条目列表。
        entries: Vec<RedisStreamEntry>,
        /// 流总条目数。
        total_len: u64,
        /// 是否因 `max_items` 截断。
        truncated: bool,
    },
    /// 未知或模块类型。
    Unsupported {
        /// 服务端返回的原始类型名。
        raw_type: String,
    },
}

/// `redis_get` 返回结果。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RedisGetResult {
    /// 目标 Key 名称。
    pub key: String,
    /// 检测到的 Key 类型。
    pub key_type: RedisKeyType,
    /// 剩余生存时间（秒）：`-1` 表示永不过期，`-2` 表示 Key 不存在。
    pub ttl_secs: i64,
    /// 按类型解析与解码后的载荷。
    pub payload: RedisKeyPayload,
    /// 端到端耗时（毫秒）。
    pub duration_ms: u64,
}

/// `redis_command` 返回结果。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RedisCommandResult {
    /// 主命令名（大写规范形式）。
    pub command: String,
    /// 转为 JSON 的结构化返回值。
    pub value: Value,
    /// 端到端耗时（毫秒）。
    pub duration_ms: u64,
}

/// `redis_diagnostics` 诊断请求参数（慢查日志 + 有界抽样大 Key 诊断）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedisDiagnosticsRequest {
    /// `SLOWLOG GET` 拉取条数（默认 20，硬上限 128）。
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
    /// 返回的 Top N 大 Key 数量（默认 20）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_n: Option<usize>,
    /// 可选最小内存字节阈值过滤。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_memory_bytes: Option<u64>,
    /// 整次诊断超时（默认 15 秒）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<Duration>,
}

impl Default for RedisDiagnosticsRequest {
    fn default() -> Self {
        Self {
            slowlog_count: Some(20),
            key_pattern: None,
            max_sample_keys: Some(500),
            scan_count: Some(100),
            top_n: Some(20),
            min_memory_bytes: None,
            timeout: None,
        }
    }
}

/// Redis `SLOWLOG GET` 单条慢查询记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlowlogEntry {
    /// 慢查自增 ID。
    pub id: i64,
    /// 记录时间（Unix 秒）。
    pub timestamp_unix: i64,
    /// 执行耗时（微秒）。
    pub duration_us: u64,
    /// 命令与参数列表。
    pub command_args: Vec<String>,
    /// 客户端地址（Redis 4+ 提供）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_addr: Option<String>,
    /// 客户端名称（Redis 4+ 提供）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
}

/// 大 Key 抽样诊断单条结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BigKeyEntry {
    /// Key 名称。
    pub key: String,
    /// 数据类型。
    pub key_type: RedisKeyType,
    /// 估算内存占用字节（`MEMORY USAGE`，若服务端不支持或 ACL 受限则为 `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
    /// 逻辑长度（字节数或元素个数：`STRLEN`/`HLEN`/`LLEN`/`SCARD`/`ZCARD`/`XLEN`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<u64>,
    /// 剩余 TTL（秒）。
    pub ttl_secs: i64,
}

/// `redis_diagnostics` 综合诊断结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedisDiagnosticsResult {
    /// 慢查询日志条目列表。
    pub slowlog: Vec<SlowlogEntry>,
    /// 若 `SLOWLOG` 受限或失败时的降级提示（不阻断大 Key 诊断）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slowlog_warning: Option<String>,
    /// 本次大 Key 抽样实际扫描的 Key 数量。
    pub sampled_keys: usize,
    /// `SCAN` 是否已覆盖完整键空间。
    pub scan_completed: bool,
    /// 按内存占用（回退逻辑长度）降序排列的 Top N 大 Key。
    pub big_keys: Vec<BigKeyEntry>,
    /// 端到端耗时（毫秒）。
    pub duration_ms: u64,
}

/// 类型擦除的 Redis 连接管理器（不向 `opskeel-caps` 暴露任何 `Vault<S>` 泛型依赖或明文凭据）。
pub struct RedisConnectionManager {
    vault: Arc<dyn VaultBridge>,
    config: RedisPoolConfig,
}

impl fmt::Debug for RedisConnectionManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisConnectionManager")
            .field("config", &self.config)
            .finish()
    }
}

impl RedisConnectionManager {
    /// 使用默认配置创建 Redis 连接管理器。
    pub fn new<S: SecretStore + 'static>(vault: Arc<Vault<S>>) -> Self {
        Self::with_config(vault, RedisPoolConfig::default())
    }

    /// 使用自定义配置创建 Redis 连接管理器。
    pub fn with_config<S: SecretStore + 'static>(
        vault: Arc<Vault<S>>,
        config: RedisPoolConfig,
    ) -> Self {
        Self { vault, config }
    }

    /// 获取当前配置。
    pub fn config(&self) -> &RedisPoolConfig {
        &self.config
    }

    /// 列出 Vault 中全部连接摘要（绝不含凭据）。
    pub async fn list_connections(&self) -> Result<Vec<ConnectionSummary>, ConnError> {
        Ok(self.vault.list_summaries().await?)
    }

    /// 仅列出 Redis 连接的安全摘要。
    pub async fn list_redis_connections(&self) -> Result<Vec<ConnectionSummary>, ConnError> {
        let all = self.vault.list_summaries().await?;
        Ok(all
            .into_iter()
            .filter(|s| s.kind == ConnectionKind::Redis)
            .collect())
    }

    /// 获取单个连接的安全摘要。
    pub async fn get_connection_summary(
        &self,
        conn_ref: ConnectionRef,
    ) -> Result<ConnectionSummary, ConnError> {
        Ok(self.vault.get_summary(conn_ref).await?)
    }

    /// 强制分批有界 `SCAN` 扫描匹配 Key（绝不发出 `KEYS`）。
    pub async fn redis_scan(
        &self,
        conn_ref: ConnectionRef,
        request: &RedisScanRequest,
    ) -> Result<RedisScanResult, ConnError> {
        self.redis_scan_inner(conn_ref, None, request).await
    }

    /// 经由 SSH 隧道端点执行 `redis_scan`。
    pub async fn redis_scan_over_endpoint(
        &self,
        conn_ref: ConnectionRef,
        endpoint: &DbEndpointOverride,
        request: &RedisScanRequest,
    ) -> Result<RedisScanResult, ConnError> {
        self.redis_scan_inner(conn_ref, Some(endpoint), request)
            .await
    }

    async fn redis_scan_inner(
        &self,
        conn_ref: ConnectionRef,
        endpoint_override: Option<&DbEndpointOverride>,
        request: &RedisScanRequest,
    ) -> Result<RedisScanResult, ConnError> {
        let timeout = resolve_redis_timeout(request.timeout, self.config.default_command_timeout)?;
        let scan_count = match request.count {
            Some(0) => {
                return Err(ConnError::InvalidInput {
                    detail: "SCAN count 必须大于 0".into(),
                });
            }
            Some(n) => n.min(HARD_MAX_REDIS_SCAN_COUNT),
            None => self
                .config
                .default_scan_count
                .clamp(1, HARD_MAX_REDIS_SCAN_COUNT),
        };
        let max_keys = match request.max_keys {
            Some(0) => {
                return Err(ConnError::InvalidInput {
                    detail: "max_keys 必须大于 0".into(),
                });
            }
            Some(n) => n.min(HARD_MAX_REDIS_SCAN_KEYS),
            None => self
                .config
                .default_scan_max_keys
                .clamp(1, HARD_MAX_REDIS_SCAN_KEYS),
        };
        let max_iterations = match request.max_iterations {
            Some(0) => {
                return Err(ConnError::InvalidInput {
                    detail: "max_iterations 必须大于 0".into(),
                });
            }
            Some(n) => n.min(HARD_MAX_REDIS_SCAN_ITERATIONS),
            None => 50,
        };

        let started = Instant::now();
        let deadline = started + timeout;
        let mut conn = self
            .connect_multiplexed(conn_ref, endpoint_override, timeout)
            .await?;

        let mut cursor = request.cursor;
        let mut keys: Vec<String> = Vec::new();
        let mut iterations = 0usize;
        let mut truncated = false;

        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ConnError::Timeout {
                    operation: "redis_scan",
                    timeout_ms: duration_to_ms(timeout),
                });
            }

            let mut cmd = redis::cmd("SCAN");
            cmd.arg(cursor);
            if let Some(pat) = request.pattern.as_deref().filter(|p| !p.is_empty()) {
                cmd.arg("MATCH").arg(pat);
            }
            cmd.arg("COUNT").arg(scan_count);

            let (next_cursor, batch): (u64, Vec<String>) =
                exec_redis_typed(&mut conn, &mut cmd, "redis_scan", timeout, remaining).await?;
            iterations += 1;
            cursor = next_cursor;

            for k in batch {
                if keys.len() >= max_keys {
                    truncated = true;
                    break;
                }
                keys.push(k);
            }

            if cursor == 0 {
                break;
            }
            if keys.len() >= max_keys || iterations >= max_iterations {
                truncated = true;
                break;
            }
        }

        Ok(RedisScanResult {
            keys,
            next_cursor: cursor,
            finished: cursor == 0,
            truncated,
            iterations,
            duration_ms: duration_to_ms(started.elapsed()),
        })
    }

    /// 按类型安全读取单个 Redis Key（支持 string/hash/list/set/zset/stream）并自动/按需解码值。
    pub async fn redis_get(
        &self,
        conn_ref: ConnectionRef,
        request: &RedisGetRequest,
    ) -> Result<RedisGetResult, ConnError> {
        self.redis_get_inner(conn_ref, None, request).await
    }

    /// 经由 SSH 隧道端点执行 `redis_get`。
    pub async fn redis_get_over_endpoint(
        &self,
        conn_ref: ConnectionRef,
        endpoint: &DbEndpointOverride,
        request: &RedisGetRequest,
    ) -> Result<RedisGetResult, ConnError> {
        self.redis_get_inner(conn_ref, Some(endpoint), request)
            .await
    }

    async fn redis_get_inner(
        &self,
        conn_ref: ConnectionRef,
        endpoint_override: Option<&DbEndpointOverride>,
        request: &RedisGetRequest,
    ) -> Result<RedisGetResult, ConnError> {
        if request.key.is_empty() {
            return Err(ConnError::InvalidInput {
                detail: "Redis key 不能为空".into(),
            });
        }
        let timeout = resolve_redis_timeout(request.timeout, self.config.default_command_timeout)?;
        let max_items = match request.max_items {
            Some(0) => {
                return Err(ConnError::InvalidInput {
                    detail: "max_items 必须大于 0".into(),
                });
            }
            Some(n) => n.min(HARD_MAX_REDIS_COLLECTION_ITEMS),
            None => self
                .config
                .default_collection_items
                .clamp(1, HARD_MAX_REDIS_COLLECTION_ITEMS),
        };

        let started = Instant::now();
        let deadline = started + timeout;
        let mut conn = self
            .connect_multiplexed(conn_ref, endpoint_override, timeout)
            .await?;

        let rem = remaining_or_timeout(deadline, "redis_get", timeout)?;
        let mut type_cmd = redis::cmd("TYPE");
        type_cmd.arg(&request.key);
        let raw_type: String =
            exec_redis_typed(&mut conn, &mut type_cmd, "redis_get", timeout, rem).await?;
        let key_type = RedisKeyType::parse(&raw_type);

        let rem = remaining_or_timeout(deadline, "redis_get", timeout)?;
        let mut ttl_cmd = redis::cmd("TTL");
        ttl_cmd.arg(&request.key);
        let ttl_secs: i64 =
            exec_redis_typed(&mut conn, &mut ttl_cmd, "redis_get", timeout, rem).await?;

        let mode = request.decode_mode;
        let payload = match key_type {
            RedisKeyType::None => RedisKeyPayload::None,
            RedisKeyType::String => {
                let rem = remaining_or_timeout(deadline, "redis_get", timeout)?;
                let mut cmd = redis::cmd("GET");
                cmd.arg(&request.key);
                let raw: Option<Vec<u8>> =
                    exec_redis_typed(&mut conn, &mut cmd, "redis_get", timeout, rem).await?;
                match raw {
                    Some(bytes) => RedisKeyPayload::String {
                        value: decode_value(&bytes, mode),
                    },
                    None => RedisKeyPayload::None,
                }
            }
            RedisKeyType::Hash => {
                let rem = remaining_or_timeout(deadline, "redis_get", timeout)?;
                let mut len_cmd = redis::cmd("HLEN");
                len_cmd.arg(&request.key);
                let total_len: u64 =
                    exec_redis_typed(&mut conn, &mut len_cmd, "redis_get", timeout, rem).await?;

                let mut fields = Vec::new();
                let mut cursor = 0u64;
                let mut truncated = false;
                let mut iters = 0usize;
                loop {
                    let rem = remaining_or_timeout(deadline, "redis_get", timeout)?;
                    let mut scan_cmd = redis::cmd("HSCAN");
                    scan_cmd
                        .arg(&request.key)
                        .arg(cursor)
                        .arg("COUNT")
                        .arg(max_items.min(200));
                    let (next_cur, flat): (u64, Vec<Vec<u8>>) =
                        exec_redis_typed(&mut conn, &mut scan_cmd, "redis_get", timeout, rem)
                            .await?;
                    cursor = next_cur;
                    iters += 1;
                    for pair in flat.as_chunks::<2>().0 {
                        if fields.len() >= max_items {
                            truncated = true;
                            break;
                        }
                        fields.push(RedisFieldEntry {
                            field: String::from_utf8_lossy(&pair[0]).into_owned(),
                            value: decode_value(&pair[1], mode),
                        });
                    }
                    if cursor == 0 {
                        break;
                    }
                    if fields.len() >= max_items || iters >= 50 {
                        truncated = true;
                        break;
                    }
                }
                RedisKeyPayload::Hash {
                    fields,
                    total_len,
                    truncated: truncated || (total_len as usize) > max_items,
                }
            }
            RedisKeyType::List => {
                let rem = remaining_or_timeout(deadline, "redis_get", timeout)?;
                let mut len_cmd = redis::cmd("LLEN");
                len_cmd.arg(&request.key);
                let total_len: u64 =
                    exec_redis_typed(&mut conn, &mut len_cmd, "redis_get", timeout, rem).await?;

                let rem = remaining_or_timeout(deadline, "redis_get", timeout)?;
                let end_idx = i64::try_from(max_items.saturating_sub(1)).unwrap_or(0);
                let mut range_cmd = redis::cmd("LRANGE");
                range_cmd.arg(&request.key).arg(0_i64).arg(end_idx);
                let raw_items: Vec<Vec<u8>> =
                    exec_redis_typed(&mut conn, &mut range_cmd, "redis_get", timeout, rem).await?;
                let items = raw_items.iter().map(|b| decode_value(b, mode)).collect();
                RedisKeyPayload::List {
                    items,
                    total_len,
                    truncated: total_len > max_items as u64,
                }
            }
            RedisKeyType::Set => {
                let rem = remaining_or_timeout(deadline, "redis_get", timeout)?;
                let mut len_cmd = redis::cmd("SCARD");
                len_cmd.arg(&request.key);
                let total_len: u64 =
                    exec_redis_typed(&mut conn, &mut len_cmd, "redis_get", timeout, rem).await?;

                let mut members = Vec::new();
                let mut cursor = 0u64;
                let mut truncated = false;
                let mut iters = 0usize;
                loop {
                    let rem = remaining_or_timeout(deadline, "redis_get", timeout)?;
                    let mut scan_cmd = redis::cmd("SSCAN");
                    scan_cmd
                        .arg(&request.key)
                        .arg(cursor)
                        .arg("COUNT")
                        .arg(max_items.min(200));
                    let (next_cur, batch): (u64, Vec<Vec<u8>>) =
                        exec_redis_typed(&mut conn, &mut scan_cmd, "redis_get", timeout, rem)
                            .await?;
                    cursor = next_cur;
                    iters += 1;
                    for raw_m in batch {
                        if members.len() >= max_items {
                            truncated = true;
                            break;
                        }
                        members.push(decode_value(&raw_m, mode));
                    }
                    if cursor == 0 {
                        break;
                    }
                    if members.len() >= max_items || iters >= 50 {
                        truncated = true;
                        break;
                    }
                }
                RedisKeyPayload::Set {
                    members,
                    total_len,
                    truncated: truncated || total_len > max_items as u64,
                }
            }
            RedisKeyType::ZSet => {
                let rem = remaining_or_timeout(deadline, "redis_get", timeout)?;
                let mut len_cmd = redis::cmd("ZCARD");
                len_cmd.arg(&request.key);
                let total_len: u64 =
                    exec_redis_typed(&mut conn, &mut len_cmd, "redis_get", timeout, rem).await?;

                let rem = remaining_or_timeout(deadline, "redis_get", timeout)?;
                let end_idx = i64::try_from(max_items.saturating_sub(1)).unwrap_or(0);
                let mut range_cmd = redis::cmd("ZRANGE");
                range_cmd
                    .arg(&request.key)
                    .arg(0_i64)
                    .arg(end_idx)
                    .arg("WITHSCORES");
                let raw_pairs: Vec<(Vec<u8>, f64)> =
                    exec_redis_typed(&mut conn, &mut range_cmd, "redis_get", timeout, rem).await?;
                let members = raw_pairs
                    .into_iter()
                    .map(|(m, score)| RedisZSetMember {
                        member: decode_value(&m, mode),
                        score,
                    })
                    .collect();
                RedisKeyPayload::ZSet {
                    members,
                    total_len,
                    truncated: total_len > max_items as u64,
                }
            }
            RedisKeyType::Stream => {
                let rem = remaining_or_timeout(deadline, "redis_get", timeout)?;
                let mut len_cmd = redis::cmd("XLEN");
                len_cmd.arg(&request.key);
                let total_len: u64 =
                    exec_redis_typed(&mut conn, &mut len_cmd, "redis_get", timeout, rem).await?;

                let rem = remaining_or_timeout(deadline, "redis_get", timeout)?;
                let mut range_cmd = redis::cmd("XRANGE");
                range_cmd
                    .arg(&request.key)
                    .arg("-")
                    .arg("+")
                    .arg("COUNT")
                    .arg(max_items);
                let raw_val: RedisValue =
                    exec_redis_typed(&mut conn, &mut range_cmd, "redis_get", timeout, rem).await?;
                let entries = parse_stream_entries(&raw_val, mode);
                RedisKeyPayload::Stream {
                    entries,
                    total_len,
                    truncated: total_len > max_items as u64,
                }
            }
            RedisKeyType::Other => RedisKeyPayload::Unsupported { raw_type },
        };

        Ok(RedisGetResult {
            key: request.key.clone(),
            key_type,
            ttl_secs,
            payload,
            duration_ms: duration_to_ms(started.elapsed()),
        })
    }

    /// 执行受控 Redis 命令并返回转为 JSON 的结构化结果（错误全面清洗防凭据泄露）。
    pub async fn redis_command(
        &self,
        conn_ref: ConnectionRef,
        args: &[String],
        timeout: Option<Duration>,
    ) -> Result<RedisCommandResult, ConnError> {
        self.redis_command_inner(conn_ref, None, args, timeout)
            .await
    }

    /// 经由 SSH 隧道端点执行 `redis_command`。
    pub async fn redis_command_over_endpoint(
        &self,
        conn_ref: ConnectionRef,
        endpoint: &DbEndpointOverride,
        args: &[String],
        timeout: Option<Duration>,
    ) -> Result<RedisCommandResult, ConnError> {
        self.redis_command_inner(conn_ref, Some(endpoint), args, timeout)
            .await
    }

    async fn redis_command_inner(
        &self,
        conn_ref: ConnectionRef,
        endpoint_override: Option<&DbEndpointOverride>,
        args: &[String],
        timeout: Option<Duration>,
    ) -> Result<RedisCommandResult, ConnError> {
        let Some(cmd_name) = args.first().map(|s| s.trim()).filter(|s| !s.is_empty()) else {
            return Err(ConnError::InvalidInput {
                detail: "Redis 命令不能为空".into(),
            });
        };
        let effective_timeout =
            resolve_redis_timeout(timeout, self.config.default_command_timeout)?;
        let started = Instant::now();
        let deadline = started + effective_timeout;

        let mut conn = self
            .connect_multiplexed(conn_ref, endpoint_override, effective_timeout)
            .await?;

        let rem = remaining_or_timeout(deadline, "redis_command", effective_timeout)?;
        let mut cmd = redis::cmd(cmd_name);
        for arg in &args[1..] {
            cmd.arg(arg.as_str());
        }
        let raw_val: RedisValue =
            exec_redis_typed(&mut conn, &mut cmd, "redis_command", effective_timeout, rem).await?;

        Ok(RedisCommandResult {
            command: cmd_name.to_ascii_uppercase(),
            value: redis_value_to_json(&raw_val),
            duration_ms: duration_to_ms(started.elapsed()),
        })
    }

    /// 执行只读诊断：`SLOWLOG GET` 慢查日志与有界 `SCAN` + `MEMORY USAGE`/长度的大 Key 抽样诊断。
    pub async fn redis_diagnostics(
        &self,
        conn_ref: ConnectionRef,
        request: &RedisDiagnosticsRequest,
    ) -> Result<RedisDiagnosticsResult, ConnError> {
        self.redis_diagnostics_inner(conn_ref, None, request).await
    }

    /// 经由 SSH 隧道端点执行 `redis_diagnostics`。
    pub async fn redis_diagnostics_over_endpoint(
        &self,
        conn_ref: ConnectionRef,
        endpoint: &DbEndpointOverride,
        request: &RedisDiagnosticsRequest,
    ) -> Result<RedisDiagnosticsResult, ConnError> {
        self.redis_diagnostics_inner(conn_ref, Some(endpoint), request)
            .await
    }

    async fn redis_diagnostics_inner(
        &self,
        conn_ref: ConnectionRef,
        endpoint_override: Option<&DbEndpointOverride>,
        request: &RedisDiagnosticsRequest,
    ) -> Result<RedisDiagnosticsResult, ConnError> {
        let timeout = resolve_redis_timeout(request.timeout, self.config.default_command_timeout)?;
        let slowlog_count = request
            .slowlog_count
            .unwrap_or(20)
            .min(HARD_MAX_SLOWLOG_ENTRIES);
        let max_sample_keys = request
            .max_sample_keys
            .unwrap_or(500)
            .clamp(1, HARD_MAX_DIAG_SAMPLE_KEYS);
        let scan_count = request
            .scan_count
            .unwrap_or(self.config.default_scan_count)
            .clamp(1, HARD_MAX_REDIS_SCAN_COUNT);
        let top_n = request.top_n.unwrap_or(20).clamp(1, 200);

        let started = Instant::now();
        let deadline = started + timeout;
        let mut conn = self
            .connect_multiplexed(conn_ref, endpoint_override, timeout)
            .await?;

        // 1. SLOWLOG GET（若 ACL 受限则降级记入 warning，继续执行大 Key 诊断）。
        let (slowlog, slowlog_warning) = if slowlog_count == 0 {
            (Vec::new(), None)
        } else {
            let rem = remaining_or_timeout(deadline, "redis_diagnostics", timeout)?;
            let mut slow_cmd = redis::cmd("SLOWLOG");
            slow_cmd.arg("GET").arg(slowlog_count);
            match exec_redis_typed::<RedisValue>(
                &mut conn,
                &mut slow_cmd,
                "redis_diagnostics",
                timeout,
                rem,
            )
            .await
            {
                Ok(val) => (parse_slowlog_entries(&val), None),
                Err(ConnError::Timeout { .. }) => {
                    return Err(ConnError::Timeout {
                        operation: "redis_diagnostics",
                        timeout_ms: duration_to_ms(timeout),
                    });
                }
                Err(err) => (Vec::new(), Some(format!("SLOWLOG 获取受限或失败：{err}"))),
            }
        };

        // 2. 有界 SCAN 采样键列表。
        let mut sampled_names: Vec<String> = Vec::new();
        let mut cursor = 0u64;
        let mut iters = 0usize;
        loop {
            let rem = remaining_or_timeout(deadline, "redis_diagnostics", timeout)?;
            let mut scan_cmd = redis::cmd("SCAN");
            scan_cmd.arg(cursor);
            if let Some(pat) = request.key_pattern.as_deref().filter(|p| !p.is_empty()) {
                scan_cmd.arg("MATCH").arg(pat);
            }
            scan_cmd.arg("COUNT").arg(scan_count);
            let (next_cur, batch): (u64, Vec<String>) =
                exec_redis_typed(&mut conn, &mut scan_cmd, "redis_diagnostics", timeout, rem)
                    .await?;
            cursor = next_cur;
            iters += 1;
            for k in batch {
                if sampled_names.len() >= max_sample_keys {
                    break;
                }
                sampled_names.push(k);
            }
            if cursor == 0
                || sampled_names.len() >= max_sample_keys
                || iters >= HARD_MAX_REDIS_SCAN_ITERATIONS
            {
                break;
            }
        }

        let scan_completed = cursor == 0;
        let sampled_keys = sampled_names.len();

        // 3. 逐 Key 探测 TYPE / MEMORY USAGE / 长度 / TTL。
        let mut big_keys: Vec<BigKeyEntry> = Vec::new();
        for key in sampled_names {
            let rem = remaining_or_timeout(deadline, "redis_diagnostics", timeout)?;
            let mut type_cmd = redis::cmd("TYPE");
            type_cmd.arg(&key);
            let raw_type: String =
                match exec_redis_typed(&mut conn, &mut type_cmd, "redis_diagnostics", timeout, rem)
                    .await
                {
                    Ok(t) => t,
                    Err(ConnError::Timeout { .. }) => {
                        return Err(ConnError::Timeout {
                            operation: "redis_diagnostics",
                            timeout_ms: duration_to_ms(timeout),
                        });
                    }
                    Err(_) => continue,
                };
            let key_type = RedisKeyType::parse(&raw_type);
            if key_type == RedisKeyType::None {
                continue;
            }

            let rem = remaining_or_timeout(deadline, "redis_diagnostics", timeout)?;
            let mut mem_cmd = redis::cmd("MEMORY");
            mem_cmd.arg("USAGE").arg(&key).arg("SAMPLES").arg(5_u32);
            let memory_bytes: Option<u64> = exec_redis_typed::<Option<u64>>(
                &mut conn,
                &mut mem_cmd,
                "redis_diagnostics",
                timeout,
                rem,
            )
            .await
            .ok()
            .flatten();

            let length: Option<u64> = if let Some(len_op) = length_command_for_type(key_type) {
                let rem = remaining_or_timeout(deadline, "redis_diagnostics", timeout)?;
                let mut len_cmd = redis::cmd(len_op);
                len_cmd.arg(&key);
                exec_redis_typed::<u64>(&mut conn, &mut len_cmd, "redis_diagnostics", timeout, rem)
                    .await
                    .ok()
            } else {
                None
            };

            let rem = remaining_or_timeout(deadline, "redis_diagnostics", timeout)?;
            let mut ttl_cmd = redis::cmd("TTL");
            ttl_cmd.arg(&key);
            let ttl_secs: i64 =
                exec_redis_typed(&mut conn, &mut ttl_cmd, "redis_diagnostics", timeout, rem)
                    .await
                    .unwrap_or(-1);

            if let Some(min_mem) = request.min_memory_bytes
                && memory_bytes.unwrap_or(0) < min_mem
            {
                continue;
            }

            big_keys.push(BigKeyEntry {
                key,
                key_type,
                memory_bytes,
                length,
                ttl_secs,
            });
        }

        big_keys.sort_by(|a, b| {
            b.memory_bytes
                .unwrap_or(0)
                .cmp(&a.memory_bytes.unwrap_or(0))
                .then_with(|| b.length.unwrap_or(0).cmp(&a.length.unwrap_or(0)))
                .then_with(|| a.key.cmp(&b.key))
        });
        big_keys.truncate(top_n);

        Ok(RedisDiagnosticsResult {
            slowlog,
            slowlog_warning,
            sampled_keys,
            scan_completed,
            big_keys,
            duration_ms: duration_to_ms(started.elapsed()),
        })
    }

    /// 从 Vault 瞬时解析凭据、结构化构造 [`ConnectionInfo`] 并建立异步连接，随后立即丢弃明文凭据。
    async fn connect_multiplexed(
        &self,
        conn_ref: ConnectionRef,
        endpoint_override: Option<&DbEndpointOverride>,
        op_timeout: Duration,
    ) -> Result<redis::aio::MultiplexedConnection, ConnError> {
        let resolved = self.vault.resolve_for_connect(conn_ref).await?;
        if resolved.record.kind != ConnectionKind::Redis {
            let kind = resolved.record.kind;
            let id = resolved.record.id;
            drop(resolved);
            return Err(ConnError::UnsupportedKind {
                connection_id: id,
                kind,
                expected: "redis",
            });
        }

        let connect_timeout = self.config.connect_timeout.min(op_timeout);
        let secrets = collect_secret_slices(&resolved);
        let info = match build_redis_connection_info(&resolved, endpoint_override) {
            Ok(i) => i,
            Err(err) => {
                drop(secrets);
                drop(resolved);
                return Err(err);
            }
        };

        let client = match Client::open(info) {
            Ok(c) => c,
            Err(err) => {
                let mapped = map_redis_error("connect", connect_timeout, &err, &secrets);
                drop(secrets);
                drop(resolved);
                return Err(mapped);
            }
        };

        let aio_cfg = AsyncConnectionConfig::new()
            .set_connection_timeout(Some(connect_timeout))
            .set_response_timeout(Some(op_timeout));

        let outcome = match tokio::time::timeout(
            connect_timeout,
            client.get_multiplexed_async_connection_with_config(&aio_cfg),
        )
        .await
        {
            Ok(Ok(conn)) => Ok(conn),
            Ok(Err(err)) => Err(map_redis_error("connect", connect_timeout, &err, &secrets)),
            Err(_) => Err(ConnError::Timeout {
                operation: "connect",
                timeout_ms: duration_to_ms(connect_timeout),
            }),
        };

        // 显式立即释放全部明文凭据切片与 SecretString。
        drop(secrets);
        drop(resolved);
        outcome
    }
}

/// 以结构化字段组装 [`ConnectionInfo`]（绝不拼装含密码的 `redis://user:pass@host` URL）。
pub(crate) fn build_redis_connection_info(
    resolved: &ResolvedConnection,
    endpoint_override: Option<&DbEndpointOverride>,
) -> Result<ConnectionInfo, ConnError> {
    let (host, port) = match endpoint_override {
        Some(ov) => (ov.host.clone(), ov.port),
        None => {
            let h = resolved
                .record
                .host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ConnError::InvalidConfig {
                    detail: "Redis 连接缺少 host".into(),
                })?;
            (h.to_owned(), resolved.record.port.unwrap_or(6379))
        }
    };

    let db: i64 = match resolved
        .record
        .database
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let parsed = raw.parse::<i64>().map_err(|_| ConnError::InvalidConfig {
                detail: format!("Redis 库编号 '{raw}' 不是合法的非负整数"),
            })?;
            if parsed < 0 {
                return Err(ConnError::InvalidConfig {
                    detail: format!("Redis 库编号必须 ≥ 0，实际为 {parsed}"),
                });
            }
            parsed
        }
        None => 0,
    };

    let mut redis_settings = RedisConnectionInfo::default()
        .set_db(db)
        .set_skip_set_lib_name();

    if let Some(user) = resolved
        .record
        .username
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        redis_settings = redis_settings.set_username(user);
    }
    if let Some(pwd) = resolved.password.as_ref()
        && !pwd.is_empty()
    {
        redis_settings = redis_settings.set_password(pwd.expose_secret());
    }

    let addr = ConnectionAddr::Tcp(host, port);
    let info = redis::IntoConnectionInfo::into_connection_info(addr)
        .map_err(|e| ConnError::InvalidConfig {
            detail: sanitize_message(&e.to_string(), &[]),
        })?
        .set_redis_settings(redis_settings);

    Ok(info)
}

async fn exec_redis_typed<T: redis::FromRedisValue>(
    conn: &mut redis::aio::MultiplexedConnection,
    cmd: &mut redis::Cmd,
    operation: &'static str,
    total_timeout: Duration,
    remaining: Duration,
) -> Result<T, ConnError> {
    match tokio::time::timeout(remaining, cmd.query_async::<T>(conn)).await {
        Ok(Ok(val)) => Ok(val),
        Ok(Err(err)) => Err(map_redis_error(operation, total_timeout, &err, &[])),
        Err(_) => Err(ConnError::Timeout {
            operation,
            timeout_ms: duration_to_ms(total_timeout),
        }),
    }
}

/// 将 `redis::RedisError` 安全清洗并映射为 [`ConnError`]（绝不泄露明文密码或带口令 DSN）。
pub(crate) fn map_redis_error(
    operation: &'static str,
    timeout: Duration,
    err: &RedisError,
    secrets: &[&str],
) -> ConnError {
    if err.is_timeout() {
        return ConnError::Timeout {
            operation,
            timeout_ms: duration_to_ms(timeout),
        };
    }

    let raw = err.to_string();
    let lower = raw.to_ascii_lowercase();
    let is_auth = matches!(err.kind(), ErrorKind::AuthenticationFailed)
        || lower.contains("noauth")
        || lower.contains("wrongpass")
        || lower.contains("invalid password")
        || lower.contains("invalid username-password")
        || lower.contains("err auth")
        || lower.contains("noperm");

    if is_auth {
        return ConnError::RedisAuthFailed {
            detail: "Redis 认证或权限校验未通过（凭据细节已隐藏）".into(),
        };
    }

    let cleaned = sanitize_message(&raw, secrets);
    if operation == "connect"
        || err.is_io_error()
        || err.is_connection_refusal()
        || err.is_connection_dropped()
    {
        ConnError::RedisConnectFailed { detail: cleaned }
    } else {
        ConnError::RedisCommandFailed { detail: cleaned }
    }
}

fn resolve_redis_timeout(
    timeout: Option<Duration>,
    default: Duration,
) -> Result<Duration, ConnError> {
    let dur = timeout.unwrap_or(default);
    if dur.is_zero() {
        return Err(ConnError::InvalidInput {
            detail: "timeout 必须大于 0".into(),
        });
    }
    Ok(dur)
}

fn remaining_or_timeout(
    deadline: Instant,
    operation: &'static str,
    total_timeout: Duration,
) -> Result<Duration, ConnError> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(ConnError::Timeout {
            operation,
            timeout_ms: duration_to_ms(total_timeout),
        });
    }
    Ok(rem)
}

fn length_command_for_type(key_type: RedisKeyType) -> Option<&'static str> {
    match key_type {
        RedisKeyType::String => Some("STRLEN"),
        RedisKeyType::Hash => Some("HLEN"),
        RedisKeyType::List => Some("LLEN"),
        RedisKeyType::Set => Some("SCARD"),
        RedisKeyType::ZSet => Some("ZCARD"),
        RedisKeyType::Stream => Some("XLEN"),
        RedisKeyType::None | RedisKeyType::Other => None,
    }
}

/// 将任意 `redis::Value` 递归转换为便于 JSON 序列化与上层展示的 [`serde_json::Value`]。
pub(crate) fn redis_value_to_json(val: &RedisValue) -> Value {
    match val {
        RedisValue::Nil => Value::Null,
        RedisValue::Int(i) => Value::Number((*i).into()),
        RedisValue::BulkString(bytes) => match std::str::from_utf8(bytes) {
            Ok(s) if !s.bytes().any(|b| b == 0) => Value::String(s.to_owned()),
            _ => Value::String(bytes_to_hex_preview(bytes, 4096)),
        },
        RedisValue::Array(items) | RedisValue::Set(items) => {
            Value::Array(items.iter().map(redis_value_to_json).collect())
        }
        RedisValue::SimpleString(s) => Value::String(s.clone()),
        RedisValue::Okay => Value::String("OK".into()),
        RedisValue::Map(pairs) => {
            let mut obj = Map::with_capacity(pairs.len());
            for (k, v) in pairs {
                let key_str = match redis_value_to_json(k) {
                    Value::String(s) => s,
                    other => other.to_string(),
                };
                obj.insert(key_str, redis_value_to_json(v));
            }
            Value::Object(obj)
        }
        RedisValue::Attribute { data, .. } => redis_value_to_json(data),
        RedisValue::Double(f) => Number::from_f64(*f)
            .map(Value::Number)
            .unwrap_or_else(|| Value::String(f.to_string())),
        RedisValue::Boolean(b) => Value::Bool(*b),
        RedisValue::VerbatimString { text, .. } => Value::String(text.clone()),
        RedisValue::BigNumber(raw) => Value::String(format!("{raw:?}")),
        RedisValue::Push { data, .. } => {
            Value::Array(data.iter().map(redis_value_to_json).collect())
        }
        RedisValue::ServerError(err) => Value::String(sanitize_message(&err.to_string(), &[])),
        _ => Value::Null,
    }
}

fn parse_stream_entries(raw: &RedisValue, mode: ValueDecodeMode) -> Vec<RedisStreamEntry> {
    let RedisValue::Array(items) = raw else {
        return Vec::new();
    };
    let mut entries = Vec::with_capacity(items.len());
    for item in items {
        let RedisValue::Array(pair) = item else {
            continue;
        };
        if pair.len() < 2 {
            continue;
        }
        let id = redis_scalar_to_string(&pair[0]).unwrap_or_default();
        let mut fields = Vec::new();
        match &pair[1] {
            RedisValue::Array(kv) => {
                for chunk in kv.as_chunks::<2>().0 {
                    let field = redis_scalar_to_string(&chunk[0]).unwrap_or_default();
                    let val_bytes = redis_scalar_to_bytes(&chunk[1]);
                    fields.push(RedisFieldEntry {
                        field,
                        value: decode_value(&val_bytes, mode),
                    });
                }
            }
            RedisValue::Map(map) => {
                for (k, v) in map {
                    let field = redis_scalar_to_string(k).unwrap_or_default();
                    let val_bytes = redis_scalar_to_bytes(v);
                    fields.push(RedisFieldEntry {
                        field,
                        value: decode_value(&val_bytes, mode),
                    });
                }
            }
            _ => {}
        }
        entries.push(RedisStreamEntry { id, fields });
    }
    entries
}

fn parse_slowlog_entries(raw: &RedisValue) -> Vec<SlowlogEntry> {
    let RedisValue::Array(items) = raw else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(items.len());
    for entry in items {
        let RedisValue::Array(fields) = entry else {
            continue;
        };
        if fields.len() < 4 {
            continue;
        }
        let id = redis_int(&fields[0]).unwrap_or(0);
        let timestamp_unix = redis_int(&fields[1]).unwrap_or(0);
        let duration_us = u64::try_from(redis_int(&fields[2]).unwrap_or(0).max(0)).unwrap_or(0);
        let command_args = match &fields[3] {
            RedisValue::Array(args) => args
                .iter()
                .filter_map(redis_scalar_to_string)
                .collect::<Vec<_>>(),
            _ => Vec::new(),
        };
        let client_addr = fields
            .get(4)
            .and_then(redis_scalar_to_string)
            .filter(|s| !s.is_empty());
        let client_name = fields
            .get(5)
            .and_then(redis_scalar_to_string)
            .filter(|s| !s.is_empty());

        out.push(SlowlogEntry {
            id,
            timestamp_unix,
            duration_us,
            command_args,
            client_addr,
            client_name,
        });
    }
    out
}

fn redis_int(val: &RedisValue) -> Option<i64> {
    match val {
        RedisValue::Int(i) => Some(*i),
        RedisValue::BulkString(b) => std::str::from_utf8(b).ok()?.trim().parse::<i64>().ok(),
        RedisValue::SimpleString(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn redis_scalar_to_string(val: &RedisValue) -> Option<String> {
    match val {
        RedisValue::BulkString(b) => Some(String::from_utf8_lossy(b).into_owned()),
        RedisValue::SimpleString(s) => Some(s.clone()),
        RedisValue::Int(i) => Some(i.to_string()),
        RedisValue::Double(f) => Some(f.to_string()),
        RedisValue::Okay => Some("OK".into()),
        _ => None,
    }
}

fn redis_scalar_to_bytes(val: &RedisValue) -> Vec<u8> {
    match val {
        RedisValue::BulkString(b) => b.clone(),
        RedisValue::SimpleString(s) => s.as_bytes().to_vec(),
        RedisValue::Int(i) => i.to_string().into_bytes(),
        RedisValue::Double(f) => f.to_string().into_bytes(),
        RedisValue::Okay => b"OK".to_vec(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn redis_manager_is_send_sync() {
        assert_send_sync::<RedisConnectionManager>();
    }

    #[test]
    fn decode_value_handles_json_gzip_base64_and_nested_pipelines() {
        // 1. 纯 JSON 自动美化
        let d_json = decode_value(
            br#"{"user":"alice","roles":["ops"]}"#,
            ValueDecodeMode::Auto,
        );
        assert_eq!(d_json.steps, vec![DecodeStep::JsonFormatted]);
        assert!(d_json.json_value.is_some());
        assert!(d_json.text.contains('\n'));
        assert!(!d_json.is_binary);

        // 2. Gzip + JSON 嵌套自动解码
        let gz_json = gzip_bytes(br#"{"ok":true,"count":42}"#);
        let d_gz = decode_value(&gz_json, ValueDecodeMode::Auto);
        assert_eq!(
            d_gz.steps,
            vec![DecodeStep::GzipDecompressed, DecodeStep::JsonFormatted]
        );
        assert_eq!(
            d_gz.json_value,
            Some(serde_json::json!({"ok": true, "count": 42}))
        );

        // 3. Base64 -> Gzip -> JSON 三层嵌套自动解码
        let b64_gz_json = STANDARD.encode(&gz_json);
        let d_nested = decode_value(b64_gz_json.as_bytes(), ValueDecodeMode::Auto);
        assert_eq!(
            d_nested.steps,
            vec![
                DecodeStep::Base64Decoded,
                DecodeStep::GzipDecompressed,
                DecodeStep::JsonFormatted
            ]
        );
        assert_eq!(
            d_nested.json_value,
            Some(serde_json::json!({"ok": true, "count": 42}))
        );

        // 4. 显式 Base64 解码普通字符串
        let b64_plain = STANDARD.encode(b"hello opskeel redis");
        let d_b64 = decode_value(b64_plain.as_bytes(), ValueDecodeMode::Base64);
        assert_eq!(d_b64.steps, vec![DecodeStep::Base64Decoded]);
        assert_eq!(d_b64.text, "hello opskeel redis");

        // 5. 普通单词在 Auto 模式下不被误判为 Base64
        let d_word = decode_value(b"session_active", ValueDecodeMode::Auto);
        assert!(d_word.steps.is_empty());
        assert_eq!(d_word.text, "session_active");

        // 6. 二进制数据以十六进制展示
        let d_bin = decode_value(&[0x00, 0xff, 0xde, 0xad], ValueDecodeMode::Auto);
        assert!(d_bin.is_binary);
        assert_eq!(d_bin.text, "0x00ffdead");
    }

    #[test]
    fn decode_value_blocks_gzip_bomb_over_limit() {
        // 构造解压后超过 4 MiB 的高度可压缩零字节 Gzip 载荷，验证有界拦截防 OOM。
        let payload = vec![b'A'; MAX_DECOMPRESSED_BYTES + 4096];
        let bomb = gzip_bytes(&payload);
        assert!(bomb.len() < 32 * 1024);

        let decoded = decode_value(&bomb, ValueDecodeMode::Auto);
        assert!(
            decoded
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("超过安全上限")),
            "期望触发 Gzip 炸弹上限告警，实际：{decoded:?}"
        );
    }

    #[test]
    fn parse_slowlog_and_stream_values() {
        let slow = RedisValue::Array(vec![RedisValue::Array(vec![
            RedisValue::Int(7),
            RedisValue::Int(1_700_000_000),
            RedisValue::Int(12_500),
            RedisValue::Array(vec![
                RedisValue::BulkString(b"GET".to_vec()),
                RedisValue::BulkString(b"big:key".to_vec()),
            ]),
            RedisValue::BulkString(b"127.0.0.1:51234".to_vec()),
            RedisValue::BulkString(b"app-worker".to_vec()),
        ])]);
        let entries = parse_slowlog_entries(&slow);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, 7);
        assert_eq!(entries[0].duration_us, 12_500);
        assert_eq!(entries[0].command_args, vec!["GET", "big:key"]);
        assert_eq!(entries[0].client_addr.as_deref(), Some("127.0.0.1:51234"));
        assert_eq!(entries[0].client_name.as_deref(), Some("app-worker"));
    }
}
