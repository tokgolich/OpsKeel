//! `opskeel-conn` 统一安全错误类型与底层驱动错误清洗器。
//!
//! 安全约束（契约 §11、用例 #11）：
//! - [`ConnError`] 不持有原始 `sqlx::Error` 或任何凭据结构；
//! - 所有驱动错误在映射为 [`ConnError`] 前都必须经过 [`sanitize_driver_error`] 清洗：
//!   1. 精确擦除本次建连涉及的全部明文凭据及其百分号/URL 编码变体；
//!   2. 擦除任意带口令的 DSN（`scheme://user:password@host` → `scheme://user:[REDACTED]@host`）；
//!   3. 擦除常见键值对形式口令（`password=...`、`pwd=...`、`token=...` 等）；
//!   4. 对认证失败类错误直接收敛为安全固定提示，避免驱动回显凭据上下文。

use std::fmt;
use std::time::Duration;

use opskeel_core::{CapError, Uuid};
use opskeel_vault::{ConnectionKind, VaultError};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::types::DbEngine;

/// 敏感信息脱敏占位文本。
pub const REDACTED: &str = "[REDACTED]";

/// SSH `known_hosts` 主机密钥被拒绝的具体原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HostKeyRejectReason {
    /// 目标主机公钥未在 `known_hosts` 中记录（需人工核对指纹后确认信任）。
    Unknown,
    /// 目标主机公钥与 `known_hosts` 中已记录密钥不匹配（疑似中间人攻击或服务端重装密钥）。
    Changed {
        /// 发生冲突的 `known_hosts` 行号（从 1 开始）。
        line: Option<usize>,
    },
}

impl fmt::Display for HostKeyRejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostKeyRejectReason::Unknown => f.write_str("未知主机密钥"),
            HostKeyRejectReason::Changed { line: Some(line) } => {
                write!(f, "主机密钥已变更（known_hosts 第 {line} 行冲突）")
            }
            HostKeyRejectReason::Changed { line: None } => f.write_str("主机密钥已变更"),
        }
    }
}

/// `opskeel-conn` 统一安全错误类型（`Display` 与 `Debug` 绝不含明文凭据或带口令 DSN）。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ConnError {
    /// 目标连接在 Vault 中不存在。
    #[error("连接不存在：{id}")]
    ConnectionNotFound {
        /// 连接 id。
        id: Uuid,
    },

    /// 目标连接类型不受当前数据库原语支持（例如 Redis / SSH）。
    #[error("连接 {connection_id} 类型为 {kind}，当前操作仅支持 {expected}")]
    UnsupportedKind {
        /// 连接 id。
        connection_id: Uuid,
        /// 实际连接类型。
        kind: ConnectionKind,
        /// 期望支持的类型说明。
        expected: &'static str,
    },

    /// 连接元数据配置缺失或非法（例如缺少主机或 SQLite 路径）。
    #[error("连接配置不合法：{detail}")]
    InvalidConfig {
        /// 已脱敏的错误说明。
        detail: String,
    },

    /// 调用方传入的 SQL、超时、行数上限或过滤参数不合法。
    #[error("查询参数不合法：{detail}")]
    InvalidInput {
        /// 错误说明。
        detail: String,
    },

    /// 读取 Vault 元数据或系统钥匙串凭据失败。
    #[error("读取连接元数据或凭据失败：{detail}")]
    Vault {
        /// 已脱敏的错误说明。
        detail: String,
    },

    /// 数据库认证或权限校验失败（已收敛，绝不回显密码）。
    #[error("{engine} 认证失败：{detail}")]
    AuthFailed {
        /// 目标引擎。
        engine: DbEngine,
        /// 已收敛脱敏的说明。
        detail: String,
    },

    /// 建立数据库连接或网络通信失败（已脱敏，不含口令或带口令 DSN）。
    #[error("{engine} 连接失败：{detail}")]
    ConnectFailed {
        /// 目标引擎。
        engine: DbEngine,
        /// 已脱敏的说明。
        detail: String,
    },

    /// 只读连接拒绝写语句或 DDL 操作。
    #[error("{engine} 只读连接拒绝写操作：{detail}")]
    ReadOnlyViolation {
        /// 目标引擎。
        engine: DbEngine,
        /// 已脱敏的说明。
        detail: String,
    },

    /// 建连、查询、EXPLAIN 或 Schema 探测超时。
    #[error("数据库操作 '{operation}' 超时（上限 {timeout_ms} ms）")]
    Timeout {
        /// 发生超时的操作名。
        operation: &'static str,
        /// 超时上限（毫秒）。
        timeout_ms: u64,
    },

    /// 数据库执行查询失败（语法错误、对象不存在等，已脱敏）。
    #[error("{engine} 执行失败：{detail}")]
    QueryFailed {
        /// 目标引擎。
        engine: DbEngine,
        /// 数据库标准错误码（如 SQLSTATE 或 SQLite 错误码）。
        code: Option<String>,
        /// 已脱敏的错误说明。
        detail: String,
    },

    /// 结果集列值解码失败（已脱敏）。
    #[error("{engine} 结果列 '{column}' 解码失败：{detail}")]
    DecodeFailed {
        /// 目标引擎。
        engine: DbEngine,
        /// 列名。
        column: String,
        /// 已脱敏的错误说明。
        detail: String,
    },

    /// 连接池已关闭。
    #[error("数据库连接池已关闭")]
    PoolClosed,

    /// 有状态会话（数据库事务会话、PTY 或端口转发隧道）已关闭或取消。
    #[error("会话已关闭：{detail}")]
    SessionClosed {
        /// 详情说明。
        detail: String,
    },

    /// 有状态会话状态转换不合法（例如未开启事务时调用 commit/savepoint）。
    #[error("会话状态不合法：{detail}")]
    SessionState {
        /// 详情说明。
        detail: String,
    },

    /// 写前预览不可用或被安全规则拒绝（例如生产环境禁止写事务试跑预览）。
    #[error("写前预览不可用：{detail}")]
    PreviewUnavailable {
        /// 详情说明。
        detail: String,
    },

    /// Redis 认证失败（已收敛，绝不回显密码）。
    #[error("Redis 认证失败：{detail}")]
    RedisAuthFailed {
        /// 已收敛脱敏的说明。
        detail: String,
    },

    /// Redis 建连或网络通信失败（已脱敏）。
    #[error("Redis 连接失败：{detail}")]
    RedisConnectFailed {
        /// 已脱敏的错误说明。
        detail: String,
    },

    /// Redis 命令执行失败（已脱敏）。
    #[error("Redis 命令执行失败：{detail}")]
    RedisCommandFailed {
        /// 已脱敏的错误说明。
        detail: String,
    },

    /// SSH 主机密钥未通过 `known_hosts` 严格校验（附算法与 SHA-256 指纹供人工核验）。
    #[error(
        "SSH 主机 {host}:{port} 密钥校验未通过（{reason}，算法 {algorithm}，指纹 {fingerprint}）"
    )]
    SshHostKeyUntrusted {
        /// 目标主机名或 IP。
        host: String,
        /// 目标端口。
        port: u16,
        /// 公钥算法名（如 `ssh-ed25519`）。
        algorithm: String,
        /// 公钥 SHA-256 指纹（如 `SHA256:...`）。
        fingerprint: String,
        /// 拒绝原因（未知或已变更）。
        reason: HostKeyRejectReason,
    },

    /// SSH 认证失败（密码/私钥/agent/MFA 未通过，凭据细节已隐藏）。
    #[error("SSH 认证失败：{detail}")]
    SshAuthFailed {
        /// 已收敛脱敏的说明。
        detail: String,
    },

    /// SSH 建连、跳板链路或传输层失败（已脱敏）。
    #[error("SSH 连接失败：{detail}")]
    SshConnectFailed {
        /// 已脱敏的错误说明。
        detail: String,
    },

    /// SSH 通道操作（exec / PTY / 转发）失败（已脱敏）。
    #[error("SSH 通道操作失败：{detail}")]
    SshChannelFailed {
        /// 已脱敏的错误说明。
        detail: String,
    },

    /// SFTP 文件系统操作失败（已脱敏）。
    #[error("SFTP 操作失败：{detail}")]
    SftpFailed {
        /// 已脱敏的错误说明。
        detail: String,
    },

    /// 托管端口转发绑定地址被安全边界拒绝或绑定失败（例如默认禁止绑定 `0.0.0.0`）。
    #[error("端口转发绑定地址 '{addr}' 被拒绝：{reason}")]
    TunnelBindRejected {
        /// 请求绑定的地址。
        addr: String,
        /// 拒绝或失败原因。
        reason: String,
    },
}

impl ConnError {
    /// 转换为 `opskeel-core` 统一能力错误 [`CapError`]（供 `opskeel-caps` 消费）。
    pub fn to_cap_error(&self) -> CapError {
        match self {
            ConnError::InvalidInput { detail } => CapError::InvalidParams(detail.clone()),
            ConnError::Timeout { .. } => CapError::Timeout,
            ConnError::UnsupportedKind { .. } => CapError::Unsupported(self.to_string()),
            ConnError::ConnectionNotFound { .. }
            | ConnError::InvalidConfig { .. }
            | ConnError::Vault { .. }
            | ConnError::AuthFailed { .. }
            | ConnError::ConnectFailed { .. }
            | ConnError::PoolClosed
            | ConnError::SessionClosed { .. }
            | ConnError::RedisAuthFailed { .. }
            | ConnError::RedisConnectFailed { .. }
            | ConnError::SshHostKeyUntrusted { .. }
            | ConnError::SshAuthFailed { .. }
            | ConnError::SshConnectFailed { .. }
            | ConnError::TunnelBindRejected { .. } => CapError::Connection(self.to_string()),
            ConnError::ReadOnlyViolation { .. }
            | ConnError::QueryFailed { .. }
            | ConnError::DecodeFailed { .. }
            | ConnError::SessionState { .. }
            | ConnError::PreviewUnavailable { .. }
            | ConnError::RedisCommandFailed { .. }
            | ConnError::SshChannelFailed { .. }
            | ConnError::SftpFailed { .. } => CapError::Execution(self.to_string()),
        }
    }
}

impl From<ConnError> for CapError {
    fn from(value: ConnError) -> Self {
        value.to_cap_error()
    }
}

impl From<VaultError> for ConnError {
    fn from(err: VaultError) -> Self {
        match err {
            VaultError::ConnectionNotFound { id } => ConnError::ConnectionNotFound { id },
            other => ConnError::Vault {
                detail: sanitize_message(&other.to_string(), &[]),
            },
        }
    }
}

/// 将底层 `sqlx::Error` 统一清洗并映射为安全 [`ConnError`]。
///
/// - `secrets` 应传入建连阶段涉及的全部非空明文凭据，清洗完成后调用方须立即丢弃明文。
/// - `timed_out` 表示外层或驱动截止时间已到达，用于将 `SQLITE_INTERRUPT` / PG `57014` 归类为 `Timeout`。
pub(crate) fn map_sqlx_error(
    engine: DbEngine,
    operation: &'static str,
    timeout: Duration,
    timed_out: bool,
    err: &sqlx::Error,
    secrets: &[&str],
) -> ConnError {
    let timeout_ms = duration_to_ms(timeout);

    match err {
        sqlx::Error::PoolTimedOut => ConnError::Timeout {
            operation,
            timeout_ms,
        },
        sqlx::Error::PoolClosed => ConnError::PoolClosed,
        sqlx::Error::Database(db_err) => {
            let code = db_err.code().map(|c| c.into_owned());
            let raw_msg = db_err.message();

            if is_auth_error(engine, code.as_deref(), raw_msg) {
                return ConnError::AuthFailed {
                    engine,
                    detail: "访问被拒绝（用户名、密码或权限校验未通过，凭据细节已隐藏）".into(),
                };
            }
            if is_timeout_db_error(engine, code.as_deref(), raw_msg, timed_out) {
                return ConnError::Timeout {
                    operation,
                    timeout_ms,
                };
            }
            if is_readonly_error(engine, code.as_deref(), raw_msg) {
                return ConnError::ReadOnlyViolation {
                    engine,
                    detail: sanitize_message(raw_msg, secrets),
                };
            }

            let detail = sanitize_message(raw_msg, secrets);
            if operation == "connect" {
                ConnError::ConnectFailed { engine, detail }
            } else {
                ConnError::QueryFailed {
                    engine,
                    code,
                    detail,
                }
            }
        }
        sqlx::Error::Io(_) | sqlx::Error::Tls(_) | sqlx::Error::Protocol(_) => {
            if timed_out {
                return ConnError::Timeout {
                    operation,
                    timeout_ms,
                };
            }
            let detail = sanitize_message(&err.to_string(), secrets);
            if is_auth_text(&detail) {
                return ConnError::AuthFailed {
                    engine,
                    detail: "认证握手失败（凭据细节已隐藏）".into(),
                };
            }
            ConnError::ConnectFailed { engine, detail }
        }
        sqlx::Error::Configuration(_) => ConnError::InvalidConfig {
            detail: sanitize_message(&err.to_string(), secrets),
        },
        sqlx::Error::ColumnDecode { index, source } => ConnError::DecodeFailed {
            engine,
            column: index.clone(),
            detail: sanitize_message(&source.to_string(), secrets),
        },
        sqlx::Error::Decode(source) => ConnError::DecodeFailed {
            engine,
            column: "<unknown>".into(),
            detail: sanitize_message(&source.to_string(), secrets),
        },
        _ => {
            if timed_out {
                return ConnError::Timeout {
                    operation,
                    timeout_ms,
                };
            }
            let detail = sanitize_message(&err.to_string(), secrets);
            if operation == "connect" {
                ConnError::ConnectFailed { engine, detail }
            } else {
                ConnError::QueryFailed {
                    engine,
                    code: None,
                    detail,
                }
            }
        }
    }
}

pub(crate) fn duration_to_ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn is_auth_error(engine: DbEngine, code: Option<&str>, message: &str) -> bool {
    match engine {
        DbEngine::Mysql => {
            matches!(code, Some("1044" | "1045" | "1698" | "2059" | "28000"))
                || is_auth_text(message)
        }
        DbEngine::Postgres => matches!(code, Some("28P01" | "28000")) || is_auth_text(message),
        DbEngine::Sqlite => false,
    }
}

fn is_auth_text(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("access denied for user")
        || lower.contains("password authentication failed")
        || lower.contains("authentication failed")
        || lower.contains("no password supplied")
}

fn is_readonly_error(engine: DbEngine, code: Option<&str>, message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    match engine {
        DbEngine::Sqlite => {
            let code_matches = code
                .and_then(|c| c.parse::<u32>().ok())
                .is_some_and(|n| (n & 0xff) == 8);
            code_matches
                || lower.contains("readonly database")
                || lower.contains("attempt to write a readonly")
        }
        DbEngine::Mysql => {
            matches!(code, Some("1792" | "1290" | "25006"))
                || lower.contains("read only transaction")
                || lower.contains("read-only option")
        }
        DbEngine::Postgres => {
            matches!(code, Some("25006"))
                || lower.contains("read-only transaction")
                || lower.contains("cannot execute") && lower.contains("read-only")
        }
    }
}

fn is_timeout_db_error(
    engine: DbEngine,
    code: Option<&str>,
    message: &str,
    timed_out: bool,
) -> bool {
    let lower = message.to_ascii_lowercase();
    match engine {
        DbEngine::Sqlite => {
            let interrupted = code
                .and_then(|c| c.parse::<u32>().ok())
                .is_some_and(|n| (n & 0xff) == 9)
                || lower.contains("interrupted");
            interrupted && timed_out
        }
        DbEngine::Mysql => {
            matches!(code, Some("3024" | "1969"))
                || lower.contains("maximum statement execution time exceeded")
                || (timed_out && lower.contains("interrupted"))
        }
        DbEngine::Postgres => {
            matches!(code, Some("57014"))
                && (timed_out
                    || lower.contains("statement timeout")
                    || lower.contains("canceling statement due to statement timeout"))
        }
    }
}

/// 统一敏感文本清洗函数：擦除精确凭据（含 URL 百分号编码变体）、带口令 DSN 与键值对口令。
pub fn sanitize_message(raw: &str, secrets: &[&str]) -> String {
    let mut text = raw.to_owned();

    // 1. 精确敏感值擦除（按长度降序，避免短串误截断长串；含原始值与 URL 编码变体）。
    let mut expanded: Vec<String> = Vec::new();
    for secret in secrets {
        if secret.is_empty() {
            continue;
        }
        expanded.push((*secret).to_owned());
        let pct_upper = percent_encode_secret(secret, true);
        if pct_upper != *secret {
            expanded.push(pct_upper);
        }
        let pct_lower = percent_encode_secret(secret, false);
        if pct_lower != *secret && !expanded.contains(&pct_lower) {
            expanded.push(pct_lower);
        }
        let form_encoded = percent_encode_secret(secret, true).replace("%20", "+");
        if form_encoded != *secret && !expanded.contains(&form_encoded) {
            expanded.push(form_encoded);
        }
    }
    expanded.sort_by_key(|s| std::cmp::Reverse(s.len()));
    for needle in &expanded {
        if !needle.is_empty() && text.contains(needle.as_str()) {
            text = text.replace(needle.as_str(), REDACTED);
        }
    }

    // 2. 清洗带口令 DSN（scheme://user:password@host...）。
    text = redact_uri_credentials(&text);

    // 3. 清洗键值对形式口令（password=... / pwd=... / passwd=... / secret=... / token=...）。
    text = redact_kv_credentials(&text);

    text
}

fn percent_encode_secret(input: &str, uppercase: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let is_unreserved =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if is_unreserved {
            out.push(byte as char);
        } else if uppercase {
            out.push_str(&format!("%{byte:02X}"));
        } else {
            out.push_str(&format!("%{byte:02x}"));
        }
    }
    out
}

/// 识别并脱敏文本中所有 `scheme://userinfo@host` 里的口令片段。
///
/// 特别处理密码本身包含 `@` 字符的情况：扫描到当前 URI 结束（空白、引号、括号、逗号、分号）前的
/// 最后一个 `@`，将 `user:` 到该 `@` 之间的内容全部替换为 `[REDACTED]`。
fn redact_uri_credentials(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut cursor = 0;

    while let Some(rel_sep) = input[cursor..].find("://") {
        let sep_pos = cursor + rel_sep;
        let auth_start = sep_pos + 3;

        // 找到当前 URI 片段结束位置（空白、引号、换行、尖括号、圆括号、方括号或逗号/分号）。
        let uri_end = input[auth_start..]
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(c, '\'' | '"' | '`' | '<' | '>' | '(' | ')' | ',' | ';')
            })
            .map_or(input.len(), |off| auth_start + off);

        let segment = &input[auth_start..uri_end];
        // authority 部分截止到首个 '/' 或 '?' 或 '#'，但密码中可能含未转义的特殊字符；
        // 先定位 authority 中最后一个 '@'（在 host:port 之前的最后一个 '@'）。
        let authority_end_rel = find_authority_at_end(segment);

        if let Some(at_rel) = authority_end_rel {
            let userinfo = &segment[..at_rel];
            if let Some(colon_rel) = userinfo.find(':') {
                let user_part_end = auth_start + colon_rel + 1;
                result.push_str(&input[cursor..user_part_end]);
                result.push_str(REDACTED);
                cursor = auth_start + at_rel;
                continue;
            }
        }

        result.push_str(&input[cursor..auth_start]);
        cursor = auth_start;
    }

    result.push_str(&input[cursor..]);
    result
}

/// 在 URI 片段 `user:pass@host:port/db` 中定位 userinfo 结尾的 `@`。
///
/// 始终优先取当前 URI token 内最后一个 `@`（且前后非空），确保当密码本身包含
/// 未转义的 `@`、`/`、`?`、`#`、`=` 等特殊字符、且调用侧已丢弃明文凭据（`secrets = &[]`）时，
/// 仍能将整段口令彻底脱敏而不泄露后半截明文。
fn find_authority_at_end(segment: &str) -> Option<usize> {
    segment
        .rfind('@')
        .filter(|&at_pos| at_pos > 0 && at_pos + 1 < segment.len())
}

/// 识别并脱敏键值对风格的凭据片段（如 `password=xxx`、`password='xxx'`、`pwd: xxx`）。
fn redact_kv_credentials(input: &str) -> String {
    const KEYS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "pwd",
        "secret",
        "api_key",
        "apikey",
        "token",
    ];

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        // 仅在单词边界开始匹配键名，避免误伤普通标识符（如 `my_password_policy`）。
        let at_boundary = i == 0 || !is_ident_byte(bytes[i - 1]);
        if at_boundary
            && let Some(matched_key) = KEYS.iter().find(|k| {
                bytes
                    .get(i..i + k.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(k.as_bytes()))
            })
        {
            let mut sep = i + matched_key.len();
            // 兼容 JSON / 引号键名：`"password": "secret"` 或 `'token': 'xyz'`。
            if i > 0
                && matches!(bytes[i - 1], b'"' | b'\'')
                && sep < bytes.len()
                && bytes[sep] == bytes[i - 1]
            {
                sep += 1;
            }
            // 跳过可选空白，紧接 `=` 或 `:` 才视为凭据键值对。
            while sep < bytes.len() && bytes[sep] == b' ' {
                sep += 1;
            }
            if sep < bytes.len() && matches!(bytes[sep], b'=' | b':') {
                let mut val_start = sep + 1;
                while val_start < bytes.len() && bytes[val_start] == b' ' {
                    val_start += 1;
                }
                out.push_str(&input[i..val_start]);

                if val_start < bytes.len() && matches!(bytes[val_start], b'\'' | b'"') {
                    let quote = bytes[val_start];
                    out.push(quote as char);
                    out.push_str(REDACTED);
                    let mut end = val_start + 1;
                    while end < bytes.len() {
                        if bytes[end] == b'\\' && end + 1 < bytes.len() {
                            // 跳过反斜杠及其后一个完整 UTF-8 字符，确保绝不落在多字节字符内部。
                            let next_len =
                                input[end + 1..].chars().next().map_or(0, char::len_utf8);
                            end += 1 + next_len;
                            continue;
                        }
                        if bytes[end] == quote {
                            out.push(quote as char);
                            end += 1;
                            break;
                        }
                        end += 1;
                    }
                    i = end;
                    continue;
                } else {
                    out.push_str(REDACTED);
                    let mut end = val_start;
                    while end < bytes.len()
                        && !bytes[end].is_ascii_whitespace()
                        && !matches!(bytes[end], b';' | b',' | b'&' | b')' | b']' | b'}')
                    {
                        end += 1;
                    }
                    i = end;
                    continue;
                }
            }
        }

        // 按 UTF-8 字符步进，确保多字节中文绝不截断。
        let ch = input[i..].chars().next().expect("valid utf-8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_redacts_raw_percent_encoded_dsn_and_kv_secrets() {
        let secret = "K9!p@s:s/w?o#r=d&123";
        let encoded = percent_encode_secret(secret, true);
        let raw = format!(
            "connect failed: mysql://ops:{secret}@127.0.0.1:3306/db \
             url=postgres://ops:{encoded}@127.0.0.1:5432/db \
             password='{secret}' token=abc_secret_999 pwd=rawpwd;"
        );

        let cleaned = sanitize_message(&raw, &[secret]);
        assert!(!cleaned.contains(secret), "残留明文密码：{cleaned}");
        assert!(!cleaned.contains(&encoded), "残留编码密码：{cleaned}");
        assert!(!cleaned.contains("abc_secret_999"), "残留 token：{cleaned}");
        assert!(!cleaned.contains("rawpwd"), "残留 pwd：{cleaned}");
        assert!(cleaned.contains(REDACTED));
        assert!(cleaned.contains("127.0.0.1:3306/db"));
    }

    #[test]
    fn sanitize_redacts_unknown_dsn_even_without_known_secret_list() {
        let raw =
            "failed to open postgresql://admin:SuperSecret_8812@127.0.0.1:5432/app?sslmode=prefer";
        let cleaned = sanitize_message(raw, &[]);
        assert!(!cleaned.contains("SuperSecret_8812"));
        assert_eq!(
            cleaned,
            "failed to open postgresql://admin:[REDACTED]@127.0.0.1:5432/app?sslmode=prefer"
        );

        // 即使 secrets 为空，密码内包含未转义的 `@`、`/`、`?`、`#`、`&` 也绝不得泄露后半截。
        let tricky = "err redis://ops:P@core9988/?#&@127.0.0.1:6379/0";
        let cleaned_tricky = sanitize_message(tricky, &[]);
        assert!(
            !cleaned_tricky.contains("core9988"),
            "含 @/?#& 密码的未知 DSN 泄露明文：{cleaned_tricky}"
        );
        assert_eq!(
            cleaned_tricky,
            "err redis://ops:[REDACTED]@127.0.0.1:6379/0"
        );
    }

    #[test]
    fn sanitize_redacts_json_style_kv_credentials() {
        let raw = r#"driver payload: {"password": "JsonSecret!99", 'token': 'Tok_8812'}"#;
        let cleaned = sanitize_message(raw, &[]);
        assert!(
            !cleaned.contains("JsonSecret!99"),
            "残留 JSON password：{cleaned}"
        );
        assert!(!cleaned.contains("Tok_8812"), "残留 JSON token：{cleaned}");
        assert!(cleaned.contains(REDACTED));

        // 含中文多字节转义序列的未闭合/闭合引号凭据也不得 panic 且必须完整脱敏。
        let utf8_raw = "中文前缀 password=\"abc\\中xyz\" token=秘密值99";
        let utf8_clean = sanitize_message(utf8_raw, &[]);
        assert!(
            !utf8_clean.contains("abc\\中xyz"),
            "残留中文转义口令：{utf8_clean}"
        );
        assert!(
            !utf8_clean.contains("秘密值99"),
            "残留中文 token：{utf8_clean}"
        );
    }

    #[test]
    fn conn_error_maps_to_cap_error() {
        assert_eq!(
            ConnError::Timeout {
                operation: "query_readonly",
                timeout_ms: 5000
            }
            .to_cap_error(),
            CapError::Timeout
        );
        assert!(matches!(
            ConnError::InvalidInput {
                detail: "空 SQL".into()
            }
            .to_cap_error(),
            CapError::InvalidParams(_)
        ));
        assert!(matches!(
            ConnError::ReadOnlyViolation {
                engine: DbEngine::Sqlite,
                detail: "readonly".into()
            }
            .to_cap_error(),
            CapError::Execution(_)
        ));
    }
}
