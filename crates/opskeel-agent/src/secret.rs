//! API Key 防泄露类型与错误文本清洗（契约 §11、AGENTS.md §3.6）。
//!
//! 安全约束：
//! - [`ApiKey`] 的 `Debug` 固定输出 `"[REDACTED]"`；
//! - 刻意不实现 `Display`、`Serialize`、`ToString`、`AsRef<str>`、`Deref`，从编译期杜绝意外打入日志、错误或 JSON；
//! - `Drop` 时以零字节覆写缓冲区并结合 `std::hint::black_box` 防止编译器消除；
//! - [`sanitize_error_text`] 负责清除上游 HTTP 错误、响应正文或传输诊断中可能回显的 API Key 与鉴权头内容。

use std::fmt;

use opskeel_dispatch::SecretString;

/// 截断外部错误摘要的最大字符数，避免上游异常响应体撑爆上下文或日志。
const MAX_ERROR_EXCERPT_CHARS: usize = 512;

/// 防泄露模型 API Key 包装。
///
/// 编译期防泄露保证（无法通过 `Display` 格式化）：
/// ```compile_fail
/// use opskeel_agent::ApiKey;
/// let key = ApiKey::new("sk-never-display");
/// let _ = format!("{key}");
/// ```
///
/// 编译期防泄露保证（无法直接序列化为 JSON）：
/// ```compile_fail
/// use opskeel_agent::ApiKey;
/// let key = ApiKey::new("sk-never-serialize");
/// let _ = serde_json::to_string(&key);
/// ```
#[derive(Clone)]
pub struct ApiKey {
    inner: String,
}

impl ApiKey {
    /// 从明文构造防泄露 [`ApiKey`]。
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            inner: value.into(),
        }
    }

    /// 明文字节长度（不暴露内容）。
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// 明文是否为空（或仅空白）。
    pub fn is_empty(&self) -> bool {
        self.inner.trim().is_empty()
    }

    /// 仅供 crate 内部在组装 HTTP 鉴权头的最小作用域内读取明文。
    pub(crate) fn expose_secret(&self) -> &str {
        &self.inner
    }
}

impl From<SecretString> for ApiKey {
    fn from(secret: SecretString) -> Self {
        Self::new(secret.expose_secret().to_owned())
    }
}

impl From<&SecretString> for ApiKey {
    fn from(secret: &SecretString) -> Self {
        Self::new(secret.expose_secret().to_owned())
    }
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PartialEq for ApiKey {
    fn eq(&self, other: &Self) -> bool {
        let a = self.inner.as_bytes();
        let b = other.inner.as_bytes();
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (&x, &y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }
}

impl Eq for ApiKey {}

impl Drop for ApiKey {
    fn drop(&mut self) {
        let cap = self.inner.capacity();
        self.inner.clear();
        if cap > 0 {
            for _ in 0..cap {
                self.inner.push('\0');
            }
            std::hint::black_box(&self.inner);
            self.inner.clear();
        }
    }
}

/// 清洗外部错误文本与上游响应摘要，确保 API Key 及常见鉴权头令牌绝不泄露到错误、事件、日志或审计中。
pub(crate) fn sanitize_error_text(raw: &str, api_key: Option<&ApiKey>) -> String {
    let mut cleaned = raw.to_owned();

    if let Some(key) = api_key {
        let raw_secret = key.expose_secret();
        if !raw_secret.is_empty() {
            cleaned = cleaned.replace(raw_secret, "[REDACTED]");
        }
        let trimmed = raw_secret.trim();
        if !trimmed.is_empty() && trimmed != raw_secret {
            cleaned = cleaned.replace(trimmed, "[REDACTED]");
        }
    }

    cleaned = redact_authorization_header(&cleaned);
    cleaned = redact_header_token(&cleaned, "bearer ");
    cleaned = redact_header_token(&cleaned, "basic ");
    cleaned = redact_header_token(&cleaned, "x-api-key:");

    truncate_chars(&cleaned, MAX_ERROR_EXCERPT_CHARS)
}

/// 对 `Authorization: <scheme> <credentials>` 整段鉴权头值脱敏，覆盖 `Basic` / `Bearer` / `Digest` / 自定义方案与裸令牌。
fn redact_authorization_header(input: &str) -> String {
    const PREFIX: &str = "authorization:";
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(pos) = find_ascii_case_insensitive(rest, PREFIX) {
        let end_prefix = pos + PREFIX.len();
        out.push_str(&rest[..end_prefix]);
        let after = &rest[end_prefix..];

        let ws_len = after
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        out.push_str(&after[..ws_len]);

        let val_slice = &after[ws_len..];
        let first_len = take_token_len(val_slice);
        if first_len == 0 {
            rest = val_slice;
            continue;
        }

        let first_token = &val_slice[..first_len];
        let after_first = &val_slice[first_len..];

        // Digest / AWS4 等多键值认证头延续至行尾或安全结构分隔符；其余 `<scheme> <credentials>` 吞掉 scheme + 凭据两段
        let consumed = if first_token.eq_ignore_ascii_case("digest")
            || first_token.to_ascii_lowercase().starts_with("aws4-")
        {
            let tail_len = after_first
                .bytes()
                .take_while(|b| !matches!(b, b'\r' | b'\n' | b';' | b'}' | b')'))
                .count();
            first_len + tail_len
        } else {
            let mid_ws = after_first
                .bytes()
                .take_while(|b| *b == b' ' || *b == b'\t')
                .count();
            if mid_ws > 0 {
                let cred_slice = &after_first[mid_ws..];
                let cred_len = take_token_len(cred_slice);
                if cred_len > 0 {
                    first_len + mid_ws + cred_len
                } else {
                    first_len
                }
            } else {
                first_len
            }
        };

        out.push_str("[REDACTED]");
        rest = &val_slice[consumed..];
    }

    out.push_str(rest);
    out
}

fn take_token_len(slice: &str) -> usize {
    slice
        .bytes()
        .take_while(|b| {
            !matches!(
                b,
                b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b',' | b'}' | b')' | b';'
            )
        })
        .count()
}

/// 将大小写不敏感前缀后的非空白敏感值替换为 `[REDACTED]`。
fn redact_header_token(input: &str, prefix_lower: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(pos) = find_ascii_case_insensitive(rest, prefix_lower) {
        let end_prefix = pos + prefix_lower.len();
        out.push_str(&rest[..end_prefix]);
        let after = &rest[end_prefix..];

        // 保留前导空格
        let ws_len = after
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        out.push_str(&after[..ws_len]);

        let token_slice = &after[ws_len..];
        let token_len = take_token_len(token_slice);

        if token_len > 0 {
            out.push_str("[REDACTED]");
            rest = &token_slice[token_len..];
        } else {
            rest = token_slice;
        }
    }

    out.push_str(rest);
    out
}

fn find_ascii_case_insensitive(haystack: &str, needle_lower: &str) -> Option<usize> {
    let h_bytes = haystack.as_bytes();
    let n_bytes = needle_lower.as_bytes();
    if n_bytes.is_empty() || h_bytes.len() < n_bytes.len() {
        return None;
    }
    for i in 0..=h_bytes.len() - n_bytes.len() {
        if h_bytes[i..i + n_bytes.len()]
            .iter()
            .zip(n_bytes.iter())
            .all(|(&h, &n)| h.to_ascii_lowercase() == n)
        {
            return Some(i);
        }
    }
    None
}

pub(crate) fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{collected}...(已截断)")
    } else {
        collected
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_key_debug_is_always_redacted_and_constant_time_eq_works() {
        let raw = "sk-test-OpsKeel-SecretKey-9918273645";
        let k1 = ApiKey::new(raw);
        let k2 = ApiKey::from(SecretString::new(raw));
        let k3 = ApiKey::new("sk-test-other-key");

        assert_eq!(format!("{k1:?}"), "[REDACTED]");
        assert_eq!(format!("{k1:#?}"), "[REDACTED]");
        assert!(!format!("{k1:?}").contains(raw));
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
        assert_eq!(k1.len(), raw.len());
        assert!(!k1.is_empty());
        assert!(ApiKey::new("   ").is_empty());
    }

    #[test]
    fn sanitize_error_text_removes_exact_key_and_auth_headers() {
        let raw_key = "sk-ant-api03-SuperSecretToken_774123";
        let key = ApiKey::new(raw_key);
        let leaky = format!(
            "上游错误：invalid key {raw_key}; Authorization: Bearer another_tok_888, Authorization: Basic dXNlcjpwYXNzMTIz, x-api-key: extra_tok_999; Basic c2VjcmV0X2Jhc2lj"
        );
        let cleaned = sanitize_error_text(&leaky, Some(&key));
        assert!(!cleaned.contains(raw_key));
        assert!(!cleaned.contains("another_tok_888"));
        assert!(!cleaned.contains("dXNlcjpwYXNzMTIz"));
        assert!(!cleaned.contains("extra_tok_999"));
        assert!(!cleaned.contains("c2VjcmV0X2Jhc2lj"));
        assert!(cleaned.contains("[REDACTED]"));

        // Digest 等多键值 Authorization 头也须全段遮盖
        let digest =
            "上游返回 Authorization: Digest username=\"ops\", response=\"deadbeef9988\"\n下一步";
        let cleaned_digest = sanitize_error_text(digest, None);
        assert!(!cleaned_digest.contains("deadbeef9988"));
        assert!(cleaned_digest.contains("下一步"));
    }
}
