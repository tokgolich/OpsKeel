//! 值内容正则脱敏与审计载荷脱敏（契约 §10.2、用例 #11）。
//!
//! 匹配顺序按特异性从高到低依次应用，且所有规则对已脱敏标记 `[已脱敏:<类型>]` / `***` 保持幂等：
//! 1. PEM 私钥块（完整块与截断残片）→ `[已脱敏:private_key]`
//! 2. JWT → `[已脱敏:jwt]`
//! 3. 常见云厂商 AK（AWS / 阿里云 / 腾讯云 / GCP）→ `[已脱敏:cloud_ak]`
//! 4. 知名开发平台 API Token（GitHub / OpenAI / Anthropic / GitLab / Slack / HuggingFace）→ `[已脱敏:api_token]`
//! 5. Bearer Token 与 `Authorization: Basic` → `[已脱敏:bearer_token]` / `[已脱敏:basic_auth]`
//! 6. URL 连接串口令（`scheme://user:pass@host`）→ `[已脱敏:credential]`
//! 7. 常见内联 `key=value` / 头部 `key: value` 口令与密钥 → `[已脱敏:credential]`
//! 8. （载荷模式附加）SQL 口令子句（`IDENTIFIED BY` / `WITH PASSWORD` / `INSERT ... VALUES` 敏感列）、
//!    Shell 命令行口令参数（`mysql -p...` / `--password` / `redis-cli -a` / `sshpass -p` / `curl -u`）
//!    与 Redis `AUTH` 口令 → `[已脱敏:credential]`
//! 9. 高熵长随机串（排除 UUID、SHA-1/SHA-256 纯十六进制摘要、路径、普通英文标识符）→ `[已脱敏:high_entropy]`

use std::sync::LazyLock;

use opskeel_core::Value;
use regex::{Captures, Regex};

use crate::rules::{MASK_PLACEHOLDER, is_sensitive_column};

const TAG_PRIVATE_KEY: &str = "[已脱敏:private_key]";
const TAG_JWT: &str = "[已脱敏:jwt]";
const TAG_CLOUD_AK: &str = "[已脱敏:cloud_ak]";
const TAG_API_TOKEN: &str = "[已脱敏:api_token]";
const TAG_BEARER: &str = "[已脱敏:bearer_token]";
const TAG_BASIC_AUTH: &str = "[已脱敏:basic_auth]";
const TAG_CREDENTIAL: &str = "[已脱敏:credential]";
const TAG_HIGH_ENTROPY: &str = "[已脱敏:high_entropy]";

/// JSON 递归脱敏的最大深度保护（防止畸形超深嵌套导致栈溢出）。
const MAX_JSON_DEPTH: usize = 128;

// 1. PEM 私钥块（含多行与 JSON/SQL 转义 `\n` 单行形式）
static RE_PEM_FULL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----",
    )
    .expect("valid PEM full regex")
});

static RE_PEM_PARTIAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(?:\\r|\\n|[\r\n\t A-Za-z0-9+/=:-])*",
    )
    .expect("valid PEM partial regex")
});

// 2. JWT（header.payload.signature，header 以 eyJ 开头）
static RE_JWT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}={0,2}\.[A-Za-z0-9_-]{8,}={0,2}\.[A-Za-z0-9_-]{8,}={0,2}\b")
        .expect("valid JWT regex")
});

// 3. 常见云厂商 AK
static RE_CLOUD_AK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}|LTAI[0-9A-Za-z]{12,24}|AKID[0-9A-Za-z]{20,40}|AIza[0-9A-Za-z_-]{35})\b",
    )
    .expect("valid cloud AK regex")
});

// 4. 知名平台 API Token
static RE_API_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{30,}|sk-(?:ant-|proj-|svcacct-)?[0-9A-Za-z_-]{20,}|glpat-[0-9A-Za-z_-]{20,}|xox[baprs]-[0-9A-Za-z-]{10,}|hf_[0-9A-Za-z]{20,})\b",
    )
    .expect("valid API token regex")
});

// 5. Bearer Token 与 Authorization: Basic
static RE_BEARER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(Bearer[ \t]+)([A-Za-z0-9._~+/=-]{8,})").expect("valid Bearer regex")
});

static RE_BASIC_AUTH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(Authorization[ \t]*:[ \t]*Basic[ \t]+)([A-Za-z0-9+/]{8,}={0,2})")
        .expect("valid Basic auth regex")
});

// 6. URL 连接串口令（scheme://user:pass@host，兼容 Redis 空用户名及口令内含 `@`，不越过 / ? # 空白）
static RE_URL_CREDENTIAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b([a-z][a-z0-9+.-]{1,20}://)([^:@/\s"'`?#,;]*):([^/\s"'`?#,;]+)@"#)
        .expect("valid URL credential regex")
});

// 7a. 内联 key=value 凭据（支持单引号/双引号/无引号，覆盖 SQL WHERE/SET、env、DSN、query string）
static RE_KV_EQUALS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b((?:[a-z0-9_]+_)?(?:password|passwd|pwd|passphrase|secret|api_key|apikey|private_key|priv_key|secret_key|access_key|access_key_id|token)|pgpassword|mysql_pwd|rediscli_auth|aws_secret_access_key|db_pass)\b([ \t]*=[ \t]*)(?:'((?:''|\\.|[^'\\])*)'|"((?:\\.|[^"\\])*)"|([^\s,;&'"\)\]}]+))"#,
    )
    .expect("valid kv equals regex")
});

// 7b. 结构化 key: value（行首、HTTP Header、YAML、类 JSON）与常见 API Key 请求头
static RE_KV_COLON: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?im)(^|[\{,;\n][ \t]*)(["']?(?:(?:[a-z0-9_-]+[-_])?(?:password|passwd|pwd|passphrase|secret|api[-_]?key|private[-_]?key|priv[-_]?key|secret[-_]?key|access[-_]?key|token))["']?[ \t]*:[ \t]*)(?:'((?:''|\\.|[^'\\])*)'|"((?:\\.|[^"\\])*)"|([^\s,;&'"\)\]}]+))"#,
    )
    .expect("valid kv colon regex")
});

static RE_SECRET_HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b((?:x-api-key|x-auth-token|x-access-token|x-secret-key|api-key)[ \t]*:[ \t]*)([^\s,;&'"\)\]}]+)"#,
    )
    .expect("valid secret header regex")
});

// 8. 载荷专用规则（SQL 口令子句 / CLI 标志 / Redis AUTH）
static RE_SQL_PASSWORD_CLAUSE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b((?:IDENTIFIED(?:\s+WITH\s+[a-z0-9_]+)?\s+BY|WITH\s+(?:ENCRYPTED\s+|UNENCRYPTED\s+)?PASSWORD|SET\s+PASSWORD(?:\s+FOR\s+[^\s=]+)?\s*=)\s*)(?:'((?:''|\\.|[^'\\])*)'|"((?:\\.|[^"\\])*)")"#,
    )
    .expect("valid SQL password clause regex")
});

static RE_SQL_PASSWORD_FUNC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(PASSWORD\s*\(\s*)(?:'((?:''|\\.|[^'\\])*)'|"((?:\\.|[^"\\])*)")(\s*\))"#)
        .expect("valid SQL PASSWORD() regex")
});

static RE_CLI_LONG_FLAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(--(?:password|passwd|pass|secret|token|api-key|apikey|auth-token|private-key)(?:=|[ \t]+))(?:'((?:''|\\.|[^'\\])*)'|"((?:\\.|[^"\\])*)"|([^\s;&|'"\)]+))"#,
    )
    .expect("valid CLI long flag regex")
});

static RE_CLI_MYSQL_P: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b((?:mysql|mysqldump|mariadb|mysqladmin)\b[^;\n|&]*?[ \t]+-p)(?:'((?:''|\\.|[^'\\])*)'|"((?:\\.|[^"\\])*)"|([^\s;&|'"\)]+))"#,
    )
    .expect("valid mysql -p regex")
});

static RE_CLI_SSHPASS_P: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(sshpass\b[^;\n|&]*?[ \t]+-p[ \t]*)(?:'((?:''|\\.|[^'\\])*)'|"((?:\\.|[^"\\])*)"|([^\s;&|'"\)]+))"#,
    )
    .expect("valid sshpass -p regex")
});

static RE_CLI_REDIS_A: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(redis-cli\b[^;\n|&]*?[ \t]+(?:-a|--pass)[ \t]+)(?:'((?:''|\\.|[^'\\])*)'|"((?:\\.|[^"\\])*)"|([^\s;&|'"\)]+))"#,
    )
    .expect("valid redis-cli -a regex")
});

static RE_CLI_CURL_USER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(curl\b[^;\n|&]*?[ \t]+(?:-u|--user)[ \t]+)(?:'([^':]+):([^']+)'|"([^":]+):([^"]+)"|([^:\s"'`]+):([^\s;&|'"]+))"#,
    )
    .expect("valid curl -u regex")
});

static RE_REDIS_AUTH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?im)(^[ \t]*AUTH[ \t]+(?:[^\s"']+[ \t]+)?)(?:'((?:''|\\.|[^'\\])*)'|"((?:\\.|[^"\\])*)"|([^\s;\r\n"']+))"#,
    )
    .expect("valid Redis AUTH regex")
});

// 9. 高熵长随机串候选扫描（含 base64 / base64url / 混合随机串）
static RE_ENTROPY_CANDIDATE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/=_-]{24,}").expect("valid entropy candidate regex"));

static RE_UUID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
        .expect("valid UUID regex")
});

/// 对普通输出文本应用值内容脱敏规则（返回脱敏后文本与命中替换次数）。
pub(crate) fn redact_value_text(input: &str) -> (String, usize) {
    if input.is_empty() {
        return (String::new(), 0);
    }
    let mut hits = 0usize;
    let mut text = input.to_owned();

    // 1. PEM 私钥块
    text = replace_counted(&RE_PEM_FULL, &text, &mut hits, |_| {
        TAG_PRIVATE_KEY.to_owned()
    });
    text = replace_counted(&RE_PEM_PARTIAL, &text, &mut hits, |_| {
        TAG_PRIVATE_KEY.to_owned()
    });

    // 2. JWT
    text = replace_counted(&RE_JWT, &text, &mut hits, |_| TAG_JWT.to_owned());

    // 3. 云厂商 AK
    text = replace_counted(&RE_CLOUD_AK, &text, &mut hits, |_| TAG_CLOUD_AK.to_owned());

    // 4. 平台 API Token
    text = replace_counted(&RE_API_TOKEN, &text, &mut hits, |_| {
        TAG_API_TOKEN.to_owned()
    });

    // 5. Bearer / Basic Token
    text = replace_conditional(&RE_BEARER, &text, &mut hits, |caps| {
        let prefix = &caps[1];
        let token = &caps[2];
        if is_already_redacted(token) || !looks_like_bearer_secret(token) {
            return None;
        }
        Some(format!("{prefix}{TAG_BEARER}"))
    });

    text = replace_conditional(&RE_BASIC_AUTH, &text, &mut hits, |caps| {
        let prefix = &caps[1];
        let token = &caps[2];
        if is_already_redacted(token) {
            return None;
        }
        Some(format!("{prefix}{TAG_BASIC_AUTH}"))
    });

    // 6. URL 连接串口令
    text = replace_conditional(&RE_URL_CREDENTIAL, &text, &mut hits, |caps| {
        let scheme = &caps[1];
        let user = &caps[2];
        let pass = &caps[3];
        if is_already_redacted(pass) {
            return None;
        }
        Some(format!("{scheme}{user}:{TAG_CREDENTIAL}@"))
    });

    // 7. 内联 key=value / key: value
    text = redact_kv_pairs(&text, &mut hits);

    // 8. 高熵长随机串
    text = redact_high_entropy(&text, &mut hits);

    (text, hits)
}

/// 对审计载荷字符串执行全量脱敏（无论人工或自动主体，契约用例 #11）。
///
/// 若输入本身为合法 JSON 对象/数组，先按 JSON 键名 + 值内容递归脱敏；
/// 否则按 SQL / Shell / Redis / 纯文本全套规则脱敏（对非合法 JSON 片段也能通过文本规则兜底）。
pub fn redact_payload(payload: &str) -> String {
    if payload.is_empty() {
        return String::new();
    }

    let trimmed = payload.trim();
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
    {
        let redacted = redact_payload_value(&parsed);
        if let Ok(serialized) = serde_json::to_string(&redacted) {
            return serialized;
        }
    }

    redact_payload_text(payload)
}

/// 对 JSON 形式的审计载荷（如能力调用 `params`）执行递归脱敏（契约用例 #11）。
pub fn redact_payload_value(payload: &Value) -> Value {
    redact_payload_value_inner(payload, 0)
}

fn redact_payload_value_inner(val: &Value, depth: usize) -> Value {
    if depth >= MAX_JSON_DEPTH {
        return Value::String("[已截断:嵌套过深]".to_owned());
    }
    match val {
        Value::Null | Value::Bool(_) | Value::Number(_) => val.clone(),
        Value::String(s) => Value::String(redact_payload_text(s)),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| redact_payload_value_inner(item, depth + 1))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_column(k) {
                    if v.is_null() {
                        out.insert(k.clone(), Value::Null);
                    } else {
                        out.insert(k.clone(), Value::String(MASK_PLACEHOLDER.to_owned()));
                    }
                } else {
                    out.insert(k.clone(), redact_payload_value_inner(v, depth + 1));
                }
            }
            Value::Object(out)
        }
    }
}

/// 面向 SQL / Shell / Redis / 自由文本的载荷脱敏流水线。
pub(crate) fn redact_payload_text(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut hits = 0usize;
    let mut text = input.to_owned();

    // 先处理结构化/高特异性凭据，避免拆碎
    text = replace_counted(&RE_PEM_FULL, &text, &mut hits, |_| {
        TAG_PRIVATE_KEY.to_owned()
    });
    text = replace_counted(&RE_PEM_PARTIAL, &text, &mut hits, |_| {
        TAG_PRIVATE_KEY.to_owned()
    });
    text = replace_counted(&RE_JWT, &text, &mut hits, |_| TAG_JWT.to_owned());
    text = replace_counted(&RE_CLOUD_AK, &text, &mut hits, |_| TAG_CLOUD_AK.to_owned());
    text = replace_counted(&RE_API_TOKEN, &text, &mut hits, |_| {
        TAG_API_TOKEN.to_owned()
    });
    text = replace_conditional(&RE_BEARER, &text, &mut hits, |caps| {
        let prefix = &caps[1];
        let token = &caps[2];
        if is_already_redacted(token) || !looks_like_bearer_secret(token) {
            return None;
        }
        Some(format!("{prefix}{TAG_BEARER}"))
    });
    text = replace_conditional(&RE_BASIC_AUTH, &text, &mut hits, |caps| {
        let prefix = &caps[1];
        let token = &caps[2];
        if is_already_redacted(token) {
            return None;
        }
        Some(format!("{prefix}{TAG_BASIC_AUTH}"))
    });
    text = replace_conditional(&RE_URL_CREDENTIAL, &text, &mut hits, |caps| {
        let scheme = &caps[1];
        let user = &caps[2];
        let pass = &caps[3];
        if is_already_redacted(pass) {
            return None;
        }
        Some(format!("{scheme}{user}:{TAG_CREDENTIAL}@"))
    });

    // 载荷专用 SQL / CLI / Redis 口令字面量
    text = redact_sql_and_cli_credentials(&text, &mut hits);
    text = redact_sql_insert_sensitive_values(&text);

    // 通用 key=value / key: value 与高熵串
    text = redact_kv_pairs(&text, &mut hits);
    text = redact_high_entropy(&text, &mut hits);

    text
}

fn redact_kv_pairs(input: &str, hits: &mut usize) -> String {
    let text = replace_conditional(&RE_KV_EQUALS, input, hits, |caps| {
        let key = &caps[1];
        let sep = &caps[2];
        redact_captured_value(
            &format!("{key}{sep}"),
            caps.get(3).map(|m| m.as_str()),
            caps.get(4).map(|m| m.as_str()),
            caps.get(5).map(|m| m.as_str()),
        )
    });

    let text = replace_conditional(&RE_KV_COLON, &text, hits, |caps| {
        let lead = &caps[1];
        let key_sep = &caps[2];
        redact_captured_value(
            &format!("{lead}{key_sep}"),
            caps.get(3).map(|m| m.as_str()),
            caps.get(4).map(|m| m.as_str()),
            caps.get(5).map(|m| m.as_str()),
        )
    });

    replace_conditional(&RE_SECRET_HEADER, &text, hits, |caps| {
        let prefix = &caps[1];
        let val = &caps[2];
        if val.is_empty() || is_already_redacted(val) || is_placeholder_value(val) {
            return None;
        }
        Some(format!("{prefix}{TAG_CREDENTIAL}"))
    })
}

fn redact_sql_and_cli_credentials(input: &str, hits: &mut usize) -> String {
    let text = replace_conditional(&RE_SQL_PASSWORD_CLAUSE, input, hits, |caps| {
        let prefix = &caps[1];
        redact_captured_value(
            prefix,
            caps.get(2).map(|m| m.as_str()),
            caps.get(3).map(|m| m.as_str()),
            None,
        )
    });

    let text = replace_conditional(&RE_SQL_PASSWORD_FUNC, &text, hits, |caps| {
        let prefix = &caps[1];
        let suffix = &caps[4];
        let replaced = redact_captured_value(
            prefix,
            caps.get(2).map(|m| m.as_str()),
            caps.get(3).map(|m| m.as_str()),
            None,
        )?;
        Some(format!("{replaced}{suffix}"))
    });

    let text = replace_conditional(&RE_CLI_LONG_FLAG, &text, hits, |caps| {
        redact_captured_value(
            &caps[1],
            caps.get(2).map(|m| m.as_str()),
            caps.get(3).map(|m| m.as_str()),
            caps.get(4).map(|m| m.as_str()),
        )
    });

    let text = replace_conditional(&RE_CLI_MYSQL_P, &text, hits, |caps| {
        redact_captured_value(
            &caps[1],
            caps.get(2).map(|m| m.as_str()),
            caps.get(3).map(|m| m.as_str()),
            caps.get(4).map(|m| m.as_str()),
        )
    });

    let text = replace_conditional(&RE_CLI_SSHPASS_P, &text, hits, |caps| {
        redact_captured_value(
            &caps[1],
            caps.get(2).map(|m| m.as_str()),
            caps.get(3).map(|m| m.as_str()),
            caps.get(4).map(|m| m.as_str()),
        )
    });

    let text = replace_conditional(&RE_CLI_REDIS_A, &text, hits, |caps| {
        redact_captured_value(
            &caps[1],
            caps.get(2).map(|m| m.as_str()),
            caps.get(3).map(|m| m.as_str()),
            caps.get(4).map(|m| m.as_str()),
        )
    });

    let text = replace_conditional(&RE_CLI_CURL_USER, &text, hits, |caps| {
        let prefix = &caps[1];
        if let (Some(u), Some(p)) = (caps.get(2), caps.get(3)) {
            if is_already_redacted(p.as_str()) {
                return None;
            }
            return Some(format!("{prefix}'{}:{TAG_CREDENTIAL}'", u.as_str()));
        }
        if let (Some(u), Some(p)) = (caps.get(4), caps.get(5)) {
            if is_already_redacted(p.as_str()) {
                return None;
            }
            return Some(format!("{prefix}\"{}:{TAG_CREDENTIAL}\"", u.as_str()));
        }
        if let (Some(u), Some(p)) = (caps.get(6), caps.get(7)) {
            if is_already_redacted(p.as_str()) {
                return None;
            }
            return Some(format!("{prefix}{}:{TAG_CREDENTIAL}", u.as_str()));
        }
        None
    });

    replace_conditional(&RE_REDIS_AUTH, &text, hits, |caps| {
        redact_captured_value(
            &caps[1],
            caps.get(2).map(|m| m.as_str()),
            caps.get(3).map(|m| m.as_str()),
            caps.get(4).map(|m| m.as_str()),
        )
    })
}

fn redact_captured_value(
    prefix: &str,
    single_quoted: Option<&str>,
    double_quoted: Option<&str>,
    bare: Option<&str>,
) -> Option<String> {
    if let Some(val) = single_quoted {
        if val.is_empty() || is_already_redacted(val) || is_placeholder_value(val) {
            return None;
        }
        return Some(format!("{prefix}'{TAG_CREDENTIAL}'"));
    }
    if let Some(val) = double_quoted {
        if val.is_empty() || is_already_redacted(val) || is_placeholder_value(val) {
            return None;
        }
        return Some(format!("{prefix}\"{TAG_CREDENTIAL}\""));
    }
    if let Some(val) = bare {
        if val.is_empty() || is_already_redacted(val) || is_placeholder_value(val) {
            return None;
        }
        return Some(format!("{prefix}{TAG_CREDENTIAL}"));
    }
    None
}

/// 轻量扫描 `INSERT INTO <table> (<col_list>) VALUES (<val_list>), ...`，
/// 对命中默认敏感列名的对应位置字面量替换为 `'[已脱敏:credential]'`。
fn redact_sql_insert_sensitive_values(sql: &str) -> String {
    let lower = sql.to_ascii_lowercase();
    if !lower.contains("insert") || !lower.contains("values") {
        return sql.to_owned();
    }

    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len());
    let mut cursor = 0usize;

    while let Some(rel_insert) = lower[cursor..].find("insert") {
        let ins_pos = cursor + rel_insert;
        if ins_pos > 0 && is_ident_byte(bytes[ins_pos - 1]) {
            out.push_str(&sql[cursor..ins_pos + 6]);
            cursor = ins_pos + 6;
            continue;
        }
        if ins_pos + 6 < bytes.len() && is_ident_byte(bytes[ins_pos + 6]) {
            out.push_str(&sql[cursor..ins_pos + 6]);
            cursor = ins_pos + 6;
            continue;
        }

        // 查找列名括号与 VALUES 关键字
        let Some(rel_values) = find_keyword_outside_quotes(&lower, ins_pos + 6, "values") else {
            out.push_str(&sql[cursor..ins_pos + 6]);
            cursor = ins_pos + 6;
            continue;
        };
        let header_slice = &sql[ins_pos..rel_values];
        let Some(col_open_rel) = header_slice.find('(') else {
            out.push_str(&sql[cursor..rel_values + 6]);
            cursor = rel_values + 6;
            continue;
        };
        let col_open = ins_pos + col_open_rel;
        let Some(col_close) = find_matching_paren(sql, col_open) else {
            break;
        };
        if col_close >= rel_values {
            out.push_str(&sql[cursor..rel_values + 6]);
            cursor = rel_values + 6;
            continue;
        }

        let cols = split_top_level_csv(&sql[col_open + 1..col_close]);
        let sensitive_indices: Vec<bool> = cols.iter().map(|c| is_sensitive_column(c)).collect();
        if !sensitive_indices.iter().any(|&b| b) {
            out.push_str(&sql[cursor..rel_values + 6]);
            cursor = rel_values + 6;
            continue;
        }

        let mut scan = rel_values + 6;
        out.push_str(&sql[cursor..scan]);

        // 逐组处理 `VALUES (...), (...)`
        loop {
            let ws_end = skip_ascii_ws(sql, scan);
            if ws_end >= sql.len() || !sql[ws_end..].starts_with('(') {
                break;
            }
            out.push_str(&sql[scan..ws_end]);
            let Some(tuple_close) = find_matching_paren(sql, ws_end) else {
                scan = ws_end;
                break;
            };

            let tuple_inner = &sql[ws_end + 1..tuple_close];
            let vals = split_top_level_csv(tuple_inner);
            if vals.len() == sensitive_indices.len() {
                out.push('(');
                for (idx, val_raw) in vals.iter().enumerate() {
                    if idx > 0 {
                        out.push_str(", ");
                    }
                    let val_trim = val_raw.trim();
                    if sensitive_indices[idx]
                        && !val_trim.is_empty()
                        && !is_already_redacted(val_trim)
                        && !is_placeholder_value(val_trim)
                    {
                        out.push('\'');
                        out.push_str(TAG_CREDENTIAL);
                        out.push('\'');
                    } else {
                        out.push_str(val_trim);
                    }
                }
                out.push(')');
            } else {
                out.push_str(&sql[ws_end..=tuple_close]);
            }

            scan = tuple_close + 1;
            let after_ws = skip_ascii_ws(sql, scan);
            if after_ws < sql.len() && sql.as_bytes()[after_ws] == b',' {
                out.push_str(&sql[scan..=after_ws]);
                scan = after_ws + 1;
            } else {
                break;
            }
        }
        cursor = scan;
    }

    out.push_str(&sql[cursor..]);
    out
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn skip_ascii_ws(s: &str, mut idx: usize) -> usize {
    let bytes = s.as_bytes();
    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
        idx += 1;
    }
    idx
}

fn find_keyword_outside_quotes(lower: &str, start: usize, kw: &str) -> Option<usize> {
    let bytes = lower.as_bytes();
    let kw_bytes = kw.as_bytes();
    let mut i = start;
    let mut in_single = false;
    let mut in_double = false;

    while i + kw_bytes.len() <= bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }

        if b == b'\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = true;
            i += 1;
            continue;
        }
        if b == b';' {
            return None;
        }

        if &bytes[i..i + kw_bytes.len()] == kw_bytes {
            let before_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            let after_ok =
                i + kw_bytes.len() == bytes.len() || !is_ident_byte(bytes[i + kw_bytes.len()]);
            if before_ok && after_ok {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn find_matching_paren(s: &str, open_idx: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.get(open_idx) != Some(&b'(') {
        return None;
    }
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut i = open_idx;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_top_level_csv(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                parts.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(&s[start..]);
    parts
}

fn redact_high_entropy(input: &str, hits: &mut usize) -> String {
    let mut out = String::with_capacity(input.len());
    let mut last = 0usize;

    for m in RE_ENTROPY_CANDIDATE.find_iter(input) {
        let tok = m.as_str();
        let before = &input[..m.start()];
        let after = &input[m.end()..];

        // 位于 URL 路径或 Unix 绝对路径中时按 `/` 分段检测，避免吞掉路径前缀并可命中路径末段高熵令牌。
        if tok.contains('/')
            && (tok.starts_with('/') || before.ends_with('.') || before.ends_with("://"))
        {
            let mut seg_out = String::with_capacity(tok.len());
            let mut seg_hit = false;
            for (idx, seg) in tok.split('/').enumerate() {
                if idx > 0 {
                    seg_out.push('/');
                }
                if is_high_entropy_secret(seg) {
                    seg_out.push_str(TAG_HIGH_ENTROPY);
                    *hits += 1;
                    seg_hit = true;
                } else {
                    seg_out.push_str(seg);
                }
            }
            if seg_hit {
                out.push_str(&input[last..m.start()]);
                out.push_str(&seg_out);
                last = m.end();
            }
            continue;
        }

        let in_domain_or_ext = before.ends_with("://") || after.starts_with('.');
        if !in_domain_or_ext && is_high_entropy_secret(tok) {
            out.push_str(&input[last..m.start()]);
            out.push_str(TAG_HIGH_ENTROPY);
            last = m.end();
            *hits += 1;
        }
    }

    if last == 0 {
        return input.to_owned();
    }
    out.push_str(&input[last..]);
    out
}

/// 判定候选字符串是否为高熵随机密钥/令牌。
///
/// 防误判边界：
/// - 排除 UUID（OpsKeel 广泛使用 UUID v7 作为连接/调用/会话 ID）；
/// - 排除纯十六进制摘要（避免误伤审计 SHA-256 哈希与 git commit SHA-1；若出现在敏感键/列下会由键名规则覆盖）；
/// - 排除常见多段连字符/下划线命名标识符（如 `select_order_items_by_customer_id`）与路径；
/// - 要求同时具备足够的字符类别复杂度与香农熵。
fn is_high_entropy_secret(tok: &str) -> bool {
    if tok.len() < 24 || RE_UUID.is_match(tok) {
        return false;
    }

    // 排除明显的文件路径片段（如 var/log/nginx/error）
    if tok.contains('/') {
        let has_mixed_alnum_slash = tok.bytes().any(|b| b.is_ascii_uppercase())
            && tok.bytes().any(|b| b.is_ascii_lowercase())
            && tok.bytes().any(|b| b.is_ascii_digit());
        let looks_base64 = tok.contains('+') || tok.ends_with('=');
        if !has_mixed_alnum_slash && !looks_base64 {
            return false;
        }
    }

    // 排除多段纯字母 snake_case / kebab-case 标识符（如 some_long_variable_name_here）
    if (tok.contains('_') || tok.contains('-')) && !tok.bytes().any(|b| b.is_ascii_digit()) {
        return false;
    }

    // 排除纯十六进制串（40 位 SHA-1 / 64 位 SHA-256 等常见非密钥哈希）
    if tok.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }

    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_digit = false;
    let mut has_b64_sym = false;
    let mut digit_count = 0usize;
    let mut alpha_count = 0usize;

    for b in tok.bytes() {
        if b.is_ascii_uppercase() {
            has_upper = true;
            alpha_count += 1;
        } else if b.is_ascii_lowercase() {
            has_lower = true;
            alpha_count += 1;
        } else if b.is_ascii_digit() {
            has_digit = true;
            digit_count += 1;
        } else if matches!(b, b'+' | b'/' | b'=') {
            has_b64_sym = true;
        }
    }

    let entropy = shannon_entropy(tok);

    // 1. Base64 风格（含 + / = 且大小写混合，长度 ≥ 24，高熵）
    if has_b64_sym && has_upper && has_lower && tok.len() >= 24 && entropy >= 4.0 {
        return true;
    }

    // 2. 大小写 + 数字混合（长度 ≥ 28，香农熵 ≥ 3.8），典型 AWS Secret / OAuth Secret / Base62 令牌
    if has_upper && has_lower && has_digit && tok.len() >= 28 && entropy >= 3.8 {
        return true;
    }

    // 3. 长度 ≥ 32 的无分隔单段随机字母数字串（非纯十六进制，至少 4 位数字与 4 位字母，熵 ≥ 3.8）
    if !tok.contains('/')
        && !tok.contains('-')
        && !tok.contains('_')
        && tok.len() >= 32
        && digit_count >= 4
        && alpha_count >= 4
        && entropy >= 3.8
    {
        return true;
    }

    false
}

fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut freq = [0usize; 256];
    for b in s.bytes() {
        freq[b as usize] += 1;
    }
    let len = s.len() as f64;
    let mut h = 0.0f64;
    for &count in &freq {
        if count > 0 {
            let p = count as f64 / len;
            h -= p * p.log2();
        }
    }
    h
}

fn looks_like_bearer_secret(token: &str) -> bool {
    if token.len() < 8 {
        return false;
    }
    // 排除普通纯英文单词（如 "Bearer authentication"）
    let has_digit = token.bytes().any(|b| b.is_ascii_digit());
    let has_sym = token.bytes().any(|b| !b.is_ascii_alphanumeric());
    let has_mixed_case = token.bytes().any(|b| b.is_ascii_uppercase())
        && token.bytes().any(|b| b.is_ascii_lowercase());
    has_digit || has_sym || (has_mixed_case && token.len() >= 12)
}

fn is_already_redacted(val: &str) -> bool {
    let trimmed = val.trim().trim_matches('\'').trim_matches('"');
    trimmed == MASK_PLACEHOLDER || trimmed.starts_with("[已脱敏:")
}

fn is_placeholder_value(val: &str) -> bool {
    let trimmed = val.trim();
    trimmed.eq_ignore_ascii_case("null")
        || trimmed == "?"
        || (trimmed.starts_with('$')
            && trimmed.len() >= 2
            && trimmed[1..].bytes().all(|b| b.is_ascii_digit()))
        || (trimmed.starts_with(':')
            && trimmed.len() >= 2
            && trimmed[1..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_'))
}

fn replace_counted(
    re: &Regex,
    input: &str,
    hits: &mut usize,
    mut make_replacement: impl FnMut(&Captures<'_>) -> String,
) -> String {
    let mut local_hits = 0usize;
    let replaced = re.replace_all(input, |caps: &Captures<'_>| {
        local_hits += 1;
        make_replacement(caps)
    });
    *hits += local_hits;
    replaced.into_owned()
}

fn replace_conditional(
    re: &Regex,
    input: &str,
    hits: &mut usize,
    mut make_replacement: impl FnMut(&Captures<'_>) -> Option<String>,
) -> String {
    let mut local_hits = 0usize;
    let replaced = re.replace_all(input, |caps: &Captures<'_>| {
        if let Some(rep) = make_replacement(caps) {
            local_hits += 1;
            rep
        } else {
            caps[0].to_owned()
        }
    });
    *hits += local_hits;
    replaced.into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_pem_jwt_cloud_ak_and_bearer() {
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn\n-----END RSA PRIVATE KEY-----";
        let (out, hits) = redact_value_text(pem);
        assert_eq!(out, TAG_PRIVATE_KEY);
        assert!(hits >= 1);

        let jwt = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let (out, _) = redact_value_text(jwt);
        assert_eq!(out, format!("Authorization: Bearer {TAG_JWT}"));

        let aks = "aws=AKIAIOSFODNN7EXAMPLE ali=LTAI5t8ExampleKey1234";
        let (out, _) = redact_value_text(aks);
        assert_eq!(out, format!("aws={TAG_CLOUD_AK} ali={TAG_CLOUD_AK}"));

        let bearer = "Authorization: Bearer tok_live_9876543210abc";
        let (out, _) = redact_value_text(bearer);
        assert_eq!(out, format!("Authorization: Bearer {TAG_BEARER}"));
    }

    #[test]
    fn preserves_uuid_sha256_and_normal_sql() {
        let safe = "SELECT id, username FROM users WHERE invocation_id = '0194b8c0-7f1a-7e2b-9c3d-4e5f6a7b8c9d' AND hash = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'";
        let (out, hits) = redact_value_text(safe);
        assert_eq!(out, safe);
        assert_eq!(hits, 0);
        assert_eq!(redact_payload(safe), safe);
    }

    #[test]
    fn high_entropy_catches_random_secret_without_false_positives() {
        let aws_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let (out, hits) = redact_value_text(aws_secret);
        assert_eq!(out, TAG_HIGH_ENTROPY);
        assert_eq!(hits, 1);

        let path = "/var/log/nginx/2026-12-21-error.log";
        let (out, hits) = redact_value_text(path);
        assert_eq!(out, path);
        assert_eq!(hits, 0);
    }

    #[test]
    fn redact_payload_is_idempotent() {
        let raw = "ALTER USER 'app'@'%' IDENTIFIED BY 'SuperS3cr3t!99'; -- postgres://root:Pass99@127.0.0.1:5432/app";
        let once = redact_payload(raw);
        assert!(!once.contains("SuperS3cr3t!99"));
        assert!(!once.contains("Pass99"));
        assert_eq!(redact_payload(&once), once);
    }
}
