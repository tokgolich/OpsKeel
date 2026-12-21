//! 参数规范化序列化、SHA-256 哈希绑定与载荷安全提取。
//!
//! 职责：
//! - 将任意 JSON [`Value`] 按字典序递归规范化，保证键顺序不同但语义等价的参数产生一致的
//!   `params_hash = sha256(规范化参数)`（契约 §4、§8、§9、用例 #7）；
//! - 计算目标连接绑定哈希 `target_hash = sha256(connection_id || connection_name || environment)`，
//!   在批准后与执行前二次核对目标元数据未被静默篡改；
//! - 为审批卡片提取真实执行原文（`exact_payload`），为审计日志生成经 `opskeel-redact` 脱敏的载荷文本。

use std::collections::BTreeMap;

use opskeel_core::{ConnectionRef, Environment, Value};
use opskeel_redact::Redactor;
use opskeel_vault::ConnectionRecord;
use serde_json::json;
use sha2::{Digest, Sha256};

/// 将 JSON 值递归规范化：对象按键名升序排列，数组保持原序，标量保持原值。
pub fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&str, Value> = map
                .iter()
                .map(|(k, v)| (k.as_str(), canonicalize_json(v)))
                .collect();
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.to_owned(), v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

/// 生成规范化 JSON 字节流。
pub fn canonical_json_bytes(value: &Value) -> Vec<u8> {
    let canonical = canonicalize_json(value);
    serde_json::to_vec(&canonical).unwrap_or_default()
}

/// 计算参数的 SHA-256 规范化哈希（`params_hash`），用于审批绑定、执行前复核与审计记录。
pub fn canonical_params_hash(params: &Value) -> [u8; 32] {
    let bytes = canonical_json_bytes(params);
    Sha256::digest(&bytes).into()
}

/// 计算目标连接的精简 SHA-256 绑定哈希（绑定连接 ID、连接名与原始环境标签）。
pub fn compute_target_hash(
    target: Option<ConnectionRef>,
    connection_name: Option<&str>,
    environment: Environment,
) -> [u8; 32] {
    let payload = json!({
        "connection_id": target.map(|t| t.id.to_string()),
        "connection_name": connection_name,
        "environment": environment,
    });
    let bytes = canonical_json_bytes(&payload);
    Sha256::digest(&bytes).into()
}

/// 计算目标连接的完整端点 SHA-256 绑定哈希（覆盖 `id`/`name`/`kind`/`host`/`port`/`username`/
/// `database`/`file_path`/`ssh_options`/`environment`，不含凭据与时间戳），
/// 防范审批等待窗口内通过 `update_connection` 将同一连接名静默改指他库或他机。
pub fn compute_connection_target_hash(
    record: Option<&ConnectionRecord>,
    environment: Environment,
) -> [u8; 32] {
    let payload = match record {
        Some(r) => json!({
            "connection_id": r.id.to_string(),
            "connection_name": r.name,
            "kind": r.kind,
            "host": r.host,
            "port": r.port,
            "database": r.database,
            "username": r.username,
            "file_path": r.file_path,
            "ssh_options": r.ssh_options,
            "environment": environment,
        }),
        None => json!({
            "connection_id": Value::Null,
            "environment": environment,
        }),
    };
    let bytes = canonical_json_bytes(&payload);
    Sha256::digest(&bytes).into()
}

/// 将 32 字节哈希编码为 64 位小写十六进制字符串。
pub fn encode_hex32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// 提取面向桌面端人工审批卡片的真实执行原文（契约 §8：`exact_payload`，绝非模型摘要）。
///
/// 仅当参数对象**只包含单一 `sql` 或 `command` 字符串字段**时直接展示该原文；
/// 存在任意附加参数（如 `workdir`、`max_rows`、`timeout_ms` 等）时一律返回完整规范化 JSON，
/// 杜绝静默丢弃关键执行上下文。
pub fn extract_exact_payload(params: &Value) -> String {
    if let Some(obj) = params.as_object()
        && obj.len() == 1
    {
        if let Some(sql) = obj.get("sql").and_then(Value::as_str) {
            return sql.to_owned();
        }
        if let Some(cmd) = obj.get("command").and_then(Value::as_str) {
            return cmd.to_owned();
        }
    }
    let canonical = canonicalize_json(params);
    serde_json::to_string(&canonical).unwrap_or_else(|_| "<unserializable>".to_owned())
}

/// 构造写入审计 `payload_redacted` 列的脱敏载荷文本（对所有主体强制脱敏，含 `Principal::Human`）。
pub fn format_redacted_audit_payload(redactor: &Redactor, params: &Value) -> String {
    let redacted = redactor.redact_payload_value(&canonicalize_json(params));
    serde_json::to_string(&redacted).unwrap_or_else(|_| "<unserializable>".to_owned())
}

/// 构造未注册能力（`meta.unknown`）的脱敏审计载荷文本（契约 §4 第 1 步）。
pub fn format_unknown_capability_payload(
    redactor: &Redactor,
    raw_capability_id: &str,
    params: &Value,
) -> String {
    let redacted_name = redactor.redact_payload(raw_capability_id);
    let redacted_params = redactor.redact_payload_value(&canonicalize_json(params));
    let payload = json!({
        "unknown_capability": redacted_name,
        "params": redacted_params,
    });
    serde_json::to_string(&payload).unwrap_or(redacted_name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_params_hash_is_order_independent_and_sensitive_to_changes() {
        let a = json!({"b": 2, "a": {"y": true, "x": "SELECT 1"}});
        let b = json!({"a": {"x": "SELECT 1", "y": true}, "b": 2});
        let c = json!({"a": {"x": "SELECT 2", "y": true}, "b": 2});

        assert_eq!(canonical_params_hash(&a), canonical_params_hash(&b));
        assert_ne!(canonical_params_hash(&a), canonical_params_hash(&c));
        assert_eq!(encode_hex32(&canonical_params_hash(&a)).len(), 64);
    }

    #[test]
    fn target_hash_detects_name_id_or_environment_changes() {
        let id1 = ConnectionRef::generate();
        let id2 = ConnectionRef::generate();
        let h1 = compute_target_hash(Some(id1), Some("prod-db"), Environment::Prod);
        let h2 = compute_target_hash(Some(id1), Some("prod-db-renamed"), Environment::Prod);
        let h3 = compute_target_hash(Some(id1), Some("prod-db"), Environment::Dev);
        let h4 = compute_target_hash(Some(id2), Some("prod-db"), Environment::Prod);

        assert_ne!(h1, h2);
        assert_ne!(h1, h3);
        assert_ne!(h1, h4);
    }

    #[test]
    fn unknown_capability_payload_redacts_secrets_in_name_and_params() {
        let redactor = Redactor::default();
        let raw_cap = "evil.op password=SuperSecret999!";
        let params = json!({"password": "MyDbPassword!77", "sql": "SELECT 1"});
        let text = format_unknown_capability_payload(&redactor, raw_cap, &params);
        assert!(!text.contains("SuperSecret999!"));
        assert!(!text.contains("MyDbPassword!77"));
        assert!(text.contains("unknown_capability"));
    }

    #[test]
    fn extract_exact_payload_only_unwraps_single_field_sql_or_command() {
        assert_eq!(
            extract_exact_payload(&json!({"sql": "UPDATE users SET status = 0"})),
            "UPDATE users SET status = 0"
        );
        assert_eq!(
            extract_exact_payload(&json!({"command": "systemctl restart nginx"})),
            "systemctl restart nginx"
        );

        let multi_cmd = extract_exact_payload(&json!({
            "command": "rm -rf ./out",
            "workdir": "/etc"
        }));
        assert!(multi_cmd.contains("rm -rf ./out"));
        assert!(multi_cmd.contains("\"/etc\""));
        assert!(multi_cmd.contains("workdir"));

        let multi_sql = extract_exact_payload(&json!({
            "sql": "SELECT * FROM orders",
            "max_rows": 999999
        }));
        assert!(multi_sql.contains("SELECT * FROM orders"));
        assert!(multi_sql.contains("999999"));
        assert!(multi_sql.contains("max_rows"));
    }

    #[test]
    fn connection_target_hash_detects_endpoint_field_mutations() {
        use opskeel_core::Uuid;
        use opskeel_vault::{ConnectionKind, SshOptions};
        use time::OffsetDateTime;

        let base = ConnectionRecord {
            id: Uuid::now_v7(),
            name: "prod-db".into(),
            kind: ConnectionKind::Postgres,
            host: Some("127.0.0.1".into()),
            port: Some(5432),
            database: Some("app".into()),
            username: Some("reader".into()),
            file_path: None,
            ssh_options: None,
            environment: Environment::Prod,
            has_secret: false,
            created_at: OffsetDateTime::now_utc(),
            updated_at: OffsetDateTime::now_utc(),
        };
        let h_base = compute_connection_target_hash(Some(&base), Environment::Prod);

        let mut host_changed = base.clone();
        host_changed.host = Some("127.0.0.2".into());
        assert_ne!(
            h_base,
            compute_connection_target_hash(Some(&host_changed), Environment::Prod)
        );

        let mut port_changed = base.clone();
        port_changed.port = Some(5433);
        assert_ne!(
            h_base,
            compute_connection_target_hash(Some(&port_changed), Environment::Prod)
        );

        let mut db_changed = base.clone();
        db_changed.database = Some("other_db".into());
        assert_ne!(
            h_base,
            compute_connection_target_hash(Some(&db_changed), Environment::Prod)
        );

        let mut user_changed = base.clone();
        user_changed.username = Some("admin".into());
        assert_ne!(
            h_base,
            compute_connection_target_hash(Some(&user_changed), Environment::Prod)
        );

        let mut file_changed = base.clone();
        file_changed.kind = ConnectionKind::Sqlite;
        file_changed.host = None;
        file_changed.port = None;
        file_changed.file_path = Some("/tmp/a.sqlite".into());
        let h_file_a = compute_connection_target_hash(Some(&file_changed), Environment::Prod);
        file_changed.file_path = Some("/tmp/b.sqlite".into());
        assert_ne!(
            h_file_a,
            compute_connection_target_hash(Some(&file_changed), Environment::Prod)
        );

        let mut ssh_changed = base.clone();
        ssh_changed.kind = ConnectionKind::Ssh;
        ssh_changed.ssh_options = Some(SshOptions {
            proxy_jump: Some("bastion-a".into()),
            ..Default::default()
        });
        let h_ssh_a = compute_connection_target_hash(Some(&ssh_changed), Environment::Prod);
        ssh_changed.ssh_options = Some(SshOptions {
            proxy_jump: Some("bastion-b".into()),
            ..Default::default()
        });
        assert_ne!(
            h_ssh_a,
            compute_connection_target_hash(Some(&ssh_changed), Environment::Prod)
        );
    }
}
