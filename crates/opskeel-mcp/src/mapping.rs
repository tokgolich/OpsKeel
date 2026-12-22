//! 能力注册中心到 MCP 工具定义与调用参数的映射层（契约 §12）。
//!
//! 职责：
//! - 能力 ID `.` → `_` 的确定性映射与反向解析（兼容未注册/未授权能力，确保所有 `tools/call` 均走 `Dispatcher` 落审计）；
//! - 从 [`CapabilitySpec`] 自动生成 MCP [`Tool`]、输入 JSON Schema 与 [`ToolAnnotations`]
//!   （`Effect::Read` → `readOnlyHint: true`，`Effect::Admin` → `destructiveHint: true`）；
//! - 从 `tools/call` 参数中提取 `connection_id` 映射到 `InvokeRequest.target`，严禁接受或传递客户端伪造的环境字段。

use std::sync::Arc;

use opskeel_core::{CapabilityId, CapabilitySpec, ConnectionRef, Domain, Effect, Uuid, Value};
use opskeel_dispatch::{
    CAP_DB_LIST_CONNECTIONS, CAP_META_AUDIT_SEARCH, CAP_META_IMPORT_LEGACY,
    CAP_META_SET_ENVIRONMENT, Dispatcher, is_mcp_forbidden_capability,
};
use rmcp::model::{JsonObject, Tool, ToolAnnotations};
use serde_json::{Map, json};

/// MCP 工具参数中用于指定目标连接引用的标准字段名。
pub const PARAM_CONNECTION_ID: &str = "connection_id";

/// 静态与动态判断能力 ID 或 MCP 工具名（支持 `.` 与 `_` 两种形态）是否永久禁止向外部 MCP 暴露或放行。
///
/// 覆盖范围（契约 §12、§14；ADR-002 §2.1–§2.2）：
/// - `meta.audit_search` / `meta.set_environment` / `meta.import_legacy`（含下划线形态）；
/// - 全部人工独占会话与流控制：`session.*` / `session_*`（含 `session_db_*`、`session_pty_*`、
///   `session_tunnel_*`、`session_stream_*` 等）；
/// - 全部端口转发隧道：`ssh.tunnel_*` / `ssh_tunnel_*`、`ssh.tunnel.*`、`tunnel.*` / `tunnel_*`；
/// - 全部交互终端：`pty.*` / `pty_*`、`terminal.*` / `terminal_*`。
pub fn is_mcp_permanently_forbidden(name_or_id: &str) -> bool {
    let normalized = name_or_id.trim().to_ascii_lowercase();
    if let Ok(cap_id) = CapabilityId::new(normalized.as_str())
        && is_mcp_forbidden_capability(&cap_id)
    {
        return true;
    }

    let meta_audit_tool = CAP_META_AUDIT_SEARCH.replace('.', "_");
    let meta_env_tool = CAP_META_SET_ENVIRONMENT.replace('.', "_");
    let meta_import_tool = CAP_META_IMPORT_LEGACY.replace('.', "_");

    normalized == CAP_META_AUDIT_SEARCH
        || normalized == meta_audit_tool
        || normalized == CAP_META_SET_ENVIRONMENT
        || normalized == meta_env_tool
        || normalized == CAP_META_IMPORT_LEGACY
        || normalized == meta_import_tool
        || normalized.starts_with("session.")
        || normalized.starts_with("session_")
        || normalized.starts_with("ssh.tunnel_")
        || normalized.starts_with("ssh_tunnel_")
        || normalized.starts_with("ssh.tunnel.")
        || normalized.starts_with("tunnel.")
        || normalized.starts_with("tunnel_")
        || normalized.starts_with("pty.")
        || normalized.starts_with("pty_")
        || normalized.starts_with("terminal.")
        || normalized.starts_with("terminal_")
}

/// 将 OpsKeel 能力 ID 映射为 MCP 工具名（`.` 替换为 `_`）。
///
/// 示例：`db.list_connections` → `db_list_connections`、`db.query` → `db_query`。
pub fn capability_id_to_tool_name(id: &CapabilityId) -> String {
    id.as_str().replace('.', "_")
}

/// 将外部 MCP 客户端传入的工具名反查为 `Dispatcher` 注册中心中的真实能力 ID。
///
/// 解析规则：
/// 1. 在注册中心查找 `capability_id_to_tool_name(&spec.id) == tool_name` 的精确匹配项；
/// 2. 若未命中且 `tool_name` 本身即为已注册的能力 ID（例如客户端直接强行传 `sftp.write` 或 `meta.audit_search`），
///    返回该真实能力 ID 以便交由 `Dispatcher` 统一拒绝并落审计；
/// 3. 若均未注册，原样返回 `tool_name`，由 `Dispatcher` 第 1 步按 `meta.unknown` 拒绝并落审计。
pub fn resolve_capability_id(dispatcher: &Dispatcher, tool_name: &str) -> String {
    let specs = dispatcher.list_capabilities();
    if let Some(found) = specs
        .iter()
        .find(|spec| capability_id_to_tool_name(&spec.id) == tool_name)
    {
        return found.id.as_str().to_owned();
    }
    if let Some(spec) = dispatcher.get_capability_spec(tool_name) {
        return spec.id.as_str().to_owned();
    }
    tool_name.to_owned()
}

/// 判断该能力在 MCP 侧是否需要通过 `connection_id` 指定目标连接。
///
/// - `db.list_connections` 与 `Domain::Meta` 能力无需目标连接；
/// - 其余连接型能力（`db.schema` / `db.query` / `db.explain` / `redis.*` / `ssh.*` / `sftp.*` / `http.*`）需要目标连接。
pub fn capability_requires_target(spec: &CapabilitySpec) -> bool {
    spec.domain != Domain::Meta && spec.id.as_str() != CAP_DB_LIST_CONNECTIONS
}

/// 按契约 §12 由能力静态描述生成 MCP [`ToolAnnotations`]。
///
/// - `Effect::Read`：`readOnlyHint = true`、`destructiveHint = false`；
/// - `Effect::Write`：`readOnlyHint = false`、`destructiveHint = false`；
/// - `Effect::Exec`：`readOnlyHint = false`（副作用无法静态确定，不宣称非破坏）；
/// - `Effect::Admin`：`readOnlyHint = false`、`destructiveHint = true`。
pub fn annotations_for_spec(spec: &CapabilitySpec) -> ToolAnnotations {
    let base = ToolAnnotations::with_title(spec.title.clone()).open_world(false);
    match spec.effect {
        Effect::Read => base.read_only(true).destructive(false),
        Effect::Write => base.read_only(false).destructive(false),
        Effect::Exec => base.read_only(false),
        Effect::Admin => base.read_only(false).destructive(true),
    }
}

/// 判断能力原始 `params_schema` 是否已原生声明 `connection_id` 属性。
pub(crate) fn schema_declares_connection_id(spec: &CapabilitySpec) -> bool {
    serde_json::to_value(&spec.params_schema)
        .ok()
        .and_then(|v| v.get("properties")?.as_object().cloned())
        .is_some_and(|props| props.contains_key(PARAM_CONNECTION_ID))
}

/// 从 [`CapabilitySpec`] 生成对外暴露的 MCP [`Tool`] 定义与输入 JSON Schema。
///
/// 当能力需要目标连接且其原始 Schema 未声明 `connection_id` 时，自动注入 `connection_id`（UUID 字符串）属性：
/// - 若当前 MCP 会话未绑定固定单连接（`has_bound_connection == false`），同时将 `connection_id` 标记为 `required`；
/// - 若已绑定固定单连接，则 `connection_id` 可选（缺省自动落到绑定连接，显式传入其他连接仍由 `Dispatcher` 校验）。
pub fn spec_to_mcp_tool(spec: &CapabilitySpec, has_bound_connection: bool) -> Tool {
    let tool_name = capability_id_to_tool_name(&spec.id);
    let input_schema = build_input_schema(spec, has_bound_connection);
    Tool::new(tool_name, spec.description.clone(), Arc::new(input_schema))
        .with_title(spec.title.clone())
        .with_annotations(annotations_for_spec(spec))
}

fn build_input_schema(spec: &CapabilitySpec, has_bound_connection: bool) -> JsonObject {
    let mut obj = match serde_json::to_value(&spec.params_schema) {
        Ok(Value::Object(map)) => map,
        _ => Map::new(),
    };

    // MCP 规范要求工具 inputSchema 顶层类型为 "object"
    obj.entry("type".to_owned())
        .or_insert_with(|| Value::String("object".to_owned()));

    if capability_requires_target(spec) {
        let props_value = obj
            .entry("properties".to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if !props_value.is_object() {
            *props_value = Value::Object(Map::new());
        }

        let already_declared = props_value
            .as_object()
            .is_some_and(|props| props.contains_key(PARAM_CONNECTION_ID));

        if !already_declared {
            if let Some(props) = props_value.as_object_mut() {
                props.insert(
                    PARAM_CONNECTION_ID.to_owned(),
                    json!({
                        "type": "string",
                        "format": "uuid",
                        "description": "目标连接引用 ID（UUID v7，可通过 db_list_connections 获取 ref.id；查询 Redis/SSH 连接时请传 include_non_db=true；环境由 OpsKeel 连接库权威解析，调用方不可指定）"
                    }),
                );
            }

            if !has_bound_connection {
                let req_value = obj
                    .entry("required".to_owned())
                    .or_insert_with(|| Value::Array(Vec::new()));
                if let Some(req_arr) = req_value.as_array_mut() {
                    let exists = req_arr
                        .iter()
                        .any(|item| item.as_str() == Some(PARAM_CONNECTION_ID));
                    if !exists {
                        req_arr.push(Value::String(PARAM_CONNECTION_ID.to_owned()));
                    }
                }
            }
        }
    }

    obj
}

/// 从 MCP `tools/call` 参数对象中解析 `InvokeRequest.target` 与清洗后的能力参数。
///
/// 安全约束：
/// - 若调用方传入了 `connection_id`，必须为合法 UUID 字符串，严禁静默降级为 `None`；
/// - 若该能力原始 Schema 未声明 `connection_id` 字段，则从转发给 `Dispatcher` 的 `params` 中剥离该路由字段，
///   避免触发目标能力 `deny_unknown_fields` / `additionalProperties: false` 校验失败；
/// - 绝不读取或透传调用方伪造的环境信息，环境由 `Dispatcher` 第 3 步从 Vault 解析。
pub(crate) fn extract_target_and_params(
    spec: Option<&CapabilitySpec>,
    arguments: Option<JsonObject>,
    bound_connection: Option<ConnectionRef>,
) -> Result<(Option<ConnectionRef>, Value), String> {
    let mut map = arguments.unwrap_or_default();
    let keep_in_params = spec.is_some_and(schema_declares_connection_id);

    let explicit_target = if let Some(raw_val) = map.get(PARAM_CONNECTION_ID) {
        if raw_val.is_null() {
            if !keep_in_params {
                map.remove(PARAM_CONNECTION_ID);
            }
            None
        } else {
            let raw_str = raw_val
                .as_str()
                .ok_or_else(|| "参数 `connection_id` 必须是合法的 UUID 字符串".to_owned())?;
            let parsed = Uuid::parse_str(raw_str.trim())
                .map_err(|_| "参数 `connection_id` 不是合法的 UUID 格式".to_owned())?;
            if !keep_in_params {
                map.remove(PARAM_CONNECTION_ID);
            }
            Some(ConnectionRef::new(parsed))
        }
    } else {
        None
    };

    let target = explicit_target.or(bound_connection);
    Ok((target, Value::Object(map)))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use opskeel_core::{ResultKind, Schema};

    use super::*;

    fn dummy_query_schema() -> Schema {
        serde_json::from_value(json!({
            "type": "object",
            "properties": {
                "sql": { "type": "string" }
            },
            "required": ["sql"],
            "additionalProperties": false
        }))
        .expect("合法 JSON Schema")
    }

    fn schema_with_native_connection_id() -> Schema {
        serde_json::from_value(json!({
            "type": "object",
            "properties": {
                "connection_id": { "type": "string" },
                "note": { "type": "string" }
            },
            "required": ["connection_id"],
            "additionalProperties": false
        }))
        .expect("合法 JSON Schema")
    }

    fn sample_spec(id: &str, domain: Domain, effect: Effect) -> CapabilitySpec {
        CapabilitySpec {
            id: CapabilityId::new(id).unwrap(),
            title: format!("标题:{id}"),
            description: format!("说明:{id}"),
            domain,
            effect,
            params_schema: dummy_query_schema(),
            result_kind: ResultKind::Table,
            default_timeout: Duration::from_secs(10),
            supports_preview: false,
        }
    }

    #[test]
    fn maps_capability_ids_to_underscore_tool_names() {
        for (cap, tool) in [
            ("db.list_connections", "db_list_connections"),
            ("db.schema", "db_schema"),
            ("db.explain", "db_explain"),
            ("db.query", "db_query"),
            ("db.edit_rows", "db_edit_rows"),
            ("db.export", "db_export"),
            ("db.import", "db_import"),
            ("redis.scan", "redis_scan"),
            ("redis.get", "redis_get"),
            ("redis.command", "redis_command"),
            ("ssh.exec", "ssh_exec"),
            ("ssh.tail_log", "ssh_tail_log"),
            ("sftp.list", "sftp_list"),
            ("sftp.read", "sftp_read"),
            ("sftp.write", "sftp_write"),
            ("ssh.tunnel_open", "ssh_tunnel_open"),
        ] {
            let id = CapabilityId::new(cap).unwrap();
            assert_eq!(capability_id_to_tool_name(&id), tool);
        }
    }

    #[test]
    fn permanently_forbidden_guard_blocks_all_meta_session_tunnel_and_pty_variants() {
        for forbidden in [
            "meta.audit_search",
            "meta_audit_search",
            "META_AUDIT_SEARCH",
            "meta.set_environment",
            "meta_set_environment",
            "meta.import_legacy",
            "meta_import_legacy",
            "session.open",
            "session_open",
            "session.close",
            "session_close",
            "session.cancel",
            "session_cancel",
            "session.db_open",
            "session_db_open",
            "session.db_query",
            "session_db_query",
            "session.pty_open",
            "session_pty_open",
            "session.pty_write",
            "session_pty_write",
            "session.tunnel_open",
            "session_tunnel_open",
            "session.stream_open",
            "session_stream_open",
            "ssh.tunnel_open",
            "ssh_tunnel_open",
            "ssh.tunnel_close",
            "ssh_tunnel_close",
            "ssh.tunnel_list",
            "ssh_tunnel_list",
            "tunnel.open",
            "tunnel_open",
            "pty.open",
            "pty_open",
            "pty.write",
            "pty_write",
            "terminal.send_keys",
            "terminal_send_keys",
        ] {
            assert!(
                is_mcp_permanently_forbidden(forbidden),
                "必须永久禁止 MCP 暴露或放行 {forbidden}"
            );
        }

        // 全部 15 项合法 MVP 能力（点分与下划线两种形态）均不应被误伤
        for allowed in [
            "db.list_connections",
            "db_list_connections",
            "db.schema",
            "db_schema",
            "db.explain",
            "db_explain",
            "db.query",
            "db_query",
            "db.edit_rows",
            "db_edit_rows",
            "db.export",
            "db_export",
            "db.import",
            "db_import",
            "redis.scan",
            "redis_scan",
            "redis.get",
            "redis_get",
            "redis.command",
            "redis_command",
            "ssh.exec",
            "ssh_exec",
            "ssh.tail_log",
            "ssh_tail_log",
            "sftp.list",
            "sftp_list",
            "sftp.read",
            "sftp_read",
            "sftp.write",
            "sftp_write",
        ] {
            assert!(
                !is_mcp_permanently_forbidden(allowed),
                "合法 MVP 能力 {allowed} 不应被误判为永久禁止项"
            );
        }
    }

    #[test]
    fn maps_effect_to_mcp_annotations() {
        let read_ann = annotations_for_spec(&sample_spec("db.query", Domain::Db, Effect::Read));
        assert_eq!(read_ann.read_only_hint, Some(true));
        assert_eq!(read_ann.destructive_hint, Some(false));

        let write_ann =
            annotations_for_spec(&sample_spec("sftp.write", Domain::Sftp, Effect::Write));
        assert_eq!(write_ann.read_only_hint, Some(false));
        assert_eq!(write_ann.destructive_hint, Some(false));

        let exec_ann = annotations_for_spec(&sample_spec("ssh.exec", Domain::Ssh, Effect::Exec));
        assert_eq!(exec_ann.read_only_hint, Some(false));
        assert_eq!(exec_ann.destructive_hint, None);

        let admin_ann =
            annotations_for_spec(&sample_spec("db.admin_drop", Domain::Db, Effect::Admin));
        assert_eq!(admin_ann.read_only_hint, Some(false));
        assert_eq!(admin_ann.destructive_hint, Some(true));
    }

    #[test]
    fn injects_connection_id_schema_for_target_capabilities_only() {
        let query_spec = sample_spec("db.query", Domain::Db, Effect::Read);
        let tool_unbound = spec_to_mcp_tool(&query_spec, false);
        assert_eq!(tool_unbound.name.as_ref(), "db_query");
        let schema_val = tool_unbound.schema_as_json_value();
        assert!(schema_val["properties"]["connection_id"].is_object());
        assert!(schema_val["properties"]["sql"].is_object());
        let required = schema_val["required"].as_array().unwrap();
        assert!(required.iter().any(|v| v == "connection_id"));
        assert!(required.iter().any(|v| v == "sql"));

        let tool_bound = spec_to_mcp_tool(&query_spec, true);
        let bound_required = tool_bound.schema_as_json_value()["required"]
            .as_array()
            .unwrap()
            .clone();
        assert!(
            !bound_required.iter().any(|v| v == "connection_id"),
            "绑定单连接会话时 connection_id 可省略"
        );

        let list_spec = sample_spec("db.list_connections", Domain::Db, Effect::Read);
        let list_tool = spec_to_mcp_tool(&list_spec, false);
        assert!(
            list_tool.schema_as_json_value()["properties"]
                .get("connection_id")
                .is_none(),
            "db.list_connections 不应注入 connection_id"
        );
    }

    #[test]
    fn extracts_and_strips_connection_id_and_rejects_invalid_uuid() {
        let query_spec = sample_spec("db.query", Domain::Db, Effect::Read);
        let conn = ConnectionRef::generate();
        let mut args = JsonObject::new();
        args.insert("connection_id".into(), Value::String(conn.id.to_string()));
        args.insert("sql".into(), Value::String("SELECT 1".into()));

        let (target, params) = extract_target_and_params(Some(&query_spec), Some(args), None)
            .expect("合法 connection_id 应解析成功");
        assert_eq!(target, Some(conn));
        assert_eq!(params, json!({"sql": "SELECT 1"}));

        let mut bad_args = JsonObject::new();
        bad_args.insert("connection_id".into(), Value::String("not-a-uuid".into()));
        bad_args.insert("sql".into(), Value::String("SELECT 1".into()));
        let err = extract_target_and_params(Some(&query_spec), Some(bad_args), None)
            .expect_err("非法 UUID 必须被拒绝");
        assert!(err.contains("UUID"));

        // 原生声明了 connection_id 的能力保留该参数字段，同时仍提取到 target
        let mut native_spec = sample_spec("db.native", Domain::Db, Effect::Read);
        native_spec.params_schema = schema_with_native_connection_id();
        let mut native_args = JsonObject::new();
        native_args.insert("connection_id".into(), Value::String(conn.id.to_string()));
        native_args.insert("note".into(), Value::String("ok".into()));
        let (native_target, native_params) =
            extract_target_and_params(Some(&native_spec), Some(native_args), None).unwrap();
        assert_eq!(native_target, Some(conn));
        assert_eq!(
            native_params,
            json!({"connection_id": conn.id.to_string(), "note": "ok"})
        );
    }
}
