//! 统一 CLI 命令执行引擎：将全部子命令映射到 `opskeel-dispatch`。
//!
//! 安全红线：
//! - 所有能力调用（`db.*` / `redis.*` / `ssh.*` / `sftp.*`）均固定注入 `Principal::Cli { tty }`，
//!   由 `Dispatcher::invoke` 走完整 10 步流水线（策略判定、脱敏、限行、先审计后返回）；
//! - 绝不向请求中自报环境标签，`ConnectionRef` 解析仅提供连接 UUID；
//! - 无桌面审批在线时，需审批调用由 `Dispatcher` 拒绝并落审计；
//! - `audit` 与 `mcp grants` 仅经 `Dispatcher` 公开只读门面执行，绝不暴露写接口或凭据读取。

use std::io::Read as _;
use std::path::Path;
use std::time::Duration;

use opskeel_core::{CapabilityId, ConnectionRef, InvokeRequest, Principal, Uuid, Value};
use opskeel_dispatch::{
    AuditFilter, AuditRecordView, CAP_DB_EDIT_ROWS, CAP_DB_EXPLAIN, CAP_DB_EXPORT, CAP_DB_IMPORT,
    CAP_DB_LIST_CONNECTIONS, CAP_DB_QUERY, CAP_DB_SCHEMA, CAP_REDIS_COMMAND, CAP_REDIS_GET,
    CAP_REDIS_SCAN, CAP_SFTP_LIST, CAP_SFTP_READ, CAP_SFTP_WRITE, CAP_SSH_EXEC, CAP_SSH_TAIL_LOG,
    ChainVerification, ConnectionKind, Dispatcher, MAX_PAGE_SIZE, read_anchor_file,
    write_anchor_file,
};
use serde_json::{Map, json};

use crate::cli::{
    AuditAction, AuditSearchArgs, DbAction, DbEditRowsArgs, DbExplainArgs, DbExportArgs,
    DbImportArgs, DbListArgs, DbQueryArgs, DbSchemaArgs, DomainCommand, McpAction, RedisAction,
    SftpAction, SshAction,
};
use crate::error::CliError;
use crate::format::{CommandOutput, WrittenFileInfo, extract_export_text};
use crate::rfc3339::parse_rfc3339;

/// 读取本地导入/写入文件的最大字节保护（16 MiB），防止误传超大文件触发 OOM。
const MAX_LOCAL_INPUT_BYTES: u64 = 16 * 1024 * 1024;

/// 基于给定 [`Dispatcher`] 执行单个领域命令。
///
/// `tty` 仅作为审计标签传入 [`Principal::Cli`]（`cli:tty` / `cli:notty`），无论真假均按自动主体判定。
pub async fn execute_command(
    dispatcher: &Dispatcher,
    command: &DomainCommand,
    timeout: Duration,
    tty: bool,
) -> Result<CommandOutput, CliError> {
    let principal = Principal::Cli { tty };

    match command {
        DomainCommand::Db { action } => {
            execute_db(dispatcher, action.as_ref(), principal, timeout).await
        }
        DomainCommand::Redis { action } => {
            execute_redis(dispatcher, action, principal, timeout).await
        }
        DomainCommand::Ssh { action } => execute_ssh(dispatcher, action, principal, timeout).await,
        DomainCommand::Sftp { action } => {
            execute_sftp(dispatcher, action, principal, timeout).await
        }
        DomainCommand::Audit { action } => execute_audit(dispatcher, action.as_ref()).await,
        DomainCommand::Mcp { action } => execute_mcp(dispatcher, action),
    }
}

/// 按连接名称或 UUID 解析为 [`ConnectionRef`]（绝不传出环境标签或凭据）。
///
/// 规则：
/// 1. 优先按连接名在 `Dispatcher` 门面中查找；
/// 2. 未按名称命中时，若输入为合法 UUID 则返回对应 `ConnectionRef` 交由 `Dispatcher::invoke` 核验
///    （目标不存在时由 `Dispatcher` 写入 `target_not_found` 审计并返回 `TargetNotFound` → 退出码 2）；
/// 3. 否则直接返回 [`CliError::ConnectionNotFound`]（退出码 2）。
pub async fn resolve_connection_ref(
    dispatcher: &Dispatcher,
    selector: &str,
) -> Result<ConnectionRef, CliError> {
    let trimmed = selector.trim();
    if trimmed.is_empty() {
        return Err(CliError::InvalidArg("--conn 连接标识不能为空".into()));
    }

    if let Some(record) = dispatcher.find_connection_by_name(trimmed).await? {
        return Ok(record.connection_ref());
    }

    if let Ok(uuid) = Uuid::parse_str(trimmed) {
        return Ok(ConnectionRef::new(uuid));
    }

    Err(CliError::ConnectionNotFound {
        selector: trimmed.to_owned(),
    })
}

async fn invoke_capability(
    dispatcher: &Dispatcher,
    capability: &str,
    params: Value,
    principal: Principal,
    target: Option<ConnectionRef>,
    timeout: Duration,
) -> Result<CommandOutput, CliError> {
    let request = InvokeRequest {
        principal,
        target,
        parent: None,
        timeout,
    };
    let result = dispatcher.invoke(capability, params, request).await?;
    Ok(CommandOutput::Invoke {
        capability: capability.to_owned(),
        result: Box::new(result),
        written_file: None,
    })
}

// ========================================================================= db

async fn execute_db(
    dispatcher: &Dispatcher,
    action: &DbAction,
    principal: Principal,
    timeout: Duration,
) -> Result<CommandOutput, CliError> {
    match action {
        DbAction::List(args) => execute_db_list(dispatcher, args, principal, timeout).await,
        DbAction::Schema(args) => execute_db_schema(dispatcher, args, principal, timeout).await,
        DbAction::Query(args) => execute_db_query(dispatcher, args, principal, timeout).await,
        DbAction::Explain(args) => execute_db_explain(dispatcher, args, principal, timeout).await,
        DbAction::EditRows(args) => {
            execute_db_edit_rows(dispatcher, args, principal, timeout).await
        }
        DbAction::Export(args) => execute_db_export(dispatcher, args, principal, timeout).await,
        DbAction::Import(args) => execute_db_import(dispatcher, args, principal, timeout).await,
    }
}

async fn execute_db_list(
    dispatcher: &Dispatcher,
    args: &DbListArgs,
    principal: Principal,
    timeout: Duration,
) -> Result<CommandOutput, CliError> {
    let mut map = Map::new();
    map.insert("include_non_db".into(), Value::Bool(args.include_non_db));
    if let Some(env) = args.env {
        map.insert("environment".into(), Value::String(env.as_str().to_owned()));
    }
    if let Some(kind) = args.kind {
        map.insert("kind".into(), Value::String(kind.as_str().to_owned()));
    }
    invoke_capability(
        dispatcher,
        CAP_DB_LIST_CONNECTIONS,
        Value::Object(map),
        principal,
        None,
        timeout,
    )
    .await
}

async fn execute_db_schema(
    dispatcher: &Dispatcher,
    args: &DbSchemaArgs,
    principal: Principal,
    timeout: Duration,
) -> Result<CommandOutput, CliError> {
    let target = resolve_connection_ref(dispatcher, &args.conn).await?;
    let mut map = Map::new();
    if let Some(ref db) = args.database {
        if db.trim().is_empty() {
            return Err(CliError::InvalidArg("--database 不能为空白字符串".into()));
        }
        map.insert("database".into(), Value::String(db.clone()));
    }
    if let Some(ref pat) = args.table_pattern {
        if pat.trim().is_empty() {
            return Err(CliError::InvalidArg(
                "--table-pattern 不能为空白字符串".into(),
            ));
        }
        map.insert("table_pattern".into(), Value::String(pat.clone()));
    }
    map.insert("include_views".into(), Value::Bool(!args.no_views));
    map.insert(
        "include_system_schemas".into(),
        Value::Bool(args.include_system_schemas),
    );
    invoke_capability(
        dispatcher,
        CAP_DB_SCHEMA,
        Value::Object(map),
        principal,
        Some(target),
        timeout,
    )
    .await
}

async fn execute_db_query(
    dispatcher: &Dispatcher,
    args: &DbQueryArgs,
    principal: Principal,
    timeout: Duration,
) -> Result<CommandOutput, CliError> {
    if args.sql.trim().is_empty() {
        return Err(CliError::InvalidArg("SQL 语句不能为空".into()));
    }
    if args.max_rows == Some(0) {
        return Err(CliError::InvalidArg("--max-rows 必须大于 0".into()));
    }
    if args.timeout_ms == Some(0) {
        return Err(CliError::InvalidArg("--timeout-ms 必须大于 0".into()));
    }

    let target = resolve_connection_ref(dispatcher, &args.conn).await?;
    let mut map = Map::new();
    map.insert("sql".into(), Value::String(args.sql.clone()));
    if let Some(max_rows) = args.max_rows {
        map.insert("max_rows".into(), json!(max_rows));
    }
    if let Some(timeout_ms) = args.timeout_ms {
        map.insert("timeout_ms".into(), json!(timeout_ms));
    }
    invoke_capability(
        dispatcher,
        CAP_DB_QUERY,
        Value::Object(map),
        principal,
        Some(target),
        timeout,
    )
    .await
}

async fn execute_db_explain(
    dispatcher: &Dispatcher,
    args: &DbExplainArgs,
    principal: Principal,
    timeout: Duration,
) -> Result<CommandOutput, CliError> {
    if args.sql.trim().is_empty() {
        return Err(CliError::InvalidArg("SQL 语句不能为空".into()));
    }
    if args.timeout_ms == Some(0) {
        return Err(CliError::InvalidArg("--timeout-ms 必须大于 0".into()));
    }

    let target = resolve_connection_ref(dispatcher, &args.conn).await?;
    let mut map = Map::new();
    map.insert("sql".into(), Value::String(args.sql.clone()));
    if let Some(timeout_ms) = args.timeout_ms {
        map.insert("timeout_ms".into(), json!(timeout_ms));
    }
    invoke_capability(
        dispatcher,
        CAP_DB_EXPLAIN,
        Value::Object(map),
        principal,
        Some(target),
        timeout,
    )
    .await
}

async fn execute_db_edit_rows(
    dispatcher: &Dispatcher,
    args: &DbEditRowsArgs,
    principal: Principal,
    timeout: Duration,
) -> Result<CommandOutput, CliError> {
    if args.table.trim().is_empty() {
        return Err(CliError::InvalidArg("--table 不能为空".into()));
    }
    let raw_changes = match (&args.changes, &args.changes_file) {
        (Some(inline), None) => inline.clone(),
        (None, Some(path)) => read_bounded_utf8(path, "读取 --changes-file")?,
        _ => {
            return Err(CliError::InvalidArg(
                "必须通过 --changes 或 --changes-file 二选一提供变更 JSON".into(),
            ));
        }
    };
    let changes_value: Value = serde_json::from_str(&raw_changes)
        .map_err(|e| CliError::InvalidArg(format!("行变更 JSON 解析失败：{e}")))?;

    let target = resolve_connection_ref(dispatcher, &args.conn).await?;
    let mut map = Map::new();
    map.insert("table".into(), Value::String(args.table.clone()));
    if let Some(ref db) = args.database {
        map.insert("schema".into(), Value::String(db.clone()));
    }
    map.insert("edits".into(), changes_value);
    invoke_capability(
        dispatcher,
        CAP_DB_EDIT_ROWS,
        Value::Object(map),
        principal,
        Some(target),
        timeout,
    )
    .await
}

async fn execute_db_export(
    dispatcher: &Dispatcher,
    args: &DbExportArgs,
    principal: Principal,
    timeout: Duration,
) -> Result<CommandOutput, CliError> {
    if args.limit == Some(0) {
        return Err(CliError::InvalidArg("--limit 必须大于 0".into()));
    }
    let target = resolve_connection_ref(dispatcher, &args.conn).await?;
    let conn_kind = dispatcher
        .get_connection(target)
        .await
        .ok()
        .map(|rec| rec.kind);

    let mut map = Map::new();
    let export_sql = match (&args.sql, &args.table) {
        (Some(sql), _) => {
            if sql.trim().is_empty() {
                return Err(CliError::InvalidArg("--sql 不能为空".into()));
            }
            if let Some(ref table) = args.table {
                let (schema, tbl) = parse_table_ref(table)?;
                if let Some(s) = schema {
                    map.insert("schema".into(), Value::String(s));
                }
                map.insert("table_name".into(), Value::String(tbl));
            }
            sql.clone()
        }
        (None, Some(table)) => {
            let (schema, tbl) = parse_table_ref(table)?;
            let quoted = format_qualified_table(conn_kind, schema.as_deref(), &tbl);
            if args.format.as_str() == "sql" {
                if let Some(s) = schema {
                    map.insert("schema".into(), Value::String(s));
                }
                map.insert("table_name".into(), Value::String(tbl));
            }
            format!("SELECT * FROM {quoted}")
        }
        (None, None) => {
            return Err(CliError::InvalidArg(
                "必须通过 --table 或 --sql 二选一指定导出数据源".into(),
            ));
        }
    };
    map.insert("sql".into(), Value::String(export_sql));
    map.insert(
        "format".into(),
        Value::String(args.format.as_str().to_owned()),
    );
    map.insert(
        "redact_sensitive".into(),
        Value::Bool(!args.no_export_redact),
    );
    if let Some(limit) = args.limit {
        map.insert("max_rows".into(), json!(limit));
    }

    let request = InvokeRequest {
        principal,
        target: Some(target),
        parent: None,
        timeout,
    };
    let result = dispatcher
        .invoke(CAP_DB_EXPORT, Value::Object(map), request)
        .await?;

    let written_file = if let Some(ref path) = args.output {
        let content = extract_export_text(&result.output)?;
        write_output_file(path, content.as_bytes())?;
        Some(WrittenFileInfo {
            path: path.display().to_string(),
            bytes: content.len(),
        })
    } else {
        None
    };

    Ok(CommandOutput::Invoke {
        capability: CAP_DB_EXPORT.to_owned(),
        result: Box::new(result),
        written_file,
    })
}

fn parse_table_ref(raw: &str) -> Result<(Option<String>, String), CliError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::InvalidArg("--table 不能为空".into()));
    }
    if trimmed.contains('\0')
        || trimmed.contains('\n')
        || trimmed.contains('\r')
        || trimmed.contains(';')
    {
        return Err(CliError::InvalidArg(
            "--table 包含非法控制字符或分号".into(),
        ));
    }
    if let Some((schema, table)) = trimmed.split_once('.') {
        let s = schema.trim();
        let t = table.trim();
        if s.is_empty() || t.is_empty() || t.contains('.') {
            return Err(CliError::InvalidArg(
                "--table 格式非法，仅支持 `table` 或 `schema.table`".into(),
            ));
        }
        Ok((Some(s.to_owned()), t.to_owned()))
    } else {
        Ok((None, trimmed.to_owned()))
    }
}

fn quote_sql_ident(kind: Option<ConnectionKind>, ident: &str) -> String {
    match kind {
        Some(ConnectionKind::Mysql) => format!("`{}`", ident.replace('`', "``")),
        _ => format!("\"{}\"", ident.replace('"', "\"\"")),
    }
}

fn format_qualified_table(
    kind: Option<ConnectionKind>,
    schema: Option<&str>,
    table: &str,
) -> String {
    match schema {
        Some(s) => format!(
            "{}.{}",
            quote_sql_ident(kind, s),
            quote_sql_ident(kind, table)
        ),
        None => quote_sql_ident(kind, table),
    }
}

async fn execute_db_import(
    dispatcher: &Dispatcher,
    args: &DbImportArgs,
    principal: Principal,
    timeout: Duration,
) -> Result<CommandOutput, CliError> {
    let content = read_bounded_utf8(&args.input, "读取 --input 导入文件")?;
    if content.trim().is_empty() {
        return Err(CliError::InvalidArg("待导入文件内容为空".into()));
    }

    let target = resolve_connection_ref(dispatcher, &args.conn).await?;
    let mut map = Map::new();
    map.insert(
        "format".into(),
        Value::String(args.format.as_str().to_owned()),
    );
    map.insert("content".into(), Value::String(content));
    if let Some(ref table) = args.table {
        if table.trim().is_empty() {
            return Err(CliError::InvalidArg("--table 不能为空".into()));
        }
        map.insert("table".into(), Value::String(table.clone()));
    }
    invoke_capability(
        dispatcher,
        CAP_DB_IMPORT,
        Value::Object(map),
        principal,
        Some(target),
        timeout,
    )
    .await
}

// ========================================================================= redis

async fn execute_redis(
    dispatcher: &Dispatcher,
    action: &RedisAction,
    principal: Principal,
    timeout: Duration,
) -> Result<CommandOutput, CliError> {
    match action {
        RedisAction::Scan(args) => {
            if args.count == 0 {
                return Err(CliError::InvalidArg("--count 必须大于 0".into()));
            }
            let target = resolve_connection_ref(dispatcher, &args.conn).await?;
            let params = json!({
                "pattern": args.pattern,
                "cursor": args.cursor,
                "count": args.count,
            });
            invoke_capability(
                dispatcher,
                CAP_REDIS_SCAN,
                params,
                principal,
                Some(target),
                timeout,
            )
            .await
        }
        RedisAction::Get(args) => {
            if args.key.is_empty() {
                return Err(CliError::InvalidArg("Redis 键名不能为空".into()));
            }
            let target = resolve_connection_ref(dispatcher, &args.conn).await?;
            let decode_mode = if args.decode { "auto" } else { "raw" };
            let params = json!({
                "key": args.key,
                "decode_mode": decode_mode,
            });
            invoke_capability(
                dispatcher,
                CAP_REDIS_GET,
                params,
                principal,
                Some(target),
                timeout,
            )
            .await
        }
        RedisAction::Command(args) => {
            if args.args.is_empty() || args.args[0].trim().is_empty() {
                return Err(CliError::InvalidArg("Redis 命令不能为空".into()));
            }
            let target = resolve_connection_ref(dispatcher, &args.conn).await?;
            let params = json!({
                "args": args.args,
            });
            invoke_capability(
                dispatcher,
                CAP_REDIS_COMMAND,
                params,
                principal,
                Some(target),
                timeout,
            )
            .await
        }
    }
}

// ========================================================================= ssh

async fn execute_ssh(
    dispatcher: &Dispatcher,
    action: &SshAction,
    principal: Principal,
    timeout: Duration,
) -> Result<CommandOutput, CliError> {
    match action {
        SshAction::Exec(args) => {
            if args.command.trim().is_empty() {
                return Err(CliError::InvalidArg("SSH 命令不能为空".into()));
            }
            if args.timeout_ms == Some(0) {
                return Err(CliError::InvalidArg("--timeout-ms 必须大于 0".into()));
            }
            let target = resolve_connection_ref(dispatcher, &args.conn).await?;
            let mut map = Map::new();
            map.insert("command".into(), Value::String(args.command.clone()));
            if let Some(ref workdir) = args.workdir {
                map.insert("workdir".into(), Value::String(workdir.clone()));
            }
            if let Some(timeout_ms) = args.timeout_ms {
                map.insert("timeout_ms".into(), json!(timeout_ms));
            }
            invoke_capability(
                dispatcher,
                CAP_SSH_EXEC,
                Value::Object(map),
                principal,
                Some(target),
                timeout,
            )
            .await
        }
        SshAction::TailLog(args) => {
            if args.path.trim().is_empty() {
                return Err(CliError::InvalidArg("远端日志路径不能为空".into()));
            }
            if args.lines == 0 {
                return Err(CliError::InvalidArg("--lines 必须大于 0".into()));
            }
            if args.max_bytes == Some(0) {
                return Err(CliError::InvalidArg("--max-bytes 必须大于 0".into()));
            }
            let target = resolve_connection_ref(dispatcher, &args.conn).await?;
            let mut map = Map::new();
            map.insert("path".into(), Value::String(args.path.clone()));
            map.insert("lines".into(), json!(args.lines));
            if let Some(ref grep) = args.grep {
                map.insert("grep".into(), Value::String(grep.clone()));
            }
            if let Some(max_bytes) = args.max_bytes {
                map.insert("max_bytes".into(), json!(max_bytes));
            }
            invoke_capability(
                dispatcher,
                CAP_SSH_TAIL_LOG,
                Value::Object(map),
                principal,
                Some(target),
                timeout,
            )
            .await
        }
    }
}

// ========================================================================= sftp

async fn execute_sftp(
    dispatcher: &Dispatcher,
    action: &SftpAction,
    principal: Principal,
    timeout: Duration,
) -> Result<CommandOutput, CliError> {
    match action {
        SftpAction::List(args) => {
            if args.path.trim().is_empty() {
                return Err(CliError::InvalidArg("远端目录路径不能为空".into()));
            }
            let target = resolve_connection_ref(dispatcher, &args.conn).await?;
            invoke_capability(
                dispatcher,
                CAP_SFTP_LIST,
                json!({ "path": args.path }),
                principal,
                Some(target),
                timeout,
            )
            .await
        }
        SftpAction::Read(args) => {
            if args.path.trim().is_empty() {
                return Err(CliError::InvalidArg("远端文件路径不能为空".into()));
            }
            if args.max_bytes == Some(0) {
                return Err(CliError::InvalidArg("--max-bytes 必须大于 0".into()));
            }
            let target = resolve_connection_ref(dispatcher, &args.conn).await?;
            let mut map = Map::new();
            map.insert("path".into(), Value::String(args.path.clone()));
            if let Some(max_bytes) = args.max_bytes {
                map.insert("max_bytes".into(), json!(max_bytes));
            }
            invoke_capability(
                dispatcher,
                CAP_SFTP_READ,
                Value::Object(map),
                principal,
                Some(target),
                timeout,
            )
            .await
        }
        SftpAction::Write(args) => {
            if args.path.trim().is_empty() {
                return Err(CliError::InvalidArg("远端目标路径不能为空".into()));
            }
            let content = match (&args.content, &args.from_file) {
                (Some(text), None) => text.clone(),
                (None, Some(path)) => read_bounded_utf8(path, "读取 --from-file")?,
                _ => {
                    return Err(CliError::InvalidArg(
                        "必须通过 --content 或 --from-file 二选一提供写入内容".into(),
                    ));
                }
            };
            let target = resolve_connection_ref(dispatcher, &args.conn).await?;
            invoke_capability(
                dispatcher,
                CAP_SFTP_WRITE,
                json!({
                    "path": args.path,
                    "content": content,
                }),
                principal,
                Some(target),
                timeout,
            )
            .await
        }
    }
}

// ========================================================================= audit

async fn execute_audit(
    dispatcher: &Dispatcher,
    action: &AuditAction,
) -> Result<CommandOutput, CliError> {
    match action {
        AuditAction::Search(args) => execute_audit_search(dispatcher, args).await,
        AuditAction::Verify => match dispatcher.verify_audit_chain().await? {
            ChainVerification::Intact { rows, head_hash } => {
                Ok(CommandOutput::AuditVerify { rows, head_hash })
            }
            ChainVerification::Broken(chain_break) => {
                Err(CliError::AuditChainBroken { chain_break })
            }
        },
        AuditAction::AnchorExport(args) => {
            let anchor = dispatcher.export_audit_anchor().await?;
            if let Some(ref path) = args.output {
                write_anchor_file(path, &anchor).map_err(opskeel_dispatch::DispatchError::from)?;
            }
            Ok(CommandOutput::AuditAnchorExport {
                anchor,
                output_path: args.output.clone(),
            })
        }
        AuditAction::AnchorVerify(args) => {
            let anchor = read_anchor_file(&args.anchor_file)
                .map_err(opskeel_dispatch::DispatchError::from)?;
            let verification = dispatcher.verify_audit_against_anchor(&anchor).await?;
            Ok(CommandOutput::AuditAnchorVerify { verification })
        }
    }
}

async fn execute_audit_search(
    dispatcher: &Dispatcher,
    args: &AuditSearchArgs,
) -> Result<CommandOutput, CliError> {
    if args.limit == 0 || args.limit > MAX_PAGE_SIZE {
        return Err(CliError::InvalidArg(format!(
            "--limit 必须在 1..={MAX_PAGE_SIZE} 范围内（收到 {}）",
            args.limit
        )));
    }

    let since = args
        .since
        .as_deref()
        .map(parse_rfc3339)
        .transpose()
        .map_err(CliError::InvalidArg)?;
    let until = args
        .until
        .as_deref()
        .map(parse_rfc3339)
        .transpose()
        .map_err(CliError::InvalidArg)?;
    let capability = args
        .capability
        .as_deref()
        .map(|raw| CapabilityId::new(raw).map_err(|e| CliError::InvalidArg(e.to_string())))
        .transpose()?;

    let filter = AuditFilter {
        since,
        until,
        session_id: args.session_id,
        principal_kind: args.principal_kind.map(|p| p.as_str().to_owned()),
        capability,
        decision: args.decision.map(|d| d.to_audit_decision()),
        before_seq: args.before_seq,
        limit: args.limit,
    };

    let page = dispatcher.search_audit(&filter).await?;
    let records: Vec<AuditRecordView> = page.records.iter().map(AuditRecordView::from).collect();
    Ok(CommandOutput::AuditSearch {
        records,
        next_cursor: page.next_cursor,
    })
}

// ========================================================================= mcp

fn execute_mcp(dispatcher: &Dispatcher, action: &McpAction) -> Result<CommandOutput, CliError> {
    match action {
        McpAction::Grants(args) => {
            let client = args
                .client
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let grants = if args.all {
                dispatcher.list_mcp_grants(client)
            } else {
                dispatcher.list_active_mcp_grants(client)
            };
            Ok(CommandOutput::McpGrants {
                active_only: !args.all,
                client_filter: client.map(str::to_owned),
                grants,
            })
        }
    }
}

// ========================================================================= 本地受限文件读写

fn read_bounded_utf8(path: &Path, context: &str) -> Result<String, CliError> {
    read_bounded_utf8_with_limit(path, context, MAX_LOCAL_INPUT_BYTES)
}

fn read_bounded_utf8_with_limit(
    path: &Path,
    context: &str,
    max_bytes: u64,
) -> Result<String, CliError> {
    let file = std::fs::File::open(path).map_err(|source| CliError::Io {
        context: format!("{context}（无法打开 `{}`）", path.display()),
        source,
    })?;
    let mut buf = Vec::new();
    let limit = max_bytes.saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|source| CliError::Io {
            context: format!("{context}（读取 `{}` 失败）", path.display()),
            source,
        })?;
    if (buf.len() as u64) > max_bytes {
        return Err(CliError::InvalidArg(format!(
            "文件 `{}` 体积超过单次允许上限 {} 字节",
            path.display(),
            max_bytes
        )));
    }
    String::from_utf8(buf).map_err(|e| {
        CliError::InvalidArg(format!(
            "文件 `{}` 不是合法 UTF-8 文本：{e}",
            path.display()
        ))
    })
}

fn write_output_file(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|source| CliError::Io {
            context: format!("创建输出目录 `{}` 失败", parent.display()),
            source,
        })?;
    }
    std::fs::write(path, bytes).map_err(|source| CliError::Io {
        context: format!("写入输出文件 `{}` 失败", path.display()),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::EXIT_ARG_OR_CONN;

    #[test]
    fn read_bounded_utf8_enforces_size_limit_and_validates_utf8() {
        let dir = std::env::temp_dir().join(format!("opskeel-cli-bounded-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("创建临时目录失败");

        let exact_path = dir.join("exact.txt");
        std::fs::write(&exact_path, "12345678").expect("写入 exact.txt 失败");
        let content = read_bounded_utf8_with_limit(&exact_path, "测试", 8).expect("恰好上限应通过");
        assert_eq!(content, "12345678");

        let over_path = dir.join("over.txt");
        std::fs::write(&over_path, "123456789").expect("写入 over.txt 失败");
        let over_err =
            read_bounded_utf8_with_limit(&over_path, "测试", 8).expect_err("超过上限必须拒绝");
        assert_eq!(over_err.exit_code(), EXIT_ARG_OR_CONN);
        assert_eq!(over_err.error_code(), "invalid_argument");

        let non_utf8_path = dir.join("binary.bin");
        std::fs::write(&non_utf8_path, [0xff_u8, 0xfe, 0x00, 0x80]).expect("写入 binary.bin 失败");
        let utf8_err = read_bounded_utf8_with_limit(&non_utf8_path, "测试", 64)
            .expect_err("非法 UTF-8 必须拒绝");
        assert_eq!(utf8_err.exit_code(), EXIT_ARG_OR_CONN);
        assert_eq!(utf8_err.error_code(), "invalid_argument");

        #[cfg(unix)]
        {
            let dev_zero = Path::new("/dev/zero");
            if dev_zero.exists() {
                let err = read_bounded_utf8_with_limit(dev_zero, "测试特殊文件", 64)
                    .expect_err("/dev/zero 必须被流式上限立即阻断");
                assert_eq!(err.exit_code(), EXIT_ARG_OR_CONN);
                assert_eq!(err.error_code(), "invalid_argument");
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_table_ref_and_quote_prevent_sql_injection() {
        assert_eq!(
            parse_table_ref("users").unwrap(),
            (None, "users".to_owned())
        );
        assert_eq!(
            parse_table_ref("public.users").unwrap(),
            (Some("public".to_owned()), "users".to_owned())
        );
        assert_eq!(
            format_qualified_table(Some(ConnectionKind::Sqlite), Some("main"), "user\"s"),
            "\"main\".\"user\"\"s\""
        );
        assert_eq!(
            format_qualified_table(Some(ConnectionKind::Mysql), None, "ord`ers"),
            "`ord``ers`"
        );
        for bad in [
            "",
            "   ",
            "users; DROP TABLE users",
            "a\nb",
            "a.b.c",
            ".users",
            "users.",
        ] {
            assert!(parse_table_ref(bad).is_err(), "非法表名 `{bad}` 必须被拒绝");
        }
    }
}
