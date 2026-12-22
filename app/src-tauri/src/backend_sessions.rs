//! 受控有状态会话（`DbSession` / `PtySession` / `TunnelSession` / `StreamSession`）、
//! 录像安全回放、老工具导入、审计外部锚点、会话完整性与 MCP 精细授权适配实现。
//!
//! 架构与安全红线：
//! - 全部人工独占会话固定注入 `self.human_principal()`（`Principal::Human`），绝不暴露给 AI/Agent；
//! - `read_pty_recording` 严格仅接收 `session_id`（UUID），仅读取 `SessionAuditStore` 中已登记的
//!   `recording_path` 并校验 `canonicalize(path).starts_with(canonicalize(recordings_dir))`，彻底防路径穿越；
//! - 写操作预览与回滚 SQL 草稿明确标注「仅作草稿，绝不自动执行」；
//! - MCP 写授权必须绑定单一连接且由 `Dispatcher` / `opskeel-mcp` 严拒永久禁止项。

use std::fs::File;
use std::io::Read;
use std::path::PathBuf;
use std::time::Duration;

use opskeel_core::{ConnectionRef, Effect, Preview, PreviewDetail, Value};
use opskeel_dispatch::{
    AnchorError, AnchorVerification, DbSessionInfo, DbSessionMode, DbSessionOpenOptions,
    DispatchError, LegacyImportPreview, LocalForwardSpec, McpGrantSummary, OffsetDateTime,
    PtyAdmissionConfirmation, PtySessionEvent, PtySessionInfo, PtySessionOpenOptions,
    RecordingSummary, RollbackSqlDraft, SessionFilter, SessionSummary, StdinRecordingPolicy,
    StdinRiskAcknowledgement, StreamSessionInfo, StreamSessionOpenOptions, TerminalCaptureForAi,
    TunnelSessionInfo, read_anchor_file, write_anchor_file,
};

use crate::backend::{DesktopBackend, parse_connection_ref, parse_uuid, trim_non_empty};
use crate::base64_util::{decode_base64, encode_base64};
use crate::dto::{
    ActiveWorkloadDto, AuditAnchorExportDto, AuditAnchorVerifyDto, AuditChainStatusDto,
    CaptureTerminalForAiInput, ConnectionDetailDto, DbSessionExecuteInput,
    DbSessionExecuteResponseDto, DbSessionPreviewInput, DbSessionPreviewResponseDto,
    DbSessionQueryInput, DbSessionQueryResponseDto, DbSessionSavepointInput,
    ExportAuditAnchorInput, GrantMcpCapabilityInput, ImportLegacyConnectionsInput,
    LegacyImportResponseDto, McpCapabilityCatalogItemDto, OpenDbSessionInput, OpenPtySessionInput,
    OpenStreamSessionInput, OpenTunnelSessionInput, PreviewLegacyImportInput, PtyEventPayloadDto,
    PtyRecordingContentDto, ResizePtySessionInput, SessionAuditSearchInput,
    SessionIntegrityReportDto, StreamEventPayloadDto, VerifyAuditAnchorInput, WritePtySessionInput,
};
use crate::error::AppError;

/// 读取 PTY 录像文本的最大安全字节上限（16 MiB，防止畸形大文件造成 WebView OOM）。
const MAX_RECORDING_READ_BYTES: u64 = 16 * 1024 * 1024;

/// 回滚草稿统一安全警示语（ADR-001 §2.1）。
const ROLLBACK_DRAFT_NOTICE: &str =
    "仅作回滚 SQL 草稿，绝不自动执行；执行前须人工核对并发值与影响范围，并重新走策略审批与审计。";

/// 单次 SQL 会话操作允许的最大超时（10 分钟）。
const MAX_SESSION_SQL_TIMEOUT_MS: u64 = 10 * 60 * 1_000;

/// 永久禁止对外部 MCP 客户端暴露的能力补充清单（供 UI 明确告知用户）。
const MCP_FORBIDDEN_CATALOG: &[(&str, &str, &str)] = &[
    (
        "meta.audit_search",
        "审计日志检索",
        "永久禁止外部 MCP 访问审计库，防止外部 Agent 探测脱敏或安全策略记录",
    ),
    (
        "session.*",
        "受控有状态会话（DbSession / PtySession / StreamSession）",
        "仅限桌面端人工 GUI 使用，严禁外部 MCP 或 AI 接入",
    ),
    (
        "ssh.tunnel_*",
        "SSH 本地端口转发隧道",
        "永久禁止向 MCP 暴露，防止外部 Agent 借本地转发端口绕过策略引擎",
    ),
    (
        "pty.*",
        "SSH 交互式终端（PTY）",
        "ADR-002 不可妥协红线：AI/MCP 永不授予交互终端写权限",
    ),
];

impl DesktopBackend {
    // ------------------------------------------------------------------ 活跃工作负载汇总

    /// 权威汇总当前桌面端全部活跃工作负载（供 `useUpdater.canRestart` 防误重启与工作台状态概览）。
    pub async fn active_workload_status(&self) -> ActiveWorkloadDto {
        let principal = self.human_principal();
        let pending_approval_count = self.dispatcher.pending_approval_count();
        let db_sessions = self
            .dispatcher
            .sessions()
            .list_db_sessions(&principal)
            .await
            .unwrap_or_default();
        let active_db_session_count = db_sessions.len();
        let active_db_transaction_count = db_sessions.iter().filter(|s| s.in_transaction).count();
        let active_pty_session_count = self
            .dispatcher
            .sessions()
            .list_pty_sessions(&principal)
            .await
            .map(|v| v.len())
            .unwrap_or(0);
        let active_tunnel_count = self
            .dispatcher
            .sessions()
            .list_tunnels(&principal)
            .await
            .map(|v| v.len())
            .unwrap_or(0);
        let active_stream_count = self
            .dispatcher
            .sessions()
            .list_streams(&principal)
            .await
            .map(|v| v.len())
            .unwrap_or(0);
        let active_agent_run_count = self.agent_store.active_run_count();

        let mut blocking_reasons = Vec::new();
        if pending_approval_count > 0 {
            blocking_reasons.push(format!("有 {pending_approval_count} 条待处理操作审批"));
        }
        if active_db_transaction_count > 0 {
            blocking_reasons.push(format!(
                "有 {active_db_transaction_count} 个未提交的 SQL 事务会话"
            ));
        }
        if active_pty_session_count > 0 {
            blocking_reasons.push(format!(
                "有 {active_pty_session_count} 个正在录像的 SSH 交互终端会话"
            ));
        }
        if active_tunnel_count > 0 {
            blocking_reasons.push(format!(
                "有 {active_tunnel_count} 条活跃的 SSH 端口转发隧道"
            ));
        }
        if active_stream_count > 0 {
            blocking_reasons.push(format!("有 {active_stream_count} 条活跃的实时服务日志流"));
        }
        if active_agent_run_count > 0 {
            blocking_reasons.push(format!(
                "有 {active_agent_run_count} 个运行中的内置 Agent 任务"
            ));
        }

        let total_blocking_count = pending_approval_count
            + active_db_transaction_count
            + active_pty_session_count
            + active_tunnel_count
            + active_stream_count
            + active_agent_run_count;

        ActiveWorkloadDto {
            pending_approval_count,
            active_db_session_count,
            active_db_transaction_count,
            active_pty_session_count,
            active_tunnel_count,
            active_stream_count,
            active_agent_run_count,
            total_blocking_count,
            blocking_reasons,
        }
    }

    // ------------------------------------------------------------------ 1. DbSession（SQL 事务会话）

    /// 打开独占单连接 SQL 事务会话（仅限 `Principal::Human`）。
    pub async fn open_db_session(
        &self,
        input: OpenDbSessionInput,
    ) -> Result<DbSessionInfo, AppError> {
        let conn = parse_connection_ref(&input.connection_id)?;
        let mut opts = match input.mode.unwrap_or(DbSessionMode::ReadWrite) {
            DbSessionMode::ReadOnly => DbSessionOpenOptions::read_only(),
            DbSessionMode::ReadWrite => DbSessionOpenOptions::read_write(),
        };
        if let Some(ms) = input.idle_timeout_ms {
            if ms == 0 {
                return Err(AppError::invalid_input("idleTimeoutMs 必须大于 0"));
            }
            opts = opts.with_idle_timeout(Duration::from_millis(ms));
        }
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .open_db_session(&principal, conn, opts)
            .await?)
    }

    /// 列出当前活跃 SQL 事务会话。
    pub async fn list_db_sessions(&self) -> Result<Vec<DbSessionInfo>, AppError> {
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .list_db_sessions(&principal)
            .await?)
    }

    /// 显式开启事务（`BEGIN`）。
    pub async fn db_session_begin_tx(&self, session_id: &str) -> Result<DbSessionInfo, AppError> {
        let id = parse_uuid(session_id, "sessionId")?;
        let principal = self.human_principal();
        Ok(self.dispatcher.sessions().begin_tx(&principal, id).await?)
    }

    /// 创建命名保存点（`SAVEPOINT`）。
    pub async fn db_session_savepoint(
        &self,
        input: DbSessionSavepointInput,
    ) -> Result<DbSessionInfo, AppError> {
        let id = parse_uuid(&input.session_id, "sessionId")?;
        let name = input.name.trim();
        if name.is_empty() {
            return Err(AppError::invalid_input("savepoint 名称不能为空"));
        }
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .savepoint(&principal, id, name)
            .await?)
    }

    /// 回滚至指定保存点（`ROLLBACK TO SAVEPOINT`）。
    pub async fn db_session_rollback_to_savepoint(
        &self,
        input: DbSessionSavepointInput,
    ) -> Result<DbSessionInfo, AppError> {
        let id = parse_uuid(&input.session_id, "sessionId")?;
        let name = input.name.trim();
        if name.is_empty() {
            return Err(AppError::invalid_input("savepoint 名称不能为空"));
        }
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .rollback_to_savepoint(&principal, id, name)
            .await?)
    }

    /// 释放指定保存点（`RELEASE SAVEPOINT`）。
    pub async fn db_session_release_savepoint(
        &self,
        input: DbSessionSavepointInput,
    ) -> Result<DbSessionInfo, AppError> {
        let id = parse_uuid(&input.session_id, "sessionId")?;
        let name = input.name.trim();
        if name.is_empty() {
            return Err(AppError::invalid_input("savepoint 名称不能为空"));
        }
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .release_savepoint(&principal, id, name)
            .await?)
    }

    /// 无副作用写前预览（非生产 `SAVEPOINT` 试跑，生产只读 `EXPLAIN`）并生成回滚 SQL 草稿。
    pub async fn db_session_preview_dml(
        &self,
        input: DbSessionPreviewInput,
    ) -> Result<DbSessionPreviewResponseDto, AppError> {
        let id = parse_uuid(&input.session_id, "sessionId")?;
        let sql = input.sql.trim();
        if sql.is_empty() {
            return Err(AppError::invalid_input("SQL 不能为空"));
        }
        let principal = self.human_principal();
        let preview = self
            .dispatcher
            .sessions()
            .preview_db_session_dml(&principal, id, sql)
            .await?;
        let rollback_draft = build_session_rollback_draft(
            sql,
            preview.preview.as_ref(),
            preview.readonly_explain_only,
        );
        Ok(DbSessionPreviewResponseDto {
            session_id: preview.session_id.to_string(),
            risk_level: preview.assessment.level(),
            risk_reasons: preview.assessment.reasons().to_vec(),
            preview: preview.preview,
            used_savepoint: preview.used_savepoint,
            readonly_explain_only: preview.readonly_explain_only,
            rollback_draft,
        })
    }

    /// 在 SQL 事务会话内执行受控查询。
    pub async fn db_session_query(
        &self,
        input: DbSessionQueryInput,
    ) -> Result<DbSessionQueryResponseDto, AppError> {
        let id = parse_uuid(&input.session_id, "sessionId")?;
        let sql = input.sql.trim();
        if sql.is_empty() {
            return Err(AppError::invalid_input("SQL 不能为空"));
        }
        let timeout = parse_optional_timeout(input.timeout_ms)?;
        let principal = self.human_principal();
        let out = self
            .dispatcher
            .sessions()
            .query(&principal, id, sql, timeout, input.max_rows)
            .await?;
        Ok(DbSessionQueryResponseDto {
            invocation_id: out.invocation_id.to_string(),
            session_id: out.session_id.to_string(),
            result: out.result,
            audit_seq: out.audit_seq,
            notice: out.notice,
            decision: out.decision,
            risk_level: out.assessment.level(),
            risk_reasons: out.assessment.reasons().to_vec(),
        })
    }

    /// 在 SQL 事务会话内执行受控写语句，并透出执行前无副作用预览与回滚 SQL 草稿（绝不自动执行草稿）。
    pub async fn db_session_execute(
        &self,
        input: DbSessionExecuteInput,
    ) -> Result<DbSessionExecuteResponseDto, AppError> {
        let id = parse_uuid(&input.session_id, "sessionId")?;
        let sql = input.sql.trim();
        if sql.is_empty() {
            return Err(AppError::invalid_input("SQL 不能为空"));
        }
        let timeout = parse_optional_timeout(input.timeout_ms)?;
        let principal = self.human_principal();

        // 先执行无副作用写前预览以采集变更前抽样与回滚草稿（非生产仅 SAVEPOINT、生产仅只读 EXPLAIN）
        let captured_preview = self
            .dispatcher
            .sessions()
            .preview_db_session_dml(&principal, id, sql)
            .await
            .ok();

        // 真正执行仍严格走 SessionManager 完整策略/审批/双哈希复核/先审计后返回流水线；
        // 若被拒绝、审批未过或审计写失败，立即返回 Err，绝不泄漏预览或结果。
        let out = self
            .dispatcher
            .sessions()
            .execute(&principal, id, sql, timeout)
            .await?;

        let (preview, used_savepoint, readonly_explain_only) = match captured_preview {
            Some(p) => (p.preview, p.used_savepoint, p.readonly_explain_only),
            None => (None, false, false),
        };
        let rollback_draft =
            build_session_rollback_draft(sql, preview.as_ref(), readonly_explain_only);

        Ok(DbSessionExecuteResponseDto {
            invocation_id: out.invocation_id.to_string(),
            session_id: out.session_id.to_string(),
            result: out.result,
            audit_seq: out.audit_seq,
            notice: out.notice,
            ddl_implicit_commit_notice: out.ddl_implicit_commit_notice,
            decision: out.decision,
            risk_level: out.assessment.level(),
            risk_reasons: out.assessment.reasons().to_vec(),
            preview,
            used_savepoint,
            readonly_explain_only,
            rollback_draft,
        })
    }

    /// 提交当前 SQL 事务（`COMMIT`）。
    pub async fn db_session_commit_tx(&self, session_id: &str) -> Result<DbSessionInfo, AppError> {
        let id = parse_uuid(session_id, "sessionId")?;
        let principal = self.human_principal();
        Ok(self.dispatcher.sessions().commit_tx(&principal, id).await?)
    }

    /// 回滚当前 SQL 事务（`ROLLBACK`）。
    pub async fn db_session_rollback_tx(
        &self,
        session_id: &str,
    ) -> Result<DbSessionInfo, AppError> {
        let id = parse_uuid(session_id, "sessionId")?;
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .rollback_tx(&principal, id)
            .await?)
    }

    /// 取消正在执行的 SQL 查询并安全清理会话。
    pub async fn db_session_cancel_query(&self, session_id: &str) -> Result<(), AppError> {
        let id = parse_uuid(session_id, "sessionId")?;
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .cancel_active_query(&principal, id)
            .await?)
    }

    /// 关闭 SQL 事务会话（自动回滚未提交事务并追加 `session_closed` 审计）。
    pub async fn close_db_session(&self, session_id: &str) -> Result<(), AppError> {
        let id = parse_uuid(session_id, "sessionId")?;
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .close_db_session(&principal, id)
            .await?)
    }

    // ------------------------------------------------------------------ 2. PtySession（受控交互终端）

    /// 打开受控 SSH PTY 交互终端（仅限人工 GUI；预发/生产/未标注强制校验准入确认与连接名核对）。
    pub async fn open_pty_session(
        &self,
        input: OpenPtySessionInput,
    ) -> Result<PtySessionInfo, AppError> {
        let conn = parse_connection_ref(&input.connection_id)?;
        let cols = input.cols.unwrap_or(100).clamp(20, 400);
        let rows = input.rows.unwrap_or(30).clamp(5, 200);

        let mut opts = PtySessionOpenOptions::new(cols, rows);
        if let Some(term) = trim_non_empty(input.term) {
            opts.term = term;
        }
        opts.admission = PtyAdmissionConfirmation {
            admission_confirmed: input.admission_confirmed,
            confirmed_connection_name: trim_non_empty(input.confirmed_connection_name),
        };
        if input.record_stdin {
            if !input.stdin_risk_acknowledged {
                return Err(AppError::invalid_input(
                    "开启 stdin 按键录制必须先勾选确认明文按键风险提示",
                ));
            }
            opts.stdin_policy = StdinRecordingPolicy::EnabledWithRiskAck(
                StdinRiskAcknowledgement::acknowledge_plaintext_keystroke_risk(),
            );
        } else {
            opts.stdin_policy = StdinRecordingPolicy::Disabled;
        }

        let principal = self.human_principal();
        let opened = self
            .dispatcher
            .sessions()
            .open_pty_session(&principal, conn, opts)
            .await?;

        let info = opened.info.clone();
        let session_id_str = info.session_id.to_string();
        let mut rx = opened.events;
        let sink = self.sinks.pty_event.clone();

        let forward_task = tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        let is_terminal = matches!(
                            ev,
                            PtySessionEvent::Closed { .. }
                                | PtySessionEvent::RecordingFrozen { .. }
                        );
                        if let Some(ref emit) = sink {
                            emit(pty_event_to_dto(&session_id_str, ev));
                        }
                        if is_terminal {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
        self.register_background_task(forward_task);

        Ok(info)
    }

    /// 向受控 PTY 终端写入人工键盘输入（固定 `Principal::Human`，严禁暴露给 AI/Agent）。
    pub async fn write_pty_session(&self, input: WritePtySessionInput) -> Result<(), AppError> {
        let id = parse_uuid(&input.session_id, "sessionId")?;
        let bytes = match (input.data_base64, input.text) {
            (Some(b64), _) => decode_base64(&b64)
                .map_err(|e| AppError::invalid_input(format!("dataBase64 解码失败：{e}")))?,
            (None, Some(text)) => text.into_bytes(),
            (None, None) => return Err(AppError::invalid_input("请提供 text 或 dataBase64 输入")),
        };
        if bytes.is_empty() {
            return Ok(());
        }
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .write_pty(&principal, id, &bytes)
            .await?)
    }

    /// 调整 PTY 终端行列尺寸。
    pub async fn resize_pty_session(&self, input: ResizePtySessionInput) -> Result<(), AppError> {
        let id = parse_uuid(&input.session_id, "sessionId")?;
        if input.cols == 0 || input.rows == 0 {
            return Err(AppError::invalid_input("终端行列尺寸必须大于 0"));
        }
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .resize_pty(&principal, id, input.cols, input.rows)
            .await?)
    }

    /// 主动关闭 PTY 会话并封口录像、追加 `session_closed` 审计。
    pub async fn close_pty_session(
        &self,
        session_id: &str,
    ) -> Result<Option<RecordingSummary>, AppError> {
        let id = parse_uuid(session_id, "sessionId")?;
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .close_pty_session(&principal, id)
            .await?)
    }

    /// 列出当前活跃 PTY 会话。
    pub async fn list_pty_sessions(&self) -> Result<Vec<PtySessionInfo>, AppError> {
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .list_pty_sessions(&principal)
            .await?)
    }

    /// 单向脱敏截屏送 AI（经 `opskeel-redact` 强制脱敏裁剪并写主审计）。
    pub async fn capture_terminal_for_ai(
        &self,
        input: CaptureTerminalForAiInput,
    ) -> Result<TerminalCaptureForAi, AppError> {
        let id = parse_uuid(&input.session_id, "sessionId")?;
        if input.raw_snippet.trim().is_empty() {
            return Err(AppError::invalid_input("截取的终端内容不能为空"));
        }
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .capture_terminal_for_ai(&principal, id, &input.raw_snippet)
            .await?)
    }

    /// 安全读取指定会话已登记的 `asciicast` v2 录像文件：
    /// 1. 仅接受合法 UUID 格式的 `session_id`，绝不接受前端传入的任意文件路径；
    /// 2. 仅从权威 `SessionAuditStore` 读取该会话登记的 `recording_path`；
    /// 3. 双重 `canonicalize` 强校验目标文件必须位于受信任的 `recordings_dir()` 之内，彻底阻断路径穿越与符号链接逃逸。
    pub async fn read_pty_recording(
        &self,
        session_id: &str,
    ) -> Result<PtyRecordingContentDto, AppError> {
        let id = parse_uuid(session_id, "sessionId")?;
        let entry = self
            .dispatcher
            .check_single_session_integrity(id)
            .await?
            .ok_or_else(|| {
                AppError::new(
                    "RECORDING_NOT_FOUND",
                    format!("会话审计库中未找到会话 `{id}` 的记录"),
                    false,
                )
            })?;

        let registered_path = entry.summary.recording_path.clone().ok_or_else(|| {
            AppError::new("RECORDING_NOT_FOUND", "该会话未关联任何终端录像文件", false)
        })?;

        let base_dir = self.dispatcher.sessions().recordings_dir();
        let canonical_base = std::fs::canonicalize(base_dir).map_err(|_| {
            AppError::new(
                "RECORDING_DIR_UNAVAILABLE",
                "终端录像根目录不存在或不可访问",
                false,
            )
        })?;
        let canonical_file = std::fs::canonicalize(&registered_path).map_err(|_| {
            AppError::new(
                "RECORDING_FILE_MISSING",
                "审计库登记的录像文件在磁盘上不存在或已被移除（存在审计缺口）",
                false,
            )
        })?;

        if !canonical_file.starts_with(&canonical_base) || !canonical_file.is_file() {
            return Err(AppError::new(
                "PATH_TRAVERSAL_BLOCKED",
                "拒绝读取录像：登记路径不在受信任的录像目录内",
                false,
            ));
        }

        let file = File::open(&canonical_file).map_err(|err| {
            AppError::new(
                "RECORDING_READ_FAILED",
                format!("读取录像文件失败：{err}"),
                false,
            )
        })?;
        let mut buf = Vec::new();
        let mut reader = file.take(MAX_RECORDING_READ_BYTES + 1);
        reader.read_to_end(&mut buf).map_err(|err| {
            AppError::new(
                "RECORDING_READ_FAILED",
                format!("读取录像内容失败：{err}"),
                false,
            )
        })?;
        let truncated = (buf.len() as u64) > MAX_RECORDING_READ_BYTES;
        if truncated {
            buf.truncate(MAX_RECORDING_READ_BYTES as usize);
        }
        let content = String::from_utf8_lossy(&buf).into_owned();

        Ok(PtyRecordingContentDto {
            session_id: id.to_string(),
            recording_path: registered_path.to_string_lossy().into_owned(),
            content,
            recording_sha256: entry.summary.recording_sha256,
            integrity: entry.integrity,
            truncated,
        })
    }

    // ------------------------------------------------------------------ 3. TunnelSession（端口转发）

    /// 打开受控 SSH 本地端口转发隧道（默认强制 `127.0.0.1` 仅本机环回）。
    pub async fn open_tunnel_session(
        &self,
        input: OpenTunnelSessionInput,
    ) -> Result<TunnelSessionInfo, AppError> {
        let conn = parse_connection_ref(&input.connection_id)?;
        let remote_host = input.remote_host.trim().to_owned();
        if remote_host.is_empty() {
            return Err(AppError::invalid_input("远端目标主机 remoteHost 不能为空"));
        }
        if input.remote_port == 0 {
            return Err(AppError::invalid_input(
                "远端目标端口 remotePort 必须大于 0",
            ));
        }
        let bind_host = trim_non_empty(input.bind_host).or_else(|| Some("127.0.0.1".to_owned()));
        let spec = LocalForwardSpec {
            bind_host,
            local_port: input.local_port,
            remote_host,
            remote_port: input.remote_port,
            allow_non_loopback: input.allow_non_loopback,
        };
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .open_tunnel(&principal, conn, spec, None)
            .await?)
    }

    /// 列出当前活跃 SSH 端口转发隧道。
    pub async fn list_tunnel_sessions(&self) -> Result<Vec<TunnelSessionInfo>, AppError> {
        let principal = self.human_principal();
        Ok(self.dispatcher.sessions().list_tunnels(&principal).await?)
    }

    /// 关闭指定端口转发隧道。
    pub async fn close_tunnel_session(&self, session_id: &str) -> Result<(), AppError> {
        let id = parse_uuid(session_id, "sessionId")?;
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .close_tunnel(&principal, id)
            .await?)
    }

    /// 一键关闭全部活跃端口转发隧道。
    pub async fn close_all_tunnel_sessions(&self) -> Result<usize, AppError> {
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .close_all_tunnels(&principal)
            .await?)
    }

    // ------------------------------------------------------------------ 4. StreamSession（单机实时日志流）

    /// 打开人工实时日志流会话并经 Tauri Event 推送新增日志行。
    pub async fn open_stream_session(
        &self,
        input: OpenStreamSessionInput,
    ) -> Result<StreamSessionInfo, AppError> {
        let conn = parse_connection_ref(&input.connection_id)?;
        let path = input.path.trim();
        if path.is_empty() {
            return Err(AppError::invalid_input("远端日志文件路径不能为空"));
        }
        let mut opts = StreamSessionOpenOptions::new(path);
        opts.initial_lines = input.initial_lines;
        opts.grep = trim_non_empty(input.grep);
        opts.poll_interval = input.poll_interval_ms.map(Duration::from_millis);

        let principal = self.human_principal();
        let opened = self
            .dispatcher
            .sessions()
            .open_stream(&principal, conn, opts)
            .await?;

        let info = opened.info.clone();
        let session_id_str = info.session_id.to_string();
        let mut rx = opened.events;
        let sink = self.sinks.stream_event.clone();

        let forward_task = tokio::spawn(async move {
            while let Some(event) = rx.recv().await {
                if let Some(ref emit) = sink {
                    emit(StreamEventPayloadDto {
                        session_id: session_id_str.clone(),
                        event,
                    });
                }
            }
        });
        self.register_background_task(forward_task);

        Ok(info)
    }

    /// 列出当前活跃日志流会话。
    pub async fn list_stream_sessions(&self) -> Result<Vec<StreamSessionInfo>, AppError> {
        let principal = self.human_principal();
        Ok(self.dispatcher.sessions().list_streams(&principal).await?)
    }

    /// 关闭指定实时日志流会话。
    pub async fn close_stream_session(&self, session_id: &str) -> Result<(), AppError> {
        let id = parse_uuid(session_id, "sessionId")?;
        let principal = self.human_principal();
        Ok(self
            .dispatcher
            .sessions()
            .close_stream(&principal, id)
            .await?)
    }

    // ------------------------------------------------------------------ 5. 老工具连接导入

    /// 只读解析并预演 5 类老工具导出配置（零凭据落盘、零凭据回显）。
    pub fn preview_legacy_import(
        &self,
        input: PreviewLegacyImportInput,
    ) -> Result<LegacyImportPreview, AppError> {
        if let Some(content) = trim_non_empty(input.content) {
            return Ok(self.dispatcher.parse_and_preview_legacy_import(
                input.format,
                &content,
                &input.rules,
            )?);
        }
        if let Some(file_path) = trim_non_empty(input.file_path) {
            return Ok(self.dispatcher.parse_and_preview_legacy_import_file(
                input.format,
                PathBuf::from(file_path),
                &input.rules,
            )?);
        }
        Err(AppError::invalid_input(
            "请提供老工具配置文件路径（filePath）或粘贴导出文本内容（content）",
        ))
    }

    /// 正式执行老工具连接导入（强制 `Principal::Human`，绝不回显或导入明文密码）。
    pub async fn import_legacy_connections(
        &self,
        input: ImportLegacyConnectionsInput,
    ) -> Result<LegacyImportResponseDto, AppError> {
        if input.selections.is_empty() {
            return Err(AppError::invalid_input("请至少勾选一条待导入的连接"));
        }
        let principal = self.human_principal();
        let report = self
            .dispatcher
            .import_legacy_connections(&principal, &input.selections)
            .await?;
        Ok(LegacyImportResponseDto {
            imported: report
                .imported
                .into_iter()
                .map(ConnectionDetailDto::from)
                .collect(),
            environment_changes: report.environment_changes,
            pending_secret_hints: report.pending_secret_hints,
        })
    }

    // ------------------------------------------------------------------ 6. 审计外部锚点与会话完整性

    /// 导出当前审计链头外部锚点（可选原子写入外部文件）。
    pub async fn export_audit_anchor(
        &self,
        input: ExportAuditAnchorInput,
    ) -> Result<AuditAnchorExportDto, AppError> {
        let anchor = self.dispatcher.export_audit_anchor().await?;
        let saved_path = if let Some(path_str) = trim_non_empty(input.path) {
            let path = PathBuf::from(&path_str);
            write_anchor_file(&path, &anchor).map_err(|err| {
                AppError::new(
                    "AUDIT_ANCHOR_IO",
                    format!("原子写入外部锚点文件失败：{err}"),
                    false,
                )
            })?;
            Some(path_str)
        } else {
            None
        };
        Ok(AuditAnchorExportDto { anchor, saved_path })
    }

    /// 对照外部锚点校验审计库是否存在链尾截断或篡改。
    pub async fn verify_audit_anchor(
        &self,
        input: VerifyAuditAnchorInput,
    ) -> Result<AuditAnchorVerifyDto, AppError> {
        let anchor = match (input.anchor, trim_non_empty(input.path)) {
            (Some(a), _) => a,
            (None, Some(path_str)) => {
                read_anchor_file(PathBuf::from(&path_str)).map_err(|err| {
                    AppError::new(
                        "AUDIT_ANCHOR_IO",
                        format!("读取外部锚点文件失败：{err}"),
                        false,
                    )
                })?
            }
            (None, None) => {
                return Err(AppError::invalid_input(
                    "请提供外部锚点 JSON（anchor）或锚点文件路径（path）",
                ));
            }
        };

        match self.dispatcher.verify_audit_anchor(&anchor).await {
            Ok(AnchorVerification {
                anchor_seq,
                current_seq,
                anchor_rows,
                current_rows,
                appended_rows,
                current_head_hash,
            }) => Ok(AuditAnchorVerifyDto::Intact {
                anchor_seq,
                current_seq,
                anchor_rows,
                current_rows,
                appended_rows,
                current_head_hash,
            }),
            Err(DispatchError::Anchor(AnchorError::Truncated {
                anchor_seq,
                actual_seq,
                missing_seq_range,
                ..
            })) => {
                let missing_start = *missing_seq_range.start();
                let missing_end = *missing_seq_range.end();
                Ok(AuditAnchorVerifyDto::Truncated {
                    anchor_seq,
                    actual_seq,
                    missing_start,
                    missing_end,
                    detail: format!(
                        "检测到链尾截断：锚点记录 seq={anchor_seq}，当前链头仅 seq={actual_seq}（缺失 seq #{missing_start}..=#{missing_end}）"
                    ),
                })
            }
            Err(DispatchError::Anchor(AnchorError::HashMismatch {
                seq,
                expected,
                actual,
            })) => Ok(AuditAnchorVerifyDto::HashMismatch {
                seq,
                expected: expected.clone(),
                actual: actual.clone(),
                detail: format!("seq=#{seq} 的哈希与外部锚点不一致（疑似截断重写或篡改）"),
            }),
            Err(DispatchError::Anchor(AnchorError::ChainBroken(brk))) => {
                Ok(AuditAnchorVerifyDto::ChainBroken {
                    seq: brk.seq,
                    detail: format!("审计哈希链自身已断裂（seq=#{}）", brk.seq),
                })
            }
            Err(DispatchError::Anchor(AnchorError::InvalidAnchor(detail))) => {
                Ok(AuditAnchorVerifyDto::Invalid { detail })
            }
            Err(other) => Err(AppError::from(other)),
        }
    }

    /// 检索有状态会话生命周期只追加审计摘要。
    pub async fn search_session_audit(
        &self,
        input: SessionAuditSearchInput,
    ) -> Result<Vec<SessionSummary>, AppError> {
        let session_id = input
            .session_id
            .as_deref()
            .map(|s| parse_uuid(s, "sessionId"))
            .transpose()?;
        let connection_id = input
            .connection_id
            .as_deref()
            .map(|s| parse_uuid(s, "connectionId"))
            .transpose()?;
        let filter = SessionFilter {
            session_id,
            session_type: input.session_type,
            principal_kind: trim_non_empty(input.principal_kind),
            connection_id,
            environment: input.environment,
            only_incomplete: input.only_incomplete,
            since: None,
            until: None,
            limit: input.limit.unwrap_or(100),
        };
        Ok(self.dispatcher.search_session_audit(&filter).await?)
    }

    /// 执行全库会话生命周期哈希链、缺失关闭缺口及录像 SHA-256 完整性校验。
    pub async fn check_session_integrity(&self) -> Result<SessionIntegrityReportDto, AppError> {
        let report = self.dispatcher.check_session_integrity().await?;
        let all_intact = report.is_all_intact();
        let incomplete_gap_count = report.incomplete_gaps().len();
        let tampered_count = report.tampered_recordings().len();
        Ok(SessionIntegrityReportDto {
            chain: AuditChainStatusDto::from(report.chain),
            sessions: report.sessions,
            all_intact,
            incomplete_gap_count,
            tampered_count,
        })
    }

    // ------------------------------------------------------------------ 7. MCP 全量能力与单连接写授权

    /// 按「客户端 × 单一连接 × 能力」显式授予 MCP 能力/写执行权限（`Dispatcher` 严拒永久禁止项与无连接写授权）。
    pub async fn grant_mcp_capability(
        &self,
        input: GrantMcpCapabilityInput,
    ) -> Result<McpGrantSummary, AppError> {
        let cap_id = input.capability_id.trim();
        if cap_id.is_empty() {
            return Err(AppError::invalid_input("capabilityId 不能为空"));
        }
        if opskeel_mcp::is_mcp_permanently_forbidden(cap_id) {
            return Err(AppError::new(
                "MCP_CAPABILITY_FORBIDDEN",
                format!(
                    "能力 `{cap_id}` 属于安全红线永久禁止项（meta.*/session.*/ssh.tunnel_*/pty.*），严禁授予外部 MCP 客户端"
                ),
                false,
            ));
        }

        let conn: Option<ConnectionRef> = match trim_non_empty(input.connection_id) {
            Some(raw_id) => {
                let conn_ref = parse_connection_ref(&raw_id)?;
                let _ = self.dispatcher.get_connection(conn_ref).await?;
                Some(conn_ref)
            }
            None => None,
        };

        let expires_at = match input.expires_in_minutes {
            Some(0) => return Err(AppError::invalid_input("有效期分钟数必须大于 0")),
            Some(mins) => {
                let secs = i64::try_from(mins.saturating_mul(60))
                    .map_err(|_| AppError::invalid_input("有效期超出允许范围"))?;
                Some(OffsetDateTime::now_utc() + time::Duration::seconds(secs))
            }
            None => None,
        };
        let note = trim_non_empty(input.note);

        if input.write_mode {
            let bound_conn = conn.ok_or_else(|| {
                AppError::invalid_input(
                    "写/高危执行 MCP 授权必须绑定单一目标连接，严禁跨连接通配授权",
                )
            })?;
            Ok(self.dispatcher.grant_mcp_write_capability(
                input.client,
                bound_conn,
                cap_id,
                expires_at,
                note,
            )?)
        } else {
            Ok(self.dispatcher.grant_mcp_capability(
                input.client,
                conn,
                cap_id,
                expires_at,
                note,
            )?)
        }
    }

    /// 构建完整的 MCP 能力目录（复用 `opskeel-mcp` 工具名与安全边界判定）。
    pub(crate) fn build_mcp_capability_catalog(&self) -> Vec<McpCapabilityCatalogItemDto> {
        let mut items: Vec<McpCapabilityCatalogItemDto> = self
            .dispatcher
            .list_capabilities()
            .into_iter()
            .map(|spec| {
                let id_str = spec.id.as_str().to_owned();
                let forbidden = opskeel_mcp::is_mcp_permanently_forbidden(&id_str);
                let tool_name = opskeel_mcp::capability_id_to_tool_name(&spec.id);
                let default_read_only = !forbidden && spec.effect == Effect::Read;
                let requires_write_grant = !forbidden
                    && (spec.effect != Effect::Read
                        || id_str == "db.query"
                        || id_str == "redis.command");
                McpCapabilityCatalogItemDto {
                    id: id_str,
                    tool_name,
                    title: spec.title,
                    description: spec.description,
                    domain: spec.domain,
                    effect: spec.effect,
                    default_read_only,
                    requires_write_grant,
                    permanently_forbidden: forbidden,
                    supports_preview: spec.supports_preview,
                }
            })
            .collect();

        for (id, title, desc) in MCP_FORBIDDEN_CATALOG {
            if !items.iter().any(|it| it.id == *id) {
                items.push(McpCapabilityCatalogItemDto {
                    id: (*id).to_owned(),
                    tool_name: id.replace('.', "_"),
                    title: (*title).to_owned(),
                    description: (*desc).to_owned(),
                    domain: opskeel_core::Domain::Meta,
                    effect: Effect::Admin,
                    default_read_only: false,
                    requires_write_grant: false,
                    permanently_forbidden: true,
                    supports_preview: false,
                });
            }
        }
        items
    }
}

fn parse_optional_timeout(timeout_ms: Option<u64>) -> Result<Option<Duration>, AppError> {
    match timeout_ms {
        Some(0) => Err(AppError::invalid_input("timeoutMs 必须大于 0")),
        Some(ms) => Ok(Some(Duration::from_millis(
            ms.min(MAX_SESSION_SQL_TIMEOUT_MS),
        ))),
        None => Ok(None),
    }
}

fn pty_event_to_dto(session_id: &str, event: PtySessionEvent) -> PtyEventPayloadDto {
    match event {
        PtySessionEvent::Output(bytes) => PtyEventPayloadDto {
            session_id: session_id.to_owned(),
            kind: "output".to_owned(),
            data_base64: Some(encode_base64(&bytes)),
            ext: None,
            exit_status: None,
            reason: None,
            recording_summary: None,
        },
        PtySessionEvent::ExtendedData { ext, data } => PtyEventPayloadDto {
            session_id: session_id.to_owned(),
            kind: "extended_data".to_owned(),
            data_base64: Some(encode_base64(&data)),
            ext: Some(ext),
            exit_status: None,
            reason: None,
            recording_summary: None,
        },
        PtySessionEvent::ExitStatus(code) => PtyEventPayloadDto {
            session_id: session_id.to_owned(),
            kind: "exit_status".to_owned(),
            data_base64: None,
            ext: None,
            exit_status: Some(code),
            reason: None,
            recording_summary: None,
        },
        PtySessionEvent::RecordingFrozen { reason } => PtyEventPayloadDto {
            session_id: session_id.to_owned(),
            kind: "recording_frozen".to_owned(),
            data_base64: None,
            ext: None,
            exit_status: None,
            reason: Some(reason),
            recording_summary: None,
        },
        PtySessionEvent::Closed {
            reason,
            recording_summary,
        } => PtyEventPayloadDto {
            session_id: session_id.to_owned(),
            kind: "closed".to_owned(),
            data_base64: None,
            ext: None,
            exit_status: None,
            reason: Some(reason),
            recording_summary,
        },
    }
}

/// 基于无副作用写前预览生成 `DbSession` 回滚 SQL 草稿（或诚实说明不可自动生成原因）。
///
/// 严守 ADR-001：只输出草稿供人工核对，绝不自动执行；未获取完整前后行快照时诚实标为不可用。
pub(crate) fn build_session_rollback_draft(
    sql: &str,
    preview: Option<&Preview>,
    readonly_explain_only: bool,
) -> RollbackSqlDraft {
    if readonly_explain_only {
        return RollbackSqlDraft {
            available: false,
            message: "无法自动生成回滚 SQL 草稿：生产/未标注环境严格仅走只读 EXPLAIN 估算，未抓取写前原行快照；请核对 WHERE 条件并手动编写补偿 SQL。".to_owned(),
            statements: Vec::new(),
            notice: ROLLBACK_DRAFT_NOTICE.to_owned(),
        };
    }

    let Some(prev) = preview else {
        return RollbackSqlDraft {
            available: false,
            message:
                "无法自动生成回滚 SQL 草稿：该语句未产出写前行抽样预览（可能为 DDL 或受限语句）。"
                    .to_owned(),
            statements: Vec::new(),
            notice: ROLLBACK_DRAFT_NOTICE.to_owned(),
        };
    };

    let PreviewDetail::RowSample {
        columns,
        before,
        after,
    } = &prev.detail
    else {
        return RollbackSqlDraft {
            available: false,
            message: "无法自动生成回滚 SQL 草稿：当前预览仅为执行计划文本，不含变更前后行快照。"
                .to_owned(),
            statements: Vec::new(),
            notice: ROLLBACK_DRAFT_NOTICE.to_owned(),
        };
    };

    if columns.is_empty() || before.is_empty() {
        return RollbackSqlDraft {
            available: false,
            message: "无法自动生成回滚 SQL 草稿：写前抽样中未命中待还原的既有行（例如 INSERT 或影响 0 行）。"
                .to_owned(),
            statements: Vec::new(),
            notice: ROLLBACK_DRAFT_NOTICE.to_owned(),
        };
    }

    if let Some(affected) = prev.affected
        && affected as usize > before.len()
    {
        return RollbackSqlDraft {
            available: false,
            message: format!(
                "无法自动生成完整回滚 SQL 草稿：本次预计影响 {affected} 行，超过写前完整快照上限（仅采集 {} 行），请分批或使用快照备份回滚。",
                before.len()
            ),
            statements: Vec::new(),
            notice: ROLLBACK_DRAFT_NOTICE.to_owned(),
        };
    }

    let Some((dml_kind, table_name)) = parse_simple_dml_target(sql) else {
        return RollbackSqlDraft {
            available: false,
            message: "无法自动生成回滚 SQL 草稿：仅支持单表 UPDATE / DELETE 补偿草稿推导（复杂多表/CTE/DDL 请人工编写）。"
                .to_owned(),
            statements: Vec::new(),
            notice: ROLLBACK_DRAFT_NOTICE.to_owned(),
        };
    };

    let mut statements = Vec::with_capacity(before.len());
    match dml_kind {
        SimpleDmlKind::Delete => {
            let col_list = columns
                .iter()
                .map(|c| quote_ident(c))
                .collect::<Vec<_>>()
                .join(", ");
            for row in before {
                if row.len() != columns.len() {
                    continue;
                }
                let vals = row
                    .iter()
                    .map(format_sql_literal)
                    .collect::<Vec<_>>()
                    .join(", ");
                statements.push(format!(
                    "INSERT INTO {} ({col_list}) VALUES ({vals});",
                    quote_ident(&table_name)
                ));
            }
        }
        SimpleDmlKind::Update => {
            if before.len() != after.len() {
                return RollbackSqlDraft {
                    available: false,
                    message: "无法自动生成回滚 SQL 草稿：变更前后行快照数量不一致，无法安全构造并发校验条件。"
                        .to_owned(),
                    statements: Vec::new(),
                    notice: ROLLBACK_DRAFT_NOTICE.to_owned(),
                };
            }
            for (b_row, a_row) in before.iter().zip(after.iter()) {
                if b_row.len() != columns.len() || a_row.len() != columns.len() {
                    continue;
                }
                let mut sets = Vec::new();
                let mut wheres = Vec::new();
                for ((col, b_val), a_val) in columns.iter().zip(b_row.iter()).zip(a_row.iter()) {
                    let qcol = quote_ident(col);
                    if b_val != a_val {
                        sets.push(format!("{qcol} = {}", format_sql_literal(b_val)));
                    }
                    if a_val.is_null() {
                        wheres.push(format!("{qcol} IS NULL"));
                    } else {
                        wheres.push(format!("{qcol} = {}", format_sql_literal(a_val)));
                    }
                }
                if sets.is_empty() {
                    continue;
                }
                statements.push(format!(
                    "UPDATE {} SET {} WHERE {};",
                    quote_ident(&table_name),
                    sets.join(", "),
                    wheres.join(" AND ")
                ));
            }
        }
    }

    if statements.is_empty() {
        return RollbackSqlDraft {
            available: false,
            message: "无法自动生成回滚 SQL 草稿：未检测到需要补偿的列值差异。".to_owned(),
            statements: Vec::new(),
            notice: ROLLBACK_DRAFT_NOTICE.to_owned(),
        };
    }

    RollbackSqlDraft {
        available: true,
        message: format!(
            "已基于事务试跑写前快照生成 {} 条带并发值校验的回滚 SQL 草稿（单表 {}）",
            statements.len(),
            table_name
        ),
        statements,
        notice: ROLLBACK_DRAFT_NOTICE.to_owned(),
    }
}

#[derive(Clone, Copy)]
enum SimpleDmlKind {
    Update,
    Delete,
}

fn parse_simple_dml_target(sql: &str) -> Option<(SimpleDmlKind, String)> {
    let stripped = sql
        .lines()
        .map(|line| line.split("--").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ");
    let tokens: Vec<&str> = stripped.split_whitespace().collect();
    if tokens.len() < 2 {
        return None;
    }
    let first = tokens[0].to_ascii_uppercase();
    let (kind, raw_table) = if first == "UPDATE" {
        (SimpleDmlKind::Update, tokens[1])
    } else if first == "DELETE" {
        if tokens.len() >= 3 && tokens[1].eq_ignore_ascii_case("FROM") {
            (SimpleDmlKind::Delete, tokens[2])
        } else {
            return None;
        }
    } else {
        return None;
    };

    let cleaned = raw_table
        .trim_end_matches(';')
        .trim_matches(|c| c == '"' || c == '`' || c == '[' || c == ']');
    if cleaned.is_empty() || cleaned.contains(',') || cleaned.contains('(') || cleaned.contains(')')
    {
        return None;
    }
    Some((kind, cleaned.to_owned()))
}

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn format_sql_literal(val: &Value) -> String {
    match val {
        Value::Null => "NULL".to_owned(),
        Value::Bool(b) => if *b { "TRUE" } else { "FALSE" }.to_owned(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => format!("'{}'", s.replace('\'', "''")),
        other => format!("'{}'", other.to_string().replace('\'', "''")),
    }
}
