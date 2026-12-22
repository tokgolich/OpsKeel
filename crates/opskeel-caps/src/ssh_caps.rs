//! SSH MVP 能力集：`ssh.exec`、`ssh.tail_log`（契约 §6.2、§7、§14；ADR-002 §2.2）。
//!
//! 关键安全契约：
//! 1. `ssh.exec`（`Effect::Exec`）：
//!    - 经依赖倒置 [`ShellRiskAssessor`] 按契约 §6.2 与 ADR-001 §2.1 分级；
//!    - `preview()` 返回 [`PreviewDetail::Command`]，展示最终将执行的完整命令、主机、用户与工作目录，**绝不执行**；
//!    - `execute()` 严格受超时与输出字节上限双重保护；
//! 2. `ssh.tail_log`（`Effect::Read`）：
//!    - 受行数上限（≤ 5000）与输出字节上限双重保护，支持可选固定子串 `grep` 过滤（安全单引号转义防命令注入）；
//!    - 评估阶段将安全构造的等价只读命令交由 [`ShellRiskAssessor`] 检查敏感路径读取（如 `/etc/shadow` 升档）。

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use opskeel_conn::{
    ConnectionKind, DEFAULT_SSH_EXEC_MAX_BYTES, DEFAULT_TAIL_LOG_LINES, HARD_MAX_SSH_EXEC_BYTES,
    HARD_MAX_TAIL_LOG_LINES, SshTailLogRequest, build_tail_log_command, posix_single_quote,
};
use opskeel_core::{
    CapError, Capability, CapabilityId, CapabilitySpec, ConnectionRef, Domain, Effect, InvokeCtx,
    JsonSchema, Output, OutputBody, Preview, PreviewDetail, ResultKind, RiskAssessment, RiskCode,
    RiskLevel, RiskReason, Value,
};
use serde::{Deserialize, Serialize};

use crate::backend::SshBackend;
use crate::path_risk::{
    PathKind, PathReadSensitivity, classify_path_kind, display_normalized_path,
    path_read_sensitivity,
};
use crate::risk::{ShellRiskAssessor, parse_failed_assessment};

/// `ssh.exec` 能力 ID。
pub const CAP_SSH_EXEC: &str = "ssh.exec";

/// `ssh.tail_log` 能力 ID。
pub const CAP_SSH_TAIL_LOG: &str = "ssh.tail_log";

/// SSH 能力默认超时（30 秒）。
pub const DEFAULT_SSH_TIMEOUT: Duration = Duration::from_secs(30);

/// SSH 能力集运行配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshCapabilitiesConfig {
    /// 默认操作超时（默认 30 秒）。
    pub default_timeout: Duration,
    /// `ssh.exec` 默认输出字节上限（默认 1 MiB）。
    pub default_exec_max_bytes: usize,
    /// `ssh.tail_log` 默认读取行数（默认 100）。
    pub default_tail_lines: usize,
}

impl Default for SshCapabilitiesConfig {
    fn default() -> Self {
        Self {
            default_timeout: DEFAULT_SSH_TIMEOUT,
            default_exec_max_bytes: DEFAULT_SSH_EXEC_MAX_BYTES,
            default_tail_lines: DEFAULT_TAIL_LOG_LINES,
        }
    }
}

impl SshCapabilitiesConfig {
    fn normalized(mut self) -> Self {
        if self.default_timeout.is_zero() {
            self.default_timeout = DEFAULT_SSH_TIMEOUT;
        }
        self.default_exec_max_bytes = self
            .default_exec_max_bytes
            .clamp(1, HARD_MAX_SSH_EXEC_BYTES);
        self.default_tail_lines = self.default_tail_lines.clamp(1, HARD_MAX_TAIL_LOG_LINES);
        self
    }
}

// ========================================================================= ssh.exec

/// `ssh.exec` 调用参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SshExecParams {
    /// 将在远端主机执行的 Shell 命令原文。
    pub command: String,
    /// 可选远端工作目录（不含换行或空字节；传入时将安全前置 `cd -- <dir> &&`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
    /// 可选输出字节上限（必须 > 0，硬上限 16 MiB）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
    /// 可选超时上限（毫秒，必须 > 0）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// `ssh.exec` 能力实现。
pub struct SshExecCapability {
    spec: CapabilitySpec,
    backend: Arc<dyn SshBackend>,
    assessor: Arc<dyn ShellRiskAssessor>,
    config: SshCapabilitiesConfig,
}

impl SshExecCapability {
    /// 构造 `ssh.exec` 能力。
    pub fn new(
        backend: Arc<dyn SshBackend>,
        assessor: Arc<dyn ShellRiskAssessor>,
        config: SshCapabilitiesConfig,
    ) -> Self {
        let config = config.normalized();
        let spec = CapabilitySpec {
            id: CapabilityId::new(CAP_SSH_EXEC).expect("static capability id is valid"),
            title: "执行远端 SSH 命令".into(),
            description: "在目标 SSH 主机上执行离散 Shell 命令，经 AST 风险分析分级，执行前展示完整命令、主机、用户与工作目录预览（绝不提前执行），并受超时与输出字节上限约束。".into(),
            domain: Domain::Ssh,
            effect: Effect::Exec,
            params_schema: CapabilitySpec::schema_of::<SshExecParams>(),
            result_kind: ResultKind::Text,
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

fn parse_exec_params(params: &Value) -> Result<SshExecParams, String> {
    if !params.is_object() {
        return Err("参数必须是 JSON 对象".into());
    }
    let parsed: SshExecParams =
        serde_json::from_value(params.clone()).map_err(|e| format!("参数解析失败：{e}"))?;
    if parsed.command.trim().is_empty() {
        return Err("command 不能为空".into());
    }
    if parsed.command.contains('\0') {
        return Err("command 不得包含空字节".into());
    }
    if let Some(dir) = parsed.workdir.as_deref() {
        let trimmed = dir.trim();
        if trimmed.is_empty() {
            return Err("workdir 不能为空白字符串（若不指定请省略该字段）".into());
        }
        if trimmed.contains('\0') || trimmed.contains('\n') || trimmed.contains('\r') {
            return Err("workdir 不得包含空字节或换行符".into());
        }
    }
    if parsed.max_bytes == Some(0) {
        return Err("max_bytes 必须大于 0".into());
    }
    if parsed.timeout_ms == Some(0) {
        return Err("timeout_ms 必须大于 0".into());
    }
    Ok(parsed)
}

fn compose_exec_command(command: &str, workdir: Option<&str>) -> String {
    match workdir.map(str::trim).filter(|s| !s.is_empty()) {
        // 使用 POSIX 命令分组 `{ \n...\n }`，确保 `cd` 失败时即使 command 含 `;` / `||` / 换行 / 尾部注释，
        // 后半段也绝不会在错误的 `$HOME` 目录继续执行。
        Some(dir) => format!("cd -- {} && {{\n{command}\n}}", posix_single_quote(dir)),
        None => command.to_owned(),
    }
}

/// 将 `workdir` 的目录风险纳入综合评估（只升不降）：
/// - 同时评估原始命令与组合后完整命令取更高风险；
/// - 若 `workdir` 位于根/系统关键/凭据/敏感目录，按命令本身性质向上抬升（防相对路径绕过）。
fn apply_workdir_risk(mut assessment: RiskAssessment, workdir: &str) -> RiskAssessment {
    let norm = display_normalized_path(workdir);
    let kind = classify_path_kind(workdir);
    let sensitivity = path_read_sensitivity(workdir);

    let is_critical_dir = matches!(
        kind,
        PathKind::Root | PathKind::SystemCritical | PathKind::CredentialDir | PathKind::Device
    );
    let has_recursive_delete = assessment.reasons().iter().any(|r| {
        matches!(
            r.code(),
            RiskCode::RecursiveDelete | RiskCode::SystemPathDelete
        )
    });

    if is_critical_dir {
        if has_recursive_delete {
            assessment.raise_to(
                RiskLevel::L4,
                RiskReason::new(
                    RiskCode::SystemPathDelete,
                    format!("在系统或敏感工作目录 '{norm}' 中执行递归删除"),
                ),
            );
        } else if assessment.level() >= RiskLevel::L2 {
            assessment.raise_to(
                RiskLevel::L3,
                RiskReason::new(
                    RiskCode::FileWrite,
                    format!("在系统或敏感工作目录 '{norm}' 中执行写或变更操作"),
                ),
            );
        } else {
            assessment.raise_to(
                RiskLevel::L1,
                RiskReason::new(
                    RiskCode::SensitiveRead,
                    format!("在系统或敏感工作目录 '{norm}' 中执行命令"),
                ),
            );
        }
    } else if sensitivity != PathReadSensitivity::Normal {
        assessment.raise_to(
            RiskLevel::L1,
            RiskReason::new(
                RiskCode::SensitiveRead,
                format!("工作目录位于敏感路径 '{norm}'"),
            ),
        );
    }

    assessment
}

fn merge_higher_assessment(mut base: RiskAssessment, other: RiskAssessment) -> RiskAssessment {
    if other.level() > base.level() || other.parsed() != opskeel_core::ParseOutcome::Parsed {
        for reason in other.reasons() {
            if !base.reasons().iter().any(|r| r.code() == reason.code()) {
                base.raise_to(other.level(), reason.clone());
            }
        }
        if other.level() > base.level() {
            base.raise_to(
                other.level(),
                RiskReason::new(RiskCode::DynamicCode, "组合命令评估风险高于原始子命令"),
            );
        }
    }
    base
}

#[async_trait]
impl Capability for SshExecCapability {
    fn spec(&self) -> &CapabilitySpec {
        &self.spec
    }

    async fn assess(&self, ctx: &InvokeCtx, params: &Value) -> RiskAssessment {
        let parsed = match parse_exec_params(params) {
            Ok(p) => p,
            Err(err) => return parse_failed_assessment(format!("ssh.exec {err}")),
        };
        let Some(target) = ctx.target() else {
            return parse_failed_assessment("ssh.exec 缺少目标连接引用 (target)");
        };
        if let Err(err) = ensure_ssh_connection(&self.backend, target).await {
            return parse_failed_assessment(format!("ssh.exec {err}"));
        }

        let base_assessment = self.assessor.assess_shell(&parsed.command);
        if let Some(dir) = parsed
            .workdir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let full_cmd = compose_exec_command(&parsed.command, Some(dir));
            let combined_assessment = self.assessor.assess_shell(&full_cmd);
            let merged = merge_higher_assessment(base_assessment, combined_assessment);
            apply_workdir_risk(merged, dir)
        } else {
            base_assessment
        }
    }

    async fn preview(&self, ctx: &InvokeCtx, params: &Value) -> Option<Preview> {
        let parsed = parse_exec_params(params).ok()?;
        let target = ctx.target()?;
        if ctx.remaining().is_zero() {
            return None;
        }
        let target_info = self.backend.target_info(target).await.ok()?;
        let workdir = parsed.workdir.as_deref().map(|d| d.trim().to_owned());
        let full_command = compose_exec_command(&parsed.command, workdir.as_deref());

        let dir_note = workdir
            .as_deref()
            .map(|d| format!("（工作目录：{d}）"))
            .unwrap_or_default();
        let summary = format!(
            "将在 {}@{} 执行远端命令{dir_note}（仅预览，未执行）",
            target_info.user, target_info.host
        );

        Some(Preview {
            summary,
            affected: None,
            detail: PreviewDetail::Command {
                command: full_command,
                host: target_info.host,
                user: target_info.user,
                workdir,
            },
        })
    }

    async fn execute(&self, ctx: &InvokeCtx, params: Value) -> Result<Output, CapError> {
        let remaining = ctx.remaining();
        if remaining.is_zero() {
            return Err(CapError::Timeout);
        }
        let target = ctx
            .target()
            .ok_or_else(|| CapError::InvalidParams("ssh.exec 必须指定目标连接 (target)".into()))?;
        let parsed = parse_exec_params(&params).map_err(CapError::InvalidParams)?;
        ensure_ssh_connection(&self.backend, target)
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
        let max_bytes = parsed
            .max_bytes
            .unwrap_or(self.config.default_exec_max_bytes)
            .clamp(1, HARD_MAX_SSH_EXEC_BYTES);
        let full_command = compose_exec_command(&parsed.command, parsed.workdir.as_deref());

        let res = tokio::time::timeout(
            effective_timeout.saturating_add(Duration::from_millis(250)),
            self.backend.ssh_exec(
                target,
                &full_command,
                Some(effective_timeout),
                Some(max_bytes),
            ),
        )
        .await
        .map_err(|_| CapError::Timeout)?
        .map_err(CapError::from)?;

        let mut text = res.stdout;
        if !res.stderr.is_empty() {
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str("[stderr]\n");
            text.push_str(&res.stderr);
        }
        if let Some(code) = res.exit_code
            && code != 0
        {
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str(&format!("[exit_code: {code}]"));
        } else if let Some(sig) = res.signal {
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str(&format!("[signal: {sig}]"));
        }

        Ok(Output {
            body: OutputBody::Text {
                text,
                truncated: res.truncated,
            },
            rows_affected: None,
        })
    }
}

// ========================================================================= ssh.tail_log

/// `ssh.tail_log` 调用参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SshTailLogParams {
    /// 远端日志文件路径（必填，不得含空字节或换行符）。
    pub path: String,
    /// 读取尾部行数（默认 100，钳制在 `1..=5000`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lines: Option<usize>,
    /// 可选固定子串过滤关键字（走 `grep -F --` 防正则与命令注入）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grep: Option<String>,
    /// 可选输出字节上限（必须 > 0，默认 1 MiB，硬上限 16 MiB）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
    /// 可选超时上限（毫秒，必须 > 0）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// `ssh.tail_log` 能力实现。
pub struct SshTailLogCapability {
    spec: CapabilitySpec,
    backend: Arc<dyn SshBackend>,
    assessor: Arc<dyn ShellRiskAssessor>,
    config: SshCapabilitiesConfig,
}

impl SshTailLogCapability {
    /// 构造 `ssh.tail_log` 能力。
    pub fn new(
        backend: Arc<dyn SshBackend>,
        assessor: Arc<dyn ShellRiskAssessor>,
        config: SshCapabilitiesConfig,
    ) -> Self {
        let config = config.normalized();
        let spec = CapabilitySpec {
            id: CapabilityId::new(CAP_SSH_TAIL_LOG).expect("static capability id is valid"),
            title: "查看远端日志尾部".into(),
            description: "只读获取远端日志文件末尾若干行（强制行数与字节上限），支持可选固定子串 grep 过滤，路径与关键字经 POSIX 单引号严格转义防注入，无写副作用。".into(),
            domain: Domain::Ssh,
            effect: Effect::Read,
            params_schema: CapabilitySpec::schema_of::<SshTailLogParams>(),
            result_kind: ResultKind::Text,
            default_timeout: config.default_timeout,
            supports_preview: false,
        };
        Self {
            spec,
            backend,
            assessor,
            config,
        }
    }
}

fn parse_tail_params(params: &Value) -> Result<SshTailLogParams, String> {
    if !params.is_object() {
        return Err("参数必须是 JSON 对象".into());
    }
    let parsed: SshTailLogParams =
        serde_json::from_value(params.clone()).map_err(|e| format!("参数解析失败：{e}"))?;
    let lines = parsed.lines.unwrap_or(DEFAULT_TAIL_LOG_LINES);
    // 复用 opskeel-conn 的命令构造器做参数合法性校验（空路径/换行/空字节/lines==0）
    build_tail_log_command(&parsed.path, lines, parsed.grep.as_deref())
        .map_err(|e| e.to_string())?;
    if parsed.max_bytes == Some(0) {
        return Err("max_bytes 必须大于 0".into());
    }
    if parsed.timeout_ms == Some(0) {
        return Err("timeout_ms 必须大于 0".into());
    }
    Ok(parsed)
}

#[async_trait]
impl Capability for SshTailLogCapability {
    fn spec(&self) -> &CapabilitySpec {
        &self.spec
    }

    async fn assess(&self, ctx: &InvokeCtx, params: &Value) -> RiskAssessment {
        let parsed = match parse_tail_params(params) {
            Ok(p) => p,
            Err(err) => return parse_failed_assessment(format!("ssh.tail_log {err}")),
        };
        let Some(target) = ctx.target() else {
            return parse_failed_assessment("ssh.tail_log 缺少目标连接引用 (target)");
        };
        if let Err(err) = ensure_ssh_connection(&self.backend, target).await {
            return parse_failed_assessment(format!("ssh.tail_log {err}"));
        }

        let lines = parsed
            .lines
            .unwrap_or(self.config.default_tail_lines)
            .clamp(1, HARD_MAX_TAIL_LOG_LINES);
        let cmd = match build_tail_log_command(&parsed.path, lines, parsed.grep.as_deref()) {
            Ok(c) => c,
            Err(err) => return parse_failed_assessment(format!("ssh.tail_log {err}")),
        };
        // 将安全转义后的只读命令交给 ShellRiskAssessor，自动识别敏感路径读取（如 /etc/shadow）
        self.assessor.assess_shell(&cmd)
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
            CapError::InvalidParams("ssh.tail_log 必须指定目标连接 (target)".into())
        })?;
        let parsed = parse_tail_params(&params).map_err(CapError::InvalidParams)?;
        ensure_ssh_connection(&self.backend, target)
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
        let lines = parsed
            .lines
            .unwrap_or(self.config.default_tail_lines)
            .clamp(1, HARD_MAX_TAIL_LOG_LINES);
        let max_bytes = parsed
            .max_bytes
            .unwrap_or(self.config.default_exec_max_bytes)
            .clamp(1, HARD_MAX_SSH_EXEC_BYTES);

        let req = SshTailLogRequest {
            path: parsed.path.trim().to_owned(),
            lines: Some(lines),
            grep: parsed.grep,
            timeout: Some(effective_timeout),
            max_bytes: Some(max_bytes),
        };

        let res = tokio::time::timeout(
            effective_timeout.saturating_add(Duration::from_millis(250)),
            self.backend.ssh_tail_log(target, &req),
        )
        .await
        .map_err(|_| CapError::Timeout)?
        .map_err(CapError::from)?;

        Ok(Output {
            body: OutputBody::Text {
                text: res.raw_output,
                truncated: res.truncated,
            },
            rows_affected: None,
        })
    }
}

pub(crate) async fn ensure_ssh_connection(
    backend: &Arc<dyn SshBackend>,
    target: ConnectionRef,
) -> Result<(), String> {
    let summary = backend
        .get_connection_summary(target)
        .await
        .map_err(|e| format!("无法获取目标连接信息：{e}"))?;
    if summary.kind != ConnectionKind::Ssh {
        return Err(format!(
            "连接 '{}' 类型为 {}，当前能力仅支持 ssh 连接",
            summary.name, summary.kind
        ));
    }
    Ok(())
}
