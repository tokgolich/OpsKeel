//! SFTP MVP 能力集：`sftp.list`、`sftp.read`、`sftp.write`（契约 §7、§14）。
//!
//! 关键安全契约：
//! 1. `sftp.list`（`Effect::Read`）：返回 [`OutputBody::FileList`]；
//! 2. `sftp.read`（`Effect::Read`）：严格受字节上限（默认 1 MiB，硬上限 16 MiB）约束防大文件 OOM；
//! 3. `sftp.write`（`Effect::Write`）：
//!    - 按目标路径敏感度分级（设备路径 L4、系统关键路径 L3、常规路径 L2）；
//!    - `preview()` 只读读取远端原文件（不存在则视为空文件新建），生成纯 Rust 标准 Unified Diff
//!      （[`PreviewDetail::Diff`]），**绝不提前写入**；超预览字节上限或读取失败返 `None`（由上层升档）。

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use opskeel_conn::{ConnError, DEFAULT_SFTP_READ_MAX_BYTES, HARD_MAX_SFTP_READ_BYTES, SftpEntry};
use opskeel_core::{
    CapError, Capability, CapabilityId, CapabilitySpec, Domain, Effect, InvokeCtx, JsonSchema,
    Output, OutputBody, ParseOutcome, Preview, PreviewDetail, ResultKind, RiskAssessment, RiskCode,
    RiskLevel, RiskReason, Value,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::backend::SshBackend;
use crate::diff::{DEFAULT_DIFF_CONTEXT, unified_diff};
use crate::risk::parse_failed_assessment;
use crate::ssh_caps::ensure_ssh_connection;

/// `sftp.list` 能力 ID。
pub const CAP_SFTP_LIST: &str = "sftp.list";

/// `sftp.read` 能力 ID。
pub const CAP_SFTP_READ: &str = "sftp.read";

/// `sftp.write` 能力 ID。
pub const CAP_SFTP_WRITE: &str = "sftp.write";

/// SFTP 能力默认超时（30 秒）。
pub const DEFAULT_SFTP_TIMEOUT: Duration = Duration::from_secs(30);

/// `sftp.write` 写前差异预览默认读取原文件上限（1 MiB）。
pub const DEFAULT_SFTP_DIFF_PREVIEW_MAX_BYTES: usize = DEFAULT_SFTP_READ_MAX_BYTES;

/// SFTP 能力集运行配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SftpCapabilitiesConfig {
    /// 默认操作超时（默认 30 秒）。
    pub default_timeout: Duration,
    /// `sftp.read` 默认字节上限（默认 1 MiB，硬上限 16 MiB）。
    pub default_read_max_bytes: usize,
    /// `sftp.write` 最大允许写入字节上限（默认 4 MiB，硬上限 16 MiB）。
    pub max_write_bytes: usize,
    /// `sftp.write` 差异预览超时（默认 5 秒）。
    pub preview_timeout: Duration,
    /// `sftp.write` 差异预览读取原文件字节上限（默认 1 MiB）。
    pub diff_preview_max_bytes: usize,
}

impl Default for SftpCapabilitiesConfig {
    fn default() -> Self {
        Self {
            default_timeout: DEFAULT_SFTP_TIMEOUT,
            default_read_max_bytes: DEFAULT_SFTP_READ_MAX_BYTES,
            max_write_bytes: 4 * 1024 * 1024,
            preview_timeout: Duration::from_secs(5),
            diff_preview_max_bytes: DEFAULT_SFTP_DIFF_PREVIEW_MAX_BYTES,
        }
    }
}

impl SftpCapabilitiesConfig {
    fn normalized(mut self) -> Self {
        if self.default_timeout.is_zero() {
            self.default_timeout = DEFAULT_SFTP_TIMEOUT;
        }
        self.default_read_max_bytes = self
            .default_read_max_bytes
            .clamp(1, HARD_MAX_SFTP_READ_BYTES);
        self.max_write_bytes = self.max_write_bytes.clamp(1, HARD_MAX_SFTP_READ_BYTES);
        if self.preview_timeout.is_zero() || self.preview_timeout > Duration::from_secs(10) {
            self.preview_timeout = Duration::from_secs(5);
        }
        self.diff_preview_max_bytes = self
            .diff_preview_max_bytes
            .clamp(1024, HARD_MAX_SFTP_READ_BYTES);
        self
    }
}

// ========================================================================= sftp.list

/// `sftp.list` 调用参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SftpListParams {
    /// 远端目录路径（非空，不含空字节）。
    pub path: String,
    /// 可选超时上限（毫秒，必须 > 0）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// `sftp.list` 能力实现。
pub struct SftpListCapability {
    spec: CapabilitySpec,
    backend: Arc<dyn SshBackend>,
    config: SftpCapabilitiesConfig,
}

impl SftpListCapability {
    /// 构造 `sftp.list` 能力。
    pub fn new(backend: Arc<dyn SshBackend>, config: SftpCapabilitiesConfig) -> Self {
        let config = config.normalized();
        let spec = CapabilitySpec {
            id: CapabilityId::new(CAP_SFTP_LIST).expect("static capability id is valid"),
            title: "列出远端目录".into(),
            description:
                "通过 SFTP 只读列出远端目录中的文件、子目录与符号链接条目及大小，无副作用。".into(),
            domain: Domain::Sftp,
            effect: Effect::Read,
            params_schema: CapabilitySpec::schema_of::<SftpListParams>(),
            result_kind: ResultKind::FileList,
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

fn parse_list_params(params: &Value) -> Result<SftpListParams, String> {
    if !params.is_object() {
        return Err("参数必须是 JSON 对象".into());
    }
    let parsed: SftpListParams =
        serde_json::from_value(params.clone()).map_err(|e| format!("参数解析失败：{e}"))?;
    validate_path(&parsed.path)?;
    if parsed.timeout_ms == Some(0) {
        return Err("timeout_ms 必须大于 0".into());
    }
    Ok(parsed)
}

#[async_trait]
impl Capability for SftpListCapability {
    fn spec(&self) -> &CapabilitySpec {
        &self.spec
    }

    async fn assess(&self, ctx: &InvokeCtx, params: &Value) -> RiskAssessment {
        let parsed = match parse_list_params(params) {
            Ok(p) => p,
            Err(err) => return parse_failed_assessment(format!("sftp.list {err}")),
        };
        let Some(target) = ctx.target() else {
            return parse_failed_assessment("sftp.list 缺少目标连接引用 (target)");
        };
        if let Err(err) = ensure_ssh_connection(&self.backend, target).await {
            return parse_failed_assessment(format!("sftp.list {err}"));
        }
        assess_readonly_path(&parsed.path)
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
            .ok_or_else(|| CapError::InvalidParams("sftp.list 必须指定目标连接 (target)".into()))?;
        let parsed = parse_list_params(&params).map_err(CapError::InvalidParams)?;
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

        let res = tokio::time::timeout(
            effective_timeout.saturating_add(Duration::from_millis(250)),
            self.backend
                .sftp_list(target, parsed.path.trim(), Some(effective_timeout)),
        )
        .await
        .map_err(|_| CapError::Timeout)?
        .map_err(CapError::from)?;

        let entries = res
            .entries
            .into_iter()
            .map(SftpEntry::into_file_entry)
            .collect();
        Ok(Output {
            body: OutputBody::FileList { entries },
            rows_affected: None,
        })
    }
}

// ========================================================================= sftp.read

/// `sftp.read` 调用参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SftpReadParams {
    /// 远端文件路径（非空，不含空字节）。
    pub path: String,
    /// 可选最大读取字节数（必须 > 0，默认 1 MiB，硬上限 16 MiB，防止大文件 OOM）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
    /// 可选超时上限（毫秒，必须 > 0）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// `sftp.read` 能力实现。
pub struct SftpReadCapability {
    spec: CapabilitySpec,
    backend: Arc<dyn SshBackend>,
    config: SftpCapabilitiesConfig,
}

impl SftpReadCapability {
    /// 构造 `sftp.read` 能力。
    pub fn new(backend: Arc<dyn SshBackend>, config: SftpCapabilitiesConfig) -> Self {
        let config = config.normalized();
        let spec = CapabilitySpec {
            id: CapabilityId::new(CAP_SFTP_READ).expect("static capability id is valid"),
            title: "读取远端文件".into(),
            description: "通过 SFTP 有界读取远端文件内容（默认上限 1 MiB，硬上限 16 MiB，超出早停并标记截断防 OOM），无副作用。".into(),
            domain: Domain::Sftp,
            effect: Effect::Read,
            params_schema: CapabilitySpec::schema_of::<SftpReadParams>(),
            result_kind: ResultKind::Text,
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

fn parse_read_params(params: &Value) -> Result<SftpReadParams, String> {
    if !params.is_object() {
        return Err("参数必须是 JSON 对象".into());
    }
    let parsed: SftpReadParams =
        serde_json::from_value(params.clone()).map_err(|e| format!("参数解析失败：{e}"))?;
    validate_path(&parsed.path)?;
    if parsed.max_bytes == Some(0) {
        return Err("max_bytes 必须大于 0".into());
    }
    if parsed.timeout_ms == Some(0) {
        return Err("timeout_ms 必须大于 0".into());
    }
    Ok(parsed)
}

#[async_trait]
impl Capability for SftpReadCapability {
    fn spec(&self) -> &CapabilitySpec {
        &self.spec
    }

    async fn assess(&self, ctx: &InvokeCtx, params: &Value) -> RiskAssessment {
        let parsed = match parse_read_params(params) {
            Ok(p) => p,
            Err(err) => return parse_failed_assessment(format!("sftp.read {err}")),
        };
        let Some(target) = ctx.target() else {
            return parse_failed_assessment("sftp.read 缺少目标连接引用 (target)");
        };
        if let Err(err) = ensure_ssh_connection(&self.backend, target).await {
            return parse_failed_assessment(format!("sftp.read {err}"));
        }
        assess_readonly_path(&parsed.path)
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
            .ok_or_else(|| CapError::InvalidParams("sftp.read 必须指定目标连接 (target)".into()))?;
        let parsed = parse_read_params(&params).map_err(CapError::InvalidParams)?;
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
            .unwrap_or(self.config.default_read_max_bytes)
            .clamp(1, HARD_MAX_SFTP_READ_BYTES);

        let res = tokio::time::timeout(
            effective_timeout.saturating_add(Duration::from_millis(250)),
            self.backend.sftp_read(
                target,
                parsed.path.trim(),
                Some(max_bytes),
                Some(effective_timeout),
            ),
        )
        .await
        .map_err(|_| CapError::Timeout)?
        .map_err(CapError::from)?;

        let text = res.content_utf8_lossy();
        Ok(Output {
            body: OutputBody::Text {
                text,
                truncated: res.truncated,
            },
            rows_affected: None,
        })
    }
}

// ========================================================================= sftp.write

/// `sftp.write` 调用参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SftpWriteParams {
    /// 远端目标文件路径（非空，不含空字节）。
    pub path: String,
    /// 待写入的完整文本内容（受最大写入字节上限约束）。
    pub content: String,
    /// 可选超时上限（毫秒，必须 > 0）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// `sftp.write` 能力实现。
pub struct SftpWriteCapability {
    spec: CapabilitySpec,
    backend: Arc<dyn SshBackend>,
    config: SftpCapabilitiesConfig,
}

impl SftpWriteCapability {
    /// 构造 `sftp.write` 能力。
    pub fn new(backend: Arc<dyn SshBackend>, config: SftpCapabilitiesConfig) -> Self {
        let config = config.normalized();
        let spec = CapabilitySpec {
            id: CapabilityId::new(CAP_SFTP_WRITE).expect("static capability id is valid"),
            title: "写入远端文件".into(),
            description: "通过 SFTP 创建或覆写远端文件，执行前先只读拉取原文件并生成统一差异（unified diff）预览，审批放行后再写入。".into(),
            domain: Domain::Sftp,
            effect: Effect::Write,
            params_schema: CapabilitySpec::schema_of::<SftpWriteParams>(),
            result_kind: ResultKind::Json,
            default_timeout: config.default_timeout,
            supports_preview: true,
        };
        Self {
            spec,
            backend,
            config,
        }
    }
}

fn parse_write_params(params: &Value, max_write_bytes: usize) -> Result<SftpWriteParams, String> {
    if !params.is_object() {
        return Err("参数必须是 JSON 对象".into());
    }
    let parsed: SftpWriteParams =
        serde_json::from_value(params.clone()).map_err(|e| format!("参数解析失败：{e}"))?;
    validate_path(&parsed.path)?;
    if parsed.content.len() > max_write_bytes {
        return Err(format!(
            "待写入内容大小（{} 字节）超过安全上限（{max_write_bytes} 字节）",
            parsed.content.len()
        ));
    }
    if parsed.timeout_ms == Some(0) {
        return Err("timeout_ms 必须大于 0".into());
    }
    Ok(parsed)
}

#[async_trait]
impl Capability for SftpWriteCapability {
    fn spec(&self) -> &CapabilitySpec {
        &self.spec
    }

    async fn assess(&self, ctx: &InvokeCtx, params: &Value) -> RiskAssessment {
        let parsed = match parse_write_params(params, self.config.max_write_bytes) {
            Ok(p) => p,
            Err(err) => return parse_failed_assessment(format!("sftp.write {err}")),
        };
        let Some(target) = ctx.target() else {
            return parse_failed_assessment("sftp.write 缺少目标连接引用 (target)");
        };
        if let Err(err) = ensure_ssh_connection(&self.backend, target).await {
            return parse_failed_assessment(format!("sftp.write {err}"));
        }
        assess_write_path(&parsed.path)
    }

    async fn preview(&self, ctx: &InvokeCtx, params: &Value) -> Option<Preview> {
        let parsed = parse_write_params(params, self.config.max_write_bytes).ok()?;
        let target = ctx.target()?;
        let remaining = ctx.remaining();
        if remaining.is_zero() {
            return None;
        }
        if ensure_ssh_connection(&self.backend, target).await.is_err() {
            return None;
        }

        let path = parsed.path.trim();
        let preview_timeout = self.config.preview_timeout.min(remaining);
        let read_res = tokio::time::timeout(
            preview_timeout.saturating_add(Duration::from_millis(250)),
            self.backend.sftp_read(
                target,
                path,
                Some(self.config.diff_preview_max_bytes),
                Some(preview_timeout),
            ),
        )
        .await
        .ok()?;

        let (old_label, old_text, is_new_file) = match read_res {
            Ok(existing) => {
                if existing.truncated {
                    // 原文件超过 diff 预览上限，无法生成完整统一差异 → 按契约 §7 返回 None 触发无法预览升档。
                    return None;
                }
                (format!("a/{path}"), existing.content_utf8_lossy(), false)
            }
            Err(ConnError::SftpFailed { detail }) if is_not_found_sftp_error(&detail) => {
                ("/dev/null".to_owned(), String::new(), true)
            }
            Err(_) => return None,
        };

        let new_label = format!("b/{path}");
        let diff = unified_diff(
            &old_label,
            &new_label,
            &old_text,
            &parsed.content,
            DEFAULT_DIFF_CONTEXT,
        );
        let changed = diff.added_lines.saturating_add(diff.removed_lines) as u64;
        let summary = if is_new_file {
            format!(
                "将新建远端文件 '{}'（+{} 行，{} 字节）",
                path,
                diff.added_lines,
                parsed.content.len()
            )
        } else if !diff.has_changes {
            format!("远端文件 '{}' 内容无变化", path)
        } else {
            format!(
                "将修改远端文件 '{}'（+{} / -{} 行）",
                path, diff.added_lines, diff.removed_lines
            )
        };

        Some(Preview {
            summary,
            affected: Some(changed),
            detail: PreviewDetail::Diff {
                unified: diff.unified,
            },
        })
    }

    async fn execute(&self, ctx: &InvokeCtx, params: Value) -> Result<Output, CapError> {
        let remaining = ctx.remaining();
        if remaining.is_zero() {
            return Err(CapError::Timeout);
        }
        let target = ctx.target().ok_or_else(|| {
            CapError::InvalidParams("sftp.write 必须指定目标连接 (target)".into())
        })?;
        let parsed = parse_write_params(&params, self.config.max_write_bytes)
            .map_err(CapError::InvalidParams)?;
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

        let res = tokio::time::timeout(
            effective_timeout.saturating_add(Duration::from_millis(250)),
            self.backend.sftp_write(
                target,
                parsed.path.trim(),
                parsed.content.as_bytes(),
                Some(effective_timeout),
            ),
        )
        .await
        .map_err(|_| CapError::Timeout)?
        .map_err(CapError::from)?;

        let value = json!({
            "ok": true,
            "path": res.path,
            "bytes_written": res.bytes_written,
            "duration_ms": res.duration_ms,
        });
        Ok(Output {
            body: OutputBody::Json { value },
            rows_affected: Some(1),
        })
    }
}

fn validate_path(path: &str) -> Result<(), String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err("path 不能为空".into());
    }
    if trimmed.contains('\0') {
        return Err("path 不得包含空字节".into());
    }
    Ok(())
}

fn normalize_path_for_check(path: &str) -> String {
    let trimmed = path.trim().replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    let absolute = trimmed.starts_with('/');
    for seg in trimmed.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if !parts.is_empty() && parts.last() != Some(&"..") {
                    parts.pop();
                } else if !absolute {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    if absolute {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    }
}

fn assess_readonly_path(path: &str) -> RiskAssessment {
    let norm = normalize_path_for_check(path);
    let lower = norm.to_ascii_lowercase();
    let is_sensitive = lower == "/etc"
        || lower.starts_with("/etc/")
        || lower == "/root"
        || lower.starts_with("/root/")
        || lower.contains("/.ssh/")
        || lower.ends_with("/.ssh")
        || lower.ends_with(".key")
        || lower.ends_with(".pem")
        || lower.contains("id_rsa")
        || lower.contains("id_ed25519")
        || lower.ends_with(".env")
        || lower.contains("/.env");

    if is_sensitive {
        RiskAssessment::new(
            RiskLevel::L1,
            vec![RiskReason::new(
                RiskCode::SensitiveRead,
                format!("读取敏感路径：{norm}"),
            )],
            ParseOutcome::Parsed,
            None,
        )
    } else {
        RiskAssessment::new(RiskLevel::L0, vec![], ParseOutcome::Parsed, None)
    }
}

fn assess_write_path(path: &str) -> RiskAssessment {
    let norm = normalize_path_for_check(path);
    let lower = norm.to_ascii_lowercase();

    if lower.starts_with("/dev/") && lower != "/dev/null" {
        return RiskAssessment::new(
            RiskLevel::L4,
            vec![RiskReason::new(
                RiskCode::DiskDestroy,
                format!("禁止向设备路径写入：{norm}"),
            )],
            ParseOutcome::Parsed,
            None,
        );
    }

    const SYSTEM_PREFIXES: &[&str] = &[
        "/etc/", "/boot/", "/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/root/", "/sys/",
        "/proc/",
    ];
    let is_system_path = lower == "/"
        || SYSTEM_PREFIXES.iter().any(|p| lower.starts_with(p))
        || lower.contains("/.ssh/");

    if is_system_path {
        RiskAssessment::new(
            RiskLevel::L3,
            vec![RiskReason::new(
                RiskCode::FileWrite,
                format!("写入系统关键或凭据目录文件：{norm}"),
            )],
            ParseOutcome::Parsed,
            None,
        )
    } else {
        RiskAssessment::new(
            RiskLevel::L2,
            vec![RiskReason::new(
                RiskCode::FileWrite,
                format!("写入远端文件：{norm}"),
            )],
            ParseOutcome::Parsed,
            None,
        )
    }
}

fn is_not_found_sftp_error(detail: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    lower.contains("no such file")
        || lower.contains("not found")
        || lower.contains("nosuchfile")
        || detail.contains("不存在")
}
