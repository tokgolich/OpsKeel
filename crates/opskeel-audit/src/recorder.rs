//! 受控终端 `asciicast` v2 录像器（ADR-002 §2.2）。
//!
//! # 安全边界与硬约束
//! - **默认仅录 stdout**：[`StdinRecordingPolicy::Disabled`] 为默认策略，开启 stdin 录制必须
//!   显式构造 [`StdinRiskAcknowledgement::acknowledge_plaintext_keystroke_risk`]；
//! - **诚实边界**：默认只录输出仅可防止终端不回显的密码输入（如 SSH/sudo 密码提示）被直接记录，
//!   命令行中会被回显的 `export TOKEN=...`、`mysql -p...` 或 `cat .env` 仍会进入输出流；
//! - **独占权限安全创建**：使用 `create_new(true)` 防覆盖与防符号链接劫持，Unix 下强制 `0o600`
//!   权限，Windows 下采用独占共享模式 `share_mode(0)` 防止并发读写篡改；
//! - **跨分块滑动窗口脱敏**：接收调用方注入的 [`RedactFn`]（如 `opskeel-redact::redact_payload`），
//!   对每个流方向独立维护重叠尾缓冲，避免敏感 Token/密钥跨两个 TCP 分片漏脱敏，同时设硬内存上限防 OOM；
//! - **写入故障硬阻断**：任意一次写盘、刷盘或同步失败立即释放写入句柄、置为冻结态并返回
//!   [`RecorderError::WriteFailed`]，后续全部写入/关闭请求一律拒绝，上层据此立即冻结终止 PTY 会话，
//!   绝不静默转入无录像运行。

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::chain::to_hex;

/// 默认跨分块滑动窗口保留字节数（512 字节，足以覆盖绝大多数 API Key / JWT / 凭据分片）。
pub const DEFAULT_OVERLAP_BYTES: usize = 512;

/// 单个流方向待脱敏缓冲的默认硬上限（16 KiB，防止异常无界流导致内存膨胀）。
pub const DEFAULT_MAX_BUFFER_BYTES: usize = 16 * 1024;

/// 可注入的文本脱敏回调类型（保持 `opskeel-audit` 内部依赖仅 `opskeel-core`）。
pub type RedactFn = Arc<dyn Fn(&str) -> String + Send + Sync>;

/// 开启终端输入（stdin）录制的显式风险确认标记。
///
/// 按 ADR-002 §2.2，原始按键输入录制默认关闭；仅当上层已向用户展示 [`Self::RISK_WARNING`]
/// 并获得显式同意后，方可通过 [`Self::acknowledge_plaintext_keystroke_risk`] 构造。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StdinRiskAcknowledgement {
    warning_acknowledged: bool,
}

impl StdinRiskAcknowledgement {
    /// 须在开启 stdin 录制前向用户展示的风险警告文案。
    pub const RISK_WARNING: &'static str = "开启终端按键输入（stdin）录制会记录包括不回显密码提示在内的原始按键流；\
         流式脱敏无法保证 100% 剔除全部隐性敏感内容，请仅在确有必要时显式开启。";

    /// 关于默认只录 stdout 的诚实安全边界说明（ADR-002 §2.2）。
    pub const STDOUT_ONLY_BOUNDARY_NOTE: &'static str = "默认仅录制终端输出（stdout）仅可防止不回显密码提示（如 SSH/sudo 密码）被直接记录；\
         命令行中会被回显的 export TOKEN=...、mysql -p... 或 cat .env 仍会进入输出流，请避免在终端打印明文凭据。";

    /// 确认已向用户展示风险警告并获显式同意。
    pub fn acknowledge_plaintext_keystroke_risk() -> Self {
        Self {
            warning_acknowledged: true,
        }
    }

    /// 是否已完成显式风险确认。
    pub fn is_acknowledged(&self) -> bool {
        self.warning_acknowledged
    }
}

/// 终端输入（stdin）录制策略（默认关闭）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum StdinRecordingPolicy {
    /// 默认仅录制 stdout，不录制任何 stdin 字节。
    #[default]
    Disabled,
    /// 显式开启 stdin 录制（必须携带 [`StdinRiskAcknowledgement`]）。
    EnabledWithRiskAck(StdinRiskAcknowledgement),
}

impl StdinRecordingPolicy {
    /// 是否允许录制 stdin。
    pub fn is_enabled(&self) -> bool {
        matches!(
            self,
            StdinRecordingPolicy::EnabledWithRiskAck(ack) if ack.is_acknowledged()
        )
    }
}

/// [`AsciicastRecorder`] 构造配置。
#[derive(Clone)]
pub struct RecorderConfig {
    /// 录像文件输出路径（必须包含文件名且目标文件尚不存在）。
    pub path: PathBuf,
    /// 终端列数（必须 `> 0`，默认 80）。
    pub width: u16,
    /// 终端行数（必须 `> 0`，默认 24）。
    pub height: u16,
    /// 可选录像标题（不含明文凭据）。
    pub title: Option<String>,
    /// 可选非敏感环境变量元数据（如 `TERM`、`SHELL`；严禁填入任何密钥/Token）。
    pub env: BTreeMap<String, String>,
    /// 录像头记录的开始时间（默认当前 UTC 时间）。
    pub timestamp: Option<OffsetDateTime>,
    /// stdin 录制策略（默认 [`StdinRecordingPolicy::Disabled`]）。
    pub stdin_policy: StdinRecordingPolicy,
    /// 跨分块滑动窗口脱敏回调（默认透传；生产使用应注入 `opskeel-redact` 脱敏函数）。
    pub redactor: RedactFn,
    /// 跨分块重叠尾缓冲大小（字节，默认 [`DEFAULT_OVERLAP_BYTES`]）。
    pub overlap_bytes: usize,
    /// 单个流方向待脱敏缓冲硬上限（字节，默认 [`DEFAULT_MAX_BUFFER_BYTES`]）。
    pub max_buffer_bytes: usize,
}

impl fmt::Debug for RecorderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecorderConfig")
            .field("path", &self.path)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("title", &self.title)
            .field("env", &self.env)
            .field("timestamp", &self.timestamp)
            .field("stdin_policy", &self.stdin_policy)
            .field("redactor", &"<redact_fn>")
            .field("overlap_bytes", &self.overlap_bytes)
            .field("max_buffer_bytes", &self.max_buffer_bytes)
            .finish()
    }
}

impl RecorderConfig {
    /// 以默认安全选项构造配置（`80x24`、仅录 stdout、512 字节滑窗、16 KiB 缓冲上限）。
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            width: 80,
            height: 24,
            title: None,
            env: BTreeMap::new(),
            timestamp: None,
            stdin_policy: StdinRecordingPolicy::Disabled,
            redactor: Arc::new(|input| input.to_owned()),
            overlap_bytes: DEFAULT_OVERLAP_BYTES,
            max_buffer_bytes: DEFAULT_MAX_BUFFER_BYTES,
        }
    }

    /// 设置终端初始宽高。
    pub fn with_size(mut self, width: u16, height: u16) -> Self {
        self.width = width;
        self.height = height;
        self
    }

    /// 设置录像标题。
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// 附加一条非敏感环境变量元数据（如 `"TERM"` → `"xterm-256color"`）。
    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    /// 指定录像头时间戳。
    pub fn with_timestamp(mut self, timestamp: OffsetDateTime) -> Self {
        self.timestamp = Some(timestamp);
        self
    }

    /// 配置 stdin 录制策略。
    pub fn with_stdin_policy(mut self, policy: StdinRecordingPolicy) -> Self {
        self.stdin_policy = policy;
        self
    }

    /// 注入脱敏回调。
    pub fn with_redactor(mut self, redactor: RedactFn) -> Self {
        self.redactor = redactor;
        self
    }

    /// 配置跨分块重叠尾缓冲字节数（同时确保 `max_buffer_bytes` 不小于其 4 倍）。
    pub fn with_overlap_bytes(mut self, overlap_bytes: usize) -> Self {
        self.overlap_bytes = overlap_bytes;
        if overlap_bytes > 0 {
            let min_max = overlap_bytes.saturating_mul(4);
            if self.max_buffer_bytes < min_max {
                self.max_buffer_bytes = min_max;
            }
        }
        self
    }

    /// 配置单流方向待脱敏缓冲硬上限（字节）。
    pub fn with_max_buffer_bytes(mut self, max_buffer_bytes: usize) -> Self {
        self.max_buffer_bytes = max_buffer_bytes;
        self
    }

    /// 本配置是否开启了 stdin 录制。
    pub fn record_stdin(&self) -> bool {
        self.stdin_policy.is_enabled()
    }

    fn validate(&self) -> Result<(), RecorderError> {
        if self.path.file_name().is_none() {
            return Err(RecorderError::InvalidConfig(
                "录像路径必须包含有效文件名".into(),
            ));
        }
        if self.width == 0 || self.height == 0 {
            return Err(RecorderError::InvalidConfig(format!(
                "终端宽高必须大于 0（当前 {}x{}）",
                self.width, self.height
            )));
        }
        if self.overlap_bytes > 0 && self.max_buffer_bytes < self.overlap_bytes {
            return Err(RecorderError::InvalidConfig(format!(
                "max_buffer_bytes ({}) 不能小于 overlap_bytes ({})",
                self.max_buffer_bytes, self.overlap_bytes
            )));
        }
        Ok(())
    }
}

/// 录像完成关闭后的摘要信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingSummary {
    /// 录像文件完整路径。
    pub recording_path: PathBuf,
    /// 完整录像文件的 64 位小写十六进制 SHA-256。
    pub sha256_hex: String,
    /// 录制总时长（毫秒）。
    pub duration_ms: u64,
    /// 落盘总字节数（含 header 与所有事件帧）。
    pub bytes_written: u64,
    /// 本次录像是否开启了 stdin 录制。
    pub record_stdin: bool,
}

impl RecordingSummary {
    /// 拆解为 `(recording_path, sha256_hex, duration_ms, bytes_written)` 四元组。
    pub fn into_tuple(self) -> (PathBuf, String, u64, u64) {
        (
            self.recording_path,
            self.sha256_hex,
            self.duration_ms,
            self.bytes_written,
        )
    }
}

/// 终端录像器错误类型。
#[derive(Debug)]
#[non_exhaustive]
pub enum RecorderError {
    /// 配置参数不合法。
    InvalidConfig(String),
    /// 创建录像文件或设置安全权限失败（上层须拒绝建立 PTY 会话）。
    CreateFailed {
        /// 目标录像路径。
        path: PathBuf,
        /// 底层 IO 错误。
        source: io::Error,
    },
    /// 写盘、刷盘或同步失败；录像器已立即置为冻结态并拒绝一切后续写入。
    WriteFailed {
        /// 目标录像路径。
        path: PathBuf,
        /// 录像器当前是否处于冻结态（写入故障后恒为 `true`）。
        frozen: bool,
        /// 故障说明。
        detail: String,
        /// 首次触发故障的底层 IO 错误（冻结后再次尝试写入时为 `None`）。
        source: Option<io::Error>,
    },
    /// 录像器已正常关闭，不能继续写入或重复关闭。
    AlreadyClosed {
        /// 目标录像路径。
        path: PathBuf,
    },
}

impl fmt::Display for RecorderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecorderError::InvalidConfig(msg) => write!(f, "录像器配置不合法：{msg}"),
            RecorderError::CreateFailed { path, source } => {
                write!(f, "创建录像文件 {} 失败：{source}", path.display())
            }
            RecorderError::WriteFailed {
                path,
                frozen,
                detail,
                ..
            } => write!(
                f,
                "录像文件 {} 写入失败（frozen={frozen}）：{detail}",
                path.display()
            ),
            RecorderError::AlreadyClosed { path } => {
                write!(f, "录像文件 {} 已关闭，拒绝继续写入", path.display())
            }
        }
    }
}

impl std::error::Error for RecorderError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            RecorderError::CreateFailed { source, .. } => Some(source),
            RecorderError::WriteFailed { source, .. } => source
                .as_ref()
                .map(|e| e as &(dyn std::error::Error + 'static)),
            RecorderError::InvalidConfig(_) | RecorderError::AlreadyClosed { .. } => None,
        }
    }
}

/// `asciicast` v2 规范首行 Header 结构。
#[derive(Serialize)]
struct AsciicastHeader<'a> {
    version: u8,
    width: u16,
    height: u16,
    timestamp: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<&'a str>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    env: &'a BTreeMap<String, String>,
}

trait RecorderSink: Write + Send {
    fn sync_on_finish(&mut self) -> io::Result<()>;
}

struct FileSink(File);

impl Write for FileSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl RecorderSink for FileSink {
    fn sync_on_finish(&mut self) -> io::Result<()> {
        self.0.flush()?;
        self.0.sync_all()
    }
}

struct GenericSink<W>(W);

impl<W: Write + Send> Write for GenericSink<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl<W: Write + Send> RecorderSink for GenericSink<W> {
    fn sync_on_finish(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RecorderState {
    Active,
    Frozen { reason: String },
    Closed,
}

/// 单个流方向（stdout 或 stdin）的跨分块 UTF-8 拼包 + 滑动窗口脱敏缓冲。
#[derive(Debug, Default)]
struct StreamBuffer {
    utf8_tail: Vec<u8>,
    pending: String,
    first_chunk_ts: Option<f64>,
}

impl StreamBuffer {
    fn push_bytes(&mut self, bytes: &[u8], ts: f64) {
        if bytes.is_empty() {
            return;
        }
        if self.utf8_tail.is_empty()
            && let Ok(text) = std::str::from_utf8(bytes)
        {
            self.push_str(text, ts);
            return;
        }
        self.utf8_tail.extend_from_slice(bytes);
        let mut cursor = 0usize;
        while cursor < self.utf8_tail.len() {
            match std::str::from_utf8(&self.utf8_tail[cursor..]) {
                Ok(valid) => {
                    push_pending(&mut self.pending, &mut self.first_chunk_ts, valid, ts);
                    cursor = self.utf8_tail.len();
                    break;
                }
                Err(err) => {
                    let valid_len = err.valid_up_to();
                    if valid_len > 0 {
                        if let Ok(valid) =
                            std::str::from_utf8(&self.utf8_tail[cursor..cursor + valid_len])
                        {
                            push_pending(&mut self.pending, &mut self.first_chunk_ts, valid, ts);
                        }
                        cursor += valid_len;
                    }
                    match err.error_len() {
                        Some(invalid_len) => {
                            push_pending(
                                &mut self.pending,
                                &mut self.first_chunk_ts,
                                "\u{FFFD}",
                                ts,
                            );
                            cursor += invalid_len;
                        }
                        None => {
                            // 尾部为不完整的多字节 UTF-8 序列，等待下一个 chunk 拼齐。
                            break;
                        }
                    }
                }
            }
        }
        self.utf8_tail.drain(..cursor);
    }

    fn push_str(&mut self, text: &str, ts: f64) {
        push_pending(&mut self.pending, &mut self.first_chunk_ts, text, ts);
    }

    fn flush_incomplete_utf8(&mut self, ts: f64) {
        if !self.utf8_tail.is_empty() {
            let lossy = String::from_utf8_lossy(&self.utf8_tail).into_owned();
            self.utf8_tail.clear();
            self.push_str(&lossy, ts);
        }
    }

    /// 尝试从待脱敏缓冲中提取可以安全落盘的已脱敏前缀，并保留末尾至少 `overlap_bytes` 的窗口。
    ///
    /// 算法核心：
    /// 1. 若 `overlap_bytes == 0`，直接对当前 `pending` 脱敏并全部排出；
    /// 2. 若 `pending.len() <= overlap_bytes`，暂留内存中等待后续 chunk；
    /// 3. 否则以 `safe_limit = floor_utf8_boundary(pending, len - overlap_bytes)` 为候选切分点，
    ///    验证 `redactor(left) + redactor(right) == redactor(pending)`：
    ///    - 相等说明切分点未击中任何跨边界敏感串，立即落盘 `redactor(left)`，并原样保留
    ///      未替换的 `right`（防止半截敏感串提前被替换为占位符导致后半截漏脱敏）；
    ///    - 若切分点恰好落在敏感串中，尝试向左回退到最近的空白/换行边界再次验证；
    ///    - 若仍处于超长敏感块内部且未达 `max_buffer_bytes`，暂缓落盘等待敏感块结束；
    ///    - 若已达 `max_buffer_bytes` 硬上限，基于完整 `redactor(pending)` 强行排出安全前缀以防 OOM。
    fn drain_ready(
        &mut self,
        redactor: &RedactFn,
        overlap_bytes: usize,
        max_buffer_bytes: usize,
        now_ts: f64,
    ) -> Option<(f64, String)> {
        if self.pending.is_empty() {
            return None;
        }
        if overlap_bytes == 0 {
            let ts = self.first_chunk_ts.take().unwrap_or(now_ts);
            let raw = std::mem::take(&mut self.pending);
            let redacted = (redactor)(&raw);
            return (!redacted.is_empty()).then_some((ts, redacted));
        }
        if self.pending.len() <= overlap_bytes {
            return None;
        }

        let mut safe_limit = floor_utf8_boundary(&self.pending, self.pending.len() - overlap_bytes);
        if self.pending.len() < max_buffer_bytes
            && let Some(pem_start) = unclosed_pem_start(&self.pending)
        {
            safe_limit = safe_limit.min(pem_start);
        }
        if safe_limit == 0 {
            return None;
        }

        let full_redacted = (redactor)(&self.pending);

        // 先试 safe_limit，再最多回退探测两个空白/换行边界，避免切在敏感串中间。
        let mut candidates = [0usize; 3];
        let mut candidate_count = 0usize;
        candidates[candidate_count] = safe_limit;
        candidate_count += 1;

        let mut search_end = safe_limit;
        while candidate_count < candidates.len() && search_end > 0 {
            match find_prev_delimiter_end(&self.pending[..search_end]) {
                Some(pos) if pos > 0 && pos < search_end => {
                    candidates[candidate_count] = pos;
                    candidate_count += 1;
                    search_end = pos.saturating_sub(1);
                }
                _ => break,
            }
        }

        for &cut in &candidates[..candidate_count] {
            let (left, right) = self.pending.split_at(cut);
            let left_redacted = (redactor)(left);
            let right_redacted = (redactor)(right);
            if left_redacted.len() + right_redacted.len() == full_redacted.len()
                && full_redacted.starts_with(&left_redacted)
                && full_redacted.ends_with(&right_redacted)
            {
                let ts = self.first_chunk_ts.replace(now_ts).unwrap_or(now_ts);
                let remaining = right.to_owned();
                self.pending = remaining;
                return (!left_redacted.is_empty()).then_some((ts, left_redacted));
            }
        }

        // 未触达内存上限时，继续等待敏感串完整到达。
        if self.pending.len() < max_buffer_bytes {
            return None;
        }

        // 达到硬内存上限：基于 full_redacted 强制排出前缀，防 OOM 同时不泄露已识别的敏感串。
        let ts = self.first_chunk_ts.replace(now_ts).unwrap_or(now_ts);
        if full_redacted.len() <= overlap_bytes {
            self.pending = full_redacted;
            return None;
        }
        let emit_end = floor_utf8_boundary(&full_redacted, full_redacted.len() - overlap_bytes);
        if emit_end == 0 {
            self.pending = full_redacted;
            return None;
        }
        let emit = full_redacted[..emit_end].to_owned();
        self.pending = full_redacted[emit_end..].to_owned();
        (!emit.is_empty()).then_some((ts, emit))
    }

    /// 刷出全部剩余缓冲（用于关闭录像时收尾）。
    fn drain_all(&mut self, redactor: &RedactFn, now_ts: f64) -> Option<(f64, String)> {
        self.flush_incomplete_utf8(now_ts);
        if self.pending.is_empty() {
            return None;
        }
        let ts = self.first_chunk_ts.take().unwrap_or(now_ts);
        let raw = std::mem::take(&mut self.pending);
        let redacted = (redactor)(&raw);
        (!redacted.is_empty()).then_some((ts, redacted))
    }
}

/// 符合 `asciicast` v2 格式的受控终端录像器。
pub struct AsciicastRecorder {
    path: PathBuf,
    sink: Option<Box<dyn RecorderSink>>,
    hasher: Sha256,
    bytes_written: u64,
    started_at: Instant,
    last_event_ts: f64,
    record_stdin: bool,
    redactor: RedactFn,
    overlap_bytes: usize,
    max_buffer_bytes: usize,
    stdout_buf: StreamBuffer,
    stdin_buf: StreamBuffer,
    state: RecorderState,
}

impl fmt::Debug for AsciicastRecorder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsciicastRecorder")
            .field("path", &self.path)
            .field("bytes_written", &self.bytes_written)
            .field("record_stdin", &self.record_stdin)
            .field("overlap_bytes", &self.overlap_bytes)
            .field("max_buffer_bytes", &self.max_buffer_bytes)
            .field("state", &self.state)
            .finish()
    }
}

impl AsciicastRecorder {
    /// 安全创建新录像文件（Unix `0o600` / Windows 独占创建）并立即写入合法 `asciicast` v2 header。
    ///
    /// 若文件创建、权限设置或首行 header 写入失败，立即清理残缺文件并返回错误，
    /// 调用方据此直接拒绝建立 PTY 会话。
    pub fn create(config: RecorderConfig) -> Result<Self, RecorderError> {
        config.validate()?;
        let file = create_secure_recording_file(&config.path)?;
        let path = config.path.clone();
        match Self::init_with_sink(config, Box::new(FileSink(file))) {
            Ok(recorder) => Ok(recorder),
            Err(err) => {
                let _ = fs::remove_file(&path);
                Err(err)
            }
        }
    }

    /// 使用自定义底层 [`Write`] 构造录像器（供测试注入写失败/刷盘失败等故障场景）。
    pub fn with_writer<W>(config: RecorderConfig, writer: W) -> Result<Self, RecorderError>
    where
        W: Write + Send + 'static,
    {
        config.validate()?;
        Self::init_with_sink(config, Box::new(GenericSink(writer)))
    }

    fn init_with_sink(
        config: RecorderConfig,
        sink: Box<dyn RecorderSink>,
    ) -> Result<Self, RecorderError> {
        let timestamp = config
            .timestamp
            .unwrap_or_else(OffsetDateTime::now_utc)
            .unix_timestamp();
        let header = AsciicastHeader {
            version: 2,
            width: config.width,
            height: config.height,
            timestamp,
            title: config.title.as_deref(),
            env: &config.env,
        };
        let mut header_line = serde_json::to_string(&header)
            .map_err(|e| RecorderError::InvalidConfig(format!("header 序列化失败：{e}")))?;
        header_line.push('\n');

        let mut recorder = Self {
            path: config.path,
            sink: Some(sink),
            hasher: Sha256::new(),
            bytes_written: 0,
            started_at: Instant::now(),
            last_event_ts: 0.0,
            record_stdin: config.stdin_policy.is_enabled(),
            redactor: config.redactor,
            overlap_bytes: config.overlap_bytes,
            max_buffer_bytes: config.max_buffer_bytes,
            stdout_buf: StreamBuffer::default(),
            stdin_buf: StreamBuffer::default(),
            state: RecorderState::Active,
        };
        recorder.write_line(header_line.as_bytes())?;
        Ok(recorder)
    }

    /// 录像文件路径。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 是否开启了 stdin 录制。
    pub fn record_stdin_enabled(&self) -> bool {
        self.record_stdin
    }

    /// 当前是否已因写入故障进入冻结态。
    pub fn is_frozen(&self) -> bool {
        matches!(self.state, RecorderState::Frozen { .. })
    }

    /// 当前是否已正常关闭。
    pub fn is_closed(&self) -> bool {
        matches!(self.state, RecorderState::Closed)
    }

    /// 截至目前已安全落盘的字节数。
    pub fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    /// 记录一段终端标准输出（stdout）UTF-8 文本，经跨分块滑动窗口脱敏后按 `asciicast` v2 帧写入。
    pub fn record_stdout(&mut self, data: &str) -> Result<(), RecorderError> {
        self.ensure_active()?;
        if data.is_empty() {
            return Ok(());
        }
        let now_ts = self.elapsed_secs();
        self.stdout_buf.push_str(data, now_ts);
        if let Some((ts, redacted)) = self.stdout_buf.drain_ready(
            &self.redactor,
            self.overlap_bytes,
            self.max_buffer_bytes,
            now_ts,
        ) {
            self.write_event_frame(ts, "o", &redacted)?;
        }
        Ok(())
    }

    /// 记录一段终端标准输出（stdout）原始字节，自动拼接跨分片多字节 UTF-8 字符后走滑动窗口脱敏。
    pub fn record_stdout_bytes(&mut self, data: &[u8]) -> Result<(), RecorderError> {
        self.ensure_active()?;
        if data.is_empty() {
            return Ok(());
        }
        let now_ts = self.elapsed_secs();
        self.stdout_buf.push_bytes(data, now_ts);
        if let Some((ts, redacted)) = self.stdout_buf.drain_ready(
            &self.redactor,
            self.overlap_bytes,
            self.max_buffer_bytes,
            now_ts,
        ) {
            self.write_event_frame(ts, "o", &redacted)?;
        }
        Ok(())
    }

    /// 记录一段终端标准输入（stdin）UTF-8 文本。
    ///
    /// - 若录像器已冻结或已关闭，**始终返回错误**（绝不掩盖冻结故障）；
    /// - 若处于正常状态且未开启 stdin 录制（默认），直接忽略并返回 `Ok(())`。
    pub fn record_stdin(&mut self, data: &str) -> Result<(), RecorderError> {
        self.ensure_active()?;
        if !self.record_stdin || data.is_empty() {
            return Ok(());
        }
        let now_ts = self.elapsed_secs();
        self.stdin_buf.push_str(data, now_ts);
        if let Some((ts, redacted)) = self.stdin_buf.drain_ready(
            &self.redactor,
            self.overlap_bytes,
            self.max_buffer_bytes,
            now_ts,
        ) {
            self.write_event_frame(ts, "i", &redacted)?;
        }
        Ok(())
    }

    /// 记录一段终端标准输入（stdin）原始字节（默认忽略，开启 stdin 时走跨分块脱敏）。
    pub fn record_stdin_bytes(&mut self, data: &[u8]) -> Result<(), RecorderError> {
        self.ensure_active()?;
        if !self.record_stdin || data.is_empty() {
            return Ok(());
        }
        let now_ts = self.elapsed_secs();
        self.stdin_buf.push_bytes(data, now_ts);
        if let Some((ts, redacted)) = self.stdin_buf.drain_ready(
            &self.redactor,
            self.overlap_bytes,
            self.max_buffer_bytes,
            now_ts,
        ) {
            self.write_event_frame(ts, "i", &redacted)?;
        }
        Ok(())
    }

    /// 主动刷盘当前底层写入句柄（不破坏滑动窗口尾缓冲，用于运行中健康探测）。
    pub fn flush(&mut self) -> Result<(), RecorderError> {
        self.ensure_active()?;
        let Some(sink) = self.sink.as_mut() else {
            return Err(self.freeze_with_message("底层录像句柄不可用".into(), None));
        };
        if let Err(err) = sink.flush() {
            return Err(self.freeze_with_io(err));
        }
        Ok(())
    }

    /// 刷出全部滑动窗口残余缓冲、同步落盘并关闭录像器，返回路径、SHA-256、总时长与总字节数。
    ///
    /// 若刷出或 `sync_all` 任一步失败，立即置为冻结态并返回 [`RecorderError::WriteFailed`]。
    pub fn finish(&mut self) -> Result<RecordingSummary, RecorderError> {
        self.ensure_active()?;
        let now_ts = self.elapsed_secs();

        let pending_stdout = self.stdout_buf.drain_all(&self.redactor, now_ts);
        let pending_stdin = if self.record_stdin {
            self.stdin_buf.drain_all(&self.redactor, now_ts)
        } else {
            None
        };

        // 按首次到达时间先后顺序落盘残余缓冲，保持时间轴有序。
        match (pending_stdout, pending_stdin) {
            (Some((o_ts, o_data)), Some((i_ts, i_data))) => {
                if i_ts < o_ts {
                    self.write_event_frame(i_ts, "i", &i_data)?;
                    self.write_event_frame(o_ts, "o", &o_data)?;
                } else {
                    self.write_event_frame(o_ts, "o", &o_data)?;
                    self.write_event_frame(i_ts, "i", &i_data)?;
                }
            }
            (Some((o_ts, o_data)), None) => {
                self.write_event_frame(o_ts, "o", &o_data)?;
            }
            (None, Some((i_ts, i_data))) => {
                self.write_event_frame(i_ts, "i", &i_data)?;
            }
            (None, None) => {}
        }

        if let Some(sink) = self.sink.as_mut()
            && let Err(err) = sink.sync_on_finish()
        {
            return Err(self.freeze_with_io(err));
        }

        self.sink = None;
        self.state = RecorderState::Closed;

        let duration_ms = u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let sha256_hex = to_hex(&self.hasher.clone().finalize());
        Ok(RecordingSummary {
            recording_path: self.path.clone(),
            sha256_hex,
            duration_ms,
            bytes_written: self.bytes_written,
            record_stdin: self.record_stdin,
        })
    }

    fn ensure_active(&self) -> Result<(), RecorderError> {
        match &self.state {
            RecorderState::Active => Ok(()),
            RecorderState::Frozen { reason } => Err(RecorderError::WriteFailed {
                path: self.path.clone(),
                frozen: true,
                detail: format!("录像器已因写入故障冻结，拒绝继续写入：{reason}"),
                source: None,
            }),
            RecorderState::Closed => Err(RecorderError::AlreadyClosed {
                path: self.path.clone(),
            }),
        }
    }

    fn elapsed_secs(&self) -> f64 {
        let raw = self.started_at.elapsed().as_secs_f64();
        let rounded = (raw * 1_000_000.0).round() / 1_000_000.0;
        if rounded.is_finite() && rounded >= 0.0 {
            rounded
        } else {
            0.0
        }
    }

    fn write_event_frame(
        &mut self,
        ts: f64,
        kind: &'static str,
        data: &str,
    ) -> Result<(), RecorderError> {
        let monotonic_ts = if ts >= self.last_event_ts {
            ts
        } else {
            self.last_event_ts
        };
        let mut line = serde_json::to_string(&(monotonic_ts, kind, data))
            .map_err(|e| RecorderError::InvalidConfig(format!("事件帧序列化失败：{e}")))?;
        line.push('\n');
        self.write_line(line.as_bytes())?;
        self.last_event_ts = monotonic_ts;
        Ok(())
    }

    fn write_line(&mut self, bytes: &[u8]) -> Result<(), RecorderError> {
        self.ensure_active()?;
        let Some(sink) = self.sink.as_mut() else {
            return Err(self.freeze_with_message("底层录像句柄不可用".into(), None));
        };
        if let Err(err) = sink.write_all(bytes).and_then(|()| sink.flush()) {
            return Err(self.freeze_with_io(err));
        }
        self.hasher.update(bytes);
        self.bytes_written = self.bytes_written.saturating_add(bytes.len() as u64);
        Ok(())
    }

    fn freeze_with_io(&mut self, err: io::Error) -> RecorderError {
        let reason = err.to_string();
        self.freeze_with_message(reason, Some(err))
    }

    fn freeze_with_message(&mut self, reason: String, source: Option<io::Error>) -> RecorderError {
        self.sink = None;
        self.state = RecorderState::Frozen {
            reason: reason.clone(),
        };
        RecorderError::WriteFailed {
            path: self.path.clone(),
            frozen: true,
            detail: reason,
            source,
        }
    }
}

fn create_secure_recording_file(path: &Path) -> Result<File, RecorderError> {
    let create_err = |source: io::Error| RecorderError::CreateFailed {
        path: path.to_path_buf(),
        source,
    };

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        fs::create_dir_all(parent).map_err(create_err)?;
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);

    #[cfg(unix)]
    {
        opts.mode(0o600);
    }

    #[cfg(windows)]
    {
        // 录制期间独占文件，防止其他进程并发读取或篡改未关闭的录像。
        opts.share_mode(0);
    }

    let file = opts.open(path).map_err(create_err)?;

    #[cfg(unix)]
    {
        if let Err(err) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(create_err(err));
        }
    }

    Ok(file)
}

fn push_pending(pending: &mut String, first_chunk_ts: &mut Option<f64>, text: &str, ts: f64) {
    if text.is_empty() {
        return;
    }
    if pending.is_empty() {
        *first_chunk_ts = Some(ts);
    }
    pending.push_str(text);
}

fn floor_utf8_boundary(s: &str, mut index: usize) -> usize {
    if index >= s.len() {
        return s.len();
    }
    while index > 0 && !s.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn find_prev_delimiter_end(prefix: &str) -> Option<usize> {
    let bytes = prefix.as_bytes();
    for i in (0..bytes.len()).rev() {
        if matches!(bytes[i], b'\n' | b'\r' | b' ' | b'\t') {
            return Some(i + 1);
        }
    }
    None
}

/// 若文本末尾存在尚未闭合的 PEM 块（含 `-----BEGIN ` 且其后尚未出现完整的 `-----END ...-----`），
/// 返回该 `-----BEGIN ` 起始字节偏移，避免 2–4 KB 多行私钥超过普通滑窗后被提前切碎。
fn unclosed_pem_start(text: &str) -> Option<usize> {
    const BEGIN_MARKER: &str = "-----BEGIN ";
    const END_MARKER: &str = "-----END ";
    let start = text.rfind(BEGIN_MARKER)?;
    let after = &text[start + BEGIN_MARKER.len()..];
    match after.find(END_MARKER) {
        None => Some(start),
        Some(end_rel) => {
            let after_end = &after[end_rel + END_MARKER.len()..];
            if after_end.contains("-----") {
                None
            } else {
                Some(start)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_disables_stdin_recording() {
        let cfg = RecorderConfig::new("/tmp/example.cast");
        assert!(!cfg.record_stdin());
        assert_eq!(cfg.stdin_policy, StdinRecordingPolicy::Disabled);
        assert_eq!(cfg.width, 80);
        assert_eq!(cfg.height, 24);
        assert_eq!(cfg.overlap_bytes, DEFAULT_OVERLAP_BYTES);
    }

    #[test]
    fn floor_utf8_boundary_never_splits_multibyte_chars() {
        let s = "ab中文cd";
        assert_eq!(floor_utf8_boundary(s, 0), 0);
        assert_eq!(floor_utf8_boundary(s, 2), 2);
        assert_eq!(floor_utf8_boundary(s, 3), 2);
        assert_eq!(floor_utf8_boundary(s, 4), 2);
        assert_eq!(floor_utf8_boundary(s, 5), 5);
        assert_eq!(floor_utf8_boundary(s, 100), s.len());
    }

    #[test]
    fn zero_dimensions_are_rejected() {
        let cfg = RecorderConfig::new("/tmp/bad.cast").with_size(0, 24);
        assert!(matches!(
            cfg.validate(),
            Err(RecorderError::InvalidConfig(_))
        ));
        let cfg = RecorderConfig::new("/tmp/bad.cast").with_size(80, 0);
        assert!(matches!(
            cfg.validate(),
            Err(RecorderError::InvalidConfig(_))
        ));
    }
}
