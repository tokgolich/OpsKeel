//! 内置 Agent 的 BYOK 模型提供方存储（凭据隔离）与运行任务注册表。
//!
//! 安全红线：
//! - 模型 API Key 绝不写入明文 JSON 配置文件，生产走操作系统钥匙串（`keyring`），
//!   内存调试/测试（`OPSKEEL_MEMORY_SECRETS=1` 或 `open_in_memory`）走进程内安全内存存储；
//! - 向前端返回的视图 DTO 永远只暴露 `has_api_key: bool` 与不可逆脱敏提示（如 `sk-•••1234`），
//!   绝不回显明文 API Key；
//! - `keyring::Error` 映射时主动丢弃可能携带敏感字节的底层变体载荷。

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use opskeel_agent::{
    AgentCancelHandle, AgentEvent, AgentRunReport, ApiKey, DEFAULT_ANTHROPIC_VERSION,
    DEFAULT_MAX_RETRIES, DEFAULT_MAX_TOKENS, DEFAULT_REQUEST_TIMEOUT, MAX_PROVIDER_RETRIES,
    MAX_RESPONSE_BODY_BYTES, ProviderConfig, ProviderProtocol, StopReason, TokenUsage,
};
use opskeel_core::Uuid;
use opskeel_dispatch::{OffsetDateTime, SecretString, format_ts};
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;

use crate::dto::{
    AgentRunDetailDto, AgentRunStatusDto, AgentRunSummaryDto, ModelProviderViewDto,
    SaveModelProviderInput,
};
use crate::error::AppError;

/// 系统钥匙串中保存 BYOK API Key 的服务名称。
const BYOK_KEYRING_SERVICE: &str = "dev.opskeel.byok";

/// 进程内保留的已完成 Agent 运行记录上限。
const MAX_AGENT_RUN_HISTORY: usize = 64;

/// 单次运行内存中缓存的实时事件上限。
const MAX_EVENTS_PER_RUN: usize = 512;

/// BYOK API Key 安全凭据存储抽象（绝不向前端回显）。
pub(crate) trait ByokSecretStore: Send + Sync {
    fn set_secret(&self, provider_id: &str, secret: &SecretString) -> Result<(), AppError>;
    fn get_secret(&self, provider_id: &str) -> Result<Option<SecretString>, AppError>;
    fn delete_secret(&self, provider_id: &str) -> Result<bool, AppError>;
}

/// 基于操作系统钥匙串的 BYOK 凭据存储（macOS Keychain / Windows Credential Manager / Linux Secret Service）。
pub(crate) struct KeyringByokSecretStore {
    service: String,
}

impl Default for KeyringByokSecretStore {
    fn default() -> Self {
        Self {
            service: BYOK_KEYRING_SERVICE.to_owned(),
        }
    }
}

impl KeyringByokSecretStore {
    fn entry(&self, provider_id: &str) -> Result<keyring::Entry, AppError> {
        let account = format!("provider:{provider_id}");
        keyring::Entry::new(&self.service, &account).map_err(|err| map_keyring_err("open", err))
    }
}

impl ByokSecretStore for KeyringByokSecretStore {
    fn set_secret(&self, provider_id: &str, secret: &SecretString) -> Result<(), AppError> {
        let entry = self.entry(provider_id)?;
        entry
            .set_password(secret.expose_secret())
            .map_err(|err| map_keyring_err("set", err))
    }

    fn get_secret(&self, provider_id: &str) -> Result<Option<SecretString>, AppError> {
        let entry = self.entry(provider_id)?;
        match entry.get_password() {
            Ok(raw) => Ok(Some(SecretString::new(raw))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(map_keyring_err("get", err)),
        }
    }

    fn delete_secret(&self, provider_id: &str) -> Result<bool, AppError> {
        let entry = self.entry(provider_id)?;
        match entry.delete_credential() {
            Ok(()) => Ok(true),
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(err) => Err(map_keyring_err("delete", err)),
        }
    }
}

fn map_keyring_err(op: &'static str, err: keyring::Error) -> AppError {
    // 绝不透传底层 keyring::Error 字符串，防止 BadEncoding / Invalid 等变体携带敏感片段
    let msg = match err {
        keyring::Error::NoDefaultStore | keyring::Error::NotSupportedByStore(_) => {
            "系统钥匙串不可用，无法读写模型 API Key（无桌面钥匙串环境可设置 OPSKEEL_MEMORY_SECRETS=1）"
        }
        keyring::Error::NoStorageAccess(_) => "无权访问系统钥匙串，请在系统权限设置中允许 OpsKeel",
        keyring::Error::TooLong(_, _) => "模型 API Key 超出系统钥匙串允许长度",
        _ => match op {
            "set" => "写入系统钥匙串保存模型 API Key 失败",
            "get" => "从系统钥匙串读取模型 API Key 失败",
            "delete" => "从系统钥匙串删除模型 API Key 失败",
            _ => "打开系统钥匙串凭据槽位失败",
        },
    };
    AppError::new("BYOK_SECRET_STORE_ERROR", msg, false)
}

/// 进程内安全内存 BYOK 凭据存储（用于 `OPSKEEL_MEMORY_SECRETS=1` 或测试）。
#[derive(Default)]
pub(crate) struct InMemoryByokSecretStore {
    entries: RwLock<HashMap<String, SecretString>>,
}

impl ByokSecretStore for InMemoryByokSecretStore {
    fn set_secret(&self, provider_id: &str, secret: &SecretString) -> Result<(), AppError> {
        let mut guard = self
            .entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(provider_id.to_owned(), secret.clone());
        Ok(())
    }

    fn get_secret(&self, provider_id: &str) -> Result<Option<SecretString>, AppError> {
        let guard = self
            .entries
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(guard.get(provider_id).cloned())
    }

    fn delete_secret(&self, provider_id: &str) -> Result<bool, AppError> {
        let mut guard = self
            .entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(guard.remove(provider_id).is_some())
    }
}

/// 磁盘持久化（非敏感）模型提供方元数据记录（绝不含明文 API Key）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PersistedProviderProfile {
    pub id: String,
    pub name: String,
    pub protocol: ProviderProtocol,
    pub base_url: String,
    pub model: String,
    pub anthropic_version: String,
    pub default_max_tokens: u32,
    pub request_timeout_ms: u64,
    pub max_retries: u8,
    pub has_api_key: bool,
    pub api_key_hint: Option<String>,
    pub is_active: bool,
    pub updated_at: String,
}

impl PersistedProviderProfile {
    pub(crate) fn to_view(&self) -> ModelProviderViewDto {
        ModelProviderViewDto {
            id: self.id.clone(),
            name: self.name.clone(),
            protocol: self.protocol,
            base_url: self.base_url.clone(),
            model: self.model.clone(),
            anthropic_version: self.anthropic_version.clone(),
            default_max_tokens: self.default_max_tokens,
            request_timeout_ms: self.request_timeout_ms,
            max_retries: self.max_retries,
            has_api_key: self.has_api_key,
            api_key_hint: self.api_key_hint.clone(),
            is_active: self.is_active,
            updated_at: self.updated_at.clone(),
        }
    }
}

/// 运行中的内置 Agent 任务句柄与实时状态。
pub(crate) struct ActiveAgentRun {
    pub run_id: String,
    pub session_id: Uuid,
    pub provider_id: String,
    pub model: String,
    pub goal: String,
    pub target_id: Option<String>,
    pub unattended: bool,
    pub started_at: String,
    pub cancel: AgentCancelHandle,
    pub events: Vec<AgentEvent>,
    pub task: Option<JoinHandle<()>>,
}

impl ActiveAgentRun {
    pub(crate) fn to_summary(&self) -> AgentRunSummaryDto {
        AgentRunSummaryDto {
            run_id: self.run_id.clone(),
            session_id: self.session_id.to_string(),
            provider_id: self.provider_id.clone(),
            model: self.model.clone(),
            goal: self.goal.clone(),
            target_id: self.target_id.clone(),
            unattended: self.unattended,
            status: AgentRunStatusDto::Running,
            stop_reason: None,
            steps_executed: self
                .events
                .iter()
                .filter(|ev| {
                    matches!(
                        ev,
                        AgentEvent::ToolCallSucceeded { .. }
                            | AgentEvent::ToolCallDenied { .. }
                            | AgentEvent::ToolCallFailed { .. }
                    )
                })
                .count(),
            usage: TokenUsage::default(),
            started_at: self.started_at.clone(),
            finished_at: None,
            error: None,
        }
    }

    pub(crate) fn to_detail(&self) -> AgentRunDetailDto {
        AgentRunDetailDto {
            summary: self.to_summary(),
            final_answer: None,
            steps: Vec::new(),
            events: self.events.clone(),
            terminal_suggestions: Vec::new(),
            elapsed_ms: None,
        }
    }
}

/// 统一的 BYOK 模型提供方存储与 Agent 运行时任务状态管理器。
pub(crate) struct AgentStore {
    profiles_path: Option<PathBuf>,
    secrets: Arc<dyn ByokSecretStore>,
    profiles: Mutex<Vec<PersistedProviderProfile>>,
    active_runs: Mutex<HashMap<String, ActiveAgentRun>>,
    completed_runs: Mutex<VecDeque<AgentRunDetailDto>>,
}

impl AgentStore {
    pub(crate) fn new(profiles_path: Option<PathBuf>, use_memory_secrets: bool) -> Self {
        let secrets: Arc<dyn ByokSecretStore> = if use_memory_secrets {
            Arc::new(InMemoryByokSecretStore::default())
        } else {
            Arc::new(KeyringByokSecretStore::default())
        };
        let initial_profiles = profiles_path
            .as_ref()
            .and_then(|p| load_profiles_from_disk(p).ok())
            .unwrap_or_default();

        Self {
            profiles_path,
            secrets,
            profiles: Mutex::new(initial_profiles),
            active_runs: Mutex::new(HashMap::new()),
            completed_runs: Mutex::new(VecDeque::new()),
        }
    }

    pub(crate) fn list_providers(&self) -> Vec<ModelProviderViewDto> {
        let guard = self
            .profiles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .iter()
            .map(PersistedProviderProfile::to_view)
            .collect()
    }

    pub(crate) fn save_provider(
        &self,
        input: SaveModelProviderInput,
    ) -> Result<ModelProviderViewDto, AppError> {
        let name = input.name.trim().to_owned();
        if name.is_empty() {
            return Err(AppError::invalid_input("模型提供方名称不能为空"));
        }
        let base_url = input.base_url.trim().to_owned();
        if base_url.is_empty() {
            return Err(AppError::invalid_input("服务端地址（baseUrl）不能为空"));
        }
        let model = input.model.trim().to_owned();
        if model.is_empty() {
            return Err(AppError::invalid_input("模型名称（model）不能为空"));
        }

        let anthropic_version = input
            .anthropic_version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_ANTHROPIC_VERSION)
            .to_owned();
        let default_max_tokens = input.default_max_tokens.unwrap_or(DEFAULT_MAX_TOKENS);
        let request_timeout_ms = input
            .request_timeout_ms
            .unwrap_or(u64::try_from(DEFAULT_REQUEST_TIMEOUT.as_millis()).unwrap_or(60_000));
        if request_timeout_ms == 0 {
            return Err(AppError::invalid_input(
                "请求超时 requestTimeoutMs 必须大于 0",
            ));
        }
        let max_retries = input
            .max_retries
            .unwrap_or(DEFAULT_MAX_RETRIES)
            .min(MAX_PROVIDER_RETRIES);

        let provider_id = input
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| Uuid::now_v7().to_string());

        let new_secret = input
            .api_key
            .filter(|raw| !raw.trim().is_empty())
            .map(|raw| SecretString::new(raw.trim().to_owned()));

        let existing_profile = {
            let guard = self
                .profiles
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.iter().find(|p| p.id == provider_id).cloned()
        };

        // 决定校验与持久化后的密钥状态（严禁向前端或磁盘返回明文）
        let effective_key: Option<SecretString> = if input.clear_api_key {
            None
        } else if let Some(ref secret) = new_secret {
            Some(secret.clone())
        } else if existing_profile.as_ref().is_some_and(|p| p.has_api_key) {
            self.secrets.get_secret(&provider_id)?
        } else {
            None
        };

        // 使用 opskeel-agent 权威校验配置合法性（含非回环 HTTPS/API Key 规则、userinfo 禁止等）
        let test_config = ProviderConfig {
            protocol: input.protocol,
            base_url: base_url.clone(),
            model: model.clone(),
            api_key: effective_key.as_ref().map(ApiKey::from),
            anthropic_version: anthropic_version.clone(),
            default_max_tokens,
            request_timeout: Duration::from_millis(request_timeout_ms),
            max_retries,
            retry_base_delay: opskeel_agent::DEFAULT_RETRY_BASE_DELAY,
            max_response_bytes: MAX_RESPONSE_BODY_BYTES,
        };
        test_config
            .validate()
            .map_err(|err| AppError::invalid_input(err.to_string()))?;

        // 先写安全凭据存储，再更新非敏感元数据
        let (has_api_key, api_key_hint) = if input.clear_api_key {
            let _ = self.secrets.delete_secret(&provider_id)?;
            (false, None)
        } else if let Some(ref secret) = new_secret {
            self.secrets.set_secret(&provider_id, secret)?;
            (true, Some(mask_api_key_hint(secret.expose_secret())))
        } else {
            match existing_profile {
                Some(ref old) => (old.has_api_key, old.api_key_hint.clone()),
                None => (false, None),
            }
        };

        let now = OffsetDateTime::now_utc();
        let updated_at = format_ts(now).unwrap_or_else(|_| now.unix_timestamp().to_string());

        let saved_view = {
            let mut guard = self
                .profiles
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let activate = input.set_active || guard.is_empty();
            if activate {
                for p in guard.iter_mut() {
                    p.is_active = false;
                }
            }

            let profile = PersistedProviderProfile {
                id: provider_id.clone(),
                name,
                protocol: input.protocol,
                base_url,
                model,
                anthropic_version,
                default_max_tokens,
                request_timeout_ms,
                max_retries,
                has_api_key,
                api_key_hint,
                is_active: activate || existing_profile.as_ref().is_some_and(|old| old.is_active),
                updated_at,
            };
            if let Some(slot) = guard.iter_mut().find(|p| p.id == provider_id) {
                *slot = profile.clone();
            } else {
                guard.push(profile.clone());
            }
            if !guard.iter().any(|p| p.is_active)
                && let Some(first) = guard.first_mut()
            {
                first.is_active = true;
            }
            let view = guard
                .iter()
                .find(|p| p.id == provider_id)
                .map(PersistedProviderProfile::to_view)
                .unwrap_or_else(|| profile.to_view());
            self.persist_profiles_locked(&guard)?;
            view
        };

        Ok(saved_view)
    }

    pub(crate) fn delete_provider(&self, provider_id: &str) -> Result<bool, AppError> {
        let trimmed = provider_id.trim();
        if trimmed.is_empty() {
            return Err(AppError::invalid_input("providerId 不能为空"));
        }
        let removed = {
            let mut guard = self
                .profiles
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let prev_len = guard.len();
            guard.retain(|p| p.id != trimmed);
            let changed = guard.len() < prev_len;
            if changed {
                if !guard.iter().any(|p| p.is_active)
                    && let Some(first) = guard.first_mut()
                {
                    first.is_active = true;
                }
                self.persist_profiles_locked(&guard)?;
            }
            changed
        };
        if removed {
            let _ = self.secrets.delete_secret(trimmed);
        }
        Ok(removed)
    }

    pub(crate) fn set_active_provider(
        &self,
        provider_id: &str,
    ) -> Result<ModelProviderViewDto, AppError> {
        let trimmed = provider_id.trim();
        let mut guard = self
            .profiles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.iter().any(|p| p.id == trimmed) {
            return Err(AppError::new(
                "PROVIDER_NOT_FOUND",
                format!("未找到指定的模型提供方配置：{trimmed}"),
                false,
            ));
        }
        let mut active_view = None;
        for p in guard.iter_mut() {
            p.is_active = p.id == trimmed;
            if p.is_active {
                active_view = Some(p.to_view());
            }
        }
        self.persist_profiles_locked(&guard)?;
        active_view.ok_or_else(|| AppError::new("PROVIDER_NOT_FOUND", "未找到模型提供方", false))
    }

    /// 按可选 `provider_id`（缺省取当前激活提供方）构造完整的 [`ProviderConfig`]。
    pub(crate) fn resolve_provider_config(
        &self,
        provider_id: Option<&str>,
    ) -> Result<(String, ProviderConfig), AppError> {
        let profile = {
            let guard = self
                .profiles
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let chosen = match provider_id.map(str::trim).filter(|s| !s.is_empty()) {
                Some(id) => guard.iter().find(|p| p.id == id).cloned(),
                None => guard
                    .iter()
                    .find(|p| p.is_active)
                    .or_else(|| guard.first())
                    .cloned(),
            };
            chosen.ok_or_else(|| {
                AppError::new(
                    "AGENT_NOT_CONFIGURED",
                    "尚未配置模型提供方，请先在「AI 与模型」中配置 OpenAI 兼容 / Anthropic / Ollama 端点",
                    false,
                )
            })?
        };

        let secret = if profile.has_api_key {
            self.secrets.get_secret(&profile.id)?
        } else {
            None
        };

        let config = ProviderConfig {
            protocol: profile.protocol,
            base_url: profile.base_url,
            model: profile.model,
            api_key: secret.map(ApiKey::from),
            anthropic_version: profile.anthropic_version,
            default_max_tokens: profile.default_max_tokens,
            request_timeout: Duration::from_millis(profile.request_timeout_ms),
            max_retries: profile.max_retries,
            retry_base_delay: opskeel_agent::DEFAULT_RETRY_BASE_DELAY,
            max_response_bytes: MAX_RESPONSE_BODY_BYTES,
        };
        config
            .validate()
            .map_err(|err| AppError::invalid_input(err.to_string()))?;

        Ok((profile.id, config))
    }

    fn persist_profiles_locked(
        &self,
        profiles: &[PersistedProviderProfile],
    ) -> Result<(), AppError> {
        let Some(ref path) = self.profiles_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                AppError::new(
                    "PROVIDER_STORE_IO",
                    format!("创建模型配置目录失败：{err}"),
                    false,
                )
            })?;
        }
        let body = serde_json::to_string_pretty(profiles).map_err(|err| {
            AppError::new(
                "PROVIDER_STORE_IO",
                format!("序列化模型配置失败：{err}"),
                false,
            )
        })?;

        let tmp = path.with_extension("json.tmp");
        write_restricted_file(&tmp, body.as_bytes()).map_err(|err| {
            AppError::new(
                "PROVIDER_STORE_IO",
                format!("写入模型配置失败：{err}"),
                false,
            )
        })?;
        fs::rename(&tmp, path).map_err(|err| {
            let _ = fs::remove_file(&tmp);
            AppError::new(
                "PROVIDER_STORE_IO",
                format!("替换模型配置失败：{err}"),
                false,
            )
        })?;
        Ok(())
    }

    // ------------------------------------------------------------------ Agent 运行注册表

    pub(crate) fn insert_active_run(&self, run: ActiveAgentRun) {
        let mut guard = self
            .active_runs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(run.run_id.clone(), run);
    }

    pub(crate) fn attach_run_task(&self, run_id: &str, handle: JoinHandle<()>) {
        let mut guard = self
            .active_runs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(run) = guard.get_mut(run_id) {
            run.task = Some(handle);
        }
    }

    pub(crate) fn record_run_event(&self, run_id: &str, event: AgentEvent) {
        let mut guard = self
            .active_runs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(run) = guard.get_mut(run_id)
            && run.events.len() < MAX_EVENTS_PER_RUN
        {
            run.events.push(event);
        }
    }

    pub(crate) fn finish_run_ok(&self, run_id: &str, report: AgentRunReport) -> AgentRunDetailDto {
        let active = {
            let mut guard = self
                .active_runs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.remove(run_id)
        };
        let now = OffsetDateTime::now_utc();
        let finished_at = format_ts(now).unwrap_or_else(|_| now.unix_timestamp().to_string());
        let status = match report.stop_reason {
            StopReason::Completed => AgentRunStatusDto::Completed,
            StopReason::Stopped { .. } | StopReason::HumanTakeover { .. } => {
                AgentRunStatusDto::Stopped
            }
            _ => AgentRunStatusDto::LimitReached,
        };
        let detail = AgentRunDetailDto {
            summary: AgentRunSummaryDto {
                run_id: run_id.to_owned(),
                session_id: report.session_id.to_string(),
                provider_id: active
                    .as_ref()
                    .map(|a| a.provider_id.clone())
                    .unwrap_or_default(),
                model: report.model,
                goal: active.as_ref().map(|a| a.goal.clone()).unwrap_or_default(),
                target_id: active.as_ref().and_then(|a| a.target_id.clone()),
                unattended: active.as_ref().is_some_and(|a| a.unattended),
                status,
                stop_reason: Some(report.stop_reason),
                steps_executed: report.steps.len(),
                usage: report.usage,
                started_at: active
                    .as_ref()
                    .map(|a| a.started_at.clone())
                    .unwrap_or_else(|| finished_at.clone()),
                finished_at: Some(finished_at),
                error: None,
            },
            final_answer: Some(report.final_answer),
            steps: report.steps,
            events: active.map(|a| a.events).unwrap_or_default(),
            terminal_suggestions: report.terminal_suggestions,
            elapsed_ms: Some(report.elapsed_ms),
        };
        self.push_completed_run(detail.clone());
        detail
    }

    pub(crate) fn finish_run_err(&self, run_id: &str, err: &AppError) -> AgentRunDetailDto {
        let active = {
            let mut guard = self
                .active_runs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.remove(run_id)
        };
        let now = OffsetDateTime::now_utc();
        let finished_at = format_ts(now).unwrap_or_else(|_| now.unix_timestamp().to_string());
        let detail = AgentRunDetailDto {
            summary: AgentRunSummaryDto {
                run_id: run_id.to_owned(),
                session_id: active
                    .as_ref()
                    .map(|a| a.session_id.to_string())
                    .unwrap_or_default(),
                provider_id: active
                    .as_ref()
                    .map(|a| a.provider_id.clone())
                    .unwrap_or_default(),
                model: active.as_ref().map(|a| a.model.clone()).unwrap_or_default(),
                goal: active.as_ref().map(|a| a.goal.clone()).unwrap_or_default(),
                target_id: active.as_ref().and_then(|a| a.target_id.clone()),
                unattended: active.as_ref().is_some_and(|a| a.unattended),
                status: AgentRunStatusDto::Failed,
                stop_reason: None,
                steps_executed: 0,
                usage: TokenUsage::default(),
                started_at: active
                    .as_ref()
                    .map(|a| a.started_at.clone())
                    .unwrap_or_else(|| finished_at.clone()),
                finished_at: Some(finished_at),
                error: Some(err.clone()),
            },
            final_answer: None,
            steps: Vec::new(),
            events: active.map(|a| a.events).unwrap_or_default(),
            terminal_suggestions: Vec::new(),
            elapsed_ms: None,
        };
        self.push_completed_run(detail.clone());
        detail
    }

    fn push_completed_run(&self, detail: AgentRunDetailDto) {
        let mut guard = self
            .completed_runs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.push_front(detail);
        while guard.len() > MAX_AGENT_RUN_HISTORY {
            guard.pop_back();
        }
    }

    pub(crate) fn stop_run(&self, run_id: &str, takeover: bool, reason: Option<String>) -> bool {
        let guard = self
            .active_runs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(run) = guard.get(run_id) else {
            return false;
        };
        if takeover {
            run.cancel.takeover(reason);
        } else {
            run.cancel.stop(reason);
        }
        true
    }

    pub(crate) fn active_run_count(&self) -> usize {
        let guard = self
            .active_runs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.len()
    }

    pub(crate) fn list_runs(&self) -> Vec<AgentRunSummaryDto> {
        let mut out = Vec::new();
        {
            let active = self
                .active_runs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for run in active.values() {
                out.push(run.to_summary());
            }
        }
        {
            let completed = self
                .completed_runs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for run in completed.iter() {
                out.push(run.summary.clone());
            }
        }
        out.sort_by(|a, b| b.started_at.cmp(&a.started_at));
        out
    }

    pub(crate) fn get_run(&self, run_id: &str) -> Option<AgentRunDetailDto> {
        {
            let active = self
                .active_runs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(run) = active.get(run_id) {
                return Some(run.to_detail());
            }
        }
        let completed = self
            .completed_runs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        completed
            .iter()
            .find(|r| r.summary.run_id == run_id)
            .cloned()
    }

    pub(crate) async fn shutdown_all(&self) {
        let tasks: Vec<JoinHandle<()>> = {
            let mut guard = self
                .active_runs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut handles = Vec::new();
            for run in guard.values_mut() {
                run.cancel.stop(Some("桌面端正在退出".to_owned()));
                if let Some(task) = run.task.take() {
                    handles.push(task);
                }
            }
            handles
        };
        for task in tasks {
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
    }
}

/// 生成不含完整明文的不可逆 API Key 脱敏提示标签。
pub(crate) fn mask_api_key_hint(raw: &str) -> String {
    let trimmed = raw.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() >= 10 {
        let prefix: String = chars[..3].iter().collect();
        let suffix: String = chars[chars.len() - 4..].iter().collect();
        format!("{prefix}••••{suffix}")
    } else {
        "已安全保存（已隐藏）".to_owned()
    }
}

fn load_profiles_from_disk(path: &PathBuf) -> Result<Vec<PersistedProviderProfile>, String> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    serde_json::from_str(&text).map_err(|e| e.to_string())
}

fn write_restricted_file(path: &PathBuf, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
