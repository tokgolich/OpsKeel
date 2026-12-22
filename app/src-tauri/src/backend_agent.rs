//! 内置 Agent 与 BYOK 提供方桌面适配方法（基于 `opskeel-agent`）。
//!
//! 铁律（ADR-002 §2.2、Profile D）：
//! - 所有 Agent 工具调用均由 `opskeel_agent::AgentRuntime` 固定以 `Principal::BuiltinAgent`
//!   走 `Dispatcher::invoke`，绝不冒充 `Principal::Human`；
//! - **绝不暴露任何允许 AI/Agent 直接向 PTY 写入的命令或内部通道**；
//! - BYOK API Key 仅存安全凭据存储，前端绝不回显明文；
//! - `unattended` 标志仅允许对单一目标连接申请，最终由 `Dispatcher` / `PolicyEngine` 权威校验
//!   （生产 / 未标注 / L4 必硬拒）。

use std::sync::Arc;
use std::time::Duration;

use opskeel_agent::{
    AgentCancelHandle, AgentEventCallback, AgentLimits, AgentRunRequest, AgentRuntime,
    HttpModelProvider, TerminalCommandSuggestion, UnattendedRequest,
};
use opskeel_core::{RiskLevel, Uuid};
use opskeel_dispatch::{OffsetDateTime, format_ts, opskeel_risk_assessors};

use crate::agent_store::ActiveAgentRun;
use crate::backend::{DesktopBackend, parse_connection_ref, trim_non_empty};
use crate::dto::{
    AgentRunDetailDto, AgentRunEventDto, AgentRunFinishedDto, AgentRunStartedDto,
    AgentRunSummaryDto, BuildTerminalSuggestionInput, ModelProviderViewDto, SaveModelProviderInput,
    StartAgentRunInput, StopAgentRunInput,
};
use crate::error::AppError;

impl DesktopBackend {
    // ------------------------------------------------------------------ BYOK 模型提供方配置

    /// 列出已配置的 BYOK 模型提供方安全视图（绝不含明文 API Key）。
    pub fn list_model_providers(&self) -> Vec<ModelProviderViewDto> {
        self.agent_store.list_providers()
    }

    /// 新建或更新 BYOK 模型提供方配置（API Key 写入系统钥匙串或内存安全存储，绝不回显明文）。
    pub fn save_model_provider(
        &self,
        input: SaveModelProviderInput,
    ) -> Result<ModelProviderViewDto, AppError> {
        self.agent_store.save_provider(input)
    }

    /// 删除指定 BYOK 模型提供方并同步清理安全存储中的 API Key。
    pub fn delete_model_provider(&self, provider_id: &str) -> Result<bool, AppError> {
        self.agent_store.delete_provider(provider_id)
    }

    /// 切换当前激活的模型提供方。
    pub fn set_active_model_provider(
        &self,
        provider_id: &str,
    ) -> Result<ModelProviderViewDto, AppError> {
        self.agent_store.set_active_provider(provider_id)
    }

    // ------------------------------------------------------------------ 内置 Agent 任务运行管理

    /// 启动内置 Agent 多步受控任务：
    /// - 固定以 `Principal::BuiltinAgent` 经 `Dispatcher` 调度；
    /// - 若申请 `unattended`，必须绑定 `defaultTargetId`，交由 `Dispatcher`/`PolicyEngine` 权威校验；
    /// - 通过 `opskeel://agent-event` 与 `opskeel://agent-finished` 实时推送进度至前端。
    pub async fn start_agent_run(
        &self,
        input: StartAgentRunInput,
    ) -> Result<AgentRunStartedDto, AppError> {
        let goal = input.goal.trim().to_owned();
        if goal.is_empty() {
            return Err(AppError::invalid_input("Agent 任务目标不能为空"));
        }

        let (provider_id, provider_config) = self
            .agent_store
            .resolve_provider_config(input.provider_id.as_deref())?;
        let model_name = provider_config.model.clone();
        let http_provider = HttpModelProvider::new(provider_config)
            .map_err(|err| AppError::new("AGENT_PROVIDER_ERROR", err.to_string(), false))?;

        let default_target = input
            .default_target_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(parse_connection_ref)
            .transpose()?;

        // 校验无人值守申请（生产/未标注/L4 在此与 AgentRuntime/Dispatcher 双重权威拦截）
        let unattended_req = if input.unattended {
            let target = default_target.ok_or_else(|| {
                AppError::invalid_input(
                    "开启非生产无人值守模式必须绑定单一目标连接（defaultTargetId）",
                )
            })?;
            let conn_rec = self.dispatcher.get_connection(target).await?;
            if conn_rec.environment.is_prod_like() {
                return Err(AppError::new(
                    "POLICY_DENIED",
                    format!(
                        "目标连接 `{}` 为生产/未标注环境，严禁开启无人值守免审批模式",
                        conn_rec.name
                    ),
                    false,
                ));
            }
            let max_risk = input.unattended_max_risk.unwrap_or(RiskLevel::L2);
            if max_risk == RiskLevel::L4 {
                return Err(AppError::new(
                    "POLICY_DENIED",
                    "无人值守免审批模式严禁放行 L4 破坏性操作（最高仅限 L3）",
                    false,
                ));
            }
            Some(UnattendedRequest::new(target, max_risk))
        } else {
            None
        };

        let mut limits = AgentLimits::default();
        if let Some(steps) = input.max_steps {
            limits = limits.with_max_steps(steps);
        }
        if let Some(dur_ms) = input.max_duration_ms {
            limits = limits.with_max_duration(Duration::from_millis(dur_ms));
        }
        if let Some(budget) = input.token_budget {
            limits = limits.with_token_budget(budget);
        }
        limits.validate()?;

        let run_id = Uuid::now_v7().to_string();
        let session_id = Uuid::now_v7();
        let cancel = AgentCancelHandle::new();
        let now = OffsetDateTime::now_utc();
        let started_at = format_ts(now).unwrap_or_else(|_| now.unix_timestamp().to_string());

        self.agent_store.insert_active_run(ActiveAgentRun {
            run_id: run_id.clone(),
            session_id,
            provider_id: provider_id.clone(),
            model: model_name.clone(),
            goal: goal.clone(),
            target_id: default_target.map(|t| t.id.to_string()),
            unattended: unattended_req.is_some(),
            started_at,
            cancel: cancel.clone(),
            events: Vec::new(),
            task: None,
        });

        let store_for_cb = Arc::clone(&self.agent_store);
        let run_id_for_cb = run_id.clone();
        let event_sink_for_cb = self.sinks.agent_event.clone();
        let callback: AgentEventCallback = Arc::new(move |event| {
            store_for_cb.record_run_event(&run_id_for_cb, event.clone());
            if let Some(ref emit) = event_sink_for_cb {
                emit(AgentRunEventDto {
                    run_id: run_id_for_cb.clone(),
                    event,
                });
            }
        });

        let mut req = AgentRunRequest::new(goal)
            .with_session_id(session_id)
            .with_limits(limits)
            .with_cancel(cancel)
            .with_event_callback(callback);
        if let Some(target) = default_target {
            req = req.with_default_target(target);
        }
        if let Some(extra) = trim_non_empty(input.system_prompt_extra) {
            req = req.with_system_prompt_extra(extra);
        }
        if let Some(unattended) = unattended_req {
            req = req.with_unattended(unattended);
        }

        let dispatcher = Arc::clone(&self.dispatcher);
        let store_for_task = Arc::clone(&self.agent_store);
        let finished_sink = self.sinks.agent_finished.clone();
        let run_id_for_task = run_id.clone();

        let task = tokio::spawn(async move {
            let runtime = AgentRuntime::new(dispatcher, Arc::new(http_provider));
            let detail = match runtime.run(req).await {
                Ok(report) => store_for_task.finish_run_ok(&run_id_for_task, report),
                Err(err) => {
                    let app_err = AppError::from(err);
                    store_for_task.finish_run_err(&run_id_for_task, &app_err)
                }
            };
            if let Some(ref emit) = finished_sink {
                emit(AgentRunFinishedDto {
                    run_id: run_id_for_task,
                    detail,
                });
            }
        });
        self.agent_store.attach_run_task(&run_id, task);

        Ok(AgentRunStartedDto {
            run_id,
            session_id: session_id.to_string(),
            provider_id,
            model: model_name,
        })
    }

    /// 一键停止或人工接管运行中的内置 Agent 任务（同步原子急停关联无人值守句柄）。
    pub fn stop_agent_run(&self, input: StopAgentRunInput) -> Result<bool, AppError> {
        let trimmed = input.run_id.trim();
        if trimmed.is_empty() {
            return Err(AppError::invalid_input("runId 不能为空"));
        }
        Ok(self
            .agent_store
            .stop_run(trimmed, input.takeover, trim_non_empty(input.reason)))
    }

    /// 列出运行中与最近的内置 Agent 运行记录摘要。
    pub fn list_agent_runs(&self) -> Vec<AgentRunSummaryDto> {
        self.agent_store.list_runs()
    }

    /// 获取指定 Agent 运行记录的完整步骤、事件与建议命令详情。
    pub fn get_agent_run(&self, run_id: &str) -> Result<AgentRunDetailDto, AppError> {
        self.agent_store.get_run(run_id.trim()).ok_or_else(|| {
            AppError::new(
                "AGENT_RUN_NOT_FOUND",
                format!("未找到对应的 Agent 运行记录：{run_id}"),
                false,
            )
        })
    }

    /// 构造带静态风险评估的终端建议命令草稿（ADR-002 §2.2：绝不自动回车发送至 PTY）。
    pub fn build_terminal_suggestion(
        &self,
        input: BuildTerminalSuggestionInput,
    ) -> Result<TerminalCommandSuggestion, AppError> {
        let target = input
            .target_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(parse_connection_ref)
            .transpose()?;
        let assessors = opskeel_risk_assessors();
        let assessment = assessors.shell.assess_shell(&input.raw_command);
        let suggestion = TerminalCommandSuggestion::new(
            input.raw_command,
            target,
            input.rationale,
            input.delivery_mode,
            Some(assessment),
        )?;
        Ok(suggestion)
    }
}
