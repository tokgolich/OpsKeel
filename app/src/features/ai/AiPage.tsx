import { useMemo, useState } from "react";
import {
  desktopClient,
  formatEnvironmentLabel,
  formatEnvironmentTone,
  type AgentEvent,
  type AgentRunDetail,
  type AgentRunEventPayload,
  type AgentRunSummary,
  type ConnectionDetail,
  type ModelProviderView,
  type RuntimeKind,
  type TerminalCommandSuggestion,
} from "../../bridge";
import { Icon, OpsKeelLogo } from "../../shell";

export interface AiPageProps {
  runtime: RuntimeKind;
  contextLabel: string;
  draft: string;
  connections: ConnectionDetail[];
  providers: ModelProviderView[];
  runs: AgentRunSummary[];
  runDetailsById: Record<string, AgentRunDetail>;
  activeRunId: string | null;
  eventsByRun: Record<string, AgentRunEventPayload[]>;
  capturedExcerpt: { text: string; source: string } | null;
  onDraftChange: (value: string) => void;
  onClearDraft: () => void;
  onClearCapturedExcerpt: () => void;
  onSelectRun: (runId: string) => void;
  onStartRun: (input: {
    goal: string;
    providerId?: string;
    defaultTargetId?: string | null;
    unattended: boolean;
  }) => Promise<void>;
  onStopRun: (runId: string, reason: string) => Promise<void>;
  onDeliverSuggestionToServer: (suggestion: TerminalCommandSuggestion) => void;
  onOpenModelConfig: () => void;
  onOpenModelSettings: () => void;
  onOpenApprovals: () => void;
  onJumpToAudit: (invocationId: string) => void;
}

function extractShellSnippets(markdown: string): string[] {
  const regex = /```(?:sh|bash|zsh|shell)?\n([\s\S]*?)```/gi;
  const found: string[] = [];
  let match: RegExpExecArray | null;
  while ((match = regex.exec(markdown)) !== null) {
    const body = match[1].trim();
    if (body && !found.includes(body)) {
      found.push(body);
    }
  }
  return found.slice(0, 5);
}

function describeAgentEvent(ev: AgentEvent): {
  title: string;
  step?: number;
  riskLevel?: string;
  invocationId?: string;
  summary?: string;
  codeText?: string;
  tone: "default" | "amber" | "red";
} {
  switch (ev.type) {
    case "run_started":
      return {
        title: `任务启动 · ${ev.model}（可用工具 ${ev.available_tools}）`,
        summary: ev.unattended_active
          ? "非生产无人值守模式已激活（仍受策略上限约束）"
          : "标准审批模式",
        tone: "default",
      };
    case "plan_updated":
      return {
        title: `规划与推理 · 第 ${ev.turn} 轮`,
        codeText: ev.content,
        tone: "default",
      };
    case "tool_call_started":
      return {
        title: `发起工具：${ev.capability_id}`,
        step: ev.step,
        codeText: ev.arguments_redacted,
        tone: "default",
      };
    case "tool_call_awaiting_approval":
      return {
        title: `等待人工审批：${ev.capability_id} (${ev.connection_name})`,
        step: ev.step,
        riskLevel: ev.risk_level,
        invocationId: ev.invocation_id,
        summary: "请前往操作审批核对完整原文并批准或拒绝",
        tone: "amber",
      };
    case "tool_call_succeeded":
      return {
        title: `工具完成：${ev.capability_id}（${ev.duration_ms}ms）`,
        step: ev.step,
        riskLevel: ev.risk_level,
        summary: `决策：${ev.decision} · 审计 #${ev.audit_seq}${ev.truncated ? " · 已裁剪" : ""}`,
        codeText: ev.output_preview,
        tone: "default",
      };
    case "tool_call_denied":
      return {
        title: `策略拒绝：${ev.capability_id}`,
        step: ev.step,
        summary: ev.reason,
        tone: "red",
      };
    case "tool_call_failed":
      return {
        title: `工具失败：${ev.capability_id}`,
        step: ev.step,
        summary: ev.error,
        tone: "red",
      };
    case "terminal_suggestion_issued":
      return {
        title: `终端建议命令 (${ev.suggestion.risk_assessment.level})`,
        riskLevel: ev.suggestion.risk_assessment.level,
        summary: ev.suggestion.rationale,
        codeText: ev.suggestion.command_draft,
        tone: "amber",
      };
    case "run_stopped":
      return {
        title: `任务中止 · 已执行 ${ev.steps_executed} 步`,
        summary: JSON.stringify(ev.reason),
        tone: "amber",
      };
    case "final_answer":
      return {
        title: `最终结论 · 共 ${ev.steps_executed} 步`,
        codeText: ev.answer,
        tone: "default",
      };
  }
}

export function AiPage({
  runtime,
  contextLabel,
  draft,
  connections,
  providers,
  runs,
  runDetailsById,
  activeRunId,
  eventsByRun,
  capturedExcerpt,
  onDraftChange,
  onClearDraft,
  onClearCapturedExcerpt,
  onSelectRun,
  onStartRun,
  onStopRun,
  onDeliverSuggestionToServer,
  onOpenModelConfig,
  onOpenModelSettings,
  onOpenApprovals,
  onJumpToAudit,
}: AiPageProps) {
  const isDesktop = runtime === "desktop";
  const activeProvider = useMemo(
    () => providers.find((p) => p.isActive) ?? providers[0] ?? null,
    [providers],
  );
  const [selectedProviderId, setSelectedProviderId] = useState<string>("");
  const [targetConnId, setTargetConnId] = useState<string>("");
  const [unattended, setUnattended] = useState(false);
  const [sending, setSending] = useState(false);
  const [suggestionMap, setSuggestionMap] = useState<
    Record<string, TerminalCommandSuggestion>
  >({});
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const effectiveProvider =
    providers.find((p) => p.id === selectedProviderId) ?? activeProvider;

  const targetConn = useMemo(
    () => connections.find((c) => c.ref === targetConnId) ?? null,
    [connections, targetConnId],
  );

  // 仅非生产（dev / test / staging）单一目标允许勾选 unattended，生产与未标注一律禁选
  const canEnableUnattended =
    targetConn !== null &&
    (targetConn.environment === "dev" ||
      targetConn.environment === "test" ||
      targetConn.environment === "staging");

  const currentRun = useMemo(
    () => runs.find((r) => r.runId === activeRunId) ?? runs[0] ?? null,
    [runs, activeRunId],
  );

  const currentDetail = currentRun
    ? (runDetailsById[currentRun.runId] ?? null)
    : null;

  const currentEvents: AgentEvent[] = useMemo(() => {
    if (!currentRun) return [];
    const live = (eventsByRun[currentRun.runId] ?? []).map((p) => p.event);
    if (live.length > 0) return live;
    return currentDetail?.events ?? [];
  }, [currentRun, eventsByRun, currentDetail]);

  const isCurrentRunning = currentRun?.status === "running";
  const finalAnswer =
    currentDetail?.finalAnswer ??
    (() => {
      for (let i = currentEvents.length - 1; i >= 0; i -= 1) {
        const ev = currentEvents[i];
        if (ev.type === "final_answer") return ev.answer;
      }
      return null;
    })();

  const extractedCommands = useMemo(
    () => (finalAnswer ? extractShellSnippets(finalAnswer) : []),
    [finalAnswer],
  );

  async function handleSubmit() {
    if (!isDesktop || sending || !draft.trim()) return;
    if (!effectiveProvider) {
      setErrorMsg("请先配置至少一个本地模型（Ollama）或 BYOK 提供方。");
      return;
    }
    setSending(true);
    setErrorMsg(null);
    const fullGoal = capturedExcerpt
      ? `${draft.trim()}\n\n[附：脱敏终端/日志摘录 (${capturedExcerpt.source})]\n${capturedExcerpt.text}`
      : draft.trim();
    try {
      await onStartRun({
        goal: fullGoal,
        providerId: effectiveProvider.id,
        defaultTargetId: targetConn?.ref ?? null,
        unattended: canEnableUnattended && unattended,
      });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setSending(false);
    }
  }

  async function handleAssessAndSendCommand(rawCmd: string) {
    if (!isDesktop) return;
    const existing = suggestionMap[rawCmd];
    if (existing) {
      onDeliverSuggestionToServer(existing);
      return;
    }
    const res = await desktopClient.buildTerminalSuggestion({
      rawCommand: rawCmd,
      targetId: targetConn?.ref ?? null,
      rationale: "来自内置 Agent 排查建议（须人工审核或离散审批执行）",
      deliveryMode: "discrete_ssh_exec",
    });
    if (res.ok) {
      setSuggestionMap((prev) => ({ ...prev, [rawCmd]: res.data }));
      onDeliverSuggestionToServer(res.data);
    } else {
      setErrorMsg(res.unavailable ? res.reason : res.error.message);
    }
  }

  return (
    <div className="ok-split">
      <aside className="ok-pane" aria-label="AI 任务运行历史">
        <button
          type="button"
          className="ok-btn ok-btn--secondary ok-full-width"
          onClick={onClearDraft}
        >
          <Icon name="Plus" size={14} />
          <span>新建排查草稿</span>
        </button>

        <div className="ok-pane__group">内置 Agent 运行记录 ({runs.length})</div>
        {runs.length === 0 ? (
          <div className="ok-pane__empty-hint">
            尚未发起内置 Agent 任务。所有工具调用固定使用{" "}
            <code>Principal::BuiltinAgent</code> 并受策略审批与审计约束。
          </div>
        ) : (
          <div className="ok-pane-nav">
            {runs.map((run) => (
              <button
                key={run.runId}
                type="button"
                className={
                  currentRun?.runId === run.runId
                    ? "ok-pane-item ok-pane-item--active"
                    : "ok-pane-item"
                }
                onClick={() => onSelectRun(run.runId)}
                title={run.goal}
              >
                <Icon
                  name={
                    run.status === "running"
                      ? "RefreshCw"
                      : run.status === "completed"
                        ? "CircleCheck"
                        : "TriangleAlert"
                  }
                  size={13}
                />
                <span className="ok-clip">{run.goal}</span>
              </button>
            ))}
          </div>
        )}

        <hr className="ok-hr" />
        <button
          type="button"
          className="ok-pane-item"
          onClick={onOpenModelConfig}
        >
          <Icon name="Plus" size={14} />
          <span>配置 BYOK / Ollama</span>
        </button>
        <button
          type="button"
          className="ok-pane-item"
          onClick={onOpenModelSettings}
        >
          <Icon name="SlidersHorizontal" size={14} />
          <span>模型与安全设置</span>
        </button>
      </aside>

      <div className="ok-workspace">
        <div className="ok-workhead">
          <div className="ok-row ok-min-w-0">
            <Icon name="Sparkles" size={16} className="ok-accent-text" />
            <strong className="ok-clip">内置 AI 助手（BuiltinAgent）</strong>
            <span className="ok-tag ok-tag--blue">上下文 · {contextLabel}</span>
            {effectiveProvider ? (
              <span className="ok-tag ok-tag--green">
                {effectiveProvider.name} · {effectiveProvider.model}
              </span>
            ) : (
              <span className="ok-tag ok-tag--amber">未配置模型提供方</span>
            )}
          </div>
          <div className="ok-tools">
            {isCurrentRunning && currentRun && (
              <button
                type="button"
                className="ok-btn ok-btn--danger ok-btn--sm"
                onClick={() =>
                  void onStopRun(currentRun.runId, "人工一键停止并接管")
                }
              >
                <Icon name="Square" size={12} />
                <span>一键停止 / 人工接管</span>
              </button>
            )}
            <button
              type="button"
              className="ok-btn ok-btn--secondary ok-btn--sm"
              onClick={onOpenModelConfig}
            >
              <Icon name="SlidersHorizontal" size={14} />
              <span>配置模型 (BYOK)</span>
            </button>
          </div>
        </div>

        <div className="ok-page-scroll">
          <div className="ok-chat-container">
            {!currentRun ? (
              <div className="ok-stack">
                <div className="ok-chat-hero">
                  <OpsKeelLogo size={46} />
                  <h2>OpsKeel 内置 Agent</h2>
                  <p className="ok-muted">
                    所有只读与受控写工具统一经由 Rust 策略引擎与脱敏审计层；凭据绝不进入模型，交互 PTY 对 AI 永不可写。
                  </p>
                </div>
                {providers.length === 0 && (
                  <div className="ok-note ok-note--amber">
                    <Icon name="Info" size={16} />
                    <div className="ok-between ok-full-width ok-wrap-gap">
                      <span>
                        尚未配置模型提供方（支持 OpenAI 兼容 / Anthropic / 本地 Ollama，API Key 仅存系统钥匙串）。
                      </span>
                      <button
                        type="button"
                        className="ok-btn ok-btn--primary ok-btn--sm"
                        onClick={onOpenModelConfig}
                      >
                        立即配置模型
                      </button>
                    </div>
                  </div>
                )}
              </div>
            ) : (
              <div className="ok-stack">
                <div className="ok-card ok-stack-sm">
                  <div className="ok-between ok-wrap-gap">
                    <div className="ok-row ok-wrap-gap">
                      <strong>任务 #{currentRun.runId.slice(0, 8)}</strong>
                      <span
                        className={`ok-tag ok-tag--${
                          currentRun.status === "completed"
                            ? "green"
                            : currentRun.status === "running"
                              ? "blue"
                              : currentRun.status === "stopped"
                                ? "amber"
                                : "red"
                        }`}
                      >
                        {currentRun.status}
                      </span>
                      <span className="ok-tag ok-tag--muted">
                        模型：{currentRun.model}
                      </span>
                      {currentRun.unattended && (
                        <span className="ok-tag ok-tag--amber">
                          非生产无人值守
                        </span>
                      )}
                    </div>
                    <span className="ok-muted ok-small">
                      已执行 {currentRun.stepsExecuted} 步 · tokens{" "}
                      {currentRun.usage.total_tokens}
                    </span>
                  </div>
                  <p className="ok-small">{currentRun.goal}</p>
                </div>

                {currentEvents.map((ev, idx) => {
                  const view = describeAgentEvent(ev);
                  return (
                    <div
                      key={`${currentRun.runId}-${idx}`}
                      className={
                        view.tone === "amber"
                          ? "ok-note ok-note--amber"
                          : view.tone === "red"
                            ? "ok-note ok-note--red"
                            : "ok-inset ok-agent-step"
                      }
                    >
                      <div className="ok-stack-sm ok-full-width">
                        <div className="ok-between ok-wrap-gap">
                          <div className="ok-row ok-wrap-gap">
                            <span className="ok-tag ok-tag--blue">
                              Step {view.step ?? idx + 1}
                            </span>
                            <strong className="ok-small">{view.title}</strong>
                            {view.riskLevel && (
                              <span className="ok-tag ok-tag--amber">
                                {view.riskLevel}
                              </span>
                            )}
                          </div>
                          <div className="ok-tools">
                            {ev.type === "tool_call_awaiting_approval" && (
                              <button
                                type="button"
                                className="ok-btn ok-btn--primary ok-btn--sm"
                                onClick={onOpenApprovals}
                              >
                                前往审批
                              </button>
                            )}
                            {ev.type === "terminal_suggestion_issued" && (
                              <button
                                type="button"
                                className="ok-btn ok-btn--secondary ok-btn--sm"
                                onClick={() =>
                                  onDeliverSuggestionToServer(ev.suggestion)
                                }
                              >
                                送服务器工作区
                              </button>
                            )}
                            {view.invocationId && (
                              <button
                                type="button"
                                className="ok-btn ok-btn--ghost ok-btn--sm"
                                onClick={() => onJumpToAudit(view.invocationId!)}
                              >
                                审计 {view.invocationId.slice(0, 8)}
                              </button>
                            )}
                          </div>
                        </div>
                        {view.summary && (
                          <p className="ok-small">{view.summary}</p>
                        )}
                        {view.codeText && (
                          <pre className="ok-license-pre ok-max-h-220">
                            {view.codeText}
                          </pre>
                        )}
                      </div>
                    </div>
                  );
                })}

                {finalAnswer && (
                  <div className="ok-card ok-stack">
                    <div className="ok-between">
                      <strong>Agent 最终回答</strong>
                      <span className="ok-tag ok-tag--green">已完成</span>
                    </div>
                    <pre className="ok-license-pre ok-whitespace-pre-wrap">
                      {finalAnswer}
                    </pre>

                    {extractedCommands.length > 0 && (
                      <div className="ok-stack-sm">
                        <strong className="ok-small">
                          检测到建议命令（经风险评估后送至服务器工作区，严禁一键回车直发 PTY）
                        </strong>
                        {extractedCommands.map((cmd) => (
                          <div
                            key={cmd}
                            className="ok-inset ok-between ok-wrap-gap"
                          >
                            <code className="ok-mono ok-small ok-clip">
                              {cmd}
                            </code>
                            <button
                              type="button"
                              className="ok-btn ok-btn--secondary ok-btn--sm"
                              onClick={() =>
                                void handleAssessAndSendCommand(cmd)
                              }
                            >
                              <Icon name="ShieldCheck" size={13} />
                              <span>评估风险并送服务器工作区</span>
                            </button>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                {currentRun.error && (
                  <div className="ok-note ok-note--red" role="alert">
                    <Icon name="TriangleAlert" size={15} />
                    <span>
                      {currentRun.error.code}：{currentRun.error.message}
                    </span>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>

        <div className="ok-chat-composer-bar">
          <div className="ok-chat-container ok-chat-container--tight ok-stack-sm">
            {capturedExcerpt && (
              <div className="ok-inline-banner ok-inline-banner--blue">
                <div className="ok-row ok-min-w-0">
                  <Icon name="Camera" size={14} />
                  <span className="ok-small ok-clip">
                    已附加脱敏终端/日志摘录（来源：{capturedExcerpt.source}，
                    {capturedExcerpt.text.length} 字符）
                  </span>
                </div>
                <button
                  type="button"
                  className="ok-btn ok-btn--ghost ok-btn--sm"
                  onClick={onClearCapturedExcerpt}
                >
                  移除摘录
                </button>
              </div>
            )}

            {errorMsg && (
              <div className="ok-note ok-note--red" role="alert">
                <Icon name="TriangleAlert" size={14} />
                <span className="ok-small">{errorMsg}</span>
              </div>
            )}

            <div className="ok-composer">
              <textarea
                value={draft}
                onChange={(e) => onDraftChange(e.target.value)}
                onKeyDown={(e) => {
                  if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
                    e.preventDefault();
                    void handleSubmit();
                  }
                }}
                placeholder="输入排查目标（如：检查本地库的订单表索引并给出优化建议，按 Cmd/Ctrl + Enter 发送）…"
                aria-label="AI 助手消息输入"
                rows={3}
              />
              <div className="ok-between ok-wrap-gap">
                <div className="ok-tools">
                  <select
                    className="ok-select ok-select--xs"
                    aria-label="选择目标连接"
                    value={targetConnId}
                    onChange={(e) => {
                      setTargetConnId(e.target.value);
                      setUnattended(false);
                    }}
                  >
                    <option value="">不限定单目标（由 Agent 按只读列举）</option>
                    {connections.map((c) => (
                      <option key={c.ref} value={c.ref}>
                        {c.name}（{formatEnvironmentLabel(c.environment)}）
                      </option>
                    ))}
                  </select>

                  {providers.length > 0 && (
                    <select
                      className="ok-select ok-select--xs"
                      aria-label="选择模型提供方"
                      value={effectiveProvider?.id ?? ""}
                      onChange={(e) => setSelectedProviderId(e.target.value)}
                    >
                      {providers.map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.name} ({p.model})
                        </option>
                      ))}
                    </select>
                  )}

                  <label
                    className="ok-row ok-small"
                    title={
                      canEnableUnattended
                        ? "仅在非生产单一目标（开发/测试/预发）可选无人值守模式"
                        : "生产与未标注环境（或未选单目标）禁止开启无人值守模式"
                    }
                  >
                    <input
                      type="checkbox"
                      checked={canEnableUnattended && unattended}
                      disabled={!canEnableUnattended}
                      onChange={(e) => setUnattended(e.target.checked)}
                    />
                    <span className={canEnableUnattended ? "" : "ok-muted"}>
                      非生产无人值守
                      {targetConn && !canEnableUnattended
                        ? `（${formatEnvironmentLabel(targetConn.environment)}禁选）`
                        : ""}
                    </span>
                  </label>
                </div>

                <div className="ok-tools">
                  {targetConn && (
                    <span
                      className={`ok-tag ok-tag--${formatEnvironmentTone(targetConn.environment)}`}
                    >
                      {formatEnvironmentLabel(targetConn.environment)}
                    </span>
                  )}
                  <button
                    type="button"
                    className="ok-btn ok-btn--primary ok-btn--sm"
                    disabled={
                      !isDesktop ||
                      sending ||
                      !draft.trim() ||
                      !effectiveProvider
                    }
                    onClick={() => void handleSubmit()}
                  >
                    <Icon name="ArrowUp" size={14} />
                    <span>{sending ? "启动中…" : "发送任务"}</span>
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
