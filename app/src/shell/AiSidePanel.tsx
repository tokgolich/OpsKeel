import { useEffect, useRef } from "react";
import type {
  AgentRunDetail,
  AgentRunEventPayload,
  AgentRunSummary,
  ModelProviderView,
  PageId,
  RuntimeKind,
} from "../bridge";
import { Icon, OpsKeelLogo } from "./Icons";
import type { AiPanelMode } from "./layout";
import { getPageLabel } from "./navigation";

export interface AiSidePanelProps {
  mode: AiPanelMode;
  runtime?: RuntimeKind;
  currentPage: PageId;
  contextLabel: string;
  draft: string;
  showStatusBar: boolean;
  activeProvider?: ModelProviderView | null;
  activeRun?: AgentRunSummary | null;
  activeRunDetail?: AgentRunDetail | null;
  activeRunEvents?: AgentRunEventPayload[];
  capturedExcerpt?: { text: string; source: string } | null;
  onDraftChange: (value: string) => void;
  onSendQuick?: () => void;
  onStopRun?: (runId: string) => void;
  onClearCapturedExcerpt?: () => void;
  onClose: () => void;
  onExpandFullPage: () => void;
  onOpenModelSettings: () => void;
  onOpenApprovals?: () => void;
}

export function AiSidePanel({
  mode,
  runtime = "browser",
  currentPage,
  contextLabel,
  draft,
  showStatusBar,
  activeProvider = null,
  activeRun = null,
  activeRunDetail = null,
  activeRunEvents = [],
  capturedExcerpt = null,
  onDraftChange,
  onSendQuick,
  onStopRun,
  onClearCapturedExcerpt,
  onClose,
  onExpandFullPage,
  onOpenModelSettings,
  onOpenApprovals,
}: AiSidePanelProps) {
  const closeBtnRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    if (mode === "overlay") {
      closeBtnRef.current?.focus();
    }
  }, [mode]);

  if (mode === "closed") {
    return null;
  }

  const isOverlay = mode === "overlay";
  const pageTitle = getPageLabel(currentPage);
  const isDesktop = runtime === "desktop";
  const canSend =
    isDesktop &&
    Boolean(activeProvider) &&
    Boolean(onSendQuick) &&
    draft.trim().length > 0 &&
    activeRun?.status !== "running";

  return (
    <>
      {isOverlay && (
        <div
          className="ok-ai-backdrop"
          aria-hidden="true"
          onClick={onClose}
        />
      )}
      <aside
        id="opskeel-ai-sidebar"
        className={[
          "ok-ai-side",
          isOverlay ? "ok-ai-side--overlay" : "ok-ai-side--docked",
          isOverlay && !showStatusBar ? "ok-ai-side--no-foot" : "",
        ]
          .filter(Boolean)
          .join(" ")}
        role={isOverlay ? "dialog" : "complementary"}
        aria-modal={isOverlay ? "true" : undefined}
        aria-label="AI 助手侧栏"
      >
        <div className="ok-workhead">
          <div className="ok-row">
            <Icon name="Sparkles" size={16} className="ok-accent-text" />
            <strong>AI 助手</strong>
            <span className="ok-tag ok-tag--muted">
              {isOverlay ? "覆盖模式" : "并排模式"}
            </span>
          </div>
          <div className="ok-tools">
            <button
              type="button"
              className="ok-icon-btn"
              aria-label="打开完整 AI 助手页"
              title="打开完整 AI 助手页"
              onClick={onExpandFullPage}
            >
              <Icon name="Maximize2" size={15} />
            </button>
            <button
              ref={closeBtnRef}
              type="button"
              className="ok-icon-btn"
              aria-label="收起 AI 侧栏"
              title="收起 AI 侧栏 (Esc)"
              onClick={onClose}
            >
              <Icon name="X" size={16} />
            </button>
          </div>
        </div>

        <div className="ok-ai-side__body">
          <div className="ok-tag ok-tag--blue ok-ai-side__context">
            <span>上下文 · {contextLabel || pageTitle}</span>
          </div>

          {capturedExcerpt && (
            <div className="ok-inset ok-small">
              <div className="ok-between">
                <strong>脱敏摘录 · {capturedExcerpt.source}</strong>
                {onClearCapturedExcerpt && (
                  <button
                    type="button"
                    className="ok-link-btn"
                    onClick={onClearCapturedExcerpt}
                  >
                    清除
                  </button>
                )}
              </div>
              <pre className="ok-license-pre ok-max-h-120 ok-mt-4">
                {capturedExcerpt.text.slice(0, 600)}
              </pre>
            </div>
          )}

          {activeRun ? (
            <div className="ok-stack-sm">
              <div className="ok-between">
                <span className="ok-small">
                  <strong>任务 #{activeRun.runId.slice(0, 8)}</strong>
                </span>
                <div className="ok-tools">
                  <span
                    className={`ok-tag ok-tag--${
                      activeRun.status === "completed"
                        ? "green"
                        : activeRun.status === "running"
                          ? "blue"
                          : "amber"
                    }`}
                  >
                    {activeRun.status}
                  </span>
                  {activeRun.status === "running" && onStopRun && (
                    <button
                      type="button"
                      className="ok-btn ok-btn--danger ok-btn--sm"
                      onClick={() => onStopRun(activeRun.runId)}
                    >
                      停止
                    </button>
                  )}
                </div>
              </div>

              {activeRunEvents.slice(-6).map((payload, idx) => {
                const ev = payload.event;
                const label =
                  "capability_id" in ev ? ev.capability_id : ev.type;
                const summary =
                  ev.type === "tool_call_succeeded"
                    ? ev.output_preview
                    : ev.type === "tool_call_denied"
                      ? ev.reason
                      : ev.type === "tool_call_failed"
                        ? ev.error
                        : ev.type === "plan_updated"
                          ? ev.content
                          : null;
                return (
                  <div key={idx} className="ok-inset ok-small">
                    <div className="ok-between">
                      <strong>{label}</strong>
                      {ev.type === "tool_call_awaiting_approval" &&
                        onOpenApprovals && (
                          <button
                            type="button"
                            className="ok-link-btn"
                            onClick={onOpenApprovals}
                          >
                            去审批
                          </button>
                        )}
                    </div>
                    {summary && (
                      <p className="ok-muted ok-clip">{summary.slice(0, 140)}</p>
                    )}
                  </div>
                );
              })}

              {activeRunDetail?.finalAnswer && (
                <div className="ok-inset ok-small">
                  <strong>分析结论</strong>
                  <pre className="ok-license-pre ok-max-h-220 ok-mt-4 ok-whitespace-pre-wrap">
                    {activeRunDetail.finalAnswer}
                  </pre>
                </div>
              )}
            </div>
          ) : (
            <>
              <div className="ok-row">
                <OpsKeelLogo size={24} />
                <strong>OpsKeel 内置 Agent</strong>
              </div>

              <div className="ok-note ok-note--blue">
                <Icon name="ShieldCheck" size={15} />
                <div>
                  <strong>安全隔离与按需触发</strong>
                  <p>
                    展开或收起侧栏不触发任何网络请求；发送前自动经脱敏裁剪，AI
                    永远拿不到连接明文凭据，也无权向 PTY 直接输入。
                  </p>
                </div>
              </div>
            </>
          )}

          <div className="ok-ai-side__meta">
            <button
              type="button"
              className="ok-btn ok-btn--secondary ok-btn--sm"
              onClick={onOpenModelSettings}
            >
              <Icon name="SlidersHorizontal" size={14} />
              <span>
                {activeProvider
                  ? `模型：${activeProvider.name} (${activeProvider.model})`
                  : "配置 BYOK / 本地 Ollama 模型"}
              </span>
            </button>
          </div>
        </div>

        <div className="ok-ai-side__composer">
          <div className="ok-composer">
            <textarea
              value={draft}
              onChange={(event) => onDraftChange(event.target.value)}
              onKeyDown={(e) => {
                if ((e.metaKey || e.ctrlKey) && e.key === "Enter" && canSend) {
                  e.preventDefault();
                  onSendQuick?.();
                }
              }}
              placeholder={
                activeProvider
                  ? "输入排查问题（按 Cmd/Ctrl + Enter 发送）…"
                  : "请先在模型设置配置 Ollama 或 BYOK 接口…"
              }
              aria-label="AI 助手草稿输入"
              rows={3}
            />
            <div className="ok-between">
              <span className="ok-muted ok-small ok-clip">
                {activeProvider ? activeProvider.model : "模型：未配置"}
              </span>
              <button
                type="button"
                className="ok-btn ok-btn--primary ok-btn--icon-sm"
                disabled={!canSend}
                aria-label="发送给内置 Agent"
                title={
                  canSend
                    ? "发送到内置 Agent"
                    : "需先在桌面端配置模型提供方并输入内容"
                }
                onClick={() => onSendQuick?.()}
              >
                <Icon name="ArrowUp" size={14} />
              </button>
            </div>
          </div>
        </div>
      </aside>
    </>
  );
}
