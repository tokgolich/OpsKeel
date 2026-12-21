import { useEffect, useRef } from "react";
import type { PageId } from "../bridge";
import { Icon, OpsKeelLogo } from "./Icons";
import type { AiPanelMode } from "./layout";
import { getPageLabel } from "./navigation";

export interface AiSidePanelProps {
  mode: AiPanelMode;
  currentPage: PageId;
  contextLabel: string;
  draft: string;
  showStatusBar: boolean;
  onDraftChange: (value: string) => void;
  onClose: () => void;
  onExpandFullPage: () => void;
  onOpenModelSettings: () => void;
}

export function AiSidePanel({
  mode,
  currentPage,
  contextLabel,
  draft,
  showStatusBar,
  onDraftChange,
  onClose,
  onExpandFullPage,
  onOpenModelSettings,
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

          <div className="ok-row">
            <OpsKeelLogo size={24} />
            <strong>OpsKeel AI 助手</strong>
          </div>

          <div className="ok-note ok-note--blue">
            <Icon name="Info" size={15} />
            <div>
              <strong>模型与 Agent 尚未接入</strong>
              <p>
                展开或关闭 AI 侧栏不会触发任何网络或模型请求。接入本地模型（Ollama）或
                BYOK 兼容接口后，可在此对当前页面上下文发起只读分析。
              </p>
            </div>
          </div>

          <div className="ok-ai-side__meta">
            <div className="ok-kv-compact">
              <span>共享位置</span>
              <span>与「AI 助手」主页面共享草稿与上下文</span>
              <span>凭据隔离</span>
              <span>仅传连接引用，敏感输出先经后端脱敏</span>
              <span>操作授权</span>
              <span>工具调用保留自动主体，受策略与审批约束</span>
            </div>
            <button
              type="button"
              className="ok-btn ok-btn--secondary ok-btn--sm"
              onClick={onOpenModelSettings}
            >
              <Icon name="SlidersHorizontal" size={14} />
              <span>查看 AI 与模型设置</span>
            </button>
          </div>
        </div>

        <div className="ok-ai-side__composer">
          <div className="ok-composer">
            <textarea
              value={draft}
              onChange={(event) => onDraftChange(event.target.value)}
              placeholder="在此编写问题草稿（模型接入前不会发送）…"
              aria-label="AI 助手草稿输入"
              rows={3}
            />
            <div className="ok-between">
              <span className="ok-muted ok-small">模型：未配置</span>
              <button
                type="button"
                className="ok-btn ok-btn--primary ok-btn--icon-sm"
                disabled
                aria-label="发送（模型尚未接入）"
                title="AI 模型尚未接入，暂不可发送"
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
