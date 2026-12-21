import { OFFLINE_SERVICE_RESOURCES } from "../../bridge";
import { Icon, OpsKeelLogo } from "../../shell";
import { ServiceStatusCard } from "../common/ServiceStatusCard";

export interface AiPageProps {
  contextLabel: string;
  draft: string;
  onDraftChange: (value: string) => void;
  onClearDraft: () => void;
  onOpenModelSettings: () => void;
}

export function AiPage({
  contextLabel,
  draft,
  onDraftChange,
  onClearDraft,
  onOpenModelSettings,
}: AiPageProps) {
  return (
    <div className="ok-split">
      <aside className="ok-pane" aria-label="AI 会话列表">
        <button
          type="button"
          className="ok-btn ok-btn--secondary ok-full-width"
          onClick={onClearDraft}
        >
          <Icon name="Plus" size={14} />
          <span>清空草稿 / 新会话</span>
        </button>

        <div className="ok-pane__group">会话历史</div>
        <div className="ok-pane__empty-hint">
          会话持久化与模型运行时尚未接入，暂无历史对话。
        </div>

        <hr className="ok-hr" />
        <button
          type="button"
          className="ok-pane-item"
          onClick={onOpenModelSettings}
        >
          <Icon name="SlidersHorizontal" size={15} />
          <span>模型与工具配置</span>
        </button>
      </aside>

      <div className="ok-workspace">
        <div className="ok-workhead">
          <div className="ok-row ok-min-w-0">
            <Icon name="Sparkles" size={16} className="ok-accent-text" />
            <strong className="ok-clip">AI 助手工作区</strong>
            <span className="ok-tag ok-tag--blue">
              上下文 · {contextLabel}
            </span>
          </div>
          <button
            type="button"
            className="ok-btn ok-btn--secondary ok-btn--sm"
            onClick={onOpenModelSettings}
          >
            <Icon name="SlidersHorizontal" size={14} />
            <span>AI 与模型设置</span>
          </button>
        </div>

        <div className="ok-page-scroll">
          <div className="ok-chat-container">
            <div className="ok-chat-hero">
              <OpsKeelLogo size={46} />
              <h2>OpsKeel AI 助手</h2>
              <p className="ok-muted">
                与工作区右侧 AI 侧栏共享草稿与上下文位置；模型接入后仅在显式发送时调用。
              </p>
            </div>

            <ServiceStatusCard
              resource={OFFLINE_SERVICE_RESOURCES.aiRuntime}
              title="AI 运行时尚未接入"
              action={
                <button
                  type="button"
                  className="ok-btn ok-btn--secondary ok-btn--sm"
                  onClick={onOpenModelSettings}
                >
                  查看模型配置与执行限制
                </button>
              }
            />

            <div className="ok-note ok-note--green">
              <Icon name="ShieldCheck" size={16} />
              <div>
                <strong>AI 安全边界（Profile D）</strong>
                <p>
                  发送前由后端执行脱敏与行数/字节限制；连接切换后自动解绑旧上下文；所有工具调用保留自动主体，受策略引擎、执行步数预算与人工审批约束。
                </p>
              </div>
            </div>
          </div>
        </div>

        <div className="ok-chat-composer-bar">
          <div className="ok-chat-container ok-chat-container--tight">
            <div className="ok-composer">
              <textarea
                value={draft}
                onChange={(event) => onDraftChange(event.target.value)}
                placeholder="在此编写排查问题草稿（模型接入前不可发送）…"
                aria-label="AI 助手消息输入"
                rows={3}
              />
              <div className="ok-between">
                <div className="ok-tools">
                  <button
                    type="button"
                    className="ok-btn ok-btn--ghost ok-btn--sm"
                    disabled
                    title="连接服务尚未接入，无法附加连接上下文"
                  >
                    <Icon name="Paperclip" size={14} />
                    <span>附加上下文（未接入）</span>
                  </button>
                  <span className="ok-muted ok-small">模型：未配置</span>
                </div>
                <button
                  type="button"
                  className="ok-btn ok-btn--primary ok-btn--sm"
                  disabled
                  title="AI 模型运行时尚未接入"
                >
                  <Icon name="ArrowUp" size={14} />
                  <span>发送（未接入）</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
