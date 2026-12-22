import {
  formatEnvironmentLabel,
  formatEnvironmentTone,
} from "../../bridge";
import { Icon } from "../../shell";
import type { SplitWorkspaceState, WorkspaceTab } from "./workspaceTabs";

export interface WorkspaceTabBarProps {
  state: SplitWorkspaceState;
  label: string;
  onSelectTab: (tabId: string) => void;
  onCloseTab: (tabId: string) => void;
  onAddTab: () => void;
  onToggleSplit: () => void;
}

export function WorkspaceTabBar({
  state,
  label,
  onSelectTab,
  onCloseTab,
  onAddTab,
  onToggleSplit,
}: WorkspaceTabBarProps) {
  const activeTabId =
    state.splitEnabled && state.focusedPane === "right" && state.rightTabId
      ? state.rightTabId
      : state.leftTabId;

  function renderPaneBadge(tab: WorkspaceTab) {
    if (!state.splitEnabled) {
      return null;
    }
    if (tab.id === state.leftTabId) {
      return <span className="ok-tab-chip__pane">左</span>;
    }
    if (tab.id === state.rightTabId) {
      return <span className="ok-tab-chip__pane">右</span>;
    }
    return null;
  }

  return (
    <div className="ok-tabbar" role="tablist" aria-label={label}>
      <div className="ok-tabbar__list">
        {state.tabs.map((tab) => {
          const isFocused = tab.id === activeTabId;
          const isVisibleInSplit =
            state.splitEnabled &&
            (tab.id === state.leftTabId || tab.id === state.rightTabId);
          const envTone = formatEnvironmentTone(tab.environment);
          return (
            <div
              key={tab.id}
              className={[
                "ok-tab-chip",
                isFocused ? "ok-tab-chip--active" : "",
                !isFocused && isVisibleInSplit ? "ok-tab-chip--visible" : "",
              ]
                .filter(Boolean)
                .join(" ")}
            >
              <button
                type="button"
                role="tab"
                aria-selected={isFocused}
                className="ok-tab-chip__btn"
                onClick={() => onSelectTab(tab.id)}
                title={`${tab.title} · ${formatEnvironmentLabel(tab.environment)} · rev #${tab.revision}`}
              >
                <span
                  className={`ok-env-dot ok-env-dot--${envTone}`}
                  aria-hidden="true"
                />
                {renderPaneBadge(tab)}
                <span className="ok-clip">{tab.title}</span>
                {tab.dirty && (
                  <span
                    className="ok-tab-chip__dirty"
                    title="含未清空草稿"
                    aria-label="含草稿"
                  />
                )}
                {tab.dbSessionId && (
                  <span className="ok-tag ok-tag--blue ok-tag--xs">TX</span>
                )}
                {tab.ptySessionId && (
                  <span className="ok-tag ok-tag--green ok-tag--xs">PTY</span>
                )}
              </button>
              <button
                type="button"
                className="ok-tab-chip__close"
                aria-label={`关闭标签 ${tab.title}`}
                onClick={(event) => {
                  event.stopPropagation();
                  onCloseTab(tab.id);
                }}
              >
                <Icon name="X" size={12} />
              </button>
            </div>
          );
        })}

        <button
          type="button"
          className="ok-icon-btn ok-icon-btn--sm"
          aria-label="新建工作区标签"
          title="新建独立标签（可打开不同连接对比）"
          onClick={onAddTab}
        >
          <Icon name="Plus" size={14} />
        </button>
      </div>

      <div className="ok-tabbar__actions">
        <button
          type="button"
          className={
            state.splitEnabled
              ? "ok-btn ok-btn--secondary ok-btn--sm ok-accent-text"
              : "ok-btn ok-btn--ghost ok-btn--sm"
          }
          aria-pressed={state.splitEnabled}
          onClick={onToggleSplit}
          title="切换左右分屏模式（各面板独立持有连接与环境标签）"
        >
          <Icon name="Columns2" size={14} />
          <span>{state.splitEnabled ? "退出分屏" : "左右分屏"}</span>
        </button>
      </div>
    </div>
  );
}
