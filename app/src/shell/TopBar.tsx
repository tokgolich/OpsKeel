import type { RefObject } from "react";
import type { PageId, RuntimeKind, SettingsSectionId } from "../bridge";
import { Icon } from "./Icons";
import { getPageLabel, getSettingsSectionLabel } from "./navigation";
import type { ResolvedTheme } from "./preferences";

export interface TopBarProps {
  currentPage: PageId;
  settingsSection: SettingsSectionId;
  runtime: RuntimeKind;
  resolvedTheme: ResolvedTheme;
  aiSideActive: boolean;
  hasNotificationDot: boolean;
  isMac: boolean;
  quickAccessBtnRef: RefObject<HTMLButtonElement | null>;
  aiToggleBtnRef: RefObject<HTMLButtonElement | null>;
  onOpenQuickAccess: () => void;
  onToggleTheme: () => void;
  onOpenNotifications: () => void;
  onToggleAiSide: () => void;
}

export function TopBar({
  currentPage,
  settingsSection,
  runtime,
  resolvedTheme,
  aiSideActive,
  hasNotificationDot,
  isMac,
  quickAccessBtnRef,
  aiToggleBtnRef,
  onOpenQuickAccess,
  onToggleTheme,
  onOpenNotifications,
  onToggleAiSide,
}: TopBarProps) {
  const pageLabel = getPageLabel(currentPage);
  const subLabel =
    currentPage === "settings"
      ? getSettingsSectionLabel(settingsSection)
      : null;

  const shortcutLabel = isMac ? "⌘ K" : "Ctrl K";
  const nextThemeLabel =
    resolvedTheme === "dark" ? "切换到浅色主题" : "切换到深色主题";

  return (
    <header className="ok-topbar" aria-label="顶部工具栏">
      <div className="ok-topbar__left">
        <span className="ok-breadcrumb" aria-label="当前位置">
          <Icon name="PanelsTopLeft" size={15} className="ok-muted" />
          <span className="ok-breadcrumb__root">本地工作区</span>
          <Icon name="ChevronRight" size={13} className="ok-muted" />
          <strong className="ok-breadcrumb__current">{pageLabel}</strong>
          {subLabel && (
            <>
              <Icon name="ChevronRight" size={13} className="ok-muted ok-hide-narrow" />
              <span className="ok-breadcrumb__sub ok-hide-narrow">{subLabel}</span>
            </>
          )}
        </span>

        {runtime === "browser" && (
          <span
            className="ok-tag ok-tag--amber ok-topbar__preview-tag"
            title="当前在浏览器预览，未连接 Tauri 桌面运行时"
          >
            浏览器预览
          </span>
        )}
      </div>

      <div className="ok-topbar__center">
        <button
          ref={quickAccessBtnRef}
          type="button"
          className="ok-quick-trigger"
          aria-label="打开快速访问"
          title={`快速访问 (${shortcutLabel})`}
          onClick={onOpenQuickAccess}
        >
          <Icon name="Search" size={14} />
          <span className="ok-quick-trigger__text">搜索页面、操作…</span>
          <kbd className="ok-kbd">{shortcutLabel}</kbd>
        </button>
      </div>

      <div className="ok-topbar__right">
        <button
          type="button"
          className="ok-icon-btn"
          aria-label={nextThemeLabel}
          title={`${nextThemeLabel} (${isMac ? "⌘⇧L" : "Ctrl+Shift+L"})`}
          onClick={onToggleTheme}
        >
          <Icon name={resolvedTheme === "dark" ? "Sun" : "Moon"} size={17} />
        </button>

        <button
          type="button"
          className="ok-icon-btn ok-bell-btn"
          aria-label={hasNotificationDot ? "通知与更新（有新动态）" : "通知与更新"}
          title="通知与更新"
          onClick={onOpenNotifications}
        >
          <Icon name="Bell" size={17} />
          {hasNotificationDot && (
            <span className="ok-bell-btn__dot" aria-hidden="true" />
          )}
        </button>

        <span className="ok-topbar__sep" aria-hidden="true" />

        <button
          ref={aiToggleBtnRef}
          type="button"
          className={
            aiSideActive
              ? "ok-btn ok-btn--ai ok-btn--ai-active"
              : "ok-btn ok-btn--ai"
          }
          aria-expanded={aiSideActive}
          aria-controls="opskeel-ai-sidebar"
          aria-label={aiSideActive ? "收起 AI 侧栏" : "展开 AI 侧栏"}
          onClick={onToggleAiSide}
        >
          <Icon name="Sparkles" size={15} />
          <span className="ok-ai-btn-label">AI 助手</span>
        </button>
      </div>
    </header>
  );
}
