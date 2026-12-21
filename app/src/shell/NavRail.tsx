import type { PageId } from "../bridge";
import { Icon, OpsKeelLogo } from "./Icons";
import type { ShellLayout } from "./layout";
import { NAV_ITEMS, type NavItemDef } from "./navigation";

export interface NavRailProps {
  currentPage: PageId;
  layout: ShellLayout;
  railExpandedPref: boolean;
  pendingApprovalCount?: number;
  onSelectPage: (page: PageId) => void;
  onOpenAbout: () => void;
  onToggleRailPref: () => void;
}

export function NavRail({
  currentPage,
  layout,
  railExpandedPref,
  pendingApprovalCount = 0,
  onSelectPage,
  onOpenAbout,
  onToggleRailPref,
}: NavRailProps) {
  const collapsed = layout.railCollapsed;

  const primaryItems = NAV_ITEMS.filter((item) => item.group === "primary");
  const workspaceItems = NAV_ITEMS.filter((item) => item.group === "workspace");
  const securityItems = NAV_ITEMS.filter((item) => item.group === "security");
  const settingsItem = NAV_ITEMS.find((item) => item.group === "bottom");

  function renderNavButton(item: NavItemDef) {
    const active = currentPage === item.id;
    const badgeCount =
      item.id === "approvals" && pendingApprovalCount > 0
        ? pendingApprovalCount
        : 0;

    return (
      <button
        key={item.id}
        type="button"
        className={active ? "ok-nav-item ok-nav-item--active" : "ok-nav-item"}
        aria-current={active ? "page" : undefined}
        aria-label={
          badgeCount > 0 ? `${item.label}（${badgeCount} 条待处理）` : item.label
        }
        title={
          badgeCount > 0 ? `${item.label}（${badgeCount} 条待处理）` : item.label
        }
        onClick={() => onSelectPage(item.id)}
      >
        <Icon name={item.icon} size={18} />
        {!collapsed && <span className="ok-nav-item__label">{item.label}</span>}
        {badgeCount > 0 && (
          <span
            className={
              collapsed
                ? "ok-nav-badge ok-nav-badge--dot"
                : "ok-nav-badge"
            }
            aria-hidden="true"
          >
            {collapsed ? "" : badgeCount > 99 ? "99+" : badgeCount}
          </span>
        )}
      </button>
    );
  }

  const toggleTitle = !layout.canToggleRail
    ? "窄窗口（≤ 1000 px）自动切换为图标导航"
    : layout.railAutoCollapsed
      ? "当前因展开 AI 侧栏自动收起，关闭侧栏或加宽窗口后将恢复展开偏好"
      : railExpandedPref
        ? "收起左侧导航栏"
        : "展开左侧导航栏";

  return (
    <aside
      className={collapsed ? "ok-rail ok-rail--collapsed" : "ok-rail"}
      aria-label="主导航"
    >
      <div className="ok-rail__top">
        <button
          type="button"
          className="ok-brand"
          aria-label="OpsKeel 返回工作台"
          title="OpsKeel · 返回工作台"
          onClick={() => onSelectPage("workbench")}
        >
          <OpsKeelLogo size={28} />
          {!collapsed && <span className="ok-brand__name">OpsKeel</span>}
        </button>

        {!collapsed && (
          <button
            type="button"
            className="ok-icon-btn ok-rail__toggle"
            aria-label="切换左侧导航栏展开状态"
            aria-expanded={!collapsed}
            disabled={!layout.canToggleRail || layout.railAutoCollapsed}
            title={toggleTitle}
            onClick={onToggleRailPref}
          >
            <Icon name="PanelLeft" size={16} />
          </button>
        )}
      </div>

      {collapsed && (
        <div className="ok-rail__collapsed-toggle">
          <button
            type="button"
            className="ok-icon-btn"
            aria-label="展开左侧导航栏"
            aria-expanded={false}
            disabled={!layout.canToggleRail || layout.railAutoCollapsed}
            title={toggleTitle}
            onClick={onToggleRailPref}
          >
            <Icon name="PanelLeft" size={16} />
          </button>
        </div>
      )}

      <nav className="ok-rail__nav" aria-label="功能入口">
        <div className="ok-rail__section">{primaryItems.map(renderNavButton)}</div>

        {!collapsed && <div className="ok-rail__group-label">工作区</div>}
        {collapsed && <div className="ok-rail__divider" aria-hidden="true" />}
        <div className="ok-rail__section">{workspaceItems.map(renderNavButton)}</div>

        {!collapsed && <div className="ok-rail__group-label">安全与集成</div>}
        {collapsed && <div className="ok-rail__divider" aria-hidden="true" />}
        <div className="ok-rail__section">{securityItems.map(renderNavButton)}</div>
      </nav>

      <div className="ok-rail__bottom">
        {settingsItem && renderNavButton(settingsItem)}
        <button
          type="button"
          className="ok-profile"
          aria-label="本地用户 · 社区版（打开关于 OpsKeel）"
          title="本地用户 · 社区版"
          onClick={onOpenAbout}
        >
          <span className="ok-profile__avatar" aria-hidden="true">
            <Icon name="UserRound" size={16} />
          </span>
          {!collapsed && (
            <>
              <span className="ok-profile__text">
                <strong>本地用户</strong>
                <small>社区版</small>
              </span>
              <Icon name="ChevronsUpDown" size={14} className="ok-muted" />
            </>
          )}
        </button>
      </div>
    </aside>
  );
}
