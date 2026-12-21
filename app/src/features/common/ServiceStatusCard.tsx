import type { ReactNode } from "react";
import type { Resource } from "../../bridge";
import { Icon } from "../../shell";

export interface ServiceStatusCardProps<T> {
  resource: Resource<T>;
  title: string;
  compact?: boolean;
  action?: ReactNode;
}

export function ServiceStatusCard<T>({
  resource,
  title,
  compact = false,
  action,
}: ServiceStatusCardProps<T>) {
  if (resource.status === "ready") {
    return null;
  }

  let badge = "尚未接入";
  let badgeTone = "muted";
  let icon = "Info";
  let description = "";
  let dependency: string | null = null;

  if (resource.status === "unavailable") {
    badge = "尚未接入";
    badgeTone = "muted";
    icon = "Plug";
    description = resource.reason;
    dependency = resource.dependency;
  } else if (resource.status === "loading") {
    badge = "读取中";
    badgeTone = "blue";
    icon = "RefreshCw";
    description = "正在等待桌面运行时返回数据……";
  } else if (resource.status === "empty") {
    badge = "暂无记录";
    badgeTone = "muted";
    icon = "Inbox";
    description = resource.message;
  } else if (resource.status === "error") {
    badge = "读取失败";
    badgeTone = "red";
    icon = "TriangleAlert";
    description = `${resource.message}（错误码：${resource.code}）`;
  } else if (resource.status === "stale") {
    badge = "数据已过期";
    badgeTone = "amber";
    icon = "TriangleAlert";
    description = resource.reason;
  } else {
    badge = "待加载";
    badgeTone = "muted";
    icon = "Info";
    description = "选择目标后开始加载数据。";
  }

  return (
    <div
      className={
        compact
          ? "ok-status-card ok-status-card--compact"
          : "ok-status-card"
      }
      role="status"
    >
      <div className="ok-status-card__head">
        <div className="ok-row">
          <span className="ok-tile ok-tile--sm ok-tile--muted">
            <Icon name={icon} size={15} />
          </span>
          <strong>{title}</strong>
        </div>
        <span className={`ok-tag ok-tag--${badgeTone}`}>{badge}</span>
      </div>
      <p className="ok-status-card__desc">{description}</p>
      {dependency && (
        <p className="ok-status-card__dep">
          <span>前置依赖：</span>
          <code>{dependency}</code>
        </p>
      )}
      {action && <div className="ok-status-card__action">{action}</div>}
    </div>
  );
}
