import type { Resource, RuntimeKind, RuntimeStatus } from "../bridge";
import { Icon } from "./Icons";

export interface StatusBarProps {
  visible: boolean;
  runtime: RuntimeKind;
  versionResource: Resource<string>;
  runtimeStatus?: Resource<RuntimeStatus>;
  pendingApprovalCount?: number;
  activeRequestCount?: number;
  auditBlocked?: boolean;
  onOpenAbout: () => void;
  onOpenApprovals?: () => void;
}

export function StatusBar({
  visible,
  runtime,
  versionResource,
  runtimeStatus,
  pendingApprovalCount = 0,
  activeRequestCount = 0,
  auditBlocked = false,
  onOpenAbout,
  onOpenApprovals,
}: StatusBarProps) {
  if (!visible) {
    return null;
  }

  let versionLabel = "读取版本中…";
  let versionClass = "ok-statusbar__version";
  let versionTitle = "点击查看关于 OpsKeel 与更新状态";

  if (versionResource.status === "ready") {
    versionLabel = `v${versionResource.data}`;
  } else if (versionResource.status === "unavailable") {
    versionLabel = "预览态（无桌面版本）";
    versionTitle = versionResource.reason;
  } else if (versionResource.status === "error") {
    versionLabel = "版本读取失败";
    versionClass = "ok-statusbar__version ok-statusbar__version--error";
    versionTitle = versionResource.message;
  }

  let safetyText = "浏览器预览 · 仅离线外壳";
  let safetyClass = "ok-statusbar__item ok-statusbar__safe";

  if (auditBlocked) {
    safetyText = "审计写入阻断告警";
    safetyClass = "ok-statusbar__item ok-error-text";
  } else if (runtime === "desktop") {
    if (runtimeStatus?.status === "ready") {
      safetyText = runtimeStatus.data.desktopApproverOnline
        ? "策略引擎已就绪 · 审批在线 · 默认只读"
        : "策略引擎已就绪 · 审批离线";
    } else if (runtimeStatus?.status === "error") {
      safetyText = "后端初始化异常";
      safetyClass = "ok-statusbar__item ok-error-text";
    } else {
      safetyText = "正在连接桌面后端…";
    }
  }

  return (
    <footer className="ok-statusbar" aria-label="状态栏">
      <div className="ok-statusbar__group">
        <span className={safetyClass}>
          <Icon name={auditBlocked ? "TriangleAlert" : "ShieldCheck"} size={13} />
          <span>{safetyText}</span>
        </span>
        {pendingApprovalCount > 0 && onOpenApprovals && (
          <>
            <span className="ok-statusbar__sep" aria-hidden="true" />
            <button
              type="button"
              className="ok-statusbar__version ok-amber-text"
              onClick={onOpenApprovals}
              title="查看待处理审批队列"
            >
              待审批 {pendingApprovalCount}
            </button>
          </>
        )}
        {activeRequestCount > 0 && (
          <>
            <span className="ok-statusbar__sep" aria-hidden="true" />
            <span className="ok-statusbar__item ok-accent-text">
              <Icon name="RefreshCw" size={12} />
              <span>执行中 ({activeRequestCount})</span>
            </span>
          </>
        )}
        <span className="ok-statusbar__sep" aria-hidden="true" />
        <span className="ok-statusbar__item ok-hide-narrow">
          <Icon name="HardDrive" size={13} />
          <span>本地工作区</span>
        </span>
      </div>

      <div className="ok-statusbar__group">
        <span className="ok-statusbar__item">
          {runtime === "desktop" ? "桌面运行时" : "浏览器预览"}
        </span>
        <span className="ok-statusbar__sep" aria-hidden="true" />
        <button
          type="button"
          className={versionClass}
          title={versionTitle}
          onClick={onOpenAbout}
        >
          {versionLabel}
        </button>
      </div>
    </footer>
  );
}
