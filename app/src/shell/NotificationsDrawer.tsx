import {
  backendEnvToTag,
  formatEnvironmentLabel,
  type PendingApprovalsSnapshot,
  type Resource,
  type RuntimeKind,
} from "../bridge";
import type { UpdaterControllerApi } from "../updater";
import { UpdateBanner } from "../updater";
import { FocusTrapDialog } from "./FocusTrapDialog";
import { Icon } from "./Icons";

export interface NotificationsDrawerProps {
  runtime?: RuntimeKind;
  updater: UpdaterControllerApi;
  preferencesWarning: string | null;
  auditBlockedBanner?: string | null;
  pendingApprovals?: Resource<PendingApprovalsSnapshot>;
  onDismissPreferencesWarning: () => void;
  onDismissAuditBanner?: () => void;
  onOpenAbout: () => void;
  onOpenApprovals: () => void;
  onClose: () => void;
}

export function NotificationsDrawer({
  runtime = "browser",
  updater,
  preferencesWarning,
  auditBlockedBanner,
  pendingApprovals,
  onDismissPreferencesWarning,
  onDismissAuditBanner,
  onOpenAbout,
  onOpenApprovals,
  onClose,
}: NotificationsDrawerProps) {
  const updaterState = updater.state;
  const hasBannerState =
    updaterState.kind === "available" ||
    updaterState.kind === "downloading" ||
    updaterState.kind === "ready-to-restart" ||
    updaterState.kind === "error";

  const pendingItems =
    pendingApprovals?.status === "ready" ? pendingApprovals.data.items : [];

  return (
    <FocusTrapDialog
      title="通知与更新"
      subtitle="应用更新、审计告警与实时审批待办（通知不携带原文）"
      variant="drawer"
      onClose={onClose}
      footer={
        <div className="ok-tools ok-tools--end">
          <button
            type="button"
            className="ok-btn ok-btn--secondary"
            onClick={() => {
              onClose();
              onOpenAbout();
            }}
          >
            前往关于与更新
          </button>
          <button
            type="button"
            className="ok-btn ok-btn--primary"
            onClick={onClose}
          >
            关闭
          </button>
        </div>
      }
    >
      <div className="ok-stack">
        {auditBlockedBanner && (
          <section className="ok-note ok-note--red" role="alert">
            <Icon name="TriangleAlert" size={16} />
            <div className="ok-stack-sm">
              <strong>审计写入失败阻断</strong>
              <p>{auditBlockedBanner}</p>
              {onDismissAuditBanner && (
                <div>
                  <button
                    type="button"
                    className="ok-btn ok-btn--secondary ok-btn--sm"
                    onClick={onDismissAuditBanner}
                  >
                    已核对并关闭
                  </button>
                </div>
              )}
            </div>
          </section>
        )}

        <section className="ok-section-card">
          <div className="ok-between">
            <h3>应用更新</h3>
            <span className="ok-tag ok-tag--blue">
              {updaterState.kind === "available"
                ? `发现 v${updaterState.version}`
                : updaterState.kind === "downloading"
                  ? "下载中"
                  : updaterState.kind === "ready-to-restart"
                    ? "等待重启"
                    : updaterState.kind === "error"
                      ? "检查异常"
                      : updaterState.kind === "unsupported"
                        ? "仅桌面端"
                        : updaterState.kind === "up-to-date"
                          ? "已是最新"
                          : "空闲"}
            </span>
          </div>
          {hasBannerState ? (
            <UpdateBanner updater={updater} />
          ) : (
            <p className="ok-muted">
              {updaterState.kind === "unsupported"
                ? updaterState.reason
                : updaterState.kind === "up-to-date"
                  ? "当前桌面端已是最新版本。"
                  : updaterState.kind === "checking"
                    ? "正在检查是否有新版本……"
                    : "当前无待处理的更新提示，可在「设置 → 关于 OpsKeel」随时手动检查。"}
            </p>
          )}
        </section>

        {preferencesWarning && (
          <section className="ok-note ok-note--amber" role="status">
            <Icon name="TriangleAlert" size={16} />
            <div className="ok-stack-sm">
              <strong>本地外观偏好提示</strong>
              <p>{preferencesWarning}</p>
              <div>
                <button
                  type="button"
                  className="ok-btn ok-btn--secondary ok-btn--sm"
                  onClick={onDismissPreferencesWarning}
                >
                  知道了
                </button>
              </div>
            </div>
          </section>
        )}

        <section className="ok-section-card">
          <div className="ok-between">
            <h3>审批待办提醒</h3>
            <span
              className={
                pendingItems.length > 0
                  ? "ok-tag ok-tag--amber"
                  : runtime === "desktop"
                    ? "ok-tag ok-tag--green"
                    : "ok-tag ok-tag--muted"
              }
            >
              {runtime === "browser"
                ? "浏览器预览"
                : pendingItems.length > 0
                  ? `${pendingItems.length} 条待处理`
                  : "队列空闲"}
            </span>
          </div>
          {runtime === "browser" ? (
            <p className="ok-muted">
              当前为浏览器预览模式，实时审批队列仅在 Tauri 桌面运行时可用。
            </p>
          ) : pendingItems.length === 0 ? (
            <p className="ok-muted">
              当前无待处理的高风险审批请求。新审批到达时仅更新待办角标，不会抢占输入焦点。
            </p>
          ) : (
            <div className="ok-stack-sm">
              {pendingItems.slice(0, 5).map((item) => (
                <div key={item.invocationId} className="ok-inset">
                  <div className="ok-between">
                    <strong className="ok-small">
                      {item.capability} · {item.connectionName || "全局"}
                    </strong>
                    <span className="ok-tag ok-tag--red">{item.riskLevel}</span>
                  </div>
                  <span className="ok-muted ok-small">
                    {item.principalLabel} ·{" "}
                    {formatEnvironmentLabel(backendEnvToTag(item.environment))}
                  </span>
                </div>
              ))}
            </div>
          )}
          <div>
            <button
              type="button"
              className="ok-btn ok-btn--secondary ok-btn--sm"
              onClick={() => {
                onClose();
                onOpenApprovals();
              }}
            >
              前往操作审批
            </button>
          </div>
        </section>
      </div>
    </FocusTrapDialog>
  );
}
