import type { UpdaterControllerApi } from "../updater";
import { UpdateBanner } from "../updater";
import { FocusTrapDialog } from "./FocusTrapDialog";
import { Icon } from "./Icons";

export interface NotificationsDrawerProps {
  updater: UpdaterControllerApi;
  preferencesWarning: string | null;
  onDismissPreferencesWarning: () => void;
  onOpenAbout: () => void;
  onOpenApprovals: () => void;
  onClose: () => void;
}

export function NotificationsDrawer({
  updater,
  preferencesWarning,
  onDismissPreferencesWarning,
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

  return (
    <FocusTrapDialog
      title="通知与更新"
      subtitle="应用更新、本地存储告警与审批提醒状态"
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
            <span className="ok-tag ok-tag--muted">尚未接入</span>
          </div>
          <p className="ok-muted">
            实时审批队列与桌面受限通知通道尚未接入。待接入后，来自内置
            Agent、CLI 或 MCP 客户端的高风险待办将在此同步提醒（且不抢占当前输入焦点）。
          </p>
          <div>
            <button
              type="button"
              className="ok-btn ok-btn--secondary ok-btn--sm"
              onClick={() => {
                onClose();
                onOpenApprovals();
              }}
            >
              查看操作审批页
            </button>
          </div>
        </section>
      </div>
    </FocusTrapDialog>
  );
}
