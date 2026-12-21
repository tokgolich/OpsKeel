import { RELEASES_PAGE_URL } from "./controller";
import type { UpdaterControllerApi } from "./types";

export interface UpdateCheckControlProps {
  updater: UpdaterControllerApi;
}

function formatCheckedTime(iso: string): string {
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) {
    return iso;
  }
  return parsed.toLocaleTimeString("zh-CN", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

/**
 * 手动检查更新控件：
 * 可直接挂载于工程骨架页，后续无缝迁入「设置 → 关于 OpsKeel」。
 */
export function UpdateCheckControl({ updater }: UpdateCheckControlProps) {
  const { state, checkNow } = updater;

  const isBusy =
    state.kind === "checking" ||
    state.kind === "downloading" ||
    state.kind === "ready-to-restart";
  const isDisabled = isBusy || state.kind === "unsupported";

  const buttonLabel =
    state.kind === "checking"
      ? "正在检查……"
      : state.kind === "downloading"
        ? "正在下载……"
        : state.kind === "unsupported"
          ? "仅桌面端支持检查更新"
          : "检查更新";

  let statusText = "通过 HTTPS 与 Minisign 签名保护，仅在人工确认后下载安装。";
  if (state.kind === "unsupported") {
    statusText = state.reason;
  } else if (state.kind === "checking") {
    statusText = state.silent ? "正在静默检查更新……" : "正在连接更新源检查新版本……";
  } else if (state.kind === "up-to-date") {
    statusText = `当前已是最新版本（检查时间 ${formatCheckedTime(state.checkedAt)}）`;
  } else if (state.kind === "available") {
    statusText = `发现新版本 v${state.version}，请在上方确认是否下载安装。`;
  } else if (state.kind === "downloading") {
    statusText =
      typeof state.percent === "number"
        ? `正在下载 v${state.version}（${state.percent}%）……`
        : `正在下载 v${state.version}……`;
  } else if (state.kind === "ready-to-restart") {
    statusText = `v${state.version} 已安装完成，等待重启应用。`;
  } else if (state.kind === "error") {
    statusText = state.message;
  }

  return (
    <div className="updater-control" aria-label="应用更新检查">
      <div className="updater-control__row">
        <button
          type="button"
          className="updater-btn updater-btn--secondary"
          disabled={isDisabled}
          onClick={() => void checkNow()}
        >
          {buttonLabel}
        </button>
        <a
          className="updater-control__link"
          href={RELEASES_PAGE_URL}
          target="_blank"
          rel="noopener noreferrer"
        >
          查看历史版本
        </a>
      </div>
      <p className="updater-control__status" aria-live="polite">
        {statusText}
      </p>
    </div>
  );
}
