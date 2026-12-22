import { formatBytes, RELEASES_PAGE_URL } from "./controller";
import type { UpdaterControllerApi } from "./types";

export interface UpdateBannerProps {
  updater: UpdaterControllerApi;
  blockingReasons?: string[];
}

function formatPublishDate(rawDate?: string): string | null {
  if (!rawDate) {
    return null;
  }
  const parsed = new Date(rawDate);
  if (Number.isNaN(parsed.getTime())) {
    return rawDate;
  }
  return parsed.toLocaleDateString("zh-CN", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  });
}

/**
 * 顶部更新提示条 / 升级交互卡片：
 * 仅在发现新版本、下载中、等待重启或手动检查报错时展示，静默检查失败不打扰用户。
 */
export function UpdateBanner({
  updater,
  blockingReasons = [],
}: UpdateBannerProps) {
  const { state, downloadAndInstall, restartNow, dismissForSession, checkNow } =
    updater;

  if (
    state.kind === "idle" ||
    state.kind === "unsupported" ||
    state.kind === "checking" ||
    state.kind === "up-to-date"
  ) {
    return null;
  }

  if (state.kind === "available") {
    const formattedDate = formatPublishDate(state.date);
    return (
      <section
        className="updater-banner updater-banner--available"
        role="region"
        aria-label="发现新版本"
      >
        <div className="updater-banner__header">
          <div className="updater-banner__title-group">
            <span className="updater-badge updater-badge--info">新版本可用</span>
            <strong className="updater-banner__title">
              OpsKeel v{state.version}
            </strong>
            <span className="updater-banner__versions">
              当前 v{state.currentVersion}
              {formattedDate ? ` · 发布于 ${formattedDate}` : ""}
            </span>
          </div>
          <div className="updater-banner__actions">
            <button
              type="button"
              className="updater-btn updater-btn--primary"
              onClick={() => void downloadAndInstall()}
            >
              下载并安装
            </button>
            <button
              type="button"
              className="updater-btn updater-btn--secondary"
              onClick={() => void dismissForSession()}
            >
              稍后提醒
            </button>
          </div>
        </div>
        {state.body && state.body.trim().length > 0 && (
          <div className="updater-banner__notes" aria-label="更新说明">
            <p className="updater-banner__notes-label">更新说明</p>
            <pre className="updater-banner__notes-body">{state.body}</pre>
          </div>
        )}
        <p className="updater-banner__hint">
          安装包将通过 HTTPS 下载并完成内置公钥 Minisign 签名校验，仅在您点击确认后开始。
        </p>
      </section>
    );
  }

  if (state.kind === "downloading") {
    const hasPercent = typeof state.percent === "number";
    const progressText = state.total
      ? `${formatBytes(state.downloaded)} / ${formatBytes(state.total)}（${state.percent ?? 0}%）`
      : `已下载 ${formatBytes(state.downloaded)}`;

    return (
      <section
        className="updater-banner updater-banner--downloading"
        role="status"
        aria-live="polite"
      >
        <div className="updater-banner__header">
          <div className="updater-banner__title-group">
            <span className="updater-badge updater-badge--info">正在更新</span>
            <strong className="updater-banner__title">
              正在下载并校验 v{state.version}
            </strong>
          </div>
          <span className="updater-banner__versions">{progressText}</span>
        </div>
        <div
          className="updater-progress"
          role="progressbar"
          aria-label="更新包下载进度"
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={hasPercent ? state.percent : undefined}
        >
          <div
            className={
              hasPercent
                ? "updater-progress__bar"
                : "updater-progress__bar updater-progress__bar--indeterminate"
            }
            style={hasPercent ? { width: `${state.percent}%` } : undefined}
          />
        </div>
      </section>
    );
  }

  if (state.kind === "ready-to-restart") {
    return (
      <section
        className="updater-banner updater-banner--ready"
        role="status"
        aria-live="polite"
      >
        <div className="updater-banner__header">
          <div className="updater-banner__title-group">
            <span className="updater-badge updater-badge--success">
              {state.restartBlocked ? "等待重启" : "安装完成"}
            </span>
            <strong className="updater-banner__title">
              OpsKeel v{state.version} 已准备就绪
            </strong>
          </div>
          <div className="updater-banner__actions">
            <button
              type="button"
              className="updater-btn updater-btn--primary"
              onClick={() => void restartNow()}
            >
              立即重启
            </button>
          </div>
        </div>
        {state.message && (
          <p className="updater-banner__hint">{state.message}</p>
        )}
        {blockingReasons.length > 0 && (
          <p className="updater-banner__hint">
            当前活跃任务暂缓重启：{blockingReasons.join("、")}
          </p>
        )}
      </section>
    );
  }

  return (
    <section
      className="updater-banner updater-banner--error"
      role="alert"
    >
      <div className="updater-banner__header">
        <div className="updater-banner__title-group">
          <span className="updater-badge updater-badge--error">更新未完成</span>
          <span className="updater-banner__error-text">{state.message}</span>
        </div>
        <div className="updater-banner__actions">
          {state.retryable && (
            <button
              type="button"
              className="updater-btn updater-btn--primary"
              onClick={() => void checkNow()}
            >
              重试
            </button>
          )}
          {state.manualDownloadRecommended && (
            <a
              className="updater-btn updater-btn--secondary"
              href={RELEASES_PAGE_URL}
              target="_blank"
              rel="noopener noreferrer"
            >
              前往 Releases
            </a>
          )}
          <button
            type="button"
            className="updater-btn updater-btn--ghost"
            onClick={() => void dismissForSession()}
          >
            关闭
          </button>
        </div>
      </div>
    </section>
  );
}
