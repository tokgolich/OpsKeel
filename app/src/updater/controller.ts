import type {
  UpdaterAdapter,
  UpdaterController,
  UpdaterDownloadEvent,
  UpdaterHandle,
  UpdaterState,
  UseUpdaterOptions,
} from "./types";

export const RELEASES_PAGE_URL =
  "https://github.com/tokgolich/OpsKeel/releases";

export const DEFAULT_CHECK_TIMEOUT_MS = 10_000;

export const UNSUPPORTED_BROWSER_REASON =
  "当前在浏览器中预览，仅桌面端支持检查更新";

export type ManifestSecurityResult =
  | { ok: true }
  | { ok: false; message: string };

export interface FormattedUpdaterError {
  message: string;
  retryable: boolean;
  manualDownloadRecommended: boolean;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isStrictHttpsUrl(value: unknown): boolean {
  if (typeof value !== "string") {
    return false;
  }
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed !== value) {
    return false;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:") {
      return false;
    }
    if (!parsed.hostname) {
      return false;
    }
    if (parsed.username !== "" || parsed.password !== "") {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

function hasNonEmptySignature(value: unknown): boolean {
  return typeof value === "string" && value.trim().length > 0;
}

/**
 * 纵深校验更新清单原始 JSON（AC-4）：
 * 拒绝任何明文 HTTP / 非 HTTPS 下载链接或缺失签名的条目，在触发下载前直接拦截。
 */
export function validateManifestSecurity(
  rawJson?: Record<string, unknown>,
): ManifestSecurityResult {
  if (!rawJson) {
    return { ok: true };
  }

  const hasDynamicUrl = "url" in rawJson;
  const hasPlatforms = "platforms" in rawJson;

  if (!hasDynamicUrl && !hasPlatforms) {
    return {
      ok: false,
      message: "更新清单缺少下载源字段，已拒绝安装。",
    };
  }

  if (hasDynamicUrl) {
    if (!isStrictHttpsUrl(rawJson.url)) {
      return {
        ok: false,
        message: "更新源返回了不安全的非 HTTPS 下载链接，已拒绝安装。",
      };
    }
    if (!hasNonEmptySignature(rawJson.signature)) {
      return {
        ok: false,
        message: "更新清单缺少加密签名，已拒绝安装。",
      };
    }
  }

  if (hasPlatforms) {
    const platforms = rawJson.platforms;
    if (!isPlainRecord(platforms) || Object.keys(platforms).length === 0) {
      return {
        ok: false,
        message: "更新清单缺少有效的平台下载信息，已拒绝安装。",
      };
    }
    for (const entry of Object.values(platforms)) {
      if (!isPlainRecord(entry)) {
        return {
          ok: false,
          message: "更新清单包含非法平台条目，已拒绝安装。",
        };
      }
      if (!isStrictHttpsUrl(entry.url)) {
        return {
          ok: false,
          message: "更新源返回了不安全的非 HTTPS 下载链接，已拒绝安装。",
        };
      }
      if (!hasNonEmptySignature(entry.signature)) {
        return {
          ok: false,
          message: "更新清单缺少加密签名，已拒绝安装。",
        };
      }
    }
  }

  return { ok: true };
}

/**
 * 将插件底层异常转换为面向用户的清晰反馈，避免暴露底层敏感路径或堆栈。
 */
export function formatUpdaterError(err: unknown): FormattedUpdaterError {
  const raw = err instanceof Error ? err.message : String(err);
  const lower = raw.toLowerCase();

  if (
    lower.includes("signature") ||
    lower.includes("minisign") ||
    lower.includes("public key") ||
    lower.includes("pubkey") ||
    lower.includes("signed for version") ||
    lower.includes("verify")
  ) {
    return {
      message:
        "更新包签名校验未通过（签名缺失、公钥不匹配或文件被篡改），已拒绝安装并保留当前版本。",
      retryable: false,
      manualDownloadRecommended: true,
    };
  }

  if (
    lower.includes("insecure") ||
    lower.includes("https") ||
    lower.includes("protocol")
  ) {
    return {
      message: "更新源或安装包链接未使用安全的 HTTPS 协议，已拒绝更新。",
      retryable: false,
      manualDownloadRecommended: true,
    };
  }

  if (
    lower.includes(".deb") ||
    lower.includes("debinstallfailed") ||
    lower.includes("packageinstallfailed") ||
    lower.includes("invalid updater binary") ||
    lower.includes("authentication failed")
  ) {
    return {
      message:
        "当前安装包格式不支持应用内自动覆盖安装，请前往 GitHub Releases 页面手动下载新版安装包。",
      retryable: false,
      manualDownloadRecommended: true,
    };
  }

  if (
    lower.includes("json") ||
    lower.includes("deserialize") ||
    lower.includes("expected value") ||
    lower.includes("eof while parsing")
  ) {
    return {
      message:
        "更新清单格式异常，已安全中止检查。请稍后重试或前往 Releases 页面手动核验。",
      retryable: true,
      manualDownloadRecommended: true,
    };
  }

  if (
    lower.includes("timeout") ||
    lower.includes("timed out") ||
    lower.includes("network") ||
    lower.includes("dns") ||
    lower.includes("connect") ||
    lower.includes("status") ||
    lower.includes("403") ||
    lower.includes("404") ||
    lower.includes("release") ||
    lower.includes("platform")
  ) {
    return {
      message:
        "检查更新失败（网络不可达、请求超时或远端尚未发布匹配当前平台的更新清单），请稍后重试或前往 Releases 页面查看。",
      retryable: true,
      manualDownloadRecommended: true,
    };
  }

  return {
    message:
      "更新操作未能完成，当前版本保持可用。请稍后重试或前往 GitHub Releases 页面手动下载。",
    retryable: true,
    manualDownloadRecommended: true,
  };
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return "0 B";
  }
  const units = ["B", "KB", "MB", "GB"];
  let value = bytes;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return idx === 0 ? `${Math.round(value)} B` : `${value.toFixed(1)} ${units[idx]}`;
}

export interface CreateUpdaterControllerOptions
  extends Omit<UseUpdaterOptions, "autoCheckOnMount" | "adapter"> {
  adapter: UpdaterAdapter;
}

/**
 * 创建与 React 解耦的纯状态机控制器，便于复用及用 Node 原生测试直接覆盖全部分支。
 */
export function createUpdaterController(
  options: CreateUpdaterControllerOptions,
): UpdaterController {
  const { adapter } = options;
  const timeoutMs = options.timeoutMs ?? DEFAULT_CHECK_TIMEOUT_MS;
  const getNow = adapter.now ?? (() => new Date());

  let currentState: UpdaterState = adapter.isDesktopRuntime()
    ? { kind: "idle" }
    : { kind: "unsupported", reason: UNSUPPORTED_BROWSER_REASON };

  let pendingUpdate: UpdaterHandle | null = null;
  const dismissedVersions = new Set<string>();
  const listeners = new Set<(state: UpdaterState) => void>();

  let inFlightCheck = false;
  let inFlightDownload = false;
  let inFlightRestart = false;
  let disposed = false;

  const setState = (next: UpdaterState) => {
    if (disposed) {
      return;
    }
    currentState = next;
    for (const listener of listeners) {
      listener(currentState);
    }
  };

  const closeHandleSafely = async (handle: UpdaterHandle | null) => {
    if (!handle?.close) {
      return;
    }
    try {
      await handle.close();
    } catch {
      // 资源释放失败不影响主流程稳定性
    }
  };

  const replacePendingUpdate = async (next: UpdaterHandle | null) => {
    const previous = pendingUpdate;
    pendingUpdate = next;
    if (previous && previous !== next) {
      await closeHandleSafely(previous);
    }
  };

  const runCheck = async (silent: boolean): Promise<void> => {
    if (disposed) {
      return;
    }
    if (!adapter.isDesktopRuntime()) {
      setState({ kind: "unsupported", reason: UNSUPPORTED_BROWSER_REASON });
      return;
    }
    if (
      inFlightCheck ||
      inFlightDownload ||
      currentState.kind === "ready-to-restart"
    ) {
      return;
    }

    inFlightCheck = true;
    setState({ kind: "checking", silent });

    try {
      const update = await adapter.check({ timeout: timeoutMs });

      if (disposed) {
        await closeHandleSafely(update);
        return;
      }

      if (!update) {
        await replacePendingUpdate(null);
        if (silent) {
          setState({ kind: "idle" });
        } else {
          setState({ kind: "up-to-date", checkedAt: getNow().toISOString() });
        }
        return;
      }

      const security = validateManifestSecurity(update.rawJson);
      if (!security.ok) {
        await closeHandleSafely(update);
        await replacePendingUpdate(null);
        if (silent) {
          setState({ kind: "idle" });
        } else {
          setState({
            kind: "error",
            message: security.message,
            retryable: false,
            manualDownloadRecommended: true,
          });
        }
        return;
      }

      if (silent && dismissedVersions.has(update.version)) {
        await closeHandleSafely(update);
        setState({ kind: "idle" });
        return;
      }

      if (!silent) {
        dismissedVersions.delete(update.version);
      }

      await replacePendingUpdate(update);
      setState({
        kind: "available",
        version: update.version,
        currentVersion: update.currentVersion,
        date: update.date,
        body: update.body,
      });
    } catch (err) {
      if (disposed) {
        return;
      }
      if (silent) {
        setState({ kind: "idle" });
      } else {
        const formatted = formatUpdaterError(err);
        setState({
          kind: "error",
          message: formatted.message,
          retryable: formatted.retryable,
          manualDownloadRecommended: formatted.manualDownloadRecommended,
        });
      }
    } finally {
      inFlightCheck = false;
    }
  };

  const downloadAndInstall = async (): Promise<void> => {
    if (disposed) {
      return;
    }
    if (!adapter.isDesktopRuntime()) {
      setState({ kind: "unsupported", reason: UNSUPPORTED_BROWSER_REASON });
      return;
    }
    if (
      inFlightDownload ||
      inFlightCheck ||
      currentState.kind !== "available" ||
      !pendingUpdate
    ) {
      return;
    }

    const update = pendingUpdate;
    const security = validateManifestSecurity(update.rawJson);
    if (!security.ok) {
      await replacePendingUpdate(null);
      setState({
        kind: "error",
        message: security.message,
        retryable: false,
        manualDownloadRecommended: true,
      });
      return;
    }

    inFlightDownload = true;
    let downloaded = 0;
    let total: number | undefined;

    setState({
      kind: "downloading",
      version: update.version,
      currentVersion: update.currentVersion,
      downloaded: 0,
      total: undefined,
      percent: undefined,
    });

    const handleProgress = (event: UpdaterDownloadEvent) => {
      if (disposed) {
        return;
      }
      if (event.event === "Started") {
        const len = event.data.contentLength;
        total = typeof len === "number" && len > 0 ? len : undefined;
        setState({
          kind: "downloading",
          version: update.version,
          currentVersion: update.currentVersion,
          downloaded,
          total,
          percent: total ? 0 : undefined,
        });
      } else if (event.event === "Progress") {
        downloaded += Math.max(0, event.data.chunkLength);
        const percent = total
          ? Math.min(100, Math.round((downloaded / total) * 100))
          : undefined;
        setState({
          kind: "downloading",
          version: update.version,
          currentVersion: update.currentVersion,
          downloaded,
          total,
          percent,
        });
      } else if (event.event === "Finished") {
        if (total) {
          downloaded = Math.max(downloaded, total);
        }
        setState({
          kind: "downloading",
          version: update.version,
          currentVersion: update.currentVersion,
          downloaded,
          total,
          percent: total ? 100 : undefined,
        });
      }
    };

    try {
      await update.downloadAndInstall(handleProgress);

      if (disposed) {
        return;
      }

      pendingUpdate = null;
      const allowRestart = options.canRestart ? options.canRestart() : true;

      if (!allowRestart) {
        setState({
          kind: "ready-to-restart",
          version: update.version,
          currentVersion: update.currentVersion,
          restartBlocked: true,
          message:
            "新版本已校验并安装完成。检测到当前有进行中的操作，已暂停自动重启，请在安全后手动点击「立即重启」。",
        });
        return;
      }

      setState({
        kind: "ready-to-restart",
        version: update.version,
        currentVersion: update.currentVersion,
        restartBlocked: false,
        message: "新版本已安装完成，正在重启应用……",
      });

      try {
        await adapter.relaunch();
      } catch {
        if (!disposed) {
          setState({
            kind: "ready-to-restart",
            version: update.version,
            currentVersion: update.currentVersion,
            restartBlocked: false,
            message:
              "新版本已安装完成，自动重启未能拉起，请点击「立即重启」或手动重新打开 OpsKeel。",
          });
        }
      }
    } catch (err) {
      await replacePendingUpdate(null);
      if (!disposed) {
        const formatted = formatUpdaterError(err);
        setState({
          kind: "error",
          message: formatted.message,
          retryable: formatted.retryable,
          manualDownloadRecommended: formatted.manualDownloadRecommended,
        });
      }
    } finally {
      inFlightDownload = false;
    }
  };

  const restartNow = async (): Promise<void> => {
    if (
      disposed ||
      inFlightRestart ||
      currentState.kind !== "ready-to-restart"
    ) {
      return;
    }

    const readyState = currentState;
    const allowRestart = options.canRestart ? options.canRestart() : true;
    if (!allowRestart) {
      setState({
        ...readyState,
        restartBlocked: true,
        message: "当前仍有进行中的操作，请完成后再重启应用。",
      });
      return;
    }

    inFlightRestart = true;
    setState({
      ...readyState,
      restartBlocked: false,
      message: "正在重启应用……",
    });

    try {
      await adapter.relaunch();
    } catch {
      if (!disposed) {
        setState({
          ...readyState,
          restartBlocked: false,
          message: "自动重启失败，请手动关闭并重新打开 OpsKeel。",
        });
      }
    } finally {
      inFlightRestart = false;
    }
  };

  const dismissForSession = async (): Promise<void> => {
    if (disposed) {
      return;
    }
    if (currentState.kind === "available") {
      dismissedVersions.add(currentState.version);
      await replacePendingUpdate(null);
      setState({ kind: "idle" });
      return;
    }
    if (currentState.kind === "error" || currentState.kind === "up-to-date") {
      setState({ kind: "idle" });
    }
  };

  const dispose = async (): Promise<void> => {
    disposed = true;
    listeners.clear();
    await replacePendingUpdate(null);
  };

  return {
    get state() {
      return currentState;
    },
    getState: () => currentState,
    subscribe(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    checkSilent: () => runCheck(true),
    checkNow: () => runCheck(false),
    downloadAndInstall,
    restartNow,
    dismissForSession,
    dispose,
  };
}
