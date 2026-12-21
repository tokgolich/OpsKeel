export type UpdaterDownloadEvent =
  | {
      event: "Started";
      data: {
        contentLength?: number;
      };
    }
  | {
      event: "Progress";
      data: {
        chunkLength: number;
      };
    }
  | {
      event: "Finished";
    };

export interface UpdaterHandle {
  readonly currentVersion: string;
  readonly version: string;
  readonly date?: string;
  readonly body?: string;
  readonly rawJson?: Record<string, unknown>;
  downloadAndInstall(
    onEvent?: (event: UpdaterDownloadEvent) => void,
  ): Promise<void>;
  close?(): Promise<void>;
}

export interface UpdaterAdapter {
  isDesktopRuntime(): boolean;
  check(options?: { timeout?: number }): Promise<UpdaterHandle | null>;
  relaunch(): Promise<void>;
  now?: () => Date;
}

export type UpdaterState =
  | { kind: "idle" }
  | { kind: "unsupported"; reason: string }
  | { kind: "checking"; silent: boolean }
  | { kind: "up-to-date"; checkedAt: string }
  | {
      kind: "available";
      version: string;
      currentVersion: string;
      date?: string;
      body?: string;
    }
  | {
      kind: "downloading";
      version: string;
      currentVersion: string;
      downloaded: number;
      total?: number;
      percent?: number;
    }
  | {
      kind: "ready-to-restart";
      version: string;
      currentVersion: string;
      restartBlocked: boolean;
      message?: string;
    }
  | {
      kind: "error";
      message: string;
      retryable: boolean;
      manualDownloadRecommended?: boolean;
    };

export interface UseUpdaterOptions {
  /** 是否在挂载时自动执行一次静默检查，默认 true（失败不弹窗打扰）。 */
  autoCheckOnMount?: boolean;
  /** 重启拦截钩子：返回 false 时停留在 ready-to-restart，避免打断活跃审批或操作。 */
  canRestart?: () => boolean;
  /** 单次更新检查超时时间（毫秒），默认 10000ms。 */
  timeoutMs?: number;
  /** 测试或自定义宿主注入适配器。 */
  adapter?: UpdaterAdapter;
}

export interface UpdaterControllerApi {
  readonly state: UpdaterState;
  checkNow: () => Promise<void>;
  downloadAndInstall: () => Promise<void>;
  restartNow: () => Promise<void>;
  dismissForSession: () => Promise<void>;
}

export interface UpdaterController extends UpdaterControllerApi {
  getState(): UpdaterState;
  subscribe(listener: (state: UpdaterState) => void): () => void;
  checkSilent(): Promise<void>;
  dispose(): Promise<void>;
}
