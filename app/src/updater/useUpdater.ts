import { useCallback, useEffect, useRef, useState } from "react";
import {
  createUpdaterController,
  UNSUPPORTED_BROWSER_REASON,
} from "./controller";
import { createTauriUpdaterAdapter } from "./tauriAdapter";
import type {
  UpdaterController,
  UpdaterControllerApi,
  UpdaterState,
  UseUpdaterOptions,
} from "./types";

/**
 * 桌面端应用更新 Hook（兼容 React 19 StrictMode 双重挂载）：
 * - 启动默认静默检查（失败不打扰用户）；
 * - 发现新版本仅展示版本与更新说明，绝不自动下载；
 * - 人工确认后下载、验签并安装，支持 `canRestart` 拦截活跃审批/操作。
 */
export function useUpdater(
  options: UseUpdaterOptions = {},
): UpdaterControllerApi {
  const { autoCheckOnMount = true, canRestart, timeoutMs, adapter } = options;
  const canRestartRef = useRef(canRestart);
  canRestartRef.current = canRestart;

  const controllerRef = useRef<UpdaterController | null>(null);

  const [state, setState] = useState<UpdaterState>(() => {
    const initialAdapter = adapter ?? createTauriUpdaterAdapter();
    return initialAdapter.isDesktopRuntime()
      ? { kind: "idle" }
      : { kind: "unsupported", reason: UNSUPPORTED_BROWSER_REASON };
  });

  useEffect(() => {
    const controller = createUpdaterController({
      adapter: adapter ?? createTauriUpdaterAdapter(),
      timeoutMs,
      canRestart: () => (canRestartRef.current ? canRestartRef.current() : true),
    });
    controllerRef.current = controller;
    const unsubscribe = controller.subscribe(setState);
    setState(controller.getState());

    if (autoCheckOnMount) {
      void controller.checkSilent();
    }

    return () => {
      unsubscribe();
      controllerRef.current = null;
      void controller.dispose();
    };
  }, [adapter, autoCheckOnMount, timeoutMs]);

  const checkNow = useCallback(() => {
    return controllerRef.current?.checkNow() ?? Promise.resolve();
  }, []);

  const downloadAndInstall = useCallback(() => {
    return controllerRef.current?.downloadAndInstall() ?? Promise.resolve();
  }, []);

  const restartNow = useCallback(() => {
    return controllerRef.current?.restartNow() ?? Promise.resolve();
  }, []);

  const dismissForSession = useCallback(() => {
    return controllerRef.current?.dismissForSession() ?? Promise.resolve();
  }, []);

  return {
    state,
    checkNow,
    downloadAndInstall,
    restartNow,
    dismissForSession,
  };
}
