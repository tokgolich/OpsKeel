import type { Resource, RuntimeKind } from "./types";

export interface RuntimeBridgeAdapter {
  isDesktopRuntime(): boolean;
  getVersion(): Promise<string>;
}

export interface RuntimeBridge {
  detectRuntime(): RuntimeKind;
  readVersion(): Promise<Resource<string>>;
}

export const BROWSER_PREVIEW_VERSION_REASON =
  "当前处于浏览器预览模式，未连接 Tauri 桌面运行时";

export function createRuntimeBridge(
  adapter: RuntimeBridgeAdapter,
): RuntimeBridge {
  function detectRuntime(): RuntimeKind {
    try {
      return adapter.isDesktopRuntime() ? "desktop" : "browser";
    } catch {
      return "browser";
    }
  }

  async function readVersion(): Promise<Resource<string>> {
    if (detectRuntime() === "browser") {
      return {
        status: "unavailable",
        reason: BROWSER_PREVIEW_VERSION_REASON,
        dependency: "Tauri 2 桌面运行时",
      };
    }

    try {
      const version = await adapter.getVersion();
      const trimmed = typeof version === "string" ? version.trim() : "";
      if (!trimmed) {
        return {
          status: "error",
          code: "VERSION_EMPTY",
          message: "版本读取失败：运行时返回空版本号",
          retryable: true,
        };
      }
      return { status: "ready", data: trimmed };
    } catch (err: unknown) {
      const detail = err instanceof Error ? err.message : String(err);
      return {
        status: "error",
        code: "VERSION_READ_FAILED",
        message: detail ? `版本读取失败：${detail}` : "版本读取失败",
        retryable: true,
      };
    }
  }

  return { detectRuntime, readVersion };
}
