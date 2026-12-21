import { getVersion } from "@tauri-apps/api/app";
import { isTauri } from "@tauri-apps/api/core";
import { createRuntimeBridge } from "./runtimeController";
import type { Resource, RuntimeKind } from "./types";

const defaultBridge = createRuntimeBridge({
  isDesktopRuntime: () => isTauri(),
  getVersion: () => getVersion(),
});

export function detectRuntime(): RuntimeKind {
  return defaultBridge.detectRuntime();
}

export function readAppVersion(): Promise<Resource<string>> {
  return defaultBridge.readVersion();
}
