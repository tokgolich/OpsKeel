import { isTauri } from "@tauri-apps/api/core";
import { relaunch } from "@tauri-apps/plugin-process";
import { check } from "@tauri-apps/plugin-updater";
import type { UpdaterAdapter, UpdaterHandle } from "./types";

export function createTauriUpdaterAdapter(): UpdaterAdapter {
  return {
    isDesktopRuntime: () => isTauri(),
    async check(options): Promise<UpdaterHandle | null> {
      if (!isTauri()) {
        return null;
      }
      const update = await check(
        options?.timeout !== undefined ? { timeout: options.timeout } : undefined,
      );
      if (!update) {
        return null;
      }
      return {
        currentVersion: update.currentVersion,
        version: update.version,
        date: update.date,
        body: update.body,
        rawJson: update.rawJson,
        downloadAndInstall: (onEvent) => update.downloadAndInstall(onEvent),
        close: () => update.close(),
      };
    },
    async relaunch(): Promise<void> {
      if (!isTauri()) {
        return;
      }
      await relaunch();
    },
  };
}
