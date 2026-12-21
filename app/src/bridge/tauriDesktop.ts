import { invoke, isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { createDesktopClient, type DesktopClient } from "./desktopClient";

export const desktopClient: DesktopClient = createDesktopClient({
  isDesktopRuntime: () => isTauri(),
  invoke: (command, args) => invoke(command, args),
  listen: async (eventName, handler) => {
    const unlisten = await listen(eventName, (event) => {
      handler(event.payload as never);
    });
    return () => {
      unlisten();
    };
  },
});
