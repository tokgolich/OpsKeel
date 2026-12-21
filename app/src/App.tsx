import { useEffect, useState } from "react";
import { getVersion } from "@tauri-apps/api/app";
import { isTauri } from "@tauri-apps/api/core";
import { UpdateBanner, UpdateCheckControl, useUpdater } from "./updater";

type VersionState =
  | { kind: "loading" }
  | { kind: "ready"; version: string }
  | { kind: "browser" }
  | { kind: "error"; message: string };

export default function App() {
  const [state, setState] = useState<VersionState>({ kind: "loading" });
  const updater = useUpdater({ autoCheckOnMount: true });

  useEffect(() => {
    if (!isTauri()) {
      setState({ kind: "browser" });
      return;
    }
    getVersion()
      .then((version) => setState({ kind: "ready", version }))
      .catch((err: unknown) =>
        setState({ kind: "error", message: String(err) }),
      );
  }, []);

  return (
    <div className="app-frame">
      <div className="app-frame__banner">
        <UpdateBanner updater={updater} />
      </div>
      <main className="shell">
        <section className="shell-card" aria-label="应用信息与更新">
          <h1>OpsKeel（维卫）— 工程骨架</h1>
          <p className="meta">
            {state.kind === "loading" && "正在读取版本……"}
            {state.kind === "ready" && `桌面端版本 v${state.version}`}
            {state.kind === "browser" && "当前在浏览器中预览，未连接 Tauri 运行时"}
            {state.kind === "error" && `读取版本失败：${state.message}`}
          </p>
          <div className="shell-card__divider" />
          <UpdateCheckControl updater={updater} />
        </section>
      </main>
    </div>
  );
}
