import type { Resource, RuntimeKind } from "../bridge";
import { Icon } from "./Icons";

export interface StatusBarProps {
  visible: boolean;
  runtime: RuntimeKind;
  versionResource: Resource<string>;
  onOpenAbout: () => void;
}

export function StatusBar({
  visible,
  runtime,
  versionResource,
  onOpenAbout,
}: StatusBarProps) {
  if (!visible) {
    return null;
  }

  let versionLabel = "读取版本中…";
  let versionClass = "ok-statusbar__version";
  let versionTitle = "点击查看关于 OpsKeel 与更新状态";

  if (versionResource.status === "ready") {
    versionLabel = `v${versionResource.data}`;
  } else if (versionResource.status === "unavailable") {
    versionLabel = "预览态（无桌面版本）";
    versionTitle = versionResource.reason;
  } else if (versionResource.status === "error") {
    versionLabel = "版本读取失败";
    versionClass = "ok-statusbar__version ok-statusbar__version--error";
    versionTitle = versionResource.message;
  }

  return (
    <footer className="ok-statusbar" aria-label="状态栏">
      <div className="ok-statusbar__group">
        <span className="ok-statusbar__item ok-statusbar__safe">
          <Icon name="ShieldCheck" size={13} />
          <span>离线外壳 · 默认只读基线</span>
        </span>
        <span className="ok-statusbar__sep" aria-hidden="true" />
        <span className="ok-statusbar__item ok-hide-narrow">
          <Icon name="HardDrive" size={13} />
          <span>本地工作区</span>
        </span>
      </div>

      <div className="ok-statusbar__group">
        <span className="ok-statusbar__item">
          {runtime === "desktop" ? "桌面运行时" : "浏览器预览"}
        </span>
        <span className="ok-statusbar__sep" aria-hidden="true" />
        <button
          type="button"
          className={versionClass}
          title={versionTitle}
          onClick={onOpenAbout}
        >
          {versionLabel}
        </button>
      </div>
    </footer>
  );
}
