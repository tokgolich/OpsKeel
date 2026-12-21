import {
  OFFLINE_SERVICE_RESOURCES,
  type PageId,
  type Resource,
  type RuntimeKind,
  type SettingsSectionId,
} from "../../bridge";
import { Icon } from "../../shell";
import { ServiceStatusCard } from "../common/ServiceStatusCard";

export interface WorkbenchPageProps {
  runtime: RuntimeKind;
  versionResource: Resource<string>;
  onNavigatePage: (page: PageId) => void;
  onNavigateSettings: (section: SettingsSectionId) => void;
  onOpenNewConnection: () => void;
}

function HeroArtwork() {
  return (
    <svg
      className="ok-hero-art"
      viewBox="0 0 530 205"
      preserveAspectRatio="xMaxYMid meet"
      fill="none"
      aria-hidden="true"
    >
      <defs>
        <linearGradient id="ok-face" x2="1" y2=".3">
          <stop stopColor="#609aff" />
          <stop offset=".49" stopColor="#4774f7" />
          <stop offset=".51" stopColor="#2e5af3" />
          <stop offset="1" stopColor="#2141cb" />
        </linearGradient>
        <linearGradient id="ok-lid" x2=".84" y2="1">
          <stop stopColor="#b1e5ff" />
          <stop offset=".48" stopColor="#719dff" />
          <stop offset="1" stopColor="#436fff" />
        </linearGradient>
        <radialGradient id="ok-haze">
          <stop stopColor="#5798ff" stopOpacity=".22" />
          <stop offset="1" stopColor="#74adff" stopOpacity="0" />
        </radialGradient>
        <pattern
          id="ok-mesh"
          width="72"
          height="36"
          patternUnits="userSpaceOnUse"
        >
          <path
            d="M0 18 36 0 72 18 36 36Z"
            stroke="currentColor"
            strokeWidth=".65"
            opacity=".2"
          />
        </pattern>
      </defs>
      <ellipse cx="321" cy="105" rx="207" ry="101" fill="url(#ok-haze)" />
      <rect width="530" height="205" fill="url(#ok-mesh)" opacity=".75" />
      <g stroke="currentColor" strokeWidth="1.1" opacity=".45">
        <path
          d="m61 104 69-34 96 48 51-25M145 155l81-41M344 146l63 31 72-36M365 99l88-44 47 23"
          strokeDasharray="4 4"
        />
      </g>
      <g transform="translate(308,104)">
        <path
          d="M-83 -1v15q0 4 6 7l69 34q8 4 16 0l69-34q6-3 6-7V-1Z"
          fill="url(#ok-face)"
        />
        <path
          d="m-77 -6 69-34q8-4 16 0L77-6q12 6 0 12L8 40q-8 4-16 0L-77 6q-12-6 0-12Z"
          fill="url(#ok-lid)"
          stroke="#c3e5ff"
          strokeWidth="1.4"
        />
      </g>
      <g transform="translate(308,74)">
        <path
          d="M-83 -1v15q0 4 6 7l69 34q8 4 16 0l69-34q6-3 6-7V-1Z"
          fill="url(#ok-face)"
        />
        <path
          d="m-77 -6 69-34q8-4 16 0L77-6q12 6 0 12L8 40q-8 4-16 0L-77 6q-12-6 0-12Z"
          fill="url(#ok-lid)"
          stroke="#c3e5ff"
          strokeWidth="1.4"
        />
      </g>
      <path
        d="m282 65 23-11 28 9q-1 19-35 21-14-7-16-19Z"
        fill="none"
        stroke="#ffffff"
        strokeWidth="2.8"
        strokeLinejoin="round"
      />
      <path
        d="m296 66 4 9 10-5 4 2 7-9"
        stroke="#ffffff"
        strokeWidth="2.8"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function WorkbenchPage({
  runtime,
  versionResource,
  onNavigatePage,
  onNavigateSettings,
  onOpenNewConnection,
}: WorkbenchPageProps) {
  const versionSummary =
    versionResource.status === "ready"
      ? `桌面运行时 v${versionResource.data}`
      : versionResource.status === "error"
        ? versionResource.message
        : runtime === "browser"
          ? "浏览器预览模式 · 仅导航与本地外观可用"
          : "正在检测桌面运行时版本…";

  return (
    <div className="ok-page-scroll">
      <div className="ok-content">
        <section className="ok-hero">
          <HeroArtwork />
          <h1>工作台</h1>
          <p className="ok-hero__sub">
            {runtime === "browser"
              ? "当前在浏览器中预览离线桌面外壳，未连接后端服务；不展示任何伪造连接、审批或调用统计。"
              : "欢迎使用 OpsKeel（维卫）。后端连接、审批与审计服务接入后，此处将聚合真实工作区状态。"}
          </p>
          <div className="ok-hero__actions">
            <button
              type="button"
              className="ok-btn ok-btn--primary"
              onClick={onOpenNewConnection}
            >
              <Icon name="Plus" size={15} />
              <span>新建连接</span>
            </button>
            <button
              type="button"
              className="ok-btn ok-btn--secondary"
              onClick={() => onNavigatePage("database")}
            >
              <Icon name="Database" size={15} />
              <span>数据库工作区</span>
            </button>
            <button
              type="button"
              className="ok-btn ok-btn--secondary"
              onClick={() => onNavigateSettings("appearance")}
            >
              <Icon name="Sun" size={15} />
              <span>外观设置</span>
            </button>
          </div>
        </section>

        <section className="ok-section">
          <div className="ok-section__head">
            <h2>最近连接</h2>
            <button
              type="button"
              className="ok-link-btn"
              onClick={() => onNavigatePage("connections")}
            >
              <span>全部连接</span>
              <Icon name="ChevronRight" size={14} />
            </button>
          </div>

          <ServiceStatusCard
            resource={OFFLINE_SERVICE_RESOURCES.connections}
            title="最近连接来源：连接管理服务"
            action={
              <button
                type="button"
                className="ok-btn ok-btn--secondary ok-btn--sm"
                onClick={() => onNavigatePage("connections")}
              >
                前往连接管理
              </button>
            }
          />
        </section>

        <div className="ok-duo">
          <section className="ok-card">
            <div className="ok-section__head ok-section__head--tight">
              <h2>最近操作</h2>
              <button
                type="button"
                className="ok-link-btn"
                onClick={() => onNavigatePage("audit")}
              >
                <span>查看审计</span>
                <Icon name="ChevronRight" size={14} />
              </button>
            </div>
            <ServiceStatusCard
              compact
              resource={OFFLINE_SERVICE_RESOURCES.auditLogs}
              title="最近操作来源：审计检索"
            />
          </section>

          <section className="ok-card">
            <div className="ok-section__head ok-section__head--tight">
              <h2>调用概览</h2>
              <span className="ok-tag ok-tag--muted">暂无数据</span>
            </div>

            <div className="ok-stat-empty">
              <strong className="ok-stat-empty__value">暂无数据</strong>
              <p className="ok-muted ok-small">
                统计由真实审计日志派生，审计服务接入前不生成占位曲线或模拟计数。
              </p>
            </div>

            <div className="ok-stat-breakdown">
              <div>
                <span className="ok-muted ok-small">人工</span>
                <strong>—</strong>
              </div>
              <div>
                <span className="ok-muted ok-small">AI 助手</span>
                <strong>—</strong>
              </div>
              <div>
                <span className="ok-muted ok-small">MCP / CLI</span>
                <strong>—</strong>
              </div>
            </div>

            <div className="ok-stat-runtime">
              <span className="ok-muted ok-small">运行环境</span>
              <span className="ok-small">{versionSummary}</span>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
