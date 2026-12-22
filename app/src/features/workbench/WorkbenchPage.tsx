import {
  backendEnvToTag,
  formatEnvironmentLabel,
  formatEnvironmentTone,
  type ActiveWorkload,
  type AuditRecordView,
  type ConnectionDetail,
  type PageId,
  type PendingApprovalsSnapshot,
  type Resource,
  type RuntimeKind,
  type SettingsSectionId,
} from "../../bridge";
import { Icon } from "../../shell";
import { ServiceStatusCard } from "../common/ServiceStatusCard";

export interface WorkbenchPageProps {
  runtime: RuntimeKind;
  versionResource: Resource<string>;
  connectionsResource: Resource<ConnectionDetail[]>;
  recentAuditResource: Resource<AuditRecordView[]>;
  pendingApprovalsResource: Resource<PendingApprovalsSnapshot>;
  activeWorkload?: ActiveWorkload | null;
  onNavigatePage: (page: PageId) => void;
  onNavigateSettings: (section: SettingsSectionId) => void;
  onOpenNewConnection: () => void;
  onOpenConnectionTarget: (conn: ConnectionDetail) => void;
  onJumpToAudit: (invocationId: string) => void;
  onRefreshWorkbench: () => void;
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

function formatShortTime(ts: string): string {
  const idx = ts.indexOf("T");
  if (idx === -1) {
    return ts;
  }
  return ts.slice(idx + 1, idx + 9);
}

export function WorkbenchPage({
  runtime,
  versionResource,
  connectionsResource,
  recentAuditResource,
  pendingApprovalsResource,
  activeWorkload = null,
  onNavigatePage,
  onNavigateSettings,
  onOpenNewConnection,
  onOpenConnectionTarget,
  onJumpToAudit,
  onRefreshWorkbench,
}: WorkbenchPageProps) {
  const versionSummary =
    versionResource.status === "ready"
      ? `桌面运行时 v${versionResource.data}`
      : versionResource.status === "error"
        ? versionResource.message
        : runtime === "browser"
          ? "浏览器预览模式 · 仅导航与本地外观可用"
          : "正在检测桌面运行时版本…";

  const connections =
    connectionsResource.status === "ready" ? connectionsResource.data : [];
  const auditRecords =
    recentAuditResource.status === "ready" ? recentAuditResource.data : [];
  const pendingCount =
    pendingApprovalsResource.status === "ready"
      ? pendingApprovalsResource.data.items.length
      : 0;

  let humanCount = 0;
  let agentCount = 0;
  let mcpCliCount = 0;
  for (const rec of auditRecords) {
    if (rec.principal_kind === "human") {
      humanCount += 1;
    } else if (
      rec.principal_kind === "builtin_agent" ||
      rec.principal_kind === "acp_agent"
    ) {
      agentCount += 1;
    } else {
      mcpCliCount += 1;
    }
  }

  return (
    <div className="ok-page-scroll">
      <div className="ok-content">
        <section className="ok-hero">
          <HeroArtwork />
          <h1>工作台</h1>
          <p className="ok-hero__sub">
            {runtime === "browser"
              ? "当前在浏览器中预览离线桌面外壳，未连接后端服务；不展示任何伪造连接、审批或调用统计。"
              : "欢迎使用 OpsKeel（维卫）。已全量联调数据库（SQL 事务/Redis）、服务器（xterm PTY/SFTP/端口转发/日志）、内置 Agent、操作审批、防篡改审计与 MCP 访问。"}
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
              onClick={() => onNavigatePage("server")}
            >
              <Icon name="SquareTerminal" size={15} />
              <span>服务器终端</span>
            </button>
            <button
              type="button"
              className="ok-btn ok-btn--secondary"
              onClick={() => onNavigatePage("ai")}
            >
              <Icon name="Sparkles" size={15} />
              <span>AI 助手</span>
            </button>
            <button
              type="button"
              className="ok-btn ok-btn--secondary"
              onClick={() => onNavigateSettings("appearance")}
            >
              <Icon name="Sun" size={15} />
              <span>外观设置</span>
            </button>
            {runtime === "desktop" && (
              <button
                type="button"
                className="ok-btn ok-btn--ghost"
                onClick={onRefreshWorkbench}
              >
                <Icon name="RefreshCw" size={14} />
                <span>刷新状态</span>
              </button>
            )}
          </div>
        </section>

        {pendingCount > 0 && (
          <div className="ok-note ok-note--amber ok-mt-16" role="status">
            <Icon name="ShieldCheck" size={16} />
            <div className="ok-between ok-full-width ok-wrap-gap">
              <div>
                <strong>当前有 {pendingCount} 条待处理操作审批</strong>
                <p>请核对目标环境、真实执行原文与影响范围预览后再决定确认或拒绝。</p>
              </div>
              <button
                type="button"
                className="ok-btn ok-btn--primary ok-btn--sm"
                onClick={() => onNavigatePage("approvals")}
              >
                前往操作审批
              </button>
            </div>
          </div>
        )}

        {runtime === "desktop" && activeWorkload && (
          <section className="ok-card ok-mt-16" aria-label="实时活跃会话与任务摘要">
            <div className="ok-between ok-wrap-gap">
              <div className="ok-row ok-wrap-gap">
                <strong>实时活跃会话与工作负载</strong>
                <span className="ok-tag ok-tag--blue">
                  SQL 会话 {activeWorkload.activeDbSessionCount}（未提交事务{" "}
                  {activeWorkload.activeDbTransactionCount}）
                </span>
                <span className="ok-tag ok-tag--green">
                  PTY 终端 {activeWorkload.activePtySessionCount}
                </span>
                <span className="ok-tag ok-tag--muted">
                  端口转发 {activeWorkload.activeTunnelCount}
                </span>
                <span className="ok-tag ok-tag--muted">
                  实时日志流 {activeWorkload.activeStreamCount}
                </span>
                <span
                  className={
                    activeWorkload.activeAgentRunCount > 0
                      ? "ok-tag ok-tag--amber"
                      : "ok-tag ok-tag--muted"
                  }
                >
                  运行中 Agent {activeWorkload.activeAgentRunCount}
                </span>
              </div>
              <button
                type="button"
                className="ok-link-btn"
                onClick={() => onNavigateSettings("about")}
              >
                <span>更新重启保护</span>
                <Icon name="ChevronRight" size={14} />
              </button>
            </div>
          </section>
        )}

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

          {connectionsResource.status === "ready" && connections.length > 0 ? (
            <div className="ok-conn-grid">
              {connections.slice(0, 6).map((conn) => (
                <button
                  key={conn.ref}
                  type="button"
                  className="ok-conn-card"
                  onClick={() => onOpenConnectionTarget(conn)}
                >
                  <div className="ok-between">
                    <div className="ok-row ok-min-w-0">
                      <span className="ok-tile ok-tile--sm ok-tile--blue">
                        <Icon
                          name={
                            conn.kind === "ssh"
                              ? "SquareTerminal"
                              : conn.kind === "redis"
                                ? "Layers3"
                                : conn.kind === "sqlite"
                                  ? "HardDrive"
                                  : "Database"
                          }
                          size={15}
                        />
                      </span>
                      <strong className="ok-clip">{conn.name}</strong>
                    </div>
                    <span
                      className={`ok-tag ok-tag--${formatEnvironmentTone(conn.environment)}`}
                    >
                      {formatEnvironmentLabel(conn.environment)}
                    </span>
                  </div>
                  <p className="ok-muted ok-small ok-clip">
                    {conn.kind.toUpperCase()}
                    {conn.targetHint ? ` · ${conn.targetHint}` : ""}
                  </p>
                  <div className="ok-between">
                    <span className="ok-tag ok-tag--muted">
                      {conn.permission === "readwrite"
                        ? "受控读写"
                        : conn.permission === "readonly"
                          ? "默认只读"
                          : "权限未知"}
                    </span>
                    <span className="ok-muted ok-small">
                      {conn.hasSecret ? "凭据已配置" : "无凭据"}
                    </span>
                  </div>
                </button>
              ))}
            </div>
          ) : (
            <ServiceStatusCard
              resource={connectionsResource}
              title="最近连接来源：连接管理服务"
              action={
                <div className="ok-tools">
                  <button
                    type="button"
                    className="ok-btn ok-btn--secondary ok-btn--sm"
                    onClick={onOpenNewConnection}
                  >
                    新建连接
                  </button>
                  <button
                    type="button"
                    className="ok-btn ok-btn--ghost ok-btn--sm"
                    onClick={() => onNavigatePage("connections")}
                  >
                    前往连接管理
                  </button>
                </div>
              }
            />
          )}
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

            {recentAuditResource.status === "ready" && auditRecords.length > 0 ? (
              <div className="ok-stack-sm">
                {auditRecords.slice(0, 6).map((rec) => (
                  <button
                    key={rec.seq}
                    type="button"
                    className="ok-recent-row"
                    onClick={() => onJumpToAudit(rec.invocation_id)}
                  >
                    <div className="ok-min-w-0">
                      <div className="ok-row">
                        <code className="ok-accent-text">{rec.capability}</code>
                        <span className="ok-tag ok-tag--muted">
                          {rec.risk_level}
                        </span>
                        <span
                          className={`ok-tag ok-tag--${
                            rec.decision === "denied" ||
                            rec.decision === "expired" ||
                            rec.decision === "failed"
                              ? "red"
                              : rec.decision === "approved"
                                ? "blue"
                                : "green"
                          }`}
                        >
                          {rec.decision}
                        </span>
                      </div>
                      <span className="ok-muted ok-small ok-clip">
                        {rec.principal_label} ·{" "}
                        {formatEnvironmentLabel(
                          backendEnvToTag(rec.environment),
                        )}{" "}
                        · #{rec.seq}
                      </span>
                    </div>
                    <span className="ok-muted ok-mono ok-small">
                      {formatShortTime(rec.ts)}
                    </span>
                  </button>
                ))}
              </div>
            ) : (
              <ServiceStatusCard
                compact
                resource={recentAuditResource}
                title="最近操作来源：审计检索"
              />
            )}
          </section>

          <section className="ok-card">
            <div className="ok-section__head ok-section__head--tight">
              <h2>调用概览</h2>
              <span className="ok-tag ok-tag--muted">
                {recentAuditResource.status === "ready" &&
                auditRecords.length > 0
                  ? `最近 ${auditRecords.length} 条`
                  : "暂无数据"}
              </span>
            </div>

            {recentAuditResource.status === "ready" &&
            auditRecords.length > 0 ? (
              <div className="ok-stat-empty">
                <strong className="ok-stat-empty__value">
                  {auditRecords.length} 次调用
                </strong>
                <p className="ok-muted ok-small">
                  基于 <code>meta.audit_search</code> 返回的真实审计记录统计（含桌面人工、AI 与外部 MCP）。
                </p>
              </div>
            ) : (
              <div className="ok-stat-empty">
                <strong className="ok-stat-empty__value">暂无数据</strong>
                <p className="ok-muted ok-small">
                  统计由真实审计日志派生，暂无记录或离线预览时不生成模拟计数。
                </p>
              </div>
            )}

            <div className="ok-stat-breakdown">
              <div>
                <span className="ok-muted ok-small">人工</span>
                <strong>
                  {recentAuditResource.status === "ready" &&
                  auditRecords.length > 0
                    ? humanCount
                    : "—"}
                </strong>
              </div>
              <div>
                <span className="ok-muted ok-small">AI 助手</span>
                <strong>
                  {recentAuditResource.status === "ready" &&
                  auditRecords.length > 0
                    ? agentCount
                    : "—"}
                </strong>
              </div>
              <div>
                <span className="ok-muted ok-small">MCP / CLI</span>
                <strong>
                  {recentAuditResource.status === "ready" &&
                  auditRecords.length > 0
                    ? mcpCliCount
                    : "—"}
                </strong>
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
