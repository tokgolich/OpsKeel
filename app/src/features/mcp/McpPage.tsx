import { useMemo, useState } from "react";
import {
  formatEnvironmentLabel,
  PLANNED_MCP_TOOLS,
  type BridgeCallResult,
  type ConnectionDetail,
  type McpGrantSummary,
  type McpOverview,
  type McpTab,
  type Resource,
  type RuntimeKind,
} from "../../bridge";
import { FocusTrapDialog, Icon } from "../../shell";
import { ServiceStatusCard } from "../common/ServiceStatusCard";

export interface McpPageProps {
  runtime: RuntimeKind;
  activeTab: McpTab;
  mcpResource: Resource<McpOverview>;
  connections: ConnectionDetail[];
  onTabChange: (tab: McpTab) => void;
  onRefresh: () => void;
  onOpenGrantModal: () => void;
  onRevokeGrant: (grantId: string) => Promise<BridgeCallResult<boolean>>;
}

export function McpPage({
  runtime,
  activeTab,
  mcpResource,
  connections,
  onTabChange,
  onRefresh,
  onOpenGrantModal,
  onRevokeGrant,
}: McpPageProps) {
  const [busyGrantId, setBusyGrantId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{
    tone: "green" | "red";
    text: string;
  } | null>(null);

  const isDesktop = runtime === "desktop";

  const connNameById = useMemo(() => {
    const map = new Map<string, string>();
    for (const c of connections) {
      map.set(c.ref, `${c.name}（${formatEnvironmentLabel(c.environment)}）`);
    }
    return map;
  }, [connections]);

  const grants = mcpResource.status === "ready" ? mcpResource.data.grants : [];
  const visibleCaps =
    mcpResource.status === "ready" ? mcpResource.data.visibleCapabilities : [];
  const activeCount = grants.filter((g) => g.active).length;

  async function handleRevoke(grantId: string) {
    setBusyGrantId(grantId);
    setFeedback(null);
    const res = await onRevokeGrant(grantId);
    setBusyGrantId(null);
    if (!res.ok) {
      setFeedback({
        tone: "red",
        text: res.unavailable ? res.reason : res.error.message,
      });
      return;
    }
    setFeedback({
      tone: "green",
      text: res.data
        ? "授权已即时撤销，下一次外部 MCP 调用将立刻被拒。"
        : "该授权此前已撤销或不存在。",
    });
  }

  return (
    <div className="ok-page-scroll">
      <div className="ok-content">
        <div className="ok-page-header">
          <div>
            <h1>MCP 访问</h1>
            <p className="ok-muted">
              管理外部 MCP 客户端（如 Claude Code / Cursor）的精细授权。默认仅开放只读能力，撤权零宽限期即时生效。
            </p>
          </div>
          <div className="ok-tools">
            {isDesktop && (
              <button
                type="button"
                className="ok-btn ok-btn--secondary"
                onClick={onRefresh}
              >
                <Icon name="RefreshCw" size={14} />
                <span>刷新</span>
              </button>
            )}
            <button
              type="button"
              className="ok-btn ok-btn--primary"
              onClick={onOpenGrantModal}
            >
              <Icon name="Plus" size={15} />
              <span>{isDesktop ? "新建只读授权" : "查看客户端授权表单"}</span>
            </button>
          </div>
        </div>

        <section className="ok-card ok-between ok-wrap-gap">
          <div className="ok-row">
            <span className="ok-tile ok-tile--blue">
              <Icon name="Blocks" size={20} />
            </span>
            <div>
              <h3>MCP 客户端授权策略存储</h3>
              <p className="ok-muted ok-small">
                {isDesktop
                  ? `已接通 opskeel-dispatch 授权存储 · 当前有效授权 ${activeCount} 条 · 独立 stdio MCP Server 经由统一策略与审计`
                  : "浏览器预览模式 · 仅展示结构说明"}
              </p>
            </div>
          </div>

          <span
            className={`ok-tag ${
              isDesktop && mcpResource.status === "ready"
                ? "ok-tag--green"
                : "ok-tag--muted"
            }`}
          >
            {isDesktop && mcpResource.status === "ready"
              ? "授权管理已就绪"
              : "未连接桌面后端"}
          </span>
        </section>

        {feedback && (
          <div
            className={
              feedback.tone === "green"
                ? "ok-note ok-note--green ok-mt-16"
                : "ok-note ok-note--red ok-mt-16"
            }
            role="status"
          >
            <Icon
              name={feedback.tone === "green" ? "CircleCheck" : "TriangleAlert"}
              size={15}
            />
            <span>{feedback.text}</span>
          </div>
        )}

        <div className="ok-tabs ok-mt-16" role="tablist" aria-label="MCP 管理视图">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "clients"}
            className={activeTab === "clients" ? "ok-tab ok-tab--on" : "ok-tab"}
            onClick={() => onTabChange("clients")}
          >
            客户端授权 ({grants.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "tools"}
            className={activeTab === "tools" ? "ok-tab ok-tab--on" : "ok-tab"}
            onClick={() => onTabChange("tools")}
          >
            开放工具基线
          </button>
        </div>

        <div className="ok-mt-16">
          {activeTab === "clients" ? (
            mcpResource.status !== "ready" ? (
              <ServiceStatusCard
                resource={mcpResource}
                title="MCP 客户端授权列表"
              />
            ) : grants.length === 0 ? (
              <ServiceStatusCard
                resource={{
                  status: "empty",
                  message:
                    "当前尚未颁发任何 MCP 客户端授权。可点击右上角「新建只读授权」按客户端或单一连接创建。",
                }}
                title="暂无客户端授权"
                action={
                  <button
                    type="button"
                    className="ok-btn ok-btn--primary ok-btn--sm"
                    onClick={onOpenGrantModal}
                  >
                    新建只读授权
                  </button>
                }
              />
            ) : (
              <div className="ok-card ok-card--flush">
                <div className="ok-results-scroll" tabIndex={0}>
                  <table className="ok-data-table">
                    <thead>
                      <tr>
                        <th>客户端</th>
                        <th>授权 ID (grant_id)</th>
                        <th>绑定连接</th>
                        <th>权限范围</th>
                        <th>状态</th>
                        <th>创建时间</th>
                        <th>操作</th>
                      </tr>
                    </thead>
                    <tbody>
                      {grants.map((grant) => (
                        <tr key={grant.id}>
                          <td>
                            <strong>{grant.client}</strong>
                            {grant.note && (
                              <div className="ok-muted ok-small">
                                {grant.note}
                              </div>
                            )}
                          </td>
                          <td className="ok-mono ok-small">{grant.id}</td>
                          <td>
                            {grant.connection
                              ? (connNameById.get(grant.connection.id) ??
                                grant.connection.id.slice(0, 8))
                              : "全部只读连接"}
                          </td>
                          <td>
                            <span className="ok-tag ok-tag--green">
                              {grant.capabilities.mode === "read_only_all"
                                ? "全部只读能力"
                                : grant.capabilities.capabilities.join(", ")}
                            </span>
                          </td>
                          <td>
                            {grant.active ? (
                              <span className="ok-tag ok-tag--green">有效</span>
                            ) : grant.revoked ? (
                              <span className="ok-tag ok-tag--red">已撤销</span>
                            ) : (
                              <span className="ok-tag ok-tag--muted">已过期</span>
                            )}
                          </td>
                          <td className="ok-mono ok-small">
                            {grant.created_at.slice(0, 19).replace("T", " ")}
                          </td>
                          <td>
                            <button
                              type="button"
                              className="ok-btn ok-btn--danger ok-btn--sm"
                              disabled={!grant.active || busyGrantId === grant.id}
                              onClick={() => void handleRevoke(grant.id)}
                            >
                              {busyGrantId === grant.id
                                ? "撤销中…"
                                : grant.revoked
                                  ? "已撤销"
                                  : "一键撤销"}
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )
          ) : (
            <div className="ok-card ok-card--flush">
              <div
                className="ok-results-scroll"
                tabIndex={0}
                aria-label="MCP 开放工具基线表"
              >
                <table className="ok-data-table">
                  <thead>
                    <tr>
                      <th>能力 ID</th>
                      <th>用途说明</th>
                      <th>授权范围</th>
                      <th>默认策略</th>
                      <th>接入状态</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visibleCaps.map((cap) => (
                      <tr key={cap.id}>
                        <td>
                          <code className="ok-accent-text">{cap.id}</code>
                        </td>
                        <td>{cap.title}</td>
                        <td>已授权连接</td>
                        <td>
                          <span className="ok-tag ok-tag--green">
                            只读（自动脱敏限行）
                          </span>
                        </td>
                        <td>
                          <span className="ok-tag ok-tag--blue">
                            v0.1-alpha 已注册
                          </span>
                        </td>
                      </tr>
                    ))}
                    {PLANNED_MCP_TOOLS.filter(
                      (t) => !visibleCaps.some((v) => v.id === t.capability),
                    ).map((tool) => (
                      <tr key={tool.capability}>
                        <td>
                          <code className="ok-accent-text">
                            {tool.capability}
                          </code>
                        </td>
                        <td>{tool.description}</td>
                        <td>{tool.scope}</td>
                        <td>
                          <span className="ok-tag ok-tag--muted">
                            {tool.defaultPolicy}
                          </span>
                        </td>
                        <td>
                          <span className="ok-tag ok-tag--muted">
                            {tool.statusLabel}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>

        <div className="ok-note ok-note--blue ok-mt-16">
          <Icon name="ShieldCheck" size={16} />
          <div>
            默认仅开放只读工具，且永久禁止向 MCP 暴露 <code>meta.audit_search</code>、<code>ssh.tunnel_*</code> 与 <code>session.*</code>；所有发给外部 MCP 的结果自动脱敏与限行。
          </div>
        </div>
      </div>
    </div>
  );
}

export interface McpGrantModalProps {
  runtime: RuntimeKind;
  connections: ConnectionDetail[];
  onCreateGrant: (input: {
    client: string;
    connectionId?: string | null;
    expiresInMinutes?: number | null;
    note?: string | null;
  }) => Promise<BridgeCallResult<McpGrantSummary>>;
  onClose: () => void;
}

export function McpGrantModal({
  runtime,
  connections,
  onCreateGrant,
  onClose,
}: McpGrantModalProps) {
  const [clientName, setClientName] = useState("");
  const [connectionId, setConnectionId] = useState("");
  const [expiresMinutes, setExpiresMinutes] = useState<string>("60");
  const [note, setNote] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [issued, setIssued] = useState<McpGrantSummary | null>(null);

  const isDesktop = runtime === "desktop";

  async function handleIssue() {
    if (!isDesktop || submitting) {
      return;
    }
    if (!clientName.trim()) {
      setError("请填写外部 MCP 客户端名称（如 claude-code 或 cursor）。");
      return;
    }
    const mins = expiresMinutes ? Number(expiresMinutes) : null;
    setSubmitting(true);
    setError(null);
    const res = await onCreateGrant({
      client: clientName.trim(),
      connectionId: connectionId || null,
      expiresInMinutes: mins && mins > 0 ? mins : null,
      note: note.trim() || null,
    });
    setSubmitting(false);

    if (!res.ok) {
      setError(res.unavailable ? res.reason : res.error.message);
      return;
    }
    setIssued(res.data);
  }

  return (
    <FocusTrapDialog
      title="新建 MCP 客户端只读授权"
      subtitle={
        isDesktop
          ? "仅开放只读能力，可选限定单一连接；随时可一键撤销"
          : "浏览器预览模式 · 不会签发真实授权"
      }
      onClose={onClose}
      footer={
        <div className="ok-tools ok-tools--end">
          <button
            type="button"
            className="ok-btn ok-btn--secondary"
            onClick={onClose}
          >
            {issued ? "完成" : "取消"}
          </button>
          {!issued && (
            <button
              type="button"
              className="ok-btn ok-btn--primary"
              disabled={!isDesktop || submitting}
              onClick={() => void handleIssue()}
            >
              {submitting
                ? "创建中…"
                : isDesktop
                  ? "创建只读授权"
                  : "创建授权（仅桌面端）"}
            </button>
          )}
        </div>
      }
    >
      <div className="ok-stack">
        {issued ? (
          <div className="ok-note ok-note--green" role="status">
            <Icon name="CircleCheck" size={16} />
            <div className="ok-stack-sm">
              <strong>只读授权已创建</strong>
              <p>
                客户端：<code>{issued.client}</code>
              </p>
              <p>
                授权编号 (grant_id)：<code className="ok-mono">{issued.id}</code>
              </p>
              <p>可在 MCP 访问列表中随时一键撤销该授权。</p>
            </div>
          </div>
        ) : (
          <>
            <label className="ok-field">
              <span>客户端名称 *</span>
              <input
                type="text"
                value={clientName}
                onChange={(event) => {
                  setClientName(event.target.value);
                  setError(null);
                }}
                placeholder="例如 claude-code 或 cursor"
              />
            </label>
            <label className="ok-field">
              <span>绑定连接范围</span>
              <select
                value={connectionId}
                disabled={!isDesktop}
                onChange={(event) => setConnectionId(event.target.value)}
              >
                <option value="">全部已登记连接（仅限只读能力）</option>
                {connections.map((conn) => (
                  <option key={conn.ref} value={conn.ref}>
                    单连接：{conn.name}（
                    {formatEnvironmentLabel(conn.environment)}）
                  </option>
                ))}
              </select>
            </label>
            <label className="ok-field">
              <span>有效期</span>
              <select
                value={expiresMinutes}
                disabled={!isDesktop}
                onChange={(event) => setExpiresMinutes(event.target.value)}
              >
                <option value="30">30 分钟</option>
                <option value="60">1 小时</option>
                <option value="480">8 小时</option>
                <option value="">长期有效（直到手动撤销）</option>
              </select>
            </label>
            <label className="ok-field">
              <span>备注（可选，请勿填写凭据）</span>
              <input
                type="text"
                value={note}
                disabled={!isDesktop}
                onChange={(event) => setNote(event.target.value)}
                placeholder="例如：仅用于排查沙箱订单表"
              />
            </label>

            {error && (
              <div className="ok-note ok-note--red" role="alert">
                <Icon name="TriangleAlert" size={15} />
                <span>{error}</span>
              </div>
            )}

            <div className="ok-note ok-note--blue">
              <Icon name="ShieldCheck" size={15} />
              <span>
                本表单仅签发只读权限；写/高危能力绝不通过只读授权放行，所有调用强制经由策略矩阵、脱敏限行与哈希链审计。
              </span>
            </div>
          </>
        )}
      </div>
    </FocusTrapDialog>
  );
}
