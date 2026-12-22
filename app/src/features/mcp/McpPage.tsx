import { useMemo, useState } from "react";
import {
  formatEnvironmentLabel,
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
  const allCatalog =
    mcpResource.status === "ready"
      ? (mcpResource.data.allCapabilities ?? [])
      : [];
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
            <h1>MCP 访问与能力授权</h1>
            <p className="ok-muted">
              管理外部 MCP 客户端（Claude Code / Cursor 等）授权。支持默认 10 项只读工具与「客户端 × 单一连接」显式写/执行授权；撤权零宽限期即时生效。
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
              <span>新建 MCP 授权</span>
            </button>
          </div>
        </div>

        <section className="ok-card ok-between ok-wrap-gap">
          <div className="ok-row">
            <span className="ok-tile ok-tile--blue">
              <Icon name="Blocks" size={20} />
            </span>
            <div>
              <h3>MCP 统一策略授权存储</h3>
              <p className="ok-muted ok-small">
                {isDesktop
                  ? `已接通 opskeel-dispatch 与 opskeel-mcp · 有效授权 ${activeCount} 条 · 全量 10 项只读工具 + 受控单连接写授权`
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
              ? "全量 MVP 工具已注册"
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
            全量能力与永禁清单 ({allCatalog.length})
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
                    "当前尚未颁发任何 MCP 客户端授权。点击「新建 MCP 授权」可创建只读授权或单连接受控写授权。",
                }}
                title="暂无客户端授权"
                action={
                  <button
                    type="button"
                    className="ok-btn ok-btn--primary ok-btn--sm"
                    onClick={onOpenGrantModal}
                  >
                    新建 MCP 授权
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
                        <th>授权 ID</th>
                        <th>绑定连接</th>
                        <th>权限范围</th>
                        <th>状态</th>
                        <th>创建时间</th>
                        <th>操作</th>
                      </tr>
                    </thead>
                    <tbody>
                      {grants.map((grant) => {
                        const isWriteGrant =
                          grant.capabilities.mode !== "read_only_all";
                        return (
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
                                : "全部连接（仅限只读）"}
                            </td>
                            <td>
                              <span
                                className={
                                  isWriteGrant
                                    ? "ok-tag ok-tag--amber"
                                    : "ok-tag ok-tag--green"
                                }
                              >
                                {grant.capabilities.mode === "read_only_all"
                                  ? "全量 10 项只读能力"
                                  : `显式授权：${grant.capabilities.capabilities.join(", ")}`}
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
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            )
          ) : (
            <div className="ok-card ok-card--flush">
              <div className="ok-results-scroll" tabIndex={0}>
                <table className="ok-data-table">
                  <thead>
                    <tr>
                      <th>能力 ID</th>
                      <th>用途说明</th>
                      <th>属性</th>
                      <th>MCP 开放策略</th>
                    </tr>
                  </thead>
                  <tbody>
                    {allCatalog.map((cap) => (
                      <tr key={cap.id}>
                        <td>
                          <code className="ok-accent-text">{cap.id}</code>
                        </td>
                        <td>{cap.title}</td>
                        <td>
                          <span
                            className={`ok-tag ok-tag--${
                              cap.permanentlyForbidden
                                ? "red"
                                : cap.defaultReadOnly
                                  ? "green"
                                  : "amber"
                            }`}
                          >
                            {cap.permanentlyForbidden
                              ? "永久禁止"
                              : cap.defaultReadOnly
                                ? "只读工具"
                                : "写 / 执行工具"}
                          </span>
                        </td>
                        <td>
                          {cap.permanentlyForbidden ? (
                            <span className="ok-small ok-error-text">
                              由 Dispatcher 硬性拒绝，永不开放给外部 MCP
                            </span>
                          ) : cap.defaultReadOnly ? (
                            <span className="ok-small ok-green-text">
                              随只读授权默认开放（自动脱敏限行）
                            </span>
                          ) : (
                            <span className="ok-small">
                              需按「客户端 × 单一连接」显式授予，调用仍走审批与审计
                            </span>
                          )}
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
            永久禁止向任何 MCP 客户端暴露 <code>meta.*</code>（审计/环境变更）、
            <code>session.*</code>、<code>ssh.tunnel_*</code> 与{" "}
            <code>pty.*</code>；单连接写授权即便放通授权门槛，实际调用仍强制经由统一策略矩阵、审批与哈希链审计。
          </div>
        </div>
      </div>
    </div>
  );
}

export interface McpGrantModalProps {
  runtime: RuntimeKind;
  connections: ConnectionDetail[];
  onCreateReadOnlyGrant: (input: {
    client: string;
    connectionId?: string | null;
    expiresInMinutes?: number | null;
    note?: string | null;
  }) => Promise<BridgeCallResult<McpGrantSummary>>;
  onCreateWriteGrant: (input: {
    client: string;
    connectionId: string;
    capabilityId: string;
    expiresInMinutes?: number | null;
    note?: string | null;
  }) => Promise<BridgeCallResult<McpGrantSummary>>;
  onClose: () => void;
}

const EXPLICIT_WRITE_CAPABILITIES = [
  { id: "db.query", label: "db.query（受控 SQL 写语句，经审批）" },
  { id: "db.edit_rows", label: "db.edit_rows（按主键编辑/删除表行）" },
  { id: "db.import", label: "db.import（受控批量导入）" },
  { id: "redis.command", label: "redis.command（受控 Redis 命令）" },
  { id: "sftp.write", label: "sftp.write（远程文件写前 Diff + 审批写入）" },
  { id: "ssh.exec", label: "ssh.exec（离散受控 SSH 命令）" },
];

export function McpGrantModal({
  runtime,
  connections,
  onCreateReadOnlyGrant,
  onCreateWriteGrant,
  onClose,
}: McpGrantModalProps) {
  const [grantMode, setGrantMode] = useState<"readonly" | "write_single">(
    "readonly",
  );
  const [clientName, setClientName] = useState("");
  const [connectionId, setConnectionId] = useState("");
  const [capabilityId, setCapabilityId] = useState("db.edit_rows");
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

    let res: BridgeCallResult<McpGrantSummary>;
    if (grantMode === "write_single") {
      if (!connectionId) {
        setSubmitting(false);
        setError("写/执行能力授权必须严格绑定单一连接，禁止全局通配授权。");
        return;
      }
      res = await onCreateWriteGrant({
        client: clientName.trim(),
        connectionId,
        capabilityId,
        expiresInMinutes: mins && mins > 0 ? mins : null,
        note: note.trim() || null,
      });
    } else {
      res = await onCreateReadOnlyGrant({
        client: clientName.trim(),
        connectionId: connectionId || null,
        expiresInMinutes: mins && mins > 0 ? mins : null,
        note: note.trim() || null,
      });
    }

    setSubmitting(false);
    if (!res.ok) {
      setError(res.unavailable ? res.reason : res.error.message);
      return;
    }
    setIssued(res.data);
  }

  return (
    <FocusTrapDialog
      title="新建 MCP 客户端授权"
      subtitle="支持默认只读授权与「客户端 × 单一连接」显式写/执行能力授权"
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
                : grantMode === "write_single"
                  ? "颁发单连接写/执行授权"
                  : "颁发只读授权"}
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
              <strong>MCP 授权已创建</strong>
              <p>
                客户端：<code>{issued.client}</code>
              </p>
              <p>
                授权 ID：<code className="ok-mono">{issued.id}</code>
              </p>
              <p>可在 MCP 访问列表中随时一键撤销（零宽限期）。</p>
            </div>
          </div>
        ) : (
          <>
            <div className="ok-seg ok-seg--full" role="group" aria-label="授权模式">
              <button
                type="button"
                className={
                  grantMode === "readonly"
                    ? "ok-seg__btn ok-seg__btn--on"
                    : "ok-seg__btn"
                }
                onClick={() => {
                  setGrantMode("readonly");
                  setError(null);
                }}
              >
                全部只读能力（默认推荐）
              </button>
              <button
                type="button"
                className={
                  grantMode === "write_single"
                    ? "ok-seg__btn ok-seg__btn--on"
                    : "ok-seg__btn"
                }
                onClick={() => {
                  setGrantMode("write_single");
                  if (!connectionId && connections[0]) {
                    setConnectionId(connections[0].ref);
                  }
                  setError(null);
                }}
              >
                单连接显式写/执行授权
              </button>
            </div>

            <label className="ok-field">
              <span>客户端名称 *</span>
              <input
                type="text"
                value={clientName}
                onChange={(e) => {
                  setClientName(e.target.value);
                  setError(null);
                }}
                placeholder="例如 claude-code 或 cursor"
              />
            </label>

            <label className="ok-field">
              <span>
                绑定连接范围{grantMode === "write_single" ? "（单连接必选）*" : ""}
              </span>
              <select
                value={connectionId}
                disabled={!isDesktop}
                onChange={(e) => setConnectionId(e.target.value)}
              >
                {grantMode === "readonly" && (
                  <option value="">全部已登记连接（仅限只读能力）</option>
                )}
                {connections.map((conn) => (
                  <option key={conn.ref} value={conn.ref}>
                    单连接：{conn.name}（
                    {formatEnvironmentLabel(conn.environment)}）
                  </option>
                ))}
              </select>
            </label>

            {grantMode === "write_single" && (
              <label className="ok-field">
                <span>显式授予的能力 ID *</span>
                <select
                  value={capabilityId}
                  onChange={(e) => setCapabilityId(e.target.value)}
                >
                  {EXPLICIT_WRITE_CAPABILITIES.map((cap) => (
                    <option key={cap.id} value={cap.id}>
                      {cap.label}
                    </option>
                  ))}
                </select>
              </label>
            )}

            <label className="ok-field">
              <span>有效期</span>
              <select
                value={expiresMinutes}
                disabled={!isDesktop}
                onChange={(e) => setExpiresMinutes(e.target.value)}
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
                onChange={(e) => setNote(e.target.value)}
                placeholder="例如：仅用于排查沙箱订单表"
              />
            </label>

            {error && (
              <div className="ok-note ok-note--red" role="alert">
                <Icon name="TriangleAlert" size={15} />
                <span>{error}</span>
              </div>
            )}

            <div className="ok-note ok-note--amber">
              <Icon name="ShieldCheck" size={15} />
              <span>
                永禁项（<code>meta.*</code> / <code>session.*</code> /{" "}
                <code>ssh.tunnel_*</code> / <code>pty.*</code>）由后端{" "}
                <code>Dispatcher</code> 强制拦截拒绝授权。
              </span>
            </div>
          </>
        )}
      </div>
    </FocusTrapDialog>
  );
}
