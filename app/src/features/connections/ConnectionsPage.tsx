import { useMemo, useState } from "react";
import {
  backendEnvToTag,
  formatEnvironmentLabel,
  formatEnvironmentTone,
  tagToBackendEnv,
  type BackendEnvironment,
  type BridgeCallResult,
  type ConnectionDetail,
  type ConnectionKind,
  type EnvironmentChangePlan,
  type EnvironmentTag,
  type Resource,
  type RuntimeKind,
  type SecretKind,
  type UpdateConnectionPayload,
} from "../../bridge";
import { FocusTrapDialog, Icon } from "../../shell";
import { ServiceStatusCard } from "../common/ServiceStatusCard";

export interface ConnectionsPageProps {
  runtime: RuntimeKind;
  connectionsResource: Resource<ConnectionDetail[]>;
  onRefresh: () => void;
  onOpenNewConnection: (initialKind?: ConnectionKind) => void;
  onOpenSshImport: () => void;
  onOpenLegacyImport: () => void;
  onOpenSecuritySettings: () => void;
  onOpenInDatabase: (conn: ConnectionDetail) => void;
  onUpdateConnection: (
    payload: UpdateConnectionPayload,
  ) => Promise<BridgeCallResult<ConnectionDetail>>;
  onDeleteConnection: (
    connectionId: string,
  ) => Promise<BridgeCallResult<boolean>>;
  onSetSecret: (
    connectionId: string,
    kind: SecretKind,
    secret: string,
  ) => Promise<BridgeCallResult<ConnectionDetail>>;
  onDeleteSecret: (
    connectionId: string,
    kind: SecretKind,
  ) => Promise<BridgeCallResult<ConnectionDetail>>;
  onPreviewEnvChanges: (
    updates: Array<{ connectionId: string; target: BackendEnvironment }>,
  ) => Promise<BridgeCallResult<EnvironmentChangePlan>>;
  onApplyEnvChanges: (
    updates: Array<{ connectionId: string; target: BackendEnvironment }>,
  ) => Promise<BridgeCallResult<EnvironmentChangePlan>>;
}

type TypeFilter = "all" | "database" | "server";
type ViewMode = "grid" | "table";

function isDatabaseKind(kind: ConnectionKind): boolean {
  return (
    kind === "postgresql" ||
    kind === "mysql" ||
    kind === "sqlite" ||
    kind === "redis"
  );
}

function workspaceActionLabel(kind: ConnectionKind): string {
  if (kind === "ssh") {
    return "打开终端";
  }
  if (kind === "redis") {
    return "打开 Redis";
  }
  return "查库";
}

function permissionBadgeLabel(permission: ConnectionDetail["permission"]): string {
  if (permission === "readwrite") {
    return "受控读写";
  }
  if (permission === "readonly") {
    return "默认只读";
  }
  return "权限未知";
}

function iconForKind(kind: ConnectionKind): string {
  switch (kind) {
    case "sqlite":
      return "HardDrive";
    case "redis":
      return "Layers3";
    case "ssh":
      return "SquareTerminal";
    case "postgresql":
    case "mysql":
      return "Database";
  }
}

export function ConnectionsPage({
  runtime,
  connectionsResource,
  onRefresh,
  onOpenNewConnection,
  onOpenSshImport,
  onOpenLegacyImport,
  onOpenSecuritySettings,
  onOpenInDatabase,
  onUpdateConnection,
  onDeleteConnection,
  onSetSecret,
  onDeleteSecret,
  onPreviewEnvChanges,
  onApplyEnvChanges,
}: ConnectionsPageProps) {
  const [typeFilter, setTypeFilter] = useState<TypeFilter>("all");
  const [envFilter, setEnvFilter] = useState<"all" | EnvironmentTag>("all");
  const [keyword, setKeyword] = useState("");
  const [viewMode, setViewMode] = useState<ViewMode>("grid");

  // 批量选中连接用于手动改环境标签
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [batchEnvTarget, setBatchEnvTarget] = useState<EnvironmentTag>("dev");

  // 环境变更二次确认弹窗状态
  const [pendingEnvConfirm, setPendingEnvConfirm] = useState<{
    updates: Array<{ connectionId: string; target: BackendEnvironment }>;
    plan: EnvironmentChangePlan;
  } | null>(null);
  const [envActionError, setEnvActionError] = useState<string | null>(null);
  const [envActionSuccess, setEnvActionSuccess] = useState<string | null>(null);
  const [envBusy, setEnvBusy] = useState(false);

  // 详情与编辑抽屉状态
  const [activeConnId, setActiveConnId] = useState<string | null>(null);
  const [editName, setEditName] = useState("");
  const [editHost, setEditHost] = useState("");
  const [editPort, setEditPort] = useState("");
  const [editDatabase, setEditDatabase] = useState("");
  const [editUsername, setEditUsername] = useState("");
  const [editFilePath, setEditFilePath] = useState("");
  const [detailEnvTarget, setDetailEnvTarget] =
    useState<EnvironmentTag>("unlabeled");
  const [secretKind, setSecretKind] = useState<SecretKind>("password");
  const [secretInput, setSecretInput] = useState("");
  const [detailFeedback, setDetailFeedback] = useState<{
    tone: "green" | "red";
    text: string;
  } | null>(null);
  const [detailBusy, setDetailBusy] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);

  const allConnections =
    connectionsResource.status === "ready" ? connectionsResource.data : [];

  const filteredConnections = useMemo(() => {
    const kw = keyword.trim().toLowerCase();
    return allConnections.filter((conn) => {
      if (typeFilter === "database" && !isDatabaseKind(conn.kind)) {
        return false;
      }
      if (typeFilter === "server" && conn.kind !== "ssh") {
        return false;
      }
      if (envFilter !== "all" && conn.environment !== envFilter) {
        return false;
      }
      if (kw) {
        const hay = [
          conn.name,
          conn.kind,
          conn.targetHint ?? "",
          conn.database ?? "",
          conn.username ?? "",
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(kw)) {
          return false;
        }
      }
      return true;
    });
  }, [allConnections, typeFilter, envFilter, keyword]);

  const activeConn = useMemo(
    () => allConnections.find((item) => item.ref === activeConnId) ?? null,
    [allConnections, activeConnId],
  );

  function openDetail(conn: ConnectionDetail) {
    setActiveConnId(conn.ref);
    setEditName(conn.name);
    setEditHost(conn.host ?? "");
    setEditPort(conn.port !== null ? String(conn.port) : "");
    setEditDatabase(conn.database ?? "");
    setEditUsername(conn.username ?? "");
    setEditFilePath(conn.filePath ?? "");
    setDetailEnvTarget(conn.environment);
    setSecretKind(conn.kind === "ssh" ? "ssh_passphrase" : "password");
    setSecretInput("");
    setDetailFeedback(null);
    setConfirmDelete(false);
  }

  function closeDetail() {
    setActiveConnId(null);
    setSecretInput("");
    setDetailFeedback(null);
    setConfirmDelete(false);
  }

  function toggleSelection(ref: string) {
    setSelectedIds((prev) =>
      prev.includes(ref) ? prev.filter((id) => id !== ref) : [...prev, ref],
    );
  }

  async function requestEnvChangeConfirmation(
    updates: Array<{ connectionId: string; target: BackendEnvironment }>,
  ) {
    setEnvActionError(null);
    setEnvActionSuccess(null);
    setEnvBusy(true);
    const preview = await onPreviewEnvChanges(updates);
    setEnvBusy(false);

    if (!preview.ok) {
      setEnvActionError(
        preview.unavailable ? preview.reason : preview.error.message,
      );
      return;
    }

    setPendingEnvConfirm({ updates, plan: preview.data });
  }

  async function confirmApplyEnvChanges() {
    if (!pendingEnvConfirm) {
      return;
    }
    setEnvBusy(true);
    setEnvActionError(null);
    const res = await onApplyEnvChanges(pendingEnvConfirm.updates);
    setEnvBusy(false);

    if (!res.ok) {
      setEnvActionError(res.unavailable ? res.reason : res.error.message);
      return;
    }

    const plan = res.data;
    setPendingEnvConfirm(null);
    setSelectedIds([]);
    setEnvActionSuccess(
      `已更新 ${plan.changed_count} 条连接的环境标签${
        plan.prod_downgrade_count > 0
          ? `（含 ${plan.prod_downgrade_count} 条脱离生产级保护，已记录审计）`
          : "（已记录审计）"
      }。`,
    );
  }

  async function handleSaveMetadata() {
    if (!activeConn) {
      return;
    }
    setDetailBusy(true);
    setDetailFeedback(null);

    const payload: UpdateConnectionPayload = {
      connectionId: activeConn.ref,
      name: editName.trim(),
    };
    if (activeConn.kind === "sqlite") {
      payload.filePath = editFilePath.trim() || null;
    } else {
      const parsedPort = editPort.trim() ? Number(editPort.trim()) : null;
      if (
        parsedPort !== null &&
        (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535)
      ) {
        setDetailBusy(false);
        setDetailFeedback({ tone: "red", text: "端口必须为 1–65535 的整数。" });
        return;
      }
      payload.host = editHost.trim() || null;
      payload.port = parsedPort;
      payload.username = editUsername.trim() || null;
      if (
        activeConn.kind === "postgresql" ||
        activeConn.kind === "mysql" ||
        activeConn.kind === "redis"
      ) {
        payload.database = editDatabase.trim() || null;
      }
    }

    const res = await onUpdateConnection(payload);
    setDetailBusy(false);
    if (!res.ok) {
      setDetailFeedback({
        tone: "red",
        text: res.unavailable ? res.reason : res.error.message,
      });
      return;
    }
    setDetailFeedback({ tone: "green", text: "连接非敏感元数据已保存。" });
  }

  async function handleSaveSecret() {
    if (!activeConn) {
      return;
    }
    if (!secretInput) {
      setDetailFeedback({ tone: "red", text: "请输入要写入系统钥匙串的凭据。" });
      return;
    }
    setDetailBusy(true);
    setDetailFeedback(null);
    const res = await onSetSecret(activeConn.ref, secretKind, secretInput);
    // 无论成功与否，提交后立即清空前端内存中的明文输入
    setSecretInput("");
    setDetailBusy(false);
    if (!res.ok) {
      setDetailFeedback({
        tone: "red",
        text: res.unavailable ? res.reason : res.error.message,
      });
      return;
    }
    setDetailFeedback({
      tone: "green",
      text: "凭据已安全写入系统钥匙串（前端绝不保留或回显明文）。",
    });
  }

  async function handleClearSecret() {
    if (!activeConn) {
      return;
    }
    setDetailBusy(true);
    setDetailFeedback(null);
    const res = await onDeleteSecret(activeConn.ref, secretKind);
    setDetailBusy(false);
    if (!res.ok) {
      setDetailFeedback({
        tone: "red",
        text: res.unavailable ? res.reason : res.error.message,
      });
      return;
    }
    setDetailFeedback({ tone: "green", text: "指定槽位的钥匙串凭据已清理。" });
  }

  async function handleConfirmDelete() {
    if (!activeConn) {
      return;
    }
    setDetailBusy(true);
    const res = await onDeleteConnection(activeConn.ref);
    setDetailBusy(false);
    if (!res.ok) {
      setDetailFeedback({
        tone: "red",
        text: res.unavailable ? res.reason : res.error.message,
      });
      return;
    }
    closeDetail();
  }

  return (
    <div className="ok-page-scroll">
      <div className="ok-content">
        <div className="ok-page-header">
          <div>
            <h1>连接管理</h1>
            <p className="ok-muted">
              管理数据库与服务器连接，按环境分级限制读写权限。新建与导入连接默认「未标注 · 按生产处理」，仅人工可修改环境标签。
            </p>
          </div>
          <div className="ok-tools">
            {runtime === "desktop" && (
              <>
                <button
                  type="button"
                  className="ok-btn ok-btn--secondary"
                  onClick={onOpenLegacyImport}
                >
                  <Icon name="Upload" size={14} />
                  <span>导入老工具连接</span>
                </button>
                <button
                  type="button"
                  className="ok-btn ok-btn--secondary"
                  onClick={onOpenSshImport}
                >
                  <Icon name="Upload" size={14} />
                  <span>导入 ~/.ssh/config</span>
                </button>
                <button
                  type="button"
                  className="ok-btn ok-btn--secondary"
                  onClick={onRefresh}
                >
                  <Icon name="RefreshCw" size={14} />
                  <span>刷新</span>
                </button>
              </>
            )}
            <button
              type="button"
              className="ok-btn ok-btn--primary"
              onClick={() => onOpenNewConnection()}
            >
              <Icon name="Plus" size={15} />
              <span>新建连接</span>
            </button>
          </div>
        </div>

        <div className="ok-filter-bar">
          <div className="ok-seg" role="group" aria-label="按连接类型筛选">
            {(
              [
                ["all", "全部"],
                ["database", "数据库"],
                ["server", "服务器"],
              ] as const
            ).map(([value, label]) => (
              <button
                key={value}
                type="button"
                className={
                  typeFilter === value
                    ? "ok-seg__btn ok-seg__btn--on"
                    : "ok-seg__btn"
                }
                aria-pressed={typeFilter === value}
                onClick={() => setTypeFilter(value)}
              >
                {label}
              </button>
            ))}
          </div>

          <div className="ok-filter-bar__controls">
            <div className="ok-input-box ok-input-box--sm">
              <Icon name="Search" size={14} className="ok-muted" />
              <input
                type="text"
                value={keyword}
                onChange={(event) => setKeyword(event.target.value)}
                placeholder="筛选连接名称或目标…"
                aria-label="筛选连接"
              />
            </div>

            <select
              className="ok-select"
              aria-label="按环境筛选"
              value={envFilter}
              onChange={(event) =>
                setEnvFilter(event.target.value as "all" | EnvironmentTag)
              }
            >
              <option value="all">全部环境</option>
              <option value="unlabeled">
                {formatEnvironmentLabel("unlabeled")}
              </option>
              <option value="dev">{formatEnvironmentLabel("dev")}</option>
              <option value="test">{formatEnvironmentLabel("test")}</option>
              <option value="staging">{formatEnvironmentLabel("staging")}</option>
              <option value="prod">{formatEnvironmentLabel("prod")}</option>
            </select>

            <div className="ok-seg" role="group" aria-label="切换列表视图">
              <button
                type="button"
                className={
                  viewMode === "grid"
                    ? "ok-seg__btn ok-seg__btn--on"
                    : "ok-seg__btn"
                }
                aria-label="卡片视图"
                aria-pressed={viewMode === "grid"}
                onClick={() => setViewMode("grid")}
              >
                <Icon name="LayoutGrid" size={14} />
              </button>
              <button
                type="button"
                className={
                  viewMode === "table"
                    ? "ok-seg__btn ok-seg__btn--on"
                    : "ok-seg__btn"
                }
                aria-label="列表视图"
                aria-pressed={viewMode === "table"}
                onClick={() => setViewMode("table")}
              >
                <Icon name="List" size={14} />
              </button>
            </div>
          </div>
        </div>

        {runtime === "desktop" && selectedIds.length > 0 && (
          <div className="ok-batch-bar">
            <span className="ok-small">
              已选择 <strong>{selectedIds.length}</strong> 条连接
            </span>
            <div className="ok-tools">
              <select
                className="ok-select"
                aria-label="批量目标环境"
                value={batchEnvTarget}
                onChange={(event) =>
                  setBatchEnvTarget(event.target.value as EnvironmentTag)
                }
              >
                <option value="unlabeled">
                  {formatEnvironmentLabel("unlabeled")}
                </option>
                <option value="dev">{formatEnvironmentLabel("dev")}</option>
                <option value="test">{formatEnvironmentLabel("test")}</option>
                <option value="staging">
                  {formatEnvironmentLabel("staging")}
                </option>
                <option value="prod">{formatEnvironmentLabel("prod")}</option>
              </select>
              <button
                type="button"
                className="ok-btn ok-btn--primary ok-btn--sm"
                disabled={envBusy}
                onClick={() =>
                  void requestEnvChangeConfirmation(
                    selectedIds.map((connectionId) => ({
                      connectionId,
                      target: tagToBackendEnv(batchEnvTarget),
                    })),
                  )
                }
              >
                批量修改环境标签
              </button>
              <button
                type="button"
                className="ok-btn ok-btn--ghost ok-btn--sm"
                onClick={() => setSelectedIds([])}
              >
                取消选择
              </button>
            </div>
          </div>
        )}

        {envActionError && (
          <div className="ok-note ok-note--red ok-mt-8" role="alert">
            <Icon name="TriangleAlert" size={16} />
            <span>{envActionError}</span>
          </div>
        )}
        {envActionSuccess && (
          <div className="ok-note ok-note--green ok-mt-8" role="status">
            <Icon name="CircleCheck" size={16} />
            <span>{envActionSuccess}</span>
          </div>
        )}

        {connectionsResource.status !== "ready" ? (
          <div className="ok-mt-16">
            <ServiceStatusCard
              resource={connectionsResource}
              title={
                connectionsResource.status === "empty"
                  ? "尚未添加任何连接"
                  : "连接列表状态"
              }
              action={
                <div className="ok-tools">
                  <button
                    type="button"
                    className="ok-btn ok-btn--primary ok-btn--sm"
                    onClick={() => onOpenNewConnection()}
                  >
                    新建连接
                  </button>
                  {runtime === "desktop" && (
                    <>
                      <button
                        type="button"
                        className="ok-btn ok-btn--secondary ok-btn--sm"
                        onClick={onOpenLegacyImport}
                      >
                        导入老工具连接
                      </button>
                      <button
                        type="button"
                        className="ok-btn ok-btn--secondary ok-btn--sm"
                        onClick={onOpenSshImport}
                      >
                        导入 ~/.ssh/config
                      </button>
                    </>
                  )}
                  <button
                    type="button"
                    className="ok-btn ok-btn--ghost ok-btn--sm"
                    onClick={onOpenSecuritySettings}
                  >
                    查看环境分级策略
                  </button>
                </div>
              }
            />
          </div>
        ) : filteredConnections.length === 0 ? (
          <div className="ok-mt-16">
            <ServiceStatusCard
              resource={{
                status: "empty",
                message: "当前筛选条件下没有匹配的连接，请调整类型、环境或关键词。",
              }}
              title="无匹配连接"
              action={
                <button
                  type="button"
                  className="ok-btn ok-btn--secondary ok-btn--sm"
                  onClick={() => {
                    setTypeFilter("all");
                    setEnvFilter("all");
                    setKeyword("");
                  }}
                >
                  重置筛选
                </button>
              }
            />
          </div>
        ) : viewMode === "grid" ? (
          <div className="ok-conn-grid ok-mt-16">
            {filteredConnections.map((conn) => {
              const checked = selectedIds.includes(conn.ref);
              return (
                <article
                  key={conn.ref}
                  className={
                    checked
                      ? "ok-card ok-conn-item ok-conn-item--selected"
                      : "ok-card ok-conn-item"
                  }
                >
                  <div className="ok-between">
                    <label className="ok-row ok-min-w-0">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleSelection(conn.ref)}
                        aria-label={`选择连接 ${conn.name}`}
                      />
                      <span className="ok-tile ok-tile--sm ok-tile--blue">
                        <Icon name={iconForKind(conn.kind)} size={15} />
                      </span>
                      <strong className="ok-clip">{conn.name}</strong>
                    </label>
                    <span
                      className={`ok-tag ok-tag--${formatEnvironmentTone(conn.environment)}`}
                    >
                      {formatEnvironmentLabel(conn.environment)}
                    </span>
                  </div>

                  <p className="ok-muted ok-small ok-mono ok-clip">
                    {conn.kind.toUpperCase()} ·{" "}
                    {conn.targetHint ?? "未设置目标"}
                  </p>

                  <div className="ok-between ok-wrap-gap">
                    <div className="ok-tools">
                      <span
                        className={
                          conn.hasSecret
                            ? "ok-tag ok-tag--green"
                            : "ok-tag ok-tag--muted"
                        }
                      >
                        {conn.hasSecret ? "凭据已配置" : "未配置凭据"}
                      </span>
                      <span className="ok-tag ok-tag--muted">
                        {permissionBadgeLabel(conn.permission)}
                      </span>
                    </div>

                    <div className="ok-tools">
                      <button
                        type="button"
                        className="ok-btn ok-btn--secondary ok-btn--sm"
                        onClick={() => onOpenInDatabase(conn)}
                      >
                        {workspaceActionLabel(conn.kind)}
                      </button>
                      <button
                        type="button"
                        className="ok-btn ok-btn--ghost ok-btn--sm"
                        onClick={() => openDetail(conn)}
                      >
                        详情与管理
                      </button>
                    </div>
                  </div>
                </article>
              );
            })}
          </div>
        ) : (
          <div className="ok-card ok-card--flush ok-mt-16">
            <div className="ok-results-scroll" tabIndex={0}>
              <table className="ok-data-table">
                <thead>
                  <tr>
                    <th>选</th>
                    <th>名称</th>
                    <th>类型</th>
                    <th>目标</th>
                    <th>环境标签</th>
                    <th>凭据状态</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredConnections.map((conn) => (
                    <tr key={conn.ref}>
                      <td>
                        <input
                          type="checkbox"
                          checked={selectedIds.includes(conn.ref)}
                          onChange={() => toggleSelection(conn.ref)}
                          aria-label={`选择连接 ${conn.name}`}
                        />
                      </td>
                      <td>
                        <strong>{conn.name}</strong>
                      </td>
                      <td className="ok-mono">{conn.kind}</td>
                      <td className="ok-mono">{conn.targetHint ?? "—"}</td>
                      <td>
                        <span
                          className={`ok-tag ok-tag--${formatEnvironmentTone(conn.environment)}`}
                        >
                          {formatEnvironmentLabel(conn.environment)}
                        </span>
                      </td>
                      <td>
                        <span
                          className={
                            conn.hasSecret
                              ? "ok-tag ok-tag--green"
                              : "ok-tag ok-tag--muted"
                          }
                        >
                          {conn.hasSecret ? "已配置" : "未配置"}
                        </span>
                      </td>
                      <td>
                        <div className="ok-tools">
                          <button
                            type="button"
                            className="ok-btn ok-btn--secondary ok-btn--sm"
                            onClick={() => onOpenInDatabase(conn)}
                          >
                            {workspaceActionLabel(conn.kind)}
                          </button>
                          <button
                            type="button"
                            className="ok-btn ok-btn--ghost ok-btn--sm"
                            onClick={() => openDetail(conn)}
                          >
                            管理
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        <div className="ok-note ok-note--blue ok-mt-16">
          <Icon name="LockKeyhole" size={16} />
          <div>
            <strong>凭据与权限边界</strong>
            <p>
              连接列表与详情仅接收后端返回的非敏感元数据，已有凭据只显示「已配置」布尔状态；所有凭据写入系统钥匙串后永不回传前端，AI 与 MCP 永远只拿连接引用。
            </p>
          </div>
        </div>
      </div>

      {/* 连接详情 / 编辑 / 钥匙串凭据 / 单个环境标签修改抽屉 */}
      {activeConn && (
        <FocusTrapDialog
          title={`连接管理 · ${activeConn.name}`}
          subtitle={`ID: ${activeConn.ref} · ${activeConn.kind.toUpperCase()}`}
          variant="drawer"
          onClose={closeDetail}
          footer={
            <div className="ok-between ok-full-width">
              {!confirmDelete ? (
                <button
                  type="button"
                  className="ok-btn ok-btn--danger ok-btn--sm"
                  disabled={detailBusy}
                  onClick={() => setConfirmDelete(true)}
                >
                  删除连接
                </button>
              ) : (
                <div className="ok-tools">
                  <button
                    type="button"
                    className="ok-btn ok-btn--danger ok-btn--sm"
                    disabled={detailBusy}
                    onClick={() => void handleConfirmDelete()}
                  >
                    确认永久删除
                  </button>
                  <button
                    type="button"
                    className="ok-btn ok-btn--ghost ok-btn--sm"
                    onClick={() => setConfirmDelete(false)}
                  >
                    取消
                  </button>
                </div>
              )}
              <button
                type="button"
                className="ok-btn ok-btn--secondary"
                onClick={closeDetail}
              >
                关闭
              </button>
            </div>
          }
        >
          <div className="ok-stack">
            {detailFeedback && (
              <div
                className={
                  detailFeedback.tone === "green"
                    ? "ok-note ok-note--green"
                    : "ok-note ok-note--red"
                }
                role="status"
              >
                <Icon
                  name={
                    detailFeedback.tone === "green"
                      ? "CircleCheck"
                      : "TriangleAlert"
                  }
                  size={15}
                />
                <span>{detailFeedback.text}</span>
              </div>
            )}

            <section className="ok-section-card">
              <div className="ok-between">
                <h3>非敏感元数据</h3>
                <span
                  className={`ok-tag ok-tag--${formatEnvironmentTone(activeConn.environment)}`}
                >
                  {formatEnvironmentLabel(activeConn.environment)}
                </span>
              </div>

              <label className="ok-field">
                <span>连接名称</span>
                <input
                  type="text"
                  value={editName}
                  onChange={(e) => setEditName(e.target.value)}
                />
              </label>

              {activeConn.kind === "sqlite" ? (
                <label className="ok-field">
                  <span>本地 SQLite 文件路径</span>
                  <input
                    type="text"
                    value={editFilePath}
                    onChange={(e) => setEditFilePath(e.target.value)}
                  />
                </label>
              ) : (
                <>
                  <div className="ok-fields-grid">
                    <label className="ok-field">
                      <span>主机地址</span>
                      <input
                        type="text"
                        value={editHost}
                        onChange={(e) => setEditHost(e.target.value)}
                      />
                    </label>
                    <label className="ok-field">
                      <span>端口</span>
                      <input
                        type="text"
                        inputMode="numeric"
                        value={editPort}
                        onChange={(e) => setEditPort(e.target.value)}
                      />
                    </label>
                  </div>
                  <div className="ok-fields-grid">
                    <label className="ok-field">
                      <span>用户名</span>
                      <input
                        type="text"
                        value={editUsername}
                        onChange={(e) => setEditUsername(e.target.value)}
                      />
                    </label>
                    {activeConn.kind !== "ssh" && (
                      <label className="ok-field">
                        <span>默认数据库</span>
                        <input
                          type="text"
                          value={editDatabase}
                          onChange={(e) => setEditDatabase(e.target.value)}
                        />
                      </label>
                    )}
                  </div>
                </>
              )}

              {activeConn.sshOptions && (
                <div className="ok-inset ok-small">
                  <strong>SSH 附加摘要（只读）</strong>
                  <span className="ok-muted">
                    IdentityFile: {activeConn.sshOptions.identity_file ?? "—"} ·
                    ProxyJump: {activeConn.sshOptions.proxy_jump ?? "—"}
                  </span>
                </div>
              )}

              <div>
                <button
                  type="button"
                  className="ok-btn ok-btn--primary ok-btn--sm"
                  disabled={detailBusy}
                  onClick={() => void handleSaveMetadata()}
                >
                  保存非敏感配置
                </button>
              </div>
            </section>

            <section className="ok-section-card">
              <div className="ok-between">
                <h3>人工修改环境标签</h3>
                <span className="ok-tag ok-tag--amber">需二次确认与审计</span>
              </div>
              <div className="ok-row">
                <select
                  className="ok-select ok-full-width"
                  aria-label="选择新的环境标签"
                  value={detailEnvTarget}
                  onChange={(e) =>
                    setDetailEnvTarget(e.target.value as EnvironmentTag)
                  }
                >
                  <option value="unlabeled">
                    {formatEnvironmentLabel("unlabeled")}
                  </option>
                  <option value="dev">{formatEnvironmentLabel("dev")}</option>
                  <option value="test">{formatEnvironmentLabel("test")}</option>
                  <option value="staging">
                    {formatEnvironmentLabel("staging")}
                  </option>
                  <option value="prod">{formatEnvironmentLabel("prod")}</option>
                </select>
                <button
                  type="button"
                  className="ok-btn ok-btn--secondary ok-btn--sm"
                  disabled={
                    envBusy || detailEnvTarget === activeConn.environment
                  }
                  onClick={() =>
                    void requestEnvChangeConfirmation([
                      {
                        connectionId: activeConn.ref,
                        target: tagToBackendEnv(detailEnvTarget),
                      },
                    ])
                  }
                >
                  预演并修改
                </button>
              </div>
            </section>

            {activeConn.kind !== "sqlite" && (
              <section className="ok-section-card">
                <div className="ok-between">
                  <h3>系统钥匙串凭据</h3>
                  <span
                    className={
                      activeConn.hasSecret
                        ? "ok-tag ok-tag--green"
                        : "ok-tag ok-tag--muted"
                    }
                  >
                    {activeConn.hasSecret ? "已配置" : "未配置"}
                  </span>
                </div>
                <p className="ok-muted ok-small">
                  仅支持覆写或清理系统钥匙串凭据，永不从后端读取或展示明文密码。
                </p>
                <label className="ok-field">
                  <span>凭据槽位</span>
                  <select
                    value={secretKind}
                    onChange={(e) =>
                      setSecretKind(e.target.value as SecretKind)
                    }
                  >
                    <option value="password">主登录密码 (password)</option>
                    <option value="ssh_passphrase">
                      SSH 私钥口令 (ssh_passphrase)
                    </option>
                    <option value="token">访问令牌 (token)</option>
                  </select>
                </label>
                <label className="ok-field">
                  <span>新凭据值</span>
                  <input
                    type="password"
                    value={secretInput}
                    onChange={(e) => setSecretInput(e.target.value)}
                    placeholder="输入后直接写入系统钥匙串并立即清空输入框"
                    autoComplete="new-password"
                  />
                </label>
                <div className="ok-tools">
                  <button
                    type="button"
                    className="ok-btn ok-btn--primary ok-btn--sm"
                    disabled={detailBusy || !secretInput}
                    onClick={() => void handleSaveSecret()}
                  >
                    写入钥匙串
                  </button>
                  <button
                    type="button"
                    className="ok-btn ok-btn--ghost ok-btn--sm"
                    disabled={detailBusy}
                    onClick={() => void handleClearSecret()}
                  >
                    清除该槽位凭据
                  </button>
                </div>
              </section>
            )}
          </div>
        </FocusTrapDialog>
      )}

      {/* 环境标签变更二次确认弹窗（ADR-001 §2.2） */}
      {pendingEnvConfirm && (
        <FocusTrapDialog
          title="确认修改环境标签"
          subtitle="环境标签直接决定策略严格程度，所有变更均写入防篡改审计日志"
          onClose={() => setPendingEnvConfirm(null)}
          footer={
            <div className="ok-tools ok-tools--end">
              <button
                type="button"
                className="ok-btn ok-btn--secondary"
                onClick={() => setPendingEnvConfirm(null)}
              >
                取消
              </button>
              <button
                type="button"
                className={
                  pendingEnvConfirm.plan.prod_downgrade_count > 0
                    ? "ok-btn ok-btn--danger"
                    : "ok-btn ok-btn--primary"
                }
                disabled={envBusy || pendingEnvConfirm.plan.changed_count === 0}
                onClick={() => void confirmApplyEnvChanges()}
              >
                {envBusy ? "提交中…" : "确认应用变更"}
              </button>
            </div>
          }
        >
          <div className="ok-stack">
            {pendingEnvConfirm.plan.prod_downgrade_count > 0 && (
              <div className="ok-note ok-note--red" role="alert">
                <Icon name="TriangleAlert" size={16} />
                <div>
                  <strong>高风险降级提醒</strong>
                  <p>
                    本次变更将使{" "}
                    <strong>
                      {pendingEnvConfirm.plan.prod_downgrade_count}
                    </strong>{" "}
                    条连接脱离「生产 / 未标注」保护等级，同时自动撤销受影响连接的旧无人值守授权。
                  </p>
                </div>
              </div>
            )}

            <div className="ok-kv">
              <span>实际变更数</span>
              <strong>{pendingEnvConfirm.plan.changed_count} 条</strong>
              <span>保护降级数</span>
              <strong>{pendingEnvConfirm.plan.downgrade_count} 条</strong>
              <span>脱离生产保护</span>
              <strong>{pendingEnvConfirm.plan.prod_downgrade_count} 条</strong>
            </div>

            <div className="ok-stack-sm">
              {pendingEnvConfirm.plan.items.map((item) => (
                <div key={item.connection_ref.id} className="ok-inset">
                  <div className="ok-between">
                    <strong>{item.connection_name}</strong>
                    <span className="ok-small">
                      {formatEnvironmentLabel(backendEnvToTag(item.from))} →{" "}
                      <strong>
                        {formatEnvironmentLabel(backendEnvToTag(item.to))}
                      </strong>
                    </span>
                  </div>
                  {item.leaves_prod_protection && (
                    <span className="ok-error-text ok-small">
                      将脱离生产级保护，请务必确认该连接非真实生产库。
                    </span>
                  )}
                </div>
              ))}
            </div>
          </div>
        </FocusTrapDialog>
      )}
    </div>
  );
}
