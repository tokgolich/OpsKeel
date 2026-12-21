import { useMemo, useState } from "react";
import {
  formatEnvironmentLabel,
  formatEnvironmentTone,
  OFFLINE_SERVICE_RESOURCES,
  type BridgeError,
  type ConnectionDetail,
  type DatabaseMode,
  type DatabaseResultTab,
  type DatabaseSqlTab,
  type InvokeCapabilityResponse,
  type PendingApprovalsSnapshot,
  type Resource,
  type RuntimeKind,
  type SchemaSnapshot,
  type TableSchema,
  type Workspace,
} from "../../bridge";
import { Icon } from "../../shell";
import { ServiceStatusCard } from "../common/ServiceStatusCard";

export interface DatabaseQueryState {
  phase:
    | "idle"
    | "running"
    | "awaiting_approval"
    | "ready"
    | "error"
    | "audit_blocked";
  response: InvokeCapabilityResponse | null;
  error: BridgeError | null;
}

export interface DatabaseExplainState {
  phase: "idle" | "running" | "ready" | "error" | "audit_blocked";
  response: InvokeCapabilityResponse | null;
  error: BridgeError | null;
}

export interface DatabasePageProps {
  runtime: RuntimeKind;
  mode: DatabaseMode;
  sqlTab: DatabaseSqlTab;
  resultTab: DatabaseResultTab;
  workspace: Workspace;
  sqlDraft: string;
  connectionsResource: Resource<ConnectionDetail[]>;
  selectedConnection: ConnectionDetail | null;
  schemaResource: Resource<SchemaSnapshot>;
  queryState: DatabaseQueryState;
  explainState: DatabaseExplainState;
  pendingApprovalsResource: Resource<PendingApprovalsSnapshot>;
  onModeChange: (mode: DatabaseMode) => void;
  onSqlTabChange: (tab: DatabaseSqlTab) => void;
  onResultTabChange: (tab: DatabaseResultTab) => void;
  onSqlDraftChange: (next: string) => void;
  onSqlFocusChange: (focused: boolean) => void;
  onSelectConnection: (connRef: string) => void;
  onRefreshSchema: () => void;
  onRunSql: (overrideSql?: string) => void;
  onExplainSql: (overrideSql?: string) => void;
  onOpenNewConnection: () => void;
  onOpenAiSide: () => void;
  onJumpToAudit: (invocationId: string) => void;
  onOpenApprovals: () => void;
}

function formatSqlLocally(input: string): string {
  const trimmed = input.trim();
  if (!trimmed) {
    return input;
  }
  return trimmed
    .replace(/\s+(FROM|WHERE|ORDER BY|GROUP BY|LIMIT)\s+/gi, "\n$1 ")
    .replace(/\s{2,}/g, " ");
}

function formatCellValue(value: unknown): string {
  if (value === null || value === undefined) {
    return "NULL";
  }
  if (typeof value === "string") {
    return value;
  }
  if (typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

function quoteSqlIdentifier(name: string, engine: "sqlite" | "mysql" | "postgres"): string {
  if (engine === "mysql") {
    return `\`${name.replace(/`/g, "``")}\``;
  }
  return `"${name.replace(/"/g, '""')}"`;
}

export function DatabasePage({
  runtime,
  mode,
  sqlTab,
  resultTab,
  workspace,
  sqlDraft,
  connectionsResource,
  selectedConnection,
  schemaResource,
  queryState,
  explainState,
  pendingApprovalsResource,
  onModeChange,
  onSqlTabChange,
  onResultTabChange,
  onSqlDraftChange,
  onSqlFocusChange,
  onSelectConnection,
  onRefreshSchema,
  onRunSql,
  onExplainSql,
  onOpenNewConnection,
  onOpenAiSide,
  onJumpToAudit,
  onOpenApprovals,
}: DatabasePageProps) {
  const [treeFilter, setTreeFilter] = useState("");
  const [formatHint, setFormatHint] = useState<string | null>(null);
  const [selectedTableKey, setSelectedTableKey] = useState<string | null>(null);

  const isDesktop = runtime === "desktop";
  const lineCount = Math.max(1, sqlDraft.split("\n").length);

  const sqlConnections = useMemo(() => {
    if (connectionsResource.status !== "ready") {
      return [];
    }
    const kw = treeFilter.trim().toLowerCase();
    return connectionsResource.data.filter((c) => {
      const isSql =
        c.kind === "sqlite" || c.kind === "mysql" || c.kind === "postgresql";
      if (!isSql) {
        return false;
      }
      if (!kw) {
        return true;
      }
      return (
        c.name.toLowerCase().includes(kw) ||
        (c.targetHint ?? "").toLowerCase().includes(kw)
      );
    });
  }, [connectionsResource, treeFilter]);

  const flattenedTables = useMemo(() => {
    if (schemaResource.status !== "ready") {
      return [] as Array<{ dbName: string; table: TableSchema; key: string }>;
    }
    const kw = treeFilter.trim().toLowerCase();
    const out: Array<{ dbName: string; table: TableSchema; key: string }> = [];
    for (const db of schemaResource.data.databases) {
      for (const table of db.tables) {
        if (
          kw &&
          !table.name.toLowerCase().includes(kw) &&
          !db.name.toLowerCase().includes(kw)
        ) {
          continue;
        }
        out.push({ dbName: db.name, table, key: `${db.name}.${table.name}` });
      }
    }
    return out;
  }, [schemaResource, treeFilter]);

  const activeTable: TableSchema | null = useMemo(() => {
    if (flattenedTables.length === 0) {
      return null;
    }
    const hit = flattenedTables.find((t) => t.key === selectedTableKey);
    return (hit ?? flattenedTables[0]).table;
  }, [flattenedTables, selectedTableKey]);

  const isBusy = workspace.activeRequest !== null;
  const canExecute =
    isDesktop &&
    mode === "sql" &&
    selectedConnection !== null &&
    selectedConnection.permission !== "unknown" &&
    sqlDraft.trim().length > 0 &&
    !isBusy;

  const matchingPendingApproval = useMemo(() => {
    if (
      !selectedConnection ||
      pendingApprovalsResource.status !== "ready"
    ) {
      return null;
    }
    return (
      pendingApprovalsResource.data.items.find(
        (item) =>
          item.connectionName === selectedConnection.name &&
          item.principalKind === "human" &&
          item.capability === "db.query",
      ) ?? null
    );
  }, [selectedConnection, pendingApprovalsResource]);

  function handleSelectTable(dbName: string, table: TableSchema) {
    setSelectedTableKey(`${dbName}.${table.name}`);
    if (sqlTab === "data" && selectedConnection) {
      const engine =
        schemaResource.status === "ready"
          ? schemaResource.data.engine
          : selectedConnection.backendKind === "mysql"
            ? "mysql"
            : selectedConnection.backendKind === "postgres"
              ? "postgres"
              : "sqlite";
      const previewSql = `SELECT * FROM ${quoteSqlIdentifier(table.name, engine)} LIMIT 100`;
      onSqlDraftChange(previewSql);
      onRunSql(previewSql);
    }
  }

  const queryTable =
    queryState.phase === "ready" &&
    queryState.response?.output.body.type === "table"
      ? queryState.response.output.body
      : null;

  const explainText =
    explainState.phase === "ready" &&
    explainState.response?.output.body.type === "text"
      ? explainState.response.output.body.text
      : null;

  const statusText = useMemo(() => {
    if (formatHint) {
      return formatHint;
    }
    if (!isDesktop) {
      return "浏览器预览模式 · 查询已禁用";
    }
    if (!selectedConnection) {
      return "请先在左侧选择数据库连接";
    }
    if (matchingPendingApproval) {
      return `等待审批中 · ${matchingPendingApproval.invocationId.slice(0, 8)}`;
    }
    if (queryState.phase === "running" || explainState.phase === "running") {
      return "正在经由 Dispatcher 执行…";
    }
    if (queryState.phase === "audit_blocked") {
      return "审计写入失败 · 结果已阻断隐藏";
    }
    if (queryState.phase === "ready" && queryState.response && queryTable) {
      return `返回 ${queryTable.rows.length} 行${
        queryState.response.truncated ? "（已截断）" : ""
      } · 审计 #${queryState.response.auditSeq}`;
    }
    if (queryState.phase === "error" && queryState.error) {
      return `执行未完成（${queryState.error.code}）`;
    }
    return "就绪 · Cmd/Ctrl + Enter 运行";
  }, [
    formatHint,
    isDesktop,
    selectedConnection,
    matchingPendingApproval,
    queryState,
    explainState,
    queryTable,
  ]);

  return (
    <div className="ok-split">
      <aside className="ok-pane" aria-label="数据库资源树">
        <div className="ok-between ok-pane__head">
          <h3>{mode === "redis" ? "Redis" : "数据库"}</h3>
          <div className="ok-tools">
            {mode === "sql" && selectedConnection && isDesktop && (
              <button
                type="button"
                className="ok-icon-btn ok-icon-btn--sm"
                aria-label="刷新表结构"
                title="刷新表结构 (db.schema)"
                onClick={onRefreshSchema}
              >
                <Icon name="RefreshCw" size={14} />
              </button>
            )}
            <button
              type="button"
              className="ok-icon-btn ok-icon-btn--sm"
              aria-label="新建数据库连接"
              title="新建数据库连接"
              onClick={onOpenNewConnection}
            >
              <Icon name="Plus" size={15} />
            </button>
          </div>
        </div>

        <div
          className="ok-seg ok-seg--full"
          role="group"
          aria-label="切换数据库工作区模式"
        >
          <button
            type="button"
            className={mode === "sql" ? "ok-seg__btn ok-seg__btn--on" : "ok-seg__btn"}
            aria-pressed={mode === "sql"}
            onClick={() => onModeChange("sql")}
          >
            SQL
          </button>
          <button
            type="button"
            className={
              mode === "redis" ? "ok-seg__btn ok-seg__btn--on" : "ok-seg__btn"
            }
            aria-pressed={mode === "redis"}
            onClick={() => onModeChange("redis")}
          >
            Redis
          </button>
        </div>

        <div className="ok-input-box ok-input-box--sm ok-pane__search">
          <Icon name="Search" size={13} className="ok-muted" />
          <input
            type="text"
            value={treeFilter}
            onChange={(event) => setTreeFilter(event.target.value)}
            placeholder={mode === "redis" ? "按键名筛选…" : "搜索连接或表名…"}
            aria-label="筛选数据库对象"
          />
        </div>

        {mode === "redis" ? (
          <ServiceStatusCard
            compact
            resource={OFFLINE_SERVICE_RESOURCES.redisKeys}
            title="Redis 键列表（v0.1.x 待接入）"
          />
        ) : connectionsResource.status !== "ready" ? (
          <ServiceStatusCard
            compact
            resource={connectionsResource}
            title="数据库连接列表"
            action={
              isDesktop ? (
                <button
                  type="button"
                  className="ok-btn ok-btn--secondary ok-btn--sm"
                  onClick={onOpenNewConnection}
                >
                  新建连接
                </button>
              ) : undefined
            }
          />
        ) : (
          <div className="ok-stack-sm">
            <div className="ok-pane__group">关系型数据库连接</div>
            {sqlConnections.length === 0 ? (
              <p className="ok-pane__empty-hint">
                暂无 SQLite / MySQL / PostgreSQL 连接，请点击右上角「+」新建。
              </p>
            ) : (
              <div className="ok-pane-nav">
                {sqlConnections.map((conn) => {
                  const active = conn.ref === workspace.targetRef;
                  return (
                    <button
                      key={conn.ref}
                      type="button"
                      className={
                        active
                          ? "ok-pane-item ok-pane-item--active"
                          : "ok-pane-item"
                      }
                      onClick={() => onSelectConnection(conn.ref)}
                      title={`${conn.name} (${formatEnvironmentLabel(conn.environment)})`}
                    >
                      <Icon
                        name={conn.kind === "sqlite" ? "HardDrive" : "Database"}
                        size={14}
                      />
                      <span className="ok-clip">{conn.name}</span>
                      <span
                        className={`ok-env-dot ok-env-dot--${formatEnvironmentTone(conn.environment)}`}
                        aria-hidden="true"
                      />
                    </button>
                  );
                })}
              </div>
            )}

            {selectedConnection && (
              <>
                <div className="ok-pane__group">表与视图结构</div>
                {schemaResource.status === "loading" ? (
                  <p className="ok-pane__empty-hint">正在探测 db.schema…</p>
                ) : schemaResource.status === "error" ? (
                  <ServiceStatusCard
                    compact
                    resource={schemaResource}
                    title="表结构加载失败"
                    action={
                      <button
                        type="button"
                        className="ok-btn ok-btn--secondary ok-btn--sm"
                        onClick={onRefreshSchema}
                      >
                        重试
                      </button>
                    }
                  />
                ) : schemaResource.status === "ready" ? (
                  flattenedTables.length === 0 ? (
                    <p className="ok-pane__empty-hint">
                      当前库中没有匹配的表或视图。
                    </p>
                  ) : (
                    <div className="ok-pane-nav">
                      {flattenedTables.map(({ dbName, table, key }) => {
                        const isActive =
                          activeTable?.name === table.name &&
                          (selectedTableKey === key || selectedTableKey === null);
                        return (
                          <button
                            key={key}
                            type="button"
                            className={
                              isActive
                                ? "ok-pane-item ok-pane-item--active"
                                : "ok-pane-item"
                            }
                            onClick={() => handleSelectTable(dbName, table)}
                            title={`${dbName}.${table.name} (${table.columns.length} 列)`}
                          >
                            <Icon name="ListTree" size={13} />
                            <span className="ok-clip">{table.name}</span>
                            <span className="ok-muted ok-small">
                              {table.columns.length}
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  )
                ) : (
                  <p className="ok-pane__empty-hint">选择连接后自动加载结构树。</p>
                )}
              </>
            )}
          </div>
        )}
      </aside>

      <div className="ok-workspace">
        <div className="ok-workhead">
          <div className="ok-row ok-min-w-0">
            <Icon
              name={mode === "redis" ? "Layers3" : "Database"}
              size={16}
              className={mode === "redis" ? "ok-red-text" : "ok-accent-text"}
            />
            <strong className="ok-clip">
              {selectedConnection
                ? selectedConnection.name
                : mode === "redis"
                  ? "未选择 Redis 连接"
                  : "未选择数据库连接"}
            </strong>
            <span
              className={`ok-tag ok-tag--${
                selectedConnection
                  ? formatEnvironmentTone(selectedConnection.environment)
                  : "amber"
              }`}
            >
              {formatEnvironmentLabel(
                selectedConnection?.environment ?? "unlabeled",
              )}
            </span>
            <span
              className={
                selectedConnection?.permission === "readonly"
                  ? "ok-tag ok-tag--green"
                  : "ok-tag ok-tag--muted"
              }
            >
              <Icon name="LockKeyhole" size={12} />
              <span>
                {selectedConnection?.permission === "readonly"
                  ? "只读执行 · v0.1-alpha"
                  : "权限未知 · 已禁用执行"}
              </span>
            </span>
          </div>

          <div className="ok-tools">
            <button
              type="button"
              className="ok-btn ok-btn--secondary ok-btn--sm"
              onClick={onOpenNewConnection}
            >
              新建连接
            </button>
          </div>
        </div>

        {mode === "redis" ? (
          <div className="ok-page-scroll">
            <div className="ok-pad ok-stack">
              <div className="ok-between">
                <div>
                  <h2>Redis 键值工作区（v0.1.x 待接入）</h2>
                  <p className="ok-muted">
                    选定 Redis 连接并接入 <code>redis.scan / redis.get</code>{" "}
                    后可按 DB 浏览键值与 TTL。当前 v0.1-alpha 仅开放关系型数据库只读联调。
                  </p>
                </div>
                <button
                  type="button"
                  className="ok-btn ok-btn--secondary ok-btn--sm"
                  disabled
                  title="Redis 服务尚未接入"
                >
                  <Icon name="RefreshCw" size={14} />
                  <span>刷新</span>
                </button>
              </div>

              <ServiceStatusCard
                resource={OFFLINE_SERVICE_RESOURCES.redisKeys}
                title="键值预览尚未接入"
              />
            </div>
          </div>
        ) : (
          <>
            <div className="ok-tabs" role="tablist" aria-label="数据库视图标签">
              {(
                [
                  ["sql", "SQL 查询"],
                  ["data", "表数据"],
                  ["schema", "表结构"],
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  role="tab"
                  aria-selected={sqlTab === id}
                  className={sqlTab === id ? "ok-tab ok-tab--on" : "ok-tab"}
                  onClick={() => onSqlTabChange(id)}
                >
                  {label}
                </button>
              ))}
            </div>

            <div className="ok-toolbar">
              <div className="ok-tools">
                <button
                  type="button"
                  className="ok-btn ok-btn--primary ok-btn--sm"
                  disabled={!canExecute}
                  title={
                    canExecute
                      ? "执行当前 SQL (Cmd/Ctrl + Enter)"
                      : "需先在桌面端选择关系型数据库连接并输入 SQL"
                  }
                  onClick={() => onRunSql()}
                >
                  <Icon name="Play" size={13} />
                  <span>
                    {queryState.phase === "running" ||
                    queryState.phase === "awaiting_approval"
                      ? "执行中…"
                      : "运行"}
                  </span>
                </button>
                <button
                  type="button"
                  className="ok-btn ok-btn--secondary ok-btn--sm"
                  disabled={!canExecute}
                  title="执行只读 EXPLAIN（强制 ≤ 5 秒超时，无写副作用）"
                  onClick={() => onExplainSql()}
                >
                  <Icon name="ListTree" size={13} />
                  <span>
                    {explainState.phase === "running" ? "分析中…" : "解释"}
                  </span>
                </button>
                <button
                  type="button"
                  className="ok-btn ok-btn--secondary ok-btn--sm"
                  onClick={() => {
                    onSqlDraftChange(formatSqlLocally(sqlDraft));
                    setFormatHint("已本地排版当前草稿（未向任何数据库发送请求）。");
                  }}
                >
                  <Icon name="AlignLeft" size={13} />
                  <span>格式化草稿</span>
                </button>
              </div>

              <div className="ok-tools">
                {queryState.response && (
                  <button
                    type="button"
                    className="ok-btn ok-btn--ghost ok-btn--sm"
                    onClick={() =>
                      onJumpToAudit(queryState.response!.invocationId)
                    }
                    title="按调用编号跳转到审计日志查看完整记录"
                  >
                    <Icon name="ScrollText" size={13} />
                    <span className="ok-mono">
                      审计 {queryState.response.invocationId.slice(0, 8)}
                    </span>
                  </button>
                )}
                <button
                  type="button"
                  className="ok-btn ok-btn--ghost ok-btn--sm ok-accent-text"
                  onClick={onOpenAiSide}
                >
                  <Icon name="Sparkles" size={13} />
                  <span>询问 AI</span>
                </button>
              </div>
            </div>

            {matchingPendingApproval && (
              <div className="ok-inline-banner ok-inline-banner--amber" role="status">
                <div className="ok-row ok-min-w-0">
                  <Icon name="ShieldCheck" size={15} className="ok-amber-text" />
                  <span className="ok-small">
                    该语句已进入人工审批队列（风险 {matchingPendingApproval.riskLevel} · 调用{" "}
                    <code className="ok-mono">
                      {matchingPendingApproval.invocationId.slice(0, 8)}
                    </code>
                    ），审批通过前不会执行。
                  </span>
                </div>
                <button
                  type="button"
                  className="ok-btn ok-btn--primary ok-btn--sm"
                  onClick={onOpenApprovals}
                >
                  前往操作审批
                </button>
              </div>
            )}

            {queryState.phase === "ready" && queryState.response?.notice && (
              <div className="ok-inline-banner ok-inline-banner--blue" role="status">
                <Icon name="Info" size={14} />
                <span className="ok-small">{queryState.response.notice}</span>
              </div>
            )}

            {sqlTab === "sql" && (
              <div className="ok-sql-editor-wrap">
                <div className="ok-sql-gutter" aria-hidden="true">
                  {Array.from({ length: lineCount }, (_, index) => (
                    <span key={index}>{index + 1}</span>
                  ))}
                </div>
                <textarea
                  className="ok-sql-editor"
                  value={sqlDraft}
                  onChange={(event) => {
                    onSqlDraftChange(event.target.value);
                    setFormatHint(null);
                  }}
                  onFocus={() => onSqlFocusChange(true)}
                  onBlur={() => onSqlFocusChange(false)}
                  spellCheck={false}
                  aria-label="SQL 编辑器"
                  placeholder={
                    selectedConnection
                      ? `-- 目标：${selectedConnection.name}（${formatEnvironmentLabel(selectedConnection.environment)}），按 Cmd/Ctrl + Enter 运行只读 SQL`
                      : "-- 在左侧选择数据库连接后编写 SQL（草稿按目标独立驻留内存，绝不跨目标串用）"
                  }
                />
              </div>
            )}

            <div className="ok-results">
              <div className="ok-results__bar">
                <div
                  className="ok-tabs ok-tabs--inline"
                  role="tablist"
                  aria-label="结果区视图"
                >
                  {(
                    [
                      ["rows", sqlTab === "schema" ? "字段定义" : "结果集"],
                      ["messages", "消息"],
                      ["plan", "执行计划"],
                    ] as const
                  ).map(([id, label]) => (
                    <button
                      key={id}
                      type="button"
                      role="tab"
                      aria-selected={resultTab === id}
                      className={
                        resultTab === id ? "ok-tab ok-tab--on" : "ok-tab"
                      }
                      onClick={() => onResultTabChange(id)}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <span className="ok-muted ok-small ok-clip">{statusText}</span>
              </div>

              <div
                className="ok-results-scroll"
                tabIndex={0}
                aria-label="查询结果与字段滚动区域"
              >
                {sqlTab === "schema" && resultTab === "rows" ? (
                  activeTable ? (
                    <div className="ok-stack">
                      <table className="ok-data-table">
                        <thead>
                          <tr>
                            <th>#</th>
                            <th>列名</th>
                            <th>数据类型</th>
                            <th>允许空值</th>
                            <th>默认值</th>
                            <th>主键</th>
                          </tr>
                        </thead>
                        <tbody>
                          {activeTable.columns.map((col, idx) => (
                            <tr key={col.name}>
                              <td className="ok-muted">{idx + 1}</td>
                              <td className="ok-mono">
                                <strong>{col.name}</strong>
                              </td>
                              <td className="ok-mono">{col.data_type}</td>
                              <td>{col.nullable ? "YES" : "NO"}</td>
                              <td className="ok-mono">
                                {col.default_value ?? "—"}
                              </td>
                              <td>
                                {col.is_primary_key ? (
                                  <span className="ok-tag ok-tag--blue">PK</span>
                                ) : (
                                  "—"
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>

                      {activeTable.indexes.length > 0 && (
                        <div className="ok-pad">
                          <h3 className="ok-small">索引定义</h3>
                          <div className="ok-stack-sm ok-mt-8">
                            {activeTable.indexes.map((idx) => (
                              <div key={idx.name} className="ok-inset ok-small">
                                <div className="ok-between">
                                  <strong className="ok-mono">{idx.name}</strong>
                                  <span className="ok-tag ok-tag--muted">
                                    {idx.unique ? "UNIQUE" : "INDEX"}
                                  </span>
                                </div>
                                <span className="ok-muted ok-mono">
                                  ({idx.columns.join(", ")})
                                </span>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  ) : (
                    <div className="ok-pad">
                      <ServiceStatusCard
                        compact
                        resource={
                          schemaResource.status === "ready"
                            ? {
                                status: "empty",
                                message: "请在左侧结构树选择一张表查看列与索引定义。",
                              }
                            : schemaResource
                        }
                        title="表结构视图"
                      />
                    </div>
                  )
                ) : resultTab === "rows" ? (
                  queryState.phase === "audit_blocked" ? (
                    <div className="ok-pad">
                      <div className="ok-note ok-note--red" role="alert">
                        <Icon name="TriangleAlert" size={16} />
                        <div>
                          <strong>结果已按安全红线隐藏</strong>
                          <p>
                            {queryState.error?.message ??
                              "审计写入失败，无法确认最终状态。请核对后再操作。"}
                          </p>
                        </div>
                      </div>
                    </div>
                  ) : queryState.phase === "error" && queryState.error ? (
                    <div className="ok-pad">
                      <div className="ok-note ok-note--red" role="alert">
                        <Icon name="TriangleAlert" size={16} />
                        <div className="ok-stack-sm">
                          <strong>执行未通过（{queryState.error.code}）</strong>
                          <p>{queryState.error.message}</p>
                          {queryState.error.invocationId && (
                            <div>
                              <button
                                type="button"
                                className="ok-btn ok-btn--secondary ok-btn--sm"
                                onClick={() =>
                                  onJumpToAudit(queryState.error!.invocationId!)
                                }
                              >
                                查看对应审计记录
                              </button>
                            </div>
                          )}
                        </div>
                      </div>
                    </div>
                  ) : queryTable ? (
                    <div>
                      {queryState.response?.truncated && (
                        <div
                          className="ok-inline-banner ok-inline-banner--amber"
                          role="status"
                        >
                          <Icon name="TriangleAlert" size={14} />
                          <span className="ok-small">
                            结果已按安全上限截断（返回 {queryTable.rows.length}{" "}
                            行）。请补充更精确的 <code>WHERE</code> 或{" "}
                            <code>LIMIT</code> 条件。
                          </span>
                        </div>
                      )}
                      <table className="ok-data-table">
                        <thead>
                          <tr>
                            <th>#</th>
                            {queryTable.columns.map((col) => (
                              <th key={col}>{col}</th>
                            ))}
                          </tr>
                        </thead>
                        <tbody>
                          {queryTable.rows.length === 0 ? (
                            <tr className="ok-data-table__empty-row">
                              <td colSpan={queryTable.columns.length + 1}>
                                查询成功，返回 0 行结果。
                              </td>
                            </tr>
                          ) : (
                            queryTable.rows.map((row, rowIdx) => (
                              <tr key={rowIdx}>
                                <td className="ok-muted">{rowIdx + 1}</td>
                                {row.map((cell, colIdx) => (
                                  <td
                                    key={colIdx}
                                    className={
                                      cell === null
                                        ? "ok-muted ok-mono"
                                        : "ok-mono"
                                    }
                                  >
                                    {formatCellValue(cell)}
                                  </td>
                                ))}
                              </tr>
                            ))
                          )}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <div className="ok-pad">
                      <ServiceStatusCard
                        compact
                        resource={
                          !isDesktop
                            ? OFFLINE_SERVICE_RESOURCES.databaseQuery
                            : queryState.phase === "running"
                              ? { status: "loading" }
                              : {
                                  status: "idle",
                                }
                        }
                        title={
                          selectedConnection
                            ? "等待执行 SQL 查询"
                            : "尚未选择数据库连接"
                        }
                      />
                    </div>
                  )
                ) : resultTab === "messages" ? (
                  <div className="ok-pad ok-stack">
                    {queryState.phase === "ready" && queryState.response ? (
                      <div className="ok-inset ok-stack-sm">
                        <div className="ok-between">
                          <strong>最近一次调用回执</strong>
                          <button
                            type="button"
                            className="ok-link-btn"
                            onClick={() =>
                              onJumpToAudit(queryState.response!.invocationId)
                            }
                          >
                            跳转到审计日志
                          </button>
                        </div>
                        <div className="ok-kv">
                          <span>调用编号</span>
                          <code className="ok-mono">
                            {queryState.response.invocationId}
                          </code>
                          <span>审计序号</span>
                          <span className="ok-mono">
                            #{queryState.response.auditSeq}
                          </span>
                          <span>策略决策</span>
                          <span>{queryState.response.decision}</span>
                          <span>风险等级</span>
                          <span>{queryState.response.riskLevel}</span>
                        </div>
                      </div>
                    ) : queryState.error ? (
                      <div className="ok-note ok-note--red" role="alert">
                        <Icon name="TriangleAlert" size={16} />
                        <div>
                          <strong>{queryState.error.code}</strong>
                          <p>{queryState.error.message}</p>
                        </div>
                      </div>
                    ) : (
                      <p className="ok-muted ok-small">
                        尚无执行消息。提交只读查询、写语句审批或执行计划后将在此展示完整回执与审计追踪编号。
                      </p>
                    )}
                  </div>
                ) : (
                  <div className="ok-pad ok-stack">
                    {explainState.phase === "audit_blocked" ? (
                      <div className="ok-note ok-note--red" role="alert">
                        <Icon name="TriangleAlert" size={16} />
                        <span>
                          {explainState.error?.message ??
                            "审计写入失败，无法确认最终状态。请核对后再操作。"}
                        </span>
                      </div>
                    ) : explainState.phase === "error" && explainState.error ? (
                      <div className="ok-note ok-note--red" role="alert">
                        <Icon name="TriangleAlert" size={16} />
                        <div>
                          <strong>执行计划失败（{explainState.error.code}）</strong>
                          <p>{explainState.error.message}</p>
                        </div>
                      </div>
                    ) : explainText ? (
                      <>
                        {explainState.response && (
                          <div className="ok-between">
                            <span className="ok-tag ok-tag--green">
                              只读 EXPLAIN · 审计 #{explainState.response.auditSeq}
                            </span>
                            <button
                              type="button"
                              className="ok-link-btn"
                              onClick={() =>
                                onJumpToAudit(
                                  explainState.response!.invocationId,
                                )
                              }
                            >
                              查看审计 {explainState.response.invocationId.slice(0, 8)}
                            </button>
                          </div>
                        )}
                        <pre className="ok-license-pre">{explainText}</pre>
                      </>
                    ) : (
                      <ServiceStatusCard
                        compact
                        resource={
                          !isDesktop
                            ? OFFLINE_SERVICE_RESOURCES.databaseQuery
                            : explainState.phase === "running"
                              ? { status: "loading" }
                              : { status: "idle" }
                        }
                        title="点击「解释」运行只读 EXPLAIN（强制 ≤ 5 秒超时）"
                      />
                    )}
                  </div>
                )}
              </div>
            </div>

            <div className="ok-workfoot">
              <span className="ok-mono">
                {selectedConnection
                  ? `${selectedConnection.name} · rev ${workspace.revision}`
                  : `目标：未选择 · rev ${workspace.revision}`}
              </span>
              <span className="ok-muted">
                UTF-8 · 草稿按目标驻留内存 ·{" "}
                {isDesktop ? "仅开放只读执行（写语句走审批预览）" : "浏览器预览"}
              </span>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
