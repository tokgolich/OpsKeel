import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  createRevisionGuard,
  desktopClient,
  formatEnvironmentLabel,
  formatEnvironmentTone,
  type BridgeError,
  type ConnectionDetail,
  type DbSessionExecuteResponse,
  type DbSessionInfo,
  type DbSessionPreviewResponse,
  type InvokeCapabilityResponse,
  type PendingApprovalsSnapshot,
  type Resource,
  type RollbackSqlDraft,
  type RuntimeKind,
  type SchemaSnapshot,
  type TableSchema,
} from "../../bridge";
import { Icon } from "../../shell";
import { ServiceStatusCard } from "../common/ServiceStatusCard";
import { WorkspaceTabBar } from "../workspace/WorkspaceTabBar";
import type {
  SplitPaneSide,
  SplitWorkspaceState,
  WorkspaceTab,
} from "../workspace/workspaceTabs";
import {
  DatabaseExportModal,
  DatabaseImportModal,
  SqlHistorySnippetsModal,
} from "./DatabaseTransferModals";
import { RedisPanel } from "./RedisPanel";
import {
  loadSqlSnippets,
  quoteSqlIdent,
  saveSqlSnippets,
  type QueryHistoryEntry,
  type SqlSnippet,
} from "./resultUtils";
import { RollbackDraftCard } from "./RollbackDraftCard";
import {
  VirtualResultTable,
  type RowEditPatchItem,
} from "./VirtualResultTable";

export interface DatabaseQueryState {
  phase:
    | "idle"
    | "running"
    | "awaiting_approval"
    | "ready"
    | "error"
    | "audit_blocked";
  response: InvokeCapabilityResponse | null;
  sessionResult?: DbSessionExecuteResponse | null;
  error: BridgeError | null;
}

export interface DatabaseExplainState {
  phase: "idle" | "running" | "ready" | "error" | "audit_blocked";
  response: InvokeCapabilityResponse | null;
  error: BridgeError | null;
}

export interface DatabasePageProps {
  runtime: RuntimeKind;
  splitState: SplitWorkspaceState;
  connectionsResource: Resource<ConnectionDetail[]>;
  pendingApprovalsResource: Resource<PendingApprovalsSnapshot>;
  onSelectTab: (tabId: string) => void;
  onCloseTab: (tabId: string) => void;
  onAddTab: () => void;
  onToggleSplit: () => void;
  onFocusPane: (side: SplitPaneSide) => void;
  onSetTabConnection: (tabId: string, conn: ConnectionDetail | null) => void;
  onPatchTab: (tabId: string, patch: Partial<Omit<WorkspaceTab, "id">>) => void;
  onSqlFocusChange: (focused: boolean) => void;
  onRegisterFocusedRunSql: (runner: (() => void) | null) => void;
  onTrackRequestStart: () => void;
  onTrackRequestEnd: () => void;
  onAuditBlocked: () => void;
  onRefreshApprovals: () => void;
  onRefreshWorkload: () => void;
  onOpenNewConnection: (kind?: "sqlite" | "redis") => void;
  onOpenAiSide: () => void;
  onJumpToAudit: (invocationId: string) => void;
  onOpenApprovals: () => void;
}

const IDLE_QUERY: DatabaseQueryState = {
  phase: "idle",
  response: null,
  sessionResult: null,
  error: null,
};

const IDLE_EXPLAIN: DatabaseExplainState = {
  phase: "idle",
  response: null,
  error: null,
};

function formatSqlLocally(input: string): string {
  const trimmed = input.trim();
  if (!trimmed) {
    return input;
  }
  return trimmed
    .replace(/\s+(FROM|WHERE|ORDER BY|GROUP BY|LIMIT)\s+/gi, "\n$1 ")
    .replace(/\s{2,}/g, " ");
}

function isWriteLikeSql(sql: string): boolean {
  const first = sql
    .trim()
    .replace(/^(\/\*[\s\S]*?\*\/\s*|--[^\n]*\n\s*)*/, "")
    .split(/\s+/)[0]
    ?.toUpperCase();
  return (
    first === "INSERT" ||
    first === "UPDATE" ||
    first === "DELETE" ||
    first === "REPLACE" ||
    first === "ALTER" ||
    first === "CREATE" ||
    first === "DROP" ||
    first === "TRUNCATE"
  );
}

function extractRollbackDraftFromInvoke(
  response: InvokeCapabilityResponse | null,
): RollbackSqlDraft | null {
  if (!response || response.output.body.type !== "json") {
    return null;
  }
  const value = response.output.body.value as Record<string, unknown> | null;
  if (!value || typeof value !== "object") {
    return null;
  }
  const draft = value.rollback_draft;
  if (
    draft &&
    typeof draft === "object" &&
    "available" in draft &&
    "notice" in draft
  ) {
    return draft as RollbackSqlDraft;
  }
  return null;
}

interface DatabasePaneViewProps {
  paneSide: SplitPaneSide;
  isSplit: boolean;
  isFocused: boolean;
  tab: WorkspaceTab;
  runtime: RuntimeKind;
  connectionsResource: Resource<ConnectionDetail[]>;
  pendingApprovalsResource: Resource<PendingApprovalsSnapshot>;
  queryHistory: QueryHistoryEntry[];
  snippets: SqlSnippet[];
  onRecordHistory: (entry: QueryHistoryEntry) => void;
  onSaveSnippet: (title: string, sql: string) => void;
  onDeleteSnippet: (id: string) => void;
  onFocus: () => void;
  onSetConnection: (conn: ConnectionDetail | null) => void;
  onPatchTab: (patch: Partial<Omit<WorkspaceTab, "id">>) => void;
  onSqlFocusChange: (focused: boolean) => void;
  onRegisterRunSql: (runner: (() => void) | null) => void;
  onTrackRequestStart: () => void;
  onTrackRequestEnd: () => void;
  onAuditBlocked: () => void;
  onRefreshApprovals: () => void;
  onRefreshWorkload: () => void;
  onOpenNewConnection: (kind?: "sqlite" | "redis") => void;
  onOpenAiSide: () => void;
  onJumpToAudit: (invocationId: string) => void;
  onOpenApprovals: () => void;
}

function DatabasePaneView({
  paneSide,
  isSplit,
  isFocused,
  tab,
  runtime,
  connectionsResource,
  pendingApprovalsResource,
  queryHistory,
  snippets,
  onRecordHistory,
  onSaveSnippet,
  onDeleteSnippet,
  onFocus,
  onSetConnection,
  onPatchTab,
  onSqlFocusChange,
  onRegisterRunSql,
  onTrackRequestStart,
  onTrackRequestEnd,
  onAuditBlocked,
  onRefreshApprovals,
  onRefreshWorkload,
  onOpenNewConnection,
  onOpenAiSide,
  onJumpToAudit,
  onOpenApprovals,
}: DatabasePaneViewProps) {
  const isDesktop = runtime === "desktop";
  const revisionGuardRef = useRef(createRevisionGuard(tab.connectionId));

  const [treeFilter, setTreeFilter] = useState("");
  const [selectedTableKey, setSelectedTableKey] = useState<string | null>(null);
  const [formatHint, setFormatHint] = useState<string | null>(null);

  const [schemaResource, setSchemaResource] = useState<
    Resource<SchemaSnapshot>
  >(() =>
    isDesktop
      ? { status: "idle" }
      : {
          status: "unavailable",
          reason: "浏览器预览模式无法探测数据库表结构。",
          dependency: "db.schema",
        },
  );
  const [queryState, setQueryState] = useState<DatabaseQueryState>(IDLE_QUERY);
  const [explainState, setExplainState] =
    useState<DatabaseExplainState>(IDLE_EXPLAIN);
  const [activeRequestId, setActiveRequestId] = useState<string | null>(null);

  // SQL 受控事务会话状态
  const [dbSession, setDbSession] = useState<DbSessionInfo | null>(null);
  const dbSessionRef = useRef<DbSessionInfo | null>(null);
  dbSessionRef.current = dbSession;
  const [sessionBusy, setSessionBusy] = useState(false);
  const [sessionBanner, setSessionBanner] = useState<string | null>(null);
  const [dmlPreview, setDmlPreview] =
    useState<DbSessionPreviewResponse | null>(null);
  const [pendingTargetSwitch, setPendingTargetSwitch] =
    useState<ConnectionDetail | null>(null);

  // 行编辑、导出、导入、历史/片段弹层
  const [submittingRowEdits, setSubmittingRowEdits] = useState(false);
  const [showExportModal, setShowExportModal] = useState(false);
  const [showImportModal, setShowImportModal] = useState(false);
  const [showHistoryModal, setShowHistoryModal] = useState(false);

  const allConnections = useMemo(
    () =>
      connectionsResource.status === "ready" ? connectionsResource.data : [],
    [connectionsResource],
  );

  const selectedConnection = useMemo(
    () => allConnections.find((c) => c.ref === tab.connectionId) ?? null,
    [allConnections, tab.connectionId],
  );

  const filteredTreeConnections = useMemo(() => {
    const kw = treeFilter.trim().toLowerCase();
    return allConnections.filter((c) => {
      const kindMatch =
        tab.databaseMode === "redis"
          ? c.kind === "redis"
          : c.kind === "sqlite" ||
            c.kind === "mysql" ||
            c.kind === "postgresql";
      if (!kindMatch) {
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
  }, [allConnections, tab.databaseMode, treeFilter]);

  const loadSchema = useCallback(
    async (targetRef: string) => {
      if (!isDesktop) {
        return;
      }
      const token = revisionGuardRef.current.beginRequest("schema");
      if (!token) {
        return;
      }
      setSchemaResource({ status: "loading" });
      onTrackRequestStart();
      try {
        const res = await desktopClient.invokeCapability({
          capabilityId: "db.schema",
          targetId: targetRef,
          params: {},
          timeoutMs: 15_000,
        });
        if (!res.ok && !res.unavailable && res.error.auditBlocked) {
          onAuditBlocked();
        }
        if (!revisionGuardRef.current.finishRequest(token)) {
          return;
        }
        if (res.ok && res.data.output.body.type === "json") {
          setSchemaResource({
            status: "ready",
            data: res.data.output.body.value as SchemaSnapshot,
          });
        } else if (!res.ok && !res.unavailable) {
          setSchemaResource({
            status: "error",
            code: res.error.code,
            message: res.error.message,
            retryable: res.error.retryable,
          });
        } else if (!res.ok && res.unavailable) {
          setSchemaResource({
            status: "unavailable",
            reason: res.reason,
            dependency: res.dependency,
          });
        }
      } finally {
        onTrackRequestEnd();
      }
    },
    [isDesktop, onTrackRequestStart, onTrackRequestEnd, onAuditBlocked],
  );

  // 标签目标连接或 revision 变更时，自动关闭旧 DbSession、清空旧面板数据并重载 schema（杜绝跨连接串数据与孤儿事务）
  const lastLoadedKeyRef = useRef<string>("");
  useEffect(() => {
    const key = `${tab.connectionId ?? "none"}#${tab.revision}`;
    if (lastLoadedKeyRef.current === key) {
      return;
    }
    lastLoadedKeyRef.current = key;
    if (
      dbSessionRef.current &&
      dbSessionRef.current.session_id !== tab.dbSessionId
    ) {
      const oldSid = dbSessionRef.current.session_id;
      dbSessionRef.current = null;
      void desktopClient.closeDbSession(oldSid).then(() => onRefreshWorkload());
    }
    revisionGuardRef.current.switchTarget(tab.connectionId);
    setQueryState(IDLE_QUERY);
    setExplainState(IDLE_EXPLAIN);
    setDmlPreview(null);
    setActiveRequestId(null);
    setSelectedTableKey(null);
    setDbSession(null);

    if (
      isDesktop &&
      selectedConnection &&
      selectedConnection.kind !== "redis"
    ) {
      setSchemaResource({ status: "idle" });
      void loadSchema(selectedConnection.ref);
    } else {
      setSchemaResource({ status: "idle" });
    }
  }, [
    tab.connectionId,
    tab.revision,
    tab.dbSessionId,
    isDesktop,
    selectedConnection,
    loadSchema,
    onRefreshWorkload,
  ]);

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

  const sqlEngine: "sqlite" | "mysql" | "postgres" =
    schemaResource.status === "ready"
      ? schemaResource.data.engine
      : selectedConnection?.backendKind === "mysql"
        ? "mysql"
        : selectedConnection?.backendKind === "postgres"
          ? "postgres"
          : "sqlite";

  const canExecuteSql =
    isDesktop &&
    tab.databaseMode === "sql" &&
    selectedConnection !== null &&
    selectedConnection.kind !== "redis" &&
    tab.sqlDraft.trim().length > 0 &&
    activeRequestId === null;

  // ------------------------------------------------------------------ 事务会话控制
  async function handleOpenDbSession() {
    if (!isDesktop || !selectedConnection || sessionBusy) {
      return;
    }
    setSessionBusy(true);
    setSessionBanner(null);
    const res = await desktopClient.openDbSession({
      connectionId: selectedConnection.ref,
    });
    setSessionBusy(false);
    if (!res.ok) {
      if (!res.unavailable && res.error.auditBlocked) onAuditBlocked();
      setSessionBanner(res.unavailable ? res.reason : res.error.message);
      return;
    }
    setDbSession(res.data);
    onPatchTab({ dbSessionId: res.data.session_id });
    setSessionBanner(
      `已开启受控 SQL 会话 ${res.data.session_id.slice(0, 8)}（会话级事务与 SAVEPOINT 隔离生效）。`,
    );
    onRefreshWorkload();
  }

  async function handleCloseDbSession() {
    if (!isDesktop || !dbSession || sessionBusy) {
      return;
    }
    setSessionBusy(true);
    const res = await desktopClient.closeDbSession(dbSession.session_id);
    setSessionBusy(false);
    if (!res.ok) {
      setSessionBanner(res.unavailable ? res.reason : res.error.message);
      return;
    }
    setDbSession(null);
    setDmlPreview(null);
    onPatchTab({ dbSessionId: null });
    setSessionBanner("受控 SQL 会话已关闭（任何未提交事务均已安全回滚）。");
    onRefreshWorkload();
  }

  async function handleBeginTx() {
    if (!dbSession || sessionBusy) {
      return;
    }
    setSessionBusy(true);
    const res = await desktopClient.dbSessionBeginTx(dbSession.session_id);
    setSessionBusy(false);
    if (!res.ok) {
      setSessionBanner(res.unavailable ? res.reason : res.error.message);
      return;
    }
    setDbSession(res.data);
    setSessionBanner("事务已开启（BEGIN）。所有变更在 COMMIT 前可随时 ROLLBACK。");
    onRefreshWorkload();
  }

  async function handleSavepoint() {
    if (!dbSession || sessionBusy) {
      return;
    }
    const name = `sp_${Date.now().toString().slice(-4)}`;
    setSessionBusy(true);
    const res = await desktopClient.dbSessionSavepoint(
      dbSession.session_id,
      name,
    );
    setSessionBusy(false);
    if (!res.ok) {
      setSessionBanner(res.unavailable ? res.reason : res.error.message);
      return;
    }
    setDbSession(res.data);
    setSessionBanner(`已创建保存点 ${name}。`);
  }

  async function handleRollbackToSavepoint() {
    if (!dbSession || sessionBusy || dbSession.savepoints.length === 0) {
      return;
    }
    const latest = dbSession.savepoints[dbSession.savepoints.length - 1];
    setSessionBusy(true);
    const res = await desktopClient.dbSessionRollbackToSavepoint(
      dbSession.session_id,
      latest,
    );
    setSessionBusy(false);
    if (!res.ok) {
      setSessionBanner(res.unavailable ? res.reason : res.error.message);
      return;
    }
    setDbSession(res.data);
    setSessionBanner(`已回滚至保存点 ${latest}。`);
  }

  async function handleCommitTx() {
    if (!dbSession || sessionBusy) {
      return;
    }
    setSessionBusy(true);
    const res = await desktopClient.dbSessionCommitTx(dbSession.session_id);
    setSessionBusy(false);
    if (!res.ok) {
      setSessionBanner(res.unavailable ? res.reason : res.error.message);
      return;
    }
    setDbSession(res.data);
    setSessionBanner("事务已提交（COMMIT）。");
    onRefreshWorkload();
  }

  async function handleRollbackTx() {
    if (!dbSession || sessionBusy) {
      return;
    }
    setSessionBusy(true);
    const res = await desktopClient.dbSessionRollbackTx(dbSession.session_id);
    setSessionBusy(false);
    if (!res.ok) {
      setSessionBanner(res.unavailable ? res.reason : res.error.message);
      return;
    }
    setDbSession(res.data);
    setSessionBanner("事务已全部回滚（ROLLBACK）。");
    onRefreshWorkload();
  }

  async function handleCancelActiveQuery() {
    if (!dbSession) {
      return;
    }
    const res = await desktopClient.dbSessionCancelQuery(dbSession.session_id);
    if (res.ok) {
      setSessionBanner("已发送取消信号中止当前会话中的在途查询。");
    } else {
      setSessionBanner(res.unavailable ? res.reason : res.error.message);
    }
  }

  async function handlePreviewDml() {
    const sqlToRun = tab.sqlDraft.trim();
    if (!isDesktop || !selectedConnection || !sqlToRun) {
      return;
    }
    let sid = dbSession?.session_id ?? null;
    if (!sid) {
      const opened = await desktopClient.openDbSession({
        connectionId: selectedConnection.ref,
      });
      if (!opened.ok) {
        setSessionBanner(
          opened.unavailable ? opened.reason : opened.error.message,
        );
        return;
      }
      setDbSession(opened.data);
      onPatchTab({ dbSessionId: opened.data.session_id });
      sid = opened.data.session_id;
      onRefreshWorkload();
    }
    setSessionBusy(true);
    const res = await desktopClient.dbSessionPreviewDml(sid, sqlToRun);
    setSessionBusy(false);
    if (!res.ok) {
      if (!res.unavailable && res.error.auditBlocked) onAuditBlocked();
      setSessionBanner(res.unavailable ? res.reason : res.error.message);
      return;
    }
    setDmlPreview(res.data);
    onPatchTab({ databaseResultTab: "messages" });
  }

  // ------------------------------------------------------------------ 执行 SQL 与 EXPLAIN
  const runSql = useCallback(
    async (overrideSql?: string) => {
      const target = selectedConnection;
      const sqlToRun = (overrideSql ?? tab.sqlDraft).trim();
      if (!isDesktop || !target || target.kind === "redis" || !sqlToRun) {
        return;
      }
      const token = revisionGuardRef.current.beginRequest("query");
      if (!token) {
        return;
      }
      setActiveRequestId(token.requestId);
      setQueryState({
        phase: "running",
        response: null,
        sessionResult: null,
        error: null,
      });
      onPatchTab({ databaseResultTab: "rows" });
      onTrackRequestStart();

      try {
        // 如果已打开 DbSession：读语句走 dbSessionQuery，写语句走 dbSessionExecute（自动透出预览与回滚草稿）
        if (dbSession) {
          const isWrite = isWriteLikeSql(sqlToRun);
          if (isWrite) {
            const res = await desktopClient.dbSessionExecute({
              sessionId: dbSession.session_id,
              sql: sqlToRun,
              timeoutMs: 30_000,
            });
            if (!res.ok && !res.unavailable && res.error.auditBlocked) {
              onAuditBlocked();
            }
            onRefreshApprovals();
            onRefreshWorkload();
            if (!revisionGuardRef.current.finishRequest(token)) {
              return;
            }
            setActiveRequestId(null);
            if (res.ok) {
              setQueryState({
                phase: "ready",
                response: null,
                sessionResult: res.data,
                error: null,
              });
              onPatchTab({
                lastInvocationId: res.data.invocationId,
                databaseResultTab: "messages",
              });
              onRecordHistory({
                id: res.data.invocationId,
                sql: sqlToRun,
                connectionName: target.name,
                executedAt: new Date().toLocaleTimeString(),
                invocationId: res.data.invocationId,
                rowCount: res.data.result.rows_affected,
              });
              void desktopClient.listDbSessions().then((listRes) => {
                if (listRes.ok) {
                  const found = listRes.data.find(
                    (s) => s.session_id === dbSession.session_id,
                  );
                  if (found) setDbSession(found);
                }
              });
            } else if (res.unavailable) {
              setQueryState({
                phase: "error",
                response: null,
                error: {
                  code: "UNAVAILABLE",
                  message: res.reason,
                  auditBlocked: false,
                  retryable: false,
                },
              });
            } else {
              setQueryState({
                phase: res.error.auditBlocked ? "audit_blocked" : "error",
                response: null,
                error: res.error,
              });
            }
            return;
          }

          const res = await desktopClient.dbSessionQuery({
            sessionId: dbSession.session_id,
            sql: sqlToRun,
            timeoutMs: 30_000,
          });
          if (!res.ok && !res.unavailable && res.error.auditBlocked) {
            onAuditBlocked();
          }
          if (!revisionGuardRef.current.finishRequest(token)) {
            return;
          }
          setActiveRequestId(null);
          if (res.ok) {
            onPatchTab({ lastInvocationId: res.data.invocationId });
            setQueryState({
              phase: "ready",
              response: {
                invocationId: res.data.invocationId,
                resultKind: "table",
                output: {
                  body: {
                    type: "table",
                    columns: res.data.result.columns.map((c) => c.name),
                    rows: res.data.result.rows,
                    truncated: res.data.result.truncated,
                  },
                  rows_affected: null,
                },
                truncated: res.data.result.truncated,
                truncationSummary: null,
                redactionStats: { redacted_cells: 0, redacted_patterns: 0 },
                auditSeq: res.data.auditSeq,
                notice:
                  res.data.notice ??
                  `通过受控 SQL 会话 ${dbSession.session_id.slice(0, 8)} 返回`,
                decision: res.data.decision,
                riskLevel: res.data.riskLevel,
                riskReasons: res.data.riskReasons,
              },
              sessionResult: null,
              error: null,
            });
            onRecordHistory({
              id: res.data.invocationId,
              sql: sqlToRun,
              connectionName: target.name,
              executedAt: new Date().toLocaleTimeString(),
              invocationId: res.data.invocationId,
              rowCount: res.data.result.rows.length,
            });
          } else if (res.unavailable) {
            setQueryState({
              phase: "error",
              response: null,
              error: {
                code: "UNAVAILABLE",
                message: res.reason,
                auditBlocked: false,
                retryable: false,
              },
            });
          } else {
            setQueryState({
              phase: res.error.auditBlocked ? "audit_blocked" : "error",
              response: null,
              error: res.error,
            });
          }
          return;
        }

        // 无会话时走离散能力 db.query（全量经 Dispatcher 策略引擎、审批与审计）
        const res = await desktopClient.invokeCapability({
          capabilityId: "db.query",
          targetId: target.ref,
          params: { sql: sqlToRun },
          timeoutMs: 30_000,
        });
        if (!res.ok && !res.unavailable && res.error.auditBlocked) {
          onAuditBlocked();
        }
        onRefreshApprovals();
        if (!revisionGuardRef.current.finishRequest(token)) {
          return;
        }
        setActiveRequestId(null);
        if (res.ok) {
          onPatchTab({ lastInvocationId: res.data.invocationId });
          setQueryState({
            phase: "ready",
            response: res.data,
            sessionResult: null,
            error: null,
          });
          if (res.data.output.body.type !== "table") {
            onPatchTab({ databaseResultTab: "messages" });
          }
          onRecordHistory({
            id: res.data.invocationId,
            sql: sqlToRun,
            connectionName: target.name,
            executedAt: new Date().toLocaleTimeString(),
            invocationId: res.data.invocationId,
            rowCount:
              res.data.output.body.type === "table"
                ? res.data.output.body.rows.length
                : undefined,
          });
        } else if (res.unavailable) {
          setQueryState({
            phase: "error",
            response: null,
            error: {
              code: "UNAVAILABLE",
              message: res.reason,
              auditBlocked: false,
              retryable: false,
            },
          });
        } else {
          setQueryState({
            phase: res.error.auditBlocked ? "audit_blocked" : "error",
            response: null,
            error: res.error,
          });
        }
      } finally {
        onTrackRequestEnd();
      }
    },
    [
      selectedConnection,
      tab.sqlDraft,
      isDesktop,
      dbSession,
      onPatchTab,
      onTrackRequestStart,
      onTrackRequestEnd,
      onAuditBlocked,
      onRefreshApprovals,
      onRefreshWorkload,
      onRecordHistory,
    ],
  );

  const runExplain = useCallback(
    async (overrideSql?: string) => {
      const target = selectedConnection;
      const sqlToRun = (overrideSql ?? tab.sqlDraft).trim();
      if (!isDesktop || !target || target.kind === "redis" || !sqlToRun) {
        return;
      }
      const token = revisionGuardRef.current.beginRequest("explain");
      if (!token) {
        return;
      }
      setActiveRequestId(token.requestId);
      setExplainState({ phase: "running", response: null, error: null });
      onPatchTab({ databaseResultTab: "plan" });
      onTrackRequestStart();
      try {
        const res = await desktopClient.invokeCapability({
          capabilityId: "db.explain",
          targetId: target.ref,
          params: { sql: sqlToRun },
          timeoutMs: 5_000,
        });
        if (!res.ok && !res.unavailable && res.error.auditBlocked) {
          onAuditBlocked();
        }
        if (!revisionGuardRef.current.finishRequest(token)) {
          return;
        }
        setActiveRequestId(null);
        if (res.ok) {
          setExplainState({ phase: "ready", response: res.data, error: null });
        } else if (res.unavailable) {
          setExplainState({
            phase: "error",
            response: null,
            error: {
              code: "UNAVAILABLE",
              message: res.reason,
              auditBlocked: false,
              retryable: false,
            },
          });
        } else {
          setExplainState({
            phase: res.error.auditBlocked ? "audit_blocked" : "error",
            response: null,
            error: res.error,
          });
        }
      } finally {
        onTrackRequestEnd();
      }
    },
    [
      selectedConnection,
      tab.sqlDraft,
      isDesktop,
      onPatchTab,
      onTrackRequestStart,
      onTrackRequestEnd,
      onAuditBlocked,
    ],
  );

  async function handleSubmitRowEdits(
    tableName: string,
    edits: RowEditPatchItem[],
  ) {
    if (!isDesktop || !selectedConnection) {
      return;
    }
    setSubmittingRowEdits(true);
    onTrackRequestStart();
    try {
      const res = await desktopClient.invokeCapability({
        capabilityId: "db.edit_rows",
        targetId: selectedConnection.ref,
        params: {
          table: tableName,
          edits,
        },
        timeoutMs: 30_000,
      });
      if (!res.ok && !res.unavailable && res.error.auditBlocked) {
        onAuditBlocked();
      }
      onRefreshApprovals();
      if (res.ok) {
        onPatchTab({
          lastInvocationId: res.data.invocationId,
          databaseResultTab: "messages",
        });
        setQueryState({
          phase: "ready",
          response: res.data,
          sessionResult: null,
          error: null,
        });
      } else if (!res.unavailable) {
        setQueryState({
          phase: res.error.auditBlocked ? "audit_blocked" : "error",
          response: null,
          error: res.error,
        });
      }
    } finally {
      setSubmittingRowEdits(false);
      onTrackRequestEnd();
    }
  }

  useEffect(() => {
    if (isFocused) {
      onRegisterRunSql(() => {
        void runSql();
      });
    }
  }, [isFocused, runSql, onRegisterRunSql]);

  function handleSelectTreeConnection(conn: ConnectionDetail) {
    if (dbSession?.in_transaction && conn.ref !== tab.connectionId) {
      setPendingTargetSwitch(conn);
      return;
    }
    if (dbSession && conn.ref !== tab.connectionId) {
      void desktopClient.closeDbSession(dbSession.session_id);
      setDbSession(null);
      onRefreshWorkload();
    }
    onSetConnection(conn);
  }

  function handleSelectTable(dbName: string, table: TableSchema) {
    setSelectedTableKey(`${dbName}.${table.name}`);
    if (tab.databaseTab === "data" && selectedConnection) {
      const previewSql = `SELECT * FROM ${quoteSqlIdent(table.name, sqlEngine)} LIMIT 200`;
      onPatchTab({ sqlDraft: previewSql, dirty: true });
      void runSql(previewSql);
    }
  }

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
          item.capability.startsWith("db."),
      ) ?? null
    );
  }, [selectedConnection, pendingApprovalsResource]);

  const queryTable =
    queryState.phase === "ready" &&
    queryState.response?.output.body.type === "table"
      ? queryState.response.output.body
      : null;

  const invokeRollbackDraft = extractRollbackDraftFromInvoke(
    queryState.response,
  );
  const activeRollbackDraft =
    queryState.sessionResult?.rollbackDraft ??
    invokeRollbackDraft ??
    dmlPreview?.rollbackDraft ??
    null;

  const explainText =
    explainState.phase === "ready" &&
    explainState.response?.output.body.type === "text"
      ? explainState.response.output.body.text
      : null;

  const lineCount = Math.max(1, tab.sqlDraft.split("\n").length);

  return (
    <div
      className={[
        "ok-split",
        isSplit ? "ok-split-pane" : "",
        isSplit && isFocused ? "ok-split-pane--focused" : "",
      ]
        .filter(Boolean)
        .join(" ")}
      onMouseDown={onFocus}
      data-pane-side={paneSide}
      data-tab-revision={tab.revision}
    >
      <aside className="ok-pane" aria-label="数据库资源树">
        <div className="ok-between ok-pane__head">
          <h3>{tab.databaseMode === "redis" ? "Redis" : "数据库"}</h3>
          <div className="ok-tools">
            {tab.databaseMode === "sql" &&
              selectedConnection &&
              selectedConnection.kind !== "redis" &&
              isDesktop && (
                <button
                  type="button"
                  className="ok-icon-btn ok-icon-btn--sm"
                  aria-label="刷新表结构"
                  title="刷新表结构 (db.schema)"
                  onClick={() => void loadSchema(selectedConnection.ref)}
                >
                  <Icon name="RefreshCw" size={14} />
                </button>
              )}
            <button
              type="button"
              className="ok-icon-btn ok-icon-btn--sm"
              aria-label="新建数据库连接"
              title="新建数据库连接"
              onClick={() =>
                onOpenNewConnection(
                  tab.databaseMode === "redis" ? "redis" : "sqlite",
                )
              }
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
            className={
              tab.databaseMode === "sql"
                ? "ok-seg__btn ok-seg__btn--on"
                : "ok-seg__btn"
            }
            aria-pressed={tab.databaseMode === "sql"}
            onClick={() => onPatchTab({ databaseMode: "sql" })}
          >
            SQL
          </button>
          <button
            type="button"
            className={
              tab.databaseMode === "redis"
                ? "ok-seg__btn ok-seg__btn--on"
                : "ok-seg__btn"
            }
            aria-pressed={tab.databaseMode === "redis"}
            onClick={() => onPatchTab({ databaseMode: "redis" })}
          >
            Redis
          </button>
        </div>

        <div className="ok-input-box ok-input-box--sm ok-pane__search">
          <Icon name="Search" size={13} className="ok-muted" />
          <input
            type="text"
            value={treeFilter}
            onChange={(e) => setTreeFilter(e.target.value)}
            placeholder={
              tab.databaseMode === "redis"
                ? "筛选 Redis 连接…"
                : "搜索连接或表名…"
            }
            aria-label="筛选数据库对象"
          />
        </div>

        {connectionsResource.status !== "ready" ? (
          <ServiceStatusCard
            compact
            resource={connectionsResource}
            title="数据库连接列表"
            action={
              isDesktop ? (
                <button
                  type="button"
                  className="ok-btn ok-btn--secondary ok-btn--sm"
                  onClick={() =>
                    onOpenNewConnection(
                      tab.databaseMode === "redis" ? "redis" : "sqlite",
                    )
                  }
                >
                  新建连接
                </button>
              ) : undefined
            }
          />
        ) : (
          <div className="ok-stack-sm">
            <div className="ok-pane__group">
              {tab.databaseMode === "redis" ? "Redis 连接" : "关系型数据库连接"}
            </div>
            {filteredTreeConnections.length === 0 ? (
              <p className="ok-pane__empty-hint">
                {tab.databaseMode === "redis"
                  ? "暂无 Redis 连接，点击右上角「+」新建。"
                  : "暂无 SQLite / MySQL / PostgreSQL 连接，点击右上角「+」新建。"}
              </p>
            ) : (
              <div className="ok-pane-nav">
                {filteredTreeConnections.map((conn) => {
                  const active = conn.ref === tab.connectionId;
                  return (
                    <button
                      key={conn.ref}
                      type="button"
                      className={
                        active
                          ? "ok-pane-item ok-pane-item--active"
                          : "ok-pane-item"
                      }
                      onClick={() => handleSelectTreeConnection(conn)}
                      title={`${conn.name} (${formatEnvironmentLabel(conn.environment)})`}
                    >
                      <Icon
                        name={
                          conn.kind === "redis"
                            ? "Layers3"
                            : conn.kind === "sqlite"
                              ? "HardDrive"
                              : "Database"
                        }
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

            {tab.databaseMode === "sql" &&
              selectedConnection &&
              selectedConnection.kind !== "redis" && (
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
                          onClick={() => void loadSchema(selectedConnection.ref)}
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
                            (selectedTableKey === key ||
                              selectedTableKey === null);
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
                    <p className="ok-pane__empty-hint">
                      选择连接后自动加载结构树。
                    </p>
                  )}
                </>
              )}
          </div>
        )}
      </aside>

      <div className="ok-workspace">
        <div className="ok-workhead">
          <div className="ok-row ok-min-w-0">
            {isSplit && (
              <span
                className={
                  isFocused ? "ok-tag ok-tag--blue" : "ok-tag ok-tag--muted"
                }
              >
                {paneSide === "left" ? "左面板" : "右面板"}
                {isFocused ? " · 焦点" : ""}
              </span>
            )}
            <Icon
              name={tab.databaseMode === "redis" ? "Layers3" : "Database"}
              size={16}
              className={
                tab.databaseMode === "redis"
                  ? "ok-red-text"
                  : "ok-accent-text"
              }
            />
            <strong className="ok-clip">
              {selectedConnection
                ? selectedConnection.name
                : tab.databaseMode === "redis"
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
                selectedConnection?.permission === "readwrite"
                  ? "ok-tag ok-tag--blue"
                  : selectedConnection?.permission === "readonly"
                    ? "ok-tag ok-tag--green"
                    : "ok-tag ok-tag--muted"
              }
            >
              <Icon name="LockKeyhole" size={12} />
              <span>
                {selectedConnection?.permission === "readwrite"
                  ? "受控读写"
                  : selectedConnection?.permission === "readonly"
                    ? "默认只读 · 写需审批"
                    : "未选连接"}
              </span>
            </span>
            <span className="ok-muted ok-mono ok-small">
              rev #{tab.revision}
            </span>
          </div>

          <div className="ok-tools">
            {tab.databaseMode === "sql" &&
              selectedConnection &&
              selectedConnection.kind !== "redis" &&
              isDesktop && (
                <>
                  <button
                    type="button"
                    className="ok-btn ok-btn--ghost ok-btn--sm"
                    onClick={() => setShowExportModal(true)}
                  >
                    <Icon name="Download" size={13} />
                    <span>脱敏导出</span>
                  </button>
                  <button
                    type="button"
                    className="ok-btn ok-btn--ghost ok-btn--sm"
                    onClick={() => setShowImportModal(true)}
                  >
                    <Icon name="Upload" size={13} />
                    <span>受控导入</span>
                  </button>
                </>
              )}
            <button
              type="button"
              className="ok-btn ok-btn--ghost ok-btn--sm"
              onClick={() => setShowHistoryModal(true)}
            >
              <Icon name="History" size={13} />
              <span>历史/片段</span>
            </button>
          </div>
        </div>

        {/* 切换目标时存在未提交事务的强制提醒条 */}
        {pendingTargetSwitch && dbSession?.in_transaction && (
          <div className="ok-inline-banner ok-inline-banner--amber" role="alert">
            <div className="ok-row ok-min-w-0">
              <Icon name="TriangleAlert" size={15} className="ok-amber-text" />
              <span className="ok-small">
                当前连接存在<strong>未提交事务</strong>！切换到{" "}
                <code>{pendingTargetSwitch.name}</code> 前，请选择回滚并切换或保留当前事务。
              </span>
            </div>
            <div className="ok-tools">
              <button
                type="button"
                className="ok-btn ok-btn--secondary ok-btn--sm"
                onClick={() => setPendingTargetSwitch(null)}
              >
                留在当前事务
              </button>
              <button
                type="button"
                className="ok-btn ok-btn--danger ok-btn--sm"
                onClick={async () => {
                  const nextConn = pendingTargetSwitch;
                  setPendingTargetSwitch(null);
                  await desktopClient.closeDbSession(dbSession.session_id);
                  setDbSession(null);
                  onRefreshWorkload();
                  onSetConnection(nextConn);
                }}
              >
                回滚关闭会话并切换
              </button>
            </div>
          </div>
        )}

        {tab.databaseMode === "redis" ? (
          <RedisPanel
            runtime={runtime}
            connection={
              selectedConnection?.kind === "redis" ? selectedConnection : null
            }
            onJumpToAudit={onJumpToAudit}
            onOpenNewRedisConnection={() => onOpenNewConnection("redis")}
            onRefreshApprovals={onRefreshApprovals}
            onAuditBlocked={onAuditBlocked}
          />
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
                  aria-selected={tab.databaseTab === id}
                  className={
                    tab.databaseTab === id ? "ok-tab ok-tab--on" : "ok-tab"
                  }
                  onClick={() => onPatchTab({ databaseTab: id })}
                >
                  {label}
                </button>
              ))}
            </div>

            {/* 主执行工具栏 */}
            <div className="ok-toolbar">
              <div className="ok-tools">
                <button
                  type="button"
                  className="ok-btn ok-btn--primary ok-btn--sm"
                  disabled={!canExecuteSql}
                  onClick={() => void runSql()}
                  title="执行当前 SQL (Cmd/Ctrl + Enter)"
                >
                  <Icon name="Play" size={13} />
                  <span>
                    {queryState.phase === "running" ? "执行中…" : "运行"}
                  </span>
                </button>
                <button
                  type="button"
                  className="ok-btn ok-btn--secondary ok-btn--sm"
                  disabled={!canExecuteSql}
                  onClick={() => void runExplain()}
                  title="执行只读 EXPLAIN（≤ 5 秒超时，无写副作用）"
                >
                  <Icon name="ListTree" size={13} />
                  <span>
                    {explainState.phase === "running" ? "分析中…" : "解释"}
                  </span>
                </button>
                <button
                  type="button"
                  className="ok-btn ok-btn--secondary ok-btn--sm"
                  disabled={!canExecuteSql || sessionBusy}
                  onClick={() => void handlePreviewDml()}
                  title="在只读/SAVEPOINT 沙箱内预估写操作影响行数并生成回滚草稿"
                >
                  <Icon name="ShieldCheck" size={13} />
                  <span>写前预览与回滚草稿</span>
                </button>
                <button
                  type="button"
                  className="ok-btn ok-btn--ghost ok-btn--sm"
                  onClick={() => {
                    onPatchTab({
                      sqlDraft: formatSqlLocally(tab.sqlDraft),
                      dirty: true,
                    });
                    setFormatHint("已本地排版当前 SQL 草稿。");
                  }}
                >
                  <Icon name="AlignLeft" size={13} />
                  <span>格式化</span>
                </button>
              </div>

              <div className="ok-tools">
                {tab.lastInvocationId && (
                  <button
                    type="button"
                    className="ok-btn ok-btn--ghost ok-btn--sm"
                    onClick={() => onJumpToAudit(tab.lastInvocationId!)}
                  >
                    <Icon name="ScrollText" size={13} />
                    <span className="ok-mono">
                      审计 {tab.lastInvocationId.slice(0, 8)}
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

            {/* 受控 SQL 事务会话栏 */}
            {isDesktop &&
              selectedConnection &&
              selectedConnection.kind !== "redis" && (
                <div
                  className="ok-txbar"
                  role="region"
                  aria-label="SQL 事务会话控制"
                >
                  <div className="ok-tools">
                    <span className="ok-small ok-muted">事务会话：</span>
                    {!dbSession ? (
                      <button
                        type="button"
                        className="ok-btn ok-btn--secondary ok-btn--sm"
                        disabled={sessionBusy}
                        onClick={() => void handleOpenDbSession()}
                      >
                        开启受控会话 (DbSession)
                      </button>
                    ) : (
                      <>
                        <span
                          className={
                            dbSession.in_transaction
                              ? "ok-tag ok-tag--amber"
                              : "ok-tag ok-tag--green"
                          }
                        >
                          {dbSession.in_transaction
                            ? `事务进行中${
                                dbSession.savepoints.length > 0
                                  ? ` · SP(${dbSession.savepoints.length})`
                                  : ""
                              }`
                            : `会话就绪 · ${dbSession.session_id.slice(0, 8)}`}
                        </span>
                        {!dbSession.in_transaction ? (
                          <button
                            type="button"
                            className="ok-btn ok-btn--secondary ok-btn--sm"
                            disabled={sessionBusy}
                            onClick={() => void handleBeginTx()}
                          >
                            BEGIN
                          </button>
                        ) : (
                          <>
                            <button
                              type="button"
                              className="ok-btn ok-btn--secondary ok-btn--sm"
                              disabled={sessionBusy}
                              onClick={() => void handleSavepoint()}
                            >
                              SAVEPOINT
                            </button>
                            {dbSession.savepoints.length > 0 && (
                              <button
                                type="button"
                                className="ok-btn ok-btn--secondary ok-btn--sm"
                                disabled={sessionBusy}
                                onClick={() => void handleRollbackToSavepoint()}
                              >
                                回滚保存点
                              </button>
                            )}
                            <button
                              type="button"
                              className="ok-btn ok-btn--primary ok-btn--sm"
                              disabled={sessionBusy}
                              onClick={() => void handleCommitTx()}
                            >
                              COMMIT
                            </button>
                            <button
                              type="button"
                              className="ok-btn ok-btn--danger ok-btn--sm"
                              disabled={sessionBusy}
                              onClick={() => void handleRollbackTx()}
                            >
                              ROLLBACK
                            </button>
                          </>
                        )}
                        <button
                          type="button"
                          className="ok-btn ok-btn--ghost ok-btn--sm"
                          onClick={() => void handleCancelActiveQuery()}
                          title="尝试中止当前会话中正在运行的查询"
                        >
                          <Icon name="Square" size={12} />
                          <span>取消查询</span>
                        </button>
                        <button
                          type="button"
                          className="ok-btn ok-btn--ghost ok-btn--sm"
                          disabled={sessionBusy}
                          onClick={() => void handleCloseDbSession()}
                        >
                          关闭会话
                        </button>
                      </>
                    )}
                  </div>
                  {sessionBanner && (
                    <span className="ok-small ok-muted ok-clip">
                      {sessionBanner}
                    </span>
                  )}
                </div>
              )}

            {matchingPendingApproval && (
              <div
                className="ok-inline-banner ok-inline-banner--amber"
                role="status"
              >
                <div className="ok-row ok-min-w-0">
                  <Icon
                    name="ShieldCheck"
                    size={15}
                    className="ok-amber-text"
                  />
                  <span className="ok-small">
                    该语句已进入人工审批队列（{matchingPendingApproval.riskLevel}{" "}
                    · 调用{" "}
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

            {tab.databaseTab === "sql" && (
              <div className="ok-sql-editor-wrap">
                <div className="ok-sql-gutter" aria-hidden="true">
                  {Array.from({ length: lineCount }, (_, index) => (
                    <span key={index}>{index + 1}</span>
                  ))}
                </div>
                <textarea
                  className="ok-sql-editor"
                  value={tab.sqlDraft}
                  onChange={(e) => {
                    onPatchTab({
                      sqlDraft: e.target.value,
                      dirty: e.target.value.trim().length > 0,
                    });
                    setFormatHint(null);
                  }}
                  onFocus={() => {
                    onFocus();
                    onSqlFocusChange(true);
                  }}
                  onBlur={() => onSqlFocusChange(false)}
                  spellCheck={false}
                  aria-label="SQL 编辑器"
                  placeholder={
                    selectedConnection
                      ? `-- 目标：${selectedConnection.name}（${formatEnvironmentLabel(selectedConnection.environment)}），按 Cmd/Ctrl + Enter 运行`
                      : "-- 在左侧选择数据库连接后编写 SQL（各标签与分屏面板独立保存草稿，绝不串数据）"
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
                      ["rows", tab.databaseTab === "schema" ? "字段定义" : "结果集"],
                      ["messages", "消息与回滚草稿"],
                      ["plan", "执行计划"],
                    ] as const
                  ).map(([id, label]) => (
                    <button
                      key={id}
                      type="button"
                      role="tab"
                      aria-selected={tab.databaseResultTab === id}
                      className={
                        tab.databaseResultTab === id
                          ? "ok-tab ok-tab--on"
                          : "ok-tab"
                      }
                      onClick={() => onPatchTab({ databaseResultTab: id })}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <span className="ok-muted ok-small ok-clip">
                  {formatHint ??
                    (queryState.phase === "running"
                      ? "正在经由 Dispatcher 执行…"
                      : queryTable
                        ? `返回 ${queryTable.rows.length.toLocaleString()} 行${
                            queryState.response?.truncated ? "（已截断）" : ""
                          }`
                        : queryState.sessionResult
                          ? `影响 ${queryState.sessionResult.result.rows_affected} 行`
                          : "就绪 · Cmd/Ctrl + Enter 运行")}
                </span>
              </div>

              <div className="ok-results-scroll ok-results-scroll--flex">
                {tab.databaseTab === "schema" &&
                tab.databaseResultTab === "rows" ? (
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
                    </div>
                  ) : (
                    <div className="ok-pad">
                      <p className="ok-muted ok-small">
                        请在左侧选择一张表查看完整列定义与主键索引。
                      </p>
                    </div>
                  )
                ) : tab.databaseResultTab === "rows" ? (
                  queryState.phase === "running" ? (
                    <div className="ok-pad">
                      <p className="ok-muted">正在执行 SQL 查询…</p>
                    </div>
                  ) : queryState.phase === "audit_blocked" ? (
                    <div className="ok-pad">
                      <div className="ok-note ok-note--red" role="alert">
                        <Icon name="TriangleAlert" size={16} />
                        <span>
                          审计写入失败，查询结果已被阻断隐藏，请先核对本地审计存储。
                        </span>
                      </div>
                    </div>
                  ) : queryState.phase === "error" && queryState.error ? (
                    <div className="ok-pad">
                      <div className="ok-note ok-note--red" role="alert">
                        <Icon name="TriangleAlert" size={16} />
                        <div>
                          <strong>执行未完成 ({queryState.error.code})</strong>
                          <p>{queryState.error.message}</p>
                        </div>
                      </div>
                    </div>
                  ) : queryTable ? (
                    <VirtualResultTable
                      columns={queryTable.columns}
                      rows={queryTable.rows}
                      engine={sqlEngine}
                      activeTable={activeTable}
                      canEditRows={
                        isDesktop &&
                        selectedConnection !== null &&
                        selectedConnection.kind !== "redis"
                      }
                      submittingEdits={submittingRowEdits}
                      onSubmitRowEdits={(tName, edits) =>
                        void handleSubmitRowEdits(tName, edits)
                      }
                    />
                  ) : (
                    <div className="ok-pad ok-stack">
                      <p className="ok-muted ok-small">
                        执行只读 SELECT 查询后将在此以虚拟表格展示结果集（流畅支撑 10 万行滚动、筛选、脱敏复制与主键行编辑）。
                      </p>
                      {activeRollbackDraft && (
                        <RollbackDraftCard draft={activeRollbackDraft} />
                      )}
                    </div>
                  )
                ) : tab.databaseResultTab === "messages" ? (
                  <div className="ok-pad ok-stack">
                    {dmlPreview && (
                      <div className="ok-inset ok-stack-sm">
                        <div className="ok-between ok-wrap-gap">
                          <strong>写操作预估预览</strong>
                          <div className="ok-tools">
                            <span className="ok-tag ok-tag--blue">
                              {dmlPreview.usedSavepoint
                                ? "SAVEPOINT 隔离预演"
                                : dmlPreview.readonlyExplainOnly
                                  ? "生产只读 EXPLAIN 预估"
                                  : "只读预估"}
                            </span>
                            {dmlPreview.preview &&
                              dmlPreview.preview.affected !== null && (
                                <span className="ok-tag ok-tag--amber">
                                  预计影响 {dmlPreview.preview.affected} 行
                                </span>
                              )}
                          </div>
                        </div>
                        {dmlPreview.preview && (
                          <>
                            <p className="ok-small">
                              {dmlPreview.preview.summary}
                            </p>
                            {dmlPreview.preview.detail.type === "text" && (
                              <pre className="ok-license-pre ok-max-h-220">
                                {dmlPreview.preview.detail.text}
                              </pre>
                            )}
                          </>
                        )}
                      </div>
                    )}

                    {queryState.sessionResult && (
                      <div className="ok-note ok-note--green">
                        <Icon name="CircleCheck" size={15} />
                        <div>
                          <strong>
                            受控会话写操作已执行 · 影响{" "}
                            {queryState.sessionResult.result.rows_affected}{" "}
                            行（耗时 {queryState.sessionResult.result.duration_ms}
                            ms）
                          </strong>
                          <p className="ok-small">
                            {queryState.sessionResult.ddlImplicitCommitNotice ??
                              (dbSession?.in_transaction
                                ? "当前变更仍处于未提交事务中，请核对后点击上方 COMMIT 提交或 ROLLBACK 回滚。"
                                : "语句已执行。")}
                          </p>
                        </div>
                      </div>
                    )}

                    {queryState.response &&
                      queryState.response.output.body.type === "json" && (
                        <div className="ok-inset">
                          <strong>执行返回明细</strong>
                          <pre className="ok-license-pre ok-max-h-220 ok-mt-6">
                            {JSON.stringify(
                              queryState.response.output.body.value,
                              null,
                              2,
                            )}
                          </pre>
                        </div>
                      )}

                    {activeRollbackDraft ? (
                      <RollbackDraftCard draft={activeRollbackDraft} />
                    ) : (
                      !dmlPreview &&
                      !queryState.sessionResult && (
                        <p className="ok-muted ok-small">
                          执行写操作或点击「写前预览与回滚草稿」后，此处将展示影响预览与回滚 SQL 草稿（仅作草稿，绝不自动执行）。
                        </p>
                      )
                    )}
                  </div>
                ) : (
                  <div className="ok-pad">
                    {explainState.phase === "running" ? (
                      <p className="ok-muted">正在生成只读执行计划…</p>
                    ) : explainState.phase === "error" && explainState.error ? (
                      <div className="ok-note ok-note--red" role="alert">
                        <Icon name="TriangleAlert" size={15} />
                        <span>{explainState.error.message}</span>
                      </div>
                    ) : explainText ? (
                      <pre className="ok-license-pre">{explainText}</pre>
                    ) : (
                      <p className="ok-muted ok-small">
                        点击工具栏「解释」查看只读 <code>EXPLAIN</code> 执行计划。
                      </p>
                    )}
                  </div>
                )}
              </div>
            </div>
          </>
        )}
      </div>

      {showExportModal && selectedConnection && (
        <DatabaseExportModal
          runtime={runtime}
          connection={selectedConnection}
          initialSql={tab.sqlDraft}
          defaultTableName={activeTable?.name ?? ""}
          onJumpToAudit={onJumpToAudit}
          onAuditBlocked={onAuditBlocked}
          onClose={() => setShowExportModal(false)}
        />
      )}

      {showImportModal && selectedConnection && (
        <DatabaseImportModal
          runtime={runtime}
          connection={selectedConnection}
          defaultTableName={activeTable?.name ?? ""}
          onSuccess={(invId, summary) => {
            onPatchTab({ lastInvocationId: invId, databaseResultTab: "messages" });
            setSessionBanner(`受控导入成功（审计 ${invId.slice(0, 8)}）：${summary}`);
          }}
          onRefreshApprovals={onRefreshApprovals}
          onAuditBlocked={onAuditBlocked}
          onClose={() => setShowImportModal(false)}
        />
      )}

      {showHistoryModal && (
        <SqlHistorySnippetsModal
          history={queryHistory}
          snippets={snippets}
          currentSql={tab.sqlDraft}
          onApplySql={(sql) => onPatchTab({ sqlDraft: sql, dirty: true })}
          onSaveSnippet={onSaveSnippet}
          onDeleteSnippet={onDeleteSnippet}
          onClose={() => setShowHistoryModal(false)}
        />
      )}
    </div>
  );
}

export function DatabasePage({
  runtime,
  splitState,
  connectionsResource,
  pendingApprovalsResource,
  onSelectTab,
  onCloseTab,
  onAddTab,
  onToggleSplit,
  onFocusPane,
  onSetTabConnection,
  onPatchTab,
  onSqlFocusChange,
  onRegisterFocusedRunSql,
  onTrackRequestStart,
  onTrackRequestEnd,
  onAuditBlocked,
  onRefreshApprovals,
  onRefreshWorkload,
  onOpenNewConnection,
  onOpenAiSide,
  onJumpToAudit,
  onOpenApprovals,
}: DatabasePageProps) {
  const [queryHistory, setQueryHistory] = useState<QueryHistoryEntry[]>([]);
  const [snippets, setSnippets] = useState<SqlSnippet[]>(() =>
    loadSqlSnippets(),
  );

  const handleRecordHistory = useCallback((entry: QueryHistoryEntry) => {
    setQueryHistory((prev) => [entry, ...prev].slice(0, 80));
  }, []);

  const handleSaveSnippet = useCallback((title: string, sql: string) => {
    setSnippets((prev) => {
      const next: SqlSnippet[] = [
        {
          id: `snip-${Date.now()}`,
          title,
          sql,
          updatedAt: new Date().toISOString(),
        },
        ...prev,
      ];
      saveSqlSnippets(next);
      return next;
    });
  }, []);

  const handleDeleteSnippet = useCallback((id: string) => {
    setSnippets((prev) => {
      const next = prev.filter((s) => s.id !== id);
      saveSqlSnippets(next);
      return next;
    });
  }, []);

  const leftTab =
    splitState.tabs.find((t) => t.id === splitState.leftTabId) ??
    splitState.tabs[0];
  const rightTab =
    splitState.splitEnabled && splitState.rightTabId
      ? splitState.tabs.find((t) => t.id === splitState.rightTabId) ?? null
      : null;

  return (
    <div className="ok-workspace">
      <WorkspaceTabBar
        state={splitState}
        label="数据库跨连接多标签栏"
        onSelectTab={onSelectTab}
        onCloseTab={onCloseTab}
        onAddTab={onAddTab}
        onToggleSplit={onToggleSplit}
      />

      <div
        className={
          rightTab ? "ok-split-panes ok-split-panes--dual" : "ok-split-panes"
        }
      >
        {leftTab && (
          <DatabasePaneView
            key={leftTab.id}
            paneSide="left"
            isSplit={Boolean(rightTab)}
            isFocused={!rightTab || splitState.focusedPane === "left"}
            tab={leftTab}
            runtime={runtime}
            connectionsResource={connectionsResource}
            pendingApprovalsResource={pendingApprovalsResource}
            queryHistory={queryHistory}
            snippets={snippets}
            onRecordHistory={handleRecordHistory}
            onSaveSnippet={handleSaveSnippet}
            onDeleteSnippet={handleDeleteSnippet}
            onFocus={() => onFocusPane("left")}
            onSetConnection={(conn) => onSetTabConnection(leftTab.id, conn)}
            onPatchTab={(patch) => onPatchTab(leftTab.id, patch)}
            onSqlFocusChange={onSqlFocusChange}
            onRegisterRunSql={onRegisterFocusedRunSql}
            onTrackRequestStart={onTrackRequestStart}
            onTrackRequestEnd={onTrackRequestEnd}
            onAuditBlocked={onAuditBlocked}
            onRefreshApprovals={onRefreshApprovals}
            onRefreshWorkload={onRefreshWorkload}
            onOpenNewConnection={onOpenNewConnection}
            onOpenAiSide={onOpenAiSide}
            onJumpToAudit={onJumpToAudit}
            onOpenApprovals={onOpenApprovals}
          />
        )}

        {rightTab && (
          <DatabasePaneView
            key={rightTab.id}
            paneSide="right"
            isSplit={true}
            isFocused={splitState.focusedPane === "right"}
            tab={rightTab}
            runtime={runtime}
            connectionsResource={connectionsResource}
            pendingApprovalsResource={pendingApprovalsResource}
            queryHistory={queryHistory}
            snippets={snippets}
            onRecordHistory={handleRecordHistory}
            onSaveSnippet={handleSaveSnippet}
            onDeleteSnippet={handleDeleteSnippet}
            onFocus={() => onFocusPane("right")}
            onSetConnection={(conn) => onSetTabConnection(rightTab.id, conn)}
            onPatchTab={(patch) => onPatchTab(rightTab.id, patch)}
            onSqlFocusChange={onSqlFocusChange}
            onRegisterRunSql={onRegisterFocusedRunSql}
            onTrackRequestStart={onTrackRequestStart}
            onTrackRequestEnd={onTrackRequestEnd}
            onAuditBlocked={onAuditBlocked}
            onRefreshApprovals={onRefreshApprovals}
            onRefreshWorkload={onRefreshWorkload}
            onOpenNewConnection={onOpenNewConnection}
            onOpenAiSide={onOpenAiSide}
            onJumpToAudit={onJumpToAudit}
            onOpenApprovals={onOpenApprovals}
          />
        )}
      </div>
    </div>
  );
}
