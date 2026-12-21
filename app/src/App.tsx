import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
} from "react";
import {
  AUDIT_WRITE_FAILED_BANNER,
  BROWSER_PREVIEW_BACKEND_REASON,
  BROWSER_PREVIEW_VERSION_REASON,
  canRestartForUpdate,
  createLatestRequestGuard,
  createRevisionGuard,
  desktopClient,
  detectRuntime,
  OFFLINE_SERVICE_RESOURCES,
  readAppVersion,
  type ApprovalDecisionAction,
  type ApprovalTab,
  type AuditChainStatus,
  type AuditRecordView,
  type AuditSearchInput,
  type BackendEnvironment,
  type BridgeCallResult,
  type ConnectionDetail,
  type ConnectionKind,
  type CreateConnectionPayload,
  type DatabaseMode,
  type DatabaseResultTab,
  type DatabaseSqlTab,
  type McpOverview,
  type McpTab,
  type OverlayState,
  type PageId,
  type PendingApprovalsSnapshot,
  type ResolvedApprovalRecord,
  type Resource,
  type RuntimeStatus,
  type SchemaSnapshot,
  type SecretKind,
  type ServerTab,
  type SettingsSectionId,
  type ShellState,
  type SshConfigEntry,
  type UpdateConnectionPayload,
  type Workspace,
} from "./bridge";
import {
  AiPage,
  ApprovalsPage,
  AuditPage,
  ConnectionsPage,
  DatabasePage,
  IconLicenseModal,
  McpGrantModal,
  McpPage,
  ModelConfigModal,
  NewConnectionModal,
  PortForwardModal,
  ServerPage,
  SettingsPage,
  SshImportModal,
  WorkbenchPage,
  type DatabaseExplainState,
  type DatabaseQueryState,
} from "./features";
import {
  AiSidePanel,
  applyPreferencesToDocument,
  bootstrapPreferencesSync,
  computeShellLayout,
  DEFAULT_PREFERENCES_V1,
  detectIsMacPlatform,
  formatSafeRouteHash,
  getPageLabel,
  getSystemPrefersDark,
  Icon,
  NavRail,
  NotificationsDrawer,
  parseSafeRouteHash,
  QuickAccessModal,
  resolveKeyboardCommand,
  resolveTheme,
  sanitizePreferences,
  savePreferences,
  StatusBar,
  toggleThemePreference,
  TopBar,
  type PreferencesV1,
  type QuickAccessAction,
} from "./shell";
import { UpdateBanner, useUpdater } from "./updater";

function getInitialWindowWidth(): number {
  return typeof window !== "undefined" ? window.innerWidth : 1200;
}

function getInitialShellState(): ShellState {
  const runtime = detectRuntime();
  const parsedRoute =
    typeof window !== "undefined"
      ? parseSafeRouteHash(window.location.hash)
      : null;

  return {
    page: parsedRoute?.page ?? "workbench",
    subview: {
      settings: parsedRoute?.settingsSection ?? "appearance",
      databaseMode: "sql",
      databaseTab: "sql",
      databaseResultTab: "rows",
      serverTab: "terminal",
      approvalTab: "pending",
      mcpTab: "clients",
    },
    overlay: null,
    returnFocus: null,
    aiOpen: false,
    runtime,
  };
}

function unavailableForBrowser<T>(dependency: string): Resource<T> {
  return {
    status: "unavailable",
    reason: BROWSER_PREVIEW_BACKEND_REASON,
    dependency,
  };
}

const IDLE_QUERY_STATE: DatabaseQueryState = {
  phase: "idle",
  response: null,
  error: null,
};

const IDLE_EXPLAIN_STATE: DatabaseExplainState = {
  phase: "idle",
  response: null,
  error: null,
};

export default function App() {
  const initialPrefLoad = useMemo(() => bootstrapPreferencesSync(), []);
  const [preferences, setPreferences] = useState<PreferencesV1>(
    initialPrefLoad.preferences,
  );
  const [preferencesWarning, setPreferencesWarning] = useState<string | null>(
    initialPrefLoad.warning,
  );
  const [systemPrefersDark, setSystemPrefersDark] = useState<boolean>(() =>
    getSystemPrefersDark(),
  );
  const [windowWidth, setWindowWidth] = useState<number>(() =>
    getInitialWindowWidth(),
  );
  const [shell, setShell] = useState<ShellState>(() => getInitialShellState());

  const [versionResource, setVersionResource] = useState<Resource<string>>(
    () =>
      shell.runtime === "browser"
        ? {
            status: "unavailable",
            reason: BROWSER_PREVIEW_VERSION_REASON,
            dependency: "Tauri 2 桌面运行时",
          }
        : { status: "loading" },
  );

  // ------------------------------------------------------------------ 真实业务资源状态
  const [runtimeStatus, setRuntimeStatus] = useState<Resource<RuntimeStatus>>(
    () =>
      shell.runtime === "browser"
        ? unavailableForBrowser("opskeel-dispatch")
        : { status: "loading" },
  );
  const [connectionsResource, setConnectionsResource] = useState<
    Resource<ConnectionDetail[]>
  >(() =>
    shell.runtime === "browser"
      ? OFFLINE_SERVICE_RESOURCES.connections as Resource<ConnectionDetail[]>
      : { status: "loading" },
  );
  const [pendingApprovalsResource, setPendingApprovalsResource] = useState<
    Resource<PendingApprovalsSnapshot>
  >(() =>
    shell.runtime === "browser"
      ? unavailableForBrowser("opskeel-policy 审批队列")
      : { status: "loading" },
  );
  const [resolvedApprovals, setResolvedApprovals] = useState<
    ResolvedApprovalRecord[]
  >([]);
  const [auditResource, setAuditResource] = useState<
    Resource<AuditRecordView[]>
  >(() =>
    shell.runtime === "browser"
      ? unavailableForBrowser("meta.audit_search")
      : { status: "idle" },
  );
  const [auditNextCursor, setAuditNextCursor] = useState<number | null>(null);
  const [auditLoadingMore, setAuditLoadingMore] = useState(false);
  const [auditChainResource, setAuditChainResource] = useState<
    Resource<AuditChainStatus>
  >(() =>
    shell.runtime === "browser"
      ? unavailableForBrowser("审计哈希链校验服务")
      : { status: "idle" },
  );
  const [highlightInvocationId, setHighlightInvocationId] = useState<
    string | null
  >(null);
  const [mcpResource, setMcpResource] = useState<Resource<McpOverview>>(() =>
    shell.runtime === "browser"
      ? unavailableForBrowser("MCP 授权管理服务")
      : { status: "loading" },
  );

  // 全局审计写入失败阻断横幅（固定文案，在隐藏底栏时依然全局可见）
  const [auditBlockedBanner, setAuditBlockedBanner] = useState<string | null>(
    null,
  );

  // 工作区内存态与 targetRef + revision 防串数据守卫（B2/B3）
  const revisionGuardRef = useRef(createRevisionGuard(null));
  const auditSearchGuardRef = useRef(createLatestRequestGuard());
  const [workspace, setWorkspace] = useState<Workspace>({
    targetRef: null,
    revision: 1,
    view: "sql",
    dirty: false,
    activeRequest: null,
    sessionRef: null,
  });
  const [draftsByTarget, setDraftsByTarget] = useState<Record<string, string>>(
    {},
  );
  const [schemaResource, setSchemaResource] = useState<
    Resource<SchemaSnapshot>
  >(() =>
    shell.runtime === "browser"
      ? unavailableForBrowser("db.schema")
      : { status: "idle" },
  );
  const [queryState, setQueryState] =
    useState<DatabaseQueryState>(IDLE_QUERY_STATE);
  const [explainState, setExplainState] =
    useState<DatabaseExplainState>(IDLE_EXPLAIN_STATE);
  const [aiDraft, setAiDraft] = useState<string>("");

  // 活跃请求计数与待审批计数（用于联调 T014 useUpdater.canRestart）
  const [activeRequestCount, setActiveRequestCount] = useState(0);
  const activeRequestCountRef = useRef(0);
  const pendingApprovalCount =
    pendingApprovalsResource.status === "ready"
      ? pendingApprovalsResource.data.items.length
      : 0;
  const pendingApprovalCountRef = useRef(0);
  pendingApprovalCountRef.current = pendingApprovalCount;

  const isSqlFocusedRef = useRef(false);
  const isTerminalFocusedRef = useRef(false);
  const quickAccessBtnRef = useRef<HTMLButtonElement | null>(null);
  const aiToggleBtnRef = useRef<HTMLButtonElement | null>(null);
  const aiReturnFocusRef = useRef<HTMLElement | null>(null);
  const runSqlActionRef = useRef<(() => void) | null>(null);

  const isMac = useMemo(() => detectIsMacPlatform(), []);

  // T014 更新器联调：有待处理审批或活跃请求时阻止静默重启，停留在 ready-to-restart
  const updater = useUpdater({
    autoCheckOnMount: true,
    canRestart: () =>
      canRestartForUpdate({
        pendingApprovalCount: pendingApprovalCountRef.current,
        activeRequestCount: activeRequestCountRef.current,
      }),
  });

  const resolvedTheme = resolveTheme(preferences.theme, systemPrefersDark);
  const aiSideActive = shell.aiOpen && shell.page !== "ai";
  const layout = computeShellLayout(
    windowWidth,
    preferences.railExpanded,
    aiSideActive,
  );

  const connections = useMemo(
    () =>
      connectionsResource.status === "ready" ? connectionsResource.data : [],
    [connectionsResource],
  );

  const selectedDbConnection = useMemo(() => {
    if (!workspace.targetRef) {
      return null;
    }
    return connections.find((c) => c.ref === workspace.targetRef) ?? null;
  }, [connections, workspace.targetRef]);

  const currentDraftKey = workspace.targetRef ?? "__unselected__";
  const sqlDraft = draftsByTarget[currentDraftKey] ?? "";

  const handleSqlDraftChange = useCallback(
    (next: string) => {
      setDraftsByTarget((prev) => ({ ...prev, [currentDraftKey]: next }));
      setWorkspace((prev) => ({
        ...prev,
        dirty: next.trim().length > 0,
      }));
    },
    [currentDraftKey],
  );

  const trackRequestStart = useCallback(() => {
    activeRequestCountRef.current += 1;
    setActiveRequestCount(activeRequestCountRef.current);
  }, []);

  const trackRequestEnd = useCallback(() => {
    activeRequestCountRef.current = Math.max(
      0,
      activeRequestCountRef.current - 1,
    );
    setActiveRequestCount(activeRequestCountRef.current);
  }, []);

  const maybeTriggerAuditBlock = useCallback(
    <T,>(res: BridgeCallResult<T>) => {
      if (!res.ok && !res.unavailable && res.error.auditBlocked) {
        setAuditBlockedBanner(AUDIT_WRITE_FAILED_BANNER);
      }
    },
    [],
  );

  // ------------------------------------------------------------------ 后端数据刷新函数
  const refreshRuntimeStatus = useCallback(async () => {
    if (shell.runtime !== "desktop") {
      return;
    }
    const res = await desktopClient.getRuntimeStatus();
    if (res.ok) {
      setRuntimeStatus({ status: "ready", data: res.data });
    } else if (res.unavailable) {
      setRuntimeStatus({
        status: "unavailable",
        reason: res.reason,
        dependency: res.dependency,
      });
    } else {
      setRuntimeStatus({
        status: "error",
        code: res.error.code,
        message: res.error.message,
        retryable: res.error.retryable,
      });
    }
  }, [shell.runtime]);

  const refreshConnections = useCallback(async () => {
    if (shell.runtime !== "desktop") {
      return;
    }
    const res = await desktopClient.listConnections();
    if (res.ok) {
      if (res.data.length === 0) {
        setConnectionsResource({
          status: "empty",
          message: "尚未添加连接，可点击「新建连接」或「导入 ~/.ssh/config」创建。",
        });
      } else {
        setConnectionsResource({ status: "ready", data: res.data });
      }
    } else if (res.unavailable) {
      setConnectionsResource({
        status: "unavailable",
        reason: res.reason,
        dependency: res.dependency,
      });
    } else {
      setConnectionsResource({
        status: "error",
        code: res.error.code,
        message: res.error.message,
        retryable: res.error.retryable,
      });
    }
  }, [shell.runtime]);

  const refreshApprovals = useCallback(async () => {
    if (shell.runtime !== "desktop") {
      return;
    }
    const [pendingRes, resolvedRes] = await Promise.all([
      desktopClient.listPendingApprovals(),
      desktopClient.listResolvedApprovals(),
    ]);
    if (pendingRes.ok) {
      setPendingApprovalsResource({ status: "ready", data: pendingRes.data });
    } else if (pendingRes.unavailable) {
      setPendingApprovalsResource({
        status: "unavailable",
        reason: pendingRes.reason,
        dependency: pendingRes.dependency,
      });
    } else {
      setPendingApprovalsResource({
        status: "error",
        code: pendingRes.error.code,
        message: pendingRes.error.message,
        retryable: pendingRes.error.retryable,
      });
    }
    if (resolvedRes.ok) {
      setResolvedApprovals(resolvedRes.data);
    }
  }, [shell.runtime]);

  const refreshMcp = useCallback(async () => {
    if (shell.runtime !== "desktop") {
      return;
    }
    const res = await desktopClient.listMcpGrants({});
    if (res.ok) {
      setMcpResource({ status: "ready", data: res.data });
    } else if (res.unavailable) {
      setMcpResource({
        status: "unavailable",
        reason: res.reason,
        dependency: res.dependency,
      });
    } else {
      setMcpResource({
        status: "error",
        code: res.error.code,
        message: res.error.message,
        retryable: res.error.retryable,
      });
    }
  }, [shell.runtime]);

  const runAuditSearch = useCallback(
    async (input: AuditSearchInput, append = false) => {
      if (shell.runtime !== "desktop") {
        return;
      }
      const reqSeq = auditSearchGuardRef.current.next();
      if (append) {
        setAuditLoadingMore(true);
      } else {
        setAuditLoadingMore(false);
        setAuditResource({ status: "loading" });
      }
      const res = await desktopClient.searchAudit(input);
      maybeTriggerAuditBlock(res);

      if (!auditSearchGuardRef.current.isLatest(reqSeq)) {
        // 快速切换筛选或并发刷新时晚返回的旧审计请求：直接丢弃，绝不覆写新筛选结果
        return;
      }

      if (append) {
        setAuditLoadingMore(false);
      }

      if (res.ok) {
        setAuditNextCursor(res.data.nextCursor);
        if (append) {
          setAuditResource((prev) => {
            const existing = prev.status === "ready" ? prev.data : [];
            const seen = new Set(existing.map((r) => r.seq));
            const merged = [
              ...existing,
              ...res.data.records.filter((r) => !seen.has(r.seq)),
            ];
            return { status: "ready", data: merged };
          });
        } else if (res.data.records.length === 0) {
          setAuditResource({
            status: "empty",
            message: "当前条件下尚无审计记录。",
          });
        } else {
          setAuditResource({ status: "ready", data: res.data.records });
        }
      } else if (res.unavailable) {
        if (!append) {
          setAuditResource({
            status: "unavailable",
            reason: res.reason,
            dependency: res.dependency,
          });
        }
      } else if (!append) {
        setAuditResource({
          status: "error",
          code: res.error.code,
          message: res.error.message,
          retryable: res.error.retryable,
        });
      }
    },
    [shell.runtime, maybeTriggerAuditBlock],
  );

  const runVerifyAuditChain = useCallback(async () => {
    if (shell.runtime !== "desktop") {
      return;
    }
    setAuditChainResource({ status: "loading" });
    const res = await desktopClient.verifyAuditChain();
    if (res.ok) {
      setAuditChainResource({ status: "ready", data: res.data });
    } else if (res.unavailable) {
      setAuditChainResource({
        status: "unavailable",
        reason: res.reason,
        dependency: res.dependency,
      });
    } else {
      setAuditChainResource({
        status: "error",
        code: res.error.code,
        message: res.error.message,
        retryable: res.error.retryable,
      });
    }
  }, [shell.runtime]);

  // ------------------------------------------------------------------ 数据库目标切换与防串数据调用（B2/B3）
  const loadSchemaForCurrentTarget = useCallback(
    async (targetRef: string) => {
      if (shell.runtime !== "desktop") {
        return;
      }
      const token = revisionGuardRef.current.beginRequest("schema");
      if (!token) {
        return;
      }
      setSchemaResource({ status: "loading" });
      trackRequestStart();
      try {
        const res = await desktopClient.invokeCapability({
          capabilityId: "db.schema",
          targetId: targetRef,
          params: {},
          timeoutMs: 15_000,
        });
        maybeTriggerAuditBlock(res);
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
        trackRequestEnd();
      }
    },
    [shell.runtime, trackRequestStart, trackRequestEnd, maybeTriggerAuditBlock],
  );

  const selectDatabaseTarget = useCallback(
    (nextTargetRef: string) => {
      const nextRev = revisionGuardRef.current.switchTarget(nextTargetRef);
      setWorkspace((prev) => ({
        ...prev,
        targetRef: nextTargetRef,
        revision: nextRev,
        activeRequest: null,
      }));
      // 切换目标后立刻清空前一个目标的查询结果、执行计划与错误，绝不串数据（B2）
      setQueryState(IDLE_QUERY_STATE);
      setExplainState(IDLE_EXPLAIN_STATE);
      setSchemaResource({ status: "idle" });
      void loadSchemaForCurrentTarget(nextTargetRef);
    },
    [loadSchemaForCurrentTarget],
  );

  const runDatabaseSql = useCallback(
    async (overrideSql?: string) => {
      const targetRef = workspace.targetRef;
      const sqlToRun = (overrideSql ?? sqlDraft).trim();
      if (shell.runtime !== "desktop" || !targetRef || !sqlToRun) {
        return;
      }
      const token = revisionGuardRef.current.beginRequest("query");
      if (!token) {
        // 防重复点击或 Cmd+Enter 重复提交（B3）
        return;
      }
      setWorkspace((prev) => ({ ...prev, activeRequest: token.requestId }));
      setQueryState({ phase: "running", response: null, error: null });
      setShell((prev) => ({
        ...prev,
        subview: { ...prev.subview, databaseResultTab: "rows" },
      }));
      trackRequestStart();
      try {
        const res = await desktopClient.invokeCapability({
          capabilityId: "db.query",
          targetId: targetRef,
          params: { sql: sqlToRun },
          timeoutMs: 30_000,
        });
        maybeTriggerAuditBlock(res);
        // 刷新审批队列（若刚才进入过审批并已终结）
        void refreshApprovals();

        if (!revisionGuardRef.current.finishRequest(token)) {
          // 目标已切换或 revision 已过期：丢弃迟到响应（B2）
          return;
        }
        setWorkspace((prev) =>
          prev.activeRequest === token.requestId
            ? { ...prev, activeRequest: null }
            : prev,
        );

        if (res.ok) {
          setQueryState({
            phase: "ready",
            response: res.data,
            error: null,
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
        } else if (res.error.auditBlocked) {
          setQueryState({
            phase: "audit_blocked",
            response: null,
            error: res.error,
          });
        } else {
          setQueryState({
            phase: "error",
            response: null,
            error: res.error,
          });
        }
      } finally {
        trackRequestEnd();
      }
    },
    [
      shell.runtime,
      workspace.targetRef,
      sqlDraft,
      trackRequestStart,
      trackRequestEnd,
      maybeTriggerAuditBlock,
      refreshApprovals,
    ],
  );

  const explainDatabaseSql = useCallback(
    async (overrideSql?: string) => {
      const targetRef = workspace.targetRef;
      const sqlToRun = (overrideSql ?? sqlDraft).trim();
      if (shell.runtime !== "desktop" || !targetRef || !sqlToRun) {
        return;
      }
      const token = revisionGuardRef.current.beginRequest("explain");
      if (!token) {
        return;
      }
      setWorkspace((prev) => ({ ...prev, activeRequest: token.requestId }));
      setExplainState({ phase: "running", response: null, error: null });
      setShell((prev) => ({
        ...prev,
        subview: { ...prev.subview, databaseResultTab: "plan" },
      }));
      trackRequestStart();
      try {
        const res = await desktopClient.invokeCapability({
          capabilityId: "db.explain",
          targetId: targetRef,
          params: { sql: sqlToRun },
          timeoutMs: 5_000,
        });
        maybeTriggerAuditBlock(res);
        if (!revisionGuardRef.current.finishRequest(token)) {
          return;
        }
        setWorkspace((prev) =>
          prev.activeRequest === token.requestId
            ? { ...prev, activeRequest: null }
            : prev,
        );
        if (res.ok) {
          setExplainState({
            phase: "ready",
            response: res.data,
            error: null,
          });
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
        trackRequestEnd();
      }
    },
    [
      shell.runtime,
      workspace.targetRef,
      sqlDraft,
      trackRequestStart,
      trackRequestEnd,
      maybeTriggerAuditBlock,
    ],
  );

  runSqlActionRef.current = () => {
    void runDatabaseSql();
  };

  // ------------------------------------------------------------------ 生命周期与事件订阅
  useEffect(() => {
    applyPreferencesToDocument(preferences, resolvedTheme);
  }, [preferences, resolvedTheme]);

  useEffect(() => {
    if (
      typeof window === "undefined" ||
      typeof window.matchMedia !== "function"
    ) {
      return;
    }
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const handleChange = (event: MediaQueryListEvent) => {
      setSystemPrefersDark(event.matches);
    };
    media.addEventListener("change", handleChange);
    return () => media.removeEventListener("change", handleChange);
  }, []);

  useEffect(() => {
    if (typeof window === "undefined") {
      return;
    }
    const handleResize = () => {
      setWindowWidth(window.innerWidth);
    };
    window.addEventListener("resize", handleResize);
    return () => window.removeEventListener("resize", handleResize);
  }, []);

  // 启动独立读取版本、后端状态、连接、审批与 MCP 授权，并订阅轻量审批推送
  useEffect(() => {
    if (shell.runtime === "browser") {
      return;
    }
    let cancelled = false;
    void readAppVersion().then((result) => {
      if (!cancelled) {
        setVersionResource(result);
      }
    });
    void refreshRuntimeStatus();
    void refreshConnections();
    void refreshApprovals();
    void refreshMcp();
    void runAuditSearch({ limit: 30 }, false);

    let unlisten: (() => void) | null = null;
    void desktopClient
      .subscribeApprovalChanged(() => {
        if (!cancelled) {
          // 仅刷新待办角标与队列，绝不抢占当前输入焦点（frontend-shell.md §3）
          void refreshApprovals();
        }
      })
      .then((fn) => {
        if (cancelled) {
          fn();
        } else {
          unlisten = fn;
        }
      });

    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, [
    shell.runtime,
    refreshRuntimeStatus,
    refreshConnections,
    refreshApprovals,
    refreshMcp,
    runAuditSearch,
  ]);

  // 当任意待审批项临近自然过期时，安排单次定时器自动刷新队列，防止角标残留并解除 T014 更新重启阻断
  useEffect(() => {
    if (
      shell.runtime !== "desktop" ||
      pendingApprovalsResource.status !== "ready" ||
      pendingApprovalsResource.data.items.length === 0
    ) {
      return;
    }
    const minRemainingMs = pendingApprovalsResource.data.items.reduce(
      (min, item) => Math.min(min, item.remainingMs),
      Number.POSITIVE_INFINITY,
    );
    const delayMs = Number.isFinite(minRemainingMs)
      ? Math.max(500, minRemainingMs + 250)
      : 5000;
    const timer = window.setTimeout(() => {
      void refreshApprovals();
    }, delayMs);
    return () => window.clearTimeout(timer);
  }, [shell.runtime, pendingApprovalsResource, refreshApprovals]);

  // 同步白名单路由哈希（严禁写入任何连接详情、原文或凭据）
  useEffect(() => {
    if (typeof window === "undefined") {
      return;
    }
    const nextHash = formatSafeRouteHash(
      shell.page,
      shell.page === "settings" ? shell.subview.settings : undefined,
    );
    try {
      if (window.location.hash !== nextHash) {
        window.history.replaceState(null, "", nextHash);
      }
    } catch {
      // 忽略受限历史 API 环境
    }
  }, [shell.page, shell.subview.settings]);

  // ------------------------------------------------------------------ 导航与业务操作回调
  const updatePreferences = useCallback((patch: Partial<PreferencesV1>) => {
    setPreferences((prev) => {
      const next = sanitizePreferences({ ...prev, ...patch });
      const saved = savePreferences(next);
      if (!saved.ok) {
        setPreferencesWarning(saved.warning);
      } else {
        setPreferencesWarning(null);
      }
      return next;
    });
  }, []);

  const resetPreferences = useCallback(() => {
    const next = { ...DEFAULT_PREFERENCES_V1 };
    setPreferences(next);
    const saved = savePreferences(next);
    setPreferencesWarning(saved.ok ? null : saved.warning);
  }, []);

  const handleToggleThemeQuick = useCallback(() => {
    const nextTheme = toggleThemePreference(resolvedTheme);
    updatePreferences({ theme: nextTheme });
  }, [resolvedTheme, updatePreferences]);

  const navigatePage = useCallback(
    (page: PageId) => {
      setShell((prev) => ({
        ...prev,
        page,
        overlay: null,
        aiOpen: page === "ai" ? false : prev.aiOpen,
      }));
      if (shell.runtime === "desktop") {
        if (page === "approvals") {
          void refreshApprovals();
        } else if (page === "mcp") {
          void refreshMcp();
        } else if (page === "connections") {
          void refreshConnections();
        } else if (page === "audit" && auditResource.status === "idle") {
          void runAuditSearch({ limit: 50 }, false);
        }
      }
    },
    [
      shell.runtime,
      refreshApprovals,
      refreshMcp,
      refreshConnections,
      runAuditSearch,
      auditResource.status,
    ],
  );

  const navigateSettings = useCallback((section: SettingsSectionId) => {
    setShell((prev) => ({
      ...prev,
      page: "settings",
      subview: { ...prev.subview, settings: section },
      overlay: null,
    }));
  }, []);

  const setOverlay = useCallback((overlay: OverlayState) => {
    setShell((prev) => ({
      ...prev,
      overlay,
    }));
  }, []);

  const openAiSide = useCallback(() => {
    if (shell.page === "ai") {
      return;
    }
    if (typeof document !== "undefined") {
      aiReturnFocusRef.current =
        document.activeElement instanceof HTMLElement
          ? document.activeElement
          : aiToggleBtnRef.current;
    }
    setShell((prev) => ({ ...prev, aiOpen: true }));
  }, [shell.page]);

  const closeAiSide = useCallback(() => {
    setShell((prev) => ({ ...prev, aiOpen: false }));
    const restoreTarget = aiReturnFocusRef.current ?? aiToggleBtnRef.current;
    if (typeof window !== "undefined") {
      window.requestAnimationFrame(() => {
        if (restoreTarget && restoreTarget.isConnected) {
          restoreTarget.focus();
        } else {
          aiToggleBtnRef.current?.focus();
        }
      });
    }
  }, []);

  const toggleAiSide = useCallback(() => {
    if (shell.page === "ai") {
      return;
    }
    if (shell.aiOpen) {
      closeAiSide();
    } else {
      openAiSide();
    }
  }, [shell.page, shell.aiOpen, closeAiSide, openAiSide]);

  const openNewConnection = useCallback(
    (initialKind?: ConnectionKind) => {
      const inferredKind =
        initialKind ?? (shell.page === "server" ? "ssh" : "sqlite");
      setOverlay({ kind: "new-connection", initialKind: inferredKind });
    },
    [shell.page, setOverlay],
  );

  const jumpToAuditByInvocationId = useCallback(
    (invocationId: string) => {
      setHighlightInvocationId(invocationId);
      setShell((prev) => ({
        ...prev,
        page: "audit",
        overlay: null,
      }));
      if (shell.runtime === "desktop") {
        void runAuditSearch({ limit: 100 }, false);
      }
    },
    [shell.runtime, runAuditSearch],
  );

  const openConnectionInWorkspace = useCallback(
    (conn: ConnectionDetail) => {
      if (
        conn.kind === "sqlite" ||
        conn.kind === "mysql" ||
        conn.kind === "postgresql"
      ) {
        setShell((prev) => ({
          ...prev,
          page: "database",
          subview: { ...prev.subview, databaseMode: "sql" },
          overlay: null,
        }));
        selectDatabaseTarget(conn.ref);
      } else {
        navigatePage("connections");
      }
    },
    [selectDatabaseTarget, navigatePage],
  );

  // 连接 CRUD 包装（完成后刷新列表并在删除当前目标时重置工作区 revision）
  const handleCreateConnection = useCallback(
    async (payload: CreateConnectionPayload) => {
      const res = await desktopClient.createConnection(payload);
      if (res.ok) {
        await refreshConnections();
      }
      return res;
    },
    [refreshConnections],
  );

  const invalidateActiveDatabaseTarget = useCallback(
    (targetRef: string) => {
      const nextRev = revisionGuardRef.current.bumpRevision();
      setWorkspace((prev) =>
        prev.targetRef === targetRef
          ? { ...prev, revision: nextRev, activeRequest: null }
          : prev,
      );
      setQueryState(IDLE_QUERY_STATE);
      setExplainState(IDLE_EXPLAIN_STATE);
      setSchemaResource({ status: "idle" });
      void loadSchemaForCurrentTarget(targetRef);
    },
    [loadSchemaForCurrentTarget],
  );

  const handleUpdateConnection = useCallback(
    async (payload: UpdateConnectionPayload) => {
      const res = await desktopClient.updateConnection(payload);
      if (res.ok) {
        if (workspace.targetRef === payload.connectionId) {
          // 目标连接元数据变更：递增 revision、清空旧查询结果并重载表结构（B2）
          invalidateActiveDatabaseTarget(payload.connectionId);
        }
        await refreshConnections();
      }
      return res;
    },
    [workspace.targetRef, invalidateActiveDatabaseTarget, refreshConnections],
  );

  const handleDeleteConnection = useCallback(
    async (connectionId: string) => {
      const res = await desktopClient.deleteConnection(connectionId);
      if (res.ok) {
        if (workspace.targetRef === connectionId) {
          const rev = revisionGuardRef.current.switchTarget(null);
          setWorkspace((prev) => ({
            ...prev,
            targetRef: null,
            revision: rev,
            activeRequest: null,
          }));
          setSchemaResource({ status: "idle" });
          setQueryState(IDLE_QUERY_STATE);
          setExplainState(IDLE_EXPLAIN_STATE);
        }
        await Promise.all([refreshConnections(), refreshMcp()]);
      }
      return res;
    },
    [workspace.targetRef, refreshConnections, refreshMcp],
  );

  const handleSetSecret = useCallback(
    async (connectionId: string, kind: SecretKind, secret: string) => {
      const res = await desktopClient.setConnectionSecret({
        connectionId,
        kind,
        secret,
      });
      if (res.ok) {
        await refreshConnections();
      }
      return res;
    },
    [refreshConnections],
  );

  const handleDeleteSecret = useCallback(
    async (connectionId: string, kind: SecretKind) => {
      const res = await desktopClient.deleteConnectionSecret({
        connectionId,
        kind,
      });
      if (res.ok) {
        await refreshConnections();
      }
      return res;
    },
    [refreshConnections],
  );

  const handlePreviewEnvChanges = useCallback(
    (updates: Array<{ connectionId: string; target: BackendEnvironment }>) => {
      return desktopClient.previewEnvironmentChanges(updates);
    },
    [],
  );

  const handleApplyEnvChanges = useCallback(
    async (
      updates: Array<{ connectionId: string; target: BackendEnvironment }>,
    ) => {
      const res = await desktopClient.batchSetConnectionEnvironment(updates);
      maybeTriggerAuditBlock(res);
      if (res.ok) {
        const activeRef = workspace.targetRef;
        const activeTargetChanged =
          activeRef !== null &&
          res.data.items.some(
            (item) => item.changed && item.connection_ref.id === activeRef,
          );
        if (activeRef && activeTargetChanged) {
          // 当前工作区连接环境标签发生变更：递增 revision 并清空旧环境结果与缓存（B2）
          invalidateActiveDatabaseTarget(activeRef);
        }
        await refreshConnections();
      }
      return res;
    },
    [
      workspace.targetRef,
      invalidateActiveDatabaseTarget,
      refreshConnections,
      maybeTriggerAuditBlock,
    ],
  );

  const handleImportSsh = useCallback(
    async (entries: SshConfigEntry[]) => {
      const res = await desktopClient.importSshEntries(entries);
      if (res.ok) {
        await refreshConnections();
      }
      return res;
    },
    [refreshConnections],
  );

  const handleResolveApproval = useCallback(
    async (input: {
      invocationId: string;
      decision: ApprovalDecisionAction;
      paramsHash?: string;
      confirmedConnectionName?: string;
      reason?: string;
    }) => {
      const res = await desktopClient.resolveApproval(input);
      await refreshApprovals();
      return res;
    },
    [refreshApprovals],
  );

  const handleGrantMcp = useCallback(
    async (input: {
      client: string;
      connectionId?: string | null;
      expiresInMinutes?: number | null;
      note?: string | null;
    }) => {
      const res = await desktopClient.grantMcpReadOnly(input);
      if (res.ok) {
        await refreshMcp();
      }
      return res;
    },
    [refreshMcp],
  );

  const handleRevokeMcpGrant = useCallback(
    async (grantId: string) => {
      const res = await desktopClient.revokeMcpGrant(grantId);
      if (res.ok) {
        await refreshMcp();
      }
      return res;
    },
    [refreshMcp],
  );

  const canExecuteSqlNow =
    shell.runtime === "desktop" &&
    shell.page === "database" &&
    shell.subview.databaseMode === "sql" &&
    selectedDbConnection !== null &&
    selectedDbConnection.permission !== "unknown" &&
    sqlDraft.trim().length > 0 &&
    workspace.activeRequest === null;

  // 全局键盘快捷键与护栏
  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      const command = resolveKeyboardCommand(
        {
          key: event.key,
          metaKey: event.metaKey,
          ctrlKey: event.ctrlKey,
          shiftKey: event.shiftKey,
          altKey: event.altKey,
          repeat: event.repeat,
          isComposing: event.isComposing,
          keyCode: event.keyCode,
        },
        {
          overlayKind: shell.overlay?.kind ?? null,
          aiSideActive,
          isTerminalFocused: isTerminalFocusedRef.current,
          isSqlEditorFocused: isSqlFocusedRef.current,
          canExecuteSql: canExecuteSqlNow,
        },
      );

      if (!command) {
        return;
      }

      event.preventDefault();
      switch (command.type) {
        case "close-overlay":
          setOverlay(null);
          break;
        case "close-ai-side":
          closeAiSide();
          break;
        case "open-quick-access":
          setOverlay({ kind: "quick-access" });
          break;
        case "open-new-connection":
          openNewConnection();
          break;
        case "open-settings":
          navigatePage("settings");
          break;
        case "toggle-theme":
          handleToggleThemeQuick();
          break;
        case "run-sql":
          runSqlActionRef.current?.();
          break;
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [
    shell.overlay,
    aiSideActive,
    canExecuteSqlNow,
    setOverlay,
    closeAiSide,
    openNewConnection,
    navigatePage,
    handleToggleThemeQuick,
  ]);

  const handleExecuteQuickAccess = useCallback(
    (action: QuickAccessAction) => {
      setOverlay(null);
      switch (action.type) {
        case "navigate-page":
          navigatePage(action.page);
          break;
        case "navigate-settings":
          navigateSettings(action.section);
          break;
        case "open-new-connection":
          openNewConnection();
          break;
        case "select-connection": {
          const conn = connections.find((c) => c.ref === action.connectionRef);
          if (conn) {
            openConnectionInWorkspace(conn);
          } else {
            navigatePage("connections");
          }
          break;
        }
        case "toggle-theme":
          handleToggleThemeQuick();
          break;
        case "toggle-ai-side":
          toggleAiSide();
          break;
        case "toggle-rail":
          updatePreferences({ railExpanded: !preferences.railExpanded });
          break;
        case "open-notifications":
          setOverlay({ kind: "notifications" });
          break;
      }
    },
    [
      setOverlay,
      navigatePage,
      navigateSettings,
      openNewConnection,
      connections,
      openConnectionInWorkspace,
      handleToggleThemeQuick,
      toggleAiSide,
      updatePreferences,
      preferences.railExpanded,
    ],
  );

  const hasUpdaterNotification =
    updater.state.kind === "available" ||
    updater.state.kind === "downloading" ||
    updater.state.kind === "ready-to-restart" ||
    updater.state.kind === "error";

  const hasNotificationDot =
    hasUpdaterNotification ||
    preferencesWarning !== null ||
    auditBlockedBanner !== null ||
    pendingApprovalCount > 0;

  const aiContextLabel = useMemo(() => {
    if (shell.page === "database") {
      return selectedDbConnection
        ? `数据库 · ${selectedDbConnection.name}`
        : shell.subview.databaseMode === "redis"
          ? "Redis（未选目标）"
          : "数据库（未选目标）";
    }
    if (shell.page === "server") {
      return "服务器（未连接主机）";
    }
    return getPageLabel(shell.page);
  }, [shell.page, shell.subview.databaseMode, selectedDbConnection]);

  const shellStyle = {
    "--shell-rail-w": `${layout.railWidth}px`,
    "--shell-pane-w": `${layout.paneWidth}px`,
    "--shell-ai-w": layout.aiWidthCss,
  } as CSSProperties;

  return (
    <div
      className={[
        "ok-app",
        layout.railCollapsed ? "ok-app--rail-collapsed" : "",
        layout.aiMode === "docked" ? "ok-app--ai-docked" : "",
        layout.aiMode === "overlay" ? "ok-app--ai-overlay" : "",
        `ok-app--tier-${layout.tier}`,
      ]
        .filter(Boolean)
        .join(" ")}
      style={shellStyle}
      data-runtime={shell.runtime}
      data-ai-mode={layout.aiMode}
      data-width-tier={layout.tier}
    >
      <NavRail
        currentPage={shell.page}
        layout={layout}
        railExpandedPref={preferences.railExpanded}
        pendingApprovalCount={pendingApprovalCount}
        onSelectPage={navigatePage}
        onOpenAbout={() => navigateSettings("about")}
        onToggleRailPref={() =>
          updatePreferences({ railExpanded: !preferences.railExpanded })
        }
      />

      <div className="ok-main">
        <TopBar
          currentPage={shell.page}
          settingsSection={shell.subview.settings}
          runtime={shell.runtime}
          resolvedTheme={resolvedTheme}
          aiSideActive={aiSideActive}
          hasNotificationDot={hasNotificationDot}
          isMac={isMac}
          quickAccessBtnRef={quickAccessBtnRef}
          aiToggleBtnRef={aiToggleBtnRef}
          onOpenQuickAccess={() => setOverlay({ kind: "quick-access" })}
          onToggleTheme={handleToggleThemeQuick}
          onOpenNotifications={() => setOverlay({ kind: "notifications" })}
          onToggleAiSide={toggleAiSide}
        />

        {(auditBlockedBanner ||
          hasUpdaterNotification ||
          preferencesWarning) && (
          <div className="ok-top-alerts" aria-label="全局状态与安全告警区">
            {auditBlockedBanner && (
              <div className="ok-audit-block-banner" role="alert">
                <div className="ok-row ok-min-w-0">
                  <Icon
                    name="TriangleAlert"
                    size={16}
                    className="ok-error-text"
                  />
                  <strong>{auditBlockedBanner}</strong>
                </div>
                <div className="ok-tools">
                  <button
                    type="button"
                    className="ok-btn ok-btn--secondary ok-btn--sm"
                    onClick={() => navigatePage("audit")}
                  >
                    前往审计核对
                  </button>
                  <button
                    type="button"
                    className="ok-btn ok-btn--ghost ok-btn--sm"
                    onClick={() => setAuditBlockedBanner(null)}
                  >
                    已核对并关闭
                  </button>
                </div>
              </div>
            )}
            <UpdateBanner updater={updater} />
            {preferencesWarning && (
              <div className="ok-pref-banner" role="status">
                <div className="ok-row ok-min-w-0">
                  <Icon
                    name="TriangleAlert"
                    size={15}
                    className="ok-amber-text"
                  />
                  <span>{preferencesWarning}</span>
                </div>
                <button
                  type="button"
                  className="ok-btn ok-btn--ghost ok-btn--sm"
                  onClick={() => setPreferencesWarning(null)}
                >
                  关闭
                </button>
              </div>
            )}
          </div>
        )}

        <main className="ok-body" aria-label="主工作区">
          <div className="ok-stage">
            {shell.page === "workbench" && (
              <WorkbenchPage
                runtime={shell.runtime}
                versionResource={versionResource}
                connectionsResource={connectionsResource}
                recentAuditResource={auditResource}
                pendingApprovalsResource={pendingApprovalsResource}
                onNavigatePage={navigatePage}
                onNavigateSettings={navigateSettings}
                onOpenNewConnection={() => openNewConnection()}
                onOpenConnectionTarget={openConnectionInWorkspace}
                onJumpToAudit={jumpToAuditByInvocationId}
                onRefreshWorkbench={() => {
                  void refreshConnections();
                  void refreshApprovals();
                  void runAuditSearch({ limit: 30 }, false);
                }}
              />
            )}

            {shell.page === "connections" && (
              <ConnectionsPage
                runtime={shell.runtime}
                connectionsResource={connectionsResource}
                onRefresh={() => void refreshConnections()}
                onOpenNewConnection={openNewConnection}
                onOpenSshImport={() => setOverlay({ kind: "ssh-import" })}
                onOpenSecuritySettings={() => navigateSettings("security")}
                onOpenInDatabase={openConnectionInWorkspace}
                onUpdateConnection={handleUpdateConnection}
                onDeleteConnection={handleDeleteConnection}
                onSetSecret={handleSetSecret}
                onDeleteSecret={handleDeleteSecret}
                onPreviewEnvChanges={handlePreviewEnvChanges}
                onApplyEnvChanges={handleApplyEnvChanges}
              />
            )}

            {shell.page === "database" && (
              <DatabasePage
                runtime={shell.runtime}
                mode={shell.subview.databaseMode}
                sqlTab={shell.subview.databaseTab}
                resultTab={shell.subview.databaseResultTab}
                workspace={workspace}
                sqlDraft={sqlDraft}
                connectionsResource={connectionsResource}
                selectedConnection={selectedDbConnection}
                schemaResource={schemaResource}
                queryState={queryState}
                explainState={explainState}
                pendingApprovalsResource={pendingApprovalsResource}
                onModeChange={(databaseMode: DatabaseMode) =>
                  setShell((prev) => ({
                    ...prev,
                    subview: { ...prev.subview, databaseMode },
                  }))
                }
                onSqlTabChange={(databaseTab: DatabaseSqlTab) =>
                  setShell((prev) => ({
                    ...prev,
                    subview: { ...prev.subview, databaseTab },
                  }))
                }
                onResultTabChange={(databaseResultTab: DatabaseResultTab) =>
                  setShell((prev) => ({
                    ...prev,
                    subview: { ...prev.subview, databaseResultTab },
                  }))
                }
                onSqlDraftChange={handleSqlDraftChange}
                onSqlFocusChange={(focused) => {
                  isSqlFocusedRef.current = focused;
                }}
                onSelectConnection={selectDatabaseTarget}
                onRefreshSchema={() => {
                  if (workspace.targetRef) {
                    void loadSchemaForCurrentTarget(workspace.targetRef);
                  }
                }}
                onRunSql={(sql) => void runDatabaseSql(sql)}
                onExplainSql={(sql) => void explainDatabaseSql(sql)}
                onOpenNewConnection={() => openNewConnection("sqlite")}
                onOpenAiSide={openAiSide}
                onJumpToAudit={jumpToAuditByInvocationId}
                onOpenApprovals={() => navigatePage("approvals")}
              />
            )}

            {shell.page === "server" && (
              <ServerPage
                activeTab={shell.subview.serverTab}
                onTabChange={(serverTab: ServerTab) =>
                  setShell((prev) => ({
                    ...prev,
                    subview: { ...prev.subview, serverTab },
                  }))
                }
                onTerminalFocusChange={(focused) => {
                  isTerminalFocusedRef.current = focused;
                }}
                onOpenNewConnection={() => openNewConnection("ssh")}
                onOpenPortForwardModal={() =>
                  setOverlay({ kind: "port-forward" })
                }
                onOpenAiSide={openAiSide}
              />
            )}

            {shell.page === "ai" && (
              <AiPage
                contextLabel={aiContextLabel}
                draft={aiDraft}
                onDraftChange={setAiDraft}
                onClearDraft={() => setAiDraft("")}
                onOpenModelSettings={() => navigateSettings("ai")}
              />
            )}

            {shell.page === "approvals" && (
              <ApprovalsPage
                runtime={shell.runtime}
                activeTab={shell.subview.approvalTab}
                pendingResource={pendingApprovalsResource}
                resolvedRecords={resolvedApprovals}
                onTabChange={(approvalTab: ApprovalTab) =>
                  setShell((prev) => ({
                    ...prev,
                    subview: { ...prev.subview, approvalTab },
                  }))
                }
                onRefresh={() => void refreshApprovals()}
                onLoadDetail={(id) => desktopClient.getApprovalDetail(id)}
                onResolveApproval={handleResolveApproval}
                onOpenSecuritySettings={() => navigateSettings("security")}
                onJumpToAudit={jumpToAuditByInvocationId}
              />
            )}

            {shell.page === "audit" && (
              <AuditPage
                runtime={shell.runtime}
                auditResource={auditResource}
                nextCursor={auditNextCursor}
                loadingMore={auditLoadingMore}
                chainResource={auditChainResource}
                auditBlockedBanner={auditBlockedBanner}
                highlightInvocationId={highlightInvocationId}
                connections={connections}
                onSearch={(input) => void runAuditSearch(input, false)}
                onLoadMore={(input) => void runAuditSearch(input, true)}
                onVerifyChain={() => void runVerifyAuditChain()}
                onClearHighlight={() => setHighlightInvocationId(null)}
              />
            )}

            {shell.page === "mcp" && (
              <McpPage
                runtime={shell.runtime}
                activeTab={shell.subview.mcpTab}
                mcpResource={mcpResource}
                connections={connections}
                onTabChange={(mcpTab: McpTab) =>
                  setShell((prev) => ({
                    ...prev,
                    subview: { ...prev.subview, mcpTab },
                  }))
                }
                onRefresh={() => void refreshMcp()}
                onOpenGrantModal={() => setOverlay({ kind: "mcp-grant" })}
                onRevokeGrant={handleRevokeMcpGrant}
              />
            )}

            {shell.page === "settings" && (
              <SettingsPage
                section={shell.subview.settings}
                preferences={preferences}
                resolvedTheme={resolvedTheme}
                systemPrefersDark={systemPrefersDark}
                preferencesWarning={preferencesWarning}
                runtime={shell.runtime}
                versionResource={versionResource}
                updater={updater}
                isMac={isMac}
                onSelectSection={(settings: SettingsSectionId) =>
                  setShell((prev) => ({
                    ...prev,
                    subview: { ...prev.subview, settings },
                  }))
                }
                onUpdatePreferences={updatePreferences}
                onResetPreferences={resetPreferences}
                onDismissPreferencesWarning={() => setPreferencesWarning(null)}
                onNavigatePage={navigatePage}
                onOpenModelConfig={() => setOverlay({ kind: "model-config" })}
                onOpenIconLicense={() => setOverlay({ kind: "icon-license" })}
              />
            )}
          </div>

          <AiSidePanel
            mode={layout.aiMode}
            currentPage={shell.page}
            contextLabel={aiContextLabel}
            draft={aiDraft}
            showStatusBar={preferences.showStatus}
            onDraftChange={setAiDraft}
            onClose={closeAiSide}
            onExpandFullPage={() => navigatePage("ai")}
            onOpenModelSettings={() => navigateSettings("ai")}
          />
        </main>

        <StatusBar
          visible={preferences.showStatus}
          runtime={shell.runtime}
          versionResource={versionResource}
          runtimeStatus={runtimeStatus}
          pendingApprovalCount={pendingApprovalCount}
          activeRequestCount={activeRequestCount}
          auditBlocked={auditBlockedBanner !== null}
          onOpenAbout={() => navigateSettings("about")}
          onOpenApprovals={() => navigatePage("approvals")}
        />
      </div>

      {shell.overlay?.kind === "quick-access" && (
        <QuickAccessModal
          resolvedTheme={resolvedTheme}
          aiOpen={aiSideActive}
          railExpanded={preferences.railExpanded}
          isMac={isMac}
          connections={shell.runtime === "desktop" ? connections : undefined}
          onClose={() => setOverlay(null)}
          onExecute={handleExecuteQuickAccess}
        />
      )}

      {shell.overlay?.kind === "new-connection" && (
        <NewConnectionModal
          runtime={shell.runtime}
          initialKind={shell.overlay.initialKind}
          onCreateConnection={handleCreateConnection}
          onClose={() => setOverlay(null)}
        />
      )}

      {shell.overlay?.kind === "ssh-import" && (
        <SshImportModal
          runtime={shell.runtime}
          onPreview={(path) => desktopClient.previewSshConfigImport({ path })}
          onImport={handleImportSsh}
          onClose={() => setOverlay(null)}
        />
      )}

      {shell.overlay?.kind === "notifications" && (
        <NotificationsDrawer
          runtime={shell.runtime}
          updater={updater}
          preferencesWarning={preferencesWarning}
          auditBlockedBanner={auditBlockedBanner}
          pendingApprovals={pendingApprovalsResource}
          onDismissPreferencesWarning={() => setPreferencesWarning(null)}
          onDismissAuditBanner={() => setAuditBlockedBanner(null)}
          onOpenAbout={() => navigateSettings("about")}
          onOpenApprovals={() => navigatePage("approvals")}
          onClose={() => setOverlay(null)}
        />
      )}

      {shell.overlay?.kind === "port-forward" && (
        <PortForwardModal onClose={() => setOverlay(null)} />
      )}

      {shell.overlay?.kind === "model-config" && (
        <ModelConfigModal onClose={() => setOverlay(null)} />
      )}

      {shell.overlay?.kind === "mcp-grant" && (
        <McpGrantModal
          runtime={shell.runtime}
          connections={connections}
          onCreateGrant={handleGrantMcp}
          onClose={() => setOverlay(null)}
        />
      )}

      {shell.overlay?.kind === "icon-license" && (
        <IconLicenseModal onClose={() => setOverlay(null)} />
      )}
    </div>
  );
}
