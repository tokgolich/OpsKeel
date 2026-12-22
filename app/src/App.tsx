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
  desktopClient,
  detectRuntime,
  getRestartBlockingReasons,
  OFFLINE_SERVICE_RESOURCES,
  readAppVersion,
  type ActiveWorkload,
  type AgentRunDetail,
  type AgentRunEventPayload,
  type AgentRunSummary,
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
  type McpOverview,
  type McpTab,
  type ModelProviderView,
  type OverlayState,
  type PageId,
  type PendingApprovalsSnapshot,
  type PtyEventPayload,
  type ResolvedApprovalRecord,
  type Resource,
  type RuntimeStatus,
  type SecretKind,
  type SettingsSectionId,
  type ShellState,
  type SshConfigEntry,
  type StreamEventPayload,
  type TerminalCommandSuggestion,
  type TunnelSessionInfo,
  type UpdateConnectionPayload,
} from "./bridge";
import {
  addNewTab,
  AiPage,
  appendSequencedEvent,
  ApprovalsPage,
  AsciicastPlayerModal,
  AuditPage,
  closeTab,
  collectOrphanedSessionsOnSync,
  collectTabSessions,
  ConnectionsPage,
  createInitialSplitState,
  DatabasePage,
  getFocusedTab,
  IconLicenseModal,
  LegacyImportModal,
  McpGrantModal,
  McpPage,
  ModelConfigModal,
  NewConnectionModal,
  openConnectionTab,
  patchTab,
  PortForwardModal,
  selectTab,
  ServerPage,
  setTabConnection,
  SettingsPage,
  SshImportModal,
  syncTabsWithConnections,
  toggleSplitMode,
  WorkbenchPage,
  type SequencedEvent,
  type SplitWorkspaceState,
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
      ? (OFFLINE_SERVICE_RESOURCES.connections as Resource<ConnectionDetail[]>)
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

  // 全局告警横幅（审计写入失败阻断 + PTY 录像故障冻结）
  const [auditBlockedBanner, setAuditBlockedBanner] = useState<string | null>(
    null,
  );
  const [ptyFrozenBanner, setPtyFrozenBanner] = useState<string | null>(null);

  // 跨连接多标签与左右分屏状态（数据库与服务器各自独立维护）
  const [dbSplitState, setDbSplitState] = useState<SplitWorkspaceState>(() =>
    createInitialSplitState("database"),
  );
  const dbSplitStateRef = useRef(dbSplitState);
  dbSplitStateRef.current = dbSplitState;
  const [serverSplitState, setServerSplitState] = useState<SplitWorkspaceState>(
    () => createInitialSplitState("server"),
  );
  const serverSplitStateRef = useRef(serverSplitState);
  serverSplitStateRef.current = serverSplitState;

  // 实时会话事件流（单调递增序号包装，滑动窗口裁剪后消费游标永不卡死）、活跃隧道与工作负载
  const [ptyEvents, setPtyEvents] = useState<SequencedEvent<PtyEventPayload>[]>(
    [],
  );
  const [streamEvents, setStreamEvents] = useState<
    SequencedEvent<StreamEventPayload>[]
  >([]);
  const ptyEventSeqRef = useRef(0);
  const streamEventSeqRef = useRef(0);
  const [tunnels, setTunnels] = useState<TunnelSessionInfo[]>([]);
  const [activeWorkload, setActiveWorkload] = useState<ActiveWorkload | null>(
    null,
  );
  const activeWorkloadRef = useRef<ActiveWorkload | null>(null);
  activeWorkloadRef.current = activeWorkload;

  // 内置 Agent、BYOK 提供方与跨工作区联动上下文
  const [modelProviders, setModelProviders] = useState<ModelProviderView[]>([]);
  const [editingProvider, setEditingProvider] =
    useState<ModelProviderView | null>(null);
  const [agentRuns, setAgentRuns] = useState<AgentRunSummary[]>([]);
  const [agentDetailsByRun, setAgentDetailsByRun] = useState<
    Record<string, AgentRunDetail>
  >({});
  const [activeAgentRunId, setActiveAgentRunId] = useState<string | null>(null);
  const [agentEventsByRun, setAgentEventsByRun] = useState<
    Record<string, AgentRunEventPayload[]>
  >({});
  const [aiDraft, setAiDraft] = useState<string>("");
  const [capturedExcerpt, setCapturedExcerpt] = useState<{
    text: string;
    source: string;
  } | null>(null);
  const [pendingSuggestion, setPendingSuggestion] =
    useState<TerminalCommandSuggestion | null>(null);
  const [portForwardInitialConnId, setPortForwardInitialConnId] = useState<
    string | undefined
  >(undefined);

  const auditSearchGuardRef = useRef(createLatestRequestGuard());

  // 活跃请求与待审批计数（联合活跃会话工作负载实时驱动 useUpdater.canRestart）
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

  // T014 + T034 更新器防误重启联调：存在未提交 SQL 事务 / 活跃 PTY / 隧道 / 实时流 / 运行中 Agent / 待审批 / 在途请求时阻止静默重启
  const updater = useUpdater({
    autoCheckOnMount: true,
    canRestart: () => {
      const wl = activeWorkloadRef.current;
      return canRestartForUpdate({
        pendingApprovalCount: pendingApprovalCountRef.current,
        activeRequestCount: activeRequestCountRef.current,
        activeDbTransactionCount: wl?.activeDbTransactionCount ?? 0,
        activePtySessionCount: wl?.activePtySessionCount ?? 0,
        activeTunnelCount: wl?.activeTunnelCount ?? 0,
        activeStreamCount: wl?.activeStreamCount ?? 0,
        activeAgentRunCount: wl?.activeAgentRunCount ?? 0,
      });
    },
  });

  const restartBlockingReasons = useMemo(
    () =>
      getRestartBlockingReasons({
        pendingApprovalCount,
        activeRequestCount,
        activeDbTransactionCount: activeWorkload?.activeDbTransactionCount ?? 0,
        activePtySessionCount: activeWorkload?.activePtySessionCount ?? 0,
        activeTunnelCount: activeWorkload?.activeTunnelCount ?? 0,
        activeStreamCount: activeWorkload?.activeStreamCount ?? 0,
        activeAgentRunCount: activeWorkload?.activeAgentRunCount ?? 0,
      }),
    [pendingApprovalCount, activeRequestCount, activeWorkload],
  );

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

  const focusedDbTab = useMemo(
    () => getFocusedTab(dbSplitState),
    [dbSplitState],
  );
  const focusedServerTab = useMemo(
    () => getFocusedTab(serverSplitState),
    [serverSplitState],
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
    if (shell.runtime !== "desktop") return;
    const res = await desktopClient.getRuntimeStatus();
    if (res.ok) {
      setRuntimeStatus({ status: "ready", data: res.data });
      if (res.data.activeWorkload) {
        setActiveWorkload(res.data.activeWorkload);
      }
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

  const refreshActiveWorkload = useCallback(async () => {
    if (shell.runtime !== "desktop") return;
    const res = await desktopClient.getActiveWorkloadStatus();
    if (res.ok) {
      setActiveWorkload(res.data);
    }
  }, [shell.runtime]);

  const closeOrphanedSessions = useCallback(
    (dbSessionIds: readonly string[], ptySessionIds: readonly string[]) => {
      if (
        shell.runtime !== "desktop" ||
        (dbSessionIds.length === 0 && ptySessionIds.length === 0)
      ) {
        return;
      }
      const uniqueDb = Array.from(new Set(dbSessionIds));
      const uniquePty = Array.from(new Set(ptySessionIds));
      void Promise.allSettled([
        ...uniqueDb.map((sid) => desktopClient.closeDbSession(sid)),
        ...uniquePty.map((sid) => desktopClient.closePtySession(sid)),
      ]).then(() => {
        void refreshActiveWorkload();
      });
    },
    [shell.runtime, refreshActiveWorkload],
  );

  // 连接列表变更（改名/改环境/删除/清空）前先关闭被失效标签持有的后端 DbSession / PtySession，避免孤儿会话锁死更新重启
  useEffect(() => {
    if (
      connectionsResource.status !== "ready" &&
      connectionsResource.status !== "empty"
    ) {
      return;
    }
    const dbOrphans = collectOrphanedSessionsOnSync(
      dbSplitStateRef.current,
      connections,
    );
    const serverOrphans = collectOrphanedSessionsOnSync(
      serverSplitStateRef.current,
      connections,
    );
    closeOrphanedSessions(
      [...dbOrphans.dbSessionIds, ...serverOrphans.dbSessionIds],
      [...dbOrphans.ptySessionIds, ...serverOrphans.ptySessionIds],
    );
    setDbSplitState((prev) => syncTabsWithConnections(prev, connections));
    setServerSplitState((prev) => syncTabsWithConnections(prev, connections));
  }, [connectionsResource.status, connections, closeOrphanedSessions]);

  const handleCloseDbTab = useCallback(
    (tabId: string) => {
      const { dbSessionId, ptySessionId } = collectTabSessions(
        dbSplitStateRef.current,
        tabId,
      );
      closeOrphanedSessions(
        dbSessionId ? [dbSessionId] : [],
        ptySessionId ? [ptySessionId] : [],
      );
      setDbSplitState((prev) => closeTab(prev, tabId, "database"));
    },
    [closeOrphanedSessions],
  );

  const handleSetDbTabConnection = useCallback(
    (tabId: string, conn: ConnectionDetail | null) => {
      const tab = dbSplitStateRef.current.tabs.find((t) => t.id === tabId);
      if (tab && tab.connectionId !== (conn?.ref ?? null) && tab.dbSessionId) {
        closeOrphanedSessions([tab.dbSessionId], []);
      }
      setDbSplitState((prev) => setTabConnection(prev, tabId, conn));
    },
    [closeOrphanedSessions],
  );

  const handleCloseServerTab = useCallback(
    (tabId: string) => {
      const { dbSessionId, ptySessionId } = collectTabSessions(
        serverSplitStateRef.current,
        tabId,
      );
      closeOrphanedSessions(
        dbSessionId ? [dbSessionId] : [],
        ptySessionId ? [ptySessionId] : [],
      );
      setServerSplitState((prev) => closeTab(prev, tabId, "server"));
    },
    [closeOrphanedSessions],
  );

  const handleSetServerTabConnection = useCallback(
    (tabId: string, conn: ConnectionDetail | null) => {
      const tab = serverSplitStateRef.current.tabs.find((t) => t.id === tabId);
      if (tab && tab.connectionId !== (conn?.ref ?? null) && tab.ptySessionId) {
        closeOrphanedSessions([], [tab.ptySessionId]);
      }
      setServerSplitState((prev) => setTabConnection(prev, tabId, conn));
    },
    [closeOrphanedSessions],
  );

  const refreshTunnels = useCallback(async () => {
    if (shell.runtime !== "desktop") return;
    const res = await desktopClient.listTunnelSessions();
    if (res.ok) {
      setTunnels(res.data);
    }
  }, [shell.runtime]);

  const refreshModelProviders = useCallback(async () => {
    if (shell.runtime !== "desktop") return;
    const res = await desktopClient.listModelProviders();
    if (res.ok) {
      setModelProviders(res.data);
    }
  }, [shell.runtime]);

  const refreshAgentRuns = useCallback(async () => {
    if (shell.runtime !== "desktop") return;
    const res = await desktopClient.listAgentRuns();
    if (res.ok) {
      setAgentRuns(res.data);
    }
  }, [shell.runtime]);

  const refreshConnections = useCallback(async () => {
    if (shell.runtime !== "desktop") return;
    const res = await desktopClient.listConnections();
    if (res.ok) {
      if (res.data.length === 0) {
        setConnectionsResource({
          status: "empty",
          message:
            "尚未添加连接，可点击「新建连接」、「导入老工具连接」或「导入 ~/.ssh/config」创建。",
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
    if (shell.runtime !== "desktop") return;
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
    if (shell.runtime !== "desktop") return;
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
      if (shell.runtime !== "desktop") return;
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
    if (shell.runtime !== "desktop") return;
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

  // ------------------------------------------------------------------ 生命周期与全量 6 类事件订阅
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
    if (typeof window === "undefined") return;
    const handleResize = () => setWindowWidth(window.innerWidth);
    window.addEventListener("resize", handleResize);
    return () => window.removeEventListener("resize", handleResize);
  }, []);

  useEffect(() => {
    if (shell.runtime === "browser") {
      return;
    }
    let cancelled = false;
    void readAppVersion().then((result) => {
      if (!cancelled) setVersionResource(result);
    });
    void refreshRuntimeStatus();
    void refreshConnections();
    void refreshApprovals();
    void refreshMcp();
    void refreshModelProviders();
    void refreshAgentRuns();
    void refreshTunnels();
    void refreshActiveWorkload();
    void runAuditSearch({ limit: 30 }, false);

    const unlisteners: Array<() => void> = [];
    const register = (promise: Promise<() => void>) => {
      void promise.then((fn) => {
        if (cancelled) {
          fn();
        } else {
          unlisteners.push(fn);
        }
      });
    };

    register(
      desktopClient.subscribeApprovalChanged(() => {
        if (!cancelled) void refreshApprovals();
      }),
    );
    register(
      desktopClient.subscribePtyEvent((payload) => {
        if (cancelled) return;
        const seq = ++ptyEventSeqRef.current;
        setPtyEvents((prev) => appendSequencedEvent(prev, seq, payload, 800));
        if (payload.kind === "recording_frozen") {
          setPtyFrozenBanner(
            payload.reason ??
              `PTY 会话 ${payload.sessionId.slice(0, 8)} 发生录像故障，已强制冻结终端输入。`,
          );
        }
      }),
    );
    register(
      desktopClient.subscribeStreamEvent((payload) => {
        if (cancelled) return;
        const seq = ++streamEventSeqRef.current;
        setStreamEvents((prev) =>
          appendSequencedEvent(prev, seq, payload, 1500),
        );
      }),
    );
    register(
      desktopClient.subscribeSessionAlert((payload) => {
        if (cancelled) return;
        const msg =
          payload.kind === "pty_recording_frozen"
            ? `${payload.connection_name} (${payload.session_id.slice(0, 8)}): ${payload.reason}`
            : `会话审计写入失败 (${payload.session_type}): ${payload.detail}`;
        setPtyFrozenBanner(msg);
        void refreshActiveWorkload();
      }),
    );
    register(
      desktopClient.subscribeAgentEvent((payload) => {
        if (cancelled) return;
        setAgentEventsByRun((prev) => ({
          ...prev,
          [payload.runId]: [...(prev[payload.runId] ?? []), payload],
        }));
        if (payload.event.type === "tool_call_awaiting_approval") {
          void refreshApprovals();
        }
      }),
    );
    register(
      desktopClient.subscribeAgentFinished((finished) => {
        if (cancelled) return;
        setAgentDetailsByRun((prev) => ({
          ...prev,
          [finished.runId]: finished.detail,
        }));
        setAgentRuns((prev) => {
          const exists = prev.some((r) => r.runId === finished.detail.runId);
          if (exists) {
            return prev.map((r) =>
              r.runId === finished.detail.runId ? finished.detail : r,
            );
          }
          return [finished.detail, ...prev];
        });
        void refreshActiveWorkload();
        void refreshApprovals();
      }),
    );

    const workloadTimer = window.setInterval(() => {
      if (!cancelled) {
        void refreshActiveWorkload();
      }
    }, 15_000);

    return () => {
      cancelled = true;
      window.clearInterval(workloadTimer);
      for (const un of unlisteners) {
        un();
      }
    };
  }, [
    shell.runtime,
    refreshRuntimeStatus,
    refreshConnections,
    refreshApprovals,
    refreshMcp,
    refreshModelProviders,
    refreshAgentRuns,
    refreshTunnels,
    refreshActiveWorkload,
    runAuditSearch,
  ]);

  // 待审批自然过期自动刷新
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

  // 同步白名单路由哈希
  useEffect(() => {
    if (typeof window === "undefined") return;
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
      setPreferencesWarning(saved.ok ? null : saved.warning);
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
        if (page === "approvals") void refreshApprovals();
        else if (page === "mcp") void refreshMcp();
        else if (page === "connections") void refreshConnections();
        else if (page === "server") void refreshTunnels();
        else if (page === "ai") {
          void refreshModelProviders();
          void refreshAgentRuns();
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
      refreshTunnels,
      refreshModelProviders,
      refreshAgentRuns,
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
    setShell((prev) => ({ ...prev, overlay }));
  }, []);

  const openAiSide = useCallback(() => {
    if (shell.page === "ai") return;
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
    if (shell.page === "ai") return;
    if (shell.aiOpen) closeAiSide();
    else openAiSide();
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
      setShell((prev) => ({ ...prev, page: "audit", overlay: null }));
      if (shell.runtime === "desktop") {
        void runAuditSearch({ limit: 100 }, false);
      }
    },
    [shell.runtime, runAuditSearch],
  );

  // 打开连接：SQL / Redis 进数据库多标签工作区，SSH 进服务器多标签工作区
  const openConnectionInWorkspace = useCallback((conn: ConnectionDetail) => {
    if (conn.kind === "ssh") {
      setServerSplitState((prev) => openConnectionTab(prev, "server", conn));
      setShell((prev) => ({ ...prev, page: "server", overlay: null }));
    } else {
      setDbSplitState((prev) => openConnectionTab(prev, "database", conn));
      setShell((prev) => ({
        ...prev,
        page: "database",
        subview: {
          ...prev.subview,
          databaseMode: conn.kind === "redis" ? "redis" : "sql",
        },
        overlay: null,
      }));
    }
  }, []);

  // ------------------------------------------------------------------ 内置 Agent 任务控制
  const handleStartAgentRun = useCallback(
    async (input: {
      goal: string;
      providerId?: string;
      defaultTargetId?: string | null;
      unattended: boolean;
    }) => {
      const res = await desktopClient.startAgentRun(input);
      maybeTriggerAuditBlock(res);
      if (!res.ok) {
        throw new Error(res.unavailable ? res.reason : res.error.message);
      }
      const started = res.data;
      const summary: AgentRunSummary = {
        runId: started.runId,
        sessionId: started.sessionId,
        providerId: started.providerId,
        model: started.model,
        goal: input.goal,
        targetId: input.defaultTargetId ?? null,
        unattended: input.unattended,
        status: "running",
        stopReason: null,
        stepsExecuted: 0,
        usage: { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 },
        startedAt: new Date().toISOString(),
        finishedAt: null,
        error: null,
      };
      setAgentRuns((prev) => [
        summary,
        ...prev.filter((r) => r.runId !== started.runId),
      ]);
      setActiveAgentRunId(started.runId);
      setAiDraft("");
      void refreshActiveWorkload();
    },
    [maybeTriggerAuditBlock, refreshActiveWorkload],
  );

  const handleStopAgentRun = useCallback(
    async (runId: string, reason: string) => {
      await desktopClient.stopAgentRun({ runId, takeover: true, reason });
      void refreshAgentRuns();
      void refreshActiveWorkload();
    },
    [refreshAgentRuns, refreshActiveWorkload],
  );

  const handleSelectAgentRun = useCallback(
    (runId: string) => {
      setActiveAgentRunId(runId);
      if (shell.runtime === "desktop" && !agentDetailsByRun[runId]) {
        void desktopClient.getAgentRun(runId).then((res) => {
          if (res.ok) {
            setAgentDetailsByRun((prev) => ({ ...prev, [runId]: res.data }));
          }
        });
      }
    },
    [shell.runtime, agentDetailsByRun],
  );

  const activeProvider = useMemo(
    () => modelProviders.find((p) => p.isActive) ?? modelProviders[0] ?? null,
    [modelProviders],
  );

  const activeAgentRun = useMemo(
    () =>
      agentRuns.find((r) => r.runId === activeAgentRunId) ??
      agentRuns[0] ??
      null,
    [agentRuns, activeAgentRunId],
  );

  const handleQuickSendFromSidePanel = useCallback(() => {
    if (!activeProvider || !aiDraft.trim()) return;
    const focusedConnId =
      shell.page === "database"
        ? focusedDbTab.connectionId
        : shell.page === "server"
          ? focusedServerTab.connectionId
          : null;
    const fullGoal = capturedExcerpt
      ? `${aiDraft.trim()}\n\n[附：脱敏终端/日志摘录 (${capturedExcerpt.source})]\n${capturedExcerpt.text}`
      : aiDraft.trim();
    void handleStartAgentRun({
      goal: fullGoal,
      providerId: activeProvider.id,
      defaultTargetId: focusedConnId,
      unattended: false,
    }).catch(() => {
      // 错误会在完整 AI 页展示
    });
  }, [
    activeProvider,
    aiDraft,
    shell.page,
    focusedDbTab.connectionId,
    focusedServerTab.connectionId,
    capturedExcerpt,
    handleStartAgentRun,
  ]);

  // ------------------------------------------------------------------ 连接与审批与 MCP CRUD 包装
  const handleCreateConnection = useCallback(
    async (payload: CreateConnectionPayload) => {
      const res = await desktopClient.createConnection(payload);
      if (res.ok) await refreshConnections();
      return res;
    },
    [refreshConnections],
  );

  const handleUpdateConnection = useCallback(
    async (payload: UpdateConnectionPayload) => {
      const res = await desktopClient.updateConnection(payload);
      if (res.ok) await refreshConnections();
      return res;
    },
    [refreshConnections],
  );

  const handleDeleteConnection = useCallback(
    async (connectionId: string) => {
      const res = await desktopClient.deleteConnection(connectionId);
      if (res.ok) {
        await Promise.all([refreshConnections(), refreshMcp()]);
      }
      return res;
    },
    [refreshConnections, refreshMcp],
  );

  const handleSetSecret = useCallback(
    async (connectionId: string, kind: SecretKind, secret: string) => {
      const res = await desktopClient.setConnectionSecret({
        connectionId,
        kind,
        secret,
      });
      if (res.ok) await refreshConnections();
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
      if (res.ok) await refreshConnections();
      return res;
    },
    [refreshConnections],
  );

  const handlePreviewEnvChanges = useCallback(
    (updates: Array<{ connectionId: string; target: BackendEnvironment }>) =>
      desktopClient.previewEnvironmentChanges(updates),
    [],
  );

  const handleApplyEnvChanges = useCallback(
    async (
      updates: Array<{ connectionId: string; target: BackendEnvironment }>,
    ) => {
      const res = await desktopClient.batchSetConnectionEnvironment(updates);
      maybeTriggerAuditBlock(res);
      if (res.ok) await refreshConnections();
      return res;
    },
    [refreshConnections, maybeTriggerAuditBlock],
  );

  const handleImportSsh = useCallback(
    async (entries: SshConfigEntry[]) => {
      const res = await desktopClient.importSshEntries(entries);
      if (res.ok) await refreshConnections();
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

  const handleGrantMcpReadOnly = useCallback(
    async (input: {
      client: string;
      connectionId?: string | null;
      expiresInMinutes?: number | null;
      note?: string | null;
    }) => {
      const res = await desktopClient.grantMcpReadOnly(input);
      if (res.ok) await refreshMcp();
      return res;
    },
    [refreshMcp],
  );

  const handleGrantMcpCapability = useCallback(
    async (input: {
      client: string;
      connectionId: string;
      capabilityId: string;
      expiresInMinutes?: number | null;
      note?: string | null;
    }) => {
      const res = await desktopClient.grantMcpCapability({
        ...input,
        writeMode: true,
      });
      if (res.ok) await refreshMcp();
      return res;
    },
    [refreshMcp],
  );

  const handleRevokeMcpGrant = useCallback(
    async (grantId: string) => {
      const res = await desktopClient.revokeMcpGrant(grantId);
      if (res.ok) await refreshMcp();
      return res;
    },
    [refreshMcp],
  );

  const canExecuteSqlNow =
    shell.runtime === "desktop" &&
    shell.page === "database" &&
    focusedDbTab.databaseMode === "sql" &&
    focusedDbTab.connectionId !== null &&
    focusedDbTab.sqlDraft.trim().length > 0;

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

      if (!command) return;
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
          if (conn) openConnectionInWorkspace(conn);
          else navigatePage("connections");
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
    ptyFrozenBanner !== null ||
    pendingApprovalCount > 0;

  const aiContextLabel = useMemo(() => {
    if (shell.page === "database") {
      return focusedDbTab.connectionId
        ? `数据库 · ${focusedDbTab.title}`
        : "数据库（未选目标）";
    }
    if (shell.page === "server") {
      return focusedServerTab.connectionId
        ? `服务器 · ${focusedServerTab.title}`
        : "服务器（未连接主机）";
    }
    return getPageLabel(shell.page);
  }, [shell.page, focusedDbTab, focusedServerTab]);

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
          ptyFrozenBanner ||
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

            {ptyFrozenBanner && (
              <div className="ok-audit-block-banner" role="alert">
                <div className="ok-row ok-min-w-0">
                  <Icon
                    name="TriangleAlert"
                    size={16}
                    className="ok-error-text"
                  />
                  <strong>终端录像故障冻结告警：{ptyFrozenBanner}</strong>
                </div>
                <div className="ok-tools">
                  <button
                    type="button"
                    className="ok-btn ok-btn--secondary ok-btn--sm"
                    onClick={() => navigatePage("server")}
                  >
                    查看服务器终端
                  </button>
                  <button
                    type="button"
                    className="ok-btn ok-btn--ghost ok-btn--sm"
                    onClick={() => setPtyFrozenBanner(null)}
                  >
                    关闭提示
                  </button>
                </div>
              </div>
            )}

            <UpdateBanner
              updater={updater}
              blockingReasons={restartBlockingReasons}
            />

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
                activeWorkload={activeWorkload}
                onNavigatePage={navigatePage}
                onNavigateSettings={navigateSettings}
                onOpenNewConnection={() => openNewConnection()}
                onOpenConnectionTarget={openConnectionInWorkspace}
                onJumpToAudit={jumpToAuditByInvocationId}
                onRefreshWorkbench={() => {
                  void refreshConnections();
                  void refreshApprovals();
                  void refreshActiveWorkload();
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
                onOpenLegacyImport={() => setOverlay({ kind: "legacy-import" })}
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
                splitState={dbSplitState}
                connectionsResource={connectionsResource}
                pendingApprovalsResource={pendingApprovalsResource}
                onSelectTab={(tabId) =>
                  setDbSplitState((prev) => selectTab(prev, tabId))
                }
                onCloseTab={handleCloseDbTab}
                onAddTab={() =>
                  setDbSplitState((prev) => addNewTab(prev, "database"))
                }
                onToggleSplit={() =>
                  setDbSplitState((prev) => toggleSplitMode(prev, "database"))
                }
                onFocusPane={(focusedPane) =>
                  setDbSplitState((prev) => ({ ...prev, focusedPane }))
                }
                onSetTabConnection={handleSetDbTabConnection}
                onPatchTab={(tabId, patch) =>
                  setDbSplitState((prev) => patchTab(prev, tabId, patch))
                }
                onSqlFocusChange={(focused) => {
                  isSqlFocusedRef.current = focused;
                }}
                onRegisterFocusedRunSql={(runner) => {
                  runSqlActionRef.current = runner;
                }}
                onTrackRequestStart={trackRequestStart}
                onTrackRequestEnd={trackRequestEnd}
                onAuditBlocked={() =>
                  setAuditBlockedBanner(AUDIT_WRITE_FAILED_BANNER)
                }
                onRefreshApprovals={() => void refreshApprovals()}
                onRefreshWorkload={() => void refreshActiveWorkload()}
                onOpenNewConnection={(kind) =>
                  openNewConnection(kind ?? "sqlite")
                }
                onOpenAiSide={openAiSide}
                onJumpToAudit={jumpToAuditByInvocationId}
                onOpenApprovals={() => navigatePage("approvals")}
              />
            )}

            {shell.page === "server" && (
              <ServerPage
                runtime={shell.runtime}
                splitState={serverSplitState}
                resolvedTheme={resolvedTheme}
                codeFontSize={preferences.codeFontSize}
                connectionsResource={connectionsResource}
                ptyEvents={ptyEvents}
                streamEvents={streamEvents}
                tunnels={tunnels}
                pendingSuggestion={pendingSuggestion}
                onSelectTab={(tabId) =>
                  setServerSplitState((prev) => selectTab(prev, tabId))
                }
                onCloseTab={handleCloseServerTab}
                onAddTab={() =>
                  setServerSplitState((prev) => addNewTab(prev, "server"))
                }
                onToggleSplit={() =>
                  setServerSplitState((prev) => toggleSplitMode(prev, "server"))
                }
                onFocusPane={(focusedPane) =>
                  setServerSplitState((prev) => ({ ...prev, focusedPane }))
                }
                onSetTabConnection={handleSetServerTabConnection}
                onPatchTab={(tabId, patch) =>
                  setServerSplitState((prev) => patchTab(prev, tabId, patch))
                }
                onTerminalFocusChange={(focused) => {
                  isTerminalFocusedRef.current = focused;
                }}
                onOpenNewConnection={() => openNewConnection("ssh")}
                onOpenPortForwardModal={(connId) => {
                  setPortForwardInitialConnId(connId);
                  setOverlay({ kind: "port-forward" });
                }}
                onOpenRecordingPlayer={(sessionId) =>
                  setOverlay({ kind: "recording-player", sessionId })
                }
                onSendTerminalExcerptToAi={(text, source) => {
                  setCapturedExcerpt({ text, source });
                }}
                onClearPendingSuggestion={() => setPendingSuggestion(null)}
                onOpenAiSide={openAiSide}
                onJumpToAudit={jumpToAuditByInvocationId}
                onRefreshApprovals={() => void refreshApprovals()}
                onRefreshTunnels={() => void refreshTunnels()}
                onRefreshWorkload={() => void refreshActiveWorkload()}
                onAuditBlocked={() =>
                  setAuditBlockedBanner(AUDIT_WRITE_FAILED_BANNER)
                }
              />
            )}

            {shell.page === "ai" && (
              <AiPage
                runtime={shell.runtime}
                contextLabel={aiContextLabel}
                draft={aiDraft}
                connections={connections}
                providers={modelProviders}
                runs={agentRuns}
                runDetailsById={agentDetailsByRun}
                activeRunId={activeAgentRunId}
                eventsByRun={agentEventsByRun}
                capturedExcerpt={capturedExcerpt}
                onDraftChange={setAiDraft}
                onClearDraft={() => {
                  setAiDraft("");
                  setActiveAgentRunId(null);
                }}
                onClearCapturedExcerpt={() => setCapturedExcerpt(null)}
                onSelectRun={handleSelectAgentRun}
                onStartRun={handleStartAgentRun}
                onStopRun={handleStopAgentRun}
                onDeliverSuggestionToServer={(suggestion) => {
                  setPendingSuggestion(suggestion);
                  navigatePage("server");
                }}
                onOpenModelConfig={() => {
                  setEditingProvider(null);
                  setOverlay({ kind: "model-config" });
                }}
                onOpenModelSettings={() => navigateSettings("ai")}
                onOpenApprovals={() => navigatePage("approvals")}
                onJumpToAudit={jumpToAuditByInvocationId}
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
                onOpenRecordingPlayer={(sessionId) =>
                  setOverlay({ kind: "recording-player", sessionId })
                }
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
                providers={modelProviders}
                activeWorkload={activeWorkload}
                restartBlockingReasons={restartBlockingReasons}
                onRefreshProviders={() => void refreshModelProviders()}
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
                onOpenModelConfig={(editing) => {
                  setEditingProvider(editing ?? null);
                  setOverlay({ kind: "model-config" });
                }}
                onOpenIconLicense={() => setOverlay({ kind: "icon-license" })}
              />
            )}
          </div>

          <AiSidePanel
            mode={layout.aiMode}
            runtime={shell.runtime}
            currentPage={shell.page}
            contextLabel={aiContextLabel}
            draft={aiDraft}
            showStatusBar={preferences.showStatus}
            activeProvider={activeProvider}
            activeRun={activeAgentRun}
            activeRunDetail={
              activeAgentRun
                ? (agentDetailsByRun[activeAgentRun.runId] ?? null)
                : null
            }
            activeRunEvents={
              activeAgentRun
                ? (agentEventsByRun[activeAgentRun.runId] ?? [])
                : []
            }
            capturedExcerpt={capturedExcerpt}
            onDraftChange={setAiDraft}
            onSendQuick={handleQuickSendFromSidePanel}
            onStopRun={(runId) =>
              void handleStopAgentRun(runId, "侧栏人工停止")
            }
            onClearCapturedExcerpt={() => setCapturedExcerpt(null)}
            onClose={closeAiSide}
            onExpandFullPage={() => navigatePage("ai")}
            onOpenModelSettings={() => navigateSettings("ai")}
            onOpenApprovals={() => navigatePage("approvals")}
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

      {shell.overlay?.kind === "legacy-import" && (
        <LegacyImportModal
          runtime={shell.runtime}
          onImported={() => void refreshConnections()}
          onClose={() => setOverlay(null)}
        />
      )}

      {shell.overlay?.kind === "recording-player" && (
        <AsciicastPlayerModal
          runtime={shell.runtime}
          sessionId={shell.overlay.sessionId}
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
        <PortForwardModal
          runtime={shell.runtime}
          connections={connections}
          initialConnectionId={portForwardInitialConnId}
          onCreated={() => {
            void refreshTunnels();
            void refreshActiveWorkload();
          }}
          onClose={() => setOverlay(null)}
        />
      )}

      {shell.overlay?.kind === "model-config" && (
        <ModelConfigModal
          runtime={shell.runtime}
          editing={editingProvider}
          onSaved={() => void refreshModelProviders()}
          onClose={() => {
            setEditingProvider(null);
            setOverlay(null);
          }}
        />
      )}

      {shell.overlay?.kind === "mcp-grant" && (
        <McpGrantModal
          runtime={shell.runtime}
          connections={connections}
          onCreateReadOnlyGrant={handleGrantMcpReadOnly}
          onCreateWriteGrant={handleGrantMcpCapability}
          onClose={() => setOverlay(null)}
        />
      )}

      {shell.overlay?.kind === "icon-license" && (
        <IconLicenseModal onClose={() => setOverlay(null)} />
      )}
    </div>
  );
}
