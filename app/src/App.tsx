import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
} from "react";
import {
  BROWSER_PREVIEW_VERSION_REASON,
  detectRuntime,
  readAppVersion,
  type ApprovalTab,
  type ConnectionKind,
  type DatabaseMode,
  type DatabaseResultTab,
  type DatabaseSqlTab,
  type McpTab,
  type OverlayState,
  type PageId,
  type Resource,
  type ServerTab,
  type SettingsSectionId,
  type ShellState,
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
  WorkbenchPage,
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

  // 工作区内存态（返回工作区时保留目标与草稿，不持久化任何查询或凭据）
  const [workspace] = useState<Workspace>({
    targetRef: null,
    revision: 1,
    view: "sql",
    dirty: false,
    activeRequest: null,
    sessionRef: null,
  });
  const [sqlDraft, setSqlDraft] = useState<string>("");
  const [aiDraft, setAiDraft] = useState<string>("");

  const isSqlFocusedRef = useRef(false);
  const isTerminalFocusedRef = useRef(false);
  const quickAccessBtnRef = useRef<HTMLButtonElement | null>(null);
  const aiToggleBtnRef = useRef<HTMLButtonElement | null>(null);
  const aiReturnFocusRef = useRef<HTMLElement | null>(null);

  const isMac = useMemo(() => detectIsMacPlatform(), []);
  const updater = useUpdater({ autoCheckOnMount: true });

  const resolvedTheme = resolveTheme(preferences.theme, systemPrefersDark);
  const aiSideActive = shell.aiOpen && shell.page !== "ai";
  const layout = computeShellLayout(
    windowWidth,
    preferences.railExpanded,
    aiSideActive,
  );

  // 同步应用外观变量到文档根节点
  useEffect(() => {
    applyPreferencesToDocument(preferences, resolvedTheme);
  }, [preferences, resolvedTheme]);

  // 仅监听系统深浅色变化；只有在 theme === "system" 时才影响 resolvedTheme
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

  // 监听窗口宽度变化，驱动精确断点状态机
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

  // 独立读取真实桌面端版本（失败时不硬编码版本）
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
    return () => {
      cancelled = true;
    };
  }, [shell.runtime]);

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

  const navigatePage = useCallback((page: PageId) => {
    setShell((prev) => ({
      ...prev,
      page,
      overlay: null,
      aiOpen: page === "ai" ? false : prev.aiOpen,
    }));
  }, []);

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
        initialKind ?? (shell.page === "server" ? "ssh" : "postgresql");
      setOverlay({ kind: "new-connection", initialKind: inferredKind });
    },
    [shell.page, setOverlay],
  );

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
          // 离线外壳尚未接入 db.query，绝不触发伪造执行
          canExecuteSql: false,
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
          break;
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [
    shell.overlay,
    aiSideActive,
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
    hasUpdaterNotification || preferencesWarning !== null;

  const aiContextLabel = useMemo(() => {
    if (shell.page === "database") {
      return workspace.targetRef
        ? `数据库 · ${workspace.targetRef}`
        : shell.subview.databaseMode === "redis"
          ? "Redis（未选目标）"
          : "数据库（未选目标）";
    }
    if (shell.page === "server") {
      return "服务器（未连接主机）";
    }
    return getPageLabel(shell.page);
  }, [shell.page, shell.subview.databaseMode, workspace.targetRef]);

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

        {(hasUpdaterNotification || preferencesWarning) && (
          <div className="ok-top-alerts" aria-label="全局状态与更新通知区">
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
                onNavigatePage={navigatePage}
                onNavigateSettings={navigateSettings}
                onOpenNewConnection={() => openNewConnection()}
              />
            )}

            {shell.page === "connections" && (
              <ConnectionsPage
                onOpenNewConnection={openNewConnection}
                onOpenSecuritySettings={() => navigateSettings("security")}
              />
            )}

            {shell.page === "database" && (
              <DatabasePage
                mode={shell.subview.databaseMode}
                sqlTab={shell.subview.databaseTab}
                resultTab={shell.subview.databaseResultTab}
                workspace={workspace}
                sqlDraft={sqlDraft}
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
                onSqlDraftChange={setSqlDraft}
                onSqlFocusChange={(focused) => {
                  isSqlFocusedRef.current = focused;
                }}
                onOpenNewConnection={() => openNewConnection("postgresql")}
                onOpenAiSide={openAiSide}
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
                activeTab={shell.subview.approvalTab}
                onTabChange={(approvalTab: ApprovalTab) =>
                  setShell((prev) => ({
                    ...prev,
                    subview: { ...prev.subview, approvalTab },
                  }))
                }
                onOpenSecuritySettings={() => navigateSettings("security")}
              />
            )}

            {shell.page === "audit" && <AuditPage />}

            {shell.page === "mcp" && (
              <McpPage
                activeTab={shell.subview.mcpTab}
                onTabChange={(mcpTab: McpTab) =>
                  setShell((prev) => ({
                    ...prev,
                    subview: { ...prev.subview, mcpTab },
                  }))
                }
                onOpenGrantModal={() => setOverlay({ kind: "mcp-grant" })}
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
          onOpenAbout={() => navigateSettings("about")}
        />
      </div>

      {shell.overlay?.kind === "quick-access" && (
        <QuickAccessModal
          resolvedTheme={resolvedTheme}
          aiOpen={aiSideActive}
          railExpanded={preferences.railExpanded}
          isMac={isMac}
          onClose={() => setOverlay(null)}
          onExecute={handleExecuteQuickAccess}
        />
      )}

      {shell.overlay?.kind === "new-connection" && (
        <NewConnectionModal
          initialKind={shell.overlay.initialKind}
          onClose={() => setOverlay(null)}
        />
      )}

      {shell.overlay?.kind === "notifications" && (
        <NotificationsDrawer
          updater={updater}
          preferencesWarning={preferencesWarning}
          onDismissPreferencesWarning={() => setPreferencesWarning(null)}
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
        <McpGrantModal onClose={() => setOverlay(null)} />
      )}

      {shell.overlay?.kind === "icon-license" && (
        <IconLicenseModal onClose={() => setOverlay(null)} />
      )}
    </div>
  );
}
