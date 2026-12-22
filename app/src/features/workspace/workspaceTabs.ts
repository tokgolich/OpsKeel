import type {
  ConnectionDetail,
  DatabaseMode,
  DatabaseResultTab,
  DatabaseSqlTab,
  EnvironmentTag,
  ServerTab,
} from "../../bridge";

export type WorkspaceTabKind = "database" | "server";
export type SplitPaneSide = "left" | "right";

/**
 * 单个跨连接工作区标签的独立状态：
 * - 每个标签独立持有目标连接 ID、环境标签、草稿、revision、调用编号与会话句柄；
 * - 切目标时递增本标签 revision 并清空本标签旧调用编号，绝不影响其他标签或分屏另一侧。
 */
export interface WorkspaceTab {
  id: string;
  kind: WorkspaceTabKind;
  title: string;
  connectionId: string | null;
  environment: EnvironmentTag;
  databaseMode: DatabaseMode;
  databaseTab: DatabaseSqlTab;
  databaseResultTab: DatabaseResultTab;
  serverTab: ServerTab;
  sqlDraft: string;
  revision: number;
  lastInvocationId: string | null;
  dbSessionId: string | null;
  ptySessionId: string | null;
  dirty: boolean;
}

export interface SplitWorkspaceState {
  tabs: WorkspaceTab[];
  leftTabId: string;
  rightTabId: string | null;
  splitEnabled: boolean;
  focusedPane: SplitPaneSide;
  nextSeq: number;
}

export function createBlankTab(
  seq: number,
  kind: WorkspaceTabKind,
  conn?: ConnectionDetail | null,
): WorkspaceTab {
  const isRedis = conn?.kind === "redis";
  return {
    id: `tab-${kind}-${seq}`,
    kind,
    title: conn ? conn.name : kind === "database" ? `未选数据库 #${seq}` : `未选服务器 #${seq}`,
    connectionId: conn?.ref ?? null,
    environment: conn?.environment ?? "unlabeled",
    databaseMode: isRedis ? "redis" : "sql",
    databaseTab: "sql",
    databaseResultTab: "rows",
    serverTab: "terminal",
    sqlDraft: "",
    revision: 1,
    lastInvocationId: null,
    dbSessionId: null,
    ptySessionId: null,
    dirty: false,
  };
}

export function createInitialSplitState(
  kind: WorkspaceTabKind,
): SplitWorkspaceState {
  const first = createBlankTab(1, kind, null);
  return {
    tabs: [first],
    leftTabId: first.id,
    rightTabId: null,
    splitEnabled: false,
    focusedPane: "left",
    nextSeq: 2,
  };
}

export function getPaneTabId(
  state: SplitWorkspaceState,
  side: SplitPaneSide,
): string | null {
  return side === "left" ? state.leftTabId : state.rightTabId;
}

export function getTabById(
  state: SplitWorkspaceState,
  tabId: string | null,
): WorkspaceTab | null {
  if (!tabId) {
    return null;
  }
  return state.tabs.find((t) => t.id === tabId) ?? null;
}

export function getFocusedTab(state: SplitWorkspaceState): WorkspaceTab {
  const activeId =
    state.splitEnabled && state.focusedPane === "right" && state.rightTabId
      ? state.rightTabId
      : state.leftTabId;
  return (
    state.tabs.find((t) => t.id === activeId) ??
    state.tabs[0]
  );
}

/** 在指定（或当前聚焦）分屏面板中打开连接：若已有同连接标签则激活，否则新建标签并独立持有环境与草稿。 */
export function openConnectionTab(
  state: SplitWorkspaceState,
  kind: WorkspaceTabKind,
  conn: ConnectionDetail,
  targetPane?: SplitPaneSide,
): SplitWorkspaceState {
  const pane =
    targetPane ?? (state.splitEnabled ? state.focusedPane : "left");

  // 优先复用当前面板里空目标的占位标签，避免无意义的空标签堆积
  const currentPaneId = getPaneTabId(state, pane);
  const currentTab = getTabById(state, currentPaneId);
  if (
    currentTab &&
    currentTab.kind === kind &&
    currentTab.connectionId === null &&
    !currentTab.dirty
  ) {
    const updated = state.tabs.map((t) =>
      t.id === currentTab.id
        ? {
            ...t,
            title: conn.name,
            connectionId: conn.ref,
            environment: conn.environment,
            databaseMode: conn.kind === "redis" ? ("redis" as const) : ("sql" as const),
            revision: t.revision + 1,
            lastInvocationId: null,
          }
        : t,
    );
    return {
      ...state,
      tabs: updated,
      focusedPane: pane,
    };
  }

  // 若该连接已在其他标签中打开，直接切换到该标签（分屏允许同一连接或不同连接独立标签）
  const existing = state.tabs.find(
    (t) =>
      t.kind === kind &&
      t.connectionId === conn.ref &&
      (!state.splitEnabled ||
        (pane === "left" ? t.id !== state.rightTabId : t.id !== state.leftTabId)),
  );
  if (existing) {
    return {
      ...state,
      leftTabId: pane === "left" ? existing.id : state.leftTabId,
      rightTabId: pane === "right" ? existing.id : state.rightTabId,
      focusedPane: pane,
    };
  }

  const created = createBlankTab(state.nextSeq, kind, conn);
  return {
    ...state,
    tabs: [...state.tabs, created],
    leftTabId: pane === "left" ? created.id : state.leftTabId,
    rightTabId: pane === "right" ? created.id : state.rightTabId,
    focusedPane: pane,
    nextSeq: state.nextSeq + 1,
  };
}

/** 新建空白标签并激活于当前聚焦面板。 */
export function addNewTab(
  state: SplitWorkspaceState,
  kind: WorkspaceTabKind,
  conn?: ConnectionDetail | null,
): SplitWorkspaceState {
  const created = createBlankTab(state.nextSeq, kind, conn);
  const pane = state.splitEnabled ? state.focusedPane : "left";
  return {
    ...state,
    tabs: [...state.tabs, created],
    leftTabId: pane === "left" ? created.id : state.leftTabId,
    rightTabId: pane === "right" ? created.id : state.rightTabId,
    focusedPane: pane,
    nextSeq: state.nextSeq + 1,
  };
}

/** 在指定面板激活某个已有标签（保证左右分屏不指向完全相同的单一标签实例时自动交换或独立显示）。 */
export function selectTab(
  state: SplitWorkspaceState,
  tabId: string,
  pane?: SplitPaneSide,
): SplitWorkspaceState {
  if (!state.tabs.some((t) => t.id === tabId)) {
    return state;
  }
  const side = pane ?? (state.splitEnabled ? state.focusedPane : "left");
  if (!state.splitEnabled) {
    return { ...state, leftTabId: tabId, focusedPane: "left" };
  }
  if (side === "left") {
    if (state.rightTabId === tabId) {
      return {
        ...state,
        leftTabId: tabId,
        rightTabId: state.leftTabId,
        focusedPane: "left",
      };
    }
    return { ...state, leftTabId: tabId, focusedPane: "left" };
  }
  if (state.leftTabId === tabId) {
    return {
      ...state,
      rightTabId: tabId,
      leftTabId: state.rightTabId ?? state.leftTabId,
      focusedPane: "right",
    };
  }
  return { ...state, rightTabId: tabId, focusedPane: "right" };
}

/** 关闭指定标签，自动回退同侧活跃标签；保证至少保留 1 个标签。 */
export function closeTab(
  state: SplitWorkspaceState,
  tabId: string,
  fallbackKind: WorkspaceTabKind,
): SplitWorkspaceState {
  const remaining = state.tabs.filter((t) => t.id !== tabId);
  if (remaining.length === 0) {
    const fresh = createBlankTab(state.nextSeq, fallbackKind, null);
    return {
      tabs: [fresh],
      leftTabId: fresh.id,
      rightTabId: null,
      splitEnabled: false,
      focusedPane: "left",
      nextSeq: state.nextSeq + 1,
    };
  }

  let nextLeft = state.leftTabId;
  let nextRight = state.rightTabId;
  let nextSplit = state.splitEnabled;

  if (nextLeft === tabId) {
    nextLeft =
      remaining.find((t) => t.id !== nextRight)?.id ?? remaining[0].id;
  }
  if (nextRight === tabId) {
    const candidate = remaining.find((t) => t.id !== nextLeft);
    if (candidate) {
      nextRight = candidate.id;
    } else {
      nextRight = null;
      nextSplit = false;
    }
  }
  if (nextSplit && (!nextRight || nextRight === nextLeft)) {
    const candidate = remaining.find((t) => t.id !== nextLeft);
    if (candidate) {
      nextRight = candidate.id;
    } else {
      nextRight = null;
      nextSplit = false;
    }
  }

  return {
    ...state,
    tabs: remaining,
    leftTabId: nextLeft,
    rightTabId: nextRight,
    splitEnabled: nextSplit,
    focusedPane: nextSplit ? state.focusedPane : "left",
  };
}

/** 切换左右分屏模式；开启分屏时若仅有一个标签则自动创建第二个独立标签给右侧面板。 */
export function toggleSplitMode(
  state: SplitWorkspaceState,
  kind: WorkspaceTabKind,
): SplitWorkspaceState {
  if (state.splitEnabled) {
    return {
      ...state,
      splitEnabled: false,
      focusedPane: "left",
    };
  }
  const existingOther = state.tabs.find((t) => t.id !== state.leftTabId);
  if (existingOther) {
    return {
      ...state,
      splitEnabled: true,
      rightTabId: existingOther.id,
      focusedPane: "right",
    };
  }
  const rightTab = createBlankTab(state.nextSeq, kind, null);
  return {
    ...state,
    tabs: [...state.tabs, rightTab],
    splitEnabled: true,
    rightTabId: rightTab.id,
    focusedPane: "right",
    nextSeq: state.nextSeq + 1,
  };
}

/** 仅更新单个标签的目标连接，递增该标签 revision 并清零旧调用编号，绝不波及另一分屏面板。 */
export function setTabConnection(
  state: SplitWorkspaceState,
  tabId: string,
  conn: ConnectionDetail | null,
): SplitWorkspaceState {
  return {
    ...state,
    tabs: state.tabs.map((tab) => {
      if (tab.id !== tabId) {
        return tab;
      }
      return {
        ...tab,
        title: conn ? conn.name : tab.kind === "database" ? "未选数据库" : "未选服务器",
        connectionId: conn?.ref ?? null,
        environment: conn?.environment ?? "unlabeled",
        databaseMode:
          conn && tab.kind === "database"
            ? conn.kind === "redis"
              ? "redis"
              : "sql"
            : tab.databaseMode,
        revision: tab.revision + 1,
        lastInvocationId: null,
        dbSessionId: null,
        ptySessionId: null,
      };
    }),
  };
}

/** 仅更新单个标签的草稿、子视图、调用编号或会话 ID。 */
export function patchTab(
  state: SplitWorkspaceState,
  tabId: string,
  patch: Partial<Omit<WorkspaceTab, "id">>,
): SplitWorkspaceState {
  return {
    ...state,
    tabs: state.tabs.map((tab) =>
      tab.id === tabId ? { ...tab, ...patch } : tab,
    ),
  };
}

/** 收集指定标签页挂接的活跃后端会话句柄（用于关标签时立即关闭后端会话，防止孤儿事务/PTY 锁死更新重启）。 */
export function collectTabSessions(
  state: SplitWorkspaceState,
  tabId: string,
): { dbSessionId: string | null; ptySessionId: string | null } {
  const tab = state.tabs.find((t) => t.id === tabId);
  return {
    dbSessionId: tab?.dbSessionId ?? null,
    ptySessionId: tab?.ptySessionId ?? null,
  };
}

/** 在连接被删除或环境标签变更前，找出所有将被失效/重置的活跃后端会话 ID，确保同步关闭避免残留。 */
export function collectOrphanedSessionsOnSync(
  state: SplitWorkspaceState,
  connections: readonly ConnectionDetail[],
): { dbSessionIds: string[]; ptySessionIds: string[] } {
  const byRef = new Map(connections.map((c) => [c.ref, c]));
  const dbSessionIds: string[] = [];
  const ptySessionIds: string[] = [];
  for (const tab of state.tabs) {
    if (!tab.connectionId) {
      continue;
    }
    const conn = byRef.get(tab.connectionId);
    const invalidated = !conn || conn.environment !== tab.environment;
    if (!invalidated) {
      continue;
    }
    if (tab.dbSessionId) {
      dbSessionIds.push(tab.dbSessionId);
    }
    if (tab.ptySessionId) {
      ptySessionIds.push(tab.ptySessionId);
    }
  }
  return { dbSessionIds, ptySessionIds };
}

/** 当连接列表刷新（改名、改环境或删除）时同步所有受影响标签，环境变化时递增对应标签 revision 并清零旧会话句柄。 */
export function syncTabsWithConnections(
  state: SplitWorkspaceState,
  connections: readonly ConnectionDetail[],
): SplitWorkspaceState {
  const byRef = new Map(connections.map((c) => [c.ref, c]));
  let changed = false;
  const nextTabs = state.tabs.map((tab) => {
    if (!tab.connectionId) {
      return tab;
    }
    const conn = byRef.get(tab.connectionId);
    if (!conn) {
      changed = true;
      return {
        ...tab,
        title: tab.kind === "database" ? "连接已删除" : "服务器已删除",
        connectionId: null,
        environment: "unlabeled" as EnvironmentTag,
        revision: tab.revision + 1,
        lastInvocationId: null,
        dbSessionId: null,
        ptySessionId: null,
      };
    }
    if (conn.name !== tab.title || conn.environment !== tab.environment) {
      changed = true;
      const envChanged = conn.environment !== tab.environment;
      return {
        ...tab,
        title: conn.name,
        environment: conn.environment,
        revision: envChanged ? tab.revision + 1 : tab.revision,
        dbSessionId: envChanged ? null : tab.dbSessionId,
        ptySessionId: envChanged ? null : tab.ptySessionId,
      };
    }
    return tab;
  });
  return changed ? { ...state, tabs: nextTabs } : state;
}
