import type {
  ActiveWorkload,
  AgentRunDetail,
  AgentRunEventPayload,
  AgentRunFinishedPayload,
  AgentRunStarted,
  AgentRunSummary,
  ApprovalChangedEvent,
  ApprovalDecisionAction,
  ApprovalDetail,
  AuditAnchor,
  AuditAnchorExport,
  AuditAnchorVerifyResult,
  AuditChainStatus,
  AuditSearchInput,
  AuditSearchResponse,
  BackendConnectionKind,
  BackendEnvironment,
  BridgeError,
  ConnectionDetail,
  ConnectionKind,
  CreateConnectionPayload,
  DbSessionExecuteResponse,
  DbSessionInfo,
  DbSessionMode,
  DbSessionPreviewResponse,
  DbSessionQueryResponse,
  EnvironmentChangeItem,
  EnvironmentChangePlan,
  EnvironmentTag,
  InvokeCapabilityResponse,
  LegacyImportFormat,
  LegacyImportPreview,
  LegacyImportResponse,
  LegacyImportSelection,
  McpGrantSummary,
  McpOverview,
  ModelProviderView,
  PendingApprovalsSnapshot,
  PtyEventPayload,
  PtyRecordingContent,
  PtySessionInfo,
  RawConnectionDetailDto,
  RecordingSummary,
  ResolvedApprovalRecord,
  RiskLevel,
  RuntimeStatus,
  SanitizedExcerptForAi,
  SaveModelProviderPayload,
  SecretKind,
  SessionAlert,
  SessionIntegrityReport,
  SessionSummary,
  SessionType,
  SshConfigEntry,
  SshConfigPreviewResponse,
  StreamEventPayload,
  StreamSessionInfo,
  TerminalCaptureForAi,
  TerminalCommandSuggestion,
  TerminalDeliveryMode,
  TunnelSessionInfo,
  UpdateConnectionPayload,
} from "./types";

/** 审计写入失败时的固定全局阻断告警文案（docs/frontend-shell.md §5）。 */
export const AUDIT_WRITE_FAILED_BANNER =
  "审计写入失败，无法确认最终状态。请核对后再操作。";

/** 浏览器预览模式下业务通道的诚实未接入说明。 */
export const BROWSER_PREVIEW_BACKEND_REASON =
  "当前处于浏览器预览模式，未连接 Tauri 桌面后端服务（不伪造任何连接、查询、审批或审计数据）。";

export const EVENT_APPROVAL_CHANGED = "opskeel://approval-changed";
export const EVENT_PTY_EVENT = "opskeel://pty-event";
export const EVENT_STREAM_EVENT = "opskeel://stream-event";
export const EVENT_SESSION_ALERT = "opskeel://session-alert";
export const EVENT_AGENT_EVENT = "opskeel://agent-event";
export const EVENT_AGENT_FINISHED = "opskeel://agent-finished";

export type BridgeCallResult<T> =
  | { ok: true; data: T }
  | { ok: false; unavailable: true; reason: string; dependency: string }
  | { ok: false; unavailable: false; error: BridgeError };

export interface DesktopIpcAdapter {
  isDesktopRuntime(): boolean;
  invoke<T>(command: string, args?: Record<string, unknown>): Promise<T>;
  listen<T>(
    eventName: string,
    handler: (payload: T) => void,
  ): Promise<() => void>;
}

function mapEnvToTag(env: BackendEnvironment): EnvironmentTag {
  return env === "unknown" ? "unlabeled" : env;
}

function mapKindToUi(kind: BackendConnectionKind): ConnectionKind {
  return kind === "postgres" ? "postgresql" : kind;
}

export function mapConnectionDto(dto: RawConnectionDetailDto): ConnectionDetail {
  const uiKind = mapKindToUi(dto.kind);
  const envTag = mapEnvToTag(dto.environment);
  const effTag = mapEnvToTag(dto.effectiveEnvironment);
  return {
    ref: dto.ref,
    name: dto.name,
    kind: uiKind,
    backendKind: dto.kind,
    environment: envTag,
    rawEnvironment: dto.environment,
    effectiveEnvironment: effTag,
    host: dto.host,
    port: dto.port,
    database: dto.database,
    username: dto.username,
    filePath: dto.filePath,
    sshOptions: dto.sshOptions,
    targetHint: dto.targetHint,
    defaultTarget: dto.targetHint ?? undefined,
    hasSecret: dto.hasSecret,
    permission: dto.permission,
    createdAt: dto.createdAt,
    updatedAt: dto.updatedAt,
  };
}

/** 将任意 Tauri/JS 异常规整为不含明文凭据的结构化 `BridgeError`。 */
export function normalizeBridgeError(raw: unknown): BridgeError {
  if (raw && typeof raw === "object") {
    const obj = raw as Record<string, unknown>;
    const code =
      typeof obj.code === "string" && obj.code.trim()
        ? obj.code.trim()
        : "BRIDGE_ERROR";
    const auditBlocked =
      obj.auditBlocked === true || code === "AUDIT_WRITE_FAILED";
    const rawMsg =
      typeof obj.message === "string" && obj.message.trim()
        ? obj.message.trim()
        : "后端请求失败";
    const message = auditBlocked ? AUDIT_WRITE_FAILED_BANNER : rawMsg;
    const retryable = auditBlocked
      ? false
      : typeof obj.retryable === "boolean"
        ? obj.retryable
        : false;
    const invocationId =
      typeof obj.invocationId === "string" && obj.invocationId.trim()
        ? obj.invocationId.trim()
        : undefined;
    return {
      code: auditBlocked ? "AUDIT_WRITE_FAILED" : code,
      message,
      auditBlocked,
      retryable,
      invocationId,
    };
  }

  const text = raw instanceof Error ? raw.message : String(raw ?? "");
  if (
    text.includes("AUDIT_WRITE_FAILED") ||
    text.includes(AUDIT_WRITE_FAILED_BANNER)
  ) {
    return {
      code: "AUDIT_WRITE_FAILED",
      message: AUDIT_WRITE_FAILED_BANNER,
      auditBlocked: true,
      retryable: false,
    };
  }
  return {
    code: "IPC_ERROR",
    message: text.trim() || "桌面后端通信失败",
    auditBlocked: false,
    retryable: false,
  };
}

export interface RestartGuardInput {
  pendingApprovalCount: number;
  activeRequestCount: number;
  activeDbTransactionCount?: number;
  activePtySessionCount?: number;
  activeTunnelCount?: number;
  activeStreamCount?: number;
  activeAgentRunCount?: number;
}

/** 汇总当前阻断应用自动重启的原因列表（供更新横幅与设置页展示）。 */
export function getRestartBlockingReasons(state: RestartGuardInput): string[] {
  const reasons: string[] = [];
  if (state.pendingApprovalCount > 0) {
    reasons.push(`有 ${state.pendingApprovalCount} 条待处理操作审批`);
  }
  if (state.activeRequestCount > 0) {
    reasons.push(`有 ${state.activeRequestCount} 个执行中的请求`);
  }
  if ((state.activeDbTransactionCount ?? 0) > 0) {
    reasons.push(`有 ${state.activeDbTransactionCount} 个未提交的 SQL 事务会话`);
  }
  if ((state.activePtySessionCount ?? 0) > 0) {
    reasons.push(`有 ${state.activePtySessionCount} 个活跃的 SSH 交互终端录像会话`);
  }
  if ((state.activeTunnelCount ?? 0) > 0) {
    reasons.push(`有 ${state.activeTunnelCount} 条活跃的 SSH 端口转发隧道`);
  }
  if ((state.activeStreamCount ?? 0) > 0) {
    reasons.push(`有 ${state.activeStreamCount} 条活跃的实时服务日志流`);
  }
  if ((state.activeAgentRunCount ?? 0) > 0) {
    reasons.push(`有 ${state.activeAgentRunCount} 个运行中的内置 Agent 任务`);
  }
  return reasons;
}

/** 判断更新器当前是否允许静默重启（有待处理审批、活跃请求、事务、PTY、隧道、日志流或 Agent 运行时必须阻断，停在 ready-to-restart）。 */
export function canRestartForUpdate(state: RestartGuardInput): boolean {
  return getRestartBlockingReasons(state).length === 0;
}

/**
 * 基于独立获取时刻锚点计算审批剩余毫秒数（避免将列表锚点误用于稍后拉取的详情，防止重复扣减导致提前过期）。
 */
export function computeRemainingMs(
  initialRemainingMs: number,
  anchorEpochMs: number,
  nowEpochMs: number,
): number {
  const elapsed = Math.max(0, nowEpochMs - anchorEpochMs);
  return Math.max(0, initialRemainingMs - elapsed);
}

/**
 * 判断待审批快照中是否已有至少一项倒计时归零，需向后端刷新清理自然过期项。
 */
export function hasAnyExpiredApproval(
  items: readonly { remainingMs: number }[],
  listAnchorEpochMs: number,
  nowEpochMs: number,
): boolean {
  return items.some(
    (item) => computeRemainingMs(item.remainingMs, listAnchorEpochMs, nowEpochMs) === 0,
  );
}

export interface LatestRequestGuard {
  next(): number;
  isLatest(seq: number): boolean;
  invalidate(): void;
}

/**
 * 轻量级单调递增请求序号守卫：
 * 用于审批详情快速切卡、审计检索快速切换筛选等异步场景，丢弃晚返回的旧响应，卸载或切走时 `invalidate()` 一键失效。
 */
export function createLatestRequestGuard(): LatestRequestGuard {
  let currentSeq = 0;
  return {
    next() {
      currentSeq += 1;
      return currentSeq;
    },
    isLatest(seq: number) {
      return seq === currentSeq;
    },
    invalidate() {
      currentSeq += 1;
    },
  };
}

export interface RequestToken {
  targetRef: string | null;
  revision: number;
  requestId: string;
}

export interface RevisionGuard {
  getState(): {
    targetRef: string | null;
    revision: number;
    activeRequestId: string | null;
  };
  switchTarget(nextTargetRef: string | null): number;
  bumpRevision(): number;
  beginRequest(channel?: string): RequestToken | null;
  isCurrent(token: RequestToken): boolean;
  finishRequest(token: RequestToken): boolean;
}

/**
 * 工作区目标与 revision 防串数据守卫（覆盖 B2 / B3）：
 * - 切换目标或失去授权时递增 revision 并清空活跃请求归属；
 * - 同一目标同一通道在活跃请求未结束前阻止重复提交；
 * - 迟到的异步响应经 `isCurrent(token)` 核对 targetRef + revision + requestId，不匹配一律丢弃。
 */
export function createRevisionGuard(
  initialTargetRef: string | null = null,
): RevisionGuard {
  let targetRef: string | null = initialTargetRef;
  let revision = 1;
  let seq = 0;
  const activeByChannel = new Map<string, string>();
  const latestByChannel = new Map<string, string>();

  function switchTarget(nextTargetRef: string | null): number {
    targetRef = nextTargetRef;
    revision += 1;
    activeByChannel.clear();
    latestByChannel.clear();
    return revision;
  }

  function bumpRevision(): number {
    revision += 1;
    activeByChannel.clear();
    latestByChannel.clear();
    return revision;
  }

  function beginRequest(channel = "default"): RequestToken | null {
    if (activeByChannel.has(channel)) {
      return null;
    }
    seq += 1;
    const requestId = `${channel}:${revision}:${seq}`;
    activeByChannel.set(channel, requestId);
    latestByChannel.set(channel, requestId);
    return {
      targetRef,
      revision,
      requestId,
    };
  }

  function isCurrent(token: RequestToken): boolean {
    if (token.targetRef !== targetRef || token.revision !== revision) {
      return false;
    }
    const channel = token.requestId.split(":")[0] ?? "default";
    return latestByChannel.get(channel) === token.requestId;
  }

  function finishRequest(token: RequestToken): boolean {
    const channel = token.requestId.split(":")[0] ?? "default";
    const stillActive = activeByChannel.get(channel) === token.requestId;
    if (stillActive) {
      activeByChannel.delete(channel);
    }
    return isCurrent(token);
  }

  function getState() {
    return {
      targetRef,
      revision,
      activeRequestId: activeByChannel.get("default") ?? null,
    };
  }

  return {
    getState,
    switchTarget,
    bumpRevision,
    beginRequest,
    isCurrent,
    finishRequest,
  };
}

export interface DesktopClient {
  isDesktop(): boolean;
  getRuntimeStatus(): Promise<BridgeCallResult<RuntimeStatus>>;
  getActiveWorkloadStatus(): Promise<BridgeCallResult<ActiveWorkload>>;
  invokeCapability(input: {
    capabilityId: string;
    targetId?: string | null;
    params: Record<string, unknown>;
    timeoutMs?: number;
  }): Promise<BridgeCallResult<InvokeCapabilityResponse>>;
  listConnections(): Promise<BridgeCallResult<ConnectionDetail[]>>;
  getConnection(connectionId: string): Promise<BridgeCallResult<ConnectionDetail>>;
  createConnection(
    input: CreateConnectionPayload,
  ): Promise<BridgeCallResult<ConnectionDetail>>;
  updateConnection(
    input: UpdateConnectionPayload,
  ): Promise<BridgeCallResult<ConnectionDetail>>;
  deleteConnection(connectionId: string): Promise<BridgeCallResult<boolean>>;
  setConnectionSecret(input: {
    connectionId: string;
    kind: SecretKind;
    secret: string;
  }): Promise<BridgeCallResult<ConnectionDetail>>;
  deleteConnectionSecret(input: {
    connectionId: string;
    kind: SecretKind;
  }): Promise<BridgeCallResult<ConnectionDetail>>;
  previewEnvironmentChanges(
    updates: Array<{ connectionId: string; target: BackendEnvironment }>,
  ): Promise<BridgeCallResult<EnvironmentChangePlan>>;
  setConnectionEnvironment(
    connectionId: string,
    target: BackendEnvironment,
  ): Promise<BridgeCallResult<EnvironmentChangeItem>>;
  batchSetConnectionEnvironment(
    updates: Array<{ connectionId: string; target: BackendEnvironment }>,
  ): Promise<BridgeCallResult<EnvironmentChangePlan>>;
  previewSshConfigImport(input?: {
    path?: string;
  }): Promise<BridgeCallResult<SshConfigPreviewResponse>>;
  importSshEntries(
    entries: SshConfigEntry[],
  ): Promise<BridgeCallResult<ConnectionDetail[]>>;
  previewLegacyImport(input: {
    format: LegacyImportFormat;
    content?: string;
    filePath?: string;
  }): Promise<BridgeCallResult<LegacyImportPreview>>;
  importLegacyConnections(
    selections: LegacyImportSelection[],
  ): Promise<BridgeCallResult<LegacyImportResponse>>;
  // DbSession
  openDbSession(input: {
    connectionId: string;
    mode?: DbSessionMode;
    idleTimeoutMs?: number;
  }): Promise<BridgeCallResult<DbSessionInfo>>;
  listDbSessions(): Promise<BridgeCallResult<DbSessionInfo[]>>;
  dbSessionBeginTx(sessionId: string): Promise<BridgeCallResult<DbSessionInfo>>;
  dbSessionSavepoint(
    sessionId: string,
    name: string,
  ): Promise<BridgeCallResult<DbSessionInfo>>;
  dbSessionRollbackToSavepoint(
    sessionId: string,
    name: string,
  ): Promise<BridgeCallResult<DbSessionInfo>>;
  dbSessionReleaseSavepoint(
    sessionId: string,
    name: string,
  ): Promise<BridgeCallResult<DbSessionInfo>>;
  dbSessionPreviewDml(
    sessionId: string,
    sql: string,
  ): Promise<BridgeCallResult<DbSessionPreviewResponse>>;
  dbSessionQuery(input: {
    sessionId: string;
    sql: string;
    timeoutMs?: number;
    maxRows?: number;
  }): Promise<BridgeCallResult<DbSessionQueryResponse>>;
  dbSessionExecute(input: {
    sessionId: string;
    sql: string;
    timeoutMs?: number;
  }): Promise<BridgeCallResult<DbSessionExecuteResponse>>;
  dbSessionCommitTx(sessionId: string): Promise<BridgeCallResult<DbSessionInfo>>;
  dbSessionRollbackTx(
    sessionId: string,
  ): Promise<BridgeCallResult<DbSessionInfo>>;
  dbSessionCancelQuery(sessionId: string): Promise<BridgeCallResult<void>>;
  closeDbSession(sessionId: string): Promise<BridgeCallResult<void>>;
  // PtySession
  openPtySession(input: {
    connectionId: string;
    cols?: number;
    rows?: number;
    term?: string;
    admissionConfirmed?: boolean;
    confirmedConnectionName?: string;
    recordStdin?: boolean;
    stdinRiskAcknowledged?: boolean;
  }): Promise<BridgeCallResult<PtySessionInfo>>;
  writePtySession(input: {
    sessionId: string;
    text?: string;
    dataBase64?: string;
  }): Promise<BridgeCallResult<void>>;
  resizePtySession(input: {
    sessionId: string;
    cols: number;
    rows: number;
  }): Promise<BridgeCallResult<void>>;
  closePtySession(
    sessionId: string,
  ): Promise<BridgeCallResult<RecordingSummary | null>>;
  listPtySessions(): Promise<BridgeCallResult<PtySessionInfo[]>>;
  captureTerminalForAi(input: {
    sessionId: string;
    rawSnippet: string;
  }): Promise<BridgeCallResult<TerminalCaptureForAi>>;
  sanitizeExcerptForAi(input: {
    connectionId?: string | null;
    sourceKind: "service_log" | "terminal_buffer";
    rawExcerpt: string;
  }): Promise<BridgeCallResult<SanitizedExcerptForAi>>;
  readPtyRecording(
    sessionId: string,
  ): Promise<BridgeCallResult<PtyRecordingContent>>;
  // TunnelSession
  openTunnelSession(input: {
    connectionId: string;
    bindHost?: string;
    localPort: number;
    remoteHost: string;
    remotePort: number;
    allowNonLoopback?: boolean;
  }): Promise<BridgeCallResult<TunnelSessionInfo>>;
  listTunnelSessions(): Promise<BridgeCallResult<TunnelSessionInfo[]>>;
  closeTunnelSession(sessionId: string): Promise<BridgeCallResult<void>>;
  closeAllTunnelSessions(): Promise<BridgeCallResult<number>>;
  // StreamSession
  openStreamSession(input: {
    connectionId: string;
    path: string;
    initialLines?: number;
    grep?: string;
    pollIntervalMs?: number;
  }): Promise<BridgeCallResult<StreamSessionInfo>>;
  listStreamSessions(): Promise<BridgeCallResult<StreamSessionInfo[]>>;
  closeStreamSession(sessionId: string): Promise<BridgeCallResult<void>>;
  // Built-in Agent & BYOK
  listModelProviders(): Promise<BridgeCallResult<ModelProviderView[]>>;
  saveModelProvider(
    input: SaveModelProviderPayload,
  ): Promise<BridgeCallResult<ModelProviderView>>;
  deleteModelProvider(providerId: string): Promise<BridgeCallResult<boolean>>;
  setActiveModelProvider(
    providerId: string,
  ): Promise<BridgeCallResult<ModelProviderView>>;
  startAgentRun(input: {
    goal: string;
    providerId?: string | null;
    defaultTargetId?: string | null;
    systemPromptExtra?: string | null;
    unattended?: boolean;
    unattendedMaxRisk?: RiskLevel;
    maxSteps?: number;
    maxDurationMs?: number;
    tokenBudget?: number;
  }): Promise<BridgeCallResult<AgentRunStarted>>;
  stopAgentRun(input: {
    runId: string;
    takeover?: boolean;
    reason?: string;
  }): Promise<BridgeCallResult<boolean>>;
  listAgentRuns(): Promise<BridgeCallResult<AgentRunSummary[]>>;
  getAgentRun(runId: string): Promise<BridgeCallResult<AgentRunDetail>>;
  buildTerminalSuggestion(input: {
    rawCommand: string;
    targetId?: string | null;
    rationale: string;
    deliveryMode: TerminalDeliveryMode;
  }): Promise<BridgeCallResult<TerminalCommandSuggestion>>;
  // Approvals
  listPendingApprovals(): Promise<BridgeCallResult<PendingApprovalsSnapshot>>;
  getApprovalDetail(
    invocationId: string,
  ): Promise<BridgeCallResult<ApprovalDetail>>;
  resolveApproval(input: {
    invocationId: string;
    decision: ApprovalDecisionAction;
    paramsHash?: string;
    confirmedConnectionName?: string;
    reason?: string;
  }): Promise<BridgeCallResult<ResolvedApprovalRecord>>;
  listResolvedApprovals(): Promise<BridgeCallResult<ResolvedApprovalRecord[]>>;
  // Audit & Anchor & Session Integrity
  searchAudit(
    input?: AuditSearchInput,
  ): Promise<BridgeCallResult<AuditSearchResponse>>;
  verifyAuditChain(): Promise<BridgeCallResult<AuditChainStatus>>;
  exportAuditAnchor(input?: {
    path?: string;
  }): Promise<BridgeCallResult<AuditAnchorExport>>;
  verifyAuditAnchor(input: {
    anchor?: AuditAnchor;
    path?: string;
  }): Promise<BridgeCallResult<AuditAnchorVerifyResult>>;
  searchSessionAudit(input?: {
    sessionId?: string;
    sessionType?: SessionType;
    principalKind?: string;
    connectionId?: string;
    environment?: BackendEnvironment;
    onlyIncomplete?: boolean;
    limit?: number;
  }): Promise<BridgeCallResult<SessionSummary[]>>;
  checkSessionIntegrity(): Promise<BridgeCallResult<SessionIntegrityReport>>;
  // MCP
  listMcpGrants(input?: {
    client?: string;
    activeOnly?: boolean;
  }): Promise<BridgeCallResult<McpOverview>>;
  grantMcpReadOnly(input: {
    client: string;
    connectionId?: string | null;
    expiresInMinutes?: number | null;
    note?: string | null;
  }): Promise<BridgeCallResult<McpGrantSummary>>;
  grantMcpCapability(input: {
    client: string;
    connectionId?: string | null;
    capabilityId: string;
    writeMode?: boolean;
    expiresInMinutes?: number | null;
    note?: string | null;
  }): Promise<BridgeCallResult<McpGrantSummary>>;
  revokeMcpGrant(grantId: string): Promise<BridgeCallResult<boolean>>;
  revokeMcpClient(client: string): Promise<BridgeCallResult<number>>;
  // Event Subscriptions
  subscribeApprovalChanged(
    handler: (event: ApprovalChangedEvent) => void,
  ): Promise<() => void>;
  subscribePtyEvent(
    handler: (event: PtyEventPayload) => void,
  ): Promise<() => void>;
  subscribeStreamEvent(
    handler: (event: StreamEventPayload) => void,
  ): Promise<() => void>;
  subscribeSessionAlert(
    handler: (alert: SessionAlert) => void,
  ): Promise<() => void>;
  subscribeAgentEvent(
    handler: (event: AgentRunEventPayload) => void,
  ): Promise<() => void>;
  subscribeAgentFinished(
    handler: (event: AgentRunFinishedPayload) => void,
  ): Promise<() => void>;
}

export function createDesktopClient(adapter: DesktopIpcAdapter): DesktopClient {
  function isDesktop(): boolean {
    try {
      return adapter.isDesktopRuntime();
    } catch {
      return false;
    }
  }

  async function call<T>(
    command: string,
    args: Record<string, unknown> | undefined,
    dependency: string,
  ): Promise<BridgeCallResult<T>> {
    if (!isDesktop()) {
      return {
        ok: false,
        unavailable: true,
        reason: BROWSER_PREVIEW_BACKEND_REASON,
        dependency,
      };
    }

    try {
      const data = await adapter.invoke<T>(command, args);
      return { ok: true, data };
    } catch (err: unknown) {
      return {
        ok: false,
        unavailable: false,
        error: normalizeBridgeError(err),
      };
    }
  }

  return {
    isDesktop,

    getRuntimeStatus() {
      return call<RuntimeStatus>(
        "get_runtime_status",
        undefined,
        "Tauri 2 运行时与 opskeel-dispatch",
      );
    },

    getActiveWorkloadStatus() {
      return call<ActiveWorkload>(
        "get_active_workload_status",
        undefined,
        "受控会话与任务负载监控",
      );
    },

    invokeCapability(input) {
      return call<InvokeCapabilityResponse>(
        "invoke_capability",
        {
          input: {
            capabilityId: input.capabilityId,
            targetId: input.targetId ?? null,
            params: input.params,
            timeoutMs: input.timeoutMs ?? null,
          },
        },
        `opskeel-dispatch (${input.capabilityId})`,
      );
    },

    async listConnections() {
      const res = await call<RawConnectionDetailDto[]>(
        "list_connections",
        undefined,
        "连接管理与系统钥匙串服务",
      );
      if (!res.ok) {
        return res;
      }
      return { ok: true, data: res.data.map(mapConnectionDto) };
    },

    async getConnection(connectionId) {
      const res = await call<RawConnectionDetailDto>(
        "get_connection",
        { connectionId },
        "连接管理服务",
      );
      if (!res.ok) {
        return res;
      }
      return { ok: true, data: mapConnectionDto(res.data) };
    },

    async createConnection(input) {
      const res = await call<RawConnectionDetailDto>(
        "create_connection",
        { input },
        "连接管理与系统钥匙串服务",
      );
      if (!res.ok) {
        return res;
      }
      return { ok: true, data: mapConnectionDto(res.data) };
    },

    async updateConnection(input) {
      const res = await call<RawConnectionDetailDto>(
        "update_connection",
        { input },
        "连接管理服务",
      );
      if (!res.ok) {
        return res;
      }
      return { ok: true, data: mapConnectionDto(res.data) };
    },

    deleteConnection(connectionId) {
      return call<boolean>(
        "delete_connection",
        { connectionId },
        "连接管理服务",
      );
    },

    async setConnectionSecret(input) {
      const res = await call<RawConnectionDetailDto>(
        "set_connection_secret",
        { input },
        "系统钥匙串凭据通道",
      );
      if (!res.ok) {
        return res;
      }
      return { ok: true, data: mapConnectionDto(res.data) };
    },

    async deleteConnectionSecret(input) {
      const res = await call<RawConnectionDetailDto>(
        "delete_connection_secret",
        { input },
        "系统钥匙串凭据通道",
      );
      if (!res.ok) {
        return res;
      }
      return { ok: true, data: mapConnectionDto(res.data) };
    },

    previewEnvironmentChanges(updates) {
      return call<EnvironmentChangePlan>(
        "preview_environment_changes",
        { input: { updates } },
        "环境标签人工守卫",
      );
    },

    setConnectionEnvironment(connectionId, target) {
      return call<EnvironmentChangeItem>(
        "set_connection_environment",
        { input: { connectionId, target } },
        "环境标签人工守卫",
      );
    },

    batchSetConnectionEnvironment(updates) {
      return call<EnvironmentChangePlan>(
        "batch_set_connection_environment",
        { input: { updates } },
        "环境标签人工守卫",
      );
    },

    previewSshConfigImport(input) {
      return call<SshConfigPreviewResponse>(
        "preview_ssh_config_import",
        { input: input ?? {} },
        "~/.ssh/config 只读解析器",
      );
    },

    async importSshEntries(entries) {
      const res = await call<RawConnectionDetailDto[]>(
        "import_ssh_entries",
        { input: { entries } },
        "SSH 配置导入服务",
      );
      if (!res.ok) {
        return res;
      }
      return { ok: true, data: res.data.map(mapConnectionDto) };
    },

    previewLegacyImport(input) {
      return call<LegacyImportPreview>(
        "preview_legacy_import",
        { input },
        "老工具连接只读解析器",
      );
    },

    async importLegacyConnections(selections) {
      const res = await call<{
        imported: RawConnectionDetailDto[];
        environmentChanges: EnvironmentChangePlan;
        pendingSecretHints: LegacyImportResponse["pendingSecretHints"];
      }>(
        "import_legacy_connections",
        { input: { selections } },
        "老工具连接导入服务",
      );
      if (!res.ok) {
        return res;
      }
      return {
        ok: true,
        data: {
          imported: res.data.imported.map(mapConnectionDto),
          environmentChanges: res.data.environmentChanges,
          pendingSecretHints: res.data.pendingSecretHints,
        },
      };
    },

    openDbSession(input) {
      return call<DbSessionInfo>(
        "open_db_session",
        { input },
        "DbSession 事务会话服务",
      );
    },

    listDbSessions() {
      return call<DbSessionInfo[]>(
        "list_db_sessions",
        undefined,
        "DbSession 事务会话服务",
      );
    },

    dbSessionBeginTx(sessionId) {
      return call<DbSessionInfo>(
        "db_session_begin_tx",
        { sessionId },
        "DbSession 事务控制",
      );
    },

    dbSessionSavepoint(sessionId, name) {
      return call<DbSessionInfo>(
        "db_session_savepoint",
        { input: { sessionId, name } },
        "DbSession 保存点控制",
      );
    },

    dbSessionRollbackToSavepoint(sessionId, name) {
      return call<DbSessionInfo>(
        "db_session_rollback_to_savepoint",
        { input: { sessionId, name } },
        "DbSession 保存点控制",
      );
    },

    dbSessionReleaseSavepoint(sessionId, name) {
      return call<DbSessionInfo>(
        "db_session_release_savepoint",
        { input: { sessionId, name } },
        "DbSession 保存点控制",
      );
    },

    dbSessionPreviewDml(sessionId, sql) {
      return call<DbSessionPreviewResponse>(
        "db_session_preview_dml",
        { input: { sessionId, sql } },
        "DbSession 无副作用写前预览",
      );
    },

    dbSessionQuery(input) {
      return call<DbSessionQueryResponse>(
        "db_session_query",
        { input },
        "DbSession 查询执行",
      );
    },

    dbSessionExecute(input) {
      return call<DbSessionExecuteResponse>(
        "db_session_execute",
        { input },
        "DbSession 写执行与回滚草稿",
      );
    },

    dbSessionCommitTx(sessionId) {
      return call<DbSessionInfo>(
        "db_session_commit_tx",
        { sessionId },
        "DbSession 事务提交",
      );
    },

    dbSessionRollbackTx(sessionId) {
      return call<DbSessionInfo>(
        "db_session_rollback_tx",
        { sessionId },
        "DbSession 事务回滚",
      );
    },

    dbSessionCancelQuery(sessionId) {
      return call<void>(
        "db_session_cancel_query",
        { sessionId },
        "DbSession 查询取消",
      );
    },

    closeDbSession(sessionId) {
      return call<void>(
        "close_db_session",
        { sessionId },
        "DbSession 关闭",
      );
    },

    openPtySession(input) {
      return call<PtySessionInfo>(
        "open_pty_session",
        { input },
        "PtySession 受控交互终端",
      );
    },

    writePtySession(input) {
      return call<void>(
        "write_pty_session",
        { input },
        "PtySession 人工键盘输入",
      );
    },

    resizePtySession(input) {
      return call<void>(
        "resize_pty_session",
        { input },
        "PtySession 终端尺寸同步",
      );
    },

    closePtySession(sessionId) {
      return call<RecordingSummary | null>(
        "close_pty_session",
        { sessionId },
        "PtySession 关闭与录像封口",
      );
    },

    listPtySessions() {
      return call<PtySessionInfo[]>(
        "list_pty_sessions",
        undefined,
        "PtySession 会话列表",
      );
    },

    captureTerminalForAi(input) {
      return call<TerminalCaptureForAi>(
        "capture_terminal_for_ai",
        { input },
        "终端单向脱敏截屏送 AI",
      );
    },

    sanitizeExcerptForAi(input) {
      return call<SanitizedExcerptForAi>(
        "sanitize_excerpt_for_ai",
        {
          input: {
            connectionId: input.connectionId ?? null,
            sourceKind: input.sourceKind,
            rawExcerpt: input.rawExcerpt,
          },
        },
        "后端强脱敏与主审计摘录服务",
      );
    },

    readPtyRecording(sessionId) {
      return call<PtyRecordingContent>(
        "read_pty_recording",
        { sessionId },
        "受信任终端录像回放服务",
      );
    },

    openTunnelSession(input) {
      return call<TunnelSessionInfo>(
        "open_tunnel_session",
        { input },
        "SSH 本地端口转发托管",
      );
    },

    listTunnelSessions() {
      return call<TunnelSessionInfo[]>(
        "list_tunnel_sessions",
        undefined,
        "SSH 本地端口转发列表",
      );
    },

    closeTunnelSession(sessionId) {
      return call<void>(
        "close_tunnel_session",
        { sessionId },
        "关闭 SSH 端口转发",
      );
    },

    closeAllTunnelSessions() {
      return call<number>(
        "close_all_tunnel_sessions",
        undefined,
        "一键停止全部 SSH 端口转发",
      );
    },

    openStreamSession(input) {
      return call<StreamSessionInfo>(
        "open_stream_session",
        { input },
        "实时服务日志流会话",
      );
    },

    listStreamSessions() {
      return call<StreamSessionInfo[]>(
        "list_stream_sessions",
        undefined,
        "实时服务日志流列表",
      );
    },

    closeStreamSession(sessionId) {
      return call<void>(
        "close_stream_session",
        { sessionId },
        "关闭实时服务日志流",
      );
    },

    listModelProviders() {
      return call<ModelProviderView[]>(
        "list_model_providers",
        undefined,
        "BYOK 模型提供方配置",
      );
    },

    saveModelProvider(input) {
      return call<ModelProviderView>(
        "save_model_provider",
        { input },
        "BYOK 模型与钥匙串凭据存储",
      );
    },

    deleteModelProvider(providerId) {
      return call<boolean>(
        "delete_model_provider",
        { providerId },
        "BYOK 模型提供方管理",
      );
    },

    setActiveModelProvider(providerId) {
      return call<ModelProviderView>(
        "set_active_model_provider",
        { providerId },
        "BYOK 激活模型切换",
      );
    },

    startAgentRun(input) {
      return call<AgentRunStarted>(
        "start_agent_run",
        { input },
        "opskeel-agent 内置 Agent 运行时",
      );
    },

    stopAgentRun(input) {
      return call<boolean>(
        "stop_agent_run",
        { input },
        "opskeel-agent 一键停止与人工接管",
      );
    },

    listAgentRuns() {
      return call<AgentRunSummary[]>(
        "list_agent_runs",
        undefined,
        "opskeel-agent 运行历史",
      );
    },

    getAgentRun(runId) {
      return call<AgentRunDetail>(
        "get_agent_run",
        { runId },
        "opskeel-agent 运行详情",
      );
    },

    buildTerminalSuggestion(input) {
      return call<TerminalCommandSuggestion>(
        "build_terminal_suggestion",
        { input },
        "ADR-002 终端建议命令守卫",
      );
    },

    listPendingApprovals() {
      return call<PendingApprovalsSnapshot>(
        "list_pending_approvals",
        undefined,
        "opskeel-policy 审批队列",
      );
    },

    getApprovalDetail(invocationId) {
      return call<ApprovalDetail>(
        "get_approval_detail",
        { invocationId },
        "opskeel-policy 审批队列",
      );
    },

    resolveApproval(input) {
      return call<ResolvedApprovalRecord>(
        "resolve_approval",
        { input },
        "opskeel-policy 审批队列",
      );
    },

    listResolvedApprovals() {
      return call<ResolvedApprovalRecord[]>(
        "list_resolved_approvals",
        undefined,
        "opskeel-policy 审批队列",
      );
    },

    searchAudit(input) {
      return call<AuditSearchResponse>(
        "search_audit",
        { input: input ?? {} },
        "meta.audit_search",
      );
    },

    verifyAuditChain() {
      return call<AuditChainStatus>(
        "verify_audit_chain",
        undefined,
        "审计链校验服务",
      );
    },

    exportAuditAnchor(input) {
      return call<AuditAnchorExport>(
        "export_audit_anchor",
        { input: input ?? {} },
        "审计外部锚点导出服务",
      );
    },

    verifyAuditAnchor(input) {
      return call<AuditAnchorVerifyResult>(
        "verify_audit_anchor",
        { input },
        "审计外部锚点校验服务",
      );
    },

    searchSessionAudit(input) {
      return call<SessionSummary[]>(
        "search_session_audit",
        { input: input ?? {} },
        "会话生命周期审计查询",
      );
    },

    checkSessionIntegrity() {
      return call<SessionIntegrityReport>(
        "check_session_integrity",
        undefined,
        "会话审计缺口与录像 SHA-256 校验",
      );
    },

    listMcpGrants(input) {
      return call<McpOverview>(
        "list_mcp_grants",
        { input: input ?? {} },
        "MCP 授权管理服务",
      );
    },

    grantMcpReadOnly(input) {
      return call<McpGrantSummary>(
        "grant_mcp_read_only",
        { input },
        "MCP 授权管理服务",
      );
    },

    grantMcpCapability(input) {
      return call<McpGrantSummary>(
        "grant_mcp_capability",
        { input },
        "MCP 单连接精细能力授权",
      );
    },

    revokeMcpGrant(grantId) {
      return call<boolean>(
        "revoke_mcp_grant",
        { grantId },
        "MCP 授权管理服务",
      );
    },

    revokeMcpClient(client) {
      return call<number>(
        "revoke_mcp_client",
        { client },
        "MCP 授权管理服务",
      );
    },

    async subscribeApprovalChanged(handler) {
      if (!isDesktop()) {
        return () => {};
      }
      try {
        return await adapter.listen<ApprovalChangedEvent>(
          EVENT_APPROVAL_CHANGED,
          handler,
        );
      } catch {
        return () => {};
      }
    },

    async subscribePtyEvent(handler) {
      if (!isDesktop()) {
        return () => {};
      }
      try {
        return await adapter.listen<PtyEventPayload>(EVENT_PTY_EVENT, handler);
      } catch {
        return () => {};
      }
    },

    async subscribeStreamEvent(handler) {
      if (!isDesktop()) {
        return () => {};
      }
      try {
        return await adapter.listen<StreamEventPayload>(
          EVENT_STREAM_EVENT,
          handler,
        );
      } catch {
        return () => {};
      }
    },

    async subscribeSessionAlert(handler) {
      if (!isDesktop()) {
        return () => {};
      }
      try {
        return await adapter.listen<SessionAlert>(EVENT_SESSION_ALERT, handler);
      } catch {
        return () => {};
      }
    },

    async subscribeAgentEvent(handler) {
      if (!isDesktop()) {
        return () => {};
      }
      try {
        return await adapter.listen<AgentRunEventPayload>(
          EVENT_AGENT_EVENT,
          handler,
        );
      } catch {
        return () => {};
      }
    },

    async subscribeAgentFinished(handler) {
      if (!isDesktop()) {
        return () => {};
      }
      try {
        return await adapter.listen<AgentRunFinishedPayload>(
          EVENT_AGENT_FINISHED,
          handler,
        );
      } catch {
        return () => {};
      }
    },
  };
}
