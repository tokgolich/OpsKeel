import type {
  ApprovalChangedEvent,
  ApprovalDecisionAction,
  ApprovalDetail,
  AuditChainStatus,
  AuditSearchInput,
  AuditSearchResponse,
  BackendConnectionKind,
  BackendEnvironment,
  BridgeError,
  ConnectionDetail,
  ConnectionKind,
  CreateConnectionPayload,
  EnvironmentChangeItem,
  EnvironmentChangePlan,
  EnvironmentTag,
  InvokeCapabilityResponse,
  McpGrantSummary,
  McpOverview,
  PendingApprovalsSnapshot,
  RawConnectionDetailDto,
  ResolvedApprovalRecord,
  RuntimeStatus,
  SecretKind,
  SshConfigEntry,
  SshConfigPreviewResponse,
  UpdateConnectionPayload,
} from "./types";

/** 审计写入失败时的固定全局阻断告警文案（docs/frontend-shell.md §5）。 */
export const AUDIT_WRITE_FAILED_BANNER =
  "审计写入失败，无法确认最终状态。请核对后再操作。";

/** 浏览器预览模式下业务通道的诚实未接入说明。 */
export const BROWSER_PREVIEW_BACKEND_REASON =
  "当前处于浏览器预览模式，未连接 Tauri 桌面后端服务（不伪造任何连接、查询、审批或审计数据）。";

export const EVENT_APPROVAL_CHANGED = "opskeel://approval-changed";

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

/** 判断更新器当前是否允许静默重启（有待处理审批或活跃请求时必须阻断，停在 ready-to-restart）。 */
export function canRestartForUpdate(state: {
  pendingApprovalCount: number;
  activeRequestCount: number;
}): boolean {
  return state.pendingApprovalCount <= 0 && state.activeRequestCount <= 0;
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
  searchAudit(
    input?: AuditSearchInput,
  ): Promise<BridgeCallResult<AuditSearchResponse>>;
  verifyAuditChain(): Promise<BridgeCallResult<AuditChainStatus>>;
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
  revokeMcpGrant(grantId: string): Promise<BridgeCallResult<boolean>>;
  revokeMcpClient(client: string): Promise<BridgeCallResult<number>>;
  subscribeApprovalChanged(
    handler: (event: ApprovalChangedEvent) => void,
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
  };
}
