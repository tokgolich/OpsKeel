import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  desktopClient,
  formatEnvironmentLabel,
  formatEnvironmentTone,
  type ConnectionDetail,
  type PtyEventPayload,
  type PtySessionInfo,
  type Resource,
  type RuntimeKind,
  type StreamEventPayload,
  type TerminalCommandSuggestion,
  type TunnelSessionInfo,
} from "../../bridge";
import { FocusTrapDialog, Icon, type ResolvedTheme } from "../../shell";
import { ServiceStatusCard } from "../common/ServiceStatusCard";
import { WorkspaceTabBar } from "../workspace/WorkspaceTabBar";
import type {
  SplitPaneSide,
  SplitWorkspaceState,
  WorkspaceTab,
} from "../workspace/workspaceTabs";
import {
  consumeSequencedEvents,
  sanitizeCommandDraftForPaste,
  type SequencedEvent,
} from "./asciicast";
import { ServiceLogsPanel } from "./ServiceLogsPanel";
import { SftpPanel } from "./SftpPanel";
import { XtermTerminal, type XtermTerminalHandle } from "./XtermTerminal";

export interface ServerPageProps {
  runtime: RuntimeKind;
  splitState: SplitWorkspaceState;
  resolvedTheme: ResolvedTheme;
  codeFontSize: number;
  connectionsResource: Resource<ConnectionDetail[]>;
  ptyEvents: SequencedEvent<PtyEventPayload>[];
  streamEvents: SequencedEvent<StreamEventPayload>[];
  tunnels: TunnelSessionInfo[];
  pendingSuggestion: TerminalCommandSuggestion | null;
  onSelectTab: (tabId: string) => void;
  onCloseTab: (tabId: string) => void;
  onAddTab: () => void;
  onToggleSplit: () => void;
  onFocusPane: (side: SplitPaneSide) => void;
  onSetTabConnection: (tabId: string, conn: ConnectionDetail | null) => void;
  onPatchTab: (tabId: string, patch: Partial<Omit<WorkspaceTab, "id">>) => void;
  onTerminalFocusChange: (focused: boolean) => void;
  onOpenNewConnection: () => void;
  onOpenPortForwardModal: (connectionId?: string) => void;
  onOpenRecordingPlayer: (sessionId: string) => void;
  onSendTerminalExcerptToAi: (excerpt: string, connectionName: string) => void;
  onClearPendingSuggestion: () => void;
  onOpenAiSide: () => void;
  onJumpToAudit: (invocationId: string) => void;
  onRefreshApprovals: () => void;
  onRefreshTunnels: () => void;
  onRefreshWorkload: () => void;
  onAuditBlocked: () => void;
}

interface ServerPaneViewProps {
  paneSide: SplitPaneSide;
  isSplit: boolean;
  isFocused: boolean;
  tab: WorkspaceTab;
  runtime: RuntimeKind;
  resolvedTheme: ResolvedTheme;
  codeFontSize: number;
  connectionsResource: Resource<ConnectionDetail[]>;
  ptyEvents: SequencedEvent<PtyEventPayload>[];
  streamEvents: SequencedEvent<StreamEventPayload>[];
  tunnels: TunnelSessionInfo[];
  pendingSuggestion: TerminalCommandSuggestion | null;
  onFocus: () => void;
  onSetConnection: (conn: ConnectionDetail | null) => void;
  onPatchTab: (patch: Partial<Omit<WorkspaceTab, "id">>) => void;
  onTerminalFocusChange: (focused: boolean) => void;
  onOpenNewConnection: () => void;
  onOpenPortForwardModal: (connectionId?: string) => void;
  onOpenRecordingPlayer: (sessionId: string) => void;
  onSendTerminalExcerptToAi: (excerpt: string, connectionName: string) => void;
  onClearPendingSuggestion: () => void;
  onOpenAiSide: () => void;
  onJumpToAudit: (invocationId: string) => void;
  onRefreshApprovals: () => void;
  onRefreshTunnels: () => void;
  onRefreshWorkload: () => void;
  onAuditBlocked: () => void;
}

function ServerPaneView({
  paneSide,
  isSplit,
  isFocused,
  tab,
  runtime,
  resolvedTheme,
  codeFontSize,
  connectionsResource,
  ptyEvents,
  streamEvents,
  tunnels,
  pendingSuggestion,
  onFocus,
  onSetConnection,
  onPatchTab,
  onTerminalFocusChange,
  onOpenNewConnection,
  onOpenPortForwardModal,
  onOpenRecordingPlayer,
  onSendTerminalExcerptToAi,
  onClearPendingSuggestion,
  onOpenAiSide,
  onJumpToAudit,
  onRefreshApprovals,
  onRefreshTunnels,
  onRefreshWorkload,
  onAuditBlocked,
}: ServerPaneViewProps) {
  const isDesktop = runtime === "desktop";
  const termRef = useRef<XtermTerminalHandle | null>(null);
  const lastPtySeqRef = useRef(0);
  const ptyEventsRef = useRef(ptyEvents);
  ptyEventsRef.current = ptyEvents;

  const [hostFilter, setHostFilter] = useState("");
  const [ptySession, setPtySession] = useState<PtySessionInfo | null>(null);
  const ptySessionRef = useRef<PtySessionInfo | null>(null);
  ptySessionRef.current = ptySession;
  const [ptyFrozenReason, setPtyFrozenReason] = useState<string | null>(null);
  const [ptyError, setPtyError] = useState<string | null>(null);
  const [ptyBusy, setPtyBusy] = useState(false);
  const [lastClosedSessionId, setLastClosedSessionId] = useState<string | null>(
    null,
  );

  // Staging / Prod / Unknown 准入确认弹窗
  const [showAdmissionDialog, setShowAdmissionDialog] = useState(false);
  const [admissionChecked, setAdmissionChecked] = useState(false);
  const [admissionConnName, setAdmissionConnName] = useState("");
  const [recordStdinOptIn, setRecordStdinOptIn] = useState(false);

  // 离散 ssh.exec 快捷命令条（经策略引擎审批，不走 PTY）
  const [execCommand, setExecCommand] = useState("");
  const [execBusy, setExecBusy] = useState(false);
  const [execResult, setExecResult] = useState<{
    invocationId: string;
    output: string;
    riskLevel: string;
  } | null>(null);
  const [execError, setExecError] = useState<string | null>(null);
  const [captureFeedback, setCaptureFeedback] = useState<string | null>(null);

  const sshConnections = useMemo(() => {
    if (connectionsResource.status !== "ready") {
      return [];
    }
    const kw = hostFilter.trim().toLowerCase();
    return connectionsResource.data.filter((c) => {
      if (c.kind !== "ssh") {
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
  }, [connectionsResource, hostFilter]);

  const selectedConnection = useMemo(() => {
    if (connectionsResource.status !== "ready" || !tab.connectionId) {
      return null;
    }
    return (
      connectionsResource.data.find(
        (c) => c.ref === tab.connectionId && c.kind === "ssh",
      ) ?? null
    );
  }, [connectionsResource, tab.connectionId]);

  const requiresAdmission =
    selectedConnection !== null &&
    (selectedConnection.environment === "staging" ||
      selectedConnection.environment === "prod" ||
      selectedConnection.environment === "unlabeled");
  const requiresManualName =
    selectedConnection !== null &&
    (selectedConnection.environment === "prod" ||
      selectedConnection.environment === "unlabeled");

  // 标签目标连接或 revision 变更（切主机/改环境/删连接）时关闭本地遗留 PTY 并重置状态，避免孤儿会话阻塞更新重启
  const lastServerTabKeyRef = useRef<string>(
    `${tab.connectionId ?? "none"}#${tab.revision}`,
  );
  useEffect(() => {
    const key = `${tab.connectionId ?? "none"}#${tab.revision}`;
    if (lastServerTabKeyRef.current === key) {
      return;
    }
    lastServerTabKeyRef.current = key;
    if (
      ptySessionRef.current &&
      ptySessionRef.current.session_id !== tab.ptySessionId
    ) {
      const oldSid = ptySessionRef.current.session_id;
      ptySessionRef.current = null;
      void desktopClient.closePtySession(oldSid).then(() => onRefreshWorkload());
    }
    setPtySession(null);
    setPtyFrozenReason(null);
    setPtyError(null);
    setLastClosedSessionId(null);
    setExecResult(null);
    setExecError(null);
    setCaptureFeedback(null);
  }, [tab.connectionId, tab.revision, tab.ptySessionId, onRefreshWorkload]);

  // 基于严格单调全局序号消费来自 Tauri Event 的 PTY 输出、故障冻结告警与会话关闭事件（滑动窗口裁剪后永不卡死）
  useEffect(() => {
    if (!ptySession) {
      return;
    }
    const { fresh, nextSeq } = consumeSequencedEvents(
      ptyEvents,
      lastPtySeqRef.current,
      (ev) => ev.sessionId === ptySession.session_id,
    );
    if (nextSeq === lastPtySeqRef.current) {
      return;
    }
    lastPtySeqRef.current = nextSeq;
    if (fresh.length === 0) {
      return;
    }

    for (const ev of fresh) {
      if (ev.kind === "output" && ev.dataBase64) {
        termRef.current?.writeBase64Output(ev.dataBase64);
      } else if (ev.kind === "recording_frozen") {
        const msg =
          ev.reason ??
          "录像写入故障，已依据 ADR-002 强制冻结当前 PTY 终端会话输入";
        setPtyFrozenReason(msg);
        termRef.current?.writeNoticeLine(`\r\n[OpsKeel 安全冻结] ${msg}\r\n`);
      } else if (ev.kind === "closed") {
        const reason = ev.reason ?? "远端已关闭会话";
        termRef.current?.writeNoticeLine(`\r\n[会话结束] ${reason}\r\n`);
        setLastClosedSessionId(ptySession.session_id);
        ptySessionRef.current = null;
        setPtySession(null);
        onPatchTab({ ptySessionId: null });
        onRefreshWorkload();
      }
    }
  }, [ptyEvents, ptySession, onPatchTab, onRefreshWorkload]);

  const doOpenPty = useCallback(
    async (
      admissionConfirmed: boolean,
      confirmedConnectionName?: string,
      recordStdin = false,
    ) => {
      if (!isDesktop || !selectedConnection || ptyBusy) {
        return;
      }
      setPtyBusy(true);
      setPtyError(null);
      setPtyFrozenReason(null);
      const currentEvents = ptyEventsRef.current;
      const baselineSeq =
        currentEvents.length > 0 ? currentEvents[currentEvents.length - 1].seq : 0;
      const res = await desktopClient.openPtySession({
        connectionId: selectedConnection.ref,
        cols: 100,
        rows: 30,
        admissionConfirmed,
        confirmedConnectionName,
        recordStdin,
        stdinRiskAcknowledged: recordStdin,
      });
      setPtyBusy(false);
      if (!res.ok) {
        if (!res.unavailable && res.error.auditBlocked) onAuditBlocked();
        setPtyError(res.unavailable ? res.reason : res.error.message);
        return;
      }
      lastPtySeqRef.current = baselineSeq;
      ptySessionRef.current = res.data;
      setPtySession(res.data);
      setLastClosedSessionId(res.data.session_id);
      setShowAdmissionDialog(false);
      onPatchTab({ ptySessionId: res.data.session_id });
      termRef.current?.clear();
      termRef.current?.writeNoticeLine(
        `[OpsKeel PTY 已建立] 主机 ${selectedConnection.name} · 录像开启（仅录 stdout${
          recordStdin ? " + stdin" : ""
        }）· 会话 ${res.data.session_id.slice(0, 8)}`,
      );
      termRef.current?.focus();
      onRefreshWorkload();
    },
    [isDesktop, selectedConnection, ptyBusy, onAuditBlocked, onPatchTab, onRefreshWorkload],
  );

  function handleRequestConnectPty() {
    if (!selectedConnection) {
      return;
    }
    if (requiresAdmission) {
      setAdmissionChecked(false);
      setAdmissionConnName("");
      setRecordStdinOptIn(false);
      setPtyError(null);
      setShowAdmissionDialog(true);
      return;
    }
    void doOpenPty(true, undefined, false);
  }

  async function handleClosePty() {
    if (!ptySession) {
      return;
    }
    const sid = ptySession.session_id;
    setPtyBusy(true);
    await desktopClient.closePtySession(sid);
    setPtyBusy(false);
    setLastClosedSessionId(sid);
    setPtySession(null);
    setPtyFrozenReason(null);
    onPatchTab({ ptySessionId: null });
    onRefreshWorkload();
  }

  async function handleCaptureForAi() {
    if (!isDesktop || !selectedConnection) {
      return;
    }
    const rawExcerpt = termRef.current?.captureRecentText(120) ?? "";
    if (!rawExcerpt.trim()) {
      setCaptureFeedback("当前终端缓冲区为空，请先产生输出或选中部分文本。");
      return;
    }
    const sid = ptySession?.session_id ?? lastClosedSessionId;
    if (sid) {
      const res = await desktopClient.captureTerminalForAi({
        sessionId: sid,
        rawSnippet: rawExcerpt,
      });
      if (!res.ok) {
        if (!res.unavailable && res.error.auditBlocked) onAuditBlocked();
        setCaptureFeedback(
          `终端截屏脱敏/审计校验未通过，已阻断发送：${
            res.unavailable ? res.reason : res.error.message
          }`,
        );
        return;
      }
      onSendTerminalExcerptToAi(res.data.redacted_text, selectedConnection.name);
      setCaptureFeedback(
        `已截屏脱敏（隐藏 ${res.data.redaction_stats.redacted_patterns} 处敏感片段）并写入审计 #${res.data.audit_seq}，已附加到 AI 助手上下文。`,
      );
      onOpenAiSide();
      return;
    }
    const sanitized = await desktopClient.sanitizeExcerptForAi({
      connectionId: selectedConnection.ref,
      sourceKind: "terminal_buffer",
      rawExcerpt,
    });
    if (!sanitized.ok) {
      if (!sanitized.unavailable && sanitized.error.auditBlocked) onAuditBlocked();
      setCaptureFeedback(
        `终端缓冲区脱敏/审计校验未通过，已阻断发送：${
          sanitized.unavailable ? sanitized.reason : sanitized.error.message
        }`,
      );
      return;
    }
    onSendTerminalExcerptToAi(
      sanitized.data.redactedText,
      selectedConnection.name,
    );
    setCaptureFeedback(
      `已强脱敏（隐藏 ${sanitized.data.redactionStats.redacted_patterns} 处敏感片段）并写入审计 #${sanitized.data.auditSeq}，已附加到 AI 助手上下文。`,
    );
    onOpenAiSide();
  }

  async function handleRunDiscreteExec(cmdToRun: string) {
    const clean = cmdToRun.trim();
    if (!isDesktop || !selectedConnection || !clean || execBusy) {
      return;
    }
    setExecBusy(true);
    setExecError(null);
    const res = await desktopClient.invokeCapability({
      capabilityId: "ssh.exec",
      targetId: selectedConnection.ref,
      params: { command: clean },
      timeoutMs: 30_000,
    });
    setExecBusy(false);
    onRefreshApprovals();
    if (!res.ok) {
      if (!res.unavailable && res.error.auditBlocked) onAuditBlocked();
      setExecError(res.unavailable ? res.reason : res.error.message);
      return;
    }
    const output =
      res.data.output.body.type === "text"
        ? res.data.output.body.text
        : JSON.stringify(res.data.output.body, null, 2);
    setExecResult({
      invocationId: res.data.invocationId,
      output,
      riskLevel: res.data.riskLevel,
    });
  }

  function handlePasteDraftSafe(command: string) {
    const check = sanitizeCommandDraftForPaste(command);
    if (!check.ok) {
      setCaptureFeedback(check.reason);
      return;
    }
    if (ptySession && !ptyFrozenReason) {
      const res = termRef.current?.pasteDraftWithoutEnter(check.draft);
      if (res && !res.ok) {
        setCaptureFeedback(res.reason);
      } else {
        setCaptureFeedback(
          "已将无换行命令草稿粘贴至终端输入区（绝未自动发送回车，请人工确认后手动按 Enter）。",
        );
      }
    } else {
      setExecCommand(check.draft);
      setCaptureFeedback(
        "当前未开启交互 PTY，已将命令草稿填入离散 ssh.exec 输入栏供受控审批执行。",
      );
    }
  }

  async function handleCloseTunnel(sessionId: string) {
    await desktopClient.closeTunnelSession(sessionId);
    onRefreshTunnels();
    onRefreshWorkload();
  }

  async function handleCloseAllTunnels() {
    await desktopClient.closeAllTunnelSessions();
    onRefreshTunnels();
    onRefreshWorkload();
  }

  const hostTunnels = useMemo(() => {
    if (!selectedConnection) {
      return tunnels;
    }
    return tunnels.filter(
      (t) => t.connection_ref.id === selectedConnection.ref,
    );
  }, [tunnels, selectedConnection]);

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
    >
      <aside className="ok-pane" aria-label="SSH 服务器列表">
        <div className="ok-between ok-pane__head">
          <h3>服务器</h3>
          <button
            type="button"
            className="ok-icon-btn ok-icon-btn--sm"
            aria-label="新建 SSH 连接"
            title="新建 SSH 连接"
            onClick={onOpenNewConnection}
          >
            <Icon name="Plus" size={15} />
          </button>
        </div>

        <div className="ok-input-box ok-input-box--sm ok-pane__search">
          <Icon name="Search" size={13} className="ok-muted" />
          <input
            type="text"
            value={hostFilter}
            onChange={(e) => setHostFilter(e.target.value)}
            placeholder="搜索 SSH 主机…"
            aria-label="搜索 SSH 主机"
          />
        </div>

        {connectionsResource.status !== "ready" ? (
          <ServiceStatusCard
            compact
            resource={connectionsResource}
            title="SSH 连接列表"
          />
        ) : sshConnections.length === 0 ? (
          <p className="ok-pane__empty-hint">
            暂无 SSH 连接。可在「连接管理」新建或从 ~/.ssh/config、Xshell、SecureCRT、Termius 导入。
          </p>
        ) : (
          <div className="ok-pane-nav">
            {sshConnections.map((conn) => {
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
                  onClick={() => {
                    if (ptySession && conn.ref !== tab.connectionId) {
                      void handleClosePty();
                    }
                    onSetConnection(conn);
                  }}
                  title={`${conn.name} (${formatEnvironmentLabel(conn.environment)})`}
                >
                  <Icon name="Server" size={14} />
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
            <Icon name="SquareTerminal" size={16} className="ok-green-text" />
            <strong className="ok-clip">
              {selectedConnection ? selectedConnection.name : "未选择服务器连接"}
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
            {ptySession ? (
              <span
                className={
                  ptyFrozenReason
                    ? "ok-tag ok-tag--red"
                    : "ok-tag ok-tag--green"
                }
              >
                {ptyFrozenReason
                  ? "录像故障 · 终端已冻结"
                  : `录像中 · 仅录 stdout${
                      ptySession.record_stdin ? "+stdin" : ""
                    }`}
              </span>
            ) : (
              <span className="ok-tag ok-tag--muted">PTY 未连接</span>
            )}
          </div>

          <div className="ok-tools">
            <button
              type="button"
              className="ok-btn ok-btn--ghost ok-btn--sm ok-accent-text"
              onClick={onOpenAiSide}
            >
              <Icon name="Sparkles" size={14} />
              <span>AI 排查</span>
            </button>
            <button
              type="button"
              className="ok-btn ok-btn--secondary ok-btn--sm"
              onClick={onOpenNewConnection}
            >
              新建 SSH 连接
            </button>
          </div>
        </div>

        <div className="ok-tabs" role="tablist" aria-label="服务器工作区标签">
          {(
            [
              ["terminal", "SSH 终端"],
              ["files", "SFTP 文件"],
              ["logs", "服务日志"],
              ["forwards", `端口转发 (${hostTunnels.length})`],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={tab.serverTab === id}
              className={
                tab.serverTab === id ? "ok-tab ok-tab--on" : "ok-tab"
              }
              onClick={() => onPatchTab({ serverTab: id })}
            >
              {label}
            </button>
          ))}
        </div>

        {tab.serverTab === "terminal" && (
          <div className="ok-workspace">
            {/* 终端操作栏 */}
            <div className="ok-toolbar">
              <div className="ok-tools">
                {!ptySession ? (
                  <button
                    type="button"
                    className="ok-btn ok-btn--primary ok-btn--sm"
                    disabled={!isDesktop || !selectedConnection || ptyBusy}
                    onClick={handleRequestConnectPty}
                  >
                    <Icon name="Play" size={13} />
                    <span>
                      {ptyBusy
                        ? "建立 PTY 中…"
                        : requiresAdmission
                          ? "安全准入并打开交互终端"
                          : "打开交互终端 (PTY)"}
                    </span>
                  </button>
                ) : (
                  <button
                    type="button"
                    className="ok-btn ok-btn--danger ok-btn--sm"
                    disabled={ptyBusy}
                    onClick={() => void handleClosePty()}
                  >
                    <Icon name="Square" size={12} />
                    <span>断开终端并封存录像</span>
                  </button>
                )}

                <button
                  type="button"
                  className="ok-btn ok-btn--secondary ok-btn--sm"
                  disabled={!isDesktop || !selectedConnection}
                  onClick={() => void handleCaptureForAi()}
                  title="截取选中文本或最近输出，经后端强脱敏+审计后附给 AI 助手"
                >
                  <Icon name="Camera" size={13} />
                  <span>截屏脱敏送 AI</span>
                </button>

                {lastClosedSessionId && (
                  <button
                    type="button"
                    className="ok-btn ok-btn--ghost ok-btn--sm"
                    onClick={() => onOpenRecordingPlayer(lastClosedSessionId)}
                  >
                    <Icon name="History" size={13} />
                    <span>回放录像</span>
                  </button>
                )}
              </div>

              <span className="ok-muted ok-small">
                ADR-002：仅人工可向 PTY 输入，AI 永无 PTY 写权限
              </span>
            </div>

            {ptyFrozenReason && (
              <div className="ok-audit-block-banner" role="alert">
                <div className="ok-row ok-min-w-0">
                  <Icon name="TriangleAlert" size={16} className="ok-error-text" />
                  <strong>
                    录像故障冻结告警：{ptyFrozenReason}（输入通道已物理锁死）
                  </strong>
                </div>
                <button
                  type="button"
                  className="ok-btn ok-btn--danger ok-btn--sm"
                  onClick={() => void handleClosePty()}
                >
                  关闭冻结会话
                </button>
              </div>
            )}

            {ptyError && (
              <div className="ok-note ok-note--red ok-m-8" role="alert">
                <Icon name="TriangleAlert" size={15} />
                <span>{ptyError}</span>
              </div>
            )}

            {captureFeedback && (
              <div className="ok-inline-banner ok-inline-banner--blue" role="status">
                <Icon name="Info" size={14} />
                <span className="ok-small">{captureFeedback}</span>
                <button
                  type="button"
                  className="ok-btn ok-btn--ghost ok-btn--sm"
                  onClick={() => setCaptureFeedback(null)}
                >
                  关闭
                </button>
              </div>
            )}

            {/* 来自 AI 助手的建议命令安全卡片（绝不允许一键回车直发 PTY） */}
            {pendingSuggestion && (
              <div className="ok-inline-banner ok-inline-banner--amber">
                <div className="ok-stack-sm ok-min-w-0 ok-flex-1">
                  <div className="ok-row ok-wrap-gap">
                    <Icon name="Sparkles" size={14} className="ok-amber-text" />
                    <strong className="ok-small">AI 建议命令（禁止直发 PTY 回车）</strong>
                    <span
                      className={`ok-tag ok-tag--${
                        pendingSuggestion.risk_assessment.level === "L3" ||
                        pendingSuggestion.risk_assessment.level === "L4"
                          ? "red"
                          : pendingSuggestion.risk_assessment.level === "L2"
                            ? "amber"
                            : "green"
                      }`}
                    >
                      风险 {pendingSuggestion.risk_assessment.level}
                    </span>
                    <span className="ok-tag ok-tag--muted">
                      auto_execute_in_pty: false
                    </span>
                  </div>
                  <code className="ok-mono ok-small">
                    {pendingSuggestion.command_draft}
                  </code>
                </div>
                <div className="ok-tools">
                  <button
                    type="button"
                    className="ok-btn ok-btn--primary ok-btn--sm"
                    disabled={!isDesktop || !selectedConnection || execBusy}
                    onClick={() =>
                      void handleRunDiscreteExec(
                        pendingSuggestion.command_draft,
                      )
                    }
                  >
                    离散 ssh.exec 审批执行
                  </button>
                  <button
                    type="button"
                    className="ok-btn ok-btn--secondary ok-btn--sm"
                    disabled={
                      pendingSuggestion.command_draft.includes("\n") ||
                      pendingSuggestion.command_draft.includes("\r")
                    }
                    title="仅粘贴无换行草稿到终端输入区，绝不自动按回车"
                    onClick={() =>
                      handlePasteDraftSafe(pendingSuggestion.command_draft)
                    }
                  >
                    无换行草稿粘贴
                  </button>
                  <button
                    type="button"
                    className="ok-icon-btn ok-icon-btn--sm"
                    aria-label="关闭建议命令"
                    onClick={onClearPendingSuggestion}
                  >
                    <Icon name="X" size={13} />
                  </button>
                </div>
              </div>
            )}

            {/* 真 xterm.js 终端区域 */}
            <div className="ok-xterm-container">
              <XtermTerminal
                ref={termRef}
                sessionId={ptySession?.session_id ?? null}
                disabled={!ptySession}
                frozen={ptyFrozenReason !== null}
                resolvedTheme={resolvedTheme}
                fontSize={codeFontSize}
                onSendInputBase64={(dataBase64) => {
                  if (ptySession && !ptyFrozenReason) {
                    void desktopClient.writePtySession({
                      sessionId: ptySession.session_id,
                      dataBase64,
                    });
                  }
                }}
                onResize={(cols, rows) => {
                  if (ptySession) {
                    void desktopClient.resizePtySession({
                      sessionId: ptySession.session_id,
                      cols,
                      rows,
                    });
                  }
                }}
                onFocusChange={onTerminalFocusChange}
              />
            </div>

            {/* 离散 ssh.exec 受控命令栏（单条命令走策略引擎审批与审计） */}
            <div className="ok-exec-bar">
              <div className="ok-row ok-full-width">
                <span className="ok-tag ok-tag--blue">ssh.exec</span>
                <input
                  type="text"
                  className="ok-text-input ok-mono ok-flex-1"
                  value={execCommand}
                  onChange={(e) => setExecCommand(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && !e.shiftKey) {
                      e.preventDefault();
                      void handleRunDiscreteExec(execCommand);
                    }
                  }}
                  placeholder={
                    selectedConnection
                      ? `向 ${selectedConnection.name} 发起离散受控命令（经策略引擎风险分级与审计，非 PTY）`
                      : "请先选择 SSH 主机"
                  }
                  disabled={!isDesktop || !selectedConnection}
                  aria-label="离散 ssh.exec 命令输入"
                />
                <button
                  type="button"
                  className="ok-btn ok-btn--secondary ok-btn--sm"
                  disabled={
                    !isDesktop ||
                    !selectedConnection ||
                    !execCommand.trim() ||
                    execBusy
                  }
                  onClick={() => void handleRunDiscreteExec(execCommand)}
                >
                  <Icon name="Play" size={13} />
                  <span>{execBusy ? "执行中…" : "受控执行"}</span>
                </button>
              </div>

              {execError && (
                <div className="ok-note ok-note--red ok-mt-6" role="alert">
                  <Icon name="TriangleAlert" size={14} />
                  <span className="ok-small">{execError}</span>
                </div>
              )}

              {execResult && (
                <div className="ok-inset ok-mt-6">
                  <div className="ok-between">
                    <span className="ok-small">
                      离散执行返回 · 风险 {execResult.riskLevel}
                    </span>
                    <button
                      type="button"
                      className="ok-btn ok-btn--ghost ok-btn--sm"
                      onClick={() => onJumpToAudit(execResult.invocationId)}
                    >
                      <Icon name="ScrollText" size={12} />
                      <span className="ok-mono">
                        审计 {execResult.invocationId.slice(0, 8)}
                      </span>
                    </button>
                  </div>
                  <pre className="ok-license-pre ok-max-h-160 ok-mt-4">
                    {execResult.output || "（无标准输出）"}
                  </pre>
                </div>
              )}
            </div>
          </div>
        )}

        {tab.serverTab === "files" && (
          <SftpPanel
            runtime={runtime}
            connection={selectedConnection}
            onJumpToAudit={onJumpToAudit}
            onRefreshApprovals={onRefreshApprovals}
            onAuditBlocked={onAuditBlocked}
          />
        )}

        {tab.serverTab === "logs" && (
          <ServiceLogsPanel
            runtime={runtime}
            connection={selectedConnection}
            streamEvents={streamEvents}
            onRefreshWorkload={onRefreshWorkload}
            onJumpToAudit={onJumpToAudit}
            onSendLogsToAi={(excerpt) => {
              onSendTerminalExcerptToAi(
                excerpt,
                selectedConnection?.name ?? "SSH 日志",
              );
              onOpenAiSide();
            }}
            onAuditBlocked={onAuditBlocked}
          />
        )}

        {tab.serverTab === "forwards" && (
          <div className="ok-page-scroll">
            <div className="ok-pad ok-stack">
              <div className="ok-between ok-wrap-gap">
                <div>
                  <h2>本地端口转发托管</h2>
                  <p className="ok-muted ok-small">
                    强制默认绑定本机回环地址 <code>127.0.0.1</code>，禁止对外部网卡开放；关闭会话或退出应用时自动清理全部隧道。
                  </p>
                </div>
                <div className="ok-tools">
                  {tunnels.length > 0 && isDesktop && (
                    <button
                      type="button"
                      className="ok-btn ok-btn--danger ok-btn--sm"
                      onClick={() => void handleCloseAllTunnels()}
                    >
                      一键停止全部 ({tunnels.length})
                    </button>
                  )}
                  <button
                    type="button"
                    className="ok-btn ok-btn--primary ok-btn--sm"
                    disabled={!isDesktop}
                    onClick={() =>
                      onOpenPortForwardModal(selectedConnection?.ref)
                    }
                  >
                    <Icon name="Plus" size={14} />
                    <span>新建本地转发</span>
                  </button>
                </div>
              </div>

              <div className="ok-note ok-note--blue">
                <Icon name="LockKeyhole" size={16} />
                <div>
                  <strong>127.0.0.1 仅本机回环安全约束</strong>
                  <p className="ok-small">
                    后端 <code>TunnelSession</code> 默认且严格校验监听地址为{" "}
                    <code>127.0.0.1</code>（仅限本机访问），并拒绝通过 MCP 暴露任何端口转发控制能力。
                  </p>
                </div>
              </div>

              <div className="ok-card ok-card--flush">
                <div className="ok-results-scroll">
                  <table className="ok-data-table">
                    <thead>
                      <tr>
                        <th>会话 ID</th>
                        <th>本地监听 (127.0.0.1)</th>
                        <th>远端目标</th>
                        <th>环境</th>
                        <th>操作</th>
                      </tr>
                    </thead>
                    <tbody>
                      {hostTunnels.length === 0 ? (
                        <tr className="ok-data-table__empty-row">
                          <td colSpan={5}>
                            当前无活跃端口转发隧道。点击「新建本地转发」创建受控环回隧道。
                          </td>
                        </tr>
                      ) : (
                        hostTunnels.map((tunnel) => (
                          <tr key={tunnel.session_id}>
                            <td className="ok-mono">
                              {tunnel.session_id.slice(0, 8)}
                            </td>
                            <td className="ok-mono ok-accent-text">
                              {tunnel.local_addr}
                            </td>
                            <td className="ok-mono">
                              {tunnel.remote_host}:{tunnel.remote_port}
                            </td>
                            <td>
                              <span className="ok-tag ok-tag--blue">
                                {tunnel.environment}
                              </span>
                            </td>
                            <td>
                              <button
                                type="button"
                                className="ok-btn ok-btn--danger ok-btn--sm"
                                onClick={() =>
                                  void handleCloseTunnel(tunnel.session_id)
                                }
                              >
                                停止转发
                              </button>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          </div>
        )}

        <div className="ok-workfoot">
          <span className="ok-mono">
            {selectedConnection
              ? `SSH · ${selectedConnection.name}${
                  ptySession
                    ? ` · PTY ${ptySession.session_id.slice(0, 8)}`
                    : " · 离散模式"
                }`
              : "SSH · 未选主机"}
          </span>
          <span className="ok-muted">
            会话隔离 · rev #{tab.revision} · 活跃隧道 {hostTunnels.length}
          </span>
        </div>
      </div>

      {/* 预发 / 生产 / 未标注环境 PTY 安全准入确认弹窗 */}
      {showAdmissionDialog && selectedConnection && (
        <FocusTrapDialog
          title={`交互终端准入确认 · ${selectedConnection.name}`}
          subtitle={`目标环境：${formatEnvironmentLabel(selectedConnection.environment)} · 遵循 ADR-002 强准入与录像审计`}
          onClose={() => setShowAdmissionDialog(false)}
          footer={
            <div className="ok-tools ok-tools--end">
              <button
                type="button"
                className="ok-btn ok-btn--secondary"
                onClick={() => setShowAdmissionDialog(false)}
              >
                取消
              </button>
              <button
                type="button"
                className="ok-btn ok-btn--primary"
                disabled={
                  ptyBusy ||
                  !admissionChecked ||
                  (requiresManualName &&
                    admissionConnName !== selectedConnection.name)
                }
                onClick={() =>
                  void doOpenPty(
                    true,
                    requiresManualName ? admissionConnName : undefined,
                    recordStdinOptIn,
                  )
                }
              >
                {ptyBusy ? "开启中…" : "确认开启受控 PTY 终端"}
              </button>
            </div>
          }
        >
          <div className="ok-stack">
            <div className="ok-note ok-note--amber">
              <Icon name="ShieldCheck" size={16} />
              <div>
                <strong>交互终端全程开启 asciicast v2 录像审计</strong>
                <p className="ok-small">
                  默认仅录制终端输出（stdout），避免记录您在 sudo/mysql 提示符下输入的口令；若录像写入故障，终端将被立即冻结锁死。
                </p>
              </div>
            </div>

            <label className="ok-row ok-small">
              <input
                type="checkbox"
                checked={admissionChecked}
                onChange={(e) => setAdmissionChecked(e.target.checked)}
              />
              <span>
                我已核对目标主机与环境，确认以人工身份进入交互式终端会话。
              </span>
            </label>

            {requiresManualName && (
              <label className="ok-field">
                <span>
                  生产 / 未标注环境须手动输入完整连接名{" "}
                  <code>{selectedConnection.name}</code>
                </span>
                <input
                  type="text"
                  value={admissionConnName}
                  onChange={(e) => setAdmissionConnName(e.target.value)}
                  placeholder={`请输入 ${selectedConnection.name}`}
                  autoComplete="off"
                />
              </label>
            )}

            <label className="ok-row ok-small">
              <input
                type="checkbox"
                checked={recordStdinOptIn}
                onChange={(e) => setRecordStdinOptIn(e.target.checked)}
              />
              <span className="ok-muted">
                （可选）同时录制键盘输入 stdin（注意：若在终端内明文键入密码可能落入本地录像文件）
              </span>
            </label>
          </div>
        </FocusTrapDialog>
      )}
    </div>
  );
}

export function ServerPage({
  runtime,
  splitState,
  resolvedTheme,
  codeFontSize,
  connectionsResource,
  ptyEvents,
  streamEvents,
  tunnels,
  pendingSuggestion,
  onSelectTab,
  onCloseTab,
  onAddTab,
  onToggleSplit,
  onFocusPane,
  onSetTabConnection,
  onPatchTab,
  onTerminalFocusChange,
  onOpenNewConnection,
  onOpenPortForwardModal,
  onOpenRecordingPlayer,
  onSendTerminalExcerptToAi,
  onClearPendingSuggestion,
  onOpenAiSide,
  onJumpToAudit,
  onRefreshApprovals,
  onRefreshTunnels,
  onRefreshWorkload,
  onAuditBlocked,
}: ServerPageProps) {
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
        label="服务器跨主机多标签栏"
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
          <ServerPaneView
            key={leftTab.id}
            paneSide="left"
            isSplit={Boolean(rightTab)}
            isFocused={!rightTab || splitState.focusedPane === "left"}
            tab={leftTab}
            runtime={runtime}
            resolvedTheme={resolvedTheme}
            codeFontSize={codeFontSize}
            connectionsResource={connectionsResource}
            ptyEvents={ptyEvents}
            streamEvents={streamEvents}
            tunnels={tunnels}
            pendingSuggestion={pendingSuggestion}
            onFocus={() => onFocusPane("left")}
            onSetConnection={(conn) => onSetTabConnection(leftTab.id, conn)}
            onPatchTab={(patch) => onPatchTab(leftTab.id, patch)}
            onTerminalFocusChange={onTerminalFocusChange}
            onOpenNewConnection={onOpenNewConnection}
            onOpenPortForwardModal={onOpenPortForwardModal}
            onOpenRecordingPlayer={onOpenRecordingPlayer}
            onSendTerminalExcerptToAi={onSendTerminalExcerptToAi}
            onClearPendingSuggestion={onClearPendingSuggestion}
            onOpenAiSide={onOpenAiSide}
            onJumpToAudit={onJumpToAudit}
            onRefreshApprovals={onRefreshApprovals}
            onRefreshTunnels={onRefreshTunnels}
            onRefreshWorkload={onRefreshWorkload}
            onAuditBlocked={onAuditBlocked}
          />
        )}

        {rightTab && (
          <ServerPaneView
            key={rightTab.id}
            paneSide="right"
            isSplit={true}
            isFocused={splitState.focusedPane === "right"}
            tab={rightTab}
            runtime={runtime}
            resolvedTheme={resolvedTheme}
            codeFontSize={codeFontSize}
            connectionsResource={connectionsResource}
            ptyEvents={ptyEvents}
            streamEvents={streamEvents}
            tunnels={tunnels}
            pendingSuggestion={pendingSuggestion}
            onFocus={() => onFocusPane("right")}
            onSetConnection={(conn) => onSetTabConnection(rightTab.id, conn)}
            onPatchTab={(patch) => onPatchTab(rightTab.id, patch)}
            onTerminalFocusChange={onTerminalFocusChange}
            onOpenNewConnection={onOpenNewConnection}
            onOpenPortForwardModal={onOpenPortForwardModal}
            onOpenRecordingPlayer={onOpenRecordingPlayer}
            onSendTerminalExcerptToAi={onSendTerminalExcerptToAi}
            onClearPendingSuggestion={onClearPendingSuggestion}
            onOpenAiSide={onOpenAiSide}
            onJumpToAudit={onJumpToAudit}
            onRefreshApprovals={onRefreshApprovals}
            onRefreshTunnels={onRefreshTunnels}
            onRefreshWorkload={onRefreshWorkload}
            onAuditBlocked={onAuditBlocked}
          />
        )}
      </div>
    </div>
  );
}

export interface PortForwardModalProps {
  runtime: RuntimeKind;
  connections: ConnectionDetail[];
  initialConnectionId?: string;
  onCreated: () => void;
  onClose: () => void;
}

export function PortForwardModal({
  runtime,
  connections,
  initialConnectionId,
  onCreated,
  onClose,
}: PortForwardModalProps) {
  const sshConnections = connections.filter((c) => c.kind === "ssh");
  const [connectionId, setConnectionId] = useState(
    initialConnectionId ?? sshConnections[0]?.ref ?? "",
  );
  const [localPort, setLocalPort] = useState("0");
  const [remoteHost, setRemoteHost] = useState("127.0.0.1");
  const [remotePort, setRemotePort] = useState("3000");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const isDesktop = runtime === "desktop";

  async function handleCreate() {
    if (!isDesktop || !connectionId || busy) {
      return;
    }
    const lPort = Number(localPort);
    const rPort = Number(remotePort);
    if (!Number.isInteger(lPort) || lPort < 0 || lPort > 65535) {
      setError("本地端口需为 0–65535（0 表示系统自动分配空闲端口）。");
      return;
    }
    if (!Number.isInteger(rPort) || rPort < 1 || rPort > 65535) {
      setError("远端端口需为 1–65535。");
      return;
    }
    setBusy(true);
    setError(null);
    const res = await desktopClient.openTunnelSession({
      connectionId,
      bindHost: "127.0.0.1",
      localPort: lPort,
      remoteHost: remoteHost.trim() || "127.0.0.1",
      remotePort: rPort,
    });
    setBusy(false);
    if (!res.ok) {
      setError(res.unavailable ? res.reason : res.error.message);
      return;
    }
    onCreated();
    onClose();
  }

  return (
    <FocusTrapDialog
      title="新建本地端口转发"
      subtitle="默认严格绑定 127.0.0.1 本机回环地址，绝不暴露至局域网或公网"
      onClose={onClose}
      footer={
        <div className="ok-tools ok-tools--end">
          <button
            type="button"
            className="ok-btn ok-btn--secondary"
            onClick={onClose}
          >
            取消
          </button>
          <button
            type="button"
            className="ok-btn ok-btn--primary"
            disabled={!isDesktop || !connectionId || busy}
            onClick={() => void handleCreate()}
          >
            {busy ? "创建中…" : "创建 127.0.0.1 本地转发"}
          </button>
        </div>
      }
    >
      <div className="ok-stack">
        <label className="ok-field">
          <span>SSH 跳板 / 目标主机 *</span>
          <select
            value={connectionId}
            onChange={(e) => setConnectionId(e.target.value)}
          >
            {sshConnections.length === 0 ? (
              <option value="">暂无可用 SSH 连接</option>
            ) : (
              sshConnections.map((c) => (
                <option key={c.ref} value={c.ref}>
                  {c.name}（{formatEnvironmentLabel(c.environment)}）
                </option>
              ))
            )}
          </select>
        </label>

        <div className="ok-fields-grid">
          <label className="ok-field">
            <span>本地端口（固定 127.0.0.1，0=自动）</span>
            <input
              type="number"
              min={0}
              max={65535}
              value={localPort}
              onChange={(e) => setLocalPort(e.target.value)}
            />
          </label>
          <label className="ok-field">
            <span>远端目标主机</span>
            <input
              type="text"
              value={remoteHost}
              onChange={(e) => setRemoteHost(e.target.value)}
            />
          </label>
        </div>

        <label className="ok-field">
          <span>远端目标端口</span>
          <input
            type="number"
            min={1}
            max={65535}
            value={remotePort}
            onChange={(e) => setRemotePort(e.target.value)}
          />
        </label>

        {error && (
          <div className="ok-note ok-note--red" role="alert">
            <Icon name="TriangleAlert" size={15} />
            <span>{error}</span>
          </div>
        )}

        <div className="ok-note ok-note--blue">
          <Icon name="LockKeyhole" size={15} />
          <span>
            隧道生命周期由桌面端托管，可在「服务器 → 端口转发」随时停止，退出应用时自动全量关闭。
          </span>
        </div>
      </div>
    </FocusTrapDialog>
  );
}
