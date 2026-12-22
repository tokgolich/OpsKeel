import { useEffect, useMemo, useRef, useState } from "react";
import {
  desktopClient,
  type ConnectionDetail,
  type RuntimeKind,
  type StreamEventPayload,
  type StreamSessionInfo,
} from "../../bridge";
import { Icon } from "../../shell";
import { consumeSequencedEvents, type SequencedEvent } from "./asciicast";

export interface ServiceLogsPanelProps {
  runtime: RuntimeKind;
  connection: ConnectionDetail | null;
  streamEvents: SequencedEvent<StreamEventPayload>[];
  onRefreshWorkload: () => void;
  onJumpToAudit: (invocationId: string) => void;
  onSendLogsToAi: (excerpt: string) => void;
  onAuditBlocked?: () => void;
}

export function ServiceLogsPanel({
  runtime,
  connection,
  streamEvents,
  onRefreshWorkload,
  onJumpToAudit,
  onSendLogsToAi,
  onAuditBlocked,
}: ServiceLogsPanelProps) {
  const [logPath, setLogPath] = useState("/var/log/syslog");
  const [tailLines, setTailLines] = useState("200");
  const [grepPattern, setGrepPattern] = useState("");
  const [filterKeyword, setFilterKeyword] = useState("");
  const [levelFilter, setLevelFilter] = useState<"all" | "warn" | "error">(
    "all",
  );

  const [lines, setLines] = useState<string[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [sendAiBusy, setSendAiBusy] = useState(false);
  const [sendAiFeedback, setSendAiFeedback] = useState<string | null>(null);
  const [lastInvocationId, setLastInvocationId] = useState<string | null>(null);
  const [activeStream, setActiveStream] = useState<StreamSessionInfo | null>(
    null,
  );
  const activeStreamRef = useRef<StreamSessionInfo | null>(null);
  activeStreamRef.current = activeStream;
  const lastSeqRef = useRef(0);
  const streamEventsRef = useRef(streamEvents);
  streamEventsRef.current = streamEvents;
  const lastConnRef = useRef<string | null>(connection?.ref ?? null);

  const isDesktop = runtime === "desktop";

  // 切换主机或卸载面板时自动关闭实时日志流，防止残留 StreamSession 阻塞更新重启
  useEffect(() => {
    const currentRef = connection?.ref ?? null;
    if (lastConnRef.current !== currentRef) {
      lastConnRef.current = currentRef;
      if (activeStreamRef.current) {
        const sid = activeStreamRef.current.session_id;
        activeStreamRef.current = null;
        setActiveStream(null);
        void desktopClient.closeStreamSession(sid).then(() => onRefreshWorkload());
      }
      setLines([]);
      setError(null);
      setSendAiFeedback(null);
    }
  }, [connection?.ref, onRefreshWorkload]);

  useEffect(() => {
    return () => {
      if (activeStreamRef.current) {
        const sid = activeStreamRef.current.session_id;
        activeStreamRef.current = null;
        void desktopClient.closeStreamSession(sid).then(() => onRefreshWorkload());
      }
    };
  }, [onRefreshWorkload]);

  // 基于严格单调全局序号消费来自后端的实时 StreamSession 推送行（滑动窗口裁剪后永不卡死）
  useEffect(() => {
    if (!activeStream) {
      return;
    }
    const { fresh, nextSeq } = consumeSequencedEvents(
      streamEvents,
      lastSeqRef.current,
      (ev) => ev.sessionId === activeStream.session_id,
    );
    if (nextSeq === lastSeqRef.current) {
      return;
    }
    lastSeqRef.current = nextSeq;
    if (fresh.length === 0) {
      return;
    }

    const appended: string[] = [];
    let closed = false;
    for (const ev of fresh) {
      if (ev.event.kind === "lines") {
        appended.push(...ev.event.lines);
      } else if (ev.event.kind === "error") {
        appended.push(`[流错误] ${ev.event.detail}`);
      } else if (ev.event.kind === "closed") {
        closed = true;
        if (ev.event.reason) {
          appended.push(`[流已关闭] ${ev.event.reason}`);
        }
      }
    }
    if (appended.length > 0) {
      setLines((prev) => [...prev, ...appended].slice(-3000));
    }
    if (closed) {
      activeStreamRef.current = null;
      setActiveStream(null);
      onRefreshWorkload();
    }
  }, [streamEvents, activeStream, onRefreshWorkload]);

  async function runTailOnce() {
    if (!isDesktop || !connection || !logPath.trim()) {
      return;
    }
    setLoading(true);
    setError(null);
    const res = await desktopClient.invokeCapability({
      capabilityId: "ssh.tail_log",
      targetId: connection.ref,
      params: {
        path: logPath.trim(),
        lines: Math.max(10, Math.min(2000, Number(tailLines) || 200)),
        grep: grepPattern.trim() || undefined,
      },
      timeoutMs: 15_000,
    });
    setLoading(false);
    if (!res.ok) {
      if (!res.unavailable && res.error.auditBlocked) onAuditBlocked?.();
      setError(res.unavailable ? res.reason : res.error.message);
      return;
    }
    setLastInvocationId(res.data.invocationId);
    const text =
      res.data.output.body.type === "text" ? res.data.output.body.text : "";
    setLines(text ? text.split(/\r?\n/) : []);
  }

  async function startLiveStream() {
    if (!isDesktop || !connection || !logPath.trim() || activeStream) {
      return;
    }
    setError(null);
    const currentEvents = streamEventsRef.current;
    const baselineSeq =
      currentEvents.length > 0 ? currentEvents[currentEvents.length - 1].seq : 0;
    const res = await desktopClient.openStreamSession({
      connectionId: connection.ref,
      path: logPath.trim(),
      initialLines: Math.max(10, Math.min(500, Number(tailLines) || 100)),
      grep: grepPattern.trim() || undefined,
    });
    if (!res.ok) {
      if (!res.unavailable && res.error.auditBlocked) onAuditBlocked?.();
      setError(res.unavailable ? res.reason : res.error.message);
      return;
    }
    lastSeqRef.current = baselineSeq;
    activeStreamRef.current = res.data;
    setActiveStream(res.data);
    onRefreshWorkload();
  }

  async function stopLiveStream() {
    if (!activeStream) {
      return;
    }
    const sid = activeStream.session_id;
    activeStreamRef.current = null;
    setActiveStream(null);
    await desktopClient.closeStreamSession(sid);
    onRefreshWorkload();
  }

  async function handleSendLogsToAi() {
    if (!isDesktop || !connection || filteredLines.length === 0 || sendAiBusy) {
      return;
    }
    setSendAiBusy(true);
    setError(null);
    setSendAiFeedback(null);
    const rawExcerpt = filteredLines.slice(-80).join("\n");
    const res = await desktopClient.sanitizeExcerptForAi({
      connectionId: connection.ref,
      sourceKind: "service_log",
      rawExcerpt,
    });
    setSendAiBusy(false);
    if (!res.ok) {
      if (!res.unavailable && res.error.auditBlocked) onAuditBlocked?.();
      setError(
        `送 AI 前脱敏/审计校验未通过，已阻断发送：${
          res.unavailable ? res.reason : res.error.message
        }`,
      );
      return;
    }
    onSendLogsToAi(res.data.redactedText);
    setSendAiFeedback(
      `已强脱敏（隐藏 ${res.data.redactionStats.redacted_patterns} 处敏感片段）并写入审计 #${res.data.auditSeq}，已送入 AI 上下文。`,
    );
  }

  const filteredLines = useMemo(() => {
    const kw = filterKeyword.trim().toLowerCase();
    return lines.filter((line) => {
      const lower = line.toLowerCase();
      if (levelFilter === "error" && !/(error|err|fatal|panic|exception)/i.test(line)) {
        return false;
      }
      if (levelFilter === "warn" && !/(warn|error|err|fatal)/i.test(line)) {
        return false;
      }
      if (kw && !lower.includes(kw)) {
        return false;
      }
      return true;
    });
  }, [lines, filterKeyword, levelFilter]);

  if (!connection) {
    return (
      <div className="ok-pad">
        <p className="ok-muted ok-small">
          请先在左侧选择 SSH 服务器连接，支持 <code>ssh.tail_log</code> 快照拉取与{" "}
          <code>StreamSession</code> 实时日志跟踪。
        </p>
      </div>
    );
  }

  return (
    <div className="ok-workspace">
      <div className="ok-toolbar">
        <div className="ok-tools ok-flex-1">
          <input
            type="text"
            className="ok-text-input ok-mono ok-flex-1"
            value={logPath}
            onChange={(e) => setLogPath(e.target.value)}
            placeholder="/var/log/nginx/error.log"
            aria-label="日志文件路径"
          />
          <input
            type="number"
            className="ok-text-input ok-w-72"
            value={tailLines}
            min={10}
            max={2000}
            onChange={(e) => setTailLines(e.target.value)}
            aria-label="尾部行数"
            title="拉取尾部行数"
          />
          <input
            type="text"
            className="ok-text-input ok-w-140"
            value={grepPattern}
            onChange={(e) => setGrepPattern(e.target.value)}
            placeholder="远端 grep (可选)"
            aria-label="远端 grep 关键字"
          />
          <button
            type="button"
            className="ok-btn ok-btn--secondary ok-btn--sm"
            disabled={!isDesktop || loading}
            onClick={() => void runTailOnce()}
          >
            <Icon name="RefreshCw" size={13} />
            <span>{loading ? "拉取中…" : "拉取快照"}</span>
          </button>
          {!activeStream ? (
            <button
              type="button"
              className="ok-btn ok-btn--primary ok-btn--sm"
              disabled={!isDesktop}
              onClick={() => void startLiveStream()}
            >
              <Icon name="Play" size={13} />
              <span>实时跟踪 (Stream)</span>
            </button>
          ) : (
            <button
              type="button"
              className="ok-btn ok-btn--danger ok-btn--sm"
              onClick={() => void stopLiveStream()}
            >
              <Icon name="Square" size={12} />
              <span>停止跟踪</span>
            </button>
          )}
        </div>
      </div>

      <div className="ok-toolbar">
        <div className="ok-tools">
          <div className="ok-input-box ok-input-box--sm">
            <Icon name="Search" size={13} className="ok-muted" />
            <input
              type="text"
              value={filterKeyword}
              onChange={(e) => setFilterKeyword(e.target.value)}
              placeholder="本地关键词筛选…"
              aria-label="本地关键词筛选日志"
            />
          </div>
          <div className="ok-seg" role="group" aria-label="日志级别筛选">
            {(
              [
                ["all", "全部"],
                ["warn", "警告+"],
                ["error", "错误"],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                className={
                  levelFilter === id
                    ? "ok-seg__btn ok-seg__btn--on"
                    : "ok-seg__btn"
                }
                onClick={() => setLevelFilter(id)}
              >
                {label}
              </button>
            ))}
          </div>
          {activeStream && (
            <span className="ok-tag ok-tag--green">
              实时跟踪中 · {activeStream.session_id.slice(0, 8)}
            </span>
          )}
        </div>

        <div className="ok-tools">
          {lastInvocationId && (
            <button
              type="button"
              className="ok-btn ok-btn--ghost ok-btn--sm"
              onClick={() => onJumpToAudit(lastInvocationId)}
            >
              <Icon name="ScrollText" size={13} />
              <span className="ok-mono">审计 {lastInvocationId.slice(0, 8)}</span>
            </button>
          )}
          <button
            type="button"
            className="ok-btn ok-btn--secondary ok-btn--sm ok-accent-text"
            disabled={!isDesktop || filteredLines.length === 0 || sendAiBusy}
            onClick={() => void handleSendLogsToAi()}
          >
            <Icon name="Sparkles" size={13} />
            <span>{sendAiBusy ? "脱敏校验中…" : "脱敏送 AI 排查"}</span>
          </button>
        </div>
      </div>

      {sendAiFeedback && (
        <div className="ok-note ok-note--blue ok-m-12" role="status">
          <Icon name="ShieldCheck" size={15} />
          <span>{sendAiFeedback}</span>
        </div>
      )}

      {error && (
        <div className="ok-note ok-note--red ok-m-12" role="alert">
          <Icon name="TriangleAlert" size={15} />
          <span>{error}</span>
        </div>
      )}

      <div className="ok-page-scroll">
        <div className="ok-pad">
          {filteredLines.length === 0 ? (
            <p className="ok-muted ok-small">
              点击「拉取快照」或「实时跟踪」获取服务日志。
            </p>
          ) : (
            <pre className="ok-license-pre ok-log-stream">
              {filteredLines.join("\n")}
            </pre>
          )}
        </div>
      </div>
    </div>
  );
}
