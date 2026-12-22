import { useEffect, useMemo, useState } from "react";
import {
  desktopClient,
  type PtyRecordingContent,
  type RuntimeKind,
} from "../../bridge";
import { FocusTrapDialog, Icon } from "../../shell";
import { parseAsciicastV2, sliceAsciicastOutputUpTo } from "./asciicast";

export interface AsciicastPlayerModalProps {
  runtime: RuntimeKind;
  sessionId: string;
  onClose: () => void;
}

export function AsciicastPlayerModal({
  runtime,
  sessionId,
  onClose,
}: AsciicastPlayerModalProps) {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [payload, setPayload] = useState<PtyRecordingContent | null>(null);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState<1 | 2 | 4>(1);
  const [currentTime, setCurrentTime] = useState(0);

  useEffect(() => {
    if (runtime !== "desktop") {
      setLoading(false);
      setError("浏览器预览模式无法读取本机终端录像文件。");
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError(null);
    void desktopClient.readPtyRecording(sessionId).then((res) => {
      if (cancelled) {
        return;
      }
      setLoading(false);
      if (!res.ok) {
        setError(res.unavailable ? res.reason : res.error.message);
        return;
      }
      setPayload(res.data);
      setCurrentTime(0);
    });
    return () => {
      cancelled = true;
    };
  }, [runtime, sessionId]);

  const parsed = useMemo(
    () => (payload ? parseAsciicastV2(payload.content) : null),
    [payload],
  );

  useEffect(() => {
    if (!playing || !parsed || parsed.totalDuration <= 0) {
      return;
    }
    const timer = window.setInterval(() => {
      setCurrentTime((prev) => {
        const next = prev + 0.1 * speed;
        if (next >= parsed.totalDuration) {
          setPlaying(false);
          return parsed.totalDuration;
        }
        return next;
      });
    }, 100);
    return () => window.clearInterval(timer);
  }, [playing, speed, parsed]);

  const renderedOutput = useMemo(() => {
    if (!parsed) {
      return "";
    }
    return sliceAsciicastOutputUpTo(parsed.events, currentTime, false);
  }, [parsed, currentTime]);

  const integrityTag = payload
    ? payload.integrity.status === "intact"
      ? { tone: "green", label: "完整性校验通过 (Intact)" }
      : payload.integrity.status === "recording_tampered"
        ? { tone: "red", label: "录像已被篡改 (RecordingTampered)" }
        : {
            tone: "amber",
            label: `完整性缺口 (IncompleteGap: ${payload.integrity.reason})`,
          }
    : null;

  return (
    <FocusTrapDialog
      title={`终端录像回放 (asciicast v2) · ${sessionId.slice(0, 8)}`}
      subtitle="仅按已登记 session_id 受控读取录像目录，严防任意路径穿越"
      widthClass="wide"
      onClose={onClose}
      footer={
        <div className="ok-tools ok-tools--end">
          <button
            type="button"
            className="ok-btn ok-btn--primary"
            onClick={onClose}
          >
            关闭回放器
          </button>
        </div>
      }
    >
      <div className="ok-stack">
        {loading ? (
          <p className="ok-muted">正在读取并校验 asciicast 录像哈希…</p>
        ) : error ? (
          <div className="ok-note ok-note--red" role="alert">
            <Icon name="TriangleAlert" size={16} />
            <span>{error}</span>
          </div>
        ) : payload && parsed ? (
          <>
            <div className="ok-between ok-wrap-gap">
              <div className="ok-tools">
                {integrityTag && (
                  <span className={`ok-tag ok-tag--${integrityTag.tone}`}>
                    {integrityTag.label}
                  </span>
                )}
                <span className="ok-tag ok-tag--muted">
                  {parsed.header.width}×{parsed.header.height} ·{" "}
                  {parsed.events.length} 帧 · {payload.content.length} 字符
                </span>
              </div>
              {payload.recordingSha256 && (
                <span className="ok-mono ok-small ok-muted">
                  SHA-256: {payload.recordingSha256.slice(0, 16)}…
                </span>
              )}
            </div>

            {payload.integrity.status === "recording_tampered" && (
              <div className="ok-note ok-note--red" role="alert">
                <Icon name="TriangleAlert" size={15} />
                <span>
                  警告：当前录像文件实际 SHA-256（
                  <code>{payload.integrity.actual_sha256.slice(0, 12)}…</code>
                  ）与审计记录期望哈希（
                  <code>{payload.integrity.expected_sha256.slice(0, 12)}…</code>
                  ）不一致，请勿采信为原始取证。
                </span>
              </div>
            )}

            <div className="ok-player-controls">
              <button
                type="button"
                className="ok-btn ok-btn--secondary ok-btn--sm"
                onClick={() => {
                  setPlaying(false);
                  setCurrentTime(0);
                }}
                aria-label="重置到起点"
              >
                <Icon name="SkipBack" size={13} />
              </button>
              <button
                type="button"
                className="ok-btn ok-btn--primary ok-btn--sm"
                onClick={() => {
                  if (currentTime >= parsed.totalDuration) {
                    setCurrentTime(0);
                  }
                  setPlaying((p) => !p);
                }}
              >
                <Icon name={playing ? "Pause" : "Play"} size={13} />
                <span>{playing ? "暂停" : "播放"}</span>
              </button>
              <input
                type="range"
                className="ok-flex-1"
                min={0}
                max={Math.max(0.1, parsed.totalDuration)}
                step={0.05}
                value={currentTime}
                onChange={(e) => {
                  setPlaying(false);
                  setCurrentTime(Number(e.target.value));
                }}
                aria-label="录像回放进度"
              />
              <span className="ok-mono ok-small">
                {currentTime.toFixed(1)}s / {parsed.totalDuration.toFixed(1)}s
              </span>
              <div className="ok-seg" role="group" aria-label="回放倍速">
                {([1, 2, 4] as const).map((sp) => (
                  <button
                    key={sp}
                    type="button"
                    className={
                      speed === sp
                        ? "ok-seg__btn ok-seg__btn--on"
                        : "ok-seg__btn"
                    }
                    onClick={() => setSpeed(sp)}
                  >
                    {sp}x
                  </button>
                ))}
              </div>
            </div>

            <pre className="ok-asciicast-screen" aria-label="录像终端输出帧">
              {renderedOutput || "（拖动进度条或点击播放查看终端输出）"}
            </pre>

            {parsed.warnings.length > 0 && (
              <div className="ok-note ok-note--amber">
                <Icon name="Info" size={14} />
                <span>{parsed.warnings.join("；")}</span>
              </div>
            )}
          </>
        ) : null}
      </div>
    </FocusTrapDialog>
  );
}
