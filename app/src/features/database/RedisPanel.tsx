import { useState } from "react";
import {
  desktopClient,
  formatEnvironmentLabel,
  formatEnvironmentTone,
  type ConnectionDetail,
  type RuntimeKind,
} from "../../bridge";
import { Icon } from "../../shell";

export interface RedisPanelProps {
  runtime: RuntimeKind;
  connection: ConnectionDetail | null;
  onJumpToAudit: (invocationId: string) => void;
  onOpenNewRedisConnection: () => void;
  onRefreshApprovals: () => void;
  onAuditBlocked?: () => void;
}

type RedisSubTab = "keys" | "command" | "diagnostics";
type RedisDecodeMode = "auto" | "raw" | "json" | "gzip" | "base64";

interface RedisScanResult {
  keys: string[];
  next_cursor: string;
  finished: boolean;
  truncated: boolean;
  iterations: number;
  count_applied: number;
  duration_ms: number;
}

interface RedisKeyDetail {
  key: string;
  exists?: boolean;
  key_type?: string;
  ttl_seconds?: number | null;
  decoded_as?: string;
  value?: unknown;
  raw_bytes?: number;
  truncated?: boolean;
  note?: string;
  [k: string]: unknown;
}

function splitCommandArgs(input: string): string[] {
  const args: string[] = [];
  let current = "";
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (current) {
        args.push(current);
        current = "";
      }
    } else {
      current += ch;
    }
  }
  if (current) {
    args.push(current);
  }
  return args;
}

export function RedisPanel({
  runtime,
  connection,
  onJumpToAudit,
  onOpenNewRedisConnection,
  onRefreshApprovals,
  onAuditBlocked,
}: RedisPanelProps) {
  const [subTab, setSubTab] = useState<RedisSubTab>("keys");

  // SCAN 状态
  const [pattern, setPattern] = useState("*");
  const [scanCount, setScanCount] = useState("100");
  const [cursor, setCursor] = useState("0");
  const [scanLoading, setScanLoading] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanResult, setScanResult] = useState<RedisScanResult | null>(null);
  const [lastInvocationId, setLastInvocationId] = useState<string | null>(null);

  // GET 详情状态
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [decodeMode, setDecodeMode] = useState<RedisDecodeMode>("auto");
  const [keyLoading, setKeyLoading] = useState(false);
  const [keyError, setKeyError] = useState<string | null>(null);
  const [keyDetail, setKeyDetail] = useState<RedisKeyDetail | null>(null);

  // 受控 redis.command
  const [commandInput, setCommandInput] = useState("PING");
  const [commandLoading, setCommandLoading] = useState(false);
  const [commandError, setCommandError] = useState<string | null>(null);
  const [commandOutput, setCommandOutput] = useState<Record<
    string,
    unknown
  > | null>(null);

  // SLOWLOG & 大 Key 诊断
  const [diagLoading, setDiagLoading] = useState(false);
  const [diagError, setDiagError] = useState<string | null>(null);
  const [diagOutput, setDiagOutput] = useState<Record<string, unknown> | null>(
    null,
  );

  const isDesktop = runtime === "desktop";

  async function runScan(nextCursor = "0", append = false) {
    if (!isDesktop || !connection) {
      return;
    }
    setScanLoading(true);
    setScanError(null);
    const countNum = Math.max(10, Math.min(1000, Number(scanCount) || 100));
    const res = await desktopClient.invokeCapability({
      capabilityId: "redis.scan",
      targetId: connection.ref,
      params: {
        cursor: nextCursor,
        pattern: pattern.trim() || "*",
        count: countNum,
        max_keys: 500,
      },
      timeoutMs: 15_000,
    });
    setScanLoading(false);
    if (!res.ok) {
      if (!res.unavailable && res.error.auditBlocked) {
        onAuditBlocked?.();
      }
      setScanError(res.unavailable ? res.reason : res.error.message);
      return;
    }
    setLastInvocationId(res.data.invocationId);
    if (res.data.output.body.type === "json") {
      const parsed = res.data.output.body.value as RedisScanResult;
      setCursor(parsed.next_cursor ?? "0");
      setScanResult((prev) =>
        append && prev
          ? {
              ...parsed,
              keys: Array.from(new Set([...prev.keys, ...(parsed.keys ?? [])])),
            }
          : parsed,
      );
    }
  }

  async function inspectKey(key: string, mode: RedisDecodeMode = decodeMode) {
    if (!isDesktop || !connection) {
      return;
    }
    setSelectedKey(key);
    setKeyLoading(true);
    setKeyError(null);
    const res = await desktopClient.invokeCapability({
      capabilityId: "redis.get",
      targetId: connection.ref,
      params: {
        key,
        decode_mode: mode,
      },
      timeoutMs: 10_000,
    });
    setKeyLoading(false);
    if (!res.ok) {
      if (!res.unavailable && res.error.auditBlocked) {
        onAuditBlocked?.();
      }
      setKeyError(res.unavailable ? res.reason : res.error.message);
      return;
    }
    setLastInvocationId(res.data.invocationId);
    if (res.data.output.body.type === "json") {
      setKeyDetail(res.data.output.body.value as RedisKeyDetail);
    }
  }

  async function runRedisCommand() {
    if (!isDesktop || !connection) {
      return;
    }
    const args = splitCommandArgs(commandInput);
    if (args.length === 0) {
      return;
    }
    setCommandLoading(true);
    setCommandError(null);
    const res = await desktopClient.invokeCapability({
      capabilityId: "redis.command",
      targetId: connection.ref,
      params: {
        args,
        scan_count: Math.max(10, Math.min(1000, Number(scanCount) || 100)),
      },
      timeoutMs: 20_000,
    });
    setCommandLoading(false);
    onRefreshApprovals();
    if (!res.ok) {
      if (!res.unavailable && res.error.auditBlocked) {
        onAuditBlocked?.();
      }
      setCommandError(res.unavailable ? res.reason : res.error.message);
      return;
    }
    setLastInvocationId(res.data.invocationId);
    if (res.data.output.body.type === "json") {
      setCommandOutput(
        res.data.output.body.value as Record<string, unknown>,
      );
    }
  }

  async function runDiagnostics() {
    if (!isDesktop || !connection) {
      return;
    }
    setDiagLoading(true);
    setDiagError(null);
    const res = await desktopClient.invokeCapability({
      capabilityId: "redis.get",
      targetId: connection.ref,
      params: {
        diagnostics_only: true,
        diagnostics: {
          slowlog_count: 25,
          key_pattern: pattern.trim() || "*",
          max_sample_keys: 200,
          scan_count: 100,
          top_n: 20,
        },
      },
      timeoutMs: 20_000,
    });
    setDiagLoading(false);
    if (!res.ok) {
      if (!res.unavailable && res.error.auditBlocked) {
        onAuditBlocked?.();
      }
      setDiagError(res.unavailable ? res.reason : res.error.message);
      return;
    }
    setLastInvocationId(res.data.invocationId);
    if (res.data.output.body.type === "json") {
      setDiagOutput(res.data.output.body.value as Record<string, unknown>);
    }
  }

  if (!connection || connection.kind !== "redis") {
    return (
      <div className="ok-page-scroll">
        <div className="ok-pad ok-stack">
          <div className="ok-card ok-stack">
            <div className="ok-between ok-wrap-gap">
              <div>
                <h2>Redis 工作区</h2>
                <p className="ok-muted ok-small">
                  请在左侧选择一个 Redis 连接，支持分批 <code>SCAN</code>、键类型/TTL、JSON/Gzip/Base64 解码、受控命令执行（<code>KEYS</code> 自动改写为 <code>SCAN</code>）以及慢查与大 Key 诊断。
                </p>
              </div>
              <button
                type="button"
                className="ok-btn ok-btn--primary ok-btn--sm"
                onClick={onOpenNewRedisConnection}
              >
                <Icon name="Plus" size={14} />
                <span>新建 Redis 连接</span>
              </button>
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="ok-workspace">
      <div className="ok-tabs" role="tablist" aria-label="Redis 功能视图">
        {(
          [
            ["keys", "键浏览与解码 (SCAN/GET)"],
            ["command", "受控命令台 (redis.command)"],
            ["diagnostics", "慢查 SLOWLOG & 大 Key 诊断"],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            role="tab"
            aria-selected={subTab === id}
            className={subTab === id ? "ok-tab ok-tab--on" : "ok-tab"}
            onClick={() => setSubTab(id)}
          >
            {label}
          </button>
        ))}
        <div className="ok-tabs__right-meta ok-tools">
          <span
            className={`ok-tag ok-tag--${formatEnvironmentTone(connection.environment)}`}
          >
            {formatEnvironmentLabel(connection.environment)}
          </span>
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
        </div>
      </div>

      {subTab === "keys" && (
        <div className="ok-workspace">
          <div className="ok-toolbar">
            <div className="ok-tools">
              <div className="ok-input-box ok-input-box--sm">
                <Icon name="Search" size={13} className="ok-muted" />
                <input
                  type="text"
                  value={pattern}
                  onChange={(e) => setPattern(e.target.value)}
                  placeholder="MATCH 模式（如 session:*）"
                  aria-label="Redis SCAN 匹配模式"
                />
              </div>
              <label className="ok-row ok-small">
                <span className="ok-muted">COUNT</span>
                <input
                  type="number"
                  className="ok-text-input ok-w-72"
                  min={10}
                  max={1000}
                  value={scanCount}
                  onChange={(e) => setScanCount(e.target.value)}
                  aria-label="SCAN COUNT"
                />
              </label>
              <button
                type="button"
                className="ok-btn ok-btn--primary ok-btn--sm"
                disabled={!isDesktop || scanLoading}
                onClick={() => void runScan("0", false)}
              >
                <Icon name="Play" size={13} />
                <span>{scanLoading ? "扫描中…" : "分批 SCAN"}</span>
              </button>
              {scanResult && !scanResult.finished && cursor !== "0" && (
                <button
                  type="button"
                  className="ok-btn ok-btn--secondary ok-btn--sm"
                  disabled={!isDesktop || scanLoading}
                  onClick={() => void runScan(cursor, true)}
                >
                  继续下一页（cursor {cursor}）
                </button>
              )}
            </div>
            <span className="ok-muted ok-small">
              {scanResult
                ? `已扫描 ${scanResult.keys.length} 键 · 耗时 ${scanResult.duration_ms}ms${
                    scanResult.truncated ? "（已限流截断）" : ""
                  }`
                : "安全护栏：默认分批 SCAN，严禁无界 KEYS *"}
            </span>
          </div>

          {scanError && (
            <div className="ok-note ok-note--red ok-m-12" role="alert">
              <Icon name="TriangleAlert" size={15} />
              <span>{scanError}</span>
            </div>
          )}

          <div className="ok-redis-split">
            <div className="ok-redis-keys">
              {!scanResult ? (
                <p className="ok-pane__empty-hint">
                  点击上方「分批 SCAN」拉取当前 Redis 键列表。
                </p>
              ) : scanResult.keys.length === 0 ? (
                <p className="ok-pane__empty-hint">未匹配到任何键。</p>
              ) : (
                <div className="ok-pane-nav">
                  {scanResult.keys.map((key) => (
                    <button
                      key={key}
                      type="button"
                      className={
                        selectedKey === key
                          ? "ok-pane-item ok-pane-item--active"
                          : "ok-pane-item"
                      }
                      onClick={() => void inspectKey(key, decodeMode)}
                      title={key}
                    >
                      <Icon name="Layers3" size={13} />
                      <span className="ok-clip ok-mono">{key}</span>
                    </button>
                  ))}
                </div>
              )}
            </div>

            <div className="ok-redis-detail">
              <div className="ok-toolbar">
                <div className="ok-row ok-min-w-0">
                  <strong className="ok-mono ok-clip">
                    {selectedKey ?? "选择左侧键查看类型、TTL 与解码值"}
                  </strong>
                  {keyDetail?.key_type && (
                    <span className="ok-tag ok-tag--blue">
                      {String(keyDetail.key_type)}
                    </span>
                  )}
                  {keyDetail && (
                    <span className="ok-tag ok-tag--muted">
                      TTL:{" "}
                      {keyDetail.ttl_seconds === null ||
                      keyDetail.ttl_seconds === undefined
                        ? "—"
                        : keyDetail.ttl_seconds < 0
                          ? `${keyDetail.ttl_seconds}（永不过期/无）`
                          : `${keyDetail.ttl_seconds}s`}
                    </span>
                  )}
                </div>

                <div className="ok-seg" role="group" aria-label="值解码模式">
                  {(
                    [
                      ["auto", "自动"],
                      ["raw", "原文"],
                      ["json", "JSON"],
                      ["gzip", "Gzip"],
                      ["base64", "Base64"],
                    ] as const
                  ).map(([m, label]) => (
                    <button
                      key={m}
                      type="button"
                      className={
                        decodeMode === m
                          ? "ok-seg__btn ok-seg__btn--on"
                          : "ok-seg__btn"
                      }
                      onClick={() => {
                        setDecodeMode(m);
                        if (selectedKey) {
                          void inspectKey(selectedKey, m);
                        }
                      }}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="ok-page-scroll">
                <div className="ok-pad ok-stack">
                  {keyLoading ? (
                    <p className="ok-muted">正在读取并解码键值…</p>
                  ) : keyError ? (
                    <div className="ok-note ok-note--red" role="alert">
                      <Icon name="TriangleAlert" size={15} />
                      <span>{keyError}</span>
                    </div>
                  ) : keyDetail ? (
                    <>
                      {keyDetail.decoded_as && (
                        <div className="ok-row">
                          <span className="ok-tag ok-tag--green">
                            解码方式：{String(keyDetail.decoded_as)}
                          </span>
                          {keyDetail.truncated && (
                            <span className="ok-tag ok-tag--amber">
                              值已按体量上限截断
                            </span>
                          )}
                        </div>
                      )}
                      <pre className="ok-license-pre ok-max-h-420">
                        {typeof keyDetail.value === "string"
                          ? keyDetail.value
                          : JSON.stringify(keyDetail, null, 2)}
                      </pre>
                    </>
                  ) : (
                    <p className="ok-muted ok-small">
                      点击任意键后可在此切换 <code>JSON / Gzip / Base64 / 原文</code> 解码展示。
                    </p>
                  )}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {subTab === "command" && (
        <div className="ok-page-scroll">
          <div className="ok-pad ok-stack">
            <div className="ok-note ok-note--blue">
              <Icon name="ShieldCheck" size={15} />
              <span>
                所有 Redis 命令均经策略引擎分级审批与脱敏审计：<code>KEYS</code> 会自动安全改写为分批{" "}
                <code>SCAN</code>；<code>FLUSHDB / FLUSHALL</code> 在生产与未标注环境默认硬拒（L4）。
              </span>
            </div>

            <div className="ok-row">
              <input
                type="text"
                className="ok-text-input ok-mono ok-flex-1"
                value={commandInput}
                onChange={(e) => setCommandInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.shiftKey) {
                    e.preventDefault();
                    void runRedisCommand();
                  }
                }}
                placeholder="输入 Redis 命令，如 GET mykey / KEYS session:* / INFO server"
                aria-label="Redis 受控命令输入"
              />
              <button
                type="button"
                className="ok-btn ok-btn--primary"
                disabled={!isDesktop || commandLoading || !commandInput.trim()}
                onClick={() => void runRedisCommand()}
              >
                <Icon name="Play" size={14} />
                <span>{commandLoading ? "执行中…" : "执行命令"}</span>
              </button>
            </div>

            {commandError && (
              <div className="ok-note ok-note--red" role="alert">
                <Icon name="TriangleAlert" size={15} />
                <span>{commandError}</span>
              </div>
            )}

            {commandOutput && (
              <div className="ok-stack">
                {Boolean(commandOutput.rewritten) && (
                  <div className="ok-note ok-note--amber" role="status">
                    <Icon name="Info" size={15} />
                    <span>
                      {String(
                        commandOutput.notice ??
                          "KEYS 命令已由安全护栏自动改写为分批 SCAN。",
                      )}
                    </span>
                  </div>
                )}
                <pre className="ok-license-pre ok-max-h-420">
                  {JSON.stringify(commandOutput, null, 2)}
                </pre>
              </div>
            )}
          </div>
        </div>
      )}

      {subTab === "diagnostics" && (
        <div className="ok-page-scroll">
          <div className="ok-pad ok-stack">
            <div className="ok-between ok-wrap-gap">
              <div>
                <h3>慢查（SLOWLOG）与大 Key 采样诊断</h3>
                <p className="ok-muted ok-small">
                  纯只读采样诊断：拉取近期 <code>SLOWLOG GET</code> 并基于分批{" "}
                  <code>SCAN</code> + <code>MEMORY USAGE</code> 识别 Top 大 Key，不阻塞线上主线程。
                </p>
              </div>
              <button
                type="button"
                className="ok-btn ok-btn--primary ok-btn--sm"
                disabled={!isDesktop || diagLoading}
                onClick={() => void runDiagnostics()}
              >
                <Icon name="RefreshCw" size={14} />
                <span>{diagLoading ? "诊断采样中…" : "运行只读诊断"}</span>
              </button>
            </div>

            {diagError && (
              <div className="ok-note ok-note--red" role="alert">
                <Icon name="TriangleAlert" size={15} />
                <span>{diagError}</span>
              </div>
            )}

            {diagOutput ? (
              <pre className="ok-license-pre ok-max-h-420">
                {JSON.stringify(diagOutput, null, 2)}
              </pre>
            ) : (
              <div className="ok-inset ok-muted ok-small">
                点击「运行只读诊断」查看当前 Redis 的慢查询日志与大 Key 排行。
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
