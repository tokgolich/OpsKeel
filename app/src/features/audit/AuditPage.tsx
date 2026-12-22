import { useMemo, useState } from "react";
import {
  backendEnvToTag,
  desktopClient,
  formatEnvironmentLabel,
  formatEnvironmentTone,
  type AuditAnchor,
  type AuditAnchorExport,
  type AuditAnchorVerifyResult,
  type AuditChainStatus,
  type AuditDecision,
  type AuditRecordView,
  type AuditSearchInput,
  type ConnectionDetail,
  type Resource,
  type RuntimeKind,
  type SessionIntegrity,
  type SessionIntegrityReport,
} from "../../bridge";
import { FocusTrapDialog, Icon } from "../../shell";
import { ServiceStatusCard } from "../common/ServiceStatusCard";

export interface AuditPageProps {
  runtime: RuntimeKind;
  auditResource: Resource<AuditRecordView[]>;
  nextCursor: number | null;
  loadingMore: boolean;
  chainResource: Resource<AuditChainStatus>;
  auditBlockedBanner: string | null;
  highlightInvocationId: string | null;
  connections: ConnectionDetail[];
  onSearch: (input: AuditSearchInput) => void;
  onLoadMore: (input: AuditSearchInput) => void;
  onVerifyChain: () => void;
  onClearHighlight: () => void;
  onOpenRecordingPlayer: (sessionId: string) => void;
}

type AuditSubTab = "invocations" | "sessions" | "anchor";

function integrityBadge(
  integrity: SessionIntegrity,
): { tone: "green" | "amber" | "red"; label: string; detail: string } {
  if (integrity.status === "intact") {
    return { tone: "green", label: "Intact · 完整", detail: "会话起止与录像校验一致" };
  }
  if (integrity.status === "recording_tampered") {
    return {
      tone: "red",
      label: "RecordingTampered · 录像篡改",
      detail: `期望 ${integrity.expected_sha256.slice(0, 12)}…，实际 ${integrity.actual_sha256.slice(0, 12)}…`,
    };
  }
  return {
    tone: "amber",
    label: `IncompleteGap · ${integrity.reason}`,
    detail: integrity.detail,
  };
}

export function AuditPage({
  runtime,
  auditResource,
  nextCursor,
  loadingMore,
  chainResource,
  auditBlockedBanner,
  highlightInvocationId,
  connections,
  onSearch,
  onLoadMore,
  onVerifyChain,
  onClearHighlight,
  onOpenRecordingPlayer,
}: AuditPageProps) {
  const [subTab, setSubTab] = useState<AuditSubTab>("invocations");

  const [keyword, setKeyword] = useState(highlightInvocationId ?? "");
  const [decision, setDecision] = useState<"all" | AuditDecision>("all");
  const [principalKind, setPrincipalKind] = useState("all");
  const [capabilityFilter, setCapabilityFilter] = useState("all");
  const [riskFilter, setRiskFilter] = useState("all");
  const [selectedRecord, setSelectedRecord] = useState<AuditRecordView | null>(
    null,
  );

  // 会话审计与完整性缺口
  const [sessionLoading, setSessionLoading] = useState(false);
  const [sessionError, setSessionError] = useState<string | null>(null);
  const [sessionReport, setSessionReport] =
    useState<SessionIntegrityReport | null>(null);

  // 外部锚点导出与校验
  const [anchorBusy, setAnchorBusy] = useState(false);
  const [anchorError, setAnchorError] = useState<string | null>(null);
  const [exportedAnchor, setExportedAnchor] =
    useState<AuditAnchorExport | null>(null);
  const [verifyInputJson, setVerifyInputJson] = useState("");
  const [verifyResult, setVerifyResult] =
    useState<AuditAnchorVerifyResult | null>(null);

  const isDesktop = runtime === "desktop";

  const effectiveKeyword =
    highlightInvocationId && !keyword ? highlightInvocationId : keyword;

  const connNameById = useMemo(() => {
    const map = new Map<string, string>();
    for (const c of connections) {
      map.set(c.ref, c.name);
    }
    return map;
  }, [connections]);

  function buildSearchInput(beforeSeq?: number): AuditSearchInput {
    const input: AuditSearchInput = { limit: 50 };
    if (decision !== "all") input.decision = decision;
    if (principalKind !== "all") input.principalKind = principalKind;
    if (capabilityFilter !== "all") input.capability = capabilityFilter;
    if (beforeSeq !== undefined) input.beforeSeq = beforeSeq;
    return input;
  }

  const allRecords =
    auditResource.status === "ready" ? auditResource.data : [];

  const filteredRecords = useMemo(() => {
    const kw = effectiveKeyword.trim().toLowerCase();
    return allRecords.filter((rec) => {
      if (riskFilter !== "all" && rec.risk_level !== riskFilter) {
        return false;
      }
      if (kw) {
        const connName = rec.connection_id
          ? (connNameById.get(rec.connection_id) ?? rec.connection_id)
          : "";
        const hay = [
          rec.invocation_id,
          rec.capability,
          rec.principal_label,
          rec.principal_kind,
          connName,
          rec.payload_redacted,
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(kw)) {
          return false;
        }
      }
      return true;
    });
  }, [allRecords, riskFilter, effectiveKeyword, connNameById]);

  async function loadSessionIntegrity() {
    if (!isDesktop) {
      return;
    }
    setSessionLoading(true);
    setSessionError(null);
    const res = await desktopClient.checkSessionIntegrity();
    setSessionLoading(false);
    if (!res.ok) {
      setSessionError(res.unavailable ? res.reason : res.error.message);
      return;
    }
    setSessionReport(res.data);
  }

  async function handleExportAnchor() {
    if (!isDesktop || anchorBusy) {
      return;
    }
    setAnchorBusy(true);
    setAnchorError(null);
    const res = await desktopClient.exportAuditAnchor();
    setAnchorBusy(false);
    if (!res.ok) {
      setAnchorError(res.unavailable ? res.reason : res.error.message);
      return;
    }
    setExportedAnchor(res.data);
    setVerifyInputJson(JSON.stringify(res.data.anchor, null, 2));
    setVerifyResult(null);
  }

  async function handleVerifyAnchor() {
    if (!isDesktop || anchorBusy || !verifyInputJson.trim()) {
      return;
    }
    let parsedAnchor: AuditAnchor;
    try {
      parsedAnchor = JSON.parse(verifyInputJson.trim()) as AuditAnchor;
    } catch {
      setAnchorError("锚点 JSON 语法无效，请检查格式。");
      return;
    }
    setAnchorBusy(true);
    setAnchorError(null);
    const res = await desktopClient.verifyAuditAnchor({
      anchor: parsedAnchor,
    });
    setAnchorBusy(false);
    if (!res.ok) {
      setAnchorError(res.unavailable ? res.reason : res.error.message);
      return;
    }
    setVerifyResult(res.data);
  }

  function renderChainFooter() {
    if (chainResource.status === "ready") {
      if (chainResource.data.status === "intact") {
        return (
          <span className="ok-row ok-small ok-green-text">
            <Icon name="CircleCheck" size={14} />
            <span>
              链校验完整 · 共 {chainResource.data.rows} 条 · 链头{" "}
              <code className="ok-mono">
                {chainResource.data.headHash.slice(0, 12)}…
              </code>
            </span>
          </span>
        );
      }
      return (
        <span className="ok-row ok-small ok-error-text" role="alert">
          <Icon name="TriangleAlert" size={14} />
          <span>
            链校验异常（seq #{chainResource.data.seq}）：
            {chainResource.data.detail}
          </span>
        </span>
      );
    }
    if (chainResource.status === "loading") {
      return (
        <span className="ok-row ok-small ok-muted">
          <Icon name="RefreshCw" size={14} />
          <span>正在校验审计哈希链…</span>
        </span>
      );
    }
    return (
      <span className="ok-row ok-small ok-muted">
        <Icon name="Link2" size={14} />
        <span>点击右上角「校验完整性」验证全链哈希</span>
      </span>
    );
  }

  return (
    <div className="ok-page-scroll">
      <div className="ok-content">
        <div className="ok-page-header">
          <div>
            <h1>审计日志与完整性取证</h1>
            <p className="ok-muted">
              经由 <code>meta.audit_search</code> 检索防篡改哈希链，同时支持受控会话完整性缺口检查、asciicast 录像回放与外部锚点导出/核验。
            </p>
          </div>
          <div className="ok-tools">
            <button
              type="button"
              className="ok-btn ok-btn--secondary"
              disabled={!isDesktop}
              onClick={() => {
                if (subTab === "sessions") {
                  void loadSessionIntegrity();
                } else {
                  onSearch(buildSearchInput());
                }
              }}
            >
              <Icon name="RefreshCw" size={14} />
              <span>刷新</span>
            </button>
            <button
              type="button"
              className="ok-btn ok-btn--secondary"
              disabled={!isDesktop || chainResource.status === "loading"}
              onClick={onVerifyChain}
            >
              <Icon name="ShieldCheck" size={15} />
              <span>校验哈希链</span>
            </button>
          </div>
        </div>

        {auditBlockedBanner && (
          <div className="ok-note ok-note--red ok-mt-8" role="alert">
            <Icon name="TriangleAlert" size={16} />
            <div>
              <strong>全局审计写入阻断告警</strong>
              <p>{auditBlockedBanner}</p>
            </div>
          </div>
        )}

        <div className="ok-tabs ok-mt-12" role="tablist" aria-label="审计日志视图">
          <button
            type="button"
            role="tab"
            aria-selected={subTab === "invocations"}
            className={subTab === "invocations" ? "ok-tab ok-tab--on" : "ok-tab"}
            onClick={() => setSubTab("invocations")}
          >
            调用审计 ({allRecords.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={subTab === "sessions"}
            className={subTab === "sessions" ? "ok-tab ok-tab--on" : "ok-tab"}
            onClick={() => {
              setSubTab("sessions");
              if (!sessionReport && isDesktop) {
                void loadSessionIntegrity();
              }
            }}
          >
            会话审计与完整性缺口
            {sessionReport
              ? ` (${sessionReport.incompleteGapCount + sessionReport.tamperedCount} 异常)`
              : ""}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={subTab === "anchor"}
            className={subTab === "anchor" ? "ok-tab ok-tab--on" : "ok-tab"}
            onClick={() => setSubTab("anchor")}
          >
            外部审计锚点导出 / 校验
          </button>
        </div>

        {subTab === "invocations" && (
          <>
            <div className="ok-filter-bar ok-mt-16">
              <div className="ok-filter-bar__controls">
                <div className="ok-input-box ok-input-box--sm">
                  <Icon name="Search" size={14} className="ok-muted" />
                  <input
                    type="text"
                    value={effectiveKeyword}
                    onChange={(e) => {
                      if (highlightInvocationId) onClearHighlight();
                      setKeyword(e.target.value);
                    }}
                    placeholder="按 invocation_id、主体、连接筛选…"
                    aria-label="筛选审计日志"
                  />
                  {effectiveKeyword && (
                    <button
                      type="button"
                      className="ok-icon-btn ok-icon-btn--xs"
                      aria-label="清空筛选词"
                      onClick={() => {
                        onClearHighlight();
                        setKeyword("");
                      }}
                    >
                      <Icon name="X" size={12} />
                    </button>
                  )}
                </div>

                <div className="ok-seg" role="group" aria-label="按策略决策筛选">
                  {(
                    [
                      ["all", "全部"],
                      ["allow", "放行"],
                      ["approved", "批准"],
                      ["denied", "拒绝"],
                      ["expired", "过期"],
                    ] as const
                  ).map(([id, label]) => (
                    <button
                      key={id}
                      type="button"
                      className={
                        decision === id
                          ? "ok-seg__btn ok-seg__btn--on"
                          : "ok-seg__btn"
                      }
                      aria-pressed={decision === id}
                      onClick={() => {
                        setDecision(id);
                        if (isDesktop) {
                          const next: AuditSearchInput = { limit: 50 };
                          if (id !== "all") next.decision = id;
                          if (principalKind !== "all")
                            next.principalKind = principalKind;
                          if (capabilityFilter !== "all")
                            next.capability = capabilityFilter;
                          onSearch(next);
                        }
                      }}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="ok-tools">
                <select
                  className="ok-select"
                  aria-label="按发起主体筛选"
                  value={principalKind}
                  onChange={(e) => {
                    const nextP = e.target.value;
                    setPrincipalKind(nextP);
                    if (isDesktop) {
                      const next: AuditSearchInput = { limit: 50 };
                      if (decision !== "all") next.decision = decision;
                      if (nextP !== "all") next.principalKind = nextP;
                      if (capabilityFilter !== "all")
                        next.capability = capabilityFilter;
                      onSearch(next);
                    }
                  }}
                >
                  <option value="all">全部主体</option>
                  <option value="human">人工 (human)</option>
                  <option value="mcp_client">MCP 客户端</option>
                  <option value="builtin_agent">内置 Agent</option>
                  <option value="acp_agent">ACP Agent</option>
                  <option value="cli">CLI</option>
                </select>

                <select
                  className="ok-select"
                  aria-label="按能力筛选"
                  value={capabilityFilter}
                  onChange={(e) => {
                    const nextCap = e.target.value;
                    setCapabilityFilter(nextCap);
                    if (isDesktop) {
                      const next: AuditSearchInput = { limit: 50 };
                      if (decision !== "all") next.decision = decision;
                      if (principalKind !== "all")
                        next.principalKind = principalKind;
                      if (nextCap !== "all") next.capability = nextCap;
                      onSearch(next);
                    }
                  }}
                >
                  <option value="all">全部能力</option>
                  {[
                    "db.query",
                    "db.schema",
                    "db.explain",
                    "db.list_connections",
                    "db.edit_rows",
                    "db.export",
                    "db.import",
                    "redis.scan",
                    "redis.get",
                    "redis.command",
                    "ssh.exec",
                    "ssh.tail_log",
                    "sftp.list",
                    "sftp.read",
                    "sftp.write",
                    "meta.set_environment",
                    "meta.audit_search",
                  ].map((cap) => (
                    <option key={cap} value={cap}>
                      {cap}
                    </option>
                  ))}
                </select>

                <select
                  className="ok-select"
                  aria-label="按风险等级筛选"
                  value={riskFilter}
                  onChange={(e) => setRiskFilter(e.target.value)}
                >
                  <option value="all">全部风险等级</option>
                  <option value="L0">L0 · 只读</option>
                  <option value="L1">L1 · 低风险</option>
                  <option value="L2">L2 · 有界变更</option>
                  <option value="L3">L3 · 高风险</option>
                  <option value="L4">L4 · 破坏性</option>
                </select>
              </div>
            </div>

            <div className="ok-card ok-card--flush">
              {auditResource.status !== "ready" ? (
                <div className="ok-pad">
                  <ServiceStatusCard
                    compact
                    resource={auditResource}
                    title="审计日志记录"
                  />
                </div>
              ) : (
                <div className="ok-results-scroll" tabIndex={0}>
                  <table className="ok-data-table">
                    <thead>
                      <tr>
                        <th>#</th>
                        <th>时间 (UTC)</th>
                        <th>调用编号</th>
                        <th>能力</th>
                        <th>发起主体</th>
                        <th>目标与环境</th>
                        <th>风险</th>
                        <th>决策 / 结果</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredRecords.length === 0 ? (
                        <tr className="ok-data-table__empty-row">
                          <td colSpan={8}>当前筛选条件下没有匹配的审计记录。</td>
                        </tr>
                      ) : (
                        filteredRecords.map((rec) => {
                          const envTag = backendEnvToTag(rec.environment);
                          const targetLabel = rec.connection_id
                            ? (connNameById.get(rec.connection_id) ??
                              rec.connection_id.slice(0, 8))
                            : "—";
                          const highlighted =
                            highlightInvocationId === rec.invocation_id;
                          return (
                            <tr
                              key={rec.seq}
                              className={
                                highlighted
                                  ? "ok-table-row-clickable ok-table-row-highlight"
                                  : "ok-table-row-clickable"
                              }
                              onClick={() => setSelectedRecord(rec)}
                            >
                              <td className="ok-mono ok-muted">{rec.seq}</td>
                              <td className="ok-mono ok-small">
                                {rec.ts.slice(0, 19).replace("T", " ")}
                              </td>
                              <td className="ok-mono">
                                {rec.invocation_id.slice(0, 8)}
                              </td>
                              <td className="ok-mono ok-accent-text">
                                {rec.capability}
                              </td>
                              <td>{rec.principal_label}</td>
                              <td>
                                <div className="ok-row">
                                  <span>{targetLabel}</span>
                                  <span
                                    className={`ok-tag ok-tag--${formatEnvironmentTone(envTag)}`}
                                  >
                                    {formatEnvironmentLabel(envTag)}
                                  </span>
                                </div>
                              </td>
                              <td>
                                <span
                                  className={`ok-tag ok-tag--${
                                    rec.risk_level === "L3" ||
                                    rec.risk_level === "L4"
                                      ? "red"
                                      : rec.risk_level === "L2"
                                        ? "amber"
                                        : "muted"
                                  }`}
                                >
                                  {rec.risk_level}
                                </span>
                              </td>
                              <td>
                                <span
                                  className={`ok-tag ok-tag--${
                                    rec.decision === "denied" ||
                                    rec.decision === "expired" ||
                                    rec.decision === "failed"
                                      ? "red"
                                      : rec.decision === "approved"
                                        ? "blue"
                                        : "green"
                                  }`}
                                >
                                  {rec.decision}
                                  {rec.outcome ? ` · ${rec.outcome}` : ""}
                                </span>
                              </td>
                            </tr>
                          );
                        })
                      )}
                    </tbody>
                  </table>
                </div>
              )}

              <div className="ok-workfoot">
                <div className="ok-tools">
                  <span className="ok-muted ok-small">
                    {auditResource.status === "ready"
                      ? `显示 ${filteredRecords.length} / 已加载 ${allRecords.length} 条`
                      : "未加载记录"}
                  </span>
                  {isDesktop && nextCursor !== null && (
                    <button
                      type="button"
                      className="ok-link-btn"
                      disabled={loadingMore}
                      onClick={() => onLoadMore(buildSearchInput(nextCursor))}
                    >
                      {loadingMore ? "加载中…" : "加载更早记录"}
                    </button>
                  )}
                </div>
                {renderChainFooter()}
              </div>
            </div>
          </>
        )}

        {subTab === "sessions" && (
          <div className="ok-stack ok-mt-16">
            <div className="ok-card ok-between ok-wrap-gap">
              <div>
                <h3>受控会话审计与录像完整性缺口检查</h3>
                <p className="ok-muted ok-small">
                  自动核对每次 DbSession / PtySession / TunnelSession / StreamSession 的起止记录与 asciicast SHA-256，识别{" "}
                  <code>IncompleteGap</code>（异常中断/缺口）与{" "}
                  <code>RecordingTampered</code>（录像遭篡改）。
                </p>
              </div>
              <button
                type="button"
                className="ok-btn ok-btn--primary ok-btn--sm"
                disabled={!isDesktop || sessionLoading}
                onClick={() => void loadSessionIntegrity()}
              >
                <Icon name="ShieldCheck" size={14} />
                <span>{sessionLoading ? "检查中…" : "执行完整性检查"}</span>
              </button>
            </div>

            {sessionError && (
              <div className="ok-note ok-note--red" role="alert">
                <Icon name="TriangleAlert" size={15} />
                <span>{sessionError}</span>
              </div>
            )}

            {sessionReport && (
              <>
                <div className="ok-tools">
                  <span className="ok-tag ok-tag--blue">
                    共 {sessionReport.sessions.length} 条会话
                  </span>
                  <span className="ok-tag ok-tag--green">
                    完整{" "}
                    {sessionReport.sessions.length -
                      sessionReport.incompleteGapCount -
                      sessionReport.tamperedCount}
                  </span>
                  <span
                    className={
                      sessionReport.incompleteGapCount > 0
                        ? "ok-tag ok-tag--amber"
                        : "ok-tag ok-tag--muted"
                    }
                  >
                    IncompleteGap {sessionReport.incompleteGapCount}
                  </span>
                  <span
                    className={
                      sessionReport.tamperedCount > 0
                        ? "ok-tag ok-tag--red"
                        : "ok-tag ok-tag--muted"
                    }
                  >
                    RecordingTampered {sessionReport.tamperedCount}
                  </span>
                </div>

                <div className="ok-card ok-card--flush">
                  <div className="ok-results-scroll" tabIndex={0}>
                    <table className="ok-data-table">
                      <thead>
                        <tr>
                          <th>会话 ID</th>
                          <th>类型</th>
                          <th>目标连接</th>
                          <th>环境</th>
                          <th>开始时间</th>
                          <th>完整性状态</th>
                          <th>录像回放</th>
                        </tr>
                      </thead>
                      <tbody>
                        {sessionReport.sessions.length === 0 ? (
                          <tr className="ok-data-table__empty-row">
                            <td colSpan={7}>暂无受控会话审计记录。</td>
                          </tr>
                        ) : (
                          sessionReport.sessions.map((entry) => {
                            const s = entry.summary;
                            const badge = integrityBadge(entry.integrity);
                            const envTag = backendEnvToTag(s.environment);
                            return (
                              <tr key={s.session_id}>
                                <td className="ok-mono">
                                  {s.session_id.slice(0, 8)}
                                </td>
                                <td className="ok-mono">{s.session_type}</td>
                                <td>
                                  {s.connection_id
                                    ? (connNameById.get(s.connection_id) ??
                                      s.connection_id.slice(0, 8))
                                    : "—"}
                                </td>
                                <td>
                                  <span
                                    className={`ok-tag ok-tag--${formatEnvironmentTone(envTag)}`}
                                  >
                                    {formatEnvironmentLabel(envTag)}
                                  </span>
                                </td>
                                <td className="ok-mono ok-small">
                                  {s.started_at
                                    ? s.started_at.slice(0, 19).replace("T", " ")
                                    : "—"}
                                </td>
                                <td>
                                  <span
                                    className={`ok-tag ok-tag--${badge.tone}`}
                                    title={badge.detail}
                                  >
                                    {badge.label}
                                  </span>
                                </td>
                                <td>
                                  {s.recording_path ? (
                                    <button
                                      type="button"
                                      className="ok-btn ok-btn--secondary ok-btn--sm"
                                      onClick={() =>
                                        onOpenRecordingPlayer(s.session_id)
                                      }
                                    >
                                      <Icon name="Play" size={12} />
                                      <span>回放录像</span>
                                    </button>
                                  ) : (
                                    <span className="ok-muted ok-small">—</span>
                                  )}
                                </td>
                              </tr>
                            );
                          })
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>
              </>
            )}
          </div>
        )}

        {subTab === "anchor" && (
          <div className="ok-stack ok-mt-16">
            <div className="ok-card ok-stack">
              <div className="ok-between ok-wrap-gap">
                <div>
                  <h3>外部审计锚点导出与防篡改核验</h3>
                  <p className="ok-muted ok-small">
                    定期导出当前审计哈希链的不可变锚点 JSON 存至外部只读介质（如 Git / WORM 存储），后续随时导入校验是否发生整库删改或回滚篡改。
                  </p>
                </div>
                <button
                  type="button"
                  className="ok-btn ok-btn--primary ok-btn--sm"
                  disabled={!isDesktop || anchorBusy}
                  onClick={() => void handleExportAnchor()}
                >
                  <Icon name="Download" size={14} />
                  <span>导出当前链头锚点</span>
                </button>
              </div>

              {exportedAnchor && (
                <div className="ok-inset ok-stack-sm">
                  <div className="ok-between">
                    <strong>
                      已导出锚点 · seq #{exportedAnchor.anchor.seq} · 哈希{" "}
                      <code>{exportedAnchor.anchor.hash.slice(0, 16)}…</code>
                    </strong>
                    <button
                      type="button"
                      className="ok-btn ok-btn--secondary ok-btn--sm"
                      onClick={() =>
                        void navigator.clipboard.writeText(
                          JSON.stringify(exportedAnchor.anchor, null, 2),
                        )
                      }
                    >
                      <Icon name="Copy" size={12} />
                      <span>复制锚点 JSON</span>
                    </button>
                  </div>
                  <pre className="ok-license-pre ok-max-h-160">
                    {JSON.stringify(exportedAnchor.anchor, null, 2)}
                  </pre>
                </div>
              )}

              <label className="ok-field">
                <span>待校验的外部锚点 JSON</span>
                <textarea
                  rows={5}
                  className="ok-mono"
                  value={verifyInputJson}
                  onChange={(e) => setVerifyInputJson(e.target.value)}
                  placeholder='粘贴此前导出的外部锚点 JSON（含 version, seq, hash, exported_at 等字段）'
                />
              </label>

              <div>
                <button
                  type="button"
                  className="ok-btn ok-btn--secondary"
                  disabled={
                    !isDesktop || anchorBusy || !verifyInputJson.trim()
                  }
                  onClick={() => void handleVerifyAnchor()}
                >
                  <Icon name="ShieldCheck" size={14} />
                  <span>执行锚点一致性校验</span>
                </button>
              </div>

              {anchorError && (
                <div className="ok-note ok-note--red" role="alert">
                  <Icon name="TriangleAlert" size={15} />
                  <span>{anchorError}</span>
                </div>
              )}

              {verifyResult && (
                <div
                  className={
                    verifyResult.status === "intact"
                      ? "ok-note ok-note--green"
                      : "ok-note ok-note--red"
                  }
                  role="status"
                >
                  <Icon
                    name={
                      verifyResult.status === "intact"
                        ? "CircleCheck"
                        : "TriangleAlert"
                    }
                    size={16}
                  />
                  <div>
                    <strong>
                      {verifyResult.status === "intact"
                        ? `锚点校验通过（当前共 ${verifyResult.currentRows} 条，锚点 seq #${verifyResult.anchorSeq} 未被篡改，后续新增 ${verifyResult.appendedRows} 条）`
                        : `锚点校验异常（${verifyResult.status}）`}
                    </strong>
                    {verifyResult.status !== "intact" && (
                      <p className="ok-small">{verifyResult.detail}</p>
                    )}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </div>

      {/* 脱敏审计详情抽屉 */}
      {selectedRecord && (
        <FocusTrapDialog
          title={`审计记录详情 #${selectedRecord.seq}`}
          subtitle={`invocation_id: ${selectedRecord.invocation_id}`}
          variant="drawer"
          onClose={() => setSelectedRecord(null)}
          footer={
            <div className="ok-tools ok-tools--end">
              <button
                type="button"
                className="ok-btn ok-btn--primary"
                onClick={() => setSelectedRecord(null)}
              >
                关闭
              </button>
            </div>
          }
        >
          <div className="ok-stack">
            <div className="ok-kv">
              <span>序号 / 时间</span>
              <span className="ok-mono">
                #{selectedRecord.seq} · {selectedRecord.ts}
              </span>
              <span>调用编号</span>
              <code className="ok-mono">{selectedRecord.invocation_id}</code>
              <span>发起主体</span>
              <span className="ok-mono">
                {selectedRecord.principal_kind} / {selectedRecord.principal_label}
              </span>
              <span>能力 ID</span>
              <code className="ok-mono">{selectedRecord.capability}</code>
              <span>环境标签</span>
              <span>
                {formatEnvironmentLabel(
                  backendEnvToTag(selectedRecord.environment),
                )}
              </span>
              <span>风险等级</span>
              <span>{selectedRecord.risk_level}</span>
              <span>最终决策</span>
              <span>
                {selectedRecord.decision}
                {selectedRecord.approver
                  ? `（审批人：${selectedRecord.approver}）`
                  : ""}
              </span>
              <span>参数哈希</span>
              <code className="ok-mono ok-break-all">
                {selectedRecord.params_hash}
              </code>
              <span>本行哈希</span>
              <code className="ok-mono ok-break-all">{selectedRecord.hash}</code>
            </div>

            <div className="ok-inset">
              <strong>脱敏载荷 (payload_redacted)</strong>
              <pre className="ok-license-pre ok-max-h-220">
                {selectedRecord.payload_redacted}
              </pre>
            </div>
          </div>
        </FocusTrapDialog>
      )}
    </div>
  );
}
