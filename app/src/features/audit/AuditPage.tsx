import { useMemo, useState } from "react";
import {
  backendEnvToTag,
  formatEnvironmentLabel,
  formatEnvironmentTone,
  type AuditChainStatus,
  type AuditDecision,
  type AuditRecordView,
  type AuditSearchInput,
  type ConnectionDetail,
  type Resource,
  type RuntimeKind,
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
}: AuditPageProps) {
  const [keyword, setKeyword] = useState(highlightInvocationId ?? "");
  const [decision, setDecision] = useState<"all" | AuditDecision>("all");
  const [principalKind, setPrincipalKind] = useState("all");
  const [capabilityFilter, setCapabilityFilter] = useState("all");
  const [riskFilter, setRiskFilter] = useState("all");
  const [selectedRecord, setSelectedRecord] = useState<AuditRecordView | null>(
    null,
  );

  const isDesktop = runtime === "desktop";

  // 当从 SQL 结果或审批记录带 invocationId 跳转进入时，同步填入检索词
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
    if (decision !== "all") {
      input.decision = decision;
    }
    if (principalKind !== "all") {
      input.principalKind = principalKind;
    }
    if (capabilityFilter !== "all") {
      input.capability = capabilityFilter;
    }
    if (beforeSeq !== undefined) {
      input.beforeSeq = beforeSeq;
    }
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
    if (chainResource.status === "error") {
      return (
        <span className="ok-row ok-small ok-error-text">
          <Icon name="TriangleAlert" size={14} />
          <span>审计链校验服务不可用：{chainResource.message}</span>
        </span>
      );
    }
    if (chainResource.status === "unavailable") {
      return (
        <span className="ok-row ok-small ok-muted">
          <Icon name="Link2" size={14} />
          <span>链校验状态：预览模式（未执行校验）</span>
        </span>
      );
    }
    return (
      <span className="ok-row ok-small ok-muted">
        <Icon name="Link2" size={14} />
        <span>链校验状态：尚未执行校验（请点击「校验完整性」）</span>
      </span>
    );
  }

  return (
    <div className="ok-page-scroll">
      <div className="ok-content">
        <div className="ok-page-header">
          <div>
            <h1>审计日志</h1>
            <p className="ok-muted">
              经由 <code>meta.audit_search</code> 分页检索防篡改哈希链记录，按调用编号追溯主体、环境、风险分级与脱敏载荷。
            </p>
          </div>
          <div className="ok-tools">
            <button
              type="button"
              className="ok-btn ok-btn--secondary"
              disabled={!isDesktop}
              onClick={() => onSearch(buildSearchInput())}
            >
              <Icon name="RefreshCw" size={14} />
              <span>刷新检索</span>
            </button>
            <button
              type="button"
              className="ok-btn ok-btn--secondary"
              disabled={!isDesktop || chainResource.status === "loading"}
              onClick={onVerifyChain}
            >
              <Icon name="ShieldCheck" size={15} />
              <span>校验完整性</span>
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

        <div className="ok-filter-bar ok-mt-16">
          <div className="ok-filter-bar__controls">
            <div className="ok-input-box ok-input-box--sm">
              <Icon name="Search" size={14} className="ok-muted" />
              <input
                type="text"
                value={effectiveKeyword}
                onChange={(event) => {
                  if (highlightInvocationId) {
                    onClearHighlight();
                  }
                  setKeyword(event.target.value);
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
              onChange={(event) => {
                const nextPrincipal = event.target.value;
                setPrincipalKind(nextPrincipal);
                if (isDesktop) {
                  const next: AuditSearchInput = { limit: 50 };
                  if (decision !== "all") next.decision = decision;
                  if (nextPrincipal !== "all")
                    next.principalKind = nextPrincipal;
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
              onChange={(event) => {
                const nextCap = event.target.value;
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
              <option value="db.query">db.query</option>
              <option value="db.schema">db.schema</option>
              <option value="db.explain">db.explain</option>
              <option value="db.list_connections">db.list_connections</option>
              <option value="meta.set_environment">meta.set_environment</option>
              <option value="meta.audit_search">meta.audit_search</option>
            </select>

            <select
              className="ok-select"
              aria-label="按风险等级筛选"
              value={riskFilter}
              onChange={(event) => setRiskFilter(event.target.value)}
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
            <div
              className="ok-results-scroll"
              tabIndex={0}
              aria-label="审计日志表格区域"
            >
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
                {selectedRecord.principal_kind} /{" "}
                {selectedRecord.principal_label}
              </span>
              {selectedRecord.grant_id && (
                <>
                  <span>MCP 授权 ID</span>
                  <code className="ok-mono">{selectedRecord.grant_id}</code>
                </>
              )}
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
              <span>执行结果</span>
              <span>
                {selectedRecord.outcome ?? "未执行"}
                {selectedRecord.duration_ms !== null
                  ? ` · ${selectedRecord.duration_ms} ms`
                  : ""}
              </span>
              <span>参数哈希</span>
              <code className="ok-mono ok-break-all">
                {selectedRecord.params_hash}
              </code>
              <span>前序哈希</span>
              <code className="ok-mono ok-break-all">
                {selectedRecord.prev_hash}
              </code>
              <span>本行哈希</span>
              <code className="ok-mono ok-break-all">{selectedRecord.hash}</code>
            </div>

            {selectedRecord.risk_reasons.length > 0 && (
              <div className="ok-inset">
                <strong>风险理由</strong>
                {selectedRecord.risk_reasons.map((r, idx) => (
                  <span key={idx} className="ok-small">
                    <code>{r.code}</code>：{r.message}
                  </span>
                ))}
              </div>
            )}

            <div className="ok-inset">
              <strong>脱敏载荷 (payload_redacted)</strong>
              <pre className="ok-license-pre ok-max-h-220">
                {selectedRecord.payload_redacted}
              </pre>
            </div>

            {selectedRecord.error && (
              <div className="ok-note ok-note--red">
                <Icon name="TriangleAlert" size={15} />
                <div>
                  <strong>脱敏错误记录</strong>
                  <p>{selectedRecord.error}</p>
                </div>
              </div>
            )}
          </div>
        </FocusTrapDialog>
      )}
    </div>
  );
}
