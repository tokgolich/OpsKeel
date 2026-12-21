import { useEffect, useRef, useState } from "react";
import {
  backendEnvToTag,
  computeRemainingMs,
  createLatestRequestGuard,
  formatEnvironmentLabel,
  formatEnvironmentTone,
  hasAnyExpiredApproval,
  SECURITY_BASELINE_RULES,
  type ApprovalDecisionAction,
  type ApprovalDetail,
  type ApprovalSummary,
  type ApprovalTab,
  type BridgeCallResult,
  type PendingApprovalsSnapshot,
  type PreviewPayload,
  type ResolvedApprovalRecord,
  type Resource,
  type RuntimeKind,
} from "../../bridge";
import { Icon } from "../../shell";
import { ServiceStatusCard } from "../common/ServiceStatusCard";

export interface ApprovalsPageProps {
  runtime: RuntimeKind;
  activeTab: ApprovalTab;
  pendingResource: Resource<PendingApprovalsSnapshot>;
  resolvedRecords: ResolvedApprovalRecord[];
  onTabChange: (tab: ApprovalTab) => void;
  onRefresh: () => void;
  onLoadDetail: (
    invocationId: string,
  ) => Promise<BridgeCallResult<ApprovalDetail>>;
  onResolveApproval: (input: {
    invocationId: string;
    decision: ApprovalDecisionAction;
    paramsHash?: string;
    confirmedConnectionName?: string;
    reason?: string;
  }) => Promise<BridgeCallResult<ResolvedApprovalRecord>>;
  onOpenSecuritySettings: () => void;
  onJumpToAudit: (invocationId: string) => void;
}

function formatCountdown(ms: number): string {
  const clamped = Math.max(0, Math.ceil(ms / 1000));
  const mins = Math.floor(clamped / 60);
  const secs = clamped % 60;
  return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
}

function renderPreviewDetail(preview: PreviewPayload) {
  const detail = preview.detail;
  switch (detail.type) {
    case "text":
      return <pre className="ok-license-pre ok-max-h-220">{detail.text}</pre>;
    case "diff":
      return <pre className="ok-license-pre ok-max-h-220">{detail.unified}</pre>;
    case "command":
      return (
        <div className="ok-kv ok-small">
          <span>主机</span>
          <span className="ok-mono">{detail.host}</span>
          <span>用户</span>
          <span className="ok-mono">{detail.user}</span>
          <span>命令原文</span>
          <code className="ok-mono">{detail.command}</code>
        </div>
      );
    case "key_sample":
      return (
        <div className="ok-small">
          <p>匹配键数量：{detail.matched}</p>
          <p className="ok-mono ok-muted">{detail.sample.join(", ")}</p>
        </div>
      );
    case "row_sample":
      return (
        <p className="ok-small ok-muted">
          变更抽样列：{detail.columns.join(", ")}（修改前 {detail.before.length}{" "}
          行 / 修改后 {detail.after.length} 行）
        </p>
      );
  }
}

export function ApprovalsPage({
  runtime,
  activeTab,
  pendingResource,
  resolvedRecords,
  onTabChange,
  onRefresh,
  onLoadDetail,
  onResolveApproval,
  onOpenSecuritySettings,
  onJumpToAudit,
}: ApprovalsPageProps) {
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<ApprovalDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  // 生产 L3 手输连接名与拒绝原因（关闭、切换或失效时立即清除）
  const [confirmConnInput, setConfirmConnInput] = useState("");
  const [denyReasonInput, setDenyReasonInput] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [actionFeedback, setActionFeedback] = useState<{
    tone: "green" | "red";
    text: string;
    invocationId?: string;
  } | null>(null);

  // 列表与详情各自维护独立的获取时刻锚点，防止列表快照到点开详情之间流逝的时间被重复扣减
  const [listAnchorMs, setListAnchorMs] = useState<number>(() => Date.now());
  const [detailAnchorMs, setDetailAnchorMs] = useState<number>(() => Date.now());
  const [nowMs, setNowMs] = useState<number>(() => Date.now());

  // 详情加载序号守卫与组件存活标记（防快速切卡或卸载后晚返回覆写敏感原文）
  const detailGuardRef = useRef(createLatestRequestGuard());
  const mountedRef = useRef(true);
  const lastExpiryRefreshAtRef = useRef(0);

  const pendingItems: ApprovalSummary[] =
    pendingResource.status === "ready" ? pendingResource.data.items : [];

  useEffect(() => {
    mountedRef.current = true;
    const guard = detailGuardRef.current;
    return () => {
      mountedRef.current = false;
      guard.invalidate();
    };
  }, []);

  useEffect(() => {
    if (pendingResource.status === "ready") {
      const t = Date.now();
      setListAnchorMs(t);
      setNowMs(t);
    }
  }, [pendingResource]);

  useEffect(() => {
    if (pendingItems.length === 0 && detail === null) {
      return;
    }
    const timer = window.setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => window.clearInterval(timer);
  }, [pendingItems.length, detail]);

  // 任意待审批项（或当前详情）倒计时归零时节流触发刷新，避免过期项残留角标并阻断更新重启
  useEffect(() => {
    if (runtime !== "desktop" || pendingItems.length === 0) {
      return;
    }
    const listExpired = hasAnyExpiredApproval(
      pendingItems,
      listAnchorMs,
      nowMs,
    );
    const activeDetailExpired =
      detail !== null &&
      computeRemainingMs(detail.remainingMs, detailAnchorMs, nowMs) === 0;
    if (!listExpired && !activeDetailExpired) {
      return;
    }
    const now = Date.now();
    if (now - lastExpiryRefreshAtRef.current < 2000) {
      return;
    }
    lastExpiryRefreshAtRef.current = now;
    onRefresh();
  }, [
    runtime,
    pendingItems,
    listAnchorMs,
    detail,
    detailAnchorMs,
    nowMs,
    onRefresh,
  ]);

  // 当已选中的待审批卡片消失或切走时，立刻使在途详情请求失效并清除内存中的原文与二次确认输入（frontend-shell.md §3）
  useEffect(() => {
    if (!selectedId) {
      return;
    }
    const stillPending = pendingItems.some(
      (item) => item.invocationId === selectedId,
    );
    if (!stillPending) {
      detailGuardRef.current.invalidate();
      setSelectedId(null);
      setDetail(null);
      setDetailLoading(false);
      setConfirmConnInput("");
      setDenyReasonInput("");
    }
  }, [pendingItems, selectedId]);

  async function selectApproval(invocationId: string) {
    const reqSeq = detailGuardRef.current.next();
    setSelectedId(invocationId);
    setDetail(null);
    setConfirmConnInput("");
    setDenyReasonInput("");
    setDetailError(null);
    setActionFeedback(null);
    setDetailLoading(true);

    const res = await onLoadDetail(invocationId);
    if (!mountedRef.current || !detailGuardRef.current.isLatest(reqSeq)) {
      // 晚返回的旧卡片响应或组件已卸载：直接丢弃，绝不覆写当前详情面板的原文
      return;
    }

    setDetailLoading(false);
    if (!res.ok) {
      setDetail(null);
      setDetailError(res.unavailable ? res.reason : res.error.message);
      return;
    }
    const fetchedAt = Date.now();
    setDetailAnchorMs(fetchedAt);
    setNowMs(fetchedAt);
    setDetail(res.data);
  }

  async function handleSubmitDecision(decision: ApprovalDecisionAction) {
    if (!detail || submitting) {
      return;
    }
    if (decision === "deny_with_reason" && !denyReasonInput.trim()) {
      setActionFeedback({
        tone: "red",
        text: "请先填写拒绝原因（将反馈给调用方/Agent，请勿填写任何凭据）。",
      });
      return;
    }

    setSubmitting(true);
    setActionFeedback(null);
    const targetInvocationId = detail.invocationId;
    const res = await onResolveApproval({
      invocationId: targetInvocationId,
      decision,
      paramsHash: decision === "approve" ? detail.paramsHash : undefined,
      confirmedConnectionName:
        decision === "approve" && detail.requiresConnectionName
          ? confirmConnInput
          : undefined,
      reason:
        decision === "deny_with_reason" ? denyReasonInput.trim() : undefined,
    });
    if (!mountedRef.current) {
      return;
    }
    setSubmitting(false);

    if (!res.ok) {
      setActionFeedback({
        tone: "red",
        text: res.unavailable ? res.reason : res.error.message,
      });
      return;
    }

    // 成功后立即使任何在途详情请求失效并清除原文与确认输入
    detailGuardRef.current.invalidate();
    setDetail(null);
    setSelectedId(null);
    setConfirmConnInput("");
    setDenyReasonInput("");
    setActionFeedback({
      tone: "green",
      text:
        decision === "approve"
          ? "已提交批准回执（请注意：「已批准」与「执行成功」分离，最终结果以审计记录为准）。"
          : "已提交拒绝决定，该调用不会执行。",
      invocationId: targetInvocationId,
    });
  }

  const detailRemainingMs = detail
    ? computeRemainingMs(detail.remainingMs, detailAnchorMs, nowMs)
    : 0;
  const detailExpired = detail !== null && detailRemainingMs === 0;
  const isProdL4 =
    detail !== null &&
    detail.riskLevel === "L4" &&
    (detail.environment === "prod" || detail.environment === "unknown");
  const missingRequiredPayload =
    detail !== null && !detail.exactPayload.trim();
  const connNameMismatch =
    detail !== null &&
    detail.requiresConnectionName &&
    confirmConnInput !== detail.connectionName;

  const canApprove =
    detail !== null &&
    !submitting &&
    !detailExpired &&
    !isProdL4 &&
    !missingRequiredPayload &&
    !connNameMismatch;

  return (
    <div className="ok-page-scroll">
      <div className="ok-content">
        <div className="ok-page-header">
          <div>
            <h1>操作审批</h1>
            <p className="ok-muted">
              高风险与受控写操作须经人工核对目标环境、真实执行原文与影响范围后方可放行。审批绝不绑定默认回车批准。
            </p>
          </div>
          <div className="ok-tools">
            {runtime === "desktop" && (
              <button
                type="button"
                className="ok-btn ok-btn--secondary"
                onClick={onRefresh}
              >
                <Icon name="RefreshCw" size={14} />
                <span>刷新队列</span>
              </button>
            )}
            <button
              type="button"
              className="ok-btn ok-btn--secondary"
              onClick={onOpenSecuritySettings}
            >
              <Icon name="ShieldCheck" size={15} />
              <span>策略设置</span>
            </button>
          </div>
        </div>

        <div
          className="ok-tabs ok-tabs--card-top"
          role="tablist"
          aria-label="审批状态筛选"
        >
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "pending"}
            className={activeTab === "pending" ? "ok-tab ok-tab--on" : "ok-tab"}
            onClick={() => onTabChange("pending")}
          >
            待处理 ({pendingItems.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "processed"}
            className={
              activeTab === "processed" ? "ok-tab ok-tab--on" : "ok-tab"
            }
            onClick={() => onTabChange("processed")}
          >
            已处理 ({resolvedRecords.length})
          </button>
          <span
            className={`ok-tabs__right-meta ok-tag ${
              runtime === "desktop" &&
              pendingResource.status === "ready" &&
              pendingResource.data.desktopOnline
                ? "ok-tag--green"
                : "ok-tag--muted"
            }`}
          >
            {runtime === "browser"
              ? "浏览器预览"
              : pendingResource.status === "ready" &&
                  pendingResource.data.desktopOnline
                ? "桌面审批通道在线"
                : "审批通道离线"}
          </span>
        </div>

        {actionFeedback && (
          <div
            className={
              actionFeedback.tone === "green"
                ? "ok-note ok-note--green ok-mt-16"
                : "ok-note ok-note--red ok-mt-16"
            }
            role="status"
          >
            <Icon
              name={
                actionFeedback.tone === "green"
                  ? "CircleCheck"
                  : "TriangleAlert"
              }
              size={16}
            />
            <div className="ok-between ok-full-width ok-wrap-gap">
              <span>{actionFeedback.text}</span>
              {actionFeedback.invocationId && (
                <button
                  type="button"
                  className="ok-btn ok-btn--secondary ok-btn--sm"
                  onClick={() => onJumpToAudit(actionFeedback.invocationId!)}
                >
                  前往审计核对
                </button>
              )}
            </div>
          </div>
        )}

        {activeTab === "processed" ? (
          <div className="ok-mt-16">
            {resolvedRecords.length === 0 ? (
              <ServiceStatusCard
                resource={{
                  status: "empty",
                  message: "本次桌面会话尚无已处理的审批记录。",
                }}
                title="已处理审批记录"
              />
            ) : (
              <div className="ok-card ok-card--flush">
                <div className="ok-results-scroll" tabIndex={0}>
                  <table className="ok-data-table">
                    <thead>
                      <tr>
                        <th>处理时间</th>
                        <th>调用编号</th>
                        <th>能力</th>
                        <th>目标连接</th>
                        <th>风险</th>
                        <th>决定</th>
                        <th>说明 / 追溯</th>
                      </tr>
                    </thead>
                    <tbody>
                      {resolvedRecords.map((rec) => (
                        <tr key={`${rec.invocationId}-${rec.resolvedAt}`}>
                          <td className="ok-mono ok-small">
                            {rec.resolvedAt.slice(0, 19).replace("T", " ")}
                          </td>
                          <td className="ok-mono">
                            {rec.invocationId.slice(0, 8)}
                          </td>
                          <td className="ok-mono">{rec.capability}</td>
                          <td>{rec.connectionName || "—"}</td>
                          <td>
                            <span className="ok-tag ok-tag--amber">
                              {rec.riskLevel}
                            </span>
                          </td>
                          <td>
                            <span
                              className={`ok-tag ${
                                rec.decision === "approve"
                                  ? "ok-tag--blue"
                                  : "ok-tag--red"
                              }`}
                            >
                              {rec.decision === "approve"
                                ? "已批准"
                                : rec.decision === "deny_with_reason"
                                  ? "拒绝并说明"
                                  : "已拒绝"}
                            </span>
                          </td>
                          <td>
                            <div className="ok-tools">
                              {rec.reason && (
                                <span className="ok-small ok-muted">
                                  {rec.reason}
                                </span>
                              )}
                              <button
                                type="button"
                                className="ok-link-btn"
                                onClick={() => onJumpToAudit(rec.invocationId)}
                              >
                                查看审计
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        ) : (
          <div className="ok-approval-grid ok-mt-16">
            {/* 左侧待审批摘要列（刻意不展示原文，仅展示摘要与倒计时） */}
            <div className="ok-stack">
              {pendingResource.status !== "ready" ? (
                <ServiceStatusCard
                  resource={pendingResource}
                  title="待处理审批队列"
                />
              ) : pendingItems.length === 0 ? (
                <ServiceStatusCard
                  resource={{
                    status: "empty",
                    message:
                      "当前没有待审批的高风险操作。当桌面端或外部 Agent/MCP 触发需确认能力时，将实时出现在此处。",
                  }}
                  title="待审批队列为空"
                />
              ) : (
                pendingItems.map((item) => {
                  const envTag = backendEnvToTag(item.environment);
                  const remain = computeRemainingMs(
                    item.remainingMs,
                    listAnchorMs,
                    nowMs,
                  );
                  const active = selectedId === item.invocationId;
                  return (
                    <button
                      key={item.invocationId}
                      type="button"
                      className={
                        active
                          ? "ok-card ok-approval-card ok-approval-card--active"
                          : "ok-card ok-approval-card"
                      }
                      onClick={() => void selectApproval(item.invocationId)}
                    >
                      <div className="ok-between">
                        <strong className="ok-mono">{item.capability}</strong>
                        <span className="ok-tag ok-tag--red">
                          {item.riskLevel}
                        </span>
                      </div>
                      <div className="ok-row ok-wrap-gap">
                        <span className="ok-small">
                          {item.connectionName || "无目标"}
                        </span>
                        <span
                          className={`ok-tag ok-tag--${formatEnvironmentTone(envTag)}`}
                        >
                          {formatEnvironmentLabel(envTag)}
                        </span>
                      </div>
                      <div className="ok-between ok-small ok-muted">
                        <span>{item.principalLabel}</span>
                        <span
                          className={
                            remain < 60_000
                              ? "ok-mono ok-error-text"
                              : "ok-mono"
                          }
                        >
                          剩余 {formatCountdown(remain)}
                        </span>
                      </div>
                    </button>
                  );
                })
              )}
            </div>

            {/* 右侧可信详情确认面板（含完整原文、估算预览、生产 L3 连接名手输复核） */}
            <section
              className="ok-card ok-stack"
              aria-label="审批详情与确认面板"
              onKeyDown={(event) => {
                // 严禁默认回车直接触发批准（docs/frontend-shell.md §2 / §5）
                if (event.key === "Enter" && event.target instanceof HTMLInputElement) {
                  event.preventDefault();
                }
              }}
            >
              {detailLoading ? (
                <p className="ok-muted">正在加载待审批详情与执行原文…</p>
              ) : detailError ? (
                <div className="ok-note ok-note--red" role="alert">
                  <Icon name="TriangleAlert" size={16} />
                  <span>{detailError}</span>
                </div>
              ) : detail ? (
                <>
                  <div className="ok-between ok-wrap-gap">
                    <div>
                      <h2>
                        {detail.approvalKind === "confirm"
                          ? "人工操作确认"
                          : "外部主体操作审批"}
                      </h2>
                      <p className="ok-muted ok-small ok-mono">
                        invocation_id: {detail.invocationId}
                      </p>
                    </div>
                    <div className="ok-tools">
                      <span className="ok-tag ok-tag--red">
                        {detail.riskLevel}
                      </span>
                      <span
                        className={`ok-tag ${
                          detailExpired ? "ok-tag--red" : "ok-tag--amber"
                        }`}
                      >
                        {detailExpired
                          ? "已超时过期"
                          : `剩余 ${formatCountdown(detailRemainingMs)}`}
                      </span>
                    </div>
                  </div>

                  <div className="ok-kv">
                    <span>发起主体</span>
                    <span className="ok-mono">{detail.principalLabel}</span>
                    <span>目标连接</span>
                    <div className="ok-row ok-wrap-gap">
                      <strong>{detail.connectionName || "—"}</strong>
                      <span
                        className={`ok-tag ok-tag--${formatEnvironmentTone(
                          backendEnvToTag(detail.environment),
                        )}`}
                      >
                        {formatEnvironmentLabel(
                          backendEnvToTag(detail.environment),
                        )}
                      </span>
                    </div>
                    <span>调用能力</span>
                    <code className="ok-mono">{detail.capability}</code>
                    <span>参数哈希</span>
                    <code className="ok-mono ok-clip" title={detail.paramsHash}>
                      {detail.paramsHash.slice(0, 24)}…
                    </code>
                    <span>风险理由</span>
                    <div className="ok-stack-sm">
                      {detail.riskReasons.length === 0 ? (
                        <span className="ok-muted">无额外风险说明</span>
                      ) : (
                        detail.riskReasons.map((reason, idx) => (
                          <span key={idx} className="ok-small">
                            <code>{reason.code}</code>：{reason.message}
                          </span>
                        ))
                      )}
                    </div>
                  </div>

                  <div className="ok-inset">
                    <strong>真实待执行原文（非模型摘要，可完整滚动）</strong>
                    <pre className="ok-license-pre ok-max-h-220">
                      {detail.exactPayload || "（缺失原文，已禁用批准）"}
                    </pre>
                  </div>

                  <div className="ok-inset">
                    <div className="ok-between">
                      <strong>执行前最小只读估算预览</strong>
                      <span className="ok-tag ok-tag--muted">
                        {detail.preview
                          ? detail.preview.affected !== null
                            ? `预计影响约 ${detail.preview.affected} 行`
                            : "无法估算精确行数"
                          : "无法预览"}
                      </span>
                    </div>
                    {detail.preview ? (
                      <>
                        <p className="ok-small">{detail.preview.summary}</p>
                        {renderPreviewDetail(detail.preview)}
                      </>
                    ) : (
                      <p className="ok-muted ok-small">
                        无法预览：该操作不支持只读预览或预览失败，系统已按策略规则将风险等级 +1。
                      </p>
                    )}
                  </div>

                  {detail.requiresConnectionName && (
                    <div className="ok-note ok-note--amber">
                      <Icon name="TriangleAlert" size={16} />
                      <div className="ok-stack-sm ok-full-width">
                        <strong>生产 / 高危二次确认：请手动输入目标连接名</strong>
                        <p>
                          为防误操作，必须手动输入完整目标连接名{" "}
                          <code>{detail.connectionName}</code>{" "}
                          后方可点击确认（后端同样执行严格复核）。
                        </p>
                        <input
                          type="text"
                          className="ok-text-input"
                          value={confirmConnInput}
                          onChange={(e) => setConfirmConnInput(e.target.value)}
                          placeholder={`请输入 ${detail.connectionName}`}
                          aria-label="手动输入目标连接名以二次确认"
                          autoComplete="off"
                        />
                      </div>
                    </div>
                  )}

                  <label className="ok-field">
                    <span>拒绝理由（可选；点击「拒绝并说明原因」时必填）</span>
                    <input
                      type="text"
                      value={denyReasonInput}
                      onChange={(e) => setDenyReasonInput(e.target.value)}
                      placeholder="例如：生产库暂不允许写操作，请改用只读查询"
                    />
                  </label>

                  <div className="ok-between ok-wrap-gap">
                    <div className="ok-tools">
                      <button
                        type="button"
                        className="ok-btn ok-btn--danger"
                        disabled={submitting || detailExpired}
                        onClick={() => void handleSubmitDecision("deny")}
                      >
                        拒绝
                      </button>
                      <button
                        type="button"
                        className="ok-btn ok-btn--secondary"
                        disabled={
                          submitting ||
                          detailExpired ||
                          !denyReasonInput.trim()
                        }
                        onClick={() =>
                          void handleSubmitDecision("deny_with_reason")
                        }
                      >
                        拒绝并说明原因
                      </button>
                    </div>

                    <button
                      type="button"
                      className="ok-btn ok-btn--primary"
                      disabled={!canApprove}
                      title={
                        isProdL4
                          ? "生产 L4 破坏性操作不可批准"
                          : connNameMismatch
                            ? "请先输入完全一致的目标连接名"
                            : "提交人工批准回执"
                      }
                      onClick={() => void handleSubmitDecision("approve")}
                    >
                      {submitting
                        ? "提交中…"
                        : detail.approvalKind === "confirm"
                          ? "确认执行"
                          : "批准执行"}
                    </button>
                  </div>
                </>
              ) : (
                <>
                  <div className="ok-between">
                    <h2>审批详情与确认结构</h2>
                    <span className="ok-tag ok-tag--muted">
                      {pendingItems.length > 0
                        ? "请从左侧选择待办"
                        : "当前无可审项目"}
                    </span>
                  </div>
                  <p className="ok-muted ok-small">
                    点击左侧任意待审批卡片后，系统将按调用编号实时拉取完整执行原文、参数哈希与最小只读估算预览；关闭或失效时自动清除内存中的原文与输入。
                  </p>
                  <div className="ok-baseline-list">
                    {SECURITY_BASELINE_RULES.slice(0, 3).map((rule) => (
                      <div key={rule.title} className="ok-baseline-list__row">
                        <span>{rule.title}</span>
                        <span className={`ok-tag ok-tag--${rule.tone}`}>
                          {rule.badge}
                        </span>
                      </div>
                    ))}
                  </div>
                </>
              )}
            </section>
          </div>
        )}
      </div>
    </div>
  );
}
