import { useState } from "react";
import { OFFLINE_SERVICE_RESOURCES } from "../../bridge";
import { Icon } from "../../shell";
import { ServiceStatusCard } from "../common/ServiceStatusCard";

export function AuditPage() {
  const [keyword, setKeyword] = useState("");
  const [decision, setDecision] = useState<"all" | "allow" | "deny" | "approve">("all");
  const [riskFilter, setRiskFilter] = useState("all");

  return (
    <div className="ok-page-scroll">
      <div className="ok-content">
        <div className="ok-page-header">
          <div>
            <h1>审计日志</h1>
            <p className="ok-muted">
              按调用编号追溯每次操作的来源主体、目标连接、风险分级、策略决策与脱敏记录。
            </p>
          </div>
          <div className="ok-tools">
            <button
              type="button"
              className="ok-btn ok-btn--secondary"
              disabled
              title="需接入独立审计链校验服务"
            >
              <Icon name="ShieldCheck" size={15} />
              <span>校验完整性</span>
            </button>
            <button
              type="button"
              className="ok-btn ok-btn--secondary"
              disabled
              title="审计服务尚未接入，无可导出记录"
            >
              <Icon name="Download" size={15} />
              <span>导出</span>
            </button>
          </div>
        </div>

        <div className="ok-filter-bar">
          <div className="ok-filter-bar__controls">
            <div className="ok-input-box ok-input-box--sm">
              <Icon name="Search" size={14} className="ok-muted" />
              <input
                type="text"
                value={keyword}
                onChange={(event) => setKeyword(event.target.value)}
                placeholder="按调用编号、主体或连接筛选…"
                aria-label="筛选审计日志"
              />
            </div>

            <div className="ok-seg" role="group" aria-label="按策略决策筛选">
              {(
                [
                  ["all", "全部"],
                  ["allow", "放行"],
                  ["approve", "审批"],
                  ["deny", "拒绝"],
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  className={decision === id ? "ok-seg__btn ok-seg__btn--on" : "ok-seg__btn"}
                  aria-pressed={decision === id}
                  onClick={() => setDecision(id)}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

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

        <div className="ok-card ok-card--flush">
          <div className="ok-results-scroll" tabIndex={0} aria-label="审计日志表格区域">
            <table className="ok-data-table">
              <thead>
                <tr>
                  <th>时间</th>
                  <th>调用编号</th>
                  <th>能力 / 操作</th>
                  <th>发起主体</th>
                  <th>目标连接</th>
                  <th>风险</th>
                  <th>决策</th>
                </tr>
              </thead>
              <tbody>
                <tr className="ok-data-table__empty-row">
                  <td colSpan={7}>
                    数据来源 <code>meta.audit_search</code> 尚未接入，暂无真实审计记录。
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          <div className="ok-workfoot">
            <span className="ok-muted ok-small">
              审计检索尚未接入（不展示模拟日志）
            </span>
            <span className="ok-row ok-small ok-muted">
              <Icon name="Link2" size={14} />
              <span>链校验状态：审计服务不可用（未执行校验）</span>
            </span>
          </div>
        </div>

        <div className="ok-mt-16">
          <ServiceStatusCard
            compact
            resource={OFFLINE_SERVICE_RESOURCES.auditLogs}
            title="审计服务连接说明"
          />
        </div>
      </div>
    </div>
  );
}
