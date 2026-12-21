import {
  OFFLINE_SERVICE_RESOURCES,
  SECURITY_BASELINE_RULES,
  type ApprovalTab,
} from "../../bridge";
import { Icon } from "../../shell";
import { ServiceStatusCard } from "../common/ServiceStatusCard";

export interface ApprovalsPageProps {
  activeTab: ApprovalTab;
  onTabChange: (tab: ApprovalTab) => void;
  onOpenSecuritySettings: () => void;
}

export function ApprovalsPage({
  activeTab,
  onTabChange,
  onOpenSecuritySettings,
}: ApprovalsPageProps) {
  return (
    <div className="ok-page-scroll">
      <div className="ok-content">
        <div className="ok-page-header">
          <div>
            <h1>操作审批</h1>
            <p className="ok-muted">
              高风险与受控写操作须经人工核对目标环境、真实执行原文与影响范围后方可放行。审批不绑定默认回车批准。
            </p>
          </div>
          <button
            type="button"
            className="ok-btn ok-btn--secondary"
            onClick={onOpenSecuritySettings}
          >
            <Icon name="ShieldCheck" size={15} />
            <span>策略设置</span>
          </button>
        </div>

        <div className="ok-tabs ok-tabs--card-top" role="tablist" aria-label="审批状态筛选">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "pending"}
            className={activeTab === "pending" ? "ok-tab ok-tab--on" : "ok-tab"}
            onClick={() => onTabChange("pending")}
          >
            待处理
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "processed"}
            className={activeTab === "processed" ? "ok-tab ok-tab--on" : "ok-tab"}
            onClick={() => onTabChange("processed")}
          >
            已处理
          </button>
          <span className="ok-tabs__right-meta ok-tag ok-tag--muted">
            审批队列尚未接入
          </span>
        </div>

        <div className="ok-approval-grid ok-mt-16">
          <div className="ok-stack">
            <ServiceStatusCard
              resource={OFFLINE_SERVICE_RESOURCES.approvals}
              title={activeTab === "pending" ? "待处理审批队列" : "已处理审批记录"}
            />
          </div>

          <section className="ok-card ok-stack" aria-label="审批确认界面规范">
            <div className="ok-between">
              <h2>审批详情与确认结构</h2>
              <span className="ok-tag ok-tag--amber">未接入 · 无可提交操作</span>
            </div>

            <div className="ok-kv">
              <span>发起主体</span>
              <span className="ok-muted">后端可信判定（人工 / 内置 Agent / MCP / CLI）</span>
              <span>目标与环境</span>
              <span className="ok-muted">连接名称 + 环境文字与色标（未标注按生产处理）</span>
              <span>风险与期限</span>
              <span className="ok-muted">Rust 控制有效期（默认 5 分钟），过期自动拒绝</span>
              <span>参数校验</span>
              <span className="ok-muted">核对调用编号与 paramsHash，原子消费一次</span>
            </div>

            <div className="ok-inset">
              <strong>真实待执行原文区（可独立滚动，禁止裁切）</strong>
              <p className="ok-muted ok-small">
                接入审批通道后，此处将完整展示实际执行的 SQL / 命令原文与影响范围预览；估算未知明确标注「无法估算」，缺失必需原文或目标时禁用批准。
              </p>
            </div>

            <div className="ok-note ok-note--blue">
              <Icon name="ShieldCheck" size={16} />
              <div>
                <strong>「已批准」与「执行成功」严格分离</strong>
                <p>
                  仅当收到审计写入成功后的最终执行回执才展示结果；若审计写入失败，将隐藏结果并触发全局阻断告警，绝不自动重试。
                </p>
              </div>
            </div>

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
          </section>
        </div>
      </div>
    </div>
  );
}
