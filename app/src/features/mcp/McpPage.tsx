import { useState } from "react";
import {
  OFFLINE_SERVICE_RESOURCES,
  PLANNED_MCP_TOOLS,
  type McpTab,
} from "../../bridge";
import { FocusTrapDialog, Icon } from "../../shell";
import { ServiceStatusCard } from "../common/ServiceStatusCard";

export interface McpPageProps {
  activeTab: McpTab;
  onTabChange: (tab: McpTab) => void;
  onOpenGrantModal: () => void;
}

export function McpPage({
  activeTab,
  onTabChange,
  onOpenGrantModal,
}: McpPageProps) {
  return (
    <div className="ok-page-scroll">
      <div className="ok-content">
        <div className="ok-page-header">
          <div>
            <h1>MCP 访问</h1>
            <p className="ok-muted">
              授权外部 MCP 客户端使用指定连接与工具。所有调用均统一经过策略引擎与审计日志，默认仅开放只读能力。
            </p>
          </div>
          <button
            type="button"
            className="ok-btn ok-btn--primary"
            onClick={onOpenGrantModal}
          >
            <Icon name="Plus" size={15} />
            <span>查看客户端授权表单</span>
          </button>
        </div>

        <section className="ok-card ok-between ok-wrap-gap">
          <div className="ok-row">
            <span className="ok-tile ok-tile--blue">
              <Icon name="Blocks" size={20} />
            </span>
            <div>
              <h3>MCP Server</h3>
              <p className="ok-muted ok-small">
                本地受控服务 · 仅允许已显式授权的客户端访问
              </p>
            </div>
          </div>

          <div className="ok-row">
            <span className="ok-tag ok-tag--muted">尚未接入</span>
            <button
              type="button"
              role="switch"
              aria-checked={false}
              aria-label="MCP Server 开关（服务尚未接入）"
              className="ok-switch"
              disabled
            >
              <span className="ok-switch__thumb" />
            </button>
          </div>
        </section>

        <div className="ok-tabs ok-mt-16" role="tablist" aria-label="MCP 管理视图">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "clients"}
            className={activeTab === "clients" ? "ok-tab ok-tab--on" : "ok-tab"}
            onClick={() => onTabChange("clients")}
          >
            客户端授权
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "tools"}
            className={activeTab === "tools" ? "ok-tab ok-tab--on" : "ok-tab"}
            onClick={() => onTabChange("tools")}
          >
            开放工具基线
          </button>
        </div>

        <div className="ok-mt-16">
          {activeTab === "clients" ? (
            <ServiceStatusCard
              resource={OFFLINE_SERVICE_RESOURCES.mcpServer}
              title="MCP 客户端授权列表尚未接入"
            />
          ) : (
            <div className="ok-card ok-card--flush">
              <div className="ok-results-scroll" tabIndex={0} aria-label="MCP 规划开放工具表">
                <table className="ok-data-table">
                  <thead>
                    <tr>
                      <th>能力 ID</th>
                      <th>用途说明</th>
                      <th>授权范围</th>
                      <th>默认策略</th>
                      <th>接入状态</th>
                    </tr>
                  </thead>
                  <tbody>
                    {PLANNED_MCP_TOOLS.map((tool) => (
                      <tr key={tool.capability}>
                        <td>
                          <code className="ok-accent-text">{tool.capability}</code>
                        </td>
                        <td>{tool.description}</td>
                        <td>{tool.scope}</td>
                        <td>
                          <span className="ok-tag ok-tag--green">
                            {tool.defaultPolicy}
                          </span>
                        </td>
                        <td>
                          <span className="ok-tag ok-tag--muted">
                            {tool.statusLabel}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>

        <div className="ok-note ok-note--blue ok-mt-16">
          <Icon name="ShieldCheck" size={16} />
          <div>
            默认仅开放只读工具。写入权限按客户端与连接单独授权；桌面端未运行时，后端自动拒绝需审批的请求。
          </div>
        </div>
      </div>
    </div>
  );
}

export function McpGrantModal({ onClose }: { onClose: () => void }) {
  const [clientName, setClientName] = useState("");
  const [permission, setPermission] = useState("readonly");

  return (
    <FocusTrapDialog
      title="客户端授权"
      subtitle="表单结构预览 · 令牌签发与撤销需等待 MCP 授权服务接入"
      onClose={onClose}
      footer={
        <div className="ok-tools ok-tools--end">
          <button
            type="button"
            className="ok-btn ok-btn--secondary"
            onClick={onClose}
          >
            关闭
          </button>
          <button
            type="button"
            className="ok-btn ok-btn--primary"
            disabled
            title="MCP 授权服务尚未接入，不会签发令牌"
          >
            签发授权（未接入）
          </button>
        </div>
      }
    >
      <div className="ok-stack">
        <label className="ok-field">
          <span>客户端名称</span>
          <input
            type="text"
            value={clientName}
            onChange={(event) => setClientName(event.target.value)}
            placeholder="例如 local-ide-agent"
          />
        </label>
        <label className="ok-field">
          <span>授权连接</span>
          <select disabled value="">
            <option value="">连接服务尚未接入，无可绑定连接</option>
          </select>
        </label>
        <label className="ok-field">
          <span>能力权限</span>
          <select
            value={permission}
            onChange={(event) => setPermission(event.target.value)}
          >
            <option value="readonly">仅允许只读工具（默认推荐）</option>
            <option value="disabled">禁用访问</option>
          </select>
        </label>
        <div className="ok-note ok-note--blue">
          <Icon name="Info" size={15} />
          <span>当前处于离线外壳阶段，不会保存授权或生成令牌。</span>
        </div>
      </div>
    </FocusTrapDialog>
  );
}
