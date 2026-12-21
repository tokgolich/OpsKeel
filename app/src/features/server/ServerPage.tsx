import { useState } from "react";
import {
  formatEnvironmentLabel,
  OFFLINE_SERVICE_RESOURCES,
  type ServerTab,
} from "../../bridge";
import { FocusTrapDialog, Icon } from "../../shell";
import { ServiceStatusCard } from "../common/ServiceStatusCard";

export interface ServerPageProps {
  activeTab: ServerTab;
  onTabChange: (tab: ServerTab) => void;
  onTerminalFocusChange: (focused: boolean) => void;
  onOpenNewConnection: () => void;
  onOpenPortForwardModal: () => void;
  onOpenAiSide: () => void;
}

export function ServerPage({
  activeTab,
  onTabChange,
  onTerminalFocusChange,
  onOpenNewConnection,
  onOpenPortForwardModal,
  onOpenAiSide,
}: ServerPageProps) {
  const [logKeyword, setLogKeyword] = useState("");
  const [logLevel, setLogLevel] = useState<"all" | "warn" | "error">("all");

  return (
    <div className="ok-workspace">
      <div className="ok-workhead">
        <div className="ok-row ok-min-w-0">
          <Icon name="SquareTerminal" size={16} className="ok-green-text" />
          <strong className="ok-clip">未选择服务器连接</strong>
          <span className="ok-tag ok-tag--amber">
            {formatEnvironmentLabel("unlabeled")}
          </span>
          <span className="ok-tag ok-tag--muted">未连接 · 已禁用发送</span>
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
            ["forwards", "端口转发"],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            role="tab"
            aria-selected={activeTab === id}
            className={activeTab === id ? "ok-tab ok-tab--on" : "ok-tab"}
            onClick={() => onTabChange(id)}
          >
            {label}
          </button>
        ))}
      </div>

      {activeTab === "terminal" && (
        <div className="ok-workspace">
          <div className="ok-metrics-strip" aria-label="主机指标状态">
            {["CPU", "内存", "磁盘", "网络"].map((metric) => (
              <div key={metric} className="ok-metric-item">
                <div className="ok-between">
                  <span className="ok-muted ok-small">{metric}</span>
                  <strong>—</strong>
                </div>
                <div className="ok-gauge" aria-hidden="true" />
              </div>
            ))}
          </div>

          <div
            className="ok-terminal"
            tabIndex={0}
            data-terminal-capture="true"
            aria-label="SSH 终端输出区（未连接）"
            onFocus={() => onTerminalFocusChange(true)}
            onBlur={() => onTerminalFocusChange(false)}
          >
            <div className="ok-terminal__notice">
              <p># OpsKeel SSH 工作区 · 当前未连接主机</p>
              <p className="ok-terminal__dim">
                • 离散命令执行需接入 ssh.exec 能力并经策略引擎分级与审计。
              </p>
              <p className="ok-terminal__dim">
                • 交互式终端（PTY）须等待会话契约、准入确认与录像审计落地（ADR-002）。
              </p>
              <p className="ok-terminal__dim">
                • 断开状态下已禁用命令输入与发送。
              </p>
            </div>
            <div className="ok-terminal__prompt">
              <span className="ok-terminal__user">disconnected</span>
              <span>$</span>
              <input
                type="text"
                disabled
                value=""
                placeholder="未连接 SSH 主机，已禁用发送命令"
                aria-label="终端命令输入（断开时禁用）"
              />
            </div>
          </div>
        </div>
      )}

      {activeTab === "files" && (
        <div className="ok-workspace">
          <div className="ok-sftp-split">
            <section className="ok-sftp-pane">
              <div className="ok-toolbar">
                <div className="ok-row">
                  <Icon name="Laptop" size={15} className="ok-accent-text" />
                  <strong>本地目录</strong>
                </div>
                <button
                  type="button"
                  className="ok-icon-btn ok-icon-btn--sm"
                  disabled
                  aria-label="刷新本地目录（未接入）"
                >
                  <Icon name="RefreshCw" size={14} />
                </button>
              </div>
              <div className="ok-pad">
                <ServiceStatusCard
                  compact
                  resource={OFFLINE_SERVICE_RESOURCES.sftpFiles}
                  title="本地文件浏览未接入"
                />
              </div>
            </section>

            <section className="ok-sftp-pane">
              <div className="ok-toolbar">
                <div className="ok-row">
                  <Icon name="Server" size={15} className="ok-accent-text" />
                  <strong>远程目录</strong>
                </div>
                <button
                  type="button"
                  className="ok-icon-btn ok-icon-btn--sm"
                  disabled
                  aria-label="刷新远程目录（未接入）"
                >
                  <Icon name="RefreshCw" size={14} />
                </button>
              </div>
              <div className="ok-pad">
                <ServiceStatusCard
                  compact
                  resource={OFFLINE_SERVICE_RESOURCES.sftpFiles}
                  title="远程目录未连接"
                />
              </div>
            </section>
          </div>
          <div className="ok-toolbar ok-toolbar--bottom">
            <div className="ok-tools">
              <button type="button" className="ok-btn ok-btn--secondary ok-btn--sm" disabled>
                <Icon name="Upload" size={14} />
                <span>上传（未连接）</span>
              </button>
              <button type="button" className="ok-btn ok-btn--secondary ok-btn--sm" disabled>
                <Icon name="Download" size={14} />
                <span>下载（未连接）</span>
              </button>
            </div>
            <span className="ok-muted ok-small">传输服务尚未接入</span>
          </div>
        </div>
      )}

      {activeTab === "logs" && (
        <div className="ok-workspace">
          <div className="ok-toolbar">
            <div className="ok-tools">
              <div className="ok-input-box ok-input-box--sm">
                <Icon name="Search" size={13} className="ok-muted" />
                <input
                  type="text"
                  value={logKeyword}
                  onChange={(event) => setLogKeyword(event.target.value)}
                  placeholder="筛选日志关键字…"
                  aria-label="筛选服务日志"
                />
              </div>
              <div className="ok-seg" role="group" aria-label="按日志级别筛选">
                {(
                  [
                    ["all", "全部"],
                    ["warn", "警告"],
                    ["error", "错误"],
                  ] as const
                ).map(([id, label]) => (
                  <button
                    key={id}
                    type="button"
                    className={logLevel === id ? "ok-seg__btn ok-seg__btn--on" : "ok-seg__btn"}
                    aria-pressed={logLevel === id}
                    onClick={() => setLogLevel(id)}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <button
              type="button"
              className="ok-btn ok-btn--secondary ok-btn--sm"
              disabled
              title="需先拉取真实服务日志并接入 AI 运行时"
            >
              <Icon name="Sparkles" size={13} />
              <span>AI 分析日志</span>
            </button>
          </div>

          <div className="ok-page-scroll">
            <div className="ok-pad">
              <ServiceStatusCard
                resource={OFFLINE_SERVICE_RESOURCES.serverLogs}
                title="服务日志流尚未接入"
              />
            </div>
          </div>
        </div>
      )}

      {activeTab === "forwards" && (
        <div className="ok-page-scroll">
          <div className="ok-pad ok-stack">
            <div className="ok-between">
              <div>
                <h2>本地端口转发</h2>
                <p className="ok-muted">
                  仅允许绑定本机回环地址 <code>127.0.0.1</code>，关闭 SSH 会话时同步停止。
                </p>
              </div>
              <button
                type="button"
                className="ok-btn ok-btn--primary ok-btn--sm"
                onClick={onOpenPortForwardModal}
              >
                <Icon name="Plus" size={14} />
                <span>查看转发配置表单</span>
              </button>
            </div>

            <div className="ok-card ok-card--flush">
              <div className="ok-results-scroll">
                <table className="ok-data-table">
                  <thead>
                    <tr>
                      <th>名称</th>
                      <th>本地端口（127.0.0.1）</th>
                      <th>远程目标</th>
                      <th>状态</th>
                      <th>操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr className="ok-data-table__empty-row">
                      <td colSpan={5}>
                        端口转发会话契约尚未接入，当前无活动隧道。
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>

            <div className="ok-note ok-note--blue">
              <Icon name="LockKeyhole" size={16} />
              <div>
                端口转发默认仅监听本机回环地址，禁止暴露至局域网或公网接口。
              </div>
            </div>
          </div>
        </div>
      )}

      <div className="ok-workfoot">
        <span className="ok-mono">SSH · 未连接</span>
        <span className="ok-muted">会话契约与 ssh.exec 待接入</span>
      </div>
    </div>
  );
}

export function PortForwardModal({ onClose }: { onClose: () => void }) {
  const [name, setName] = useState("");
  const [localPort, setLocalPort] = useState("8080");
  const [target, setTarget] = useState("127.0.0.1:3000");

  return (
    <FocusTrapDialog
      title="新建本地端口转发"
      subtitle="表单结构预览 · 实际隧道建立等待 SSH 会话契约接入"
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
            title="SSH 端口转发服务尚未接入"
          >
            创建转发（未接入）
          </button>
        </div>
      }
    >
      <div className="ok-stack">
        <label className="ok-field">
          <span>规则名称</span>
          <input
            type="text"
            value={name}
            onChange={(event) => setName(event.target.value)}
            placeholder="例如 sandbox-web-preview"
          />
        </label>
        <div className="ok-fields-grid">
          <label className="ok-field">
            <span>本地端口（固定绑定 127.0.0.1）</span>
            <input
              type="text"
              inputMode="numeric"
              value={localPort}
              onChange={(event) => setLocalPort(event.target.value)}
            />
          </label>
          <label className="ok-field">
            <span>远程目标地址</span>
            <input
              type="text"
              value={target}
              onChange={(event) => setTarget(event.target.value)}
            />
          </label>
        </div>
        <div className="ok-note ok-note--blue">
          <Icon name="Info" size={15} />
          <span>当前为离线外壳阶段，不会开启任何本地端口或建立隧道。</span>
        </div>
      </div>
    </FocusTrapDialog>
  );
}
