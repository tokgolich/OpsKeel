import { useState } from "react";
import {
  formatEnvironmentLabel,
  OFFLINE_SERVICE_RESOURCES,
  type ConnectionKind,
  type EnvironmentTag,
} from "../../bridge";
import { Icon } from "../../shell";
import { ServiceStatusCard } from "../common/ServiceStatusCard";

export interface ConnectionsPageProps {
  onOpenNewConnection: (initialKind?: ConnectionKind) => void;
  onOpenSecuritySettings: () => void;
}

type TypeFilter = "all" | "database" | "server";
type ViewMode = "grid" | "table";

export function ConnectionsPage({
  onOpenNewConnection,
  onOpenSecuritySettings,
}: ConnectionsPageProps) {
  const [typeFilter, setTypeFilter] = useState<TypeFilter>("all");
  const [envFilter, setEnvFilter] = useState<"all" | EnvironmentTag>("all");
  const [keyword, setKeyword] = useState("");
  const [viewMode, setViewMode] = useState<ViewMode>("grid");

  return (
    <div className="ok-page-scroll">
      <div className="ok-content">
        <div className="ok-page-header">
          <div>
            <h1>连接管理</h1>
            <p className="ok-muted">
              管理数据库与服务器连接，按环境分级限制读写权限。未标注环境一律按生产处理。
            </p>
          </div>
          <button
            type="button"
            className="ok-btn ok-btn--primary"
            onClick={() => onOpenNewConnection()}
          >
            <Icon name="Plus" size={15} />
            <span>新建连接</span>
          </button>
        </div>

        <div className="ok-filter-bar">
          <div className="ok-seg" role="group" aria-label="按连接类型筛选">
            {(
              [
                ["all", "全部"],
                ["database", "数据库"],
                ["server", "服务器"],
              ] as const
            ).map(([value, label]) => (
              <button
                key={value}
                type="button"
                className={typeFilter === value ? "ok-seg__btn ok-seg__btn--on" : "ok-seg__btn"}
                aria-pressed={typeFilter === value}
                onClick={() => setTypeFilter(value)}
              >
                {label}
              </button>
            ))}
          </div>

          <div className="ok-filter-bar__controls">
            <div className="ok-input-box ok-input-box--sm">
              <Icon name="Search" size={14} className="ok-muted" />
              <input
                type="text"
                value={keyword}
                onChange={(event) => setKeyword(event.target.value)}
                placeholder="筛选连接名称或目标…"
                aria-label="筛选连接"
              />
            </div>

            <select
              className="ok-select"
              aria-label="按环境筛选"
              value={envFilter}
              onChange={(event) =>
                setEnvFilter(event.target.value as "all" | EnvironmentTag)
              }
            >
              <option value="all">全部环境</option>
              <option value="unlabeled">{formatEnvironmentLabel("unlabeled")}</option>
              <option value="dev">{formatEnvironmentLabel("dev")}</option>
              <option value="test">{formatEnvironmentLabel("test")}</option>
              <option value="staging">{formatEnvironmentLabel("staging")}</option>
              <option value="prod">{formatEnvironmentLabel("prod")}</option>
            </select>

            <div className="ok-seg" role="group" aria-label="切换列表视图">
              <button
                type="button"
                className={viewMode === "grid" ? "ok-seg__btn ok-seg__btn--on" : "ok-seg__btn"}
                aria-label="卡片视图"
                aria-pressed={viewMode === "grid"}
                onClick={() => setViewMode("grid")}
              >
                <Icon name="LayoutGrid" size={14} />
              </button>
              <button
                type="button"
                className={viewMode === "table" ? "ok-seg__btn ok-seg__btn--on" : "ok-seg__btn"}
                aria-label="列表视图"
                aria-pressed={viewMode === "table"}
                onClick={() => setViewMode("table")}
              >
                <Icon name="List" size={14} />
              </button>
            </div>
          </div>
        </div>

        <ServiceStatusCard
          resource={OFFLINE_SERVICE_RESOURCES.connections}
          title="连接列表尚未接入"
          action={
            <div className="ok-tools">
              <button
                type="button"
                className="ok-btn ok-btn--secondary ok-btn--sm"
                onClick={() => onOpenNewConnection()}
              >
                预览五类连接表单与本地校验
              </button>
              <button
                type="button"
                className="ok-btn ok-btn--ghost ok-btn--sm"
                onClick={onOpenSecuritySettings}
              >
                查看环境分级策略
              </button>
            </div>
          }
        />

        <div className="ok-note ok-note--blue ok-mt-16">
          <Icon name="LockKeyhole" size={16} />
          <div>
            <strong>凭据与权限边界</strong>
            <p>
              连接列表仅接收后端返回的摘要字段（不含密码或私钥）。权限未知时禁止执行；所有敏感凭据仅通过受限系统钥匙串通道写入，AI
              助手与模型永远只拿连接引用。
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
