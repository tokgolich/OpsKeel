import { useState } from "react";
import {
  formatEnvironmentLabel,
  OFFLINE_SERVICE_RESOURCES,
  type DatabaseMode,
  type DatabaseResultTab,
  type DatabaseSqlTab,
  type Workspace,
} from "../../bridge";
import { Icon } from "../../shell";
import { ServiceStatusCard } from "../common/ServiceStatusCard";

export interface DatabasePageProps {
  mode: DatabaseMode;
  sqlTab: DatabaseSqlTab;
  resultTab: DatabaseResultTab;
  workspace: Workspace;
  sqlDraft: string;
  onModeChange: (mode: DatabaseMode) => void;
  onSqlTabChange: (tab: DatabaseSqlTab) => void;
  onResultTabChange: (tab: DatabaseResultTab) => void;
  onSqlDraftChange: (next: string) => void;
  onSqlFocusChange: (focused: boolean) => void;
  onOpenNewConnection: () => void;
  onOpenAiSide: () => void;
}

function formatSqlLocally(input: string): string {
  const trimmed = input.trim();
  if (!trimmed) {
    return input;
  }
  return trimmed
    .replace(/\s+(FROM|WHERE|ORDER BY|GROUP BY|LIMIT)\s+/gi, "\n$1 ")
    .replace(/\s{2,}/g, " ");
}

export function DatabasePage({
  mode,
  sqlTab,
  resultTab,
  workspace,
  sqlDraft,
  onModeChange,
  onSqlTabChange,
  onResultTabChange,
  onSqlDraftChange,
  onSqlFocusChange,
  onOpenNewConnection,
  onOpenAiSide,
}: DatabasePageProps) {
  const [treeFilter, setTreeFilter] = useState("");
  const [formatHint, setFormatHint] = useState<string | null>(null);

  const lineCount = Math.max(1, sqlDraft.split("\n").length);

  return (
    <div className="ok-split">
      <aside className="ok-pane" aria-label="数据库资源树">
        <div className="ok-between ok-pane__head">
          <h3>{mode === "redis" ? "Redis" : "数据库"}</h3>
          <button
            type="button"
            className="ok-icon-btn ok-icon-btn--sm"
            aria-label="新建数据库连接"
            title="新建数据库连接"
            onClick={onOpenNewConnection}
          >
            <Icon name="Plus" size={15} />
          </button>
        </div>

        <div className="ok-seg ok-seg--full" role="group" aria-label="切换数据库工作区模式">
          <button
            type="button"
            className={mode === "sql" ? "ok-seg__btn ok-seg__btn--on" : "ok-seg__btn"}
            aria-pressed={mode === "sql"}
            onClick={() => onModeChange("sql")}
          >
            SQL
          </button>
          <button
            type="button"
            className={mode === "redis" ? "ok-seg__btn ok-seg__btn--on" : "ok-seg__btn"}
            aria-pressed={mode === "redis"}
            onClick={() => onModeChange("redis")}
          >
            Redis
          </button>
        </div>

        <div className="ok-input-box ok-input-box--sm ok-pane__search">
          <Icon name="Search" size={13} className="ok-muted" />
          <input
            type="text"
            value={treeFilter}
            onChange={(event) => setTreeFilter(event.target.value)}
            placeholder={mode === "redis" ? "按键名筛选…" : "搜索连接、表或视图…"}
            aria-label="筛选数据库对象"
          />
        </div>

        <ServiceStatusCard
          compact
          resource={
            mode === "redis"
              ? OFFLINE_SERVICE_RESOURCES.redisKeys
              : OFFLINE_SERVICE_RESOURCES.databaseSchema
          }
          title={mode === "redis" ? "键列表未接入" : "资源树未接入"}
        />
      </aside>

      <div className="ok-workspace">
        <div className="ok-workhead">
          <div className="ok-row ok-min-w-0">
            <Icon
              name={mode === "redis" ? "Layers3" : "Database"}
              size={16}
              className={mode === "redis" ? "ok-red-text" : "ok-accent-text"}
            />
            <strong className="ok-clip">
              {workspace.targetRef ?? (mode === "redis" ? "未选择 Redis 连接" : "未选择数据库连接")}
            </strong>
            <span className="ok-tag ok-tag--amber">
              {formatEnvironmentLabel("unlabeled")}
            </span>
            <span className="ok-tag ok-tag--muted">
              <Icon name="LockKeyhole" size={12} />
              <span>权限未知 · 已禁用执行</span>
            </span>
          </div>

          <div className="ok-tools">
            <button
              type="button"
              className="ok-btn ok-btn--secondary ok-btn--sm"
              onClick={onOpenNewConnection}
            >
              配置连接
            </button>
          </div>
        </div>

        {mode === "redis" ? (
          <div className="ok-page-scroll">
            <div className="ok-pad ok-stack">
              <div className="ok-between">
                <div>
                  <h2>Redis 键值工作区</h2>
                  <p className="ok-muted">
                    选定 Redis 连接并接入 <code>redis.scan / redis.get</code> 后可按 DB 浏览键值与 TTL。
                  </p>
                </div>
                <button
                  type="button"
                  className="ok-btn ok-btn--secondary ok-btn--sm"
                  disabled
                  title="Redis 服务尚未接入"
                >
                  <Icon name="RefreshCw" size={14} />
                  <span>刷新</span>
                </button>
              </div>

              <ServiceStatusCard
                resource={OFFLINE_SERVICE_RESOURCES.redisKeys}
                title="键值预览尚未接入"
              />

              <div className="ok-note ok-note--blue">
                <Icon name="ShieldCheck" size={16} />
                <div>
                  键列表统一采用 <code>SCAN</code> 分批读取（禁止 <code>KEYS *</code>），结果在分享给 AI 前经后端脱敏。
                </div>
              </div>
            </div>
          </div>
        ) : (
          <>
            <div className="ok-tabs" role="tablist" aria-label="数据库视图标签">
              {(
                [
                  ["sql", "SQL 查询"],
                  ["data", "表数据"],
                  ["schema", "表结构"],
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  role="tab"
                  aria-selected={sqlTab === id}
                  className={sqlTab === id ? "ok-tab ok-tab--on" : "ok-tab"}
                  onClick={() => onSqlTabChange(id)}
                >
                  {label}
                </button>
              ))}
            </div>

            <div className="ok-toolbar">
              <div className="ok-tools">
                <button
                  type="button"
                  className="ok-btn ok-btn--primary ok-btn--sm"
                  disabled
                  title="需先选定真实连接并接入 db.query 能力"
                >
                  <Icon name="Play" size={13} />
                  <span>运行</span>
                </button>
                <button
                  type="button"
                  className="ok-btn ok-btn--secondary ok-btn--sm"
                  disabled
                  title="执行计划需接入 db.explain 能力"
                >
                  <Icon name="ListTree" size={13} />
                  <span>解释</span>
                </button>
                <button
                  type="button"
                  className="ok-btn ok-btn--secondary ok-btn--sm"
                  onClick={() => {
                    onSqlDraftChange(formatSqlLocally(sqlDraft));
                    setFormatHint("已本地排版当前草稿（未向任何数据库发送请求）。");
                  }}
                >
                  <Icon name="AlignLeft" size={13} />
                  <span>格式化草稿</span>
                </button>
              </div>

              <div className="ok-tools">
                <button
                  type="button"
                  className="ok-btn ok-btn--ghost ok-btn--sm ok-accent-text"
                  onClick={onOpenAiSide}
                >
                  <Icon name="Sparkles" size={13} />
                  <span>询问 AI</span>
                </button>
                <button
                  type="button"
                  className="ok-icon-btn ok-icon-btn--sm"
                  disabled
                  aria-label="导出结果（无数据）"
                  title="尚无真实查询结果可导出"
                >
                  <Icon name="Download" size={14} />
                </button>
              </div>
            </div>

            {sqlTab === "sql" && (
              <div className="ok-sql-editor-wrap">
                <div className="ok-sql-gutter" aria-hidden="true">
                  {Array.from({ length: lineCount }, (_, index) => (
                    <span key={index}>{index + 1}</span>
                  ))}
                </div>
                <textarea
                  className="ok-sql-editor"
                  value={sqlDraft}
                  onChange={(event) => {
                    onSqlDraftChange(event.target.value);
                    setFormatHint(null);
                  }}
                  onFocus={() => onSqlFocusChange(true)}
                  onBlur={() => onSqlFocusChange(false)}
                  spellCheck={false}
                  aria-label="SQL 草稿编辑器"
                  placeholder="-- 在此编写 SQL 草稿（仅驻留内存；接入 db.query 并选定连接后可执行）"
                />
              </div>
            )}

            <div className="ok-results">
              <div className="ok-results__bar">
                <div className="ok-tabs ok-tabs--inline" role="tablist" aria-label="结果区视图">
                  {(
                    [
                      ["rows", sqlTab === "schema" ? "字段定义" : "结果集"],
                      ["messages", "消息"],
                      ["plan", "执行计划"],
                    ] as const
                  ).map(([id, label]) => (
                    <button
                      key={id}
                      type="button"
                      role="tab"
                      aria-selected={resultTab === id}
                      className={resultTab === id ? "ok-tab ok-tab--on" : "ok-tab"}
                      onClick={() => onResultTabChange(id)}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <span className="ok-muted ok-small ok-clip">
                  {formatHint ?? "查询服务尚未接入 · 无结果返回"}
                </span>
              </div>

              <div className="ok-results-scroll" tabIndex={0} aria-label="查询结果与字段滚动区域">
                {resultTab === "rows" ? (
                  <table className="ok-data-table">
                    <thead>
                      <tr>
                        <th>#</th>
                        <th>字段名</th>
                        <th>数据类型</th>
                        <th>允许空值</th>
                        <th>默认值</th>
                        <th>主外键 / 约束</th>
                        <th>索引</th>
                        <th>数据来源状态</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr className="ok-data-table__empty-row">
                        <td colSpan={8}>
                          尚未选择数据库连接且 <code>db.query / db.schema</code> 未接入，暂不展示任何行数据。
                        </td>
                      </tr>
                    </tbody>
                  </table>
                ) : resultTab === "messages" ? (
                  <div className="ok-pad">
                    <ServiceStatusCard
                      compact
                      resource={OFFLINE_SERVICE_RESOURCES.databaseQuery}
                      title="执行消息区"
                    />
                  </div>
                ) : (
                  <div className="ok-pad">
                    <ServiceStatusCard
                      compact
                      resource={OFFLINE_SERVICE_RESOURCES.databaseQuery}
                      title="执行计划（db.explain）尚未接入"
                    />
                  </div>
                )}
              </div>
            </div>

            <div className="ok-workfoot">
              <span className="ok-mono">
                {workspace.targetRef ?? "目标：未选择"} · rev {workspace.revision}
              </span>
              <span className="ok-muted">
                UTF-8 · 草稿仅驻内存 · 执行已禁用
              </span>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
