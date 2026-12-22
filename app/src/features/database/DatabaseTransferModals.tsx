import { useState } from "react";
import {
  desktopClient,
  formatEnvironmentLabel,
  type ConnectionDetail,
  type RuntimeKind,
} from "../../bridge";
import { FocusTrapDialog, Icon } from "../../shell";
import type { QueryHistoryEntry, SqlSnippet } from "./resultUtils";

export interface DatabaseExportModalProps {
  runtime: RuntimeKind;
  connection: ConnectionDetail;
  initialSql: string;
  defaultTableName?: string;
  onJumpToAudit: (invocationId: string) => void;
  onAuditBlocked?: () => void;
  onClose: () => void;
}

export function DatabaseExportModal({
  runtime,
  connection,
  initialSql,
  defaultTableName = "",
  onJumpToAudit,
  onAuditBlocked,
  onClose,
}: DatabaseExportModalProps) {
  const [sql, setSql] = useState(initialSql);
  const [format, setFormat] = useState<"csv" | "json" | "sql">("csv");
  const [tableName, setTableName] = useState(defaultTableName);
  const [redactSensitive, setRedactSensitive] = useState(true);
  const [maxRows, setMaxRows] = useState("5000");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [output, setOutput] = useState<{
    text: string;
    invocationId: string;
    truncated: boolean;
  } | null>(null);

  async function handleExport() {
    if (runtime !== "desktop" || !sql.trim()) {
      return;
    }
    if (format === "sql" && !tableName.trim()) {
      setError("SQL INSERT 格式导出必须填写目标表名（table_name）。");
      return;
    }
    setBusy(true);
    setError(null);
    const res = await desktopClient.invokeCapability({
      capabilityId: "db.export",
      targetId: connection.ref,
      params: {
        sql: sql.trim(),
        format,
        table_name: tableName.trim() || undefined,
        redact_sensitive: redactSensitive,
        max_rows: Math.max(1, Math.min(50_000, Number(maxRows) || 5000)),
      },
      timeoutMs: 30_000,
    });
    setBusy(false);
    if (!res.ok) {
      if (!res.unavailable && res.error.auditBlocked) {
        onAuditBlocked?.();
      }
      setError(res.unavailable ? res.reason : res.error.message);
      return;
    }
    const text =
      res.data.output.body.type === "text"
        ? res.data.output.body.text
        : JSON.stringify(res.data.output.body, null, 2);
    setOutput({
      text,
      invocationId: res.data.invocationId,
      truncated: res.data.truncated,
    });
  }

  function handleDownload() {
    if (!output) {
      return;
    }
    const mime =
      format === "json"
        ? "application/json;charset=utf-8"
        : format === "sql"
          ? "text/plain;charset=utf-8"
          : "text/csv;charset=utf-8";
    const blob = new Blob([output.text], { type: mime });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `${connection.name.replace(/[^a-zA-Z0-9_-]/g, "_")}.${format}`;
    anchor.click();
    URL.revokeObjectURL(url);
  }

  return (
    <FocusTrapDialog
      title={`脱敏数据导出 (db.export) · ${connection.name}`}
      subtitle={`环境：${formatEnvironmentLabel(connection.environment)} · 经策略引擎与脱敏层受控导出`}
      widthClass="wide"
      onClose={onClose}
      footer={
        <div className="ok-between ok-full-width ok-wrap-gap">
          <div>
            {output && (
              <button
                type="button"
                className="ok-btn ok-btn--ghost ok-btn--sm"
                onClick={() => {
                  onClose();
                  onJumpToAudit(output.invocationId);
                }}
              >
                <Icon name="ScrollText" size={13} />
                <span>审计 {output.invocationId.slice(0, 8)}</span>
              </button>
            )}
          </div>
          <div className="ok-tools">
            <button
              type="button"
              className="ok-btn ok-btn--secondary"
              onClick={onClose}
            >
              关闭
            </button>
            {output && (
              <button
                type="button"
                className="ok-btn ok-btn--secondary"
                onClick={handleDownload}
              >
                <Icon name="Download" size={14} />
                <span>下载 .{format} 文件</span>
              </button>
            )}
            <button
              type="button"
              className="ok-btn ok-btn--primary"
              disabled={runtime !== "desktop" || busy || !sql.trim()}
              onClick={() => void handleExport()}
            >
              {busy ? "导出中…" : "执行导出"}
            </button>
          </div>
        </div>
      }
    >
      <div className="ok-stack">
        <label className="ok-field">
          <span>只读查询语句（仅允许 SELECT / WITH / EXPLAIN）</span>
          <textarea
            rows={3}
            className="ok-mono"
            value={sql}
            onChange={(e) => setSql(e.target.value)}
            placeholder="SELECT * FROM users LIMIT 100"
          />
        </label>

        <div className="ok-fields-grid">
          <label className="ok-field">
            <span>导出格式</span>
            <select
              value={format}
              onChange={(e) =>
                setFormat(e.target.value as "csv" | "json" | "sql")
              }
            >
              <option value="csv">CSV</option>
              <option value="json">JSON</option>
              <option value="sql">SQL INSERT</option>
            </select>
          </label>
          <label className="ok-field">
            <span>最大导出行数上限</span>
            <input
              type="number"
              min={1}
              max={50000}
              value={maxRows}
              onChange={(e) => setMaxRows(e.target.value)}
            />
          </label>
        </div>

        {format === "sql" && (
          <label className="ok-field">
            <span>SQL 目标表名（必填）*</span>
            <input
              type="text"
              value={tableName}
              onChange={(e) => {
                setTableName(e.target.value);
                setError(null);
              }}
              placeholder="例如 orders"
            />
          </label>
        )}

        <label className="ok-row ok-small">
          <input
            type="checkbox"
            checked={redactSensitive}
            onChange={(e) => setRedactSensitive(e.target.checked)}
          />
          <span>
            开启敏感列与敏感模式自动脱敏（<code>redact_sensitive: true</code>，强烈建议保持开启）
          </span>
        </label>

        {error && (
          <div className="ok-note ok-note--red" role="alert">
            <Icon name="TriangleAlert" size={15} />
            <span>{error}</span>
          </div>
        )}

        {output && (
          <div className="ok-inset">
            <div className="ok-between">
              <strong>导出结果预览</strong>
              {output.truncated && (
                <span className="ok-tag ok-tag--amber">
                  已按行数或字节上限截断
                </span>
              )}
            </div>
            <pre className="ok-license-pre ok-max-h-220 ok-mt-6">
              {output.text}
            </pre>
          </div>
        )}
      </div>
    </FocusTrapDialog>
  );
}

export interface DatabaseImportModalProps {
  runtime: RuntimeKind;
  connection: ConnectionDetail;
  defaultTableName?: string;
  onSuccess: (invocationId: string, summary: string) => void;
  onRefreshApprovals: () => void;
  onAuditBlocked?: () => void;
  onClose: () => void;
}

export function DatabaseImportModal({
  runtime,
  connection,
  defaultTableName = "",
  onSuccess,
  onRefreshApprovals,
  onAuditBlocked,
  onClose,
}: DatabaseImportModalProps) {
  const [format, setFormat] = useState<"sql" | "json" | "csv">("sql");
  const [table, setTable] = useState(defaultTableName);
  const [content, setContent] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleImport() {
    if (runtime !== "desktop" || !content.trim()) {
      return;
    }
    if ((format === "csv" || format === "json") && !table.trim()) {
      setError("CSV 与 JSON 格式导入必须指定目标表名。");
      return;
    }
    setBusy(true);
    setError(null);
    const res = await desktopClient.invokeCapability({
      capabilityId: "db.import",
      targetId: connection.ref,
      params: {
        format,
        content,
        table: table.trim() || undefined,
      },
      timeoutMs: 30_000,
    });
    setBusy(false);
    onRefreshApprovals();
    if (!res.ok) {
      if (!res.unavailable && res.error.auditBlocked) {
        onAuditBlocked?.();
      }
      setError(res.unavailable ? res.reason : res.error.message);
      return;
    }
    const summary =
      res.data.output.body.type === "json"
        ? JSON.stringify(res.data.output.body.value)
        : "受控导入执行完成";
    onSuccess(res.data.invocationId, summary);
    onClose();
  }

  return (
    <FocusTrapDialog
      title={`受控数据导入 (db.import) · ${connection.name}`}
      subtitle={`环境：${formatEnvironmentLabel(connection.environment)} · 写操作经策略引擎与审批门禁保护`}
      widthClass="wide"
      onClose={onClose}
      footer={
        <div className="ok-tools ok-tools--end">
          <button
            type="button"
            className="ok-btn ok-btn--secondary"
            onClick={onClose}
          >
            取消
          </button>
          <button
            type="button"
            className="ok-btn ok-btn--primary"
            disabled={runtime !== "desktop" || busy || !content.trim()}
            onClick={() => void handleImport()}
          >
            {busy ? "导入提交中…" : "提交受控导入"}
          </button>
        </div>
      }
    >
      <div className="ok-stack">
        <div className="ok-note ok-note--amber">
          <Icon name="ShieldCheck" size={15} />
          <span>
            受控导入属于写操作：生产与未标注环境默认只读拦截或要求人工输入连接名审批，所有语句均记录审计。
          </span>
        </div>

        <div className="ok-fields-grid">
          <label className="ok-field">
            <span>导入格式</span>
            <select
              value={format}
              onChange={(e) =>
                setFormat(e.target.value as "sql" | "json" | "csv")
              }
            >
              <option value="sql">SQL 批处理</option>
              <option value="csv">CSV（首行表头）</option>
              <option value="json">JSON 对象数组</option>
            </select>
          </label>
          <label className="ok-field">
            <span>目标表名（CSV/JSON 必填）</span>
            <input
              type="text"
              value={table}
              onChange={(e) => setTable(e.target.value)}
              placeholder="例如 staging_items"
            />
          </label>
        </div>

        <label className="ok-field">
          <span>待导入内容</span>
          <textarea
            rows={7}
            className="ok-mono"
            value={content}
            onChange={(e) => setContent(e.target.value)}
            placeholder={
              format === "sql"
                ? "INSERT INTO items (name) VALUES ('demo');"
                : format === "csv"
                  ? "id,name\n1,alpha\n2,beta"
                  : '[{"id": 1, "name": "alpha"}]'
            }
          />
        </label>

        {error && (
          <div className="ok-note ok-note--red" role="alert">
            <Icon name="TriangleAlert" size={15} />
            <span>{error}</span>
          </div>
        )}
      </div>
    </FocusTrapDialog>
  );
}

export interface SqlHistorySnippetsModalProps {
  history: QueryHistoryEntry[];
  snippets: SqlSnippet[];
  currentSql: string;
  onApplySql: (sql: string) => void;
  onSaveSnippet: (title: string, sql: string) => void;
  onDeleteSnippet: (id: string) => void;
  onClose: () => void;
}

export function SqlHistorySnippetsModal({
  history,
  snippets,
  currentSql,
  onApplySql,
  onSaveSnippet,
  onDeleteSnippet,
  onClose,
}: SqlHistorySnippetsModalProps) {
  const [tab, setTab] = useState<"history" | "snippets">("history");
  const [snippetTitle, setSnippetTitle] = useState("");
  const [snippetSql, setSnippetSql] = useState(currentSql);

  return (
    <FocusTrapDialog
      title="查询历史与常用 SQL 片段"
      subtitle="查询历史仅驻留本次桌面会话内存，常用 SQL 片段不含任何连接凭据"
      widthClass="wide"
      onClose={onClose}
      footer={
        <div className="ok-tools ok-tools--end">
          <button
            type="button"
            className="ok-btn ok-btn--primary"
            onClick={onClose}
          >
            关闭
          </button>
        </div>
      }
    >
      <div className="ok-stack">
        <div className="ok-tabs ok-tabs--inline" role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={tab === "history"}
            className={tab === "history" ? "ok-tab ok-tab--on" : "ok-tab"}
            onClick={() => setTab("history")}
          >
            本次查询历史 ({history.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "snippets"}
            className={tab === "snippets" ? "ok-tab ok-tab--on" : "ok-tab"}
            onClick={() => setTab("snippets")}
          >
            常用 SQL 片段 ({snippets.length})
          </button>
        </div>

        {tab === "history" ? (
          history.length === 0 ? (
            <p className="ok-muted ok-small">
              本次会话尚未执行 SQL，运行查询后将自动记录在此处供一键复用。
            </p>
          ) : (
            <div className="ok-stack-sm ok-max-h-340 ok-scroll-y">
              {history.map((item) => (
                <div key={item.id} className="ok-inset">
                  <div className="ok-between ok-wrap-gap">
                    <span className="ok-small ok-muted">
                      {item.connectionName} · {item.executedAt}
                      {item.rowCount !== undefined
                        ? ` · ${item.rowCount} 行`
                        : ""}
                    </span>
                    <button
                      type="button"
                      className="ok-btn ok-btn--secondary ok-btn--sm"
                      onClick={() => {
                        onApplySql(item.sql);
                        onClose();
                      }}
                    >
                      载入编辑器
                    </button>
                  </div>
                  <pre className="ok-license-pre ok-mt-4">{item.sql}</pre>
                </div>
              ))}
            </div>
          )
        ) : (
          <div className="ok-stack">
            <div className="ok-inset ok-stack-sm">
              <strong>保存新片段（请勿包含敏感值或密码）</strong>
              <div className="ok-row">
                <input
                  type="text"
                  className="ok-text-input ok-flex-1"
                  value={snippetTitle}
                  onChange={(e) => setSnippetTitle(e.target.value)}
                  placeholder="片段名称，如：查看慢查询 / 最近 50 条订单"
                />
                <button
                  type="button"
                  className="ok-btn ok-btn--primary ok-btn--sm"
                  disabled={!snippetTitle.trim() || !snippetSql.trim()}
                  onClick={() => {
                    onSaveSnippet(snippetTitle.trim(), snippetSql.trim());
                    setSnippetTitle("");
                  }}
                >
                  保存片段
                </button>
              </div>
              <textarea
                rows={3}
                className="ok-text-input ok-mono"
                value={snippetSql}
                onChange={(e) => setSnippetSql(e.target.value)}
                placeholder="输入 SQL 模板…"
              />
            </div>

            {snippets.length === 0 ? (
              <p className="ok-muted ok-small">尚未保存常用 SQL 片段。</p>
            ) : (
              <div className="ok-stack-sm ok-max-h-220 ok-scroll-y">
                {snippets.map((snip) => (
                  <div key={snip.id} className="ok-inset">
                    <div className="ok-between ok-wrap-gap">
                      <strong>{snip.title}</strong>
                      <div className="ok-tools">
                        <button
                          type="button"
                          className="ok-btn ok-btn--secondary ok-btn--sm"
                          onClick={() => {
                            onApplySql(snip.sql);
                            onClose();
                          }}
                        >
                          载入
                        </button>
                        <button
                          type="button"
                          className="ok-btn ok-btn--ghost ok-btn--sm"
                          onClick={() => onDeleteSnippet(snip.id)}
                          aria-label={`删除片段 ${snip.title}`}
                        >
                          <Icon name="Trash2" size={13} />
                        </button>
                      </div>
                    </div>
                    <pre className="ok-license-pre ok-mt-4">{snip.sql}</pre>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </FocusTrapDialog>
  );
}
