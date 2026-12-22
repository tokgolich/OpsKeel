import { useState } from "react";
import {
  desktopClient,
  formatEnvironmentLabel,
  type BackendEnvironment,
  type LegacyImportFormat,
  type LegacyImportPreview,
  type LegacyImportSelection,
  type RuntimeKind,
} from "../../bridge";
import { FocusTrapDialog, Icon } from "../../shell";

export interface LegacyImportModalProps {
  runtime: RuntimeKind;
  onImported: () => void;
  onClose: () => void;
}

const FORMAT_OPTIONS: Array<{
  value: LegacyImportFormat;
  label: string;
  placeholder: string;
}> = [
  {
    value: "navicat_ncx",
    label: "Navicat (.ncx XML)",
    placeholder: "粘贴 .ncx XML 内容，或填写本机 .ncx 文件路径",
  },
  {
    value: "dbeaver_json",
    label: "DBeaver (data-sources.json)",
    placeholder: "粘贴 data-sources.json 内容，或填写本机文件路径",
  },
  {
    value: "xshell_xsh",
    label: "Xshell (.xsh INI)",
    placeholder: "粘贴 .xsh 内容，或填写本机 .xsh 文件路径",
  },
  {
    value: "secure_crt_ini",
    label: "SecureCRT (.ini)",
    placeholder: "粘贴 SecureCRT Session .ini 内容，或填写路径",
  },
  {
    value: "termius_json",
    label: "Termius (JSON 导出)",
    placeholder: "粘贴 Termius JSON 内容，或填写路径",
  },
];

export function LegacyImportModal({
  runtime,
  onImported,
  onClose,
}: LegacyImportModalProps) {
  const [format, setFormat] = useState<LegacyImportFormat>("navicat_ncx");
  const [sourceMode, setSourceMode] = useState<"content" | "file">("content");
  const [content, setContent] = useState("");
  const [filePath, setFilePath] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [preview, setPreview] = useState<LegacyImportPreview | null>(null);
  const [selectedIndices, setSelectedIndices] = useState<Set<number>>(
    () => new Set(),
  );
  const [envOverrides, setEnvOverrides] = useState<
    Record<number, BackendEnvironment>
  >({});
  const [importDoneText, setImportDoneText] = useState<string | null>(null);

  const isDesktop = runtime === "desktop";
  const currentMeta =
    FORMAT_OPTIONS.find((f) => f.value === format) ?? FORMAT_OPTIONS[0];

  async function handlePreview() {
    if (!isDesktop || busy) return;
    if (sourceMode === "content" && !content.trim()) {
      setError("请先粘贴导出文件内容。");
      return;
    }
    if (sourceMode === "file" && !filePath.trim()) {
      setError("请填写本机配置文件路径。");
      return;
    }
    setBusy(true);
    setError(null);
    setImportDoneText(null);
    const res = await desktopClient.previewLegacyImport({
      format,
      filePath: sourceMode === "file" ? filePath.trim() : undefined,
      content: sourceMode === "content" ? content : undefined,
    });
    setBusy(false);
    if (!res.ok) {
      setError(res.unavailable ? res.reason : res.error.message);
      return;
    }
    setPreview(res.data);
    setSelectedIndices(new Set(res.data.items.map((_, idx) => idx)));
    const initEnv: Record<number, BackendEnvironment> = {};
    res.data.items.forEach((it, idx) => {
      initEnv[idx] = it.suggested_environment;
    });
    setEnvOverrides(initEnv);
  }

  async function handleConfirmImport() {
    if (!isDesktop || !preview || busy) return;
    const selections: LegacyImportSelection[] = preview.items
      .map((item, idx) => ({ item, idx }))
      .filter(({ idx }) => selectedIndices.has(idx))
      .map(({ item, idx }) => ({
        entry: item.entry,
        target_environment: envOverrides[idx] ?? item.default_environment,
      }));
    if (selections.length === 0) {
      setError("请至少勾选一条要导入的连接。");
      return;
    }
    setBusy(true);
    setError(null);
    const res = await desktopClient.importLegacyConnections(selections);
    setBusy(false);
    if (!res.ok) {
      setError(res.unavailable ? res.reason : res.error.message);
      return;
    }
    setImportDoneText(
      `已成功导入 ${res.data.imported.length} 条连接（其中 ${res.data.pendingSecretHints.length} 条检测到历史凭据槽位，已零明文忽略，请在连接详情中重新写入系统钥匙串）。`,
    );
    onImported();
  }

  function toggleIndex(idx: number) {
    setSelectedIndices((prev) => {
      const next = new Set(prev);
      if (next.has(idx)) next.delete(idx);
      else next.add(idx);
      return next;
    });
  }

  return (
    <FocusTrapDialog
      title="老工具连接导入向导"
      subtitle="支持 Navicat / DBeaver / Xshell / SecureCRT / Termius · 零凭据回显 · 默认按未标注（生产级）导入"
      widthClass="wide"
      onClose={onClose}
      footer={
        <div className="ok-tools ok-tools--end">
          <button
            type="button"
            className="ok-btn ok-btn--secondary"
            onClick={onClose}
          >
            {importDoneText ? "完成" : "取消"}
          </button>
          {!importDoneText && !preview && (
            <button
              type="button"
              className="ok-btn ok-btn--primary"
              disabled={!isDesktop || busy}
              onClick={() => void handlePreview()}
            >
              {busy ? "解析预览中…" : "解析并预览连接"}
            </button>
          )}
          {!importDoneText && preview && (
            <>
              <button
                type="button"
                className="ok-btn ok-btn--secondary"
                disabled={busy}
                onClick={() => setPreview(null)}
              >
                返回修改输入
              </button>
              <button
                type="button"
                className="ok-btn ok-btn--primary"
                disabled={!isDesktop || busy || selectedIndices.size === 0}
                onClick={() => void handleConfirmImport()}
              >
                {busy ? "导入中…" : `确认导入 (${selectedIndices.size} 条)`}
              </button>
            </>
          )}
        </div>
      }
    >
      <div className="ok-stack">
        <div className="ok-note ok-note--blue">
          <Icon name="LockKeyhole" size={16} />
          <span>
            安全边界：导入向导仅解析主机、端口、用户名、库名等非敏感元数据，绝不解密、回显或落盘旧工具中的明文密码；默认环境一律降级为「未标注 · 按生产处理」，您可在预览表人工确认环境标签。
          </span>
        </div>

        {importDoneText ? (
          <div className="ok-note ok-note--green" role="status">
            <Icon name="CircleCheck" size={16} />
            <span>{importDoneText}</span>
          </div>
        ) : !preview ? (
          <>
            <div className="ok-fields-grid">
              <label className="ok-field">
                <span>来源工具格式</span>
                <select
                  value={format}
                  onChange={(e) =>
                    setFormat(e.target.value as LegacyImportFormat)
                  }
                >
                  {FORMAT_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </label>

              <label className="ok-field">
                <span>导入方式</span>
                <select
                  value={sourceMode}
                  onChange={(e) =>
                    setSourceMode(e.target.value as "content" | "file")
                  }
                >
                  <option value="content">直接粘贴配置文件文本</option>
                  <option value="file">读取本机配置文件路径</option>
                </select>
              </label>
            </div>

            {sourceMode === "file" ? (
              <label className="ok-field">
                <span>本机配置文件路径</span>
                <input
                  type="text"
                  className="ok-mono"
                  value={filePath}
                  onChange={(e) => setFilePath(e.target.value)}
                  placeholder={currentMeta.placeholder}
                />
              </label>
            ) : (
              <label className="ok-field">
                <span>配置文本内容</span>
                <textarea
                  rows={8}
                  className="ok-mono"
                  value={content}
                  onChange={(e) => setContent(e.target.value)}
                  placeholder={currentMeta.placeholder}
                />
              </label>
            )}
          </>
        ) : (
          <div className="ok-stack">
            <div className="ok-between ok-wrap-gap">
              <strong>解析完成：发现 {preview.items.length} 条可导入连接</strong>
              <span className="ok-tag ok-tag--amber">
                检测到 {preview.secret_hint_count} 处旧凭据槽位（已零明文忽略）
              </span>
            </div>

            {preview.warnings.length > 0 && (
              <div className="ok-note ok-note--amber">
                <Icon name="TriangleAlert" size={15} />
                <div className="ok-stack-sm">
                  {preview.warnings.map((w, idx) => (
                    <span key={idx} className="ok-small">
                      {w}
                    </span>
                  ))}
                </div>
              </div>
            )}

            <div className="ok-card ok-card--flush">
              <div className="ok-results-scroll ok-max-h-340">
                <table className="ok-data-table">
                  <thead>
                    <tr>
                      <th>导</th>
                      <th>连接名</th>
                      <th>类型</th>
                      <th>目标摘要</th>
                      <th>导入环境标签</th>
                      <th>凭据提示</th>
                    </tr>
                  </thead>
                  <tbody>
                    {preview.items.map((item, idx) => (
                      <tr key={`${item.entry.name}-${idx}`}>
                        <td>
                          <input
                            type="checkbox"
                            checked={selectedIndices.has(idx)}
                            onChange={() => toggleIndex(idx)}
                            aria-label={`选择导入 ${item.entry.name}`}
                          />
                        </td>
                        <td>
                          <strong>{item.entry.name}</strong>
                          {item.matched_rule && (
                            <div className="ok-muted ok-small">
                              规则：{item.matched_rule}
                            </div>
                          )}
                        </td>
                        <td className="ok-mono">{item.entry.kind}</td>
                        <td className="ok-mono ok-small">
                          {item.entry.host
                            ? `${item.entry.host}${
                                item.entry.port ? `:${item.entry.port}` : ""
                              }`
                            : (item.entry.file_path ?? "—")}
                        </td>
                        <td>
                          <select
                            className="ok-select ok-select--xs"
                            value={envOverrides[idx] ?? "unknown"}
                            onChange={(e) =>
                              setEnvOverrides((prev) => ({
                                ...prev,
                                [idx]: e.target.value as BackendEnvironment,
                              }))
                            }
                            aria-label={`${item.entry.name} 的目标环境`}
                          >
                            <option value="unknown">
                              {formatEnvironmentLabel("unlabeled")}
                            </option>
                            <option value="dev">
                              {formatEnvironmentLabel("dev")}
                            </option>
                            <option value="test">
                              {formatEnvironmentLabel("test")}
                            </option>
                            <option value="staging">
                              {formatEnvironmentLabel("staging")}
                            </option>
                            <option value="prod">
                              {formatEnvironmentLabel("prod")}
                            </option>
                          </select>
                        </td>
                        <td className="ok-small ok-muted">
                          {item.entry.has_imported_secret_hint
                            ? "需人工重填钥匙串"
                            : "无"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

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
