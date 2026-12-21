import { useRef, useState } from "react";
import {
  formatEnvironmentLabel,
  type BridgeCallResult,
  type ConnectionDetail,
  type RuntimeKind,
  type SshConfigEntry,
  type SshConfigPreviewResponse,
} from "../../bridge";
import { FocusTrapDialog, Icon } from "../../shell";

export interface SshImportModalProps {
  runtime: RuntimeKind;
  onPreview: (
    path?: string,
  ) => Promise<BridgeCallResult<SshConfigPreviewResponse>>;
  onImport: (
    entries: SshConfigEntry[],
  ) => Promise<BridgeCallResult<ConnectionDetail[]>>;
  onClose: () => void;
}

export function SshImportModal({
  runtime,
  onPreview,
  onImport,
  onClose,
}: SshImportModalProps) {
  const [configPath, setConfigPath] = useState("");
  const [preview, setPreview] = useState<SshConfigPreviewResponse | null>(null);
  const [selectedAliases, setSelectedAliases] = useState<string[]>([]);
  const [loading, setLoading] = useState(false);
  const [importing, setImporting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [resultMsg, setResultMsg] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const isDesktop = runtime === "desktop";

  async function handlePreview() {
    if (!isDesktop || loading) {
      return;
    }
    setLoading(true);
    setError(null);
    setResultMsg(null);
    const res = await onPreview(configPath.trim() || undefined);
    setLoading(false);
    if (!res.ok) {
      setError(res.unavailable ? res.reason : res.error.message);
      setPreview(null);
      setSelectedAliases([]);
      return;
    }
    setPreview(res.data);
    setSelectedAliases(res.data.items.map((item) => item.entry.alias));
  }

  function toggleAlias(alias: string) {
    setSelectedAliases((prev) =>
      prev.includes(alias) ? prev.filter((a) => a !== alias) : [...prev, alias],
    );
  }

  async function handleImport() {
    if (!preview || selectedAliases.length === 0 || importing) {
      return;
    }
    const entries = preview.items
      .filter((item) => selectedAliases.includes(item.entry.alias))
      .map((item) => item.entry);
    setImporting(true);
    setError(null);
    const res = await onImport(entries);
    setImporting(false);
    if (!res.ok) {
      setError(res.unavailable ? res.reason : res.error.message);
      return;
    }
    setResultMsg(
      `已成功导入 ${res.data.length} 条 SSH 连接（默认全部为「未标注 · 按生产处理」，可在连接管理中人工批量修改环境标签）。`,
    );
  }

  return (
    <FocusTrapDialog
      title="导入 ~/.ssh/config"
      subtitle="只读解析配置文件，仅保留私钥路径摘要，绝不读取私钥正文"
      widthClass="wide"
      onClose={onClose}
      initialFocusRef={inputRef}
      footer={
        <div className="ok-between ok-full-width">
          <span className="ok-muted ok-small">
            {preview
              ? `已解析 ${preview.items.length} 台主机，选中 ${selectedAliases.length} 台`
              : "留空路径将默认读取 ~/.ssh/config"}
          </span>
          <div className="ok-tools">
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
              disabled={
                !isDesktop ||
                !preview ||
                selectedAliases.length === 0 ||
                importing
              }
              onClick={() => void handleImport()}
            >
              {importing ? "导入中…" : `导入所选 (${selectedAliases.length})`}
            </button>
          </div>
        </div>
      }
    >
      <div className="ok-stack">
        <div className="ok-row">
          <label className="ok-field ok-full-width">
            <span>SSH 配置文件路径（可选）</span>
            <input
              ref={inputRef}
              type="text"
              value={configPath}
              disabled={!isDesktop}
              onChange={(e) => setConfigPath(e.target.value)}
              placeholder="留空默认使用 ~/.ssh/config"
            />
          </label>
          <button
            type="button"
            className="ok-btn ok-btn--secondary ok-align-end"
            disabled={!isDesktop || loading}
            onClick={() => void handlePreview()}
          >
            {loading ? "解析中…" : "预览解析"}
          </button>
        </div>

        {error && (
          <div className="ok-note ok-note--red" role="alert">
            <Icon name="TriangleAlert" size={16} />
            <span>{error}</span>
          </div>
        )}

        {resultMsg && (
          <div className="ok-note ok-note--green" role="status">
            <Icon name="CircleCheck" size={16} />
            <span>{resultMsg}</span>
          </div>
        )}

        {preview && (
          <div className="ok-stack-sm">
            <div className="ok-between">
              <span className="ok-small ok-muted ok-mono">
                文件：{preview.resolvedPath}
              </span>
              <span className="ok-tag ok-tag--amber">
                默认环境：{formatEnvironmentLabel("unlabeled")}
              </span>
            </div>

            {preview.items.length === 0 ? (
              <div className="ok-inset ok-muted ok-small">
                未解析出具体非通配符 SSH 主机条目。
              </div>
            ) : (
              <div className="ok-results-scroll ok-max-h-260">
                <table className="ok-data-table">
                  <thead>
                    <tr>
                      <th>选</th>
                      <th>别名 (Host)</th>
                      <th>目标主机</th>
                      <th>用户 / 端口</th>
                      <th>私钥路径摘要</th>
                    </tr>
                  </thead>
                  <tbody>
                    {preview.items.map(({ entry }) => (
                      <tr key={entry.alias}>
                        <td>
                          <input
                            type="checkbox"
                            checked={selectedAliases.includes(entry.alias)}
                            onChange={() => toggleAlias(entry.alias)}
                            aria-label={`选择 ${entry.alias}`}
                          />
                        </td>
                        <td>
                          <strong>{entry.alias}</strong>
                        </td>
                        <td className="ok-mono">{entry.host_name}</td>
                        <td className="ok-mono">
                          {entry.user ?? "—"}:{entry.port ?? 22}
                        </td>
                        <td className="ok-mono">
                          {entry.identity_file ?? "—"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {preview.skippedPatterns.length > 0 && (
              <p className="ok-muted ok-small">
                已跳过通配符/否定项：{preview.skippedPatterns.join("、")}
              </p>
            )}
            {preview.warnings.length > 0 && (
              <div className="ok-note ok-note--amber">
                <Icon name="TriangleAlert" size={15} />
                <div className="ok-stack-sm">
                  <strong>解析提示</strong>
                  {preview.warnings.map((w, idx) => (
                    <span key={idx} className="ok-small">
                      {w}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </FocusTrapDialog>
  );
}
