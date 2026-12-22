import { useMemo, useState } from "react";
import {
  desktopClient,
  type ConnectionDetail,
  type RuntimeKind,
} from "../../bridge";
import { Icon } from "../../shell";
import { computeSimpleUnifiedDiff } from "./asciicast";

export interface SftpPanelProps {
  runtime: RuntimeKind;
  connection: ConnectionDetail | null;
  onJumpToAudit: (invocationId: string) => void;
  onRefreshApprovals: () => void;
  onAuditBlocked?: () => void;
}

interface RemoteFileEntry {
  path: string;
  kind: "file" | "dir" | "symlink" | "other";
  size: number | null;
}

function parentPathOf(path: string): string {
  const cleaned = path.replace(/\/+$/, "");
  if (!cleaned || cleaned === "/") {
    return "/";
  }
  const idx = cleaned.lastIndexOf("/");
  if (idx <= 0) {
    return "/";
  }
  return cleaned.slice(0, idx);
}

function baseNameOf(path: string): string {
  const cleaned = path.replace(/\/+$/, "");
  const idx = cleaned.lastIndexOf("/");
  return idx >= 0 ? cleaned.slice(idx + 1) : cleaned;
}

export function SftpPanel({
  runtime,
  connection,
  onJumpToAudit,
  onRefreshApprovals,
  onAuditBlocked,
}: SftpPanelProps) {
  const [dirPath, setDirPath] = useState("/tmp");
  const [entries, setEntries] = useState<RemoteFileEntry[]>([]);
  const [listLoading, setListLoading] = useState(false);
  const [listError, setListError] = useState<string | null>(null);

  const [selectedFile, setSelectedFile] = useState<string | null>(null);
  const [originalContent, setOriginalContent] = useState("");
  const [editedContent, setEditedContent] = useState("");
  const [fileTruncated, setFileTruncated] = useState(false);
  const [fileLoading, setFileLoading] = useState(false);
  const [fileError, setFileError] = useState<string | null>(null);
  const [showDiffPreview, setShowDiffPreview] = useState(false);
  const [saving, setSaving] = useState(false);
  const [saveFeedback, setSaveFeedback] = useState<string | null>(null);
  const [lastInvocationId, setLastInvocationId] = useState<string | null>(null);

  const isDesktop = runtime === "desktop";
  const hasChanges =
    selectedFile !== null && !fileTruncated && editedContent !== originalContent;

  const diffPreview = useMemo(() => {
    if (!selectedFile || !showDiffPreview) {
      return null;
    }
    return computeSimpleUnifiedDiff(selectedFile, originalContent, editedContent);
  }, [selectedFile, showDiffPreview, originalContent, editedContent]);

  async function listDirectory(targetPath: string) {
    if (!isDesktop || !connection) {
      return;
    }
    const clean = targetPath.trim() || "/";
    setDirPath(clean);
    setListLoading(true);
    setListError(null);
    const res = await desktopClient.invokeCapability({
      capabilityId: "sftp.list",
      targetId: connection.ref,
      params: { path: clean },
      timeoutMs: 15_000,
    });
    setListLoading(false);
    if (!res.ok) {
      if (!res.unavailable && res.error.auditBlocked) onAuditBlocked?.();
      setListError(res.unavailable ? res.reason : res.error.message);
      return;
    }
    setLastInvocationId(res.data.invocationId);
    if (res.data.output.body.type === "file_list") {
      setEntries(res.data.output.body.entries);
    }
  }

  async function readFile(filePath: string) {
    if (!isDesktop || !connection) {
      return;
    }
    setSelectedFile(filePath);
    setFileTruncated(false);
    setFileLoading(true);
    setFileError(null);
    setSaveFeedback(null);
    setShowDiffPreview(false);
    const res = await desktopClient.invokeCapability({
      capabilityId: "sftp.read",
      targetId: connection.ref,
      params: { path: filePath, max_bytes: 262_144 },
      timeoutMs: 15_000,
    });
    setFileLoading(false);
    if (!res.ok) {
      if (!res.unavailable && res.error.auditBlocked) onAuditBlocked?.();
      setFileError(res.unavailable ? res.reason : res.error.message);
      return;
    }
    setLastInvocationId(res.data.invocationId);
    const body = res.data.output.body;
    const text = body.type === "text" ? body.text : "";
    const isTruncated =
      res.data.truncated || (body.type === "text" && body.truncated);
    setFileTruncated(isTruncated);
    setOriginalContent(text);
    setEditedContent(text);
  }

  async function commitWriteFile() {
    if (!isDesktop || !connection || !selectedFile || saving || fileTruncated) {
      return;
    }
    setSaving(true);
    setFileError(null);
    setSaveFeedback(null);
    const res = await desktopClient.invokeCapability({
      capabilityId: "sftp.write",
      targetId: connection.ref,
      params: {
        path: selectedFile,
        content: editedContent,
      },
      timeoutMs: 20_000,
    });
    setSaving(false);
    onRefreshApprovals();
    if (!res.ok) {
      if (!res.unavailable && res.error.auditBlocked) onAuditBlocked?.();
      setFileError(res.unavailable ? res.reason : res.error.message);
      return;
    }
    setLastInvocationId(res.data.invocationId);
    setOriginalContent(editedContent);
    setShowDiffPreview(false);
    setSaveFeedback(
      `已通过 sftp.write 写入 ${selectedFile}（审计 ${res.data.invocationId.slice(0, 8)}）。`,
    );
  }

  if (!connection) {
    return (
      <div className="ok-pad">
        <p className="ok-muted ok-small">
          请先在左侧选择 SSH 服务器连接后使用 SFTP 目录浏览、有界读取与写前 Diff 预览编辑。
        </p>
      </div>
    );
  }

  return (
    <div className="ok-workspace">
      <div className="ok-toolbar">
        <div className="ok-tools ok-flex-1">
          <button
            type="button"
            className="ok-btn ok-btn--secondary ok-btn--sm"
            disabled={!isDesktop || listLoading}
            onClick={() => void listDirectory(parentPathOf(dirPath))}
            title="返回上级目录"
          >
            ..
          </button>
          <input
            type="text"
            className="ok-text-input ok-mono ok-flex-1"
            value={dirPath}
            onChange={(e) => setDirPath(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                void listDirectory(dirPath);
              }
            }}
            placeholder="/etc/nginx"
            aria-label="远程目录路径"
          />
          <button
            type="button"
            className="ok-btn ok-btn--primary ok-btn--sm"
            disabled={!isDesktop || listLoading}
            onClick={() => void listDirectory(dirPath)}
          >
            <Icon name="RefreshCw" size={13} />
            <span>{listLoading ? "浏览中…" : "浏览目录"}</span>
          </button>
        </div>
        {lastInvocationId && (
          <button
            type="button"
            className="ok-btn ok-btn--ghost ok-btn--sm"
            onClick={() => onJumpToAudit(lastInvocationId)}
          >
            <Icon name="ScrollText" size={13} />
            <span className="ok-mono">审计 {lastInvocationId.slice(0, 8)}</span>
          </button>
        )}
      </div>

      {listError && (
        <div className="ok-note ok-note--red ok-m-12" role="alert">
          <Icon name="TriangleAlert" size={15} />
          <span>{listError}</span>
        </div>
      )}

      <div className="ok-sftp-split ok-flex-1">
        <section className="ok-sftp-pane" aria-label="远程文件目录">
          <div className="ok-page-scroll">
            <div className="ok-pane-nav ok-p-8">
              {entries.length === 0 ? (
                <p className="ok-pane__empty-hint">
                  输入远程目录路径后点击「浏览目录」（调用 <code>sftp.list</code>）。
                </p>
              ) : (
                entries.map((entry) => (
                  <button
                    key={entry.path}
                    type="button"
                    className={
                      selectedFile === entry.path
                        ? "ok-pane-item ok-pane-item--active"
                        : "ok-pane-item"
                    }
                    onClick={() => {
                      if (entry.kind === "dir") {
                        void listDirectory(entry.path);
                      } else {
                        void readFile(entry.path);
                      }
                    }}
                  >
                    <Icon
                      name={entry.kind === "dir" ? "Folder" : "FileText"}
                      size={14}
                      className={
                        entry.kind === "dir" ? "ok-accent-text" : "ok-muted"
                      }
                    />
                    <span className="ok-clip ok-mono">
                      {baseNameOf(entry.path)}
                    </span>
                    <span className="ok-muted ok-small">
                      {entry.kind === "dir"
                        ? "目录"
                        : entry.size !== null
                          ? `${entry.size} B`
                          : "—"}
                    </span>
                  </button>
                ))
              )}
            </div>
          </div>
        </section>

        <section className="ok-sftp-pane" aria-label="远程文件编辑与写前 Diff 预览">
          <div className="ok-toolbar">
            <strong className="ok-mono ok-small ok-clip">
              {selectedFile ?? "点击左侧文件进行有界读取与编辑"}
            </strong>
            <div className="ok-tools">
              {selectedFile && (
                <>
                  {fileTruncated && (
                    <span className="ok-tag ok-tag--red">
                      已截断 · 禁止编辑与覆写
                    </span>
                  )}
                  <button
                    type="button"
                    className="ok-btn ok-btn--secondary ok-btn--sm"
                    disabled={!hasChanges || fileTruncated}
                    onClick={() => setShowDiffPreview((v) => !v)}
                  >
                    <Icon name="FileCode" size={13} />
                    <span>
                      {showDiffPreview ? "返回编辑" : "写前 Diff 预览"}
                    </span>
                  </button>
                  <button
                    type="button"
                    className="ok-btn ok-btn--primary ok-btn--sm"
                    disabled={!hasChanges || saving || !isDesktop || fileTruncated}
                    title={
                      fileTruncated
                        ? "远端文件超过 256 KiB 已被截断，为防覆写破坏原文件已强制禁用保存"
                        : undefined
                    }
                    onClick={() => {
                      if (!showDiffPreview) {
                        setShowDiffPreview(true);
                      } else {
                        void commitWriteFile();
                      }
                    }}
                  >
                    <span>
                      {saving
                        ? "写入中…"
                        : showDiffPreview
                          ? "确认提交 sftp.write"
                          : "审核差异并保存"}
                    </span>
                  </button>
                </>
              )}
            </div>
          </div>

          {fileTruncated && (
            <div className="ok-note ok-note--red ok-m-12" role="alert">
              <Icon name="TriangleAlert" size={15} />
              <span>
                该远端文件超过 256 KiB 读取上限，当前仅展示截断后的头部片段。为防止误保存覆写破坏远端完整文件，已强制切换为只读预览并禁用{" "}
                <code>sftp.write</code>。
              </span>
            </div>
          )}
          {fileError && (
            <div className="ok-note ok-note--red ok-m-12" role="alert">
              <Icon name="TriangleAlert" size={15} />
              <span>{fileError}</span>
            </div>
          )}
          {saveFeedback && (
            <div className="ok-note ok-note--green ok-m-12" role="status">
              <Icon name="CircleCheck" size={15} />
              <span>{saveFeedback}</span>
            </div>
          )}

          {fileLoading ? (
            <div className="ok-pad">
              <p className="ok-muted">正在有界读取远程文件 (sftp.read)…</p>
            </div>
          ) : selectedFile ? (
            showDiffPreview && diffPreview ? (
              <div className="ok-page-scroll">
                <div className="ok-pad ok-stack">
                  <div className="ok-between ok-wrap-gap">
                    <strong>写前统一 Diff 预览</strong>
                    <div className="ok-tools">
                      <span className="ok-tag ok-tag--green">
                        +{diffPreview.added} 行
                      </span>
                      <span className="ok-tag ok-tag--red">
                        -{diffPreview.removed} 行
                      </span>
                    </div>
                  </div>
                  <div
                    className="ok-diff-box"
                    role="region"
                    aria-label="写前红绿差异视图"
                  >
                    {diffPreview.lines.map((line, idx) => (
                      <div
                        key={idx}
                        className={`ok-diff-line ok-diff-line--${line.kind}`}
                      >
                        {line.text}
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            ) : (
              <textarea
                className="ok-sql-editor ok-flex-1"
                value={editedContent}
                readOnly={fileTruncated}
                onChange={(e) => {
                  if (!fileTruncated) {
                    setEditedContent(e.target.value);
                  }
                }}
                spellCheck={false}
                aria-label="远程文件内容编辑器"
              />
            )
          ) : (
            <div className="ok-pad">
              <p className="ok-muted ok-small">
                读取文件走 <code>sftp.read</code>（自动限字节防 OOM），修改保存前强制展示红/绿统一 Diff 预览并经由{" "}
                <code>sftp.write</code> 走策略引擎与审批。
              </p>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
