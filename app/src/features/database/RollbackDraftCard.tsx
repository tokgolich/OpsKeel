import { useState } from "react";
import type { RollbackSqlDraft } from "../../bridge";
import { Icon } from "../../shell";

export interface RollbackDraftCardProps {
  draft: RollbackSqlDraft;
  title?: string;
}

export function RollbackDraftCard({
  draft,
  title = "回滚 SQL 草稿",
}: RollbackDraftCardProps) {
  const [copied, setCopied] = useState(false);
  const combinedSql = draft.statements.join("\n");

  async function handleCopy() {
    if (!combinedSql) {
      return;
    }
    try {
      await navigator.clipboard.writeText(combinedSql);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // 剪贴板不可用时忽略
    }
  }

  return (
    <div
      className={
        draft.available
          ? "ok-inset ok-rollback-card"
          : "ok-note ok-note--amber"
      }
      role="region"
      aria-label={title}
    >
      <div className="ok-between ok-wrap-gap ok-full-width">
        <div className="ok-row ok-wrap-gap">
          <Icon
            name={draft.available ? "RotateCcw" : "TriangleAlert"}
            size={15}
            className={draft.available ? "ok-accent-text" : "ok-amber-text"}
          />
          <strong>{title}</strong>
          <span className="ok-tag ok-tag--amber">
            仅作草稿 · 绝不自动执行
          </span>
        </div>
        {draft.available && combinedSql && (
          <button
            type="button"
            className="ok-btn ok-btn--secondary ok-btn--sm"
            onClick={() => void handleCopy()}
          >
            <Icon name={copied ? "Check" : "Copy"} size={13} />
            <span>{copied ? "已复制草稿" : "一键复制回滚草稿"}</span>
          </button>
        )}
      </div>

      <p className="ok-small ok-muted ok-mt-4">{draft.notice}</p>

      {draft.available && combinedSql ? (
        <pre className="ok-license-pre ok-max-h-220 ok-mt-6">{combinedSql}</pre>
      ) : (
        draft.message && (
          <p className="ok-small ok-mt-4">
            <strong>不可自动生成原因：</strong>
            {draft.message}
          </p>
        )
      )}
    </div>
  );
}
