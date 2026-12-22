import { useMemo, useRef, useState } from "react";
import type { TableSchema } from "../../bridge";
import { Icon } from "../../shell";
import {
  computeVirtualWindow,
  filterRowIndices,
  formatCellText,
  formatColumnAsInClause,
  formatRowsAsInsert,
  formatRowsAsJson,
  formatRowsAsMarkdown,
  isSensitiveColumnName,
} from "./resultUtils";

export interface RowEditPatchItem {
  op: "update" | "delete";
  primary_key: Record<string, unknown>;
  values?: Record<string, unknown>;
}

export interface VirtualResultTableProps {
  columns: readonly string[];
  rows: readonly (readonly unknown[])[];
  engine: "sqlite" | "mysql" | "postgres";
  activeTable: TableSchema | null;
  canEditRows: boolean;
  submittingEdits?: boolean;
  onSubmitRowEdits?: (tableName: string, edits: RowEditPatchItem[]) => void;
}

const ROW_HEIGHT = 32;
const VIEWPORT_FALLBACK_HEIGHT = 360;

export function VirtualResultTable({
  columns,
  rows,
  engine,
  activeTable,
  canEditRows,
  submittingEdits = false,
  onSubmitRowEdits,
}: VirtualResultTableProps) {
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportHeight, setViewportHeight] = useState(VIEWPORT_FALLBACK_HEIGHT);

  const [filterKeyword, setFilterKeyword] = useState("");
  const [filterColumn, setFilterColumn] = useState<string>("__all__");
  const [redactOnCopy, setRedactOnCopy] = useState(true);
  const [selectedRowIndices, setSelectedRowIndices] = useState<Set<number>>(
    () => new Set(),
  );
  const [copyFeedback, setCopyFeedback] = useState<string | null>(null);

  // 表内行编辑草稿状态（行索引 -> 修改后的列值映射；deletedRows 标记待删行）
  const [editMode, setEditMode] = useState(false);
  const [editedCells, setEditedCells] = useState<
    Record<number, Record<string, string>>
  >({});
  const [deletedRows, setDeletedRows] = useState<Set<number>>(() => new Set());

  const pkColumns = useMemo(() => {
    if (!activeTable) {
      return [] as string[];
    }
    const pks = activeTable.columns
      .filter((col) => col.is_primary_key)
      .map((col) => col.name);
    if (pks.length === 0) {
      return [];
    }
    return pks.every((pk) => columns.includes(pk)) ? pks : [];
  }, [activeTable, columns]);

  const editableReady =
    canEditRows &&
    Boolean(onSubmitRowEdits) &&
    activeTable !== null &&
    pkColumns.length > 0;

  const filterColIdx =
    filterColumn === "__all__" ? null : columns.indexOf(filterColumn);

  const matchedIndices = useMemo(
    () => filterRowIndices(rows, filterKeyword, filterColIdx),
    [rows, filterKeyword, filterColIdx],
  );

  const windowRange = useMemo(
    () =>
      computeVirtualWindow({
        totalRows: matchedIndices.length,
        scrollTop,
        viewportHeight,
        rowHeight: ROW_HEIGHT,
        overscan: 10,
      }),
    [matchedIndices.length, scrollTop, viewportHeight],
  );

  const visibleSlice = useMemo(
    () => matchedIndices.slice(windowRange.startIndex, windowRange.endIndex),
    [matchedIndices, windowRange.startIndex, windowRange.endIndex],
  );

  const targetRowsForCopy = useMemo(() => {
    if (selectedRowIndices.size > 0) {
      return Array.from(selectedRowIndices)
        .sort((a, b) => a - b)
        .map((idx) => rows[idx])
        .filter((r): r is readonly unknown[] => Boolean(r));
    }
    // 未勾选时默认取当前筛选结果前 1000 行，避免 10 万行误写剪贴板卡顿
    return matchedIndices.slice(0, 1000).map((idx) => rows[idx]);
  }, [selectedRowIndices, matchedIndices, rows]);

  async function copyFormatted(kind: "insert" | "in" | "json" | "markdown") {
    if (targetRowsForCopy.length === 0) {
      setCopyFeedback("当前无可复制行。");
      return;
    }
    const tableName = activeTable?.name ?? "result_table";
    let text = "";
    if (kind === "insert") {
      text = formatRowsAsInsert(
        tableName,
        columns,
        targetRowsForCopy,
        engine,
        redactOnCopy,
      );
    } else if (kind === "in") {
      const colIdx =
        filterColIdx !== null && filterColIdx >= 0 ? filterColIdx : 0;
      text = formatColumnAsInClause(
        columns,
        targetRowsForCopy,
        colIdx,
        engine,
        redactOnCopy,
      );
    } else if (kind === "json") {
      text = formatRowsAsJson(columns, targetRowsForCopy, redactOnCopy);
    } else {
      text = formatRowsAsMarkdown(columns, targetRowsForCopy, redactOnCopy);
    }

    try {
      await navigator.clipboard.writeText(text);
      setCopyFeedback(
        `已复制 ${targetRowsForCopy.length} 行为 ${kind.toUpperCase()}${
          redactOnCopy ? "（敏感列已脱敏）" : "（未脱敏原值）"
        }`,
      );
      window.setTimeout(() => setCopyFeedback(null), 2600);
    } catch {
      setCopyFeedback("剪贴板写入受限，请检查系统剪贴板权限。");
    }
  }

  function toggleRowSelect(rowIdx: number) {
    setSelectedRowIndices((prev) => {
      const next = new Set(prev);
      if (next.has(rowIdx)) {
        next.delete(rowIdx);
      } else {
        next.add(rowIdx);
      }
      return next;
    });
  }

  function handleCellEdit(rowIdx: number, colName: string, nextVal: string) {
    setEditedCells((prev) => ({
      ...prev,
      [rowIdx]: {
        ...(prev[rowIdx] ?? {}),
        [colName]: nextVal,
      },
    }));
  }

  function toggleRowDelete(rowIdx: number) {
    setDeletedRows((prev) => {
      const next = new Set(prev);
      if (next.has(rowIdx)) {
        next.delete(rowIdx);
      } else {
        next.add(rowIdx);
      }
      return next;
    });
  }

  const pendingEditCount =
    Object.keys(editedCells).length + deletedRows.size;

  function handleCommitEdits() {
    if (!editableReady || !activeTable || !onSubmitRowEdits) {
      return;
    }
    const edits: RowEditPatchItem[] = [];

    for (const rowIdx of deletedRows) {
      const row = rows[rowIdx];
      if (!row) {
        continue;
      }
      const pk: Record<string, unknown> = {};
      for (const pkCol of pkColumns) {
        pk[pkCol] = row[columns.indexOf(pkCol)];
      }
      edits.push({ op: "delete", primary_key: pk });
    }

    for (const [idxStr, changes] of Object.entries(editedCells)) {
      const rowIdx = Number(idxStr);
      if (deletedRows.has(rowIdx)) {
        continue;
      }
      const row = rows[rowIdx];
      if (!row) {
        continue;
      }
      const pk: Record<string, unknown> = {};
      for (const pkCol of pkColumns) {
        pk[pkCol] = row[columns.indexOf(pkCol)];
      }
      const values: Record<string, unknown> = {};
      for (const [colName, rawText] of Object.entries(changes)) {
        if (pkColumns.includes(colName)) {
          continue;
        }
        const origVal = row[columns.indexOf(colName)];
        if (rawText === "NULL") {
          values[colName] = null;
        } else if (typeof origVal === "number" && rawText.trim() !== "" && !Number.isNaN(Number(rawText))) {
          values[colName] = Number(rawText);
        } else if (typeof origVal === "boolean" && (rawText === "true" || rawText === "false")) {
          values[colName] = rawText === "true";
        } else {
          values[colName] = rawText;
        }
      }
      if (Object.keys(values).length > 0) {
        edits.push({ op: "update", primary_key: pk, values });
      }
    }

    if (edits.length === 0) {
      return;
    }
    onSubmitRowEdits(activeTable.name, edits);
  }

  const bottomSpacerHeight = Math.max(
    0,
    windowRange.totalHeight -
      windowRange.offsetTop -
      visibleSlice.length * ROW_HEIGHT,
  );

  return (
    <div className="ok-vtable-wrap">
      <div className="ok-vtable-bar">
        <div className="ok-tools">
          <div className="ok-input-box ok-input-box--sm">
            <Icon name="Search" size={13} className="ok-muted" />
            <input
              type="text"
              value={filterKeyword}
              onChange={(e) => {
                setFilterKeyword(e.target.value);
                setScrollTop(0);
                if (scrollRef.current) {
                  scrollRef.current.scrollTop = 0;
                }
              }}
              placeholder="结果集本地快筛…"
              aria-label="本地快速筛选结果集"
            />
          </div>
          <select
            className="ok-select ok-select--xs"
            aria-label="筛选/复制目标列"
            value={filterColumn}
            onChange={(e) => setFilterColumn(e.target.value)}
          >
            <option value="__all__">全部列</option>
            {columns.map((col) => (
              <option key={col} value={col}>
                列：{col}
              </option>
            ))}
          </select>
          <span className="ok-muted ok-small">
            匹配 {matchedIndices.length.toLocaleString()} / {rows.length.toLocaleString()} 行
            {selectedRowIndices.size > 0
              ? ` · 已选 ${selectedRowIndices.size} 行`
              : ""}
          </span>
        </div>

        <div className="ok-tools">
          <label className="ok-row ok-small" title="复制时自动对密码、Token、手机号、邮箱等敏感列脱敏">
            <input
              type="checkbox"
              checked={redactOnCopy}
              onChange={(e) => setRedactOnCopy(e.target.checked)}
            />
            <span>脱敏复制</span>
          </label>
          <button
            type="button"
            className="ok-btn ok-btn--ghost ok-btn--sm"
            onClick={() => void copyFormatted("insert")}
            title="复制选中行（或当前前 1000 行）为 INSERT SQL"
          >
            <Icon name="Copy" size={12} />
            <span>INSERT</span>
          </button>
          <button
            type="button"
            className="ok-btn ok-btn--ghost ok-btn--sm"
            onClick={() => void copyFormatted("in")}
            title="复制目标列为 IN (...) SQL 片段"
          >
            <span>IN (...)</span>
          </button>
          <button
            type="button"
            className="ok-btn ok-btn--ghost ok-btn--sm"
            onClick={() => void copyFormatted("json")}
          >
            <span>JSON</span>
          </button>
          <button
            type="button"
            className="ok-btn ok-btn--ghost ok-btn--sm"
            onClick={() => void copyFormatted("markdown")}
          >
            <span>Markdown</span>
          </button>
          {editableReady && (
            <button
              type="button"
              className={
                editMode
                  ? "ok-btn ok-btn--secondary ok-btn--sm ok-accent-text"
                  : "ok-btn ok-btn--secondary ok-btn--sm"
              }
              onClick={() => {
                setEditMode((v) => !v);
                setEditedCells({});
                setDeletedRows(new Set());
              }}
            >
              <span>{editMode ? "退出行编辑" : "行编辑 (db.edit_rows)"}</span>
            </button>
          )}
        </div>
      </div>

      {copyFeedback && (
        <div className="ok-inline-banner ok-inline-banner--blue" role="status">
          <Icon name="Check" size={13} />
          <span className="ok-small">{copyFeedback}</span>
        </div>
      )}

      {editMode && editableReady && (
        <div className="ok-inline-banner ok-inline-banner--amber">
          <div className="ok-row ok-min-w-0">
            <Icon name="ShieldCheck" size={14} className="ok-amber-text" />
            <span className="ok-small">
              表内行编辑模式（表 <code>{activeTable.name}</code>，主键{" "}
              <code>{pkColumns.join(", ")}</code>）：修改后点击提交，经由{" "}
              <code>db.edit_rows</code> 走策略审批与回滚草稿生成。
            </span>
          </div>
          <div className="ok-tools">
            <button
              type="button"
              className="ok-btn ok-btn--ghost ok-btn--sm"
              disabled={pendingEditCount === 0 || submittingEdits}
              onClick={() => {
                setEditedCells({});
                setDeletedRows(new Set());
              }}
            >
              放弃修改
            </button>
            <button
              type="button"
              className="ok-btn ok-btn--primary ok-btn--sm"
              disabled={pendingEditCount === 0 || submittingEdits}
              onClick={handleCommitEdits}
            >
              {submittingEdits
                ? "提交中…"
                : `提交变更 (${pendingEditCount})`}
            </button>
          </div>
        </div>
      )}

      <div
        ref={scrollRef}
        className="ok-vtable-scroll"
        tabIndex={0}
        aria-label="虚拟滚动查询结果表格"
        onScroll={(e) => {
          const el = e.currentTarget;
          setScrollTop(el.scrollTop);
          if (el.clientHeight > 0 && el.clientHeight !== viewportHeight) {
            setViewportHeight(el.clientHeight);
          }
        }}
      >
        <table className="ok-data-table ok-data-table--virtual">
          <thead>
            <tr>
              <th className="ok-vtable-col-check">选</th>
              <th className="ok-vtable-col-idx">#</th>
              {editMode && <th>操作</th>}
              {columns.map((col) => (
                <th key={col} className="ok-mono">
                  <span>{col}</span>
                  {redactOnCopy && isSensitiveColumnName(col) && (
                    <span
                      className="ok-tag ok-tag--amber ok-tag--xs ok-ml-4"
                      title="复制时将自动脱敏"
                    >
                      敏
                    </span>
                  )}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {windowRange.offsetTop > 0 && (
              <tr
                aria-hidden="true"
                className="ok-vtable-spacer"
                style={{ height: `${windowRange.offsetTop}px` }}
              >
                <td colSpan={columns.length + (editMode ? 3 : 2)} />
              </tr>
            )}

            {visibleSlice.length === 0 ? (
              <tr className="ok-data-table__empty-row">
                <td colSpan={columns.length + (editMode ? 3 : 2)}>
                  {rows.length === 0
                    ? "查询成功，但未返回任何数据行。"
                    : "当前筛选条件下没有匹配的数据行。"}
                </td>
              </tr>
            ) : (
              visibleSlice.map((origIdx) => {
                const row = rows[origIdx];
                const isSelected = selectedRowIndices.has(origIdx);
                const isDeleted = deletedRows.has(origIdx);
                const rowEdits = editedCells[origIdx];
                return (
                  <tr
                    key={origIdx}
                    className={[
                      isSelected ? "ok-vtable-row--selected" : "",
                      isDeleted ? "ok-vtable-row--deleted" : "",
                      rowEdits ? "ok-vtable-row--edited" : "",
                    ]
                      .filter(Boolean)
                      .join(" ")}
                    style={{ height: `${ROW_HEIGHT}px` }}
                  >
                    <td>
                      <input
                        type="checkbox"
                        checked={isSelected}
                        onChange={() => toggleRowSelect(origIdx)}
                        aria-label={`选择第 ${origIdx + 1} 行`}
                      />
                    </td>
                    <td className="ok-muted ok-mono">{origIdx + 1}</td>
                    {editMode && (
                      <td>
                        <button
                          type="button"
                          className="ok-btn ok-btn--ghost ok-btn--sm"
                          onClick={() => toggleRowDelete(origIdx)}
                          title={isDeleted ? "撤销删除标记" : "标记删除该行"}
                        >
                          <Icon name={isDeleted ? "RotateCcw" : "Trash2"} size={12} />
                        </button>
                      </td>
                    )}
                    {columns.map((col, colIdx) => {
                      const raw = row[colIdx];
                      const formatted = formatCellText(raw);
                      const isPk = pkColumns.includes(col);
                      const editedVal = rowEdits?.[col];
                      if (editMode && !isPk && !isDeleted) {
                        return (
                          <td key={`${origIdx}-${colIdx}`} className="ok-mono">
                            <input
                              type="text"
                              className="ok-vtable-cell-input"
                              value={editedVal ?? formatted}
                              onChange={(e) =>
                                handleCellEdit(origIdx, col, e.target.value)
                              }
                              aria-label={`编辑第 ${origIdx + 1} 行 ${col}`}
                            />
                          </td>
                        );
                      }
                      return (
                        <td
                          key={`${origIdx}-${colIdx}`}
                          className={
                            raw === null || raw === undefined
                              ? "ok-muted ok-mono"
                              : "ok-mono"
                          }
                          title={formatted}
                        >
                          {formatted.length > 180
                            ? `${formatted.slice(0, 180)}…`
                            : formatted}
                        </td>
                      );
                    })}
                  </tr>
                );
              })
            )}

            {bottomSpacerHeight > 0 && (
              <tr
                aria-hidden="true"
                className="ok-vtable-spacer"
                style={{ height: `${bottomSpacerHeight}px` }}
              >
                <td colSpan={columns.length + (editMode ? 3 : 2)} />
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
