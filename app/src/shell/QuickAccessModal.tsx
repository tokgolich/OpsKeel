import { useEffect, useMemo, useRef, useState } from "react";
import type { ConnectionSummary } from "../bridge";
import { FocusTrapDialog } from "./FocusTrapDialog";
import { Icon } from "./Icons";
import {
  buildQuickAccessItems,
  filterQuickAccessItems,
  moveSelectionIndex,
  type QuickAccessAction,
} from "./quickAccess";
import type { ResolvedTheme } from "./preferences";

export interface QuickAccessModalProps {
  resolvedTheme: ResolvedTheme;
  aiOpen: boolean;
  railExpanded: boolean;
  isMac: boolean;
  connections?: readonly ConnectionSummary[];
  onClose: () => void;
  onExecute: (action: QuickAccessAction) => void;
}

export function QuickAccessModal({
  resolvedTheme,
  aiOpen,
  railExpanded,
  isMac,
  connections,
  onClose,
  onExecute,
}: QuickAccessModalProps) {
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const allItems = useMemo(
    () =>
      buildQuickAccessItems({
        resolvedTheme,
        aiOpen,
        railExpanded,
        isMac,
        connections,
      }),
    [resolvedTheme, aiOpen, railExpanded, isMac, connections],
  );

  const filtered = useMemo(
    () => filterQuickAccessItems(allItems, query),
    [allItems, query],
  );

  useEffect(() => {
    setActiveIndex(filtered.length > 0 ? 0 : -1);
  }, [filtered.length, query]);

  function handleInputKeyDown(event: React.KeyboardEvent<HTMLInputElement>) {
    if (event.nativeEvent.isComposing) {
      return;
    }

    if (event.key === "ArrowDown") {
      event.preventDefault();
      setActiveIndex((prev) => moveSelectionIndex(prev, 1, filtered.length));
      return;
    }

    if (event.key === "ArrowUp") {
      event.preventDefault();
      setActiveIndex((prev) => moveSelectionIndex(prev, -1, filtered.length));
      return;
    }

    if (event.key === "Enter") {
      event.preventDefault();
      if (activeIndex >= 0 && activeIndex < filtered.length) {
        onExecute(filtered[activeIndex].action);
      }
    }
  }

  return (
    <FocusTrapDialog
      title="快速访问"
      subtitle="方向键选择 · Enter 定位 · Esc 关闭"
      onClose={onClose}
      initialFocusRef={inputRef}
      footer={
        <div className="ok-between ok-full-width">
          <span className="ok-muted ok-small">
            仅索引页面、本地操作与当前有权查看的连接摘要；绝不搜索结果正文、凭据或历史命令。
          </span>
          <button
            type="button"
            className="ok-btn ok-btn--secondary ok-btn--sm"
            onClick={onClose}
          >
            关闭
          </button>
        </div>
      }
    >
      <div className="ok-quick-modal">
        <div className="ok-input-box">
          <Icon name="Search" size={15} className="ok-muted" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            onKeyDown={handleInputKeyDown}
            placeholder="搜索页面、连接摘要、设置分区或本地操作…"
            aria-label="搜索页面或连接"
            aria-autocomplete="list"
            autoComplete="off"
          />
          {query && (
            <button
              type="button"
              className="ok-icon-btn ok-icon-btn--xs"
              aria-label="清空搜索词"
              onClick={() => {
                setQuery("");
                inputRef.current?.focus();
              }}
            >
              <Icon name="X" size={13} />
            </button>
          )}
        </div>

        <div
          className="ok-quick-list"
          role="listbox"
          aria-label="快速访问匹配项"
        >
          {filtered.length === 0 ? (
            <div className="ok-empty-compact" role="status">
              <Icon name="Inbox" size={24} className="ok-muted" />
              <strong>没有匹配的页面、连接或操作</strong>
              <p className="ok-muted">
                请尝试输入连接名称、或「连接管理」「数据库」「外观」「主题」等关键词。
              </p>
            </div>
          ) : (
            filtered.map((item, idx) => {
              const selected = idx === activeIndex;
              return (
                <button
                  key={item.id}
                  type="button"
                  role="option"
                  aria-selected={selected}
                  className={
                    selected
                      ? "ok-quick-item ok-quick-item--active"
                      : "ok-quick-item"
                  }
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={() => onExecute(item.action)}
                >
                  <Icon name={item.icon} size={16} />
                  <span className="ok-quick-item__main">
                    <span className="ok-quick-item__title">{item.title}</span>
                    {item.subtitle && (
                      <span className="ok-quick-item__sub">{item.subtitle}</span>
                    )}
                  </span>
                  <span className="ok-quick-item__meta">
                    {item.shortcut && (
                      <kbd className="ok-kbd">{item.shortcut}</kbd>
                    )}
                    <span className="ok-tag ok-tag--muted">{item.category}</span>
                  </span>
                </button>
              );
            })
          )}
        </div>
      </div>
    </FocusTrapDialog>
  );
}
