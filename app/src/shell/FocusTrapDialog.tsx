import { useEffect, useId, useRef, type ReactNode, type RefObject } from "react";
import { Icon } from "./Icons";

const FOCUSABLE_SELECTOR = [
  "a[href]",
  "button:not([disabled])",
  "input:not([disabled])",
  "select:not([disabled])",
  "textarea:not([disabled])",
  '[tabindex]:not([tabindex="-1"])',
].join(", ");

export interface FocusTrapDialogProps {
  title: string;
  subtitle?: string;
  variant?: "modal" | "drawer";
  widthClass?: "default" | "wide";
  onClose: () => void;
  initialFocusRef?: RefObject<HTMLElement | null>;
  footer?: ReactNode;
  children: ReactNode;
}

function getFocusableElements(container: HTMLElement): HTMLElement[] {
  return Array.from(
    container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR),
  ).filter((el) => {
    const style = window.getComputedStyle(el);
    return style.display !== "none" && style.visibility !== "hidden";
  });
}

/**
 * 统一浮层容器：
 * - 弹窗内循环焦点（Tab / Shift+Tab）；
 * - 独立滚动正文，固定头部与底部操作区，禁止裁切按钮；
 * - 关闭后自动还原打开前的焦点元素。
 */
export function FocusTrapDialog({
  title,
  subtitle,
  variant = "modal",
  widthClass = "default",
  onClose,
  initialFocusRef,
  footer,
  children,
}: FocusTrapDialogProps) {
  const titleId = useId();
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const previousActiveRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    previousActiveRef.current =
      document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null;

    const target =
      initialFocusRef?.current ??
      (dialogRef.current ? getFocusableElements(dialogRef.current)[0] : null) ??
      dialogRef.current;

    target?.focus();

    return () => {
      const prev = previousActiveRef.current;
      if (prev && prev.isConnected) {
        prev.focus();
      }
    };
  }, [initialFocusRef]);

  function handleKeyDown(event: React.KeyboardEvent<HTMLDivElement>) {
    if (event.key === "Escape") {
      event.stopPropagation();
      event.preventDefault();
      onClose();
      return;
    }

    if (event.key !== "Tab" || !dialogRef.current) {
      return;
    }

    const focusables = getFocusableElements(dialogRef.current);
    if (focusables.length === 0) {
      event.preventDefault();
      dialogRef.current.focus();
      return;
    }

    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    const active = document.activeElement;

    if (event.shiftKey) {
      if (active === first || !dialogRef.current.contains(active)) {
        event.preventDefault();
        last.focus();
      }
    } else if (active === last || !dialogRef.current.contains(active)) {
      event.preventDefault();
      first.focus();
    }
  }

  return (
    <div
      className={
        variant === "drawer"
          ? "ok-overlay ok-overlay--drawer"
          : "ok-overlay"
      }
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) {
          onClose();
        }
      }}
    >
      <div
        ref={dialogRef}
        className={[
          "ok-dialog",
          variant === "drawer" ? "ok-dialog--drawer" : "",
          widthClass === "wide" ? "ok-dialog--wide" : "",
        ]
          .filter(Boolean)
          .join(" ")}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
        onKeyDown={handleKeyDown}
      >
        <div className="ok-dialog__head">
          <div className="ok-dialog__title-wrap">
            <h2 id={titleId} className="ok-dialog__title">
              {title}
            </h2>
            {subtitle && <p className="ok-dialog__subtitle">{subtitle}</p>}
          </div>
          <button
            type="button"
            className="ok-icon-btn"
            aria-label="关闭弹窗"
            title="关闭 (Esc)"
            onClick={onClose}
          >
            <Icon name="X" size={16} />
          </button>
        </div>

        <div className="ok-dialog__body">{children}</div>

        {footer && <div className="ok-dialog__footer">{footer}</div>}
      </div>
    </div>
  );
}
