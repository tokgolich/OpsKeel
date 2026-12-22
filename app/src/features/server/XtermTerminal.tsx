import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import {
  forwardRef,
  useEffect,
  useImperativeHandle,
  useRef,
} from "react";
import type { ResolvedTheme } from "../../shell";
import {
  createTerminalOutputBatcher,
  decodeBase64ToUtf8,
  encodeUtf8ToBase64,
  sanitizeCommandDraftForPaste,
} from "./asciicast";

export interface XtermTerminalHandle {
  writeBase64Output: (dataB64: string) => void;
  writeNoticeLine: (text: string) => void;
  captureRecentText: (maxLines?: number) => string;
  pasteDraftWithoutEnter: (
    rawCommand: string,
  ) => { ok: true; draft: string } | { ok: false; reason: string };
  clear: () => void;
  focus: () => void;
}

export interface XtermTerminalProps {
  sessionId: string | null;
  disabled: boolean;
  frozen: boolean;
  resolvedTheme: ResolvedTheme;
  fontSize: number;
  onSendInputBase64: (dataB64: string) => void;
  onResize: (cols: number, rows: number) => void;
  onFocusChange: (focused: boolean) => void;
}

function getXtermTheme(theme: ResolvedTheme) {
  if (theme === "dark") {
    return {
      background: "#0f141e",
      foreground: "#e2e8f0",
      cursor: "#699cff",
      selectionBackground: "#2c4170",
      black: "#1e293b",
      red: "#f87171",
      green: "#4ade80",
      yellow: "#facc15",
      blue: "#60a5fa",
      magenta: "#c084fc",
      cyan: "#22d3ee",
      white: "#f1f5f9",
    };
  }
  return {
    background: "#f8fafc",
    foreground: "#1e293b",
    cursor: "#315fec",
    selectionBackground: "#cbd5e1",
    black: "#0f172a",
    red: "#dc2626",
    green: "#16a34a",
    yellow: "#ca8a04",
    blue: "#2563eb",
    magenta: "#9333ea",
    cyan: "#0891b2",
    white: "#64748b",
  };
}

export const XtermTerminal = forwardRef<XtermTerminalHandle, XtermTerminalProps>(
  function XtermTerminal(
    {
      sessionId,
      disabled,
      frozen,
      resolvedTheme,
      fontSize,
      onSendInputBase64,
      onResize,
      onFocusChange,
    },
    ref,
  ) {
    const containerRef = useRef<HTMLDivElement | null>(null);
    const termRef = useRef<Terminal | null>(null);
    const fitRef = useRef<FitAddon | null>(null);
    const disabledRef = useRef(disabled || frozen);
    const onSendRef = useRef(onSendInputBase64);
    const onResizeRef = useRef(onResize);
    const rafIdRef = useRef<number | null>(null);

    disabledRef.current = disabled || frozen || !sessionId;
    onSendRef.current = onSendInputBase64;
    onResizeRef.current = onResize;

    const batcherRef = useRef(
      createTerminalOutputBatcher((combined) => {
        termRef.current?.write(combined);
      }, 65_536),
    );

    useEffect(() => {
      const container = containerRef.current;
      if (!container) {
        return;
      }

      const term = new Terminal({
        convertEol: false,
        cursorBlink: true,
        fontSize,
        fontFamily:
          '"JetBrains Mono", "SFMono-Regular", ui-monospace, Menlo, Monaco, Consolas, monospace',
        scrollback: 5000,
        theme: getXtermTheme(resolvedTheme),
      });
      const fitAddon = new FitAddon();
      term.loadAddon(fitAddon);
      term.open(container);
      fitAddon.fit();

      termRef.current = term;
      fitRef.current = fitAddon;

      const dataDisp = term.onData((data) => {
        if (disabledRef.current) {
          return;
        }
        onSendRef.current(encodeUtf8ToBase64(data));
      });

      const resizeDisp = term.onResize(({ cols, rows }) => {
        if (!disabledRef.current) {
          onResizeRef.current(cols, rows);
        }
      });

      const ro =
        typeof ResizeObserver !== "undefined"
          ? new ResizeObserver(() => {
              try {
                fitAddon.fit();
              } catch {
                // 隐藏态忽略
              }
            })
          : null;
      ro?.observe(container);

      return () => {
        if (rafIdRef.current !== null) {
          cancelAnimationFrame(rafIdRef.current);
          rafIdRef.current = null;
        }
        ro?.disconnect();
        dataDisp.dispose();
        resizeDisp.dispose();
        term.dispose();
        termRef.current = null;
        fitRef.current = null;
      };
      // eslint-disable-next-line react-hooks/exhaustive-deps
    }, []);

    useEffect(() => {
      const term = termRef.current;
      if (!term) {
        return;
      }
      term.options.theme = getXtermTheme(resolvedTheme);
      term.options.fontSize = fontSize;
      try {
        fitRef.current?.fit();
      } catch {
        // 忽略隐藏状态 fit
      }
    }, [resolvedTheme, fontSize]);

    useImperativeHandle(
      ref,
      () => ({
        writeBase64Output(dataB64: string) {
          const decoded = decodeBase64ToUtf8(dataB64);
          if (!decoded) {
            return;
          }
          batcherRef.current.push(decoded);
          if (rafIdRef.current === null && typeof requestAnimationFrame !== "undefined") {
            rafIdRef.current = requestAnimationFrame(() => {
              rafIdRef.current = null;
              batcherRef.current.flush();
            });
          } else if (typeof requestAnimationFrame === "undefined") {
            batcherRef.current.flush();
          }
        },
        writeNoticeLine(text: string) {
          termRef.current?.writeln(text);
        },
        captureRecentText(maxLines = 120): string {
          const term = termRef.current;
          if (!term) {
            return "";
          }
          const sel = term.getSelection();
          if (sel && sel.trim().length > 0) {
            return sel;
          }
          const buf = term.buffer.active;
          const total = buf.length;
          const start = Math.max(0, total - maxLines);
          const lines: string[] = [];
          for (let i = start; i < total; i += 1) {
            const line = buf.getLine(i);
            if (line) {
              lines.push(line.translateToString(true));
            }
          }
          return lines.join("\n").trimEnd();
        },
        pasteDraftWithoutEnter(rawCommand: string) {
          const sanitized = sanitizeCommandDraftForPaste(rawCommand);
          if (!sanitized.ok) {
            return sanitized;
          }
          if (disabledRef.current) {
            return {
              ok: false,
              reason: "终端未连接或因录像故障已冻结，禁止粘贴草稿。",
            };
          }
          // ADR-002 §2.2：仅将净化后的无换行草稿写入人工输入通道，绝不附带 \r 或 \n
          onSendRef.current(encodeUtf8ToBase64(sanitized.draft));
          termRef.current?.focus();
          return sanitized;
        },
        clear() {
          termRef.current?.clear();
        },
        focus() {
          termRef.current?.focus();
        },
      }),
      [],
    );

    return (
      <div
        className={[
          "ok-xterm-host",
          frozen ? "ok-xterm-host--frozen" : "",
          disabled ? "ok-xterm-host--disabled" : "",
        ]
          .filter(Boolean)
          .join(" ")}
        data-terminal-capture="true"
        onFocusCapture={() => onFocusChange(true)}
        onBlurCapture={() => onFocusChange(false)}
      >
        <div
          ref={containerRef}
          className="ok-xterm-canvas"
          aria-label="SSH 交互式终端 (xterm.js)"
        />
      </div>
    );
  },
);
