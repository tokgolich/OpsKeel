export interface KeyboardEventSnapshot {
  key: string;
  metaKey: boolean;
  ctrlKey: boolean;
  shiftKey: boolean;
  altKey: boolean;
  repeat: boolean;
  isComposing: boolean;
  keyCode?: number;
}

export interface KeyboardContext {
  overlayKind: string | null;
  aiSideActive: boolean;
  isTerminalFocused: boolean;
  isSqlEditorFocused: boolean;
  canExecuteSql: boolean;
}

export type ShellKeyboardCommand =
  | { type: "close-overlay" }
  | { type: "close-ai-side" }
  | { type: "open-quick-access" }
  | { type: "open-new-connection" }
  | { type: "open-settings" }
  | { type: "toggle-theme" }
  | { type: "run-sql" }
  | null;

/**
 * 全局快捷键解析与护栏（严格遵循 docs/frontend-shell.md §2）：
 * - 输入法组合（isComposing / keyCode 229）与按键连发（repeat）期间全部忽略；
 * - Esc 逐层退出：先关闭顶层浮层，再收起 AI 侧栏；
 * - 终端捕获或模态浮层打开期间不触发工作区操作；
 * - Cmd/Ctrl+Enter 仅在 SQL 编辑区有焦点且具备真实执行条件时触发一次；
 * - 审批操作不绑定默认回车批准。
 */
export function resolveKeyboardCommand(
  event: KeyboardEventSnapshot,
  ctx: KeyboardContext,
): ShellKeyboardCommand {
  if (event.isComposing || event.keyCode === 229) {
    return null;
  }

  if (event.repeat) {
    return null;
  }

  if (event.key === "Escape") {
    if (ctx.overlayKind !== null) {
      return { type: "close-overlay" };
    }
    if (ctx.aiSideActive) {
      return { type: "close-ai-side" };
    }
    return null;
  }

  const primaryMod = event.metaKey || event.ctrlKey;
  if (!primaryMod || event.altKey) {
    return null;
  }

  const lowerKey = event.key.toLowerCase();

  // Cmd/Ctrl + K：打开或关闭快速访问（其它模态打开时不抢焦点）
  if (lowerKey === "k" && !event.shiftKey) {
    if (ctx.overlayKind === "quick-access") {
      return { type: "close-overlay" };
    }
    if (ctx.overlayKind === null) {
      return { type: "open-quick-access" };
    }
    return null;
  }

  // Cmd/Ctrl + Shift + L：安全的外观主题切换（终端捕获与模态弹窗期间避免打断）
  if (lowerKey === "l" && event.shiftKey) {
    if (ctx.overlayKind === null && !ctx.isTerminalFocused) {
      return { type: "toggle-theme" };
    }
    return null;
  }

  // 以下均为工作区级操作：模态弹窗或终端捕获期间禁止触发
  if (ctx.overlayKind !== null || ctx.isTerminalFocused) {
    return null;
  }

  if (lowerKey === "n" && !event.shiftKey) {
    return { type: "open-new-connection" };
  }

  if (event.key === "," && !event.shiftKey) {
    return { type: "open-settings" };
  }

  if (event.key === "Enter" && !event.shiftKey) {
    if (ctx.isSqlEditorFocused && ctx.canExecuteSql) {
      return { type: "run-sql" };
    }
    return null;
  }

  return null;
}

export function detectIsMacPlatform(): boolean {
  if (typeof navigator === "undefined") {
    return false;
  }
  const platform =
    (navigator as Navigator & { userAgentData?: { platform?: string } })
      .userAgentData?.platform ??
    navigator.platform ??
    "";
  return /mac|iphone|ipad|ipod/i.test(platform);
}
