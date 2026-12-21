export type WidthTier = "xl" | "lg" | "md" | "sm" | "compact";
export type AiPanelMode = "closed" | "docked" | "overlay";

export interface ShellLayout {
  width: number;
  tier: WidthTier;
  /** 导航是否处于折叠（仅图标 62px）态 */
  railCollapsed: boolean;
  /** 是否因窄屏或打开 AI 侧栏而临时自动折叠（不改写用户偏好） */
  railAutoCollapsed: boolean;
  /** 用户当前是否可手动展开导航（宽 <= 1000 时固定图标导航） */
  canToggleRail: boolean;
  railWidth: number;
  paneWidth: number;
  aiMode: AiPanelMode;
  aiWidthCss: string;
}

export const BREAKPOINTS = {
  AI_RAIL_EXPAND_MIN: 1390,
  WIDE_MIN: 1360,
  MEDIUM_MIN: 1151,
  AI_DOCKED_MIN: 1030,
  RAIL_EXPAND_MIN: 1001,
  WINDOW_MIN: 800,
} as const;

export const LAYOUT_SIZES = {
  TOPBAR_HEIGHT: 53,
  STATUSBAR_HEIGHT: 26,
  RAIL_COLLAPSED: 62,
  PANE_AI_DOCKED: 186,
  AI_WIDTH_CSS: "clamp(255px, 23vw, 295px)",
} as const;

/**
 * 严格按 docs/frontend-shell.md §2 断点表计算布局：
 * - >= 1360: 220 / 234，打开 AI 并排；< 1390 临时收起导航
 * - 1151–1359: 204 / 219，打开 AI 并排并临时收起导航
 * - 1030–1150: 174 / 188，打开 AI 并排并临时收起导航
 * - 1001–1029: 174 / 188，打开 AI 右侧覆盖并临时收起导航
 * - 800–1000（及更窄兜底）: 62 / 177，图标导航，AI 右侧覆盖
 * 并排时导航折叠宽 62 px，资源栏宽 186 px，AI 宽 clamp(255px, 23vw, 295px)。
 */
export function computeShellLayout(
  windowWidth: number,
  railExpandedPref: boolean,
  aiSideActive: boolean,
): ShellLayout {
  const width = Number.isFinite(windowWidth)
    ? Math.max(0, Math.floor(windowWidth))
    : 1200;

  let tier: WidthTier;
  let baseRailWidth: number;
  let basePaneWidth: number;

  if (width >= BREAKPOINTS.WIDE_MIN) {
    tier = "xl";
    baseRailWidth = 220;
    basePaneWidth = 234;
  } else if (width >= BREAKPOINTS.MEDIUM_MIN) {
    tier = "lg";
    baseRailWidth = 204;
    basePaneWidth = 219;
  } else if (width >= BREAKPOINTS.AI_DOCKED_MIN) {
    tier = "md";
    baseRailWidth = 174;
    basePaneWidth = 188;
  } else if (width >= BREAKPOINTS.RAIL_EXPAND_MIN) {
    tier = "sm";
    baseRailWidth = 174;
    basePaneWidth = 188;
  } else {
    tier = "compact";
    baseRailWidth = LAYOUT_SIZES.RAIL_COLLAPSED;
    basePaneWidth = 177;
  }

  const aiMode: AiPanelMode = !aiSideActive
    ? "closed"
    : width >= BREAKPOINTS.AI_DOCKED_MIN
      ? "docked"
      : "overlay";

  const forcedByNarrowWindow = width < BREAKPOINTS.RAIL_EXPAND_MIN;
  const forcedByAiWidth = aiSideActive && width < BREAKPOINTS.AI_RAIL_EXPAND_MIN;
  const railCollapsed =
    !railExpandedPref || forcedByNarrowWindow || forcedByAiWidth;
  const railAutoCollapsed =
    railExpandedPref && (forcedByNarrowWindow || forcedByAiWidth);

  const railWidth = railCollapsed ? LAYOUT_SIZES.RAIL_COLLAPSED : baseRailWidth;
  const paneWidth =
    aiMode === "docked" ? LAYOUT_SIZES.PANE_AI_DOCKED : basePaneWidth;

  return {
    width,
    tier,
    railCollapsed,
    railAutoCollapsed,
    canToggleRail: !forcedByNarrowWindow,
    railWidth,
    paneWidth,
    aiMode,
    aiWidthCss: LAYOUT_SIZES.AI_WIDTH_CSS,
  };
}
