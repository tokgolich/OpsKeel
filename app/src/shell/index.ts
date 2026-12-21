export { AiSidePanel } from "./AiSidePanel";
export type { AiSidePanelProps } from "./AiSidePanel";
export { FocusTrapDialog } from "./FocusTrapDialog";
export type { FocusTrapDialogProps } from "./FocusTrapDialog";
export { Icon, ICON_LICENSE_TEXT, OpsKeelLogo } from "./Icons";
export type { IconProps } from "./Icons";
export { detectIsMacPlatform, resolveKeyboardCommand } from "./keyboard";
export type {
  KeyboardContext,
  KeyboardEventSnapshot,
  ShellKeyboardCommand,
} from "./keyboard";
export { BREAKPOINTS, computeShellLayout, LAYOUT_SIZES } from "./layout";
export type { AiPanelMode, ShellLayout, WidthTier } from "./layout";
export {
  formatSafeRouteHash,
  getPageLabel,
  getSettingsSectionLabel,
  NAV_ITEMS,
  parseSafeRouteHash,
  SETTINGS_SECTIONS,
} from "./navigation";
export type {
  NavGroupId,
  NavItemDef,
  SafeRouteLocation,
  SettingsSectionDef,
} from "./navigation";
export { NavRail } from "./NavRail";
export type { NavRailProps } from "./NavRail";
export { NotificationsDrawer } from "./NotificationsDrawer";
export type { NotificationsDrawerProps } from "./NotificationsDrawer";
export {
  ALLOWED_CODE_FONT_SIZES,
  ALLOWED_DENSITIES,
  ALLOWED_THEMES,
  applyPreferencesToDocument,
  bootstrapPreferencesSync,
  DEFAULT_PREFERENCES_V1,
  getSystemPrefersDark,
  loadPreferences,
  parsePreferences,
  PREFERENCES_STORAGE_KEY,
  resolveTheme,
  sanitizePreferences,
  savePreferences,
  toggleThemePreference,
} from "./preferences";
export type {
  CodeFontSize,
  DensityPreference,
  PreferencesLoadResult,
  PreferencesSaveResult,
  PreferencesV1,
  ResolvedTheme,
  StorageLike,
  ThemePreference,
} from "./preferences";
export {
  buildQuickAccessItems,
  filterQuickAccessItems,
  moveSelectionIndex,
} from "./quickAccess";
export type {
  BuildQuickAccessOptions,
  QuickAccessAction,
  QuickAccessItem,
} from "./quickAccess";
export { QuickAccessModal } from "./QuickAccessModal";
export type { QuickAccessModalProps } from "./QuickAccessModal";
export { StatusBar } from "./StatusBar";
export type { StatusBarProps } from "./StatusBar";
export { TopBar } from "./TopBar";
export type { TopBarProps } from "./TopBar";
