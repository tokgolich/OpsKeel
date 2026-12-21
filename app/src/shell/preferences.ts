export const PREFERENCES_STORAGE_KEY = "opskeel.preferences.v1";

export type ThemePreference = "light" | "dark" | "system";
export type ResolvedTheme = "light" | "dark";
export type DensityPreference = "comfortable" | "compact";
export type CodeFontSize = 12 | 13 | 14 | 15 | 16;

export interface PreferencesV1 {
  version: 1;
  theme: ThemePreference;
  density: DensityPreference;
  railExpanded: boolean;
  showStatus: boolean;
  codeFontSize: CodeFontSize;
}

export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

export interface PreferencesLoadResult {
  preferences: PreferencesV1;
  warning: string | null;
  source: "default" | "storage" | "fallback";
}

export interface PreferencesSaveResult {
  ok: boolean;
  warning: string | null;
}

export const ALLOWED_THEMES: readonly ThemePreference[] = [
  "light",
  "dark",
  "system",
];

export const ALLOWED_DENSITIES: readonly DensityPreference[] = [
  "comfortable",
  "compact",
];

export const ALLOWED_CODE_FONT_SIZES: readonly CodeFontSize[] = [
  12, 13, 14, 15, 16,
];

const WHITELIST_KEYS = new Set([
  "version",
  "theme",
  "density",
  "railExpanded",
  "showStatus",
  "codeFontSize",
]);

/**
 * 首次启动固定默认浅色（即使系统处于深色模式），严格遵循 frontend-shell.md §2。
 */
export const DEFAULT_PREFERENCES_V1: PreferencesV1 = Object.freeze({
  version: 1,
  theme: "light",
  density: "comfortable",
  railExpanded: true,
  showStatus: true,
  codeFontSize: 13,
});

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isThemePreference(value: unknown): value is ThemePreference {
  return (
    typeof value === "string" &&
    (ALLOWED_THEMES as readonly string[]).includes(value)
  );
}

function isDensityPreference(value: unknown): value is DensityPreference {
  return (
    typeof value === "string" &&
    (ALLOWED_DENSITIES as readonly string[]).includes(value)
  );
}

function isCodeFontSize(value: unknown): value is CodeFontSize {
  return (
    typeof value === "number" &&
    Number.isInteger(value) &&
    (ALLOWED_CODE_FONT_SIZES as readonly number[]).includes(value)
  );
}

/**
 * 构造仅含白名单字段的干净 PreferencesV1 对象，确保绝不持久化敏感字段或未知键。
 */
export function sanitizePreferences(input: Partial<PreferencesV1>): PreferencesV1 {
  return {
    version: 1,
    theme: isThemePreference(input.theme)
      ? input.theme
      : DEFAULT_PREFERENCES_V1.theme,
    density: isDensityPreference(input.density)
      ? input.density
      : DEFAULT_PREFERENCES_V1.density,
    railExpanded:
      typeof input.railExpanded === "boolean"
        ? input.railExpanded
        : DEFAULT_PREFERENCES_V1.railExpanded,
    showStatus:
      typeof input.showStatus === "boolean"
        ? input.showStatus
        : DEFAULT_PREFERENCES_V1.showStatus,
    codeFontSize: isCodeFontSize(input.codeFontSize)
      ? input.codeFontSize
      : DEFAULT_PREFERENCES_V1.codeFontSize,
  };
}

export function parsePreferences(raw: string | null): PreferencesLoadResult {
  if (raw === null) {
    return {
      preferences: { ...DEFAULT_PREFERENCES_V1 },
      warning: null,
      source: "default",
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return {
      preferences: { ...DEFAULT_PREFERENCES_V1 },
      warning:
        "本地外观偏好数据已损坏，已回退为默认浅色配置并继续启动（修改设置后可覆盖保存）。",
      source: "fallback",
    };
  }

  if (!isPlainObject(parsed) || parsed.version !== 1) {
    return {
      preferences: { ...DEFAULT_PREFERENCES_V1 },
      warning:
        "本地外观偏好格式或版本不兼容，已回退为默认浅色配置并继续启动。",
      source: "fallback",
    };
  }

  const invalidFields: string[] = [];
  const theme = isThemePreference(parsed.theme)
    ? parsed.theme
    : (invalidFields.push("theme"), DEFAULT_PREFERENCES_V1.theme);
  const density = isDensityPreference(parsed.density)
    ? parsed.density
    : (invalidFields.push("density"), DEFAULT_PREFERENCES_V1.density);
  const railExpanded =
    typeof parsed.railExpanded === "boolean"
      ? parsed.railExpanded
      : (invalidFields.push("railExpanded"),
        DEFAULT_PREFERENCES_V1.railExpanded);
  const showStatus =
    typeof parsed.showStatus === "boolean"
      ? parsed.showStatus
      : (invalidFields.push("showStatus"), DEFAULT_PREFERENCES_V1.showStatus);
  const codeFontSize = isCodeFontSize(parsed.codeFontSize)
    ? parsed.codeFontSize
    : (invalidFields.push("codeFontSize"),
      DEFAULT_PREFERENCES_V1.codeFontSize);

  const extraKeys = Object.keys(parsed).filter((k) => !WHITELIST_KEYS.has(k));
  const preferences: PreferencesV1 = {
    version: 1,
    theme,
    density,
    railExpanded,
    showStatus,
    codeFontSize,
  };

  if (invalidFields.length > 0) {
    return {
      preferences,
      warning: `本地外观偏好中存在无效字段（${invalidFields.join("、")}），已安全降级为默认值。`,
      source: "fallback",
    };
  }

  if (extraKeys.length > 0) {
    return {
      preferences,
      warning:
        "本地外观偏好包含非白名单字段，已自动忽略并仅保留合法外观项。",
      source: "fallback",
    };
  }

  return {
    preferences,
    warning: null,
    source: "storage",
  };
}

function getDefaultStorage(): StorageLike | null {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      return window.localStorage;
    }
  } catch {
    return null;
  }
  return null;
}

export function loadPreferences(
  storage?: StorageLike | null,
): PreferencesLoadResult {
  const target = storage === undefined ? getDefaultStorage() : storage;
  if (!target) {
    return {
      preferences: { ...DEFAULT_PREFERENCES_V1 },
      warning:
        "当前环境无法访问本地存储，外观设置已按默认浅色加载，更改仅在本次会话生效。",
      source: "fallback",
    };
  }

  try {
    const raw = target.getItem(PREFERENCES_STORAGE_KEY);
    return parsePreferences(raw);
  } catch {
    return {
      preferences: { ...DEFAULT_PREFERENCES_V1 },
      warning:
        "读取本地偏好存储失败，外观设置已按默认浅色加载，更改仅在本次会话生效。",
      source: "fallback",
    };
  }
}

export function savePreferences(
  prefs: PreferencesV1,
  storage?: StorageLike | null,
): PreferencesSaveResult {
  const clean = sanitizePreferences(prefs);
  const target = storage === undefined ? getDefaultStorage() : storage;
  if (!target) {
    return {
      ok: false,
      warning: "本地偏好存储不可用，当前外观设置仅在本次会话内生效。",
    };
  }

  try {
    target.setItem(PREFERENCES_STORAGE_KEY, JSON.stringify(clean));
    return { ok: true, warning: null };
  } catch {
    return {
      ok: false,
      warning:
        "无法写入本地偏好存储（可能受浏览器隐私模式或空间限制），更改已生效但仅限本次会话。",
    };
  }
}

export function resolveTheme(
  theme: ThemePreference,
  systemPrefersDark: boolean,
): ResolvedTheme {
  if (theme === "dark") {
    return "dark";
  }
  if (theme === "light") {
    return "light";
  }
  return systemPrefersDark ? "dark" : "light";
}

/**
 * 顶栏快捷切换：按当前实际渲染颜色切到另一种固定模式（light <-> dark），同步更新设置选中态。
 */
export function toggleThemePreference(
  currentResolved: ResolvedTheme,
): ResolvedTheme {
  return currentResolved === "dark" ? "light" : "dark";
}

export function getSystemPrefersDark(): boolean {
  if (
    typeof window === "undefined" ||
    typeof window.matchMedia !== "function"
  ) {
    return false;
  }
  try {
    return window.matchMedia("(prefers-color-scheme: dark)").matches;
  } catch {
    return false;
  }
}

export function applyPreferencesToDocument(
  prefs: PreferencesV1,
  resolvedTheme: ResolvedTheme,
): void {
  if (typeof document === "undefined") {
    return;
  }
  const root = document.documentElement;
  root.dataset.theme = resolvedTheme;
  root.dataset.density = prefs.density;
  root.style.colorScheme = resolvedTheme;
  root.style.setProperty("--code-font-size", `${prefs.codeFontSize}px`);
}

let cachedInitialLoad: PreferencesLoadResult | null = null;

/**
 * 在首帧绘制前同步解析并应用合法白名单偏好，避免主题闪烁。
 */
export function bootstrapPreferencesSync(): PreferencesLoadResult {
  if (cachedInitialLoad) {
    return cachedInitialLoad;
  }
  const loaded = loadPreferences();
  const resolved = resolveTheme(loaded.preferences.theme, getSystemPrefersDark());
  applyPreferencesToDocument(loaded.preferences, resolved);
  cachedInitialLoad = loaded;
  return loaded;
}

if (typeof document !== "undefined" && typeof window !== "undefined") {
  bootstrapPreferencesSync();
}
