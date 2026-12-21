import type { PageId, SettingsSectionId } from "../bridge/types";

export type NavGroupId = "primary" | "workspace" | "security" | "bottom";

export interface NavItemDef {
  id: PageId;
  label: string;
  icon: string;
  group: NavGroupId;
  keywords: readonly string[];
}

export interface SettingsSectionDef {
  id: SettingsSectionId;
  label: string;
  icon: string;
  keywords: readonly string[];
}

/**
 * 严格遵循 T008 与 docs/frontend-shell.md §2 的 9 个一级入口顺序。
 */
export const NAV_ITEMS: readonly NavItemDef[] = [
  {
    id: "workbench",
    label: "工作台",
    icon: "LayoutDashboard",
    group: "primary",
    keywords: ["home", "workbench", "dashboard", "概览", "首页"],
  },
  {
    id: "connections",
    label: "连接管理",
    icon: "Cable",
    group: "primary",
    keywords: ["connections", "conn", "连接", "数据源", "主机"],
  },
  {
    id: "database",
    label: "数据库",
    icon: "Database",
    group: "workspace",
    keywords: ["database", "db", "sql", "redis", "表结构", "查询", "缓存"],
  },
  {
    id: "server",
    label: "服务器",
    icon: "SquareTerminal",
    group: "workspace",
    keywords: ["server", "ssh", "sftp", "terminal", "logs", "端口转发", "终端", "日志"],
  },
  {
    id: "ai",
    label: "AI 助手",
    icon: "Sparkles",
    group: "workspace",
    keywords: ["ai", "assistant", "agent", "对话", "模型", "助手"],
  },
  {
    id: "approvals",
    label: "操作审批",
    icon: "ShieldCheck",
    group: "security",
    keywords: ["approval", "approve", "审批", "待办", "确认"],
  },
  {
    id: "audit",
    label: "审计日志",
    icon: "ScrollText",
    group: "security",
    keywords: ["audit", "log", "history", "审计", "哈希链", "追溯"],
  },
  {
    id: "mcp",
    label: "MCP 访问",
    icon: "Blocks",
    group: "security",
    keywords: ["mcp", "client", "tools", "客户端", "授权"],
  },
  {
    id: "settings",
    label: "设置",
    icon: "Settings",
    group: "bottom",
    keywords: ["settings", "preferences", "config", "设置", "偏好", "外观"],
  },
];

export const SETTINGS_SECTIONS: readonly SettingsSectionDef[] = [
  {
    id: "appearance",
    label: "外观",
    icon: "Sun",
    keywords: ["theme", "appearance", "dark", "light", "主题", "浅色", "深色", "字号", "密度"],
  },
  {
    id: "general",
    label: "通用",
    icon: "SlidersHorizontal",
    keywords: ["general", "startup", "通用", "启动", "通知"],
  },
  {
    id: "ai",
    label: "AI 与模型",
    icon: "Sparkles",
    keywords: ["model", "ollama", "byok", "openai", "anthropic", "模型", "步数"],
  },
  {
    id: "security",
    label: "安全与策略",
    icon: "ShieldCheck",
    keywords: ["security", "policy", "risk", "策略", "安全", "脱敏", "无人值守"],
  },
  {
    id: "editor",
    label: "编辑器与终端",
    icon: "SquareTerminal",
    keywords: ["editor", "terminal", "font", "编辑器", "终端", "行号"],
  },
  {
    id: "shortcuts",
    label: "快捷键",
    icon: "Keyboard",
    keywords: ["shortcuts", "hotkey", "keyboard", "快捷键", "按键"],
  },
  {
    id: "about",
    label: "关于 OpsKeel",
    icon: "Info",
    keywords: ["about", "version", "update", "license", "关于", "版本", "更新", "许可"],
  },
];

const VALID_PAGES = new Set<string>(NAV_ITEMS.map((item) => item.id));
const VALID_SETTINGS_SECTIONS = new Set<string>(
  SETTINGS_SECTIONS.map((item) => item.id),
);

export function getPageLabel(page: PageId): string {
  return NAV_ITEMS.find((item) => item.id === page)?.label ?? "工作台";
}

export function getSettingsSectionLabel(section: SettingsSectionId): string {
  return SETTINGS_SECTIONS.find((item) => item.id === section)?.label ?? "外观";
}

export interface SafeRouteLocation {
  page: PageId;
  settingsSection?: SettingsSectionId;
}

/**
 * 路由白名单解析：只保留合法页面和设置分区标识，拒绝连接详情、查询原文与凭据进入 URL。
 */
export function parseSafeRouteHash(rawHash: string): SafeRouteLocation | null {
  const cleaned = rawHash.replace(/^#\/?/, "").trim();
  if (!cleaned || cleaned.includes("?") || cleaned.includes("=") || cleaned.includes("@")) {
    return null;
  }

  const segments = cleaned.split("/").filter(Boolean);
  if (segments.length === 0 || segments.length > 2) {
    return null;
  }

  const [pageSegment, subSegment] = segments;
  if (!VALID_PAGES.has(pageSegment)) {
    return null;
  }

  const page = pageSegment as PageId;
  if (page === "settings" && subSegment) {
    if (!VALID_SETTINGS_SECTIONS.has(subSegment)) {
      return null;
    }
    return {
      page,
      settingsSection: subSegment as SettingsSectionId,
    };
  }

  if (subSegment) {
    return null;
  }

  return { page };
}

export function formatSafeRouteHash(
  page: PageId,
  settingsSection?: SettingsSectionId,
): string {
  if (page === "settings" && settingsSection) {
    return `#settings/${settingsSection}`;
  }
  return `#${page}`;
}
