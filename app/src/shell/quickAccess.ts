import type {
  ConnectionKind,
  ConnectionSummary,
  EnvironmentTag,
  PageId,
  SettingsSectionId,
} from "../bridge/types";

export type QuickAccessAction =
  | { type: "navigate-page"; page: PageId }
  | { type: "navigate-settings"; section: SettingsSectionId }
  | { type: "open-new-connection" }
  | { type: "select-connection"; connectionRef: string; kind: ConnectionKind }
  | { type: "toggle-theme" }
  | { type: "toggle-ai-side" }
  | { type: "toggle-rail" }
  | { type: "open-notifications" };

export interface QuickAccessItem {
  id: string;
  title: string;
  subtitle?: string;
  category: "页面" | "连接" | "设置" | "本地操作";
  icon: string;
  shortcut?: string;
  keywords: readonly string[];
  action: QuickAccessAction;
}

export interface BuildQuickAccessOptions {
  resolvedTheme: "light" | "dark";
  aiOpen: boolean;
  railExpanded: boolean;
  isMac: boolean;
  connections?: readonly ConnectionSummary[];
}

function formatEnvTagLocal(env: EnvironmentTag): string {
  switch (env) {
    case "unlabeled":
      return "未标注 · 按生产处理";
    case "dev":
      return "开发";
    case "test":
      return "测试";
    case "staging":
      return "预发";
    case "prod":
      return "生产";
  }
}

function iconForConnectionKind(kind: ConnectionKind): string {
  switch (kind) {
    case "sqlite":
      return "HardDrive";
    case "redis":
      return "Layers3";
    case "ssh":
      return "SquareTerminal";
    case "postgresql":
    case "mysql":
      return "Database";
  }
}

/**
 * 构建快速访问索引：
 * 仅索引已有页面、设置分区、本地安全操作与后端返回的真实连接摘要；
 * 绝不伪造连接，绝不搜索结果正文、凭据或历史命令。
 */
export function buildQuickAccessItems(
  options: BuildQuickAccessOptions,
): QuickAccessItem[] {
  const mod = options.isMac ? "⌘" : "Ctrl";
  const shift = options.isMac ? "⇧" : "Shift+";

  const pages: QuickAccessItem[] = [
    {
      id: "page:workbench",
      title: "工作台",
      category: "页面",
      icon: "LayoutDashboard",
      keywords: ["workbench", "home", "dashboard", "概览", "工作台"],
      action: { type: "navigate-page", page: "workbench" },
    },
    {
      id: "page:connections",
      title: "连接管理",
      category: "页面",
      icon: "Cable",
      keywords: ["connections", "conn", "连接管理", "数据源"],
      action: { type: "navigate-page", page: "connections" },
    },
    {
      id: "page:database",
      title: "数据库",
      subtitle: "SQL 查询 / 表数据 / 表结构 / Redis",
      category: "页面",
      icon: "Database",
      keywords: ["database", "db", "sql", "redis", "数据库", "查询"],
      action: { type: "navigate-page", page: "database" },
    },
    {
      id: "page:server",
      title: "服务器",
      subtitle: "SSH 终端 / SFTP / 日志 / 端口转发",
      category: "页面",
      icon: "SquareTerminal",
      keywords: ["server", "ssh", "sftp", "logs", "服务器", "终端"],
      action: { type: "navigate-page", page: "server" },
    },
    {
      id: "page:ai",
      title: "AI 助手",
      category: "页面",
      icon: "Sparkles",
      keywords: ["ai", "assistant", "agent", "助手", "对话"],
      action: { type: "navigate-page", page: "ai" },
    },
    {
      id: "page:approvals",
      title: "操作审批",
      category: "页面",
      icon: "ShieldCheck",
      keywords: ["approvals", "approve", "操作审批", "待办"],
      action: { type: "navigate-page", page: "approvals" },
    },
    {
      id: "page:audit",
      title: "审计日志",
      category: "页面",
      icon: "ScrollText",
      keywords: ["audit", "logs", "审计日志", "追溯"],
      action: { type: "navigate-page", page: "audit" },
    },
    {
      id: "page:mcp",
      title: "MCP 访问",
      category: "页面",
      icon: "Blocks",
      keywords: ["mcp", "tools", "clients", "授权"],
      action: { type: "navigate-page", page: "mcp" },
    },
    {
      id: "page:settings",
      title: "设置",
      category: "页面",
      icon: "Settings",
      shortcut: `${mod} ,`,
      keywords: ["settings", "preferences", "设置", "偏好"],
      action: { type: "navigate-page", page: "settings" },
    },
  ];

  const connectionItems: QuickAccessItem[] = (options.connections ?? []).map(
    (conn) => {
      const envLabel = formatEnvTagLocal(conn.environment);
      return {
        id: `conn:${conn.ref}`,
        title: conn.name,
        subtitle: [conn.kind.toUpperCase(), envLabel, conn.defaultTarget]
          .filter(Boolean)
          .join(" · "),
        category: "连接",
        icon: iconForConnectionKind(conn.kind),
        keywords: [
          conn.name,
          conn.kind,
          conn.environment,
          envLabel,
          conn.defaultTarget ?? "",
        ].filter(Boolean),
        action: {
          type: "select-connection",
          connectionRef: conn.ref,
          kind: conn.kind,
        },
      };
    },
  );

  const settingsItems: QuickAccessItem[] = [
    {
      id: "settings:appearance",
      title: "设置 · 外观",
      subtitle: "主题模式、密度、侧栏与代码字号",
      category: "设置",
      icon: "Sun",
      keywords: ["appearance", "theme", "dark", "light", "外观", "深色", "浅色"],
      action: { type: "navigate-settings", section: "appearance" },
    },
    {
      id: "settings:security",
      title: "设置 · 安全与策略",
      subtitle: "环境分级、默认只读与脱敏基线",
      category: "设置",
      icon: "ShieldCheck",
      keywords: ["security", "policy", "安全与策略", "风控"],
      action: { type: "navigate-settings", section: "security" },
    },
    {
      id: "settings:shortcuts",
      title: "设置 · 快捷键",
      subtitle: "查看当前已生效的键盘快捷键",
      category: "设置",
      icon: "Keyboard",
      keywords: ["shortcuts", "hotkey", "快捷键"],
      action: { type: "navigate-settings", section: "shortcuts" },
    },
    {
      id: "settings:about",
      title: "设置 · 关于 OpsKeel",
      subtitle: "版本、更新检查与图标许可",
      category: "设置",
      icon: "Info",
      keywords: ["about", "update", "version", "license", "关于", "更新", "版本"],
      action: { type: "navigate-settings", section: "about" },
    },
  ];

  const actions: QuickAccessItem[] = [
    {
      id: "action:new-connection",
      title: "新建连接",
      subtitle: "打开五类连接配置表单",
      category: "本地操作",
      icon: "Plus",
      shortcut: `${mod} N`,
      keywords: ["new", "connection", "create", "新建连接", "postgresql", "mysql", "sqlite", "redis", "ssh"],
      action: { type: "open-new-connection" },
    },
    {
      id: "action:toggle-theme",
      title:
        options.resolvedTheme === "dark"
          ? "切换到浅色主题"
          : "切换到深色主题",
      subtitle: "固定切换浅色/深色并同步到外观设置",
      category: "本地操作",
      icon: "SunMoon",
      shortcut: `${mod} ${shift}L`,
      keywords: ["theme", "dark", "light", "switch", "切换主题", "深色", "浅色", "外观"],
      action: { type: "toggle-theme" },
    },
    {
      id: "action:toggle-ai-side",
      title: options.aiOpen ? "收起 AI 侧栏" : "展开 AI 侧栏",
      subtitle: "不触发网络或模型请求",
      category: "本地操作",
      icon: "Sparkles",
      keywords: ["ai", "sidebar", "side", "侧栏", "助手"],
      action: { type: "toggle-ai-side" },
    },
    {
      id: "action:toggle-rail",
      title: options.railExpanded ? "收起左侧导航栏" : "展开左侧导航栏",
      category: "本地操作",
      icon: "PanelLeft",
      keywords: ["rail", "sidebar", "nav", "导航", "折叠"],
      action: { type: "toggle-rail" },
    },
    {
      id: "action:notifications",
      title: "查看通知与更新状态",
      category: "本地操作",
      icon: "Bell",
      keywords: ["notifications", "update", "通知", "更新"],
      action: { type: "open-notifications" },
    },
  ];

  return [...pages, ...connectionItems, ...actions, ...settingsItems];
}

export function filterQuickAccessItems(
  items: readonly QuickAccessItem[],
  rawQuery: string,
): QuickAccessItem[] {
  const query = rawQuery.trim().toLowerCase();
  if (!query) {
    return [...items];
  }
  const tokens = query.split(/\s+/).filter(Boolean);
  return items.filter((item) => {
    const haystack = [
      item.title,
      item.subtitle ?? "",
      item.category,
      ...item.keywords,
    ]
      .join(" ")
      .toLowerCase();
    return tokens.every((token) => haystack.includes(token));
  });
}

export function moveSelectionIndex(
  current: number,
  delta: number,
  total: number,
): number {
  if (total <= 0) {
    return -1;
  }
  if (current < 0 || current >= total) {
    return delta >= 0 ? 0 : total - 1;
  }
  return (current + delta + total) % total;
}
