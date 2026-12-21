import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  BROWSER_PREVIEW_VERSION_REASON,
  createRuntimeBridge,
} from "../../bridge/runtimeController.ts";
import { resolveKeyboardCommand } from "../keyboard.ts";
import { computeShellLayout } from "../layout.ts";
import {
  formatSafeRouteHash,
  NAV_ITEMS,
  parseSafeRouteHash,
  SETTINGS_SECTIONS,
} from "../navigation.ts";
import {
  DEFAULT_PREFERENCES_V1,
  loadPreferences,
  parsePreferences,
  PREFERENCES_STORAGE_KEY,
  resolveTheme,
  savePreferences,
  toggleThemePreference,
} from "../preferences.ts";
import {
  buildQuickAccessItems,
  filterQuickAccessItems,
  moveSelectionIndex,
} from "../quickAccess.ts";

function createMemoryStorage(initial = {}) {
  const store = new Map(Object.entries(initial));
  return {
    getItem(key) {
      return store.has(key) ? store.get(key) : null;
    },
    setItem(key, value) {
      store.set(key, String(value));
    },
    dump() {
      return Object.fromEntries(store.entries());
    },
  };
}

describe("A1: PreferencesV1 白名单持久化、首次浅色与损坏兜底", () => {
  it("首次启动清除偏好后固定为浅色，即使系统处于深色模式", () => {
    const storage = createMemoryStorage();
    const loaded = loadPreferences(storage);

    assert.equal(loaded.source, "default");
    assert.equal(loaded.warning, null);
    assert.deepEqual(loaded.preferences, DEFAULT_PREFERENCES_V1);
    assert.equal(loaded.preferences.theme, "light");
    // 系统为深色时，首次默认 theme="light" 依然解析为浅色
    assert.equal(resolveTheme(loaded.preferences.theme, true), "light");
  });

  it("切深色并重启可恢复；切跟随系统实时响应系统深浅变化；顶栏快捷切换落固定模式", () => {
    const storage = createMemoryStorage();
    const darkPrefs = { ...DEFAULT_PREFERENCES_V1, theme: "dark" };
    const saved = savePreferences(darkPrefs, storage);
    assert.equal(saved.ok, true);

    const reloaded = loadPreferences(storage);
    assert.equal(reloaded.source, "storage");
    assert.equal(reloaded.preferences.theme, "dark");
    assert.equal(resolveTheme(reloaded.preferences.theme, false), "dark");

    // 跟随系统
    assert.equal(resolveTheme("system", false), "light");
    assert.equal(resolveTheme("system", true), "dark");

    // 顶栏快捷切换按当前实际颜色切到另一种固定模式
    assert.equal(toggleThemePreference("light"), "dark");
    assert.equal(toggleThemePreference("dark"), "light");
  });

  it("白名单校验剥离非白名单敏感字段，不写入任何敏感键", () => {
    const raw = JSON.stringify({
      version: 1,
      theme: "dark",
      density: "compact",
      railExpanded: false,
      showStatus: false,
      codeFontSize: 15,
      apiKey: "sk-should-never-keep",
      password: "secret",
    });
    const parsed = parsePreferences(raw);
    assert.equal(parsed.source, "fallback");
    assert.ok(parsed.warning);
    assert.equal("apiKey" in parsed.preferences, false);
    assert.equal("password" in parsed.preferences, false);
    assert.equal(parsed.preferences.theme, "dark");
    assert.equal(parsed.preferences.density, "compact");
    assert.equal(parsed.preferences.codeFontSize, 15);

    const storage = createMemoryStorage();
    savePreferences(
      { ...parsed.preferences, extraSecret: "nope" },
      storage,
    );
    const savedObj = JSON.parse(storage.getItem(PREFERENCES_STORAGE_KEY));
    assert.deepEqual(Object.keys(savedObj).sort(), [
      "codeFontSize",
      "density",
      "railExpanded",
      "showStatus",
      "theme",
      "version",
    ]);
  });

  it("偏好 JSON 损坏、版本错误、字段非法或存储不可读写时安全降级并给出提示", () => {
    const brokenJson = parsePreferences("{bad-json");
    assert.equal(brokenJson.source, "fallback");
    assert.deepEqual(brokenJson.preferences, DEFAULT_PREFERENCES_V1);
    assert.match(brokenJson.warning ?? "", /损坏/);

    const wrongVersion = parsePreferences(
      JSON.stringify({ version: 2, theme: "dark" }),
    );
    assert.equal(wrongVersion.source, "fallback");
    assert.deepEqual(wrongVersion.preferences, DEFAULT_PREFERENCES_V1);

    const invalidFields = parsePreferences(
      JSON.stringify({
        version: 1,
        theme: "neon",
        density: "huge",
        railExpanded: "yes",
        showStatus: true,
        codeFontSize: 48,
      }),
    );
    assert.equal(invalidFields.source, "fallback");
    assert.equal(invalidFields.preferences.theme, "light");
    assert.equal(invalidFields.preferences.density, "comfortable");
    assert.equal(invalidFields.preferences.railExpanded, true);
    assert.equal(invalidFields.preferences.codeFontSize, 13);
    assert.match(invalidFields.warning ?? "", /无效字段/);

    const throwingStorage = {
      getItem() {
        throw new Error("SecurityError");
      },
      setItem() {
        throw new Error("QuotaExceededError");
      },
    };
    const loadErr = loadPreferences(throwingStorage);
    assert.equal(loadErr.source, "fallback");
    assert.ok(loadErr.warning);

    const saveErr = savePreferences(DEFAULT_PREFERENCES_V1, throwingStorage);
    assert.equal(saveErr.ok, false);
    assert.match(saveErr.warning ?? "", /本次会话/);
  });
});

describe("A2 & A3: 响应式断点（1390/1360/1151/1030/1001/800）与 AI 侧栏状态机", () => {
  it("严格匹配文档各宽度分档的导航宽、资源栏宽与 AI 并排/覆盖切换", () => {
    // 1390 vs 1389 打开 AI 侧栏
    const at1390Ai = computeShellLayout(1390, true, true);
    assert.equal(at1390Ai.aiMode, "docked");
    assert.equal(at1390Ai.railCollapsed, false);
    assert.equal(at1390Ai.railWidth, 220);
    assert.equal(at1390Ai.paneWidth, 186);

    const at1389Ai = computeShellLayout(1389, true, true);
    assert.equal(at1389Ai.aiMode, "docked");
    assert.equal(at1389Ai.railCollapsed, true);
    assert.equal(at1389Ai.railAutoCollapsed, true);
    assert.equal(at1389Ai.railWidth, 62);
    assert.equal(at1389Ai.paneWidth, 186);

    // 1360 vs 1359 关闭 AI 侧栏
    const at1360 = computeShellLayout(1360, true, false);
    assert.equal(at1360.railWidth, 220);
    assert.equal(at1360.paneWidth, 234);

    const at1359 = computeShellLayout(1359, true, false);
    assert.equal(at1359.railWidth, 204);
    assert.equal(at1359.paneWidth, 219);

    // 1151 vs 1150 关闭 AI 侧栏
    const at1151 = computeShellLayout(1151, true, false);
    assert.equal(at1151.railWidth, 204);
    assert.equal(at1151.paneWidth, 219);

    const at1150 = computeShellLayout(1150, true, false);
    assert.equal(at1150.railWidth, 174);
    assert.equal(at1150.paneWidth, 188);

    // 1030 vs 1029 打开 AI 侧栏（并排 <-> 覆盖精确边界）
    const at1030Ai = computeShellLayout(1030, true, true);
    assert.equal(at1030Ai.aiMode, "docked");
    assert.equal(at1030Ai.railCollapsed, true);
    assert.equal(at1030Ai.railWidth, 62);
    assert.equal(at1030Ai.paneWidth, 186);

    const at1029Ai = computeShellLayout(1029, true, true);
    assert.equal(at1029Ai.aiMode, "overlay");
    assert.equal(at1029Ai.railCollapsed, true);
    assert.equal(at1029Ai.railAutoCollapsed, true);
    assert.equal(at1029Ai.railWidth, 62);
    assert.equal(at1029Ai.paneWidth, 188);

    // 1001 vs 1000 关闭 AI 侧栏
    const at1001 = computeShellLayout(1001, true, false);
    assert.equal(at1001.railCollapsed, false);
    assert.equal(at1001.railWidth, 174);
    assert.equal(at1001.paneWidth, 188);

    const at1000 = computeShellLayout(1000, true, false);
    assert.equal(at1000.railCollapsed, true);
    assert.equal(at1000.canToggleRail, false);
    assert.equal(at1000.railWidth, 62);
    assert.equal(at1000.paneWidth, 177);

    // 800 最小窗口宽度打开 AI 侧栏
    const at800Ai = computeShellLayout(800, true, true);
    assert.equal(at800Ai.aiMode, "overlay");
    assert.equal(at800Ai.railCollapsed, true);
    assert.equal(at800Ai.railWidth, 62);
    assert.equal(at800Ai.paneWidth, 177);
  });

  it("自动折叠不破坏用户偏好：关闭 AI 侧栏或放大窗口后自动还原用户设置", () => {
    // 用户偏好展开：1200 开 AI 临时折叠 -> 关 AI 立刻恢复展开
    const opened = computeShellLayout(1200, true, true);
    assert.equal(opened.railCollapsed, true);
    assert.equal(opened.railAutoCollapsed, true);

    const closed = computeShellLayout(1200, true, false);
    assert.equal(closed.railCollapsed, false);
    assert.equal(closed.railAutoCollapsed, false);
    assert.equal(closed.railWidth, 204);

    // 用户偏好收起：宽屏关闭 AI 仍保持收起
    const userCollapsed = computeShellLayout(1440, false, false);
    assert.equal(userCollapsed.railCollapsed, true);
    assert.equal(userCollapsed.railAutoCollapsed, false);
    assert.equal(userCollapsed.railWidth, 62);
  });
});

describe("导航顺序、安全路由与快速访问（A2 / A4）", () => {
  it("严格保留 9 个一级入口与 7 个设置分区，路由哈希拒绝敏感参数", () => {
    assert.deepEqual(
      NAV_ITEMS.map((item) => item.label),
      [
        "工作台",
        "连接管理",
        "数据库",
        "服务器",
        "AI 助手",
        "操作审批",
        "审计日志",
        "MCP 访问",
        "设置",
      ],
    );

    assert.deepEqual(
      SETTINGS_SECTIONS.map((item) => item.label),
      [
        "外观",
        "通用",
        "AI 与模型",
        "安全与策略",
        "编辑器与终端",
        "快捷键",
        "关于 OpsKeel",
      ],
    );

    assert.deepEqual(parseSafeRouteHash("#database"), { page: "database" });
    assert.deepEqual(parseSafeRouteHash("#settings/about"), {
      page: "settings",
      settingsSection: "about",
    });
    assert.equal(formatSafeRouteHash("settings", "appearance"), "#settings/appearance");

    // 敏感或非法路由一律拒绝
    assert.equal(parseSafeRouteHash("#connections?password=123"), null);
    assert.equal(parseSafeRouteHash("#database/prod-orders"), null);
    assert.equal(parseSafeRouteHash("#postgres://user:pass@127.0.0.1"), null);
    assert.equal(parseSafeRouteHash("#settings/secret"), null);
  });

  it("快速访问只索引本地页面与操作、无伪造连接，支持关键词筛选、无匹配空态与循环选中", () => {
    const items = buildQuickAccessItems({
      resolvedTheme: "light",
      aiOpen: false,
      railExpanded: true,
      isMac: true,
    });

    assert.ok(items.some((item) => item.id === "page:connections"));
    assert.ok(items.some((item) => item.id === "action:toggle-theme"));
    assert.equal(
      items.some((item) => item.title.includes("Orders · 主库")),
      false,
      "离线外壳不得注入任何伪造连接",
    );

    const connHits = filterQuickAccessItems(items, "连接管理");
    assert.equal(connHits[0]?.id, "page:connections");

    const enHits = filterQuickAccessItems(items, "redis");
    assert.equal(enHits[0]?.id, "page:database");

    const noHits = filterQuickAccessItems(items, "不存在的随机查询词xyz999");
    assert.equal(noHits.length, 0);

    assert.equal(moveSelectionIndex(0, -1, 5), 4);
    assert.equal(moveSelectionIndex(4, 1, 5), 0);
    assert.equal(moveSelectionIndex(0, 1, 0), -1);
  });
});

describe("键盘快捷键护栏与运行时版本读取（A4）", () => {
  const baseEvent = {
    key: "k",
    metaKey: true,
    ctrlKey: false,
    shiftKey: false,
    altKey: false,
    repeat: false,
    isComposing: false,
    keyCode: 75,
  };
  const baseCtx = {
    overlayKind: null,
    aiSideActive: false,
    isTerminalFocused: false,
    isSqlEditorFocused: false,
    canExecuteSql: false,
  };

  it("正确解析快捷键并拦截输入法组合、连发、终端捕获、浮层阻塞与无条件 SQL 执行", () => {
    assert.deepEqual(resolveKeyboardCommand(baseEvent, baseCtx), {
      type: "open-quick-access",
    });

    // 输入法组合与连发均忽略
    assert.equal(
      resolveKeyboardCommand({ ...baseEvent, isComposing: true }, baseCtx),
      null,
    );
    assert.equal(
      resolveKeyboardCommand({ ...baseEvent, keyCode: 229 }, baseCtx),
      null,
    );
    assert.equal(
      resolveKeyboardCommand({ ...baseEvent, repeat: true }, baseCtx),
      null,
    );

    // Esc 逐层退出：先浮层，再 AI 侧栏
    assert.deepEqual(
      resolveKeyboardCommand(
        { ...baseEvent, key: "Escape", metaKey: false },
        { ...baseCtx, overlayKind: "quick-access", aiSideActive: true },
      ),
      { type: "close-overlay" },
    );
    assert.deepEqual(
      resolveKeyboardCommand(
        { ...baseEvent, key: "Escape", metaKey: false },
        { ...baseCtx, overlayKind: null, aiSideActive: true },
      ),
      { type: "close-ai-side" },
    );

    // 终端捕获期间禁止工作区快捷键
    assert.equal(
      resolveKeyboardCommand(
        { ...baseEvent, key: "n" },
        { ...baseCtx, isTerminalFocused: true },
      ),
      null,
    );

    // Cmd/Ctrl+Enter 在未接入 SQL 能力时绝不触发执行
    assert.equal(
      resolveKeyboardCommand(
        { ...baseEvent, key: "Enter" },
        { ...baseCtx, isSqlEditorFocused: true, canExecuteSql: false },
      ),
      null,
    );
    assert.deepEqual(
      resolveKeyboardCommand(
        { ...baseEvent, key: "Enter" },
        { ...baseCtx, isSqlEditorFocused: true, canExecuteSql: true },
      ),
      { type: "run-sql" },
    );

    // Cmd/Ctrl+Shift+L 切主题、Cmd/Ctrl+, 进设置
    assert.deepEqual(
      resolveKeyboardCommand(
        { ...baseEvent, key: "L", shiftKey: true },
        baseCtx,
      ),
      { type: "toggle-theme" },
    );
    assert.deepEqual(
      resolveKeyboardCommand({ ...baseEvent, key: "," }, baseCtx),
      { type: "open-settings" },
    );
  });

  it("浏览器预览明确返回 unavailable，桌面端展示真实版本，读取失败报错且不硬编码版本", async () => {
    const browserBridge = createRuntimeBridge({
      isDesktopRuntime: () => false,
      getVersion: async () => "9.9.9",
    });
    assert.equal(browserBridge.detectRuntime(), "browser");
    const browserVer = await browserBridge.readVersion();
    assert.equal(browserVer.status, "unavailable");
    assert.equal(browserVer.reason, BROWSER_PREVIEW_VERSION_REASON);

    const desktopOkBridge = createRuntimeBridge({
      isDesktopRuntime: () => true,
      getVersion: async () => "0.1.0",
    });
    assert.equal(desktopOkBridge.detectRuntime(), "desktop");
    assert.deepEqual(await desktopOkBridge.readVersion(), {
      status: "ready",
      data: "0.1.0",
    });

    const desktopErrBridge = createRuntimeBridge({
      isDesktopRuntime: () => true,
      getVersion: async () => {
        throw new Error("IPC channel unavailable");
      },
    });
    const errRes = await desktopErrBridge.readVersion();
    assert.equal(errRes.status, "error");
    assert.equal(errRes.code, "VERSION_READ_FAILED");
    assert.match(errRes.message, /版本读取失败/);
    assert.doesNotMatch(errRes.message, /0\.1\.0/);
  });
});
