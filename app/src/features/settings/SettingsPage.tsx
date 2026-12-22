import { useState } from "react";
import {
  desktopClient,
  SECURITY_BASELINE_RULES,
  type ActiveWorkload,
  type ModelProviderView,
  type PageId,
  type ProviderProtocol,
  type Resource,
  type RuntimeKind,
  type SettingsSectionId,
} from "../../bridge";
import {
  ALLOWED_CODE_FONT_SIZES,
  FocusTrapDialog,
  Icon,
  ICON_LICENSE_TEXT,
  OpsKeelLogo,
  PREFERENCES_STORAGE_KEY,
  SETTINGS_SECTIONS,
  type CodeFontSize,
  type PreferencesV1,
  type ResolvedTheme,
  type ThemePreference,
} from "../../shell";
import { UpdateCheckControl, type UpdaterControllerApi } from "../../updater";

export interface SettingsPageProps {
  section: SettingsSectionId;
  preferences: PreferencesV1;
  resolvedTheme: ResolvedTheme;
  systemPrefersDark: boolean;
  preferencesWarning: string | null;
  runtime: RuntimeKind;
  versionResource: Resource<string>;
  updater: UpdaterControllerApi;
  isMac: boolean;
  providers: ModelProviderView[];
  activeWorkload: ActiveWorkload | null;
  restartBlockingReasons: string[];
  onRefreshProviders: () => void;
  onSelectSection: (section: SettingsSectionId) => void;
  onUpdatePreferences: (patch: Partial<PreferencesV1>) => void;
  onResetPreferences: () => void;
  onDismissPreferencesWarning: () => void;
  onNavigatePage: (page: PageId) => void;
  onOpenModelConfig: (editing?: ModelProviderView | null) => void;
  onOpenIconLicense: () => void;
}

function ThemeMiniPreview({ dark }: { dark: boolean }) {
  return (
    <div className="ok-theme-mini__half">
      <svg viewBox="0 0 180 106" preserveAspectRatio="none" aria-hidden="true">
        <rect width="180" height="106" fill={dark ? "#141923" : "#ffffff"} />
        <path d="M0 0H46V106H0Z" fill={dark ? "#10151e" : "#f5f7fb"} />
        <path d="M46 16H180" stroke={dark ? "#2b3343" : "#e3e8f0"} />
        <rect
          x="6"
          y="23"
          width="34"
          height="9"
          rx="3"
          fill={dark ? "#436ff2" : "#315fec"}
        />
        <path
          d="M9 42H36M9 54H29M9 66H32M9 78H35"
          stroke={dark ? "#344159" : "#c4cfe1"}
          strokeWidth="3.5"
          strokeLinecap="round"
        />
        <rect
          x="57"
          y="27"
          rx="2"
          width="39"
          height="6"
          fill={dark ? "#ccd8f7" : "#495a7b"}
        />
        <rect
          x="140"
          y="26"
          rx="3"
          width="29"
          height="9"
          fill={dark ? "#436ff2" : "#315fec"}
        />
        <g fill={dark ? "#1e2738" : "#eaf0f9"}>
          <rect x="57" y="44" width="51" height="22" rx="4" />
          <rect x="115" y="44" width="54" height="22" rx="4" />
          <rect x="57" y="73" width="112" height="23" rx="4" />
        </g>
      </svg>
    </div>
  );
}

export function SettingsPage({
  section,
  preferences,
  resolvedTheme,
  systemPrefersDark,
  preferencesWarning,
  runtime,
  versionResource,
  updater,
  isMac,
  providers,
  activeWorkload,
  restartBlockingReasons,
  onRefreshProviders,
  onSelectSection,
  onUpdatePreferences,
  onResetPreferences,
  onDismissPreferencesWarning,
  onNavigatePage,
  onOpenModelConfig,
  onOpenIconLicense,
}: SettingsPageProps) {
  const [providerBusyId, setProviderBusyId] = useState<string | null>(null);
  const [providerMsg, setProviderMsg] = useState<string | null>(null);
  const mod = isMac ? "⌘" : "Ctrl";
  const shift = isMac ? "⇧" : "Shift+";

  const versionText =
    versionResource.status === "ready"
      ? `桌面端 v${versionResource.data}`
      : versionResource.status === "error"
        ? versionResource.message
        : versionResource.status === "unavailable"
          ? "浏览器预览模式（未连接桌面运行时）"
          : "正在读取桌面端版本……";

  return (
    <div className="ok-split">
      <aside className="ok-pane" aria-label="设置分区导航">
        <div className="ok-pane__head">
          <h3>设置</h3>
        </div>
        <nav className="ok-pane-nav" aria-label="设置 7 个分区">
          {SETTINGS_SECTIONS.map((item) => {
            const active = section === item.id;
            return (
              <button
                key={item.id}
                type="button"
                className={active ? "ok-pane-item ok-pane-item--active" : "ok-pane-item"}
                aria-current={active ? "page" : undefined}
                onClick={() => onSelectSection(item.id)}
              >
                <Icon name={item.icon} size={16} />
                <span className="ok-clip">{item.label}</span>
              </button>
            );
          })}
        </nav>
      </aside>

      <div className="ok-page-scroll">
        <div className="ok-settings">
          {section === "appearance" && (
            <div className="ok-stack">
              <div className="ok-between ok-wrap-gap">
                <div>
                  <h1>外观</h1>
                  <p className="ok-muted">
                    本地白名单外观偏好即时生效；首次启动固定使用浅色主题。
                  </p>
                </div>
                <button
                  type="button"
                  className="ok-btn ok-btn--secondary ok-btn--sm"
                  onClick={onResetPreferences}
                >
                  <Icon name="RotateCcw" size={14} />
                  <span>恢复默认外观</span>
                </button>
              </div>

              {preferencesWarning && (
                <div className="ok-note ok-note--amber" role="alert">
                  <Icon name="TriangleAlert" size={16} />
                  <div className="ok-between ok-full-width ok-wrap-gap">
                    <span>{preferencesWarning}</span>
                    <button
                      type="button"
                      className="ok-btn ok-btn--secondary ok-btn--sm"
                      onClick={onDismissPreferencesWarning}
                    >
                      忽略提示
                    </button>
                  </div>
                </div>
              )}

              <section>
                <h2 className="ok-settings__heading">主题模式</h2>
                <div
                  className="ok-theme-grid"
                  role="radiogroup"
                  aria-label="选择主题模式"
                >
                  {(
                    [
                      {
                        id: "light" as ThemePreference,
                        label: "浅色",
                        desc: "首次启动默认",
                      },
                      {
                        id: "dark" as ThemePreference,
                        label: "深色",
                        desc: "低眩光深蓝灰",
                      },
                      {
                        id: "system" as ThemePreference,
                        label: "跟随系统",
                        desc: `当前系统为${systemPrefersDark ? "深色" : "浅色"}`,
                      },
                    ] as const
                  ).map((item) => {
                    const checked = preferences.theme === item.id;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        role="radio"
                        aria-checked={checked}
                        className={
                          checked
                            ? "ok-theme-card ok-theme-card--on"
                            : "ok-theme-card"
                        }
                        onClick={() => onUpdatePreferences({ theme: item.id })}
                      >
                        <div
                          className={
                            item.id === "system"
                              ? "ok-theme-mini ok-theme-mini--split"
                              : "ok-theme-mini"
                          }
                        >
                          {item.id === "system" ? (
                            <>
                              <ThemeMiniPreview dark={false} />
                              <ThemeMiniPreview dark={true} />
                            </>
                          ) : (
                            <ThemeMiniPreview dark={item.id === "dark"} />
                          )}
                        </div>
                        <div className="ok-theme-card__foot">
                          <div>
                            <strong>{item.label}</strong>
                            <small className="ok-muted">{item.desc}</small>
                          </div>
                          <Icon
                            name={checked ? "CircleCheck" : "Circle"}
                            size={16}
                            className={checked ? "ok-accent-text" : "ok-muted"}
                          />
                        </div>
                      </button>
                    );
                  })}
                </div>
                <p className="ok-muted ok-small ok-mt-8">
                  当前实际渲染主题：{resolvedTheme === "dark" ? "深色" : "浅色"}
                  。顶栏快捷切换将按当前实际颜色切到另一种固定模式并同步此项。
                </p>
              </section>

              <section>
                <h2 className="ok-settings__heading">工作区布局</h2>
                <div className="ok-card ok-card--flush">
                  <div className="ok-setrow">
                    <div>
                      <strong>界面密度</strong>
                      <small className="ok-muted">
                        调整表格、列表项与工具栏行高。
                      </small>
                    </div>
                    <div className="ok-seg" role="group" aria-label="选择界面密度">
                      <button
                        type="button"
                        className={
                          preferences.density === "comfortable"
                            ? "ok-seg__btn ok-seg__btn--on"
                            : "ok-seg__btn"
                        }
                        aria-pressed={preferences.density === "comfortable"}
                        onClick={() =>
                          onUpdatePreferences({ density: "comfortable" })
                        }
                      >
                        舒适
                      </button>
                      <button
                        type="button"
                        className={
                          preferences.density === "compact"
                            ? "ok-seg__btn ok-seg__btn--on"
                            : "ok-seg__btn"
                        }
                        aria-pressed={preferences.density === "compact"}
                        onClick={() =>
                          onUpdatePreferences({ density: "compact" })
                        }
                      >
                        紧凑
                      </button>
                    </div>
                  </div>

                  <div className="ok-setrow">
                    <div>
                      <strong>展开侧边栏</strong>
                      <small className="ok-muted">
                        宽屏下显示菜单文字；窄窗口或并排 AI 侧栏下自动临时收起，不修改此偏好。
                      </small>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-label="展开侧边栏"
                      aria-checked={preferences.railExpanded}
                      className={
                        preferences.railExpanded
                          ? "ok-switch ok-switch--on"
                          : "ok-switch"
                      }
                      onClick={() =>
                        onUpdatePreferences({
                          railExpanded: !preferences.railExpanded,
                        })
                      }
                    >
                      <span className="ok-switch__thumb" />
                    </button>
                  </div>

                  <div className="ok-setrow">
                    <div>
                      <strong>显示底部状态栏</strong>
                      <small className="ok-muted">
                        在窗口底部显示运行时与版本信息；隐藏后关键更新与安全告警仍在顶部可见。
                      </small>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-label="显示底部状态栏"
                      aria-checked={preferences.showStatus}
                      className={
                        preferences.showStatus
                          ? "ok-switch ok-switch--on"
                          : "ok-switch"
                      }
                      onClick={() =>
                        onUpdatePreferences({
                          showStatus: !preferences.showStatus,
                        })
                      }
                    >
                      <span className="ok-switch__thumb" />
                    </button>
                  </div>
                </div>
              </section>

              <section>
                <h2 className="ok-settings__heading">字体</h2>
                <div className="ok-card ok-card--flush">
                  <div className="ok-setrow">
                    <div>
                      <strong>代码字号</strong>
                      <small className="ok-muted">
                        SQL 编辑区、终端与日志视图共用等宽字号。
                      </small>
                    </div>
                    <select
                      className="ok-select"
                      aria-label="选择代码字号"
                      value={preferences.codeFontSize}
                      onChange={(event) =>
                        onUpdatePreferences({
                          codeFontSize: Number(event.target.value) as CodeFontSize,
                        })
                      }
                    >
                      {ALLOWED_CODE_FONT_SIZES.map((size) => (
                        <option key={size} value={size}>
                          {size} px
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
              </section>

              <p className="ok-muted ok-small">
                持久化策略：仅写入白名单外观键 <code>{PREFERENCES_STORAGE_KEY}</code>，不保存任何连接信息、命令原文或凭据。
              </p>
            </div>
          )}

          {section === "general" && (
            <div className="ok-stack">
              <div>
                <h1>通用</h1>
                <p className="ok-muted">
                  工作区启动与通知选项。应用更新检查已接入并位于「关于 OpsKeel」。
                </p>
              </div>

              <section>
                <h2 className="ok-settings__heading">启动与工作区（待接入）</h2>
                <div className="ok-card ok-card--flush">
                  <div className="ok-setrow">
                    <div>
                      <strong>启动时默认打开</strong>
                      <small className="ok-muted">
                        首批外壳固定从工作台进入；跨重启恢复留待后续版本（恢复绝不自动重连或重放）。
                      </small>
                    </div>
                    <span className="ok-tag ok-tag--muted">工作台 · 尚未接入配置</span>
                  </div>
                  <div className="ok-setrow">
                    <div>
                      <strong>桌面端应用更新</strong>
                      <small className="ok-muted">
                        启动时静默检查更新源，发现新版本仅提示说明，需人工确认后下载并校验签名。
                      </small>
                    </div>
                    <button
                      type="button"
                      className="ok-btn ok-btn--secondary ok-btn--sm"
                      onClick={() => onSelectSection("about")}
                    >
                      前往关于与更新
                    </button>
                  </div>
                </div>
              </section>

              <section>
                <h2 className="ok-settings__heading">通知（待接入）</h2>
                <div className="ok-card ok-card--flush">
                  <div className="ok-setrow">
                    <div>
                      <strong>审批待办提醒</strong>
                      <small className="ok-muted">
                        新审批到达仅更新待办状态，绝不抢占当前输入焦点。
                      </small>
                    </div>
                    <span className="ok-tag ok-tag--muted">等待审批队列接入</span>
                  </div>
                </div>
              </section>
            </div>
          )}

          {section === "ai" && (
            <div className="ok-stack">
              <div className="ok-between ok-wrap-gap">
                <div>
                  <h1>AI 与模型（BYOK / 本地 Ollama）</h1>
                  <p className="ok-muted">
                    API Key 仅写入系统钥匙串，配置列表与磁盘均不回显明文；模型只拿到脱敏后的连接引用。
                  </p>
                </div>
                <button
                  type="button"
                  className="ok-btn ok-btn--primary ok-btn--sm"
                  onClick={() => onOpenModelConfig(null)}
                >
                  <Icon name="Plus" size={14} />
                  <span>新增模型提供方</span>
                </button>
              </div>

              {providerMsg && (
                <div className="ok-note ok-note--blue" role="status">
                  <Icon name="Info" size={15} />
                  <span>{providerMsg}</span>
                </div>
              )}

              <section>
                <h2 className="ok-settings__heading">
                  已配置模型提供方 ({providers.length})
                </h2>
                <div className="ok-card ok-card--flush">
                  {providers.length === 0 ? (
                    <div className="ok-pad ok-muted ok-small">
                      尚未配置模型提供方。点击「新增模型提供方」可配置 OpenAI 兼容接口、Anthropic 或本机 Ollama。
                    </div>
                  ) : (
                    providers.map((p) => (
                      <div key={p.id} className="ok-setrow">
                        <div className="ok-min-w-0">
                          <div className="ok-row ok-wrap-gap">
                            <strong>{p.name}</strong>
                            <span className="ok-tag ok-tag--muted">
                              {p.protocol}
                            </span>
                            {p.isActive && (
                              <span className="ok-tag ok-tag--green">
                                默认提供方
                              </span>
                            )}
                            <span
                              className={
                                p.hasApiKey
                                  ? "ok-tag ok-tag--blue"
                                  : "ok-tag ok-tag--muted"
                              }
                            >
                              {p.hasApiKey
                                ? `API Key 已存钥匙串 (${p.apiKeyHint ?? "已脱敏"})`
                                : p.protocol === "ollama"
                                  ? "本机免 Key"
                                  : "未配置 Key"}
                            </span>
                          </div>
                          <small className="ok-muted ok-mono">
                            {p.model} · {p.baseUrl} · 超时 {p.requestTimeoutMs}ms
                          </small>
                        </div>
                        <div className="ok-tools">
                          {!p.isActive && runtime === "desktop" && (
                            <button
                              type="button"
                              className="ok-btn ok-btn--secondary ok-btn--sm"
                              disabled={providerBusyId === p.id}
                              onClick={async () => {
                                setProviderBusyId(p.id);
                                const res =
                                  await desktopClient.setActiveModelProvider(
                                    p.id,
                                  );
                                setProviderBusyId(null);
                                if (res.ok) {
                                  setProviderMsg(`已将「${p.name}」设为默认提供方。`);
                                  onRefreshProviders();
                                } else {
                                  setProviderMsg(
                                    res.unavailable
                                      ? res.reason
                                      : res.error.message,
                                  );
                                }
                              }}
                            >
                              设为默认
                            </button>
                          )}
                          <button
                            type="button"
                            className="ok-btn ok-btn--secondary ok-btn--sm"
                            onClick={() => onOpenModelConfig(p)}
                          >
                            编辑
                          </button>
                          {runtime === "desktop" && (
                            <button
                              type="button"
                              className="ok-btn ok-btn--danger ok-btn--sm"
                              disabled={providerBusyId === p.id}
                              onClick={async () => {
                                setProviderBusyId(p.id);
                                const res =
                                  await desktopClient.deleteModelProvider(p.id);
                                setProviderBusyId(null);
                                if (res.ok) {
                                  setProviderMsg(`已删除模型提供方「${p.name}」并清理钥匙串凭据。`);
                                  onRefreshProviders();
                                }
                              }}
                            >
                              删除
                            </button>
                          )}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </section>

              <section>
                <h2 className="ok-settings__heading">Agent 执行预算与安全红线</h2>
                <div className="ok-card ok-card--flush">
                  <div className="ok-setrow">
                    <div>
                      <strong>最大步数、超时与最大重试上限</strong>
                      <small className="ok-muted">
                        由 Rust 端 AgentLoop 统一强制执行（禁止无界递归或重试），随时可人工一键停止接管。
                      </small>
                    </div>
                    <span className="ok-tag ok-tag--green">后端强制生效</span>
                  </div>
                  <div className="ok-setrow">
                    <div>
                      <strong>PTY 零直写边界</strong>
                      <small className="ok-muted">
                        内置 Agent 永远无法直接向交互终端 PTY 写入任何字节或回车；建议命令仅可经离散 ssh.exec 审批或无换行草稿粘贴。
                      </small>
                    </div>
                    <span className="ok-tag ok-tag--green">硬隔离已启用</span>
                  </div>
                </div>
              </section>

              <div className="ok-note ok-note--green">
                <Icon name="ShieldCheck" size={16} />
                <span>
                  所有发往模型的内容均先经脱敏与体量裁剪层，模型只能看到连接引用。
                </span>
              </div>
            </div>
          )}

          {section === "security" && (
            <div className="ok-stack">
              <div>
                <h1>安全与策略</h1>
                <p className="ok-muted">
                  所有入口（GUI / 内置 Agent / MCP / CLI）共用同一 Rust 策略引擎与审计日志，前端只做展示与确认。
                </p>
              </div>

              <section>
                <h2 className="ok-settings__heading">已锁定的安全默认基线</h2>
                <div className="ok-card ok-card--flush">
                  {SECURITY_BASELINE_RULES.map((rule) => (
                    <div key={rule.title} className="ok-setrow">
                      <div>
                        <strong>{rule.title}</strong>
                        <small className="ok-muted">{rule.description}</small>
                      </div>
                      <span className={`ok-tag ok-tag--${rule.tone}`}>
                        {rule.badge}
                      </span>
                    </div>
                  ))}
                </div>
              </section>

              <section>
                <h2 className="ok-settings__heading">审批与审计</h2>
                <div className="ok-card ok-card--flush">
                  <div className="ok-setrow">
                    <div>
                      <strong>审批有效期</strong>
                      <small className="ok-muted">
                        由 Rust 端强制控制，默认 5 分钟，过期自动拒绝。
                      </small>
                    </div>
                    <span className="ok-tag ok-tag--muted">默认 5 分钟</span>
                  </div>
                  <div className="ok-setrow">
                    <div>
                      <strong>本地审计日志</strong>
                      <small className="ok-muted">
                        审计写入失败时隐藏结果并阻断提示，绝不静默放行。
                      </small>
                    </div>
                    <button
                      type="button"
                      className="ok-btn ok-btn--secondary ok-btn--sm"
                      onClick={() => onNavigatePage("audit")}
                    >
                      查看审计日志
                    </button>
                  </div>
                </div>
              </section>
            </div>
          )}

          {section === "editor" && (
            <div className="ok-stack">
              <div>
                <h1>编辑器与终端</h1>
                <p className="ok-muted">
                  代码字号已同步本地外观偏好，其余编辑器与终端参数将在工作区后端接入后开放保存。
                </p>
              </div>

              <section>
                <h2 className="ok-settings__heading">SQL 编辑器</h2>
                <div className="ok-card ok-card--flush">
                  <div className="ok-setrow">
                    <div>
                      <strong>代码字号（实时生效）</strong>
                      <small className="ok-muted">
                        与「外观 → 代码字号」保持同步，立即作用于 SQL 草稿与终端视图。
                      </small>
                    </div>
                    <select
                      className="ok-select"
                      aria-label="编辑器代码字号"
                      value={preferences.codeFontSize}
                      onChange={(event) =>
                        onUpdatePreferences({
                          codeFontSize: Number(event.target.value) as CodeFontSize,
                        })
                      }
                    >
                      {ALLOWED_CODE_FONT_SIZES.map((size) => (
                        <option key={size} value={size}>
                          {size} px
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="ok-setrow">
                    <div>
                      <strong>默认结果行数上限</strong>
                      <small className="ok-muted">
                        无 LIMIT 的只读查询将由后端自动施加上限。
                      </small>
                    </div>
                    <span className="ok-tag ok-tag--green">已生效 · 后端自动限行</span>
                  </div>
                  <div className="ok-setrow">
                    <div>
                      <strong>运行查询快捷键</strong>
                      <small className="ok-muted">
                        仅在 SQL 编辑区有焦点且连接具备执行权限时触发一次。
                      </small>
                    </div>
                    <kbd className="ok-kbd">{mod} Enter</kbd>
                  </div>
                </div>
              </section>

              <section>
                <h2 className="ok-settings__heading">SSH 终端</h2>
                <div className="ok-card ok-card--flush">
                  <div className="ok-setrow">
                    <div>
                      <strong>多行粘贴确认与录像审计</strong>
                      <small className="ok-muted">
                        交互终端准入确认、无换行草稿粘贴与 asciicast v2 录像审计（遵循 ADR-002）已全面启用。
                      </small>
                    </div>
                    <span className="ok-tag ok-tag--green">已生效 · ADR-002</span>
                  </div>
                </div>
              </section>
            </div>
          )}

          {section === "shortcuts" && (
            <div className="ok-stack">
              <div>
                <h1>快捷键</h1>
                <p className="ok-muted">
                  以下列出当前外壳实际已注册的键盘快捷键及防误触护栏。
                </p>
              </div>

              <div className="ok-card ok-card--flush">
                {(
                  [
                    ["打开快速访问", `${mod} K`, "已生效"],
                    ["打开新建连接表单", `${mod} N`, "已生效"],
                    ["打开设置", `${mod} ,`, "已生效"],
                    ["切换浅色 / 深色主题", `${mod} ${shift}L`, "已生效"],
                    ["逐层关闭浮层 / 收起 AI 侧栏", "Esc", "已生效"],
                    [
                      "执行 SQL 查询（须 SQL 编辑区聚焦且已选连接）",
                      `${mod} Enter`,
                      "已生效",
                    ],
                  ] as const
                ).map(([label, keys, stateLabel]) => (
                  <div key={label} className="ok-setrow">
                    <div>
                      <strong>{label}</strong>
                      <small className="ok-muted">{stateLabel}</small>
                    </div>
                    <kbd className="ok-kbd ok-kbd--lg">{keys}</kbd>
                  </div>
                ))}
              </div>

              <div className="ok-note ok-note--blue">
                <Icon name="ShieldCheck" size={16} />
                <div>
                  输入法组合、按键连发、终端捕获与模态弹窗期间不会触发工作区执行；审批操作明确不绑定默认回车批准。
                </div>
              </div>
            </div>
          )}

          {section === "about" && (
            <div className="ok-stack">
              <div>
                <h1>关于 OpsKeel</h1>
                <p className="ok-muted">
                  AI 原生的开发运维工作台 · 一份能力，四个入口，策略与审计统一把关。
                </p>
              </div>

              <section className="ok-card ok-about-hero">
                <OpsKeelLogo size={56} />
                <h2>OpsKeel（维卫）</h2>
                <p
                  className={
                    versionResource.status === "error"
                      ? "ok-error-text"
                      : "ok-muted"
                  }
                >
                  {versionText}
                </p>
                <div className="ok-tools">
                  <span className="ok-tag ok-tag--blue">Apache-2.0 开源协议</span>
                  <span className="ok-tag ok-tag--muted">
                    {runtime === "desktop" ? "Tauri 2 桌面运行时" : "浏览器预览态"}
                  </span>
                </div>
              </section>

              <section>
                <h2 className="ok-settings__heading">应用更新与活跃任务防误重启</h2>
                <div className="ok-card ok-stack">
                  <UpdateCheckControl updater={updater} />
                  {activeWorkload && (
                    <div className="ok-inset ok-small">
                      <div className="ok-between ok-wrap-gap">
                        <strong>更新重启保护（useUpdater.canRestart）</strong>
                        <span
                          className={
                            restartBlockingReasons.length > 0
                              ? "ok-tag ok-tag--amber"
                              : "ok-tag ok-tag--green"
                          }
                        >
                          {restartBlockingReasons.length > 0
                            ? "活跃工作进行中 · 禁止静默重启"
                            : "无活跃阻断项 · 允许重启"}
                        </span>
                      </div>
                      <p className="ok-muted ok-mt-4">
                        活跃 SQL 事务：{activeWorkload.activeDbTransactionCount} · PTY 会话：
                        {activeWorkload.activePtySessionCount} · 端口转发：
                        {activeWorkload.activeTunnelCount} · 实时日志流：
                        {activeWorkload.activeStreamCount} · 运行中 Agent：
                        {activeWorkload.activeAgentRunCount}
                      </p>
                      {restartBlockingReasons.length > 0 && (
                        <p className="ok-amber-text ok-mt-4">
                          当前暂缓重启原因：{restartBlockingReasons.join("、")}
                        </p>
                      )}
                    </div>
                  )}
                </div>
              </section>

              <section>
                <h2 className="ok-settings__heading">开源许可与归属</h2>
                <div className="ok-card ok-card--flush">
                  <div className="ok-setrow">
                    <div>
                      <strong>项目协议</strong>
                      <small className="ok-muted">
                        Apache License 2.0（详见仓库 LICENSE 与 NOTICE）
                      </small>
                    </div>
                    <span className="ok-tag ok-tag--muted">Apache-2.0</span>
                  </div>
                  <div className="ok-setrow">
                    <div>
                      <strong>内嵌图标许可</strong>
                      <small className="ok-muted">
                        Lucide Icons（ISC）及源自 Feather 的图标（MIT）
                      </small>
                    </div>
                    <button
                      type="button"
                      className="ok-btn ok-btn--secondary ok-btn--sm"
                      onClick={onOpenIconLicense}
                    >
                      查看图标许可
                    </button>
                  </div>
                </div>
              </section>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export interface ModelConfigModalProps {
  runtime: RuntimeKind;
  editing?: ModelProviderView | null;
  onSaved: () => void;
  onClose: () => void;
}

export function ModelConfigModal({
  runtime,
  editing = null,
  onSaved,
  onClose,
}: ModelConfigModalProps) {
  const [name, setName] = useState(editing?.name ?? "");
  const [protocol, setProtocol] = useState<ProviderProtocol>(
    editing?.protocol ?? "ollama",
  );
  const [baseUrl, setBaseUrl] = useState(
    editing?.baseUrl ?? "http://127.0.0.1:11434",
  );
  const [modelName, setModelName] = useState(editing?.model ?? "");
  const [apiKeyInput, setApiKeyInput] = useState("");
  const [clearApiKey, setClearApiKey] = useState(false);
  const [timeoutMs, setTimeoutMs] = useState(
    String(editing?.requestTimeoutMs ?? 60_000),
  );
  const [setActive, setSetActive] = useState(editing ? editing.isActive : true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const isDesktop = runtime === "desktop";

  function handleProtocolChange(nextProto: ProviderProtocol) {
    setProtocol(nextProto);
    if (!editing) {
      if (nextProto === "ollama") {
        setBaseUrl("http://127.0.0.1:11434");
      } else if (nextProto === "openai_compatible") {
        setBaseUrl("https://api.openai.com");
      } else {
        setBaseUrl("https://api.anthropic.com");
      }
    }
  }

  async function handleSave() {
    if (!isDesktop || saving) {
      return;
    }
    if (!name.trim() || !modelName.trim()) {
      setError("请填写配置名称与模型名称。");
      return;
    }
    setSaving(true);
    setError(null);
    const res = await desktopClient.saveModelProvider({
      id: editing?.id ?? null,
      name: name.trim(),
      protocol,
      baseUrl: baseUrl.trim() || "http://127.0.0.1:11434",
      model: modelName.trim(),
      apiKey: apiKeyInput.trim() ? apiKeyInput : null,
      clearApiKey,
      requestTimeoutMs: Math.max(1000, Number(timeoutMs) || 60_000),
      setActive,
    });
    // 无论成败立即清理前端内存中的明文 API Key 输入
    setApiKeyInput("");
    setSaving(false);

    if (!res.ok) {
      setError(res.unavailable ? res.reason : res.error.message);
      return;
    }
    onSaved();
    onClose();
  }

  return (
    <FocusTrapDialog
      title={editing ? `编辑模型提供方 · ${editing.name}` : "新增模型提供方 (BYOK / Ollama)"}
      subtitle="API Key 只写入系统钥匙串，绝不回显明文、绝不写入明文配置或浏览器存储"
      onClose={onClose}
      footer={
        <div className="ok-tools ok-tools--end">
          <button
            type="button"
            className="ok-btn ok-btn--secondary"
            onClick={onClose}
          >
            取消
          </button>
          <button
            type="button"
            className="ok-btn ok-btn--primary"
            disabled={!isDesktop || saving}
            onClick={() => void handleSave()}
          >
            {saving ? "保存中…" : "保存提供方配置"}
          </button>
        </div>
      }
    >
      <div className="ok-stack">
        <label className="ok-field">
          <span>配置名称 *</span>
          <input
            type="text"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="例如：本机 Qwen / OpenAI 主账号"
          />
        </label>

        <div className="ok-fields-grid">
          <label className="ok-field">
            <span>提供方协议</span>
            <select
              value={protocol}
              onChange={(e) =>
                handleProtocolChange(e.target.value as ProviderProtocol)
              }
            >
              <option value="ollama">本地模型（Ollama）</option>
              <option value="openai_compatible">OpenAI 兼容接口（BYOK）</option>
              <option value="anthropic">Anthropic 兼容接口（BYOK）</option>
            </select>
          </label>
          <label className="ok-field">
            <span>单次请求超时 (ms)</span>
            <input
              type="number"
              min={1000}
              max={300000}
              value={timeoutMs}
              onChange={(e) => setTimeoutMs(e.target.value)}
            />
          </label>
        </div>

        <label className="ok-field">
          <span>服务端点 Base URL</span>
          <input
            type="text"
            className="ok-mono"
            value={baseUrl}
            onChange={(e) => setBaseUrl(e.target.value)}
            placeholder="http://127.0.0.1:11434"
          />
        </label>

        <label className="ok-field">
          <span>模型名称 *</span>
          <input
            type="text"
            className="ok-mono"
            value={modelName}
            onChange={(e) => setModelName(e.target.value)}
            placeholder="例如 qwen2.5-coder:7b / gpt-4o-mini / claude-sonnet-4-20250514"
          />
        </label>

        {protocol !== "ollama" && (
          <div className="ok-stack-sm">
            <label className="ok-field">
              <span>
                API Key（只写不回显
                {editing?.hasApiKey
                  ? ` · 当前已存钥匙串 ${editing.apiKeyHint ?? ""}，留空保留原值`
                  : ""}
                ）
              </span>
              <input
                type="password"
                value={apiKeyInput}
                disabled={!isDesktop || clearApiKey}
                onChange={(e) => setApiKeyInput(e.target.value)}
                placeholder={
                  editing?.hasApiKey
                    ? "留空保持已存密钥不变，输入新值则覆盖"
                    : "输入 API Key，提交后直接写入系统钥匙串"
                }
                autoComplete="new-password"
              />
            </label>
            {editing?.hasApiKey && (
              <label className="ok-row ok-small">
                <input
                  type="checkbox"
                  checked={clearApiKey}
                  onChange={(e) => {
                    setClearApiKey(e.target.checked);
                    if (e.target.checked) setApiKeyInput("");
                  }}
                />
                <span>从系统钥匙串清除已存 API Key</span>
              </label>
            )}
          </div>
        )}

        <label className="ok-row ok-small">
          <input
            type="checkbox"
            checked={setActive}
            onChange={(e) => setSetActive(e.target.checked)}
          />
          <span>设为默认模型提供方</span>
        </label>

        {error && (
          <div className="ok-note ok-note--red" role="alert">
            <Icon name="TriangleAlert" size={15} />
            <span>{error}</span>
          </div>
        )}

        <div className="ok-note ok-note--blue">
          <Icon name="LockKeyhole" size={15} />
          <span>
            凭据仅存系统钥匙串（测试态走内存安全存储），表单关闭或提交后立即清零内存明文。
          </span>
        </div>
      </div>
    </FocusTrapDialog>
  );
}

export function IconLicenseModal({ onClose }: { onClose: () => void }) {
  return (
    <FocusTrapDialog
      title="图标许可声明"
      subtitle="Lucide Icons (ISC) & Feather Derived Icons (MIT)"
      widthClass="wide"
      onClose={onClose}
      footer={
        <div className="ok-tools ok-tools--end">
          <button
            type="button"
            className="ok-btn ok-btn--primary"
            onClick={onClose}
          >
            关闭
          </button>
        </div>
      }
    >
      <pre className="ok-license-pre">{ICON_LICENSE_TEXT}</pre>
    </FocusTrapDialog>
  );
}
