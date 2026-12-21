import { useState } from "react";
import {
  SECURITY_BASELINE_RULES,
  type PageId,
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
  onSelectSection: (section: SettingsSectionId) => void;
  onUpdatePreferences: (patch: Partial<PreferencesV1>) => void;
  onResetPreferences: () => void;
  onDismissPreferencesWarning: () => void;
  onNavigatePage: (page: PageId) => void;
  onOpenModelConfig: () => void;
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
  onSelectSection,
  onUpdatePreferences,
  onResetPreferences,
  onDismissPreferencesWarning,
  onNavigatePage,
  onOpenModelConfig,
  onOpenIconLicense,
}: SettingsPageProps) {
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
              <div>
                <h1>AI 与模型</h1>
                <p className="ok-muted">
                  配置本地模型或 BYOK 兼容接口；凭据仅经系统钥匙串保存，未接入前不保存任何密钥。
                </p>
              </div>

              <section>
                <h2 className="ok-settings__heading">模型提供方</h2>
                <div className="ok-card ok-card--flush">
                  <div className="ok-setrow">
                    <div>
                      <strong>本地模型（Ollama）</strong>
                      <small className="ok-muted">
                        离线优先推理，支持本机回环地址连接。
                      </small>
                    </div>
                    <div className="ok-tools">
                      <span className="ok-tag ok-tag--muted">尚未接入</span>
                      <button
                        type="button"
                        className="ok-btn ok-btn--secondary ok-btn--sm"
                        onClick={onOpenModelConfig}
                      >
                        查看配置项
                      </button>
                    </div>
                  </div>
                  <div className="ok-setrow">
                    <div>
                      <strong>兼容接口（BYOK · OpenAI / Anthropic）</strong>
                      <small className="ok-muted">
                        使用自有 API Key，经系统钥匙串隔离存储。
                      </small>
                    </div>
                    <div className="ok-tools">
                      <span className="ok-tag ok-tag--muted">尚未接入</span>
                      <button
                        type="button"
                        className="ok-btn ok-btn--secondary ok-btn--sm"
                        onClick={onOpenModelConfig}
                      >
                        查看配置项
                      </button>
                    </div>
                  </div>
                </div>
              </section>

              <section>
                <h2 className="ok-settings__heading">Agent 执行预算（契约基线）</h2>
                <div className="ok-card ok-card--flush">
                  <div className="ok-setrow">
                    <div>
                      <strong>最大步数上限</strong>
                      <small className="ok-muted">
                        达到上限后暂停并等待人工接管，禁止无界循环。
                      </small>
                    </div>
                    <span className="ok-tag ok-tag--muted">待运行时接入</span>
                  </div>
                  <div className="ok-setrow">
                    <div>
                      <strong>单次超时与最大重试</strong>
                      <small className="ok-muted">
                        由后端 Dispatcher 与 Agent 循环统一强制执行。
                      </small>
                    </div>
                    <span className="ok-tag ok-tag--muted">待运行时接入</span>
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
                    <span className="ok-tag ok-tag--muted">待 db.query 接入</span>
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
                        交互终端准入与粘贴预览规则遵循 ADR-002，待会话契约接入后启用。
                      </small>
                    </div>
                    <span className="ok-tag ok-tag--muted">待终端会话接入</span>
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
                      "执行 SQL 查询（须编辑区聚焦且接入查询服务）",
                      `${mod} Enter`,
                      "待接入查询服务",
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
                <h2 className="ok-settings__heading">应用更新</h2>
                <div className="ok-card">
                  <UpdateCheckControl updater={updater} />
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

export function ModelConfigModal({ onClose }: { onClose: () => void }) {
  const [provider, setProvider] = useState("ollama");
  const [endpoint, setEndpoint] = useState("http://127.0.0.1:11434");
  const [modelName, setModelName] = useState("");

  return (
    <FocusTrapDialog
      title="模型提供方配置"
      subtitle="配置项预览 · 实际保存与凭据写入需等待模型运行时与钥匙串契约接入"
      onClose={onClose}
      footer={
        <div className="ok-tools ok-tools--end">
          <button
            type="button"
            className="ok-btn ok-btn--secondary"
            onClick={onClose}
          >
            关闭
          </button>
          <button
            type="button"
            className="ok-btn ok-btn--primary"
            disabled
            title="模型配置持久化与系统钥匙串尚未接入"
          >
            保存配置（未接入）
          </button>
        </div>
      }
    >
      <div className="ok-stack">
        <label className="ok-field">
          <span>提供方类型</span>
          <select
            value={provider}
            onChange={(event) => setProvider(event.target.value)}
          >
            <option value="ollama">本地模型（Ollama）</option>
            <option value="openai">OpenAI 兼容接口（BYOK）</option>
            <option value="anthropic">Anthropic 兼容接口（BYOK）</option>
          </select>
        </label>
        <label className="ok-field">
          <span>服务端点</span>
          <input
            type="text"
            value={endpoint}
            onChange={(event) => setEndpoint(event.target.value)}
          />
        </label>
        <label className="ok-field">
          <span>模型名称</span>
          <input
            type="text"
            value={modelName}
            onChange={(event) => setModelName(event.target.value)}
            placeholder="例如 qwen2.5-coder:7b"
          />
        </label>
        {provider !== "ollama" && (
          <label className="ok-field">
            <span>API Key</span>
            <input
              type="password"
              value=""
              disabled
              placeholder="系统钥匙串尚未接入，当前禁止录入明文 API Key"
            />
          </label>
        )}
        <div className="ok-note ok-note--blue">
          <Icon name="LockKeyhole" size={15} />
          <span>当前不会发出任何模型网络请求，也不会将密钥写入浏览器存储。</span>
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
