import { useRef, useState } from "react";
import {
  formatEnvironmentLabel,
  uiKindToBackend,
  type BridgeCallResult,
  type ConnectionDetail,
  type ConnectionKind,
  type CreateConnectionPayload,
  type RuntimeKind,
} from "../../bridge";
import { FocusTrapDialog, Icon } from "../../shell";

export interface NewConnectionModalProps {
  runtime: RuntimeKind;
  initialKind?: ConnectionKind;
  onCreateConnection: (
    payload: CreateConnectionPayload,
  ) => Promise<BridgeCallResult<ConnectionDetail>>;
  onClose: () => void;
}

interface KindMeta {
  kind: ConnectionKind;
  label: string;
  icon: string;
  defaultPort: string;
  needsUsername: boolean;
}

const CONNECTION_KINDS: readonly KindMeta[] = [
  {
    kind: "postgresql",
    label: "PostgreSQL",
    icon: "Database",
    defaultPort: "5432",
    needsUsername: true,
  },
  {
    kind: "mysql",
    label: "MySQL",
    icon: "Database",
    defaultPort: "3306",
    needsUsername: true,
  },
  {
    kind: "sqlite",
    label: "SQLite",
    icon: "HardDrive",
    defaultPort: "",
    needsUsername: false,
  },
  {
    kind: "redis",
    label: "Redis",
    icon: "Layers3",
    defaultPort: "6379",
    needsUsername: false,
  },
  {
    kind: "ssh",
    label: "SSH",
    icon: "SquareTerminal",
    defaultPort: "22",
    needsUsername: true,
  },
];

interface ConnectionFormState {
  kind: ConnectionKind;
  name: string;
  host: string;
  port: string;
  username: string;
  databaseName: string;
  filePath: string;
  password: string;
}

function createFormForKind(
  kind: ConnectionKind,
  preservedName: string,
): ConnectionFormState {
  const meta =
    CONNECTION_KINDS.find((item) => item.kind === kind) ?? CONNECTION_KINDS[0];
  return {
    kind,
    name: preservedName,
    // 切换连接类型时严格清掉不适用的字段值与明文凭据（frontend-shell.md §4）
    host: "",
    port: meta.defaultPort,
    username: "",
    databaseName: "",
    filePath: "",
    password: "",
  };
}

interface ValidationErrors {
  name?: string;
  host?: string;
  port?: string;
  username?: string;
  filePath?: string;
}

function validateForm(form: ConnectionFormState): ValidationErrors {
  const errors: ValidationErrors = {};
  if (!form.name.trim()) {
    errors.name = "请填写连接名称。";
  }

  if (form.kind === "sqlite") {
    if (!form.filePath.trim()) {
      errors.filePath = "请填写本地 SQLite 文件路径。";
    }
  } else {
    if (!form.host.trim()) {
      errors.host = "请填写主机地址（建议使用本地沙箱 127.0.0.1）。";
    }
    const portNum = Number(form.port.trim());
    if (
      !form.port.trim() ||
      !Number.isInteger(portNum) ||
      portNum < 1 ||
      portNum > 65535
    ) {
      errors.port = "端口须为 1–65535 的整数。";
    }
    const meta = CONNECTION_KINDS.find((item) => item.kind === form.kind);
    if (meta?.needsUsername && !form.username.trim()) {
      errors.username = "请填写连接用户名。";
    }
  }

  return errors;
}

export function NewConnectionModal({
  runtime,
  initialKind = "sqlite",
  onCreateConnection,
  onClose,
}: NewConnectionModalProps) {
  const [form, setForm] = useState<ConnectionFormState>(() =>
    createFormForKind(initialKind, ""),
  );
  const [errors, setErrors] = useState<ValidationErrors>({});
  const [notice, setNotice] = useState<{
    tone: "green" | "red";
    text: string;
  } | null>(null);
  const [saving, setSaving] = useState(false);
  const nameInputRef = useRef<HTMLInputElement | null>(null);

  const isDesktop = runtime === "desktop";
  const isSqlite = form.kind === "sqlite";
  const isDatabase = form.kind === "postgresql" || form.kind === "mysql";

  function handleSwitchKind(nextKind: ConnectionKind) {
    setForm((prev) => createFormForKind(nextKind, prev.name));
    setErrors({});
    setNotice(null);
  }

  function handleValidateLocal() {
    const nextErrors = validateForm(form);
    setErrors(nextErrors);
    if (Object.keys(nextErrors).length === 0) {
      setNotice({
        tone: "green",
        text: isDesktop
          ? "表单校验通过，可点击「保存连接」落库并安全写入系统钥匙串。"
          : "本地表单字段校验通过。当前为浏览器预览模式，未执行真实保存。",
      });
    } else {
      setNotice(null);
    }
  }

  async function handleSave() {
    if (!isDesktop || saving) {
      return;
    }
    const nextErrors = validateForm(form);
    setErrors(nextErrors);
    if (Object.keys(nextErrors).length > 0) {
      setNotice(null);
      return;
    }

    setSaving(true);
    setNotice(null);

    const payload: CreateConnectionPayload = isSqlite
      ? {
          name: form.name.trim(),
          kind: "sqlite",
          filePath: form.filePath.trim(),
        }
      : {
          name: form.name.trim(),
          kind: uiKindToBackend(form.kind),
          host: form.host.trim(),
          port: Number(form.port.trim()),
          username: form.username.trim() || null,
          database: form.databaseName.trim() || null,
          password: form.password ? form.password : null,
        };

    const res = await onCreateConnection(payload);
    // 无论成功或失败立即清空明文密码输入，但保留非敏感字段供用户修正（frontend-shell.md §4）
    setForm((prev) => ({ ...prev, password: "" }));
    setSaving(false);

    if (!res.ok) {
      setNotice({
        tone: "red",
        text: res.unavailable ? res.reason : res.error.message,
      });
      return;
    }

    onClose();
  }

  return (
    <FocusTrapDialog
      title="新建连接"
      subtitle={
        isDesktop
          ? "新建连接默认标为「未标注 · 按生产处理」，密码直写系统钥匙串且永不回传"
          : "浏览器预览模式 · 仅支持本地表单校验，不会保存数据"
      }
      onClose={onClose}
      initialFocusRef={nameInputRef}
      footer={
        <div className="ok-between ok-full-width ok-wrap-gap">
          <button
            type="button"
            className="ok-btn ok-btn--secondary"
            onClick={handleValidateLocal}
            disabled={saving}
          >
            本地校验
          </button>
          <div className="ok-tools">
            <button
              type="button"
              className="ok-btn ok-btn--secondary"
              onClick={onClose}
              disabled={saving}
            >
              取消
            </button>
            <button
              type="button"
              className="ok-btn ok-btn--primary"
              disabled={!isDesktop || saving}
              title={
                isDesktop
                  ? "保存连接元数据，并将可选密码写入系统钥匙串"
                  : "浏览器预览模式无法保存连接"
              }
              onClick={() => void handleSave()}
            >
              {saving ? "保存中…" : isDesktop ? "保存连接" : "保存连接（仅桌面端）"}
            </button>
          </div>
        </div>
      }
    >
      <div className="ok-stack">
        <div
          className="ok-kind-grid"
          role="radiogroup"
          aria-label="选择连接类型"
        >
          {CONNECTION_KINDS.map((item) => {
            const selected = form.kind === item.kind;
            return (
              <button
                key={item.kind}
                type="button"
                role="radio"
                aria-checked={selected}
                className={
                  selected ? "ok-kind-btn ok-kind-btn--active" : "ok-kind-btn"
                }
                onClick={() => handleSwitchKind(item.kind)}
              >
                <Icon name={item.icon} size={18} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </div>

        <div className="ok-fields-grid">
          <label className="ok-field">
            <span>连接名称 *</span>
            <input
              ref={nameInputRef}
              type="text"
              value={form.name}
              onChange={(event) => {
                setForm((prev) => ({ ...prev, name: event.target.value }));
                setNotice(null);
              }}
              placeholder="例如 local-sandbox-sqlite"
              autoComplete="off"
            />
            {errors.name && (
              <span className="ok-field__error">{errors.name}</span>
            )}
          </label>

          <div className="ok-field">
            <span>初始环境分级（ADR-001 安全默认）</span>
            <div className="ok-inset ok-small">
              <span className="ok-tag ok-tag--amber">
                {formatEnvironmentLabel("unlabeled")}
              </span>
              <span className="ok-muted">
                创建后可在「连接管理」中人工二次确认调整环境标签。
              </span>
            </div>
          </div>
        </div>

        {isSqlite ? (
          <label className="ok-field">
            <span>本地数据库文件位置 *</span>
            <input
              type="text"
              value={form.filePath}
              onChange={(event) => {
                setForm((prev) => ({ ...prev, filePath: event.target.value }));
                setNotice(null);
              }}
              placeholder="例如 /tmp/opskeel-sandbox.sqlite3"
              autoComplete="off"
            />
            {errors.filePath && (
              <span className="ok-field__error">{errors.filePath}</span>
            )}
          </label>
        ) : (
          <>
            <div className="ok-fields-grid">
              <label className="ok-field">
                <span>主机地址 *</span>
                <input
                  type="text"
                  value={form.host}
                  onChange={(event) => {
                    setForm((prev) => ({ ...prev, host: event.target.value }));
                    setNotice(null);
                  }}
                  placeholder="127.0.0.1"
                  autoComplete="off"
                />
                {errors.host && (
                  <span className="ok-field__error">{errors.host}</span>
                )}
              </label>

              <label className="ok-field">
                <span>端口 *</span>
                <input
                  type="text"
                  inputMode="numeric"
                  value={form.port}
                  onChange={(event) => {
                    setForm((prev) => ({ ...prev, port: event.target.value }));
                    setNotice(null);
                  }}
                  placeholder="5432"
                  autoComplete="off"
                />
                {errors.port && (
                  <span className="ok-field__error">{errors.port}</span>
                )}
              </label>
            </div>

            <div className="ok-fields-grid">
              <label className="ok-field">
                <span>
                  用户名{form.kind === "redis" ? "（可选）" : " *"}
                </span>
                <input
                  type="text"
                  value={form.username}
                  onChange={(event) => {
                    setForm((prev) => ({
                      ...prev,
                      username: event.target.value,
                    }));
                    setNotice(null);
                  }}
                  placeholder={form.kind === "redis" ? "default" : "sandbox_user"}
                  autoComplete="off"
                />
                {errors.username && (
                  <span className="ok-field__error">{errors.username}</span>
                )}
              </label>

              {isDatabase || form.kind === "redis" ? (
                <label className="ok-field">
                  <span>默认数据库（可选）</span>
                  <input
                    type="text"
                    value={form.databaseName}
                    onChange={(event) =>
                      setForm((prev) => ({
                        ...prev,
                        databaseName: event.target.value,
                      }))
                    }
                    placeholder={form.kind === "redis" ? "0" : "sandbox_db"}
                    autoComplete="off"
                  />
                </label>
              ) : (
                <div className="ok-field">
                  <span>私钥认证说明</span>
                  <span className="ok-muted ok-small">
                    推荐使用「导入 ~/.ssh/config」自动读取主机别名与私钥路径摘要。
                  </span>
                </div>
              )}
            </div>

            <label className="ok-field">
              <span>主登录密码（可选，直写系统钥匙串）</span>
              <input
                type="password"
                value={form.password}
                disabled={!isDesktop}
                onChange={(event) =>
                  setForm((prev) => ({ ...prev, password: event.target.value }))
                }
                placeholder={
                  isDesktop
                    ? "留空则无密码；填写后仅写入系统钥匙串，绝不回传前端"
                    : "浏览器预览模式禁止录入明文凭据"
                }
                autoComplete="new-password"
              />
            </label>
          </>
        )}

        {notice && (
          <div
            className={
              notice.tone === "green"
                ? "ok-note ok-note--green"
                : "ok-note ok-note--red"
            }
            role="status"
          >
            <Icon
              name={notice.tone === "green" ? "CircleCheck" : "TriangleAlert"}
              size={15}
            />
            <span>{notice.text}</span>
          </div>
        )}

        <div className="ok-note ok-note--blue">
          <Icon name="LockKeyhole" size={15} />
          <div>
            开发与测试请仅指向本地容器或沙箱（如 <code>127.0.0.1</code> 或本地临时 SQLite 文件）。严禁在测试中连接真实生产环境。
          </div>
        </div>
      </div>
    </FocusTrapDialog>
  );
}
