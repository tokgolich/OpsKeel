import { useRef, useState } from "react";
import {
  formatEnvironmentLabel,
  type ConnectionKind,
  type EnvironmentTag,
} from "../../bridge";
import { FocusTrapDialog, Icon } from "../../shell";

export interface NewConnectionModalProps {
  initialKind?: ConnectionKind;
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
  environment: EnvironmentTag;
  host: string;
  port: string;
  username: string;
  databaseName: string;
  filePath: string;
  authMode: string;
}

function createFormForKind(
  kind: ConnectionKind,
  preservedName: string,
  preservedEnv: EnvironmentTag,
): ConnectionFormState {
  const meta =
    CONNECTION_KINDS.find((item) => item.kind === kind) ?? CONNECTION_KINDS[0];
  return {
    kind,
    name: preservedName,
    environment: preservedEnv,
    // 切换连接类型时严格清掉不适用的字段值（frontend-shell.md §4）
    host: "",
    port: meta.defaultPort,
    username: "",
    databaseName: "",
    filePath: "",
    authMode: kind === "ssh" ? "keychain-ssh-key" : "keychain-password",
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
  initialKind = "postgresql",
  onClose,
}: NewConnectionModalProps) {
  const [form, setForm] = useState<ConnectionFormState>(() =>
    createFormForKind(initialKind, "", "unlabeled"),
  );
  const [errors, setErrors] = useState<ValidationErrors>({});
  const [validationNotice, setValidationNotice] = useState<string | null>(null);
  const nameInputRef = useRef<HTMLInputElement | null>(null);

  function handleSwitchKind(nextKind: ConnectionKind) {
    setForm((prev) => createFormForKind(nextKind, prev.name, prev.environment));
    setErrors({});
    setValidationNotice(null);
  }

  function handleValidateLocal() {
    const nextErrors = validateForm(form);
    setErrors(nextErrors);
    if (Object.keys(nextErrors).length === 0) {
      setValidationNotice(
        "本地表单字段校验通过。后端保存与系统钥匙串写入契约尚未接入，未执行网络测试或保存。",
      );
    } else {
      setValidationNotice(null);
    }
  }

  const isSqlite = form.kind === "sqlite";
  const isDatabase =
    form.kind === "postgresql" || form.kind === "mysql";

  return (
    <FocusTrapDialog
      title="新建连接"
      subtitle="支持五类数据源配置与本地校验；保存与凭据录入等待后端契约接入"
      onClose={onClose}
      initialFocusRef={nameInputRef}
      footer={
        <div className="ok-between ok-full-width ok-wrap-gap">
          <div className="ok-tools">
            <button
              type="button"
              className="ok-btn ok-btn--secondary"
              disabled
              title="测试连接契约尚未接入，不会伪造连接成功"
            >
              <Icon name="Plug" size={14} />
              <span>测试连接（未接入）</span>
            </button>
            <button
              type="button"
              className="ok-btn ok-btn--secondary"
              onClick={handleValidateLocal}
            >
              本地校验
            </button>
          </div>
          <div className="ok-tools">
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
              disabled
              title="连接保存与系统钥匙串契约尚未接入"
            >
              保存连接（未接入）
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
                setValidationNotice(null);
              }}
              placeholder="例如 local-sandbox-pg"
              autoComplete="off"
            />
            {errors.name && (
              <span className="ok-field__error">{errors.name}</span>
            )}
          </label>

          <label className="ok-field">
            <span>环境分级</span>
            <select
              value={form.environment}
              onChange={(event) =>
                setForm((prev) => ({
                  ...prev,
                  environment: event.target.value as EnvironmentTag,
                }))
              }
            >
              <option value="unlabeled">
                {formatEnvironmentLabel("unlabeled")}
              </option>
              <option value="dev">{formatEnvironmentLabel("dev")}</option>
              <option value="test">{formatEnvironmentLabel("test")}</option>
              <option value="staging">
                {formatEnvironmentLabel("staging")}
              </option>
              <option value="prod">{formatEnvironmentLabel("prod")}</option>
            </select>
          </label>
        </div>

        {isSqlite ? (
          <label className="ok-field">
            <span>本地数据库文件位置 *</span>
            <input
              type="text"
              value={form.filePath}
              onChange={(event) => {
                setForm((prev) => ({ ...prev, filePath: event.target.value }));
                setValidationNotice(null);
              }}
              placeholder="例如 ./dev/sandbox.sqlite3"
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
                    setValidationNotice(null);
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
                    setValidationNotice(null);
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
                    setValidationNotice(null);
                  }}
                  placeholder={form.kind === "redis" ? "default" : "sandbox_user"}
                  autoComplete="off"
                />
                {errors.username && (
                  <span className="ok-field__error">{errors.username}</span>
                )}
              </label>

              {isDatabase ? (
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
                    placeholder="sandbox_db"
                    autoComplete="off"
                  />
                </label>
              ) : (
                <label className="ok-field">
                  <span>认证方式</span>
                  <select
                    value={form.authMode}
                    onChange={(event) =>
                      setForm((prev) => ({
                        ...prev,
                        authMode: event.target.value,
                      }))
                    }
                  >
                    {form.kind === "ssh" ? (
                      <>
                        <option value="keychain-ssh-key">系统钥匙串 · SSH 私钥</option>
                        <option value="keychain-password">系统钥匙串 · 密码</option>
                      </>
                    ) : (
                      <>
                        <option value="keychain-password">系统钥匙串 · 密码</option>
                        <option value="no-auth">无认证（仅本地沙箱）</option>
                      </>
                    )}
                  </select>
                </label>
              )}
            </div>

            <label className="ok-field">
              <span>凭据（密码 / 私钥口令）</span>
              <input
                type="password"
                value=""
                disabled
                placeholder="系统钥匙串写入通道尚未接入，当前禁止录入明文凭据"
                aria-label="凭据输入已禁用"
              />
            </label>
          </>
        )}

        {validationNotice && (
          <div className="ok-note ok-note--green" role="status">
            <Icon name="CircleCheck" size={15} />
            <span>{validationNotice}</span>
          </div>
        )}

        <div className="ok-note ok-note--blue">
          <Icon name="LockKeyhole" size={15} />
          <div>
            开发与测试请仅指向本地容器或沙箱（如 <code>127.0.0.1</code>）。凭据录入等待受限系统钥匙串写入通道，未接入前严禁录入真实密钥。
          </div>
        </div>
      </div>
    </FocusTrapDialog>
  );
}
