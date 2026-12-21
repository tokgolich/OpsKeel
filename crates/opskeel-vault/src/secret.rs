//! 凭据隔离层（契约 §11）：防泄露敏感值包装、[`SecretStore`] 抽象、
//! 系统钥匙串实现（`keyring` 4.2.0）与内存测试实现。
//!
//! 安全约束：
//! - [`SecretString`] 的 `Debug` 固定输出 `[REDACTED]`，刻意不实现 `Display` / `Serialize` /
//!   `AsRef<str>` / `Deref`，避免被日志宏、错误格式化或 JSON 序列化意外泄露；
//! - [`KeyringSecretStore`] 在映射底层 `keyring::Error` 时显式丢弃可能包含敏感字节的载荷
//!   （如 `BadEncoding(Vec<u8>)`、`BadDataFormat(Vec<u8>, _)`）；
//! - [`InMemorySecretStore`] 供无桌面钥匙串的 Linux CI 与单元测试使用，其 `Debug` 同样仅显示 `[REDACTED]`。

use std::collections::HashMap;
use std::fmt;
use std::sync::RwLock;

use opskeel_core::{ConnectionRef, Uuid};
use serde::{Deserialize, Serialize};

use crate::error::VaultError;

/// 系统钥匙串默认服务名。
pub const DEFAULT_KEYRING_SERVICE: &str = "dev.opskeel.vault";

/// 凭据槽位种类：区分主密码、SSH 私钥口令与访问令牌。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    /// 主登录密码（数据库密码、Redis 密码、SSH 登录密码）。
    Password,
    /// SSH 私钥解密口令（passphrase）。
    SshPassphrase,
    /// 访问令牌（预留）。
    Token,
}

impl SecretKind {
    /// 全部凭据槽位，用于删除连接时彻底清理。
    pub const ALL: [SecretKind; 3] = [
        SecretKind::Password,
        SecretKind::SshPassphrase,
        SecretKind::Token,
    ];

    /// 稳定的槽位标识字符串（用于钥匙串账号键拼装）。
    pub fn as_str(self) -> &'static str {
        match self {
            SecretKind::Password => "password",
            SecretKind::SshPassphrase => "ssh_passphrase",
            SecretKind::Token => "token",
        }
    }
}

impl fmt::Display for SecretKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 防泄露敏感字符串包装（密码、私钥口令、Token 等）。
///
/// 安全约束（契约 §11）：
/// - `Debug` 固定输出 `"[REDACTED]"`；
/// - 不实现 `Display`、`Serialize`、`ToString`、`Deref`、`AsRef<str>`；
/// - 仅在建连组装的最小作用域内通过 [`SecretString::expose_secret`] 显式读取；
/// - `Drop` 时以零字节覆写已分配缓冲区并借助 `black_box` 防止优化消除。
///
/// 编译期防泄露保证（无法通过 `Display` 格式化）：
/// ```compile_fail
/// use opskeel_vault::SecretString;
/// let s = SecretString::new("never-print");
/// let _ = format!("{s}");
/// ```
///
/// 编译期防泄露保证（无法直接序列化为 JSON）：
/// ```compile_fail
/// use opskeel_vault::SecretString;
/// let s = SecretString::new("never-serialize");
/// let _ = serde_json::to_string(&s);
/// ```
#[derive(Clone)]
pub struct SecretString {
    inner: String,
}

impl SecretString {
    /// 从明文字符串构造受保护的敏感值包装。
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            inner: value.into(),
        }
    }

    /// 显式读取内部明文；仅允许在连接层组装连接选项的最小作用域内调用，用完即弃。
    pub fn expose_secret(&self) -> &str {
        &self.inner
    }

    /// 明文字节长度（不含内容）。
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// 明文是否为空字符串。
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        let a = self.inner.as_bytes();
        let b = other.inner.as_bytes();
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (&x, &y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }
}

impl Eq for SecretString {}

impl Drop for SecretString {
    fn drop(&mut self) {
        let cap = self.inner.capacity();
        self.inner.clear();
        if cap > 0 {
            for _ in 0..cap {
                self.inner.push('\0');
            }
            std::hint::black_box(&self.inner);
            self.inner.clear();
        }
    }
}

/// 凭据隔离存储 trait（契约 §11）。
///
/// 所有凭据必须以 [`ConnectionRef`] 为索引存储，严禁在连接元数据、错误或日志中暴露明文。
pub trait SecretStore: Send + Sync {
    /// 写入或覆盖指定连接与槽位的凭据。
    fn set_secret(
        &self,
        conn: ConnectionRef,
        kind: SecretKind,
        secret: &SecretString,
    ) -> Result<(), VaultError>;

    /// 读取指定连接与槽位的凭据；若未保存则返回 `Ok(None)`。
    fn get_secret(
        &self,
        conn: ConnectionRef,
        kind: SecretKind,
    ) -> Result<Option<SecretString>, VaultError>;

    /// 删除指定连接与槽位的凭据；本就不存在时幂等返回 `Ok(false)`，实际删除返回 `Ok(true)`。
    fn delete_secret(&self, conn: ConnectionRef, kind: SecretKind) -> Result<bool, VaultError>;

    /// 写入主登录密码（[`SecretKind::Password`]）。
    fn set_password(&self, conn: ConnectionRef, password: &SecretString) -> Result<(), VaultError> {
        self.set_secret(conn, SecretKind::Password, password)
    }

    /// 读取主登录密码（[`SecretKind::Password`]）。
    fn get_password(&self, conn: ConnectionRef) -> Result<Option<SecretString>, VaultError> {
        self.get_secret(conn, SecretKind::Password)
    }

    /// 删除主登录密码（[`SecretKind::Password`]）。
    fn delete_password(&self, conn: ConnectionRef) -> Result<bool, VaultError> {
        self.delete_secret(conn, SecretKind::Password)
    }

    /// 清理指定连接下的全部凭据槽位；若有任一槽位被删除则返回 `Ok(true)`。
    fn delete_all_for(&self, conn: ConnectionRef) -> Result<bool, VaultError> {
        let mut removed = false;
        for kind in SecretKind::ALL {
            if self.delete_secret(conn, kind)? {
                removed = true;
            }
        }
        Ok(removed)
    }

    /// 判断指定连接是否至少保存了一个凭据槽位。
    fn has_any_secret(&self, conn: ConnectionRef) -> Result<bool, VaultError> {
        for kind in SecretKind::ALL {
            if self.get_secret(conn, kind)?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// 生成系统钥匙串条目键：只包含连接 UUID 与槽位名，绝不携带主机名、用户名或明文。
pub(crate) fn keyring_account_key(conn: ConnectionRef, kind: SecretKind) -> String {
    format!("conn:{}:{}", conn.id, kind.as_str())
}

/// 基于操作系统钥匙串的生产实现（`keyring` 4.2.0：`v1` 特性，覆盖 macOS Keychain、
/// Windows Credential Manager 与 Linux Secret Service）。
#[derive(Debug, Clone)]
pub struct KeyringSecretStore {
    service: String,
}

impl Default for KeyringSecretStore {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyringSecretStore {
    /// 使用默认服务名 [`DEFAULT_KEYRING_SERVICE`] 创建系统钥匙串存储。
    pub fn new() -> Self {
        Self {
            service: DEFAULT_KEYRING_SERVICE.to_owned(),
        }
    }

    /// 使用自定义服务名创建系统钥匙串存储（用于多环境隔离）。
    pub fn with_service(service: impl Into<String>) -> Result<Self, VaultError> {
        let service = service.into();
        if service.trim().is_empty() {
            return Err(VaultError::InvalidInput("钥匙串服务名不能为空".into()));
        }
        Ok(Self { service })
    }

    /// 返回当前使用的系统钥匙串服务名。
    pub fn service(&self) -> &str {
        &self.service
    }

    fn entry(&self, conn: ConnectionRef, kind: SecretKind) -> Result<keyring::Entry, VaultError> {
        let account = keyring_account_key(conn, kind);
        keyring::Entry::new(&self.service, &account).map_err(|err| map_keyring_error("open", err))
    }
}

impl SecretStore for KeyringSecretStore {
    fn set_secret(
        &self,
        conn: ConnectionRef,
        kind: SecretKind,
        secret: &SecretString,
    ) -> Result<(), VaultError> {
        let entry = self.entry(conn, kind)?;
        entry
            .set_password(secret.expose_secret())
            .map_err(|err| map_keyring_error("set_secret", err))
    }

    fn get_secret(
        &self,
        conn: ConnectionRef,
        kind: SecretKind,
    ) -> Result<Option<SecretString>, VaultError> {
        let entry = self.entry(conn, kind)?;
        match entry.get_password() {
            Ok(raw) => Ok(Some(SecretString::new(raw))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(map_keyring_error("get_secret", err)),
        }
    }

    fn delete_secret(&self, conn: ConnectionRef, kind: SecretKind) -> Result<bool, VaultError> {
        let entry = self.entry(conn, kind)?;
        match entry.delete_credential() {
            Ok(()) => Ok(true),
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(err) => Err(map_keyring_error("delete_secret", err)),
        }
    }
}

/// 将底层 `keyring::Error` 映射为彻底脱敏的 [`VaultError`]。
///
/// 关键安全约束：`BadEncoding(Vec<u8>)` 与 `BadDataFormat(Vec<u8>, _)` 可能附带原始凭据字节，
/// 映射时必须显式忽略其字节载荷，绝不把原始内容拼进错误消息。
pub(crate) fn map_keyring_error(op: &'static str, err: keyring::Error) -> VaultError {
    match err {
        keyring::Error::NoDefaultStore => VaultError::KeyringUnavailable {
            detail: "当前运行环境未初始化可用的系统钥匙串后端".into(),
        },
        keyring::Error::NoStorageAccess(_) => VaultError::KeyringUnavailable {
            detail: "无法访问系统钥匙串（可能未解锁、无桌面会话或权限受限）".into(),
        },
        keyring::Error::PlatformFailure(_) => VaultError::SecretStore {
            op,
            detail: "操作系统钥匙串返回底层故障（具体平台错误细节已收敛）".into(),
        },
        keyring::Error::BadEncoding(_) => VaultError::SecretStore {
            op,
            detail: "钥匙串凭据编码不是合法 UTF-8（原始字节已省略）".into(),
        },
        keyring::Error::BadDataFormat(_, _) => VaultError::SecretStore {
            op,
            detail: "钥匙串凭据数据格式异常（原始载荷已省略）".into(),
        },
        keyring::Error::BadStoreFormat(_) => VaultError::SecretStore {
            op,
            detail: "系统钥匙串存储格式异常".into(),
        },
        keyring::Error::TooLong(attr, limit) => VaultError::SecretStore {
            op,
            detail: format!("属性 '{attr}' 超出系统钥匙串长度上限（{limit}）"),
        },
        keyring::Error::Invalid(attr, _) => VaultError::SecretStore {
            op,
            detail: format!("属性 '{attr}' 不符合系统钥匙串约束"),
        },
        keyring::Error::Ambiguous(entries) => VaultError::SecretStore {
            op,
            detail: format!("匹配到 {} 条重复钥匙串条目，存在歧义", entries.len()),
        },
        keyring::Error::NotSupportedByStore(_) => VaultError::KeyringUnavailable {
            detail: "当前系统钥匙串后端不支持该操作".into(),
        },
        keyring::Error::NoEntry => VaultError::SecretStore {
            op,
            detail: "目标钥匙串条目不存在".into(),
        },
        _ => VaultError::SecretStore {
            op,
            detail: "未知系统钥匙串错误（细节已脱敏）".into(),
        },
    }
}

/// 内存凭据存储实现：专用于无桌面钥匙串的 Linux CI 与单元测试。
///
/// 内部仅存 [`SecretString`]，因此 `Debug` 格式化时全部值固定呈现为 `[REDACTED]`。
#[derive(Debug, Default)]
pub struct InMemorySecretStore {
    entries: RwLock<HashMap<(Uuid, SecretKind), SecretString>>,
}

impl InMemorySecretStore {
    /// 创建空的内存凭据存储。
    pub fn new() -> Self {
        Self::default()
    }

    /// 返回当前存储的凭据条目数量（仅计数，不含内容）。
    pub fn len(&self) -> Result<usize, VaultError> {
        let guard = self.entries.read().map_err(|_| VaultError::SecretStore {
            op: "len",
            detail: "内存凭据存储锁已损坏".into(),
        })?;
        Ok(guard.len())
    }

    /// 当前是否为空。
    pub fn is_empty(&self) -> Result<bool, VaultError> {
        Ok(self.len()? == 0)
    }
}

impl SecretStore for InMemorySecretStore {
    fn set_secret(
        &self,
        conn: ConnectionRef,
        kind: SecretKind,
        secret: &SecretString,
    ) -> Result<(), VaultError> {
        let mut guard = self.entries.write().map_err(|_| VaultError::SecretStore {
            op: "set_secret",
            detail: "内存凭据存储锁已损坏".into(),
        })?;
        guard.insert((conn.id, kind), secret.clone());
        Ok(())
    }

    fn get_secret(
        &self,
        conn: ConnectionRef,
        kind: SecretKind,
    ) -> Result<Option<SecretString>, VaultError> {
        let guard = self.entries.read().map_err(|_| VaultError::SecretStore {
            op: "get_secret",
            detail: "内存凭据存储锁已损坏".into(),
        })?;
        Ok(guard.get(&(conn.id, kind)).cloned())
    }

    fn delete_secret(&self, conn: ConnectionRef, kind: SecretKind) -> Result<bool, VaultError> {
        let mut guard = self.entries.write().map_err(|_| VaultError::SecretStore {
            op: "delete_secret",
            detail: "内存凭据存储锁已损坏".into(),
        })?;
        Ok(guard.remove(&(conn.id, kind)).is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_string_redacts_debug_and_compares_correctly() {
        let raw = "s3cr3t-K9!xYz#8841";
        let secret = SecretString::new(raw);
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(format!("{secret:#?}"), "[REDACTED]");
        assert!(!format!("{secret:?}").contains(raw));
        assert_eq!(secret.expose_secret(), raw);
        assert_eq!(secret.len(), raw.len());
        assert!(!secret.is_empty());
        assert_eq!(secret, SecretString::new(raw));
        assert_ne!(secret, SecretString::new("different-secret-val"));
    }

    #[test]
    fn in_memory_secret_store_crud_and_debug_redaction() {
        let store = InMemorySecretStore::new();
        let conn = ConnectionRef::generate();
        let pwd = SecretString::new("ultra-secret-pass-7f9a2b");
        let pass = SecretString::new("ssh-key-passphrase-4c8d1e");

        assert!(store.is_empty().unwrap());
        assert_eq!(store.get_password(conn).unwrap(), None);
        assert!(!store.has_any_secret(conn).unwrap());

        store.set_password(conn, &pwd).unwrap();
        store
            .set_secret(conn, SecretKind::SshPassphrase, &pass)
            .unwrap();
        assert_eq!(store.len().unwrap(), 2);
        assert!(store.has_any_secret(conn).unwrap());
        assert_eq!(store.get_password(conn).unwrap().as_ref(), Some(&pwd));
        assert_eq!(
            store
                .get_secret(conn, SecretKind::SshPassphrase)
                .unwrap()
                .as_ref(),
            Some(&pass)
        );

        let dbg = format!("{store:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(pwd.expose_secret()));
        assert!(!dbg.contains(pass.expose_secret()));

        assert!(store.delete_password(conn).unwrap());
        assert!(!store.delete_password(conn).unwrap());
        assert_eq!(store.get_password(conn).unwrap(), None);
        assert!(store.has_any_secret(conn).unwrap());

        assert!(store.delete_all_for(conn).unwrap());
        assert!(!store.has_any_secret(conn).unwrap());
        assert!(store.is_empty().unwrap());
    }

    #[test]
    fn map_keyring_error_never_leaks_secret_bytes() {
        let secret = "K9p!RawSecretPayload_9823748923";
        let raw_bytes = secret.as_bytes().to_vec();

        let bad_enc = map_keyring_error("get_secret", keyring::Error::BadEncoding(raw_bytes));
        let bad_fmt = map_keyring_error(
            "get_secret",
            keyring::Error::BadDataFormat(
                secret.as_bytes().to_vec(),
                Box::new(std::io::Error::other("corrupt")),
            ),
        );
        let invalid = map_keyring_error(
            "set_secret",
            keyring::Error::Invalid("password".into(), format!("rejected value {secret}")),
        );
        let platform = map_keyring_error(
            "set_secret",
            keyring::Error::PlatformFailure(Box::new(std::io::Error::other(format!(
                "keychain rejected {secret}"
            )))),
        );
        let no_access = map_keyring_error(
            "get_secret",
            keyring::Error::NoStorageAccess(Box::new(std::io::Error::other(format!(
                "locked while reading {secret}"
            )))),
        );

        for err in [bad_enc, bad_fmt, invalid, platform, no_access] {
            let disp = format!("{err}");
            let dbg = format!("{err:?}");
            assert!(!disp.contains(secret), "Display 泄露了凭据：{disp}");
            assert!(!dbg.contains(secret), "Debug 泄露了凭据：{dbg}");
        }
    }

    #[test]
    fn keyring_account_key_only_contains_uuid_and_slot() {
        let conn = ConnectionRef::generate();
        let key = keyring_account_key(conn, SecretKind::Password);
        assert_eq!(key, format!("conn:{}:password", conn.id));
    }
}
