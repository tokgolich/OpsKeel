//! SSH `known_hosts` 主机密钥严格校验与 SHA-256 指纹提取。
//!
//! 安全约束（ADR-002 §2.3）：
//! - 默认策略 [`HostKeyPolicy::Strict`] 拒绝所有未知与已变更的主机密钥，
//!   并在 [`ConnError::SshHostKeyUntrusted`] 中返回精确算法名与 `SHA256:...` 指纹供人工核验；
//! - 支持标准 OpenSSH `known_hosts` 格式（明文主机、`[host]:port`、逗号多主机、以及 `|1|...` HMAC-SHA1 哈希主机）。

use std::fmt;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// `known_hosts` 单文件安全读取上限（16 MiB，防止畸形或特殊设备文件引发 OOM）。
const MAX_KNOWN_HOSTS_BYTES: u64 = 16 * 1024 * 1024;

use russh::keys::{
    HashAlg, PublicKey, check_known_hosts_path, known_hosts, parse_public_key_base64,
};
use serde::{Deserialize, Serialize};

use crate::error::{ConnError, HostKeyRejectReason, sanitize_message};

/// 供人工核验回调展示的远端主机公钥信息（仅含公钥与指纹，绝不含私密材料）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostKeyInfo {
    /// 目标主机名或 IP。
    pub host: String,
    /// 目标端口。
    pub port: u16,
    /// 公钥算法名（如 `ssh-ed25519`、`ssh-rsa`）。
    pub algorithm: String,
    /// 公钥 SHA-256 指纹（如 `SHA256:...`）。
    pub fingerprint: String,
    /// OpenSSH 单行公钥文本（便于人工核对或批准后写入 `known_hosts`）。
    pub openssh_public_key: String,
    /// 若在 `known_hosts` 中未命中或冲突，对应的拒绝原因。
    pub reject_reason: HostKeyRejectReason,
}

/// 交互式主机密钥人工确认回调（例如桌面端弹窗展示指纹后由人工点击信任）。
pub trait HostKeyVerifier: Send + Sync {
    /// 返回 `true` 表示人工确认接受本次主机密钥，返回 `false` 表示拒绝。
    fn verify(&self, info: &HostKeyInfo) -> bool;
}

/// SSH 主机密钥校验策略。
#[derive(Clone)]
pub enum HostKeyPolicy {
    /// 严格校验 `known_hosts`（默认）：未知与变更密钥一律拒绝并返回指纹。
    Strict {
        /// 可选自定义 `known_hosts` 文件路径；为 `None` 时使用 `~/.ssh/known_hosts`。
        known_hosts_path: Option<PathBuf>,
    },
    /// 严格匹配预置 SHA-256 指纹白名单（如 `"SHA256:..."`）。
    PinnedFingerprints(Vec<String>),
    /// 先严格查 `known_hosts`，若未命中则回调人工核验；遇密钥变更默认拒绝（除非回调显式处理）。
    KnownHostsOrCallback {
        /// 可选自定义 `known_hosts` 文件路径。
        known_hosts_path: Option<PathBuf>,
        /// 人工确认回调。
        verifier: Arc<dyn HostKeyVerifier>,
    },
}

impl Default for HostKeyPolicy {
    fn default() -> Self {
        Self::Strict {
            known_hosts_path: None,
        }
    }
}

impl fmt::Debug for HostKeyPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostKeyPolicy::Strict { known_hosts_path } => f
                .debug_struct("HostKeyPolicy::Strict")
                .field("known_hosts_path", known_hosts_path)
                .finish(),
            HostKeyPolicy::PinnedFingerprints(fps) => f
                .debug_struct("HostKeyPolicy::PinnedFingerprints")
                .field("count", &fps.len())
                .finish(),
            HostKeyPolicy::KnownHostsOrCallback {
                known_hosts_path, ..
            } => f
                .debug_struct("HostKeyPolicy::KnownHostsOrCallback")
                .field("known_hosts_path", known_hosts_path)
                .finish(),
        }
    }
}

/// 推导当前用户默认 `~/.ssh/known_hosts` 路径（兼容 macOS / Linux / Windows）。
pub fn default_known_hosts_path() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(|home| PathBuf::from(home).join(".ssh").join("known_hosts"))
}

/// 计算 SSH 公钥的 OpenSSH 规范 SHA-256 指纹（如 `SHA256:...`）。
pub fn public_key_fingerprint_sha256(pubkey: &PublicKey) -> String {
    pubkey.fingerprint(HashAlg::Sha256).to_string()
}

/// 按给定 [`HostKeyPolicy`] 校验远端服务端公钥；未通过时返回含算法与 SHA-256 指纹的 [`ConnError::SshHostKeyUntrusted`]。
pub fn verify_host_key(
    host: &str,
    port: u16,
    pubkey: &PublicKey,
    policy: &HostKeyPolicy,
) -> Result<(), ConnError> {
    let algorithm = pubkey.algorithm().as_str().to_owned();
    let fingerprint = public_key_fingerprint_sha256(pubkey);

    match policy {
        HostKeyPolicy::Strict { known_hosts_path } => {
            let path = resolve_known_hosts_path(known_hosts_path.as_deref())?;
            verify_known_hosts_file(host, port, pubkey, &path)
        }
        HostKeyPolicy::PinnedFingerprints(allowed) => {
            if allowed.iter().any(|fp| fp.trim() == fingerprint) {
                Ok(())
            } else {
                Err(ConnError::SshHostKeyUntrusted {
                    host: host.to_owned(),
                    port,
                    algorithm,
                    fingerprint,
                    reason: HostKeyRejectReason::Unknown,
                })
            }
        }
        HostKeyPolicy::KnownHostsOrCallback {
            known_hosts_path,
            verifier,
        } => {
            let path = resolve_known_hosts_path(known_hosts_path.as_deref())?;
            match verify_known_hosts_file(host, port, pubkey, &path) {
                Ok(()) => Ok(()),
                Err(ConnError::SshHostKeyUntrusted { reason, .. }) => {
                    let openssh_public_key = pubkey.to_openssh().unwrap_or_default();
                    let info = HostKeyInfo {
                        host: host.to_owned(),
                        port,
                        algorithm: algorithm.clone(),
                        fingerprint: fingerprint.clone(),
                        openssh_public_key,
                        reject_reason: reason,
                    };
                    if verifier.verify(&info) {
                        Ok(())
                    } else {
                        Err(ConnError::SshHostKeyUntrusted {
                            host: host.to_owned(),
                            port,
                            algorithm,
                            fingerprint,
                            reason,
                        })
                    }
                }
                Err(other) => Err(other),
            }
        }
    }
}

/// 针对指定 `known_hosts` 文件执行严格校验：
/// - 命中相同主机与完全一致公钥 → `Ok(())`；
/// - 命中相同主机但记录的公钥均不匹配 → `Err(SshHostKeyUntrusted { reason: Changed { line } })`；
/// - 文件不存在或未收录该主机 → `Err(SshHostKeyUntrusted { reason: Unknown })`。
pub fn verify_known_hosts_file(
    host: &str,
    port: u16,
    pubkey: &PublicKey,
    path: &Path,
) -> Result<(), ConnError> {
    let algorithm = pubkey.algorithm().as_str().to_owned();
    let fingerprint = public_key_fingerprint_sha256(pubkey);

    let file = match File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(ConnError::SshHostKeyUntrusted {
                host: host.to_owned(),
                port,
                algorithm,
                fingerprint,
                reason: HostKeyRejectReason::Unknown,
            });
        }
        Err(err) => {
            return Err(ConnError::SshConnectFailed {
                detail: sanitize_message(
                    &format!("无法读取 known_hosts 文件 '{}'：{err}", path.display()),
                    &[],
                ),
            });
        }
    };

    let mut bounded = file.take(MAX_KNOWN_HOSTS_BYTES + 1);
    let mut raw_buf = Vec::new();
    bounded
        .read_to_end(&mut raw_buf)
        .map_err(|err| ConnError::SshConnectFailed {
            detail: sanitize_message(
                &format!("读取 known_hosts 文件 '{}' 失败：{err}", path.display()),
                &[],
            ),
        })?;
    if raw_buf.len() as u64 > MAX_KNOWN_HOSTS_BYTES {
        return Err(ConnError::SshConnectFailed {
            detail: format!(
                "known_hosts 文件 '{}' 超过安全读取上限（{} 字节）",
                path.display(),
                MAX_KNOWN_HOSTS_BYTES
            ),
        });
    }

    let reader = BufReader::new(raw_buf.as_slice());
    let mut matched_valid = false;
    let mut host_matched_line: Option<usize> = None;
    let mut has_hashed_entries = false;

    for (idx, line_res) in reader.lines().enumerate() {
        let line_no = idx + 1;
        let line = line_res.map_err(|err| ConnError::SshConnectFailed {
            detail: sanitize_message(
                &format!("读取 known_hosts 文件第 {line_no} 行失败：{err}"),
                &[],
            ),
        })?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // 处理 @cert-authority / @revoked 标记行：@revoked 拥有最高优先级，即便前面出现过
        // 普通信任行也必须完整扫描完文件再放行，防止后续吊销条目被短路绕过。
        let mut parts = trimmed.split_whitespace();
        let Some(first) = parts.next() else {
            continue;
        };
        let (marker, hosts_field) = if first.starts_with('@') {
            let Some(h) = parts.next() else {
                continue;
            };
            (Some(first), h)
        } else {
            (None, first)
        };
        let Some(_key_type) = parts.next() else {
            continue;
        };
        let Some(key_b64) = parts.next() else {
            continue;
        };

        if hosts_field.starts_with("|1|") {
            has_hashed_entries = true;
            continue;
        }

        if !matches_plain_known_host(host, port, hosts_field) {
            continue;
        }

        let Ok(recorded) = parse_public_key_base64(key_b64) else {
            continue;
        };

        if marker.is_some_and(|m| m.eq_ignore_ascii_case("@revoked")) {
            if recorded == *pubkey {
                return Err(ConnError::SshHostKeyUntrusted {
                    host: host.to_owned(),
                    port,
                    algorithm,
                    fingerprint,
                    reason: HostKeyRejectReason::Changed {
                        line: Some(line_no),
                    },
                });
            }
            continue;
        }
        if marker.is_some() {
            continue;
        }

        if recorded == *pubkey {
            matched_valid = true;
        } else if host_matched_line.is_none() {
            host_matched_line = Some(line_no);
        }
    }

    if matched_valid {
        return Ok(());
    }

    // 若文件中存在 `|1|...` HMAC-SHA1 哈希主机项，进一步委托 `russh::keys::check_known_hosts_path` 校验。
    if has_hashed_entries {
        match check_known_hosts_path(host, port, pubkey, path) {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(russh::keys::Error::KeyChanged { line }) => {
                return Err(ConnError::SshHostKeyUntrusted {
                    host: host.to_owned(),
                    port,
                    algorithm,
                    fingerprint,
                    reason: HostKeyRejectReason::Changed { line: Some(line) },
                });
            }
            Err(_) => {}
        }
    }

    let reason = match host_matched_line {
        Some(line) => HostKeyRejectReason::Changed { line: Some(line) },
        None => HostKeyRejectReason::Unknown,
    };

    Err(ConnError::SshHostKeyUntrusted {
        host: host.to_owned(),
        port,
        algorithm,
        fingerprint,
        reason,
    })
}

/// 在人工显式核对指纹并确认后，将主机公钥追加写入指定 `known_hosts` 文件。
pub fn record_known_host(
    host: &str,
    port: u16,
    pubkey: &PublicKey,
    path: Option<&Path>,
) -> Result<(), ConnError> {
    let target_path = resolve_known_hosts_path(path)?;
    known_hosts::learn_known_hosts_path(host, port, pubkey, &target_path).map_err(|err| {
        ConnError::SshConnectFailed {
            detail: sanitize_message(
                &format!(
                    "写入 known_hosts 文件 '{}' 失败：{err}",
                    target_path.display()
                ),
                &[],
            ),
        }
    })
}

fn resolve_known_hosts_path(custom: Option<&Path>) -> Result<PathBuf, ConnError> {
    match custom {
        Some(p) => Ok(p.to_path_buf()),
        None => default_known_hosts_path().ok_or_else(|| ConnError::InvalidConfig {
            detail: "无法定位默认 ~/.ssh/known_hosts 路径（未找到 HOME 或 USERPROFILE 环境变量）"
                .into(),
        }),
    }
}

fn matches_plain_known_host(host: &str, port: u16, hosts_field: &str) -> bool {
    let bracketed = format!("[{host}]:{port}");
    for entry in hosts_field.split(',') {
        let entry = entry.trim();
        if entry.is_empty() || entry.starts_with('!') {
            continue;
        }
        if port == 22 {
            if entry.eq_ignore_ascii_case(host) || entry.eq_ignore_ascii_case(&bracketed) {
                return true;
            }
        } else if entry.eq_ignore_ascii_case(&bracketed) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use opskeel_core::Uuid;
    use russh::keys::PrivateKey;
    use russh::keys::ssh_key::private::Ed25519Keypair;

    fn gen_ed25519_pubkey(seed_byte: u8) -> PublicKey {
        let seed = [seed_byte; 32];
        let kp = Ed25519Keypair::from_seed(&seed);
        let priv_key = PrivateKey::from(kp);
        priv_key.public_key().clone()
    }

    #[test]
    fn known_hosts_rejects_unknown_and_changed_and_accepts_recorded_key() {
        let dir = std::env::temp_dir().join(format!("opskeel-kh-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let kh_path = dir.join("known_hosts");

        let key_a = gen_ed25519_pubkey(0x11);
        let key_b = gen_ed25519_pubkey(0x22);
        let fp_a = public_key_fingerprint_sha256(&key_a);
        let fp_b = public_key_fingerprint_sha256(&key_b);
        assert!(fp_a.starts_with("SHA256:"));
        assert_ne!(fp_a, fp_b);

        // 1. 未知主机应返回 Unknown + 准确指纹。
        let err_unknown = verify_known_hosts_file("127.0.0.1", 2222, &key_a, &kh_path).unwrap_err();
        assert!(matches!(
            err_unknown,
            ConnError::SshHostKeyUntrusted {
                port: 2222,
                reason: HostKeyRejectReason::Unknown,
                ref fingerprint,
                ..
            } if fingerprint == &fp_a
        ));

        // 2. 人工确认写入 known_hosts 后应放行。
        record_known_host("127.0.0.1", 2222, &key_a, Some(&kh_path)).unwrap();
        verify_known_hosts_file("127.0.0.1", 2222, &key_a, &kh_path).unwrap();

        // 3. 服务端更换/篡改密钥后应明确拒绝并标记 Changed + 新密钥指纹。
        let err_changed = verify_known_hosts_file("127.0.0.1", 2222, &key_b, &kh_path).unwrap_err();
        assert!(matches!(
            err_changed,
            ConnError::SshHostKeyUntrusted {
                port: 2222,
                reason: HostKeyRejectReason::Changed { line: Some(_) },
                ref fingerprint,
                ..
            } if fingerprint == &fp_b
        ));

        // 4. 在已有信任行之后追加 @revoked 吊销行时，仍必须拒绝该公钥。
        let revoked_line = format!(
            "\n@revoked [127.0.0.1]:2222 {}\n",
            key_a.to_openssh().unwrap()
        );
        let mut content = std::fs::read_to_string(&kh_path).unwrap();
        content.push_str(&revoked_line);
        std::fs::write(&kh_path, content).unwrap();
        let err_revoked = verify_known_hosts_file("127.0.0.1", 2222, &key_a, &kh_path).unwrap_err();
        assert!(matches!(
            err_revoked,
            ConnError::SshHostKeyUntrusted {
                reason: HostKeyRejectReason::Changed { line: Some(_) },
                ..
            }
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
