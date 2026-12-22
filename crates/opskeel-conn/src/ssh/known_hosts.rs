//! SSH `known_hosts` 主机密钥严格校验与 SHA-256 指纹提取。
//!
//! 安全约束（ADR-002 §2.3）：
//! - 默认策略 [`HostKeyPolicy::Strict`] 拒绝所有未知与已变更的主机密钥，
//!   并在 [`ConnError::SshHostKeyUntrusted`] 中返回精确算法名与 `SHA256:...` 指纹供人工核验；
//! - 全量基于已限额读入内存的字节（上限 16 MiB）单遍解析，绝不二次读盘绕过上限；
//! - 完整支持 OpenSSH `known_hosts` 规范：明文主机、`[host]:port`、`*`/`?` 通配符、`!` 否定模式、
//!   逗号多主机、`@revoked` / `@cert-authority`、Tab/空格分隔以及 `|1|<salt>|<hash>` HMAC-SHA1 哈希主机；
//! - `@revoked` 拥有最高优先级（无论明文、通配符还是哈希，且无论位于信任行之前或之后），绝不被提前短路绕过；
//! - 单行格式异常仅跳过该行，绝不中断后续条目解析或把密钥变更降级为 `Unknown`。

use std::fmt;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use russh::keys::{HashAlg, PublicKey, known_hosts, parse_public_key_base64};
use serde::{Deserialize, Serialize};

use crate::error::{ConnError, HostKeyRejectReason, sanitize_message};

/// `known_hosts` 单文件安全读取上限（16 MiB，防止畸形或特殊设备文件引发 OOM）。
const MAX_KNOWN_HOSTS_BYTES: u64 = 16 * 1024 * 1024;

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

/// 针对指定 `known_hosts` 文件执行严格校验（单次限额读入内存全量解析）：
/// - 命中任意 `@revoked`（明文 / `*`/`?` 通配符 / `|1|...` 哈希）且公钥一致 → 立即返回 `Changed`；
/// - 无吊销且命中相同主机与一致公钥 → `Ok(())`；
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

    verify_known_hosts_bytes(host, port, pubkey, &raw_buf)
}

/// 基于已限额读入内存的 `known_hosts` 字节内容执行单遍完整解析与校验。
fn verify_known_hosts_bytes(
    host: &str,
    port: u16,
    pubkey: &PublicKey,
    raw_buf: &[u8],
) -> Result<(), ConnError> {
    let algorithm = pubkey.algorithm().as_str().to_owned();
    let fingerprint = public_key_fingerprint_sha256(pubkey);

    let mut reader = BufReader::new(raw_buf);
    let mut line_bytes = Vec::new();
    let mut line_no = 0usize;
    let mut matched_valid = false;
    let mut host_matched_line: Option<usize> = None;

    loop {
        line_bytes.clear();
        let n = reader.read_until(b'\n', &mut line_bytes).map_err(|err| {
            ConnError::SshConnectFailed {
                detail: sanitize_message(&format!("解析 known_hosts 失败：{err}"), &[]),
            }
        })?;
        if n == 0 {
            break;
        }
        line_no += 1;

        // 单行若含非 UTF-8 字节仅跳过该行，不中断其余合法条目。
        let Ok(line) = std::str::from_utf8(&line_bytes) else {
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // 支持空格与 Tab 分隔符（`split_whitespace` 天然兼容空格与 `\t`）。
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

        if !matches_known_host_field(host, port, hosts_field) {
            continue;
        }

        let Ok(recorded) = parse_public_key_base64(key_b64) else {
            continue;
        };

        // `@revoked` 拥有绝对最高优先级：无论明文、通配符（如 `@revoked *`）或哈希（如 `@revoked |1|...`），
        // 亦无论其出现在普通信任行之前还是之后，命中即立即拒绝。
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
            // 例如 `@cert-authority` 暂不作为普通主机密钥放行，跳过且不中断后续行。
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

/// 匹配 OpenSSH `known_hosts` 主机字段（逗号分隔）：
/// - 支持 `!pattern` 否定模式（任一否定模式命中则整行不匹配）；
/// - 支持 `|1|<base64_salt>|<base64_hmac_sha1>` 哈希主机；
/// - 支持 `*` / `?` 通配符（ASCII 大小写不敏感）与 `[host]:port` 端口限定格式。
fn matches_known_host_field(host: &str, port: u16, hosts_field: &str) -> bool {
    let mut positive_matched = false;
    for raw_pat in hosts_field.split(',') {
        let pat = raw_pat.trim();
        if pat.is_empty() {
            continue;
        }
        if let Some(neg_pat) = pat.strip_prefix('!') {
            if !neg_pat.is_empty() && matches_single_host_pattern(host, port, neg_pat) {
                return false;
            }
        } else if matches_single_host_pattern(host, port, pat) {
            positive_matched = true;
        }
    }
    positive_matched
}

/// 匹配单条主机模式（哈希项或通配符/明文项）。
fn matches_single_host_pattern(host: &str, port: u16, pattern: &str) -> bool {
    if pattern.starts_with("|1|") {
        return matches_hashed_host_entry(host, port, pattern);
    }

    let bracketed = format!("[{host}]:{port}");
    if port == 22 {
        wildcard_match_ascii_ci(pattern, host) || wildcard_match_ascii_ci(pattern, &bracketed)
    } else if pattern.starts_with('[') {
        wildcard_match_ascii_ci(pattern, &bracketed)
    } else if pattern == "*" {
        // OpenSSH 规范中 `@revoked * <key>` 或裸 `*` 匹配任意主机与任意端口。
        true
    } else {
        // 非 22 端口仅允许带 `[host]:port` 显式端口的模式匹配（避免裸域名跨端口误匹配），
        // 但若通配模式形如 `*:2222` 或包含 `]:`，仍按 `[host]:port` 匹配。
        if pattern.contains("]:") {
            wildcard_match_ascii_ci(pattern, &bracketed)
        } else {
            false
        }
    }
}

/// 校验 OpenSSH `|1|<base64_salt>|<base64_hmac_sha1>` 哈希主机项。
///
/// 遵循 OpenSSH `hostfile.c` 规范：
/// - 标准端口 22 校验 `host`（及兼容 `[host]:22`）；
/// - 非 22 端口校验 `[host]:{port}`。
fn matches_hashed_host_entry(host: &str, port: u16, entry: &str) -> bool {
    let Some(rest) = entry.strip_prefix("|1|") else {
        return false;
    };
    let Some((salt_b64, digest_b64)) = rest.split_once('|') else {
        return false;
    };
    if digest_b64.contains('|') {
        return false;
    }
    let Ok(salt) = BASE64_STD.decode(salt_b64) else {
        return false;
    };
    let Ok(expected) = BASE64_STD.decode(digest_b64) else {
        return false;
    };
    if salt.is_empty() || expected.len() != 20 {
        return false;
    }

    let bracketed = format!("[{host}]:{port}");
    if port == 22 {
        constant_time_eq_20(&hmac_sha1(&salt, host.as_bytes()), &expected)
            || constant_time_eq_20(&hmac_sha1(&salt, bracketed.as_bytes()), &expected)
    } else {
        constant_time_eq_20(&hmac_sha1(&salt, bracketed.as_bytes()), &expected)
    }
}

fn constant_time_eq_20(a: &[u8; 20], b: &[u8]) -> bool {
    if b.len() != 20 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..20 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// 线性时间通配符匹配（`*` 匹配任意 0+ 字符，`?` 匹配任意单个字符，ASCII 大小写不敏感，无回溯 ReDoS）。
fn wildcard_match_ascii_ci(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.chars().map(|c| c.to_ascii_lowercase()).collect();
    let txt: Vec<char> = text.chars().map(|c| c.to_ascii_lowercase()).collect();

    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < txt.len() {
        if pi < pat.len() && (pat[pi] == '?' || pat[pi] == txt[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < pat.len() && pat[pi] == '*' {
        pi += 1;
    }
    pi == pat.len()
}

/// 标准 RFC 2104 HMAC-SHA1（专用于解析 OpenSSH `known_hosts` `|1|...` 哈希主机项，零新增依赖、零 `unsafe`）。
fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; 20] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = sha1_digest(key);
        key_block[..20].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner_input = Vec::with_capacity(BLOCK_SIZE + message.len());
    inner_input.extend_from_slice(&ipad);
    inner_input.extend_from_slice(message);
    let inner_hash = sha1_digest(&inner_input);

    let mut outer_input = [0u8; BLOCK_SIZE + 20];
    outer_input[..BLOCK_SIZE].copy_from_slice(&opad);
    outer_input[BLOCK_SIZE..].copy_from_slice(&inner_hash);
    sha1_digest(&outer_input)
}

/// 标准 FIPS 180-4 SHA-1 摘要计算（仅用于 OpenSSH `known_hosts` `|1|...` 规范兼容）。
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let (chunks, _) = padded.as_chunks::<64>();
    for chunk in chunks {
        let mut w = [0u32; 80];
        let (words, _) = chunk.as_chunks::<4>();
        for (i, word) in words.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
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

    fn format_hashed_host(host: &str, port: u16, salt: &[u8]) -> String {
        let target = if port == 22 {
            host.to_owned()
        } else {
            format!("[{host}]:{port}")
        };
        let mac = hmac_sha1(salt, target.as_bytes());
        format!("|1|{}|{}", BASE64_STD.encode(salt), BASE64_STD.encode(mac))
    }

    #[test]
    fn hmac_sha1_matches_rfc2202_test_vectors() {
        // RFC 2202 Test Case 1: key = 0x0b * 20, data = "Hi There"
        let mac1 = hmac_sha1(&[0x0bu8; 20], b"Hi There");
        assert_eq!(
            mac1,
            [
                0xb6, 0x17, 0x31, 0x86, 0x55, 0x05, 0x72, 0x64, 0xe2, 0x8b, 0xc0, 0xb6, 0xfb, 0x37,
                0x8c, 0x8e, 0xf1, 0x46, 0xbe, 0x00
            ]
        );

        // RFC 2202 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac2 = hmac_sha1(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            mac2,
            [
                0xef, 0xfc, 0xdf, 0x6a, 0xe5, 0xeb, 0x2f, 0xa2, 0xd2, 0x74, 0x16, 0xd5, 0xf1, 0x84,
                0xdf, 0x9c, 0x25, 0x9a, 0x7c, 0x79
            ]
        );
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

    #[test]
    fn known_hosts_enforces_wildcard_hashed_revoked_negation_and_tab_resilience() {
        let key_a = gen_ed25519_pubkey(0x31);
        let key_b = gen_ed25519_pubkey(0x32);
        let key_c = gen_ed25519_pubkey(0x33);
        let open_a = key_a.to_openssh().unwrap();
        let open_b = key_b.to_openssh().unwrap();
        let open_c = key_c.to_openssh().unwrap();

        // 1. `@revoked * <key>` 即使位于普通信任行之后也必须拦截，不得绕过。
        let content_wildcard_revoked = format!(
            "[127.0.0.1]:2222 {open_a}\n\
             @revoked * {open_a}\n"
        );
        let err1 = verify_known_hosts_bytes(
            "127.0.0.1",
            2222,
            &key_a,
            content_wildcard_revoked.as_bytes(),
        )
        .unwrap_err();
        assert!(matches!(
            err1,
            ConnError::SshHostKeyUntrusted {
                reason: HostKeyRejectReason::Changed { line: Some(2) },
                ..
            }
        ));

        // 2. `@revoked |1|... <key>` 与普通信任行共存时，同样必须拦截。
        let hashed_host = format_hashed_host("127.0.0.1", 2222, b"salt-revoked-1234567");
        let content_hashed_revoked = format!(
            "[127.0.0.1]:2222 {open_a}\n\
             @revoked {hashed_host} {open_a}\n"
        );
        let err2 =
            verify_known_hosts_bytes("127.0.0.1", 2222, &key_a, content_hashed_revoked.as_bytes())
                .unwrap_err();
        assert!(matches!(
            err2,
            ConnError::SshHostKeyUntrusted {
                reason: HostKeyRejectReason::Changed { line: Some(2) },
                ..
            }
        ));

        // 3. 通配符 `?`/`*` 与 `!` 否定模式：被 `!` 排除的主机不命中该行。
        let content_negation = format!(
            "!bad.prod.local,*.prod.local {open_a}\n\
             web-?.staging.local {open_b}\n"
        );
        verify_known_hosts_bytes("api.prod.local", 22, &key_a, content_negation.as_bytes())
            .unwrap();
        let err_neg =
            verify_known_hosts_bytes("bad.prod.local", 22, &key_a, content_negation.as_bytes())
                .unwrap_err();
        assert!(matches!(
            err_neg,
            ConnError::SshHostKeyUntrusted {
                reason: HostKeyRejectReason::Unknown,
                ..
            }
        ));
        verify_known_hosts_bytes(
            "web-1.staging.local",
            22,
            &key_b,
            content_negation.as_bytes(),
        )
        .unwrap();

        // 4. 混含 `@revoked`、Tab 分隔、`@cert-authority` 与畸形行时，`|1|...` 哈希项仍能准确放行与报 Changed（绝不降级 Unknown）。
        let hashed_target = format_hashed_host("10.0.0.8", 2200, b"salt-target-01234567");
        let mixed = format!(
            "@cert-authority *.corp.local {open_c}\n\
             @revoked\told.host\t{open_c}\n\
             malformed_line_without_key\n\
             {hashed_target}\t{open_a}\n"
        );
        verify_known_hosts_bytes("10.0.0.8", 2200, &key_a, mixed.as_bytes()).unwrap();
        let err_hashed_changed =
            verify_known_hosts_bytes("10.0.0.8", 2200, &key_b, mixed.as_bytes()).unwrap_err();
        assert!(matches!(
            err_hashed_changed,
            ConnError::SshHostKeyUntrusted {
                reason: HostKeyRejectReason::Changed { line: Some(4) },
                ..
            }
        ));
    }
}
