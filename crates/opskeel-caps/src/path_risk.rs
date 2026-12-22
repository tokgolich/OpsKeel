//! 路径分类与读写敏感度判定（与 `opskeel-risk/src/paths.rs` 规则对齐，零跨 crate 违规依赖）。
//!
//! 供 `sftp_caps` 与 `ssh_caps` 共用：
//! - 支持相对 `$HOME` 路径（如 `.ssh/authorized_keys`、`./.ssh/config`、`.env.production`）与绝对路径规范化；
//! - 按路径段精确识别 `.ssh`/`.aws`/`.kube`/`.gnupg`/`.docker`/`.azure`、系统关键目录、设备路径与常见凭据材料。

/// 路径分类（用于写入与工作目录高危判定）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathKind {
    /// 根目录 `/`（含 `/*` 等）。
    Root,
    /// 块设备等真实设备（`/dev/sda` 等，不含 `/dev/null` 等无害伪设备）。
    Device,
    /// 无害伪设备（`/dev/null`、`/dev/zero` 等）。
    NullDevice,
    /// 系统或核心数据目录（`/etc`、`/boot`、`/usr`、`/bin`、`/sbin`、`/lib*`、`/root`、`/sys`、`/proc`、`/var/lib/{mysql,postgresql,pgsql,redis}` 等）。
    SystemCritical,
    /// 凭据 / SSH / 云配置目录（任意绝对或相对路径包含 `.ssh`、`.aws`、`.kube`、`.gnupg`、`.docker`、`.azure`）。
    CredentialDir,
    /// 其他普通路径。
    Normal,
}

/// 读取敏感度等级（对齐 ADR-001 §2.1 #2 与 `opskeel-risk/src/paths.rs`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum PathReadSensitivity {
    /// 普通非敏感路径（如 `/var/log/nginx/error.log`、`app.conf`）。
    Normal,
    /// 一般敏感目录或配置（如 `/etc`、`/root`、`.ssh/config`、`/var/lib/mysql`、历史文件）。
    Sensitive,
    /// 明确凭据、私钥或口令库材料（如 `/etc/shadow`、`.ssh/id_ecdsa`、`*.key`、`.env.production`、`/proc/self/environ`、`.pgpass` 等）。
    Credential,
}

const CRITICAL_TOP: &[&str] = &[
    "bin",
    "boot",
    "etc",
    "lib",
    "lib32",
    "lib64",
    "libx32",
    "sbin",
    "usr",
    "proc",
    "sys",
    "root",
    "system",
    "library",
    "applications",
];

const HARMLESS_DEV: &[&str] = &[
    "null", "zero", "stdout", "stderr", "stdin", "tty", "random", "urandom", "fd",
];

const SENSITIVE_DIRS: &[&str] = &[".ssh", ".aws", ".kube", ".gnupg", ".docker", ".azure"];

const SENSITIVE_HISTORY_FILES: &[&str] = &[
    ".bash_history",
    ".zsh_history",
    ".mysql_history",
    ".psql_history",
];

const CREDENTIAL_FILES: &[&str] = &[
    ".env",
    ".pgpass",
    ".my.cnf",
    ".netrc",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
    ".htpasswd",
    "shadow",
    "shadow-",
    "gshadow",
    "gshadow-",
    "master.passwd",
    "opasswd",
    "credentials",
    "credentials.json",
    "master.key",
    "vault.key",
];

const CREDENTIAL_EXTS: &[&str] = &[
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".kdbx",
    ".keystore",
    ".jks",
    ".keytab",
    ".ppk",
    ".pkcs12",
];

fn normalize_slashes(p: &str) -> String {
    p.trim().replace('\\', "/")
}

/// 解析规范化路径分段（小写）；若相对路径通过 `..` 跳出起点返回 `None`。
/// 绝对路径中多余 `..` 停在根目录（与 POSIX 内核一致）。
fn normalized_components(p: &str) -> Option<Vec<String>> {
    let absolute = p.starts_with('/');
    let mut out: Vec<String> = Vec::new();
    for seg in p.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if out.pop().is_none() && !absolute {
                return None;
            }
            continue;
        }
        out.push(seg.to_ascii_lowercase());
    }
    Some(out)
}

fn raw_segments_lower(p: &str) -> Vec<String> {
    p.split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(str::to_ascii_lowercase)
        .collect()
}

/// 分类写入或工作目录路径风险类别。
pub(crate) fn classify_path_kind(raw: &str) -> PathKind {
    let p = normalize_slashes(raw);
    if p.is_empty() {
        return PathKind::Normal;
    }

    let raw_segs = raw_segments_lower(&p);
    let norm = normalized_components(&p);
    let comps = norm.as_deref().unwrap_or(&[]);

    // 1. 绝对路径下的根、设备与系统关键目录检查
    if p.starts_with('/') {
        let first = comps.first().map(String::as_str);
        let second = comps.get(1).map(String::as_str);
        let third = comps.get(2).map(String::as_str);
        match (first, comps.len()) {
            (None, _) => return PathKind::Root,
            (Some("dev"), 1) => return PathKind::SystemCritical,
            (Some("dev"), _) => {
                if second.is_some_and(|s| HARMLESS_DEV.contains(&s)) {
                    return PathKind::NullDevice;
                }
                return PathKind::Device;
            }
            (Some(f), _) if CRITICAL_TOP.contains(&f) => return PathKind::SystemCritical,
            (Some("var"), _)
                if second == Some("lib")
                    && matches!(third, Some("mysql" | "postgresql" | "pgsql" | "redis")) =>
            {
                return PathKind::SystemCritical;
            }
            _ => {}
        }
    }

    // 2. 任意绝对或相对路径中含凭据/SSH/云配置目录段（如 `.ssh/authorized_keys`、`~/.ssh/config`、`./.aws/credentials`）
    if comps.iter().any(|c| SENSITIVE_DIRS.contains(&c.as_str()))
        || raw_segs
            .iter()
            .any(|c| SENSITIVE_DIRS.contains(&c.as_str()))
    {
        return PathKind::CredentialDir;
    }

    // 3. 相对路径通过 `..` 跳出且目标包含系统关键目录段（如 `../../etc/nginx.conf`）
    if norm.is_none() && raw_segs.iter().any(|c| CRITICAL_TOP.contains(&c.as_str())) {
        return PathKind::SystemCritical;
    }

    PathKind::Normal
}

/// 判断路径的读取敏感度（覆盖绝对路径、相对 `$HOME` 路径、`..` 跳出路径与全部常见凭据材料）。
pub(crate) fn path_read_sensitivity(raw: &str) -> PathReadSensitivity {
    let p = normalize_slashes(raw);
    if p.is_empty() {
        return PathReadSensitivity::Normal;
    }

    let raw_segs = raw_segments_lower(&p);
    let raw_last = raw_segs.last().map(String::as_str).unwrap_or("");
    let norm = normalized_components(&p);
    let comps = norm.as_deref().unwrap_or(&[]);

    // 1. 明确凭据 / 私钥 / 口令库材料
    let is_shadow = matches!(
        raw_last,
        "shadow" | "shadow-" | "gshadow" | "gshadow-" | "master.passwd" | "opasswd"
    ) || raw_last.starts_with("shadow*")
        || raw_last.starts_with("gshadow*");

    let in_ssh_dir = comps.iter().any(|c| c == ".ssh") || raw_segs.iter().any(|c| c == ".ssh");
    let is_ssh_private_key = !raw_last.ends_with(".pub")
        && (["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "id_xmss"]
            .iter()
            .any(|k| raw_last.starts_with(k))
            || (in_ssh_dir
                && (raw_last.starts_with("id_")
                    || raw_last == "*"
                    || (raw_last.contains("key")
                        && raw_last != "authorized_keys"
                        && raw_last != "known_hosts")))
            || (raw_last.starts_with("ssh_host_")
                && (raw_last.ends_with("_key") || raw_last.contains("_key*"))));

    let is_key_ext = CREDENTIAL_EXTS.iter().any(|e| raw_last.ends_with(e));
    let is_cred_file = CREDENTIAL_FILES.contains(&raw_last)
        || raw_last.starts_with(".env.")
        || raw_last.starts_with(".env*");

    let is_cred_dir_entry = (raw_segs.iter().any(|c| c == ".kube") && raw_last == "config")
        || (raw_segs.iter().any(|c| c == ".docker") && raw_last == "config.json")
        || (raw_segs.iter().any(|c| c == ".aws") && raw_last == "credentials")
        || (raw_segs.iter().any(|c| c == ".gnupg")
            && (raw_segs.iter().any(|c| c.starts_with("private-keys"))
                || raw_last == "secring.gpg"))
        || (comps.len() >= 3 && comps[0] == "etc" && comps[1] == "ssl" && comps[2] == "private")
        || (comps.len() >= 3
            && comps[0] == "etc"
            && comps[1] == "letsencrypt"
            && matches!(comps[2].as_str(), "live" | "archive"));

    let is_proc_secret = p.starts_with('/')
        && comps.first().map(String::as_str) == Some("proc")
        && (raw_segs.iter().any(|c| c == "environ" || c == "mem")
            || comps.get(1).map(String::as_str) == Some("kcore"));

    if is_shadow
        || is_ssh_private_key
        || is_key_ext
        || is_cred_file
        || is_cred_dir_entry
        || is_proc_secret
    {
        return PathReadSensitivity::Credential;
    }

    // 2. 一般敏感目录 / 配置 / 数据库数据目录 / 块设备 / 历史记录
    if p.starts_with('/') {
        let first = comps.first().map(String::as_str);
        let second = comps.get(1).map(String::as_str);
        let third = comps.get(2).map(String::as_str);
        match first {
            None | Some("etc") | Some("root") => return PathReadSensitivity::Sensitive,
            Some("var")
                if second == Some("lib")
                    && matches!(third, Some("mysql" | "postgresql" | "pgsql" | "redis")) =>
            {
                return PathReadSensitivity::Sensitive;
            }
            _ => {}
        }
        if classify_path_kind(&p) == PathKind::Device {
            return PathReadSensitivity::Sensitive;
        }
    }

    if comps.iter().any(|c| SENSITIVE_DIRS.contains(&c.as_str()))
        || raw_segs
            .iter()
            .any(|c| SENSITIVE_DIRS.contains(&c.as_str()))
    {
        return PathReadSensitivity::Sensitive;
    }

    if norm.is_none()
        && raw_segs
            .iter()
            .any(|c| matches!(c.as_str(), "etc" | "root" | "proc"))
    {
        return PathReadSensitivity::Sensitive;
    }

    if SENSITIVE_HISTORY_FILES.contains(&raw_last) {
        return PathReadSensitivity::Sensitive;
    }

    PathReadSensitivity::Normal
}

/// 路径规范化显示文本（仅用于可读理由提示）。
pub(crate) fn display_normalized_path(raw: &str) -> String {
    let p = normalize_slashes(raw);
    let absolute = p.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if !parts.is_empty() && parts.last() != Some(&"..") {
                    parts.pop();
                } else if !absolute {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    if absolute {
        format!("/{}", parts.join("/"))
    } else if parts.is_empty() {
        ".".into()
    } else {
        parts.join("/")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_relative_ssh_and_credential_paths() {
        assert_eq!(
            classify_path_kind(".ssh/authorized_keys"),
            PathKind::CredentialDir
        );
        assert_eq!(
            classify_path_kind("./.ssh/authorized_keys"),
            PathKind::CredentialDir
        );
        assert_eq!(
            classify_path_kind("/etc/nginx.conf"),
            PathKind::SystemCritical
        );
        assert_eq!(classify_path_kind("/"), PathKind::Root);
        assert_eq!(classify_path_kind("/dev/sda"), PathKind::Device);
        assert_eq!(classify_path_kind("/dev/null"), PathKind::NullDevice);

        for cred in [
            ".ssh/id_ecdsa",
            "./.ssh/id_dsa",
            ".env.production",
            "/proc/self/environ",
            ".pgpass",
            ".netrc",
            ".git-credentials",
            ".aws/credentials",
            ".kube/config",
            ".docker/config.json",
        ] {
            assert_eq!(
                path_read_sensitivity(cred),
                PathReadSensitivity::Credential,
                "{cred} 应识别为 Credential"
            );
        }

        for sens in [".ssh", ".ssh/config", "/etc/hosts", "/root/notes.txt"] {
            assert!(
                path_read_sensitivity(sens) >= PathReadSensitivity::Sensitive,
                "{sens} 应至少识别为 Sensitive"
            );
        }

        assert_eq!(
            path_read_sensitivity("/var/log/app.log"),
            PathReadSensitivity::Normal
        );
    }
}
