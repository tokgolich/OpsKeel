//! 路径分类：判断删除 / 写入目标是否为系统或数据路径，以及读取目标是否敏感。
//!
//! 只做字符串层面的规范化（去掉 `.`、`//`，处理 `..`，通配符之后的部分视为“该目录下任意内容”），
//! 不访问文件系统，也不展开符号链接——符号链接只能由调用方在执行前另行校验（已知局限）。

/// 路径类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathClass {
    /// 根目录 `/`（含 `/*` 等通配形式）。
    Root,
    /// 系统或数据关键路径：顶层目录本身、`/etc`、`/usr`、`/var/lib/*`、用户主目录等。
    Critical,
    /// 主目录 `~` 本身。
    Home,
    /// 其他绝对路径（含 `~/xxx`）。
    Absolute,
    /// 临时目录下的路径（`/tmp/x`、`/var/tmp/x`）。
    Tmp,
    /// 通过 `..` 跳出当前目录的相对路径，实际位置未知。
    Parent,
    /// 普通相对路径。
    Relative,
    /// 块设备等真实设备（`/dev/sda`）。
    Device,
    /// 无害的伪设备（`/dev/null`、`/dev/stdout` 等）。
    NullDevice,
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

/// 规范化后的路径分量；`None` 表示通过 `..` 跳出了起点。通配符所在分量及之后的部分被丢弃。
fn components(p: &str) -> Option<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for c in p.split('/') {
        if c.is_empty() || c == "." {
            continue;
        }
        if c.contains(['*', '?', '[']) {
            break;
        }
        if c == ".." {
            out.pop()?;
            continue;
        }
        out.push(c.to_ascii_lowercase());
    }
    Some(out)
}

/// 对一个静态路径字符串分类。
pub(crate) fn classify(p: &str) -> PathClass {
    let p = p.trim();
    if p == "~" || p == "~/" || p.starts_with("~/*") {
        return PathClass::Home;
    }
    if p.starts_with('~') {
        return PathClass::Absolute;
    }
    if !p.starts_with('/') {
        return match components(p) {
            None => PathClass::Parent,
            Some(_) => PathClass::Relative,
        };
    }
    // 绝对路径中多余的 `..` 停在根目录（与内核行为一致）。
    let comps = components(p).unwrap_or_default();
    let first = comps.first().map(String::as_str);
    let second = comps.get(1).map(String::as_str);
    match (first, comps.len()) {
        (None, _) => PathClass::Root,
        (Some("dev"), 1) => PathClass::Critical,
        (Some("dev"), _) => {
            if second.is_some_and(|s| HARMLESS_DEV.contains(&s)) {
                PathClass::NullDevice
            } else {
                PathClass::Device
            }
        }
        (Some(_), 1) => PathClass::Critical,
        (Some("tmp"), _) => PathClass::Tmp,
        (Some("var") | Some("private"), 2) => PathClass::Critical,
        (Some("var") | Some("private"), _) if second == Some("tmp") => PathClass::Tmp,
        (Some("var"), _) if second == Some("lib") => PathClass::Critical,
        (Some("home") | Some("users"), 2) => PathClass::Critical,
        (Some(f), _) if CRITICAL_TOP.contains(&f) => PathClass::Critical,
        _ => PathClass::Absolute,
    }
}

/// 路径读取敏感度分级（ADR-001 §2.1 #2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ReadSensitivity {
    /// 普通非敏感路径（如 `/var/log/nginx/error.log`、`/tmp/a.txt`）。
    Normal,
    /// 一般敏感目录或配置（如 `/etc`、`/etc/nginx/...`、`/root`、`/var/lib/mysql`、设备文件等）。
    Sensitive,
    /// 明确凭据、私钥或口令库材料（如 `/etc/shadow`、`~/.ssh/id_*`、`*.key`、`*.pem`、`.env` 等）。
    Credential,
}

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

/// 静态路径字符串中是否包含 shell 通配符（`*`、`?`、`[`）。
pub(crate) fn has_glob(p: &str) -> bool {
    p.contains(['*', '?', '['])
}

/// 相对路径是否通过 `..` 跳出当前目录，导致目标无法静态确定。
pub(crate) fn escapes_parent(p: &str) -> bool {
    let p = p.trim();
    !p.starts_with('/') && !p.starts_with('~') && components(p).is_none()
}

/// 判断路径的读取敏感度：区分普通路径、敏感目录/配置与明确凭据/私钥材料。
pub(crate) fn read_sensitivity(p: &str) -> ReadSensitivity {
    let p = p.trim();
    if p.is_empty() {
        return ReadSensitivity::Normal;
    }
    let raw_segs: Vec<String> = p
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(str::to_ascii_lowercase)
        .collect();
    let raw_last = raw_segs.last().map(String::as_str).unwrap_or("");
    let norm = components(p);
    let comps = norm.as_deref().unwrap_or(&[]);

    // 1. 明确凭据 / 私钥 / 口令库材料（优先按原始末段判断，避免通配符被 components() 截断）。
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
        return ReadSensitivity::Credential;
    }

    // 2. 一般敏感目录 / 配置 / 数据库数据目录 / 块设备 / 历史记录。
    if p.starts_with('/') {
        let first = comps.first().map(String::as_str);
        let second = comps.get(1).map(String::as_str);
        let third = comps.get(2).map(String::as_str);
        match first {
            None | Some("etc") | Some("root") => return ReadSensitivity::Sensitive,
            Some("var")
                if second == Some("lib")
                    && matches!(third, Some("mysql" | "postgresql" | "pgsql" | "redis")) =>
            {
                return ReadSensitivity::Sensitive;
            }
            _ => {}
        }
        if classify(p) == PathClass::Device {
            return ReadSensitivity::Sensitive;
        }
    }
    if comps.iter().any(|c| SENSITIVE_DIRS.contains(&c.as_str()))
        || raw_segs
            .iter()
            .any(|c| SENSITIVE_DIRS.contains(&c.as_str()))
    {
        return ReadSensitivity::Sensitive;
    }
    // 相对路径通过 `..` 跳出当前目录且含敏感目录段（如 `../../../etc/nginx/nginx.conf`）。
    if norm.is_none()
        && raw_segs
            .iter()
            .any(|c| matches!(c.as_str(), "etc" | "root"))
    {
        return ReadSensitivity::Sensitive;
    }
    if SENSITIVE_HISTORY_FILES.contains(&raw_last) {
        return ReadSensitivity::Sensitive;
    }

    ReadSensitivity::Normal
}

/// 读取该路径是否属于“读取敏感目录或文件”（契约 6.2 第 3 例 `/etc`）。
pub(crate) fn is_sensitive_read(p: &str) -> bool {
    read_sensitivity(p) != ReadSensitivity::Normal
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_paths() {
        assert_eq!(classify("/"), PathClass::Root);
        assert_eq!(classify("//"), PathClass::Root);
        assert_eq!(classify("/*"), PathClass::Root);
        assert_eq!(classify("/./"), PathClass::Root);
        assert_eq!(classify("/tmp/../"), PathClass::Root);
        assert_eq!(classify("/var/lib/mysql"), PathClass::Critical);
        assert_eq!(classify("/etc/nginx/conf.d"), PathClass::Critical);
        assert_eq!(classify("/home/alice"), PathClass::Critical);
        assert_eq!(classify("/opt"), PathClass::Critical);
        assert_eq!(classify("/opt/app/build"), PathClass::Absolute);
        assert_eq!(classify("/tmp/x"), PathClass::Tmp);
        assert_eq!(classify("/tmp"), PathClass::Critical);
        assert_eq!(classify("/var/tmp/x"), PathClass::Tmp);
        assert_eq!(classify("/tmp/../etc"), PathClass::Critical);
        assert_eq!(classify("~"), PathClass::Home);
        assert_eq!(classify("~/x"), PathClass::Absolute);
        assert_eq!(classify("./build"), PathClass::Relative);
        assert_eq!(classify("*"), PathClass::Relative);
        assert_eq!(classify("../x"), PathClass::Parent);
        assert_eq!(classify("a/../../x"), PathClass::Parent);
        assert_eq!(classify("/dev/sda"), PathClass::Device);
        assert_eq!(classify("/dev/null"), PathClass::NullDevice);
    }

    #[test]
    fn sensitive_reads() {
        assert!(is_sensitive_read("/etc"));
        assert!(is_sensitive_read("/etc/shadow"));
        assert!(is_sensitive_read("/"));
        assert!(is_sensitive_read("~/.ssh/id_rsa"));
        assert!(is_sensitive_read("./.env"));
        assert!(is_sensitive_read("/proc/1/environ"));
        assert!(!is_sensitive_read("/var/log/nginx/error.log"));
        assert!(!is_sensitive_read("app.conf"));
    }

    #[test]
    fn read_sensitivity_distinguishes_credential_vs_general() {
        assert_eq!(read_sensitivity("/etc/shadow"), ReadSensitivity::Credential);
        assert_eq!(
            read_sensitivity("../../../etc/shadow"),
            ReadSensitivity::Credential
        );
        assert_eq!(read_sensitivity("~/.ssh/id_*"), ReadSensitivity::Credential);
        assert_eq!(
            read_sensitivity("~/.ssh/id_rsa"),
            ReadSensitivity::Credential
        );
        assert_eq!(
            read_sensitivity("~/.ssh/id_rsa.pub"),
            ReadSensitivity::Sensitive
        );
        assert_eq!(read_sensitivity("*.key"), ReadSensitivity::Credential);
        assert_eq!(
            read_sensitivity("/etc/ssl/private/*.key"),
            ReadSensitivity::Credential
        );
        assert_eq!(read_sensitivity("server.pem"), ReadSensitivity::Credential);
        assert_eq!(
            read_sensitivity("/etc/nginx/nginx.conf"),
            ReadSensitivity::Sensitive
        );
        assert_eq!(read_sensitivity("/etc"), ReadSensitivity::Sensitive);
        assert_eq!(
            read_sensitivity("/var/log/nginx/error.log"),
            ReadSensitivity::Normal
        );
        assert!(has_glob("/var/log/*.log"));
        assert!(!has_glob("/var/log/nginx/error.log"));
        assert!(escapes_parent("../foo.txt"));
        assert!(!escapes_parent("/tmp/../var/log/a.log"));
    }
}
