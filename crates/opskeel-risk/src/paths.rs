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

const SENSITIVE_DIRS: &[&str] = &[".ssh", ".aws", ".kube", ".gnupg", ".docker", ".azure"];
const SENSITIVE_FILES: &[&str] = &[
    ".env",
    ".pgpass",
    ".my.cnf",
    ".netrc",
    ".git-credentials",
    ".bash_history",
    ".zsh_history",
    ".mysql_history",
    ".psql_history",
    "shadow",
    "gshadow",
    "credentials",
    "master.key",
];

/// 读取该路径是否属于“读取敏感目录或文件”（契约 6.2 第 3 例 `/etc`）。
pub(crate) fn is_sensitive_read(p: &str) -> bool {
    let p = p.trim();
    let comps = components(p).unwrap_or_default();
    if p.starts_with('/') {
        let first = comps.first().map(String::as_str);
        let second = comps.get(1).map(String::as_str);
        let third = comps.get(2).map(String::as_str);
        match first {
            None | Some("etc") | Some("root") => return true,
            Some("proc") if comps.iter().any(|c| c == "environ" || c == "mem") => return true,
            Some("proc") if second == Some("kcore") => return true,
            Some("var")
                if second == Some("lib")
                    && matches!(third, Some("mysql" | "postgresql" | "pgsql" | "redis")) =>
            {
                return true;
            }
            _ => {}
        }
        if classify(p) == PathClass::Device {
            return true;
        }
    }
    if comps.iter().any(|c| SENSITIVE_DIRS.contains(&c.as_str())) {
        return true;
    }
    let name = comps.last().map(String::as_str).unwrap_or("");
    SENSITIVE_FILES.contains(&name)
        || name.starts_with(".env.")
        || ["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"]
            .iter()
            .any(|k| name.starts_with(k))
        || [".pem", ".key", ".p12", ".pfx", ".kdbx", ".keystore"]
            .iter()
            .any(|e| name.ends_with(e))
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
}
