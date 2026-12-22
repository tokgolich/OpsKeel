//! OpsKeel 工程自检工具。
//!
//! 用法：`cargo run -p xtask -- check-deps`
//!
//! `check-deps` 守护 `docs/20261212-capability-policy-contract.md` 第 2 节的 crate 依赖方向：
//! 用 `cargo tree` 读取每个 workspace 成员的**直接**依赖（normal / build / dev，全部目标平台），
//! 再与下方白名单比对。重点约束：入口（opskeel-agent / opskeel-mcp / opskeel-acp /
//! opskeel-cli / opskeel-app）只依赖 opskeel-core 与 opskeel-dispatch，不得直接依赖
//! opskeel-caps 或 opskeel-conn。新增 workspace 成员必须先在白名单登记，否则检查失败。

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::{Command, ExitCode};

/// 入口 crate：只允许经 Dispatcher 调用能力。
const ENTRY_CRATES: &[&str] = &[
    "opskeel-agent",
    "opskeel-mcp",
    "opskeel-acp",
    "opskeel-cli",
    "opskeel-app",
];

/// 入口 crate 明令禁止直接依赖的内部 crate。
const ENTRY_FORBIDDEN: &[&str] = &["opskeel-caps", "opskeel-conn"];

/// 每个内部 crate 允许直接依赖的内部 crate（白名单）。
fn allowed_internal_deps() -> BTreeMap<&'static str, &'static [&'static str]> {
    const CORE: &[&str] = &["opskeel-core"];
    const ENTRY: &[&str] = &["opskeel-core", "opskeel-dispatch"];
    // 决策 #23：桌面宿主 opskeel-app 托管同级入口 opskeel-agent / opskeel-mcp，
    // 仍严格受 ENTRY_FORBIDDEN 约束，严禁直接依赖 opskeel-caps / opskeel-conn / opskeel-vault。
    const DESKTOP_HOST: &[&str] = &[
        "opskeel-core",
        "opskeel-dispatch",
        "opskeel-agent",
        "opskeel-mcp",
    ];
    BTreeMap::from([
        ("opskeel-core", &[] as &[&str]),
        ("opskeel-vault", CORE),
        ("opskeel-conn", &["opskeel-core", "opskeel-vault"]),
        ("opskeel-risk", CORE),
        ("opskeel-policy", CORE),
        ("opskeel-audit", CORE),
        ("opskeel-redact", CORE),
        // 能力层不得接触凭据：只能通过连接层拿到已建立的连接（用户 2026-12-12 确认）
        ("opskeel-caps", &["opskeel-core", "opskeel-conn"]),
        (
            "opskeel-dispatch",
            &[
                "opskeel-core",
                "opskeel-vault",
                "opskeel-risk",
                "opskeel-policy",
                "opskeel-audit",
                "opskeel-redact",
                "opskeel-caps",
            ],
        ),
        ("opskeel-agent", ENTRY),
        ("opskeel-mcp", ENTRY),
        ("opskeel-acp", ENTRY),
        ("opskeel-cli", ENTRY),
        ("opskeel-app", DESKTOP_HOST),
        ("xtask", &[]),
    ])
}

fn is_internal(name: &str) -> bool {
    name.starts_with("opskeel-") || name == "xtask"
}

/// 解析 `cargo tree --prefix depth --depth 1` 的输出：成员名 → 直接依赖包名集合。
fn parse_tree(text: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        let digits = line.chars().take_while(char::is_ascii_digit).count();
        if digits == 0 {
            continue;
        }
        let Ok(depth) = line[..digits].parse::<u32>() else {
            continue;
        };
        let Some(name) = line[digits..].split_whitespace().next() else {
            continue;
        };
        match depth {
            0 => {
                graph.entry(name.to_string()).or_default();
                current = Some(name.to_string());
            }
            1 => {
                if let Some(root) = &current {
                    graph
                        .entry(root.clone())
                        .or_default()
                        .insert(name.to_string());
                }
            }
            _ => {}
        }
    }
    graph
}

/// 比对依赖图与白名单，返回全部违规描述（为空即通过）。
fn check(graph: &BTreeMap<String, BTreeSet<String>>) -> Vec<String> {
    let allowed = allowed_internal_deps();
    let mut violations = Vec::new();
    for (krate, deps) in graph {
        let Some(allow) = allowed.get(krate.as_str()) else {
            violations.push(format!(
                "{krate}：未在 xtask 白名单登记，请先按契约第 2 节补充其允许的内部依赖"
            ));
            continue;
        };
        for dep in deps.iter().filter(|d| is_internal(d)) {
            if ENTRY_CRATES.contains(&krate.as_str()) && ENTRY_FORBIDDEN.contains(&dep.as_str()) {
                violations.push(format!(
                    "{krate} → {dep}：入口不得直接依赖能力实现或连接层，只能经 opskeel-dispatch"
                ));
            } else if !allow.contains(&dep.as_str()) {
                violations.push(format!(
                    "{krate} → {dep}：不在允许的依赖方向内（允许：{allow:?}）"
                ));
            }
        }
    }
    violations
}

/// 对指定 workspace 运行 `cargo tree` 并返回依赖图。
fn load_workspace_graph(manifest: &Path) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let output = Command::new(cargo)
        .arg("tree")
        .arg("--manifest-path")
        .arg(manifest)
        .args([
            "--workspace",
            "--locked",
            "--edges",
            "normal,build,dev",
            "--target",
            "all",
            "--depth",
            "1",
            "--prefix",
            "depth",
        ])
        .output()
        .map_err(|e| format!("无法运行 cargo tree：{e}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo tree 失败：{}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let text = String::from_utf8(output.stdout).map_err(|e| format!("输出不是 UTF-8：{e}"))?;
    Ok(parse_tree(&text))
}

fn workspace_manifest() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml")
}

fn check_deps() -> ExitCode {
    let graph = match load_workspace_graph(&workspace_manifest()) {
        Ok(graph) => graph,
        Err(err) => {
            eprintln!("check-deps 出错：{err}");
            return ExitCode::FAILURE;
        }
    };
    let violations = check(&graph);
    if violations.is_empty() {
        println!(
            "check-deps 通过：{} 个 workspace 成员的依赖方向符合契约",
            graph.len()
        );
        ExitCode::SUCCESS
    } else {
        eprintln!("check-deps 发现 {} 处违规：", violations.len());
        for v in &violations {
            eprintln!("  - {v}");
        }
        ExitCode::FAILURE
    }
}

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("check-deps") => check_deps(),
        _ => {
            eprintln!("用法：cargo run -p xtask -- check-deps");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
0opskeel-agent v0.1.0 (/ws/crates/opskeel-agent)
1opskeel-core v0.1.0 (/ws/crates/opskeel-core)
1opskeel-dispatch v0.1.0 (/ws/crates/opskeel-dispatch)

0opskeel-core v0.1.0 (/ws/crates/opskeel-core)
";

    fn graph_of(edges: &[(&str, &[&str])]) -> BTreeMap<String, BTreeSet<String>> {
        edges
            .iter()
            .map(|(k, deps)| (k.to_string(), deps.iter().map(|d| d.to_string()).collect()))
            .collect()
    }

    #[test]
    fn parses_cargo_tree_depth_prefix() {
        let graph = parse_tree(SAMPLE);
        assert_eq!(
            graph,
            graph_of(&[
                ("opskeel-agent", &["opskeel-core", "opskeel-dispatch"]),
                ("opskeel-core", &[]),
            ])
        );
    }

    #[test]
    fn entry_depending_on_caps_or_conn_is_rejected() {
        for entry in ENTRY_CRATES {
            for forbidden in ENTRY_FORBIDDEN {
                let graph = graph_of(&[(entry, &["opskeel-core", forbidden])]);
                let violations = check(&graph);
                assert_eq!(violations.len(), 1, "{entry} → {forbidden} 应被拒绝");
                assert!(violations[0].contains("入口不得直接依赖"));
            }
        }
    }

    #[test]
    fn reverse_or_unknown_edges_are_rejected() {
        let graph = graph_of(&[
            ("opskeel-core", &["opskeel-dispatch"]),
            ("opskeel-new", &[]),
        ]);
        assert_eq!(check(&graph).len(), 2);
    }

    #[test]
    fn desktop_host_may_embed_sibling_entries_but_never_caps_conn_or_vault() {
        // 决策 #23：桌面宿主允许托管 opskeel-agent 与 opskeel-mcp
        let ok_graph = graph_of(&[(
            "opskeel-app",
            &[
                "opskeel-core",
                "opskeel-dispatch",
                "opskeel-agent",
                "opskeel-mcp",
            ],
        )]);
        assert!(check(&ok_graph).is_empty());

        // 仍严禁直接依赖 opskeel-vault / opskeel-caps / opskeel-conn
        for forbidden in ["opskeel-vault", "opskeel-caps", "opskeel-conn"] {
            let bad_graph = graph_of(&[("opskeel-app", &["opskeel-core", forbidden])]);
            assert_eq!(
                check(&bad_graph).len(),
                1,
                "opskeel-app → {forbidden} 必须被拒绝"
            );
        }

        // 其他入口 crate 仍不得跨依赖同级入口
        let bad_cli = graph_of(&[("opskeel-cli", &["opskeel-core", "opskeel-agent"])]);
        assert_eq!(check(&bad_cli).len(), 1);
    }

    #[test]
    fn third_party_deps_are_ignored() {
        let graph = graph_of(&[("opskeel-cli", &["clap", "opskeel-core"])]);
        assert!(check(&graph).is_empty());
    }

    /// 真实 workspace 必须符合契约第 2 节的依赖方向。
    #[test]
    fn workspace_follows_contract_dependency_direction() {
        let graph = load_workspace_graph(&workspace_manifest()).expect("读取 workspace 依赖图失败");
        for krate in allowed_internal_deps().keys() {
            assert!(graph.contains_key(*krate), "workspace 缺少成员 {krate}");
        }
        let violations = check(&graph);
        assert!(violations.is_empty(), "依赖方向违规：{violations:#?}");
    }
}
