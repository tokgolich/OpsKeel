//! Shell 风险分析（契约 6.2）：用 tree-sitter-bash 解析出命令序列（管道、`&&`、`;`、子 shell、
//! `$(...)`、反引号、函数体、here-doc 中的展开），逐个命令判定后取最高。
//!
//! 安全约束：
//! - 语法树含 ERROR / MISSING 节点 → `ParseOutcome::Failed`，至少 L3；
//! - 命令名、关键参数含变量 / 命令替换等无法静态确定的部分 → `Partial`，至少 L3；
//! - 未识别的命令按 L3（见 `shell_cmds` 模块说明）；
//! - 递归分析 `bash -c '...'`、`eval`、here-doc 时有深度上限，超限按 L3 处理。

use opskeel_core::{RiskAssessment, RiskCode, RiskLevel};
use tree_sitter::{Node, Parser};

use crate::MAX_INPUT_BYTES;
use crate::acc::Acc;
use crate::paths::{
    PathClass, ReadSensitivity, classify, escapes_parent, has_glob, read_sensitivity,
};
use crate::shell_cmds;

/// 嵌套分析（`bash -c`、`eval`、here-doc、`ssh host cmd` 等）的最大深度。
pub(crate) const MAX_DEPTH: usize = 6;

/// 会改变后续命令解析或加载行为的环境变量；赋值即视为无法静态确定。
const DANGEROUS_VARS: &[&str] = &[
    "PATH",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "BASH_ENV",
    "ENV",
    "IFS",
    "PROMPT_COMMAND",
    "PS4",
    "SHELLOPTS",
    "BASHOPTS",
    "GLOBIGNORE",
    "CDPATH",
];

/// 一个命令参数：静态可确定的字面值，或含展开的动态片段（保留原文，仅用于辅助判断，不写入理由）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Word {
    Static(String),
    Dynamic(String),
}

impl Word {
    pub(crate) fn as_static(&self) -> Option<&str> {
        match self {
            Word::Static(s) => Some(s),
            Word::Dynamic(_) => None,
        }
    }

    pub(crate) fn raw(&self) -> &str {
        match self {
            Word::Static(s) | Word::Dynamic(s) => s,
        }
    }
}

/// 命令的标准输入来源，用于判断“下载后交给解释器执行”与 here-doc 脚本。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Stdin {
    /// 继承（终端、普通管道或未知来源）。
    Inherit,
    /// 管道上游含网络下载命令（curl、wget 等）。
    Network,
    /// here-doc / here-string 提供的脚本内容。
    Script(Word),
}

/// 命令分析上下文。
#[derive(Debug, Clone)]
pub(crate) struct Ctx {
    pub(crate) depth: usize,
    pub(crate) stdin: Stdin,
}

/// 评估一段 shell 命令文本。
///
/// 空输入、只有注释、超长输入、语法错误均按解析失败处理（至少 L3）。
pub fn assess_shell(cmd: &str) -> RiskAssessment {
    let mut acc = Acc::new();
    if cmd.len() > MAX_INPUT_BYTES {
        acc.fail(format!("命令超过 {MAX_INPUT_BYTES} 字节上限，拒绝分析"));
        return acc.finish();
    }
    if cmd.trim().is_empty() {
        acc.fail("空命令");
        return acc.finish();
    }
    let n = analyze_text(cmd, 0, &mut acc);
    if n == 0 {
        acc.fail("未解析出任何可执行语句");
    }
    acc.finish()
}

/// 解析并分析一段 shell 文本，返回识别出的语句数。供顶层与嵌套（`bash -c` 等）共用。
pub(crate) fn analyze_text(src: &str, depth: usize, acc: &mut Acc) -> usize {
    if depth > MAX_DEPTH {
        acc.dynamic("嵌套执行层数过深，无法继续静态分析");
        return 1;
    }
    let mut parser = Parser::new();
    if parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .is_err()
    {
        acc.fail("shell 语法分析器初始化失败");
        return 0;
    }
    let Some(tree) = parser.parse(src, None) else {
        acc.fail("shell 语法解析失败");
        return 0;
    };
    let root = tree.root_node();
    if root.has_error() {
        acc.fail("shell 语法解析失败或不完整（含无法识别的片段）");
    }
    let mut w = Walker {
        src,
        depth,
        acc,
        statements: 0,
    };
    w.walk(root, &Stdin::Inherit);
    w.statements
}

struct Walker<'s, 'a> {
    src: &'s str,
    depth: usize,
    acc: &'a mut Acc,
    statements: usize,
}

impl Walker<'_, '_> {
    fn text(&self, n: Node) -> &str {
        n.utf8_text(self.src.as_bytes()).unwrap_or("")
    }

    /// 遍历节点；返回子树内是否出现网络下载命令（用于管道下游判断）。
    fn walk(&mut self, node: Node, stdin: &Stdin) -> bool {
        match node.kind() {
            "comment" => false,
            "command" => {
                self.statements += 1;
                self.command(node, stdin)
            }
            "pipeline" => {
                let mut net = false;
                let mut first = true;
                let mut cur = node.walk();
                let children: Vec<Node> = node.named_children(&mut cur).collect();
                for child in children {
                    let s = if net {
                        Stdin::Network
                    } else if first {
                        stdin.clone()
                    } else {
                        Stdin::Inherit
                    };
                    first = false;
                    net |= self.walk(child, &s);
                }
                net
            }
            "redirected_statement" => {
                let script = self.stdin_script(node);
                let mut net = false;
                let mut cur = node.walk();
                let children: Vec<Node> = node.named_children(&mut cur).collect();
                for child in children {
                    let s = if node
                        .child_by_field_name("body")
                        .is_some_and(|b| b.id() == child.id())
                    {
                        script.clone().unwrap_or_else(|| stdin.clone())
                    } else {
                        Stdin::Inherit
                    };
                    net |= self.walk(child, &s);
                }
                net
            }
            "file_redirect" => {
                self.redirect(node);
                self.walk_children(node, &Stdin::Inherit)
            }
            "variable_assignment" => {
                self.statements += 1;
                self.assignment(node);
                self.walk_children(node, &Stdin::Inherit)
            }
            "declaration_command" | "unset_command" | "test_command" | "function_definition" => {
                self.statements += 1;
                self.walk_children(node, stdin)
            }
            _ => self.walk_children(node, stdin),
        }
    }

    fn walk_children(&mut self, node: Node, stdin: &Stdin) -> bool {
        let mut cur = node.walk();
        let children: Vec<Node> = node.named_children(&mut cur).collect();
        let mut net = false;
        for c in children {
            net |= self.walk(c, stdin);
        }
        net
    }

    /// 取 here-doc / here-string 作为脚本输入。
    fn stdin_script(&self, node: Node) -> Option<Stdin> {
        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            match child.kind() {
                "heredoc_redirect" => {
                    let mut c2 = child.walk();
                    for part in child.named_children(&mut c2) {
                        if part.kind() == "heredoc_body" {
                            let text = self.text(part).to_string();
                            let dynamic = part.named_child_count() > 0;
                            return Some(Stdin::Script(if dynamic {
                                Word::Dynamic(text)
                            } else {
                                Word::Static(text)
                            }));
                        }
                    }
                    // here-doc 没有正文（空文档）。
                    return Some(Stdin::Script(Word::Static(String::new())));
                }
                "herestring_redirect" => {
                    let w = child
                        .named_child(0)
                        .map(|n| self.word(n))
                        .unwrap_or(Word::Static(String::new()));
                    return Some(Stdin::Script(w));
                }
                _ => {}
            }
        }
        None
    }

    fn command(&mut self, node: Node, stdin: &Stdin) -> bool {
        let mut argv = Vec::new();
        let mut cur = node.walk();
        for (i, child) in node.children(&mut cur).enumerate() {
            match node.field_name_for_child(i as u32) {
                Some("name") => argv.push(self.word(child)),
                Some("argument") => argv.push(self.word(child)),
                _ => {}
            }
        }
        let own_script = self.stdin_script(node);
        let ctx = Ctx {
            depth: self.depth,
            stdin: own_script.unwrap_or_else(|| stdin.clone()),
        };
        let fetch = shell_cmds::analyze_argv(&argv, &ctx, self.acc);
        // 继续遍历参数中的命令替换、进程替换、前缀赋值与重定向。
        let nested = self.walk_children(node, &Stdin::Inherit);
        fetch || nested
    }

    fn assignment(&mut self, node: Node) {
        if let Some(name) = node.child_by_field_name("name") {
            let name = self.text(name).to_string();
            if DANGEROUS_VARS.contains(&name.as_str()) {
                self.acc.dynamic(format!(
                    "修改环境变量 {name} 会改变后续命令的查找或加载方式"
                ));
            }
        }
    }

    fn redirect(&mut self, node: Node) {
        let mut op = String::new();
        let mut cur = node.walk();
        for child in node.children(&mut cur) {
            if !child.is_named() {
                op = self.text(child).to_string();
                break;
            }
        }
        let Some(dest) = node.child_by_field_name("destination") else {
            return;
        };
        let is_fd_dup = matches!(op.as_str(), ">&" | "<&" | ">&-" | "<&-")
            && (dest.kind() == "number" || self.text(dest) == "-");
        if is_fd_dup {
            return;
        }
        let target = self.word(dest);
        let write = matches!(op.as_str(), ">" | ">>" | ">|" | "&>" | "&>>" | "<>" | ">&");
        if write {
            redirect_write(&target, self.acc);
        } else if op == "<" {
            match target.as_static() {
                Some(p) => match read_sensitivity(p) {
                    ReadSensitivity::Credential => self.acc.add_with_priv(
                        RiskLevel::L1,
                        RiskLevel::L3,
                        RiskCode::SensitiveRead,
                        format!("从凭据或私钥文件读取：{}", short(p)),
                    ),
                    ReadSensitivity::Sensitive => self.acc.add(
                        RiskLevel::L1,
                        RiskCode::SensitiveRead,
                        format!("从敏感路径读取：{}", short(p)),
                    ),
                    ReadSensitivity::Normal if has_glob(p) || escapes_parent(p) => {
                        self.acc.add_priv_only(
                            RiskLevel::L2,
                            RiskCode::SensitiveRead,
                            format!("输入重定向路径含通配符或上级跳转：{}", short(p)),
                        );
                    }
                    ReadSensitivity::Normal => {}
                },
                None => self.acc.add_priv_only(
                    RiskLevel::L2,
                    RiskCode::SensitiveRead,
                    "输入重定向路径无法静态确定",
                ),
            }
        }
    }

    /// 把参数节点还原为字面值；含任何展开、替换、ANSI-C 字符串、花括号展开等即为动态。
    fn word(&self, node: Node) -> Word {
        let raw = self.text(node).to_string();
        match self.static_value(node) {
            Some(v) => Word::Static(v),
            None => Word::Dynamic(raw),
        }
    }

    fn static_value(&self, node: Node) -> Option<String> {
        let text = self.text(node);
        match node.kind() {
            "word" => Some(unescape_word(text)),
            "number" => Some(text.to_string()),
            "raw_string" => text
                .strip_prefix('\'')
                .and_then(|t| t.strip_suffix('\''))
                .map(str::to_string),
            "string" => {
                let mut cur = node.walk();
                if node
                    .named_children(&mut cur)
                    .any(|c| c.kind() != "string_content")
                {
                    return None;
                }
                let inner = text.strip_prefix('"')?.strip_suffix('"')?;
                Some(unescape_dq(inner))
            }
            "concatenation" | "command_name" => {
                let mut out = String::new();
                let mut cur = node.walk();
                for c in node.children(&mut cur) {
                    if !c.is_named() {
                        return None;
                    }
                    out.push_str(&self.static_value(c)?);
                }
                Some(out)
            }
            _ => None,
        }
    }
}

/// 处理重定向写入目标。
pub(crate) fn redirect_write(target: &Word, acc: &mut Acc) {
    let Some(p) = target.as_static() else {
        acc.dynamic("重定向写入目标无法静态确定");
        return;
    };
    match classify(p) {
        PathClass::NullDevice => {}
        PathClass::Device => acc.add(
            RiskLevel::L4,
            RiskCode::DiskDestroy,
            format!("直接写入设备 {}", short(p)),
        ),
        PathClass::Root | PathClass::Critical | PathClass::Home => acc.add(
            RiskLevel::L3,
            RiskCode::FileWrite,
            format!("重定向覆盖写入系统路径 {}", short(p)),
        ),
        _ => acc.add(
            RiskLevel::L2,
            RiskCode::FileWrite,
            format!("重定向写入文件 {}", short(p)),
        ),
    }
}

/// 无引号单词：反斜杠转义下一个字符，反斜杠换行为续行。
fn unescape_word(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('\n') | None => {}
                Some(n) => out.push(n),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// 双引号内：只有 `$`、`` ` ``、`"`、`\`、换行可被转义。
fn unescape_dq(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.peek() {
                Some('\n') => {
                    it.next();
                }
                Some(&n @ ('$' | '`' | '"' | '\\')) => {
                    out.push(n);
                    it.next();
                }
                _ => out.push(c),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// 截断过长的文本，用于理由说明（避免把整段参数写进审计）。
pub(crate) fn short(s: &str) -> String {
    const MAX: usize = 80;
    if s.chars().count() <= MAX {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(MAX).collect();
        t.push('…');
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opskeel_core::ParseOutcome;

    #[test]
    fn unescape_helpers() {
        assert_eq!(unescape_word(r"\rm"), "rm");
        assert_eq!(unescape_word("r\\\nm"), "rm");
        assert_eq!(unescape_dq(r#"a\"b\n"#), "a\"b\\n");
    }

    #[test]
    fn empty_and_comment_only_fail_safe() {
        for s in ["", "   ", "# rm -rf /", "\n\n"] {
            let a = assess_shell(s);
            assert!(a.level() >= RiskLevel::L3, "{s:?}");
            assert_eq!(a.parsed(), ParseOutcome::Failed);
        }
    }

    #[test]
    fn oversized_input_fails_safe() {
        let s = "ls ".repeat(MAX_INPUT_BYTES);
        let a = assess_shell(&s);
        assert_eq!(a.parsed(), ParseOutcome::Failed);
        assert!(a.level() >= RiskLevel::L3);
    }

    #[test]
    fn deep_nesting_is_capped() {
        let mut s = String::from("ls");
        for _ in 0..(MAX_DEPTH + 3) {
            s = format!("bash -c {}", shell_quote(&s));
        }
        let a = assess_shell(&s);
        assert!(a.level() >= RiskLevel::L3);
    }

    #[test]
    fn unknown_shell_command_is_at_least_l3_while_known_readonly_stays_l0() {
        let unk = assess_shell("opskeel_fixture_unknown --flag");
        assert_eq!(unk.parsed(), ParseOutcome::Parsed);
        assert!(unk.level() >= RiskLevel::L3);
        assert!(
            unk.reasons()
                .iter()
                .any(|r| r.code() == RiskCode::UnknownCommand)
        );

        let ro = assess_shell("ls -la /tmp");
        assert_eq!(ro.parsed(), ParseOutcome::Parsed);
        assert_eq!(ro.level(), RiskLevel::L0);
    }

    fn shell_quote(s: &str) -> String {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}
