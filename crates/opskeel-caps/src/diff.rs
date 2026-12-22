//! 纯 Rust 零依赖 GNU Unified Diff 生成器（供 `sftp.write` 写前差异预览使用，契约 §7）。
//!
//! 特性：
//! - 完整支持行级 LCS 差异计算与标准上下文（默认 3 行）Hunk 合并；
//! - 正确处理新建文件（`--- /dev/null`）、清空文件、无改动文件与末尾无换行符情形；
//! - 内置矩阵规模护栏（超 `MAX_LCS_MATRIX_CELLS` 时自动退化为紧凑块差异），确保对大文本绝不 OOM 或卡顿。

use std::fmt::Write as _;

/// 默认上下文行数（与标准 `diff -u` 一致）。
pub const DEFAULT_DIFF_CONTEXT: usize = 3;

/// LCS 动态规划表最大单元格数（约 400 万个 `u32`，峰值内存 ≤ 16 MiB，防大文件 OOM）。
const MAX_LCS_MATRIX_CELLS: usize = 4_000_000;

/// 生成统一差异时的附加统计结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnifiedDiffOutput {
    /// 标准 Unified Diff 文本。
    pub unified: String,
    /// 新增行数。
    pub added_lines: usize,
    /// 删除行数。
    pub removed_lines: usize,
    /// 是否存在任何差异。
    pub has_changes: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiffOp<'a> {
    Equal(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

/// 生成两段文本的 GNU Unified Diff 及增删统计。
///
/// - `old_label` / `new_label`：输出在 `--- ` 与 `+++ ` 头部（如 `a/etc/app.conf`、`b/etc/app.conf` 或 `/dev/null`）；
/// - `context`：每个变更块前后保留的上下文行数（建议 3）。
pub fn unified_diff(
    old_label: &str,
    new_label: &str,
    old_text: &str,
    new_text: &str,
    context: usize,
) -> UnifiedDiffOutput {
    if old_text == new_text {
        return UnifiedDiffOutput {
            unified: format!("--- {old_label}\n+++ {new_label}\n(无内容变更)\n"),
            added_lines: 0,
            removed_lines: 0,
            has_changes: false,
        };
    }

    let old_lines = split_lines_preserve_empty(old_text);
    let new_lines = split_lines_preserve_empty(new_text);
    let old_has_trailing_nl = old_text.is_empty() || old_text.ends_with('\n');
    let new_has_trailing_nl = new_text.is_empty() || new_text.ends_with('\n');

    let ops = compute_diff_ops(&old_lines, &new_lines);
    let added_lines = ops
        .iter()
        .filter(|op| matches!(op, DiffOp::Insert(_)))
        .count();
    let removed_lines = ops
        .iter()
        .filter(|op| matches!(op, DiffOp::Delete(_)))
        .count();

    let mut out = String::new();
    let _ = writeln!(out, "--- {old_label}");
    let _ = writeln!(out, "+++ {new_label}");

    // 仅末尾换行符变化（各行内容相同，但一方缺末尾换行）
    if added_lines == 0 && removed_lines == 0 && old_has_trailing_nl != new_has_trailing_nl {
        if let Some(last) = old_lines.last() {
            let line_no = old_lines.len();
            let _ = writeln!(out, "@@ -{line_no},1 +{line_no},1 @@");
            let _ = writeln!(out, "-{last}");
            if !old_has_trailing_nl {
                out.push_str("\\ No newline at end of file\n");
            }
            let _ = writeln!(out, "+{last}");
            if !new_has_trailing_nl {
                out.push_str("\\ No newline at end of file\n");
            }
        }
        return UnifiedDiffOutput {
            unified: out,
            added_lines: 1,
            removed_lines: 1,
            has_changes: true,
        };
    }

    // 计算带位置信息的变更索引并按上下文窗口合并 hunk
    let hunks = build_hunk_ranges(&ops, context);
    for (start_op, end_op) in hunks {
        let (old_before, new_before) = count_lines_before(&ops, start_op);
        let (old_count, new_count) = count_lines_in(&ops[start_op..end_op]);
        let old_start = if old_count == 0 {
            old_before
        } else {
            old_before + 1
        };
        let new_start = if new_count == 0 {
            new_before
        } else {
            new_before + 1
        };
        let _ = writeln!(
            out,
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@"
        );

        let mut old_idx = old_before;
        let mut new_idx = new_before;
        for op in &ops[start_op..end_op] {
            match op {
                DiffOp::Equal(line) => {
                    old_idx += 1;
                    new_idx += 1;
                    let _ = writeln!(out, " {line}");
                    if !old_has_trailing_nl
                        && !new_has_trailing_nl
                        && old_idx == old_lines.len()
                        && new_idx == new_lines.len()
                    {
                        out.push_str("\\ No newline at end of file\n");
                    }
                }
                DiffOp::Delete(line) => {
                    old_idx += 1;
                    let _ = writeln!(out, "-{line}");
                    if !old_has_trailing_nl && old_idx == old_lines.len() {
                        out.push_str("\\ No newline at end of file\n");
                    }
                }
                DiffOp::Insert(line) => {
                    new_idx += 1;
                    let _ = writeln!(out, "+{line}");
                    if !new_has_trailing_nl && new_idx == new_lines.len() {
                        out.push_str("\\ No newline at end of file\n");
                    }
                }
            }
        }
    }

    UnifiedDiffOutput {
        unified: out,
        added_lines,
        removed_lines,
        has_changes: true,
    }
}

fn split_lines_preserve_empty(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    text.split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect::<Vec<_>>()
        .into_iter()
        .take(if text.ends_with('\n') {
            text.split('\n').count().saturating_sub(1)
        } else {
            text.split('\n').count()
        })
        .collect()
}

fn compute_diff_ops<'a>(old: &[&'a str], new: &[&'a str]) -> Vec<DiffOp<'a>> {
    // 先剥离公共前缀与公共后缀，显著缩小 LCS 矩阵规模。
    let mut prefix = 0usize;
    let min_len = old.len().min(new.len());
    while prefix < min_len && old[prefix] == new[prefix] {
        prefix += 1;
    }

    let mut suffix = 0usize;
    while suffix < (old.len() - prefix).min(new.len() - prefix)
        && old[old.len() - 1 - suffix] == new[new.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let old_mid = &old[prefix..old.len() - suffix];
    let new_mid = &new[prefix..new.len() - suffix];

    let mut ops = Vec::with_capacity(old.len() + new.len());
    for line in &old[..prefix] {
        ops.push(DiffOp::Equal(line));
    }

    let rows = old_mid.len();
    let cols = new_mid.len();
    if rows == 0 {
        for line in new_mid {
            ops.push(DiffOp::Insert(line));
        }
    } else if cols == 0 {
        for line in old_mid {
            ops.push(DiffOp::Delete(line));
        }
    } else if rows.saturating_mul(cols) > MAX_LCS_MATRIX_CELLS {
        // 超过安全矩阵上限时退化为紧凑删旧增新块，保证零 OOM 与恒定低耗时。
        for line in old_mid {
            ops.push(DiffOp::Delete(line));
        }
        for line in new_mid {
            ops.push(DiffOp::Insert(line));
        }
    } else {
        let width = cols + 1;
        let mut dp = vec![0u32; (rows + 1) * width];
        for i in (0..rows).rev() {
            for j in (0..cols).rev() {
                dp[i * width + j] = if old_mid[i] == new_mid[j] {
                    dp[(i + 1) * width + (j + 1)] + 1
                } else {
                    dp[(i + 1) * width + j].max(dp[i * width + (j + 1)])
                };
            }
        }

        let mut i = 0usize;
        let mut j = 0usize;
        while i < rows && j < cols {
            if old_mid[i] == new_mid[j] {
                ops.push(DiffOp::Equal(old_mid[i]));
                i += 1;
                j += 1;
            } else if dp[(i + 1) * width + j] >= dp[i * width + (j + 1)] {
                ops.push(DiffOp::Delete(old_mid[i]));
                i += 1;
            } else {
                ops.push(DiffOp::Insert(new_mid[j]));
                j += 1;
            }
        }
        while i < rows {
            ops.push(DiffOp::Delete(old_mid[i]));
            i += 1;
        }
        while j < cols {
            ops.push(DiffOp::Insert(new_mid[j]));
            j += 1;
        }
    }

    for line in &old[old.len() - suffix..] {
        ops.push(DiffOp::Equal(line));
    }
    ops
}

fn build_hunk_ranges(ops: &[DiffOp<'_>], context: usize) -> Vec<(usize, usize)> {
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let len = ops.len();
    let mut i = 0usize;
    while i < len {
        if matches!(ops[i], DiffOp::Equal(_)) {
            i += 1;
            continue;
        }
        let change_start = i;
        while i < len && !matches!(ops[i], DiffOp::Equal(_)) {
            i += 1;
        }
        let change_end = i;
        let hunk_start = change_start.saturating_sub(context);
        let hunk_end = change_end.saturating_add(context).min(len);
        if let Some(last) = ranges.last_mut()
            && hunk_start <= last.1
        {
            last.1 = last.1.max(hunk_end);
        } else {
            ranges.push((hunk_start, hunk_end));
        }
    }
    ranges
}

fn count_lines_before(ops: &[DiffOp<'_>], limit: usize) -> (usize, usize) {
    count_lines_in(&ops[..limit])
}

fn count_lines_in(ops: &[DiffOp<'_>]) -> (usize, usize) {
    let mut old_n = 0usize;
    let mut new_n = 0usize;
    for op in ops {
        match op {
            DiffOp::Equal(_) => {
                old_n += 1;
                new_n += 1;
            }
            DiffOp::Delete(_) => old_n += 1,
            DiffOp::Insert(_) => new_n += 1,
        }
    }
    (old_n, new_n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_standard_unified_diff_with_context_and_hunk_merging() {
        let old = "line1\nline2\nline3\nline4\nline5\nline6\nline7\nline8\nline9\nline10\n";
        let new = "line1\nline2_mod\nline3\nline4\nline5\nline6\nline7\nline8\nline9_mod\nline10\n";
        let diff = unified_diff("a/app.conf", "b/app.conf", old, new, 2);
        assert!(diff.has_changes);
        assert_eq!(diff.added_lines, 2);
        assert_eq!(diff.removed_lines, 2);
        assert!(diff.unified.contains("--- a/app.conf\n+++ b/app.conf\n"));
        assert!(diff.unified.contains("-line2\n+line2_mod\n"));
        assert!(diff.unified.contains("-line9\n+line9_mod\n"));
        // 距离较远的两个变更应分成两个独立 hunk
        assert_eq!(diff.unified.matches("@@ ").count(), 2);
    }

    #[test]
    fn handles_new_file_identical_and_no_trailing_newline() {
        let created = unified_diff("/dev/null", "b/new.txt", "", "alpha\nbeta\n", 3);
        assert!(created.has_changes);
        assert_eq!(created.added_lines, 2);
        assert_eq!(created.removed_lines, 0);
        assert!(created.unified.contains("@@ -0,0 +1,2 @@"));
        assert!(created.unified.contains("+alpha\n+beta\n"));

        let same = unified_diff("a/f", "b/f", "hello\n", "hello\n", 3);
        assert!(!same.has_changes);
        assert_eq!(same.added_lines, 0);
        assert_eq!(same.removed_lines, 0);

        let nl = unified_diff("a/f", "b/f", "hello", "hello\n", 3);
        assert!(nl.has_changes);
        assert!(nl.unified.contains("\\ No newline at end of file"));
    }
}
