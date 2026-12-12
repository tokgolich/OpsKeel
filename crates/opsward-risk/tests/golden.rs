//! 回归用例集：`samples/risk/golden.json`（契约第 6 节 29 条示例 + 绕过尝试 + 安全侧兜底）。
//!
//! 逐条校验：实际等级 ≥ `min_level`（给出 `max_level` 时还须 ≤ 它）、理由码包含 `codes` 全部项、
//! 给出 `parsed` 时解析结果一致。所有失败一次性列出后再断言。

use std::collections::BTreeMap;
use std::path::PathBuf;

use opsward_core::{ParseOutcome, RiskAssessment, RiskCode, RiskLevel};
use opsward_risk::{
    DEFAULT_ROW_THRESHOLD, SqlDialect, apply_row_threshold, assess_redis, assess_shell, assess_sql,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct Golden {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Input {
    Text(String),
    Args(Vec<String>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: String,
    group: String,
    kind: String,
    input: Input,
    min_level: RiskLevel,
    #[serde(default)]
    max_level: Option<RiskLevel>,
    #[serde(default)]
    codes: Vec<RiskCode>,
    #[serde(default)]
    dialects: Option<Vec<String>>,
    #[serde(default)]
    parsed: Option<ParseOutcome>,
    #[serde(default)]
    estimated_rows: Option<u64>,
    #[serde(default)]
    threshold: Option<u64>,
    /// 说明，失败时一并输出。
    #[serde(default)]
    note: String,
}

fn load() -> Golden {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../samples/risk/golden.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("读取 {} 失败：{e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("解析 golden.json 失败：{e}"))
}

fn dialect(name: &str) -> SqlDialect {
    match name {
        "mysql" => SqlDialect::MySql,
        "postgres" => SqlDialect::Postgres,
        "sqlite" => SqlDialect::Sqlite,
        other => panic!("未知方言 {other}"),
    }
}

/// 对一条用例给出 (运行标签, 评估结果) 列表；SQL 按方言展开。
fn run(case: &Case) -> Vec<(String, RiskAssessment)> {
    let mut out = Vec::new();
    match (case.kind.as_str(), &case.input) {
        ("sql", Input::Text(sql)) => {
            let dialects = case
                .dialects
                .clone()
                .unwrap_or_else(|| vec!["mysql".into(), "postgres".into(), "sqlite".into()]);
            for d in dialects {
                out.push((d.clone(), assess_sql(sql, dialect(&d))));
            }
        }
        ("shell", Input::Text(cmd)) => out.push(("shell".into(), assess_shell(cmd))),
        ("redis", Input::Args(args)) => {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            out.push(("redis".into(), assess_redis(&args)));
        }
        (k, _) => panic!("用例 {} 的 kind={k} 与 input 类型不匹配", case.id),
    }
    if let Some(rows) = case.estimated_rows {
        let threshold = case.threshold.unwrap_or(DEFAULT_ROW_THRESHOLD);
        for (_, a) in &mut out {
            apply_row_threshold(a, rows, threshold);
        }
    }
    out
}

fn check(case: &Case, label: &str, a: &RiskAssessment) -> Option<String> {
    let mut problems = Vec::new();
    if a.level() < case.min_level {
        problems.push(format!(
            "等级 {} 低于期望下限 {}",
            a.level(),
            case.min_level
        ));
    }
    if let Some(max) = case.max_level
        && a.level() > max
    {
        problems.push(format!("等级 {} 高于期望上限 {max}", a.level()));
    }
    let codes: Vec<RiskCode> = a.reasons().iter().map(|r| r.code()).collect();
    for c in &case.codes {
        if !codes.contains(c) {
            problems.push(format!("缺少理由码 {c:?}"));
        }
    }
    if let Some(p) = case.parsed
        && a.parsed() != p
    {
        problems.push(format!("解析结果 {:?} ≠ 期望 {p:?}", a.parsed()));
    }
    if problems.is_empty() {
        None
    } else {
        let reasons: Vec<String> = a
            .reasons()
            .iter()
            .map(|r| format!("{:?}:{}", r.code(), r.message()))
            .collect();
        Some(format!(
            "[{}/{label}]（{}）{}；实际理由 {reasons:?}",
            case.id,
            case.note,
            problems.join("，")
        ))
    }
}

#[test]
fn golden_cases() {
    let golden = load();
    let mut failures = Vec::new();
    let mut per_group: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut ids = std::collections::BTreeSet::new();
    for case in &golden.cases {
        assert!(ids.insert(case.id.clone()), "用例 id 重复：{}", case.id);
        let mut ok = true;
        for (label, a) in run(case) {
            // 不变量：解析失败或部分解析时至少 L3。
            if a.parsed() != ParseOutcome::Parsed && a.level() < RiskLevel::L3 {
                failures.push(format!("[{}/{label}] 解析不完整却低于 L3", case.id));
                ok = false;
            }
            if let Some(f) = check(case, &label, &a) {
                failures.push(f);
                ok = false;
            }
        }
        let e = per_group.entry(case.group.clone()).or_default();
        e.0 += 1;
        if ok {
            e.1 += 1;
        }
    }
    for (g, (total, passed)) in &per_group {
        println!("golden 分组 {g}：{passed}/{total} 通过");
    }
    assert!(
        failures.is_empty(),
        "{} 处不符合期望：\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn golden_coverage_requirements() {
    let golden = load();
    let count = |group: &str, kind: &str| {
        golden
            .cases
            .iter()
            .filter(|c| c.group == group && c.kind == kind)
            .count()
    };
    // 契约第 6 节：SQL 12、Shell 12、Redis 5，共 29 条。
    assert_eq!(count("contract", "sql"), 12);
    assert_eq!(count("contract", "shell"), 12);
    assert_eq!(count("contract", "redis"), 5);
    let bypass = golden.cases.iter().filter(|c| c.group == "bypass").count();
    assert!(bypass >= 20, "绕过尝试用例只有 {bypass} 条，至少需要 20 条");
}
