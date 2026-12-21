use std::time::{Duration, Instant};

use opskeel_core::{
    CapabilityId, ConnectionRef, Decision, Environment, InvokeCtx, InvokeRequest, ParseOutcome,
    Principal, RiskAssessment, RiskCode, RiskLevel, RiskReason, Uuid,
};
use opskeel_policy::{
    ApprovalKind, DecisionSource, PolicyConfig, PolicyEngine, PolicyError, PolicyInput,
    PolicyOutcome, UnattendedGrant, UnattendedScope, default_matrix_outcome,
    requires_connection_name_confirmation,
};

fn make_ctx(principal: Principal, env: Environment, target: Option<ConnectionRef>) -> InvokeCtx {
    InvokeCtx::from_request(
        InvokeRequest {
            principal,
            target,
            parent: None,
            timeout: Duration::from_secs(30),
        },
        env,
    )
}

fn make_ctx_with_parent(
    principal: Principal,
    env: Environment,
    target: Option<ConnectionRef>,
    parent: Option<Uuid>,
) -> InvokeCtx {
    InvokeCtx::from_request(
        InvokeRequest {
            principal,
            target,
            parent,
            timeout: Duration::from_secs(30),
        },
        env,
    )
}

fn assessment(level: RiskLevel, codes: &[RiskCode]) -> RiskAssessment {
    let reasons = codes
        .iter()
        .map(|&code| RiskReason::new(code, format!("测试理由：{code:?}")))
        .collect();
    RiskAssessment::new(level, reasons, ParseOutcome::Parsed, None)
}

fn all_principals() -> Vec<(&'static str, Principal)> {
    vec![
        (
            "human",
            Principal::Human {
                device: "desktop-1".into(),
            },
        ),
        (
            "builtin_agent",
            Principal::BuiltinAgent {
                session: Uuid::now_v7(),
                model: "example-model".into(),
            },
        ),
        (
            "acp_agent",
            Principal::AcpAgent {
                session: Uuid::now_v7(),
                agent: "claude-code".into(),
            },
        ),
        (
            "mcp_client",
            Principal::McpClient {
                client: "cursor".into(),
                grant: Uuid::now_v7(),
            },
        ),
        ("cli_tty", Principal::Cli { tty: true }),
        ("cli_notty", Principal::Cli { tty: false }),
    ]
}

const ALL_ENVS: [Environment; 5] = [
    Environment::Dev,
    Environment::Test,
    Environment::Staging,
    Environment::Prod,
    Environment::Unknown,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpectedCell {
    Allow,
    AllowWithNotice,
    Confirm { conn_name: bool },
    Approve { conn_name: bool },
    Deny,
}

fn expected_matrix_cell(is_human: bool, env: Environment, risk: RiskLevel) -> ExpectedCell {
    use Environment::{Dev, Prod, Staging, Test, Unknown};
    use RiskLevel::{L0, L1, L2, L3, L4};

    match (is_human, env, risk) {
        // 人工 · 开发/测试
        (true, Dev | Test, L0 | L1 | L2) => ExpectedCell::Allow,
        (true, Dev | Test, L3) => ExpectedCell::Confirm { conn_name: false },
        (true, Dev | Test, L4) => ExpectedCell::Confirm { conn_name: true },

        // 人工 · 预发
        (true, Staging, L0 | L1) => ExpectedCell::Allow,
        (true, Staging, L2 | L3) => ExpectedCell::Confirm { conn_name: false },
        (true, Staging, L4) => ExpectedCell::Confirm { conn_name: true },

        // 人工 · 生产 / 未标注
        (true, Prod | Unknown, L0) => ExpectedCell::Allow,
        (true, Prod | Unknown, L1) => ExpectedCell::AllowWithNotice,
        (true, Prod | Unknown, L2) => ExpectedCell::Confirm { conn_name: false },
        (true, Prod | Unknown, L3) => ExpectedCell::Confirm { conn_name: true },
        (true, Prod | Unknown, L4) => ExpectedCell::Deny,

        // 自动 · 开发/测试
        (false, Dev | Test, L0 | L1 | L2) => ExpectedCell::Allow,
        (false, Dev | Test, L3) => ExpectedCell::Approve { conn_name: false },
        (false, Dev | Test, L4) => ExpectedCell::Deny,

        // 自动 · 预发
        (false, Staging, L0) => ExpectedCell::Allow,
        (false, Staging, L1 | L2 | L3) => ExpectedCell::Approve { conn_name: false },
        (false, Staging, L4) => ExpectedCell::Deny,

        // 自动 · 生产 / 未标注
        (false, Prod | Unknown, L0) => ExpectedCell::Allow,
        (false, Prod | Unknown, L1) => ExpectedCell::Approve { conn_name: false },
        (false, Prod | Unknown, L2 | L3 | L4) => ExpectedCell::Deny,
    }
}

/// 完整表驱动验证：5 风险 × 5 环境 × 5 主体类别（含 CLI tty/notty 共 6 变体 = 150 组全覆盖）。
#[test]
fn default_matrix_full_150_combinations() {
    let engine = PolicyEngine::default_safe();
    let cap = CapabilityId::new("db.query").unwrap();
    let conn = ConnectionRef::generate();
    let principals = all_principals();

    let mut checked = 0usize;
    for (p_label, principal) in &principals {
        let is_human = !principal.is_automated();
        for env in ALL_ENVS {
            for risk in RiskLevel::ALL {
                let ctx = make_ctx(principal.clone(), env, Some(conn));
                let assess = assessment(risk, &[]);
                let input = PolicyInput::new(&ctx, &cap, &assess).with_connection_name("sample-db");
                let eval = engine.evaluate(&input);
                let direct = default_matrix_outcome(principal, env, risk);
                assert_eq!(eval.outcome, direct, "引擎默认结果应与矩阵函数完全一致");
                assert_eq!(eval.source, DecisionSource::DefaultMatrix);
                assert_eq!(eval.effective_environment, env.effective());

                let expected = expected_matrix_cell(is_human, env, risk);
                match expected {
                    ExpectedCell::Allow => {
                        assert_eq!(
                            eval.outcome,
                            PolicyOutcome::Allow,
                            "组合 ({p_label}, {env:?}, {risk}) 应为 Allow"
                        );
                        assert!(eval.to_decision().is_allow());
                        assert!(!eval.outcome.is_unattended());
                    }
                    ExpectedCell::AllowWithNotice => {
                        assert!(
                            eval.outcome.is_allow_with_notice(),
                            "组合 ({p_label}, {env:?}, {risk}) 应为 AllowWithNotice，实得 {:?}",
                            eval.outcome
                        );
                        assert!(eval.outcome.is_allow());
                        assert!(eval.to_decision().is_allow());
                    }
                    ExpectedCell::Confirm { conn_name } => {
                        assert!(
                            matches!(
                                eval.outcome,
                                PolicyOutcome::RequireApproval {
                                    kind: ApprovalKind::Confirm,
                                    require_connection_name,
                                    ..
                                } if require_connection_name == conn_name
                            ),
                            "组合 ({p_label}, {env:?}, {risk}) 应为 Confirm(conn_name={conn_name})，实得 {:?}",
                            eval.outcome
                        );
                        assert!(eval.to_decision().requires_approval());
                    }
                    ExpectedCell::Approve { conn_name } => {
                        assert!(
                            matches!(
                                eval.outcome,
                                PolicyOutcome::RequireApproval {
                                    kind: ApprovalKind::Approve,
                                    require_connection_name,
                                    ..
                                } if require_connection_name == conn_name
                            ),
                            "组合 ({p_label}, {env:?}, {risk}) 应为 Approve(conn_name={conn_name})，实得 {:?}",
                            eval.outcome
                        );
                        assert!(eval.to_decision().requires_approval());
                    }
                    ExpectedCell::Deny => {
                        assert!(
                            eval.outcome.is_deny(),
                            "组合 ({p_label}, {env:?}, {risk}) 应为 Deny，实得 {:?}",
                            eval.outcome
                        );
                        assert!(eval.to_decision().is_deny());
                    }
                }
                checked += 1;
            }
        }
    }
    assert_eq!(checked, 6 * 5 * 5);
}

#[test]
fn unknown_env_matches_prod_and_cli_always_automated() {
    for (_, principal) in all_principals() {
        for risk in RiskLevel::ALL {
            assert_eq!(
                default_matrix_outcome(&principal, Environment::Unknown, risk),
                default_matrix_outcome(&principal, Environment::Prod, risk),
                "Unknown 必须与 Prod 判定完全一致（{principal:?}, {risk}）"
            );
        }
    }

    let agent = Principal::BuiltinAgent {
        session: Uuid::now_v7(),
        model: "m".into(),
    };
    for env in ALL_ENVS {
        for risk in RiskLevel::ALL {
            let expected = default_matrix_outcome(&agent, env, risk);
            assert_eq!(
                default_matrix_outcome(&Principal::Cli { tty: true }, env, risk),
                expected,
                "Cli(tty=true) 必须按自动主体判定"
            );
            assert_eq!(
                default_matrix_outcome(&Principal::Cli { tty: false }, env, risk),
                expected,
                "Cli(tty=false) 必须按自动主体判定"
            );
        }
    }

    // 确认二次连接名复核辅助函数
    assert!(requires_connection_name_confirmation(
        Environment::Prod,
        RiskLevel::L3
    ));
    assert!(requires_connection_name_confirmation(
        Environment::Unknown,
        RiskLevel::L3
    ));
    assert!(requires_connection_name_confirmation(
        Environment::Dev,
        RiskLevel::L4
    ));
    assert!(requires_connection_name_confirmation(
        Environment::Staging,
        RiskLevel::L4
    ));
    assert!(!requires_connection_name_confirmation(
        Environment::Prod,
        RiskLevel::L2
    ));
    assert!(!requires_connection_name_confirmation(
        Environment::Staging,
        RiskLevel::L3
    ));
}

#[test]
fn contract_section_5_2_toml_examples_parse_and_evaluate() {
    let toml_text = r#"
[[rule]]
name = "订单库禁止全表扫描"
match = { connection = "order-prod", capability = "db.query", risk_reason = "full_table_scan" }
decision = "deny"

[[rule]]
name = "测试库允许 Agent 执行 DDL"
match = { environment = "test", principal = "agent", risk = "L3" }
decision = "allow"
"#;

    let engine = PolicyEngine::from_toml_str(toml_text).expect("契约 §5.2 示例应合法加载");
    let db_query = CapabilityId::new("db.query").unwrap();
    let conn = ConnectionRef::generate();

    // 规则 1：人工对 order-prod 执行全表扫描（默认 L1 提醒后放行）被收紧为 Deny
    let human_ctx = make_ctx(
        Principal::Human {
            device: "mac".into(),
        },
        Environment::Prod,
        Some(conn),
    );
    let full_scan = assessment(RiskLevel::L1, &[RiskCode::FullTableScan]);
    let eval = engine.evaluate(
        &PolicyInput::new(&human_ctx, &db_query, &full_scan).with_connection_name("order-prod"),
    );
    assert!(eval.outcome.is_deny());
    assert_eq!(
        eval.source,
        DecisionSource::Rule {
            name: "订单库禁止全表扫描".into(),
            tightened: true,
        }
    );

    // 规则 2：内置 Agent / ACP Agent 在测试库执行 L3 DDL 放宽为 Allow；MCP Client 不命中 `agent` 仍需审批
    let ddl = assessment(RiskLevel::L3, &[RiskCode::Ddl]);
    for agent in [
        Principal::BuiltinAgent {
            session: Uuid::now_v7(),
            model: "m".into(),
        },
        Principal::AcpAgent {
            session: Uuid::now_v7(),
            agent: "claude-code".into(),
        },
    ] {
        let ctx = make_ctx(agent, Environment::Test, Some(conn));
        let eval = engine.evaluate(&PolicyInput::new(&ctx, &db_query, &ddl));
        assert_eq!(eval.outcome, PolicyOutcome::Allow);
        assert_eq!(
            eval.source,
            DecisionSource::Rule {
                name: "测试库允许 Agent 执行 DDL".into(),
                tightened: false,
            }
        );
    }

    let mcp_ctx = make_ctx(
        Principal::McpClient {
            client: "cursor".into(),
            grant: Uuid::now_v7(),
        },
        Environment::Test,
        Some(conn),
    );
    let mcp_eval = engine.evaluate(&PolicyInput::new(&mcp_ctx, &db_query, &ddl));
    assert!(mcp_eval.outcome.requires_approval());
    assert_eq!(mcp_eval.source, DecisionSource::DefaultMatrix);
}

#[test]
fn tightening_rules_always_take_precedence_over_relaxing_rules() {
    // 故意把放宽规则写在前面、收紧规则写在后面，验证收紧规则依然优先
    let toml_text = r#"
[[rule]]
name = "测试库放宽 Agent L3"
match = { environment = "test", principal = "agent", risk = "L3" }
decision = "allow"

[[rule]]
name = "订单库允许 Agent L2 需审批"
match = { connection = "order-prod", environment = "prod", principal = "automated", risk = "L2" }
decision = "require_approval"

[[rule]]
name = "测试支付库禁止无 WHERE 写"
match = { connection = "test-pay", capability = "db.*", risk_reason = "no_where_write" }
decision = "deny"

[[rule]]
name = "测试审计库 DDL 强制审批"
match = { connection = "test-audit", environment = "test", capability = "db.query", risk = "L3", risk_reason = "ddl" }
decision = "require_approval"

[[rule]]
name = "订单库禁止写文件"
match = { connection = "order-prod", capability = "sftp.write" }
decision = "deny"
"#;

    let engine = PolicyEngine::from_toml_str(toml_text).expect("合法规则应加载成功");
    let db_query = CapabilityId::new("db.query").unwrap();
    let sftp_write = CapabilityId::new("sftp.write").unwrap();
    let conn = ConnectionRef::generate();
    let agent = Principal::BuiltinAgent {
        session: Uuid::now_v7(),
        model: "m".into(),
    };

    // 1. 测试支付库无 WHERE 写：命中 deny 收紧规则，压过排在前面的 allow 放宽规则
    let ctx_test = make_ctx(agent.clone(), Environment::Test, Some(conn));
    let no_where = assessment(RiskLevel::L3, &[RiskCode::NoWhereWrite]);
    let eval = engine.evaluate(
        &PolicyInput::new(&ctx_test, &db_query, &no_where).with_connection_name("test-pay"),
    );
    assert!(eval.outcome.is_deny());
    assert_eq!(
        eval.source,
        DecisionSource::Rule {
            name: "测试支付库禁止无 WHERE 写".into(),
            tightened: true,
        }
    );

    // 2. 测试审计库 DDL：命中显式 require_approval 规则，阻止排在前面的 allow 规则放宽
    let ddl = assessment(RiskLevel::L3, &[RiskCode::Ddl]);
    let eval = engine
        .evaluate(&PolicyInput::new(&ctx_test, &db_query, &ddl).with_connection_name("test-audit"));
    assert!(eval.outcome.requires_approval());
    assert_eq!(
        eval.source,
        DecisionSource::Rule {
            name: "测试审计库 DDL 强制审批".into(),
            tightened: false,
        }
    );

    // 3. order-prod 上 db.query L2：按连接放宽至 RequireApproval（同时适用于 Prod 与 Unknown）
    let bounded = assessment(RiskLevel::L2, &[RiskCode::BoundedWrite]);
    for env in [Environment::Prod, Environment::Unknown] {
        let ctx = make_ctx(agent.clone(), env, Some(conn));
        let eval = engine.evaluate(
            &PolicyInput::new(&ctx, &db_query, &bounded).with_connection_name("order-prod"),
        );
        assert!(matches!(
            eval.outcome,
            PolicyOutcome::RequireApproval {
                kind: ApprovalKind::Approve,
                require_connection_name: false,
                ..
            }
        ));
    }

    // 4. order-prod 上 sftp.write L2：deny 规则压过按连接 L2 放宽规则
    let ctx_prod = make_ctx(agent.clone(), Environment::Prod, Some(conn));
    let file_write = assessment(RiskLevel::L2, &[RiskCode::FileWrite]);
    let eval = engine.evaluate(
        &PolicyInput::new(&ctx_prod, &sftp_write, &file_write).with_connection_name("order-prod"),
    );
    assert!(eval.outcome.is_deny());
    assert_eq!(
        eval.source,
        DecisionSource::Rule {
            name: "订单库禁止写文件".into(),
            tightened: false,
        }
    );

    // 5. 其他生产库 other-prod 上 db.query L2：不受 order-prod 规则影响，仍为 Deny
    let eval = engine.evaluate(
        &PolicyInput::new(&ctx_prod, &db_query, &bounded).with_connection_name("other-prod"),
    );
    assert!(eval.outcome.is_deny());
    assert_eq!(eval.source, DecisionSource::DefaultMatrix);
}

#[test]
fn connection_matcher_supports_uuid_and_prod_rule_covers_unknown_env() {
    let conn = ConnectionRef::generate();
    let toml_text = format!(
        r#"
[[rule]]
name = "生产禁止全表扫描"
match = {{ environment = "prod", risk_reason = "full_table_scan" }}
decision = "deny"

[[rule]]
name = "按 UUID 放宽单连接 L2 需审批"
match = {{ connection = "{}", environment = "prod", principal = "cli", risk = "L2" }}
decision = "require_approval"
"#,
        conn.id
    );
    let engine = PolicyEngine::from_toml_str(&toml_text).unwrap();
    let cap = CapabilityId::new("db.query").unwrap();

    // Unknown 环境必须同样命中 environment = "prod" 的收紧规则
    let unknown_human = make_ctx(
        Principal::Human {
            device: "d1".into(),
        },
        Environment::Unknown,
        Some(conn),
    );
    let scan = assessment(RiskLevel::L1, &[RiskCode::FullTableScan]);
    let eval = engine.evaluate(&PolicyInput::new(&unknown_human, &cap, &scan));
    assert!(eval.outcome.is_deny());

    // 按连接 UUID 匹配放宽 L2 需审批
    let cli_ctx = make_ctx(Principal::Cli { tty: true }, Environment::Prod, Some(conn));
    let write = assessment(RiskLevel::L2, &[RiskCode::BoundedWrite]);
    let eval = engine.evaluate(&PolicyInput::new(&cli_ctx, &cap, &write));
    assert!(eval.outcome.requires_approval());
}

/// 契约用例 #12 与全量越界配置加载拒载测试。
#[test]
fn out_of_bounds_relaxation_rules_are_rejected_at_load_time() {
    let cases: &[(&str, &str)] = &[
        (
            "契约用例 #12：自动·生产·L3 改 allow",
            r#"
[[rule]]
name = "违规放宽生产 L3"
match = { connection = "order-prod", environment = "prod", principal = "agent", risk = "L3" }
decision = "allow"
"#,
        ),
        (
            "契约用例 #12：自动·生产·L3 改 require_approval",
            r#"
[[rule]]
name = "违规审批生产 L3"
match = { connection = "order-prod", environment = "prod", principal = "builtin_agent", risk = "L3" }
decision = "require_approval"
"#,
        ),
        (
            "自动·未标注·L3 改 require_approval",
            r#"
[[rule]]
name = "违规放宽未知环境 L3"
match = { connection = "untagged", environment = "unknown", principal = "cli", risk = "L3" }
decision = "require_approval"
"#,
        ),
        (
            "自动·生产·L2 改 allow（即使限定连接也不允许直接放行）",
            r#"
[[rule]]
name = "违规放行生产 L2"
match = { connection = "order-prod", environment = "prod", principal = "mcp_client", risk = "L2" }
decision = "allow"
"#,
        ),
        (
            "自动·生产·L2 全局改 require_approval（缺少 connection 限定）",
            r#"
[[rule]]
name = "全局放宽生产 L2"
match = { environment = "prod", principal = "agent", risk = "L2" }
decision = "require_approval"
"#,
        ),
        (
            "人工·开发·L4 改 allow（任意环境 L4 不得放行）",
            r#"
[[rule]]
name = "开发允许删库免确认"
match = { environment = "dev", principal = "human", risk = "L4" }
decision = "allow"
"#,
        ),
        (
            "人工·预发·L4 改 allow",
            r#"
[[rule]]
name = "预发允许 L4 放行"
match = { environment = "staging", principal = "human", risk = "L4" }
decision = "allow"
"#,
        ),
        (
            "人工·生产·L4 改 require_approval（生产 L4 硬拒绝）",
            r#"
[[rule]]
name = "生产人工 L4 破窗"
match = { connection = "order-prod", environment = "prod", principal = "human", risk = "L4" }
decision = "require_approval"
"#,
        ),
        (
            "人工·未标注·L4 改 require_approval",
            r#"
[[rule]]
name = "未标注人工 L4 破窗"
match = { environment = "unknown", principal = "human", risk = "L4" }
decision = "require_approval"
"#,
        ),
        (
            "自动·开发·L4 改 require_approval（严禁放宽任何 L4）",
            r#"
[[rule]]
name = "开发允许 Agent 审批 L4"
match = { environment = "dev", principal = "agent", risk = "L4" }
decision = "require_approval"
"#,
        ),
        (
            "省略 risk 的 allow 规则（隐含覆盖 L4）",
            r#"
[[rule]]
name = "测试库按理由码放行但未限定 risk"
match = { environment = "test", principal = "agent", risk_reason = "ddl" }
decision = "allow"
"#,
        ),
        (
            "省略 environment 的 L3 allow 规则（隐含覆盖 Prod）",
            r#"
[[rule]]
name = "未限环境的 L3 放行"
match = { connection = "dev-db", principal = "agent", risk = "L3" }
decision = "allow"
"#,
        ),
        (
            "多环境数组混入 prod 的 L3 allow 规则",
            r#"
[[rule]]
name = "混入 prod 的放宽"
match = { environment = ["dev", "prod"], principal = "agent", risk = "L3" }
decision = "allow"
"#,
        ),
        (
            "多风险数组混入 L4 的 allow 规则",
            r#"
[[rule]]
name = "混入 L4 的放宽"
match = { environment = "test", principal = "human", risk = ["L3", "L4"] }
decision = "allow"
"#,
        ),
    ];

    for (desc, raw_toml) in cases {
        let err = PolicyEngine::from_toml_str(raw_toml)
            .expect_err(&format!("场景「{desc}」必须拒绝加载"));
        assert!(
            matches!(err, PolicyError::OutOfBoundsRelaxation { .. }),
            "场景「{desc}」应返回 OutOfBoundsRelaxation，实得 {err:?}"
        );
    }
}

#[test]
fn invalid_toml_and_unattended_config_violations_are_rejected() {
    let unattended_bad = [
        "[unattended]\nallow_prod = true\n",
        "[unattended]\nallow_unknown = true\n",
        "[unattended]\nmax_risk = \"L4\"\n",
        "[unattended]\nallowed_staging_connections = [\"*\"]\n",
        "[unattended]\nallowed_staging_connections = [\"  \"]\n",
    ];
    for raw in unattended_bad {
        let err = PolicyConfig::from_toml_str(raw).expect_err(raw);
        assert!(
            matches!(err, PolicyError::UnattendedForbidden { .. }),
            "配置 `{raw}` 应返回 UnattendedForbidden，实得 {err:?}"
        );
    }

    let invalid_rules = [
        // 规则名为空
        "[[rule]]\nname = \"   \"\nmatch = { risk = \"L0\" }\ndecision = \"deny\"\n",
        // 通配 connection = "*"
        "[[rule]]\nname = \"bad-conn\"\nmatch = { connection = \"*\" }\ndecision = \"deny\"\n",
        // 空列表
        "[[rule]]\nname = \"empty-risk\"\nmatch = { risk = [] }\ndecision = \"deny\"\n",
    ];
    for raw in invalid_rules {
        let err = PolicyConfig::from_toml_str(raw).expect_err(raw);
        assert!(
            matches!(err, PolicyError::InvalidRule { .. }),
            "配置 `{raw}` 应返回 InvalidRule，实得 {err:?}"
        );
    }

    let parse_bad = [
        // 未登记的风险理由码
        "[[rule]]\nname = \"bad-code\"\nmatch = { risk_reason = \"not_exists\" }\ndecision = \"deny\"\n",
        // 非法能力模式
        "[[rule]]\nname = \"bad-cap\"\nmatch = { capability = \"*\" }\ndecision = \"deny\"\n",
        // 未知字段（deny_unknown_fields）
        "[[rule]]\nname = \"typo\"\nmatch = { env = \"dev\" }\ndecision = \"deny\"\n",
    ];
    for raw in parse_bad {
        let err = PolicyConfig::from_toml_str(raw).expect_err(raw);
        assert!(
            matches!(err, PolicyError::ParseToml(_)),
            "配置 `{raw}` 应返回 ParseToml，实得 {err:?}"
        );
    }
}

#[test]
fn load_policy_from_file_and_missing_file_error() {
    let dir = std::env::temp_dir().join(format!("opskeel-policy-test-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("policy.toml");
    std::fs::write(
        &path,
        r#"
[[rule]]
name = "本地文件规则"
match = { connection = "dev-mysql", risk = "L2" }
decision = "deny"
"#,
    )
    .unwrap();

    let engine = PolicyEngine::from_toml_file(&path).expect("读取合法 policy.toml 应成功");
    assert_eq!(engine.config().rules.len(), 1);

    let missing = dir.join("does-not-exist.toml");
    let err = PolicyEngine::from_toml_file(&missing).unwrap_err();
    assert!(matches!(err, PolicyError::Io { .. }));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unattended_mode_non_prod_boundaries_isolation_and_one_click_abort() {
    let engine = PolicyEngine::default_safe();
    let cap = CapabilityId::new("db.query").unwrap();
    let conn_dev = ConnectionRef::generate();
    let conn_other_dev = ConnectionRef::generate();
    let conn_prod = ConnectionRef::generate();
    let session_a = Uuid::now_v7();
    let session_b = Uuid::now_v7();

    // 1. 严禁对 Prod / Unknown 或 L4 创建无人值守授权
    assert!(matches!(
        UnattendedGrant::new(
            conn_prod,
            Environment::Prod,
            UnattendedScope::Session(session_a),
            RiskLevel::L3
        ),
        Err(PolicyError::UnattendedForbidden { .. })
    ));
    assert!(matches!(
        UnattendedGrant::new(
            conn_prod,
            Environment::Unknown,
            UnattendedScope::Session(session_a),
            RiskLevel::L3
        ),
        Err(PolicyError::UnattendedForbidden { .. })
    ));
    assert!(matches!(
        UnattendedGrant::new(
            conn_dev,
            Environment::Dev,
            UnattendedScope::Session(session_a),
            RiskLevel::L4
        ),
        Err(PolicyError::UnattendedForbidden { .. })
    ));

    // 2. Staging 默认未获策略允许，拒绝启用
    let staging_grant = UnattendedGrant::new(
        conn_dev,
        Environment::Staging,
        UnattendedScope::Session(session_a),
        RiskLevel::L3,
    )
    .unwrap();
    assert!(matches!(
        engine.enable_unattended(staging_grant),
        Err(PolicyError::UnattendedForbidden { .. })
    ));

    // 3. 在 Dev 单连接、单会话显式开启无人值守（限 L0–L3）
    let grant = UnattendedGrant::new(
        conn_dev,
        Environment::Dev,
        UnattendedScope::Session(session_a),
        RiskLevel::L3,
    )
    .unwrap()
    .with_connection_name("dev-local");
    let grant_id = grant.id();
    let abort_handle = engine.enable_unattended(grant).unwrap();
    assert_eq!(engine.active_unattended_grants().len(), 1);

    let agent_a = Principal::BuiltinAgent {
        session: session_a,
        model: "m".into(),
    };
    let agent_b = Principal::BuiltinAgent {
        session: session_b,
        model: "m".into(),
    };

    // 3a. Dev L0~L3 均走 AllowUnattended，显式区分审计标记
    for risk in [RiskLevel::L0, RiskLevel::L1, RiskLevel::L2, RiskLevel::L3] {
        let ctx = make_ctx(agent_a.clone(), Environment::Dev, Some(conn_dev));
        let assess = assessment(risk, &[]);
        let eval = engine.evaluate(&PolicyInput::new(&ctx, &cap, &assess));
        assert!(
            matches!(
                eval.outcome,
                PolicyOutcome::AllowUnattended {
                    grant_id: got_id,
                    ..
                } if got_id == grant_id
            ),
            "Dev {risk} 应返回 AllowUnattended，实得 {:?}",
            eval.outcome
        );
        assert!(eval.outcome.is_unattended());
        assert_eq!(eval.to_decision(), Decision::Allow);
        assert_eq!(eval.source, DecisionSource::Unattended { grant_id });
    }

    // 3b. Dev L4 严禁放宽，仍硬拒绝
    let ctx_l4 = make_ctx(agent_a.clone(), Environment::Dev, Some(conn_dev));
    let l4_eval = engine.evaluate(&PolicyInput::new(
        &ctx_l4,
        &cap,
        &assessment(RiskLevel::L4, &[RiskCode::DropObject]),
    ));
    assert!(l4_eval.outcome.is_deny());
    assert!(!l4_eval.outcome.is_unattended());

    // 3c. 不跨连接继承：另一个 Dev 连接仍需审批
    let ctx_other_conn = make_ctx(agent_a.clone(), Environment::Dev, Some(conn_other_dev));
    let other_conn_eval = engine.evaluate(&PolicyInput::new(
        &ctx_other_conn,
        &cap,
        &assessment(RiskLevel::L3, &[RiskCode::Ddl]),
    ));
    assert!(other_conn_eval.outcome.requires_approval());
    assert!(!other_conn_eval.outcome.is_unattended());

    // 3d. 不跨会话继承：另一个会话仍需审批
    let ctx_other_session = make_ctx(agent_b, Environment::Dev, Some(conn_dev));
    let other_sess_eval = engine.evaluate(&PolicyInput::new(
        &ctx_other_session,
        &cap,
        &assessment(RiskLevel::L3, &[RiskCode::Ddl]),
    ));
    assert!(other_sess_eval.outcome.requires_approval());

    // 3e. 人工操作不受无人值守模式影响（L3 仍须人工确认）
    let ctx_human = make_ctx(
        Principal::Human {
            device: "d1".into(),
        },
        Environment::Dev,
        Some(conn_dev),
    );
    let human_eval = engine.evaluate(&PolicyInput::new(
        &ctx_human,
        &cap,
        &assessment(RiskLevel::L3, &[RiskCode::Ddl]),
    ));
    assert!(human_eval.outcome.requires_approval());
    assert!(!human_eval.outcome.is_unattended());

    // 3f. 实时环境变更为 Prod / Unknown 时自动失效，绝不越界
    for upgraded_env in [Environment::Prod, Environment::Unknown] {
        let ctx_upgraded = make_ctx(agent_a.clone(), upgraded_env, Some(conn_dev));
        let eval = engine.evaluate(&PolicyInput::new(
            &ctx_upgraded,
            &cap,
            &assessment(RiskLevel::L3, &[RiskCode::Ddl]),
        ));
        assert!(eval.outcome.is_deny());
        assert!(!eval.outcome.is_unattended());
    }

    // 4. 一键中止句柄立即生效
    abort_handle.abort();
    assert!(abort_handle.is_aborted());
    let ctx_after_abort = make_ctx(agent_a, Environment::Dev, Some(conn_dev));
    let after_abort = engine.evaluate(&PolicyInput::new(
        &ctx_after_abort,
        &cap,
        &assessment(RiskLevel::L3, &[RiskCode::Ddl]),
    ));
    assert!(after_abort.outcome.requires_approval());
    assert!(!after_abort.outcome.is_unattended());
    assert!(engine.active_unattended_grants().is_empty());
}

#[test]
fn unattended_staging_policy_allowlist_and_tightening_precedence() {
    let toml_text = r#"
[unattended]
allowed_staging_connections = ["staging-sandbox"]
max_risk = "L2"

[[rule]]
name = "沙箱禁止无 WHERE 写"
match = { connection = "staging-sandbox", risk_reason = "no_where_write" }
decision = "deny"
"#;
    let engine = PolicyEngine::from_toml_str(toml_text).unwrap();
    let cap = CapabilityId::new("db.query").unwrap();
    let conn_allowed = ConnectionRef::generate();
    let conn_denied = ConnectionRef::generate();
    let task_id = Uuid::now_v7();

    // 不在白名单的 Staging 连接禁止开启
    let bad_grant = UnattendedGrant::new(
        conn_denied,
        Environment::Staging,
        UnattendedScope::Task(task_id),
        RiskLevel::L2,
    )
    .unwrap()
    .with_connection_name("staging-core");
    assert!(matches!(
        engine.enable_unattended(bad_grant),
        Err(PolicyError::UnattendedForbidden { .. })
    ));

    // 超出策略 max_risk (L2) 的授权拒绝开启
    let too_high = UnattendedGrant::new(
        conn_allowed,
        Environment::Staging,
        UnattendedScope::Task(task_id),
        RiskLevel::L3,
    )
    .unwrap()
    .with_connection_name("staging-sandbox");
    assert!(matches!(
        engine.enable_unattended(too_high),
        Err(PolicyError::UnattendedForbidden { .. })
    ));

    // 合法白名单 Staging 连接在 Task 作用域内启用（限 L0–L2）
    let ok_grant = UnattendedGrant::new(
        conn_allowed,
        Environment::Staging,
        UnattendedScope::Task(task_id),
        RiskLevel::L2,
    )
    .unwrap()
    .with_connection_name("staging-sandbox");
    let _handle = engine.enable_unattended(ok_grant).unwrap();

    let cli_ctx = make_ctx_with_parent(
        Principal::Cli { tty: false },
        Environment::Staging,
        Some(conn_allowed),
        Some(task_id),
    );
    // Staging L2 默认需审批 → 命中无人值守放行 AllowUnattended
    let l2 = engine.evaluate(
        &PolicyInput::new(
            &cli_ctx,
            &cap,
            &assessment(RiskLevel::L2, &[RiskCode::BoundedWrite]),
        )
        .with_connection_name("staging-sandbox"),
    );
    assert!(l2.outcome.is_unattended());

    // Staging L3 超出 max_risk = L2 → 仍需审批
    let l3 = engine.evaluate(
        &PolicyInput::new(&cli_ctx, &cap, &assessment(RiskLevel::L3, &[RiskCode::Ddl]))
            .with_connection_name("staging-sandbox"),
    );
    assert!(l3.outcome.requires_approval());

    // 命中 policy.toml 的显式 deny 收紧规则 → 无人值守绝不绕过 deny
    let denied = engine.evaluate(
        &PolicyInput::new(
            &cli_ctx,
            &cap,
            &assessment(RiskLevel::L2, &[RiskCode::NoWhereWrite]),
        )
        .with_connection_name("staging-sandbox"),
    );
    assert!(denied.outcome.is_deny());

    // 全局一键急停 abort_all_unattended
    assert_eq!(engine.abort_all_unattended(), 1);
    let after_stop = engine.evaluate(
        &PolicyInput::new(
            &cli_ctx,
            &cap,
            &assessment(RiskLevel::L2, &[RiskCode::BoundedWrite]),
        )
        .with_connection_name("staging-sandbox"),
    );
    assert!(after_stop.outcome.requires_approval());
}

#[test]
fn unattended_revoke_by_connection_session_and_expired_ttl() {
    let engine = PolicyEngine::default_safe();
    let conn1 = ConnectionRef::generate();
    let conn2 = ConnectionRef::generate();
    let sess = Uuid::now_v7();

    let g1 = UnattendedGrant::new(
        conn1,
        Environment::Test,
        UnattendedScope::Session(sess),
        RiskLevel::L3,
    )
    .unwrap();
    let g2 = UnattendedGrant::new(
        conn2,
        Environment::Test,
        UnattendedScope::Connection,
        RiskLevel::L3,
    )
    .unwrap();
    let g2_id = g2.id();
    engine.enable_unattended(g1).unwrap();
    engine.enable_unattended(g2).unwrap();
    assert_eq!(engine.active_unattended_grants().len(), 2);

    assert_eq!(engine.revoke_session_unattended(sess), 1);
    assert_eq!(engine.active_unattended_grants().len(), 1);

    assert!(engine.revoke_unattended(g2_id));
    assert!(!engine.revoke_unattended(g2_id));
    assert!(engine.active_unattended_grants().is_empty());

    // 已过期的 TTL 拒绝开启
    let expired_grant = UnattendedGrant::new(
        conn1,
        Environment::Dev,
        UnattendedScope::Connection,
        RiskLevel::L2,
    )
    .unwrap()
    .with_expires_at(Instant::now() - Duration::from_secs(1));
    assert!(matches!(
        engine.enable_unattended(expired_grant),
        Err(PolicyError::UnattendedForbidden { .. })
    ));

    // 按连接撤销
    let g3 = UnattendedGrant::new(
        conn1,
        Environment::Dev,
        UnattendedScope::Connection,
        RiskLevel::L3,
    )
    .unwrap();
    engine.enable_unattended(g3).unwrap();
    assert_eq!(engine.revoke_connection_unattended(conn1), 1);
    assert!(engine.active_unattended_grants().is_empty());
}

#[test]
fn outcome_and_source_serde_roundtrip() {
    let grant_id = Uuid::now_v7();
    let outcomes = [
        PolicyOutcome::Allow,
        PolicyOutcome::AllowWithNotice {
            notice: "注意".into(),
        },
        PolicyOutcome::AllowUnattended {
            grant_id,
            reason: "无人值守".into(),
        },
        PolicyOutcome::RequireApproval {
            reason: "需审批".into(),
            kind: ApprovalKind::Approve,
            require_connection_name: true,
        },
        PolicyOutcome::Deny {
            reason: "拒绝".into(),
        },
    ];
    for outcome in outcomes {
        let json = serde_json::to_string(&outcome).unwrap();
        let back: PolicyOutcome = serde_json::from_str(&json).unwrap();
        assert_eq!(back, outcome);
    }

    let sources = [
        DecisionSource::DefaultMatrix,
        DecisionSource::Rule {
            name: "r1".into(),
            tightened: true,
        },
        DecisionSource::Unattended { grant_id },
    ];
    for src in sources {
        let json = serde_json::to_string(&src).unwrap();
        let back: DecisionSource = serde_json::from_str(&json).unwrap();
        assert_eq!(back, src);
    }
}

#[test]
fn unattended_respects_tightening_require_approval_and_global_staging_flag() {
    let toml_text = r#"
[unattended]
allow_staging = true

[[rule]]
name = "开发库全表扫描必须人工审批"
match = { environment = "dev", risk = "L1", risk_reason = "full_table_scan" }
decision = "require_approval"
"#;
    let engine = PolicyEngine::from_toml_str(toml_text).unwrap();
    let spec = opskeel_core::CapabilitySpec {
        id: CapabilityId::new("db.query").unwrap(),
        title: "SQL 查询".into(),
        description: "执行 SQL".into(),
        domain: opskeel_core::Domain::Db,
        effect: opskeel_core::Effect::Read,
        params_schema: opskeel_core::CapabilitySpec::schema_of::<serde_json::Value>(),
        result_kind: opskeel_core::ResultKind::Table,
        default_timeout: Duration::from_secs(30),
        supports_preview: true,
    };

    let conn_dev = ConnectionRef::generate();
    let conn_staging = ConnectionRef::generate();
    let sess = Uuid::now_v7();

    let dev_grant = UnattendedGrant::new(
        conn_dev,
        Environment::Dev,
        UnattendedScope::Session(sess),
        RiskLevel::L3,
    )
    .unwrap();
    let staging_grant = UnattendedGrant::new(
        conn_staging,
        Environment::Staging,
        UnattendedScope::Connection,
        RiskLevel::L3,
    )
    .unwrap();
    engine.enable_unattended(dev_grant).unwrap();
    engine.enable_unattended(staging_grant).unwrap();

    let agent = Principal::BuiltinAgent {
        session: sess,
        model: "m".into(),
    };

    // 1. Dev 上命中显式收紧 require_approval 规则：无人值守绝不绕过
    let dev_ctx = make_ctx(agent.clone(), Environment::Dev, Some(conn_dev));
    let full_scan = assessment(RiskLevel::L1, &[RiskCode::FullTableScan]);
    let input = PolicyInput::from_spec(&dev_ctx, &spec, &full_scan);
    let eval = engine.evaluate(&input);
    assert!(eval.outcome.requires_approval());
    assert!(!eval.outcome.is_unattended());
    assert!(engine.decide(&input).requires_approval());

    // 2. 全局 allow_staging = true 允许任意显式开启的 Staging 连接 L3 走 AllowUnattended
    let staging_ctx = make_ctx(agent, Environment::Staging, Some(conn_staging));
    let ddl = assessment(RiskLevel::L3, &[RiskCode::Ddl]);
    let staging_eval = engine.evaluate(&PolicyInput::from_spec(&staging_ctx, &spec, &ddl));
    assert!(staging_eval.outcome.is_unattended());
    assert!(
        engine
            .decide(&PolicyInput::from_spec(&staging_ctx, &spec, &ddl))
            .is_allow()
    );
}
