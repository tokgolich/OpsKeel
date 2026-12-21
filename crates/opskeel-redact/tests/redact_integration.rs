//! `opskeel-redact` 端到端集成测试：覆盖契约 §6.4、§10、§17 用例 #10 与 #11。

use opskeel_core::{
    ConnectionRef, FileEntry, FileKind, Output, OutputBody, Preview, PreviewDetail, Principal,
    Uuid, Value,
};
use opskeel_redact::{
    ColumnAction, ConnectionColumnRule, ConnectionRules, DEFAULT_MAX_BYTES, DEFAULT_MAX_ROWS,
    HARD_MAX_BYTES, HARD_MAX_ROWS, MASK_PLACEHOLDER, OutputContext, OutputLimits, RedactError,
    Redactor, TruncationReason, floor_char_boundary, is_sensitive_column, redact_output,
    redact_payload, redact_payload_value,
};
use serde_json::json;

fn human_principal() -> Principal {
    Principal::Human {
        device: "desktop-dev".into(),
    }
}

fn automated_principals() -> Vec<Principal> {
    vec![
        Principal::BuiltinAgent {
            session: Uuid::now_v7(),
            model: "example-model".into(),
        },
        Principal::AcpAgent {
            session: Uuid::now_v7(),
            agent: "claude-code".into(),
        },
        Principal::McpClient {
            client: "cursor".into(),
            grant: Uuid::now_v7(),
        },
        Principal::Cli { tty: true },
        Principal::Cli { tty: false },
    ]
}

// =========================================================================
// 契约 §17 用例 #10：主体分流（人工保持原值，非人工脱敏与裁剪）
// =========================================================================

#[test]
fn contract_case_10_human_keeps_raw_and_automated_masks_password_column() {
    let raw_password = "S3cr3t!RawPassword_2026";
    let output = Output {
        body: OutputBody::Table {
            columns: vec!["id".into(), "username".into(), "password".into()],
            rows: vec![vec![json!(1), json!("alice"), json!(raw_password)]],
            truncated: false,
        },
        rows_affected: None,
    };

    // 1. 人工主体原样返回
    let human_res = redact_output(&output, &human_principal(), &ConnectionRules::none());
    assert_eq!(human_res.output, output);
    assert!(!human_res.truncated);
    assert!(human_res.truncation_summary.is_none());
    assert_eq!(human_res.stats.masked_values, 0);

    // 2. 全部非人工主体（含 Cli tty=true/false）均脱敏为 "***"
    for principal in automated_principals() {
        let res = redact_output(&output, &principal, &ConnectionRules::none());
        match &res.output.body {
            OutputBody::Table {
                columns,
                rows,
                truncated,
            } => {
                assert_eq!(columns, &["id", "username", "password"]);
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0][0], json!(1));
                assert_eq!(rows[0][1], json!("alice"));
                assert_eq!(
                    rows[0][2],
                    json!(MASK_PLACEHOLDER),
                    "主体 {:?} 必须脱敏 password 列",
                    principal
                );
                assert!(!truncated);
            }
            other => panic!("期望 Table，得到 {other:?}"),
        }
        assert_eq!(res.stats.masked_values, 1);
    }
}

#[test]
fn human_principal_is_not_truncated_even_when_over_default_limits() {
    let rows: Vec<Vec<Value>> = (0..350)
        .map(|i| vec![json!(i), json!(format!("pwd-{i}"))])
        .collect();
    let output = Output {
        body: OutputBody::Table {
            columns: vec!["id".into(), "password".into()],
            rows,
            truncated: false,
        },
        rows_affected: None,
    };

    let res = redact_output(&output, &human_principal(), &ConnectionRules::none());
    match &res.output.body {
        OutputBody::Table {
            rows, truncated, ..
        } => {
            assert_eq!(rows.len(), 350);
            assert_eq!(rows[0][1], json!("pwd-0"));
            assert!(!truncated);
        }
        _ => panic!("期望 Table"),
    }
    assert!(!res.truncated);
    assert!(res.truncation_summary.is_none());
}

// =========================================================================
// 列名规则：覆盖契约 §10.1 全部关键词、大小写、分隔符与数据类型
// =========================================================================

#[test]
fn table_default_column_rules_cover_all_contract_keywords_and_types() {
    let columns = vec![
        "id".into(),
        "password".into(),
        "PASSWD".into(),
        "db_pwd".into(),
        "clientSecret".into(),
        "access_token".into(),
        "api-key".into(),
        "privateKey".into(),
        "password_salt".into(),
        "id_card".into(),
        "SSN".into(),
        "phoneNumber".into(),
        "mobile".into(),
        "e_mail".into(),
        "nullable_password".into(),
    ];
    let row = vec![
        json!(42),
        json!("p1"),
        json!("p2"),
        json!("p3"),
        json!("s1"),
        json!("t1"),
        json!("k1"),
        json!("pk1"),
        json!("salt1"),
        json!("110101199001011234"),
        json!("123-45-6789"),
        json!(13800138000i64), // 数值类型的手机号同样须脱敏
        json!("13900139000"),
        json!("ops@example.com"),
        Value::Null, // NULL 保持 Null，不伪造非空值
    ];
    let output = Output {
        body: OutputBody::Table {
            columns,
            rows: vec![row],
            truncated: false,
        },
        rows_affected: None,
    };

    let res = redact_output(
        &output,
        &automated_principals()[0],
        &ConnectionRules::none(),
    );
    let OutputBody::Table { rows, .. } = &res.output.body else {
        panic!("期望 Table");
    };
    assert_eq!(rows[0][0], json!(42));
    for (idx, cell) in rows[0].iter().enumerate().take(14).skip(1) {
        assert_eq!(cell, &json!("***"), "第 {idx} 列应替换为 ***");
    }
    assert_eq!(rows[0][14], Value::Null);
    assert_eq!(res.stats.masked_values, 13);
}

#[test]
fn json_body_redacts_nested_sensitive_keys_and_value_patterns() {
    let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    let output = Output {
        body: OutputBody::Json {
            value: json!({
                "service": "billing",
                "user": {
                    "id": 7,
                    "email": "alice@example.com",
                    "apiKey": "plain-key",
                    "phone": 13800138000i64,
                    "note": format!("bearer={jwt} ak=AKIAIOSFODNN7EXAMPLE")
                },
                "items": [
                    { "secret": "s-1", "public": "ok" },
                    { "private_key": null, "public": "ok-2" }
                ]
            }),
        },
        rows_affected: None,
    };

    let res = redact_output(
        &output,
        &automated_principals()[2],
        &ConnectionRules::none(),
    );
    let OutputBody::Json { value } = &res.output.body else {
        panic!("期望 Json");
    };
    assert_eq!(value["service"], json!("billing"));
    assert_eq!(value["user"]["id"], json!(7));
    assert_eq!(value["user"]["email"], json!("***"));
    assert_eq!(value["user"]["apiKey"], json!("***"));
    assert_eq!(value["user"]["phone"], json!("***"));
    let note = value["user"]["note"].as_str().unwrap();
    assert!(!note.contains(jwt));
    assert!(!note.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(note.contains("[已脱敏:jwt]"));
    assert!(note.contains("[已脱敏:cloud_ak]"));
    assert_eq!(value["items"][0]["secret"], json!("***"));
    assert_eq!(value["items"][0]["public"], json!("ok"));
    assert_eq!(value["items"][1]["private_key"], Value::Null);
}

#[test]
fn table_jsonb_cell_inside_normal_column_is_recursively_redacted() {
    let output = Output {
        body: OutputBody::Table {
            columns: vec!["id".into(), "metadata".into()],
            rows: vec![vec![
                json!(1),
                json!({"owner": "ops", "client_secret": "nested-secret", "dsn": "postgres://u:Pass99@127.0.0.1/db"}),
            ]],
            truncated: false,
        },
        rows_affected: None,
    };

    let res = redact_output(
        &output,
        &automated_principals()[0],
        &ConnectionRules::none(),
    );
    let OutputBody::Table { rows, .. } = &res.output.body else {
        panic!("期望 Table");
    };
    let meta = &rows[0][1];
    assert_eq!(meta["owner"], json!("ops"));
    assert_eq!(meta["client_secret"], json!("***"));
    assert_eq!(
        meta["dsn"],
        json!("postgres://u:[已脱敏:credential]@127.0.0.1/db")
    );
}

// =========================================================================
// 值内容规则：PEM / JWT / 云厂商 AK / API Token / Bearer / URL / 高熵随机串
// =========================================================================

#[test]
fn text_body_redacts_all_value_secret_categories_and_is_idempotent() {
    let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ==\n-----END OPENSSH PRIVATE KEY-----";
    let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTEifQ.TJVA95OrM7E2cBab30RMHrHDcEfxjoYZgeFONFh7HgQ";
    let aws_ak = "AKIAIOSFODNN7EXAMPLE";
    let aliyun_ak = "LTAI5t9ExampleAliyunKey";
    let tencent_ak = concat!("AKID", "z8krbsJ5yKBZQpn74WFkmLPx3EXAMPLE");
    let gcp_ak = concat!("AIza", "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqeQe");
    let gh_tok = concat!("ghp_", "1234567890abcdefghijklmnopqrstuvwxyz1234");
    let bearer = "tok_live_abc123456789";
    let url_pass = "MyUrlP@ss99!";
    let high_entropy = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    let safe_uuid = "0194b8c0-7f1a-7e2b-9c3d-4e5f6a7b8c9d";
    let safe_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    let raw = format!(
        "pem:\n{pem}\njwt: {jwt}\naws: {aws_ak}\naliyun: {aliyun_ak}\ntencent: {tencent_ak}\ngcp: {gcp_ak}\ngithub: {gh_tok}\nAuthorization: Bearer {bearer}\ndsn: redis://:{url_pass}@127.0.0.1:6379/0\nopaque_blob: {high_entropy}\nuuid: {safe_uuid}\nsha256: {safe_sha256}\n"
    );

    let output = Output {
        body: OutputBody::Text {
            text: raw,
            truncated: false,
        },
        rows_affected: None,
    };

    let res = redact_output(
        &output,
        &automated_principals()[0],
        &ConnectionRules::none(),
    );
    let OutputBody::Text { text, truncated } = &res.output.body else {
        panic!("期望 Text");
    };
    assert!(!truncated);

    // 所有敏感原值均不得残留
    for secret in [
        "b3BlbnNzaC1rZXktdjE",
        jwt,
        aws_ak,
        aliyun_ak,
        tencent_ak,
        gcp_ak,
        gh_tok,
        bearer,
        url_pass,
        high_entropy,
    ] {
        assert!(
            !text.contains(secret),
            "文本中残留未脱敏秘密: {secret}\n{text}"
        );
    }

    // 精确替换为对应分类标记
    assert!(text.contains("[已脱敏:private_key]"));
    assert!(text.contains("[已脱敏:jwt]"));
    assert!(text.contains("[已脱敏:cloud_ak]"));
    assert!(text.contains("[已脱敏:api_token]"));
    assert!(text.contains("[已脱敏:bearer_token]"));
    assert!(text.contains("redis://:[已脱敏:credential]@127.0.0.1:6379/0"));
    assert!(text.contains("[已脱敏:high_entropy]"));

    // 非敏感 UUID 与 SHA-256 哈希完整保留
    assert!(text.contains(safe_uuid));
    assert!(text.contains(safe_sha256));

    // 二次脱敏完全幂等
    let res2 = redact_output(
        &res.output,
        &automated_principals()[0],
        &ConnectionRules::none(),
    );
    assert_eq!(res2.output, res.output);
}

// =========================================================================
// 连接级列覆盖规则：Hide / Mask / Keep 及优先级与连接隔离
// =========================================================================

#[test]
fn connection_column_rules_override_defaults_in_table_and_json() {
    let conn_a = ConnectionRef::generate();
    let conn_b = ConnectionRef::generate();

    let rule_list = vec![
        // conn_a 全局保留 email
        ConnectionColumnRule::for_ref(conn_a, None::<String>, "email", ColumnAction::Keep),
        // conn_a.users 隐藏 internal_note，掩码 custom_alias（对抗列别名）
        ConnectionColumnRule::for_ref(conn_a, Some("users"), "internal_note", ColumnAction::Hide),
        ConnectionColumnRule::for_ref(conn_a, Some("users"), "x", ColumnAction::Mask),
        // conn_b 保留 password，但绝不能影响 conn_a
        ConnectionColumnRule::for_ref(conn_b, None::<String>, "password", ColumnAction::Keep),
    ];

    let table_output = Output {
        body: OutputBody::Table {
            columns: vec![
                "id".into(),
                "email".into(),
                "password".into(),
                "internal_note".into(),
                "x".into(),
            ],
            rows: vec![vec![
                json!(1),
                json!("dev@example.com"),
                json!("secret-pwd"),
                json!("top-secret-note"),
                json!("13800138000"),
            ]],
            truncated: false,
        },
        rows_affected: None,
    };

    let rules = ConnectionRules::for_ref(conn_a, rule_list.clone()).with_table("users");
    let res = redact_output(&table_output, &automated_principals()[1], &rules);
    let OutputBody::Table { columns, rows, .. } = &res.output.body else {
        panic!("期望 Table");
    };
    // internal_note 被完全隐藏；email 保留；password 仍按默认掩码；x 按连接规则掩码
    assert_eq!(columns, &["id", "email", "password", "x"]);
    assert_eq!(
        rows[0],
        vec![
            json!(1),
            json!("dev@example.com"),
            json!("***"),
            json!("***")
        ]
    );
    assert_eq!(res.stats.hidden_columns, 1);
    assert_eq!(res.stats.masked_values, 2);

    // 若 Keep 列中意外出现云 AK / 私钥，值内容规则仍兜底脱敏
    let keep_with_ak = Output {
        body: OutputBody::Table {
            columns: vec!["email".into()],
            rows: vec![vec![json!("leaked AKIAIOSFODNN7EXAMPLE")]],
            truncated: false,
        },
        rows_affected: None,
    };
    let res_ak = redact_output(&keep_with_ak, &automated_principals()[0], &rules);
    let OutputBody::Table { rows, .. } = &res_ak.output.body else {
        panic!("期望 Table");
    };
    assert_eq!(rows[0][0], json!("leaked [已脱敏:cloud_ak]"));

    // 同一套连接规则同样适用于 JSON 输出
    let json_output = Output {
        body: OutputBody::Json {
            value: json!({
                "email": "dev@example.com",
                "password": "secret-pwd",
                "internal_note": "must-disappear",
                "x": "13800138000"
            }),
        },
        rows_affected: None,
    };
    let res_json = redact_output(&json_output, &automated_principals()[0], &rules);
    let OutputBody::Json { value } = &res_json.output.body else {
        panic!("期望 Json");
    };
    assert!(value.get("internal_note").is_none());
    assert_eq!(value["email"], json!("dev@example.com"));
    assert_eq!(value["password"], json!("***"));
    assert_eq!(value["x"], json!("***"));

    // 换用 Redactor 复用方式检查表级隔离（orders 表不触发 users 表的 Hide/Mask）
    let redactor = Redactor::new(OutputLimits::default(), rule_list);
    let orders_res = redactor.redact_output(
        &table_output,
        &automated_principals()[0],
        &OutputContext::for_ref(conn_a).with_table("orders"),
    );
    let OutputBody::Table { columns, rows, .. } = &orders_res.output.body else {
        panic!("期望 Table");
    };
    assert_eq!(columns, &["id", "email", "password", "internal_note", "x"]);
    assert_eq!(rows[0][3], json!("top-secret-note"));
    assert_eq!(rows[0][4], json!("13800138000"));
}

#[test]
fn connection_rule_rejects_empty_column_name() {
    let err =
        ConnectionColumnRule::try_new(Uuid::now_v7(), None::<String>, "   ", ColumnAction::Hide)
            .unwrap_err();
    assert_eq!(err, RedactError::EmptyColumnName);
}

// =========================================================================
// 体量裁剪（契约 §6.4）：默认 200 行 / 64 KB、UTF-8 安全边界、统计摘要
// =========================================================================

#[test]
fn table_truncates_over_default_200_rows_with_summary() {
    let rows: Vec<Vec<Value>> = (0..260)
        .map(|i| vec![json!(i), json!(format!("user-{i}"))])
        .collect();
    let output = Output {
        body: OutputBody::Table {
            columns: vec!["id".into(), "name".into()],
            rows,
            truncated: false,
        },
        rows_affected: None,
    };

    let res = redact_output(
        &output,
        &automated_principals()[0],
        &ConnectionRules::none(),
    );
    assert!(res.truncated);
    let summary = res.truncation_summary.as_ref().expect("应附截断摘要");
    assert_eq!(summary.reason, TruncationReason::MaxRows);
    assert_eq!(summary.original_rows, 260);
    assert_eq!(summary.kept_rows, DEFAULT_MAX_ROWS);
    assert!(summary.kept_bytes <= DEFAULT_MAX_BYTES);
    assert!(summary.message.contains("260"));
    assert!(summary.message.contains("200"));

    let OutputBody::Table {
        rows, truncated, ..
    } = &res.output.body
    else {
        panic!("期望 Table");
    };
    assert!(*truncated);
    assert_eq!(rows.len(), DEFAULT_MAX_ROWS);
    assert_eq!(rows[0][0], json!(0));
    assert_eq!(rows[199][0], json!(199));
}

#[test]
fn table_truncates_over_64kb_and_handles_single_huge_utf8_cell() {
    // 场景 A：50 行但总字节 > 64 KB（每行约 3 KB 中文）
    let chunk = "中文日志内容🚀".repeat(120); // ~2640 字节
    let rows: Vec<Vec<Value>> = (0..50).map(|i| vec![json!(i), json!(chunk)]).collect();
    let output = Output {
        body: OutputBody::Table {
            columns: vec!["id".into(), "detail".into()],
            rows,
            truncated: false,
        },
        rows_affected: None,
    };

    let res = redact_output(
        &output,
        &automated_principals()[0],
        &ConnectionRules::none(),
    );
    assert!(res.truncated);
    let summary = res.truncation_summary.as_ref().unwrap();
    assert_eq!(summary.reason, TruncationReason::MaxBytes);
    assert_eq!(summary.original_rows, 50);
    assert!(summary.kept_rows > 0 && summary.kept_rows < 50);
    assert!(summary.original_bytes > DEFAULT_MAX_BYTES);
    let wire_len = serde_json::to_string(&res.output.body).unwrap().len();
    assert!(
        wire_len <= DEFAULT_MAX_BYTES,
        "裁剪后表格 JSON 字节数 {wire_len} 不得超过 64 KB"
    );

    // 场景 B：单行单个单元格即超过 64 KB（多字节中文 + emoji），UTF-8 安全截断不 panic
    let huge_cell = "汉😀".repeat(20_000); // 140,000 字节
    let single_row_output = Output {
        body: OutputBody::Table {
            columns: vec!["id".into(), "blob".into()],
            rows: vec![vec![json!(1), json!(huge_cell)]],
            truncated: false,
        },
        rows_affected: None,
    };
    let res_huge = redact_output(
        &single_row_output,
        &automated_principals()[0],
        &ConnectionRules::none(),
    );
    assert!(res_huge.truncated);
    let OutputBody::Table {
        rows, truncated, ..
    } = &res_huge.output.body
    else {
        panic!("期望 Table");
    };
    assert!(*truncated);
    assert_eq!(rows.len(), 1);
    let wire_len = serde_json::to_string(&res_huge.output.body).unwrap().len();
    assert!(wire_len <= DEFAULT_MAX_BYTES);
    assert!(rows[0][1].as_str().unwrap().ends_with("…[已截断]"));
}

#[test]
fn text_truncates_over_200_lines_and_over_64kb_utf8_safely() {
    // 1. 超过 200 行（250 短行）
    let many_lines = (0..250)
        .map(|i| format!("line-{i:03}: ok"))
        .collect::<Vec<_>>()
        .join("\n");
    let output_rows = Output {
        body: OutputBody::Text {
            text: many_lines,
            truncated: false,
        },
        rows_affected: None,
    };
    let res_rows = redact_output(
        &output_rows,
        &automated_principals()[0],
        &ConnectionRules::none(),
    );
    assert!(res_rows.truncated);
    let summary = res_rows.truncation_summary.as_ref().unwrap();
    assert_eq!(summary.reason, TruncationReason::MaxRows);
    assert_eq!(summary.original_rows, 250);
    assert_eq!(summary.kept_rows, 200);
    let OutputBody::Text { text, truncated } = &res_rows.output.body else {
        panic!("期望 Text");
    };
    assert!(*truncated);
    assert!(text.len() <= DEFAULT_MAX_BYTES);
    assert!(text.contains("[已截断：原始共 250 行"));
    assert!(text.contains("line-199: ok"));
    assert!(!text.contains("line-200: ok"));

    // 2. 单行超过 64 KB，含 3 字节中文与 4 字节 emoji，并在多种字节上限（含极小上限）下不 panic
    let big_utf8 = "运维安全防护🛡️中文边界测试🔥".repeat(4_000);
    assert!(big_utf8.len() > DEFAULT_MAX_BYTES);
    let output_bytes = Output {
        body: OutputBody::Text {
            text: big_utf8.clone(),
            truncated: false,
        },
        rows_affected: None,
    };
    let res_bytes = redact_output(
        &output_bytes,
        &automated_principals()[0],
        &ConnectionRules::none(),
    );
    assert!(res_bytes.truncated);
    let summary = res_bytes.truncation_summary.as_ref().unwrap();
    assert_eq!(summary.reason, TruncationReason::MaxBytes);
    let OutputBody::Text { text, truncated } = &res_bytes.output.body else {
        panic!("期望 Text");
    };
    assert!(*truncated);
    assert!(text.len() <= DEFAULT_MAX_BYTES);
    assert!(text.contains("[已截断："));

    // 扫描 1..=260 字节的每一种极小上限（故意落在多字节 UTF-8 字符中间）
    for limit in [1, 2, 3, 4, 5, 7, 13, 31, 64, 127, 128, 256] {
        let rules = ConnectionRules::none().with_limits(OutputLimits::new(200, limit).unwrap());
        let res = redact_output(&output_bytes, &automated_principals()[0], &rules);
        assert!(res.truncated);
        let OutputBody::Text { text, truncated } = &res.output.body else {
            panic!("期望 Text");
        };
        assert!(*truncated);
        assert!(
            text.len() <= limit,
            "limit={limit} 时文本长度 {} 不得超限",
            text.len()
        );
    }
}

#[test]
fn json_truncates_over_200_items_and_over_64kb_with_utf8_safety() {
    // 1. 超过 200 元素的 JSON 数组
    let arr: Vec<Value> = (0..280)
        .map(|i| json!({"id": i, "password": format!("p-{i}")}))
        .collect();
    let output_arr = Output {
        body: OutputBody::Json {
            value: Value::Array(arr),
        },
        rows_affected: None,
    };
    let res_arr = redact_output(
        &output_arr,
        &automated_principals()[0],
        &ConnectionRules::none(),
    );
    assert!(res_arr.truncated);
    let summary = res_arr.truncation_summary.as_ref().unwrap();
    assert_eq!(summary.reason, TruncationReason::MaxRows);
    assert_eq!(summary.original_rows, 280);
    assert_eq!(summary.kept_rows, 200);
    let OutputBody::Json { value } = &res_arr.output.body else {
        panic!("期望 Json");
    };
    assert_eq!(value["truncated"], json!(true));
    assert_eq!(value["data"].as_array().unwrap().len(), 200);
    assert_eq!(value["data"][0]["password"], json!("***"));
    assert!(serde_json::to_string(value).unwrap().len() <= DEFAULT_MAX_BYTES);

    // 2. 超过 64 KB 的多字节中文/emoji JSON 对象
    let output_obj = Output {
        body: OutputBody::Json {
            value: json!({
                "ok": true,
                "content": "表结构说明文档🌟".repeat(5_000),
            }),
        },
        rows_affected: None,
    };
    let res_obj = redact_output(
        &output_obj,
        &automated_principals()[0],
        &ConnectionRules::none(),
    );
    assert!(res_obj.truncated);
    let OutputBody::Json { value } = &res_obj.output.body else {
        panic!("期望 Json");
    };
    let wire_len = serde_json::to_string(value).unwrap().len();
    assert!(
        wire_len <= DEFAULT_MAX_BYTES,
        "裁剪后 JSON 字节数 {wire_len} 不得超 64 KB"
    );
    assert_eq!(value["truncated"], json!(true));
    assert!(value["summary"].as_str().unwrap().contains("输出已截断"));
}

#[test]
fn file_list_truncates_and_redacts_paths() {
    let entries: Vec<FileEntry> = (0..220)
        .map(|i| FileEntry {
            path: if i == 0 {
                "/srv/app/token=AKIAIOSFODNN7EXAMPLE.log".into()
            } else {
                format!("/var/log/app-{i}.log")
            },
            kind: FileKind::File,
            size: Some(1024),
        })
        .collect();
    let output = Output {
        body: OutputBody::FileList { entries },
        rows_affected: None,
    };
    let res = redact_output(
        &output,
        &automated_principals()[0],
        &ConnectionRules::none(),
    );
    assert!(res.truncated);
    let OutputBody::FileList { entries } = &res.output.body else {
        panic!("期望 FileList");
    };
    assert_eq!(entries.len(), 200);
    assert!(!entries[0].path.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(entries[0].path.contains("[已脱敏:cloud_ak]"));
}

#[test]
fn limits_are_configurable_but_cannot_exceed_hard_caps() {
    let custom = OutputLimits::new(10, 4096).unwrap();
    assert_eq!(custom.max_rows(), 10);
    assert_eq!(custom.max_bytes(), 4096);

    assert!(OutputLimits::new(HARD_MAX_ROWS, HARD_MAX_BYTES).is_ok());
    assert!(OutputLimits::new(HARD_MAX_ROWS + 1, DEFAULT_MAX_BYTES).is_err());
    assert!(OutputLimits::new(DEFAULT_MAX_ROWS, HARD_MAX_BYTES + 1).is_err());
    assert!(OutputLimits::new(0, 1024).is_err());
    assert!(OutputLimits::new(10, 0).is_err());
}

// =========================================================================
// 契约 §17 用例 #11：审计载荷脱敏（任意主体不残留密码 / 私钥 / JWT / AK）
// =========================================================================

#[test]
fn contract_case_11_redact_payload_scrubs_all_embedded_secrets() {
    // 合成唯一随机口令片段，方便全文检索确认零残留
    let rand_pw_sql = format!("RndSqlPwd!{}", Uuid::now_v7().simple());
    let rand_pw_insert = format!("RndInsPwd#{}", Uuid::now_v7().simple());
    let rand_pw_dsn = format!("RndDsnPwd${}", Uuid::now_v7().simple());
    let rand_pw_shell = format!("RndShPwd%{}", Uuid::now_v7().simple());
    let rand_pw_mysql = format!("RndMyPwd^{}", Uuid::now_v7().simple());
    let rand_pw_redis = format!("RndRdPwd*{}", Uuid::now_v7().simple());
    let rand_pw_curl = format!("RndCurlPwd_{}", Uuid::now_v7().simple());
    let rand_api_hdr = format!("RndHdrKey_{}", Uuid::now_v7().simple());
    let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhdWRpdCJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    let aws_ak = "AKIAIOSFODNN7EXAMPLE";
    let aliyun_ak = "LTAI5t8AuditAliyunKey99";
    let pem_body = "MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn";
    let pem = format!("-----BEGIN RSA PRIVATE KEY-----\n{pem_body}\n-----END RSA PRIVATE KEY-----");

    let cases = vec![
        (
            format!("ALTER USER 'app'@'%' IDENTIFIED BY '{rand_pw_sql}'"),
            rand_pw_sql.as_str(),
        ),
        (
            format!("CREATE USER ops WITH ENCRYPTED PASSWORD '{rand_pw_sql}'"),
            rand_pw_sql.as_str(),
        ),
        (
            format!("UPDATE users SET password = '{rand_pw_sql}' WHERE id = 1"),
            rand_pw_sql.as_str(),
        ),
        (
            format!(
                "INSERT INTO users (username, password, email) VALUES ('alice', '{rand_pw_insert}', 'alice@example.com')"
            ),
            rand_pw_insert.as_str(),
        ),
        (
            format!("postgres://admin:{rand_pw_dsn}@127.0.0.1:5432/opskeel"),
            rand_pw_dsn.as_str(),
        ),
        (
            format!("PGPASSWORD='{rand_pw_shell}' psql -h 127.0.0.1 -U postgres -c 'SELECT 1'"),
            rand_pw_shell.as_str(),
        ),
        (
            format!("mysql -h 127.0.0.1 -u root -p{rand_pw_mysql} -e 'SHOW TABLES'"),
            rand_pw_mysql.as_str(),
        ),
        (
            format!("redis-cli -h 127.0.0.1 -a {rand_pw_redis} PING"),
            rand_pw_redis.as_str(),
        ),
        (
            format!("AUTH default {rand_pw_redis}"),
            rand_pw_redis.as_str(),
        ),
        (
            format!(
                "curl -u admin:{rand_pw_curl} -H \"X-API-Key: {rand_api_hdr}\" https://127.0.0.1/api"
            ),
            rand_pw_curl.as_str(),
        ),
        (
            format!("curl -H 'Authorization: Bearer {jwt}' https://127.0.0.1"),
            jwt,
        ),
        (
            format!("export AWS_ACCESS_KEY_ID={aws_ak} ALIYUN_AK={aliyun_ak}"),
            aws_ak,
        ),
        (pem.clone(), pem_body),
    ];

    for (raw, secret) in &cases {
        let redacted = redact_payload(raw);
        assert!(
            !redacted.contains(secret),
            "审计载荷残留明文秘密!\n原载荷: {raw}\n脱敏后: {redacted}"
        );
        // 幂等性
        assert_eq!(redact_payload(&redacted), redacted);
    }

    // 确认 curl 例子里 header 密钥也同步被清除
    let curl_redacted = redact_payload(&cases[9].0);
    assert!(!curl_redacted.contains(&rand_api_hdr));
    assert!(!redact_payload(&cases[11].0).contains(aliyun_ak));

    // JSON 载荷字符串与 Value 均彻底清除
    let json_payload = json!({
        "capability": "db.query",
        "sql": format!("ALTER USER 'app' IDENTIFIED BY '{rand_pw_sql}'"),
        "password": rand_pw_dsn,
        "nested": {
            "private_key": pem,
            "token": jwt,
            "ak": aws_ak
        }
    });
    let redacted_val = redact_payload_value(&json_payload);
    let redacted_str = serde_json::to_string(&redacted_val).unwrap();
    for secret in [
        &rand_pw_sql,
        &rand_pw_dsn,
        &jwt.to_string(),
        &aws_ak.to_string(),
        &pem_body.to_string(),
    ] {
        assert!(
            !redacted_str.contains(secret.as_str()),
            "JSON 审计载荷残留秘密: {secret}\n{redacted_str}"
        );
    }

    let raw_json_str = serde_json::to_string(&json_payload).unwrap();
    let redacted_from_str = redact_payload(&raw_json_str);
    for secret in [
        &rand_pw_sql,
        &rand_pw_dsn,
        &jwt.to_string(),
        &aws_ak.to_string(),
        &pem_body.to_string(),
    ] {
        assert!(!redacted_from_str.contains(secret.as_str()));
    }
}

#[test]
fn redact_payload_does_not_mangle_safe_commands_or_placeholders() {
    let safe_cases = [
        "SELECT id, password FROM users WHERE id = 1",
        "SELECT * FROM users WHERE password = $1 AND status = ?",
        "UPDATE users SET status = 0 WHERE id = 42",
        "mkdir -p /tmp/opskeel/build && ls -a /var/log",
        "tail -n 100 /var/log/nginx/error.log",
        "https://example.com:8443/users/alice@example.com?contact=bob@example.com",
        "ssh://git@github.com/org/repo.git",
    ];
    for safe in safe_cases {
        assert_eq!(redact_payload(safe), safe, "普通安全语句不应被误伤: {safe}");
    }
}

#[test]
fn redact_preview_respects_principal_and_rules() {
    let conn = ConnectionRef::generate();
    let preview = Preview {
        summary: "将更新 1 行（token=AKIAIOSFODNN7EXAMPLE）".into(),
        affected: Some(1),
        detail: PreviewDetail::RowSample {
            columns: vec!["id".into(), "password".into(), "secret_col".into()],
            before: vec![vec![json!(1), json!("old-pwd"), json!("hide-me")]],
            after: vec![vec![json!(1), json!("new-pwd"), json!("hide-me-2")]],
        },
    };
    let redactor = Redactor::new(
        OutputLimits::default(),
        vec![ConnectionColumnRule::for_ref(
            conn,
            Some("users"),
            "secret_col",
            ColumnAction::Hide,
        )],
    );
    let ctx = OutputContext::for_ref(conn).with_table("users");

    assert_eq!(
        redactor.redact_preview(&preview, &human_principal(), &ctx),
        preview
    );

    let auto_preview = redactor.redact_preview(&preview, &automated_principals()[0], &ctx);
    assert!(!auto_preview.summary.contains("AKIAIOSFODNN7EXAMPLE"));
    let PreviewDetail::RowSample {
        columns,
        before,
        after,
    } = auto_preview.detail
    else {
        panic!("期望 RowSample");
    };
    assert_eq!(columns, vec!["id", "password"]);
    assert_eq!(before[0], vec![json!(1), json!("***")]);
    assert_eq!(after[0], vec![json!(1), json!("***")]);
}

#[test]
fn public_helpers_smoke_check() {
    assert!(is_sensitive_column("user_api_key"));
    assert!(!is_sensitive_column("order_status"));
    assert_eq!(floor_char_boundary("中文", 4), 3);
}

#[test]
fn edge_cases_deep_json_malformed_table_and_rows_and_bytes_reason() {
    // 1. 深层嵌套 JSON（超过 128 层）不栈溢出且安全收口
    let mut deep = json!({"password": "deep-secret"});
    for _ in 0..140 {
        deep = json!({"wrap": deep});
    }
    let deep_out = Output {
        body: OutputBody::Json {
            value: deep.clone(),
        },
        rows_affected: None,
    };
    let res_deep = redact_output(
        &deep_out,
        &automated_principals()[0],
        &ConnectionRules::none(),
    );
    let serialized = serde_json::to_string(&res_deep.output.body).unwrap();
    assert!(!serialized.contains("deep-secret"));
    assert!(serialized.contains("[已截断:嵌套过深]"));
    assert!(
        !serde_json::to_string(&redact_payload_value(&deep))
            .unwrap()
            .contains("deep-secret")
    );

    // 2. 畸形表行（短行、超长尾部单元格）与上游 already_truncated=true 保留
    let malformed = Output {
        body: OutputBody::Table {
            columns: vec!["id".into(), "password".into()],
            rows: vec![
                vec![json!(1)],                                                   // 短行，缺列
                vec![json!(2), json!("pw"), json!("extra AKIAIOSFODNN7EXAMPLE")], // 多余尾列
            ],
            truncated: true,
        },
        rows_affected: None,
    };
    let res_mal = redact_output(
        &malformed,
        &automated_principals()[0],
        &ConnectionRules::none(),
    );
    assert!(res_mal.truncated);
    assert!(res_mal.truncation_summary.is_none());
    let OutputBody::Table {
        rows, truncated, ..
    } = &res_mal.output.body
    else {
        panic!("期望 Table");
    };
    assert!(*truncated);
    assert_eq!(rows[0], vec![json!(1)]);
    assert_eq!(rows[1][1], json!("***"));
    assert_eq!(rows[1][2], json!("extra [已脱敏:cloud_ak]"));

    // 3. 同时超行数与超字节（RowsAndBytes）
    let big_lines = (0..260)
        .map(|i| format!("row-{i:03}: {}", "数据内容".repeat(120)))
        .collect::<Vec<_>>()
        .join("\n");
    let res_both = redact_output(
        &Output {
            body: OutputBody::Text {
                text: big_lines,
                truncated: false,
            },
            rows_affected: None,
        },
        &automated_principals()[0],
        &ConnectionRules::none(),
    );
    let summary = res_both.truncation_summary.as_ref().unwrap();
    assert_eq!(summary.reason, TruncationReason::RowsAndBytes);

    // 4. JSON 嵌套数组超 200 行 + 极小字节上限 UTF-8 安全不 panic
    let nested_arr = Output {
        body: OutputBody::Json {
            value: json!({"rows": (0..260).collect::<Vec<i32>>()}),
        },
        rows_affected: None,
    };
    let res_nested = redact_output(
        &nested_arr,
        &automated_principals()[0],
        &ConnectionRules::none(),
    );
    assert!(res_nested.truncated);
    let summary = res_nested.truncation_summary.as_ref().unwrap();
    assert_eq!(summary.reason, TruncationReason::MaxRows);
    assert_eq!(summary.original_rows, 260);
    assert_eq!(summary.kept_rows, 200);

    let tiny_json = Output {
        body: OutputBody::Json {
            value: json!({"msg": "中文测试🔐".repeat(20)}),
        },
        rows_affected: None,
    };
    for limit in [1, 2, 5, 16, 40, 128] {
        let rules = ConnectionRules::none().with_limits(OutputLimits::new(10, limit).unwrap());
        let res = redact_output(&tiny_json, &automated_principals()[0], &rules);
        assert!(res.truncated);
    }

    // 5. 截断残片 PEM、单行转义 PEM、多行 INSERT 与链式 Shell 命令
    let partial_pem = "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIPsecretBodyFragment12345";
    let r_partial = redact_payload(partial_pem);
    assert!(!r_partial.contains("MHcCAQEEIPsecretBodyFragment12345"));
    assert!(r_partial.contains("[已脱敏:private_key]"));

    let escaped_pem =
        r#"key="-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG\n-----END PRIVATE KEY-----""#;
    let r_escaped = redact_payload(escaped_pem);
    assert!(!r_escaped.contains("MIIEvQIBADANBgkqhkiG"));
    assert!(r_escaped.contains("[已脱敏:private_key]"));

    let multi_insert =
        "INSERT INTO users (name, password) VALUES ('a', 'SecretRowOne1'), ('b', 'SecretRowTwo2')";
    let r_ins = redact_payload(multi_insert);
    assert!(!r_ins.contains("SecretRowOne1"));
    assert!(!r_ins.contains("SecretRowTwo2"));

    let chained =
        "echo 'mysql ok' && mkdir -p /tmp/safe_dir && sshpass -p 'SshPass!99' ssh ops@127.0.0.1";
    let r_chain = redact_payload(chained);
    assert!(r_chain.contains("mkdir -p /tmp/safe_dir"));
    assert!(!r_chain.contains("SshPass!99"));
}
