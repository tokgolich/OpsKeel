use std::time::{Duration, Instant};

use opskeel_core::{
    CapabilityId, ConnectionRef, Decision, Environment, InvokeCtx, InvokeRequest, ParseOutcome,
    Preview, PreviewDetail, Principal, RiskAssessment, RiskCode, RiskLevel, RiskReason,
};
use opskeel_policy::{
    ApprovalAction, ApprovalError, ApprovalOutcome, ApprovalQueue, ApprovalRequest,
    DEFAULT_APPROVAL_TIMEOUT, DESKTOP_OFFLINE_REASON,
};

fn sample_request(
    principal: Principal,
    environment: Environment,
    connection_name: &str,
    risk: RiskLevel,
    params_hash: [u8; 32],
    timeout: Duration,
) -> ApprovalRequest {
    let ctx = InvokeCtx::from_request(
        InvokeRequest {
            principal,
            target: Some(ConnectionRef::generate()),
            parent: None,
            timeout: Duration::from_secs(60),
        },
        environment,
    );
    let assessment = RiskAssessment::new(
        risk,
        vec![RiskReason::new(RiskCode::BoundedWrite, "测试风险")],
        ParseOutcome::Parsed,
        Some(10),
    );
    let preview = Preview {
        summary: "将影响 10 行".into(),
        affected: Some(10),
        detail: PreviewDetail::Text {
            text: "UPDATE orders SET status = 1 WHERE id <= 10".into(),
        },
    };
    ApprovalRequest::from_ctx(
        &ctx,
        CapabilityId::new("db.query").unwrap(),
        connection_name,
        "UPDATE orders SET status = 1 WHERE id <= 10",
        params_hash,
        assessment,
    )
    .with_preview(preview)
    .with_timeout(timeout)
}

#[tokio::test]
async fn desktop_offline_immediately_denies_with_contract_message() {
    let queue = ApprovalQueue::new();
    assert!(!queue.is_desktop_online());
    assert_eq!(queue.default_timeout(), DEFAULT_APPROVAL_TIMEOUT);
    assert_eq!(DEFAULT_APPROVAL_TIMEOUT, Duration::from_secs(300));

    let req = sample_request(
        Principal::McpClient {
            client: "cursor".into(),
            grant: opskeel_core::Uuid::now_v7(),
        },
        Environment::Staging,
        "staging-db",
        RiskLevel::L2,
        [1u8; 32],
        DEFAULT_APPROVAL_TIMEOUT,
    );
    let outcome = queue.request_approval(req).await.unwrap();
    assert!(outcome.is_desktop_offline());
    assert_eq!(
        outcome.to_decision(),
        Decision::Deny {
            reason: DESKTOP_OFFLINE_REASON.into(),
        }
    );
    assert_eq!(queue.pending_count(), 0);
}

#[tokio::test]
async fn desktop_disconnect_while_waiting_wakes_and_denies_pending_requests() {
    let queue = ApprovalQueue::new();
    let mut desktop1 = queue.register_desktop_approver();
    let desktop2 = queue.register_desktop_approver();
    assert!(queue.is_desktop_online());
    assert_eq!(queue.desktop_approver_count(), 2);

    let req = sample_request(
        Principal::Cli { tty: false },
        Environment::Staging,
        "staging-db",
        RiskLevel::L2,
        [2u8; 32],
        DEFAULT_APPROVAL_TIMEOUT,
    );
    let pending = queue.enqueue(req.clone()).unwrap();
    let card = desktop1.next_request().await.expect("桌面端应收到卡片");
    assert_eq!(card.invocation_id, req.invocation_id);

    // 仅断开一个桌面端时，仍有另一个在线，等待中的请求保持有效
    desktop2.disconnect();
    assert!(queue.is_desktop_online());
    assert_eq!(queue.pending_count(), 1);

    // 最后一个桌面端断开后，立即唤醒等待方返回 DesktopOffline
    desktop1.disconnect();
    assert!(!queue.is_desktop_online());
    assert_eq!(queue.pending_count(), 0);

    let outcome = pending.wait().await;
    assert!(outcome.is_desktop_offline());
    assert_eq!(
        outcome.to_decision(),
        Decision::Deny {
            reason: DESKTOP_OFFLINE_REASON.into(),
        }
    );
}

/// 契约用例 #6：默认 5 分钟超时落 Expired（虚拟时钟精确验证 300s 边界）。
#[tokio::test(start_paused = true)]
async fn default_five_minute_timeout_falls_back_to_expired() {
    let queue = ApprovalQueue::new();
    let mut desktop = queue.register_desktop_approver();
    let req = sample_request(
        Principal::BuiltinAgent {
            session: opskeel_core::Uuid::now_v7(),
            model: "m".into(),
        },
        Environment::Dev,
        "dev-db",
        RiskLevel::L3,
        [3u8; 32],
        DEFAULT_APPROVAL_TIMEOUT,
    );
    let id = req.invocation_id;
    let pending = queue.enqueue(req).unwrap();
    let _card = desktop.next_request().await.unwrap();

    let wait_task = tokio::spawn(async move { pending.wait().await });

    // 推进 299 秒：仍未超时，卡片还在待审批队列
    tokio::time::advance(Duration::from_secs(299)).await;
    tokio::task::yield_now().await;
    assert!(!wait_task.is_finished());
    assert_eq!(queue.pending_count(), 1);

    // 再推进 2 秒越过 5 分钟：立即超时落 Expired
    tokio::time::advance(Duration::from_secs(2)).await;
    let outcome = wait_task.await.unwrap();
    assert!(outcome.is_expired());
    assert!(outcome.to_decision().is_deny());
    assert_eq!(queue.pending_count(), 0);

    // 超时后尝试批准必须返回 Expired
    let err = queue
        .resolve(
            id,
            ApprovalAction::Approve {
                approver: "human:desktop-1".into(),
                params_hash: [3u8; 32],
                confirmed_connection_name: None,
            },
        )
        .unwrap_err();
    assert_eq!(err, ApprovalError::Expired(id));
}

#[tokio::test]
async fn real_clock_expiry_blocks_resolve_and_receipt_reuse() {
    let queue = ApprovalQueue::new();
    let _desktop = queue.register_desktop_approver();

    // 1. 真实时钟超时后直接 resolve → Expired
    let req1 = sample_request(
        Principal::Cli { tty: true },
        Environment::Staging,
        "staging-db",
        RiskLevel::L2,
        [4u8; 32],
        Duration::from_millis(25),
    );
    let id1 = req1.invocation_id;
    let pending1 = queue.enqueue(req1).unwrap();
    tokio::time::sleep(Duration::from_millis(45)).await;
    let err = queue
        .resolve(
            id1,
            ApprovalAction::Approve {
                approver: "human:desktop-1".into(),
                params_hash: [4u8; 32],
                confirmed_connection_name: None,
            },
        )
        .unwrap_err();
    assert_eq!(err, ApprovalError::Expired(id1));
    assert!(pending1.wait().await.is_expired());

    // 2. 批准拿到回执后若拖延到过期再执行复核 → Expired
    let req2 = sample_request(
        Principal::Cli { tty: true },
        Environment::Staging,
        "staging-db",
        RiskLevel::L2,
        [5u8; 32],
        Duration::from_millis(40),
    );
    let id2 = req2.invocation_id;
    let pending2 = queue.enqueue(req2).unwrap();
    queue
        .resolve(
            id2,
            ApprovalAction::Approve {
                approver: "human:desktop-1".into(),
                params_hash: [5u8; 32],
                confirmed_connection_name: None,
            },
        )
        .unwrap();
    let ApprovalOutcome::Approved(receipt) = pending2.wait().await else {
        panic!("应先获批");
    };
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        receipt.verify_and_consume(&[5u8; 32], "staging-db"),
        Err(ApprovalError::Expired(id2))
    );

    // 3. 入队时已经过期的请求直接落 Expired，不进入待审批队列
    let mut pre_expired = sample_request(
        Principal::Cli { tty: false },
        Environment::Staging,
        "staging-db",
        RiskLevel::L2,
        [6u8; 32],
        Duration::from_secs(10),
    );
    pre_expired.expires_at = Instant::now() - Duration::from_secs(1);
    let outcome = queue.request_approval(pre_expired).await.unwrap();
    assert!(outcome.is_expired());
    assert_eq!(queue.pending_count(), 0);
}

/// 契约用例 #7：参数哈希篡改在批准期与执行前复核期均被拦截。
#[tokio::test]
async fn params_hash_tampering_and_target_mismatch_are_rejected() {
    let queue = ApprovalQueue::new();
    let _desktop = queue.register_desktop_approver();

    let original_hash = [0xAA; 32];
    let tampered_hash = [0xBB; 32];

    let req = sample_request(
        Principal::BuiltinAgent {
            session: opskeel_core::Uuid::now_v7(),
            model: "m".into(),
        },
        Environment::Staging,
        "staging-orders",
        RiskLevel::L2,
        original_hash,
        DEFAULT_APPROVAL_TIMEOUT,
    );
    let id = req.invocation_id;
    let pending = queue.enqueue(req).unwrap();

    // 1. 批准提交时哈希不匹配 → 报错且不批准，卡片留在待审批
    let err = queue
        .resolve(
            id,
            ApprovalAction::Approve {
                approver: "human:desktop-1".into(),
                params_hash: tampered_hash,
                confirmed_connection_name: None,
            },
        )
        .unwrap_err();
    assert_eq!(err, ApprovalError::ParamsHashMismatch { invocation_id: id });
    assert_eq!(queue.pending_count(), 1);

    // 2. 用正确哈希批准，随后执行前参数被篡改为 tampered_hash → verify_and_consume 拒绝！
    queue
        .resolve(
            id,
            ApprovalAction::Approve {
                approver: "human:desktop-1".into(),
                params_hash: original_hash,
                confirmed_connection_name: None,
            },
        )
        .unwrap();
    let ApprovalOutcome::Approved(receipt) = pending.wait().await else {
        panic!("应批准成功");
    };
    assert_eq!(
        receipt.verify_and_consume(&tampered_hash, "staging-orders"),
        Err(ApprovalError::ParamsHashMismatch { invocation_id: id })
    );

    // 3. 批准后篡改目标连接名 → TargetMismatch
    let req2 = sample_request(
        Principal::BuiltinAgent {
            session: opskeel_core::Uuid::now_v7(),
            model: "m".into(),
        },
        Environment::Staging,
        "staging-orders",
        RiskLevel::L2,
        original_hash,
        DEFAULT_APPROVAL_TIMEOUT,
    );
    let id2 = req2.invocation_id;
    let pending2 = queue.enqueue(req2).unwrap();
    queue
        .resolve(
            id2,
            ApprovalAction::Approve {
                approver: "human:desktop-1".into(),
                params_hash: original_hash,
                confirmed_connection_name: None,
            },
        )
        .unwrap();
    let ApprovalOutcome::Approved(receipt2) = pending2.wait().await else {
        panic!("应批准成功");
    };
    assert_eq!(
        receipt2.verify_and_consume(&original_hash, "prod-orders"),
        Err(ApprovalError::TargetMismatch {
            invocation_id: id2,
            expected: "staging-orders".into(),
            actual: "prod-orders".into(),
        })
    );

    // 4. 正常路径：参数与连接名一致，verify_and_consume 成功
    let req3 = sample_request(
        Principal::BuiltinAgent {
            session: opskeel_core::Uuid::now_v7(),
            model: "m".into(),
        },
        Environment::Staging,
        "staging-orders",
        RiskLevel::L2,
        original_hash,
        DEFAULT_APPROVAL_TIMEOUT,
    );
    let id3 = req3.invocation_id;
    let pending3 = queue.enqueue(req3).unwrap();
    queue
        .resolve(
            id3,
            ApprovalAction::Approve {
                approver: "human:desktop-1".into(),
                params_hash: original_hash,
                confirmed_connection_name: None,
            },
        )
        .unwrap();
    let ApprovalOutcome::Approved(receipt3) = pending3.wait().await else {
        panic!("应批准成功");
    };
    let verified = receipt3
        .verify_and_consume(&original_hash, "staging-orders")
        .expect("未篡改参数应复核通过");
    assert_eq!(verified.invocation_id, id3);
    assert_eq!(verified.approver, "human:desktop-1");
    assert_eq!(verified.params_hash, original_hash);
}

/// 生产 / 未标注 L3 及允许确认的 L4 必须手输连接名复核；输错或省略一律拒绝批准。
#[tokio::test]
async fn prod_and_unknown_l3_and_non_prod_l4_require_exact_connection_name() {
    let queue = ApprovalQueue::new();
    let _desktop = queue.register_desktop_approver();

    let must_confirm_cases = [
        (Environment::Prod, RiskLevel::L3, "order-prod"),
        (Environment::Unknown, RiskLevel::L3, "untagged-db"),
        (Environment::Dev, RiskLevel::L4, "dev-mysql"),
        (Environment::Staging, RiskLevel::L4, "staging-mysql"),
    ];

    for (env, risk, conn_name) in must_confirm_cases {
        let hash = [0x11; 32];
        let req = sample_request(
            Principal::Human {
                device: "desktop-1".into(),
            },
            env,
            conn_name,
            risk,
            hash,
            DEFAULT_APPROVAL_TIMEOUT,
        );
        assert!(req.requires_connection_name());
        let id = req.invocation_id;
        let pending = queue.enqueue(req).unwrap();

        // 省略连接名 → 拒绝批准
        let err_none = queue
            .resolve(
                id,
                ApprovalAction::Approve {
                    approver: "human:desktop-1".into(),
                    params_hash: hash,
                    confirmed_connection_name: None,
                },
            )
            .unwrap_err();
        assert!(matches!(
            err_none,
            ApprovalError::ConnectionNameMismatch { .. }
        ));

        // 输错连接名 → 拒绝批准（含大小写或空格差异）
        for wrong in [
            "wrong-db",
            &conn_name.to_uppercase(),
            &format!(" {conn_name}"),
        ] {
            let err_wrong = queue
                .resolve(
                    id,
                    ApprovalAction::Approve {
                        approver: "human:desktop-1".into(),
                        params_hash: hash,
                        confirmed_connection_name: Some(wrong.to_owned()),
                    },
                )
                .unwrap_err();
            assert!(matches!(
                err_wrong,
                ApprovalError::ConnectionNameMismatch { .. }
            ));
        }
        // 卡片仍未被批准
        assert_eq!(queue.pending_count(), 1);

        // 精确输入正确连接名 → 批准通过
        queue
            .resolve(
                id,
                ApprovalAction::Approve {
                    approver: "human:desktop-1".into(),
                    params_hash: hash,
                    confirmed_connection_name: Some(conn_name.to_owned()),
                },
            )
            .unwrap();
        let ApprovalOutcome::Approved(receipt) = pending.wait().await else {
            panic!("精确输入连接名后应批准成功");
        };
        receipt.verify_and_consume(&hash, conn_name).unwrap();
    }

    // 需二次确认的请求若 connection_name 为空，入队即拒绝
    let bad_req = sample_request(
        Principal::Human {
            device: "desktop-1".into(),
        },
        Environment::Prod,
        "   ",
        RiskLevel::L3,
        [0x22; 32],
        DEFAULT_APPROVAL_TIMEOUT,
    );
    assert!(matches!(
        queue.enqueue(bad_req),
        Err(ApprovalError::InvalidInput(_))
    ));
}

#[tokio::test]
async fn deny_and_deny_with_reason_and_input_validation() {
    let queue = ApprovalQueue::new();
    let _desktop = queue.register_desktop_approver();

    // 1. 普通拒绝 Deny
    let req1 = sample_request(
        Principal::Cli { tty: false },
        Environment::Prod,
        "order-prod",
        RiskLevel::L1,
        [0x33; 32],
        DEFAULT_APPROVAL_TIMEOUT,
    );
    let id1 = req1.invocation_id;
    let p1 = queue.enqueue(req1).unwrap();

    // 空审批人被拒绝
    assert!(matches!(
        queue.resolve(
            id1,
            ApprovalAction::Deny {
                approver: "  ".into(),
            }
        ),
        Err(ApprovalError::InvalidInput(_))
    ));

    queue
        .resolve(
            id1,
            ApprovalAction::Deny {
                approver: "human:desktop-1".into(),
            },
        )
        .unwrap();
    let outcome1 = p1.wait().await;
    assert!(matches!(
        outcome1,
        ApprovalOutcome::Denied {
            ref approver,
            reason: None,
        } if approver == "human:desktop-1"
    ));
    assert!(outcome1.to_decision().is_deny());

    // 2. DenyWithReason：拒绝并告诉 Agent 原因
    let req2 = sample_request(
        Principal::BuiltinAgent {
            session: opskeel_core::Uuid::now_v7(),
            model: "m".into(),
        },
        Environment::Staging,
        "staging-db",
        RiskLevel::L3,
        [0x44; 32],
        DEFAULT_APPROVAL_TIMEOUT,
    );
    let id2 = req2.invocation_id;
    let p2 = queue.enqueue(req2).unwrap();

    // 空原因被拒绝
    assert!(matches!(
        queue.resolve(
            id2,
            ApprovalAction::DenyWithReason {
                approver: "human:desktop-1".into(),
                reason: "   ".into(),
            }
        ),
        Err(ApprovalError::InvalidInput(_))
    ));

    queue
        .resolve(
            id2,
            ApprovalAction::DenyWithReason {
                approver: "human:desktop-1".into(),
                reason: "请加上 WHERE tenant_id = 42 条件后再提交".into(),
            },
        )
        .unwrap();
    let outcome2 = p2.wait().await;
    assert!(matches!(
        outcome2,
        ApprovalOutcome::Denied {
            ref approver,
            reason: Some(ref r),
        } if approver == "human:desktop-1" && r.contains("WHERE tenant_id = 42")
    ));
    assert!(matches!(
        outcome2.to_decision(),
        Decision::Deny { reason } if reason.contains("WHERE tenant_id = 42")
    ));
}

#[tokio::test]
async fn duplicate_and_concurrent_resolution_only_consumes_once() {
    let queue = ApprovalQueue::new();
    let _desktop = queue.register_desktop_approver();

    let hash = [0x55; 32];
    let req = sample_request(
        Principal::Cli { tty: true },
        Environment::Staging,
        "staging-db",
        RiskLevel::L2,
        hash,
        DEFAULT_APPROVAL_TIMEOUT,
    );
    let id = req.invocation_id;
    let dup_req = req.clone();
    let pending = queue.enqueue(req).unwrap();

    // 重复提交相同 invocation_id 被拒
    assert_eq!(
        queue.enqueue(dup_req).unwrap_err(),
        ApprovalError::DuplicateInvocation(id)
    );

    // 16 个并发任务同时抢先 resolve，严格有且仅有 1 个成功，其余 15 个返回 AlreadyResolved
    let mut handles = Vec::new();
    for i in 0..16 {
        let q = queue.clone();
        handles.push(tokio::spawn(async move {
            q.resolve(
                id,
                ApprovalAction::Approve {
                    approver: format!("human:desktop-{i}"),
                    params_hash: hash,
                    confirmed_connection_name: None,
                },
            )
        }));
    }

    let mut ok_count = 0usize;
    let mut already_resolved_count = 0usize;
    for h in handles {
        match h.await.unwrap() {
            Ok(()) => ok_count += 1,
            Err(ApprovalError::AlreadyResolved(got)) if got == id => already_resolved_count += 1,
            other => panic!("预期 Ok 或 AlreadyResolved，实得 {other:?}"),
        }
    }
    assert_eq!(ok_count, 1);
    assert_eq!(already_resolved_count, 15);

    // 事后再尝试 Deny 同样返回 AlreadyResolved
    assert_eq!(
        queue.resolve(
            id,
            ApprovalAction::Deny {
                approver: "human:late".into(),
            }
        ),
        Err(ApprovalError::AlreadyResolved(id))
    );

    let ApprovalOutcome::Approved(receipt) = pending.wait().await else {
        panic!("应有且仅有一次批准成功");
    };
    receipt.verify_and_consume(&hash, "staging-db").unwrap();
}

#[tokio::test]
async fn dropping_pending_approval_cleans_up_queue() {
    let queue = ApprovalQueue::new();
    let _desktop = queue.register_desktop_approver();

    let req = sample_request(
        Principal::Cli { tty: false },
        Environment::Staging,
        "staging-db",
        RiskLevel::L2,
        [0x66; 32],
        DEFAULT_APPROVAL_TIMEOUT,
    );
    let id = req.invocation_id;
    let pending = queue.enqueue(req).unwrap();
    assert_eq!(queue.pending_count(), 1);
    assert_eq!(queue.pending().len(), 1);

    // 调用方主动取消（Drop），待审批卡片应立刻清理
    drop(pending);
    assert_eq!(queue.pending_count(), 0);
    assert_eq!(
        queue.resolve(
            id,
            ApprovalAction::Deny {
                approver: "human:desktop-1".into(),
            }
        ),
        Err(ApprovalError::AlreadyResolved(id))
    );
}

#[test]
fn approval_action_serde_and_queue_create_request_helpers() {
    let actions = [
        ApprovalAction::Approve {
            approver: "human:mac".into(),
            params_hash: [0x77; 32],
            confirmed_connection_name: Some("order-prod".into()),
        },
        ApprovalAction::Deny {
            approver: "human:mac".into(),
        },
        ApprovalAction::DenyWithReason {
            approver: "human:mac".into(),
            reason: "需要补充 WHERE 条件".into(),
        },
    ];
    for action in actions {
        let json = serde_json::to_string(&action).unwrap();
        let back: ApprovalAction = serde_json::from_str(&json).unwrap();
        assert_eq!(back, action);
    }

    let queue = ApprovalQueue::with_default_timeout(Duration::from_secs(45));
    let ctx_human = InvokeCtx::from_request(
        InvokeRequest {
            principal: Principal::Human {
                device: "mac".into(),
            },
            target: Some(ConnectionRef::generate()),
            parent: None,
            timeout: Duration::from_secs(60),
        },
        Environment::Prod,
    );
    let assess = RiskAssessment::new(RiskLevel::L3, vec![], ParseOutcome::Parsed, None);
    let req = queue.create_request(
        &ctx_human,
        CapabilityId::new("db.query").unwrap(),
        "order-prod",
        "ALTER TABLE t ADD COLUMN x INT",
        [0x88; 32],
        assess,
    );
    assert_eq!(req.approval_kind(), opskeel_policy::ApprovalKind::Confirm);
    assert!(req.requires_connection_name());
    assert!(!req.is_expired());
    assert!(req.remaining() <= Duration::from_secs(45));
}
