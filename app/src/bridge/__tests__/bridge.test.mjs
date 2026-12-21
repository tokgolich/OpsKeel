import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  AUDIT_WRITE_FAILED_BANNER,
  BROWSER_PREVIEW_BACKEND_REASON,
  canRestartForUpdate,
  computeRemainingMs,
  createDesktopClient,
  createLatestRequestGuard,
  createRevisionGuard,
  hasAnyExpiredApproval,
  normalizeBridgeError,
} from "../desktopClient.ts";

describe("Bridge: 浏览器预览安全降级（不崩溃、不伪造数据）", () => {
  it("纯浏览器环境下所有业务接口诚实返回 unavailable 且不触发任何 Tauri invoke", async () => {
    let invoked = 0;
    const client = createDesktopClient({
      isDesktopRuntime: () => false,
      invoke: async () => {
        invoked += 1;
        throw new Error("should not be called");
      },
      listen: async () => {
        invoked += 1;
        return () => {};
      },
    });

    assert.equal(client.isDesktop(), false);

    const conns = await client.listConnections();
    assert.equal(conns.ok, false);
    assert.equal(conns.unavailable, true);
    assert.equal(conns.reason, BROWSER_PREVIEW_BACKEND_REASON);

    const query = await client.invokeCapability({
      capabilityId: "db.query",
      targetId: "01900000-0000-7000-8000-000000000001",
      params: { sql: "SELECT 1" },
    });
    assert.equal(query.ok, false);
    assert.equal(query.unavailable, true);

    const audit = await client.searchAudit({});
    assert.equal(audit.ok, false);
    assert.equal(audit.unavailable, true);

    const unsub = await client.subscribeApprovalChanged(() => {});
    unsub();

    assert.equal(invoked, 0);
  });
});

describe("B2 / B3: RevisionGuard 目标切换防串数据与单次提交防重", () => {
  it("从目标 A 切到目标 B 后，迟到的目标 A 响应必须被丢弃，绝不污染目标 B", () => {
    const guard = createRevisionGuard("conn-a");
    const reqA = guard.beginRequest("query");
    assert.ok(reqA);
    assert.equal(reqA.targetRef, "conn-a");
    assert.equal(reqA.revision, 1);

    // 同一通道在请求完成前禁止重复提交（防连点 / Cmd+Enter 重复提交）
    assert.equal(guard.beginRequest("query"), null);

    // 切换到目标 B，revision 递增
    const revB = guard.switchTarget("conn-b");
    assert.equal(revB, 2);

    // 目标 A 的迟到响应到达：isCurrent 与 finishRequest 必须返回 false
    assert.equal(guard.isCurrent(reqA), false);
    assert.equal(guard.finishRequest(reqA), false);

    // 目标 B 可立即发起并正常接收自己的响应
    const reqB = guard.beginRequest("query");
    assert.ok(reqB);
    assert.equal(reqB.targetRef, "conn-b");
    assert.equal(reqB.revision, 2);
    assert.equal(guard.isCurrent(reqB), true);
    assert.equal(guard.finishRequest(reqB), true);

    // 再切回目标 A 时，旧的 rev 1 请求依然视为过期，绝不误用
    const revBackToA = guard.switchTarget("conn-a");
    assert.equal(revBackToA, 3);
    assert.equal(guard.isCurrent(reqA), false);
  });

  it("多通道隔离（schema 与 query 互不阻塞），撤销授权 bumpRevision 使旧响应全部失效", () => {
    const guard = createRevisionGuard("conn-a");
    const schemaTok = guard.beginRequest("schema");
    const queryTok = guard.beginRequest("query");
    assert.ok(schemaTok);
    assert.ok(queryTok);
    assert.equal(guard.isCurrent(schemaTok), true);
    assert.equal(guard.isCurrent(queryTok), true);

    guard.bumpRevision();
    assert.equal(guard.isCurrent(schemaTok), false);
    assert.equal(guard.isCurrent(queryTok), false);
  });
});

describe("C2: 审计写入失败全局阻断错误归一化与结果隐藏", () => {
  it("AUDIT_WRITE_FAILED 始终映射为固定阻断文案且不可自动重试", async () => {
    const client = createDesktopClient({
      isDesktopRuntime: () => true,
      invoke: async () => {
        throw {
          code: "AUDIT_WRITE_FAILED",
          message: "raw detail",
          auditBlocked: true,
          retryable: true,
        };
      },
      listen: async () => () => {},
    });

    const res = await client.invokeCapability({
      capabilityId: "db.query",
      targetId: "01900000-0000-7000-8000-000000000001",
      params: { sql: "SELECT 1" },
    });

    assert.equal(res.ok, false);
    assert.equal(res.unavailable, false);
    if (!res.ok && !res.unavailable) {
      assert.equal(res.error.code, "AUDIT_WRITE_FAILED");
      assert.equal(res.error.auditBlocked, true);
      assert.equal(res.error.retryable, false);
      assert.equal(res.error.message, AUDIT_WRITE_FAILED_BANNER);
    }

    const fromString = normalizeBridgeError("Error: AUDIT_WRITE_FAILED");
    assert.equal(fromString.auditBlocked, true);
    assert.equal(fromString.message, AUDIT_WRITE_FAILED_BANNER);
  });
});

describe("T014 联调：canRestartForUpdate 在待审批或活跃查询期间阻止重启", () => {
  it("仅当待审批数与活跃请求数均为 0 时允许自动重启", () => {
    assert.equal(
      canRestartForUpdate({ pendingApprovalCount: 0, activeRequestCount: 0 }),
      true,
    );
    assert.equal(
      canRestartForUpdate({ pendingApprovalCount: 1, activeRequestCount: 0 }),
      false,
    );
    assert.equal(
      canRestartForUpdate({ pendingApprovalCount: 0, activeRequestCount: 1 }),
      false,
    );
    assert.equal(
      canRestartForUpdate({ pendingApprovalCount: 2, activeRequestCount: 3 }),
      false,
    );
  });
});

describe("DTO 转换：未标注环境按生产映射且不泄露凭据字段", () => {
  it("listConnections 将 postgres/unknown 规整为 postgresql/unlabeled 并保留布尔 hasSecret", async () => {
    const client = createDesktopClient({
      isDesktopRuntime: () => true,
      invoke: async (cmd) => {
        assert.equal(cmd, "list_connections");
        return [
          {
            ref: "01900000-0000-7000-8000-000000000009",
            name: "sandbox-pg",
            kind: "postgres",
            host: "127.0.0.1",
            port: 5432,
            database: "orders",
            username: "ro",
            filePath: null,
            sshOptions: null,
            environment: "unknown",
            effectiveEnvironment: "prod",
            targetHint: "127.0.0.1:5432",
            hasSecret: true,
            permission: "readonly",
            createdAt: "2026-12-21T00:00:00.000000Z",
            updatedAt: "2026-12-21T00:00:00.000000Z",
          },
        ];
      },
      listen: async () => () => {},
    });

    const res = await client.listConnections();
    assert.equal(res.ok, true);
    if (res.ok) {
      assert.equal(res.data.length, 1);
      assert.equal(res.data[0].kind, "postgresql");
      assert.equal(res.data[0].environment, "unlabeled");
      assert.equal(res.data[0].effectiveEnvironment, "prod");
      assert.equal(res.data[0].hasSecret, true);
      assert.equal(res.data[0].permission, "readonly");
      assert.equal("password" in res.data[0], false);
    }
  });
});

import {
  buildQuickAccessItems,
  filterQuickAccessItems,
} from "../../shell/quickAccess.ts";

describe("QuickAccess 联调：仅索引后端返回的真实连接摘要", () => {
  it("传入真实连接摘要后可按名称或目标定位，绝不凭空伪造连接", () => {
    const items = buildQuickAccessItems({
      resolvedTheme: "light",
      aiOpen: false,
      railExpanded: true,
      isMac: true,
      connections: [
        {
          ref: "01900000-0000-7000-8000-000000000010",
          name: "prod-orders-sandbox",
          kind: "sqlite",
          environment: "prod",
          defaultTarget: "/tmp/prod-orders.sqlite",
        },
      ],
    });

    const hits = filterQuickAccessItems(items, "prod-orders-sandbox");
    assert.equal(hits.length, 1);
    assert.equal(hits[0]?.category, "连接");
    assert.deepEqual(hits[0]?.action, {
      type: "select-connection",
      connectionRef: "01900000-0000-7000-8000-000000000010",
      kind: "sqlite",
    });
  });
});

describe("审批倒计时独立锚点与快速切卡 / 审计乱序守卫", () => {
  it("详情倒计时基于独立获取锚点计算，绝不重复扣减列表快照到点开详情之间的耗时", () => {
    // 列表在 t=0 收到 5 分钟（300_000ms）剩余时长
    const listAnchorMs = 1_000_000;
    // 2.5 分钟（150_000ms）后用户点开详情，后端实时返回剩余 150_000ms
    const detailAnchorMs = listAnchorMs + 150_000;
    const detailServerRemainingMs = 150_000;

    // 紧接着 1 秒后（t = detailAnchorMs + 1000）渲染详情倒计时：应剩余 149_000ms，而非被误判归零过期
    const detailRemain = computeRemainingMs(
      detailServerRemainingMs,
      detailAnchorMs,
      detailAnchorMs + 1_000,
    );
    assert.equal(detailRemain, 149_000);

    // 若列表中有某条在 300_000ms 后归零，hasAnyExpiredApproval 返回 true 触发节流刷新
    assert.equal(
      hasAnyExpiredApproval(
        [{ remainingMs: 300_000 }],
        listAnchorMs,
        listAnchorMs + 299_000,
      ),
      false,
    );
    assert.equal(
      hasAnyExpiredApproval(
        [{ remainingMs: 300_000 }],
        listAnchorMs,
        listAnchorMs + 300_000,
      ),
      true,
    );
  });

  it("createLatestRequestGuard 拦截审批快速切卡与审计筛选并发时的晚返回旧响应", () => {
    const guard = createLatestRequestGuard();
    const seqA = guard.next();
    assert.equal(guard.isLatest(seqA), true);

    // 快速切到卡片 B（或切换新审计筛选）
    const seqB = guard.next();
    assert.equal(guard.isLatest(seqA), false, "晚返回的 A 响应必须丢弃");
    assert.equal(guard.isLatest(seqB), true);

    // 卡片消失 / 页面卸载调用 invalidate：B 同样失效
    guard.invalidate();
    assert.equal(guard.isLatest(seqB), false);
  });
});
