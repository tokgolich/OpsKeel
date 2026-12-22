import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import { describe, it } from "node:test";
import {
  canRestartForUpdate,
  getRestartBlockingReasons,
} from "../../bridge/desktopClient.ts";
import {
  buildRedisScanParams,
  formatRedisGetDisplay,
  formatRedisTtlLabel,
} from "../database/redisUtils.ts";
import {
  computeVirtualWindow,
  filterRowIndices,
  formatColumnAsInClause,
  formatRowsAsInsert,
  formatRowsAsJson,
  formatRowsAsMarkdown,
} from "../database/resultUtils.ts";
import {
  appendSequencedEvent,
  computeSimpleUnifiedDiff,
  consumeSequencedEvents,
  createTerminalOutputBatcher,
  decodeBase64ToUtf8,
  encodeUtf8ToBase64,
  parseAsciicastV2,
  parseUnifiedDiffLines,
  sanitizeCommandDraftForPaste,
  sliceAsciicastOutputUpTo,
} from "../server/asciicast.ts";
import {
  addNewTab,
  closeTab,
  collectOrphanedSessionsOnSync,
  collectTabSessions,
  createInitialSplitState,
  getFocusedTab,
  openConnectionTab,
  patchTab,
  selectTab,
  setTabConnection,
  syncTabsWithConnections,
  toggleSplitMode,
} from "../workspace/workspaceTabs.ts";

function makeConn(ref, name, kind, environment) {
  return {
    ref,
    name,
    kind,
    backendKind: kind === "postgresql" ? "postgres" : kind,
    environment,
    backendEnvironment: environment === "unlabeled" ? "unknown" : environment,
    targetHint: `${name}.local`,
    host: `${name}.local`,
    port: kind === "ssh" ? 22 : kind === "redis" ? 6379 : 5432,
    database: kind === "ssh" ? null : "app",
    username: "ops",
    filePath: null,
    hasSecret: true,
    permission:
      environment === "prod" || environment === "unlabeled"
        ? "readonly"
        : "readwrite",
    createdAt: "2026-12-22T00:00:00Z",
    updatedAt: "2026-12-22T00:00:00Z",
  };
}

describe("T034 跨连接多标签与左右分屏状态隔离", () => {
  it("不同标签与左右分屏面板各自独立持有连接、环境、草稿与 revision，互不串数据", () => {
    const devDb = makeConn("db-dev", "dev-orders", "postgresql", "dev");
    const prodDb = makeConn("db-prod", "prod-orders", "postgresql", "prod");
    const redisConn = makeConn("redis-1", "cache-staging", "redis", "staging");

    let state = createInitialSplitState("database");
    state = openConnectionTab(state, "database", devDb);
    assert.equal(state.tabs.length, 1);
    assert.equal(getFocusedTab(state).connectionId, "db-dev");
    assert.equal(getFocusedTab(state).environment, "dev");

    // 写入左面板草稿
    const leftId = state.leftTabId;
    state = patchTab(state, leftId, {
      sqlDraft: "SELECT * FROM dev_orders LIMIT 10;",
      dirty: true,
    });

    // 开启左右分屏，在右侧打开生产库
    state = toggleSplitMode(state, "database");
    assert.equal(state.splitEnabled, true);
    assert.equal(state.focusedPane, "right");
    state = openConnectionTab(state, "database", prodDb, "right");

    const leftTab = state.tabs.find((t) => t.id === state.leftTabId);
    const rightTab = state.tabs.find((t) => t.id === state.rightTabId);
    assert.ok(leftTab && rightTab);
    assert.notEqual(leftTab.id, rightTab.id);
    assert.equal(leftTab.connectionId, "db-dev");
    assert.equal(leftTab.environment, "dev");
    assert.equal(leftTab.sqlDraft, "SELECT * FROM dev_orders LIMIT 10;");

    assert.equal(rightTab.connectionId, "db-prod");
    assert.equal(rightTab.environment, "prod");
    assert.equal(rightTab.sqlDraft, "");

    // 在右侧再打开 Redis 标签并切换
    state = addNewTab(state, "database", redisConn);
    assert.equal(getFocusedTab(state).databaseMode, "redis");
    assert.equal(getFocusedTab(state).environment, "staging");

    // 当 dev-orders 环境标签被人工修改为 staging 时，仅 dev-orders 标签 revision 递增，不影响 prod-orders
    const prevLeftRev = leftTab.revision;
    const prevRightRev = rightTab.revision;
    const updatedDev = { ...devDb, environment: "staging" };
    state = syncTabsWithConnections(state, [updatedDev, prodDb, redisConn]);
    const syncedLeft = state.tabs.find((t) => t.id === leftId);
    const syncedProd = state.tabs.find((t) => t.connectionId === "db-prod");
    assert.equal(syncedLeft.environment, "staging");
    assert.equal(syncedLeft.revision, prevLeftRev + 1);
    assert.equal(syncedProd.revision, prevRightRev);

    // 删除连接时自动解绑目标并清空会话句柄
    state = syncTabsWithConnections(state, [prodDb]);
    const deletedTab = state.tabs.find((t) => t.id === leftId);
    assert.equal(deletedTab.connectionId, null);
    assert.equal(deletedTab.dbSessionId, null);

    // 切标签、改目标与关闭标签均保持有效回退
    state = selectTab(state, syncedProd.id, "left");
    state = setTabConnection(state, state.leftTabId, prodDb);
    state = closeTab(state, state.leftTabId, "database");
    assert.ok(state.tabs.length >= 1);
  });
});

describe("T034 useUpdater.canRestart 活跃会话与任务防误重启守卫", () => {
  it("存在未提交 SQL 事务 / PTY / 隧道 / 实时日志流 / 运行中 Agent 任一项时严禁静默重启", () => {
    const clean = {
      pendingApprovalCount: 0,
      activeRequestCount: 0,
      activeDbTransactionCount: 0,
      activePtySessionCount: 0,
      activeTunnelCount: 0,
      activeStreamCount: 0,
      activeAgentRunCount: 0,
    };
    assert.equal(canRestartForUpdate(clean), true);
    assert.deepEqual(getRestartBlockingReasons(clean), []);

    assert.equal(
      canRestartForUpdate({ ...clean, activeDbTransactionCount: 1 }),
      false,
    );
    assert.equal(
      canRestartForUpdate({ ...clean, activePtySessionCount: 1 }),
      false,
    );
    assert.equal(
      canRestartForUpdate({ ...clean, activeTunnelCount: 2 }),
      false,
    );
    assert.equal(
      canRestartForUpdate({ ...clean, activeStreamCount: 1 }),
      false,
    );
    assert.equal(
      canRestartForUpdate({ ...clean, activeAgentRunCount: 1 }),
      false,
    );

    const reasons = getRestartBlockingReasons({
      pendingApprovalCount: 1,
      activeRequestCount: 2,
      activeDbTransactionCount: 1,
      activePtySessionCount: 1,
      activeTunnelCount: 1,
      activeStreamCount: 1,
      activeAgentRunCount: 1,
    });
    assert.equal(reasons.length, 7);
    assert.ok(reasons.some((r) => r.includes("SQL 事务")));
    assert.ok(reasons.some((r) => r.includes("SSH 交互终端")));
    assert.ok(reasons.some((r) => r.includes("端口转发")));
    assert.ok(reasons.some((r) => r.includes("实时服务日志流")));
    assert.ok(reasons.some((r) => r.includes("内置 Agent")));
  });
});

describe("T034 数据库结果集高频格式化与脱敏复制开关", () => {
  it("支持 INSERT / IN(...) / JSON / Markdown，并准确执行敏感列与模式脱敏", () => {
    const columns = ["id", "email", "password_hash", "note"];
    const rows = [
      [1, "alice@example.com", "secret-pw-123", "Bearer eyJhbGciOiJIUzI1NiJ9"],
      [2, "bob@example.com", "secret-pw-456", "key=sk-1234567890abcdef"],
    ];

    const insertRedacted = formatRowsAsInsert(
      "users",
      columns,
      rows,
      "mysql",
      true,
    );
    assert.ok(insertRedacted.includes("INSERT INTO `users`"));
    assert.ok(!insertRedacted.includes("secret-pw-123"));
    assert.ok(!insertRedacted.includes("alice@example.com"));
    assert.ok(!insertRedacted.includes("sk-1234567890abcdef"));
    assert.ok(insertRedacted.includes("[已脱敏]"));

    const insertRaw = formatRowsAsInsert("users", columns, rows, "postgres", false);
    assert.ok(insertRaw.includes('INSERT INTO "users"'));
    assert.ok(insertRaw.includes("alice@example.com"));

    const inClause = formatColumnAsInClause(columns, rows, 0, "sqlite", true);
    assert.equal(inClause, '"id" IN (1, 2)');

    const jsonText = formatRowsAsJson(columns, rows, true);
    const parsed = JSON.parse(jsonText);
    assert.equal(parsed.length, 2);
    assert.equal(parsed[0].password_hash, "[已脱敏]");

    const md = formatRowsAsMarkdown(columns, rows, true);
    assert.ok(md.startsWith("| id | email | password_hash | note |"));
    assert.ok(!md.includes("secret-pw-456"));
  });
});

describe("T034 服务器安全边界：asciicast v2 回放、SFTP 统一 Diff 与无换行草稿净化", () => {
  it("asciicast v2 解析与时间轴切片准确还原输出帧", () => {
    const cast = [
      JSON.stringify({ version: 2, width: 100, height: 30, title: "demo" }),
      JSON.stringify([0.1, "o", "$ uname -a\r\n"]),
      JSON.stringify([0.5, "o", "Linux host 6.8\r\n"]),
      JSON.stringify([1.2, "i", "secret_should_not_appear"]),
      JSON.stringify([2.0, "o", "done\r\n"]),
    ].join("\n");

    const parsed = parseAsciicastV2(cast);
    assert.equal(parsed.header.width, 100);
    assert.equal(parsed.events.length, 4);
    assert.equal(parsed.totalDuration, 2.0);

    const mid = sliceAsciicastOutputUpTo(parsed.events, 1.5, false);
    assert.ok(mid.includes("Linux host 6.8"));
    assert.ok(!mid.includes("secret_should_not_appear"));
    assert.ok(!mid.includes("done"));
  });

  it("SFTP 写前统一 Diff 生成红绿行级变更并统计增删行数", () => {
    const before = "worker_processes 1;\nkeepalive_timeout 30;\n";
    const after = "worker_processes auto;\nkeepalive_timeout 65;\n";
    const diff = computeSimpleUnifiedDiff("/etc/nginx/nginx.conf", before, after);
    assert.equal(diff.added, 2);
    assert.equal(diff.removed, 2);
    const reparsed = parseUnifiedDiffLines(diff.unified);
    assert.ok(reparsed.some((l) => l.kind === "del" && l.text.includes("worker_processes 1;")));
    assert.ok(reparsed.some((l) => l.kind === "add" && l.text.includes("worker_processes auto;")));
  });

  it("ADR-002 §2.2：草稿粘贴剥离末尾换行且严拒多行命令与 NUL，防止 AI 建议一键回车直发 PTY", () => {
    const single = sanitizeCommandDraftForPaste("  systemctl status nginx \r\n");
    assert.deepEqual(single, { ok: true, draft: "systemctl status nginx" });

    const multi = sanitizeCommandDraftForPaste("cd /tmp\nrm -rf demo");
    assert.equal(multi.ok, false);

    const crInjected = sanitizeCommandDraftForPaste("ls\rid");
    assert.equal(crInjected.ok, false);

    const nulInjected = sanitizeCommandDraftForPaste("echo hi\0");
    assert.equal(nulInjected.ok, false);

    // Base64 双向无损（含中文与 Ctrl+C 控制字节）
    const sample = "查看日志\x03\r\n";
    assert.equal(decodeBase64ToUtf8(encodeUtf8ToBase64(sample)), sample);
  });
});

describe("T034 性能基线实测：10 万行虚拟大表格与终端高吞吐输出批处理", () => {
  it("基准 1：100,000 行结果集虚拟窗口切片（2,000 次滚动）与本地快筛保持毫秒级响应", () => {
    const TOTAL_ROWS = 100_000;
    const rows = new Array(TOTAL_ROWS);
    for (let i = 0; i < TOTAL_ROWS; i += 1) {
      rows[i] = [
        i + 1,
        `order_${i}`,
        i % 5 === 0 ? "PAID" : "PENDING",
        (i * 13) % 9999,
        i % 1000 === 42 ? "needle_target_row" : "normal_payload",
        "2026-12-22T08:00:00Z",
      ];
    }

    // 1. 2,000 次连续滚动窗口切片（模拟 10 万行高速拖拽滚动条）
    const tSliceStart = performance.now();
    let maxVisible = 0;
    for (let s = 0; s < 2000; s += 1) {
      const scrollTop = Math.floor((s / 1999) * (TOTAL_ROWS * 32));
      const range = computeVirtualWindow({
        totalRows: TOTAL_ROWS,
        scrollTop,
        viewportHeight: 480,
        rowHeight: 32,
        overscan: 10,
      });
      if (range.visibleCount > maxVisible) {
        maxVisible = range.visibleCount;
      }
      assert.ok(range.endIndex <= TOTAL_ROWS);
    }
    const sliceMs = performance.now() - tSliceStart;
    const perFrameSliceMs = sliceMs / 2000;

    // 2. 100,000 行本地关键词快速筛选（指定列 & 全列）
    const tColFilterStart = performance.now();
    const colMatched = filterRowIndices(rows, "needle_target_row", 4);
    const colFilterMs = performance.now() - tColFilterStart;
    assert.equal(colMatched.length, 100);

    const tAllFilterStart = performance.now();
    const allMatched = filterRowIndices(rows, "needle_target_row", null);
    const allFilterMs = performance.now() - tAllFilterStart;
    assert.equal(allMatched.length, 100);

    console.log(
      `[BENCH:VIRTUAL_TABLE_100K] rows=${TOTAL_ROWS} scroll_samples=2000 max_rendered_rows=${maxVisible} total_slice_ms=${sliceMs.toFixed(2)} avg_frame_slice_ms=${perFrameSliceMs.toFixed(4)} col_filter_ms=${colFilterMs.toFixed(2)} full_filter_ms=${allFilterMs.toFixed(2)}`,
    );

    // 验证窗口渲染行数严格有界且单帧切片远低于 16ms 帧预算
    assert.ok(maxVisible <= 40, `期望渲染窗口行数 ≤ 40，实际 ${maxVisible}`);
    assert.ok(perFrameSliceMs < 1.0, `单帧虚拟切片应 < 1ms，实际 ${perFrameSliceMs}ms`);
    assert.ok(colFilterMs < 500, `10 万行单列快筛应 < 500ms，实际 ${colFilterMs}ms`);
  });

  it("基准 2：终端高频输出 50,000 块（> 4 MB ANSI 日志）Base64 解码与批处理合流吞吐", () => {
    const CHUNKS = 50_000;
    const sampleLine =
      "\x1b[32m2026-12-22T08:00:00Z INFO\x1b[0m worker=4 req_id=019abc latency=12ms status=200\r\n";
    const sampleB64 = encodeUtf8ToBase64(sampleLine);

    let receivedChars = 0;
    const batcher = createTerminalOutputBatcher((combined) => {
      receivedChars += combined.length;
    }, 65_536);

    const tStart = performance.now();
    for (let i = 0; i < CHUNKS; i += 1) {
      batcher.push(decodeBase64ToUtf8(sampleB64));
    }
    batcher.flush();
    const elapsedMs = performance.now() - tStart;

    const stats = batcher.getStats();
    const totalBytes = receivedChars;
    const throughputMBs = totalBytes / (1024 * 1024) / (elapsedMs / 1000);

    console.log(
      `[BENCH:TERMINAL_THROUGHPUT] chunks=${stats.pushedChunks} flushed_batches=${stats.flushedBatches} total_chars=${stats.totalChars} elapsed_ms=${elapsedMs.toFixed(2)} throughput_mb_s=${throughputMBs.toFixed(2)}`,
    );

    assert.equal(stats.pushedChunks, CHUNKS);
    assert.equal(receivedChars, CHUNKS * sampleLine.length);
    assert.ok(
      stats.flushedBatches < CHUNKS / 100,
      "批处理合流应将 50,000 细碎块压缩超 100 倍以降低 WebView 重绘开销",
    );
    assert.ok(elapsedMs < 3000, `5 万块终端输出处理应 < 3s，实际 ${elapsedMs}ms`);
  });
});

describe("T034 审查缺陷回归：流式事件窗口、Redis 契约、孤儿会话清理与增强脱敏", () => {
  it("回归 #1：滑动窗口裁剪至 800 条后，2000 条连续事件与 recording_frozen/closed 终态均完整消费不卡死", () => {
    let windowEvents = [];
    let seq = 0;
    let lastConsumedSeq = 0;
    const received = [];

    for (let i = 1; i <= 1998; i += 1) {
      const targetSid = i % 10 === 0 ? "other-pty" : "pty-1";
      windowEvents = appendSequencedEvent(
        windowEvents,
        ++seq,
        { sessionId: targetSid, kind: "output", seqNum: i },
        800,
      );
      // 模拟每累积 100 条触发一次 React 消费周期
      if (i % 100 === 0) {
        const step = consumeSequencedEvents(
          windowEvents,
          lastConsumedSeq,
          (ev) => ev.sessionId === "pty-1",
        );
        lastConsumedSeq = step.nextSeq;
        received.push(...step.fresh);
      }
    }

    // 推入最后两个终态前后的关键事件（此时窗口早已被裁剪超过 1200 条）
    windowEvents = appendSequencedEvent(
      windowEvents,
      ++seq,
      { sessionId: "pty-1", kind: "recording_frozen", reason: "disk full" },
      800,
    );
    windowEvents = appendSequencedEvent(
      windowEvents,
      ++seq,
      { sessionId: "pty-1", kind: "closed", reason: "eof" },
      800,
    );
    assert.equal(windowEvents.length, 800);

    const finalStep = consumeSequencedEvents(
      windowEvents,
      lastConsumedSeq,
      (ev) => ev.sessionId === "pty-1",
    );
    lastConsumedSeq = finalStep.nextSeq;
    received.push(...finalStep.fresh);

    // 1998 中有 199 条属于 other-pty，余下 1799 条输出 + 1 recording_frozen + 1 closed = 1801
    assert.equal(received.length, 1801);
    assert.equal(received[received.length - 2].kind, "recording_frozen");
    assert.equal(received[received.length - 1].kind, "closed");
    assert.equal(lastConsumedSeq, 2000);

    // 幂等校验：再次以相同游标消费应返回空数组
    const noop = consumeSequencedEvents(
      windowEvents,
      lastConsumedSeq,
      (ev) => ev.sessionId === "pty-1",
    );
    assert.equal(noop.fresh.length, 0);
    assert.equal(noop.nextSeq, 2000);
  });

  it("回归 #3：Redis SCAN 参数严格使用 u64 number cursor，GET 正确解析 ttl_secs 与 payload", () => {
    const scanParams = buildRedisScanParams({
      cursor: 128.9,
      pattern: "  session:*  ",
      count: 250,
    });
    assert.equal(typeof scanParams.cursor, "number");
    assert.equal(scanParams.cursor, 128);
    assert.equal(scanParams.pattern, "session:*");
    assert.equal(scanParams.count, 250);
    assert.equal(scanParams.max_keys, 500);
    assert.deepEqual(Object.keys(scanParams).sort(), [
      "count",
      "cursor",
      "max_keys",
      "pattern",
    ]);

    const negativeGuard = buildRedisScanParams({
      cursor: -5,
      pattern: "",
      count: 99999,
    });
    assert.equal(negativeGuard.cursor, 0);
    assert.equal(negativeGuard.pattern, "*");
    assert.equal(negativeGuard.count, 1000);

    assert.equal(formatRedisTtlLabel(-1), "永不过期 (-1)");
    assert.equal(formatRedisTtlLabel(-2), "键不存在 (-2)");
    assert.equal(formatRedisTtlLabel(120), "120s");
    assert.equal(formatRedisTtlLabel(undefined), "—");

    const strView = formatRedisGetDisplay({
      key: "k:json",
      key_type: "string",
      ttl_secs: 60,
      payload: {
        type: "string",
        value: { text: '{"ok":true}', decoded_as: "json", truncated: false },
      },
    });
    assert.equal(strView.decodedAs, "json");
    assert.equal(strView.bodyText, '{"ok":true}');
    assert.equal(strView.truncated, false);

    const noneView = formatRedisGetDisplay({
      key: "k:missing",
      key_type: "none",
      ttl_secs: -2,
      payload: { type: "none" },
    });
    assert.ok(noneView.bodyText.includes("不存在"));

    const hashView = formatRedisGetDisplay({
      key: "k:hash",
      key_type: "hash",
      ttl_secs: -1,
      payload: {
        type: "hash",
        fields: [{ field: "a", value: { text: "1" } }],
        truncated: true,
      },
    });
    assert.equal(hashView.decodedAs, "hash");
    assert.equal(hashView.truncated, true);
    assert.ok(hashView.bodyText.includes('"field": "a"'));
  });

  it("回归 #5：关标签、连接改环境或删连接/清空前均准确收集孤儿 DbSession / PtySession 句柄", () => {
    const devDb = makeConn("db-1", "dev-db", "postgresql", "dev");
    const ssh1 = makeConn("ssh-1", "app-dev", "ssh", "dev");

    let dbState = createInitialSplitState("database");
    dbState = openConnectionTab(dbState, "database", devDb);
    dbState = patchTab(dbState, dbState.leftTabId, { dbSessionId: "dbsess-1" });

    assert.deepEqual(collectTabSessions(dbState, dbState.leftTabId), {
      dbSessionId: "dbsess-1",
      ptySessionId: null,
    });

    // 环境由 dev 升为 prod：必须识别出待关孤儿 dbSessionId 且同步后清空句柄并递增 revision
    const prodDb = { ...devDb, environment: "prod" };
    const envOrphans = collectOrphanedSessionsOnSync(dbState, [prodDb]);
    assert.deepEqual(envOrphans.dbSessionIds, ["dbsess-1"]);
    const syncedDb = syncTabsWithConnections(dbState, [prodDb]);
    assert.equal(syncedDb.tabs[0].dbSessionId, null);
    assert.equal(syncedDb.tabs[0].environment, "prod");
    assert.equal(syncedDb.tabs[0].revision, dbState.tabs[0].revision + 1);

    // 连接删除 / 清空场景：同样收集出活跃 PTY 会话句柄
    let srvState = createInitialSplitState("server");
    srvState = openConnectionTab(srvState, "server", ssh1);
    srvState = patchTab(srvState, srvState.leftTabId, {
      ptySessionId: "ptysess-9",
    });
    const delOrphans = collectOrphanedSessionsOnSync(srvState, []);
    assert.deepEqual(delOrphans.ptySessionIds, ["ptysess-9"]);
    const syncedSrv = syncTabsWithConnections(srvState, []);
    assert.equal(syncedSrv.tabs[0].connectionId, null);
    assert.equal(syncedSrv.tabs[0].ptySessionId, null);
  });

  it("回归 脱敏增强：结果集脱敏复制屏蔽 JWT、PEM 私钥块与云厂商 AK（AKIA/LTAI）", () => {
    const columns = ["id", "payload"];
    const fakeJwt =
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    const fakePem =
      "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj\n-----END PRIVATE KEY-----";
    const fakeAwsAk = "AKIAIOSFODNN7EXAMPLE";
    const fakeAliAk = "LTAI5tAbCdEfGhIjKlMnOpQr";
    const rows = [
      [1, `jwt=${fakeJwt}`],
      [2, fakePem],
      [3, `aws=${fakeAwsAk} ali=${fakeAliAk}`],
    ];

    const jsonRedacted = formatRowsAsJson(columns, rows, true);
    assert.ok(!jsonRedacted.includes("eyJhbGciOi"));
    assert.ok(!jsonRedacted.includes("BEGIN PRIVATE KEY"));
    assert.ok(!jsonRedacted.includes("MIIEvQIBADAN"));
    assert.ok(!jsonRedacted.includes(fakeAwsAk));
    assert.ok(!jsonRedacted.includes(fakeAliAk));
    assert.ok(jsonRedacted.includes("[已脱敏:jwt]"));
    assert.ok(jsonRedacted.includes("[已脱敏:private_key]"));
    assert.ok(jsonRedacted.includes("[已脱敏:cloud_ak]"));
  });
});
