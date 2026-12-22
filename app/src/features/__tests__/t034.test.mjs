import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import { describe, it } from "node:test";
import {
  canRestartForUpdate,
  getRestartBlockingReasons,
} from "../../bridge/desktopClient.ts";
import {
  computeVirtualWindow,
  filterRowIndices,
  formatColumnAsInClause,
  formatRowsAsInsert,
  formatRowsAsJson,
  formatRowsAsMarkdown,
} from "../database/resultUtils.ts";
import {
  computeSimpleUnifiedDiff,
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
