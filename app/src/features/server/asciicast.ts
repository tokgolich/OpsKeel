/**
 * 服务器工作区纯逻辑工具：
 * 1. `asciicast` v2 终端录像解析与任意时间点帧回放切片；
 * 2. SFTP 写前统一 Diff 生成与红/绿行级解析；
 * 3. 终端高频输出吞吐合并批处理器（降低 WebView 高频输出下的重绘压力）；
 * 4. ADR-002 §2.2 AI 建议命令无换行草稿粘贴净化（严禁自动追加回车执行）。
 */

export interface AsciicastHeader {
  version: number;
  width: number;
  height: number;
  timestamp?: number;
  title?: string;
}

export interface AsciicastEvent {
  time: number;
  type: "o" | "i";
  data: string;
}

export interface ParsedAsciicast {
  header: AsciicastHeader;
  events: AsciicastEvent[];
  totalDuration: number;
  warnings: string[];
}

/** 解析 `asciicast` v2 NDJSON 录像文本。 */
export function parseAsciicastV2(rawContent: string): ParsedAsciicast {
  const lines = rawContent.split(/\r?\n/).filter((l) => l.trim().length > 0);
  const warnings: string[] = [];
  let header: AsciicastHeader = { version: 2, width: 80, height: 24 };
  const events: AsciicastEvent[] = [];

  if (lines.length === 0) {
    return {
      header,
      events,
      totalDuration: 0,
      warnings: ["录像内容为空"],
    };
  }

  try {
    const parsedHeader = JSON.parse(lines[0]) as Record<string, unknown>;
    header = {
      version:
        typeof parsedHeader.version === "number" ? parsedHeader.version : 2,
      width:
        typeof parsedHeader.width === "number" && parsedHeader.width > 0
          ? parsedHeader.width
          : 80,
      height:
        typeof parsedHeader.height === "number" && parsedHeader.height > 0
          ? parsedHeader.height
          : 24,
      timestamp:
        typeof parsedHeader.timestamp === "number"
          ? parsedHeader.timestamp
          : undefined,
      title:
        typeof parsedHeader.title === "string" ? parsedHeader.title : undefined,
    };
  } catch {
    warnings.push("首行 asciicast v2 头部解析失败，已使用默认 80×24 尺寸");
  }

  let maxTime = 0;
  for (let i = 1; i < lines.length; i += 1) {
    try {
      const tuple = JSON.parse(lines[i]) as unknown;
      if (
        Array.isArray(tuple) &&
        tuple.length >= 3 &&
        typeof tuple[0] === "number" &&
        (tuple[1] === "o" || tuple[1] === "i") &&
        typeof tuple[2] === "string"
      ) {
        const t = Math.max(0, tuple[0]);
        if (t > maxTime) {
          maxTime = t;
        }
        events.push({ time: t, type: tuple[1], data: tuple[2] });
      }
    } catch {
      warnings.push(`第 ${i + 1} 行录像帧格式损坏，已跳过`);
    }
  }

  return {
    header,
    events,
    totalDuration: maxTime,
    warnings,
  };
}

/** 拼接指定回放时间点（秒）之前的全部 stdout 录像帧，用于进度条拖动与倍速回放。 */
export function sliceAsciicastOutputUpTo(
  events: readonly AsciicastEvent[],
  timeSeconds: number,
  includeStdin = false,
): string {
  const chunks: string[] = [];
  for (let i = 0; i < events.length; i += 1) {
    const ev = events[i];
    if (ev.time > timeSeconds) {
      break;
    }
    if (ev.type === "o" || (includeStdin && ev.type === "i")) {
      chunks.push(ev.data);
    }
  }
  return chunks.join("");
}

export interface DiffLineItem {
  kind: "meta" | "hunk" | "add" | "del" | "ctx";
  text: string;
}

/** 计算两段文本的行级统一 Diff（用于在调用 `sftp.write` 前展示红/绿差异预览）。 */
export function computeSimpleUnifiedDiff(
  filePath: string,
  beforeText: string,
  afterText: string,
): { unified: string; lines: DiffLineItem[]; added: number; removed: number } {
  const a = beforeText.split("\n");
  const b = afterText.split("\n");
  const lines: DiffLineItem[] = [
    { kind: "meta", text: `--- a/${filePath}` },
    { kind: "meta", text: `+++ b/${filePath}` },
  ];

  // 对超大文件避免 O(N*M) LCS 内存膨胀，使用首尾公共前后缀裁剪 + 线性窗口对比
  let prefix = 0;
  while (prefix < a.length && prefix < b.length && a[prefix] === b[prefix]) {
    prefix += 1;
  }
  let suffix = 0;
  while (
    suffix < a.length - prefix &&
    suffix < b.length - prefix &&
    a[a.length - 1 - suffix] === b[b.length - 1 - suffix]
  ) {
    suffix += 1;
  }

  const aMid = a.slice(prefix, a.length - suffix);
  const bMid = b.slice(prefix, b.length - suffix);

  if (aMid.length === 0 && bMid.length === 0) {
    lines.push({ kind: "ctx", text: "（内容无变化）" });
    return {
      unified: lines.map((l) => l.text).join("\n"),
      lines,
      added: 0,
      removed: 0,
    };
  }

  const ctxStart = Math.max(0, prefix - 2);
  const ctxEndSuffix = Math.min(suffix, 2);
  lines.push({
    kind: "hunk",
    text: `@@ -${ctxStart + 1},${aMid.length + (prefix - ctxStart) + ctxEndSuffix} +${ctxStart + 1},${bMid.length + (prefix - ctxStart) + ctxEndSuffix} @@`,
  });

  for (let i = ctxStart; i < prefix; i += 1) {
    lines.push({ kind: "ctx", text: ` ${a[i]}` });
  }

  let added = 0;
  let removed = 0;
  if (aMid.length * bMid.length <= 250_000) {
    // 精确 LCS 回溯
    const m = aMid.length;
    const n = bMid.length;
    const dp: number[][] = Array.from({ length: m + 1 }, () =>
      new Array<number>(n + 1).fill(0),
    );
    for (let i = m - 1; i >= 0; i -= 1) {
      for (let j = n - 1; j >= 0; j -= 1) {
        if (aMid[i] === bMid[j]) {
          dp[i][j] = dp[i + 1][j + 1] + 1;
        } else {
          dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1]);
        }
      }
    }
    let i = 0;
    let j = 0;
    while (i < m && j < n) {
      if (aMid[i] === bMid[j]) {
        lines.push({ kind: "ctx", text: ` ${aMid[i]}` });
        i += 1;
        j += 1;
      } else if (dp[i + 1][j] >= dp[i][j + 1]) {
        lines.push({ kind: "del", text: `-${aMid[i]}` });
        removed += 1;
        i += 1;
      } else {
        lines.push({ kind: "add", text: `+${bMid[j]}` });
        added += 1;
        j += 1;
      }
    }
    while (i < m) {
      lines.push({ kind: "del", text: `-${aMid[i]}` });
      removed += 1;
      i += 1;
    }
    while (j < n) {
      lines.push({ kind: "add", text: `+${bMid[j]}` });
      added += 1;
      j += 1;
    }
  } else {
    for (const line of aMid) {
      lines.push({ kind: "del", text: `-${line}` });
      removed += 1;
    }
    for (const line of bMid) {
      lines.push({ kind: "add", text: `+${line}` });
      added += 1;
    }
  }

  for (let i = 0; i < ctxEndSuffix; i += 1) {
    lines.push({ kind: "ctx", text: ` ${a[a.length - suffix + i]}` });
  }

  return {
    unified: lines.map((l) => l.text).join("\n"),
    lines,
    added,
    removed,
  };
}

/** 解析后端返回或本地生成的统一 Diff 文本为带语义类别的行数组。 */
export function parseUnifiedDiffLines(unified: string): DiffLineItem[] {
  return unified.split(/\r?\n/).map((line) => {
    if (line.startsWith("+++") || line.startsWith("---")) {
      return { kind: "meta", text: line };
    }
    if (line.startsWith("@@")) {
      return { kind: "hunk", text: line };
    }
    if (line.startsWith("+")) {
      return { kind: "add", text: line };
    }
    if (line.startsWith("-")) {
      return { kind: "del", text: line };
    }
    return { kind: "ctx", text: line };
  });
}

/**
 * ADR-002 §2.2 铁律：AI 建议命令若以「无换行草稿粘贴」写入终端输入区，
 * 必须剥离尾部换行并严拒内嵌 `\r` / `\n` / `\0`，绝不自动追加回车触发执行。
 */
export function sanitizeCommandDraftForPaste(
  raw: string,
): { ok: true; draft: string } | { ok: false; reason: string } {
  if (raw.includes("\0")) {
    return { ok: false, reason: "建议命令包含非法 NUL 字符，已拦截粘贴。" };
  }
  const stripped = raw.replace(/[\r\n]+$/g, "").trim();
  if (!stripped) {
    return { ok: false, reason: "建议命令为空。" };
  }
  if (stripped.includes("\r") || stripped.includes("\n")) {
    return {
      ok: false,
      reason:
        "多行命令禁止直接粘贴到交互终端（防止触发自动回车执行），请改用受策略审批管控的离散 ssh.exec。",
    };
  }
  return { ok: true, draft: stripped };
}

/**
 * 高频终端输出分批合流器：将短时间内密集到达的 PTY 输出字节块合并后一次性提交给 xterm，
 * 防止 Linux WebKitGTK / 高吞吐日志刷屏导致主线程抖动。
 */
export interface TerminalOutputBatcher {
  push(chunk: string): void;
  flush(): void;
  getStats(): { pushedChunks: number; flushedBatches: number; totalChars: number };
}

export function createTerminalOutputBatcher(
  onFlush: (combined: string) => void,
  maxBufferedChars = 65_536,
): TerminalOutputBatcher {
  let buffer: string[] = [];
  let bufferedChars = 0;
  let pushedChunks = 0;
  let flushedBatches = 0;
  let totalChars = 0;

  function flush() {
    if (buffer.length === 0) {
      return;
    }
    const combined = buffer.join("");
    buffer = [];
    bufferedChars = 0;
    flushedBatches += 1;
    onFlush(combined);
  }

  function push(chunk: string) {
    if (!chunk) {
      return;
    }
    pushedChunks += 1;
    totalChars += chunk.length;
    buffer.push(chunk);
    bufferedChars += chunk.length;
    if (bufferedChars >= maxBufferedChars) {
      flush();
    }
  }

  return {
    push,
    flush,
    getStats() {
      return { pushedChunks, flushedBatches, totalChars };
    },
  };
}

/** 将后端 Base64 终端字节安全解码为 UTF-8 字符串（供 xterm 渲染）。 */
export function decodeBase64ToUtf8(b64: string): string {
  if (!b64) {
    return "";
  }
  try {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  } catch {
    return "";
  }
}

/** 将人工键盘输入文本编码为 Base64（无损传输任意控制序列如 Ctrl+C `\x03`）。 */
export function encodeUtf8ToBase64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

/** 带单调递增全局序号的流式事件包装，避免滑动窗口裁剪后消费游标永久卡死。 */
export interface SequencedEvent<T> {
  seq: number;
  payload: T;
}

/** 向定长滑动窗口追加带单调序号的新事件。 */
export function appendSequencedEvent<T>(
  list: readonly SequencedEvent<T>[],
  seq: number,
  payload: T,
  maxWindowSize: number,
): SequencedEvent<T>[] {
  const cap = Math.max(1, maxWindowSize);
  const next = list.length >= cap ? list.slice(list.length - cap + 1) : list.slice();
  next.push({ seq, payload });
  return next;
}

/** 按严格单调 `seq > lastConsumedSeq` 增量消费匹配条件的事件，绝不因滑动窗口裁剪而停更或吞掉终态事件。 */
export function consumeSequencedEvents<T>(
  items: readonly SequencedEvent<T>[],
  lastConsumedSeq: number,
  predicate: (payload: T) => boolean,
): { fresh: T[]; nextSeq: number } {
  const fresh: T[] = [];
  let nextSeq = lastConsumedSeq;
  for (let i = 0; i < items.length; i += 1) {
    const entry = items[i];
    if (entry.seq <= lastConsumedSeq) {
      continue;
    }
    if (entry.seq > nextSeq) {
      nextSeq = entry.seq;
    }
    if (predicate(entry.payload)) {
      fresh.push(entry.payload);
    }
  }
  return { fresh, nextSeq };
}
