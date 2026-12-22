/**
 * Redis 工作区纯逻辑工具：对齐后端 `opskeel-caps::redis_caps` 与 `opskeel-conn::redis` 精确契约：
 * - `RedisScanParams.cursor` 为无符号整数 `u64`（JSON number，严禁传字符串）；
 * - `RedisGetResult.ttl_secs`（`-1` 永不过期，`-2` 键不存在）；
 * - `RedisGetResult.payload` 按 `{ type: "string" | "hash" | "list" | "set" | "zset" | "stream" | "none" | "unsupported", ... }` 展示。
 */

export interface RedisScanPayload {
  cursor: number;
  pattern: string;
  count: number;
  max_keys: number;
}

export interface RedisScanResultDto {
  keys: string[];
  next_cursor: number;
  finished: boolean;
  truncated: boolean;
  iterations: number;
  count_applied: number;
  duration_ms: number;
}

export interface DecodedRedisValueDto {
  text?: string;
  decoded_as?: string;
  encoding?: string;
  byte_len?: number;
  truncated?: boolean;
  [k: string]: unknown;
}

export interface RedisKeyDetailDto {
  key: string;
  key_type?: string;
  ttl_secs?: number;
  payload?: {
    type?: string;
    value?: DecodedRedisValueDto;
    fields?: Array<{ field: string; value: DecodedRedisValueDto }>;
    items?: DecodedRedisValueDto[];
    members?: unknown[];
    entries?: unknown[];
    total_len?: number;
    truncated?: boolean;
    raw_type?: string;
    [k: string]: unknown;
  };
  duration_ms?: number;
  [k: string]: unknown;
}

/** 构造严格符合 `RedisScanParams`（`deny_unknown_fields`、`cursor: u64`）的参数对象。 */
export function buildRedisScanParams(input: {
  cursor: number;
  pattern: string;
  count: number;
  maxKeys?: number;
}): RedisScanPayload {
  const safeCursor =
    Number.isFinite(input.cursor) && input.cursor >= 0
      ? Math.floor(input.cursor)
      : 0;
  const safeCount = Math.max(
    1,
    Math.min(1000, Math.floor(Number.isFinite(input.count) ? input.count : 100)),
  );
  const safeMaxKeys = Math.max(
    1,
    Math.min(2000, Math.floor(input.maxKeys ?? 500)),
  );
  return {
    cursor: safeCursor,
    pattern: input.pattern.trim() || "*",
    count: safeCount,
    max_keys: safeMaxKeys,
  };
}

/** 将后端 `ttl_secs` 规整为可读中文标签。 */
export function formatRedisTtlLabel(ttlSecs: number | null | undefined): string {
  if (ttlSecs === null || ttlSecs === undefined || !Number.isFinite(ttlSecs)) {
    return "—";
  }
  if (ttlSecs === -1) {
    return "永不过期 (-1)";
  }
  if (ttlSecs === -2) {
    return "键不存在 (-2)";
  }
  if (ttlSecs < 0) {
    return `${ttlSecs}s`;
  }
  return `${ttlSecs}s`;
}

/** 从后端 `RedisGetResult` 提取易于阅读的展示文本与解码摘要。 */
export function formatRedisGetDisplay(detail: RedisKeyDetailDto): {
  decodedAs: string | null;
  truncated: boolean;
  bodyText: string;
} {
  const payload = detail.payload;
  if (!payload || typeof payload !== "object") {
    return {
      decodedAs: null,
      truncated: false,
      bodyText: JSON.stringify(detail, null, 2),
    };
  }
  if (payload.type === "none") {
    return {
      decodedAs: null,
      truncated: false,
      bodyText: "（Key 不存在或已过期）",
    };
  }
  if (payload.type === "string" && payload.value) {
    const val = payload.value;
    const decodedAs =
      typeof val.decoded_as === "string"
        ? val.decoded_as
        : typeof val.encoding === "string"
          ? val.encoding
          : null;
    const bodyText =
      typeof val.text === "string"
        ? val.text
        : JSON.stringify(val, null, 2);
    return {
      decodedAs,
      truncated: Boolean(val.truncated),
      bodyText,
    };
  }
  return {
    decodedAs: payload.type ?? null,
    truncated: Boolean(payload.truncated),
    bodyText: JSON.stringify(payload, null, 2),
  };
}
