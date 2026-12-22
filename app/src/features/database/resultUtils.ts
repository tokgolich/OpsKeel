/**
 * 数据库结果集高频操作引擎：
 * - O(1) 虚拟窗口切片（流畅支撑 10 万+ 行结果集）；
 * - 快速本地筛选（零行对象拷贝）；
 * - 一键复制为 `INSERT` / `IN (...)` / `JSON` / `Markdown`（支持敏感列/模式脱敏复制开关）；
 * - 本地查询历史与 SQL 片段管理。
 */

export interface VirtualWindowInput {
  totalRows: number;
  scrollTop: number;
  viewportHeight: number;
  rowHeight: number;
  overscan?: number;
}

export interface VirtualWindowRange {
  startIndex: number;
  endIndex: number;
  offsetTop: number;
  totalHeight: number;
  visibleCount: number;
}

/** O(1) 计算虚拟表格当前应渲染的行切片窗口。 */
export function computeVirtualWindow(
  input: VirtualWindowInput,
): VirtualWindowRange {
  const totalRows = Math.max(0, Math.floor(input.totalRows));
  const rowHeight = Math.max(16, Math.floor(input.rowHeight));
  const viewportHeight = Math.max(rowHeight, Math.floor(input.viewportHeight));
  const overscan = Math.max(0, Math.floor(input.overscan ?? 8));
  const totalHeight = totalRows * rowHeight;

  if (totalRows === 0) {
    return {
      startIndex: 0,
      endIndex: 0,
      offsetTop: 0,
      totalHeight: 0,
      visibleCount: 0,
    };
  }

  const clampedScroll = Math.max(0, Math.min(input.scrollTop, totalHeight));
  const firstVisible = Math.floor(clampedScroll / rowHeight);
  const visibleRows = Math.ceil(viewportHeight / rowHeight);
  const startIndex = Math.max(0, firstVisible - overscan);
  const endIndex = Math.min(totalRows, firstVisible + visibleRows + overscan);

  return {
    startIndex,
    endIndex,
    offsetTop: startIndex * rowHeight,
    totalHeight,
    visibleCount: Math.max(0, endIndex - startIndex),
  };
}

/** 返回匹配关键字的行索引数组（不拷贝行数据，支持 10 万行级快速筛选）。 */
export function filterRowIndices(
  rows: readonly (readonly unknown[])[],
  keyword: string,
  columnIndex?: number | null,
): number[] {
  const kw = keyword.trim().toLowerCase();
  const len = rows.length;
  if (!kw) {
    const all = new Array<number>(len);
    for (let i = 0; i < len; i += 1) {
      all[i] = i;
    }
    return all;
  }

  const matched: number[] = [];
  const hasCol =
    typeof columnIndex === "number" && Number.isInteger(columnIndex) && columnIndex >= 0;

  for (let i = 0; i < len; i += 1) {
    const row = rows[i];
    if (hasCol) {
      const cell = row[columnIndex];
      if (cellMatchesKeyword(cell, kw)) {
        matched.push(i);
      }
      continue;
    }
    for (let c = 0; c < row.length; c += 1) {
      if (cellMatchesKeyword(row[c], kw)) {
        matched.push(i);
        break;
      }
    }
  }
  return matched;
}

function cellMatchesKeyword(cell: unknown, kwLower: string): boolean {
  if (cell === null || cell === undefined) {
    return "null".includes(kwLower);
  }
  if (typeof cell === "string") {
    return cell.toLowerCase().includes(kwLower);
  }
  if (typeof cell === "number" || typeof cell === "boolean") {
    return String(cell).toLowerCase().includes(kwLower);
  }
  try {
    return JSON.stringify(cell).toLowerCase().includes(kwLower);
  } catch {
    return String(cell).toLowerCase().includes(kwLower);
  }
}

const SENSITIVE_COL_REGEX =
  /(pass(word|wd|phrase)?|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|auth|credential|phone|mobile|tel|email|mail|id[_-]?card|ssn|bank|card[_-]?no)/i;

const SENSITIVE_VALUE_PATTERNS: readonly [RegExp, string][] = [
  [
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    "[已脱敏:private_key]",
  ],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "[已脱敏:jwt]"],
  [/\b(?:AKIA|ASIA|LTAI)[A-Za-z0-9]{12,}\b/g, "[已脱敏:cloud_ak]"],
  [/\b(sk-[A-Za-z0-9_-]{12,})\b/g, "[已脱敏:api_key]"],
  [/\b(gh[pousr]_[A-Za-z0-9]{16,})\b/g, "[已脱敏:token]"],
  [/\b(Bearer\s+[A-Za-z0-9._~+/=-]{8,})/gi, "Bearer [已脱敏:token]"],
  [/\b(1[3-9]\d)\d{4}(\d{4})\b/g, "$1****$2"],
  [/\b([A-Za-z0-9._%+-]{1,2})[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g, "$1***@$2"],
];

export function isSensitiveColumnName(columnName: string): boolean {
  return SENSITIVE_COL_REGEX.test(columnName);
}

/** 对单元格值执行可选的前端脱敏（供「脱敏复制」使用，防止把敏感列原值直接贴进群聊/工单）。 */
export function maybeRedactCell(
  columnName: string,
  value: unknown,
  redactSensitive: boolean,
): unknown {
  if (!redactSensitive || value === null || value === undefined) {
    return value;
  }
  if (isSensitiveColumnName(columnName)) {
    return "[已脱敏]";
  }
  if (typeof value === "string") {
    let out = value;
    for (const [pattern, replacement] of SENSITIVE_VALUE_PATTERNS) {
      out = out.replace(pattern, replacement);
    }
    return out;
  }
  return value;
}

export function formatCellText(value: unknown): string {
  if (value === null || value === undefined) {
    return "NULL";
  }
  if (typeof value === "string") {
    return value;
  }
  if (typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

export function quoteSqlIdent(
  name: string,
  engine: "sqlite" | "mysql" | "postgres" = "sqlite",
): string {
  if (engine === "mysql") {
    return `\`${name.replace(/`/g, "``")}\``;
  }
  return `"${name.replace(/"/g, '""')}"`;
}

export function formatSqlLiteral(value: unknown): string {
  if (value === null || value === undefined) {
    return "NULL";
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? String(value) : "NULL";
  }
  if (typeof value === "boolean") {
    return value ? "TRUE" : "FALSE";
  }
  const str = typeof value === "string" ? value : JSON.stringify(value);
  return `'${str.replace(/'/g, "''")}'`;
}

/** 一键复制为标准方言 INSERT 语句集合。 */
export function formatRowsAsInsert(
  tableName: string,
  columns: readonly string[],
  rows: readonly (readonly unknown[])[],
  engine: "sqlite" | "mysql" | "postgres" = "sqlite",
  redactSensitive = true,
): string {
  const safeTable = quoteSqlIdent(tableName.trim() || "result_table", engine);
  const colList = columns.map((c) => quoteSqlIdent(c, engine)).join(", ");
  return rows
    .map((row) => {
      const vals = columns.map((col, idx) =>
        formatSqlLiteral(maybeRedactCell(col, row[idx], redactSensitive)),
      );
      return `INSERT INTO ${safeTable} (${colList}) VALUES (${vals.join(", ")});`;
    })
    .join("\n");
}

/** 一键复制指定列为 SQL `col IN (...)` 条件片段（自动去重）。 */
export function formatColumnAsInClause(
  columns: readonly string[],
  rows: readonly (readonly unknown[])[],
  columnIndex = 0,
  engine: "sqlite" | "mysql" | "postgres" = "sqlite",
  redactSensitive = true,
): string {
  const colName = columns[columnIndex] ?? "id";
  const seen = new Set<string>();
  const literals: string[] = [];
  for (const row of rows) {
    const val = maybeRedactCell(colName, row[columnIndex], redactSensitive);
    if (val === null || val === undefined) {
      continue;
    }
    const lit = formatSqlLiteral(val);
    if (!seen.has(lit)) {
      seen.add(lit);
      literals.push(lit);
    }
  }
  return `${quoteSqlIdent(colName, engine)} IN (${literals.join(", ")})`;
}

/** 一键复制为格式化 JSON 数组。 */
export function formatRowsAsJson(
  columns: readonly string[],
  rows: readonly (readonly unknown[])[],
  redactSensitive = true,
): string {
  const objects = rows.map((row) => {
    const obj: Record<string, unknown> = {};
    for (let i = 0; i < columns.length; i += 1) {
      obj[columns[i]] = maybeRedactCell(columns[i], row[i], redactSensitive);
    }
    return obj;
  });
  return JSON.stringify(objects, null, 2);
}

/** 一键复制为 Markdown 表格。 */
export function formatRowsAsMarkdown(
  columns: readonly string[],
  rows: readonly (readonly unknown[])[],
  redactSensitive = true,
): string {
  if (columns.length === 0) {
    return "";
  }
  const escapeMd = (text: string) =>
    text.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
  const header = `| ${columns.map(escapeMd).join(" | ")} |`;
  const sep = `| ${columns.map(() => "---").join(" | ")} |`;
  const body = rows.map(
    (row) =>
      `| ${columns
        .map((col, idx) =>
          escapeMd(formatCellText(maybeRedactCell(col, row[idx], redactSensitive))),
        )
        .join(" | ")} |`,
  );
  return [header, sep, ...body].join("\n");
}

export interface QueryHistoryEntry {
  id: string;
  sql: string;
  connectionName: string;
  executedAt: string;
  invocationId?: string;
  rowCount?: number;
}

export interface SqlSnippet {
  id: string;
  title: string;
  sql: string;
  updatedAt: string;
}

const SNIPPETS_KEY = "opskeel.sql_snippets.v1";

export function loadSqlSnippets(): SqlSnippet[] {
  if (typeof window === "undefined") {
    return [];
  }
  try {
    const raw = window.localStorage.getItem(SNIPPETS_KEY);
    if (!raw) {
      return [];
    }
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      return [];
    }
    return parsed.filter(
      (item): item is SqlSnippet =>
        item &&
        typeof item === "object" &&
        typeof item.id === "string" &&
        typeof item.title === "string" &&
        typeof item.sql === "string",
    );
  } catch {
    return [];
  }
}

export function saveSqlSnippets(snippets: readonly SqlSnippet[]): void {
  if (typeof window === "undefined") {
    return;
  }
  try {
    window.localStorage.setItem(SNIPPETS_KEY, JSON.stringify(snippets.slice(0, 100)));
  } catch {
    // 存储受限时忽略，不影响内存可用性
  }
}
