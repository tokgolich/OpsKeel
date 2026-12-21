export type RuntimeKind = "browser" | "desktop";

export type PageId =
  | "workbench"
  | "connections"
  | "database"
  | "server"
  | "ai"
  | "approvals"
  | "audit"
  | "mcp"
  | "settings";

export type SettingsSectionId =
  | "appearance"
  | "general"
  | "ai"
  | "security"
  | "editor"
  | "shortcuts"
  | "about";

export type DatabaseMode = "sql" | "redis";
export type DatabaseSqlTab = "sql" | "data" | "schema";
export type DatabaseResultTab = "rows" | "messages" | "plan";
export type ServerTab = "terminal" | "files" | "logs" | "forwards";
export type ApprovalTab = "pending" | "processed";
export type McpTab = "clients" | "tools";

export type EnvironmentTag = "unlabeled" | "dev" | "test" | "staging" | "prod";

export type ConnectionKind =
  | "postgresql"
  | "mysql"
  | "sqlite"
  | "redis"
  | "ssh";

export type ConnectionPermission = "readonly" | "readwrite" | "unknown";

export type Resource<T> =
  | { status: "unavailable"; reason: string; dependency: string }
  | { status: "idle" }
  | { status: "loading" }
  | { status: "empty"; message: string }
  | { status: "ready"; data: T; updatedAt?: string }
  | { status: "error"; code: string; message: string; retryable?: boolean }
  | { status: "stale"; data: T; reason: string };

export interface ConnectionSummary {
  ref: string;
  name: string;
  kind: ConnectionKind;
  environment: EnvironmentTag;
  connected?: boolean;
  permission?: ConnectionPermission;
  defaultTarget?: string;
}

export interface Workspace {
  targetRef: string | null;
  revision: number;
  view: string;
  dirty: boolean;
  activeRequest: string | null;
  sessionRef: string | null;
}

export type ResultKind = "Table" | "Text" | "Json" | "FileList" | "Stream";

export interface InvocationView {
  localRequestId: string;
  invocationId?: string;
  targetRef: string | null;
  revision: number;
  phase:
    | "idle"
    | "submitting"
    | "awaiting_approval"
    | "running"
    | "succeeded"
    | "denied"
    | "failed"
    | "unknown";
  resultKind?: ResultKind;
}

export type RiskLevel = "L0" | "L1" | "L2" | "L3" | "L4";

export interface ApprovalView {
  invocationId: string;
  principal: "Human" | "Agent" | "MCP" | "CLI";
  capability: string;
  targetName: string;
  environment: EnvironmentTag;
  commandText: string;
  paramsHash: string;
  riskLevel: RiskLevel;
  riskReason: string;
  previewSummary: string;
  remainingMs: number;
}

export type OverlayState =
  | null
  | { kind: "quick-access" }
  | { kind: "new-connection"; initialKind?: ConnectionKind }
  | { kind: "notifications" }
  | { kind: "port-forward" }
  | { kind: "model-config" }
  | { kind: "mcp-grant" }
  | { kind: "icon-license" };

export interface ShellState {
  page: PageId;
  subview: {
    settings: SettingsSectionId;
    databaseMode: DatabaseMode;
    databaseTab: DatabaseSqlTab;
    databaseResultTab: DatabaseResultTab;
    serverTab: ServerTab;
    approvalTab: ApprovalTab;
    mcpTab: McpTab;
  };
  overlay: OverlayState;
  returnFocus: string | null;
  aiOpen: boolean;
  runtime: RuntimeKind;
}

export function formatEnvironmentLabel(env: EnvironmentTag): string {
  switch (env) {
    case "unlabeled":
      return "未标注 · 按生产处理";
    case "dev":
      return "开发";
    case "test":
      return "测试";
    case "staging":
      return "预发";
    case "prod":
      return "生产";
  }
}
