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
export type BackendEnvironment = "dev" | "test" | "staging" | "prod" | "unknown";

export type ConnectionKind =
  | "postgresql"
  | "mysql"
  | "sqlite"
  | "redis"
  | "ssh";

export type BackendConnectionKind =
  | "postgres"
  | "mysql"
  | "sqlite"
  | "redis"
  | "ssh";

export type ConnectionPermission = "readonly" | "readwrite" | "unknown";

export type SecretKind = "password" | "ssh_passphrase" | "token";

export type Resource<T> =
  | { status: "unavailable"; reason: string; dependency: string }
  | { status: "idle" }
  | { status: "loading" }
  | { status: "empty"; message: string }
  | { status: "ready"; data: T; updatedAt?: string }
  | { status: "error"; code: string; message: string; retryable?: boolean }
  | { status: "stale"; data: T; reason: string };

export interface BridgeError {
  code: string;
  message: string;
  auditBlocked: boolean;
  retryable: boolean;
  invocationId?: string;
}

export interface SshOptions {
  identity_file?: string;
  proxy_jump?: string;
  identities_only?: boolean;
  host_alias?: string;
}

export interface ConnectionSummary {
  ref: string;
  name: string;
  kind: ConnectionKind;
  environment: EnvironmentTag;
  connected?: boolean;
  permission?: ConnectionPermission;
  defaultTarget?: string;
  hasSecret?: boolean;
}

export interface ConnectionDetail extends ConnectionSummary {
  backendKind: BackendConnectionKind;
  rawEnvironment: BackendEnvironment;
  effectiveEnvironment: EnvironmentTag;
  host: string | null;
  port: number | null;
  database: string | null;
  username: string | null;
  filePath: string | null;
  sshOptions: SshOptions | null;
  targetHint: string | null;
  hasSecret: boolean;
  permission: ConnectionPermission;
  createdAt: string;
  updatedAt: string;
}

export interface RawConnectionDetailDto {
  ref: string;
  name: string;
  kind: BackendConnectionKind;
  host: string | null;
  port: number | null;
  database: string | null;
  username: string | null;
  filePath: string | null;
  sshOptions: SshOptions | null;
  environment: BackendEnvironment;
  effectiveEnvironment: BackendEnvironment;
  targetHint: string | null;
  hasSecret: boolean;
  permission: ConnectionPermission;
  createdAt: string;
  updatedAt: string;
}

export interface CreateConnectionPayload {
  name: string;
  kind: BackendConnectionKind;
  host?: string | null;
  port?: number | null;
  database?: string | null;
  username?: string | null;
  filePath?: string | null;
  sshOptions?: SshOptions | null;
  password?: string | null;
}

export interface UpdateConnectionPayload {
  connectionId: string;
  name?: string;
  host?: string | null;
  port?: number | null;
  database?: string | null;
  username?: string | null;
  filePath?: string | null;
  sshOptions?: SshOptions | null;
}

export interface EnvironmentChangeItem {
  connection_ref: { id: string };
  connection_name: string;
  kind: BackendConnectionKind;
  from: BackendEnvironment;
  to: BackendEnvironment;
  changed: boolean;
  is_downgrade: boolean;
  leaves_prod_protection: boolean;
}

export interface EnvironmentChangePlan {
  items: EnvironmentChangeItem[];
  changed_count: number;
  downgrade_count: number;
  prod_downgrade_count: number;
  requires_confirmation: boolean;
}

export interface SshConfigEntry {
  alias: string;
  host_name: string;
  port: number | null;
  user: string | null;
  identity_file: string | null;
  proxy_jump: string | null;
  identities_only: boolean | null;
  default_environment: BackendEnvironment;
}

export interface SshImportPreviewItem {
  entry: SshConfigEntry;
  default_environment: BackendEnvironment;
  suggested_environment: BackendEnvironment;
  matched_rule: string | null;
  is_downgrade_from_default: boolean;
}

export interface SshConfigPreviewResponse {
  resolvedPath: string;
  items: SshImportPreviewItem[];
  skippedPatterns: string[];
  warnings: string[];
}

export interface CapabilityDescriptor {
  id: string;
  title: string;
  description: string;
  domain: string;
  effect: string;
  resultKind: ResultKind;
  supportsPreview: boolean;
}

export interface RuntimeStatus {
  deviceId: string;
  desktopApproverOnline: boolean;
  pendingApprovalCount: number;
  secretStorageMode: string;
  capabilities: CapabilityDescriptor[];
}

export interface Workspace {
  targetRef: string | null;
  revision: number;
  view: string;
  dirty: boolean;
  activeRequest: string | null;
  sessionRef: string | null;
}

export type ResultKind = "table" | "text" | "json" | "file_list" | "stream";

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

export interface RiskReason {
  code: string;
  message: string;
}

export type AuditDecision =
  | "allow"
  | "approved"
  | "unattended"
  | "denied"
  | "expired"
  | "failed";

export type OutputBody =
  | {
      type: "table";
      columns: string[];
      rows: unknown[][];
      truncated: boolean;
    }
  | {
      type: "text";
      text: string;
      truncated: boolean;
    }
  | {
      type: "json";
      value: unknown;
    }
  | {
      type: "file_list";
      entries: Array<{
        path: string;
        kind: "file" | "dir" | "symlink" | "other";
        size: number | null;
      }>;
    };

export interface OutputPayload {
  body: OutputBody;
  rows_affected: number | null;
}

export interface TruncationSummary {
  original_rows: number;
  returned_rows: number;
  original_bytes: number;
  returned_bytes: number;
  reasons: string[];
}

export interface RedactionStats {
  redacted_cells: number;
  redacted_patterns: number;
}

export interface InvokeCapabilityResponse {
  invocationId: string;
  resultKind: ResultKind;
  output: OutputPayload;
  truncated: boolean;
  truncationSummary: TruncationSummary | null;
  redactionStats: RedactionStats;
  auditSeq: number;
  notice: string | null;
  decision: AuditDecision;
  riskLevel: RiskLevel;
  riskReasons: RiskReason[];
}

export interface ColumnSchema {
  name: string;
  data_type: string;
  nullable: boolean;
  default_value?: string | null;
  is_primary_key: boolean;
}

export interface IndexSchema {
  name: string;
  columns: string[];
  unique: boolean;
  is_primary?: boolean;
}

export interface TableSchema {
  name: string;
  kind: "table" | "view";
  columns: ColumnSchema[];
  primary_key: string[];
  indexes: IndexSchema[];
}

export interface DatabaseSchema {
  name: string;
  tables: TableSchema[];
}

export interface SchemaSnapshot {
  engine: "sqlite" | "mysql" | "postgres";
  databases: DatabaseSchema[];
  duration_ms: number;
}

export type PreviewDetail =
  | {
      type: "row_sample";
      columns: string[];
      before: unknown[][];
      after: unknown[][];
    }
  | {
      type: "diff";
      unified: string;
    }
  | {
      type: "command";
      command: string;
      host: string;
      user: string;
      workdir: string | null;
    }
  | {
      type: "key_sample";
      matched: number;
      sample: string[];
    }
  | {
      type: "text";
      text: string;
    };

export interface PreviewPayload {
  summary: string;
  affected: number | null;
  detail: PreviewDetail;
}

export interface ApprovalSummary {
  invocationId: string;
  principalKind: string;
  principalLabel: string;
  approvalKind: "confirm" | "approve";
  capability: string;
  connectionName: string;
  environment: BackendEnvironment;
  effectiveEnvironment: BackendEnvironment;
  riskLevel: RiskLevel;
  riskReasons: RiskReason[];
  paramsHash: string;
  hasPreview: boolean;
  previewSummary: string | null;
  requiresConnectionName: boolean;
  remainingMs: number;
}

export interface PendingApprovalsSnapshot {
  version: number;
  desktopOnline: boolean;
  items: ApprovalSummary[];
}

export interface ApprovalDetail extends ApprovalSummary {
  exactPayload: string;
  preview: PreviewPayload | null;
}

export type ApprovalDecisionAction = "approve" | "deny" | "deny_with_reason";

export interface ResolvedApprovalRecord {
  invocationId: string;
  capability: string;
  connectionName: string;
  environment: BackendEnvironment;
  riskLevel: RiskLevel;
  principalLabel: string;
  decision: ApprovalDecisionAction;
  approver: string;
  reason: string | null;
  resolvedAt: string;
}

export interface ApprovalChangedEvent {
  invocationId: string;
  version: number;
}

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

export interface AuditRecordView {
  seq: number;
  invocation_id: string;
  ts: string;
  principal_kind: string;
  principal_label: string;
  session_id: string | null;
  grant_id: string | null;
  capability: string;
  connection_id: string | null;
  environment: BackendEnvironment;
  payload_redacted: string;
  params_hash: string;
  risk_level: RiskLevel;
  risk_reasons: RiskReason[];
  decision: AuditDecision;
  approver: string | null;
  outcome: "ok" | "error" | null;
  rows_affected: number | null;
  duration_ms: number | null;
  error: string | null;
  prev_hash: string;
  hash: string;
}

export interface AuditSearchInput {
  since?: string;
  until?: string;
  sessionId?: string;
  principalKind?: string;
  capability?: string;
  decision?: AuditDecision;
  beforeSeq?: number;
  limit?: number;
}

export interface AuditSearchResponse {
  records: AuditRecordView[];
  nextCursor: number | null;
  count: number;
  searchInvocationId: string;
}

export type AuditChainStatus =
  | { status: "intact"; rows: number; headHash: string }
  | { status: "broken"; seq: number; kind: string; detail: string };

export type McpCapabilityScope =
  | { mode: "read_only_all" }
  | { mode: "specific"; capabilities: string[] };

export interface McpGrantSummary {
  id: string;
  client: string;
  connection: { id: string } | null;
  capabilities: McpCapabilityScope;
  includes_non_read: boolean;
  active: boolean;
  revoked: boolean;
  expired: boolean;
  created_at: string;
  expires_at: string | null;
  revoked_at: string | null;
  note: string | null;
}

export interface McpOverview {
  grants: McpGrantSummary[];
  visibleCapabilities: CapabilityDescriptor[];
  desktopApproverOnline: boolean;
}

export type OverlayState =
  | null
  | { kind: "quick-access" }
  | { kind: "new-connection"; initialKind?: ConnectionKind }
  | { kind: "ssh-import" }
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

export function backendEnvToTag(env: BackendEnvironment): EnvironmentTag {
  return env === "unknown" ? "unlabeled" : env;
}

export function tagToBackendEnv(tag: EnvironmentTag): BackendEnvironment {
  return tag === "unlabeled" ? "unknown" : tag;
}

export function backendKindToUi(kind: BackendConnectionKind): ConnectionKind {
  return kind === "postgres" ? "postgresql" : kind;
}

export function uiKindToBackend(kind: ConnectionKind): BackendConnectionKind {
  return kind === "postgresql" ? "postgres" : kind;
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

export function formatEnvironmentTone(
  env: EnvironmentTag,
): "amber" | "red" | "green" | "blue" | "muted" {
  switch (env) {
    case "prod":
      return "red";
    case "unlabeled":
    case "staging":
      return "amber";
    case "dev":
      return "green";
    case "test":
      return "blue";
  }
}
