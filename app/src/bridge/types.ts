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

export interface ActiveWorkload {
  pendingApprovalCount: number;
  activeDbSessionCount: number;
  activeDbTransactionCount: number;
  activePtySessionCount: number;
  activeTunnelCount: number;
  activeStreamCount: number;
  activeAgentRunCount: number;
  totalBlockingCount: number;
  blockingReasons: string[];
}

export interface RuntimeStatus {
  deviceId: string;
  desktopApproverOnline: boolean;
  pendingApprovalCount: number;
  secretStorageMode: string;
  capabilities: CapabilityDescriptor[];
  activeWorkload?: ActiveWorkload;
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

export interface McpCapabilityCatalogItem {
  id: string;
  toolName: string;
  title: string;
  description: string;
  domain: string;
  effect: string;
  defaultReadOnly: boolean;
  requiresWriteGrant: boolean;
  permanentlyForbidden: boolean;
  supportsPreview: boolean;
}

export interface McpOverview {
  grants: McpGrantSummary[];
  visibleCapabilities: CapabilityDescriptor[];
  allCapabilities?: McpCapabilityCatalogItem[];
  desktopApproverOnline: boolean;
}

export type DbSessionMode = "read_only" | "read_write";

export interface DbSessionInfo {
  session_id: string;
  connection_ref: { id: string };
  connection_name: string;
  engine: "sqlite" | "mysql" | "postgres";
  environment: BackendEnvironment;
  mode: DbSessionMode;
  in_transaction: boolean;
  savepoints: string[];
  created_at: string;
  last_active_at: string;
}

export interface RollbackSqlDraft {
  available: boolean;
  message: string;
  statements: string[];
  notice: string;
}

export interface DbSessionPreviewResponse {
  sessionId: string;
  riskLevel: RiskLevel;
  riskReasons: RiskReason[];
  preview: PreviewPayload | null;
  usedSavepoint: boolean;
  readonlyExplainOnly: boolean;
  rollbackDraft: RollbackSqlDraft;
}

export interface QueryColumn {
  name: string;
  type_name: string | null;
}

export interface QueryResult {
  engine: "sqlite" | "mysql" | "postgres";
  columns: QueryColumn[];
  rows: unknown[][];
  truncated: boolean;
  duration_ms: number;
}

export interface WriteResult {
  engine: "sqlite" | "mysql" | "postgres";
  rows_affected: number;
  duration_ms: number;
}

export interface DbSessionQueryResponse {
  invocationId: string;
  sessionId: string;
  result: QueryResult;
  auditSeq: number;
  notice: string | null;
  decision: AuditDecision;
  riskLevel: RiskLevel;
  riskReasons: RiskReason[];
}

export interface DbSessionExecuteResponse {
  invocationId: string;
  sessionId: string;
  result: WriteResult;
  auditSeq: number;
  notice: string | null;
  ddlImplicitCommitNotice: string | null;
  decision: AuditDecision;
  riskLevel: RiskLevel;
  riskReasons: RiskReason[];
  preview: PreviewPayload | null;
  usedSavepoint: boolean;
  readonlyExplainOnly: boolean;
  rollbackDraft: RollbackSqlDraft;
}

export interface PtySessionInfo {
  session_id: string;
  connection_ref: { id: string };
  connection_name: string;
  environment: BackendEnvironment;
  recording_path: string;
  record_stdin: boolean;
  frozen: boolean;
  frozen_reason: string | null;
  closed: boolean;
  created_at: string;
  security_note: string;
}

export interface RecordingSummary {
  recording_path: string;
  sha256_hex: string;
  duration_ms: number;
  bytes_written: number;
  event_count: number;
  record_stdin: boolean;
}

export interface PtyEventPayload {
  sessionId: string;
  kind: "output" | "extended_data" | "exit_status" | "recording_frozen" | "closed";
  dataBase64?: string;
  ext?: number;
  exitStatus?: number;
  reason?: string;
  recordingSummary?: RecordingSummary;
}

export interface TerminalCaptureForAi {
  session_id: string;
  connection_ref: { id: string };
  redacted_text: string;
  truncated: boolean;
  truncation_summary: TruncationSummary | null;
  redaction_stats: RedactionStats;
  audit_seq: number;
}

export interface SanitizedExcerptForAi {
  redactedText: string;
  truncated: boolean;
  truncationSummary: TruncationSummary | null;
  redactionStats: RedactionStats;
  auditSeq: number;
  invocationId: string;
}

export type SessionType = "db" | "pty" | "tunnel" | "stream";

export type SessionIntegrity =
  | { status: "intact" }
  | { status: "incomplete_gap"; reason: string; detail: string }
  | {
      status: "recording_tampered";
      recording_path: string;
      expected_sha256: string;
      actual_sha256: string;
    };

export interface PtyRecordingContent {
  sessionId: string;
  recordingPath: string;
  content: string;
  recordingSha256: string | null;
  integrity: SessionIntegrity;
  truncated: boolean;
}

export interface TunnelSessionInfo {
  session_id: string;
  connection_ref: { id: string };
  connection_name: string;
  environment: BackendEnvironment;
  local_addr: string;
  remote_host: string;
  remote_port: number;
  allow_non_loopback: boolean;
  active: boolean;
  created_at: string;
  security_note: string;
}

export interface StreamSessionInfo {
  session_id: string;
  connection_ref: { id: string };
  connection_name: string;
  environment: BackendEnvironment;
  path: string;
  grep: string | null;
  principal_kind: string;
  principal_label: string;
  bounded_automated: boolean;
  max_duration_ms: number | null;
  max_lines: number | null;
  max_bytes: number | null;
  created_at: string;
}

export type StreamEvent =
  | {
      kind: "lines";
      lines: string[];
      truncated: boolean;
      redaction_stats: RedactionStats;
    }
  | { kind: "error"; detail: string }
  | {
      kind: "closed";
      reason: string;
      total_lines: number;
      total_bytes: number;
      truncated: boolean;
    };

export interface StreamEventPayload {
  sessionId: string;
  event: StreamEvent;
}

export type SessionAlert =
  | {
      kind: "pty_recording_frozen";
      session_id: string;
      connection_ref: { id: string };
      connection_name: string;
      reason: string;
    }
  | {
      kind: "session_audit_write_failed";
      session_id: string;
      session_type: SessionType;
      detail: string;
    };

export type ProviderProtocol = "openai_compatible" | "anthropic" | "ollama";

export interface ModelProviderView {
  id: string;
  name: string;
  protocol: ProviderProtocol;
  baseUrl: string;
  model: string;
  anthropicVersion: string;
  defaultMaxTokens: number;
  requestTimeoutMs: number;
  maxRetries: number;
  hasApiKey: boolean;
  apiKeyHint: string | null;
  isActive: boolean;
  updatedAt: string;
}

export interface SaveModelProviderPayload {
  id?: string | null;
  name: string;
  protocol: ProviderProtocol;
  baseUrl: string;
  model: string;
  apiKey?: string | null;
  clearApiKey?: boolean;
  anthropicVersion?: string | null;
  defaultMaxTokens?: number | null;
  requestTimeoutMs?: number | null;
  maxRetries?: number | null;
  setActive?: boolean;
}

export interface TokenUsage {
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
}

export type StopReason =
  | { kind: "completed" }
  | { kind: "max_steps_reached"; executed: number; limit: number }
  | { kind: "consecutive_tool_failures"; tool: string; failures: number; limit: number }
  | { kind: "duration_limit_exceeded"; elapsed_ms: number; limit_ms: number }
  | { kind: "token_budget_exceeded"; used_tokens: number; budget: number }
  | { kind: "stopped"; reason: string | null }
  | { kind: "human_takeover"; reason: string | null };

export type TerminalDeliveryMode =
  | "discrete_ssh_exec"
  | "draft_paste_without_newline";

export interface TerminalCommandSuggestion {
  command_draft: string;
  target: { id: string } | null;
  rationale: string;
  delivery_mode: TerminalDeliveryMode;
  auto_execute_in_pty: false;
  risk_assessment: {
    level: RiskLevel;
    reasons: RiskReason[];
    parsed: string;
    estimated_rows: number | null;
  };
}

export type AgentEvent =
  | {
      type: "run_started";
      session_id: string;
      model: string;
      available_tools: number;
      unattended_active: boolean;
    }
  | { type: "plan_updated"; turn: number; content: string; usage: TokenUsage }
  | {
      type: "tool_call_started";
      step: number;
      call_id: string;
      tool_name: string;
      capability_id: string;
      target: { id: string } | null;
      arguments_redacted: string;
    }
  | {
      type: "tool_call_awaiting_approval";
      step: number;
      call_id: string;
      capability_id: string;
      invocation_id: string;
      connection_name: string;
      risk_level: RiskLevel;
    }
  | {
      type: "tool_call_succeeded";
      step: number;
      call_id: string;
      capability_id: string;
      audit_seq: number;
      decision: AuditDecision;
      risk_level: RiskLevel;
      truncated: boolean;
      duration_ms: number;
      output_preview: string;
    }
  | {
      type: "tool_call_denied";
      step: number;
      call_id: string;
      capability_id: string;
      reason: string;
      consecutive_failures: number;
      duration_ms: number;
    }
  | {
      type: "tool_call_failed";
      step: number;
      call_id: string;
      capability_id: string;
      error: string;
      consecutive_failures: number;
      duration_ms: number;
    }
  | {
      type: "terminal_suggestion_issued";
      suggestion: TerminalCommandSuggestion;
    }
  | {
      type: "run_stopped";
      reason: StopReason;
      steps_executed: number;
      total_usage: TokenUsage;
    }
  | {
      type: "final_answer";
      answer: string;
      stop_reason: StopReason;
      steps_executed: number;
      total_usage: TokenUsage;
    };

export interface AgentStepRecord {
  step: number;
  call_id: string;
  tool_name: string;
  capability_id: string;
  target: { id: string } | null;
  arguments_redacted: string;
  status: "succeeded" | "denied" | "failed";
  audit_seq: number | null;
  decision: AuditDecision | null;
  risk_level: RiskLevel | null;
  truncated: boolean;
  summary: string;
  duration_ms: number;
}

export type AgentRunStatus =
  | "running"
  | "completed"
  | "stopped"
  | "limit_reached"
  | "failed";

export interface AgentRunSummary {
  runId: string;
  sessionId: string;
  providerId: string;
  model: string;
  goal: string;
  targetId: string | null;
  unattended: boolean;
  status: AgentRunStatus;
  stopReason: StopReason | null;
  stepsExecuted: number;
  usage: TokenUsage;
  startedAt: string;
  finishedAt: string | null;
  error: BridgeError | null;
}

export interface AgentRunDetail extends AgentRunSummary {
  finalAnswer: string | null;
  steps: AgentStepRecord[];
  events: AgentEvent[];
  terminalSuggestions: TerminalCommandSuggestion[];
  elapsedMs: number | null;
}

export interface AgentRunStarted {
  runId: string;
  sessionId: string;
  providerId: string;
  model: string;
}

export interface AgentRunEventPayload {
  runId: string;
  event: AgentEvent;
}

export interface AgentRunFinishedPayload {
  runId: string;
  detail: AgentRunDetail;
}

export type LegacyImportFormat =
  | "navicat_ncx"
  | "dbeaver_json"
  | "xshell_xsh"
  | "secure_crt_ini"
  | "termius_json";

export interface LegacyImportEntry {
  source_format: LegacyImportFormat;
  source_group?: string | null;
  name: string;
  kind: BackendConnectionKind;
  host?: string | null;
  port?: number | null;
  database?: string | null;
  username?: string | null;
  file_path?: string | null;
  ssh_jump?: string | null;
  identity_file?: string | null;
  has_imported_secret_hint: boolean;
  default_environment: BackendEnvironment;
}

export interface LegacyImportPreviewItem {
  entry: LegacyImportEntry;
  default_environment: BackendEnvironment;
  suggested_environment: BackendEnvironment;
  matched_rule?: string | null;
  is_downgrade_from_default: boolean;
  leaves_prod_protection: boolean;
}

export interface LegacyImportPreview {
  format: LegacyImportFormat;
  items: LegacyImportPreviewItem[];
  skipped: string[];
  warnings: string[];
  tagged_count: number;
  downgrade_count: number;
  prod_downgrade_count: number;
  secret_hint_count: number;
  requires_confirmation: boolean;
}

export interface LegacyImportSelection {
  entry: LegacyImportEntry;
  target_environment: BackendEnvironment;
}

export interface LegacySecretHintItem {
  connection_ref: { id: string };
  connection_name: string;
  kind: BackendConnectionKind;
  source_format: LegacyImportFormat;
}

export interface LegacyImportResponse {
  imported: ConnectionDetail[];
  environmentChanges: EnvironmentChangePlan;
  pendingSecretHints: LegacySecretHintItem[];
}

export interface AuditAnchor {
  seq: number;
  hash: string;
  rows: number;
  created_at: string;
}

export interface AuditAnchorExport {
  anchor: AuditAnchor;
  savedPath: string | null;
}

export type AuditAnchorVerifyResult =
  | {
      status: "intact";
      anchorSeq: number;
      currentSeq: number;
      anchorRows: number;
      currentRows: number;
      appendedRows: number;
      currentHeadHash: string;
    }
  | {
      status: "truncated";
      anchorSeq: number;
      actualSeq: number;
      missingStart: number;
      missingEnd: number;
      detail: string;
    }
  | {
      status: "hash_mismatch";
      seq: number;
      expected: string;
      actual: string;
      detail: string;
    }
  | { status: "chain_broken"; seq: number; detail: string }
  | { status: "invalid"; detail: string };

export interface SessionSummary {
  session_id: string;
  session_type: SessionType;
  principal_kind: string;
  principal_label: string;
  connection_id: string | null;
  environment: BackendEnvironment;
  started_seq: number | null;
  started_at: string | null;
  closed_seq: number | null;
  closed_at: string | null;
  duration_ms: number | null;
  recording_path: string | null;
  recording_sha256: string | null;
  record_stdin: boolean;
  close_reason: string | null;
}

export interface SessionIntegrityEntry {
  summary: SessionSummary;
  integrity: SessionIntegrity;
}

export interface SessionIntegrityReport {
  chain: AuditChainStatus;
  sessions: SessionIntegrityEntry[];
  allIntact: boolean;
  incompleteGapCount: number;
  tamperedCount: number;
}

export type OverlayState =
  | null
  | { kind: "quick-access" }
  | { kind: "new-connection"; initialKind?: ConnectionKind }
  | { kind: "ssh-import" }
  | { kind: "legacy-import" }
  | { kind: "recording-player"; sessionId: string }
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
