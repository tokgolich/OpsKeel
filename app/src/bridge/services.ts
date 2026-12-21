import type { ApprovalView, ConnectionSummary, Resource } from "./types";

export interface OfflineServiceResources {
  connections: Resource<ConnectionSummary[]>;
  databaseSchema: Resource<never>;
  databaseQuery: Resource<never>;
  redisKeys: Resource<never>;
  sshSession: Resource<never>;
  sftpFiles: Resource<never>;
  serverLogs: Resource<never>;
  portForwards: Resource<never>;
  aiRuntime: Resource<never>;
  approvals: Resource<ApprovalView[]>;
  auditLogs: Resource<never>;
  mcpServer: Resource<never>;
}

/**
 * 首批桌面外壳尚未接入后端业务能力时的诚实状态定义。
 * 严格区分「尚未接入（unavailable）」与「空列表（empty）」，禁止伪造任何真实业务数据。
 */
export const OFFLINE_SERVICE_RESOURCES: OfflineServiceResources = {
  connections: {
    status: "unavailable",
    reason: "连接管理服务尚未接入，当前无法读取或保存真实连接。",
    dependency: "db.list_connections 与系统钥匙串凭据写入契约",
  },
  databaseSchema: {
    status: "unavailable",
    reason: "数据库元数据服务尚未接入，暂无法加载库表与结构树。",
    dependency: "db.list_connections / db.schema",
  },
  databaseQuery: {
    status: "unavailable",
    reason: "查询执行引擎尚未接入，SQL 运行、执行计划与结果集已禁用。",
    dependency: "db.query / db.explain / db.edit_rows（经 Dispatcher 与审计）",
  },
  redisKeys: {
    status: "unavailable",
    reason: "Redis 能力尚未接入，暂无法扫描键名或预览键值。",
    dependency: "redis.scan / redis.get / redis.command",
  },
  sshSession: {
    status: "unavailable",
    reason: "SSH 会话与命令执行能力尚未接入，未连接状态下禁止发送指令。",
    dependency: "ssh.exec 与交互终端会话契约（ADR-002）",
  },
  sftpFiles: {
    status: "unavailable",
    reason: "SFTP 文件传输服务尚未接入，上传与下载操作已禁用。",
    dependency: "sftp.list / sftp.read / sftp.write",
  },
  serverLogs: {
    status: "unavailable",
    reason: "远程服务日志拉取能力尚未接入。",
    dependency: "ssh.tail_log",
  },
  portForwards: {
    status: "unavailable",
    reason: "本地端口转发管理尚未接入，当前仅展示配置表单结构。",
    dependency: "SSH 隧道会话契约",
  },
  aiRuntime: {
    status: "unavailable",
    reason: "AI 模型提供方与 Agent 运行时尚未接入，不会发起任何网络或模型调用。",
    dependency: "本地模型（Ollama）/ BYOK 凭据配置与只读 Agent 调度",
  },
  approvals: {
    status: "unavailable",
    reason: "实时审批队列尚未接入，待办数量与审批操作均处于禁用态。",
    dependency: "opskeel-policy 审批队列与桌面受限通知通道",
  },
  auditLogs: {
    status: "unavailable",
    reason: "审计检索与哈希链校验服务尚未接入。",
    dependency: "meta.audit_search 与独立审计链校验接口",
  },
  mcpServer: {
    status: "unavailable",
    reason: "MCP Server 与客户端授权管理尚未接入。",
    dependency: "MCP Server 能力注册与客户端令牌授权服务",
  },
};

export interface PlannedMcpTool {
  capability: string;
  description: string;
  scope: string;
  defaultPolicy: string;
  statusLabel: string;
}

export const PLANNED_MCP_TOOLS: readonly PlannedMcpTool[] = [
  {
    capability: "db.list_connections",
    description: "读取已授权的连接摘要（不含凭据）",
    scope: "已授权连接",
    defaultPolicy: "L0 只读",
    statusLabel: "尚未接入",
  },
  {
    capability: "db.schema",
    description: "读取表结构与索引定义",
    scope: "已授权数据库",
    defaultPolicy: "L0 只读",
    statusLabel: "尚未接入",
  },
  {
    capability: "db.query",
    description: "执行受限只读 SQL 查询（自动脱敏限量）",
    scope: "已授权数据库",
    defaultPolicy: "L0 只读",
    statusLabel: "尚未接入",
  },
  {
    capability: "redis.scan",
    description: "分批扫描缓存键名与元数据",
    scope: "已授权缓存",
    defaultPolicy: "L0 只读",
    statusLabel: "尚未接入",
  },
  {
    capability: "sftp.read",
    description: "只读查看已授权远程文本文件",
    scope: "已授权服务器",
    defaultPolicy: "L0 只读",
    statusLabel: "尚未接入",
  },
];

export interface SecurityBaselineRule {
  title: string;
  description: string;
  badge: string;
  tone: "muted" | "green" | "amber" | "red";
}

export const SECURITY_BASELINE_RULES: readonly SecurityBaselineRule[] = [
  {
    title: "未标注环境",
    description: "缺少环境标签的连接一律按生产环境处理。",
    badge: "按生产处理",
    tone: "amber",
  },
  {
    title: "人工 · 生产 / 未标注环境",
    description: "离散调用中 L2 需确认，L3 需手输连接名，L4 一律拒绝。",
    badge: "默认只读",
    tone: "green",
  },
  {
    title: "自动主体 · 生产 / 未标注环境",
    description: "内置 Agent、MCP 与 CLI 在生产环境 L1 需审批，L2 默认拒绝，L3/L4 拒绝。",
    badge: "严格受限",
    tone: "red",
  },
  {
    title: "非生产无人值守免审批模式",
    description: "仅限显式开启于非生产环境，限 L0–L3，全程审计并支持随时一键中止。",
    badge: "仅限非生产",
    tone: "muted",
  },
  {
    title: "敏感数据脱敏与凭据隔离",
    description: "凭据仅存系统钥匙串；发给模型与写入审计前必须经脱敏层处理。",
    badge: "始终开启",
    tone: "green",
  },
];
