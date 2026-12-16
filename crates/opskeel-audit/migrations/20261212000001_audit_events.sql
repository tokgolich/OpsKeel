-- T006：审计日志表（契约 docs/20261212-capability-policy-contract.md 第 9 节）。
-- 已发布后不得修改本文件（AGENTS.md 3.4）；后续变更一律新增迁移。
--
-- 只追加：触发器拒绝 UPDATE / DELETE；哈希链见 crates/opskeel-audit/src/chain.rs。
-- 本表只保存调用方已脱敏的内容，不记录明文凭据与完整结果集（只记行数与耗时）。

CREATE TABLE audit_events (
  seq             INTEGER PRIMARY KEY AUTOINCREMENT,
  invocation_id   TEXT NOT NULL,
  ts              TEXT NOT NULL,            -- RFC 3339，UTC，固定 6 位小数秒
  principal_kind  TEXT NOT NULL,            -- human / builtin_agent / acp_agent / mcp_client / cli
  principal_label TEXT NOT NULL,            -- 例如 "claude-code"、"mcp:cursor"
  session_id      TEXT,
  grant_id        TEXT,                     -- MCP 授权记录 id（仅 mcp_client 主体有值）
  capability      TEXT NOT NULL,
  connection_id   TEXT,
  environment     TEXT NOT NULL,
  payload_redacted TEXT NOT NULL,           -- 脱敏后的 SQL / 命令
  params_hash     TEXT NOT NULL,
  risk_level      TEXT NOT NULL,
  risk_reasons    TEXT NOT NULL,            -- JSON 数组
  decision        TEXT NOT NULL,            -- allow / approved / denied / expired / failed
  approver        TEXT,
  outcome         TEXT,                     -- ok / error
  rows_affected   INTEGER,
  duration_ms     INTEGER,
  error           TEXT,
  prev_hash       TEXT NOT NULL,
  hash            TEXT NOT NULL             -- sha256(prev_hash || 本行规范化内容)
);

CREATE INDEX idx_audit_ts ON audit_events(ts);
CREATE INDEX idx_audit_session ON audit_events(session_id);

-- 纵深防御：同一 prev_hash 只能被一行引用，数据库层面杜绝链分叉。
CREATE UNIQUE INDEX idx_audit_prev_hash ON audit_events(prev_hash);

CREATE TRIGGER audit_events_reject_update
BEFORE UPDATE ON audit_events
BEGIN
  SELECT RAISE(ABORT, 'audit_events is append-only: UPDATE rejected');
END;

CREATE TRIGGER audit_events_reject_delete
BEFORE DELETE ON audit_events
BEGIN
  SELECT RAISE(ABORT, 'audit_events is append-only: DELETE rejected');
END;
