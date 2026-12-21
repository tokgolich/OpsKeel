-- T027：有状态会话生命周期只追加审计表（ADR-002 §2.2、§2.4；契约第 9 节）。
-- 严禁修改已有 20261212000001_audit_events.sql；本文件为独立新增迁移。
--
-- 只追加：触发器拒绝 UPDATE / DELETE；独立防分叉唯一索引与哈希链见
-- crates/opskeel-audit/src/session.rs。
-- 会话开启追加 session_started，关闭另追加 session_closed，绝不 UPDATE 已有行，
-- 通过同一 session_id 配对关联录像路径、SHA-256 哈希与时长。

CREATE TABLE IF NOT EXISTS session_audit_events (
  seq              INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id       TEXT NOT NULL,            -- UUID v7，配对 session_started 与 session_closed
  event_kind       TEXT NOT NULL,            -- session_started / session_closed
  session_type     TEXT NOT NULL,            -- db / pty / tunnel / stream
  ts               TEXT NOT NULL,            -- RFC 3339，UTC，固定 6 位小数秒
  principal_kind   TEXT NOT NULL,            -- human / builtin_agent / acp_agent / mcp_client / cli
  principal_label  TEXT NOT NULL,            -- 由 Principal::label() 生成
  connection_id    TEXT,                     -- 目标连接 id（UUID v7，可空）
  environment      TEXT NOT NULL,            -- dev / test / staging / prod / unknown
  recording_path   TEXT,                     -- 录像文件路径（PTY 会话关联 asciicast v2 文件）
  recording_sha256 TEXT,                     -- 录像文件 64 位小写十六进制 SHA-256（关闭时填入）
  duration_ms      INTEGER,                  -- 会话总时长（毫秒，关闭时填入）
  record_stdin     INTEGER NOT NULL DEFAULT 0, -- 是否开启 stdin 录制（0=仅 stdout，1=含 stdin）
  close_reason     TEXT,                     -- 关闭原因（关闭时填入）
  prev_hash        TEXT NOT NULL,            -- 上一行哈希；首行为 64 个 0
  hash             TEXT NOT NULL             -- sha256(prev_hash || 本行规范化内容)
);

CREATE INDEX IF NOT EXISTS idx_session_audit_session_id
  ON session_audit_events(session_id);

CREATE INDEX IF NOT EXISTS idx_session_audit_ts
  ON session_audit_events(ts);

CREATE INDEX IF NOT EXISTS idx_session_audit_session_type
  ON session_audit_events(session_type);

-- 纵深防御：同一 prev_hash 只能被一行引用，数据库层面杜绝哈希链分叉。
CREATE UNIQUE INDEX IF NOT EXISTS idx_session_audit_prev_hash
  ON session_audit_events(prev_hash);

-- 纵深防御：同一 session_id 的同一种生命周期事件最多记录一次。
CREATE UNIQUE INDEX IF NOT EXISTS idx_session_audit_session_event
  ON session_audit_events(session_id, event_kind);

CREATE TRIGGER IF NOT EXISTS session_audit_events_reject_update
BEFORE UPDATE ON session_audit_events
BEGIN
  SELECT RAISE(ABORT, 'session_audit_events is append-only: UPDATE rejected');
END;

CREATE TRIGGER IF NOT EXISTS session_audit_events_reject_delete
BEFORE DELETE ON session_audit_events
BEGIN
  SELECT RAISE(ABORT, 'session_audit_events is append-only: DELETE rejected');
END;
