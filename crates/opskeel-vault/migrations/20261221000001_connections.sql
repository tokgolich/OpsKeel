-- T017：连接元数据表（契约 docs/20261212-capability-policy-contract.md §11）。
-- 已发布后不得修改本文件（AGENTS.md §3.4）；后续变更一律新增迁移。
--
-- 安全约束：本表只存连接引用与非敏感连接参数（主机、端口、库名、用户名、路径摘要、环境标签），
-- 严禁写入任何密码、私钥正文、口令或 Token。明文凭据统一隔离在系统钥匙串（SecretStore）。

CREATE TABLE connections (
  id                TEXT PRIMARY KEY NOT NULL,
  name              TEXT NOT NULL UNIQUE,
  kind              TEXT NOT NULL CHECK (kind IN ('sqlite', 'mysql', 'postgres', 'redis', 'ssh')),
  host              TEXT,
  port              INTEGER CHECK (port IS NULL OR (port >= 1 AND port <= 65535)),
  database_name     TEXT,
  username          TEXT,
  file_path         TEXT,
  ssh_options_json  TEXT,
  environment       TEXT NOT NULL DEFAULT 'unknown'
                    CHECK (environment IN ('dev', 'test', 'staging', 'prod', 'unknown')),
  has_secret        INTEGER NOT NULL DEFAULT 0 CHECK (has_secret IN (0, 1)),
  created_at        TEXT NOT NULL,
  updated_at        TEXT NOT NULL
);

CREATE INDEX idx_connections_kind ON connections(kind);
CREATE INDEX idx_connections_environment ON connections(environment);
