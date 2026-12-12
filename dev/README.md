# dev/：本地开发测试环境

> 项目最高红线：开发与测试**只允许**连接这里起的本地容器，严禁连接任何真实、生产或他人环境。

## 包含的服务

| 服务 | 镜像 | 本机地址 | 占位凭据 | 对应 `.env.example` 变量 |
|---|---|---|---|---|
| MySQL 8 | `mysql:8.4` | `127.0.0.1:3306` | `test` / `change-me`，库 `opsward_test` | `OPSWARD_TEST_MYSQL_URL` |
| PostgreSQL 16 | `postgres:16` | `127.0.0.1:5432` | `test` / `change-me`，库 `opsward_test` | `OPSWARD_TEST_PG_URL` |
| Redis 7 | `redis:7` | `127.0.0.1:6379` | 无密码（仅本机） | `OPSWARD_TEST_REDIS_URL` |
| sshd | `lscr.io/linuxserver/openssh-server` | `127.0.0.1:2222` | `test` / `change-me`（密码登录） | `OPSWARD_TEST_SSH_HOST` / `OPSWARD_TEST_SSH_PORT` |

所有端口只绑定 `127.0.0.1`，不对局域网开放。凭据全部是占位值，只能用于本地容器。

## 一键命令

```bash
cp .env.example .env                                  # 首次：生成本地 .env（已被 .gitignore 忽略）
docker compose -f dev/docker-compose.yml up -d        # 启动
docker compose -f dev/docker-compose.yml ps           # 查看状态与健康检查
docker compose -f dev/docker-compose.yml logs -f      # 查看日志
docker compose -f dev/docker-compose.yml down         # 停止
docker compose -f dev/docker-compose.yml down -v      # 停止并清空数据卷
```

## 快速自检

```bash
mysql -h 127.0.0.1 -P 3306 -u test -pchange-me opsward_test -e 'select 1'
psql 'postgres://test:change-me@127.0.0.1:5432/opsward_test' -c 'select 1'
redis-cli -h 127.0.0.1 -p 6379 ping
ssh -p 2222 test@127.0.0.1 'echo ok'
```

## 状态

- 2026-12-12（T003）：文件已写好，本机尚未安装 Docker，**未实际启动验证**［待安装 Docker 后验证］。
- 端口被本机已有服务占用时，先停掉本机服务，不要改成非本机地址。
