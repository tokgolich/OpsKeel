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

- 2026-12-12（T003）：已在远程 Linux Docker 主机实测（Docker 29.1.3 / Compose 2.40.3）：四个服务均 healthy，仅监听 127.0.0.1，占位凭据可正常连接 MySQL 8.4、PostgreSQL 16、Redis 7 与 sshd。
- 端口被本机已有服务占用时，先停掉本机服务，不要改成非本机地址。

## 在远程 Docker 主机上运行

本机没有 Docker 时，可以在自己的另一台 Linux 主机上运行这套环境（端口依然只绑定该主机的 127.0.0.1），再用 SSH 本地转发把端口带回本机：

```bash
scp dev/docker-compose.yml <docker-host>:~/opsward-dev/
ssh <docker-host> 'cd ~/opsward-dev && docker compose up -d --wait'
ssh -N -L 3306:127.0.0.1:3306 -L 5432:127.0.0.1:5432 -L 6379:127.0.0.1:6379 -L 2222:127.0.0.1:2222 <docker-host>
```

- `<docker-host>` 用你本机 `~/.ssh/config` 里的别名，**不要把真实主机名或内网地址写进仓库**。
- 远程主机拉镜像需要代理时，配置该主机 Docker 守护进程的 `HTTP(S)_PROXY`，不要写进 compose 文件。
- 用完执行 `docker compose down -v` 清理数据卷。
