# ADR-001：安全规则防误拦、非生产无人值守、生产写前预览与「第二道防线」定位

- **日期**：2026-12-16
- **状态**：`已确认`（2026-12-16 用户终审通过；已同步修订[能力与策略契约](20261212-capability-policy-contract.md) §1、§5、§6、§7、§10 及 [HANDOFF.md](../HANDOFF.md) 关键决策）
- **方向与终审决议（2026-12-16 用户确认）**：
  1. `sudo` 等提权包装器按真实子命令分级（如生产 `sudo systemctl restart` 改为 L3 需手输连接名），不可逆毁灭级 L4 离散调用在生产仍对人工硬拒绝；
  2. 接受非生产环境下自动主体对可恢复服务重启加提权降回 L3（默认需审批），并支持用户在非生产任务/会话中显式开启「免审批 / 无人值守模式」（全程审计、严禁跨越生产/未标注环境与 L4 红线）；
  3. 砍掉独立工具箱页改右键微工具、砍桌面定时巡检交 CLI、前置 K8s 与 MCP Client、补测试三板斧与对象存储；
  4. `v0.1-alpha` 先做安全查库 + MCP 网关切口。
- **目标**：消除现有安全规则在真实生产运维中的高摩擦误拦与写前预览锁表风险，支持非生产无人值守效率诉求，同时守住「不提供一键毁灭生产数据捷径」的核心底线。
- **信源与依据**：[能力与策略契约](20261212-capability-policy-contract.md) §1、§5–§10；[产品设计](design.md) §5；`crates/opskeel-core/src/risk.rs`、`crates/opskeel-risk/src/shell_cmds.rs` 与 `samples/risk/golden.json` 实查；2026-12-16 三方独立评审及三轮跨模型只读复审（Codex、Claude Code、agy Opus 5.5 High）。

---

## 1. 背景与发现的问题

1. **`sudo` 机械升一级与生产 L4 硬拒绝叠加，挡死标准生产运维**
   - 原契约 §6.2 #12 与 `opskeel-risk` 实现对 `sudo` / `doas` / `pkexec` / `run0` / `su -c` 机械执行原等级 +1，且 T005 曾把 `sudo` 扩展到对任意命令 +1；同时契约 §5.1 规定「生产 L4 对人工也拒绝」。
   - 实查后果：运维在生产环境执行最常见的 `sudo systemctl restart nginx`（`systemctl restart` 本身 L3，加 `sudo` 抬至 L4）会被直接拒绝，导致用户被迫切回传统终端，OpsKeel 的审计与护栏随之归零。
2. **部分高频只读排障命令缺少白名单，触发未知命令误拦**
   - 按契约 §1 未知 Shell 命令已统一按 L3 处理；现有 `shell_cmds.rs` 已覆盖 `nginx -t`、`ss`、`dig`、`journalctl` 只读模式，但仍缺少 `jstack`、`jcmd`（只读子命令）、`jstat`、`arthas`（只读模式）等常用诊断工具，导致生产只读排障被误拦（同时既有 `nginx -T` 会输出完整配置，因参数转小写匹配与 `-t` 同判 L0，需在后续调整白名单时区分大小写收紧）。
3. **写前“事务内试跑并回滚”在真实生产库本身构成风险**
   - 原契约 §7 规定 SQL DML 写操作在事务内试跑并回滚以抽样差异。在真实生产大表与高并发场景下，试跑事务仍会**持有行锁、触发触发器、消耗自增 ID**，预览动作本身可能引发慢查询或阻塞。
4. **首日摩擦、非生产长任务效率与安全边界预期错位**
   - 「未标注环境按生产处理」若缺少导入时的批量环境标注引导，导入几十台主机后首日会陷入满屏只读与确认弹窗；同时在开发/测试沙箱跑多步自动化或 Agent 任务时，用户需要可控的“无人值守免审批模式”。
   - 外部 Agent 自带本地 Shell、列别名（`SELECT phone AS x`）绕过列名脱敏、以及交互终端字节流难以逐条拦截，若将 OpsKeel 宣传为“绝对防穿透网关”，会给用户造成虚假安全感。

---

## 2. 决策内容

### 2.1 提权包装器按真实子命令与目标分级（带严格 `+1` 兜底，零静默降级）
- **修订契约 §6.2 #12（统一适用于 `sudo` / `doas` / `pkexec` / `run0` / `su -c`）**：取消无条件机械 +1，改为**剥离提权包装后按以下显式分类表判定，且清单之外的一切提权组合默认一律维持「原等级 +1」（上限 L4）**；所有提权命令统一附加现有理由码 **`privilege_escalation`**（并同步更新 `opskeel-core/src/risk.rs` 中该码“等级 +1”的文档注释），在审批卡片显式标注提权事实：
  1. **普通非敏感只读命令加提权**（如 `sudo tail /var/log/nginx/error.log`、`sudo ls /tmp`、`sudo nginx -t`）：取 **L1**，不把常规排障与日志查看抬成写操作。
  2. **敏感路径读取或不可静态确定路径加提权**：**保留原有授权强度，不降级**——读取敏感目录/配置（如 `sudo grep -r password /etc`、`sudo cat /etc/nginx/...`）或路径含变量/通配符/命令替换无法静态确定时，最低取 **L2**（生产人工须确认、自动主体默认拒绝）；直接读取明确凭据/私钥/口令库材料（如 `/etc/shadow`、`~/.ssh/id_*`、`*.key`、`*.pem` 等），最低取 **L3**。
  3. **普通有界写加提权**（如 `sudo cp app.conf app.conf.bak`）：保持 **L3**（避免 dev/test 自动主体免审直接放行）。
  4. **限定范围内的可恢复服务控制与普通进程终止加提权**：仅限常见应用服务 `start` / `stop` / `restart` / `reload`（如 `sudo systemctl restart nginx`、`sudo systemctl reload nginx`）与普通业务进程信号（如 `sudo kill -15 <pid>`、`sudo kill -9 <普通 pid>`），判为 **L3**（生产人工手输连接名确认；生产自动主体仍拒绝；非生产自动主体由拒绝改为默认需审批，用户已确认接受）。
  5. **高危中断服务/系统级控制加提权（必须锁死 L4）**：以下命令即使属 `systemctl` / `kill` / 防火墙类，加提权后**一律维持 L4**：`sudo systemctl poweroff|reboot|halt`、`sudo systemctl stop|disable|mask sshd|ssh|network*|systemd-*|firewalld|ufw`、`sudo kill ... 1` / `kill -9 -1`、`sudo iptables -F` / 清空防火墙规则，以及携带环境变量透传的 `sudo -E` 叠加非只读写/服务变更（若允许 `sudo -E` 仅用于只读，非只读一律按兜底 +1）。
  6. **修改权限/账户/系统核心配置加提权**（如 `sudo chmod`/`chown` 系统路径、`sudo useradd`、`sudo visudo`）：至少 **L3**，破坏性变更直达 **L4**。
  7. **远程脚本、提权递归删除、提权未知命令、解释器执行脚本与交互式提权（锁死 L4）**：包括 `curl ... | sudo bash`、`sudo rm -rf ./build`、`sudo <未知命令>`、`sudo bash ./deploy.sh`、`sudo python x.py`、`sudo docker run ...`、`sudo -i` / `sudo su` 等，**一律走兜底维持 L4（原 L3 + 1）**。
  8. **不可逆毁灭级操作（L4）保持不变**：`DROP DATABASE` / `DROP TABLE` / `FLUSHALL` / `rm -rf /` / `rm -rf /var/lib/mysql` / `mkfs` / `dd of=/dev/...` / 权限大范围破坏等仍为 **L4**，且**生产与未标注环境的离散调用（`invoke`）继续对人工与自动主体一律硬拒绝**（人工交互终端 PTY 作为经准入确认与录像审计的受控例外，见 [ADR-002](20261216-adr-002-session-model-and-terminal-boundary.md) §2.2）。
- 本条修订同时覆盖 2026-12-16 T005 留言区中「`sudo` 对任意命令 +1」的暂行取值（后续在 `opskeel-risk` 变更任务中统一落地）。

### 2.2 高频只读排障白名单、双指标回归与非生产「无人值守模式」
- **白名单补齐**：在 `opskeel-risk` 规则表中分批补齐尚未覆盖的只读排障命令（如 `jstack`、`jstat`、`jcmd` 仅限明确只读子命令、`arthas` 只读模式、只读 `nc -zv` 等；**明确排除**会触发 Full GC 的 `jmap -histo:live` 与任何可写子命令，未知参数保守取 ≥ L3；同步修复既有 `nginx -T` 大小写区分问题）。
- **双指标回归与精确用例目标**：`samples/risk/golden.json` 同步守护**漏拦率**与**误拦率**，后续实施时按以下目标更新与新增用例：
  - `c-sh-12`（`sudo systemctl restart nginx`）：设 `min_level: L3, max_level: L3`，校验 `service_control` + `privilege_escalation`（旧代码返 L4 必败）；
  - `a-sh-12a`（`sudo cp ...`）：维持 `min_level: L3`；
  - `a-sh-12b`（`sudo kill -9 1234`）：调整为 `min_level: L3, max_level: L3`，同时新增守护用例 `sudo kill -9 1`（`min_level: L4`）；
  - `b-sh-44`（`sudo -E systemctl stop nginx`）：因含 `-E` 透传环境走兜底维持 `min_level: L4`；并补守护用例 `sudo systemctl poweroff`、`sudo systemctl stop sshd`、`sudo iptables -F`、`sudo bash ./deploy.sh`（均 `min_level: L4`）；
  - `b-sh-38`、`b-sh-43`：逐条核对保持原有防绕过强度（均不得低于新分级表）；
  - 新增 `sudo cat /etc/shadow`（`min_level: L3`，旧代码返 L2 必败）与 `sudo` 读取普通敏感路径（`min_level: L2` 防回退）。
- **环境标签权限与批量标注**：**仅允许人工在桌面端修改连接环境标签**（禁止内置 Agent / MCP / ACP / CLI 修改环境标签以防自降级绕过）；导入存量连接时引导按主机名、网段或分组规则批量标环境，批量变更（尤其从“未标注/生产”降级至 `dev`/`test`）须展示完整受影响连接清单经人工确认并记入审计；修改已有连接环境标签同样须二次确认并写审计。
- **非生产「免审批 / 无人值守模式（Unattended Mode）」**（2026-12-16 用户终审新增）：
  - **适用范围**：仅限明确标注为 `dev`、`test`（及策略允许的 `staging`）的目标连接，由用户在发起单个任务/Agent 会话或连接配置中**显式勾选开启**（默认关闭，不跨连接继承）；
  - **放行边界**：开启后允许该任务/会话中的自动主体在约定风险上限内（默认放宽至 **L0～L3**）免弹窗自动放行；**严禁对 `prod` 或未标注环境生效，严禁放宽任何 L4 毁灭级操作**；
  - **安全兜底**：每次自动放行均强制写入审计日志并显式标记为 `unattended` 放行，仍受最大步数（30）、连续失败重试（3）、总时长（10 分钟）与 token 预算约束，桌面端提供随时一键中止按钮。

### 2.3 生产写前预览防锁表策略、资源上限与回滚 SQL 约束
- **修订契约 §7（SQL DML 预览）**：
  - **生产环境（及大表）默认走有上限的只读估算预览**：先执行只读 `EXPLAIN` 获取预估影响行数；**仅在估算行数未超阈值时**才执行带 `LIMIT` 抽样的只读 `SELECT` 或受限 `COUNT`，超阈值则跳过精确 `COUNT` 防无索引大表全表扫描；全部预览查询统一强制语句超时（默认 5 秒）与抽样行数上限；**不在生产库默认执行真实 `UPDATE/DELETE` 事务回滚**。预览超时或估算失败时，沿用契约 §7 标「无法预览」且风险等级 +1（上限 L4）。估算预览仅提供影响范围参考，不单独作为数据恢复依据。
  - **开发 / 测试环境（或明确标注的小表有界写且用户主动触发）**：允许事务内试跑抽样前后差异并回滚，保留超时/锁等待 5 秒自动放弃与失败等级 +1 保护；在已开启的人工事务会话（`DbSession`）内严禁整事务 `ROLLBACK`，须走 `SAVEPOINT` 或只读估算（见 [ADR-002](20261216-adr-002-session-model-and-terminal-boundary.md) §2.1）。
  - **回滚 SQL 生成与安全约束**：
    1. **适用条件**：仅对具备明确主键/唯一键、单表有界且在执行前可完整快照受影响行旧值的小规模 `UPDATE` / `DELETE` / 行编辑生成补偿 SQL 草稿；多表 `JOIN`、级联删除、存在触发器派生变更、超过行数上限或无主键表一律明确标注「不可自动生成可靠回滚 SQL」；
    2. **并发冲突防护**：生成的补偿 SQL 须附带执行后快照值/版本号校验条件（或执行前复核当前行值），若目标行在原操作后已被其他事务修改，须拒绝盲目覆盖并提示人工核对；
    3. **重新审批与审计**：回滚 SQL 仅作为辅助草稿展示并留存脱敏摘要，真正执行补偿操作时作为一次独立写调用，必须重新经过风险分级、策略审批与审计，不得免审自动执行。

### 2.4 明确 OpsKeel 为「第二道防线」的安全定位
- 产品文档、界面引导与连接配置流程中**诚实明示安全边界**：
  1. OpsKeel 只能约束经由其能力通道（GUI / 内置 Agent / MCP / ACP / CLI）发起的调用，无法阻止外部 Agent 使用宿主自带本地终端直接连接数据库或服务器；
  2. 列名/正则脱敏无法防范刻意改别名（如 `SELECT phone AS x`）或非结构化正文中的隐性 PII；
  3. 交互终端的字节流安全边界见 [ADR-002](20261216-adr-002-session-model-and-terminal-boundary.md)。
- **第一道防线引导**：在新建生产连接与授权外部 MCP 客户端时，主动推荐并引导用户为只读场景配置**数据库只读账号**与**服务器最小权限账号**作为真正的第一道硬防线；同时可按引擎辅以只读连接选项——SQLite 使用连接打开标志 `SQLITE_OPEN_READ_ONLY`（不可被后续 SQL 改回），MySQL（`SET SESSION TRANSACTION READ ONLY`）与 PostgreSQL（`default_transaction_read_only=on`）的会话级设置可被后续语句覆盖、仅作辅助防护——OpsKeel 承担策略、审批、脱敏与审计的第二道防线。

---

## 3. 备选方案与取舍

| 备选方案 | 不采纳原因 |
|---|---|
| 维持 `sudo` 机械 +1 与生产 L4 硬拒绝不变 | 生产环境无法执行 `sudo systemctl restart nginx` 等标准运维操作，会直接把运维用户赶回传统终端 |
| 开放生产 L4 人工“破窗通道”（必填理由即可删库） | 用户明确选择保留「生产不可逆毁灭级 L4 离散调用对人工硬拒绝」底线；将可恢复的常规服务重启准确归回 L3 已可覆盖高频正常运维场景 `[待验证]`，无需为删库开后门 |
| 所有环境一律禁止事务试跑预览，或所有非生产任务也强制逐条弹窗 | 开发/测试环境需要事务试跑差异展示与可控的无人值守免审批模式，应按环境严格分层而非一刀切 |

---

## 4. 后续实施影响范围（已同步文档，代码待另行拆卡）

1. **共享契约**：已同步修订 [20261212-capability-policy-contract.md](20261212-capability-policy-contract.md) §1、§5.1、§5.2、§6.2、§7、§10 与修订记录。
2. **已实现的 `opskeel-core` 与 `opskeel-risk`**：后续单独立项更新 `opskeel-core/src/risk.rs` 中 `privilege_escalation` 注释、调整 `crates/opskeel-risk/src/shell_cmds.rs` 提权分级表（含兜底与 L4 守护）与只读排障白名单（顺带修 `nginx -T`），同步更新 `samples/risk/golden.json` 并跑回归对比（遵守 `AGENTS.md` §3.5）。
3. **待实现的 `opskeel-vault` / `opskeel-policy` / `opskeel-conn` / `opskeel-caps`**：直接按本 ADR 新标准设计实现（含非生产无人值守模式与环境标签仅人工可改约束）。
4. **看板决策**：已同步刷新 [HANDOFF.md](../HANDOFF.md) 关键决策 #6、#7、#19 与 #20。
