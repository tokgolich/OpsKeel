# 能力注册中心与策略引擎接口契约（草案）

- **日期**：2026-12-12（claude-code，任务 T001）
- **状态**：`已锁定`（2026-12-12 用户确认第 16 节 6 项决策均按推荐）。本文件为共享契约，修改须在任务卡提议，由 Lead 统一修订并通知相关任务。
- **目标**：在写任何代码之前，定下“一份能力，四个入口 + 统一策略引擎与审计”的接口形状，让 T003 及之后的并行任务有共同的边界。
- **依据**：`docs/design.md` 第 3、5 节；`docs/20261212-oss-landscape.md`（竞品与依赖数据）。
- **修订记录**：
  - 2026-12-12 用户确认，ID 类型由 ULID 改为 UUID v7（`uuid` crate，按时间排序），下文 `Uuid` 均指 v7。
  - 2026-12-12 用户确认（T006 实现时提出）：主体标签规则由 core `Principal::label()` 统一生成；审计新增 `grant_id` 列；未注册能力记为 `meta.unknown`；`prev_hash` 唯一索引；链尾截断需外部锚点（T007）。
  - 2026-12-12 用户确认（T004 实现时提出）：`RiskReason` 改为理由码 + 说明；CLI 一律按自动主体；新增 `InvokeRequest`，`InvokeCtx` 字段私有、环境只能由 Dispatcher 填入。以 `crates/opskeel-core` 的实现为准。
  - 2026-12-16 用户终审确认 [ADR-001](20261216-adr-001-safety-rules-and-preview.md) 与 [ADR-002](20261216-adr-002-session-model-and-terminal-boundary.md)：补充双通道模型（离散 `invoke` + 受控会话）、明确生产/未标注环境 L4 硬拒绝仅管离散调用（人工 PTY 为受控例外）、环境标签仅人工桌面端可改、新增非生产显式「无人值守免审批模式」（限 L0–L3、全程审计）、修订提权分级表（含严格 `+1` 兜底与 L4 锁死）、修订生产写前只读估算预览与 `DbSession` `SAVEPOINT` 约束、明确第二道防线定位，并补登记 §9/§14 的 `v0.1-beta`/`v0.1.x` 扩充项。
- **约定**：下文 Rust 代码是**类型草案**，表达字段与职责，不是最终实现；名称可在实现时微调，但语义变更须走契约修订。

## 1. 设计原则

1. **单一执行通道（含受控会话层）**：所有入口（GUI、内置 Agent、MCP、ACP、CLI）的离散操作只能通过 `Dispatcher::invoke` 调用能力；`v0.1-beta` 引入的受控有状态会话（`DbSession`、`PtySession`、`TunnelSession`、`StreamSession`）同样由 `opskeel-dispatch` 统一管辖，不得绕过凭据隔离、策略检查与审计（见 [ADR-002](20261216-adr-002-session-model-and-terminal-boundary.md)）。能力实现不被任何入口直接调用。
2. **默认安全侧与「第二道防线」定位**：未知环境按生产处理；未知风险按高风险处理；解析失败按高风险处理；审批超时按拒绝处理。OpsKeel 仅约束经自身通道发起的调用，主动引导用户为只读场景配置数据库只读账号与最小权限服务器账号作为第一道硬防线（见 [ADR-001](20261216-adr-001-safety-rules-and-preview.md) §2.4）。
3. **调用者无关的执行、调用者相关的授权**：能力本身不关心谁在调用；策略引擎根据调用主体、环境、风险决定是否放行。
4. **凭据不可见**：入口和模型只拿连接引用（`ConnectionRef`），明文凭据只在连接层内部组装，用完即弃。
5. **先审计后返回**：每次调用（包括被拒绝的）都先写审计，再把结果返回给调用方。

## 2. Crate 划分（T003 按此搭建）

```text
crates/
├── opskeel-core      # 共享类型：Capability、Principal、ConnectionRef、RiskLevel、Decision、错误类型
├── opskeel-vault     # 凭据：系统钥匙串读写；连接配置（不含明文）
├── opskeel-conn      # 连接层：mysql / postgres / sqlite / redis / ssh / sftp
├── opskeel-risk      # 风险分析：SQL 解析、shell 解析、规则表
├── opskeel-policy    # 策略引擎：规则加载、判定、审批队列
├── opskeel-audit     # 审计：SQLite 存储、哈希链、检索
├── opskeel-redact    # 脱敏：发给模型和外部客户端前的输出过滤
├── opskeel-caps      # 能力实现：db.* / redis.* / ssh.* / sftp.* 注册到注册中心
├── opskeel-dispatch  # Dispatcher：串起 校验→风险→策略→预览→审批→复核→执行→脱敏→审计（及 v0.1-beta 受控会话）
├── opskeel-agent     # 内置 Agent 运行时：模型适配、工具循环、步数与预算上限
├── opskeel-mcp       # MCP Server（对外）与 MCP Client（对内）
└── opskeel-acp       # ACP Client：把外部编程 Agent 当作大脑
├── xtask             # 工程自检（依赖方向检查），不发布（2026-12-12 补登记）
app/                  # Tauri 2 + React 前端
cli/                  # opskeel 命令行
```

依赖方向：`core` ← 其余所有；`conn` 可依赖 `vault`（明文凭据只在连接层组装）；`caps` 只依赖 `core / conn`，**不得依赖 `vault`**（2026-12-12 用户确认）；`dispatch` 依赖 `policy / risk / audit / redact / caps / vault`；入口（`app / cli / agent / mcp / acp`）**只依赖 `dispatch` 与 `core`**，不得直接依赖 `caps` 或 `conn`。由 `cargo run -p xtask -- check-deps` 与对应测试强制检查。

## 3. 核心类型

### 3.1 能力定义

```rust
/// 能力的静态描述：注册时提供，四个入口都由它自动生成界面 / 工具定义 / 子命令
pub struct CapabilitySpec {
    pub id: CapabilityId,            // 形如 "db.query"、"ssh.exec"，全局唯一，点分小写
    pub title: String,               // 人类可读名称
    pub description: String,         // 给模型看的说明（须写清副作用）
    pub domain: Domain,              // Db | Redis | Ssh | Sftp | Http | Meta
    pub effect: Effect,              // 能力的最大副作用，见下
    pub params_schema: JsonSchema,   // 由 schemars 从参数结构体生成
    pub result_kind: ResultKind,     // Table | Text | Json | FileList | Stream
    pub default_timeout: Duration,
    pub supports_preview: bool,      // 是否能在执行前给出影响预览
}

/// 副作用分类：决定 MCP 注解与默认可见性
pub enum Effect {
    Read,        // 只读：查询、浏览、读取文件
    Write,       // 修改数据或文件，可回滚或可预览
    Exec,        // 在远端执行任意命令，副作用无法静态确定
    Admin,       // 影响服务可用性或结构：DDL、重启、删除
}

#[async_trait]
pub trait Capability: Send + Sync {
    fn spec(&self) -> &CapabilitySpec;

    /// 针对本次具体参数做风险评估（例如解析 SQL）。不得有副作用。
    async fn assess(&self, ctx: &InvokeCtx, params: &Value) -> RiskAssessment;

    /// 可选：执行前预览（事务内试跑后回滚、展示文件差异）。不得留下副作用。
    async fn preview(&self, ctx: &InvokeCtx, params: &Value) -> Option<Preview>;

    /// 真正执行。只会被 Dispatcher 在策略放行后调用。
    async fn execute(&self, ctx: &InvokeCtx, params: Value) -> Result<Output, CapError>;
}
```

### 3.2 调用上下文

```rust
/// 入口提交的调用请求：不含环境字段，入口无从指定环境
pub struct InvokeRequest {
    pub principal: Principal,
    pub target: Option<ConnectionRef>,   // Meta 类能力可无目标
    pub parent: Option<Uuid>,            // Agent 多步调用时指向会话 / 上一步
    pub timeout: Duration,
}

/// 字段全部私有、只读；只能由 Dispatcher 在解析目标连接后经 from_request 构造
pub struct InvokeCtx {
    invocation_id: Uuid,
    principal: Principal,
    target: Option<ConnectionRef>,
    environment: Environment,            // 由 target 的连接配置解析而来
    parent: Option<Uuid>,
    deadline: Instant,
}
impl InvokeCtx {
    pub fn from_request(req: InvokeRequest, environment: Environment) -> Self;
    // invocation_id() / principal() / target() / environment() / parent() / deadline()
}

/// 谁在调用
pub enum Principal {
    Human { device: String },                          // 桌面端的人工操作
    BuiltinAgent { session: Uuid, model: String },     // 内置 Agent
    AcpAgent { session: Uuid, agent: String },         // 经 ACP 接入的外部 Agent（如 claude-code）
    McpClient { client: String, grant: Uuid },         // 外部 MCP 客户端，grant 为授权记录
    Cli { tty: bool },                                 // 命令行；无论 tty 与否一律按自动主体（tty 仅供审计）
}

pub enum Environment { Dev, Test, Staging, Prod, Unknown }   // Unknown 一律按 Prod 判定

pub struct ConnectionRef { pub id: Uuid }   // 只是引用，不含任何凭据
```

### 3.3 风险评估与判定

```rust
pub enum RiskLevel {
    L0,  // 安全只读：小结果集查询、浏览结构、读日志尾部
    L1,  // 重量级只读：可能全表扫描、大结果集、读取敏感目录
    L2,  // 有界写：带明确条件的 UPDATE/DELETE、上传文件、写单个 key
    L3,  // 无界或结构性写：无 WHERE 的写、DDL、批量删 key、重启服务、kill 进程
    L4,  // 不可逆破坏：DROP DATABASE、FLUSHALL、rm -rf 系统路径、mkfs、dd 到设备
}

/// 理由：机器可读的理由码（snake_case，供 5.2 规则匹配）+ 给人看的说明
pub struct RiskReason { code: RiskCode, message: String }
/// RiskCode 为封闭枚举（full_table_scan、no_where_write、ddl、parse_failed、remote_script_exec 等，
/// 完整列表见 crates/opskeel-core/src/risk.rs）；新增理由码须先修订本契约
pub enum RiskCode { /* … */ }

/// 字段私有 + getter，构造与反序列化都保证 parsed = Failed 时 level ≥ L3
pub struct RiskAssessment {
    pub level: RiskLevel,
    pub reasons: Vec<RiskReason>,
    pub parsed: ParseOutcome,         // Parsed | Partial | Failed —— Failed 时 level 至少为 L3
    pub estimated_rows: Option<u64>,  // 能估算时给出（EXPLAIN）
}

pub enum Decision {
    Allow,
    RequireApproval { reason: String },
    Deny { reason: String },
}
```

## 4. 调用流水线（Dispatcher）

```text
invoke(capability_id, params, ctx)
  1. 查注册中心 → 不存在：Deny（审计中 capability 记为 `meta.unknown`，调用方给出的原始名称经脱敏后写入 payload_redacted）
  2. JSON Schema 校验参数（jsonschema）→ 不合法：Deny
  3. 解析目标连接 → 填入 environment（调用方传入的环境字段一律忽略）
  4. capability.assess() → RiskAssessment
  5. policy.decide(ctx, spec, assessment) → Decision
  6. RequireApproval：若支持预览先 preview()，再进入审批队列等待人工
       批准 → 复核参数与目标哈希后继续；拒绝或超时 → Deny
  7. execute()（带 deadline）
  8. redact(output, ctx.principal) → 发给非人工主体前脱敏
  9. audit.append(event)   ← 第 1~8 步任何一步结束都会走到这里
 10. 返回结果
```

约束：
- 第 9 步失败（审计写不进去）时，**不返回执行结果**，返回错误并在界面告警。审计不可用等于系统不可用。
- 第 6 步的预览和第 7 步的执行之间，参数不可变；审批记录绑定参数的哈希。
- 同一 Agent 会话的调用串行执行，不并发写同一连接。

## 5. 策略引擎

### 5.1 默认判定矩阵

行是风险等级，列是“调用主体 × 环境”。“人工”只指 `Principal::Human`（桌面端），“自动”指其余所有主体（内置 Agent、ACP、MCP、**CLI 无论是否交互**）。CLI 不算人工，是因为 AI 编程工具执行命令时也可能带终端，否则 AI 可借此绕过生产只读。

| 风险 | 人工 · 开发/测试 | 人工 · 预发 | 人工 · 生产 | 自动 · 开发/测试 | 自动 · 预发 | 自动 · 生产 |
|---|---|---|---|---|---|---|
| L0 | 放行 | 放行 | 放行 | 放行 | 放行 | 放行 |
| L1 | 放行 | 放行 | 提醒后放行 | 放行 | 需审批 | 需审批 |
| L2 | 放行 | 需确认 | 需确认 | 放行 | 需审批 | **拒绝** |
| L3 | 需确认 | 需确认 | 需确认（二次输入连接名） | 需审批 | 需审批 | **拒绝** |
| L4 | 需确认（二次输入连接名） | 需确认（二次输入连接名） | **拒绝** | **拒绝** | **拒绝** | **拒绝** |

- “需确认”与“需审批”都走审批队列，区别只在 UI 文案：人工自己发起叫确认，替 Agent 拍板叫审批。
- 生产与未标注环境的 L4 对人工也拒绝**仅适用于离散能力调用（`invoke`）**：这类操作 OpsKeel 不提供离散执行捷径；人工交互终端（`PtySession`）因无法可靠逐条解析字节流，是经环境准入确认与录像审计的受控例外（见 [ADR-002](20261216-adr-002-session-model-and-terminal-boundary.md) §2.2）。
- **自动主体在生产只读**：这是默认值，用户可以按连接放宽到“生产 L2 需审批”，但不能放宽 L3、L4。
- **非生产「免审批 / 无人值守模式（Unattended Mode）」**（2026-12-16 ADR-001 确认）：仅限明确标注为 `dev`、`test`（及策略允许的 `staging`）的目标连接，由用户在发起单个任务/会话或连接配置时显式勾选开启（默认关闭、不跨连接继承）；开启后自动主体在约定风险上限内（默认 L0～L3）免弹窗自动放行，但每次放行强制写审计并标记 `unattended`，仍受 §13 步数/重试/时长/预算约束并支持桌面端一键中止；**严禁对 `prod` 或未标注环境生效，严禁放宽任何 L4 操作**。

### 5.2 规则配置

用户可在默认矩阵之上叠加规则，存为本地 TOML，按以下顺序匹配，**只能收紧不能放宽**的规则先匹配：

```toml
# ~/.opskeel/policy.toml（示意）
[[rule]]
name = "订单库禁止全表扫描"
match = { connection = "order-prod", capability = "db.query", risk_reason = "full_table_scan" }
decision = "deny"

[[rule]]
name = "测试库允许 Agent 执行 DDL"
match = { environment = "test", principal = "agent", risk = "L3" }
decision = "allow"
```

规则的放宽边界：任何规则（含任务级或连接级非生产「无人值守模式」）都不能把“自动主体 · 生产/未标注 · L3/L4”或“任意环境 · L4”改成放行；加载或启用时校验，越界配置拒绝生效并提示。

环境标签变更约束（2026-12-16 ADR-001 确认）：连接的环境标签**仅允许人工在桌面端修改**（禁止内置 Agent、MCP、ACP、CLI 修改，防止自降级绕过）；导入存量连接批量标注或修改已有连接环境标签（尤其是从“未标注/生产”降级至 `dev`/`test`）均须展示完整受影响连接清单，经人工二次确认并记入审计。

## 6. 风险分级规则

### 6.1 SQL（sqlparser-rs）

按方言（MySQL / PostgreSQL / SQLite）解析为 AST 后逐条语句判定，**多语句取最高等级**。

| # | 示例 | 等级 | 理由 |
|---|---|---|---|
| 1 | `SELECT * FROM users WHERE id = 1` | L0 | 带主键条件的读 |
| 2 | `SELECT * FROM orders` | L1 | 无条件读，可能全表扫描；自动附加 `LIMIT`（见 6.3） |
| 3 | `EXPLAIN SELECT ...` | L0 | 只读执行计划 |
| 4 | `UPDATE users SET status = 0 WHERE id = 42` | L2 | 有界写 |
| 5 | `DELETE FROM orders WHERE created_at < '2020-01-01'` | L2→L3 | 有条件写；预估影响行数超过阈值（默认 1000）升 L3 |
| 6 | `UPDATE users SET status = 0` | L3 | 无 WHERE 的写 |
| 7 | `ALTER TABLE orders ADD COLUMN note TEXT` | L3 | DDL；MySQL 下隐式提交、不可预览 |
| 8 | `TRUNCATE TABLE logs` | L3 | 清空整表 |
| 9 | `DROP TABLE orders` | L4 | 不可逆 |
| 10 | `DROP DATABASE shop` | L4 | 不可逆 |
| 11 | `GRANT ALL ON *.* TO ...` | L4 | 权限变更 |
| 12 | 解析失败的语句 | ≥ L3 | 默认安全侧 |

### 6.2 Shell（tree-sitter-bash）

解析出命令序列（含管道、`&&`、`;`、子 shell、`$(...)`），**逐个命令判定后取最高**；遇到 `eval`、`bash -c "<变量>"`、`curl ... | sh` 等无法静态确定的结构，至少 L3。

| # | 示例 | 等级 | 理由 |
|---|---|---|---|
| 1 | `tail -n 100 /var/log/nginx/error.log` | L0 | 只读 |
| 2 | `systemctl status nginx` | L0 | 只读 |
| 3 | `grep -r password /etc` | L1 | 读取敏感目录 |
| 4 | `docker ps` / `ps aux` | L0 | 只读 |
| 5 | `cp app.conf app.conf.bak` | L2 | 有界写 |
| 6 | `systemctl restart nginx` | L3 | 影响服务可用性 |
| 7 | `kill -9 1234` | L3 | 终止进程 |
| 8 | `rm -rf ./build` | L3 | 递归删除（相对路径） |
| 9 | `rm -rf /` 或 `rm -rf /var/lib/mysql` | L4 | 系统 / 数据路径 |
| 10 | `mkfs.ext4 /dev/sdb` / `dd of=/dev/sda` | L4 | 破坏磁盘 |
| 11 | `curl https://x.sh \| sh` | L3 | 执行远程脚本，内容不可知 |
| 12 | 提权包装器（`sudo` / `doas` / `pkexec` / `run0` / `su -c`） | 按真实子命令与目标分级，清单外默认原等级 +1（上限 L4），统一附 `privilege_escalation` | 2026-12-16 [ADR-001](20261216-adr-001-safety-rules-and-preview.md) §2.1：普通非敏感只读 L1；敏感/不确定路径读 ≥ L2、凭据材料 ≥ L3；普通有界写与可恢复应用服务启停/普通进程信号（如 `sudo systemctl restart nginx`、`sudo kill -9 1234`）为 L3；`poweroff`/`stop sshd`/`kill -9 1`/`iptables -F`/`sudo -E` 非只读、远程脚本、递归删除、解释器脚本、未知命令与交互提权锁死 L4 |

### 6.3 Redis

| 示例 | 等级 |
|---|---|
| `GET` / `HGETALL` / `TTL` / `SCAN`（有 COUNT） | L0 |
| `KEYS *` | L1（自动改写为 SCAN 并提示） |
| `SET` / `EXPIRE` / `HSET` 单 key | L2 |
| 按模式批量删除（`SCAN` + `DEL`） | L3 |
| `FLUSHDB` / `FLUSHALL` / `CONFIG SET` / `SHUTDOWN` | L4 |

### 6.4 自动防护

- 自动主体发出的无 LIMIT 的 SELECT，执行时自动附加 `LIMIT 500`（可配置），并在结果里告知已截断。
- 返回给模型的结果限制行数与字节数（默认 200 行 / 64 KB），超出部分给统计摘要。

## 7. 预览

| 能力类型 | 预览方式 |
|---|---|
| SQL 写（DML） | **生产环境（及大表）**：默认先执行带 5 秒超时的只读 `EXPLAIN` 估算影响行数，仅估算未超阈值时再执行带 `LIMIT` 抽样的只读 `SELECT` 或受限 `COUNT`，不在生产默认执行写事务回滚；**开发/测试环境**（或明确标注的小表主动触发）：允许事务内试跑抽样前后差异并回滚（在已开启 `DbSession` 事务内仅用 `SAVEPOINT`，禁止整事务 `ROLLBACK`）；超时或估算失败标「无法预览」且等级 +1（上限 L4）。满足单表主键有界条件时可生成带并发值校验的回滚 SQL 草稿，补偿执行须独立重新审批与审计（详见 [ADR-001](20261216-adr-001-safety-rules-and-preview.md) §2.3、[ADR-002](20261216-adr-002-session-model-and-terminal-boundary.md) §2.1） |
| SQL DDL | MySQL 隐式提交，**不可预览**：展示 DDL 原文与目标表当前结构、行数；PostgreSQL 可在事务内预览 |
| 文件写 | 读取远端原文件，展示统一差异（diff） |
| Shell 命令 | 展示最终将执行的完整命令、主机、用户、工作目录；不执行 |
| Redis 批量操作 | 先 SCAN 统计匹配的 key 数量与样本 |

## 8. 审批

```rust
pub struct ApprovalRequest {
    pub invocation_id: Uuid,
    pub principal: Principal,
    pub capability: CapabilityId,
    pub connection_name: String,
    pub environment: Environment,
    pub exact_payload: String,        // 将要执行的原文（SQL / 命令），不得是模型的摘要
    pub params_hash: [u8; 32],        // 批准绑定参数哈希，执行时复核
    pub assessment: RiskAssessment,
    pub preview: Option<Preview>,
    pub expires_at: Instant,          // 默认 5 分钟，超时 = 拒绝
}
```

- 审批卡片始终显示在**桌面端**。来自 MCP、ACP、CLI 的调用进入审批时，调用方阻塞等待，桌面端弹出卡片。
- 桌面端未运行时：需审批的调用直接拒绝，返回“需要在 OpsKeel 桌面端批准”。
- 生产环境 L3 的确认需要手动输入连接名（防误点）。
- 每张卡片提供“批准 / 拒绝 / 拒绝并告诉 Agent 原因”。

## 9. 审计日志

存储在本地 SQLite（sqlx），**只追加**，用哈希链防篡改：

```sql
CREATE TABLE audit_events (
  seq             INTEGER PRIMARY KEY AUTOINCREMENT,
  invocation_id   TEXT NOT NULL,
  ts              TEXT NOT NULL,            -- RFC 3339，UTC
  principal_kind  TEXT NOT NULL,            -- human / builtin_agent / acp_agent / mcp_client / cli
  principal_label TEXT NOT NULL,            -- 由 Principal::label() 生成：human:<设备> / builtin:<模型> / <ACP Agent 名> / mcp:<客户端> / cli:tty|cli:notty
  session_id      TEXT,
  grant_id        TEXT,                     -- 仅 MCP 客户端调用有值：放行所依据的授权记录 id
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
CREATE UNIQUE INDEX idx_audit_prev_hash ON audit_events(prev_hash);  -- 数据库层面防止链分叉
-- 另有触发器拒绝 UPDATE / DELETE（只追加）
```

- 不记录明文凭据；不记录完整结果集，只记录行数与耗时。
- 提供“校验审计链”命令，任何一行被改动都能发现。
- 哈希链本身无法发现**链尾若干行被整段删除**：需要外部锚点（定期导出链头哈希与行数、界面展示链头），见 T007。
- **非生产无人值守标记**：非生产「无人值守模式」自动放行的调用须在审计中显式标记 `unattended`，与常规 `allow` 区分。
- **会话生命周期与录像审计（`v0.1-beta` 扩充登记）**：`DbSession` / `PtySession` / `TunnelSession` 开启与关闭分别只追加 `session_started`（`session.open`）与 `session_closed`（`session.close`）两条审计事件，严禁 `UPDATE` 已有审计行，通过同一 `session_id` 关联 PTY `asciicast` 录像路径、SHA-256 哈希与时长（走新增 SQLite migration，不修改已发布迁移）。录像或审计初始化失败拒绝建连，运行中故障立即冻结终止会话，缺少 `session_closed` 或哈希不符标为审计缺口（见 [ADR-002](20261216-adr-002-session-model-and-terminal-boundary.md) §2.2）。

## 10. 脱敏

发给**非人工主体**（模型、MCP 客户端、ACP Agent）前，对输出依次应用：

1. **列名规则**：列名匹配 `password|passwd|pwd|secret|token|api_key|private_key|salt|id_card|ssn|phone|mobile|email` 等，值替换为 `***`。
2. **值规则**：JWT、`-----BEGIN ... PRIVATE KEY-----`、常见云厂商 AK 格式、长随机串等正则，替换为 `[已脱敏:<类型>]`。
3. **连接级规则**：用户可为某个连接的某张表某列单独配置“完全隐藏 / 掩码 / 保留”。
4. **体量限制**：见 6.4。

人工在界面上看到的是原始数据；脱敏只作用于离开本机进程或交给模型的那一份。须诚实告知边界：列名与值正则脱敏无法防范刻意列别名（如 `SELECT phone AS x`）或非结构化正文隐性 PII，须配合只读账号作为第一道防线（[ADR-001](20261216-adr-001-safety-rules-and-preview.md) §2.4）。从人工交互终端（PTY）截取内容送给模型前同样须经后端脱敏、体量裁剪与审计；PTY 录像落盘前做跨分块滑动窗口脱敏（[ADR-002](20261216-adr-002-session-model-and-terminal-boundary.md) §2.2）。

## 11. 凭据

- 凭据存系统钥匙串（keyring-rs）；连接配置文件里只存 `ConnectionRef` 与非敏感字段（主机、端口、用户名、环境标签）。
- 连接层在建连时从钥匙串取出凭据，组装连接后立即丢弃明文变量。
- `InvokeCtx`、`Output`、错误信息、审计、日志中都不得出现凭据；单元测试覆盖“错误信息里不带密码”。

## 12. 四个入口的映射

| 入口 | 映射规则 |
|---|---|
| GUI | 前端调用 Tauri command `invoke_capability(id, params)`，主体为 `Human`；界面组件按 `result_kind` 渲染；`v0.1-beta` 起受控会话（`DbSession` / `PtySession` / `TunnelSession`）仅向人工 GUI 开放，且 AI 建议严禁一键发送回车到 PTY 执行（须走离散 `ssh.exec` 审批或无换行草稿粘贴） |
| 内置 Agent | 注册中心生成工具列表（名称、说明、参数 Schema）给模型；模型的每次工具调用都走 `Dispatcher` |
| MCP Server | 工具名 = 能力 id 把 `.` 换成 `_`（`db.query` → `db_query`）；`Effect::Read` 标 `readOnlyHint: true`，`Admin` 标 `destructiveHint: true`。**默认只暴露 Read 能力**；写能力需用户在桌面端按“客户端 × 连接”逐项授权（比 XPipe 的总开关更细），授权记录即 `grant`；`PtySession` 与端口转发（`ssh.tunnel_*`）仅限人工、不对 MCP 暴露 |
| ACP Client | 外部 Agent 作为大脑时，OpsKeel 把能力以工具形式提供给它，主体为 `AcpAgent` |
| CLI | `opskeel <domain> <action> --conn <名称> [参数] [--json]`，如 `opskeel db query --conn local-mysql "select 1"`；一律按自动主体判定，需要人工确认的操作弹到桌面端审批卡片 |

## 13. 内置 Agent 运行上限

| 项 | 默认值 |
|---|---|
| 单次任务最大工具调用步数 | 30 |
| 同一工具连续失败重试 | 3 次后停止并向用户报告 |
| 单次任务总时长 | 10 分钟 |
| 单次任务 token 预算 | 用户可配，超出即停 |

到达任一上限，Agent 停止并输出已完成的步骤与当前结论。

## 14. MVP 首批能力清单

| 能力 id | Effect | 说明 |
|---|---|---|
| `db.list_connections` | Read | 列出连接（名称、类型、环境），不含凭据 |
| `db.schema` | Read | 库、表、列、索引 |
| `db.query` | Read / 视语句而定 | 执行 SQL；写语句由风险分析升级 |
| `db.explain` | Read | 执行计划 |
| `db.edit_rows` | Write | 表格内编辑回写，生成 UPDATE 并预览 |
| `redis.scan` | Read | 按模式扫描 key |
| `redis.get` | Read | 读取 key（按类型） |
| `redis.command` | 视命令而定 | 执行任意命令，按 6.3 分级 |
| `ssh.exec` | Exec | 执行命令，按 6.2 分级 |
| `ssh.tail_log` | Read | 读日志尾部、grep |
| `sftp.list` | Read | 列目录 |
| `sftp.read` | Read | 读文件（有大小上限） |
| `sftp.write` | Write | 写文件，差异预览 |
| `meta.audit_search` | Read | 检索审计日志（仅人工与内置 Agent） |

### 14.1 `v0.1-beta` / `v0.1.x` 计划扩充登记（2026-12-16 ADR-002 确认，编码前按 A 档锁定签名）

| 能力 / 会话操作 | Effect / 主体边界 | 说明 |
|---|---|---|
| `session.open` / `session.close` / `session.cancel` | 受控会话（`DbSession`/`PtySession`/`TunnelSession` 仅限人工 GUI） | 管理 SQL 事务会话、人工交互终端、端口转发与取消执行中查询；只读日志流按主体授权 |
| `ssh.tunnel_open` / `ssh.tunnel_close` / `ssh.tunnel_list` | `Admin`（仅限人工，MCP 默认不可见） | 托管本地/远程端口转发，本地默认仅绑定 `127.0.0.1`，断线或退出确定性清理 |
| `db.export` / `db.import` | `Read`（带脱敏选项）/ `Write`（带预览与审批） | 数据库脱敏导出与受控导入 |

## 15. 新增依赖（2026-12-12 用户已确认引入，数据见调研文档）

| 依赖 | 用途 | Star / 最近推送 | crate 版本 | 协议 |
|---|---|---|---|---|
| sqlparser（apache/datafusion-sqlparser-rs） | SQL 风险解析 | 3,493 / 2026-12-11 | 0.64.0 | Apache-2.0 |
| tree-sitter + tree-sitter-bash | shell 风险解析 | 27,822 / 2026-12-12；bash 语法 336 / 2026-09-13 | 0.25.1（bash） | MIT |
| keyring（open-source-cooperative/keyring-rs） | 系统钥匙串 | 790 / 2026-12-10 | 4.2.0 | Apache-2.0 [协议细节待验证] |
| schemars | 从参数结构体生成 JSON Schema | 1,443 / 2026-10-12 | 1.2.3 | MIT |
| jsonschema | 参数校验 | 843 / 2026-12-12 | 0.65.0 | MIT |

2026-12-12 用户追加确认的基础依赖（GitHub Star / 最近推送 / crates.io 版本 / 协议，均为当日实测）：

| 依赖 | 用途 | Star / 最近推送 | 版本 | 协议 |
|---|---|---|---|---|
| serde、serde_json | 序列化 | 11,180 / 2026-12-08；5,844 / 2026-12-07 | 1.0.230；1.0.157 | MIT OR Apache-2.0 |
| thiserror | 错误类型 | 5,779 / 2026-11-23 | 2.0.21 | MIT OR Apache-2.0 |
| async-trait | 异步 trait（`Capability`） | 2,214 / 2026-11-16 | 0.1.92 | MIT OR Apache-2.0 |
| tokio | 异步运行时 | 34,032 / 2026-12-11 | 1.54.2 | MIT |
| sha2（RustCrypto/hashes） | 审计哈希链、参数哈希 | 2,456 / 2026-12-10 | 0.11.3 | MIT OR Apache-2.0 |
| time | RFC 3339 时间戳 | 1,523 / 2026-10-16 | 0.3.55 | MIT OR Apache-2.0 |
| uuid（v7） | 调用、会话、连接 ID | 1,433 / 2026-11-22 | 1.29.3 | MIT OR Apache-2.0 |

风险提示：tree-sitter-bash、keyring、jsonschema 的 Star 数偏低，但都是各自细分领域的主流实现，且近期活跃（crates.io 下载量分别约 3,029 万、4,841 万、1.46 亿）。shell 语法极其灵活，tree-sitter-bash 解析只作为风险判断的依据之一，**解析不确定时一律按高风险处理**，不依赖它的完整性。

## 16. 用户决策（2026-12-12 已确认，全部采纳推荐项）

| # | 问题 | 推荐 | 理由 |
|---|---|---|---|
| 1 | 自动主体在生产环境的默认权限 | **只读**（✅ 已确认）（L2 及以上拒绝，可按连接放宽到 L2 需审批） | 这是用户敢把生产连接交给 AI 的前提；竞品 XPipe 也是默认只读 |
| 2 | 生产 L4 对人工是否也拒绝 | **拒绝**（✅ 已确认） | 产品定位是 AI 时代的安全操作台，不做“一键删库”的捷径 |
| 3 | 桌面端未运行时 MCP 写请求怎么办 | **直接拒绝**（✅ 已确认） | 不做无人值守的写入；以后团队版再做远程审批 |
| 4 | 审计日志是否用哈希链 | **是**（✅ 已确认） | 实现成本低，对企业客户是加分项 |
| 5 | 第 15 节五个新依赖 | **同意引入**（✅ 已确认） | 均为兼容协议且活跃 |
| 6 | 是否按调研结论修订 `docs/design.md` 第 9 节定位描述 | **修订**（✅ 已确认） | “空白”判断已被证伪，见调研文档第 1 节 |

> 2026-12-16 补充与修订决议见已确认的 [ADR-001](20261216-adr-001-safety-rules-and-preview.md)（提权分级表、非生产无人值守模式、生产写前只读估算预览、第二道防线）与 [ADR-002](20261216-adr-002-session-model-and-terminal-boundary.md)（双通道会话模型、离散 L4 与人工 PTY 受控例外边界、AI↔PTY 交界与社区版生产接入基线）。

## 17. 契约验收用例（T003 及之后实现时必须覆盖）

1. 自动主体对生产连接执行 `UPDATE users SET status = 0` → Deny，审计有记录。
2. 人工对测试连接执行同一语句 → 需确认 → 预览显示影响行数 → 批准后执行。
3. Agent 对生产执行 `SELECT * FROM orders` → 自动附加 LIMIT，结果截断提示。
4. 无法解析的 SQL → 至少 L3。
5. `bash -c "$CMD"` → 至少 L3。
6. 审批超时 → Deny，审计 decision = expired。
7. 审批后修改参数再执行 → 参数哈希不匹配，Deny。
8. 审计写入失败 → 不返回执行结果。
9. MCP 客户端未获授权调用 `sftp.write` → 工具列表中不可见；强行调用 → Deny。
10. 查询结果含 `password` 列 → 发给模型的版本为 `***`，人工界面为原值。
11. 任何错误信息、日志、审计中不出现连接密码（测试用随机密码全文搜索）。
12. 任一规则尝试放宽“自动 · 生产 · L3” → 加载失败并提示。
