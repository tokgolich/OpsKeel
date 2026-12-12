//! 调用上下文（契约 3.2）：调用主体、环境、连接引用与单次调用上下文。

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// 谁在调用。
///
/// 职责：策略引擎据此区分“人工”与“自动”主体（契约 5.1），审计据此记录 `principal_kind` / `principal_label`。
///
/// 安全约束：主体由入口按真实来源填写（GUI → `Human`，MCP → `McpClient` 等），
/// 不得采信调用方（尤其是模型或外部客户端）自报的主体类型。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Principal {
    /// 桌面端的人工操作。
    Human {
        /// 设备标识。
        device: String,
    },
    /// 内置 Agent。
    BuiltinAgent {
        /// 会话 id（UUID v7）。
        session: Uuid,
        /// 模型名。
        model: String,
    },
    /// 经 ACP 接入的外部 Agent（如 claude-code）。
    AcpAgent {
        /// 会话 id（UUID v7）。
        session: Uuid,
        /// 外部 Agent 名。
        agent: String,
    },
    /// 外部 MCP 客户端。
    McpClient {
        /// 客户端名。
        client: String,
        /// 授权记录 id（UUID v7）。
        grant: Uuid,
    },
    /// 命令行；无论是否交互式终端，一律按自动主体判定。
    Cli {
        /// 是否运行在交互式终端（仅供审计记录，不影响判定）。
        tty: bool,
    },
}

impl Principal {
    /// 审计用的主体类别，与契约第 9 节 `principal_kind` 取值一致：
    /// `human` / `builtin_agent` / `acp_agent` / `mcp_client` / `cli`。
    pub fn kind(&self) -> &'static str {
        match self {
            Principal::Human { .. } => "human",
            Principal::BuiltinAgent { .. } => "builtin_agent",
            Principal::AcpAgent { .. } => "acp_agent",
            Principal::McpClient { .. } => "mcp_client",
            Principal::Cli { .. } => "cli",
        }
    }

    /// 是否按“自动主体”判定（契约 5.1 / 12）：除 `Human` 外全部为真。
    ///
    /// 安全约束（用户 2026-12-12 确认）：CLI **无论是否有 tty 一律按自动主体判定**。
    /// AI 编程工具执行命令时同样可能带 tty，若“有终端即人工”，AI 即可绕过生产只读限制；
    /// 需要人工确认的 CLI 调用统一走桌面端审批卡片。`tty` 字段仅用于审计记录。
    pub fn is_automated(&self) -> bool {
        !matches!(self, Principal::Human { .. })
    }

    /// 会话 id（仅 Agent 类主体有），用于审计 `session_id`。
    pub fn session(&self) -> Option<Uuid> {
        match self {
            Principal::BuiltinAgent { session, .. } | Principal::AcpAgent { session, .. } => {
                Some(*session)
            }
            _ => None,
        }
    }

    /// 审计用的主体标签（契约第 9 节 `principal_label`，示例 `"claude-code"`、`"mcp:cursor"`）。
    ///
    /// 规则（用户 2026-12-12 确认）：`Human` → `human:<device>`；`BuiltinAgent` → `builtin:<model>`；
    /// `AcpAgent` → `<agent>`；`McpClient` → `mcp:<client>`；`Cli` → `cli:tty` / `cli:notty`。
    ///
    /// 安全约束：标签只用于审计展示与检索，不参与策略判定（判定只看 [`Principal::kind`] /
    /// [`Principal::is_automated`]），因此外部客户端自报的名字即使伪造也无法借此提权。
    pub fn label(&self) -> String {
        match self {
            Principal::Human { device } => format!("human:{device}"),
            Principal::BuiltinAgent { model, .. } => format!("builtin:{model}"),
            Principal::AcpAgent { agent, .. } => agent.clone(),
            Principal::McpClient { client, .. } => format!("mcp:{client}"),
            Principal::Cli { tty: true } => "cli:tty".to_owned(),
            Principal::Cli { tty: false } => "cli:notty".to_owned(),
        }
    }
}

/// 目标连接的环境标签。
///
/// 安全约束：由目标连接配置解析而来，调用方传入的环境一律忽略（契约第 4 节第 3 步）；
/// `Unknown`（未标注）一律按 `Prod` 判定，判定时必须使用 [`Environment::effective`]。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Environment {
    /// 开发。
    Dev,
    /// 测试。
    Test,
    /// 预发。
    Staging,
    /// 生产。
    Prod,
    /// 未标注；按生产判定。
    Unknown,
}

impl Environment {
    /// 策略判定时应使用的环境：`Unknown` 视为 `Prod`，其余原样返回。
    pub fn effective(self) -> Environment {
        match self {
            Environment::Unknown => Environment::Prod,
            other => other,
        }
    }

    /// 是否按生产判定（`Prod` 与 `Unknown` 为真）。
    pub fn is_prod_like(self) -> bool {
        self.effective() == Environment::Prod
    }
}

/// 连接引用：只是引用，不含任何凭据。
///
/// 安全约束：入口与模型只拿到它；明文凭据只在连接层内部组装（契约第 11 节）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ConnectionRef {
    /// 连接 id（UUID v7）。
    pub id: Uuid,
}

impl ConnectionRef {
    /// 以已有 id 构造引用。
    pub fn new(id: Uuid) -> Self {
        Self { id }
    }

    /// 为新建连接生成 UUID v7 引用。
    pub fn generate() -> Self {
        Self { id: Uuid::now_v7() }
    }
}

/// 入口提交的调用请求：**不含环境字段**。
///
/// 职责：GUI、内置 Agent、MCP、ACP、CLI 等入口只构造它并交给 Dispatcher；
/// 环境标签由 Dispatcher 解析目标连接配置后填入 [`InvokeCtx`]，入口无从指定（契约第 4 节第 3 步）。
///
/// 可序列化，跨进程传递时用 `timeout`（剩余时长）代替进程内截止时间。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvokeRequest {
    /// 调用主体（由入口按真实来源填写）。
    pub principal: Principal,
    /// 目标连接；Meta 类能力可无目标。
    pub target: Option<ConnectionRef>,
    /// Agent 多步调用时指向会话 / 上一步。
    pub parent: Option<Uuid>,
    /// 本次调用允许的最长时长。
    pub timeout: Duration,
}

/// 单次能力调用的上下文。
///
/// 职责：在 Dispatcher 流水线各步与能力实现之间传递调用身份、目标、环境与截止时间。
///
/// 安全约束：
/// - 字段全部私有、构造后不可修改；只能经 [`InvokeCtx::from_request`] 创建；
/// - `environment` 必须由 Dispatcher 根据 `target` 的连接配置解析而来。入口只能构造不含环境的
///   [`InvokeRequest`]，因此入口代码没有任何途径指定环境。（Rust 无法把函数可见性限定到单个
///   crate，`from_request` 仅应由 opsward-dispatch 调用，由代码审查与依赖方向检查共同保证：
///   入口 crate 只依赖 core 与 dispatch，且 dispatch 的公开接口只接收 `InvokeRequest`。）
/// - 不含任何凭据。
///
/// 序列化说明：`deadline` 是进程内单调时钟 [`Instant`]，无法跨进程表示，因此 `InvokeCtx`
/// **不实现** serde；跨进程传 [`InvokeRequest`]，由接收方 Dispatcher 重新解析环境并重建上下文。
#[derive(Debug, Clone)]
pub struct InvokeCtx {
    invocation_id: Uuid,
    principal: Principal,
    target: Option<ConnectionRef>,
    environment: Environment,
    parent: Option<Uuid>,
    deadline: Instant,
}

impl InvokeCtx {
    /// 由 Dispatcher 在解析目标连接、得到其环境标签后调用；生成新的 UUID v7 调用 id，
    /// 截止时间为当前时刻加 `request.timeout`。
    pub fn from_request(request: InvokeRequest, environment: Environment) -> Self {
        Self {
            invocation_id: Uuid::now_v7(),
            principal: request.principal,
            target: request.target,
            environment,
            parent: request.parent,
            deadline: Instant::now() + request.timeout,
        }
    }

    /// 调用 id（UUID v7）。
    pub fn invocation_id(&self) -> Uuid {
        self.invocation_id
    }

    /// 调用主体。
    pub fn principal(&self) -> &Principal {
        &self.principal
    }

    /// 目标连接。
    pub fn target(&self) -> Option<ConnectionRef> {
        self.target
    }

    /// 连接配置中的环境标签（原样）；策略判定请用 `environment().effective()`。
    pub fn environment(&self) -> Environment {
        self.environment
    }

    /// 父调用 / 会话。
    pub fn parent(&self) -> Option<Uuid> {
        self.parent
    }

    /// 截止时间（进程内单调时钟）。
    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    /// 距截止时间的剩余时长，已超时则为零。
    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    /// 是否已超过截止时间。
    pub fn is_expired(&self) -> bool {
        Instant::now() >= self.deadline
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_environment_is_judged_as_prod() {
        assert_eq!(Environment::Unknown.effective(), Environment::Prod);
        assert!(Environment::Unknown.is_prod_like());
        assert!(Environment::Prod.is_prod_like());
        for env in [Environment::Dev, Environment::Test, Environment::Staging] {
            assert_eq!(env.effective(), env);
            assert!(!env.is_prod_like());
        }
    }

    #[test]
    fn environment_serde_roundtrip() {
        for (env, text) in [
            (Environment::Dev, "\"dev\""),
            (Environment::Test, "\"test\""),
            (Environment::Staging, "\"staging\""),
            (Environment::Prod, "\"prod\""),
            (Environment::Unknown, "\"unknown\""),
        ] {
            assert_eq!(serde_json::to_string(&env).unwrap(), text);
            assert_eq!(serde_json::from_str::<Environment>(text).unwrap(), env);
        }
    }

    fn all_principals() -> Vec<Principal> {
        vec![
            Principal::Human {
                device: "desktop-1".into(),
            },
            Principal::BuiltinAgent {
                session: Uuid::now_v7(),
                model: "example-model".into(),
            },
            Principal::AcpAgent {
                session: Uuid::now_v7(),
                agent: "claude-code".into(),
            },
            Principal::McpClient {
                client: "cursor".into(),
                grant: Uuid::now_v7(),
            },
            Principal::Cli { tty: true },
            Principal::Cli { tty: false },
        ]
    }

    #[test]
    fn principal_serde_roundtrip_and_kind() {
        let kinds = [
            "human",
            "builtin_agent",
            "acp_agent",
            "mcp_client",
            "cli",
            "cli",
        ];
        for (p, kind) in all_principals().into_iter().zip(kinds) {
            let json = serde_json::to_value(&p).unwrap();
            assert_eq!(json["kind"], kind);
            assert_eq!(p.kind(), kind);
            let back: Principal = serde_json::from_value(json).unwrap();
            assert_eq!(back, p);
        }
    }

    #[test]
    fn principal_automation() {
        let automated: Vec<bool> = all_principals()
            .iter()
            .map(Principal::is_automated)
            .collect();
        // CLI 无论 tty 与否均为自动主体（防止 AI 借 tty 冒充人工）
        assert_eq!(automated, [false, true, true, true, true, true]);
    }

    #[test]
    fn principal_label_follows_audit_rules() {
        let labels: Vec<String> = all_principals().iter().map(Principal::label).collect();
        assert_eq!(
            labels,
            [
                "human:desktop-1",
                "builtin:example-model",
                "claude-code",
                "mcp:cursor",
                "cli:tty",
                "cli:notty",
            ]
        );
    }

    #[test]
    fn principal_session() {
        let s = Uuid::now_v7();
        let p = Principal::AcpAgent {
            session: s,
            agent: "a".into(),
        };
        assert_eq!(p.session(), Some(s));
        assert_eq!(Principal::Cli { tty: false }.session(), None);
    }

    #[test]
    fn connection_ref_serde_roundtrip_and_v7() {
        let c = ConnectionRef::generate();
        assert_eq!(c.id.get_version_num(), 7);
        let json = serde_json::to_string(&c).unwrap();
        assert_eq!(serde_json::from_str::<ConnectionRef>(&json).unwrap(), c);
    }

    #[test]
    fn invoke_ctx_ids_and_deadline() {
        let ctx = InvokeCtx::from_request(
            InvokeRequest {
                principal: Principal::Cli { tty: false },
                target: Some(ConnectionRef::generate()),
                parent: None,
                timeout: Duration::from_secs(60),
            },
            Environment::Unknown,
        );
        assert_eq!(ctx.invocation_id().get_version_num(), 7);
        assert_eq!(ctx.environment(), Environment::Unknown);
        assert!(ctx.environment().is_prod_like());
        assert!(!ctx.is_expired());
        assert!(ctx.remaining() <= Duration::from_secs(60));

        let expired = InvokeCtx::from_request(
            InvokeRequest {
                principal: Principal::Cli { tty: false },
                target: None,
                parent: Some(ctx.invocation_id()),
                timeout: Duration::ZERO,
            },
            Environment::Dev,
        );
        assert_eq!(expired.parent(), Some(ctx.invocation_id()));
        assert!(expired.is_expired());
        assert_eq!(expired.remaining(), Duration::ZERO);
    }

    #[test]
    fn invoke_request_has_no_environment_and_roundtrips() {
        let req = InvokeRequest {
            principal: Principal::Human {
                device: "desktop-1".into(),
            },
            target: Some(ConnectionRef::generate()),
            parent: None,
            timeout: Duration::from_secs(5),
        };
        let json = serde_json::to_value(&req).unwrap();
        // 入口提交的请求里不存在环境字段，入口无法指定环境
        assert!(json.get("environment").is_none());
        let back: InvokeRequest = serde_json::from_value(json).unwrap();
        assert_eq!(back, req);
    }
}
