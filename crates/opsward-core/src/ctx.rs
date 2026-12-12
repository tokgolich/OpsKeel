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
    /// 命令行；`tty == false` 视为脚本 / CI。
    Cli {
        /// 是否运行在交互式终端。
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

    /// 是否按“自动主体”判定（契约 5.1 / 12）：内置 Agent、ACP、MCP、非交互 CLI 为真。
    ///
    /// 交互式 CLI（`tty == true`）按契约第 12 节“`tty=false` 时按自动主体判定”的反面理解为人工，
    /// 但 5.1 只把 `Principal::Human` 称为人工，二者存在歧义，已在任务卡留言区提交 Lead 确认。
    pub fn is_automated(&self) -> bool {
        match self {
            Principal::Human { .. } => false,
            Principal::Cli { tty } => !tty,
            Principal::BuiltinAgent { .. }
            | Principal::AcpAgent { .. }
            | Principal::McpClient { .. } => true,
        }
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

/// 单次能力调用的上下文。
///
/// 职责：在 Dispatcher 流水线各步与能力实现之间传递调用身份、目标与截止时间。
///
/// 安全约束：
/// - 由 Dispatcher 构造；`environment` 必须由 `target` 的连接配置解析而来，调用方不能自填；
/// - 不含任何凭据。
///
/// 序列化说明：`deadline` 是进程内单调时钟 [`Instant`]，无法跨进程表示，
/// 因此 `InvokeCtx` 整体**不实现** serde。跨进程只传各个可序列化字段
/// （`Principal`、`ConnectionRef`、`Environment`、`Uuid`）与“剩余时长”，
/// 由接收方用 [`InvokeCtx::new`] 以本地 `Instant::now() + 剩余时长` 重建截止时间。
#[derive(Debug, Clone)]
pub struct InvokeCtx {
    /// 调用 id（UUID v7）。
    pub invocation_id: Uuid,
    /// 调用主体。
    pub principal: Principal,
    /// 目标连接；Meta 类能力可无目标。
    pub target: Option<ConnectionRef>,
    /// 由 `target` 的连接配置解析而来，调用方不能自填。
    pub environment: Environment,
    /// Agent 多步调用时指向会话 / 上一步。
    pub parent: Option<Uuid>,
    /// 截止时间（进程内单调时钟）。
    pub deadline: Instant,
}

impl InvokeCtx {
    /// 构造上下文并生成新的 UUID v7 调用 id；`timeout` 从当前时刻起算截止时间。
    pub fn new(
        principal: Principal,
        target: Option<ConnectionRef>,
        environment: Environment,
        parent: Option<Uuid>,
        timeout: Duration,
    ) -> Self {
        Self {
            invocation_id: Uuid::now_v7(),
            principal,
            target,
            environment,
            parent,
            deadline: Instant::now() + timeout,
        }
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
        assert_eq!(automated, [false, true, true, true, false, true]);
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
        let ctx = InvokeCtx::new(
            Principal::Cli { tty: false },
            Some(ConnectionRef::generate()),
            Environment::Unknown,
            None,
            Duration::from_secs(60),
        );
        assert_eq!(ctx.invocation_id.get_version_num(), 7);
        assert!(!ctx.is_expired());
        assert!(ctx.remaining() <= Duration::from_secs(60));

        let expired = InvokeCtx::new(
            Principal::Cli { tty: false },
            None,
            Environment::Dev,
            Some(ctx.invocation_id),
            Duration::ZERO,
        );
        assert!(expired.is_expired());
        assert_eq!(expired.remaining(), Duration::ZERO);
    }
}
