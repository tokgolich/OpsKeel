//! 非生产显式「无人值守免审批模式（Unattended Mode）」（ADR-001 §2.2、契约 §5.1 / §9）。
//!
//! 安全边界：
//! - 仅限明确标注为 `Dev`、`Test`（及策略显式允许的 `Staging`）的单个目标连接；
//! - 严禁对 `Prod` 或 `Unknown` 生效（创建、注册与判定三层独立拒绝）；
//! - 严禁放宽任何 `L4`（最高限 `L0..=L3`）；
//! - 默认关闭、不跨连接继承（每条授权严格绑定单一 [`ConnectionRef`]）；
//! - 支持桌面端随时一键中止单条授权、指定会话、指定连接或全局全部授权（原子生效）。

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use opskeel_core::{ConnectionRef, Environment, InvokeCtx, RiskLevel, Uuid};

use crate::config::UnattendedPolicy;
use crate::error::PolicyError;

/// 无人值守授权的作用范围（始终叠加在单一目标连接 [`ConnectionRef`] 之上，不跨连接继承）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnattendedScope {
    /// 仅对指定 Agent 会话生效（匹配 `ctx.principal().session() == Some(session_id)`）。
    Session(Uuid),
    /// 仅对指定父任务生效（匹配 `ctx.parent() == Some(task_id)`，适配任务级 CLI / MCP / Agent）。
    Task(Uuid),
    /// 仅对该单一连接的自动主体生效（用户在该连接配置中显式勾选开启，仍可一键中止）。
    Connection,
}

/// 一键中止句柄：桌面端点击中止按钮时可立即原子生效，无需等待锁或网络。
#[derive(Debug, Clone)]
pub struct UnattendedAbortHandle {
    grant_id: Uuid,
    aborted: Arc<AtomicBool>,
}

impl UnattendedAbortHandle {
    /// 关联的授权 id。
    pub fn grant_id(&self) -> Uuid {
        self.grant_id
    }

    /// 立即中止该无人值守授权（原子写入，后续判定即刻失效）。
    pub fn abort(&self) {
        self.aborted.store(true, Ordering::SeqCst);
    }

    /// 该授权是否已被中止。
    pub fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::SeqCst)
    }
}

/// 一条经过安全校验的非生产无人值守授权。
///
/// 字段全部私有，构造时强制校验环境不为 `Prod`/`Unknown` 且风险上限不为 `L4`。
#[derive(Debug, Clone)]
pub struct UnattendedGrant {
    id: Uuid,
    connection: ConnectionRef,
    connection_name: Option<String>,
    environment: Environment,
    scope: UnattendedScope,
    max_risk: RiskLevel,
    expires_at: Option<Instant>,
    aborted: Arc<AtomicBool>,
}

impl UnattendedGrant {
    /// 构造一条非生产无人值守授权（默认不跨连接继承，无 TTL，可链式设置过期时间）。
    ///
    /// 安全约束：
    /// - `environment` 为 `Prod` 或 `Unknown` 时直接返回 [`PolicyError::UnattendedForbidden`]；
    /// - `max_risk` 为 `L4` 时直接返回 [`PolicyError::UnattendedForbidden`]。
    pub fn new(
        connection: ConnectionRef,
        environment: Environment,
        scope: UnattendedScope,
        max_risk: RiskLevel,
    ) -> Result<Self, PolicyError> {
        if environment.is_prod_like() {
            return Err(PolicyError::UnattendedForbidden {
                reason: format!(
                    "严禁对 {environment:?} 环境开启无人值守模式（生产与未标注环境永不允许）"
                ),
            });
        }
        if max_risk >= RiskLevel::L4 {
            return Err(PolicyError::UnattendedForbidden {
                reason: "无人值守模式严禁放宽任何 L4 不可逆破坏性操作（最高限 L3）".into(),
            });
        }
        Ok(Self {
            id: Uuid::now_v7(),
            connection,
            connection_name: None,
            environment,
            scope,
            max_risk,
            expires_at: None,
            aborted: Arc::new(AtomicBool::new(false)),
        })
    }

    /// 附加连接名（用于 `Staging` 按名白名单匹配与界面展示）。
    #[must_use]
    pub fn with_connection_name(mut self, name: impl Into<String>) -> Self {
        self.connection_name = Some(name.into());
        self
    }

    /// 设置授权过期时刻（单调时钟）。
    #[must_use]
    pub fn with_expires_at(mut self, expires_at: Instant) -> Self {
        self.expires_at = Some(expires_at);
        self
    }

    /// 设置授权有效期时长（自当前单调时刻起算）。
    #[must_use]
    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.expires_at = Some(Instant::now() + ttl);
        self
    }

    /// 授权 id（UUID v7）。
    pub fn id(&self) -> Uuid {
        self.id
    }

    /// 绑定的单一目标连接引用。
    pub fn connection(&self) -> ConnectionRef {
        self.connection
    }

    /// 可选连接名。
    pub fn connection_name(&self) -> Option<&str> {
        self.connection_name.as_deref()
    }

    /// 授权创建时绑定的非生产环境标签。
    pub fn environment(&self) -> Environment {
        self.environment
    }

    /// 作用范围。
    pub fn scope(&self) -> UnattendedScope {
        self.scope
    }

    /// 授权风险上限（保证 `<= L3`）。
    pub fn max_risk(&self) -> RiskLevel {
        self.max_risk
    }

    /// 可选过期时刻。
    pub fn expires_at(&self) -> Option<Instant> {
        self.expires_at
    }

    /// 获取可克隆的一键中止句柄。
    pub fn abort_handle(&self) -> UnattendedAbortHandle {
        UnattendedAbortHandle {
            grant_id: self.id,
            aborted: Arc::clone(&self.aborted),
        }
    }

    /// 立即中止本授权。
    pub fn abort(&self) {
        self.aborted.store(true, Ordering::SeqCst);
    }

    /// 是否已被中止。
    pub fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::SeqCst)
    }

    /// 是否已超时失效。
    pub fn is_expired(&self) -> bool {
        self.expires_at.is_some_and(|exp| Instant::now() >= exp)
    }

    /// 当前是否处于有效激活态。
    pub fn is_active(&self) -> bool {
        !self.is_aborted() && !self.is_expired()
    }

    /// 生成供桌面端展示的摘要。
    pub fn summary(&self) -> UnattendedGrantSummary {
        UnattendedGrantSummary {
            id: self.id,
            connection: self.connection,
            connection_name: self.connection_name.clone(),
            environment: self.environment,
            scope: self.scope,
            max_risk: self.max_risk,
            active: self.is_active(),
        }
    }

    /// 运行期全量复核：验证该授权是否允许本次调用走无人值守免审批放行。
    ///
    /// 即使存在历史授权，只要实时 `ctx.environment()` 变为 `Prod`/`Unknown`、与创建时环境不符、
    /// 目标连接不一致、风险触及 `L4`、已被一键中止或已过期，一律返回 `false`。
    pub fn matches(
        &self,
        ctx: &InvokeCtx,
        connection_name: Option<&str>,
        risk: RiskLevel,
        policy: &UnattendedPolicy,
    ) -> bool {
        if !self.is_active() {
            return false;
        }
        // 无人值守模式仅面向自动主体，不影响人工桌面端交互确认
        if !ctx.principal().is_automated() {
            return false;
        }
        // 实时环境复核：绝不信任陈旧环境标签
        let live_env = ctx.environment();
        if live_env.is_prod_like() || live_env != self.environment {
            return false;
        }
        // Staging 必须获策略显式允许
        if live_env == Environment::Staging {
            let effective_name = connection_name.or(self.connection_name.as_deref());
            if !policy.is_staging_allowed(effective_name, ctx.target()) {
                return false;
            }
        }
        // 严格单连接绑定，禁止跨连接继承
        if ctx.target() != Some(self.connection) {
            return false;
        }
        // 严禁放宽任何 L4，且不得超过授权与策略双重上限
        let cap = self
            .max_risk
            .min(policy.effective_max_risk())
            .min(RiskLevel::L3);
        if risk >= RiskLevel::L4 || risk > cap {
            return false;
        }
        // 作用域核对
        match self.scope {
            UnattendedScope::Session(s) => ctx.principal().session() == Some(s),
            UnattendedScope::Task(t) => ctx.parent() == Some(t),
            UnattendedScope::Connection => true,
        }
    }
}

/// 供桌面端状态栏展示的无人值守授权摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnattendedGrantSummary {
    /// 授权 id。
    pub id: Uuid,
    /// 目标连接引用。
    pub connection: ConnectionRef,
    /// 可选连接名。
    pub connection_name: Option<String>,
    /// 绑定环境。
    pub environment: Environment,
    /// 作用范围。
    pub scope: UnattendedScope,
    /// 风险上限。
    pub max_risk: RiskLevel,
    /// 当前是否仍在有效激活状态。
    pub active: bool,
}

/// 线程安全的非生产无人值守授权注册表，支持一键撤销与全局急停。
#[derive(Debug, Default)]
pub struct UnattendedRegistry {
    grants: Mutex<HashMap<Uuid, UnattendedGrant>>,
}

impl UnattendedRegistry {
    /// 创建空注册表（默认所有连接均关闭无人值守）。
    pub fn new() -> Self {
        Self::default()
    }

    /// 显式开启一条无人值守授权，按策略配置执行准入校验并返回一键中止句柄。
    pub fn enable(
        &self,
        grant: UnattendedGrant,
        policy: &UnattendedPolicy,
    ) -> Result<UnattendedAbortHandle, PolicyError> {
        policy.validate()?;
        if grant.environment.is_prod_like() {
            return Err(PolicyError::UnattendedForbidden {
                reason: format!("严禁对 {:?} 环境开启无人值守模式", grant.environment),
            });
        }
        if grant.max_risk >= RiskLevel::L4 {
            return Err(PolicyError::UnattendedForbidden {
                reason: "无人值守模式严禁放宽任何 L4 操作".into(),
            });
        }
        if grant.max_risk > policy.effective_max_risk() {
            return Err(PolicyError::UnattendedForbidden {
                reason: format!(
                    "请求的无人值守风险上限 {} 超出策略允许的上限 {}",
                    grant.max_risk,
                    policy.effective_max_risk()
                ),
            });
        }
        if grant.environment == Environment::Staging
            && !policy.is_staging_allowed(grant.connection_name(), Some(grant.connection))
        {
            return Err(PolicyError::UnattendedForbidden {
                reason:
                    "Staging 环境默认禁止无人值守模式，需在 policy.toml [unattended] 中显式允许"
                        .into(),
            });
        }
        if !grant.is_active() {
            return Err(PolicyError::UnattendedForbidden {
                reason: "授权已处于中止或过期状态，无法开启".into(),
            });
        }

        let handle = grant.abort_handle();
        let mut guard = self.lock_grants();
        guard.retain(|_, g| g.is_active());
        guard.insert(grant.id, grant);
        Ok(handle)
    }

    /// 撤销并立即中止指定授权 id。
    pub fn revoke(&self, grant_id: Uuid) -> bool {
        let mut guard = self.lock_grants();
        if let Some(grant) = guard.remove(&grant_id) {
            grant.abort();
            true
        } else {
            false
        }
    }

    /// 撤销并立即中止某个连接的全部无人值守授权（如连接环境标签被修改时调用）。
    pub fn revoke_connection(&self, connection: ConnectionRef) -> usize {
        let mut guard = self.lock_grants();
        let mut count = 0;
        guard.retain(|_, grant| {
            if grant.connection == connection {
                grant.abort();
                count += 1;
                false
            } else {
                true
            }
        });
        count
    }

    /// 撤销并立即中止指定会话的全部无人值守授权。
    pub fn revoke_session(&self, session_id: Uuid) -> usize {
        let mut guard = self.lock_grants();
        let mut count = 0;
        guard.retain(|_, grant| {
            if grant.scope == UnattendedScope::Session(session_id) {
                grant.abort();
                count += 1;
                false
            } else {
                true
            }
        });
        count
    }

    /// 全局一键急停：立即原子中止并清空全部无人值守授权，返回被中止的数量。
    pub fn abort_all(&self) -> usize {
        let mut guard = self.lock_grants();
        let mut count = 0;
        for (_, grant) in guard.drain() {
            if grant.is_active() {
                count += 1;
            }
            grant.abort();
        }
        count
    }

    /// 列出当前处于有效激活状态的无人值守授权摘要。
    pub fn active_grants(&self) -> Vec<UnattendedGrantSummary> {
        let mut guard = self.lock_grants();
        guard.retain(|_, g| g.is_active());
        guard.values().map(UnattendedGrant::summary).collect()
    }

    /// 查找命中本次调用的有效无人值守授权 id。
    pub fn find_matching(
        &self,
        ctx: &InvokeCtx,
        connection_name: Option<&str>,
        risk: RiskLevel,
        policy: &UnattendedPolicy,
    ) -> Option<Uuid> {
        let mut guard = self.lock_grants();
        guard.retain(|_, g| g.is_active());
        guard
            .values()
            .find(|grant| grant.matches(ctx, connection_name, risk, policy))
            .map(UnattendedGrant::id)
    }

    fn lock_grants(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, UnattendedGrant>> {
        self.grants
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}
