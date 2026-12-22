//! MCP 客户端精细授权存储 [`McpGrantStore`]（契约 §12、§14、§17 用例 #9）。
//!
//! 安全模型：
//! - 写 / 执行 / 管理能力（非 [`Effect::Read`]）默认**未授权**，且严禁跨连接通配授权——
//!   必须由用户在桌面端按「客户端 × 单一连接 × 具体能力」显式授予；
//! - 只读能力（[`Effect::Read`]）支持按单连接授权或按客户端只读会话授权（仍受策略引擎与脱敏约束）；
//! - 严禁向 MCP 客户端暴露或授权 `meta.audit_search`、`ssh.tunnel_*` 与 `session.*`（契约 §12、§14）；
//! - 授权一旦撤销，下一次校验即刻失效（零缓存宽限期）。

use std::collections::{BTreeSet, HashMap};
use std::sync::RwLock;

use opskeel_core::{CapabilityId, CapabilitySpec, ConnectionRef, Effect, Uuid};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::watch;

use crate::error::McpGrantError;
use crate::meta::{CAP_META_AUDIT_SEARCH, CAP_META_IMPORT_LEGACY, CAP_META_SET_ENVIRONMENT};

/// 判断某项能力是否明令禁止向外部 MCP 客户端暴露或授权（契约 §12、§14、T023、T032）。
pub fn is_mcp_forbidden_capability(id: &CapabilityId) -> bool {
    let s = id.as_str();
    s == CAP_META_AUDIT_SEARCH
        || s == CAP_META_SET_ENVIRONMENT
        || s == CAP_META_IMPORT_LEGACY
        || s.starts_with("ssh.tunnel_")
        || s.starts_with("session.")
}

/// 一条 MCP 授权允许的能力范围。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", content = "capabilities", rename_all = "snake_case")]
pub enum McpCapabilityScope {
    /// 仅允许 `Effect::Read` 只读能力（自动排除 `meta.audit_search` 等禁止项，绝不包含任何写/执行/管理能力）。
    ReadOnlyAll,
    /// 仅允许显式列举的具体能力集合。
    Specific(BTreeSet<CapabilityId>),
}

impl McpCapabilityScope {
    fn allows(&self, spec: &CapabilitySpec) -> bool {
        if is_mcp_forbidden_capability(&spec.id) {
            return false;
        }
        match self {
            McpCapabilityScope::ReadOnlyAll => spec.effect == Effect::Read,
            McpCapabilityScope::Specific(ids) => ids.contains(&spec.id),
        }
    }

    /// 是否显式授予了指定的非只读或具体能力。
    fn explicitly_contains(&self, cap_id: &CapabilityId) -> bool {
        match self {
            McpCapabilityScope::ReadOnlyAll => false,
            McpCapabilityScope::Specific(ids) => ids.contains(cap_id),
        }
    }
}

/// 单条 MCP 授权记录（内存中保存，撤销时原地打时间戳立即失效）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpGrant {
    /// 授权唯一 ID（UUID v7，对应 `Principal::McpClient { grant, .. }` 与审计 `grant_id`）。
    pub id: Uuid,
    /// 被授权的外部 MCP 客户端名称（如 `cursor`、`claude-code`）。
    pub client: String,
    /// 绑定的目标连接；`None` 仅允许用于只读能力，任何非只读授权必须绑定单一 `Some(ConnectionRef)`。
    pub connection: Option<ConnectionRef>,
    /// 允许的能力范围。
    pub capabilities: McpCapabilityScope,
    /// 是否包含非只读（Write / Exec / Admin）授权。
    pub includes_non_read: bool,
    /// 创建时间（UTC）。
    pub created_at: OffsetDateTime,
    /// 可选过期时间（UTC）。
    pub expires_at: Option<OffsetDateTime>,
    /// 撤销时间（UTC）；非 `None` 即已撤销。
    pub revoked_at: Option<OffsetDateTime>,
    /// 可选备注（不含凭据）。
    pub note: Option<String>,
}

impl McpGrant {
    /// 当前是否处于已撤销状态。
    pub fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }

    /// 当前是否已超过过期时间。
    pub fn is_expired_at(&self, now: OffsetDateTime) -> bool {
        self.expires_at.is_some_and(|exp| now >= exp)
    }

    /// 当前是否有效（未撤销且未过期）。
    pub fn is_active(&self) -> bool {
        self.is_active_at(OffsetDateTime::now_utc())
    }

    /// 在指定时刻是否有效。
    pub fn is_active_at(&self, now: OffsetDateTime) -> bool {
        !self.is_revoked() && !self.is_expired_at(now)
    }

    /// 转为适合序列化与桌面端 UI 展示的摘要结构。
    pub fn to_summary(&self) -> McpGrantSummary {
        let now = OffsetDateTime::now_utc();
        McpGrantSummary {
            id: self.id,
            client: self.client.clone(),
            connection: self.connection,
            capabilities: self.capabilities.clone(),
            includes_non_read: self.includes_non_read,
            active: self.is_active_at(now),
            revoked: self.is_revoked(),
            expired: self.is_expired_at(now),
            created_at: format_rfc3339(self.created_at),
            expires_at: self.expires_at.map(format_rfc3339),
            revoked_at: self.revoked_at.map(format_rfc3339),
            note: self.note.clone(),
        }
    }
}

/// 面向桌面端「MCP 访问」管理页的可序列化授权摘要（不含任何凭据）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpGrantSummary {
    /// 授权 ID（UUID v7）。
    pub id: Uuid,
    /// 客户端名。
    pub client: String,
    /// 绑定的目标连接引用（只读全局会话授权为 `None`）。
    pub connection: Option<ConnectionRef>,
    /// 允许的能力范围。
    pub capabilities: McpCapabilityScope,
    /// 是否包含非只读能力。
    pub includes_non_read: bool,
    /// 当前是否有效。
    pub active: bool,
    /// 是否已撤销。
    pub revoked: bool,
    /// 是否已过期。
    pub expired: bool,
    /// 创建时间（RFC 3339 UTC）。
    pub created_at: String,
    /// 可选过期时间（RFC 3339 UTC）。
    pub expires_at: Option<String>,
    /// 可选撤销时间（RFC 3339 UTC）。
    pub revoked_at: Option<String>,
    /// 可选备注。
    pub note: Option<String>,
}

/// 校验 MCP 调用授权失败的具体原因。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpGrantDenial {
    /// 能力禁止对外部 MCP 客户端暴露或调用。
    ForbiddenCapability,
    /// 未找到对应的授权 ID。
    GrantNotFound,
    /// 授权已被撤销。
    GrantRevoked,
    /// 授权已过期。
    GrantExpired,
    /// 授权归属客户端与调用主体不匹配。
    ClientMismatch {
        /// 授权实际绑定的客户端名。
        expected: String,
    },
    /// 授权不包含被调用的能力。
    CapabilityNotGranted,
    /// 当前授权仅为只读授权，不允许执行写/执行/管理或动态升档至 ≥ L2 的高危操作。
    WriteNotGranted,
    /// 授权与调用目标连接不匹配（或写能力缺少目标连接绑定）。
    ConnectionNotGranted,
}

impl McpGrantDenial {
    /// 人类可读且不含凭据的拒绝说明。
    pub fn reason(&self) -> String {
        match self {
            McpGrantDenial::ForbiddenCapability => "该能力禁止对外部 MCP 客户端开放".into(),
            McpGrantDenial::GrantNotFound => "未找到有效的 MCP 授权记录".into(),
            McpGrantDenial::GrantRevoked => "该 MCP 授权已被撤销，立即失效".into(),
            McpGrantDenial::GrantExpired => "该 MCP 授权已过期".into(),
            McpGrantDenial::ClientMismatch { .. } => {
                "MCP 授权归属客户端与当前调用主体不匹配".into()
            }
            McpGrantDenial::CapabilityNotGranted => {
                "当前 MCP 授权未包含该能力（写能力须按客户端 × 连接显式授权）".into()
            }
            McpGrantDenial::WriteNotGranted => {
                "当前 MCP 授权仅为只读授权，拒绝写/高危（≥ L2）操作；请按客户端 × 单一连接显式授予写权限"
                    .into()
            }
            McpGrantDenial::ConnectionNotGranted => "当前 MCP 授权未覆盖目标连接".into(),
        }
    }
}

/// 线程安全的 MCP 授权管理器（支持按「客户端 × 连接 × 能力」创建、查询、校验与即时撤销）。
#[derive(Debug)]
pub struct McpGrantStore {
    grants: RwLock<HashMap<Uuid, McpGrant>>,
    revocation_tx: watch::Sender<u64>,
}

impl Default for McpGrantStore {
    fn default() -> Self {
        let (revocation_tx, _) = watch::channel(0u64);
        Self {
            grants: RwLock::new(HashMap::new()),
            revocation_tx,
        }
    }
}

impl McpGrantStore {
    /// 创建空的 MCP 授权存储（默认零写授权）。
    pub fn new() -> Self {
        Self::default()
    }

    /// 订阅 MCP 授权撤销版本号通知（用于长连接/日志流在授权撤销瞬间零延迟感知并立即中止）。
    pub fn subscribe_revocations(&self) -> watch::Receiver<u64> {
        self.revocation_tx.subscribe()
    }

    fn notify_revocation(&self) {
        self.revocation_tx.send_modify(|v| *v = v.wrapping_add(1));
    }

    /// 创建只读 MCP 授权（覆盖全部允许暴露的 `Effect::Read` 能力，可选限定单一连接）。
    ///
    /// 适用场景：MCP 客户端接入时由桌面端或 MCP Server 颁发默认只读会话 `grant_id`；
    /// 该授权**绝不放行**任何 `Write` / `Exec` / `Admin` 能力。
    pub fn grant_read_only(
        &self,
        client: impl Into<String>,
        connection: Option<ConnectionRef>,
        expires_at: Option<OffsetDateTime>,
        note: Option<String>,
    ) -> Result<McpGrantSummary, McpGrantError> {
        let client = normalize_client(client)?;
        let grant = McpGrant {
            id: Uuid::now_v7(),
            client,
            connection,
            capabilities: McpCapabilityScope::ReadOnlyAll,
            includes_non_read: false,
            created_at: OffsetDateTime::now_utc(),
            expires_at,
            revoked_at: None,
            note,
        };
        self.insert_grant(grant)
    }

    /// 按「客户端 × 单一连接 × 单项能力」显式授予写/高危执行权限（包括静态 `Effect::Read` 但会动态升档至 ≥ L2 的读写能力，如 `db.query`、`redis.command`）。
    ///
    /// 安全约束：
    /// - 强制绑定单一具体 `connection: ConnectionRef`，严禁跨连接通配；
    /// - 严禁授权 `meta.audit_search`、`ssh.tunnel_*`、`session.*`；
    /// - 授予后仍完全受策略矩阵、预览与桌面端审批约束。
    pub fn grant_write_capability(
        &self,
        client: impl Into<String>,
        connection: ConnectionRef,
        capability: CapabilityId,
        expires_at: Option<OffsetDateTime>,
        note: Option<String>,
    ) -> Result<McpGrantSummary, McpGrantError> {
        self.grant_capability(
            client,
            Some(connection),
            capability,
            Effect::Write,
            expires_at,
            note,
        )
    }

    /// 按「客户端 × 连接 × 单项能力」创建精细授权。
    ///
    /// 安全约束：
    /// - 严禁授权 `meta.audit_search`、`ssh.tunnel_*`、`session.*`；
    /// - 若 `effect != Effect::Read`（写 / 执行 / 管理能力），`connection` **必须为 `Some(conn)`**，
    ///   否则拒绝创建（杜绝跨连接通配写授权）。
    pub fn grant_capability(
        &self,
        client: impl Into<String>,
        connection: Option<ConnectionRef>,
        capability: CapabilityId,
        effect: Effect,
        expires_at: Option<OffsetDateTime>,
        note: Option<String>,
    ) -> Result<McpGrantSummary, McpGrantError> {
        self.grant_capabilities(client, connection, [(capability, effect)], expires_at, note)
    }

    /// 按「客户端 × 连接 × 多项具体能力」创建精细授权。
    pub fn grant_capabilities<I>(
        &self,
        client: impl Into<String>,
        connection: Option<ConnectionRef>,
        capabilities: I,
        expires_at: Option<OffsetDateTime>,
        note: Option<String>,
    ) -> Result<McpGrantSummary, McpGrantError>
    where
        I: IntoIterator<Item = (CapabilityId, Effect)>,
    {
        let client = normalize_client(client)?;
        let mut cap_set = BTreeSet::new();
        let mut includes_non_read = false;

        for (cap_id, effect) in capabilities {
            if is_mcp_forbidden_capability(&cap_id) {
                return Err(McpGrantError::InvalidGrant(format!(
                    "能力 `{cap_id}` 禁止向外部 MCP 客户端授权"
                )));
            }
            if effect != Effect::Read {
                includes_non_read = true;
            }
            cap_set.insert(cap_id);
        }

        if cap_set.is_empty() {
            return Err(McpGrantError::InvalidGrant("授权能力列表不能为空".into()));
        }
        if includes_non_read && connection.is_none() {
            return Err(McpGrantError::InvalidGrant(
                "非只读（写/执行/管理）MCP 授权必须绑定单一目标连接，严禁跨连接通配".into(),
            ));
        }

        let grant = McpGrant {
            id: Uuid::now_v7(),
            client,
            connection,
            capabilities: McpCapabilityScope::Specific(cap_set),
            includes_non_read,
            created_at: OffsetDateTime::now_utc(),
            expires_at,
            revoked_at: None,
            note,
        };
        self.insert_grant(grant)
    }

    fn insert_grant(&self, grant: McpGrant) -> Result<McpGrantSummary, McpGrantError> {
        let summary = grant.to_summary();
        let mut guard = self.write_lock();
        guard.insert(grant.id, grant);
        Ok(summary)
    }

    /// 即时撤销指定授权 ID；若原本有效并被撤销返回 `true`，已撤销或不存在返回 `false`。
    pub fn revoke(&self, grant_id: Uuid) -> bool {
        let revoked = {
            let mut guard = self.write_lock();
            if let Some(grant) = guard.get_mut(&grant_id)
                && grant.revoked_at.is_none()
            {
                grant.revoked_at = Some(OffsetDateTime::now_utc());
                true
            } else {
                false
            }
        };
        if revoked {
            self.notify_revocation();
        }
        revoked
    }

    /// 即时撤销指定 MCP 客户端的全部有效授权，返回被撤销的数量。
    pub fn revoke_client(&self, client: &str) -> usize {
        let now = OffsetDateTime::now_utc();
        let count = {
            let mut guard = self.write_lock();
            let mut count = 0;
            for grant in guard.values_mut() {
                if grant.client == client && grant.revoked_at.is_none() {
                    grant.revoked_at = Some(now);
                    count += 1;
                }
            }
            count
        };
        if count > 0 {
            self.notify_revocation();
        }
        count
    }

    /// 即时撤销绑定到指定目标连接的全部有效 MCP 授权（如删除连接时调用），返回被撤销的数量。
    pub fn revoke_connection(&self, connection: ConnectionRef) -> usize {
        let now = OffsetDateTime::now_utc();
        let count = {
            let mut guard = self.write_lock();
            let mut count = 0;
            for grant in guard.values_mut() {
                if grant.connection == Some(connection) && grant.revoked_at.is_none() {
                    grant.revoked_at = Some(now);
                    count += 1;
                }
            }
            count
        };
        if count > 0 {
            self.notify_revocation();
        }
        count
    }

    /// 查询单条授权摘要。
    pub fn get(&self, grant_id: Uuid) -> Option<McpGrantSummary> {
        let guard = self.read_lock();
        guard.get(&grant_id).map(McpGrant::to_summary)
    }

    /// 列出全部授权摘要（按创建时间升序，可选按客户端过滤）。
    pub fn list(&self, client: Option<&str>) -> Vec<McpGrantSummary> {
        let guard = self.read_lock();
        let mut items: Vec<_> = guard
            .values()
            .filter(|g| client.is_none_or(|c| g.client == c))
            .collect();
        items.sort_by_key(|g| (g.created_at, g.id));
        items.into_iter().map(McpGrant::to_summary).collect()
    }

    /// 列出当前仍处于有效状态的授权摘要（可选按客户端过滤）。
    pub fn list_active(&self, client: Option<&str>) -> Vec<McpGrantSummary> {
        let now = OffsetDateTime::now_utc();
        let guard = self.read_lock();
        let mut items: Vec<_> = guard
            .values()
            .filter(|g| g.is_active_at(now) && client.is_none_or(|c| g.client == c))
            .collect();
        items.sort_by_key(|g| (g.created_at, g.id));
        items.into_iter().map(McpGrant::to_summary).collect()
    }

    /// 严格校验一次 MCP 能力调用所持 `grant_id` 是否有效且覆盖当前 `(client, capability, target)`
    /// （按静态 `spec.effect` 判定是否需要非只读授权）。
    pub fn verify_invocation(
        &self,
        client: &str,
        grant_id: Uuid,
        spec: &CapabilitySpec,
        target: Option<ConnectionRef>,
    ) -> Result<McpGrantSummary, McpGrantDenial> {
        self.verify_invocation_effective(
            client,
            grant_id,
            spec,
            target,
            spec.effect != Effect::Read,
        )
    }

    /// 严格校验一次 MCP 能力调用所持 `grant_id` 是否有效，支持叠加运行期动态风险升档结果
    /// （`effective_non_read = spec.effect != Effect::Read || assessment.level() >= RiskLevel::L2`）。
    ///
    /// 当 `effective_non_read == true` 时：
    /// - 严禁 `McpCapabilityScope::ReadOnlyAll` 放行；
    /// - 要求 `grant.includes_non_read == true` 且 `Specific` 显式包含该 `spec.id`；
    /// - 要求 `grant.connection == Some(target)` 精确绑定单一目标连接。
    pub fn verify_invocation_effective(
        &self,
        client: &str,
        grant_id: Uuid,
        spec: &CapabilitySpec,
        target: Option<ConnectionRef>,
        effective_non_read: bool,
    ) -> Result<McpGrantSummary, McpGrantDenial> {
        if is_mcp_forbidden_capability(&spec.id) {
            return Err(McpGrantDenial::ForbiddenCapability);
        }

        let guard = self.read_lock();
        let Some(grant) = guard.get(&grant_id) else {
            return Err(McpGrantDenial::GrantNotFound);
        };
        if grant.is_revoked() {
            return Err(McpGrantDenial::GrantRevoked);
        }
        let now = OffsetDateTime::now_utc();
        if grant.is_expired_at(now) {
            return Err(McpGrantDenial::GrantExpired);
        }
        if grant.client != client {
            return Err(McpGrantDenial::ClientMismatch {
                expected: grant.client.clone(),
            });
        }

        let require_non_read = effective_non_read || spec.effect != Effect::Read;
        if require_non_read {
            if !grant.includes_non_read {
                return Err(McpGrantDenial::WriteNotGranted);
            }
            if !grant.capabilities.explicitly_contains(&spec.id) {
                return Err(McpGrantDenial::CapabilityNotGranted);
            }
            match (grant.connection, target) {
                (Some(granted), Some(requested)) if granted == requested => {}
                _ => return Err(McpGrantDenial::ConnectionNotGranted),
            }
        } else {
            if !grant.capabilities.allows(spec) {
                return Err(McpGrantDenial::CapabilityNotGranted);
            }
            if let Some(granted) = grant.connection
                && target != Some(granted)
            {
                return Err(McpGrantDenial::ConnectionNotGranted);
            }
        }

        Ok(grant.to_summary())
    }

    /// 判断某 MCP 客户端对指定非只读（或具体）能力在给定目标连接上是否拥有有效显式授权（供 MCP `tools/list` 过滤）。
    ///
    /// - `target == Some(conn)`：仅当存在针对 `(client, conn, cap_id)` 的有效显式授权时返回 `true`；
    /// - `target == None`：仅当该客户端至少对一个具体连接拥有 `cap_id` 的有效显式授权时返回 `true`。
    pub fn has_active_explicit_grant(
        &self,
        client: &str,
        capability: &CapabilityId,
        target: Option<ConnectionRef>,
    ) -> bool {
        if is_mcp_forbidden_capability(capability) {
            return false;
        }
        let now = OffsetDateTime::now_utc();
        let guard = self.read_lock();
        guard.values().any(|g| {
            g.client == client
                && g.is_active_at(now)
                && g.capabilities.explicitly_contains(capability)
                && match target {
                    Some(conn) => g.connection == Some(conn),
                    None => g.connection.is_some(),
                }
        })
    }

    /// 为 MCP Server 解析匹配当前 `(client, spec, target)` 的一条有效 `grant_id`（优先返回更精细的连接级显式授权）。
    pub fn find_matching_grant(
        &self,
        client: &str,
        spec: &CapabilitySpec,
        target: Option<ConnectionRef>,
    ) -> Option<Uuid> {
        if is_mcp_forbidden_capability(&spec.id) {
            return None;
        }
        let now = OffsetDateTime::now_utc();
        let guard = self.read_lock();

        let mut best: Option<(u8, Uuid)> = None;
        for grant in guard.values() {
            if grant.client != client || !grant.is_active_at(now) {
                continue;
            }
            if !grant.capabilities.allows(spec) {
                continue;
            }
            let conn_ok = if spec.effect != Effect::Read {
                grant.connection.is_some() && grant.connection == target
            } else {
                grant.connection.is_none() || grant.connection == target
            };
            if !conn_ok {
                continue;
            }
            // 优先匹配精细度更高的授权：Specific+Connection(3) > Specific+Any(2) > ReadOnly+Connection(1) > ReadOnly+Any(0)
            let specificity = match (&grant.capabilities, grant.connection.is_some()) {
                (McpCapabilityScope::Specific(_), true) => 3,
                (McpCapabilityScope::Specific(_), false) => 2,
                (McpCapabilityScope::ReadOnlyAll, true) => 1,
                (McpCapabilityScope::ReadOnlyAll, false) => 0,
            };
            if best.is_none_or(|(best_spec, _)| specificity > best_spec) {
                best = Some((specificity, grant.id));
            }
        }
        best.map(|(_, id)| id)
    }

    fn read_lock(&self) -> std::sync::RwLockReadGuard<'_, HashMap<Uuid, McpGrant>> {
        self.grants
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write_lock(&self) -> std::sync::RwLockWriteGuard<'_, HashMap<Uuid, McpGrant>> {
        self.grants
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn normalize_client(raw: impl Into<String>) -> Result<String, McpGrantError> {
    let s = raw.into();
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(McpGrantError::EmptyClient);
    }
    Ok(trimmed.to_owned())
}

fn format_rfc3339(ts: OffsetDateTime) -> String {
    ts.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| ts.unix_timestamp().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use opskeel_core::{Domain, ResultKind};
    use std::time::Duration;

    fn dummy_spec(id: &str, effect: Effect) -> CapabilitySpec {
        CapabilitySpec {
            id: CapabilityId::new(id).unwrap(),
            title: id.into(),
            description: "test".into(),
            domain: Domain::Sftp,
            effect,
            params_schema: CapabilitySpec::schema_of::<serde_json::Value>(),
            result_kind: ResultKind::Json,
            default_timeout: Duration::from_secs(5),
            supports_preview: false,
        }
    }

    #[test]
    fn write_grant_requires_specific_connection_and_revokes_immediately() {
        let store = McpGrantStore::new();
        let conn_a = ConnectionRef::generate();
        let conn_b = ConnectionRef::generate();
        let write_spec = dummy_spec("sftp.write", Effect::Write);
        let read_spec = dummy_spec("db.query", Effect::Read);

        // 非只读能力禁止不绑定连接
        assert!(matches!(
            store.grant_capability(
                "cursor",
                None,
                write_spec.id.clone(),
                Effect::Write,
                None,
                None
            ),
            Err(McpGrantError::InvalidGrant(_))
        ));

        // 禁止授权 meta.audit_search 与 ssh.tunnel_open
        for forbidden in ["meta.audit_search", "ssh.tunnel_open", "session.open"] {
            assert!(matches!(
                store.grant_capability(
                    "cursor",
                    Some(conn_a),
                    CapabilityId::new(forbidden).unwrap(),
                    Effect::Read,
                    None,
                    None,
                ),
                Err(McpGrantError::InvalidGrant(_))
            ));
        }

        // 默认只读授权不可用于写能力
        let ro = store.grant_read_only("cursor", None, None, None).unwrap();
        assert!(
            store
                .verify_invocation("cursor", ro.id, &read_spec, Some(conn_a))
                .is_ok()
        );
        assert_eq!(
            store.verify_invocation("cursor", ro.id, &write_spec, Some(conn_a)),
            Err(McpGrantDenial::WriteNotGranted)
        );
        // 静态 Effect::Read 能力若运行期动态升级为写（effective_non_read = true），只读授权与普通单连接只读授权均须拒绝
        assert_eq!(
            store.verify_invocation_effective("cursor", ro.id, &read_spec, Some(conn_a), true),
            Err(McpGrantDenial::WriteNotGranted)
        );
        let ro_specific = store
            .grant_capability(
                "cursor",
                Some(conn_a),
                read_spec.id.clone(),
                Effect::Read,
                None,
                None,
            )
            .unwrap();
        assert!(
            store
                .verify_invocation_effective(
                    "cursor",
                    ro_specific.id,
                    &read_spec,
                    Some(conn_a),
                    false,
                )
                .is_ok()
        );
        assert_eq!(
            store.verify_invocation_effective(
                "cursor",
                ro_specific.id,
                &read_spec,
                Some(conn_a),
                true,
            ),
            Err(McpGrantDenial::WriteNotGranted)
        );
        // 显式按单连接授予写权限后，仅在该连接上放行动态写，换连接仍拒绝
        let rw_grant = store
            .grant_write_capability("cursor", conn_a, read_spec.id.clone(), None, None)
            .unwrap();
        assert!(
            store
                .verify_invocation_effective("cursor", rw_grant.id, &read_spec, Some(conn_a), true)
                .is_ok()
        );
        assert_eq!(
            store.verify_invocation_effective(
                "cursor",
                rw_grant.id,
                &read_spec,
                Some(conn_b),
                true,
            ),
            Err(McpGrantDenial::ConnectionNotGranted)
        );

        // 精细授予 conn_a 上的 sftp.write
        let wg = store
            .grant_capability(
                "cursor",
                Some(conn_a),
                write_spec.id.clone(),
                Effect::Write,
                None,
                Some("临时上传配置".into()),
            )
            .unwrap();
        assert!(
            store
                .verify_invocation("cursor", wg.id, &write_spec, Some(conn_a))
                .is_ok()
        );
        // 换连接拒绝
        assert_eq!(
            store.verify_invocation("cursor", wg.id, &write_spec, Some(conn_b)),
            Err(McpGrantDenial::ConnectionNotGranted)
        );
        // 换客户端拒绝
        assert!(matches!(
            store.verify_invocation("other-client", wg.id, &write_spec, Some(conn_a)),
            Err(McpGrantDenial::ClientMismatch { .. })
        ));

        // 即时撤销
        assert!(store.revoke(wg.id));
        assert!(!store.revoke(wg.id));
        assert_eq!(
            store.verify_invocation("cursor", wg.id, &write_spec, Some(conn_a)),
            Err(McpGrantDenial::GrantRevoked)
        );
    }
}
