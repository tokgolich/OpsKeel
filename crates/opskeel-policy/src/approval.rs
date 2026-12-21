//! 内存审批队列与执行前参数复核（契约 §8、用例 #6/#7）。
//!
//! 核心保障：
//! - **桌面端在线检测**：通过 RAII [`DesktopApproverHandle`] 维护在线状态；桌面端未运行时，
//!   需审批请求直接落为 [`ApprovalOutcome::DesktopOffline`]（转为 `Deny`，提示“需要在 OpsKeel 桌面端批准”）；
//! - **默认 5 分钟超时**：超过 `expires_at` 落为 [`ApprovalOutcome::Expired`]（按拒绝处理，审计记 `expired`）；
//! - **参数哈希原子校验**：批准时与执行前两次核对 `params_hash`，参数被篡改一律拒绝（契约用例 #7）；
//! - **二次输入连接名复核**：生产/未标注 L3（及允许确认的 L4）强制核对人工手输的目标连接名；
//! - **一次性原子消费**：同一请求仅允许被处理一次，防止重复批准/拒绝或复用过期回执。

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use opskeel_core::{
    CapabilityId, Decision, Environment, InvokeCtx, Preview, Principal, RiskAssessment, Uuid,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};

use crate::error::ApprovalError;
use crate::matrix::{ApprovalKind, requires_connection_name_confirmation};

/// 默认审批超时时间：5 分钟（契约 §8）。
pub const DEFAULT_APPROVAL_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// 桌面端未运行时的标准拒绝文案（契约 §8）。
pub const DESKTOP_OFFLINE_REASON: &str = "需要在 OpsKeel 桌面端批准";

/// 已终结调用 id 的历史缓存上限，避免长运行桌面端内存无限增长。
const MAX_FINALIZED_HISTORY: usize = 4096;

/// 一条待桌面端人工确认或审批的请求（契约 §8）。
#[derive(Debug, Clone, PartialEq)]
pub struct ApprovalRequest {
    /// 调用 id（UUID v7）。
    pub invocation_id: Uuid,
    /// 调用主体。
    pub principal: Principal,
    /// 能力 id。
    pub capability: CapabilityId,
    /// 目标连接名（用于卡片展示与二次输入复核，不含凭据）。
    pub connection_name: String,
    /// 目标环境标签（原样；判定是否需手输连接名时按 `effective()` 归并 `Unknown → Prod`）。
    pub environment: Environment,
    /// 将要执行的原文（SQL / 命令），不得是模型的摘要。
    pub exact_payload: String,
    /// 批准绑定的参数 SHA-256 哈希，批准与执行前复核均须一致。
    pub params_hash: [u8; 32],
    /// 风险评估结论。
    pub assessment: RiskAssessment,
    /// 可选执行前预览。
    pub preview: Option<Preview>,
    /// 超时截止时间（默认 5 分钟，超时 = 拒绝）。
    pub expires_at: Instant,
}

impl ApprovalRequest {
    /// 从 [`InvokeCtx`] 构造带默认 5 分钟超时、无预览的审批请求（可链式附加 `.with_preview(...)` / `.with_timeout(...)`）。
    pub fn from_ctx(
        ctx: &InvokeCtx,
        capability: CapabilityId,
        connection_name: impl Into<String>,
        exact_payload: impl Into<String>,
        params_hash: [u8; 32],
        assessment: RiskAssessment,
    ) -> Self {
        Self {
            invocation_id: ctx.invocation_id(),
            principal: ctx.principal().clone(),
            capability,
            connection_name: connection_name.into(),
            environment: ctx.environment(),
            exact_payload: exact_payload.into(),
            params_hash,
            assessment,
            preview: None,
            expires_at: Instant::now() + DEFAULT_APPROVAL_TIMEOUT,
        }
    }

    /// 附加执行前预览内容。
    #[must_use]
    pub fn with_preview(mut self, preview: Preview) -> Self {
        self.preview = Some(preview);
        self
    }

    /// 覆盖超时时长（自当前单调时刻起算）。
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.expires_at = Instant::now() + timeout;
        self
    }

    /// 是否要求人工在批准时手动输入目标连接名二次复核（生产/未标注 L3 及允许确认的 L4）。
    pub fn requires_connection_name(&self) -> bool {
        requires_connection_name_confirmation(self.environment, self.assessment.level())
    }

    /// UI 交互文案类型（人工自己发起为 `Confirm`，自动主体为 `Approve`）。
    pub fn approval_kind(&self) -> ApprovalKind {
        ApprovalKind::for_principal(&self.principal)
    }

    /// 是否已超过截止时间。
    pub fn is_expired(&self) -> bool {
        Instant::now() >= self.expires_at
    }

    /// 距超时的剩余时长（已超时返回零）。
    pub fn remaining(&self) -> Duration {
        self.expires_at.saturating_duration_since(Instant::now())
    }
}

/// 桌面端人工对一张审批卡片的操作（契约 §8：批准 / 拒绝 / 拒绝并告诉 Agent 原因）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ApprovalAction {
    /// 批准执行。
    Approve {
        /// 审批人标识（写入审计 `approver`，如 `human:desktop-1`）。
        approver: String,
        /// 批准卡片对应的参数哈希（必须与待审批请求的 `params_hash` 原子一致）。
        params_hash: [u8; 32],
        /// 当要求二次输入连接名复核时，人工手动输入的连接名。
        confirmed_connection_name: Option<String>,
    },
    /// 拒绝执行。
    Deny {
        /// 审批人标识。
        approver: String,
    },
    /// 拒绝并告诉 Agent 原因。
    DenyWithReason {
        /// 审批人标识。
        approver: String,
        /// 反馈给调用方 / Agent 的拒绝原因（不能为空，不得含凭据）。
        reason: String,
    },
}

/// 审批通过后颁发的**一次性执行回执**（不实现 `Clone`，防止复制复用）。
///
/// Dispatcher 在真正调用 `execute()` 前必须调用 [`ApprovalReceipt::verify_and_consume`]，
/// 原子核对参数哈希、目标连接名与过期时间，杜绝“审批后篡改参数再执行”（契约用例 #7）。
#[derive(Debug)]
pub struct ApprovalReceipt {
    invocation_id: Uuid,
    approver: String,
    params_hash: [u8; 32],
    connection_name: String,
    environment: Environment,
    expires_at: Instant,
    queue: Arc<QueueInner>,
}

impl ApprovalReceipt {
    /// 调用 id。
    pub fn invocation_id(&self) -> Uuid {
        self.invocation_id
    }

    /// 审批人标识。
    pub fn approver(&self) -> &str {
        &self.approver
    }

    /// 批准时绑定的参数哈希。
    pub fn params_hash(&self) -> &[u8; 32] {
        &self.params_hash
    }

    /// 批准时绑定的目标连接名。
    pub fn connection_name(&self) -> &str {
        &self.connection_name
    }

    /// 批准时绑定的环境标签。
    pub fn environment(&self) -> Environment {
        self.environment
    }

    /// 审批截止时间。
    pub fn expires_at(&self) -> Instant {
        self.expires_at
    }

    /// 执行前原子复核并消费本回执（消费后按值移走，且队列内标记已消费，永不可复用）。
    pub fn verify_and_consume(
        self,
        execution_params_hash: &[u8; 32],
        execution_connection_name: &str,
    ) -> Result<VerifiedApproval, ApprovalError> {
        // 先检查过期，防止批准后长期搁置再复用
        if Instant::now() >= self.expires_at {
            return Err(ApprovalError::Expired(self.invocation_id));
        }
        // 参数哈希恒定时间比较，拦截审批后篡改参数（契约用例 #7）
        if !constant_time_eq_32(&self.params_hash, execution_params_hash) {
            return Err(ApprovalError::ParamsHashMismatch {
                invocation_id: self.invocation_id,
            });
        }
        // 目标连接一致性校验
        if self.connection_name != execution_connection_name {
            return Err(ApprovalError::TargetMismatch {
                invocation_id: self.invocation_id,
                expected: self.connection_name,
                actual: execution_connection_name.to_owned(),
            });
        }
        // 队列内原子标记一次性消费
        self.queue.mark_consumed(self.invocation_id)?;
        Ok(VerifiedApproval {
            invocation_id: self.invocation_id,
            approver: self.approver,
            params_hash: self.params_hash,
            connection_name: self.connection_name,
        })
    }
}

/// 经执行前复核消费后的审批证明（供上层记入审计 `approver`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedApproval {
    /// 调用 id。
    pub invocation_id: Uuid,
    /// 审批人标识。
    pub approver: String,
    /// 已复核一致的参数哈希。
    pub params_hash: [u8; 32],
    /// 已复核一致的目标连接名。
    pub connection_name: String,
}

/// 等待审批的最终结果。
#[derive(Debug)]
pub enum ApprovalOutcome {
    /// 人工已批准，携带一次性执行回执（执行前必须调用 [`ApprovalReceipt::verify_and_consume`]）。
    Approved(ApprovalReceipt),
    /// 人工已拒绝（可能附带告诉 Agent 的原因）。
    Denied {
        /// 审批人标识。
        approver: String,
        /// 拒绝并告诉 Agent 的原因；普通拒绝时为 `None`。
        reason: Option<String>,
    },
    /// 审批超时过期（默认 5 分钟，按拒绝处理，审计记 `expired`）。
    Expired,
    /// 桌面端未运行（或审批过程中桌面端离线），直接拒绝。
    DesktopOffline,
}

impl ApprovalOutcome {
    /// 转换为核心 [`Decision`] 类型。
    pub fn to_decision(&self) -> Decision {
        match self {
            ApprovalOutcome::Approved(_) => Decision::Allow,
            ApprovalOutcome::Denied {
                reason: Some(reason),
                ..
            } => Decision::Deny {
                reason: format!("审批被拒绝：{reason}"),
            },
            ApprovalOutcome::Denied { reason: None, .. } => Decision::Deny {
                reason: "审批被人工拒绝".into(),
            },
            ApprovalOutcome::Expired => Decision::Deny {
                reason: "审批超时已过期，按拒绝处理".into(),
            },
            ApprovalOutcome::DesktopOffline => Decision::Deny {
                reason: DESKTOP_OFFLINE_REASON.into(),
            },
        }
    }

    /// 是否获批。
    pub fn is_approved(&self) -> bool {
        matches!(self, ApprovalOutcome::Approved(_))
    }

    /// 是否人工拒绝。
    pub fn is_denied(&self) -> bool {
        matches!(self, ApprovalOutcome::Denied { .. })
    }

    /// 是否超时过期。
    pub fn is_expired(&self) -> bool {
        matches!(self, ApprovalOutcome::Expired)
    }

    /// 是否因桌面端未运行直接拒绝。
    pub fn is_desktop_offline(&self) -> bool {
        matches!(self, ApprovalOutcome::DesktopOffline)
    }
}

/// 桌面端审批订阅句柄（RAII）：持有期间队列视为“桌面端在线”，全部句柄释放后立即置离线并唤醒拒绝等待中的请求。
#[derive(Debug)]
pub struct DesktopApproverHandle {
    id: u64,
    rx: mpsc::UnboundedReceiver<ApprovalRequest>,
    inner: Arc<QueueInner>,
    disconnected: bool,
}

impl DesktopApproverHandle {
    /// 异步等待下一张新入队的审批卡片。
    pub async fn next_request(&mut self) -> Option<ApprovalRequest> {
        self.rx.recv().await
    }

    /// 非阻塞尝试取出下一张审批卡片。
    pub fn try_next_request(&mut self) -> Option<ApprovalRequest> {
        self.rx.try_recv().ok()
    }

    /// 显式断开桌面审批端连接。
    pub fn disconnect(mut self) {
        self.disconnect_inner();
    }

    fn disconnect_inner(&mut self) {
        if !self.disconnected {
            self.disconnected = true;
            self.inner.unregister_desktop(self.id);
        }
    }
}

impl Drop for DesktopApproverHandle {
    fn drop(&mut self) {
        self.disconnect_inner();
    }
}

/// 已入队的等待句柄；若调用方在审批结束前主动取消/丢弃，自动从待审批队列移除防止孤儿卡片。
#[derive(Debug)]
pub struct PendingApproval {
    invocation_id: Uuid,
    state: PendingWaitState,
}

#[derive(Debug)]
enum PendingWaitState {
    Immediate(Option<ApprovalOutcome>),
    Waiting {
        timeout: Duration,
        rx: Option<oneshot::Receiver<ApprovalOutcome>>,
        inner: Arc<QueueInner>,
        completed: bool,
    },
}

impl PendingApproval {
    /// 关联的调用 id。
    pub fn invocation_id(&self) -> Uuid {
        self.invocation_id
    }

    /// 阻塞等待审批结果或超时到期。
    pub async fn wait(mut self) -> ApprovalOutcome {
        match &mut self.state {
            PendingWaitState::Immediate(outcome) => {
                outcome.take().unwrap_or(ApprovalOutcome::DesktopOffline)
            }
            PendingWaitState::Waiting {
                timeout,
                rx,
                inner,
                completed,
            } => {
                let mut receiver = match rx.take() {
                    Some(r) => r,
                    None => {
                        *completed = true;
                        return ApprovalOutcome::DesktopOffline;
                    }
                };
                let wait_dur = *timeout;
                match tokio::time::timeout(wait_dur, &mut receiver).await {
                    Ok(Ok(outcome)) => {
                        *completed = true;
                        outcome
                    }
                    Ok(Err(_closed)) => {
                        *completed = true;
                        ApprovalOutcome::DesktopOffline
                    }
                    Err(_elapsed) => {
                        *completed = true;
                        if inner.expire_if_pending(self.invocation_id) {
                            ApprovalOutcome::Expired
                        } else if let Ok(outcome) = receiver.try_recv() {
                            outcome
                        } else {
                            ApprovalOutcome::Expired
                        }
                    }
                }
            }
        }
    }
}

impl Drop for PendingApproval {
    fn drop(&mut self) {
        if let PendingWaitState::Waiting {
            inner, completed, ..
        } = &mut self.state
            && !*completed
        {
            inner.cancel_if_pending(self.invocation_id);
        }
    }
}

#[derive(Debug)]
struct PendingEntry {
    request: ApprovalRequest,
    tx: oneshot::Sender<ApprovalOutcome>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FinalizedKind {
    Approved { consumed: bool },
    Denied,
    Expired,
    OfflineOrCancelled,
}

#[derive(Debug, Default)]
struct QueueState {
    next_desktop_id: u64,
    desktops: HashMap<u64, mpsc::UnboundedSender<ApprovalRequest>>,
    pending: HashMap<Uuid, PendingEntry>,
    finalized: HashMap<Uuid, FinalizedKind>,
    finalized_order: VecDeque<Uuid>,
}

impl QueueState {
    fn record_finalized(&mut self, id: Uuid, kind: FinalizedKind) {
        if self.finalized.insert(id, kind).is_none() {
            self.finalized_order.push_back(id);
            let mut scanned = 0;
            while self.finalized_order.len() > MAX_FINALIZED_HISTORY
                && scanned < self.finalized_order.len()
            {
                if let Some(oldest) = self.finalized_order.pop_front() {
                    scanned += 1;
                    // 保留尚未消费的已批准回执记录，防止高并发突增时误淘汰有效回执
                    if matches!(
                        self.finalized.get(&oldest),
                        Some(FinalizedKind::Approved { consumed: false })
                    ) {
                        self.finalized_order.push_back(oldest);
                    } else {
                        self.finalized.remove(&oldest);
                    }
                }
            }
        }
    }

    fn prune_expired(&mut self, now: Instant) {
        let expired_ids: Vec<Uuid> = self
            .pending
            .iter()
            .filter(|(_, entry)| now >= entry.request.expires_at)
            .map(|(id, _)| *id)
            .collect();
        for id in expired_ids {
            if let Some(entry) = self.pending.remove(&id) {
                self.record_finalized(id, FinalizedKind::Expired);
                let _ = entry.tx.send(ApprovalOutcome::Expired);
            }
        }
    }
}

#[derive(Debug)]
struct QueueInner {
    default_timeout: Duration,
    state: Mutex<QueueState>,
}

impl QueueInner {
    fn lock_state(&self) -> std::sync::MutexGuard<'_, QueueState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn unregister_desktop(&self, desktop_id: u64) {
        let mut state = self.lock_state();
        state.desktops.remove(&desktop_id);
        // 清理已失效的发送端
        state.desktops.retain(|_, tx| !tx.is_closed());
        // 最后一个桌面端离线时，立即拒绝全部等待中的请求，防止调用方悬空等待
        if state.desktops.is_empty() {
            let drained: Vec<(Uuid, PendingEntry)> = state.pending.drain().collect();
            for (id, entry) in drained {
                state.record_finalized(id, FinalizedKind::OfflineOrCancelled);
                let _ = entry.tx.send(ApprovalOutcome::DesktopOffline);
            }
        }
    }

    fn expire_if_pending(&self, invocation_id: Uuid) -> bool {
        let mut state = self.lock_state();
        if let Some(entry) = state.pending.remove(&invocation_id) {
            state.record_finalized(invocation_id, FinalizedKind::Expired);
            let _ = entry.tx.send(ApprovalOutcome::Expired);
            true
        } else {
            false
        }
    }

    fn cancel_if_pending(&self, invocation_id: Uuid) {
        let mut state = self.lock_state();
        if state.pending.remove(&invocation_id).is_some() {
            state.record_finalized(invocation_id, FinalizedKind::OfflineOrCancelled);
        }
    }

    fn mark_consumed(&self, invocation_id: Uuid) -> Result<(), ApprovalError> {
        let mut state = self.lock_state();
        match state.finalized.get_mut(&invocation_id) {
            Some(FinalizedKind::Approved { consumed }) => {
                if *consumed {
                    Err(ApprovalError::AlreadyConsumed(invocation_id))
                } else {
                    *consumed = true;
                    Ok(())
                }
            }
            Some(FinalizedKind::Expired) => Err(ApprovalError::Expired(invocation_id)),
            Some(_) => Err(ApprovalError::AlreadyResolved(invocation_id)),
            None => Err(ApprovalError::NotFound(invocation_id)),
        }
    }
}

/// 内存审批队列（可廉价克隆并在 Dispatcher 与桌面端 UI 之间共享）。
#[derive(Debug, Clone)]
pub struct ApprovalQueue {
    inner: Arc<QueueInner>,
}

impl Default for ApprovalQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl ApprovalQueue {
    /// 创建默认 5 分钟超时的内存审批队列（初始状态为桌面端离线）。
    pub fn new() -> Self {
        Self::with_default_timeout(DEFAULT_APPROVAL_TIMEOUT)
    }

    /// 创建指定默认超时的内存审批队列。
    pub fn with_default_timeout(default_timeout: Duration) -> Self {
        Self {
            inner: Arc::new(QueueInner {
                default_timeout,
                state: Mutex::new(QueueState::default()),
            }),
        }
    }

    /// 返回队列的默认审批超时时长。
    pub fn default_timeout(&self) -> Duration {
        self.inner.default_timeout
    }

    /// 使用本队列的默认超时构造审批请求。
    pub fn create_request(
        &self,
        ctx: &InvokeCtx,
        capability: CapabilityId,
        connection_name: impl Into<String>,
        exact_payload: impl Into<String>,
        params_hash: [u8; 32],
        assessment: RiskAssessment,
    ) -> ApprovalRequest {
        ApprovalRequest::from_ctx(
            ctx,
            capability,
            connection_name,
            exact_payload,
            params_hash,
            assessment,
        )
        .with_timeout(self.inner.default_timeout)
    }

    /// 注册一个桌面端审批接收端，返回 RAII 在线句柄。
    pub fn register_desktop_approver(&self) -> DesktopApproverHandle {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut state = self.inner.lock_state();
        state.next_desktop_id += 1;
        let id = state.next_desktop_id;
        state.desktops.insert(id, tx);
        DesktopApproverHandle {
            id,
            rx,
            inner: Arc::clone(&self.inner),
            disconnected: false,
        }
    }

    /// 当前是否有在线的桌面审批端。
    pub fn is_desktop_online(&self) -> bool {
        let mut state = self.inner.lock_state();
        state.desktops.retain(|_, tx| !tx.is_closed());
        !state.desktops.is_empty()
    }

    /// 当前在线的桌面审批端数量。
    pub fn desktop_approver_count(&self) -> usize {
        let mut state = self.inner.lock_state();
        state.desktops.retain(|_, tx| !tx.is_closed());
        state.desktops.len()
    }

    /// 将审批请求入队并返回 [`PendingApproval`] 等待句柄。
    ///
    /// - 桌面端未运行时：不入队，立即返回结果固定为 [`ApprovalOutcome::DesktopOffline`] 的句柄；
    /// - 请求已过期时：不入队，立即返回 [`ApprovalOutcome::Expired`] 的句柄；
    /// - 需要二次手输连接名但 `connection_name` 为空时：拒绝入队，返回 [`ApprovalError::InvalidInput`]。
    pub fn enqueue(&self, request: ApprovalRequest) -> Result<PendingApproval, ApprovalError> {
        let invocation_id = request.invocation_id;
        if request.requires_connection_name() && request.connection_name.trim().is_empty() {
            return Err(ApprovalError::InvalidInput(
                "需要二次输入连接名确认的请求必须提供非空 connection_name".into(),
            ));
        }

        let mut state = self.inner.lock_state();
        let now = Instant::now();
        state.prune_expired(now);

        if state.pending.contains_key(&invocation_id)
            || state.finalized.contains_key(&invocation_id)
        {
            return Err(ApprovalError::DuplicateInvocation(invocation_id));
        }

        // 清理无效桌面连接并检测在线状态
        state.desktops.retain(|_, tx| !tx.is_closed());
        if state.desktops.is_empty() {
            state.record_finalized(invocation_id, FinalizedKind::OfflineOrCancelled);
            return Ok(PendingApproval {
                invocation_id,
                state: PendingWaitState::Immediate(Some(ApprovalOutcome::DesktopOffline)),
            });
        }

        if now >= request.expires_at {
            state.record_finalized(invocation_id, FinalizedKind::Expired);
            return Ok(PendingApproval {
                invocation_id,
                state: PendingWaitState::Immediate(Some(ApprovalOutcome::Expired)),
            });
        }

        let wait_timeout = request.expires_at.saturating_duration_since(now);
        let (tx, rx) = oneshot::channel();
        // 推送卡片给全部在线桌面审批端；移除失效接收端
        let mut delivered = false;
        state.desktops.retain(|_, sender| {
            if sender.send(request.clone()).is_ok() {
                delivered = true;
                true
            } else {
                false
            }
        });
        if !delivered {
            state.record_finalized(invocation_id, FinalizedKind::OfflineOrCancelled);
            return Ok(PendingApproval {
                invocation_id,
                state: PendingWaitState::Immediate(Some(ApprovalOutcome::DesktopOffline)),
            });
        }

        state
            .pending
            .insert(invocation_id, PendingEntry { request, tx });

        Ok(PendingApproval {
            invocation_id,
            state: PendingWaitState::Waiting {
                timeout: wait_timeout,
                rx: Some(rx),
                inner: Arc::clone(&self.inner),
                completed: false,
            },
        })
    }

    /// 便捷方法：提交审批请求并异步等待结果或超时。
    pub async fn request_approval(
        &self,
        request: ApprovalRequest,
    ) -> Result<ApprovalOutcome, ApprovalError> {
        let pending = self.enqueue(request)?;
        Ok(pending.wait().await)
    }

    /// 获取当前所有尚未过期的待审批请求快照（用于桌面端渲染卡片列表）。
    pub fn pending(&self) -> Vec<ApprovalRequest> {
        let mut state = self.inner.lock_state();
        state.prune_expired(Instant::now());
        state
            .pending
            .values()
            .map(|entry| entry.request.clone())
            .collect()
    }

    /// 当前待审批请求数量。
    pub fn pending_count(&self) -> usize {
        let mut state = self.inner.lock_state();
        state.prune_expired(Instant::now());
        state.pending.len()
    }

    /// 由桌面端提交人工处理决定（原子校验并一次性消费）。
    ///
    /// 安全保障：
    /// - 超时后调用返回 [`ApprovalError::Expired`]，拒绝批准；
    /// - 重复处理返回 [`ApprovalError::AlreadyResolved`]；
    /// - `Approve` 时原子核对 `params_hash`；若需要二次确认，强制核对 `confirmed_connection_name` 精确一致；
    /// - 校验失败时**绝不批准**该请求。
    pub fn resolve(
        &self,
        invocation_id: Uuid,
        action: ApprovalAction,
    ) -> Result<(), ApprovalError> {
        let mut state = self.inner.lock_state();
        let now = Instant::now();
        state.prune_expired(now);

        // 先校验请求存在且仍在 pending 中
        let Some(entry) = state.pending.get(&invocation_id) else {
            return match state.finalized.get(&invocation_id) {
                Some(FinalizedKind::Expired) => Err(ApprovalError::Expired(invocation_id)),
                Some(_) => Err(ApprovalError::AlreadyResolved(invocation_id)),
                None => Err(ApprovalError::NotFound(invocation_id)),
            };
        };

        // 再次防超时（防御临界时钟边界）
        if now >= entry.request.expires_at {
            if let Some(expired_entry) = state.pending.remove(&invocation_id) {
                state.record_finalized(invocation_id, FinalizedKind::Expired);
                let _ = expired_entry.tx.send(ApprovalOutcome::Expired);
            }
            return Err(ApprovalError::Expired(invocation_id));
        }

        // 先做输入与安全校验（校验不通过则不消费、不批准）
        match &action {
            ApprovalAction::Approve {
                approver,
                params_hash,
                confirmed_connection_name,
            } => {
                if approver.trim().is_empty() {
                    return Err(ApprovalError::InvalidInput("审批人标识不能为空".into()));
                }
                if !constant_time_eq_32(&entry.request.params_hash, params_hash) {
                    return Err(ApprovalError::ParamsHashMismatch { invocation_id });
                }
                if entry.request.requires_connection_name() {
                    let expected = entry.request.connection_name.as_str();
                    if confirmed_connection_name.as_deref() != Some(expected) {
                        return Err(ApprovalError::ConnectionNameMismatch {
                            invocation_id,
                            expected: expected.to_owned(),
                            provided: confirmed_connection_name.clone(),
                        });
                    }
                }
            }
            ApprovalAction::Deny { approver } => {
                if approver.trim().is_empty() {
                    return Err(ApprovalError::InvalidInput("审批人标识不能为空".into()));
                }
            }
            ApprovalAction::DenyWithReason { approver, reason } => {
                if approver.trim().is_empty() {
                    return Err(ApprovalError::InvalidInput("审批人标识不能为空".into()));
                }
                if reason.trim().is_empty() {
                    return Err(ApprovalError::InvalidInput(
                        "选择「拒绝并告诉 Agent 原因」时原因不能为空".into(),
                    ));
                }
            }
        }

        // 原子消费：从 pending 移除并写入终态，随后唤醒等待方
        let entry = state
            .pending
            .remove(&invocation_id)
            .ok_or(ApprovalError::AlreadyResolved(invocation_id))?;

        let outcome = match action {
            ApprovalAction::Approve { approver, .. } => {
                state.record_finalized(invocation_id, FinalizedKind::Approved { consumed: false });
                let receipt = ApprovalReceipt {
                    invocation_id,
                    approver,
                    params_hash: entry.request.params_hash,
                    connection_name: entry.request.connection_name,
                    environment: entry.request.environment,
                    expires_at: entry.request.expires_at,
                    queue: Arc::clone(&self.inner),
                };
                ApprovalOutcome::Approved(receipt)
            }
            ApprovalAction::Deny { approver } => {
                state.record_finalized(invocation_id, FinalizedKind::Denied);
                ApprovalOutcome::Denied {
                    approver,
                    reason: None,
                }
            }
            ApprovalAction::DenyWithReason { approver, reason } => {
                state.record_finalized(invocation_id, FinalizedKind::Denied);
                ApprovalOutcome::Denied {
                    approver,
                    reason: Some(reason),
                }
            }
        };

        // 若等待方已提前取消接收，发送失败无害，且终态已记录
        let _ = entry.tx.send(outcome);
        Ok(())
    }
}

/// 32 字节哈希恒定时间比较，避免常规短路比较。
fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
