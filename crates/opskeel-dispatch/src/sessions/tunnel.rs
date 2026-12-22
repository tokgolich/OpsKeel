//! 受控 SSH 端口转发隧道会话管辖（`TunnelSession`，ADR-002 §2.1）。
//!
//! 安全红线：
//! - **仅限 `Principal::Human`**（`BuiltinAgent` / `McpClient` / `AcpAgent` / `Cli` 一律硬拒绝并落审计；MCP 永不可见）；
//! - 本地绑定地址**默认强制 `127.0.0.1`**，拒绝 `0.0.0.0` / `::` / 非环回地址，除非显式传 `allow_non_loopback = true`；
//! - 开启与关闭均只追加写入 `session_started` / `session_closed` 审计，同时记录主审计；
//! - `close_tunnel`、`close_all_tunnels`、目标连接变更/删除及 `SessionManager::shutdown()` 均确定性回收本地监听端口。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use opskeel_audit::{
    AuditDecision, AuditEvent, Outcome, SessionClosedEvent, SessionStartedEvent, SessionType,
};
use opskeel_caps::{
    ConnectionKind, LocalForwardSpec, SshConnectOptions, TunnelHandle, resolve_tunnel_bind_addr,
};
use opskeel_core::{
    CapabilityId, ConnectionRef, Environment, InvokeCtx, InvokeRequest, Principal, RiskLevel, Uuid,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use tokio::sync::Mutex;

use crate::canonical::{canonical_params_hash, format_redacted_audit_payload};
use crate::error::DispatchError;
use crate::meta::{CAP_SESSION_TUNNEL_CLOSE, CAP_SESSION_TUNNEL_OPEN};
use crate::sessions::{SessionAlert, SessionContext, elapsed_ms};

/// ADR-002 §2.1 要求的端口转发已知边界提示。
pub const TUNNEL_LOOPBACK_SECURITY_NOTE: &str = "本地端口转发默认仅绑定 127.0.0.1；请注意本机其他进程访问该本地端口可绕过 OpsKeel 策略，建议配合最小权限远端账号并按需即关。";

/// 活跃 SSH 端口转发隧道会话摘要（不含凭据）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelSessionInfo {
    /// 会话 ID（与 `SessionAuditStore` 中 `session_id` 一致）。
    pub session_id: Uuid,
    /// 目标 SSH 连接引用。
    pub connection_ref: ConnectionRef,
    /// 目标 SSH 连接名称。
    pub connection_name: String,
    /// 目标连接环境标签。
    pub environment: Environment,
    /// 实际绑定的本地监听地址（默认 `127.0.0.1:<port>`）。
    pub local_addr: SocketAddr,
    /// 远端转发目标主机。
    pub remote_host: String,
    /// 远端转发目标端口。
    pub remote_port: u16,
    /// 是否显式允许了非环回地址绑定。
    pub allow_non_loopback: bool,
    /// 隧道当前是否活跃。
    pub active: bool,
    /// 创建时间（UTC）。
    #[serde(with = "crate::sessions::utc_rfc3339")]
    pub created_at: OffsetDateTime,
    /// ADR-002 §2.1 安全提示。
    pub security_note: String,
}

struct ActiveTunnel {
    session_id: Uuid,
    principal: Principal,
    connection_ref: ConnectionRef,
    connection_name: String,
    environment: Environment,
    allow_non_loopback: bool,
    created_at: OffsetDateTime,
    started_at: Instant,
    handle: TunnelHandle,
}

impl ActiveTunnel {
    fn info(&self) -> TunnelSessionInfo {
        TunnelSessionInfo {
            session_id: self.session_id,
            connection_ref: self.connection_ref,
            connection_name: self.connection_name.clone(),
            environment: self.environment,
            local_addr: self.handle.local_addr(),
            remote_host: self.handle.remote_host().to_owned(),
            remote_port: self.handle.remote_port(),
            allow_non_loopback: self.allow_non_loopback,
            active: self.handle.is_active(),
            created_at: self.created_at,
            security_note: TUNNEL_LOOPBACK_SECURITY_NOTE.to_owned(),
        }
    }
}

pub(crate) struct TunnelSessionRegistry {
    ctx: Arc<SessionContext>,
    tunnels: Mutex<HashMap<Uuid, ActiveTunnel>>,
}

impl TunnelSessionRegistry {
    pub(crate) fn new(ctx: Arc<SessionContext>) -> Self {
        Self {
            ctx,
            tunnels: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) async fn open_tunnel(
        &self,
        principal: &Principal,
        conn: ConnectionRef,
        spec: LocalForwardSpec,
        connect_options: Option<SshConnectOptions>,
    ) -> Result<TunnelSessionInfo, DispatchError> {
        let started = Instant::now();
        let req_payload = json!({
            "connection_id": conn.id,
            "bind_host": spec.bind_host,
            "local_port": spec.local_port,
            "remote_host": spec.remote_host,
            "remote_port": spec.remote_port,
            "allow_non_loopback": spec.allow_non_loopback,
        });

        // 1. 仅限 Principal::Human（自动主体 100% 硬拒并落审计）
        self.ctx
            .ensure_human(
                principal,
                SessionType::Tunnel,
                CAP_SESSION_TUNNEL_OPEN,
                Some(conn),
                None,
                &req_payload,
            )
            .await?;

        let Some(ref ssh_mgr) = self.ctx.ssh_manager else {
            return Err(DispatchError::SessionState {
                detail: "SSH 连接管理器未装配，无法建立端口转发隧道".into(),
            });
        };

        // 2. 校验目标连接存在且为 SSH
        let record = self.ctx.resolve_connection(conn).await?;
        if record.kind != ConnectionKind::Ssh {
            return Err(DispatchError::SessionState {
                detail: format!(
                    "连接 `{}` 类型为 {}，端口转发仅支持 SSH 连接",
                    record.name, record.kind
                ),
            });
        }

        // 3. 建连前先按 ADR-002 §2.1 校验本地绑定地址（默认强制 127.0.0.1，拒绝 0.0.0.0/非环回）
        if let Err(err) = resolve_tunnel_bind_addr(&spec) {
            let dispatch_err: DispatchError = err.into();
            let invoke_ctx = InvokeCtx::from_request(
                InvokeRequest {
                    principal: principal.clone(),
                    target: Some(conn),
                    parent: None,
                    timeout: Duration::from_secs(5),
                },
                record.environment,
            );
            let mut ev = AuditEvent::from_ctx(
                &invoke_ctx,
                CapabilityId::new(CAP_SESSION_TUNNEL_OPEN).expect("valid static id"),
                format_redacted_audit_payload(&self.ctx.redactor, &req_payload),
                canonical_params_hash(&req_payload),
                RiskLevel::L3,
                AuditDecision::Denied,
            );
            ev.duration_ms = Some(elapsed_ms(started));
            ev.error = Some(self.ctx.redactor.redact_payload(&dispatch_err.to_string()));
            self.ctx
                .append_main_audit("tunnel_bind_rejected", &ev)
                .await?;
            return Err(dispatch_err);
        }

        // 4. 先追加 session_started 审计（审计不可用即阻断建连）
        let session_id = Uuid::now_v7();
        let started_event = SessionStartedEvent::new(
            session_id,
            SessionType::Tunnel,
            principal,
            Some(conn.id),
            record.environment,
        );
        self.ctx.record_session_started(&started_event).await?;

        // 5. 建立底层托管 SSH 端口转发隧道
        let opts = connect_options.unwrap_or_else(|| ssh_mgr.default_connect_options());
        let handle = match ssh_mgr
            .open_local_tunnel_with_options(conn, &spec, &opts)
            .await
        {
            Ok(h) => h,
            Err(conn_err) => {
                let err_text = self.ctx.redactor.redact_payload(&conn_err.to_string());
                let closed_ev = SessionClosedEvent::new(
                    session_id,
                    SessionType::Tunnel,
                    principal,
                    Some(conn.id),
                    record.environment,
                    elapsed_ms(started),
                    format!("tunnel_open_failed: {err_text}"),
                );
                let _ = self.ctx.record_session_closed(&closed_ev).await;
                return Err(conn_err.into());
            }
        };

        let active = ActiveTunnel {
            session_id,
            principal: principal.clone(),
            connection_ref: conn,
            connection_name: record.name.clone(),
            environment: record.environment,
            allow_non_loopback: spec.allow_non_loopback,
            created_at: OffsetDateTime::now_utc(),
            started_at: Instant::now(),
            handle,
        };
        let info = active.info();

        // 6. 写入主审计（先审计后返回；若主审计失败则立即停止隧道并补 session_closed）
        let open_payload = json!({
            "session_id": session_id,
            "connection_id": conn.id,
            "connection_name": record.name,
            "local_addr": info.local_addr.to_string(),
            "remote_host": info.remote_host,
            "remote_port": info.remote_port,
            "allow_non_loopback": info.allow_non_loopback,
        });
        let invoke_ctx = InvokeCtx::from_request(
            InvokeRequest {
                principal: principal.clone(),
                target: Some(conn),
                parent: Some(session_id),
                timeout: Duration::from_secs(5),
            },
            record.environment,
        );
        let risk = if spec.allow_non_loopback || record.environment.is_prod_like() {
            RiskLevel::L3
        } else {
            RiskLevel::L2
        };
        let mut ev = AuditEvent::from_ctx(
            &invoke_ctx,
            CapabilityId::new(CAP_SESSION_TUNNEL_OPEN).expect("valid static id"),
            format_redacted_audit_payload(&self.ctx.redactor, &open_payload),
            canonical_params_hash(&open_payload),
            risk,
            AuditDecision::Allow,
        );
        ev.session_id = Some(session_id);
        ev.outcome = Some(Outcome::Ok);
        ev.duration_ms = Some(elapsed_ms(started));
        if let Err(audit_err) = self.ctx.append_main_audit("tunnel_open_ok", &ev).await {
            let mut active = active;
            active.handle.stop().await;
            let closed_ev = SessionClosedEvent::new(
                session_id,
                SessionType::Tunnel,
                principal,
                Some(conn.id),
                record.environment,
                elapsed_ms(started),
                "main_audit_failed",
            );
            let _ = self.ctx.record_session_closed(&closed_ev).await;
            return Err(audit_err);
        }

        self.tunnels.lock().await.insert(session_id, active);
        Ok(info)
    }

    pub(crate) async fn list_tunnels(
        &self,
        principal: &Principal,
    ) -> Result<Vec<TunnelSessionInfo>, DispatchError> {
        self.ctx
            .ensure_human(
                principal,
                SessionType::Tunnel,
                CAP_SESSION_TUNNEL_CLOSE,
                None,
                None,
                &json!({"action": "list_tunnels"}),
            )
            .await?;

        let guard = self.tunnels.lock().await;
        let mut list: Vec<TunnelSessionInfo> = guard.values().map(ActiveTunnel::info).collect();
        list.sort_by_key(|t| (t.created_at, t.session_id));
        Ok(list)
    }

    pub(crate) async fn close_tunnel(
        &self,
        principal: &Principal,
        session_id: Uuid,
    ) -> Result<(), DispatchError> {
        self.ctx
            .ensure_human(
                principal,
                SessionType::Tunnel,
                CAP_SESSION_TUNNEL_CLOSE,
                None,
                Some(session_id),
                &json!({"action": "close_tunnel", "session_id": session_id}),
            )
            .await?;

        let Some(tunnel) = self.tunnels.lock().await.remove(&session_id) else {
            return Err(DispatchError::SessionNotFound { session_id });
        };
        self.stop_and_audit(tunnel, "user_closed").await
    }

    pub(crate) async fn close_all_tunnels(
        &self,
        principal: &Principal,
    ) -> Result<usize, DispatchError> {
        self.ctx
            .ensure_human(
                principal,
                SessionType::Tunnel,
                CAP_SESSION_TUNNEL_CLOSE,
                None,
                None,
                &json!({"action": "close_all_tunnels"}),
            )
            .await?;

        let drained: Vec<ActiveTunnel> = {
            let mut guard = self.tunnels.lock().await;
            guard.drain().map(|(_, v)| v).collect()
        };
        let count = drained.len();
        let mut first_err: Option<DispatchError> = None;
        for tunnel in drained {
            if let Err(err) = self.stop_and_audit(tunnel, "user_closed_all").await
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(count)
    }

    pub(crate) async fn close_for_connection(&self, conn: ConnectionRef, reason: &str) {
        let matched: Vec<ActiveTunnel> = {
            let mut guard = self.tunnels.lock().await;
            let ids: Vec<Uuid> = guard
                .iter()
                .filter(|(_, t)| t.connection_ref == conn)
                .map(|(id, _)| *id)
                .collect();
            ids.into_iter().filter_map(|id| guard.remove(&id)).collect()
        };
        for tunnel in matched {
            let _ = self.stop_and_audit(tunnel, reason).await;
        }
    }

    pub(crate) async fn shutdown(&self) {
        let drained: Vec<ActiveTunnel> = {
            let mut guard = self.tunnels.lock().await;
            guard.drain().map(|(_, v)| v).collect()
        };
        for tunnel in drained {
            let _ = self.stop_and_audit(tunnel, "shutdown").await;
        }
    }

    async fn stop_and_audit(
        &self,
        mut tunnel: ActiveTunnel,
        reason: &str,
    ) -> Result<(), DispatchError> {
        let local_addr = tunnel.handle.local_addr();
        tunnel.handle.stop().await;
        let duration_ms = elapsed_ms(tunnel.started_at);

        let closed_ev = SessionClosedEvent::new(
            tunnel.session_id,
            SessionType::Tunnel,
            &tunnel.principal,
            Some(tunnel.connection_ref.id),
            tunnel.environment,
            duration_ms,
            reason,
        );
        if let Err(err) = self.ctx.record_session_closed(&closed_ev).await {
            self.ctx.emit_alert(SessionAlert::SessionAuditWriteFailed {
                session_id: tunnel.session_id,
                session_type: SessionType::Tunnel,
                detail: err.to_string(),
            });
            return Err(err);
        }

        let close_payload = json!({
            "session_id": tunnel.session_id,
            "connection_id": tunnel.connection_ref.id,
            "local_addr": local_addr.to_string(),
            "reason": reason,
        });
        let invoke_ctx = InvokeCtx::from_request(
            InvokeRequest {
                principal: tunnel.principal.clone(),
                target: Some(tunnel.connection_ref),
                parent: Some(tunnel.session_id),
                timeout: Duration::from_secs(5),
            },
            tunnel.environment,
        );
        let mut ev = AuditEvent::from_ctx(
            &invoke_ctx,
            CapabilityId::new(CAP_SESSION_TUNNEL_CLOSE).expect("valid static id"),
            format_redacted_audit_payload(&self.ctx.redactor, &close_payload),
            canonical_params_hash(&close_payload),
            RiskLevel::L0,
            AuditDecision::Allow,
        );
        ev.session_id = Some(tunnel.session_id);
        ev.outcome = Some(Outcome::Ok);
        ev.duration_ms = Some(duration_ms);
        self.ctx.append_main_audit("tunnel_close_ok", &ev).await?;
        Ok(())
    }
}
