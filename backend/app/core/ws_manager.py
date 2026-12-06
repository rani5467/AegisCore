"""
AegisCore Multi-Tenant WebSocket Connection Manager & Broadcast Dispatcher.

Phase 3B.2.3 Batch 2.2: WebSocket Final Security Completion.
Provides:
1. Strict tenant-partitioned connection registry (indexed by organization_id and workspace_id).
2. Elimination of long-lived JWT query-parameter authentication (strict rejection).
3. Secure, browser-compatible subprotocol negotiation ('aegiscore.v1' only, zero credential echoing).
4. Strict Origin validation (exact matching against CORS_ORIGINS, reject spoofing & missing browser origins).
5. Bounded authorization lifetime with token expiration enforcement and active connection termination.
6. Periodic & on-action membership revalidation with short-lived database sessions.
7. Restriction of the "all" broadcast audience to an explicit typed allowlist.
8. Elimination of untrusted payload-based tenant resolution (EventScope enforced, fail-closed).
9. Inbound frame validation, payload size bounding, unknown action rejection, and server-side RBAC mapping.
10. Safe, awaited disconnection, watchdog task cancellation, and dead connection pruning.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple

from fastapi import HTTPException, WebSocket, WebSocketDisconnect
from sqlalchemy.orm import Session

from app.core import config
from app.core.rbac import PERMISSION_REGISTRY, Permission, check_permission
from app.core.tenant_context import (
    ContextLifecycle,
    TenantContext,
    get_current_tenant_context,
    resolve_tenant_context,
)
from app.core.token_validation import decode_token_payload
from app.db import models, session
from app.db.session import SessionLocal

logger = logging.getLogger("aegiscore.ws")

# Maximum inbound WebSocket frame size (64 KB)
MAX_INBOUND_PAYLOAD_SIZE = 65536

# Explicit allowlist of approved Organization-wide event types permitted to reach audience="all"
ALLOWED_ALL_AUDIENCE_EVENTS: frozenset[str] = frozenset({
    "emergency_shutdown",
    "security_alert",
    "tenant_maintenance",
})
APPROVED_ALL_AUDIENCE_EVENTS: frozenset[str] = ALLOWED_ALL_AUDIENCE_EVENTS

# Server-side authoritative mapping of permitted inbound actions to canonical RBAC permissions
# Client cannot supply or override the checked permission key.
# Strictly immutable via MappingProxyType.
INBOUND_ACTION_PERMISSIONS: Mapping[str, Optional[str]] = MappingProxyType({
    "ping": None,
    "pong": None,
    "trigger_rule": Permission.AUTOMATION_RULE_TRIGGER.value,  # "automation:rule:trigger"
    "subscribe_nexus": Permission.NEXUS_MISSION_READ.value,    # "nexus:mission:read"
    "approve_action": Permission.NEXUS_HITL_APPROVE.value,     # "nexus:hitl:approve"
})

# Programmatic consistency assertion: every declared action permission must exist in PERMISSION_REGISTRY
for _action, _perm in INBOUND_ACTION_PERMISSIONS.items():
    if _perm is not None:
        assert _perm in PERMISSION_REGISTRY, (
            f"Action '{_action}' references un-registered permission '{_perm}'"
        )


def _json_default(o: Any) -> Any:
    """Safe JSON serializer for set, frozenset, datetime, and custom objects."""
    if isinstance(o, (set, frozenset)):
        return list(o)
    if hasattr(o, "isoformat"):
        return o.isoformat()
    return str(o)


def get_trusted_origins() -> Set[str]:
    """Return normalized set of trusted WebSocket origins from configuration, excluding wildcards."""
    raw_origins = getattr(config, "CORS_ORIGINS", [])
    if isinstance(raw_origins, str):
        origins = raw_origins.split(",")
    else:
        origins = list(raw_origins)
    trusted = set()
    for item in origins:
        cleaned = item.strip().rstrip("/")
        if cleaned and cleaned != "*":
            trusted.add(cleaned)
    return trusted


def is_browser_session(websocket: WebSocket) -> bool:
    """
    Detect if the incoming WebSocket request originates from a browser client.
    Browsers always send Sec-Fetch-* headers, browser User-Agents, or offer
    the application subprotocol ('aegiscore.v1').
    """
    headers = websocket.headers
    if "sec-fetch-mode" in headers or "sec-fetch-site" in headers:
        return True
    ua = headers.get("user-agent", "").lower()
    if any(b in ua for b in ("mozilla/", "chrome/", "safari/", "firefox/", "edge/")):
        return True
    subproto = headers.get("sec-websocket-protocol", "")
    if "aegiscore.v1" in subproto:
        return True
    return False


def validate_ws_origin(websocket: WebSocket) -> Tuple[bool, Optional[str]]:
    """
    Enforces strict Origin validation for WebSocket handshakes across all gateways.

    Security Rules:
    1. Wildcards are never trusted.
    2. Exact matching against trusted origins (no suffix/prefix substring match).
    3. If Origin header is present, it MUST match a trusted origin.
    4. If Origin header is missing:
       - If the connection is a browser-authenticated session (i.e. uses Sec-WebSocket-Protocol
         or browser User-Agent), it is REJECTED (RFC 6455 requires Origin from browsers).
       - If the connection is a non-browser client (uses Authorization: Bearer <token> without Origin),
         it is permitted.
    """
    origin_header = websocket.headers.get("origin")
    trusted = get_trusted_origins()

    if origin_header is not None:
        cleaned_origin = origin_header.strip().rstrip("/")
        if cleaned_origin in trusted:
            return True, None
        logger.warning(
            "SECURITY: WebSocket rejected untrusted origin '%s' (trusted: %s)",
            cleaned_origin,
            trusted,
        )
        return False, "ORIGIN_UNTRUSTED"

    # Missing Origin header:
    if is_browser_session(websocket):
        logger.warning("SECURITY: WebSocket rejected browser session without Origin header")
        return False, "BROWSER_ORIGIN_REQUIRED"

    # Non-browser client authenticating via Authorization header permitted without Origin
    return True, None


@dataclass(frozen=True)
class EventScope:
    """
    Immutable, typed event ownership metadata for WebSocket broadcast boundaries.
    Guarantees that broadcast tenant coordinates originate from verified server state,
    never from client-supplied payload dictionaries.
    """

    organization_id: str
    workspace_id: Optional[str] = None
    target_audience: str = "workspace"  # "workspace", "organization", "all", "workspace_lead", "user"
    target_user: Optional[str] = None
    target_user_id: Optional[int] = None
    target_workspace_role: Optional[str] = None


@dataclass
class WebSocketConnection:
    """Represents an active, authenticated, tenant-bound WebSocket connection."""

    websocket: WebSocket
    context: TenantContext
    client_id: str = ""
    gateway: str = "ws"  # "ws" or "nexus"
    connected_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    last_activity: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    token_exp: Optional[float] = None  # Unix epoch timestamp for bounded JWT lifetime
    revalidation_task: Optional[asyncio.Task] = None

    @property
    def organization_id(self) -> Optional[str]:
        return self.context.organization_id

    @property
    def workspace_id(self) -> Optional[str]:
        return self.context.workspace_id

    @property
    def username(self) -> str:
        return self.context.username

    def is_expired(self) -> bool:
        """Check if JWT access token has expired."""
        if self.token_exp is None:
            return False
        return time.time() >= self.token_exp

    def __hash__(self) -> int:
        return hash(id(self.websocket))

    def __eq__(self, other: Any) -> bool:
        if not isinstance(other, WebSocketConnection):
            return False
        return self.websocket is other.websocket


class TenantConnectionManager:
    """
    Multi-tenant partitioned connection registry with explicit audience isolation,
    bounded token lifetime enforcement, and membership revalidation.
    """

    def __init__(self, session_factory=None) -> None:
        self._lock = asyncio.Lock()
        self._connections: Set[WebSocketConnection] = set()
        self._by_org: Dict[str, Set[WebSocketConnection]] = defaultdict(set)
        self._by_ws: Dict[str, Set[WebSocketConnection]] = defaultdict(set)
        self._by_socket: Dict[WebSocket, WebSocketConnection] = {}
        self.session_factory = session_factory or SessionLocal
        # Bounded revalidation polling interval in seconds (configurable via env)
        self.revalidation_interval: float = float(os.environ.get("WS_REVALIDATION_INTERVAL", "15.0"))

    def get_db_session(self) -> Session:
        """Create a dedicated, short-lived database session honoring test overrides if present."""
        from app.main import app
        if session.get_db in app.dependency_overrides:
            override = app.dependency_overrides[session.get_db]
            gen = override()
            return next(gen)
        factory = self.session_factory or SessionLocal
        return factory()

    async def connect(
        self,
        websocket: WebSocket,
        context: TenantContext,
        client_id: str = "",
        gateway: str = "ws",
        token_exp: Optional[float] = None,
    ) -> WebSocketConnection:
        """Register an accepted, authenticated WebSocket connection under lock with watchdog monitoring."""
        conn = WebSocketConnection(
            websocket=websocket,
            context=context,
            client_id=client_id,
            gateway=gateway,
            token_exp=token_exp,
        )
        async with self._lock:
            self._connections.add(conn)
            self._by_socket[websocket] = conn
            if conn.organization_id:
                self._by_org[conn.organization_id].add(conn)
            if conn.workspace_id:
                self._by_ws[conn.workspace_id].add(conn)

        # Launch background watchdog for bounded expiry and membership revocation
        conn.revalidation_task = asyncio.create_task(self._connection_watchdog(conn))
        return conn

    async def disconnect(self, websocket: WebSocket) -> Optional[WebSocketConnection]:
        """Safely unregister, cancel watchdog, and remove connection from all partitions."""
        current_task = asyncio.current_task()
        async with self._lock:
            conn = self._by_socket.pop(websocket, None)
            if conn:
                self._connections.discard(conn)
                if conn.organization_id:
                    self._by_org[conn.organization_id].discard(conn)
                    if not self._by_org[conn.organization_id]:
                        self._by_org.pop(conn.organization_id, None)
                if conn.workspace_id:
                    self._by_ws[conn.workspace_id].discard(conn)
                    if not self._by_ws[conn.workspace_id]:
                        self._by_ws.pop(conn.workspace_id, None)
                # Avoid cancelling ourselves when disconnect() is invoked by _connection_watchdog;
                # self-cancellation aborts websocket.close() in terminate_connection().
                if (
                    conn.revalidation_task
                    and not conn.revalidation_task.done()
                    and conn.revalidation_task is not current_task
                ):
                    conn.revalidation_task.cancel()
            return conn

    async def terminate_connection(
        self,
        conn: WebSocketConnection,
        code: int = 4001,
        reason: str = "",
    ) -> None:
        """Safely disconnect and close an invalid, expired, or revoked connection."""
        removed = await self.disconnect(conn.websocket)
        if removed is None:
            return
        try:
            await conn.websocket.close(code=code, reason=reason)
        except Exception:
            pass

    def get_connection(self, websocket: WebSocket) -> Optional[WebSocketConnection]:
        """Lookup active WebSocketConnection wrapper without locking."""
        return self._by_socket.get(websocket)

    def get_all_connections(self) -> List[WebSocketConnection]:
        """Return snapshot copy of all active connections."""
        return list(self._connections)

    def active_count(self, organization_id: Optional[str] = None) -> int:
        """Count active connections globally or for a specific organization."""
        if organization_id:
            return len(self._by_org.get(organization_id, ()))
        return len(self._connections)

    def check_connection_membership(self, conn: WebSocketConnection) -> bool:
        """
        Verify active state of User, Organization, Workspace, and Memberships
        using a short-lived, dedicated database session.
        Guarantees zero database session leakage across connection lifetimes.
        """
        db = self.get_db_session()
        try:
            # 1. User existence and active status
            user = db.query(models.User).filter(models.User.id == conn.context.user_id).first()
            if not user or not user.is_active:
                return False

            # 2. Organization check
            if conn.organization_id:
                org = db.query(models.Organization).filter(models.Organization.id == conn.organization_id).first()
                if not org or org.status != "active" or getattr(org, "is_archived", False):
                    return False
                org_mem = db.query(models.OrganizationMembership).filter(
                    models.OrganizationMembership.user_id == user.id,
                    models.OrganizationMembership.organization_id == org.id,
                ).first()
                if not org_mem or org_mem.status != "active":
                    return False

            # 3. Workspace check
            if conn.workspace_id:
                ws = db.query(models.Workspace).filter(models.Workspace.id == conn.workspace_id).first()
                if not ws or ws.organization_id != conn.organization_id or getattr(ws, "is_archived", False):
                    return False
                ws_mem = db.query(models.WorkspaceMembership).filter(
                    models.WorkspaceMembership.user_id == user.id,
                    models.WorkspaceMembership.workspace_id == ws.id,
                ).first()
                if not ws_mem:
                    return False

            return True
        finally:
            db.close()

    async def _connection_watchdog(self, conn: WebSocketConnection) -> None:
        """
        Periodic bounded revalidation and token expiration enforcement loop.
        Terminates the connection within self.revalidation_interval if expired or revoked.
        """
        try:
            while True:
                await asyncio.sleep(self.revalidation_interval)
                # 1. Check token expiry
                if conn.is_expired():
                    logger.info("SECURITY: WebSocket token expired for user=%s; terminating", conn.username)
                    await self.terminate_connection(conn, code=4001, reason="TOKEN_EXPIRED")
                    break

                # 2. Revalidate tenant membership in background thread with short-lived session
                valid = await asyncio.to_thread(self.check_connection_membership, conn)
                if not valid:
                    logger.info("SECURITY: WebSocket membership revoked for user=%s; terminating", conn.username)
                    await self.terminate_connection(conn, code=4403, reason="MEMBERSHIP_REVOKED")
                    break
        except asyncio.CancelledError:
            pass
        except Exception as e:
            logger.warning("Error in WebSocket watchdog for user=%s: %s", conn.username, e)

    def get_target_connections(
        self,
        organization_id: str,
        workspace_id: Optional[str] = None,
        target_audience: str = "workspace",
        target_user: Optional[str] = None,
        target_user_id: Optional[int] = None,
        target_workspace_role: Optional[str] = None,
    ) -> List[WebSocketConnection]:
        """
        Determine target connections matching strict tenant coordinates and audience semantics:
        1. target_audience == 'workspace':
           Returns strictly connections belonging to the exact (organization_id, workspace_id).
           Workspace events DO NOT reach Organization-level connections.
        2. target_audience == 'organization':
           Returns strictly Organization-level connections (workspace_id is None) within that org.
           Organization events DO NOT reach Workspace-specific connections.
        3. target_audience == 'workspace_lead':
           Returns strictly Workspace connections possessing workspace_role == 'lead' or holding
           the canonical nexus:hitl:approve permission.
        4. target_audience == 'user':
           Returns strictly connections belonging to target_user / target_user_id within that tenant.
        5. target_audience == 'all':
           Explicit multi-audience declaration. Delivers to both workspace connections
           and organization-level connections within that organization (allowlist-checked).
        """
        org_conns = self._by_org.get(organization_id, set())
        if not org_conns:
            return []

        if target_audience == "all":
            if workspace_id:
                candidates = [c for c in org_conns if c.workspace_id == workspace_id or c.workspace_id is None]
            else:
                candidates = list(org_conns)
        elif target_audience == "workspace_lead":
            candidates = [
                c for c in org_conns
                if c.workspace_id == workspace_id and (
                    c.context.workspace_role == "lead" or
                    check_permission(c.context, Permission.NEXUS_HITL_APPROVE.value)
                )
            ]
        elif target_audience == "user":
            candidates = list(org_conns)
            if workspace_id is not None:
                candidates = [c for c in candidates if c.workspace_id == workspace_id]
        elif workspace_id is not None and target_audience == "workspace":
            candidates = [c for c in org_conns if c.workspace_id == workspace_id]
        else:
            candidates = [c for c in org_conns if c.workspace_id is None]

        if target_user is not None:
            candidates = [c for c in candidates if c.username == target_user]
        if target_user_id is not None:
            candidates = [c for c in candidates if c.context.user_id == target_user_id]
        if target_workspace_role is not None:
            candidates = [c for c in candidates if c.context.workspace_role == target_workspace_role]

        return candidates

    async def broadcast(
        self,
        event_type: Any,
        data: Optional[Dict[str, Any]] = None,
        scope: Optional[EventScope] = None,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        target_audience: Optional[str] = None,
        target_user: Optional[str] = None,
        target_user_id: Optional[int] = None,
        target_workspace_role: Optional[str] = None,
    ) -> int:
        """
        Broadcast an event securely to tenant-partitioned WebSocket clients.

        Security Invariants:
        1. Never derives tenant coordinates from untrusted payload data.
        2. Requires server-verified tenant metadata (EventScope, explicit args, or verified ambient context).
        3. Restricts target_audience="all" to approved typed allowlist (ALLOWED_ALL_AUDIENCE_EVENTS).
        4. Fails closed: if tenant ownership cannot be established, rejects broadcast (returns 0).
        5. Enforces strict audience separation (workspace vs organization vs workspace_lead vs user).
        6. Prunes expired connections during broadcast delivery.
        """
        # Normalize event_type and payload
        if isinstance(event_type, dict):
            payload_data = event_type.get("data", event_type)
            msg_type = event_type.get("type", event_type.get("event", "event"))
        else:
            msg_type = str(event_type)
            payload_data = data or {}

        # 1. Authoritative tenant coordinate resolution (NEVER inspect payload_data)
        target_org: Optional[str] = None
        target_ws: Optional[str] = None
        audience: str = "workspace"
        eff_user: Optional[str] = target_user
        eff_user_id: Optional[int] = target_user_id
        eff_ws_role: Optional[str] = target_workspace_role

        if scope is not None and isinstance(scope, EventScope):
            target_org = scope.organization_id
            target_ws = scope.workspace_id
            audience = scope.target_audience
            eff_user = eff_user or scope.target_user
            eff_user_id = eff_user_id or scope.target_user_id
            eff_ws_role = eff_ws_role or scope.target_workspace_role
        elif organization_id is not None:
            target_org = organization_id
            target_ws = workspace_id
            audience = target_audience or ("workspace" if workspace_id else "organization")
        else:
            # Check ambient TenantContext if established in current request
            ambient_ctx = get_current_tenant_context()
            if ambient_ctx and ambient_ctx.is_valid and ambient_ctx.organization_id:
                target_org = ambient_ctx.organization_id
                target_ws = ambient_ctx.workspace_id
                audience = target_audience or ("workspace" if ambient_ctx.workspace_id else "organization")

        # 2. Fail closed if tenant ownership cannot be established
        if target_org is None:
            logger.warning(
                "SECURITY: Rejecting un-scoped broadcast for event '%s': tenant ownership cannot be established.",
                msg_type,
            )
            return 0

        # 3. Restriction of the "all" audience to approved event allowlist
        if audience == "all":
            if msg_type not in ALLOWED_ALL_AUDIENCE_EVENTS:
                logger.warning(
                    "SECURITY: Rejecting broadcast to audience 'all' for unapproved event '%s'",
                    msg_type,
                )
                return 0

        # Prepare unified wire payload
        now_iso = datetime.now(timezone.utc).isoformat()
        wire_msg = json.dumps(
            {
                "type": msg_type,
                "event": msg_type,
                "data": payload_data,
                "ts": now_iso,
            },
            default=_json_default,
        )

        targets = self.get_target_connections(
            organization_id=target_org,
            workspace_id=target_ws,
            target_audience=audience,
            target_user=eff_user,
            target_user_id=eff_user_id,
            target_workspace_role=eff_ws_role,
        )

        if not targets:
            return 0

        dead: List[WebSocket] = []
        delivered = 0

        for conn in targets:
            # Check token expiration at broadcast delivery time
            if conn.is_expired():
                dead.append(conn.websocket)
                continue

            try:
                await conn.websocket.send_text(wire_msg)
                delivered += 1
            except Exception:
                dead.append(conn.websocket)

        if dead:
            for ws in dead:
                await self.disconnect(ws)

        return delivered

    async def handle_inbound_message(self, websocket: WebSocket, raw_text: str) -> bool:
        """
        Parse, bound, authenticate, and authorize inbound WebSocket frames.
        
        Security Invariants:
        1. Frame size is bounded (max 64 KB).
        2. Token expiration is verified before processing.
        3. Active tenant membership is verified before processing protected actions.
        4. Client cannot select or override the permission key.
        5. Action must be in server-defined allowlist (INBOUND_ACTION_PERMISSIONS).
        6. Tenant coordinates in client payloads are strictly prohibited.
        """
        conn = self.get_connection(websocket)
        if not conn:
            try:
                await websocket.close(code=4001, reason="CONNECTION_CLOSED")
            except Exception:
                pass
            return False

        now_iso = datetime.now(timezone.utc).isoformat()

        # 1. Bound inbound message size
        if len(raw_text) > MAX_INBOUND_PAYLOAD_SIZE:
            await websocket.send_text(
                json.dumps({
                    "type": "error",
                    "error": "PAYLOAD_TOO_LARGE",
                    "code": 413,
                    "detail": f"Payload exceeds maximum allowed size of {MAX_INBOUND_PAYLOAD_SIZE} bytes",
                    "ts": now_iso,
                })
            )
            return False

        # 2. Verify token expiry on inbound activity
        if conn.is_expired():
            logger.info("SECURITY: Inbound message rejected: token expired for user=%s", conn.username)
            await self.terminate_connection(conn, code=4001, reason="TOKEN_EXPIRED")
            return False

        stripped = raw_text.strip()
        if not stripped:
            return True

        conn.last_activity = datetime.now(timezone.utc)

        # Handle plain text ping
        if stripped.lower() == "ping":
            await websocket.send_text(
                json.dumps({"type": "pong", "event": "pong", "ts": now_iso})
            )
            return True

        # 3. Parse JSON payload
        try:
            msg = json.loads(stripped)
            if not isinstance(msg, dict):
                raise ValueError("Payload must be a JSON object")
        except Exception:
            await websocket.send_text(
                json.dumps({
                    "type": "error",
                    "error": "INVALID_JSON",
                    "code": 400,
                    "detail": "Expected valid JSON object message frame",
                    "ts": now_iso,
                })
            )
            return False

        # 4. Prohibit client-supplied tenant coordinates
        if "organization_id" in msg or "workspace_id" in msg:
            await websocket.send_text(
                json.dumps({
                    "type": "error",
                    "error": "INVALID_TENANT_SPECIFICATION",
                    "code": 400,
                    "detail": "Tenant coordinates cannot be supplied in message frames",
                    "ts": now_iso,
                })
            )
            return False

        action_name = msg.get("action") or msg.get("type")

        # Handle structured ping
        if action_name == "ping":
            await websocket.send_text(
                json.dumps({"type": "pong", "event": "pong", "ts": now_iso})
            )
            return True

        # 5. Action allowlist check
        if action_name not in INBOUND_ACTION_PERMISSIONS:
            await websocket.send_text(
                json.dumps({
                    "type": "error",
                    "error": "UNKNOWN_ACTION",
                    "code": 404,
                    "detail": f"Unknown or unsupported action '{action_name}'",
                    "ts": now_iso,
                })
            )
            return False

        # 6. Immediate membership revalidation before executing protected action
        is_member = await asyncio.to_thread(self.check_connection_membership, conn)
        if not is_member:
            logger.info("SECURITY: Inbound action '%s' rejected: membership revoked for user=%s", action_name, conn.username)
            await self.terminate_connection(conn, code=4403, reason="MEMBERSHIP_REVOKED")
            return False

        # 7. Server-authoritative RBAC permission enforcement (Client cannot choose permission key)
        required_perm = INBOUND_ACTION_PERMISSIONS[action_name]
        if required_perm:
            if not check_permission(conn.context, required_perm):
                await websocket.send_text(
                    json.dumps({
                        "type": "error",
                        "error": "PERMISSION_DENIED",
                        "code": 403,
                        "permission": required_perm,
                        "detail": f"Action '{action_name}' requires permission '{required_perm}'",
                        "ts": now_iso,
                    })
                )
                return False

        # 8. Action-specific handlers
        approval_token: Optional[str] = None

        if action_name == "trigger_rule":
            rule_id = msg.get("rule_id")
            if not rule_id:
                await websocket.send_text(
                    json.dumps({
                        "type": "error",
                        "error": "MISSING_RULE_ID",
                        "code": 400,
                        "detail": "Action 'trigger_rule' requires 'rule_id'",
                        "ts": now_iso,
                    })
                )
                return False

            from app.db import models
            from app.core.rbac import verify_resource_ownership
            db = self.get_db_session()
            try:
                # 1. Primary isolation: tenant-filtered query
                rule = db.query(models.AutomationRule).filter(
                    models.AutomationRule.id == rule_id,
                    models.AutomationRule.organization_id == conn.context.organization_id,
                ).first()

                if not rule:
                    # Non-enumerating 404 for missing or cross-organization rule
                    await websocket.send_text(
                        json.dumps({
                            "type": "error",
                            "error": "RULE_NOT_FOUND",
                            "code": 404,
                            "detail": f"Automation rule '{rule_id}' not found",
                            "ts": now_iso,
                        })
                    )
                    return False

                # 2. Defense-in-depth resource ownership verification
                verify_resource_ownership(rule, conn.context)

                # 3. Execution side-effect strictly after verified authorization & ownership
                rule.trigger_count = (rule.trigger_count or 0) + 1
                db.commit()
            except HTTPException as he:
                await websocket.send_text(
                    json.dumps({
                        "type": "error",
                        "error": "RULE_NOT_FOUND" if he.status_code == 404 else "ACCESS_DENIED",
                        "code": he.status_code,
                        "detail": he.detail,
                        "ts": now_iso,
                    })
                )
                return False
            finally:
                db.close()

        elif action_name == "subscribe_nexus":
            mission_id = msg.get("mission_id")
            if mission_id:
                from app.db import models
                from app.core.rbac import verify_resource_ownership
                db = self.get_db_session()
                try:
                    mission = db.query(models.Mission).filter(models.Mission.id == mission_id).first()
                    if not mission:
                        await websocket.send_text(
                            json.dumps({
                                "type": "error",
                                "error": "MISSION_NOT_FOUND",
                                "code": 404,
                                "detail": f"Mission '{mission_id}' not found",
                                "ts": now_iso,
                            })
                        )
                        return False
                    verify_resource_ownership(mission, conn.context)
                except HTTPException as he:
                    await websocket.send_text(
                        json.dumps({
                            "type": "error",
                            "error": "ACCESS_DENIED" if he.status_code == 403 else "MISSION_NOT_FOUND",
                            "code": he.status_code,
                            "detail": he.detail,
                            "ts": now_iso,
                        })
                    )
                    return False
                finally:
                    db.close()

        elif action_name == "approve_action":
            req_id = msg.get("request_id")
            if not req_id:
                await websocket.send_text(
                    json.dumps({
                        "type": "error",
                        "error": "MISSING_REQUEST_ID",
                        "code": 400,
                        "detail": "Action 'approve_action' requires 'request_id'",
                        "ts": now_iso,
                    })
                )
                return False

            from app.nexus.enterprise.gate import approval_store
            granted = bool(msg.get("granted", True))
            mission_id = msg.get("mission_id")

            success, err_code, status_code, *rest = await approval_store.try_consume_approval(
                request_id=req_id,
                approver_ctx=conn.context,
                granted=granted,
                mission_id=mission_id,
            )
            if rest:
                approval_token = rest[0]

            if not success:
                await websocket.send_text(
                    json.dumps({
                        "type": "error",
                        "error": err_code or "APPROVAL_FAILED",
                        "code": status_code or 403,
                        "detail": f"Approval request '{req_id}' rejected: {err_code}",
                        "ts": now_iso,
                    })
                )
                return False

        # 9. Return ack for successfully authorized action frame
        ack_payload = {
            "type": "ack",
            "action": action_name,
            "status": "received",
            "ts": now_iso,
        }
        if approval_token:
            ack_payload["approval_token"] = approval_token

        await websocket.send_text(json.dumps(ack_payload))
        return True


# Global singleton connection manager
ws_manager = TenantConnectionManager()


def extract_ws_token(websocket: WebSocket) -> Tuple[Optional[str], Optional[str], Optional[float], Optional[str]]:
    """
    Extract authentication token securely from Sec-WebSocket-Protocol or Authorization header.

    Security Rules:
    1. Rejects query parameter access tokens (?token=...) to prevent credential leakage
       in reverse proxy access logs, URLs, and browser histories.
    2. Inspects Sec-WebSocket-Protocol and Authorization headers.
    3. Guarantees that raw JWT access tokens are NEVER returned as the negotiated subprotocol.
    4. Negotiates ONLY 'aegiscore.v1' if offered by client; otherwise negotiates None.

    Returns: (token, negotiated_subprotocol, token_exp, error_reason)
    """
    # 1. Strictly reject query parameter tokens
    if websocket.query_params.get("token"):
        return None, None, None, "QUERY_PARAM_TOKEN_REJECTED"

    token: Optional[str] = None
    token_exp: Optional[float] = None
    negotiated_subprotocol: Optional[str] = None

    # 2. Inspect Sec-WebSocket-Protocol header
    subprotocols_header = websocket.headers.get("sec-websocket-protocol", "")
    if subprotocols_header:
        offered = [item.strip() for item in subprotocols_header.split(",") if item.strip()]
        for candidate in offered:
            # Check if candidate is a valid JWT format
            payload = decode_token_payload(candidate)
            if payload is not None:
                token = candidate
                token_exp = payload.get("exp")
                break

        # Backend selects ONLY 'aegiscore.v1' if offered, and NEVER echoes raw JWT
        if "aegiscore.v1" in offered:
            negotiated_subprotocol = "aegiscore.v1"
        else:
            negotiated_subprotocol = None

    # 3. Inspect Authorization header (if no subprotocol token)
    if not token:
        auth_header = websocket.headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            token = auth_header[7:].strip()
            payload = decode_token_payload(token)
            if payload is not None:
                token_exp = payload.get("exp")
            negotiated_subprotocol = None

    if not token:
        return None, None, None, "TOKEN_REQUIRED"

    return token, negotiated_subprotocol, token_exp, None


async def authenticate_and_resolve_ws(
    websocket: WebSocket,
    query_org_id: Optional[str] = None,
    query_ws_id: Optional[str] = None,
    db: Optional[Session] = None,
) -> Tuple[Optional[TenantContext], Optional[str], Optional[float], Optional[str]]:
    """
    Authoritative authentication, Origin validation, and TenantContext resolution for WebSocket handshakes.
    Returns: (TenantContext, negotiated_subprotocol, token_exp, error_reason)
    """
    # 1. Strict Origin Validation across all WebSocket gateways
    origin_ok, origin_err = validate_ws_origin(websocket)
    if not origin_ok:
        return None, None, None, origin_err

    # 2. Secure Token Extraction
    token, negotiated_subprotocol, token_exp, error = extract_ws_token(websocket)
    if error:
        return None, None, None, error

    payload = decode_token_payload(token)
    if not payload:
        return None, None, None, "TOKEN_INVALID"

    username = payload.get("sub")
    if not username:
        return None, None, None, "TOKEN_INVALID"

    own_db = False
    if db is None:
        db = ws_manager.get_db_session()
        own_db = True

    try:
        user = db.query(models.User).filter(models.User.username == username).first()
        if not user or not user.is_active:
            return None, None, None, "USER_INACTIVE"

        # Extract tenant selectors: query params take precedence, then headers
        org_selector = query_org_id or websocket.headers.get("x-organization-id")
        ws_selector = query_ws_id or websocket.headers.get("x-workspace-id")

        if org_selector:
            org_selector = org_selector.strip() or None
        if ws_selector:
            ws_selector = ws_selector.strip() or None

        # Resolve tenant context
        try:
            lifecycle = ContextLifecycle(context_type="websocket")
            ctx = resolve_tenant_context(
                db=db,
                current_user=user,
                org_selector=org_selector,
                ws_selector=ws_selector,
                lifecycle=lifecycle,
            )
            return ctx, negotiated_subprotocol, token_exp, None
        except HTTPException as exc:
            # Case D fallback: If user is an admin without tenant defaults or selectors,
            # allow an un-scoped connection (can receive zero tenant data, for legacy tools/tests)
            if exc.status_code == 400 and user.role == "admin" and not org_selector and not ws_selector:
                unscoped_ctx = TenantContext(
                    user_id=user.id,
                    username=user.username,
                    organization_id=None,
                    workspace_id=None,
                    organization_role=None,
                    workspace_role=None,
                    scope="unscoped",
                    lifecycle=ContextLifecycle(context_type="websocket"),
                )
                return unscoped_ctx, negotiated_subprotocol, token_exp, None

            # Legitimate membership rejection or inactive tenant
            if exc.status_code == 403:
                return None, None, None, "MEMBERSHIP_UNAUTHORIZED"
            return None, None, None, "TENANT_SELECTION_REQUIRED"
    finally:
        if own_db:
            db.close()
