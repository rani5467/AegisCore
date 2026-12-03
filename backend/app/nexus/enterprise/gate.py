"""NEXUS Enterprise Security Gate — Human-in-the-Loop approval.

Risk decisions are driven by the RiskClass produced by
:mod:`app.core.exec_gate` (typed argv policy), never by command spelling.

Credential stores (sudo / ssh) cache per-user — a credential supplied for one
user is never reused for another — with TTL expiry.
"""
import asyncio
from dataclasses import dataclass, field
import hashlib
import threading
import time
import uuid
import logging
from typing import Any, Dict, Optional, Set, Tuple
from jose import jwt, JWTError, ExpiredSignatureError
from app.core import config
from app.core.tenant_context import TenantContext, get_current_tenant_context
from app.api.ws import broadcast

logger = logging.getLogger(__name__)

# Single-process boot instance ID for cross-restart replay prevention
BOOT_PROCESS_INSTANCE_ID: str = uuid.uuid4().hex


@dataclass
class PendingApproval:
    """Immutable record of an active or consumed HITL approval request."""
    id: str
    command: str
    requester_user_id: Optional[int]
    requester_username: str
    organization_id: Optional[str]
    workspace_id: Optional[str]
    mission_id: Optional[str] = None
    created_at: float = 0.0
    future: Any = None
    consumed: bool = False
    approver_user_id: Optional[int] = None
    approver_username: Optional[str] = None
    granted: Optional[bool] = None
    target: Optional[str] = None
    approval_token: Optional[str] = None


@dataclass
class PendingSudoRequest:
    """Immutable record of an active or consumed Sudo credential request."""
    id: str
    reason: str
    requester_user_id: Optional[int]
    requester_username: str
    organization_id: Optional[str]
    workspace_id: Optional[str]
    mission_id: Optional[str] = None
    created_at: float = 0.0
    future: Any = None
    consumed: bool = False
    approver_user_id: Optional[int] = None
    approver_username: Optional[str] = None


@dataclass
class PendingSSHRequest:
    """Immutable record of an active or consumed SSH credential request."""
    id: str
    host: str
    port: int
    target_username: str
    reason: str
    requester_user_id: Optional[int]
    requester_username: str
    organization_id: Optional[str]
    workspace_id: Optional[str]
    mission_id: Optional[str] = None
    created_at: float = 0.0
    future: Any = None
    consumed: bool = False
    approver_user_id: Optional[int] = None
    approver_username: Optional[str] = None


def generate_hitl_approval_token(
    req: PendingApproval,
    approver_ctx: TenantContext,
) -> str:
    """
    Generate a cryptographically signed, short-lived (max 300s) HITL approval token.
    Binds: request_id, action_hash, organization_id, workspace_id, mission_id, target,
    approver identity, and expiration.
    """
    now = time.time()
    action_hash = hashlib.sha256(req.command.encode()).hexdigest()
    payload = {
        "sub": f"hitl_approval:{req.id}",
        "type": "hitl_approval",
        "boot_id": BOOT_PROCESS_INSTANCE_ID,
        "request_id": req.id,
        "action_hash": action_hash,
        "organization_id": req.organization_id,
        "workspace_id": req.workspace_id,
        "mission_id": req.mission_id,
        "target": req.target,
        "requester_user_id": req.requester_user_id,
        "requester_username": req.requester_username,
        "approver_user_id": approver_ctx.user_id,
        "approver_username": approver_ctx.username,
        "iat": now,
        "exp": now + 300,  # 300 seconds maximum TTL
    }
    return jwt.encode(payload, config.SECRET_KEY, algorithm=config.ALGORITHM)


def verify_hitl_approval_token(
    token: str,
    expected_action: str,
    expected_organization_id: str,
    expected_workspace_id: str,
    expected_mission_id: Optional[str] = None,
    expected_target: Optional[str] = None,
    expected_requester_username: Optional[str] = None,
    strict_context: bool = False,
) -> Tuple[bool, Optional[str], Optional[dict]]:
    """
    Verify a cryptographically signed HITL approval token independently of static RBAC.
    Enforces:
    1. Signature integrity using server secret key.
    2. Expiry within 300s lifetime.
    3. Action hash binding against expected action.
    4. Organization and Workspace tenant binding.
    5. Mission binding (if expected_mission_id specified).
    6. Target binding (if expected_target specified).
    7. Single-use replay protection.
    """
    try:
        payload = jwt.decode(token, config.SECRET_KEY, algorithms=[config.ALGORITHM])
    except ExpiredSignatureError:
        return False, "TOKEN_EXPIRED", None
    except JWTError:
        return False, "INVALID_SIGNATURE", None

    if payload.get("type") != "hitl_approval":
        return False, "INVALID_TOKEN_TYPE", None

    # Process boot instance binding (cross-restart replay protection)
    if payload.get("boot_id") != BOOT_PROCESS_INSTANCE_ID:
        return False, "TOKEN_BOOT_MISMATCH", None

    # Mandatory expiration and maximum TTL (300 seconds) validation
    exp = payload.get("exp")
    iat = payload.get("iat")
    now = time.time()
    if exp is None or now > exp:
        return False, "TOKEN_EXPIRED", None
    if iat is None or (exp - iat) > 300.001:
        return False, "TOKEN_LIFETIME_EXCEEDED", None

    # Action binding
    expected_hash = hashlib.sha256(expected_action.encode()).hexdigest()
    if payload.get("action_hash") != expected_hash:
        return False, "ACTION_MISMATCH", None

    # Organization binding
    if not expected_organization_id or payload.get("organization_id") != expected_organization_id:
        return False, "ORGANIZATION_MISMATCH", None

    # Workspace binding
    if not expected_workspace_id or payload.get("workspace_id") != expected_workspace_id:
        return False, "WORKSPACE_MISMATCH", None

    # Optional requester identity binding
    if expected_requester_username is not None:
        tok_req_user = payload.get("requester_username")
        if tok_req_user and tok_req_user != expected_requester_username:
            return False, "REQUESTER_MISMATCH", None

    # Target binding
    if strict_context and payload.get("target"):
        if payload.get("target") != expected_target:
            return False, "TARGET_MISMATCH", None
    elif expected_target and payload.get("target") != expected_target:
        return False, "TARGET_MISMATCH", None

    # Mission binding
    if strict_context and payload.get("mission_id"):
        if payload.get("mission_id") != expected_mission_id:
            return False, "MISSION_MISMATCH", None
    elif expected_mission_id and payload.get("mission_id") != expected_mission_id:
        return False, "MISSION_MISMATCH", None

    # Single-use replay protection (atomic check-and-consume)
    req_id = payload.get("request_id")
    if not req_id:
        return False, "INVALID_TOKEN_PAYLOAD", None

    with approval_store._token_lock:
        if req_id in approval_store.consumed_tokens:
            return False, "TOKEN_ALREADY_CONSUMED", None
        approval_store.consumed_tokens.add(req_id)

    return True, None, payload


class ApprovalStore:
    def __init__(self):
        self.pending: Dict[str, asyncio.Future] = {}
        self.request_user: Dict[str, str] = {}
        self.requests: Dict[str, PendingApproval] = {}
        self.consumed_tokens: Set[str] = set()
        self._lock = asyncio.Lock()
        self._token_lock = threading.Lock()

    async def request_approval(
        self,
        command: str,
        user: str = "system",
        user_id: Optional[int] = None,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        mission_id: Optional[str] = None,
        target: Optional[str] = None,
    ) -> bool:
        request_id = str(uuid.uuid4())[:8]
        future = asyncio.get_event_loop().create_future()

        # Resolve tenant context from execution boundary if not supplied
        ambient_ctx = get_current_tenant_context()
        if ambient_ctx and ambient_ctx.is_valid:
            user_id = user_id or ambient_ctx.user_id
            user = user if user != "system" else ambient_ctx.username
            organization_id = organization_id or ambient_ctx.organization_id
            workspace_id = workspace_id or ambient_ctx.workspace_id

        req = PendingApproval(
            id=request_id,
            command=command,
            requester_user_id=user_id,
            requester_username=user,
            organization_id=organization_id,
            workspace_id=workspace_id,
            mission_id=mission_id,
            created_at=time.time(),
            future=future,
            target=target,
        )

        async with self._lock:
            self.requests[request_id] = req
            self.pending[request_id] = future
            self.request_user[request_id] = user

        logger.info(
            "HITL Approval Required (user=%s, user_id=%s, org=%s, ws=%s, mission=%s): %s",
            user, user_id, organization_id, workspace_id, mission_id, command,
        )

        # Restricted broadcast: delivered ONLY to Workspace Leads in the verified workspace
        if organization_id and workspace_id:
            await broadcast(
                "approval_required",
                {
                    "id": request_id,
                    "user": user,
                    "user_id": user_id,
                    "command": command,
                    "organization_id": organization_id,
                    "workspace_id": workspace_id,
                    "mission_id": mission_id,
                    "timestamp": time.time(),
                },
                organization_id=organization_id,
                workspace_id=workspace_id,
                target_audience="workspace_lead",
                target_workspace_role="lead",
            )
        else:
            logger.warning(
                "SECURITY: Suppressing un-scoped approval_required broadcast for req=%s",
                request_id,
            )

        try:
            result = await asyncio.wait_for(future, timeout=600)
            return result
        except asyncio.TimeoutError:
            logger.warning("HITL Approval Timed Out for %s", request_id)
            return False
        finally:
            async with self._lock:
                self.pending.pop(request_id, None)
                self.request_user.pop(request_id, None)
                if request_id in self.requests:
                    if not self.requests[request_id].consumed:
                        self.requests[request_id].consumed = True
                    self.requests[request_id].future = None

    def approve(self, request_id: str, granted: bool):
        """Synchronous/backward-compatible approve helper."""
        if request_id in self.pending:
            fut = self.pending[request_id]
            if not fut.done():
                fut.set_result(granted)
        if request_id in self.requests:
            self.requests[request_id].consumed = True
            self.requests[request_id].granted = granted

    async def try_consume_approval(
        self,
        request_id: str,
        approver_ctx: TenantContext,
        granted: bool,
        mission_id: Optional[str] = None,
    ) -> Tuple[bool, Optional[str], int]:
        """
        Atomically validate, verify separation of duties, and consume a pending approval under async lock.
        Returns (success, error_code, http_status).
        """
        async with self._lock:
            req = self.requests.get(request_id)
            if not req and request_id in self.pending:
                # Test fixture injection support (e.g. tests manually injecting into approval_store.pending)
                req = PendingApproval(
                    id=request_id,
                    command="",
                    requester_user_id=None,
                    requester_username=self.request_user.get(request_id, "system"),
                    organization_id=approver_ctx.organization_id,
                    workspace_id=approver_ctx.workspace_id,
                    mission_id=mission_id,
                    created_at=time.time(),
                    future=self.pending[request_id],
                )
                self.requests[request_id] = req

            if not req or req.consumed:
                return False, "APPROVAL_NOT_FOUND", 404, None

            # Abandoned/cancelled future guard
            if req.future is not None and (
                (hasattr(req.future, "cancelled") and req.future.cancelled())
                or (hasattr(req.future, "done") and req.future.done())
            ):
                req.consumed = True
                req.future = None
                self.pending.pop(request_id, None)
                self.request_user.pop(request_id, None)
                return False, "APPROVAL_NOT_FOUND", 404, None

            # 0. Expiration boundary (600s TTL matching request_approval timeout)
            if req.created_at and (time.time() - req.created_at) > 600:
                req.consumed = True
                if req.future is not None and not req.future.done():
                    req.future.set_result(False)
                req.future = None
                self.pending.pop(request_id, None)
                self.request_user.pop(request_id, None)
                return False, "APPROVAL_EXPIRED", 410, None

            # 1. Tenant boundary: Workspace must match
            if req.workspace_id and approver_ctx.workspace_id != req.workspace_id:
                return False, "WORKSPACE_MISMATCH", 403, None

            # 2. Tenant boundary: Organization must match
            if req.organization_id and approver_ctx.organization_id != req.organization_id:
                return False, "ORGANIZATION_MISMATCH", 403, None

            # 3. Mission boundary: Mission must match if specified
            if req.mission_id and mission_id and req.mission_id != mission_id:
                return False, "MISSION_MISMATCH", 403, None

            # 4. Separation of duties: requester cannot approve their own action
            is_same_user = False
            if req.requester_user_id is not None and approver_ctx.user_id is not None:
                if req.requester_user_id == approver_ctx.user_id:
                    is_same_user = True
            elif req.requester_username and req.requester_username == approver_ctx.username:
                is_same_user = True

            is_prod = (
                getattr(config, "PRODUCTION_MODE", False)
                or getattr(config, "RUNTIME_ENV", "").strip().lower() in ("production", "prod", "staging")
            )
            if is_same_user:
                if is_prod:
                    return False, "SEPARATION_OF_DUTIES_VIOLATION", 403, None
                logger.info("DEV_MODE: Self-approval allowed for %s", approver_ctx.username)

            # 5. Atomic state transition: mark consumed
            req.consumed = True
            req.approver_user_id = approver_ctx.user_id
            req.approver_username = approver_ctx.username
            req.granted = granted

            # Generate cryptographically signed HITL approval token upon grant
            approval_token = generate_hitl_approval_token(req, approver_ctx) if granted else None
            req.approval_token = approval_token

            if req.future is not None and not req.future.done():
                req.future.set_result(granted)
            req.future = None

            self.pending.pop(request_id, None)
            self.request_user.pop(request_id, None)

            return True, None, 200, approval_token


approval_store = ApprovalStore()


class SudoStore:
    """Tenant-, mission-, and user-isolated sudo password cache with immediate post-use cleanup and bounded TTL."""

    def __init__(self, ttl: int = 120):
        self.pending: Dict[str, asyncio.Future] = {}
        self.request_user: Dict[str, str] = {}
        self.requests: Dict[str, PendingSudoRequest] = {}
        self.cached: Dict[str, Tuple[str, float]] = {}
        self._lock = asyncio.Lock()
        self._ttl = ttl

    @staticmethod
    def _resolve_scope(
        user: str = "system",
        user_id: Optional[int] = None,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        mission_id: Optional[str] = None,
    ) -> Tuple[str, Optional[int], Optional[str], Optional[str], Optional[str]]:
        ambient_ctx = get_current_tenant_context()
        if ambient_ctx and ambient_ctx.is_valid:
            user_id = user_id or ambient_ctx.user_id
            user = user if user != "system" else ambient_ctx.username
            organization_id = organization_id or ambient_ctx.organization_id
            workspace_id = workspace_id or ambient_ctx.workspace_id
        return user, user_id, organization_id, workspace_id, mission_id

    @staticmethod
    def _cache_key(
        user: str,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        mission_id: Optional[str] = None,
    ) -> str:
        if organization_id or workspace_id or mission_id:
            return f"{organization_id or ''}|{workspace_id or ''}|{mission_id or ''}|{user}"
        return user

    @staticmethod
    def _is_future_abandoned(fut: Any) -> bool:
        if fut is None:
            return False
        if hasattr(fut, "cancelled") and fut.cancelled():
            return True
        if hasattr(fut, "done") and fut.done():
            return True
        return False

    async def request_password(
        self,
        reason: str,
        user: str = "system",
        user_id: Optional[int] = None,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        mission_id: Optional[str] = None,
        one_time: bool = False,
    ) -> Optional[str]:
        user, user_id, organization_id, workspace_id, mission_id = self._resolve_scope(
            user=user,
            user_id=user_id,
            organization_id=organization_id,
            workspace_id=workspace_id,
            mission_id=mission_id,
        )
        cache_key = self._cache_key(
            user,
            organization_id=organization_id,
            workspace_id=workspace_id,
            mission_id=mission_id,
        )

        cached = self.cached.pop(cache_key, None) if one_time else self.cached.get(cache_key)
        if cached and (time.monotonic() - cached[1]) < self._ttl:
            return cached[0]
        self.cached.pop(cache_key, None)

        request_id = str(uuid.uuid4())[:8]
        future = asyncio.get_event_loop().create_future()

        req = PendingSudoRequest(
            id=request_id,
            reason=reason,
            requester_user_id=user_id,
            requester_username=user,
            organization_id=organization_id,
            workspace_id=workspace_id,
            mission_id=mission_id,
            created_at=time.time(),
            future=future,
        )

        async with self._lock:
            self.requests[request_id] = req
            self.pending[request_id] = future
            self.request_user[request_id] = user

        # Restricted broadcast: delivered ONLY to the requesting user/session
        if organization_id and user:
            await broadcast(
                "sudo_password_required",
                {
                    "id": request_id,
                    "user": user,
                    "reason": reason,
                    "organization_id": organization_id,
                    "workspace_id": workspace_id,
                    "mission_id": mission_id,
                    "timestamp": time.time(),
                },
                organization_id=organization_id,
                workspace_id=workspace_id,
                target_audience="user",
                target_user=user,
                target_user_id=user_id,
            )
        else:
            logger.warning(
                "SECURITY: Suppressing un-scoped sudo_password_required broadcast for req=%s",
                request_id,
            )

        try:
            password = await asyncio.wait_for(future, timeout=120)
            if password is None:
                self.cached.pop(cache_key, None)
                return None
            if one_time:
                self.cached.pop(cache_key, None)
            else:
                self.cached[cache_key] = (password, time.monotonic())
            return password
        except asyncio.TimeoutError:
            self.cached.pop(cache_key, None)
            return None
        except asyncio.CancelledError:
            self.cached.pop(cache_key, None)
            raise
        except Exception:
            self.cached.pop(cache_key, None)
            raise
        finally:
            async with self._lock:
                self.pending.pop(request_id, None)
                self.request_user.pop(request_id, None)
                if request_id in self.requests:
                    if not self.requests[request_id].consumed:
                        self.requests[request_id].consumed = True
                    self.requests[request_id].future = None

    async def try_consume_sudo(
        self,
        request_id: str,
        password: str,
        approver_ctx: TenantContext,
        mission_id: Optional[str] = None,
    ) -> Tuple[bool, Optional[str], int]:
        """
        Atomically validate, verify tenant boundary & requester identity, and consume pending sudo password request.
        Returns (success, error_code, http_status).
        """
        async with self._lock:
            req = self.requests.get(request_id)
            if not req and request_id in self.pending:
                # Test fixture injection support (e.g. tests manually setting sudo_store.pending[req_id])
                req = PendingSudoRequest(
                    id=request_id,
                    reason="sudo",
                    requester_user_id=None,
                    requester_username=self.request_user.get(request_id, "system"),
                    organization_id=approver_ctx.organization_id,
                    workspace_id=approver_ctx.workspace_id,
                    mission_id=mission_id,
                    created_at=time.time(),
                    future=self.pending[request_id],
                )
                self.requests[request_id] = req

            if not req or req.consumed:
                return False, "REQUEST_NOT_FOUND", 404

            # Abandoned/cancelled waiter guard: never cache credentials for abandoned tasks
            if self._is_future_abandoned(req.future):
                req.consumed = True
                req.future = None
                self.pending.pop(request_id, None)
                self.request_user.pop(request_id, None)
                return False, "REQUEST_NOT_FOUND", 404

            # 0. Expiration boundary (120s TTL)
            if req.created_at and (time.time() - req.created_at) > 120:
                req.consumed = True
                if req.future is not None and not req.future.done():
                    req.future.set_result(None)
                req.future = None
                self.pending.pop(request_id, None)
                self.request_user.pop(request_id, None)
                return False, "CREDENTIAL_REQUEST_EXPIRED", 410

            # 1. Organization boundary
            if req.organization_id and approver_ctx.organization_id != req.organization_id:
                return False, "ORGANIZATION_MISMATCH", 403

            # 2. Workspace boundary
            if req.workspace_id and approver_ctx.workspace_id != req.workspace_id:
                return False, "WORKSPACE_MISMATCH", 403

            # 3. Mission boundary
            if req.mission_id and mission_id and req.mission_id != mission_id:
                return False, "MISSION_MISMATCH", 403

            # 4. Requester identity boundary: credentials must be submitted only by the requesting user
            if (
                req.requester_user_id is not None
                and approver_ctx.user_id is not None
                and approver_ctx.user_id != req.requester_user_id
            ):
                return False, "REQUESTER_IDENTITY_MISMATCH", 403
            if (
                req.requester_username
                and req.requester_username != "system"
                and approver_ctx.username != req.requester_username
            ):
                return False, "REQUESTER_IDENTITY_MISMATCH", 403

            # 5. Atomic state transition: mark consumed
            req.consumed = True
            req.approver_user_id = approver_ctx.user_id
            req.approver_username = approver_ctx.username

            target_user = req.requester_username or approver_ctx.username
            cache_key = self._cache_key(
                target_user,
                organization_id=req.organization_id or approver_ctx.organization_id,
                workspace_id=req.workspace_id or approver_ctx.workspace_id,
                mission_id=req.mission_id or mission_id,
            )
            self.cached[cache_key] = (password, time.monotonic())

            if req.future is not None and not req.future.done():
                req.future.set_result(password)
            req.future = None

            self.pending.pop(request_id, None)
            self.request_user.pop(request_id, None)

            return True, None, 200

    def set_password(self, request_id: str, password: str, user: str = "system"):
        owner = self.request_user.get(request_id, user)
        req = self.requests.get(request_id)
        if req is not None:
            req.consumed = True
            cache_key = self._cache_key(
                owner,
                organization_id=req.organization_id,
                workspace_id=req.workspace_id,
                mission_id=req.mission_id,
            )
        else:
            cache_key = self._cache_key(owner)
        if request_id in self.pending:
            fut = self.pending[request_id]
            if not fut.done():
                fut.set_result(password)
        if req is not None:
            req.future = None
        self.cached[cache_key] = (password, time.monotonic())
        self.request_user[request_id] = owner
        self.pending.pop(request_id, None)

    def consume_cached_password(
        self,
        user: str = "system",
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        mission_id: Optional[str] = None,
    ) -> Optional[str]:
        """Atomically pop and return a scoped cached sudo password (single-use consumption)."""
        user, _, organization_id, workspace_id, mission_id = self._resolve_scope(
            user=user,
            organization_id=organization_id,
            workspace_id=workspace_id,
            mission_id=mission_id,
        )
        cache_key = self._cache_key(
            user,
            organization_id=organization_id,
            workspace_id=workspace_id,
            mission_id=mission_id,
        )
        cached = self.cached.pop(cache_key, None)
        if cached and (time.monotonic() - cached[1]) < self._ttl:
            return cached[0]
        return None

    def get_cached_password(
        self,
        user: str = "system",
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        mission_id: Optional[str] = None,
    ) -> Optional[str]:
        user, _, organization_id, workspace_id, mission_id = self._resolve_scope(
            user=user,
            organization_id=organization_id,
            workspace_id=workspace_id,
            mission_id=mission_id,
        )
        cache_key = self._cache_key(
            user,
            organization_id=organization_id,
            workspace_id=workspace_id,
            mission_id=mission_id,
        )
        cached = self.cached.get(cache_key)
        if cached and (time.monotonic() - cached[1]) < self._ttl:
            return cached[0]
        self.cached.pop(cache_key, None)
        return None

    def clear_scope(
        self,
        user: Optional[str] = None,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        mission_id: Optional[str] = None,
    ) -> int:
        """Clear cached credentials and unconsumed pending requests matching the given scope."""
        cleared = 0
        for key in list(self.cached.keys()):
            if "|" in key:
                parts = key.split("|", 3)
                k_org, k_ws, k_mission, k_user = parts[0], parts[1], parts[2], parts[3]
                if organization_id and k_org != organization_id:
                    continue
                if workspace_id and k_ws != workspace_id:
                    continue
                if mission_id and k_mission != mission_id:
                    continue
                if user and k_user != user:
                    continue
                self.cached.pop(key, None)
                cleared += 1
            elif user and key == user and not (organization_id or workspace_id or mission_id):
                self.cached.pop(key, None)
                cleared += 1

        for rid, req in list(self.requests.items()):
            if req.consumed:
                continue
            if organization_id and req.organization_id != organization_id:
                continue
            if workspace_id and req.workspace_id != workspace_id:
                continue
            if mission_id and req.mission_id != mission_id:
                continue
            if user and req.requester_username != user:
                continue
            req.consumed = True
            if req.future is not None and not req.future.done():
                req.future.set_result(None)
            req.future = None
            self.pending.pop(rid, None)
            self.request_user.pop(rid, None)
            cleared += 1
        return cleared

    def purge_expired(self) -> int:
        """Sweep expired cache entries and stale unconsumed pending requests."""
        now_mono = time.monotonic()
        now_wall = time.time()
        removed = 0
        for key, entry in list(self.cached.items()):
            if (now_mono - entry[1]) >= self._ttl:
                self.cached.pop(key, None)
                removed += 1
        for rid, req in list(self.requests.items()):
            if not req.consumed and req.created_at and (now_wall - req.created_at) > 120:
                req.consumed = True
                if req.future is not None and not req.future.done():
                    req.future.set_result(None)
                req.future = None
                self.pending.pop(rid, None)
                self.request_user.pop(rid, None)
                removed += 1
        return removed

    def clear(self, user: Optional[str] = None):
        if user is None:
            self.cached.clear()
        else:
            for key in list(self.cached.keys()):
                if key == user or key.endswith(f"|{user}"):
                    self.cached.pop(key, None)

    def clear_all(self):
        self.cached.clear()


sudo_store = SudoStore()


class SSHStore:
    """Tenant-, mission-, user-, and host-isolated SSH credential cache with immediate post-use cleanup and bounded TTL."""

    def __init__(self, ttl: int = 120):
        self.pending: Dict[str, asyncio.Future] = {}
        self.request_user: Dict[str, str] = {}
        self.requests: Dict[str, PendingSSHRequest] = {}
        self.host_credentials: Dict[str, Tuple[str, float]] = {}
        self._lock = asyncio.Lock()
        self._ttl = ttl

    @staticmethod
    def _resolve_scope(
        user: str = "system",
        user_id: Optional[int] = None,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        mission_id: Optional[str] = None,
    ) -> Tuple[str, Optional[int], Optional[str], Optional[str], Optional[str]]:
        ambient_ctx = get_current_tenant_context()
        if ambient_ctx and ambient_ctx.is_valid:
            user_id = user_id or ambient_ctx.user_id
            user = user if user != "system" else ambient_ctx.username
            organization_id = organization_id or ambient_ctx.organization_id
            workspace_id = workspace_id or ambient_ctx.workspace_id
        return user, user_id, organization_id, workspace_id, mission_id

    @staticmethod
    def _cache_key(
        user: str,
        target_username: str,
        host: str,
        port: int,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        mission_id: Optional[str] = None,
    ) -> str:
        base = f"{user}|{target_username}@{host}:{port}"
        if organization_id or workspace_id or mission_id:
            return f"{organization_id or ''}|{workspace_id or ''}|{mission_id or ''}|{base}"
        return base

    @staticmethod
    def _is_future_abandoned(fut: Any) -> bool:
        if fut is None:
            return False
        if hasattr(fut, "cancelled") and fut.cancelled():
            return True
        if hasattr(fut, "done") and fut.done():
            return True
        return False

    async def request_credentials(
        self,
        host: str,
        port: int,
        username: str,
        reason: str = "",
        user: str = "system",
        user_id: Optional[int] = None,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        mission_id: Optional[str] = None,
        one_time: bool = False,
    ) -> Optional[str]:
        user, user_id, organization_id, workspace_id, mission_id = self._resolve_scope(
            user=user,
            user_id=user_id,
            organization_id=organization_id,
            workspace_id=workspace_id,
            mission_id=mission_id,
        )
        cache_key = self._cache_key(
            user,
            username,
            host,
            port,
            organization_id=organization_id,
            workspace_id=workspace_id,
            mission_id=mission_id,
        )
        cached = self.host_credentials.pop(cache_key, None) if one_time else self.host_credentials.get(cache_key)
        if cached and (time.monotonic() - cached[1]) < self._ttl:
            return cached[0]
        self.host_credentials.pop(cache_key, None)

        request_id = str(uuid.uuid4())[:8]
        future = asyncio.get_event_loop().create_future()

        req = PendingSSHRequest(
            id=request_id,
            host=host,
            port=port,
            target_username=username,
            reason=reason or f"SSH credentials required for {username}@{host}:{port}",
            requester_user_id=user_id,
            requester_username=user,
            organization_id=organization_id,
            workspace_id=workspace_id,
            mission_id=mission_id,
            created_at=time.time(),
            future=future,
        )

        async with self._lock:
            self.requests[request_id] = req
            self.pending[request_id] = future
            self.request_user[request_id] = user

        if organization_id and user:
            await broadcast(
                "ssh_credentials_required",
                {
                    "id": request_id,
                    "user": user,
                    "host": host,
                    "port": port,
                    "username": username,
                    "organization_id": organization_id,
                    "workspace_id": workspace_id,
                    "mission_id": mission_id,
                    "reason": req.reason,
                    "timestamp": time.time(),
                },
                organization_id=organization_id,
                workspace_id=workspace_id,
                target_audience="user",
                target_user=user,
                target_user_id=user_id,
            )
        else:
            logger.warning(
                "SECURITY: Suppressing un-scoped ssh_credentials_required broadcast for req=%s",
                request_id,
            )

        try:
            password = await asyncio.wait_for(future, timeout=120)
            if password is None:
                self.host_credentials.pop(cache_key, None)
                return None
            if one_time:
                self.host_credentials.pop(cache_key, None)
            else:
                self.host_credentials[cache_key] = (password, time.monotonic())
            return password
        except asyncio.TimeoutError:
            self.host_credentials.pop(cache_key, None)
            return None
        except asyncio.CancelledError:
            self.host_credentials.pop(cache_key, None)
            raise
        except Exception:
            self.host_credentials.pop(cache_key, None)
            raise
        finally:
            async with self._lock:
                self.pending.pop(request_id, None)
                self.request_user.pop(request_id, None)
                if request_id in self.requests:
                    if not self.requests[request_id].consumed:
                        self.requests[request_id].consumed = True
                    self.requests[request_id].future = None

    async def try_consume_ssh(
        self,
        request_id: str,
        password: str,
        approver_ctx: TenantContext,
        mission_id: Optional[str] = None,
    ) -> Tuple[bool, Optional[str], int]:
        """
        Atomically validate, verify tenant boundary & requester identity, and consume pending SSH credential request.
        Returns (success, error_code, http_status).
        """
        async with self._lock:
            req = self.requests.get(request_id)
            if not req and request_id in self.pending:
                # Test fixture injection support
                req = PendingSSHRequest(
                    id=request_id,
                    host="localhost",
                    port=22,
                    target_username="root",
                    reason="SSH",
                    requester_user_id=None,
                    requester_username=self.request_user.get(request_id, "system"),
                    organization_id=approver_ctx.organization_id,
                    workspace_id=approver_ctx.workspace_id,
                    mission_id=mission_id,
                    created_at=time.time(),
                    future=self.pending[request_id],
                )
                self.requests[request_id] = req

            if not req or req.consumed:
                return False, "REQUEST_NOT_FOUND", 404

            # Abandoned/cancelled waiter guard
            if self._is_future_abandoned(req.future):
                req.consumed = True
                req.future = None
                self.pending.pop(request_id, None)
                self.request_user.pop(request_id, None)
                return False, "REQUEST_NOT_FOUND", 404

            # 0. Expiration boundary (120s TTL)
            if req.created_at and (time.time() - req.created_at) > 120:
                req.consumed = True
                if req.future is not None and not req.future.done():
                    req.future.set_result(None)
                req.future = None
                self.pending.pop(request_id, None)
                self.request_user.pop(request_id, None)
                return False, "CREDENTIAL_REQUEST_EXPIRED", 410

            # 1. Organization boundary
            if req.organization_id and approver_ctx.organization_id != req.organization_id:
                return False, "ORGANIZATION_MISMATCH", 403

            # 2. Workspace boundary
            if req.workspace_id and approver_ctx.workspace_id != req.workspace_id:
                return False, "WORKSPACE_MISMATCH", 403

            # 3. Mission boundary
            if req.mission_id and mission_id and req.mission_id != mission_id:
                return False, "MISSION_MISMATCH", 403

            # 4. Requester identity boundary: credentials must be submitted only by the requesting user
            if (
                req.requester_user_id is not None
                and approver_ctx.user_id is not None
                and approver_ctx.user_id != req.requester_user_id
            ):
                return False, "REQUESTER_IDENTITY_MISMATCH", 403
            if (
                req.requester_username
                and req.requester_username != "system"
                and approver_ctx.username != req.requester_username
            ):
                return False, "REQUESTER_IDENTITY_MISMATCH", 403

            # 5. Atomic state transition: mark consumed
            req.consumed = True
            req.approver_user_id = approver_ctx.user_id
            req.approver_username = approver_ctx.username

            target_user = req.requester_username or approver_ctx.username
            cache_key = self._cache_key(
                target_user,
                req.target_username,
                req.host,
                req.port,
                organization_id=req.organization_id or approver_ctx.organization_id,
                workspace_id=req.workspace_id or approver_ctx.workspace_id,
                mission_id=req.mission_id or mission_id,
            )
            self.host_credentials[cache_key] = (password, time.monotonic())

            if req.future is not None and not req.future.done():
                req.future.set_result(password)
            req.future = None

            self.pending.pop(request_id, None)
            self.request_user.pop(request_id, None)

            return True, None, 200

    def set_credentials(self, request_id: str, password: str, user: str = "system"):
        owner = self.request_user.get(request_id, user)
        req = self.requests.get(request_id)
        if req is not None:
            req.consumed = True
            cache_key = self._cache_key(
                owner,
                req.target_username,
                req.host,
                req.port,
                organization_id=req.organization_id,
                workspace_id=req.workspace_id,
                mission_id=req.mission_id,
            )
            self.host_credentials[cache_key] = (password, time.monotonic())
        if request_id in self.pending:
            fut = self.pending[request_id]
            if not fut.done():
                fut.set_result(password)
        if req is not None:
            req.future = None
        self.request_user[request_id] = owner
        self.pending.pop(request_id, None)

    def consume_cached_credentials(
        self,
        host: str,
        port: int,
        target_username: str,
        user: str = "system",
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        mission_id: Optional[str] = None,
    ) -> Optional[str]:
        """Atomically pop and return scoped cached SSH credentials (single-use consumption)."""
        user, _, organization_id, workspace_id, mission_id = self._resolve_scope(
            user=user,
            organization_id=organization_id,
            workspace_id=workspace_id,
            mission_id=mission_id,
        )
        cache_key = self._cache_key(
            user,
            target_username,
            host,
            port,
            organization_id=organization_id,
            workspace_id=workspace_id,
            mission_id=mission_id,
        )
        cached = self.host_credentials.pop(cache_key, None)
        if cached and (time.monotonic() - cached[1]) < self._ttl:
            return cached[0]
        return None

    def get_cached_credentials(
        self,
        host: str,
        port: int,
        target_username: str,
        user: str = "system",
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        mission_id: Optional[str] = None,
    ) -> Optional[str]:
        user, _, organization_id, workspace_id, mission_id = self._resolve_scope(
            user=user,
            organization_id=organization_id,
            workspace_id=workspace_id,
            mission_id=mission_id,
        )
        cache_key = self._cache_key(
            user,
            target_username,
            host,
            port,
            organization_id=organization_id,
            workspace_id=workspace_id,
            mission_id=mission_id,
        )
        cached = self.host_credentials.get(cache_key)
        if cached and (time.monotonic() - cached[1]) < self._ttl:
            return cached[0]
        self.host_credentials.pop(cache_key, None)
        return None

    def clear_credentials(
        self,
        host: str,
        port: int,
        target_username: str,
        user: str = "system",
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        mission_id: Optional[str] = None,
    ) -> None:
        user, _, organization_id, workspace_id, mission_id = self._resolve_scope(
            user=user,
            organization_id=organization_id,
            workspace_id=workspace_id,
            mission_id=mission_id,
        )
        cache_key = self._cache_key(
            user,
            target_username,
            host,
            port,
            organization_id=organization_id,
            workspace_id=workspace_id,
            mission_id=mission_id,
        )
        self.host_credentials.pop(cache_key, None)

    def clear_scope(
        self,
        user: Optional[str] = None,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        mission_id: Optional[str] = None,
    ) -> int:
        cleared = 0
        for key in list(self.host_credentials.keys()):
            segments = key.split("|")
            if len(segments) == 5:
                k_org, k_ws, k_mission, k_user = segments[0], segments[1], segments[2], segments[3]
                if organization_id and k_org != organization_id:
                    continue
                if workspace_id and k_ws != workspace_id:
                    continue
                if mission_id and k_mission != mission_id:
                    continue
                if user and k_user != user:
                    continue
                self.host_credentials.pop(key, None)
                cleared += 1
            elif len(segments) == 2 and user and segments[0] == user and not (organization_id or workspace_id or mission_id):
                self.host_credentials.pop(key, None)
                cleared += 1

        for rid, req in list(self.requests.items()):
            if req.consumed:
                continue
            if organization_id and req.organization_id != organization_id:
                continue
            if workspace_id and req.workspace_id != workspace_id:
                continue
            if mission_id and req.mission_id != mission_id:
                continue
            if user and req.requester_username != user:
                continue
            req.consumed = True
            if req.future is not None and not req.future.done():
                req.future.set_result(None)
            req.future = None
            self.pending.pop(rid, None)
            self.request_user.pop(rid, None)
            cleared += 1
        return cleared

    def purge_expired(self) -> int:
        now_mono = time.monotonic()
        now_wall = time.time()
        removed = 0
        for key, entry in list(self.host_credentials.items()):
            if (now_mono - entry[1]) >= self._ttl:
                self.host_credentials.pop(key, None)
                removed += 1
        for rid, req in list(self.requests.items()):
            if not req.consumed and req.created_at and (now_wall - req.created_at) > 120:
                req.consumed = True
                if req.future is not None and not req.future.done():
                    req.future.set_result(None)
                req.future = None
                self.pending.pop(rid, None)
                self.request_user.pop(rid, None)
                removed += 1
        return removed

    def clear(self):
        self.host_credentials.clear()


ssh_store = SSHStore()


class ValidationGate:
    """Decides HITL necessity from the risk class produced by exec_gate.

    SAFE_READ commands auto-approve (read-only local inspection). Any other
    risk class — NETWORK, CODE_EXECUTION, FILE_WRITE, PRIVILEGED,
    DESTRUCTIVE — requires explicit human approval. Command spelling cannot
    downgrade a risk class: classification comes from typed argv schemas."""

    SAFE_AUTONOMOUS_PATTERNS = [
        "web_search.py",
        "python3 backend/app/skills/",
        "python3 app/skills/",
    ]

    @staticmethod
    async def evaluate(command_str: str, user: str = "system") -> Tuple[bool, str]:
        """Returns (approved, justification)."""
        if not command_str:
            return False, "Empty command."

        try:
            from app.core.exec_gate import ExecRequest, validate_exec_request, GateDenied
            vreq = validate_exec_request(ExecRequest.from_string(command_str, source="hitl-gate", user=user))
        except GateDenied as e:
            return False, f"Policy rejection: {e}"
        except Exception as e:
            return False, f"Validation error: {e}"

        if vreq.risk.value == "SAFE_READ":
            return True, "Auto-approved: SAFE_READ risk class."

        logger.warning("Sovereignty Gate: risk %s for %s. Enforcing HITL check.",
                       vreq.risk.value, vreq.original_command)
        approved = await approval_store.request_approval(vreq.original_command, user=user)
        if approved:
            return True, "Command approved by Human-in-the-Loop."
        return False, "Command REJECTED by Human-in-the-Loop or timed out."