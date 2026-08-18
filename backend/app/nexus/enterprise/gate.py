"""NEXUS Enterprise Security Gate — Human-in-the-Loop approval.

Risk decisions are driven by the RiskClass produced by
:mod:`app.core.exec_gate` (typed argv policy), never by command spelling.

Credential stores (sudo / ssh) cache per-user — a credential supplied for one
user is never reused for another — with TTL expiry.
"""
import asyncio
import time
import uuid
import logging
from typing import Dict, Optional, Tuple
from app.core import config
from app.api.ws import broadcast

logger = logging.getLogger(__name__)


class ApprovalStore:
    def __init__(self):
        self.pending: Dict[str, asyncio.Future] = {}
        self.request_user: Dict[str, str] = {}

    async def request_approval(self, command: str, user: str = "system") -> bool:
        request_id = str(uuid.uuid4())[:8]
        future = asyncio.get_event_loop().create_future()
        self.pending[request_id] = future
        self.request_user[request_id] = user

        logger.info("HITL Approval Required (user=%s): %s", user, command)

        await broadcast("approval_required", {
            "id": request_id,
            "user": user,
            "command": command,
            "timestamp": asyncio.get_event_loop().time()
        })

        try:
            result = await asyncio.wait_for(future, timeout=600)
            return result
        except asyncio.TimeoutError:
            logger.warning("HITL Approval Timed Out for %s", request_id)
            return False
        finally:
            del self.pending[request_id]
            self.request_user.pop(request_id, None)

    def approve(self, request_id: str, granted: bool):
        if request_id in self.pending:
            self.pending[request_id].set_result(granted)


approval_store = ApprovalStore()


class SudoStore:
    """Per-user sudo password cache with TTL. A password is bound to the
    user who was issued the request for it."""

    def __init__(self, ttl: int = 300):
        self.pending: Dict[str, asyncio.Future] = {}
        self.request_user: Dict[str, str] = {}
        self.cached: Dict[str, Tuple[str, float]] = {}
        self._ttl = ttl

    async def request_password(self, reason: str, user: str = "system") -> Optional[str]:
        cached = self.cached.get(user)
        if cached and (time.monotonic() - cached[1]) < self._ttl:
            return cached[0]
        self.cached.pop(user, None)

        request_id = str(uuid.uuid4())[:8]
        future = asyncio.get_event_loop().create_future()
        self.pending[request_id] = future
        self.request_user[request_id] = user

        await broadcast("sudo_password_required", {
            "id": request_id,
            "user": user,
            "reason": reason
        })

        try:
            password = await asyncio.wait_for(future, timeout=120)
            self.cached[user] = (password, time.monotonic())
            return password
        except asyncio.TimeoutError:
            return None
        finally:
            if request_id in self.pending:
                del self.pending[request_id]
            self.request_user.pop(request_id, None)

    def set_password(self, request_id: str, password: str, user: str = "system"):
        owner = self.request_user.get(request_id, user)
        if request_id in self.pending:
            self.pending[request_id].set_result(password)
        self.request_user[request_id] = owner

    def get_cached_password(self, user: str = "system") -> Optional[str]:
        cached = self.cached.get(user)
        if cached and (time.monotonic() - cached[1]) < self._ttl:
            return cached[0]
        return None

    def clear(self, user: Optional[str] = None):
        if user is None:
            self.cached.clear()
        else:
            self.cached.pop(user, None)

    def clear_all(self):
        self.cached.clear()


sudo_store = SudoStore()


class SSHStore:
    """Per-user, per-host credential cache with TTL."""

    def __init__(self, ttl: int = 600):
        self.pending: Dict[str, asyncio.Future] = {}
        self.request_user: Dict[str, str] = {}
        self.host_credentials: Dict[str, Tuple[str, float]] = {}
        self._ttl = ttl

    async def request_credentials(self, host: str, port: int, username: str,
                                  reason: str = "", user: str = "system") -> Optional[str]:
        cache_key = f"{user}|{username}@{host}:{port}"
        cached = self.host_credentials.get(cache_key)
        if cached and (time.monotonic() - cached[1]) < self._ttl:
            return cached[0]
        self.host_credentials.pop(cache_key, None)

        request_id = str(uuid.uuid4())[:8]
        future = asyncio.get_event_loop().create_future()
        self.pending[request_id] = future
        self.request_user[request_id] = user

        await broadcast("ssh_credentials_required", {
            "id": request_id,
            "user": user,
            "host": host,
            "port": port,
            "username": username,
            "reason": reason or f"SSH credentials required for {username}@{host}:{port}",
        })

        try:
            password = await asyncio.wait_for(future, timeout=120)
            self.host_credentials[cache_key] = (password, time.monotonic())
            return password
        except asyncio.TimeoutError:
            return None
        finally:
            if request_id in self.pending:
                del self.pending[request_id]
            self.request_user.pop(request_id, None)

    def set_credentials(self, request_id: str, password: str, user: str = "system"):
        owner = self.request_user.get(request_id, user)
        if request_id in self.pending:
            self.pending[request_id].set_result(password)
        self.request_user[request_id] = owner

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