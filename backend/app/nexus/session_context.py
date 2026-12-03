"""Execution Context, Session Lifecycle, and Capability Routing Models for AegisCore.

Provides structured session lifecycle management and capability transport routing without command name lists.
"""

from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class ExecutionContext(str, Enum):
    LOCAL = "LOCAL"
    REMOTE_SSH = "REMOTE_SSH"
    REMOTE_WINRM = "REMOTE_WINRM"
    CONTAINER = "CONTAINER"
    SANDBOX = "SANDBOX"
    WEB = "WEB"


class SessionState(str, Enum):
    NO_SESSION = "NO_SESSION"
    CREDENTIALS_AVAILABLE = "CREDENTIALS_AVAILABLE"
    CONNECTING = "CONNECTING"
    AUTHENTICATED = "AUTHENTICATED"
    DISCONNECTED = "DISCONNECTED"
    AUTH_FAILURE = "AUTH_FAILURE"


class AuthenticatedSession(BaseModel):
    session_id: str
    asset_id: str
    transport: str = "SSH"
    host: str
    port: int = 22
    authenticated_user: str = ""
    privilege_level: str = "user"
    state: SessionState = SessionState.NO_SESSION
    credentials: Dict[str, Any] = Field(default_factory=dict)
    last_active: float = 0.0

    def mark_connecting(self) -> None:
        self.state = SessionState.CONNECTING

    def mark_authenticated(self) -> None:
        self.state = SessionState.AUTHENTICATED

    def mark_failed(self) -> None:
        self.state = SessionState.AUTH_FAILURE

    def mark_disconnected(self) -> None:
        self.state = SessionState.DISCONNECTED


class CapabilityRequest(BaseModel):
    capability_id: str
    execution_context: ExecutionContext = ExecutionContext.LOCAL
    transport: str = "LOCAL"
    session_id: Optional[str] = None
    command_intent: str = ""
    argv: List[str] = Field(default_factory=list)


class SSHTransportAdapter:
    """Adapts CapabilityRequests requiring REMOTE_SSH execution context into
    valid SSH transport invocations using the active session credentials."""

    @staticmethod
    def adapt_request(req: CapabilityRequest, session: AuthenticatedSession) -> List[str]:
        if req.execution_context != ExecutionContext.REMOTE_SSH:
            return req.argv

        if session.state != SessionState.AUTHENTICATED and session.state != SessionState.CREDENTIALS_AVAILABLE:
            raise ValueError(f"Cannot execute REMOTE_SSH capability: session state is {session.state.value}")

        raw_cmd = " ".join(req.argv) if req.argv else req.command_intent
        password = session.credentials.get("password") or ""
        user = session.authenticated_user
        host = session.host
        port = session.port or 22

        if password:
            ssh_argv = [
                "sshpass",
                "-p",
                password,
                "ssh",
                "-tt",
                "-o",
                "StrictHostKeyChecking=no",
                "-p",
                str(port),
                f"{user}@{host}" if user else host,
                raw_cmd,
            ]
        else:
            ssh_argv = [
                "ssh",
                "-tt",
                "-o",
                "StrictHostKeyChecking=no",
                "-p",
                str(port),
                f"{user}@{host}" if user else host,
                raw_cmd,
            ]
        return ssh_argv
