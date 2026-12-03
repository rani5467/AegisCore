"""Additive hardening: structured authentication context and token propagation.

RULE: Raw secrets (JWT, bearer tokens, cookies) live ONLY in state.token_vault
(which is exclude=True and never exposed to the LLM or serialization).
The planner and state telemetry interact only with secure references:
AUTH_CONTEXT: {host, port, account_reference, role, token_reference, ...}
"""
from __future__ import annotations

import json
import logging
import re
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)

# JWT / Bearer / Auth Token regexes
_JWT_PATTERN = re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")
_JSON_TOKEN_RE = re.compile(
    r"""(?:"access_token"|"token"|"bearerToken"|"id_token"|"jwt"|"authToken")\s*:\s*"([A-Za-z0-9_\-\.]{16,2000})" """,
    re.VERBOSE,
)
_SET_COOKIE_RE = re.compile(r"""(?:set-cookie:\s*|cookie:\s*)([A-Za-z0-9_\.\-]+=[A-Za-z0-9_\-\.%~]+)""", re.I)
_USER_EMAIL_RE = re.compile(r"""(?:"umail"|"email"|"username"|"user")\s*:\s*"([^"\\]+)""", re.I)
_ROLE_RE = re.compile(r"""(?:"role"|"roleName")\s*:\s*"([^"\\]+)""", re.I)

# Authentication lifecycle states (Fix #6)
AUTH_STATE_NO_AUTH = "NO_AUTH"
AUTH_STATE_AVAILABLE = "AVAILABLE"
AUTH_STATE_ATTACHED = "ATTACHED"
AUTH_STATE_REJECTED = "REJECTED"
AUTH_STATE_EXPIRED = "EXPIRED"
AUTH_STATE_INVALID = "INVALID"

_LOOPBACK_ALIASES = {"127.0.0.1", "localhost", "localhost.localdomain", "::1"}


def _extract_jwt_exp(token: str) -> Optional[float]:
    """Safely decode JWT payload and extract 'exp' timestamp without external dependencies."""
    if not token or "." not in token:
        return None
    parts = token.split(".")
    if len(parts) < 2:
        return None
    try:
        import base64
        payload_b64 = parts[1]
        rem = len(payload_b64) % 4
        if rem > 0:
            payload_b64 += "=" * (4 - rem)
        decoded = base64.urlsafe_b64decode(payload_b64.encode("ascii"))
        payload_json = json.loads(decoded)
        exp = payload_json.get("exp")
        if exp is not None:
            return float(exp)
    except Exception:
        pass
    return None


class AuthContext(BaseModel):
    host: str = ""
    port: int = 80
    account_reference: str = ""
    role: str = ""
    token_reference: str = ""
    cookie_reference: str = ""
    csrf_reference: str = ""
    acquired_at: float = Field(default_factory=time.time)
    source_step: int = 0
    status: str = AUTH_STATE_AVAILABLE  # NO_AUTH | AVAILABLE | ATTACHED | REJECTED | EXPIRED | INVALID
    status_reason: str = ""
    expires_at: Optional[float] = None


def _parse_host_port(url_or_target: str) -> tuple[str, int]:
    t = (url_or_target or "").strip()
    if not t:
        return "", 80
    if "://" in t:
        parsed = urlsplit(t)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        return host.lower(), port
    # Bare host:port or host/path
    parts = t.split("/")[0].split(":")
    host = parts[0].lower()
    port = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 80
    return host, port


def capture_auth_context(
    state: Any,
    url_or_target: str,
    output: str,
    status_code: int = 200,
    step_id: int = 0,
) -> Optional[AuthContext]:
    """Capture authentication tokens from tool output into the secure vault and state context."""
    if not output:
        return None

    # Don't capture on standard error responses unless auth payload is clearly present
    if status_code and (status_code < 200 or status_code >= 400):
        # Unless response explicitly contains token JSON
        if '"token"' not in output and '"authentication"' not in output:
            return None

    host, port = _parse_host_port(url_or_target or getattr(state, "target", ""))
    if not host:
        return None

    host_key = f"{host}:{port}" if port not in (80, 443) else host

    token: Optional[str] = None
    # 1. Search for JSON token
    m_json = _JSON_TOKEN_RE.search(output)
    if m_json:
        token = m_json.group(1)
    else:
        # 2. Search for raw JWT
        m_jwt = _JWT_PATTERN.search(output)
        if m_jwt:
            token = m_jwt.group(0)

    # 3. Search for Cookie
    cookie: Optional[str] = None
    m_cookie = _SET_COOKIE_RE.search(output)
    if m_cookie:
        cookie = m_cookie.group(1)

    if not token and not cookie:
        return None

    # 4. Extract account/role hints
    account = ""
    m_user = _USER_EMAIL_RE.search(output)
    if m_user:
        account = m_user.group(1)

    role = "authenticated"
    m_role = _ROLE_RE.search(output)
    if m_role:
        role = m_role.group(1).lower()
    elif "admin" in account.lower() or "admin" in output.lower():
        role = "admin"

    # Store raw secrets ONLY in token_vault (exclude=True)
    vault = getattr(state, "token_vault", None)
    if vault is None:
        vault = {}
        state.token_vault = vault

    vault_entry = vault.setdefault(host_key, {})
    if token:
        vault_entry["Authorization"] = f"Bearer {token}"
    if cookie:
        vault_entry["Cookie"] = cookie

    # Also store under direct host aliases (e.g. 127.0.0.1:3000 and localhost:3000)
    if host in _LOOPBACK_ALIASES:
        for alias in _LOOPBACK_ALIASES:
            alias_key = f"{alias}:{port}" if port not in (80, 443) else alias
            vault.setdefault(alias_key, vault_entry)

    # Extract expiration if JWT token
    exp_time = _extract_jwt_exp(token) if token else None

    # Build safe reference model (no secrets exposed)
    auth_ctx = AuthContext(
        host=host,
        port=port,
        account_reference=account or (f"{role}_user" if role else "user"),
        role=role,
        token_reference=f"auth_token_{role}_{host}_{port}" if token else "",
        cookie_reference=f"auth_cookie_{host}_{port}" if cookie else "",
        acquired_at=time.time(),
        source_step=step_id,
        status=AUTH_STATE_AVAILABLE,
        expires_at=exp_time,
    )

    auth_contexts = getattr(state, "auth_contexts", None)
    if auth_contexts is None:
        auth_contexts = {}
        state.auth_contexts = auth_contexts
    auth_contexts[host_key] = auth_ctx.model_dump()

    logger.info(
        f"[AUTH_CONTEXT] Captured {role} credentials for {host_key} "
        f"(token_ref={auth_ctx.token_reference}, step={step_id}, expires_at={exp_time})"
    )
    return auth_ctx


def invalidate_auth_context(
    state: Any,
    target_or_url: str,
    reason: str = AUTH_STATE_REJECTED,
) -> None:
    """Explicitly evict / invalidate authentication material from token vault and context."""
    host, port = _parse_host_port(target_or_url or getattr(state, "target", ""))
    if not host:
        return
    host_key = f"{host}:{port}" if port not in (80, 443) else host

    vault = getattr(state, "token_vault", None)
    if isinstance(vault, dict):
        vault.pop(host_key, None)
        vault.pop(host, None)
        if host in _LOOPBACK_ALIASES:
            for alias in _LOOPBACK_ALIASES:
                alias_key = f"{alias}:{port}" if port not in (80, 443) else alias
                vault.pop(alias_key, None)

    auth_contexts = getattr(state, "auth_contexts", None)
    if isinstance(auth_contexts, dict):
        ctx_data = auth_contexts.get(host_key)
        if isinstance(ctx_data, dict):
            ctx_data["status"] = reason
            ctx_data["status_reason"] = f"Invalidated: {reason}"
        elif host in auth_contexts and isinstance(auth_contexts[host], dict):
            auth_contexts[host]["status"] = reason
            auth_contexts[host]["status_reason"] = f"Invalidated: {reason}"
    logger.info(f"[AUTH_CONTEXT] Invalidated credentials for {host_key} (reason: {reason})")


def record_auth_outcome(
    state: Any,
    target_or_url: str,
    status_code: int,
    was_authenticated: bool = True,
) -> None:
    """Record server response status for authenticated requests. Evicts token on 401/403."""
    if was_authenticated and status_code in (401, 403):
        invalidate_auth_context(state, target_or_url, reason=AUTH_STATE_REJECTED)


def resolve_auth_headers(state: Any, target_or_url: str) -> Optional[Dict[str, str]]:
    """Resolve vaulted session headers for target_or_url, checking lifecycle state and expiry."""
    vault = getattr(state, "token_vault", None) or {}
    if not vault:
        return None

    host, port = _parse_host_port(target_or_url or getattr(state, "target", ""))
    if not host:
        return None

    host_key = f"{host}:{port}" if port not in (80, 443) else host

    # Lifecycle state check: if context was rejected, expired, or invalid, do not inject
    auth_contexts = getattr(state, "auth_contexts", None) or {}
    ctx_data = auth_contexts.get(host_key) or auth_contexts.get(host)
    if isinstance(ctx_data, dict):
        status = ctx_data.get("status", AUTH_STATE_AVAILABLE)
        if status in (AUTH_STATE_REJECTED, AUTH_STATE_EXPIRED, AUTH_STATE_INVALID):
            return None
        expires_at = ctx_data.get("expires_at")
        if expires_at and time.time() >= float(expires_at):
            invalidate_auth_context(state, target_or_url, reason=AUTH_STATE_EXPIRED)
            return None

    # 1. Direct hit
    if host_key in vault:
        return vault[host_key]
    if host in vault:
        return vault[host]

    # 2. Loopback / lab-private alias resolution
    req_is_loopback = host in _LOOPBACK_ALIASES
    req_is_private = False
    if not req_is_loopback:
        try:
            import ipaddress
            req_is_private = ipaddress.ip_address(host).is_private
        except ValueError:
            pass

    if req_is_loopback or req_is_private:
        for vkey, vval in vault.items():
            vhost, vport = _parse_host_port(vkey)
            if vport != port:
                continue
            if req_is_loopback and vhost in _LOOPBACK_ALIASES:
                return vval
            if req_is_private:
                try:
                    import ipaddress
                    if ipaddress.ip_address(vhost).is_private:
                        return vval
                except ValueError:
                    pass

    return None


def has_valid_auth_context(state: Any, target_or_url: str) -> bool:
    """True if valid, non-expired, non-rejected authentication material is available for target_or_url."""
    headers = resolve_auth_headers(state, target_or_url)
    return bool(headers and ("Authorization" in headers or "Cookie" in headers))
