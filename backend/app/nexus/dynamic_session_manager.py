"""AegisCore Dynamic Multi-User Session & Authorization Manager.

Provides target-agnostic user provisioning, dual-persona session management,
and automated identity registration for IDOR, BOLA, and privilege escalation audits:
1. Registration & Auth Route Discovery: Queries DynamicCrawler or probes common endpoints.
2. Dynamic Account Provisioning: Generates unique test personas (User A & User B).
3. Payload Adaptation: Intelligently populates registration fields (email, password, security questions).
4. Persona Vault Synchronization: Securely vaults session tokens without exposing secrets.
5. Resource Association: Extracts owned object IDs (user_id, basket_id, profile_id) from session payloads.
"""
from __future__ import annotations

import json
import logging
import re
import secrets
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from app.nexus.dynamic_crawler import DynamicCrawler
from app.nexus.jwt_engine import inspect_jwt
from app.nexus.models import MissionState, MissionStep
from app.nexus.persona_vault import (
    PERSONA_ADMIN,
    PERSONA_ANON,
    PERSONA_USER_A,
    PERSONA_USER_B,
    PersonaProfile,
    PersonaVault,
)

logger = logging.getLogger(__name__)

# Common fallback endpoints when crawler hasn't discovered routes yet
DEFAULT_REGISTRATION_PATHS = [
    "/api/Users",
    "/rest/user/register",
    "/auth/register",
    "/user/register",
    "/api/register",
    "/signup",
]

DEFAULT_LOGIN_PATHS = [
    "/rest/user/login",
    "/api/login",
    "/auth/login",
    "/user/login",
    "/session",
    "/login",
]


@dataclass
class ProvisionedCredentials:
    """Ephemeral credentials generated for an automated test persona."""
    persona: str
    email: str
    password: str
    username: str = ""
    security_question_id: int = 1
    security_answer: str = "AegisAutoAnswer"
    registered: bool = False
    token: Optional[str] = None
    account_id: Optional[str] = None
    owned_resources: Dict[str, List[str]] = field(default_factory=dict)


class DynamicSessionManager:
    """Coordinates target-agnostic account provisioning and multi-persona vaults."""

    @classmethod
    def generate_credentials(cls, persona: str, domain: str = "aegis.local") -> ProvisionedCredentials:
        """Generate unique, dynamic credentials for a test persona."""
        rand_suffix = secrets.token_hex(4)
        email = f"{persona}_{rand_suffix}@{domain}"
        password = f"AegisP@ss_{secrets.token_urlsafe(8)}#1"
        username = f"{persona}_{rand_suffix}"
        return ProvisionedCredentials(
            persona=persona,
            email=email,
            password=password,
            username=username,
        )

    @classmethod
    def resolve_registration_endpoint(cls, state: MissionState) -> str:
        """Find the best registration endpoint dynamically from state or defaults."""
        discovered = DynamicCrawler.get_auth_register_endpoints(state)
        if discovered:
            return discovered[0]
        # Check raw surfaces
        surfaces = getattr(state, "surfaces", {}) or {}
        for key in surfaces.keys():
            p = key.split("|", 1)[-1] if "|" in key else key
            p_low = p.lower()
            if any(k in p_low for k in ("register", "signup", "create-user")) and not any(p_low.endswith(ext) for ext in (".js", ".css", ".png")):
                return p
        return DEFAULT_REGISTRATION_PATHS[0]

    @classmethod
    def resolve_login_endpoint(cls, state: MissionState) -> str:
        """Find the best login endpoint dynamically from state or defaults."""
        discovered = DynamicCrawler.get_auth_login_endpoints(state)
        if discovered:
            return discovered[0]
        # Check raw surfaces
        surfaces = getattr(state, "surfaces", {}) or {}
        for key in surfaces.keys():
            p = key.split("|", 1)[-1] if "|" in key else key
            p_low = p.lower()
            if any(k in p_low for k in ("login", "signin", "authenticate")) and not any(p_low.endswith(ext) for ext in (".js", ".css", ".png")):
                return p
        return DEFAULT_LOGIN_PATHS[0]

    @classmethod
    def build_registration_payload(
        cls,
        creds: ProvisionedCredentials,
        expected_fields: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Construct an adaptive registration JSON payload matching observed fields."""
        fields = [f.lower() for f in (expected_fields or [])]
        payload: Dict[str, Any] = {
            "email": creds.email,
            "password": creds.password,
        }

        if not fields or "passwordrepeat" in fields or "repeat_password" in fields:
            payload["passwordRepeat"] = creds.password

        if not fields or "username" in fields:
            payload["username"] = creds.username

        # Security question support (OWASP Juice Shop and enterprise auth models)
        if not fields or any("security" in f or "question" in f for f in fields):
            payload["securityQuestion"] = {
                "id": creds.security_question_id,
                "question": "Your favorite pet's name?",
                "createdAt": "2026-01-01T00:00:00.000Z",
                "updatedAt": "2026-01-01T00:00:00.000Z",
            }
            payload["securityAnswer"] = creds.security_answer

        return payload

    @classmethod
    def build_login_payload(
        cls,
        creds: ProvisionedCredentials,
        expected_fields: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Construct a login JSON payload."""
        fields = [f.lower() for f in (expected_fields or [])]
        if fields and "username" in fields and "email" not in fields:
            return {"username": creds.username, "password": creds.password}
        return {"email": creds.email, "password": creds.password}

    @classmethod
    def extract_session_identifiers(
        cls,
        response_body: str,
        token: Optional[str] = None,
    ) -> Tuple[Optional[str], Dict[str, List[str]]]:
        """Extract user account ID and owned resource IDs from response or JWT."""
        account_id: Optional[str] = None
        resources: Dict[str, List[str]] = {}

        # 1. Inspect response JSON body
        if response_body and response_body.strip().startswith("{"):
            try:
                data = json.loads(response_body)
                # Unwrap common response wrappers
                user_obj = data.get("user") or data.get("data") or data
                if isinstance(user_obj, dict):
                    if "id" in user_obj:
                        account_id = str(user_obj["id"])
                    if "bid" in user_obj or "basketId" in user_obj:
                        bid = str(user_obj.get("bid") or user_obj.get("basketId"))
                        resources.setdefault("basket", []).append(bid)
                    if "orderId" in user_obj:
                        resources.setdefault("order", []).append(str(user_obj["orderId"]))
            except Exception:
                pass

        # 2. Inspect JWT token claims
        if token:
            try:
                jwt_info = inspect_jwt(token)
                if jwt_info and jwt_info.payload:
                    claims = jwt_info.payload
                    sub = claims.get("sub") or claims.get("userId") or claims.get("id")
                    if sub and not account_id:
                        account_id = str(sub)
                    data_claim = claims.get("data")
                    if isinstance(data_claim, dict):
                        if "id" in data_claim and not account_id:
                            account_id = str(data_claim["id"])
                        if "bid" in data_claim:
                            resources.setdefault("basket", []).append(str(data_claim["bid"]))
            except Exception:
                pass

        return account_id, resources

    @classmethod
    def register_persona_session(
        cls,
        state: MissionState,
        persona: str,
        base_url: str,
        token: str,
        account_id: Optional[str] = None,
        owned_resources: Optional[Dict[str, List[str]]] = None,
    ) -> PersonaProfile:
        """Register an authenticated session into PersonaVault and state."""
        headers = {"Authorization": f"Bearer {token}"}
        return PersonaVault.register_persona(
            state,
            persona=persona,
            target_or_url=base_url,
            headers=headers,
            account_id=account_id or "",
            display_name=f"{persona}_auto",
            owned_resources=owned_resources or {},
        )

    @classmethod
    def schedule_provisioning_steps(
        cls,
        state: MissionState,
        base_url: str,
    ) -> List[MissionStep]:
        """Generate provisioning steps for User A and User B if not already present."""
        steps: List[MissionStep] = []
        profiles = PersonaVault.get_profiles(state)
        executed_cmds = {s.command for s in getattr(state, "steps", []) if getattr(s, "command", "")}

        reg_path = cls.resolve_registration_endpoint(state)
        login_path = cls.resolve_login_endpoint(state)
        reg_url = f"{base_url.rstrip('/')}{reg_path}"
        login_url = f"{base_url.rstrip('/')}{login_path}"

        for persona in (PERSONA_USER_A, PERSONA_USER_B):
            if persona not in profiles:
                creds = cls.generate_credentials(persona)
                reg_payload = json.dumps(cls.build_registration_payload(creds))
                reg_cmd = f"local_http_fetch -m POST --data '{reg_payload}' {reg_url}"

                if reg_cmd not in executed_cmds:
                    steps.append(
                        MissionStep(
                            id=len(state.steps) + len(steps) + 1,
                            description=f"Dynamic Multi-User: Provision test account for {persona}",
                            tool="local_http_fetch",
                            command=reg_cmd,
                            status="pending",
                        )
                    )

                login_payload = json.dumps(cls.build_login_payload(creds))
                login_cmd = f"local_http_fetch -m POST --data '{login_payload}' {login_url}"
                if login_cmd not in executed_cmds:
                    steps.append(
                        MissionStep(
                            id=len(state.steps) + len(steps) + 1,
                            description=f"Dynamic Multi-User: Authenticate session for {persona}",
                            tool="local_http_fetch",
                            command=login_cmd,
                            status="pending",
                        )
                    )

        return steps
