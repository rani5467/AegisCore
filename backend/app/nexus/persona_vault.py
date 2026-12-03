"""Multi-Persona Session Vault & Identity Manager for Dual-Role Testing.

Manages distinct user personas (user_a, user_b, admin, anonymous) for
authorization, IDOR, and privilege escalation testing.
Secrets are kept strictly in-memory and excluded from LLM context and serialization.
"""
from __future__ import annotations

import logging
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)

# Standard personas for dual-role / multi-role security testing
PERSONA_USER_A = "user_a"       # Primary unprivileged user / owner of resources
PERSONA_USER_B = "user_b"       # Secondary unprivileged user / peer tester (horizontal IDOR)
PERSONA_ADMIN = "admin"         # Privileged user (vertical privilege escalation)
PERSONA_ANON = "anonymous"      # Unauthenticated visitor (missing authorization / BOLA)

ALL_PERSONAS = (PERSONA_USER_A, PERSONA_USER_B, PERSONA_ADMIN, PERSONA_ANON)

_LOOPBACK_ALIASES = {"127.0.0.1", "localhost", "localhost.localdomain", "::1"}


class PersonaProfile(BaseModel):
    """Metadata describing a test persona (safe to serialize, NO secrets)."""
    persona: str = PERSONA_USER_A
    role: str = "user"          # "user" | "admin" | "anonymous"
    account_id: str = ""        # e.g. "1", "101", "alice@test.local"
    display_name: str = ""
    host: str = ""
    port: int = 80
    created_at: float = Field(default_factory=time.time)
    owned_resources: Dict[str, List[str]] = Field(default_factory=dict)
    # e.g. {"basket": ["1"], "profile": ["1"], "order": ["501"]}


def _parse_host_port(url_or_target: str) -> tuple[str, int]:
    t = (url_or_target or "").strip()
    if not t:
        return "", 80
    if "://" in t:
        parsed = urlsplit(t)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        return host.lower(), port
    parts = t.split("/")[0].split(":")
    host = parts[0].lower()
    port = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 80
    return host, port


def _canonical_host_key(host: str, port: int) -> str:
    return f"{host}:{port}" if port not in (80, 443) else host


class PersonaVault:
    """Manages multi-persona authentication headers and resource ownership."""

    @staticmethod
    def get_vault(state: Any) -> Dict[str, Dict[str, Dict[str, str]]]:
        """Return the raw persona secrets dictionary on state.
        
        Structure: {persona: {host_key: {"Authorization": ..., "Cookie": ...}}}
        """
        vault = getattr(state, "persona_vault", None)
        if vault is None:
            vault = {}
            state.persona_vault = vault
        return vault

    @staticmethod
    def get_profiles(state: Any) -> Dict[str, PersonaProfile]:
        """Return persona profiles dictionary on state (safe metadata)."""
        profiles = getattr(state, "persona_profiles", None)
        if profiles is None:
            profiles = {}
            state.persona_profiles = profiles
        return profiles

    @classmethod
    def register_persona(
        cls,
        state: Any,
        persona: str,
        target_or_url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        account_id: str = "",
        role: str = "user",
        display_name: str = "",
        owned_resources: Optional[Dict[str, List[str]]] = None,
    ) -> PersonaProfile:
        """Register or update a persona session for a given host."""
        host, port = _parse_host_port(target_or_url or getattr(state, "target", ""))
        host_key = _canonical_host_key(host, port)

        vault = cls.get_vault(state)
        p_vault = vault.setdefault(persona, {})
        auth_headers = dict(headers or {})

        # Store secrets for this persona on host and aliases
        p_vault[host_key] = auth_headers
        if host in _LOOPBACK_ALIASES:
            for alias in _LOOPBACK_ALIASES:
                alias_key = _canonical_host_key(alias, port)
                p_vault[alias_key] = auth_headers

        # Update metadata profile
        profiles = cls.get_profiles(state)
        existing_profile = profiles.get(persona)
        merged_resources = dict(owned_resources or {})
        if existing_profile and isinstance(existing_profile, PersonaProfile):
            for k, vals in existing_profile.owned_resources.items():
                merged_resources.setdefault(k, []).extend(v for v in vals if v not in merged_resources.get(k, []))

        profile = PersonaProfile(
            persona=persona,
            role=role,
            account_id=account_id or (existing_profile.account_id if existing_profile else ""),
            display_name=display_name or (existing_profile.display_name if existing_profile else persona),
            host=host,
            port=port,
            owned_resources=merged_resources,
        )
        profiles[persona] = profile

        # Keep state.token_vault synchronized for the primary persona (user_a) or admin
        if persona in (PERSONA_USER_A, PERSONA_ADMIN):
            t_vault = getattr(state, "token_vault", None)
            if t_vault is None:
                t_vault = {}
                state.token_vault = t_vault
            t_vault[host_key] = auth_headers
            if host in _LOOPBACK_ALIASES:
                for alias in _LOOPBACK_ALIASES:
                    t_vault[_canonical_host_key(alias, port)] = auth_headers

        logger.info(
            f"[PERSONA_VAULT] Registered persona '{persona}' for {host_key} "
            f"(account_id={profile.account_id}, role={role}, resources={list(merged_resources.keys())})"
        )
        return profile

    @classmethod
    def get_headers(
        cls,
        state: Any,
        persona: str,
        target_or_url: str,
    ) -> Optional[Dict[str, str]]:
        """Resolve vaulted headers for a given persona and target URL."""
        if persona == PERSONA_ANON:
            return {}

        vault = cls.get_vault(state)
        p_vault = vault.get(persona) or {}
        if not p_vault:
            return None

        host, port = _parse_host_port(target_or_url or getattr(state, "target", ""))
        host_key = _canonical_host_key(host, port)

        if host_key in p_vault:
            return dict(p_vault[host_key])
        if host in p_vault:
            return dict(p_vault[host])

        # Loopback alias matching
        if host in _LOOPBACK_ALIASES:
            for alias in _LOOPBACK_ALIASES:
                alias_key = _canonical_host_key(alias, port)
                if alias_key in p_vault:
                    return dict(p_vault[alias_key])

        return None

    @classmethod
    def add_owned_resource(
        cls,
        state: Any,
        persona: str,
        resource_type: str,
        resource_id: str,
    ) -> None:
        """Associate an object identifier with a persona (e.g. basket_id=1 to user_a)."""
        profiles = cls.get_profiles(state)
        profile = profiles.get(persona)
        if not profile:
            profile = PersonaProfile(persona=persona)
            profiles[persona] = profile
        r_list = profile.owned_resources.setdefault(resource_type.lower(), [])
        s_id = str(resource_id).strip()
        if s_id and s_id not in r_list:
            r_list.append(s_id)

    @classmethod
    def get_owned_resources(
        cls,
        state: Any,
        persona: str,
        resource_type: Optional[str] = None,
    ) -> List[str]:
        """Return list of resource IDs owned by this persona."""
        profiles = cls.get_profiles(state)
        profile = profiles.get(persona)
        if not profile:
            return []
        if resource_type:
            return list(profile.owned_resources.get(resource_type.lower(), []))
        all_ids = []
        for ids in profile.owned_resources.values():
            all_ids.extend(ids)
        return all_ids

    @classmethod
    def available_personas(cls, state: Any, target_or_url: str = "") -> List[str]:
        """List all personas that have active session credentials for this target."""
        vault = cls.get_vault(state)
        host, port = _parse_host_port(target_or_url or getattr(state, "target", ""))
        host_key = _canonical_host_key(host, port)

        available = []
        for p, host_map in vault.items():
            if host_key in host_map or host in host_map or any(a in host_map for a in _LOOPBACK_ALIASES):
                available.append(p)
        if PERSONA_ANON not in available:
            available.append(PERSONA_ANON)
        return available
