"""Additive hardening: injection relevance filter.

Prevents repeated low-value reflection loops and injection brute force
against static, unparameterized, or non-API surfaces.
"""
from __future__ import annotations

import logging
from typing import Any, Tuple

logger = logging.getLogger(__name__)

_STATIC_EXTENSIONS = (
    ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".map", ".mp4", ".mp3",
)


def is_surface_eligible_for_injection(
    state: Any,
    path_or_url: str,
    attack_class: str = "sql_injection",
) -> Tuple[bool, str]:
    """Check if surface is eligible for injection attacks (dynamic/parameterized/API)."""
    p = (path_or_url or "").strip().lower()
    if not p:
        return False, "NOT_APPLICABLE: empty target"

    # 1. Reject static files
    clean_path = p.split("?")[0].split("#")[0]
    if any(clean_path.endswith(ext) for ext in _STATIC_EXTENSIONS):
        return False, "NOT_APPLICABLE: static asset file"

    # 2. Check for parameters or API characteristics
    has_query_params = "?" in p and "=" in p
    is_api = any(clean_path.startswith(prefix) for prefix in ("/api/", "/rest/", "/v1/", "/v2/", "/graphql"))
    is_auth_endpoint = any(kw in clean_path for kw in ("/login", "/signin", "/auth", "/register"))

    # Check surface registry for known parameters or methods
    surfaces = getattr(state, "surfaces", {}) or {}
    reg_surface = None
    for s in surfaces.values():
        if isinstance(s, dict) and s.get("path") and s["path"] in clean_path:
            reg_surface = s
            break

    if reg_surface:
        if reg_surface.get("parameters"):
            return True, "ELIGIBLE: registered surface has parameters"
        if "POST" in (reg_surface.get("methods") or []):
            return True, "ELIGIBLE: registered surface accepts POST"

    if has_query_params:
        return True, "ELIGIBLE: URL carries query parameters"

    if is_auth_endpoint:
        return True, "ELIGIBLE: authentication endpoint accepts credentials"

    if is_api and attack_class in ("sql_injection", "nosql_injection", "command_injection"):
        return True, "ELIGIBLE: API endpoint"

    return False, "NOT_APPLICABLE: surface is not dynamic, parameterized, or API-backed"
