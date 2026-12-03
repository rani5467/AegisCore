"""Additive hardening: soft-404 and catch-all detection for wordlist fuzzers.

Classifications:
- TRUE_ENDPOINT
- SOFT_404
- CATCH_ALL
- UNKNOWN

Prevents wordlist scanners (ffuf, dirb, dirsearch, gobuster, feroxbuster, wfuzz)
from polluting application facts with generic 200 catch-alls or unrelated CMS noise
(e.g. WordPress/Zimbra/Zope on a Node/Express application).
"""
from __future__ import annotations

import hashlib
import logging
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)

TRUE_ENDPOINT = "TRUE_ENDPOINT"
SOFT_404 = "SOFT_404"
CATCH_ALL = "CATCH_ALL"
UNKNOWN = "UNKNOWN"
SPA_FALLBACK_PAGE = "SPA_FALLBACK_PAGE"
FRONTEND_FALLBACK = "FRONTEND_FALLBACK"

_UNRELATED_CMS_PATHS = (
    "/wp-login.php",
    "/wp-admin",
    "/wp-content",
    "/wp-includes",
    "/xmlrpc.php",
    "/zimbra",
    "/zope",
    "/zen-cart",
    "/phpmyadmin",
    "/joomla",
    "/drupal",
)

_SPA_INDEX_MARKERS = (
    "<app-root>",
    "<div id=\"root\">",
    "<div id=\"app\">",
    "runtime.js",
    "polyfills.js",
    "main.js",
    "<title>OWASP Juice Shop</title>",
)


def record_spa_shell(
    state: Any,
    host: str,
    body: str,
    status_code: int = 200,
    content_type: str = "text/html",
) -> str:
    """Record the root homepage body hash as the known SPA shell baseline."""
    if not body:
        return ""
    norm_body = " ".join(body.split())
    b_hash = hashlib.sha256(norm_body.encode("utf-8", errors="replace")).hexdigest()[:16]
    if state is not None:
        state.spa_shell_hash = b_hash
        baselines = getattr(state, "soft404_baselines", None)
        if baselines is None:
            baselines = {}
            state.soft404_baselines = baselines
        baselines.setdefault(host or "default", {})["spa_shell_hash"] = b_hash
        baselines.setdefault(host or "default", {})["spa_shell_len"] = len(body)
    return b_hash


def is_spa_fallback_response(
    state: Any,
    url_or_path: str,
    status: Optional[int],
    body: str,
    content_type: str = "",
    response_hash: str = "",
) -> bool:
    """Test unknown frontend paths against the known SPA shell.
    When a guessed path produces the same fallback representation as the homepage,
    classify it as a likely frontend fallback rather than treating it as a
    confirmed API endpoint or distinct route.
    """
    if status != 200:
        return False
    ct = (content_type or "").lower()
    if ct and "text/html" not in ct and "application/xhtml" not in ct:
        # Not an HTML response
        return False

    # Check path: the root homepage itself is the shell, not a fallback of itself
    p_low = (url_or_path or "").lower().split("?")[0].rstrip("/")
    if p_low in ("", "/", "http:", "https:"):
        return False
    if p_low.endswith(("://127.0.0.1:3000", "://localhost:3000", "://127.0.0.1", "://localhost")):
        return False

    norm_body = " ".join((body or "").split())
    cur_hash = response_hash or hashlib.sha256(norm_body.encode("utf-8", errors="replace")).hexdigest()[:16]

    # 1. Direct match with recorded SPA shell hash
    known_shell_hash = getattr(state, "spa_shell_hash", "") if state is not None else ""
    if not known_shell_hash and state is not None:
        baselines = getattr(state, "soft404_baselines", {}) or {}
        for b_dict in baselines.values():
            if isinstance(b_dict, dict) and b_dict.get("spa_shell_hash"):
                known_shell_hash = b_dict["spa_shell_hash"]
                break

    if known_shell_hash and cur_hash == known_shell_hash:
        return True

    # 2. Check for SPA markers combined with non-API path or identical structure
    has_spa_markers = any(m.lower() in (body or "").lower() for m in _SPA_INDEX_MARKERS)
    if has_spa_markers:
        # If body contains SPA shell tags and is HTML:
        if known_shell_hash:
            return True
        # If no baseline recorded yet, but this is a path returning full Angular/React index.html
        if "<app-root>" in (body or "").lower() or ("<script src=\"runtime.js\"" in (body or "") and "<script src=\"main.js\"" in (body or "")):
            return True

    return False

_SPA_INDEX_MARKERS = (
    "<app-root>",
    "<div id=\"root\">",
    "<div id=\"app\">",
    "runtime.js",
    "polyfills.js",
    "main.js",
    "<title>OWASP Juice Shop</title>",
)


class BaselineProfile(BaseModel):
    status_code: int = 200
    content_length: int = 0
    body_hash: str = ""
    title: str = ""
    is_catch_all: bool = False
    samples_count: int = 1


def record_baseline(
    state: Any,
    host: str,
    status_code: int,
    content_length: int,
    body: str = "",
) -> BaselineProfile:
    """Record or update soft-404 baseline profile for the target host."""
    baselines = getattr(state, "soft404_baselines", None)
    if baselines is None:
        baselines = {}
        state.soft404_baselines = baselines

    b_hash = hashlib.md5(body.encode(errors="ignore")).hexdigest() if body else ""
    title_m = re.search(r"<title>([^<]+)</title>", body, re.I)
    title = title_m.group(1).strip() if title_m else ""

    profile = BaselineProfile(
        status_code=status_code,
        content_length=content_length,
        body_hash=b_hash,
        title=title,
        is_catch_all=True,
    )
    baselines[host] = profile.model_dump()
    return profile


def classify_fuzz_path(
    state: Any,
    host: str,
    path: str,
    status: Optional[int],
    length: Optional[int],
    body_snippet: str = "",
    headers: str = "",
) -> str:
    """Classify a fuzzer hit into TRUE_ENDPOINT, SOFT_404, CATCH_ALL, or UNKNOWN."""
    p_low = (path or "").lower()

    # 1. Unrelated technology / CMS noise check
    # If the target stack is Node/Express/Angular (e.g. Juice Shop) or not PHP/WordPress,
    # generic PHP/CMS noise returning 200 is automatically soft-404 noise.
    techs = set(str(t).lower() for t in (getattr(state, "technologies", []) or []))
    is_wp_or_php = any(t in techs for t in ("wordpress", "php", "zimbra", "drupal", "joomla"))
    if not is_wp_or_php and any(p_low.startswith(cms) or cms in p_low for cms in _UNRELATED_CMS_PATHS):
        return SOFT_404

    # 2. Check against stored baseline
    baselines = getattr(state, "soft404_baselines", {}) or {}
    base_dict = baselines.get(host) or baselines.get("default")
    if base_dict:
        base_status = base_dict.get("status_code", 200)
        base_len = base_dict.get("content_length", 0)
        base_hash = base_dict.get("body_hash", "")

        if status == base_status:
            # Length match within tight delta (±25 bytes)
            if length is not None and abs(length - base_len) <= 35:
                return SOFT_404

            # Hash match
            if body_snippet and base_hash:
                h = hashlib.md5(body_snippet.encode(errors="ignore")).hexdigest()
                if h == base_hash:
                    return SOFT_404

    # 3. SPA / Catch-all index page detection
    # In SPA architectures, requesting a non-existent path like /whatever returns HTTP 200 with index.html
    if status == 200 and body_snippet:
        has_spa_marker = any(m.lower() in body_snippet.lower() for m in _SPA_INDEX_MARKERS)
        if has_spa_marker:
            # If the path looks like a backend API endpoint (/api/..., /rest/...), but the body is SPA HTML,
            # this is a catch-all soft-404!
            if p_low.startswith(("/api", "/rest", "/v1", "/v2", "/graphql")):
                return CATCH_ALL
            # If length is identical to main page, mark soft-404
            if base_dict and length is not None and abs(length - base_dict.get("content_length", 0)) <= 50:
                return SOFT_404

    # 4. Legitimate API or real resource
    if status in (200, 201, 204, 301, 302, 307, 308, 401, 403, 405, 500):
        # Differentiated from baseline
        return TRUE_ENDPOINT

    return UNKNOWN
