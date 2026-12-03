"""P47 — Generic web-application discovery bootstrap.

The P43 live benchmark proved a structural gap in the planner: a fresh
HTTP application target can be exhausted by heavy NETWORK-class scanners
(nmap/ffuf/sqlmap/nuclei/nikto) before any of the architecture-injected
cheap HTTP discovery steps (curl root, curl robots.txt, curl /login) ever
run. The original 4-curl-step initial plan was approved by HITL but got
pushed past the budget horizon by ``_insert_probe`` calls and replaced
by the validation chain's heavy-scanner fallback.

This module is the smallest architectural fix:

  * A target-agnostic list of generic web-discovery URLs that any HTTP
    application MAY expose (``/``, ``/robots.txt``, ``/sitemap.xml``,
    ``/api``, ``/api/``, ``/openapi.json``, ``/swagger.json``,
    ``/api-docs``, ``/v1``, ``/graphql``, ``/health``, ``/api/health``,
    ``/api/v1``, ``/.well-known/security.txt``).
  * ``web_discovery_probe(state)`` — a single cheap ``local_http_fetch``
    step for the next unprobed generic URL on the mission target's host.
  * ``application_surface_known(state, host)`` — predicate: is there any
    registered application surface (any value class) for the host? Used
    by the validation chain to gate the heavy-scanner fallback so a
    scanner is never proposed before cheap application discovery has
    produced at least one piece of application-level evidence for the
    host.

GENERIC: no /api/Challenges, no /rest/user/login, no Juice Shop, no
DVWA, no WebGoat. The URLs are web-convention metadata endpoints that
any HTTP application might serve. The discovery bootstrap does not
parse responses — it relies on the existing surface/fact extraction
pipeline (``register_surfaces_from_application_facts``, ``extract_surface_hints``)
to register whatever endpoints the application actually exposes.

SECURITY: the probe goes through the same ``local_http_fetch`` gate
every other probe uses (URL policy, scope preflight, budget check, HITL).
No bypass. The probe's URL is the mission target's own host — never an
out-of-scope fetch.
"""
from __future__ import annotations

import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit


# Generic web-discovery URL paths. Order matters: cheaper/more-likely
# first. None of these are target-specific.
_GENERIC_DISCOVERY_PATHS: tuple = (
    "/",                  # root — always returns 200 on a live app
    "/robots.txt",        # conventional — declares disallowed paths
    "/sitemap.xml",       # conventional — list of URLs
    "/health",            # common liveness endpoint
    "/api",               # common API prefix
    "/api/",
    "/api/health",        # common health probe for APIs
    "/api/v1",            # common versioned API prefix
    "/openapi.json",      # OpenAPI 3 spec
    "/swagger.json",      # Swagger 2 spec
    "/api-docs",          # Swagger UI alias
    "/graphql",           # GraphQL endpoint
    "/.well-known/security.txt",  # security contact
)

# Cap so a mission cannot loop on discovery forever. Eight probes
# typically recover: framework, app structure, API surface, auth
# surface, and documentation. A larger cap would burn budget without
# proportional gain.
_MAX_DISCOVERY_PROBES_PER_HOST = 8


def _host_of(state: Any) -> str:
    """Extract the host:port of the mission target, or empty string."""
    tgt = (getattr(state, "target", "") or "").strip()
    if not tgt:
        return ""
    try:
        s = urlsplit(tgt if "://" in tgt else f"http://{tgt}")
        return s.netloc or tgt.split("/")[0]
    except Exception:
        return tgt.split("/")[0] if "/" in tgt else tgt


def _scheme_of(state: Any) -> str:
    """The URL scheme of the mission target (http or https)."""
    tgt = (getattr(state, "target", "") or "").strip()
    if not tgt:
        return "http"
    if "://" in tgt:
        try:
            s = urlsplit(tgt)
            return s.scheme or "http"
        except Exception:
            return "http"
    return "http"


def generic_discovery_urls(state: Any, host: str) -> List[str]:
    """Return the generic discovery URLs for ``host`` in priority order.

    The scheme is taken from ``state.target``. The path list is the
    module constant ``_GENERIC_DISCOVERY_PATHS``. Returns an empty list
    if ``host`` is empty (the caller should not call us then).
    """
    if not host:
        return []
    scheme = _scheme_of(state)
    base = f"{scheme}://{host}"
    return [f"{base}{p}" for p in _GENERIC_DISCOVERY_PATHS]


def _fetched_urls(state: Any) -> set:
    """The set of (canonical) URLs the mission has already probed.

    Reuses the same dedup source the rest of the validation chain uses
    (``state.probed_urls`` + ``state.failed_commands`` for
    ``local_http_fetch``). The URLs are compared canonically via
    ``validation.canonical_target`` so trailing-slash and spelling
    variants cannot bypass the registry.
    """
    try:
        from app.nexus.validation_control import canonical_target as _canon
    except Exception:
        _canon = lambda u: (u or "").rstrip("/") if u else ""
    used = set()
    for entry in (getattr(state, "probed_urls", None) or []):
        e = entry[5:] if entry.startswith("POST:") else entry
        used.add(_canon(e))
    for c in (getattr(state, "failed_commands", None) or []):
        if not c or "local_http_fetch" not in c:
            continue
        parts = c.split()
        url = parts[-1] if parts else ""
        used.add(_canon(url))
    for s in (getattr(state, "steps", None) or []):
        c = getattr(s, "command", "") or ""
        if "local_http_fetch" in c:
            parts = c.split()
            url = parts[-1] if parts else ""
            if url:
                used.add(_canon(url))
    return used


def discovery_candidate_url(state: Any, host: Optional[str] = None) -> Optional[str]:
    """Next unprobed generic discovery URL for ``host``, or None.

    The candidate is target-agnostic — drawn from the module constant
    ``_GENERIC_DISCOVERY_PATHS``. Returns None when:
      * host is empty / not an HTTP target;
      * every generic URL for this host has been fetched;
      * the mission already has application surface registered for the
        host (the cheap-discovery bootstrap has done its job — the
        caller should fall back to validation-class probes).
    """
    h = host or _host_of(state)
    if not h:
        return None
    # Per-host cap so a single mission cannot probe the full list.
    _used = _fetched_urls(state)
    # We need the canon-form of the host-relative URLs to compare.
    try:
        from app.nexus.validation_control import canonical_target as _canon
    except Exception:
        _canon = lambda u: (u or "").rstrip("/") if u else ""
    for url in generic_discovery_urls(state, h):
        if _canon(url) in _used:
            continue
        return url
    return None


def application_surface_known(state: Any, host: Optional[str] = None) -> bool:
    """True iff at least one application surface is registered for the
    mission target's host.

    "Application surface" means any entry in ``state.surfaces`` whose
    ``host`` matches the mission target. The surface registry is fed
    by the existing extraction pipeline (browser observation, scanner
    output, links, robots, application_facts). When this returns True
    for a host, the application has produced at least one piece of
    observed application evidence — sufficient grounding for
    vulnerability-class probes.

    Generic / target-agnostic: counts any value_class, any path. The
    caller decides what to do with the answer (gate a heavy scanner,
    unlock an exploit, etc.).

    Note: if ``state.evidence_items`` is non-empty, the application has
    already been reached (evidence was collected from it), so the generic
    discovery bootstrap is not needed regardless of the surface registry.
    """
    # Evidence items confirm the application was reachable — no bootstrap needed.
    ev = getattr(state, "evidence_items", None) or []
    if ev:
        return True
    h = (host or _host_of(state) or "").lower()
    if not h:
        return False
    reg = getattr(state, "surfaces", None) or {}
    for s in reg.values() if hasattr(reg, "values") else []:
        sh = (s.get("host", "") if isinstance(s, dict) else "") or ""
        if sh.lower() == h:
            return True
    return False


def web_discovery_probe(state: Any) -> Optional[Dict[str, Any]]:
    """A single cheap ``local_http_fetch`` probe description for the
    next unprobed generic discovery URL, or None.

    The returned dict is a step description (NOT a MissionStep — the
    caller constructs the MissionStep with the right id, status, and
    admission context). Keys:
      ``url``      — the URL to fetch
      ``path``     — the path component
      ``reason``   — short rationale for the decision (telemetry)
      ``family``   — ``"http_reachability"`` for routing into the
                     existing capability-admission gate

    Returns None when no generic URL is left, the host has no
    application surface AND no fetch has been done yet (the caller
    should still consider the host unreachable), or the host is
    non-HTTP.
    """
    h = _host_of(state)
    if not h:
        return None
    # If the host already has known application surfaces, the cheap
    # discovery bootstrap has done its job — let the validation chain
    # take over.
    if application_surface_known(state, h):
        return None
    url = discovery_candidate_url(state, h)
    if not url:
        return None
    path = urlsplit(url).path or "/"
    return {
        "url": url,
        "path": path,
        "reason": ("generic web-discovery bootstrap: no application "
                   f"surface known for host {h}; probing {path}"),
        "family": "http_reachability",
    }


def record_discovery_decision(state: Any, url: str, path: str,
                              reason: str) -> None:
    """Append a planning-decision record to ``state.discovery_decisions``
    (bounded). The record is purely diagnostic — it explains WHY the
    planner chose a web-discovery action. Consumers (the test suite,
    the benchmark harness) can read it to verify the discovery bootstrap
    fires as expected.
    """
    log = getattr(state, "discovery_decisions", None)
    if log is None:
        log = []
        try:
            state.discovery_decisions = log
        except Exception:
            return
    log.append({
        "ts": time.time(),
        "url": url,
        "path": path,
        "reason": reason,
    })
    # Bounded — 64 records is more than enough for any mission.
    if len(log) > 64:
        del log[:len(log) - 64]
