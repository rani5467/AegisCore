"""P40 (Part 14): Browser intelligence → surface & objective wiring.

``browser_intelligence`` already parses browser dumps and produces
``BrowserObservation`` records. This module promotes those records into
``Surface`` registrations and feeds challenge catalog metadata into the
CTF objective engine.

It is pure: no I/O, no execution, no LLM. The planner calls these helpers
after each browser step and after ingesting a challenge catalog.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .application_facts import ApplicationFacts
from .browser_intelligence import browser_dump_facts, parse_browser_dump
from .surface_tracker import (
    ASSET_API_ENDPOINT, ASSET_FRONTEND_ROUTE, infer_asset_type,
    register_surfaces,
)


# ── Frontend route / backend endpoint separation ────────────────────────────

# Paths that look like authentication or admin surfaces. Juice Shop's
# /login is a *frontend* route that returns the SPA shell; the *backend*
# auth API is at /rest/user/login. We never treat a frontend route as
# proof of a backend API.
_FRONTEND_ROUTE_HINTS = (
    "owasp juice shop", "juice shop", "data-beasties-container",
    "<app-root", "<router-outlet", "ng-version",
)


def is_frontend_route(response_body: str, content_type: str = "",
                      status: int = 200) -> bool:
    """True when the response body is an SPA shell that simply renders a
    frontend route. Always combines multiple signals — content type,
    markers, size heuristic."""
    if not response_body:
        return False
    ct = (content_type or "").lower()
    if "application/json" in ct:
        return False
    low = response_body.lower()
    if "text/html" not in ct and "<!doctype html" not in low and "<html" not in low:
        return False
    signals = 0
    if "text/html" in ct:
        signals += 1
    if any(m in low for m in _FRONTEND_ROUTE_HINTS):
        signals += 1
    if len(response_body) < 64 * 1024:
        signals += 1
    return signals >= 2


def classify_observed_response(path: str, response_body: str,
                               content_type: str = "", status: int = 200) -> str:
    """Classify an observed HTTP response into an asset type."""
    return infer_asset_type(path, response_body=response_body,
                            content_type=content_type, status=status)


# ── Browser observation → surface registration ──────────────────────────────

def register_browser_surfaces(state: Any, observation: Any) -> List[str]:
    """Promote one ``BrowserObservation`` into the surface registry.

    Returns the list of paths that were newly registered. Does not
    create surfaces for already-discovered paths.
    """
    from urllib.parse import urlsplit
    new_paths: List[str] = []
    # 1. The page URL itself
    page_url = getattr(observation, "page_url", "") or ""
    page_path = ""
    if page_url:
        try:
            u = urlsplit(page_url)
            page_path = u.path or "/"
        except Exception:
            page_path = ""
    if page_path:
        if register_surfaces(state, [(page_path, getattr(observation, "http_status", None))],
                              source_tool="browser_observe",
                              evidence_ref=f"browser:{getattr(observation, 'observation_id', '')}"):
            new_paths.append(page_path)

    # 2. Links discovered by the browser
    for link in (getattr(observation, "links", []) or []):
        if not link:
            continue
        path = _normalize_link_path(link)
        if path and register_surfaces(state, [(path, None)],
                                       source_tool="browser_observe",
                                       evidence_ref=f"browser:{getattr(observation, 'observation_id', '')}"):
            new_paths.append(path)
    # 3. Form actions (form.method + form.path)
    for form in (getattr(observation, "forms", []) or []):
        if not form:
            continue
        # forms stored as "METHOD path" strings
        try:
            method, path = form.split(" ", 1)
        except ValueError:
            continue
        path = _normalize_link_path(path)
        if path and register_surfaces(state, [(path, None)],
                                       source_tool="browser_observe",
                                       evidence_ref=f"browser:{getattr(observation, 'observation_id', '')}"):
            new_paths.append(path)
    # 4. API requests
    for api in (getattr(observation, "api_requests", []) or []):
        url = getattr(api, "url", "") if not isinstance(api, dict) else api.get("url", "")
        if not url:
            continue
        path = _normalize_link_path(url)
        status = getattr(api, "status", None) if not isinstance(api, dict) else api.get("status")
        if path and register_surfaces(state, [(path, status)],
                                       source_tool="browser_observe",
                                       evidence_ref=f"browser:{getattr(observation, 'observation_id', '')}"):
            new_paths.append(path)
    return new_paths


def _normalize_link_path(link: str) -> str:
    from urllib.parse import urlsplit
    if not link:
        return ""
    if link.startswith(("http://", "https://")):
        try:
            u = urlsplit(link)
            return u.path or "/"
        except Exception:
            return ""
    if link.startswith("#/"):
        return "/" + link[2:].split("?")[0]
    if link.startswith("/"):
        return link.split("?")[0]
    if link.startswith(("javascript:", "mailto:", "data:", "tel:")):
        return ""
    return ""


# ── Browser facts → objective engine ────────────────────────────────────────

def browser_observation_to_facts(observation: Any) -> ApplicationFacts:
    """Re-render a BrowserObservation back into a structured
    ``ApplicationFacts`` for objective engine consumption."""
    from .application_facts import (
        ApplicationFacts, EndpointFact, ParameterFact, TechnologyFact,
    )
    facts = ApplicationFacts()
    page_url = getattr(observation, "page_url", "") or ""
    if page_url:
        try:
            from urllib.parse import urlsplit
            u = urlsplit(page_url)
            path = u.path or "/"
        except Exception:
            path = "/"
        facts.endpoints.append(EndpointFact(method="GET", path=path,
                                            source="browser",
                                            source_url=page_url))
    for api in (getattr(observation, "api_requests", []) or []):
        url = getattr(api, "url", "") if not isinstance(api, dict) else api.get("url", "")
        method = getattr(api, "method", "GET") if not isinstance(api, dict) else api.get("method", "GET")
        if not url:
            continue
        try:
            from urllib.parse import urlsplit
            u = urlsplit(url)
            path = u.path or "/"
        except Exception:
            continue
        facts.endpoints.append(EndpointFact(method=method or "GET", path=path,
                                            source="browser_api",
                                            source_url=url))
    for tech in (getattr(observation, "technologies", []) or []):
        if not tech:
            continue
        name = tech.get("name") if isinstance(tech, dict) else str(tech)
        if name:
            facts.technologies.append(TechnologyFact(name=name, source="browser"))
    return facts
