"""RULE 9 / RULE 10 / RULE 11 — domain/capability-aware web planning.

Generic, target-independent capability catalog for web application
assessment. Each capability is registered with a stable id, a domain,
compatible asset/surface kinds, risk class, tool list, expected
observations, success criteria, validation method, and the evidence
it produces. The planner consults this catalog to choose the next
investigation when the target exhibits SPA / API / form / WebSocket
signals.

Architectural rules:
  * capabilities are GENERIC, not target-specific (no /rest/user/login,
    no /api/Challenges, no /administration, no /socket.io, etc.);
  * capabilities never call any tool — they only describe what kind of
    work is suitable; the planner still routes through the gate;
  * SPA / API-backed web applications are prioritized for
    APPLICATION_IDENTIFICATION, SPA_DISCOVERY, API_DISCOVERY,
    AUTHENTICATION_DISCOVERY before generic directory enumeration.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class WebCapability:
    capability_id: str
    domain: str
    purpose: str
    required_inputs: List[str] = field(default_factory=list)
    compatible_assets: List[str] = field(default_factory=list)
    risk_level: str = "SAFE_READ"
    tools: List[str] = field(default_factory=list)
    preconditions: List[str] = field(default_factory=list)
    expected_observations: List[str] = field(default_factory=list)
    success_criteria: str = ""
    validation_method: str = ""
    evidence_produced: List[str] = field(default_factory=list)
    priority_when_spa: int = 0
    priority_when_api: int = 0
    priority_when_legacy: int = 0


WEB_CAPABILITY_CATALOG: Dict[str, WebCapability] = {
    # ── Reachability / identification ────────────────────────────────────────
    "WEB_RECON": WebCapability(
        capability_id="WEB_RECON",
        domain="web",
        purpose="Initial reachability and content-type confirmation",
        required_inputs=["host:port"],
        compatible_assets=["any"],
        tools=["local_http_fetch", "curl", "nmap", "whatweb"],
        preconditions=[],
        expected_observations=["HTTP status", "content-type", "server header"],
        success_criteria="HTTP 200/30x + content-type within budget",
        validation_method="deterministic local_http_fetch",
        evidence_produced=["reachability", "server header"],
        priority_when_spa=2, priority_when_api=1, priority_when_legacy=2,
    ),
    "APPLICATION_IDENTIFICATION": WebCapability(
        capability_id="APPLICATION_IDENTIFICATION",
        domain="web",
        purpose="Identify the application stack, framework, SPA indicators",
        required_inputs=["reachable base URL"],
        compatible_assets=["http", "https"],
        tools=["local_http_fetch", "whatweb", "nmap"],
        expected_observations=["framework hints", "SPA indicators",
                               "asset references"],
        success_criteria="at least one technology fingerprint + ≥1 SPA signal",
        validation_method="deterministic surface extraction",
        evidence_produced=["technology_fingerprint", "spa_signal"],
        priority_when_spa=4, priority_when_api=3, priority_when_legacy=2,
    ),
    "APPLICATION_DISCOVERY": WebCapability(
        capability_id="APPLICATION_DISCOVERY",
        domain="web",
        purpose="Discover application structure and metadata (API docs, catalogs, sitemaps, security.txt, JS bundles, well-known endpoints) to reveal additional attack surfaces",
        required_inputs=["reachable base URL", "application identification complete"],
        compatible_assets=["http", "https", "spa", "api"],
        tools=["local_http_fetch", "curl"],
        expected_observations=["OpenAPI/Swagger docs", "sitemap.xml", "security.txt",
                               ".well-known/security.txt", "API catalog endpoints",
                               "JS bundle references", "route manifests", "framework metadata"],
        success_criteria="at least one new application surface discovered (API endpoint, catalog, documentation, or metadata endpoint)",
        validation_method="deterministic surface extraction from fetched metadata",
        evidence_produced=["endpoint", "api_spec", "catalog", "metadata"],
        priority_when_spa=5, priority_when_api=5, priority_when_legacy=4,
    ),

    # ── Application / API discovery ──────────────────────────────────────────
    "SPA_DISCOVERY": WebCapability(
        capability_id="SPA_DISCOVERY",
        domain="web",
        purpose="Discover the JavaScript application entry bundles and mine them "
                "for REST routes / auth endpoints / configuration",
        required_inputs=["reachable base URL", "≥1 JS asset surface"],
        compatible_assets=["spa", "api"],
        tools=["local_http_fetch"],
        expected_observations=["JS bundle content", "REST paths", "auth paths",
                               "API base URLs"],
        success_criteria="at least one application route extracted from a bundle",
        validation_method="deterministic JS endpoint regex extraction",
        evidence_produced=["endpoint", "authentication_signal"],
        priority_when_spa=5, priority_when_api=3, priority_when_legacy=0,
    ),
    "API_DISCOVERY": WebCapability(
        capability_id="API_DISCOVERY",
        domain="web",
        purpose="Identify the API contract (OpenAPI / Swagger / REST routes)",
        required_inputs=["reachable base URL"],
        compatible_assets=["api", "spa"],
        tools=["local_http_fetch", "curl", "katana"],
        expected_observations=["api docs", "REST routes", "schema hints"],
        success_criteria="at least one documented or observable API route",
        validation_method="deterministic endpoint extraction",
        evidence_produced=["endpoint"],
        priority_when_spa=3, priority_when_api=5, priority_when_legacy=1,
    ),

    # ── Authentication / session ─────────────────────────────────────────────
    "AUTHENTICATION_DISCOVERY": WebCapability(
        capability_id="AUTHENTICATION_DISCOVERY",
        domain="web",
        purpose="Locate authentication endpoints (login, register, OAuth, JWT)",
        required_inputs=["reachable base URL", "≥1 application surface"],
        compatible_assets=["auth", "api", "spa"],
        tools=["local_http_fetch", "whatweb"],
        expected_observations=["login form", "auth API path", "token endpoints"],
        success_criteria="at least one auth-classified surface registered",
        validation_method="deterministic auth path classifier",
        evidence_produced=["authentication_signal"],
        priority_when_spa=4, priority_when_api=4, priority_when_legacy=3,
    ),
    "SESSION_ANALYSIS": WebCapability(
        capability_id="SESSION_ANALYSIS",
        domain="web",
        purpose="Examine session management (cookies, JWT, OAuth state)",
        required_inputs=["reachable auth surface"],
        compatible_assets=["auth"],
        tools=["local_http_fetch", "browser_observe"],
        expected_observations=["Set-Cookie", "JWT", "OAuth redirect state"],
        success_criteria="at least one session artifact captured",
        validation_method="deterministic vault capture",
        evidence_produced=["session_artifact"],
        priority_when_spa=3, priority_when_api=3, priority_when_legacy=2,
    ),

    # ── Authorization / business logic ───────────────────────────────────────
    "AUTHORIZATION_TESTING": WebCapability(
        capability_id="AUTHORIZATION_TESTING",
        domain="web",
        purpose="Probe access control on object/function identifiers",
        required_inputs=["≥1 auth surface", "session artifact"],
        compatible_assets=["api", "data"],
        tools=["local_http_fetch"],
        expected_observations=["authorization boundary"],
        success_criteria="differential response with/without auth",
        validation_method="differential local_http_fetch",
        evidence_produced=["authorization_boundary"],
        priority_when_spa=3, priority_when_api=4, priority_when_legacy=2,
    ),
    "BUSINESS_LOGIC_TESTING": WebCapability(
        capability_id="BUSINESS_LOGIC_TESTING",
        domain="web",
        purpose="Probe business logic flows (state transitions, multi-step forms)",
        required_inputs=["≥1 functional surface"],
        compatible_assets=["api", "data"],
        tools=["local_http_fetch"],
        expected_observations=["state transition", "form chain", "flow guard"],
        success_criteria="at least one flow demonstrated",
        validation_method="deterministic differential",
        evidence_produced=["flow_artifact"],
        priority_when_spa=2, priority_when_api=3, priority_when_legacy=2,
    ),

    # ── Input / injection ────────────────────────────────────────────────────
    "INPUT_INJECTION": WebCapability(
        capability_id="INPUT_INJECTION",
        domain="web",
        purpose="Probe input parameters for injection classes (SQLi/XSS/SSRF)",
        required_inputs=["reachable parameterized surface"],
        compatible_assets=["data", "api"],
        tools=["local_http_fetch", "sqlmap", "nuclei", "nikto", "dalfox"],
        expected_observations=["error signature", "reflection", "self-fetch"],
        success_criteria="proof-grade validator confirmation",
        validation_method="deterministic percent-encoded probes (markers)",
        evidence_produced=["injection_indicator"],
        priority_when_spa=2, priority_when_api=3, priority_when_legacy=2,
    ),

    # ── File / filesystem / config ───────────────────────────────────────────
    "FILE_ACCESS_TESTING": WebCapability(
        capability_id="FILE_ACCESS_TESTING",
        domain="web",
        purpose="Probe file / path parameters for traversal or exposure",
        required_inputs=["reachable surface with file/path parameter"],
        compatible_assets=["file", "api"],
        tools=["local_http_fetch"],
        expected_observations=["path resolution", "file content"],
        success_criteria="file content outside intended scope",
        validation_method="deterministic local_http_fetch",
        evidence_produced=["file_exposure"],
        priority_when_spa=1, priority_when_api=2, priority_when_legacy=3,
    ),
    "ERROR_DISCLOSURE_ANALYSIS": WebCapability(
        capability_id="ERROR_DISCLOSURE_ANALYSIS",
        domain="web",
        purpose="Capture and classify error pages, stack traces, debug output",
        required_inputs=["reachable base URL"],
        compatible_assets=["any"],
        tools=["local_http_fetch", "curl"],
        expected_observations=["stack trace", "debug page", "version banner"],
        success_criteria="disclosure surfaced to the model",
        validation_method="deterministic surface extraction",
        evidence_produced=["exception", "technology_fingerprint"],
        priority_when_spa=1, priority_when_api=2, priority_when_legacy=2,
    ),
    "WEBSOCKET_DISCOVERY": WebCapability(
        capability_id="WEBSOCKET_DISCOVERY",
        domain="web",
        purpose="Identify WebSocket / socket.io endpoints and their protocol",
        required_inputs=["reachable base URL"],
        compatible_assets=["api", "spa"],
        tools=["local_http_fetch", "browser_observe"],
        expected_observations=["upgrade response", "socket path"],
        success_criteria="at least one socket endpoint surfaced",
        validation_method="deterministic upgrade probe",
        evidence_produced=["websocket_endpoint"],
        priority_when_spa=3, priority_when_api=2, priority_when_legacy=1,
    ),
}


# ── SPA / API heuristic classifiers (RULE 10) ────────────────────────────────

_SPA_HINTS = (
    "angular", "react", "vue", "svelte", "spa", "webpack", "main.js",
    "single-page", "polyfills", "runtime.js", "vendor.js", "ng-",
    "vue.", "react.", "/#/",
)

_API_HINTS = (
    "swagger", "openapi", "graphql", "/api/", "/rest/", "/v1/", "/v2/",
    "b2b/", "rpc/", "/admin/api",
)


def detect_target_class(state) -> str:
    """Return ``spa`` / ``api`` / ``legacy`` / ``unknown`` based on
    observed evidence. The planner uses this to bias capability
    selection toward functional discovery (RULE 10)."""
    items = list(getattr(state, "evidence_items", []) or [])
    text = " ".join((i.normalized_fact or "") for i in items).lower()
    if any(h in text for h in _SPA_HINTS):
        return "spa"
    if any(h in text for h in _API_HINTS):
        return "api"
    # Default: legacy HTML form application.
    if any(h in text for h in ("login", "register", "signin", "auth")):
        return "legacy"
    return "unknown"


def rank_capabilities_for_target(state, *,
                                 cap_ids: Optional[List[str]] = None,
                                 already_attempted: Optional[set] = None) -> List[WebCapability]:
    """RULE 10: rank the registered web capabilities for the current
    target class and surface coverage. Already-attempted capabilities
    sink to the bottom of the ranking (RULE 7) so the planner focuses
    on the next untried application discovery capability.

    The returned list is ordered highest-priority first; the planner
    picks the first capability it has not yet attempted.
    """
    tgt = detect_target_class(state)
    cap_ids = cap_ids or list(WEB_CAPABILITY_CATALOG.keys())
    already = already_attempted or set()
    out: List[tuple] = []
    for cid in cap_ids:
        cap = WEB_CAPABILITY_CATALOG.get(cid)
        if cap is None:
            continue
        if tgt == "spa":
            base = cap.priority_when_spa
        elif tgt == "api":
            base = cap.priority_when_api
        else:
            base = cap.priority_when_legacy
        if cid in already:
            base -= 2  # demote, but never entirely outrank an untried surface
        out.append((base, cap))
    out.sort(key=lambda x: -x[0])
    return [c for _, c in out]


def render_capability_catalog(target_class: str = "unknown",
                              max_items: int = 8) -> str:
    """Prompt-side block: a ranked list of web capabilities for the
    detected target class. Generic, target-independent."""
    fake_state = type("S", (), {})()
    fake_state.evidence_items = []
    # Inject a single fake item so detect_target_class returns the
    # requested class without depending on real evidence.
    from app.nexus.models import EvidenceItem
    if target_class == "spa":
        hint = "Angular SPA detected via main.js bundle"
    elif target_class == "api":
        hint = "OpenAPI /api/ surface observed"
    elif target_class == "legacy":
        hint = "HTML login form observed"
    else:
        hint = ""
    if hint:
        from app.nexus.evidence import normalize_fact
        fake_state.evidence_items = [EvidenceItem(
            id="e0", source_tool="classifier", target="",
            observation=hint, normalized_fact=normalize_fact(hint),
        )]
    caps = rank_capabilities_for_target(fake_state)
    lines = [f"<web-capabilities target-class='{target_class}'>"]
    for c in caps[:max_items]:
        lines.append(
            f"- {c.capability_id} (prio {c.priority_when_spa}/"
            f"{c.priority_when_api}/{c.priority_when_legacy}): {c.purpose}"
        )
    lines.append("</web-capabilities>")
    return "\n".join(lines)
