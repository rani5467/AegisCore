"""P6b: deterministic application-facts extraction (no LLM, no execution).

Structured facts derived from raw (UNTRUSTED) tool output — primarily fetched
HTML — so candidate generation can reason about application STRUCTURE
(endpoints, query parameters, object references, principal, response
behavior) instead of a hardcoded endpoint-keyword whitelist.

Facts are ENRICHMENT ONLY:
  - never proof (the proof-grade confirmation model is untouched),
  - never trusted instructions (raw output stays untrusted),
  - never an execution path (the gate/HITL chain is untouched),
  - class-agnostic (no "IDOR"/"SQLi" hardcoding — numeric query parameters
    produce an object-reference signal; other classes reuse the same facts).

The extractor is a pure function: regex/HTML parsing only.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlsplit

# ── Fact shapes (conceptual per P6-A; stored as dicts on MissionState) ───────

@dataclass
class EndpointFact:
    method: str            # GET | POST | ...
    path: str              # "/profile?id=1" (as discovered)
    source: str            # "link" | "form" | "absolute_url"
    status: Optional[int] = None

@dataclass
class ParameterFact:
    name: str
    value: str
    location: str          # "query" | "form" | "path"
    semantic_type: str     # object_identifier | string | filename | session_token | traversal | unknown

@dataclass
class ObjectReferenceFact:
    path: str
    parameter: str
    current_identifier: str
    principal: Optional[str] = None
    # P42 F-16: access class hint. ``read`` / ``write`` / ``admin`` /
    # ``unknown``. The candidate generator uses this to decide
    # whether a parameterized endpoint warrants an authorization
    # hypothesis even when the identifier is not numeric (e.g.
    # ``/rest/admin/application-configuration`` is admin-class even
    # though its body is a configuration blob).
    access_class: str = "unknown"

@dataclass
class AuthenticationFact:
    principal: Optional[str] = None
    principal_id: Optional[str] = None
    session_hints: List[str] = field(default_factory=list)

@dataclass
class ResponseBehaviorFact:
    status: Optional[int] = None
    forbidden: bool = False
    redirect: Optional[str] = None
    reflected: List[str] = field(default_factory=list)

@dataclass
class ApplicationFacts:
    endpoints: List[EndpointFact] = field(default_factory=list)
    parameters: List[ParameterFact] = field(default_factory=list)
    object_refs: List[ObjectReferenceFact] = field(default_factory=list)
    authentication: Optional[AuthenticationFact] = None
    responses: List[ResponseBehaviorFact] = field(default_factory=list)
    signals: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "endpoints": [{"method": e.method, "path": e.path, "source": e.source,
                           "status": e.status} for e in self.endpoints],
            "parameters": [{"name": p.name, "value": p.value, "location": p.location,
                            "semantic_type": p.semantic_type} for p in self.parameters],
            "object_refs": [{"path": o.path, "parameter": o.parameter,
                             "current_identifier": o.current_identifier,
                             "principal": o.principal,
                             "access_class": o.access_class}
                            for o in self.object_refs],
            "authentication": ({"principal": self.authentication.principal,
                                "principal_id": self.authentication.principal_id,
                                "session_hints": self.authentication.session_hints}
                               if self.authentication else None),
            "responses": [{"status": r.status, "forbidden": r.forbidden,
                           "redirect": r.redirect, "reflected": r.reflected}
                          for r in self.responses],
            "signals": list(self.signals),
        }


# ── HTML/link extraction ──────────────────────────────────────────────────────

_LINK_RE = re.compile(
    r"""(?:href|src|action)\s*=\s*["']([^"']+)["']""", re.I)
_JS_ENDPOINT_RE = re.compile(
    r"""["'](/?(?:rest|api|b2b|ftp|v1|v2|auth|admin|users?|products?|orders?|basket|profile|file|search|graphql|rpc|config|assets|public)/[a-zA-Z0-9_./\-?&=]*)["']""",
    re.I)
_JS_ROUTE_RE = re.compile(
    r"""\bpath\s*:\s*["']([a-zA-Z0-9_.\-/]+)["']""",
    re.I)
_FORM_METHOD_RE = re.compile(
    r"""<form[^>]*\bmethod\s*=\s*["']([A-Za-z]+)["']""", re.I)
_HTTP_STATUS_RE = re.compile(r"\bHTTP[ /]*(\d{3})\b", re.I)

# principal hints from page text
_PRINCIPAL_RE = re.compile(
    r"(?:signed in as|logged in as|welcome(?:,| to)|current user(?: is|:)?)\s*"
    r"<b>?([a-z0-9_.\- ]+?)</b>?", re.I)
_PRINCIPAL_ID_RE = re.compile(
    r"(?:user|principal)\s*(?:id|identifier)\s*[:=]?\s*(\d+)", re.I)
_SESSION_RE = re.compile(r"\b(session|cookie|set-cookie|csrf)\b", re.I)

# a value that is purely numeric (object identifiers are typically numeric)
_NUMERIC_RE = re.compile(r"^\d{1,10}$")
_TRAVERSAL_RE = re.compile(r"(\.\./|\.\.\\|/etc/passwd|\.\.[/\\])")
_OBJECT_PARAM_NAMES = {
    "id", "uid", "user", "user_id", "userid", "account", "account_id", "acct",
    "object", "object_id", "item", "item_id", "doc", "document", "file_id",
    "profile", "customer", "customer_id", "order", "order_id", "uuid", "slug",
}


def _semantic_type(name: str, value: str) -> str:
    low = name.lower()
    if _TRAVERSAL_RE.search(value):
        return "traversal"
    if _NUMERIC_RE.match(value):
        return "object_identifier"
    if low in ("session", "token", "csrf", "session_id", "sessionid", "sid"):
        return "session_token"
    if low in ("file", "filename", "path", "dir", "download", "attachment"):
        return "filename"
    return "string"


def _path_of(url_or_path: str) -> str:
    """Normalize a link target to a path (keeps the query string)."""
    p = url_or_path.strip()
    s = urlsplit(p)
    if s.scheme:
        _host = (s.netloc or "").split(":")[0].lower()
        if _host and _host not in ("127.0.0.1", "localhost", "::1", "0.0.0.0", "localhost.localdomain"):
            import ipaddress as _ipa
            try:
                _ip = _ipa.ip_address(_host)
                if not (_ip.is_private or _ip.is_loopback):
                    return ""
            except ValueError:
                # External / third-party domain (e.g. httpd.apache.org, launchpad.net, google.com)
                return ""
        return (s.path or "/") + (f"?{s.query}" if s.query else "")
    if p.startswith("./"):
        p = "/" + p[2:].lstrip("/")
    return p


def extract_application_facts(output: str, tool: str = "") -> ApplicationFacts:
    """Deterministically derive structured application facts from raw output."""
    facts = ApplicationFacts()
    if not output:
        return facts
    if tool == "browser_observe":
        # P5: structured browser dumps (metadata-only) map directly onto the
        # fact shapes (endpoints/parameters/responses/signals). Never an
        # execution path and never proof — enrichment only.
        from app.nexus.browser_intelligence import browser_dump_facts
        return browser_dump_facts(output)

    from app.nexus.surface_tracker import is_doc_path

    # 1. Links / forms / absolute URLs / JS endpoints → endpoints + query parameters.
    for m in _LINK_RE.finditer(output):
        target = m.group(1).strip()
        if target.startswith(("javascript:", "mailto:", "data:", "#")):
            continue
        path = _path_of(target)
        if not path or not path.startswith("/") or is_doc_path(path):
            continue
        method = "POST" if "<form" in output[max(0, m.start() - 60):m.start()] else "GET"
        facts.endpoints.append(EndpointFact(method=method, path=path, source="link"))
        _parse_query_params(path, facts)

    for m in _JS_ENDPOINT_RE.finditer(output):
        target = m.group(1).strip()
        path = _path_of(target)
        if not path or is_doc_path(path):
            continue
        if not path.startswith("/"):
            path = "/" + path
        facts.endpoints.append(EndpointFact(method="GET", path=path, source="javascript"))
        _parse_query_params(path, facts)

    for m in _JS_ROUTE_RE.finditer(output):
        route = m.group(1).strip()
        if route and route != "**" and route != "":
            path = "/#/" + route.lstrip("/")
            facts.endpoints.append(EndpointFact(method="GET", path=path, source="spa_route"))

    # ── Phase 7: generalized SPA/JS structures (deterministic) ──
    # Minified routers, HTTP clients, template literals and concat bases —
    # the same generic shapes the surface tracker mines for surfaces.
    from app.nexus.surface_tracker import (
        _JS_ROUTE2_RE, _JS_HTTP_CALL_RE, _JS_TEMPLATE_PATH_RE,
        _JS_CONCAT_BASE_RE, _paramify,
    )
    seen_ep = {(e.method, e.path) for e in facts.endpoints}
    for m in _JS_ROUTE2_RE.finditer(output):
        route = m.group(1).strip()
        if not route or route in ("**", "."):
            continue
        path = route if route.startswith("/") else "/#/" + route
        if "/./" in path:
            continue
        key = ("GET", path)
        if key not in seen_ep:
            seen_ep.add(key)
            facts.endpoints.append(EndpointFact(method="GET", path=path, source="spa_route"))
    for m in _JS_HTTP_CALL_RE.finditer(output):
        p = _paramify(m.group(1))
        if "/./" in p:
            continue
        method = m.group(0).split("(")[0].strip(". \t").upper() or "GET"
        if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            method = "GET"
        key = (method, p)
        if key not in seen_ep and p.startswith("/"):
            seen_ep.add(key)
            facts.endpoints.append(EndpointFact(method=method, path=p, source="http_client"))
        # path parameters become structured parameter facts
        for seg in p.split("/"):
            if seg == "{param}":
                facts.parameters.append(ParameterFact(
                    name="{path-param}", value="", location="path",
                    semantic_type="object_identifier"))
    for m in _JS_TEMPLATE_PATH_RE.finditer(output):
        head = m.group(1)
        tail = (m.group(2) or "").split("${")[0]
        p = _paramify(head + "${x}" + tail)
        if p.startswith("/") and "/./" not in p and not p.endswith(
                (".js", ".css", ".png", ".map")):
            key = ("GET", p)
            if key not in seen_ep:
                seen_ep.add(key)
                facts.endpoints.append(EndpointFact(method="GET", path=p, source="javascript"))
            facts.parameters.append(ParameterFact(
                name="{path-param}", value="", location="path",
                semantic_type="object_identifier"))
    for m in _JS_CONCAT_BASE_RE.finditer(output):
        base = m.group(1).rstrip("/")
        if base.count("/") <= 4:
            p = base + "/{param}"
            key = ("GET", p)
            if key not in seen_ep:
                seen_ep.add(key)
                facts.endpoints.append(EndpointFact(method="GET", path=p, source="javascript"))

    # 2. Response status.
    st = _HTTP_STATUS_RE.search(output)
    if st:
        code = int(st.group(1))
        rb = ResponseBehaviorFact(status=code, forbidden=code in (401, 403, 405))
        if code in (301, 302, 303, 307, 308):
            loc = re.search(r"location[:\s]*([^\s\r\n<]+)", output, re.I)
            rb.redirect = loc.group(1) if loc else ""
        facts.responses.append(rb)

    # 3. Principal / session hints.
    principal = None
    pm = _PRINCIPAL_RE.search(output)
    if pm:
        principal = re.sub(r"[^a-z0-9_.\- ]", "", pm.group(1)).strip() or None
    pid = None
    pim = _PRINCIPAL_ID_RE.search(output)
    if pim:
        pid = pim.group(1)
    hints = [w for w in ("session", "cookie", "set-cookie", "csrf")
             if w in output.lower()]
    if principal or pid or hints:
        facts.authentication = AuthenticationFact(
            principal=principal, principal_id=pid, session_hints=hints)

    # 4. Object references: numeric query parameters on discovered endpoints.
    seen_orf = set()
    for p in facts.parameters:
        if p.semantic_type != "object_identifier":
            continue
        # find the endpoint that carries this parameter
        for e in facts.endpoints:
            q = urlsplit(e.path).query
            if q and p.name in parse_qs(q):
                # P42 F-16: derive access_class from the endpoint
                # path and the authentication hint. ``/rest/admin``
                # and ``/rest/admin/application-configuration`` are
                # ``admin`` even when the identifier is non-numeric;
                # ``/rest/user`` paths are ``user``; everything else
                # is ``unknown`` (the candidate generator will fall
                # back to the numeric-id branch).
                _orf_path = e.path.split("?", 1)[0]
                _ac = _classify_access_class(
                    _orf_path, facts.authentication
                )
                orf = ObjectReferenceFact(
                    path=_orf_path, parameter=p.name,
                    current_identifier=p.value,
                    principal=(facts.authentication.principal
                               if facts.authentication else None),
                    access_class=_ac,
                )
                key = (orf.path, orf.parameter, orf.current_identifier)
                if key not in seen_orf:
                    seen_orf.add(key)
                    facts.object_refs.append(orf)
                break

    # P42 F-16 (separate pass): also mint object-ref hypotheses for
    # admin / role-restricted endpoints even when the parameter is
    # NOT numeric (the ``/profile?id=`` branch cannot catch a path
    # like ``/rest/admin/application-configuration``). The access
    # class is the discriminator — admin endpoints with an
    # authentication hint always warrant a validation hypothesis.
    for e in facts.endpoints:
        _e_path = e.path.split("?", 1)[0]
        _ac = _classify_access_class(_e_path, facts.authentication)
        if _ac not in ("admin", "role_restricted"):
            continue
        # Pick a representative query parameter (any) so the
        # candidate has a target shape.
        _q = urlsplit(e.path).query
        _qs = parse_qs(_q)
        _param = next(iter(_qs.keys()), "")
        if not _param:
            _param = "id"
        # Skip if already covered.
        _existing = {(o.path, o.parameter) for o in facts.object_refs}
        if (_e_path, _param) in _existing:
            continue
        orf = ObjectReferenceFact(
            path=_e_path, parameter=_param,
            current_identifier=next(iter(_qs.get(_param, ["1"])), "1"),
            principal=(facts.authentication.principal
                       if facts.authentication else None),
            access_class=_ac,
        )
        facts.object_refs.append(orf)
        # Mark the signal so the candidate generator picks it up.
        if "authorization_candidate" not in facts.signals:
            facts.signals.append("authorization_candidate")

    # 5. Class-agnostic signals (hypotheses/enrichment only — never proof).
    signals: List[str] = []
    for p in facts.parameters:
        if p.semantic_type == "object_identifier":
            if "object_reference" not in signals:
                signals.append("object_reference")
            if (facts.authentication and facts.authentication.principal) \
                    and "authorization_candidate" not in signals:
                signals.append("authorization_candidate")
        elif p.semantic_type == "traversal":
            if "traversal_signal" not in signals:
                signals.append("traversal_signal")
        elif p.semantic_type in ("string", "filename", "session_token"):
            if p.semantic_type == "session_token" and "authentication_signal" not in signals:
                signals.append("authentication_signal")
            elif "injection_candidate" not in signals:
                signals.append("injection_candidate")
    if any(rb.forbidden for rb in facts.responses):
        signals.append("forbidden_response")
    if any(rb.redirect for rb in facts.responses):
        signals.append("redirect_behavior")
    if facts.authentication and facts.authentication.session_hints:
        if "session_context" not in signals:
            signals.append("session_context")
    facts.signals = signals
    return facts


def _parse_query_params(path: str, facts: ApplicationFacts) -> None:
    q = urlsplit(path).query
    if not q:
        return
    for k, vals in parse_qs(q, keep_blank_values=True).items():
        for v in vals:
            facts.parameters.append(ParameterFact(
                name=k, value=v, location="query",
                semantic_type=_semantic_type(k, v)))


def application_facts_render(state: Any, max_entries: int = 6) -> str:
    """Compact <application-facts> prompt block (enrichment only, never proof).

    Shows discovered endpoints with query parameters, object references, the
    principal, response behavior, and class-agnostic signals. Never dumps raw
    HTML; raw output stays untrusted.
    """
    af: Dict[str, Any] = getattr(state, "application_facts", None) or {}
    lines: List[str] = []
    seen_urls: set = set()
    # Parameterized endpoints first: the model must see WHERE a parameter
    # lives (the concrete path with its query string), not just the bare name.
    # Paths already represented as object references are skipped (duplicate).
    _orf_paths: set = set()
    for _facts in af.values():
        for _o in _facts.get("object_refs") or []:
            _p0 = (_o.get("path") or "").split("?", 1)[0].rstrip("/")
            if _p0:
                _orf_paths.add(_p0)
    for _facts in af.values():
        for _e in _facts.get("endpoints") or []:
            _path = _e.get("path") or ""
            _base = _path.split("?", 1)[0].rstrip("/")
            if "?" not in _path or _path in seen_urls or _base in _orf_paths:
                continue
            seen_urls.add(_path)
            lines.append(f"- parameterized endpoint: {_path}")
    for _facts in af.values():
        ors = _facts.get("object_refs") or []
        for o in ors:
            url = f"{o['path']}?{o['parameter']}={o['current_identifier']}"
            if url in seen_urls:
                continue
            seen_urls.add(url)
            principal = f", principal={o.get('principal')}" if o.get("principal") else ""
            lines.append(
                f"- object reference: {url} (param={o['parameter']}, "
                f"current={o['current_identifier']}{principal}, "
                f"access_class={o.get('access_class', 'unknown')})")
    params_seen: set = set()
    for _facts in af.values():
        for p in _facts.get("parameters") or []:
            key = (p["name"], p["semantic_type"])
            if key in params_seen:
                continue
            params_seen.add(key)
            lines.append(f"- parameter: {p['name']} ({p['semantic_type']})")
    signals_seen: set = set()
    for _facts in af.values():
        for sig in _facts.get("signals") or []:
            if sig in signals_seen:
                continue
            signals_seen.add(sig)
            lines.append(f"- signal: {sig}")
    for _facts in af.values():
        auth = _facts.get("authentication")
        if auth and auth.get("principal"):
            pid = auth.get("principal_id")
            extra = f" (id={pid})" if pid else ""
            lines.append(f"- principal: {auth['principal']}{extra}")
            break
    for _facts in af.values():
        for rb in _facts.get("responses") or []:
            if rb.get("forbidden"):
                lines.append(f"- response: forbidden (HTTP {rb.get('status')})")
                break
    if not lines:
        return "- none yet"
    return "\n".join(lines[:max_entries])


def _classify_access_class(path: str,
                           auth: Optional["AuthenticationFact"]) -> str:
    """P42 F-16: classify an endpoint path's access class.

    Returns one of ``read``, ``write``, ``admin``, ``role_restricted``,
    ``authenticated``, ``public``, ``unknown``. The candidate
    generator uses the result to decide whether a parameterized
    endpoint warrants an authorization hypothesis even when the
    identifier is non-numeric.
    """
    if not path:
        return "unknown"
    p = path.lower()
    # Admin / role-restricted tokens.
    admin_tokens = ("admin", "administration", "role", "permission",
                    "configuration", "config", "settings", "manage",
                    "console", "dashboard", "internal", "private",
                    "secret", "debug")
    for tok in admin_tokens:
        if f"/{tok}" in p or f"/{tok}s" in p:
            return "admin"
    if auth and auth.principal:
        # Authenticated endpoints — the URL itself doesn't say admin
        # but the principal is set; classify as role_restricted so
        # the candidate generator can opt to validate.
        if "/user" in p or "/account" in p or "/profile" in p \
                or "/me" in p:
            return "authenticated"
    if "/login" in p or "/signin" in p or "/auth" in p \
            or "/register" in p:
        return "public"
    return "unknown"
