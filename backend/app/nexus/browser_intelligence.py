"""P5: Deterministic browser observation intelligence.

Pure, bounded, metadata-only processing of structured browser observations
produced by the gate-integrated ``browser_observe`` capability. No I/O, no
LLM, no execution path. Cookie VALUES never appear in any dump, evidence or
telemetry; console/title text is redacted; navigation is clamped to the
mission target's host (SSRF policy from app.core.url_policy).

The browser driver renders its observation as a deterministic text dump
(``[browser] <kind> ...`` lines); the generic P9 surface/application-fact
extractors get a tool branch (see app/nexus/surface_tracker.py and
app/nexus/application_facts.py) so browser observations flow through the
same evidence -> surface -> profile -> objective pipeline as every other
tool.
"""
import os
import re
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from app.core.secret_redaction import deep_redact, redact_sshpass_commands
from app.nexus.application_facts import (
    ApplicationFacts, EndpointFact, ParameterFact, ResponseBehaviorFact)

# ── bounded per-mission browser budget (env-overridable defaults) ────────────
BROWSER_MAX_PAGES = int(os.environ.get("BROWSER_MAX_PAGES", "8"))
BROWSER_MAX_DEPTH = int(os.environ.get("BROWSER_MAX_DEPTH", "1"))
BROWSER_MAX_REQUESTS = int(os.environ.get("BROWSER_MAX_REQUESTS", "60"))
BROWSER_MAX_SECONDS = float(os.environ.get("BROWSER_MAX_SECONDS", "45"))
BROWSER_MAX_OBSERVATIONS = int(os.environ.get("BROWSER_MAX_OBSERVATIONS", "40"))
BROWSER_MAX_CONSOLE = int(os.environ.get("BROWSER_MAX_CONSOLE", "12"))
BROWSER_MAX_STORAGE_KEYS = int(os.environ.get("BROWSER_MAX_STORAGE_KEYS", "16"))
BROWSER_MAX_COOKIES = int(os.environ.get("BROWSER_MAX_COOKIES", "16"))
BROWSER_PAGE_TIMEOUT_MS = int(os.environ.get("BROWSER_PAGE_TIMEOUT_MS", "15000"))

# ── deterministic observation info-value (bounded, [0, 1]) ──────────────────
OBS_INFO_VALUE: Dict[str, float] = {
    "api_request": 0.9,
    "form": 0.6,
    "input": 0.45,
    "script": 0.3,
    "security_header": 0.5,
    "link": 0.15,
    "cookie_metadata": 0.2,
    "storage_metadata": 0.25,
    "console": 0.05,
    "technology": 0.4,
    "page": 0.1,
}

# security-relevant response headers we report (values are policy strings,
# never secrets; absent ones are explicitly reported as "missing")
SECURITY_HEADERS: Tuple[str, ...] = (
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
)

# flag-like token scrub (mirrors the planner's redaction behavior) — applied
# to dump render output so flag payloads never leave the observation layer
_FLAG_TOKEN_RE = re.compile(
    r"(?i)\b(flag|ctf)\{[^}\s]{0,200}\}")
_CREDENTIAL_LINE_RE = re.compile(
    r"(?i)\b(password|passwd|secret|api[_-]?key|token)\s*[=:]\s*\S+")

_MARKER_RE = re.compile(r"^\[browser\] (\w+)(?: (.*))?$")
_SKIP_TARGET_PREFIXES = ("javascript:", "mailto:", "data:", "tel:", "about:")

_DUMP_KINDS = (
    "page", "link", "form", "input", "script", "api", "cookie", "storage",
    "console", "xss", "tech", "header", "missing", "budget", "scope", "error",
)


# ── scope / origin (pure URL policy, no network) ─────────────────────────────
def _split_host_port(url: str) -> Tuple[str, Optional[int], str]:
    try:
        p = urlsplit(url)
    except ValueError:
        return "", None, ""
    host = (p.hostname or "").lower().rstrip(".")
    return host, p.port, p.scheme.lower()


def normalize_page_url(url: str) -> str:
    """Strip fragment and default ports for stable dedup keys."""
    try:
        p = urlsplit(url)
    except ValueError:
        return url
    if p.scheme not in ("http", "https"):
        return url
    host = (p.hostname or "").lower()
    port = p.port
    if port == 80 and p.scheme == "http":
        port = None
    if port == 443 and p.scheme == "https":
        port = None
    netloc = host if port is None else f"{host}:{port}"
    path = p.path or "/"
    query = f"?{p.query}" if p.query else ""
    return f"{p.scheme}://{netloc}{path}{query}"


def same_origin(url_a: str, url_b: str) -> bool:
    ha, pa, sa = _split_host_port(url_a)
    hb, pb, sb = _split_host_port(url_b)
    return bool(ha) and ha == hb and pa == pb and sa == sb


def url_in_scope(url: str, mission_target: str) -> bool:
    """True when ``url`` is on the same origin as the mission target.

    Stricter than the SSRF policy alone: browser navigation is clamped to
    the mission target's own host (scheme + port + host equality), so
    browser observations can never leak across origins.
    """
    if not url or not mission_target:
        return False
    if not url.startswith(("http://", "https://")):
        return False
    return same_origin(url, mission_target)


def redirect_allowed(final_url: str, mission_host: str) -> bool:
    """Same-host redirect clamp (pure, used by the driver + tests)."""
    host, _, scheme = _split_host_port(final_url)
    if not host:
        return False
    if scheme not in ("http", "https"):
        return False
    return host == (mission_host or "").lower().rstrip(".")


def _path_of(url_or_path: str) -> str:
    """Normalized local path for a dump target (absolute paths only).

    SPA fragment routes (``#/login``) map to their path (``/login``),
    matching surface_tracker.normalize_path; plain in-page anchors (``#x``)
    are skipped.
    """
    t = (url_or_path or "").strip()
    if t.startswith(_SKIP_TARGET_PREFIXES):
        return ""
    if t.startswith("#/"):
        t = t[1:]
    elif t.startswith("#"):
        return ""
    if t.startswith(("http://", "https://")):
        p = urlsplit(t)
        return p.path or "/"
    if t.startswith("/"):
        return t.split("?", 1)[0].split("#", 1)[0]
    return ""


def _local_target(url_or_path: str, page_url: str) -> str:
    """Path of a dump target, but ONLY when it stays on the observed page's
    own origin (external links/scripts/forms are out of scope and dropped)."""
    t = (url_or_path or "").strip()
    if t.startswith(("http://", "https://")):
        if not same_origin(t, page_url):
            return ""
        return _path_of(t)
    return _path_of(t)


# ── observation info-value / dedup ───────────────────────────────────────────
def observation_info_value(kind: str) -> float:
    return max(0.0, min(1.0, OBS_INFO_VALUE.get(kind, 0.1)))


def observation_dedup_key(kind: str, value: str) -> str:
    return f"{kind}:{value}"


# ── dump parsing (deterministic, tolerant) ───────────────────────────────────
def parse_browser_dump(output: str) -> Dict[str, Any]:
    """Parse a ``[browser]`` dump into typed sections (bounded)."""
    out: Dict[str, Any] = {
        "page": {}, "links": [], "forms": [], "inputs": [],
        "scripts": [], "api": [], "cookies": [], "storage": [],
        "console": [], "tech": [], "headers": {}, "missing": [],
        "budget": {}, "scope": [], "errors": [], "dom_xss_canary_executed": False,
    }
    if not output:
        return out
    for line in output.splitlines():
        line = line.strip()
        m = _MARKER_RE.match(line)
        if not m:
            continue
        kind, rest = m.group(1), (m.group(2) or "").strip()
        tokens = rest.split(" ")
        if kind == "page":
            url = tokens[0] if tokens else ""
            status = None
            title = ""
            i = 1
            while i < len(tokens):
                if tokens[i] == "status" and i + 1 < len(tokens):
                    try:
                        status = int(tokens[i + 1])
                    except ValueError:
                        pass
                    i += 2
                elif tokens[i] == "title":
                    title = " ".join(tokens[i + 1:]).strip('"') \
                        if i + 1 < len(tokens) else ""
                    i = len(tokens)
                else:
                    i += 1
            out["page"]["url"] = url
            out["page"]["status"] = status
            out["page"]["title"] = title
        elif kind == "link":
            parts = rest.split(" ", 1)
            path = _path_of(parts[0])
            status = None
            if len(parts) > 1 and parts[1].startswith("status "):
                try:
                    status = int(parts[1].split()[1])
                except (IndexError, ValueError):
                    pass
            if path:
                out["links"].append({"path": path, "status": status})
        elif kind == "form":
            parts = rest.split(" ", 1)
            path = _path_of(parts[0]) if parts else ""
            method = "GET"
            status = None
            if len(parts) > 1:
                stokens = parts[1].split(" ")
                i = 0
                while i < len(stokens):
                    if stokens[i] == "method" and i + 1 < len(stokens):
                        method = stokens[i + 1].upper()
                        i += 2
                    elif stokens[i] == "status" and i + 1 < len(stokens):
                        try:
                            status = int(stokens[i + 1])
                        except ValueError:
                            pass
                        i += 2
                    else:
                        i += 1
            if path:
                out["forms"].append(
                    {"path": path, "method": method, "status": status})
        elif kind == "input":
            parts = rest.split(" ", 3)
            name = parts[0] if parts else ""
            itype = parts[1] if len(parts) > 1 else "text"
            if name:
                out["inputs"].append(
                    {"name": name[:64], "type": itype[:32],
                     "form": parts[3] if len(parts) > 3 else ""})
        elif kind == "script":
            parts = rest.split(" ", 2)
            path = _path_of(parts[0]) if parts else ""
            stype = parts[1] if len(parts) > 1 else ""
            status = None
            if len(parts) > 2 and parts[2].startswith("status "):
                try:
                    status = int(parts[2].split()[1])
                except (IndexError, ValueError):
                    pass
            if path:
                out["scripts"].append(
                    {"path": path, "type": stype[:32], "status": status})
        elif kind == "api":
            parts = rest.split(" ", 1)
            method = (parts[0] if parts else "GET").upper()
            status = None
            ct = ""
            path = ""
            if len(parts) > 1:
                stokens = parts[1].split(" ")
                path = _path_of(stokens[0]) if stokens else ""
                i = 1
                while i < len(stokens):
                    if stokens[i] == "status" and i + 1 < len(stokens):
                        try:
                            status = int(stokens[i + 1])
                        except ValueError:
                            pass
                        i += 2
                    elif stokens[i] == "ct" and i + 1 < len(stokens):
                        ct = stokens[i + 1][:64]
                        i += 2
                    else:
                        i += 1
            if path:
                out["api"].append({"method": method, "path": path,
                                   "status": status, "content_type": ct})
        elif kind == "cookie":
            name = tokens[0] if tokens else ""
            meta: Dict[str, str] = {"name": name[:64]}
            i = 1
            while i < len(tokens):
                if tokens[i] == "domain" and i + 1 < len(tokens):
                    meta["domain"] = tokens[i + 1][:128]
                    i += 2
                elif tokens[i] == "path" and i + 1 < len(tokens):
                    meta["path"] = tokens[i + 1][:128]
                    i += 2
                elif tokens[i] == "samesite" and i + 1 < len(tokens):
                    meta["samesite"] = tokens[i + 1][:16]
                    i += 2
                elif tokens[i] == "secure":
                    meta["secure"] = "true"
                    i += 1
                elif tokens[i] == "httponly":
                    meta["httponly"] = "true"
                    i += 1
                else:
                    i += 1
            if name:
                out["cookies"].append(meta)
        elif kind == "storage":
            parts = rest.split(" ", 2)
            skind = parts[0] if parts else "local"
            keys = parts[2].strip("[]").split(",") if len(parts) > 2 else []
            out["storage"].append({"kind": skind,
                                   "keys": [k.strip()[:64] for k in keys][:BROWSER_MAX_STORAGE_KEYS]})
        elif kind == "console":
            parts = rest.split(" ", 1)
            level = parts[0] if parts else "log"
            text = parts[1].strip('"') if len(parts) > 1 else ""
            out["console"].append({"level": level[:16], "text": text[:200]})
        elif kind == "xss":
            out["dom_xss_canary_executed"] = (rest == "canary-executed")
        elif kind == "tech":
            parts = rest.split(" ", 1)
            provenance = parts[0] if parts else "observed"
            out["tech"].append({"provenance": provenance[:16],
                                "name": (parts[1] if len(parts) > 1 else "")[:64]})
        elif kind == "header":
            parts = rest.split(": ", 1)
            if len(parts) == 2:
                out["headers"][parts[0].strip().lower()[:64]] = parts[1].strip()[:200]
        elif kind == "missing":
            out["missing"].append(rest.strip()[:64])
        elif kind == "budget":
            for seg in rest.split(" "):
                if "=" in seg:
                    k, v = seg.split("=", 1)
                    if k in ("pages", "depth", "requests"):
                        try:
                            out["budget"][k] = int(v)
                        except ValueError:
                            pass
                    elif k == "seconds":
                        try:
                            out["budget"]["seconds"] = float(v)
                        except ValueError:
                            pass
        elif kind == "scope":
            out["scope"].append(rest.strip()[:300])
        elif kind == "error":
            out["errors"].append(rest.strip()[:200])
    return out


# ── dump rendering (deterministic; values never included) ───────────────────
def render_browser_dump(obs: Dict[str, Any]) -> str:
    """Render one structured observation as the deterministic dump text.

    Redaction is applied at render time: console/title text passes the
    credential/flag scrubbers, and cookie/storage sections only ever carry
    metadata (values are structurally absent).
    """
    lines: List[str] = []
    page = obs.get("page") or {}
    url = str(page.get("url") or obs.get("page_url") or "")
    status = page.get("status") or obs.get("http_status")
    title = str(page.get("title") or obs.get("title") or "")
    title = _scrub_text(title)
    if url:
        line = f"[browser] page {url}"
        if status is not None:
            line += f" status {int(status)}"
        if title:
            line += f" title \"{title[:160]}\""
        lines.append(line)
    _page_url = str(page.get("url") or obs.get("page_url") or "")
    for link in obs.get("links") or []:
        p = _local_target(str(link.get("path") or link), _page_url)
        if not p:
            continue
        line = f"[browser] link {p}"
        if link.get("status") is not None:
            line += f" status {int(link['status'])}"
        lines.append(line)
    for form in obs.get("forms") or []:
        p = _local_target(str(form.get("path") or ""), _page_url)
        if not p:
            continue
        line = f"[browser] form {p} method {str(form.get('method') or 'GET').upper()}"
        if form.get("status") is not None:
            line += f" status {int(form['status'])}"
        lines.append(line)
    for inp in obs.get("inputs") or []:
        name = str(inp.get("name") or "")[:64]
        if not name:
            continue
        lines.append(f"[browser] input {name} {str(inp.get('type') or 'text')[:32]}")
    for script in obs.get("scripts") or []:
        p = _local_target(str(script.get("path") or ""), _page_url)
        if not p:
            continue
        line = f"[browser] script {p} {str(script.get('type') or '')[:32]}"
        if script.get("status") is not None:
            line += f" status {int(script['status'])}"
        lines.append(line)
    for req in obs.get("api_requests") or obs.get("api") or []:
        method = str(req.get("method") or "GET").upper()[:16]
        p = _local_target(str(req.get("url") or req.get("path") or ""), _page_url)
        if not p:
            continue
        line = f"[browser] api {method} {p}"
        if req.get("status") is not None:
            line += f" status {int(req['status'])}"
        ct = str(req.get("content_type") or req.get("ct") or "")[:64]
        if ct:
            line += f" ct {ct}"
        lines.append(line)
    for cookie in (obs.get("cookies_metadata") or obs.get("cookies") or [])[:BROWSER_MAX_COOKIES]:
        name = str(cookie.get("name") or "")[:64]
        if not name:
            continue
        line = f"[browser] cookie {name}"
        if cookie.get("domain"):
            line += f" domain {str(cookie['domain'])[:128]}"
        if cookie.get("path"):
            line += f" path {str(cookie['path'])[:128]}"
        if str(cookie.get("secure") or "").lower() in ("true", "1"):
            line += " secure"
        if str(cookie.get("httponly") or "").lower() in ("true", "1"):
            line += " httponly"
        if cookie.get("samesite"):
            line += f" samesite {str(cookie['samesite'])[:16]}"
        lines.append(line)
    for entry in (obs.get("storage_metadata") or obs.get("storage") or []):
        skind = str(entry.get("kind") or "local")[:16]
        keys = entry.get("keys") or []
        if not keys:
            continue
        shown = [str(k)[:64] for k in keys][:BROWSER_MAX_STORAGE_KEYS]
        lines.append(f"[browser] storage {skind} keys [{','.join(shown)}]")
    for ev in (obs.get("console_events") or obs.get("console") or [])[:BROWSER_MAX_CONSOLE]:
        if isinstance(ev, dict):
            level = str(ev.get("level") or "log")[:16]
            text = _scrub_text(str(ev.get("text") or ""))[:200]
        else:
            level, text = "log", _scrub_text(str(ev))[:200]
        if text:
            lines.append(f"[browser] console {level} \"{text}\"")
    if obs.get("dom_xss_canary_executed"):
        lines.append("[browser] xss canary-executed")
    for tech in (obs.get("technologies") or obs.get("tech") or [])[:16]:
        if isinstance(tech, dict):
            prov = str(tech.get("provenance") or "observed")[:16]
            name = str(tech.get("name") or "")[:64]
        else:
            prov, name = "observed", str(tech)[:64]
        if name:
            lines.append(f"[browser] tech {prov} {name}")
    headers = obs.get("security_headers") or obs.get("headers") or {}
    for name, value in headers.items():
        if str(name).lower() in SECURITY_HEADERS:
            lines.append(f"[browser] header {str(name).lower()}: {_scrub_text(str(value))[:200]}")
    for missing in (obs.get("missing_security_headers") or obs.get("missing") or []):
        lines.append(f"[browser] missing {str(missing)[:64]}")
    scope = obs.get("scope") or []
    for entry in scope:
        lines.append(f"[browser] scope {str(entry)[:300]}")
    if obs.get("scope_blocked"):
        lines.append(f"[browser] scope block {str(obs.get('scope_block_reason') or '')[:300]}")
    errors = obs.get("errors") or []
    for err in errors:
        lines.append(f"[browser] error {str(err)[:200]}")
    budget = obs.get("budget") or {}
    if budget:
        parts = []
        for k in ("pages", "depth", "requests"):
            if budget.get(k) is not None:
                parts.append(f"{k}={int(budget[k])}")
        if budget.get("seconds") is not None:
            parts.append(f"seconds={round(float(budget['seconds']), 1)}")
        if parts:
            lines.append(f"[browser] budget {' '.join(parts)}")
    return "\n".join(lines)


def _scrub_text(text: str) -> str:
    if not text:
        return ""
    text = redact_sshpass_commands(text)
    text = _FLAG_TOKEN_RE.sub("[REDACTED]", text)
    return _CREDENTIAL_LINE_RE.sub("[REDACTED]", text)


# ── P9 surface hints from a browser dump ─────────────────────────────────────
def browser_dump_hints(output: str) -> List[Tuple[str, Optional[int]]]:
    """(normalized_path, http_status_or_None) pairs for the surface registry."""
    dump = parse_browser_dump(output)
    found: Dict[str, Optional[int]] = {}
    for entry in dump["links"]:
        found.setdefault(entry["path"], entry["status"])
    for entry in dump["forms"]:
        found.setdefault(entry["path"], entry["status"])
    for entry in dump["scripts"]:
        found.setdefault(entry["path"], entry["status"])
    for entry in dump["api"]:
        found.setdefault(entry["path"], entry["status"])
    page_path = _path_of(dump["page"].get("url") or "")
    if page_path:
        found.setdefault(page_path, dump["page"].get("status"))
    return [(p, st) for p, st in found.items()]


# ── structured application facts from a browser dump ─────────────────────────
def browser_dump_facts(output: str) -> ApplicationFacts:
    dump = parse_browser_dump(output)
    facts = ApplicationFacts()
    page_path = _path_of(dump["page"].get("url") or "")
    if page_path:
        facts.endpoints.append(EndpointFact(
            method="GET", path=page_path, source="browser"))
    for entry in dump["forms"]:
        facts.endpoints.append(EndpointFact(
            method=entry["method"] or "GET", path=entry["path"], source="browser"))
    for entry in dump["api"]:
        facts.endpoints.append(EndpointFact(
            method=entry["method"] or "GET", path=entry["path"], source="browser"))
    for entry in dump["inputs"]:
        if entry["name"]:
            facts.parameters.append(ParameterFact(
                name=entry["name"], value="",
                location="form" if entry.get("form") else "query",
                semantic_type="string"))
    statuses: List[int] = []
    if dump["page"].get("status") is not None:
        statuses.append(int(dump["page"]["status"]))
    for entry in dump["api"]:
        if entry["status"] is not None:
            statuses.append(int(entry["status"]))
    for code in statuses[:8]:
        facts.responses.append(ResponseBehaviorFact(
            status=code, forbidden=code in (401, 403, 405),
            redirect="1" if code in (301, 302, 303, 307, 308) else None))
    for tech in dump["tech"]:
        facts.signals.append(
            f"technology {tech['name']} ({tech['provenance']})")
    for missing in dump["missing"]:
        facts.signals.append(f"missing {missing} header")
    return facts


# ── per-mission budget + telemetry (planner hook) ────────────────────────────
def browser_budget_exhausted(state: Any) -> bool:
    """Deterministic budget guard (pure arithmetic on mission telemetry)."""
    tel = getattr(state, "browser_telemetry", None) or {}
    if tel.get("exhausted"):
        return True
    pages = int(tel.get("pages_visited") or 0)
    requests = int(tel.get("requests") or 0)
    seconds = float(tel.get("seconds") or 0.0)
    return pages >= BROWSER_MAX_PAGES or requests >= BROWSER_MAX_REQUESTS \
        or seconds >= BROWSER_MAX_SECONDS


def ingest_browser_step(state: Any, step: Any) -> Dict[str, Any]:
    """Planner hook: parse a browser_observe dump into bounded per-mission
    telemetry + a structured BrowserObservation record. Pure and bounded."""
    tel = dict(getattr(state, "browser_telemetry", None) or {})
    tel.setdefault("pages_visited", 0)
    tel.setdefault("requests", 0)
    tel.setdefault("seconds", 0.0)
    tel.setdefault("observations", 0)
    tel.setdefault("dedup_skipped", 0)
    tel.setdefault("api_surfaces", 0)
    tel.setdefault("parameter_names", 0)
    tel.setdefault("technologies", 0)
    tel.setdefault("console_events", 0)
    tel.setdefault("last_error", "")
    tel.setdefault("exhausted", False)
    seen = set(tel.get("seen_urls") or [])
    output = getattr(step, "output", None) or ""
    dump = parse_browser_dump(output)
    page_url = dump["page"].get("url") or ""
    dup_page = False
    if page_url:
        dup_page = normalize_page_url(page_url) in seen
        if dup_page:
            tel["dedup_skipped"] = int(tel["dedup_skipped"]) + 1
        else:
            seen.add(normalize_page_url(page_url))
            tel["pages_visited"] = int(tel["pages_visited"]) + 1
            tel["seen_urls"] = sorted(seen)[:64]
    budget = dump["budget"] or {}
    if budget.get("requests"):
        tel["requests"] = int(tel["requests"]) + int(budget["requests"])
    if budget.get("seconds"):
        tel["seconds"] = round(
            float(tel["seconds"]) + float(budget["seconds"]), 1)
    tel["observations"] = int(tel["observations"]) + sum(
        len(dump[k]) for k in ("links", "forms", "inputs", "scripts", "api"))
    tel["api_surfaces"] = int(tel["api_surfaces"]) + len(dump["api"])
    tel["parameter_names"] = int(tel["parameter_names"]) + len(dump["inputs"])
    tel["technologies"] = int(tel["technologies"]) + len(dump["tech"])
    tel["console_events"] = int(tel["console_events"]) + len(dump["console"])
    if dump["errors"]:
        tel["last_error"] = dump["errors"][-1]
    tel["exhausted"] = browser_budget_exhausted(state) or (
        int(tel["pages_visited"]) >= BROWSER_MAX_PAGES
        or int(tel["requests"]) >= BROWSER_MAX_REQUESTS
        or float(tel["seconds"]) >= BROWSER_MAX_SECONDS)
    state.browser_telemetry = tel
    if page_url and not dup_page and len(
            getattr(state, "browser_observations", None) or []) \
            < BROWSER_MAX_OBSERVATIONS:
        from app.nexus.models import BrowserObservation
        from app.nexus.models import BrowserApiRequestObservation
        obs = BrowserObservation(
            observation_id=f"browser-{getattr(step, 'id', 0)}",
            mission_id=getattr(state, "mission_id", "") or "",
            target=getattr(state, "target", None) or "",
            page_url=page_url,
            final_url=page_url,
            http_status=dump["page"].get("status"),
            title=dump["page"].get("title") or "",
            links=[e["path"] for e in dump["links"]],
            forms=[f"{e['method']} {e['path']}" for e in dump["forms"]],
            inputs=[e["name"] for e in dump["inputs"]],
            scripts=[e["path"] for e in dump["scripts"]],
            api_requests=[BrowserApiRequestObservation(
                method=e["method"], url=e["path"], status=e["status"],
                content_type=e["content_type"]) for e in dump["api"]],
            security_headers=dict(dump["headers"]),
            missing_security_headers=list(dump["missing"]),
            cookies_metadata=list(dump["cookies"]),
            storage_metadata=list(dump["storage"]),
            console_events=[e["text"] for e in dump["console"]],
            technologies=[e["name"] for e in dump["tech"]],
            scope_blocked="scope block" in " ".join(dump["scope"]),
            observed_at=time.time(),
        )
        state.browser_observations.append(obs)
    return tel
