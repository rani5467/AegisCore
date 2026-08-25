"""
P9: Generic surface-aware exploration and prioritization.

A SURFACE is a distinct path/endpoint on the mission target (e.g.
"/rest/products/search", "/ftp", "/robots.txt"). The planner needs a
deterministic, evidence-driven registry of discovered surfaces with their
value class, test status, and priority so that:

  - candidate generation is SURFACE-BOUND (never root-collapsed);
  - an untested high-value surface outranks a stale low-confidence
    candidate (the P9 planner rule);
  - previously tested surfaces are penalized;
  - remaining mission time influences priority (cheap-first under
    scarcity).

The mechanism is GENERIC: surface value is derived from path semantics
(api/file/auth/config/data/regular keyword classes), never from target
names, challenge identifiers, or expected flags. It must be equally useful
for any HTTP target.

Security-neutral by construction: pure functions over MissionState, no
I/O, no execution, no new tools, no gate interaction. Every surface-driven
step still passes CommandProposal -> exec_gate -> HITL -> executor -> audit.
"""
from __future__ import annotations

import copy
import re
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

from app.nexus.models import MissionState

# ── Surface extraction ────────────────────────────────────────────────────────

_LINK_RE = re.compile(
    r"""(?:href|src|action)\s*=\s*["']([^"'\r\n]+)["']""", re.I)
_ROBOTS_LINE_RE = re.compile(
    r"^\s*(?:disallow|allow|sitemap)\s*:\s*(/\S+)", re.I | re.M)
_HEADER_HINT_RE = re.compile(
    r"^\s*x-[a-z0-9][a-z0-9\-]*\s*:\s*[^;\r\n]*?(/\S*)", re.I | re.M)
# Scanner result lines: gobuster "/admin (Status: 200)", dirsearch
# "[13:00:00] 200 - 5KB - /admin/", ffuf "admin [Status: 200, Size: 1]",
# dirb "+ http://host/admin/ (CODE:200)", katana/wfuzz URL lines.
_SCANNER_STATUS_RE = re.compile(
    r"(?:^|\s)(/?[a-zA-Z0-9_][a-zA-Z0-9_.\-/?&=]*?)/?\s*"
    r"[\[(]?(?:Status|CODE)\s*:?\s*(\d{3})", re.I | re.M)
# dirsearch-style result lines: "[13:00:00] 200 - 5KB - /admin/"
_SCANNER_DIRSEARCH_RE = re.compile(
    r"(?:^|\s)(\d{3})\s*-\s*\S+\s*-\s*(/[a-zA-Z0-9_][a-zA-Z0-9_.\-/?&=]*)", re.M)
_SCANNER_URL_RE = re.compile(
    r"(?:^|\s)(https?://(?:127\.0\.0\.1|localhost|::1)(?::\d{2,5})?/[a-zA-Z0-9_.\-/?&=]+)",
    re.I | re.M)
_JS_ENDPOINT_RE = re.compile(
    r"""["'](/?(?:rest|api|b2b|ftp|v1|v2|auth|admin|users?|products?|orders?|basket|profile|file|search|graphql|rpc|config|assets|public)/[a-zA-Z0-9_./\-?&=]*)["']""",
    re.I)
_JS_ROUTE_RE = re.compile(
    r"""\bpath\s*:\s*["']([a-zA-Z0-9_.\-/]+)["']""",
    re.I)
# ── Phase 7: generalized SPA/JS extraction (deterministic, target-agnostic) ──
# Minified SPA routers use more shapes than `path:"..."`: redirectTo,
# routerLink, loadChildren chunks, and plain quoted route fragments.
_JS_ROUTE2_RE = re.compile(
    r"""\b(?:redirectTo|routerLink|routerPath|outlet|loadChildren|loadComponent)\s*[=:]\s*(?:\(\)\s*=>\s*import\s*\(\s*)?["']([a-zA-Z0-9_.\-/]+)["']""",
    re.I)
# fetch/XHR/HTTP-client calls with a literal path argument:
#   fetch("/api/x"), .get("/api/y"), .post('/z'), axios("/w"), $http.get(...)
_JS_HTTP_CALL_RE = re.compile(
    r"""(?:\.|\b(?:fetch|[a-z]\$?\.)?)\s*(?:fetch|get|post|put|patch|delete|request)\s*\(\s*["'](/[a-zA-Z0-9_./\-?&=]*)["']""",
    re.I)
# ES template literals that build paths: `/rest/x/${id}` → parameterized path
_JS_TEMPLATE_PATH_RE = re.compile(
    r"""`(/?[a-zA-Z0-9_./\-]*[a-zA-Z0-9_\-]/?)\$\{[^`]{1,60}\}([^`]{0,80})`""")
# String-concatenated API bases: "/api/"+e  → parameterized base
_JS_CONCAT_BASE_RE = re.compile(
    r"""["'](/[a-zA-Z0-9_][a-zA-Z0-9_./\-]*/)["']\s*\+\s*[A-Za-z_$][A-Za-z0-9_$.$]*""")
# Quoted standalone route fragments in router contexts (minified Angular):
# {path:"admin",...} without spaces is already covered by _JS_ROUTE_RE (\s*).
# This catches bare segment arrays like routes:["x","y/z"].
_JS_ROUTE_ARRAY_RE = re.compile(
    r"""\broutes\s*:\s*\[([^\]]{1,400})\]""")


def _paramify(segment_path: str) -> str:
    """Normalize a dynamic path to a parameterized surface path: template
    placeholders (${...}), route params (:id) and interpolated tails become a
    single {param} segment so the same resource dedupes to one surface."""
    import re as _re
    p = _re.sub(r"\$\{[^}]{0,60}\}", "{param}", segment_path)
    p = _re.sub(r"/:[a-zA-Z0-9_]+\b", "/{param}", p)
    p = _re.sub(r"\{param\}(?:/\{param\})+", "/{param}", p)
    return p or "/"


def _extract_js_surface_hints(output: str,
                              found: Dict[str, int]) -> None:
    """Phase 7: generalized deterministic JS/SPA extraction layered on the
    legacy endpoint/route regexes. Pure string analysis of tool output —
    no target knowledge, no network access."""
    def _ok(p: str) -> bool:
        # relative-import noise ("/./x.module") is never a surface
        return bool(p) and "/./" not in p and len(p) < 200 and "\n" not in p

    for m in _JS_ROUTE2_RE.finditer(output):
        route = m.group(1).strip()
        if route and route not in ("**", "."):
            p = normalize_path(route if route.startswith("/") else f"/#/{route}")
            if _ok(p):
                found.setdefault(p, None)
    for m in _JS_HTTP_CALL_RE.finditer(output):
        p = normalize_path(_paramify(m.group(1)))
        if _ok(p):
            found.setdefault(p, None)
    for m in _JS_TEMPLATE_PATH_RE.finditer(output):
        head, tail = m.group(1), m.group(2) or ""
        candidate = _paramify(head + "${x}" + tail.split("${")[0])
        p = normalize_path(candidate)
        if _ok(p) and p != "/" and not p.endswith((".js", ".css", ".png", ".map")):
            found.setdefault(p, None)
    for m in _JS_CONCAT_BASE_RE.finditer(output):
        base = m.group(1).rstrip("/")
        if base.count("/") <= 4:
            p = normalize_path(base + "/{param}")
            if _ok(p):
                found.setdefault(p, None)
    for m in _JS_ROUTE_ARRAY_RE.finditer(output):
        for seg in re.findall(r"""["']([a-zA-Z0-9_][a-zA-Z0-9_./\-]*)["']""",
                              m.group(1)):
            if seg and not seg.startswith("."):
                p = normalize_path(f"/#/{seg.lstrip('/')}")
                if _ok(p):
                    found.setdefault(p, None)

# ── Generic surface value classes (never target-specific) ─────────────────────

_AUTH_KW = ("login", "signin", "auth", "admin", "administration", "profile",
            "register", "account", "session", "password", "forgot", "user",
            "users")
_FILE_KW = ("ftp", "upload", "download", "file", "files", "backup", "dump",
            "archive", "git", "doc", "pdf", "zip", "tar", "well-known",
            "js", "javascript", "script", "bundle")
_API_KW = ("api", "rest", "graphql", "rpc", "v1", "v2", "ws", "socket",
           "oauth", "token")
_DATA_KW = ("search", "query", "lookup", "filter", "list", "detail", "view",
            "data", "product", "products", "orders", "order", "customers",
            "customer", "items", "item")
_CONFIG_KW = ("config", "settings", "debug", "internal", "console", "env",
              "status", "health", "metrics", "robots", "sitemap",
              "configuration")

SURFACE_VALUE_SCORES: Dict[str, float] = {
    "api": 0.9,
    "file": 0.8,
    "auth": 0.8,
    "data": 0.7,
    "config": 0.6,
    "regular": 0.35,
    # Phase 7: static resources are CONTEXT TO MINE (their content yields
    # endpoints/routes), never vulnerability hypotheses of their own.
    "asset": 0.2,
}

# Static resource extensions (generic; no target knowledge). A surface whose
# path ends with one of these is classified "asset".
_ASSET_EXTS = (
    ".js", ".mjs", ".css", ".map", ".ico", ".png", ".jpg", ".jpeg", ".gif",
    ".svg", ".webp", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp3",
    ".mp4", ".webm", ".wav", ".woff", ".cur", ".bmp",
)

# Generic REST/API first path segments — an endpoint under one of these is an
# API surface even when later segments contain auth-ish keywords
# ("/rest/admin/x" is an API, not a login page).
_API_PREFIX_SEGMENTS = ("api", "rest", "graphql", "rpc", "v1", "v2", "v3",
                        "b2b", "sockjs", "socket.io")

# STRONG auth-ACTION segments: an endpoint whose final segments perform an
# authentication ACTION stays an auth surface even under an API prefix —
# that routes it to the dedicated login-validation tooling.
# ("/rest/user/login" -> auth, "/rest/admin/configuration" -> api)
_AUTH_ACTION_SEGMENTS = ("login", "signin", "signout", "logout", "register",
                         "signup", "forgot", "password", "recover")

# Phase 2: surface lifecycle states (deterministic, terminal states never
# revert). Every registry entry carries one of these; legacy entries without
# the key behave as DISCOVERED.
SURFACE_STATUS_DISCOVERED = "DISCOVERED"
SURFACE_STATUS_IN_PROGRESS = "IN_PROGRESS"
SURFACE_STATUS_TESTED = "TESTED"
SURFACE_STATUS_CONFIRMED = "CONFIRMED"
SURFACE_STATUS_REFUTED = "REFUTED"
SURFACE_STATUS_ABANDONED = "ABANDONED"

_STATUS_TERMINAL = frozenset({
    SURFACE_STATUS_CONFIRMED, SURFACE_STATUS_REFUTED,
    SURFACE_STATUS_ABANDONED,
})

# Allowed transitions: DISCOVERED -> IN_PROGRESS -> TESTED -> (CONFIRMED |
# REFUTED); any non-terminal state may be ABANDONED; terminal states never
# transition. REFUTED is itself terminal (a refuted surface is a closed
# negative finding, not an abandonment).
_LIFECYCLE_ALLOWED: Dict[str, frozenset] = {
    SURFACE_STATUS_DISCOVERED: frozenset({
        SURFACE_STATUS_IN_PROGRESS, SURFACE_STATUS_TESTED,
        SURFACE_STATUS_CONFIRMED, SURFACE_STATUS_REFUTED,
        SURFACE_STATUS_ABANDONED}),
    SURFACE_STATUS_IN_PROGRESS: frozenset({
        SURFACE_STATUS_TESTED, SURFACE_STATUS_CONFIRMED,
        SURFACE_STATUS_REFUTED, SURFACE_STATUS_ABANDONED}),
    SURFACE_STATUS_TESTED: frozenset({
        SURFACE_STATUS_CONFIRMED, SURFACE_STATUS_REFUTED,
        SURFACE_STATUS_ABANDONED}),
    SURFACE_STATUS_CONFIRMED: frozenset(),
    SURFACE_STATUS_REFUTED: frozenset(),
    SURFACE_STATUS_ABANDONED: frozenset(),
}

# Evidence item refs kept per surface (bounded telemetry).
_EVIDENCE_ITEM_REFS_CAP = 8
# A surface is "exhausted" after this many failed tests or negative verdicts
# (deterministic threshold; used by get_exhausted_surfaces).
_EXHAUSTED_FAILED_TESTS = 3
_EXHAUSTED_NEGATIVE_VERDICTS = 2
# Bounded telemetry: keep at most this many surface_events on the state.
_SURFACE_EVENTS_CAP = 100



def classify_surface(path: str) -> Tuple[str, float]:
    """Generic value class of a surface path (never target-specific).

    Order matters: static assets first (they are context to mine, never
    hypotheses), then API prefixes before auth keywords ("/rest/admin/x" is
    an API), then auth before config (admin), api before data (rest/search),
    file before config (ftp/well-known).
    """
    low = (path or "").lower().rstrip("/")
    if low.endswith(_ASSET_EXTS):
        return "asset", SURFACE_VALUE_SCORES["asset"]
    segments = [seg for seg in low.split("/") if seg]
    # auth ACTION beats the API prefix (login endpoints keep their tooling)
    if any(seg in _AUTH_ACTION_SEGMENTS for seg in segments[-2:]):
        return "auth", SURFACE_VALUE_SCORES["auth"]
    first = segments[0] if segments else ""
    if first in _API_PREFIX_SEGMENTS:
        return "api", SURFACE_VALUE_SCORES["api"]
    if any(k in low for k in _AUTH_KW):
        return "auth", SURFACE_VALUE_SCORES["auth"]
    if any(k in low for k in _API_KW):
        return "api", SURFACE_VALUE_SCORES["api"]
    if any(k in low for k in _FILE_KW):
        return "file", SURFACE_VALUE_SCORES["file"]
    if any(k in low for k in _DATA_KW):
        return "data", SURFACE_VALUE_SCORES["data"]
    if any(k in low for k in _CONFIG_KW):
        return "config", SURFACE_VALUE_SCORES["config"]
    return "regular", SURFACE_VALUE_SCORES["regular"]


def is_asset_path(path: str) -> bool:
    """True when the path is a static resource (context to mine, not a
    vulnerability hypothesis). Deterministic, extension-based."""
    return (path or "").lower().rstrip("/").endswith(_ASSET_EXTS)


def normalize_path(path: str) -> str:
    """Normalize a discovered path: keep query, drop fragments, ensure /.
    SPA fragment routes ("/#/jobs") become their path ("/jobs") so client-
    side routes are tracked as surfaces like any other."""
    path = (path or "").strip()
    if not path:
        return ""
    if "#" in path:
        frag = path.split("#", 1)[1]
        if frag.startswith("/"):
            return "/" + frag.lstrip("/")   # SPA client-side route
        path = path.split("#", 1)[0] or "/"
    if path.startswith("http"):
        from urllib.parse import urlsplit
        s = urlsplit(path)
        path = (s.path or "/") + (f"?{s.query}" if s.query else "")
    # trailing-slash folding applies to the PATH portion only; a query string
    # must survive verbatim ("/products/?id=1" == "/products?id=1").
    if "?" in path:
        _p, _q = path.split("?", 1)
        _p = _p.rstrip("/") or "/"
        path = f"{_p}?{_q}"
    else:
        path = path.rstrip("/") or "/"
    if not path.startswith("/"):
        path = "/" + path
    return path


# P16: ffuf/dirsearch-style result lines carrying a body size:
#   "/admin [Status: 200, Size: 9393, Words: 466, ...]"
_SCANNER_SIZE_RE = re.compile(
    r"(/[a-zA-Z0-9_][a-zA-Z0-9_.\-/]*)?\s*\[Status:\s*(\d{3}),\s*Size:\s*(\d+)",
    re.I)

# A (status, size) fingerprint seen on at least this many distinct paths is a
# SOFT-404 BASELINE: the target answers identically to everything, so those
# paths carry zero discovery value and the scan is pure budget burn.
SOFT404_MIN_HITS = 10


def soft404_baseline(output: str) -> Optional[Tuple[int, int, int]]:
    """P16: detect a soft-404 baseline in scanner output.

    Returns (hits, status, size) when ≥ SOFT404_MIN_HITS distinct paths share
    one identical (status, size) fingerprint — the deterministic signature of
    a server that answers 200-with-the-same-page for every path. None when
    output is heterogeneous (a scanner finding real, differentiated content).
    Pure string analysis; generic; no target knowledge."""
    if not output:
        return None
    fingerprints: Counter = Counter()
    for m in _SCANNER_SIZE_RE.finditer(output):
        fingerprints[(int(m.group(2)), int(m.group(3)))] += 1
    if not fingerprints:
        return None
    (status, size), hits = fingerprints.most_common(1)[0]
    distinct = sum(fingerprints.values())
    # dominant fingerprint must be both frequent AND clearly dominant
    if hits >= SOFT404_MIN_HITS and hits >= 0.8 * max(1, distinct):
        return (hits, status, size)
    return None


# ── Phase 7 fix: target-behavioral signal SOFT_200_DETECTED ─────────────────
# Benchmark shop_ctf_postfix_oxalpha_v3: ffuf/dirsearch/feroxbuster burned
# ~413 s (69 % of the mission budget) against a SPA that answers every path
# with HTTP 200 / 9393 bytes. The P16 soft-404 filter only dropped the noise
# paths from the registry — it never demoted the STRATEGY, so the validation
# chain kept proposing wordlist scanners. This adds the missing behavioral
# signal: when directory-enumeration output shows a dominant identical
# fingerprint, the TARGET's behavior is recorded once and directory
# enumeration is deterministically demoted for that host for the rest of the
# mission. Generic: no target knowledge; any host that answers uniformly is
# damped exactly the same way.


def record_soft200_signal(state: MissionState, output: str,
                          tool: str, host: str = "") -> bool:
    """Record SOFT_200_DETECTED on ``state`` when ``tool`` is a wordlist
    directory scanner and its output carries the soft-200 fingerprint.

    Returns True when the signal was newly recorded (first detection only —
    bounded telemetry, no repeated events). Pure analysis + two dict writes;
    no I/O, no execution."""
    from app.nexus.validation_control import strategy_for
    if not output or strategy_for(tool or "") != "directory_enumeration":
        return False
    baseline = soft404_baseline(output)
    if baseline is None:
        return False
    signals = getattr(state, "behavioral_signals", None)
    if signals is None:
        signals = {}
        state.behavioral_signals = signals
    sig = signals.setdefault("SOFT_200_DETECTED", {
        "hosts": [], "hits": 0, "status": 0, "size": 0, "tool": "",
        "first_seen_step": ""})
    already = bool(sig.get("hosts"))
    if host and host not in sig["hosts"]:
        sig["hosts"].append(host)
    sig["hits"] = int(baseline[0])
    sig["status"] = int(baseline[1])
    sig["size"] = int(baseline[2])
    sig.setdefault("tools", [])
    if tool and tool not in sig["tools"]:
        sig["tools"].append(tool)
    return not already


def soft200_detected(state: MissionState, host: str = "") -> bool:
    """True when the target behavior signal SOFT_200_DETECTED is active —
    optionally scoped to one host (empty host matches any)."""
    signals = getattr(state, "behavioral_signals", None) or {}
    sig = signals.get("SOFT_200_DETECTED")
    if not sig:
        return False
    if not host:
        return True
    hosts = sig.get("hosts") or []
    return (not hosts) or (host in hosts)


def render_soft200_directive(state: MissionState) -> str:
    """Deterministic prompt block when the soft-200 behavioral signal is
    active: wordlist scanners are pointless against this target and the
    budget must move to structure-aware discovery."""
    signals = getattr(state, "behavioral_signals", None) or {}
    sig = signals.get("SOFT_200_DETECTED")
    if not sig:
        return ""
    return (
        "SOFT_200_DETECTED: this target answered "
        f"HTTP {sig.get('status', 200)} with an identical body size "
        f"({sig.get('size', '?')} bytes) for {sig.get('hits', '>=10')}+ "
        "different wordlist paths. Directory/fuzzing scanners CANNOT "
        "discover anything here — every path looks like a hit. Do NOT run "
        "more wordlist scanners (ffuf/gobuster/dirb/dirsearch/feroxbuster/"
        "wfuzz). Prefer instead: JavaScript bundle mining, API route "
        "extraction, browser routes, authentication surfaces, parameterized "
        "endpoints, and forms.")


def extract_surface_hints(output: str, tool: str) -> List[Tuple[str, Optional[int]]]:
    """Deterministic surface hints from raw tool output (no LLM).

    Returns (normalized_path, http_status_or_None) pairs for every distinct
    surface seen: links/forms, robots.txt directives, x-* header values that
    carry paths, and scanner result lines with status codes. Generic: no
    target knowledge is required.

    P16: paths matching a soft-404 baseline (identical status+size repeated
    across many paths) are dropped — they are noise, not surfaces."""
    if not output:
        return []
    if tool == "browser_observe":
        # P5: structured browser dumps carry their own (path, status) hints;
        # external/scripted targets are already filtered by the dump itself.
        from app.nexus.browser_intelligence import browser_dump_hints
        return browser_dump_hints(output)
    found: Dict[str, int] = {}
    for m in _LINK_RE.finditer(output):
        target = m.group(1).strip()
        if target.startswith(("javascript:", "mailto:", "data:", "#")):
            continue
        if "/" not in target and not target.startswith((".", "http")):
            continue          # truncated/bogus values (e.g. nmap "htt")
        p = normalize_path(target)
        if p:
            found.setdefault(p, None)
    for m in _ROBOTS_LINE_RE.finditer(output):
        p = normalize_path(m.group(1))
        if p:
            found.setdefault(p, None)
    for m in _HEADER_HINT_RE.finditer(output):
        p = normalize_path(m.group(1))
        if p:
            found.setdefault(p, None)
    for m in _SCANNER_STATUS_RE.finditer(output):
        p = normalize_path(m.group(1))
        if p:
            found[p] = int(m.group(2))
    for m in _SCANNER_DIRSEARCH_RE.finditer(output):
        p = normalize_path(m.group(2))
        if p:
            found[p] = int(m.group(1))
    for m in _SCANNER_URL_RE.finditer(output):
        p = normalize_path(m.group(1))
        if p:
            found.setdefault(p, None)
    for m in _JS_ENDPOINT_RE.finditer(output):
        target = m.group(1).strip()
        p = normalize_path(target)
        if p and len(p) < 200 and "\n" not in p:
            found.setdefault(p, None)
    for m in _JS_ROUTE_RE.finditer(output):
        route = m.group(1).strip()
        if route and route != "**" and route != "":
            p = normalize_path("/#/" + route.lstrip("/"))
            if p and len(p) < 200 and "\n" not in p:
                found.setdefault(p, None)
    # Phase 7: generalized SPA/JS structures (routers, HTTP clients,
    # template literals, concat bases, route arrays)
    _extract_js_surface_hints(output, found)
    # P16: soft-404 baseline filtering — a path whose (status, size)
    # fingerprint belongs to a dominant repeated fingerprint is noise.
    baseline: set = set()
    path_size: Dict[str, int] = {}
    fp_count: Counter = Counter()
    for m in _SCANNER_SIZE_RE.finditer(output):
        path_size[m.group(1) or "/"] = int(m.group(3))
        fp_count[(int(m.group(2)), int(m.group(3)))] += 1
    for (status, size), hits in fp_count.items():
        if hits >= SOFT404_MIN_HITS and hits >= 0.8 * max(1, sum(fp_count.values())):
            baseline.add((status, size))
    out = []
    for p, st in found.items():
        if baseline and p in path_size and (st, path_size[p]) in baseline:
            continue
        out.append((p, st))
    return out


# ── Surface registry ──────────────────────────────────────────────────────────

_EMPTY_SURFACE: Dict[str, Any] = {
    "path": "",
    "host": "",
    "value_class": "regular",
    "value_score": 0.35,
    "discovered_by": "",
    "evidence_refs": [],
    "test_history": [],
    "probed": False,
    "failed_tests": 0,
    "negative_verdicts": 0,
    "decoy_hits": 0,
    "first_seen": 0.0,
    "last_tested": 0.0,
    "informative_tests": 0,
    # Phase 2: lifecycle state (see SURFACE_STATUS_*), evidence item refs,
    # last status-change timestamp/reason.
    "status": SURFACE_STATUS_DISCOVERED,
    "evidence_item_refs": [],
    "status_changed": 0.0,
    "status_reason": "",
}


def surface_key(path: str, host: str = "") -> str:
    return f"{host or ''}|{normalize_path(path)}"


def registry(state: MissionState) -> Dict[str, Any]:
    d = getattr(state, "surfaces", None)
    if d is None:
        d = {}
        state.surfaces = d
    return d


def get_surface(state: MissionState, path: str, host: str = "") -> Dict[str, Any]:
    return registry(state).get(surface_key(path, host))


def register_surfaces(state: MissionState, hints: List[Tuple[str, Optional[int]]],
                      source_tool: str = "", evidence_ref: str = "",
                      host: str = "", parent_path: str = "") -> int:
    """Merge surface hints into the registry. Returns the number of NEW
    surfaces discovered (0 = no change, used for telemetry dedup).

    Phase 7: ``parent_path`` threads INVESTIGATION DEPTH — a surface
    discovered from the output of a step targeting another surface is one
    level deeper than its parent (depth 0 = initial target). Depth enables
    the max/average-depth metrics; it never affects scope or gating."""
    reg = registry(state)
    parent = None
    if parent_path:
        from urllib.parse import urlsplit as _us
        pp = (parent_path or "").strip()
        phost = ""
        if "://" in pp:
            _s = _us(pp)
            phost, pp = (_s.netloc or ""), (_s.path or "/")
        pp = normalize_path((pp or "/").split("?")[0])
        parent = reg.get(surface_key(pp, phost)) or reg.get(surface_key(pp, ""))
    new_count = 0
    for path, status in hints:
        key = surface_key(path, host)
        s = reg.get(key)
        if s is None:
            # Phase 8 fix: deep-copy the template. A shallow dict() copy
            # aliases the template's evidence_refs/test_history/
            # evidence_item_refs lists, so the first mission appending
            # evidence corrupted _EMPTY_SURFACE itself — every later mission
            # then inherited phantom evidence (order-dependent confidence
            # inflation, cross-mission state leak).
            s = copy.deepcopy(_EMPTY_SURFACE)
            s["path"] = normalize_path(path)
            s["host"] = host or ""
            s["value_class"], s["value_score"] = classify_surface(path)
            s["discovered_by"] = source_tool or ""
            s["first_seen"] = getattr(state, "start_time", 0.0)
            s["status"] = SURFACE_STATUS_DISCOVERED
            s["status_changed"] = getattr(state, "start_time", 0.0)
            # investigation depth: child of the step's target surface
            # (depth 1 = discovered directly; N+1 = discovered from the
            # content of a depth-N surface, e.g. / -> main.js -> /rest/x)
            if parent is not None:
                s["depth"] = int(parent.get("depth", 1) or 1) + 1
            else:
                s["depth"] = 1
            reg[key] = s
            new_count += 1
        if evidence_ref and evidence_ref not in s["evidence_refs"]:
            s["evidence_refs"].append(evidence_ref)
        if status is not None:
            s["decoy_hits"] = int(s.get("decoy_hits", 0)) + 1

    # P17: hard registry bound — evict lowest (value_score, first_seen)
    # deterministically; CONFIRMED / IN_PROGRESS surfaces are never evicted.
    from app.core import config as _c
    cap = int(getattr(_c, "SURFACE_REGISTRY_CAP", 300))
    if len(reg) > cap:
        evictable = [
            k for k, s in reg.items()
            if s.get("status") not in ("CONFIRMED", "IN_PROGRESS")
        ]
        evictable.sort(key=lambda k: (
            float(reg[k].get("value_score", 0) or 0),
            float(reg[k].get("first_seen", 0) or 0)))
        for k in evictable[: len(reg) - cap]:
            reg.pop(k, None)
    return new_count


def mark_surface_activity(state: MissionState, path: str, tool: str,
                          result_class: str, host: str = "") -> None:
    """Record one executed step against a surface (test history, failures,
    negative verdicts). Does not create surfaces — only updates known ones."""
    key = surface_key(path, host)
    s = registry(state).get(key)
    if s is None:
        return
    s["probed"] = True
    s["last_tested"] = getattr(state, "start_time", 0.0)
    s["test_history"].append({"tool": tool or "", "result_class": result_class})
    if s.get("status") in (None, SURFACE_STATUS_DISCOVERED,
                           SURFACE_STATUS_IN_PROGRESS):
        s["status"] = SURFACE_STATUS_TESTED
        s["status_changed"] = getattr(state, "start_time", 0.0)
        s["status_reason"] = f"tested by {tool or 'unknown'}"
        _append_surface_event(state, "tested", s, tool=tool, host=host)
    if result_class in ("ERROR", "DENIED", "REFUTED"):
        s["failed_tests"] = int(s.get("failed_tests", 0)) + 1
    if result_class == "REFUTED":
        s["negative_verdicts"] = int(s.get("negative_verdicts", 0)) + 1
    if result_class == "INFORMATIVE":
        s["informative_tests"] = int(s.get("informative_tests", 0)) + 1


def _append_surface_event(state: MissionState, event: str, s: Dict[str, Any],
                         *, tool: str = "", host: str = "", extra: Dict[str, Any] = None) -> None:
    """Bounded, redactable surface telemetry (event types: discovered,
    updated, tested, status_changed, confirmed, refuted, abandoned,
    priority_changed). Never includes raw output."""
    events = getattr(state, "surface_events", None)
    if events is None:
        events = []
        state.surface_events = events
    rec = {"event": event,
           "surface": f"{s.get('host', host or '')}|{s.get('path', '')}",
           "path": s.get("path", ""),
           "value_class": s.get("value_class", "regular"),
           "status": s.get("status", SURFACE_STATUS_DISCOVERED),
           "priority": surface_priority(state, s.get("path", ""),
                                        s.get("host", host or "")),
           "step_id": "",
           "tool": tool or "",
           "ts": getattr(state, "start_time", 0.0)}
    if extra:
        rec.update({k: v for k, v in extra.items() if k in (
            "from_status", "reason", "to_status", "evidence_ref")})
    events.append(rec)
    if len(events) > _SURFACE_EVENTS_CAP:
        del events[:len(events) - _SURFACE_EVENTS_CAP]


def surface_status(state: MissionState, path: str, host: str = "") -> str:
    """Lifecycle status of a surface (default DISCOVERED for legacy records)."""
    s = get_surface(state, path, host)
    if s is None:
        return SURFACE_STATUS_DISCOVERED
    st = s.get("status")
    return st if st in _LIFECYCLE_ALLOWED else SURFACE_STATUS_DISCOVERED


def mark_surface_in_progress(state: MissionState, path: str, tool: str = "",
                             host: str = "") -> bool:
    """DISCOVERED -> IN_PROGRESS when a step starts targeting the surface.
    Returns True on transition (telemetry emitted on change only)."""
    return mark_surface_status(state, path, SURFACE_STATUS_IN_PROGRESS,
                               tool=tool, host=host,
                               reason="step targeting surface")


def mark_surface_status(state: MissionState, path: str, status: str, *,
                        tool: str = "", reason: str = "", host: str = "") -> bool:
    """Deterministic lifecycle transition for a surface.

    Enforces the transition table (terminal states never revert). Emits a
    bounded telemetry event only on a real transition. Returns False for
    unknown surfaces or invalid transitions.
    """
    if status not in _LIFECYCLE_ALLOWED:
        return False
    key = surface_key(path, host)
    s = registry(state).get(key)
    if s is None:
        return False
    current = s.get("status")
    if current not in _LIFECYCLE_ALLOWED:
        current = SURFACE_STATUS_DISCOVERED
    if status == current:
        return False
    if status not in _LIFECYCLE_ALLOWED[current]:
        return False
    s["status"] = status
    s["status_changed"] = getattr(state, "start_time", 0.0)
    s["status_reason"] = reason or status
    _append_surface_event(state, "status_changed", s, tool=tool, host=host,
                          extra={"from_status": current, "to_status": status,
                                 "reason": reason or ""})
    return True


def confirm_surface(state: MissionState, path: str, *, tool: str = "",
                    host: str = "", reason: str = "") -> bool:
    """TESTED/IN_PROGRESS -> CONFIRMED (positive authoritative finding)."""
    ok = mark_surface_status(state, path, SURFACE_STATUS_CONFIRMED, tool=tool,
                             host=host, reason=reason or "confirmed finding")
    return ok


def refute_surface(state: MissionState, path: str, *, tool: str = "",
                   host: str = "", reason: str = "") -> bool:
    """TESTED -> REFUTED (authoritative negative finding; terminal)."""
    return mark_surface_status(state, path, SURFACE_STATUS_REFUTED, tool=tool,
                               host=host, reason=reason or "refuted by evidence")


def abandon_surface(state: MissionState, path: str, *, tool: str = "",
                    host: str = "", reason: str = "") -> bool:
    """Any non-terminal -> ABANDONED (no more value expected; terminal)."""
    return mark_surface_status(state, path, SURFACE_STATUS_ABANDONED, tool=tool,
                               host=host, reason=reason or "no further value")


def set_surface_evidence(state: MissionState, path: str, evidence_ref: str,
                         host: str = "") -> bool:
    """Bind an evidence ITEM id (e.g. "e1") to a surface (bounded, deduped).
    Returns True when the reference was newly attached."""
    if not evidence_ref:
        return False
    key = surface_key(path, host)
    s = registry(state).get(key)
    if s is None:
        return False
    refs = s.setdefault("evidence_item_refs", [])
    if evidence_ref in refs:
        return False
    refs.append(evidence_ref)
    refs[:] = refs[:_EVIDENCE_ITEM_REFS_CAP]
    return True


# ── Phase 2: deterministic surface queries ───────────────────────────────────

def get_untested_surfaces(state: MissionState,
                          min_score: float = 0.0) -> List[Dict[str, Any]]:
    """Surfaces still untested (DISCOVERED/IN_PROGRESS, not probed), sorted
    by priority descending. Terminal surfaces are excluded."""
    out = []
    for key, s in (registry(state) or {}).items():
        if s.get("probed"):
            continue
        if s.get("status") in _STATUS_TERMINAL:
            continue
        pr = surface_priority(state, s.get("path", ""), s.get("host", ""))
        if pr < min_score:
            continue
        out.append(dict(s, key=key, priority=pr))
    out.sort(key=lambda s: -float(s.get("priority", 0.0)))
    return out


def get_high_priority_surfaces(state: MissionState,
                               n: int = 5) -> List[Dict[str, Any]]:
    """Top-n surfaces by current priority (terminal states excluded)."""
    out = []
    for key, s in (registry(state) or {}).items():
        if s.get("status") in _STATUS_TERMINAL:
            continue
        pr = surface_priority(state, s.get("path", ""), s.get("host", ""))
        out.append(dict(s, key=key, priority=pr))
    out.sort(key=lambda s: -float(s.get("priority", 0.0)))
    return out[: max(0, n)]


def get_surfaces_by_type(state: MissionState,
                         value_class: str) -> List[Dict[str, Any]]:
    """Surfaces of one value class (api/file/auth/data/config/regular),
    sorted by priority descending."""
    out = []
    for key, s in (registry(state) or {}).items():
        if (s.get("value_class") or "regular") != value_class:
            continue
        pr = surface_priority(state, s.get("path", ""), s.get("host", ""))
        out.append(dict(s, key=key, priority=pr))
    out.sort(key=lambda s: -float(s.get("priority", 0.0)))
    return out


def get_surfaces_for_target(state: MissionState,
                            host: str) -> List[Dict[str, Any]]:
    """Surfaces of one host (mission isolation across hosts), sorted by
    priority descending."""
    out = []
    for key, s in (registry(state) or {}).items():
        if (s.get("host") or "") != (host or ""):
            continue
        pr = surface_priority(state, s.get("path", ""), s.get("host", ""))
        out.append(dict(s, key=key, priority=pr))
    out.sort(key=lambda s: -float(s.get("priority", 0.0)))
    return out


def get_surfaces_with_evidence(state: MissionState,
                               evidence_ref: str) -> List[Dict[str, Any]]:
    """Surfaces whose step evidence refs OR evidence item refs contain the
    given reference. Sorted by priority descending."""
    if not evidence_ref:
        return []
    out = []
    for key, s in (registry(state) or {}).items():
        refs = (s.get("evidence_refs") or []) + (s.get("evidence_item_refs") or [])
        if evidence_ref not in refs:
            continue
        pr = surface_priority(state, s.get("path", ""), s.get("host", ""))
        out.append(dict(s, key=key, priority=pr))
    out.sort(key=lambda s: -float(s.get("priority", 0.0)))
    return out


def get_exhausted_surfaces(state: MissionState) -> List[Dict[str, Any]]:
    """Surfaces that should NOT be re-validated: terminal status (CONFIRMED,
    REFUTED, ABANDONED) or repeated failure/negative verdict thresholds.
    Sorted by priority descending (low value first is not required; the set
    is the contract)."""
    out = []
    for key, s in (registry(state) or {}).items():
        if s.get("status") in _STATUS_TERMINAL:
            out.append(dict(s, key=key))
            continue
        if int(s.get("failed_tests", 0)) >= _EXHAUSTED_FAILED_TESTS:
            out.append(dict(s, key=key))
            continue
        if int(s.get("negative_verdicts", 0)) >= _EXHAUSTED_NEGATIVE_VERDICTS:
            out.append(dict(s, key=key))
    out.sort(key=lambda s: -surface_priority(
        state, s.get("path", ""), s.get("host", "")))
    return out


def surface_is_exhausted(state: MissionState, path: str,
                         host: str = "") -> bool:
    """Single-surface exhaustion check (used by the planner to skip
    re-validation of closed surfaces)."""
    s = get_surface(state, path, host)
    if s is None:
        return False
    if s.get("status") in _STATUS_TERMINAL:
        return True
    if int(s.get("failed_tests", 0)) >= _EXHAUSTED_FAILED_TESTS:
        return True
    return int(s.get("negative_verdicts", 0)) >= _EXHAUSTED_NEGATIVE_VERDICTS


def surface_tested(state: MissionState, path: str, host: str = "") -> bool:
    s = get_surface(state, path, host)
    return bool(s and s.get("probed"))


def surface_priority(state: MissionState, path: str, host: str = "") -> float:
    """Composite surface priority used to order candidates and to realize
    the planner rule (unexplored high-value surface outranks stale
    low-confidence candidates). Generic: value class + novelty + evidence +
    failure penalties + time scarcity."""
    s = get_surface(state, path, host)
    if s is None:
        value_score = classify_surface(path)[1]
    else:
        value_score = float(s.get("value_score", 0.35))
    probed = bool(s and s.get("probed"))
    score = value_score
    if not probed:
        score += 0.25          # novelty — untested surfaces are cheap to check
    else:
        score += 0.08 * min(int(s.get("informative_tests", 0)), 3)
        score -= 0.10 * min(int(s.get("failed_tests", 0)), 3)
        score -= 0.15 * min(int(s.get("negative_verdicts", 0)), 2)
    if s:
        score += 0.03 * min(len(s.get("evidence_refs", []) or []), 3)
    remaining = _remaining_time(state)
    if not probed and remaining < 180.0:
        score += 0.10          # explore cheap surfaces before the budget dies
    if probed and remaining < 120.0:
        score -= 0.10          # do not re-test old surfaces under scarcity
    return round(max(0.0, score), 3)


def untested_high_value_surfaces(state: MissionState,
                                 min_score: float = 0.7) -> List[Dict[str, Any]]:
    """Untested surfaces at/above a priority threshold (the planner-rule
    trigger set)."""
    out = []
    for key, s in (registry(state) or {}).items():
        if s.get("probed"):
            continue
        if s.get("status") in _STATUS_TERMINAL:
            continue
        pr = surface_priority(state, s.get("path", ""), s.get("host", ""))
        if pr >= min_score:
            out.append(dict(s, key=key, priority=pr))
    out.sort(key=lambda s: -float(s.get("priority", 0.0)))
    return out


def candidate_surface_bonus(state: MissionState, target: str) -> float:
    """Priority contribution of the candidate's surface to its score.

    target may be a full URL or a bare host; the surface is looked up by
    path. High-value untested surfaces contribute the most, so they
    outrank stale candidates; tested/failed surfaces contribute least.
    """
    host, path = _split_target(target)
    s = get_surface(state, path, host)
    if s is None:
        base = classify_surface(path)[1]
        return round(max(0.0, base - 0.35), 3)   # undiscovered regular = 0
    return round(surface_priority(state, path, host) - 0.35, 3)


def render_surface_inventory(state: MissionState) -> str:
    """Compact SURFACE INVENTORY prompt block (generic, no targets named)."""
    reg = registry(state)
    if not reg:
        return ""
    lines = ["SURFACE INVENTORY (discovered surfaces, tested vs untested):"]
    entries = sorted(reg.values(),
                     key=lambda s: -float(surface_priority(
                         state, s.get("path", ""), s.get("host", ""))))
    for s in entries[:15]:
        path = s.get("path", "")
        pr = surface_priority(state, path, s.get("host", ""))
        status = "tested" if s.get("probed") else "untested"
        _st = s.get("status")
        if _st in _STATUS_TERMINAL:
            status = f"{status}|{_st}"
        tag = f"[{s.get('value_class')}|{status}|prio {pr:.2f}]"
        extras = []
        if s.get("failed_tests"):
            extras.append(f"failed {s['failed_tests']}")
        if s.get("negative_verdicts"):
            extras.append(f"negative {s['negative_verdicts']}")
        if s.get("informative_tests"):
            extras.append(f"informative {s['informative_tests']}")
        tail = (", " + ", ".join(extras)) if extras else ""
        lines.append(f"  {tag} {path}{tail}")
    return "\n".join(lines)


def surface_status_for_target(state: MissionState, target: str) -> Dict[str, Any]:
    """(tested, priority, value_class) for a candidate target — telemetry."""
    host, path = _split_target(target)
    s = get_surface(state, path, host)
    return {
        "surface_path": path,
        "surface_tested": bool(s and s.get("probed")),
        "surface_priority": surface_priority(state, path, host),
        "surface_value_class": (s.get("value_class") if s
                                else classify_surface(path)[0]),
        "surface_failed_tests": int(s and s.get("failed_tests", 0) or 0),
        "surface_negative_verdicts": int(s and s.get("negative_verdicts", 0) or 0),
    }


def _split_target(target: str) -> Tuple[str, str]:
    target = (target or "").strip()
    if "://" in target:
        from urllib.parse import urlsplit
        s = urlsplit(target)
        host = s.netloc
        path = (s.path or "/") + (f"?{s.query}" if s.query else "")
    else:
        host = target
        path = "/"
    return host, path


def _remaining_time(state: MissionState) -> float:
    try:
        from app.nexus.validation import remaining_mission_time
        return max(0.0, remaining_mission_time(state))
    except Exception:
        return 600.0


def selection_reason(state: MissionState, target: str, confidence: float,
                     rank_order: int = 0) -> str:
    """Why a candidate ranks where it does (telemetry / planner rule)."""
    host, path = _split_target(target)
    s = get_surface(state, path, host)
    if s is None:
        return f"surface {path} not yet in registry; confidence {confidence:.2f}"
    pr = surface_priority(state, path, host)
    tested = bool(s.get("probed"))
    untested_high = untested_high_value_surfaces(state)
    if not tested and untested_high and pr >= untested_high[0].get("priority", 0.0):
        return (f"untested high-value surface {path} (priority {pr:.2f}) "
                f"outranks stale candidates; confidence {confidence:.2f}")
    if tested:
        return (f"surface {path} already tested ({s.get('failed_tests', 0)} "
                f"failed, {s.get('negative_verdicts', 0)} negative); "
                f"priority {pr:.2f}")
    return f"surface {path} priority {pr:.2f}; confidence {confidence:.2f}"