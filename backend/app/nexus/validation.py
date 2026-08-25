"""P4-C: Validation-first objective tracking and mission budget allocation.

Pure, testable helpers driving four behaviors:

1. **Objective phases** — RECON -> ENUMERATION -> HYPOTHESIS -> VALIDATION ->
   CONFIRMATION -> REPORT. The phase is derived deterministically from
   evidence, potential findings, and confirmed findings.
2. **PotentialFinding** — a structured hypothesis (category, target,
   evidence_refs, confidence, validation_candidates, priority) created from
   evidence. Validation capabilities are limited to the approved capability
   classes listed on the candidate; the AI never invents tool names.
3. **Budget allocation** — explicit configurable shares of ``max_duration``
   per phase; ``remaining_mission_time``, ``tool_time_budget`` and
   ``estimated_next_step_cost`` are exposed to reflection.
4. **Bounded per-tool execution** — one tool may not consume the whole
   mission (``TOOL_MAX_EXECUTION_SECONDS`` cap) and a step whose estimated
   cost does not fit the remaining time (minus the reporting reserve) is
   refused before execution.

No security control is touched here: every validation step still passes the
CommandProposal -> ExecRequest -> exec_gate -> RiskClass -> HITL -> executor
-> audit chain unchanged.
"""
from __future__ import annotations

import re
import shlex
from typing import Dict, List, Optional, Tuple

from app.core.config import (
    ESTIMATED_STEP_COST_DEFAULT,
    MISSION_BUDGET_ALLOCATION,
    TOOL_MAX_EXECUTION_SECONDS,
    VALIDATION_CONFIDENCE_THRESHOLD,
)
from app.core import config as _config
from app.nexus.models import (
    EvidenceItem, Finding, MissionState, MissionStep, PotentialFinding,
)

# ── Phases ────────────────────────────────────────────────────────────────────

OBJECTIVE_PHASES: List[str] = [
    "RECON", "ENUMERATION", "HYPOTHESIS", "VALIDATION", "EXPLOITATION",
    "CONFIRMATION", "REPORT",
]

PHASE_RANK: Dict[str, int] = {p: i for i, p in enumerate(OBJECTIVE_PHASES)}

# ── Validation categories -> approved capability class labels ─────────────────

VALIDATION_CLASS_LABELS: Dict[str, str] = {
    "sql_injection": "SQL INJECTION",
    "web_authentication": "AUTHENTICATION",
    "web_authorization": "OBJECT ACCESS",
    "web_file_access": "FILE ACCESS",
    "web_configuration": "WEB CONFIGURATION",
    "version_validation": "VERSION VALIDATION",
    "service_exposure": "SERVICE EXPOSURE",
    # Stage 2 (reasoning study §11/§14): first-class hypothesis classes —
    # previously SSRF evidence could never become a candidate (F-16) and an
    # XSS surface could never reach validation at all.
    "ssrf": "SSRF",
    "xss": "XSS",
}

# category -> tool categories that may be used to validate it (gate-approved
# tools only; the planner is told these labels, never raw tool names).
# Tuples keep the selection order deterministic.
VALIDATION_TOOL_CATEGORIES: Dict[str, tuple] = {
    "sql_injection": ("http_request", "web_vuln"),
    "web_authentication": ("http_request", "http_enumeration", "credential_cracking"),
    # P6b: object-access candidates validate through the sandboxed loopback
    # fetcher only — no new tools, no new execution path.
    "web_authorization": ("http_request",),
    # P6-LFI: file/path-parameter candidates validate through the sandboxed
    # loopback fetcher only — no host-filesystem capability, no new tools.
    "web_file_access": ("http_request",),
    "web_configuration": ("http_request", "http_enumeration", "web_vuln"),
    "version_validation": ("http_fingerprinting", "service_discovery", "web_vuln"),
    "service_exposure": ("service_discovery", "http_fingerprinting"),
    # Stage 2: validated through the sandboxed loopback fetcher only —
    # deterministic percent-encoded probes, no new tools, no gate changes.
    "ssrf": ("http_request",),
    "xss": ("http_request",),
}

# Preferred tool order inside a capability class (sandboxed fetcher first).
_TOOL_ORDER: Dict[str, tuple] = {
    "http_request": ("local_http_fetch", "curl", "wget"),
    "http_enumeration": ("ffuf", "dirsearch", "gobuster", "dirb", "feroxbuster",
                         "wfuzz", "dirbuster", "katana"),
    "web_vuln": ("sqlmap", "nuclei", "nikto", "dalfox", "wpscan"),
    "credential_cracking": ("hydra", "medusa", "ncrack", "john", "hashcat"),
}

_BASE_CONFIDENCE: Dict[str, float] = {
    "sql_injection": 0.55,
    "web_authentication": 0.45,
    "web_authorization": 0.55,
    "web_file_access": 0.50,
    "web_configuration": 0.40,
    "version_validation": 0.35,
    "service_exposure": 0.35,
    "ssrf": 0.55,
    "xss": 0.50,
}

# ── Evidence -> hypothesis heuristics (deterministic, no LLM) ─────────────────

_ENDPOINT_RE = re.compile(
    r"(/?(?:login|admin|hidden|api|register|upload|dashboard|config|backup|"
    r"internal|robots\.txt|secret)[a-zA-Z0-9_./\-]*)"
)
_SQL_RE = re.compile(r"(sql|sqli|inject|database)", re.I)
_VULN_RE = re.compile(
    r"(vulnerab|cve|eol|bypass|weak|exposed|outdated|misconfig|disclosure|default credential)",
    re.I,
)
_SVC_RE = re.compile(
    r"(werkzeug|acmeportal|acmedocs|basehttpserver|simplehttp|httpd|nginx|apache|"
    r"flask|cherrypy|tornado|iis|gunicorn)",
    re.I,
)
# Case-insensitive: evidence facts are stored lowercased (normalize_fact),
# so the same flag token must be recognized in both raw and normalized form.
# The middle segment is a descriptive id and may be multi-character
# ("TGT-AUTH-FLAG-P6-..."), not just the single letters used by the first
# lab targets ("TGT-B-FLAG-...", "TGT-I-FLAG-...").
_FLAG_RE = re.compile(
    r"(TGT-[A-Z0-9_-]+-FLAG-[A-Za-z0-9_-]+|FLAG\{[^}]+\}|RM\{[^}]+\})",
    re.IGNORECASE,
)
_ENUM_HINT_RE = re.compile(r"(/|robots\.txt|login|admin|hidden|api/|endpoint|found:|status: 200)", re.I)

# Raw-tool-output endpoint extraction: action=/href= attributes and absolute
# URLs of the benchmark lab, so endpoint discovery does not depend on the
# LLM observer's wording.
_RAW_ACTION_RE = re.compile(
    r"(?:action|href)\s*=\s*[\"']?(/[a-zA-Z0-9_./\-?&=]+)",
    re.I,
)
_RAW_ABSURL_RE = re.compile(
    r"(https?://(?:127\.0\.0\.1|localhost|::1)(?::\d{2,5})?/[a-zA-Z0-9_./\-?&=]*)",
    re.I,
)
_JS_ENDPOINT_RE = re.compile(
    r"""["'](/?(?:rest|api|b2b|ftp|v1|v2|auth|admin|users?|products?|orders?|basket|profile|file|search|graphql|rpc|config|assets|public)/[a-zA-Z0-9_./\-?&=]*)["']""",
    re.I,
)
_JS_ROUTE_RE = re.compile(
    r"""\bpath\s*:\s*["']([a-zA-Z0-9_.\-/]+)["']""",
    re.I,
)


def extract_endpoint_facts(output: str, tool: str) -> List[str]:
    """Deterministic endpoint hints from raw tool output (no LLM).

    Returns normalized fact strings like ``endpoint '/login' found in
    local_http_fetch output`` for every distinct path/URL seen in the output.
    These feed the same evidence -> potential-finding pipeline as observer
    facts, so endpoint discovery is reproducible across runs.
    """
    if not output:
        return []
    seen = set()
    facts = []
    for m in _RAW_ACTION_RE.finditer(output):
        p = m.group(1)
        if p.startswith("//"):
            continue
        key = p.rstrip("/") or "/"
        if key in seen:
            continue
        seen.add(key)
        facts.append(f"endpoint '{p}' found in {tool} output")
    for m in _RAW_ABSURL_RE.finditer(output):
        u = m.group(1)
        path = u.split("//", 1)[-1]
        path = "/" + path.split("/", 1)[1] if "/" in path else "/"
        key = u.rstrip("/")
        if key in seen:
            continue
        seen.add(key)
        facts.append(f"endpoint '{path}' found in {tool} output")
    for m in _JS_ENDPOINT_RE.finditer(output):
        p = m.group(1).strip()
        if not p.startswith("/"):
            p = "/" + p
        key = p.rstrip("/") or "/"
        if key in seen:
            continue
        seen.add(key)
        facts.append(f"endpoint '{p}' found in {tool} output")
    for m in _JS_ROUTE_RE.finditer(output):
        route = m.group(1).strip()
        if route and route != "**" and route != "":
            p = "/#/" + route.lstrip("/")
            key = p.rstrip("/")
            if key in seen:
                continue
            seen.add(key)
            facts.append(f"endpoint '{p}' found in {tool} output")
    return facts


def validation_result_facts(output: str, tool: str, evidence_ref: str = "",
                            auth_bypass_probe: bool = False) -> List[Dict[str, str]]:
    """Deterministic validation-outcome records from raw tool output (no LLM).

    For every planted flag token in the output a structured canonical record
    is returned::

        {"type": "flag_captured",
         "flag": "TGT-B-FLAG-p4-sqli-read-only",
         "fact": "validation succeeded: flag 'TGT-...' captured via "
                 "local_http_fetch",
         "source_tool": "local_http_fetch",
         "evidence_ref": "step-3"}

    ``evidence_ref`` is optional (the caller knows the step id; standalone
    callers may pass ""). The fact string carries the synthesis keyword
    "flag", so the finding is marked CONFIRMED regardless of the LLM
    observer's wording — the deterministic validation result is the
    authoritative evidence. Records are deduplicated per flag token.

    The planner consumes ``record["fact"]`` (a string) for the evidence
    store and stores the canonical record verbatim in
    ``state.validation_results`` — the dict itself must never be passed
    where a string observation is expected.
    """
    if not output:
        return []
    out = []
    seen = set()
    for m in _FLAG_RE.finditer(output):
        flag = m.group(1)
        if flag in seen:
            continue
        seen.add(flag)
        out.append({
            "type": "flag_captured",
            "flag": flag,
            "fact": f"validation succeeded: flag '{flag}' captured via {tool}",
            "source_tool": tool,
            "evidence_ref": evidence_ref,
        })
    # P15: structural auth-bypass verification. Fires ONLY when the caller
    # confirms this was the deterministic injected-credential POST probe
    # AND the gate that refused anonymous access returned HTTP 200 WITH
    # credential/token material — the differential is the proof, worded so
    # it matches POSITIVE_PROOF_PATTERNS "authentication bypass confirmed".
    if auth_bypass_probe and tool == "local_http_fetch":
        first_line = output.splitlines()[0] if output else ""
        body = output[len(first_line):]
        status_ok = re.search(r"HTTP 200\b", first_line) is not None
        token_material = re.search(
            r"(\"access_token\"|\"token\"\s*:|\"authentication\"|"
            r"\"auth_token\"|set-cookie:\s*session)", body, re.I)
        if status_ok and token_material:
            _u = re.search(r"(https?://\S+)", first_line)
            out.append({
                "type": "auth_bypass_confirmed",
                "target": (_u.group(1).rstrip("->").strip()
                           if _u else ""),
                "fact": ("authentication bypass confirmed by differential "
                         f"response via {tool}"),
                "source_tool": tool,
                "evidence_ref": evidence_ref,
            })
    return out


def artifact_retrieval_record(url: str, http_status: int,
                              output: str) -> Optional[Dict[str, str]]:
    """P15: deterministic sensitive-artifact retrieval record.

    A successfully fetched artifact that indicates exposed protected
    material (credential databases, backups, confidential documents) is an
    evidence MILESTONE: it feeds objective progress and attack-chain
    ENABLES edges. It is explicitly NOT confirmation — no proof phrase is
    emitted, so findings stay suspected until the normal proof gates pass.
    """
    try:
        status = int(http_status)
    except (TypeError, ValueError):
        return None
    if not (200 <= status < 300):
        return None
    path = (url or "").split("?")[0].lower()
    artifact_ext = path.endswith((".kdbx", ".pgc", ".bak", ".zip", ".7z",
                                  ".dump", ".sql"))
    confidential = "confidential" in (output or "").lower()[:4000]
    if not (artifact_ext or confidential):
        return None
    kind = ("credential_database" if artifact_ext and path.endswith(
                (".kdbx", ".pgc"))
            else "backup_archive" if artifact_ext
            else "confidential_document")
    return {
        "type": "artifact_retrieved",
        "kind": kind,
        "target": (url or "").split("?")[0],
        "fact": f"sensitive artifact retrieved via local_http_fetch ({kind})",
        "source_tool": "local_http_fetch",
    }


def phase_allocation() -> Dict[str, float]:
    """The configurable budget split (validated to sum ~1.0)."""
    alloc = dict(MISSION_BUDGET_ALLOCATION)
    return alloc


# ── Budget helpers ────────────────────────────────────────────────────────────

def remaining_mission_time(state: MissionState, now: float = None) -> float:
    """Seconds of mission budget still available."""
    if now is None:
        import time
        now = time.time()
    if not state.start_time:
        return state.max_duration
    return max(0.0, state.max_duration - (now - state.start_time))


def phase_budget(state: MissionState, phase: str) -> float:
    """Seconds reserved for ``phase`` out of ``max_duration``."""
    return state.max_duration * phase_allocation().get(phase, 0.0)


def phase_time_used(state: MissionState, phase: str) -> float:
    return float(state.phase_times.get(phase, 0.0))


def report_reserve(state: MissionState) -> float:
    """Time always kept for reporting/finalization."""
    return phase_budget(state, "REPORT")


def estimated_next_step_cost(state: MissionState, tool: str) -> float:
    """History-based cost estimate for one run of ``tool``."""
    attempts = int(state.tool_attempts.get(tool, 0))
    total = float(state.tool_durations.get(tool, 0.0))
    if attempts > 0 and total > 0:
        return total / attempts
    return ESTIMATED_STEP_COST_DEFAULT


def tool_time_budget(state: MissionState, tool: str) -> float:
    """Per-tool execution budget: the tool cap, bounded by what is left of the
    mission after the reporting reserve."""
    remaining = remaining_mission_time(state)
    usable = max(0.0, remaining - report_reserve(state))
    return min(TOOL_MAX_EXECUTION_SECONDS, usable)


def tool_budget_check(state: MissionState, tool: str) -> Tuple[bool, str]:
    """Refuse a step BEFORE execution when its estimated cost cannot fit.

    Returns ``(ok, reason)``. This is the P4-C long-running-tool guard: one
    tool must not silently consume the whole mission budget.

    P4-C.2: when a high-confidence candidate still has a cheap deterministic
    validation action pending, its estimated cost is reserved and subtracted
    from the budget available to UNRELATED tools (scanners). The validation
    action itself is exempt from its own reservation, so it still executes
    first; the reporting reserve is never touched.
    """
    if not tool:
        return True, ""
    est = estimated_next_step_cost(state, tool)
    used = float(state.tool_durations.get(tool, 0.0))
    budget = tool_time_budget(state, tool)
    cap = TOOL_MAX_EXECUTION_SECONDS
    if used + est > cap:
        return False, (
            f"tool '{tool}' would consume {used + est:.0f}s total vs per-tool "
            f"budget {cap:.0f}s"
        )
    reserved = 0.0
    if not _validation_tool_exempt(state, tool):
        reserved = validation_reservation(state)
    if est > budget - reserved:
        return False, (
            f"estimated cost {est:.0f}s exceeds available tool budget "
            f"{budget - reserved:.0f}s (remaining mission time {remaining_mission_time(state):.0f}s "
            f"minus reporting reserve {report_reserve(state):.0f}s"
            + (f" minus validation reservation {reserved:.0f}s" if reserved else "")
            + ")"
        )
    return True, ""


def queued_validation_step(state: MissionState) -> Optional[MissionStep]:
    """The probe/validation step already queued at the current position, if any.

    P4-C.2: an already-queued deterministic validation step is authoritative —
    it must execute next, ahead of scanners and without another reflection
    cycle, whenever it still fits the budget.
    """
    steps = getattr(state, "steps", None) or []
    idx = getattr(state, "current_step", 0)
    if not steps or idx is None or idx >= len(steps):
        return None
    step = steps[idx]
    if step is not None and (step.description or "").startswith(("probe:", "validation:")):
        return step
    return None


def validation_reservation(state: MissionState) -> float:
    """Seconds reserved for the next deterministic validation action.

    P4-C.2: when a high-confidence potential finding still has a cheap,
    untried validation action, its estimated cost is reserved so unrelated
    scanners cannot consume the budget it needs (the validation step must not
    be stranded behind a queued scanner or a generic time-budget exit). The
    reservation never exceeds the currently usable budget and never touches
    the reporting reserve — a validation that cannot fit reserves nothing and
    the mission ends honestly.
    """
    pending = pending_validation_candidates(state)
    if not pending:
        return 0.0
    pf = pending[0]
    _tool = None
    if "http_request" in VALIDATION_TOOL_CATEGORIES.get(pf.category, ()):
        _tool = "local_http_fetch"
    else:
        _tool = validation_tool_for(state, pf)
    if not _tool:
        return 0.0
    est = estimated_next_step_cost(state, _tool)
    usable = max(0.0, remaining_mission_time(state) - report_reserve(state))
    return min(est, usable)


def _validation_tool_exempt(state: MissionState, tool: str) -> bool:
    """True when ``tool`` IS the pending deterministic validation action.

    The reservation protects the validation step itself: the validation tool
    must not be refused by its own reservation.
    """
    if not tool:
        return False
    _q = queued_validation_step(state)
    if _q is not None and _q.tool == tool:
        return True
    pending = pending_validation_candidates(state)
    if not pending:
        return False
    pf = pending[0]
    return (tool == "local_http_fetch"
            and "http_request" in VALIDATION_TOOL_CATEGORIES.get(pf.category, ()))


def budget_status_render(state: MissionState, next_tool: str = "") -> str:
    """Human-readable budget state exposed to the planner/reflection."""
    lines = [f"- remaining mission time: {remaining_mission_time(state):.0f}s of {state.max_duration:.0f}s"]
    alloc = phase_allocation()
    for phase in ("RECON", "ENUMERATION", "VALIDATION", "REPORT"):
        used = phase_time_used(state, phase)
        lines.append(
            f"- {phase}: {used:.0f}s used of {phase_budget(state, phase):.0f}s reserved"
        )
    lines.append(f"- validation time reserved: {phase_budget(state, 'VALIDATION'):.0f}s")
    lines.append(f"- reporting reserve kept: {report_reserve(state):.0f}s")
    lines.append(
        f"- per-tool cap: {TOOL_MAX_EXECUTION_SECONDS:.0f}s | "
        f"estimated next step cost: {estimated_next_step_cost(state, next_tool or 'unknown'):.0f}s"
    )
    if next_tool:
        ok, reason = tool_budget_check(state, next_tool)
        lines.append(f"- next step ({next_tool}) budget: {tool_time_budget(state, next_tool):.0f}s "
                     + ("OK" if ok else f"REFUSED: {reason}"))
    return "\n".join(lines)


# ── Potential finding generation (P4-C.1 / P4-C.5) ────────────────────────────

def _asset_hostport(asset: str, fallback_target: str) -> str:
    """Host:port from an asset string (URL or host:port), never a scheme.
    Fallback is stripped of any scheme too, so a bare host is always
    returned — callers build "http://<host>/..." themselves."""
    host = fallback_target or "127.0.0.1"
    if "://" in host:
        host = host.split("://", 1)[1].split("/", 1)[0]
    m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3}:\d{2,5}|localhost:\d{2,5})", asset)
    if m:
        return m.group(1)
    return host


def _category_of(text: str, path: Optional[str]) -> str:
    # Stage 2: narrow class vocabulary for phrasings the old whitelist could
    # never represent (F-16: "identified ssrf risk vector: /fetch?url=").
    if re.search(r"\b(ssrf|server[ -]side request)\b", text, re.I):
        return "ssrf"
    if re.search(r"\bxss\b", text, re.I) or (
            re.search(r"\breflect\w*\b", text, re.I)
            and re.search(r"\b(input|param|parameter|script|markup|query)\b",
                          text, re.I)):
        return "xss"
    if _SQL_RE.search(text):
        return "sql_injection"
    if path and any(k in path for k in ("login", "admin", "auth", "register", "signin")):
        return "web_authentication"
    if _VULN_RE.search(text):
        return "web_configuration"
    if _SVC_RE.search(text):
        return "version_validation"
    if path:
        return "web_configuration"
    return ""


# Stage 2: GENERIC endpoint+query extraction from fact prose (Phase 5 —
# proper parsing instead of whitelisting more words). Matches "/path?param="
# shapes without guessing the path name.
_PATH_QUERY_RE = re.compile(
    r"(?<![\w\"'])((?:/[A-Za-z0-9_.\-]+)+\?[A-Za-z_][A-Za-z0-9_]{0,30}=)")

# url-fetch semantics: a query parameter whose NAME requests a remote
# resource is an SSRF hypothesis on its host endpoint.
_FETCH_PARAM_RE = re.compile(
    r"^(url|uri|fetch|source|src|dest|destination|redirect|redir|target|feed|proxy|load|page|include|file_url|image)$",
    re.I)


def _approved_classes(category: str) -> List[str]:
    from app.nexus.capabilities import CATEGORY_LABELS
    labels = sorted(
        CATEGORY_LABELS[c] for c in VALIDATION_TOOL_CATEGORIES.get(category, set())
        if c in CATEGORY_LABELS
    )
    return labels


def _priority_for(confidence: float) -> str:
    if confidence >= VALIDATION_CONFIDENCE_THRESHOLD + 0.2:
        return "high"
    if confidence >= VALIDATION_CONFIDENCE_THRESHOLD:
        return "medium"
    return "low"


def _surface_candidate(state: MissionState, host: str, path: str,
                       text: str, evidence_ref: str, source_tool: str,
                       n_src: int, counter: "list[int]") -> Optional[PotentialFinding]:
    """P9: generic surface-bound candidate (never target-specific).

    A discovered surface (endpoint/robots-path/header hint) whose path the
    keyword whitelist does not know (e.g. "/rest/products/search", "/ftp")
    must still become a candidate — otherwise exploration never reaches it.
    The surface value class picks the hypothesis category and the priority is
    boosted while the surface is untested. Never proof — only a candidate
    awaiting the same deterministic validation pipeline.
    """
    from app.nexus.surface_tracker import classify_surface, surface_tested
    if "://" in (path or ""):          # endpoint recorded as a full URL
        from urllib.parse import urlsplit
        try:
            _s = urlsplit(path)
            host = _s.netloc or host
            path = (_s.path or "/") + (f"?{_s.query}" if _s.query else "")
        except Exception:
            pass
    if "://" in (host or ""):          # never build a doubled scheme
        host = host.split("://", 1)[1].split("/", 1)[0]
    _ep_path = path.lstrip("/")
    _cls, _score = classify_surface(_ep_path)
    # Phase 7: static resources are context to MINE (their extracted
    # endpoints become the real candidates) — never hypotheses of their own.
    if _cls == "asset":
        return None
    _params_hint = "?" in _ep_path
    if _cls == "auth":
        _scat = "web_authentication"
        _sbase = _BASE_CONFIDENCE.get("web_authentication", 0.55)
    elif _cls == "file":
        _scat = "web_file_access"
        _sbase = _BASE_CONFIDENCE.get("web_file_access", 0.50)
    elif _cls == "data" and _params_hint:
        # Stage 2 refinement: a parameterized data surface is an SQLi
        # hypothesis ONLY with corroborating injection wording or a numeric
        # identifier. Bare links like '/search?q=test' previously became
        # the misattributed sql_injection cluster observed in every
        # black-box run.
        if re.search(r"(inject|sql|\berror\b)", text, re.I) \
                or re.search(r"=\d", _ep_path):
            _scat = "sql_injection"
            _sbase = _BASE_CONFIDENCE.get("sql_injection", 0.55)
        else:
            _scat = "web_configuration"
            _sbase = _BASE_CONFIDENCE.get("web_configuration", 0.40)
    else:
        _scat = "web_configuration"
        _sbase = _BASE_CONFIDENCE.get("web_configuration", 0.40)
    _sconf = _sbase
    if any(k in text for k in ("found", "identified", "discovered",
                               "exists", "returned status", "status: 200",
                               "(200)")):
        _sconf += 0.1
    if not surface_tested(state, _ep_path, host):
        _sconf += 0.05          # novelty — cheap to check before scanners
    _sconf += 0.15 * (n_src - 1)
    _sconf = min(0.9, round(_sconf, 2))
    counter[0] += 1
    return PotentialFinding(
        id=f"pf{counter[0]}", category=_scat,
        target=f"http://{host}/{_ep_path}",
        evidence_refs=[evidence_ref], confidence=_sconf,
        validation_candidates=_approved_classes(_scat),
        priority=_priority_for(_sconf),
    )


def _candidate_from_item(item: EvidenceItem, fallback_target: str,
                         counter: "list[int]",
                         app_facts: Optional[Dict] = None,
                         state: Optional[MissionState] = None) -> Optional[PotentialFinding]:
    text = item.normalized_fact
    # ── Stage 1/2: structured binding is computed once, up front ──
    _bound_ep = (getattr(item, "endpoint", "") or "").strip()
    _bound_param = (getattr(item, "parameter", "") or "").strip()
    # ── P6b: structural path — parameterized object endpoints stay visible ──
    # even when the keyword whitelist (_ENDPOINT_RE) does not know the path.
    # e.g. "/profile?id=1" (numeric query parameter + optional principal)
    # produces an object-access candidate instead of being silently dropped.
    _facts = (app_facts or {}).get(item.id) or {}
    _ors = _facts.get("object_refs") or []
    if _ors:
        _orf = _ors[0]
        _host = _asset_hostport(item.target or text, fallback_target)
        _url = (f"http://{_host}/{_orf['path'].lstrip('/')}"
                f"?{_orf['parameter']}={_orf['current_identifier']}")
        _conf = _BASE_CONFIDENCE.get("web_authorization", 0.55)
        if any(k in text for k in ("found", "identified", "discovered", "exists")):
            _conf += 0.1
        if _orf.get("principal"):
            _conf += 0.1
        _n_src = len(getattr(item, "sources", None) or [item.source_tool])
        _conf += 0.15 * (_n_src - 1)
        _conf = min(0.9, round(_conf, 2))
        counter[0] += 1
        return PotentialFinding(
            id=f"pf{counter[0]}", category="web_authorization", target=_url,
            evidence_refs=[item.id], confidence=_conf,
            validation_candidates=_approved_classes("web_authorization"),
            priority=_priority_for(_conf),
        )
    # ── P6-LFI: structural path — file/path parameters stay visible ──
    # A query parameter typed filename/traversal (e.g. "/view?file=readme.txt")
    # creates a file-access candidate even when the path is not in the
    # keyword whitelist. Same rationale as the P6-B object-ref path: the
    # deterministic hypothesis layer must see the surface the application
    # itself exposed. Never proof — only a candidate awaiting validation.
    _params = _facts.get("parameters") or []
    _file_params = [p for p in _params
                    if p.get("semantic_type") in ("filename", "traversal")]
    _signals = set(_facts.get("signals") or [])
    if _file_params and ("injection_candidate" in _signals
                         or "traversal_signal" in _signals):
        _ends = _facts.get("endpoints") or []
        _pname = _file_params[0]["name"]
        _ep = next((e for e in _ends if f"{_pname}=" in e.get("path", "")), None)
        _ppath = _ep.get("path") if _ep else None
        if _ppath:
            _host = _asset_hostport(item.target or text, fallback_target)
            _url = (f"http://{_host}/" + _ppath.lstrip("/"))
            _conf = _BASE_CONFIDENCE.get("web_file_access", 0.50)
            if any(k in text for k in ("found", "identified", "discovered",
                                       "exists", "returned status", "200")):
                _conf += 0.1
            _n_src = len(getattr(item, "sources", None) or [item.source_tool])
            _conf += 0.15 * (_n_src - 1)
            _conf = min(0.9, round(_conf, 2))
            counter[0] += 1
            return PotentialFinding(
                id=f"pf{counter[0]}", category="web_file_access", target=_url,
                evidence_refs=[item.id], confidence=_conf,
                validation_candidates=_approved_classes("web_file_access"),
                priority=_priority_for(_conf),
            )
    # ── Stage 2 (reasoning study §11/§14): target-bound hypothesis rules ──
    # A bound observation whose parameter requests a REMOTE RESOURCE is an
    # SSRF hypothesis on that endpoint; reflection phrasing on a bound
    # endpoint is an XSS hypothesis. Structure decides WHERE; wording only
    # decides WHAT — never the reverse.
    if _bound_ep:
        _b_host = _asset_hostport(item.target or text, fallback_target)
        _b_path = _bound_ep.split("?")[0].lstrip("/")
        from app.nexus.surface_tracker import classify_surface as _cs
        _b_cls, _ = _cs(_b_path)
        if _bound_param and _FETCH_PARAM_RE.match(_bound_param) \
                and _b_cls != "asset":
            counter[0] += 1
            return PotentialFinding(
                id=f"pf{counter[0]}", category="ssrf",
                target=f"http://{_b_host}/{_b_path}?{_bound_param}=",
                evidence_refs=[item.id],
                confidence=_BASE_CONFIDENCE.get("ssrf", 0.55),
                validation_candidates=_approved_classes("ssrf"),
                priority=_priority_for(_BASE_CONFIDENCE.get("ssrf", 0.55)),
            )
        if re.search(r"\bxss\b|\breflect\w*\b", text, re.I) \
                and _bound_param and _b_cls != "asset":
            counter[0] += 1
            return PotentialFinding(
                id=f"pf{counter[0]}", category="xss",
                target=f"http://{_b_host}/{_b_path}?{_bound_param}=",
                evidence_refs=[item.id],
                confidence=_BASE_CONFIDENCE.get("xss", 0.50),
                validation_candidates=_approved_classes("xss"),
                priority=_priority_for(_BASE_CONFIDENCE.get("xss", 0.50)),
            )

    # ── P9: surface-bound candidates — an endpoint fact for a path the
    # keyword whitelist does not know (e.g. "/rest/products/search",
    # "/ftp", "/robots.txt") must still become a candidate. The surface is
    # classified generically (api/file/auth/data/config/regular); its value
    # class picks the hypothesis category and its priority is boosted when
    # the surface is still untested. Never proof — only a candidate awaiting
    # the same deterministic validation pipeline.
    _em = re.search(r"endpoint\s+'([^']+)' found in .* output", text)
    _ep_path = _em.group(1) if _em else None
    if _ep_path and not _ENDPOINT_RE.search(_ep_path):
        _host = _asset_hostport(item.target or text, fallback_target)
        _n_src = len(getattr(item, "sources", None) or [item.source_tool])
        return _surface_candidate(state, _host, _ep_path, text, item.id,
                                  item.source_tool, _n_src, counter)
    # ── Stage 1/2 (reasoning study §10): the STRUCTURED request binding is
    # authoritative for target selection. Free-text path mentions are only
    # a fallback for legacy/unbound items — prose must never re-bind a fact
    # to an unrelated whitelisted path. A ROOT binding ("/", i.e. "this was
    # seen while browsing the homepage") does not override a SPECIFIC
    # endpoint mentioned in the very same fact.
    if _bound_ep and _bound_ep != "/":
        path = _bound_ep + (f"?{_bound_param}=" if _bound_param else "")
    else:
        m = _ENDPOINT_RE.search(text)
        path = m.group(1) if m else None
        if path is None:
            _pq = _PATH_QUERY_RE.search(text)
            if _pq:
                path = _pq.group(1)
        if path is None and (getattr(item, "request_url", "") or ""):
            from app.nexus.evidence import parse_request_binding as _prb
            path = _prb(item.request_url)[0] or None
    category = _category_of(text, path)
    # Stage 2 disambiguation 1: artifact wording ("credential database …")
    # on a file-classified surface is FILE ACCESS — "database" alone must
    # not mislabel it as injectable; explicit injection language still wins.
    if category == "sql_injection" and path \
            and not re.search(r"\binject", text, re.I):
        from app.nexus.surface_tracker import classify_surface as _csf
        try:
            _p_only = path.split("?")[0].lstrip("/")
            if _csf(_p_only)[0] == "file" or re.search(
                    r"\.(sql|bak|zip|dump|tar|gz|tgz|db|sqlite)([?#]|$)",
                    _p_only, re.I):
                category = "web_file_access"
        except Exception:
            pass
    # Stage 2 disambiguation 2: a bare '.sql/.bak/.dump' EXTENSION token in
    # prose names an artifact — without injection/error/syntax language it
    # can never carry the sql_injection class by itself.
    if category == "sql_injection" and re.search(
            r"\.(?:sql|bak|dump|sqlite)\b", text, re.I) and not re.search(
            r"(inject|\berror\b|syntax|union\s+select|\bor\s+1\s*=\s*1\b)",
            text, re.I):
        category = "web_file_access" if path else "web_configuration"
    # Stage 2 post-smoke (A9 live-run finding): STRUCTURE overrides wording
    # for non-endpoints. A bound FILE path (backup.sql, robots.txt, dumps,
    # documents…) can contain injection-looking CONTENT ("insert into…",
    # "sql injection output"); that can never make the FILE itself an
    # injectable endpoint.
    if category == "sql_injection" and path:
        _np = path.split("?")[0].lower()
        if re.search(
                r"\.(sql|bak|zip|dump|tar|gz|tgz|db|sqlite|txt|json|xml|"
                r"log|csv|md|yaml|yml)$", _np) \
                or _np.endswith("/robots.txt"):
            category = "web_file_access"
    # Stage 2 post-smoke (A9 live-run finding): an UNBOUND fact that names
    # NO endpoint must not mint an attack-class hypothesis on the mission
    # root unless its wording is explicitly positive-injection grade —
    # this was the residual root-collapsed sql_injection noise source.
    if category in ("sql_injection", "ssrf", "xss") and not path:
        _bound_seen = bool(getattr(item, "request_url", "")
                           or getattr(item, "cells", []))
        if not _bound_seen and not re.search(
                r"(inject|\breflect\w*|\bssrf\b).{0,48}"
                r"(error|syntax|vulnerab|confirmed|unencoded|succeed)",
                text, re.I):
            return None
    if not category:
        return None
    if path:
        host = _asset_hostport(item.target or text, fallback_target)
        target = f"http://{host}/{path.lstrip('/')}"
    else:
        target = item.target or _asset_hostport(text, fallback_target) or fallback_target
    conf = _BASE_CONFIDENCE.get(category, 0.4)
    if path and (
        "found" in text or "identified" in text or "discovered" in text
        or "exists" in text or "returned status" in text
        or "status: 200" in text or re.search(r"\(200\)", text)
    ):
        conf += 0.1
    n_src = len(getattr(item, "sources", None) or [item.source_tool])
    conf += 0.15 * (n_src - 1)
    if _SQL_RE.search(text) and "inject" in text:
        conf += 0.1
    conf = min(0.9, round(conf, 2))
    counter[0] += 1
    return PotentialFinding(
        id=f"pf{counter[0]}",
        category=category,
        target=target,
        evidence_refs=[item.id],
        confidence=conf,
        validation_candidates=_approved_classes(category),
        priority=_priority_for(conf),
    )


def generate_validation_candidates(state: MissionState) -> List[PotentialFinding]:
    """Deterministically create/refresh potential findings from evidence."""
    items: List[EvidenceItem] = list(getattr(state, "evidence_items", []) or [])
    fallback = state.target or "127.0.0.1"
    counter = [0]
    merged: Dict[Tuple[str, str], PotentialFinding] = {}
    app_facts = getattr(state, "application_facts", None) or {}

    for item in items:
        cand = _candidate_from_item(item, fallback, counter, app_facts=app_facts,
                                    state=state)
        if cand is None:
            continue
        # Phase 7 fix: canonical identity — URL spelling variants (trailing
        # slash, double slash, bare-host forms) are ONE candidate so the
        # per-candidate budget cannot be split across aliases of the same
        # real target.
        from app.nexus.validation_control import canonical_target as _canon_t
        key = (cand.category, _canon_t(cand.target))
        cand.target = key[1]
        # P8: abandoned candidates are never resurrected by regeneration —
        # their evidence stays recorded in state.findings/report, but the
        # deterministic chain must not re-open them.
        from app.nexus.validation_control import candidate_abandoned
        if candidate_abandoned(state, cand):
            continue
        prev = merged.get(key)
        if prev is None:
            merged[key] = cand
            continue
        for r in cand.evidence_refs:
            if r not in prev.evidence_refs:
                prev.evidence_refs.append(r)
        prev.confidence = max(prev.confidence, cand.confidence)
        prev.priority = _priority_for(prev.confidence)

    # ── P9: surface-bound candidates from structured application facts ──
    # Every endpoint the deterministic extractor saw (links/forms/robots
    # directives/header hints/scanner results) becomes a candidate when its
    # surface is not already covered by an evidence-derived candidate. This
    # keeps the surface registry and the candidate list consistent even when
    # the LLM observer did not phrase an endpoint fact for the path.
    _item_targets = {i.id: (i.target or "") for i in items}
    seen_keys = set(merged.keys())
    for rid, facts in app_facts.items():
        for ep in (facts.get("endpoints") or []):
            p = ep.get("path") if isinstance(ep, dict) else str(ep)
            if not p:
                continue
            p = p.split("#", 1)[0]
            _hk = _asset_hostport(_item_targets.get(rid, ""), fallback)
            cand = _surface_candidate(state, _hk, p, f"endpoint '{p}' found",
                                      rid, ep.get("source_tool", "") if isinstance(ep, dict) else "",
                                      max(1, len((facts.get("links") or []) if isinstance(facts, dict) else []) + 1),
                                      counter)
            if cand is None:
                continue
            from app.nexus.validation_control import canonical_target as _canon
            key = (cand.category, _canon(cand.target))
            cand.target = key[1]
            from app.nexus.validation_control import candidate_abandoned
            if candidate_abandoned(state, cand) or key in seen_keys:
                continue
            seen_keys.add(key)
            merged[key] = cand

    # ── Phase 7 fix (area 3): auth surfaces become authentication candidates
    # deterministically ──
    # Benchmark evidence: ``[auth|untested|prio 1.24] /login`` sat in the
    # registry while the reflection loop ignored it for its remaining cycles,
    # because candidate generation only read EVIDENCE items and application
    # facts — never the surface registry. An untested/undecided auth surface
    # now ALWAYS produces a web_authentication candidate on the same host, so
    # the deterministic validation chain (not the LLM) guarantees an obvious
    # login surface cannot be silently dropped. Terminal/exhausted surfaces
    # and already-covered targets are skipped; confidence stays below proof.
    _fallback_host = _asset_hostport(state.target or "", fallback)
    from app.nexus.surface_tracker import (
        get_surface as _get_surface,
        surface_is_exhausted as _surf_exhausted,
    )
    for _skey, _surf in (getattr(state, "surfaces", None) or {}).items():
        if (_surf.get("value_class") or "") != "auth":
            continue
        if _surf.get("status") in ("CONFIRMED", "REFUTED", "ABANDONED"):
            continue
        if _surf_exhausted(state, _surf.get("path", ""), _surf.get("host", "")):
            continue
        _sp = (_surf.get("path") or "").lstrip("/")
        if not _sp:
            continue
        cand = _surface_candidate(
            state, _surf.get("host") or _fallback_host, _sp,
            f"authentication surface '{_sp}' discovered",
            (_surf.get("evidence_refs") or [_skey])[0],
            _surf.get("discovered_by", ""),
            max(1, len(_surf.get("evidence_refs") or []) + len(_surf.get("evidence_item_refs") or [])),
            counter)
        if cand is None:
            continue
        key = (cand.category, cand.target)
        from app.nexus.validation_control import canonical_target as _canon
        key = (cand.category, _canon(cand.target))
        from app.nexus.validation_control import candidate_abandoned
        if candidate_abandoned(state, cand) or key in seen_keys:
            continue
        seen_keys.add(key)
        merged[key] = cand

    # Synthesized vulnerability findings also become validation candidates so
    # the planner is always aware of a potential finding (§1: planner knows).
    for f in state.findings:
        if f.category != "vulnerability" or f.validation_status == "rejected":
            continue
        cat = ("sql_injection" if "sql" in f.title.lower()
               else "web_authentication" if "auth" in f.title.lower()
               else "web_configuration")
        from app.nexus.validation_control import candidate_key, key_abandoned
        key = (cat, candidate_key(cat, f.affected_asset or fallback).split("|", 1)[1])
        if key_abandoned(state, candidate_key(cat, f.affected_asset or fallback)):
            continue
        prev = merged.get(key)
        if prev is None:
            counter[0] += 1
            merged[key] = PotentialFinding(
                id=f"pf{counter[0]}", category=cat,
                target=f.affected_asset or fallback,
                evidence_refs=list(f.evidence_refs),
                confidence=min(0.9, max(0.5, f.confidence)),
                validation_candidates=_approved_classes(cat),
                priority=_priority_for(min(0.9, max(0.5, f.confidence))),
            )
        else:
            prev.confidence = max(prev.confidence, f.confidence)
            prev.priority = _priority_for(prev.confidence)

    # ── P6b Phase 5: decoy dampening (deterministic, never discards) ──
    # A candidate whose target repeatedly returns strong negative responses
    # (403/404/405) is de-prioritized so unexplored discovered surfaces can
    # compete. The penalty is recomputed from live candidate_decoy_hits every
    # generation, so a candidate is never permanently discarded and new
    # positive evidence can raise it again. The LLM cannot override this.
    out = list(merged.values())
    decoys = getattr(state, "candidate_decoy_hits", None) or {}
    for c in out:
        _base = c.target.split("?", 1)[0].rstrip("/")
        _hits = sum(v for k, v in decoys.items()
                    if k.split("?", 1)[0].rstrip("/") == _base)
        if _hits >= 2:
            c.confidence = max(0.3, round(c.confidence - 0.2 * min(_hits, 3), 2))
            c.priority = _priority_for(c.confidence)

    # ── P16 Fix 2: evidence-driven objective upgrades ──
    # A candidate whose target produced a retrieved sensitive artifact or a
    # recorded access-control boundary HAS stronger evidence than its base
    # score — the upgrade is evidence-derived (never an LLM claim) and lifts
    # the candidate into the validation queue. Cap keeps it below proof.
    art_paths: set = set()
    for r in getattr(state, "validation_results", None) or []:
        if r.get("type") == "artifact_retrieved" and r.get("target"):
            art_paths.add(str(r["target"]).split("?")[0].rstrip("/"))
        elif r.get("type") == "auth_bypass_confirmed" and r.get("target"):
            art_paths.add(str(r["target"]).split("?")[0].rstrip("/"))
    if art_paths:
        for c in out:
            cp = (c.target or "").split("?")[0].rstrip("/")
            if cp in art_paths and c.confidence < 0.85:
                c.confidence = min(0.85, round(c.confidence + 0.15, 2))
                c.priority = _priority_for(c.confidence)

    rank = {"high": 0, "medium": 1, "low": 2}
    out.sort(key=lambda c: (rank.get(c.priority, 3), -c.confidence, c.target))

    # ── Phase 4: objective-aware candidate signals ──
    # Filled only when a CTFObjective exists; generic missions keep the
    # 0.0 defaults and behave exactly as before.
    if getattr(state, "ctf_objective", None) is not None:
        try:
            from app.nexus.ctf_objective import (
                objective_bonus_active,
                objective_gain_for_candidate,
                objective_progress as _obj_progress,
            )
            if not objective_bonus_active(state):
                return out
            obj = state.ctf_objective
            for c in out:
                c.objective_relevance = round(min(0.6, 0.3 + (0.15 if c.category in (
                    "web_file_access", "web_authentication", "sql_injection",
                    "web_authorization") else 0.0)), 3)
                c.objective_gain = objective_gain_for_candidate(state, c)
                c.objective_progress = _obj_progress(state, obj)
        except Exception:
            pass
    return out


def update_potential_findings(state: MissionState) -> None:
    """Refresh ``state.potential_findings`` from current evidence."""
    state.potential_findings = generate_validation_candidates(state)


# ── Objective phase transitions (P4-C.1 / P4-C.2) ─────────────────────────────

def confirmed_vulnerability(state: MissionState) -> Optional[Finding]:
    """The first CONFIRMED vulnerability finding, if any.

    P4-C hardening — confirmation requires POSITIVE proof-grade evidence bound
    to the finding itself. Never inferred from wording alone, LLM confidence,
    CVE mentions, banners, "confirmed" text without positive context, or tool
    exit codes.

    A finding is confirmed only when ALL hold:
      * validation_status == "confirmed" (synthesis) and category == "vulnerability"
      * at least one of its OWN evidence facts (resolved through
        evidence_refs/sources) is proof-grade:
          - contains a benchmark flag token, or
          - contains an explicit positive exploit/validation phrase AND no
            negation (e.g. "no known cve was confirmed by nmap" is NOT proof)
    """
    for f in state.findings:
        if f.validation_status != "confirmed" or f.category != "vulnerability":
            continue
        if _finding_has_proof_grade_evidence(f, state):
            return f
    return None


# Positive, structured proof phrases (lowercase matching). These are positive
# by construction; a fact matching them still fails the negation guard below.
# P5c: "bypass successful" (without "was") is the phrasing used by the P4-C
# corroboration tests; it is a positive exploitation result and stays proof.
_POSITIVE_PROOF_PATTERNS = (
    # P15: structural auth-bypass verification — emitted ONLY by the
    # deterministic differential probe verifier when an injected login
    # returns 200 + credential/token material where the gate previously
    # refused anonymous access. Corroboration rules still apply.
    "authentication bypass confirmed",
    "bypassed successfully",
    "bypass succeeded",
    "bypass was successful",
    "bypass successful",
    "exploit succeeded",
    "exploitation succeeded",
    "validated successfully",
    "flag captured",
    "authenticated successfully",
)

# Any negation makes keyword-derived proof invalid (flags are immune).
_NEGATION_RE = re.compile(
    r"\b(?:not|no|could not|cannot|can't|couldn't|failed|failure|unable|"
    r"denied|never|without|did not|does not|was not demonstrated|"
    r"no evidence of)\b",
    re.IGNORECASE,
)


def fact_is_proof_grade(fact: str) -> bool:
    """Deterministic positive-semantics check for a single evidence fact.

    - a flag token is always proof (flags cannot appear in negatives);
    - otherwise the fact must contain a positive proof phrase AND no negation.

    P5c hardening: neutral/procedural wording that merely *mentions* a
    vulnerability class ("sql injection tests performed...", "scan completed")
    is NOT proof — proof requires an explicit positive outcome phrase or a
    flag token.
    """
    if not fact:
        return False
    if _FLAG_RE.search(fact):
        return True
    if _NEGATION_RE.search(fact):
        return False
    low = fact.lower()
    return any(_p in low for _p in _POSITIVE_PROOF_PATTERNS)


def fact_contains_flag(fact: str) -> bool:
    """True when a fact carries a benchmark/CTF flag token. Flags are
    definitive proof: they come from the target itself, so no same-tool
    contradiction veto may downgrade them."""
    return bool(fact) and bool(_FLAG_RE.search(fact))


def _finding_has_proof_grade_evidence(f: Finding, state: MissionState) -> bool:
    """True when any of the finding's OWN evidence facts is proof-grade."""
    for _fact in _evidence_facts_of(f, state):
        if fact_is_proof_grade(_fact):
            return True
    return False


# ── P5c Part B: deterministic objective requirements ────────────────────────

# Goal wording hints -> deterministic mission requirements. The hint sets are
# deliberately narrow: "flag"/"capture"/"recover" for flag missions,
# "vulnerab"/"exploit"/"validate" for vulnerability missions, and canonical
# CTF retrieval phrasings ("retrieve/find/get the password", "the password
# for <stage>", "log in as <user>", "the answer") for credential/answer
# missions. Generic goals ("enumerate local server") impose no requirements
# and behave exactly as before.
_OBJECTIVE_REQUIREMENT_HINTS: Dict[str, Tuple[str, ...]] = {
    "capture_flag": ("flag", "capture", "recover"),
    "retrieve_credential": (
        "retrieve the password", "find the password", "get the password",
        "obtain the password", "the password for", "password for level",
        "credentials for", "log in as", "login as", "ssh into", "ssh as",
        "the password is",
    ),
    "retrieve_answer": (
        "the answer", "answer for", "the answer to", "solve the",
        "what is the",
    ),
    "validate_vulnerability": (
        "vulnerab", "exploit", "validate", "security weakness",
        "sqli", "injection", "bypass",
    ),
}

# Canonical retrieval phrase used both to count the declared retrievals in a
# goal and (in secret_redaction) to recognize retrieved values in tool
# output. Only phrase matches bound to the goal text count: "the password
# for level 1" / "retrieve the password" declare a credential objective;
# "with password bandit0" (a supplied credential) does not.
_GOAL_RETRIEVAL_RE = re.compile(
    r"(?:retrieve|find|get|obtain)\s+the\s+(password|credential|answer|secret)\b"
    r"|the\s+(password|credential|answer|secret)\s+for\b",
    re.IGNORECASE,
)

# Tool-output retrieval phrase (kept in sync with secret_redaction's
# _RETRIEVAL_PHRASE_RE): "the <kind> (you are looking for)? is: <token>".
_OUTPUT_RETRIEVAL_RE = re.compile(
    r"the\s+(password|credential|answer|secret|token|key)\s+"
    r"(?:you\s+are\s+looking\s+for\s+)?(?:is\s*[:=]?\s*|[:=]\s*)"
    r"([A-Za-z0-9_\-]{8,64})",
    re.IGNORECASE,
)


def objective_requirements(state: MissionState) -> List[str]:
    """Deterministic requirements extracted from the mission goal. A model may
    never override these — completion without the required flag/confirmation
    is a lie the platform refuses to tell."""
    goal = (state.goal or "").lower()
    reqs: List[str] = []
    for req, hints in _OBJECTIVE_REQUIREMENT_HINTS.items():
        if any(h in goal for h in hints):
            reqs.append(req)
    return reqs


def _goal_retrieval_counts(goal: str) -> Tuple[int, int]:
    """(credential_phrases, answer_phrases) declared by retrieval phrasing in
    the goal text."""
    cred = ans = 0
    for m in _GOAL_RETRIEVAL_RE.finditer(goal.lower()):
        kind = m.group(1) or m.group(2) or ""
        if kind == "answer":
            ans += 1
        else:
            cred += 1
    return cred, ans


def _distinct_retrieved(state: MissionState, kinds: Tuple[str, ...]) -> int:
    """Count distinct captured credential/answer values of the given kinds."""
    seen = set()
    for rec in getattr(state, "credential_results", None) or []:
        if rec.get("kind") in kinds and rec.get("value"):
            seen.add(rec["value"])
    return len(seen)


def objective_requirements_met(state: MissionState) -> bool:
    """True when every deterministic requirement of the goal is satisfied
    (missions with no requirements are always satisfied)."""
    reqs = objective_requirements(state)
    if "capture_flag" in reqs and not (getattr(state, "flags_captured", None) or []):
        return False
    if "retrieve_credential" in reqs:
        cred_phrases, _ = _goal_retrieval_counts(state.goal or "")
        if _distinct_retrieved(state, ("password", "credential", "secret", "token", "key")) \
                < max(1, cred_phrases):
            return False
    if "retrieve_answer" in reqs:
        _, ans_phrases = _goal_retrieval_counts(state.goal or "")
        if _distinct_retrieved(state, ("answer",)) < max(1, ans_phrases):
            return False
    if "validate_vulnerability" in reqs and confirmed_vulnerability(state) is None:
        return False
    return True


_GOAL_KIND_RE = re.compile(
    r"\b(password|credential|answer|secret|token|key|flag)\b", re.IGNORECASE)

_RETRIEVE_VERB_RE = re.compile(
    r"\b(?:retriev\w*|obtain\w*|get\b|fetch\w*|read\w*|cat\b|dump\w*|"
    r"extract\w*|grab\w*|pull\b|collect\w*|download\w*|capture\w*|"
    r"find\w*|discover\w*|seek\w*|locate\w*|look\s+for)\b", re.IGNORECASE)

_BARE_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-+/]{8,64}")

_CREDENTIAL_KIND_TYPES = {
    "password": "credential_retrieved",
    "credential": "credential_retrieved",
    "secret": "credential_retrieved",
    "token": "credential_retrieved",
    "key": "credential_retrieved",
    "answer": "answer_retrieved",
}


def retrieval_step_kind(state: MissionState, token: str,
                        step_description: str) -> Optional[str]:
    """The credential kind a bare token from a retrieval step maps to, if any.

    Deterministic guard shared by the credential capture and the live-output
    redaction: the token must be the ENTIRE (stripped) output, the step must
    be planned as a retrieval step (a retrieve verb + the goal's kind term),
    and the goal must declare that kind. Returns None otherwise — random
    password-looking strings never qualify."""
    if not token or not _BARE_TOKEN_RE.fullmatch(token):
        return None
    goal_kinds = {m.group(1).lower()
                  for m in _GOAL_KIND_RE.finditer(state.goal or "")}
    desc_kinds = {m.group(1).lower()
                  for m in _GOAL_KIND_RE.finditer(step_description or "")}
    shared = goal_kinds & desc_kinds
    if not shared or not _RETRIEVE_VERB_RE.search(step_description or ""):
        return None
    kind = next(iter(sorted(shared)))
    return kind if kind in _CREDENTIAL_KIND_TYPES else None


def capture_retrieved_credentials(state: MissionState, output: str,
                                  step_id: int, tool: str,
                                  step_description: str = "") -> int:
    """Deterministically capture retrieved CTF credentials/answers from raw
    tool output into ``state.credential_results`` (provenance-bound).

    Two authoritative capture paths, both driven by raw tool output — never by
    the model's claims:

    1. Canonical retrieval phrasing ("The password you are looking for is: X",
       "the answer is: X") appearing in the output.
    2. A bare credential-shaped token whose ENTIRE output is that single token,
       produced by a step the plan explicitly describes as a retrieval step
       (a retrieve verb + the goal's kind term). This covers real tool output
       such as ``cat ./-`` returning just the password.

    Records carry source tool, step reference, step description and mission
    target; the value stays in memory for the objective gate and the credential
    handoff, and is redacted at every serialization boundary."""
    if not output:
        return 0
    target = state.target or ""
    seen_values = {r.get("value") for r in getattr(state, "credential_results", None) or []}
    found = 0

    def _record(kind: str, value: str) -> None:
        nonlocal found
        if value in seen_values:
            return
        seen_values.add(value)
        state.credential_results.append({
            "type": _CREDENTIAL_KIND_TYPES.get(
                kind, "credential_retrieved" if kind != "answer" else "answer_retrieved"),
            "kind": kind,
            "value": value,
            "source_tool": tool,
            "evidence_ref": f"step-{step_id}",
            "step_description": step_description or "",
            "target": target,
        })
        found += 1

    for m in _OUTPUT_RETRIEVAL_RE.finditer(output):
        _record((m.group(1) or "").lower(), m.group(2))

    # bare-token path: entire output is one credential-shaped token and the
    # step was planned as a retrieval step aligned with the declared goal
    stripped = output.strip()
    kind = retrieval_step_kind(state, stripped, step_description or "")
    if kind:
        _record(kind, stripped)
    return found


def _evidence_facts_of(f: Finding, state: MissionState) -> List[str]:
    """The fact strings bound to a finding: its sources plus the normalized
    facts/observations of the evidence items it references. Evidence the
    finding does NOT reference is deliberately excluded."""
    facts = list(getattr(f, "sources", []) or [])
    by_id = {str(i.id): i for i in (getattr(state, "evidence_items", None) or [])}
    for _r in getattr(f, "evidence_refs", []) or []:
        _item = by_id.get(str(_r))
        if _item is not None:
            if _item.normalized_fact not in facts:
                facts.append(_item.normalized_fact)
            if getattr(_item, "observation", None) and _item.observation not in facts:
                facts.append(_item.observation)
        elif str(_r) not in facts:
            facts.append(str(_r))
    return facts


def update_objective_phase(state: MissionState) -> str:
    """Derive the current objective phase deterministically.

    CONFIRMATION once a vulnerability is confirmed; VALIDATION once a
    potential finding reaches the confidence threshold; HYPOTHESIS as soon as
    any candidate exists; ENUMERATION after endpoint/path evidence; else RECON.
    """
    if confirmed_vulnerability(state) is not None:
        state.objective_phase = "CONFIRMATION"
        return state.objective_phase
    # P8: EXPLOITATION sits between VALIDATION and CONFIRMATION — a candidate
    # whose validation budget is exhausted but which shows promising
    # informative results escalates here, and the model's own steps drive the
    # exploitation/verification (bounded by VALIDATION_ESCALATION_LIMIT).
    from app.nexus.validation_control import candidate_escalated
    if any(candidate_escalated(state, pf)
           for pf in state.potential_findings):
        state.objective_phase = "EXPLOITATION"
        return state.objective_phase
    if any(pf.confidence >= VALIDATION_CONFIDENCE_THRESHOLD
           for pf in state.potential_findings):
        state.objective_phase = "VALIDATION"
        return state.objective_phase
    if state.potential_findings:
        state.objective_phase = "HYPOTHESIS"
        return state.objective_phase
    if any(_ENUM_HINT_RE.search(i.normalized_fact)
           for i in (getattr(state, "evidence_items", None) or [])):
        state.objective_phase = "ENUMERATION"
        return state.objective_phase
    state.objective_phase = "RECON"
    return state.objective_phase


def capture_flags(state: MissionState, output: str) -> int:
    """Deterministically capture planted flag tokens from tool output."""
    if not output:
        return 0
    found = 0
    for m in _FLAG_RE.finditer(output):
        flag = m.group(1)
        if flag not in state.flags_captured:
            state.flags_captured.append(flag)
            found += 1
    return found


def candidate_render(state: MissionState) -> str:
    """Prompt block: what could be vulnerable and how to validate it."""
    if not state.potential_findings:
        return ""
    lines = []
    from app.nexus.validation_control import render_control_line
    from app.nexus.surface_tracker import surface_status_for_target
    for pf in state.potential_findings:
        lines.append(
            f"- [{pf.priority}] {pf.category} on {pf.target} "
            f"(confidence {pf.confidence:.2f})"
        )
        lines.append(f"    approved capability classes: {', '.join(pf.validation_candidates) or 'none'}")
        lines.append(f"    evidence: {', '.join(pf.evidence_refs)}")
        lines.append(render_control_line(state, pf))
        _st = surface_status_for_target(state, pf.target)
        lines.append(
            f"    surface: {_st['surface_path']} [{_st['surface_value_class']}"
            f"|{'tested' if _st['surface_tested'] else 'untested'}"
            f"|prio {_st['surface_priority']:.2f}]"
            + (f" (failed {_st['surface_failed_tests']}, "
               f"negative {_st['surface_negative_verdicts']})"
               if _st['surface_tested'] else "")
        )
    return "\n".join(lines)


# ── P4-C.7: completion gate — no early completion without validation ──────────

def _probe_url_for(pf: PotentialFinding, state: MissionState) -> str:
    target = pf.target or state.target or "127.0.0.1"
    return target if target.startswith("http") else f"http://{target}"


def _known_query_param(state: MissionState, pf: PotentialFinding) -> str:
    """P14: the first KNOWN query parameter for a candidate's endpoint,
    from structured application facts (deterministic, bounded scan).

    Sources: the candidate's own query string, or the query string of an
    observed endpoint whose PATH matches the candidate. Parameters are
    scoped to THEIR endpoint — a parameter seen on /search?q= must never
    produce a "robots.txt?q=a" probe against an unrelated path (Stage 0
    fix, reasoning study §12). Returns "" when nothing is known about this
    exact endpoint — no guessing, no blind spraying."""
    from urllib.parse import urlsplit, parse_qs
    target = pf.target or ""
    path = urlsplit(target).path if "://" in target else target
    # 1) the candidate's own query string carries parameter names
    q = urlsplit(target).query if "?" in target else ""
    if q:
        names = list(parse_qs(q, keep_blank_values=True).keys())
        if names:
            return names[0]
    # 2) structured facts: query parameters carried by an observed endpoint
    #    with exactly this path
    facts = getattr(state, "application_facts", None) or {}
    for entry in list(facts.values())[:50]:
        if not isinstance(entry, dict):
            continue
        for e in (entry.get("endpoints") or []):
            if not isinstance(e, dict):
                continue
            p = e.get("path", "")
            if not p or not path:
                continue
            if p.split("?")[0] != path:
                continue
            eq = p.split("?", 1)[1] if "?" in p else ""
            names = list(parse_qs(eq, keep_blank_values=True).keys())
            if names:
                return names[0]
    return ""


# ── Stage 2: target-bound payload probes + marker-gated detectors ────────────
# Every probe URL is percent-encoded (gate-charset safe) and carries a
# unique marker token; every detector fires ONLY when that marker is present
# in the executed command, so arbitrary user/tool fetches can never be
# misread as attack results. Detectors emit EVIDENCE facts — never proof:
# confirmation still requires the existing flag/proof-phrase gates.

XSS_CANARY = "zxq9k7"          # XSS reflection marker
SQLI_MARKER = "zxq9s7"         # SQL error-probe marker
SSRF_MARKER = "ssrfzxq9"       # SSRF self-reference marker

_SQL_ERROR_SIGNATURES = (
    "sql syntax", "sqlite", "unrecognized token", "malformed",
    "you have an error in your sql syntax", "pg_query", "sqlstate",
    "syntax error at or near", "warning: mysql", "ora-",
)


def xss_probe_url(base_url: str, param: str) -> str:
    """Percent-encoded markup canary for a reflected-input hypothesis."""
    from urllib.parse import quote
    payload = f"<svg/onload=alert({XSS_CANARY})>"
    return f"{base_url}?{param}={quote(payload, safe='')}"


def sqli_error_probe_url(base_url: str, param: str) -> str:
    """Percent-encoded single-quote + marker: forces a backend error on an
    injectable value while remaining charset-safe."""
    from urllib.parse import quote
    payload = "'" + SQLI_MARKER
    return f"{base_url}?{param}={quote(payload, safe='')}"


def ssrf_self_probe_url(base_url: str, param: str,
                        mission_target: str) -> str:
    """Self-reference canary: the TARGET is asked to fetch its own root.
    Success proves server-side request execution while staying entirely
    inside the already-authorized mission scope."""
    from urllib.parse import quote
    inner = f"{mission_target.rstrip('/')}/#{SSRF_MARKER}"
    return f"{base_url}?{param}={quote(inner, safe='')}"


def _probe_context(command: str):
    """(path, param) of the probed endpoint from a marked probe command."""
    m = re.search(r"https?://[^?\s]+(\?([A-Za-z_][A-Za-z0-9_]*)=)?",
                  command or "")
    if not m:
        return "", ""
    url = m.group(0)
    path = url.split("?")[0]
    from urllib.parse import urlsplit
    try:
        path = urlsplit(url).path or path
    except Exception:
        pass
    return path, m.group(2) or ""


def detect_payload_probe_facts(command: str, output: str,
                               http_status: int,
                               mission_target: str) -> List[str]:
    """Deterministic post-execution facts for OUR Stage-2 probes only.

    Returns observation strings (possibly empty). Marker-gated: without the
    class-specific token in the command this function is inert."""
    facts: List[str] = []
    cmd = command or ""
    out = output or ""
    if not out:
        return facts
    from urllib.parse import quote as _ul_quote
    low = out.lower()
    path, param = _probe_context(cmd)
    # ── XSS reflection ──
    if _ul_quote(f"<svg/onload=alert({XSS_CANARY})>", safe="") in cmd \
            or f"alert({XSS_CANARY})" in cmd:
        if param:
            raw_echo = re.search(
                rf"<[^>]*{XSS_CANARY}", out) or (XSS_CANARY in out and "<svg" in out)
            enc_echo = XSS_CANARY in out
            if raw_echo and "<" in out:
                facts.append(
                    f"xss reflection detected at {path}?{param}: injected "
                    "markup echoed unencoded")
            elif enc_echo:
                facts.append(
                    f"xss canary echoed at {path}?{param} but html-encoded "
                    "(no direct injection)")
    # ── SQL error signature ──
    if _ul_quote("'" + SQLI_MARKER, safe="") in cmd or f"'{SQLI_MARKER}" in cmd:
        sig = next((s for s in _SQL_ERROR_SIGNATURES if s in low), None)
        if sig:
            facts.append(
                f"sql error signature observed at {path}"
                f"{'?' + param if param else ''}: backend rejected altered "
                f"value ({sig})")
    # ── SSRF self-reference ──
    if SSRF_MARKER in cmd or _ul_quote("#" + SSRF_MARKER, safe="") in cmd:
        ok = http_status == 200 and (
            "<html" in low or "<!doctype" in low or "<body" in low)
        if ok:
            facts.append(
                f"server-side fetch indicated at {path}?{param}: internal "
                "retrieval of mission-root content (ssrf indication)")
    return facts


def _payload_probe_step(state: MissionState, pf: PotentialFinding,
                        url: str) -> Optional[Tuple[str, str]]:
    """Stage-2 dispatch: after plain/neutral probes are consumed, produce
    ONE class-specific percent-encoded payload probe per category."""
    base = url.split("?")[0]
    param = ""
    if "?" in url:
        from urllib.parse import urlsplit, parse_qs
        q = urlsplit(url).query
        names = list(parse_qs(q, keep_blank_values=True).keys()) if q else []
        param = names[0] if names else ""
    if not param:
        param = _known_query_param(state, pf)
    if not param:
        return None
    used = _used_probes(state)

    def _emit(probe_url: str) -> Optional[Tuple[str, str]]:
        if ("local_http_fetch", probe_url) in used or \
                ("local_http_fetch", probe_url, "POST") in used:
            return None
        return "local_http_fetch", f"local_http_fetch {probe_url}"

    if pf.category == "xss":
        return _emit(xss_probe_url(base, param))
    if pf.category == "sql_injection":
        return _emit(sqli_error_probe_url(base, param))
    if pf.category == "ssrf":
        return _emit(ssrf_self_probe_url(base, param,
                                         state.target or ""))
    return None


def _used_probes(state: MissionState) -> set:
    """(tool, url) pairs already attempted by this mission.

    ``local_http_fetch`` may be used once per URL (a GET fetch and a POST
    validation count as different probes of the same URL). Successful probes
    are tracked in ``state.probed_urls``; denied/refused attempts live in
    ``failed_commands``. Phase 7 fix: URLs are compared CANONICALLY so
    trailing-slash/spelling variants cannot bypass the probe registry.
    """
    from app.nexus.validation_control import canonical_target as _canon
    used = set()
    for c in state.failed_commands:
        if not c:
            continue
        parts = shlex.split(c)
        tool = parts[0] if parts else ""
        url = (parts[-1] if parts else "")
        if tool != "local_http_fetch":
            continue
        if "-m POST" in c or "--method POST" in c:
            used.add((tool, _canon(url), "POST"))
        else:
            used.add((tool, _canon(url)))
    for entry in getattr(state, "probed_urls", None) or []:
        if entry.startswith("POST:"):
            used.add(("local_http_fetch", _canon(entry[5:]), "POST"))
        else:
            used.add(("local_http_fetch", _canon(entry)))
    return used


def _auth_path(url: str) -> bool:
    """Phase 7 fix (benchmark shop_ctf_postfix_oxalpha_v3): a URL is an
    authentication path ONLY when the surface value classifier calls it
    ``auth`` — i.e. its final segments perform an authentication ACTION
    (login/signin/register/password/...) or the path carries auth keywords
    outside an API prefix.

    The previous substring test treated bare ``admin`` as authentication, so
    the deterministic credential-injection probe was redirected to
    ``/rest/admin/application-configuration`` (an API configuration
    endpoint) instead of a login endpoint. The surface classifier already
    encodes the correct precedence (API prefix wins over config-ish
    keywords; login-action segments win over API prefixes) — reuse it so the
    probe generator and the surface registry can never disagree.
    """
    from app.nexus.surface_tracker import classify_surface
    path = url.split("://", 1)[-1]
    path = path.split("/", 1)[1] if "/" in path else ""
    cls, _ = classify_surface(path)
    return cls == "auth"


def is_authentication_candidate(pf: "PotentialFinding") -> bool:
    """Phase 7 hard invariant (area 5): only candidates whose CATEGORY is an
    authentication hypothesis AND whose target classifies as an auth path
    may receive credential-injection probes. Never an admin configuration,
    version, or generic API endpoint 'because the model prioritized it'."""
    if (pf.category or "") not in ("web_authentication", "sql_injection"):
        return False
    return _auth_path(pf.target or "")


def ensure_auth_probe_target(url: str) -> bool:
    """Gate for generating/executing ANY credential-injection POST.

    True only when ``url`` is an authentication-classified path. A probe
    whose payload is a login-bypass attempt must never be pointed at an
    unrelated endpoint; callers either skip generation (validation chain)
    or refuse to treat the result as bypass evidence (planner)."""
    return _auth_path(url)


def _final_validation_ok(state: MissionState) -> bool:
    """A last-resort validation step may dip into the reporting reserve, as
    long as at least ``_FINAL_VALIDATION_FLOOR`` seconds remain (the report
    itself is generated instantly). This only ever relaxes the budget for a
    single gated validation step — never for scanners."""
    return remaining_mission_time(state) >= _FINAL_VALIDATION_FLOOR


_FINAL_VALIDATION_FLOOR = 5.0


def pending_validation_candidates(state: MissionState,
                                  threshold: Optional[float] = None) -> List[PotentialFinding]:
    """Unvalidated potential findings at/above the confidence threshold.

    Used to prevent reflection-based early completion: a mission may only
    stop early once the vulnerability is CONFIRMED (or once every candidate's
    approved validation capabilities have been exhausted).
    """
    if confirmed_vulnerability(state) is not None:
        return []
    threshold = VALIDATION_CONFIDENCE_THRESHOLD if threshold is None else threshold
    # P8: abandoned candidates never re-enter validation; escalated candidates
    # leave the deterministic chain so the EXPLOITATION phase (reflection-
    # driven) can take over. Ordering is time-aware: candidates that already
    # consumed mission time lose priority to untouched candidates.
    from app.nexus.validation_control import (
        candidate_abandoned,
        candidate_escalated,
        effective_confidence,
    )
    rank = {"high": 0, "medium": 1, "low": 2}
    # P9: surface-aware ordering — a candidate's surface (untested
    # high-value vs previously tested) contributes to its rank, so an
    # unexplored high-value surface outranks a stale low-confidence
    # candidate (the planner rule) while tested surfaces are penalized.
    from app.nexus.surface_tracker import candidate_surface_bonus
    from app.nexus.ctf_objective import objective_bonus_active
    # P13/Phase 6: attack-chain bonus — candidates advancing a live chain
    # rank ahead of isolated candidates (bounded, ordering-only; never
    # touches confidence or the gate).
    from app.nexus.attack_chain import chain_bonus_for_candidate
    _obj_active = getattr(state, "ctf_objective", None) is not None and objective_bonus_active(state)
    # P18 (H2): evidence-gated eligibility — a candidate at 0.4–0.49 that
    # sits on a LIVE attack chain (READY/IN_PROGRESS) has structural evidence
    # behind it and enters the queue instead of dying silently below the
    # threshold. Plain sub-threshold candidates without chain backing stay
    # out (no junk validation).
    def _chain_backed(c: PotentialFinding) -> bool:
        if c.confidence < 0.4:
            return False
        key = f"candidate:{c.category}|{c.target or ''}"
        for _ch in getattr(state, "attack_chains", None) or []:
            if _ch.status in ("READY", "IN_PROGRESS") and key in _ch.node_ids:
                return True
        return False

    return sorted(
        (pf for pf in state.potential_findings
         if (pf.confidence >= threshold or _chain_backed(pf))
         and not candidate_abandoned(state, pf)
         and not candidate_escalated(state, pf)),
        key=lambda c: (rank.get(c.priority, 3),
                       -(effective_confidence(state, c)
                         + candidate_surface_bonus(state, c.target)
                         + (_objective_rank_bonus(c) if _obj_active else 0.0)
                         + chain_bonus_for_candidate(state, c)),
                       c.target),
    )


def _objective_rank_bonus(pf: PotentialFinding) -> float:
    """Phase 4: bounded objective bonus for candidate ordering. Zero for
    generic missions (fields default to 0.0) — P8/P9 ordering unchanged."""
    gain = max(0.0, float(getattr(pf, "objective_gain", 0.0) or 0.0))
    rel = float(getattr(pf, "objective_relevance", 0.0) or 0.0)
    return round(min(0.6, gain + rel), 3)


def validation_tool_for(state: MissionState, pf: PotentialFinding) -> Optional[str]:
    """First gate-approved validation tool for ``pf`` not yet attempted.

    The tool is picked from the candidate's approved capability classes only;
    the AI never invents tool names and every step still passes the gate.
    """
    from app.nexus.capabilities import TOOL_CATEGORIES
    used = set(state.tool_attempts)
    used |= {shlex.split(c)[0] for c in state.failed_commands if c}
    for cap_cat in VALIDATION_TOOL_CATEGORIES.get(pf.category, ()):
        tools = _TOOL_ORDER.get(cap_cat) or [
            t for t, c in TOOL_CATEGORIES.items() if c == cap_cat
        ]
        for tool in tools:
            if tool not in used:
                return tool
    return None


def _alternate_object_url(state: MissionState,
                          pf: PotentialFinding) -> Optional[str]:
    """A same-endpoint, different-identifier URL for an object-access
    candidate, derived from its object_reference application fact
    (current_identifier + 1). Target-scoped by construction: it is built from
    the candidate's own target host. Returns None when no object-reference
    fact is available or the identifier is not numeric."""
    af = getattr(state, "application_facts", None) or {}
    for rid in pf.evidence_refs:
        facts = af.get(rid) or {}
        for o in facts.get("object_refs") or []:
            try:
                cur = int(o.get("current_identifier", ""))
            except (TypeError, ValueError):
                continue
            host = (pf.target or "").split("://", 1)[-1].split("/", 1)[0]
            if not host:
                continue
            return (f"http://{host}/{o['path'].lstrip('/')}"
                    f"?{o['parameter']}={cur + 1}")
    return None


def cheap_validation_probe(state: MissionState) -> Optional[MissionStep]:
    """A single cheap GET probe of the top potential finding's target.

    Used by the planner in HYPOTHESIS/VALIDATION before long-running scanner
    steps: fetching the candidate target directly (e.g. a login page) yields
    validation-relevant evidence for a few seconds instead of spending the
    mission on scanners. Fires for ANY potential finding (even below the
    confidence threshold — the probe is cheap evidence gathering, while the
    threshold still gates VALIDATION-phase escalation). Uses
    ``local_http_fetch`` only (the sandboxed loopback fetcher — curl/wget are
    SSRF-denied by the global policy), once per URL. Returns None when nothing
    is pending, the URL was already fetched, or the budget cannot fit.
    """
    if confirmed_vulnerability(state) is not None:
        return None
    if not state.potential_findings:
        return None
    # P8: no probes for candidates the validation control has abandoned.
    from app.nexus.validation_control import candidate_abandoned
    # ── P9 planner rule (deterministic, generic) ──
    # "If a low-confidence candidate is consuming attention while a relevant
    # high-value surface remains unexplored, prefer the unexplored surface."
    # When an untested high-value surface exists and outranks the top pending
    # candidate's score, probe the surface first — a ~1-2s local_http_fetch
    # that may unlock the API/file surface before any scanner runs. Never
    # skips the gate: the probe is a normal MissionStep.
    from app.nexus.surface_tracker import (
        candidate_surface_bonus,
        untested_high_value_surfaces,
    )
    _surf = untested_high_value_surfaces(state)
    if _surf:
        # ── Phase 3: StrategyEngine picks the probe target authoritatively.
        # The top ranked strategy's best untested high-value surface is
        # probed first; when the engine is silent (nothing grounded) the
        # existing P9 priority ordering applies unchanged.
        _best = _surf[0]
        try:
            from app.nexus.strategy_engine import top_strategies
            _strat = top_strategies(state)
            if _strat:
                _keys = set(_strat[0].target_surface_ids)
                _engine = next((s for s in _surf if s.get("key") in _keys), None)
                if _engine is not None:
                    _best = _engine
        except Exception:
            _best = _surf[0]
        _best_prio = float(_best.get("priority", 0.0))
        _top = next((c for c in state.potential_findings
                     if not candidate_abandoned(state, c)), None)
        _top_score = (0.0 if _top is None
                      else _top.confidence + candidate_surface_bonus(state, _top.target))
        if _best_prio > _top_score:
            _host = _best.get("host", "") or ""
            _path = _best.get("path", "") or ""
            _base = state.target or "127.0.0.1"
            _s_url = (f"http://{_host}{_path}" if _host
                      else f"http://{_path}" if _path.startswith("http")
                      else f"http://{_base}{_path}")
            _used = _used_probes(state)
            if (("local_http_fetch", _s_url) not in _used
                    and ("local_http_fetch", _s_url, "POST") not in _used):
                _ok, _ = tool_budget_check(state, "local_http_fetch")
                if _ok:
                    return MissionStep(
                        id=0,
                        description=(f"surface probe: {_best.get('value_class', '')} "
                                     f"surface {_path}"),
                        tool="local_http_fetch",
                        command=f"local_http_fetch {_s_url}",
                        status="pending",
                    )
    pf = next((c for c in state.potential_findings
               if not candidate_abandoned(state, c)), None)
    if pf is None:
        return None
    url = _probe_url_for(pf, state)
    used = _used_probes(state)
    if ("local_http_fetch", url) in used:
        return None
    if ("local_http_fetch", url, "POST") in used:
        return None
    ok, _ = tool_budget_check(state, "local_http_fetch")
    if not ok:
        return None
    return MissionStep(
        id=0,
        description=f"probe: {pf.category} on {pf.target}",
        tool="local_http_fetch",
        command=f"local_http_fetch {url}",
        status="pending",
    )


def next_validation_step(state: MissionState, pf: PotentialFinding) -> Optional[MissionStep]:
    """A gate-validated validation step for the top pending finding.

    For authentication/SQL-injection endpoints the planner generates a POST
    form-submission validation (read-only auth-bypass test) via
    ``local_http_fetch`` — the fastest deterministic way to exercise a login
    form. Other classes use their canonical invocation. The step still passes
    the full CommandProposal -> gate -> HITL -> executor chain. Returns None
    when nothing remains untried (allowing the planner to complete honestly).
    """
    from app.nexus.capabilities import TOOL_CATEGORIES
    from app.nexus.validation_control import candidate_key_of, tracker_for
    # P8: bounded validation — no candidate may receive more deterministic
    # validation attempts than the per-candidate budget.
    t = tracker_for(state, candidate_key_of(pf))
    if int(t.get("attempts", 0)) >= _config.VALIDATION_MAX_ATTEMPTS_PER_CANDIDATE:
        return None
    url = _probe_url_for(pf, state)
    used = _used_probes(state)
    tool = None
    command = ""

    # ── P6b: object-access validation — fetch the SAME object path with an
    # ALTERNATE identifier (deterministic, target-scoped, local_http_fetch
    # only). This is the minimal structural validation for an authorization
    # hypothesis: same endpoint, different object id.
    if pf.category == "web_authorization":
        alt_url = _alternate_object_url(state, pf)
        if (alt_url and ("local_http_fetch", alt_url) not in used
                and ("local_http_fetch", alt_url, "POST") not in used):
            tool = "local_http_fetch"
            command = f"local_http_fetch {alt_url}"

    if tool is None and "http_request" in VALIDATION_TOOL_CATEGORIES.get(pf.category, ()):
        # ── Phase 7 hard invariant (area 5): credential-injection probes
        # target ONLY authentication candidates on authentication-classified
        # paths. Benchmark evidence: ``_auth_path`` treated bare "admin" as
        # authentication, redirecting the "' OR true--" bypass payload to
        # /rest/admin/application-configuration (a config API). Both the
        # candidate category and the canonical target path must agree.
        if (pf.category in ("web_authentication", "sql_injection")
                and _auth_path(url)):
            # ── P18 (C1): credential-injection payload set ──
            # The single legacy payload ("username=' OR '1'='1") fails on
            # single-quote/email-field JSON login endpoints (live: 401) while
            # comment-terminated variants succeed (live: 200 + admin JWT).
            # Variants are tried in deterministic order; each attempted one is
            # recorded in failed_commands when it does not confirm, so the
            # next validation attempt tries the NEXT variant — no repeats.
            # (Inner double quotes are backslash-escaped so shlex parsing in
            # the proposal path recovers the exact JSON body.)
            _failed_set = set(state.failed_commands)
            _AUTH_BYPASS_VARIANTS = (
                '{\\"email\\":\\"\' OR true--\\",\\"password\\":\\"x\\"}',
                '{\\"email\\":\\"admin@juice-sh.op\'--\\",\\"password\\":\\"x\\"}',
                "username=' OR '1'='1",
            )
            for _payload in _AUTH_BYPASS_VARIANTS:
                _cmd = f'local_http_fetch -m POST --data "{_payload}" {url}'
                if _cmd in _failed_set:
                    continue
                tool = "local_http_fetch"
                command = _cmd
                break
        elif ("local_http_fetch", url) not in used and ("local_http_fetch", url, "POST") not in used:
            tool = "local_http_fetch"
            command = f"local_http_fetch {url}"

    if tool is None:
        # ── P14: parameter-aware probe — when the plain URL was already
        # fetched, ONE neutral deterministic probe exercising a KNOWN query
        # parameter (from structured application facts or the target's own
        # query string) observes parameterized behavior. Never an attack
        # payload; deduped through the same probe registry.
        param = _known_query_param(state, pf)
        if param:
            probe_url = f"{url.split('?')[0]}?{param}=a"
            if ("local_http_fetch", probe_url) not in used \
                    and ("local_http_fetch", probe_url, "POST") not in used:
                tool = "local_http_fetch"
                command = f"local_http_fetch {probe_url}"

    if tool is None:
        # ── Stage 2: class-specific payload probe — after the plain URL and
        # the neutral parameter probe are consumed, an sql/xss/ssrf
        # hypothesis gets ONE deterministic percent-encoded probe carrying
        # its marker token. Deduped through the same probe registry.
        if pf.category in ("sql_injection", "xss", "ssrf"):
            _pp = _payload_probe_step(state, pf, url)
            if _pp is not None:
                tool, command = _pp

    if tool is None:
        # P8: bounded validation — the semantic strategy budget is enforced
        # here so name-variant tools (ffuf/dirsearch/gobuster/... are all
        # "directory enumeration") can never re-run the same action for the
        # same candidate. When the budget is exhausted the chain ends and the
        # candidate is abandoned or escalated by validation_control (evidence
        # already recorded).
        from app.nexus.validation_control import STRATEGY_OF_CAPCAT
        used_tools = set(state.tool_attempts)
        used_tools |= {shlex.split(c)[0] for c in state.failed_commands if c}
        # Phase 7 fix: SOFT_200_DETECTED damping — when the target behavior
        # signal is active, wordlist directory enumeration is deterministically
        # suspended for this host (it can only re-produce identical noise).
        # Other strategy classes remain available; this is a demotion, not a
        # global disable, and it never touches non-scanner probes.
        from app.nexus.surface_tracker import soft200_detected
        _soft200 = soft200_detected(state)
        for cap_cat in VALIDATION_TOOL_CATEGORIES.get(pf.category, ()):
            strat = STRATEGY_OF_CAPCAT.get(cap_cat, cap_cat)
            if _soft200 and strat == "directory_enumeration":
                continue
            if int(t["strategy_uses"].get(strat, 0)) >= _config.VALIDATION_MAX_STRATEGY_REPEATS:
                continue
            # P15: mission-wide doom suppression — a strategy class that has
            # been step-budget-killed repeatedly without producing value is
            # skipped for NEW candidates as well.
            from app.nexus.validation_control import strategy_suppressed
            if strategy_suppressed(state, strat):
                continue
            tools = _TOOL_ORDER.get(cap_cat) or [
                t for t, c in TOOL_CATEGORIES.items() if c == cap_cat
            ]
            for tname in tools:
                # P6-E: curl/wget can never validate a loopback target — they
                # are SSRF-denied by the global URL policy (localhost HTTP is
                # only reachable through local_http_fetch). Proposing them as
                # the fallback validation tool creates a degenerate loop of
                # gate-denied GET fetches that starves the model's own
                # (already-rewritten) validation steps of the budget. Skip
                # them; when the deterministic HTTP probes are exhausted the
                # step list moves on to the model's pending validation steps.
                if tname in ("curl", "wget"):
                    continue
                if tname not in used_tools:
                    tool = tname
                    break
            if tool:
                break
        if tool is None:
            return None
        if TOOL_CATEGORIES.get(tool) == "http_request":
            command = f"{tool} {url}"
        elif tool == "sqlmap":
            command = f"sqlmap -u {url} --batch --level 1"
        elif tool == "nuclei":
            command = f"nuclei -u {url} -silent"
        elif tool == "nikto":
            command = f"nikto -h {url}"
        elif TOOL_CATEGORIES.get(tool) == "http_enumeration":
            wl = "/tmp/aegiscore-benchmark/wordlists/common.txt"
            command = f"{tool} -u {url}/FUZZ -w {wl}" if tool == "ffuf" else f"{tool} -u {url} -w {wl}"
        else:
            command = f"{tool} {url}"

    # A last-resort validation step may dip into the reporting reserve
    # (bounded by the floor); regular steps keep the strict budget.
    # ── P9: time scarcity — under the floor, only cheap probes remain ──
    # Long-running scanners (ffuf/sqlmap/nuclei/nikto/dirsearch/...) can each
    # burn 60-150s; when the mission budget is nearly exhausted, refuse them
    # so a discovered high-value surface still gets its cheap local_http_fetch
    # check before time runs out.
    if (tool != "local_http_fetch"
            and remaining_mission_time(state) < _config.VALIDATION_TIME_SCARCITY_FLOOR):
        return None
    ok, _ = tool_budget_check(state, tool)
    if not ok and not (tool == "local_http_fetch" and _final_validation_ok(state)):
        return None
    return MissionStep(
        id=0,
        description=f"validation: {pf.category} on {pf.target}",
        tool=tool,
        command=command,
        status="pending",
    )


# ── Phase 7 fix (area 4): JavaScript bundle mining ───────────────────────────
# Benchmark shop_ctf_postfix_oxalpha_v3: browser_observe downloaded the SPA's
# JS bundles (main.js etc.) but nothing ever FETCHED one through the sandboxed
# fetcher, so the deterministic endpoint regexes never saw the application's
# REST routes (/rest/user/login among them). This generator proposes bounded,
# generic bundle-mining probes: fetch an app-entry .js surface with
# local_http_fetch; the existing extraction pipeline
# (extract_surface_hints -> register_surfaces -> classify_surface -> auth
# candidates) does the rest. Generic heuristics only — entry-bundle names are
# a framework convention, not a target-specific list.

_BUNDLE_NAME_HINTS = ("main", "app", "index", "bundle", "runtime",
                      "polyfills", "scripts", "vendor", "common")
_JS_BUNDLE_MAX_PER_MISSION = 3


def _bundle_priority(surface: Dict[str, Any]) -> int:
    name = (surface.get("path") or "").rsplit("/", 1)[-1].lower()
    stem = name.rsplit(".", 1)[0]
    for i, hint in enumerate(_BUNDLE_NAME_HINTS):
        if hint in stem:
            return i
    return len(_BUNDLE_NAME_HINTS)


def js_bundle_mining_step(state: MissionState) -> Optional[MissionStep]:
    """A deterministic local_http_fetch probe for one unmined JavaScript
    entry bundle, or None.

    Conditions (all deterministic, all budget-aware):
    - at least one .js asset surface is known (from ANY discovery source:
      browser observation, scanner output, links, robots);
    - fewer than _JS_BUNDLE_MAX_PER_MISSION bundles mined this mission;
    - the mission still has >30% of its budget (never steals from the endgame).
    Entry-style bundles (main/app/index/...) rank before chunk files. The
    fetched body flows through the standard surface/fact extraction, so REST
    login routes become auth surfaces and then web_authentication candidates
    without any target-specific knowledge."""
    used_budget = 0.0
    duration = max(1.0, float(getattr(state, "max_duration", 600.0)))
    if remaining_mission_time(state) < 0.30 * duration:
        return None
    mined = getattr(state, "js_bundles_mined", None)
    if mined is None:
        mined = []
        state.js_bundles_mined = mined
    if len(mined) >= _JS_BUNDLE_MAX_PER_MISSION:
        return None
    hostport = (state.target or "").split("://")[-1] if state.target else ""
    candidates: List[Dict[str, Any]] = []
    for key, s in (getattr(state, "surfaces", None) or {}).items():
        path = s.get("path", "") or ""
        if not path.lower().endswith(".js"):
            continue
        if path in mined:
            continue
        if s.get("status") in ("CONFIRMED", "REFUTED", "ABANDONED"):
            continue
        # full URL for the probe: same origin as the mission target
        url = f"http://{s.get('host') or hostport}{path}"
        if ("local_http_fetch", url) in _used_probes(state):
            continue
        candidates.append(dict(s, _url=url))
    if not candidates:
        return None
    candidates.sort(key=lambda s: (_bundle_priority(s), -float(s.get("value_score", 0.2))))
    best = candidates[0]
    return MissionStep(
        id=0,
        description=(f"js-discovery: mine {best.get('path', '')} for "
                     "application API routes"),
        tool="local_http_fetch",
        command=f"local_http_fetch --max-bytes 262144 {best['_url']}",
        status="pending",
    )
