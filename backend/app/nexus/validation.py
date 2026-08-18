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
from app.nexus.models import (
    EvidenceItem, Finding, MissionState, MissionStep, PotentialFinding,
)

# ── Phases ────────────────────────────────────────────────────────────────────

OBJECTIVE_PHASES: List[str] = [
    "RECON", "ENUMERATION", "HYPOTHESIS", "VALIDATION", "CONFIRMATION", "REPORT",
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
    return facts


def validation_result_facts(output: str, tool: str, evidence_ref: str = "") -> List[Dict[str, str]]:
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
    return out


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
    host = fallback_target or "127.0.0.1"
    m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3}:\d{2,5}|localhost:\d{2,5})", asset)
    if m:
        return m.group(1)
    return host


def _category_of(text: str, path: Optional[str]) -> str:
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


def _candidate_from_item(item: EvidenceItem, fallback_target: str,
                         counter: "list[int]",
                         app_facts: Optional[Dict] = None) -> Optional[PotentialFinding]:
    text = item.normalized_fact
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
    m = _ENDPOINT_RE.search(text)
    path = m.group(1) if m else None
    category = _category_of(text, path)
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
        cand = _candidate_from_item(item, fallback, counter, app_facts=app_facts)
        if cand is None:
            continue
        key = (cand.category, cand.target)
        prev = merged.get(key)
        if prev is None:
            merged[key] = cand
            continue
        for r in cand.evidence_refs:
            if r not in prev.evidence_refs:
                prev.evidence_refs.append(r)
        prev.confidence = max(prev.confidence, cand.confidence)
        prev.priority = _priority_for(prev.confidence)

    # Synthesized vulnerability findings also become validation candidates so
    # the planner is always aware of a potential finding (§1: planner knows).
    for f in state.findings:
        if f.category != "vulnerability" or f.validation_status == "rejected":
            continue
        cat = ("sql_injection" if "sql" in f.title.lower()
               else "web_authentication" if "auth" in f.title.lower()
               else "web_configuration")
        key = (cat, f.affected_asset or fallback)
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

    rank = {"high": 0, "medium": 1, "low": 2}
    out.sort(key=lambda c: (rank.get(c.priority, 3), -c.confidence, c.target))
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
# "vulnerab"/"exploit"/"validate" for vulnerability missions. Generic goals
# ("enumerate local server") impose no requirements and behave exactly as
# before.
_OBJECTIVE_REQUIREMENT_HINTS: Dict[str, Tuple[str, ...]] = {
    "capture_flag": ("flag", "capture", "recover"),
    "validate_vulnerability": (
        "vulnerab", "exploit", "validate", "security weakness",
        "sqli", "injection", "bypass",
    ),
}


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


def objective_requirements_met(state: MissionState) -> bool:
    """True when every deterministic requirement of the goal is satisfied
    (missions with no requirements are always satisfied)."""
    reqs = objective_requirements(state)
    if "capture_flag" in reqs and not (getattr(state, "flags_captured", None) or []):
        return False
    if "validate_vulnerability" in reqs and confirmed_vulnerability(state) is None:
        return False
    return True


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
    for pf in state.potential_findings:
        lines.append(
            f"- [{pf.priority}] {pf.category} on {pf.target} "
            f"(confidence {pf.confidence:.2f})"
        )
        lines.append(f"    approved capability classes: {', '.join(pf.validation_candidates) or 'none'}")
        lines.append(f"    evidence: {', '.join(pf.evidence_refs)}")
    return "\n".join(lines)


# ── P4-C.7: completion gate — no early completion without validation ──────────

def _probe_url_for(pf: PotentialFinding, state: MissionState) -> str:
    target = pf.target or state.target or "127.0.0.1"
    return target if target.startswith("http") else f"http://{target}"


def _used_probes(state: MissionState) -> set:
    """(tool, url) pairs already attempted by this mission.

    ``local_http_fetch`` may be used once per URL (a GET fetch and a POST
    validation count as different probes of the same URL). Successful probes
    are tracked in ``state.probed_urls``; denied/refused attempts live in
    ``failed_commands``.
    """
    used = set()
    for c in state.failed_commands:
        if not c:
            continue
        parts = shlex.split(c)
        tool = parts[0] if parts else ""
        url = (parts[-1] if parts else "").rstrip("/")
        if tool != "local_http_fetch":
            continue
        if "-m POST" in c or "--method POST" in c:
            used.add((tool, url, "POST"))
        else:
            used.add((tool, url))
    for entry in getattr(state, "probed_urls", None) or []:
        if entry.startswith("POST:"):
            used.add(("local_http_fetch", entry[5:], "POST"))
        else:
            used.add(("local_http_fetch", entry))
    return used


def _auth_path(url: str) -> bool:
    path = url.split("://", 1)[-1]
    path = path.split("/", 1)[1] if "/" in path else ""
    return any(k in path.lower() for k in ("login", "signin", "auth", "admin", "register"))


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
    rank = {"high": 0, "medium": 1, "low": 2}
    return sorted(
        (pf for pf in state.potential_findings if pf.confidence >= threshold),
        key=lambda c: (rank.get(c.priority, 3), -c.confidence, c.target),
    )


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
    pf = state.potential_findings[0]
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
        if _auth_path(url) and ("local_http_fetch", url, "POST") not in used:
            tool = "local_http_fetch"
            command = (f"local_http_fetch -m POST --data \"username=' OR '1'='1\" {url}")
        elif ("local_http_fetch", url) not in used and ("local_http_fetch", url, "POST") not in used:
            tool = "local_http_fetch"
            command = f"local_http_fetch {url}"

    if tool is None:
        used_tools = set(state.tool_attempts)
        used_tools |= {shlex.split(c)[0] for c in state.failed_commands if c}
        for cap_cat in VALIDATION_TOOL_CATEGORIES.get(pf.category, ()):
            tools = _TOOL_ORDER.get(cap_cat) or [
                t for t, c in TOOL_CATEGORIES.items() if c == cap_cat
            ]
            for t in tools:
                # P6-E: curl/wget can never validate a loopback target — they
                # are SSRF-denied by the global URL policy (localhost HTTP is
                # only reachable through local_http_fetch). Proposing them as
                # the fallback validation tool creates a degenerate loop of
                # gate-denied GET fetches that starves the model's own
                # (already-rewritten) validation steps of the budget. Skip
                # them; when the deterministic HTTP probes are exhausted the
                # step list moves on to the model's pending validation steps.
                if t in ("curl", "wget"):
                    continue
                if t not in used_tools:
                    tool = t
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
            wl = "/tmp/hexstrike-benchmark/wordlists/common.txt"
            command = f"{tool} -u {url}/FUZZ -w {wl}" if tool == "ffuf" else f"{tool} -u {url} -w {wl}"
        else:
            command = f"{tool} {url}"

    # A last-resort validation step may dip into the reporting reserve
    # (bounded by the floor); regular steps keep the strict budget.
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
