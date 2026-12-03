"""Phase 3: StrategyEngine — deterministic strategy generation and ranking.

A strategy is a named, generic investigation direction bound to real
surfaces/evidence discovered in the mission (never target-specific). The
engine is PURE and DETERMINISTIC: it never executes anything, never calls
subprocess/HTTP/tools/LLM, and never mutates mission state except for its
bounded telemetry record. Execution remains exclusively in the planner chain
(CommandProposal -> Verifier -> exec_gate -> HITL -> Executor); the engine
only *suggests* what to investigate next, and every suggested step still
passes the gate.

Invariant (the planner rule, made structural): a strategy targeting an
untested HIGH-VALUE surface must always be able to outrank a strategy
targeting a LOW-CONFIDENCE EXHAUSTED candidate. The old failure mode —
re-scanning an exhausted root surface five times while a discovered
high-value endpoint stays unvalidated — is prevented by combining novelty,
information-gain and cost terms with the surface tracker's own priority.

Cooperates with the P8 ValidationController: abandoned candidates never
resurrect (their surfaces are suppressed unless materially new evidence
arrives), and validation budgets are never touched.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from app.nexus.models import MissionState

# ── Category vocabulary (generic; no application-specific entries) ──────────
WEB_RECON = "WEB_RECON"
API_ENUMERATION = "API_ENUMERATION"
ENDPOINT_ANALYSIS = "ENDPOINT_ANALYSIS"
PARAMETER_ANALYSIS = "PARAMETER_ANALYSIS"
AUTHENTICATION_ANALYSIS = "AUTHENTICATION_ANALYSIS"
ACCESS_CONTROL_ANALYSIS = "ACCESS_CONTROL_ANALYSIS"
FILE_EXPOSURE = "FILE_EXPOSURE"
CONFIGURATION_ANALYSIS = "CONFIGURATION_ANALYSIS"
CLIENT_SIDE_ANALYSIS = "CLIENT_SIDE_ANALYSIS"
INJECTION_ANALYSIS = "INJECTION_ANALYSIS"
SERVICE_ANALYSIS = "SERVICE_ANALYSIS"
TECHNOLOGY_ANALYSIS = "TECHNOLOGY_ANALYSIS"
BINARY_ANALYSIS = "BINARY_ANALYSIS"
NETWORK_SERVICE_ANALYSIS = "NETWORK_SERVICE_ANALYSIS"
LINUX_PRIVILEGE_ESCALATION = "LINUX_PRIVILEGE_ESCALATION"
APPLICATION_DISCOVERY = "APPLICATION_DISCOVERY"


STRATEGY_CATEGORIES: Tuple[str, ...] = (
    WEB_RECON, API_ENUMERATION, ENDPOINT_ANALYSIS, PARAMETER_ANALYSIS,
    AUTHENTICATION_ANALYSIS, ACCESS_CONTROL_ANALYSIS, FILE_EXPOSURE,
    CONFIGURATION_ANALYSIS, CLIENT_SIDE_ANALYSIS, INJECTION_ANALYSIS,
    SERVICE_ANALYSIS, TECHNOLOGY_ANALYSIS, BINARY_ANALYSIS,
    NETWORK_SERVICE_ANALYSIS, APPLICATION_DISCOVERY,
)

# Deterministic per-category knowledge:
#   cost  — 0..1 (cheap probe .. long-running/broad scanner)
#   gain  — 0..1 baseline expected information gain per executed action
_STRATEGY_COST: Dict[str, float] = {
    WEB_RECON: 0.25, CLIENT_SIDE_ANALYSIS: 0.20, ENDPOINT_ANALYSIS: 0.30,
    PARAMETER_ANALYSIS: 0.30, CONFIGURATION_ANALYSIS: 0.30,
    FILE_EXPOSURE: 0.35, AUTHENTICATION_ANALYSIS: 0.35,
    ACCESS_CONTROL_ANALYSIS: 0.40, TECHNOLOGY_ANALYSIS: 0.40,
    API_ENUMERATION: 0.45, SERVICE_ANALYSIS: 0.50,
    INJECTION_ANALYSIS: 0.50, BINARY_ANALYSIS: 0.50,
    NETWORK_SERVICE_ANALYSIS: 0.60,
    APPLICATION_DISCOVERY: 0.20,
}
_STRATEGY_GAIN: Dict[str, float] = {
    PARAMETER_ANALYSIS: 0.80, API_ENUMERATION: 0.75, FILE_EXPOSURE: 0.70,
    AUTHENTICATION_ANALYSIS: 0.70, ACCESS_CONTROL_ANALYSIS: 0.70,
    INJECTION_ANALYSIS: 0.65, BINARY_ANALYSIS: 0.60, ENDPOINT_ANALYSIS: 0.55,
    CONFIGURATION_ANALYSIS: 0.50, SERVICE_ANALYSIS: 0.50,
    NETWORK_SERVICE_ANALYSIS: 0.50, TECHNOLOGY_ANALYSIS: 0.45,
    CLIENT_SIDE_ANALYSIS: 0.40, WEB_RECON: 0.35,
    APPLICATION_DISCOVERY: 0.85,
}

# Surface value class -> exploitability signal (0..1)
_EXPLOIT_BY_CLASS: Dict[str, float] = {
    "api": 0.30, "file": 0.25, "auth": 0.25, "data": 0.20,
    "config": 0.15, "regular": 0.05,
}

# Profile/evidence signals that raise the exploitability estimate (0.3 each).
_EXPLOIT_SIGNALS = ("object_reference", "authorization_candidate",
                    "injection_candidate", "traversal_signal",
                    "session_context")

_GOAL_CATEGORIES = ("recon", "discovery", "enumerate", "exploit", "attack",
                    "investigate", "assessment", "penetration", "intrusion",
                    "red team", "audit", "hunt", "identify", "find", "flag")

STRATEGY_EVENTS_CAP = 100

# Weighting of the deterministic score components.
_W_OBJECTIVE = 0.9
_W_SURFACE = 1.1
_W_EVIDENCE = 0.7
_W_NOVELTY = 0.8
_W_GAIN = 1.0
_W_EXPLOIT = 0.5
_W_FAILURE = 1.0
_W_REPETITION = 0.7
_W_COST = 0.6


@dataclass
class Strategy:
    """One ranked investigation direction (immutable, telemetry-safe)."""

    strategy_id: str
    category: str
    target_surface_ids: Tuple[str, ...]      # registry keys "host|path"
    rationale: str
    priority: float                          # base relevance tier 0..1
    expected_information_gain: float
    objective_relevance: float
    surface_relevance: float
    novelty: float
    exploitability_signal: float
    estimated_cost: float
    previous_failure_penalty: float
    repetition_penalty: float
    prerequisites: Tuple[str, ...] = ()
    time_penalty: float = 0.0
    final_priority: float = 0.0              # computed score (0..~6)
    selection_reason: str = ""

    def as_telemetry(self) -> Dict[str, Any]:
        """Redactable telemetry record (never includes raw output/values)."""
        return {
            "strategy_id": self.strategy_id,
            "category": self.category,
            "target_surface_ids": list(self.target_surface_ids),
            "score": round(self.final_priority, 3),
            "objective_relevance": round(self.objective_relevance, 3),
            "surface_relevance": round(self.surface_relevance, 3),
            "novelty": round(self.novelty, 3),
            "information_gain": round(self.expected_information_gain, 3),
            "exploitability_signal": round(self.exploitability_signal, 3),
            "cost": round(self.estimated_cost, 3),
            "repetition_penalty": round(self.repetition_penalty, 3),
            "failure_penalty": round(self.previous_failure_penalty, 3),
            "time_penalty": round(self.time_penalty, 3),
            "final_priority": round(self.final_priority, 3),
            "selection_reason": self.selection_reason,
        }


# ── helpers (all deterministic functions of state) ──────────────────────────

def _remaining_time(state: MissionState) -> float:
    """Seconds left in the mission budget (0 when overrun)."""
    import time as _time
    now = _time.time()
    end = getattr(state, "start_time", 0.0) + float(getattr(state, "max_duration", 600.0))
    return max(0.0, end - now)


def _time_ratio(state: MissionState) -> float:
    md = float(getattr(state, "max_duration", 600.0))
    if md <= 0:
        return 1.0
    return min(1.0, max(0.0, _remaining_time(state) / md))


def _registry(state: MissionState) -> Dict[str, Dict[str, Any]]:
    from app.nexus.surface_tracker import registry
    return registry(state) or {}


def _app_facts(state: MissionState) -> Dict[str, Dict[str, Any]]:
    return getattr(state, "application_facts", None) or {}


def _signals_for(state: MissionState, surface: Dict[str, Any]) -> Set[str]:
    """Deterministic signal set attached to a surface's evidence refs."""
    out: Set[str] = set()
    facts = _app_facts(state)
    for rid in (surface.get("evidence_refs") or []) + (surface.get("evidence_item_refs") or []):
        for s in (facts.get(rid) or {}).get("signals") or []:
            out.add(str(s))
    return out


def _has_object_refs(state: MissionState, surface: Dict[str, Any]) -> bool:
    facts = _app_facts(state)
    for rid in (surface.get("evidence_refs") or []) + (surface.get("evidence_item_refs") or []):
        if (facts.get(rid) or {}).get("object_refs"):
            return True
    return False


def _has_params(state: MissionState, surface: Dict[str, Any]) -> bool:
    path = surface.get("path", "") or ""
    if "?" in path:
        return True
    facts = _app_facts(state)
    for rid in (surface.get("evidence_refs") or []) + (surface.get("evidence_item_refs") or []):
        if (facts.get(rid) or {}).get("parameters"):
            return True
    return False


def _surface_new_evidence(state: MissionState, surface: Dict[str, Any]) -> bool:
    """Materially-new-evidence test: any evidence item attached to the
    surface is newer than the surface's last status change. Guards the
    suppression rule — an exhausted/abandoned surface may be revisited only
    when genuinely new evidence arrived."""
    changed = float(surface.get("status_changed") or 0.0)
    if changed <= 0:
        return False
    for item in getattr(state, "evidence_items", None) or []:
        if item.id in (surface.get("evidence_item_refs") or []):
            if float(getattr(item, "timestamp", 0.0) or 0.0) > changed:
                return True
    return False


def _evidence_strength(state: MissionState, surfaces: Iterable[Dict[str, Any]]) -> float:
    """Corroborated-evidence strength for a strategy's surfaces: counts facts
    with >= 2 distinct sources, normalized to [0,1]."""
    n = 0
    seen: Set[str] = set()
    for s in surfaces:
        for rid in (s.get("evidence_item_refs") or []):
            if rid in seen:
                continue
            seen.add(rid)
            for item in getattr(state, "evidence_items", None) or []:
                if item.id == rid and len(getattr(item, "sources", None) or []) >= 2:
                    n += 1
                    break
    return min(1.0, n / 3.0)


def _surface_novelty(state: MissionState, s: Dict[str, Any]) -> float:
    """Novelty of one surface: untested > tested-once > repeated; abandoned
    surfaces are only novel again when materially new evidence arrived."""
    from app.nexus.surface_tracker import surface_is_exhausted
    status = s.get("status", "")
    if status in ("CONFIRMED", "REFUTED", "ABANDONED") \
            or surface_is_exhausted(state, s.get("path", ""), s.get("host", "")):
        return 0.4 if _surface_new_evidence(state, s) else 0.05
    if not s.get("probed"):
        return 0.8
    n_fail = int(s.get("failed_tests", 0))
    n_info = int(s.get("informative_tests", 0))
    if n_fail >= 3:
        return 0.1
    if n_fail >= 1 or n_info >= 2:
        return 0.3
    if n_info >= 1:
        return 0.4
    return 0.5


def _surface_relevance(state: MissionState, s: Dict[str, Any]) -> float:
    """Normalized surface relevance: value class + untested novelty bonus,
    derived from the tracker's own priority (no duplicate scoring system)."""
    from app.nexus.surface_tracker import surface_priority
    pr = surface_priority(state, s.get("path", ""), s.get("host", ""))
    return min(1.0, max(0.0, pr) / 1.1)


def _goal_relevance(state: MissionState, category: str) -> float:
    """Objective alignment of a strategy category against the mission goal
    text (keyword-based, generic; no application names)."""
    goal = (state.goal or "").lower()
    if not goal:
        return 0.5
    if any(k in goal for k in _GOAL_CATEGORIES):
        return 1.0
    return 0.4


def _candidate_stats(state: MissionState, surface: Dict[str, Any]) -> Tuple[float, float]:
    """(failure_penalty, repetition_penalty) for a surface derived from its
    validation trackers, test history and prior strategy telemetry."""
    from app.nexus.validation_control import candidate_key_of, tracker_for
    path = surface.get("path", "") or ""
    host = surface.get("host", "") or ""
    failure = 0.0
    repetition = 0.0
    n_attempts = 0
    for pf in getattr(state, "potential_findings", None) or []:
        tgt = (pf.target or "")
        if host and not tgt.startswith(f"http://{host}"):
            continue
        if not host and path and path not in tgt:
            continue
        t = tracker_for(state, candidate_key_of(pf))
        attempts = int(t.get("attempts", 0) or 0)
        n_attempts += attempts
        failure += 0.10 * attempts
        failure += 0.15 * int(t.get("errors", 0) or 0)
        failure += 0.15 * int(t.get("null_results", 0) or 0)
        _uses = t.get("strategy_uses") or {}
        repetition += 0.15 * sum(int(v) for v in _uses.values())
    failure += 0.10 * min(int(surface.get("failed_tests", 0)), 3)
    failure += 0.20 * min(int(surface.get("negative_verdicts", 0)), 2)
    for c in getattr(state, "failed_commands", None) or []:
        if path and path in c:
            failure += 0.05
    # Repetition reflects EXECUTED repetition only (never the ranking
    # telemetry): steps/test history against the surface, semantic
    # validation-strategy uses and deterministic attempts for its candidates.
    rep_count = len(surface.get("test_history", None) or [])
    repetition += min(1.0, rep_count * 0.10)
    repetition += min(1.0, n_attempts * 0.10)
    return min(1.0, failure), min(1.0, repetition)


def surface_key_for(surface: Dict[str, Any]) -> str:
    from app.nexus.surface_tracker import surface_key
    return surface_key(surface.get("path", ""), surface.get("host", ""))


# ── generation ───────────────────────────────────────────────────────────────

def _mk(state: MissionState, category: str, surfaces: List[Dict[str, Any]],
        rationale: str, prerequisites: Tuple[str, ...] = (),
        counter: Optional[List[int]] = None) -> Optional[Strategy]:
    """Build one scored Strategy from its surfaces (or None when the
    surface set is empty — a strategy must always be grounded in reality)."""
    if not surfaces:
        return None
    if counter is None:
        counter = [0]
    counter[0] += 1
    gains = _STRATEGY_GAIN.get(category, 0.5)
    costs = _STRATEGY_COST.get(category, 0.4)
    gain = gains
    if any(not s.get("probed") for s in surfaces):
        gain = min(1.0, gain + 0.15)
    if any(_has_params(state, s) for s in surfaces) \
            and category in (PARAMETER_ANALYSIS, INJECTION_ANALYSIS):
        gain = min(1.0, gain + 0.10)
    expl = max((_EXPLOIT_BY_CLASS.get(s.get("value_class", "regular"), 0.05)
                for s in surfaces), default=0.0)
    sigs: Set[str] = set()
    for s in surfaces:
        sigs |= _signals_for(state, s)
    expl = min(1.0, expl + 0.3 * len(sigs & set(_EXPLOIT_SIGNALS)))
    failure, repetition = 0.0, 0.0
    for s in surfaces:
        f, r = _candidate_stats(state, s)
        failure = max(failure, f)
        repetition = max(repetition, r)
    novelty = min(1.0, max((_surface_novelty(state, s) for s in surfaces), default=0.3))
    surf_rel = max((_surface_relevance(state, s) for s in surfaces), default=0.3)
    ev_strength = _evidence_strength(state, surfaces)
    obj_rel = _goal_relevance(state, category)
    ratio = _time_ratio(state)
    time_penalty = 0.0
    if ratio < 0.33:                                    # late mission
        time_penalty = 0.30 + 0.35 * (costs - 0.2)      # costly strategies hurt
        if not any(not s.get("probed") for s in surfaces):
            time_penalty += 0.20                        # avoid re-testing old surfaces
    elif ratio < 0.66:                                  # mid mission: mild
        time_penalty = 0.10 * (costs - 0.2)
    score = (_W_OBJECTIVE * obj_rel
             + _W_SURFACE * surf_rel
             + _W_EVIDENCE * ev_strength
             + _W_NOVELTY * novelty
             + _W_GAIN * gain
             + _W_EXPLOIT * expl
             - _W_FAILURE * failure
             - _W_REPETITION * repetition
             - _W_COST * costs
             - time_penalty)
    score = max(0.0, round(score, 3))
    ids = tuple(sorted(surface_key_for(s) for s in surfaces))
    return Strategy(
        strategy_id=f"st{counter[0]}",
        category=category,
        target_surface_ids=ids,
        rationale=rationale,
        priority=round(surf_rel, 3),
        expected_information_gain=round(gain, 3),
        objective_relevance=round(obj_rel, 3),
        surface_relevance=round(surf_rel, 3),
        novelty=round(novelty, 3),
        exploitability_signal=round(expl, 3),
        estimated_cost=round(costs, 3),
        previous_failure_penalty=round(failure, 3),
        repetition_penalty=round(repetition, 3),
        prerequisites=prerequisites,
        time_penalty=round(time_penalty, 3),
        final_priority=score,
    )


def _binary_path(path: str) -> bool:
    p = (path or "").lower()
    return any(p.endswith(ext) for ext in (
        ".bin", ".elf", ".exe", ".dll", ".so", ".apk", ".jar", ".gz",
        ".zip", ".tar", ".img", ".pyc", ".class")) or "/files/" in p


_TECH_HINTS = ("nginx", "apache", "iis", "express", "node", "wordpress",
               "drupal", "joomla", "rails", "django", "flask", "spring",
               "tomcat", "jetty", "php", "asp.net", "golang", "fastapi",
               "uvicorn", "wsgi", "caddy", "traefik")
_SPA_HINTS = ("angular", "react", "vue", "svelte", "spa", "javascript",
              "webpack", "bundle.js", "single-page")


def generate_strategies(state: MissionState) -> List[Strategy]:
    """Deterministic strategy generation from ACTUAL discovered surfaces and
    evidence. Every strategy is grounded: no surfaces -> no strategies."""
    from app.nexus.surface_tracker import surface_key
    reg = _registry(state)
    counter: List[int] = [0]
    out: List[Strategy] = []

    def _add(category: str, surfaces: List[Dict[str, Any]], rationale: str,
             prerequisites: Tuple[str, ...] = ()) -> None:
        st = _mk(state, category, surfaces, rationale, prerequisites, counter)
        if st is not None:
            out.append(st)

    surfaces = list(reg.values())

    # ── surface-driven ───────────────────────────────────────────────────
    for s in surfaces:
        vc = s.get("value_class", "regular")
        path = s.get("path", "") or ""
        probed = bool(s.get("probed"))
        if vc == "api":
            if not probed:
                _add(API_ENUMERATION, [s],
                     f"unexplored API surface {path} — enumerate endpoints "
                     "before deeper analysis")
            elif _has_params(state, s):
                _add(PARAMETER_ANALYSIS, [s],
                     f"API surface {path} exposes parameters — parameterized "
                     "behavior is cheap to probe")
            else:
                _add(ENDPOINT_ANALYSIS, [s],
                     f"tested API surface {path} — analyze response structure "
                     "for untested behavior")
        elif vc == "file":
            if _binary_path(path):
                _add(BINARY_ANALYSIS, [s],
                     f"binary asset surface {path} — inspect for embedded "
                     "artifacts/strings")
            elif not probed:
                _add(FILE_EXPOSURE, [s],
                     f"unexplored file surface {path} — verify exposure and "
                     "reachable files")
            elif _has_params(state, s):
                _add(PARAMETER_ANALYSIS, [s],
                     f"file surface {path} takes parameters — probe path "
                     "handling")
        elif vc == "auth":
            from app.nexus.surface_tracker import ASSET_FRONTEND_ROUTE
            if s.get("asset_type") != ASSET_FRONTEND_ROUTE:
                _add(AUTHENTICATION_ANALYSIS, [s],
                     f"authentication surface {path} — exercise the login "
                     "mechanism", prerequisites=("local_http_fetch",))

        elif vc == "data":
            if _has_params(state, s):
                _add(PARAMETER_ANALYSIS, [s],
                     f"data surface {path} takes parameters — probe how "
                     "parameter values affect responses")
            elif not probed:
                _add(ENDPOINT_ANALYSIS, [s],
                     f"unexplored data surface {path} — cheap response "
                     "structure probe first")
        elif vc == "config":
            _add(CONFIGURATION_ANALYSIS, [s],
                 f"configuration surface {path} — inspect exposed "
                 "settings/headers")
        else:  # regular
            if not probed:
                _add(ENDPOINT_ANALYSIS, [s],
                     f"unexplored endpoint {path} — cheapest check before "
                     "any deeper strategy")

    # ── candidate-grounded ───────────────────────────────────────────────
    # A strategy representing the category of every live (non-abandoned)
    # candidate, so the exhausted-candidate case is explicitly ranked below
    # better options instead of disappearing (P8 suppression still applies
    # when the candidate was abandoned).
    _CAT_OF_CATEGORY = {
        "web_authentication": AUTHENTICATION_ANALYSIS,
        "web_file_access": FILE_EXPOSURE,
        "sql_injection": INJECTION_ANALYSIS,
        "web_authorization": ACCESS_CONTROL_ANALYSIS,
        "web_configuration": CONFIGURATION_ANALYSIS,
    }
    for pf in getattr(state, "potential_findings", None) or []:
        strat_cat = _CAT_OF_CATEGORY.get(pf.category)
        if strat_cat is None:
            continue
        tgt = (pf.target or "")
        host, path = "", ""
        if "://" in tgt:
            try:
                from urllib.parse import urlsplit
                _s = urlsplit(tgt)
                host, path = _s.netloc or "", (_s.path or "/") + (f"?{_s.query}" if _s.query else "")
            except Exception:
                host, path = "", tgt
        s = reg.get(surface_key(path, host))
        if s is None:
            continue
        _add(strat_cat, [s],
             f"candidate {pf.category} on {s.get('path', '')} — validate or "
             "close the hypothesis")

    # ── signal-driven ────────────────────────────────────────────────────
    if any(_has_object_refs(state, s) for s in surfaces):
        _add(ACCESS_CONTROL_ANALYSIS,
             [s for s in surfaces if _has_object_refs(state, s)],
             "object-reference facts observed — verify access control on "
             "alternate identifiers", prerequisites=("local_http_fetch",))
    inj_surfaces = [s for s in surfaces
                    if "injection_candidate" in _signals_for(state, s)
                    or "traversal_signal" in _signals_for(state, s)]
    if inj_surfaces:
        _add(INJECTION_ANALYSIS, inj_surfaces,
             "injection/traversal signals in evidence — probe parameter "
             "handling for structural injection")
    spa_surfaces = [s for s in surfaces
                    if _hint_in_evidence(state, s, _SPA_HINTS)]
    if spa_surfaces:
        _add(CLIENT_SIDE_ANALYSIS, spa_surfaces,
             "single-page-app signals in evidence — client-side analysis "
             "may expose API contracts")

    # ── domain/goal-driven privilege escalation ──────────────────────────
    goal_low = (getattr(state, "goal", "") or "").lower()
    dom = getattr(state, "active_domain", "")
    if "privilege escalation" in goal_low or "privesc" in goal_low or dom.lower() == "linux" or (state.canonical_asset and getattr(state.canonical_asset, "os", "").lower() == "linux"):
        _add(LINUX_PRIVILEGE_ESCALATION, surfaces[:1] if surfaces else [{"path": "/", "host": ""}],
             "target or goal indicates Linux privilege escalation — perform local privilege checks")

    # ── evidence-driven (only when the evidence itself names the area) ────

    tech_surfaces = [s for s in surfaces
                     if any(_hint_in_evidence(state, s, _TECH_HINTS) for s in [s])]
    if tech_surfaces:
        _add(TECHNOLOGY_ANALYSIS, tech_surfaces,
             "technology fingerprints in evidence — identify framework/version "
             "for targeted checks")
    services = getattr(state, "discovered_services", None) or []
    mctx = getattr(state, "mission_context", None) or {}
    if services and surfaces:
        _add(SERVICE_ANALYSIS, surfaces[:1],
             "services discovered on the target — analyze running services "
             "in scope")
    if services and any(_extra_port_evidence(state, s) for s in surfaces):
        _add(NETWORK_SERVICE_ANALYSIS,
             [s for s in surfaces if _extra_port_evidence(state, s)],
             "evidence references additional network services — scope "
             "extended-surface analysis")

    # ── early-mission recon (only while almost nothing is known) ─────────
    known = len(surfaces)
    tested = sum(1 for s in surfaces if s.get("probed"))
    if known <= 2 and tested <= 1 and len(getattr(state, "evidence_items", None) or []) <= 3 \
            and _time_ratio(state) > 0.66:
        root = next((s for s in surfaces if (s.get("path") or "/") == "/"), None)
        target = [root] if root else [{"path": "/", "host": "", "value_class": "regular",
                                       "value_score": 0.35, "probed": False,
                                       "evidence_refs": [], "evidence_item_refs": [],
                                       "failed_tests": 0, "negative_verdicts": 0,
                                       "informative_tests": 0, "status": "DISCOVERED"}]
        _add(WEB_RECON, target,
             "early mission: broad surface discovery before any targeted "
             "strategy is justified")

    # ── application discovery (structure unknown) ───────────────────────
    # Fire when we have a web target but lack API/SPA/auth surfaces.
    # This drives the planner to fetch metadata endpoints (sitemap, security.txt,
    # well-known, API docs) before expensive scanners run.
    def _has_api_surface() -> bool:
        return any(s.get("value_class") == "api" for s in surfaces)

    def _has_spa_surface() -> bool:
        return any(s.get("value_class") == "auth" and s.get("asset_type") == "FRONTEND_ROUTE" for s in surfaces)

    def _has_auth_surface() -> bool:
        return any(s.get("value_class") == "auth" for s in surfaces)

    def _has_config_surface() -> bool:
        return any(s.get("value_class") == "config" for s in surfaces)

    is_web_target = False
    try:
        from app.nexus.target_classifier import classify_target
        classification = classify_target(
            goal=getattr(state, "goal", "") or "",
            target=getattr(state, "target", "") or "",
            state=state,
        )
        if not classification.is_web_application:
            is_web_target = False
        else:
            from app.nexus.web_capabilities import detect_target_class
            tgt_class = detect_target_class(state)
            is_web_target = tgt_class in ("spa", "api", "legacy", "unknown")
    except Exception:
        is_web_target = any("http" in (s.get("host") or "") for s in surfaces) or (state.target or "").startswith("http")

    structure_unknown = (
        is_web_target
        and not _has_api_surface()
        and not _has_spa_surface()
        and not _has_auth_surface()
        and not _has_config_surface()
        and known <= 5
        and tested <= 2
    )

    if structure_unknown and _time_ratio(state) > 0.5:
        # Use root surface as anchor for discovery strategy
        root = next((s for s in surfaces if (s.get("path") or "/") == "/"), None)
        target_surf = [root] if root else [{"path": "/", "host": "", "value_class": "regular",
                                            "value_score": 0.35, "probed": False,
                                            "evidence_refs": [], "evidence_item_refs": [],
                                            "failed_tests": 0, "negative_verdicts": 0,
                                            "informative_tests": 0, "status": "DISCOVERED"}]
        _add(APPLICATION_DISCOVERY, target_surf,
             "application structure unknown — fetch generic metadata endpoints "
             "(sitemap, security.txt, well-known, API docs) to discover catalog "
             "endpoints, API contracts, and additional attack surfaces")

    return out


def _hint_in_evidence(state: MissionState, surface: Dict[str, Any],
                      hints: Iterable[str]) -> bool:
    """Evidence hint test: does any attached evidence text mention a hint?"""
    texts: List[str] = []
    for item in getattr(state, "evidence_items", None) or []:
        if item.id in (surface.get("evidence_item_refs") or []):
            texts.append(item.normalized_fact or "")
            texts.append(item.observation or "")
    blob = " ".join(texts).lower()
    if not blob:
        return False
    return any(k in blob for k in hints)


def _extra_port_evidence(state: MissionState, surface: Dict[str, Any]) -> bool:
    """Deterministic port-scope hint: evidence mentions a port beyond the
    mission target's own (e.g. ':8080'), suggesting additional services."""
    import re as _re
    texts: List[str] = []
    for item in getattr(state, "evidence_items", None) or []:
        if item.id in (surface.get("evidence_item_refs") or []):
            texts.append(item.normalized_fact or "")
    blob = " ".join(texts)
    ports = set(_re.findall(r":(\d{2,5})\b", blob))
    known = set()
    for s in _registry(state).values():
        h = (s.get("host") or "")
        m = _re.search(r":(\d{2,5})$", h)
        if m:
            known.add(m.group(1))
    return bool(ports - known)


# ── ranking / selection ─────────────────────────────────────────────────────

def _suppress(state: MissionState, st: Strategy) -> bool:
    """Deterministic suppression: a strategy is dropped only when every one
    of its surfaces is CLOSED — terminal lifecycle status (CONFIRMED/REFUTED/
    ABANDONED) or its candidates validation-abandoned — without materially
    new evidence. Exhausted-but-open surfaces stay ranked (they simply lose
    on novelty/failure/cost terms); the engine never resurrects abandoned
    candidates, respecting the P8 ValidationController."""
    from app.nexus.surface_tracker import get_surface, surface_is_exhausted
    from app.nexus.validation_control import candidate_abandoned
    reg = _registry(state)
    alive = 0
    found_any = False
    for key in st.target_surface_ids:
        s = reg.get(key)
        if s is None:
            continue
        found_any = True
        if s.get("status") in ("CONFIRMED", "REFUTED", "ABANDONED"):
            if _surface_new_evidence(state, s):
                alive += 1
            continue
        abandoned = False
        for pf in getattr(state, "potential_findings", None) or []:
            tgt = (pf.target or "")
            path = s.get("path", "") or ""
            if path and path.lstrip("/") in tgt and candidate_abandoned(state, pf):
                abandoned = True
                break
        if abandoned:
            if _surface_new_evidence(state, s):
                alive += 1
            continue
        alive += 1
    # Nothing is known yet (e.g. early WEB_RECON with an empty registry):
    # there is nothing to suppress against.
    if not found_any:
        return False
    return alive == 0


def rank_strategies(state: MissionState) -> List[Strategy]:
    """Deterministic ranking (highest final_priority first). Abandoned /
    exhausted strategies are suppressed unless new evidence arrived.

    Phase 4: when a CTFObjective exists, a BOUNDED objective-relevance
    bonus and objective-gain term raise strategies that advance the
    objective, and blocked/dead-end paths are penalized — the objective
    context can never override security, cost, time, repetition or
    evidence quality (the weights above dominate)."""
    ranked = []
    for st in generate_strategies(state):
        if _suppress(state, st):
            continue
        ranked.append(st)
    ranked.sort(key=lambda s: (-s.final_priority, s.category, s.strategy_id))
    if getattr(state, "ctf_objective", None) is not None:
        import dataclasses as _dc
        from app.nexus.ctf_objective import (
            blocked_path_penalty,
            objective_bonus_active,
            objective_gain_for_surface,
            objective_relevance_for_strategy,
        )
        if objective_bonus_active(state):
            reg = _registry(state)
            adjusted = []
            for st in ranked:
                bonus = objective_relevance_for_strategy(state, st)
                bp = blocked_path_penalty(state, st)
                gains = [objective_gain_for_surface(state, reg.get(k))
                         for k in st.target_surface_ids if k in reg]
                og = max(gains) if gains else 0.0
                adj = max(0.0, st.final_priority + bonus - bp + 0.4 * og)
                st = _dc.replace(st, final_priority=round(adj, 3))
                adjusted.append(st)
            adjusted.sort(key=lambda s: (-s.final_priority, s.category, s.strategy_id))
            ranked = adjusted

    # ── Phase 6: attack-chain bonus (bounded, never overriding) ──
    # A strategy whose surfaces advance a live (evidence-backed) chain gains
    # a bounded bonus — the chain answers WHY the investigation matters to
    # the broader path. Refuted chains contribute nothing (their surfaces
    # are already suppressed/penalized by the P8/objective rules).
    try:
        from app.nexus.attack_chain import chain_bonus_for_strategy
    except Exception:
        chain_bonus_for_strategy = lambda s, st: 0.0  # type: ignore
    if any(getattr(state, "attack_chains", None) or []):
        import dataclasses as _dc
        adjusted = []
        for st in ranked:
            cb = chain_bonus_for_strategy(state, st)
            if cb > 0:
                st = _dc.replace(st, final_priority=round(st.final_priority + cb, 3))
            adjusted.append(st)
        adjusted.sort(key=lambda s: (-s.final_priority, s.category, s.strategy_id))
        ranked = adjusted
    return ranked


def select_strategy(state: MissionState) -> Optional[Strategy]:
    """The single best strategy with an explainable selection_reason."""
    ranked = rank_strategies(state)
    if not ranked:
        return None
    top = ranked[0]
    top = _with_reason(state, top, ranked)
    return top


def _with_reason(state: MissionState, top: Strategy,
                 ranked: List[Strategy]) -> Strategy:
    reason = (f"highest deterministic score {top.final_priority:.2f} "
              f"({top.category.lower().replace('_', ' ')});")
    if top.surface_relevance >= 0.7:
        reason += " targets an untested/high-value surface;"
    if top.novelty >= 0.6:
        reason += " surface is unexplored;"
    if top.exploitability_signal >= 0.5:
        reason += " exploitability signal present;"
    if len(ranked) > 1 and top.final_priority >= ranked[1].final_priority + 0.5:
        reason += " clearly ahead of alternatives;"
    reason += " budget-safe" if top.estimated_cost <= 0.4 else " cost-aware"
    import dataclasses
    return dataclasses.replace(top, selection_reason=reason)


def top_strategies(state: MissionState, n: int = 3) -> List[Strategy]:
    ranked = rank_strategies(state)
    return [_with_reason(state, s, ranked) for s in ranked[:n]]


def supported_categories(state: MissionState) -> Set[str]:
    """Categories the engine can ground in the current state (the LLM may
    never bypass this set: anything else is treated as unsupported)."""
    return {s.category for s in generate_strategies(state)}


# ── planner integration surface ──────────────────────────────────────────────

def strategy_directive_render(state: MissionState, n: int = 3) -> str:
    """Prompt block: the deterministic ranking, authoritative over the LLM."""
    ranked = rank_strategies(state)
    if not ranked:
        return ""
    lines = ["STRATEGY DIRECTIVE (deterministic ranking — follow this "
             "priority order; strategies outside this list are unsupported "
             "and will not execute):"]
    for i, s in enumerate(ranked[:n], start=1):
        tgt = ", ".join(k.split("|")[-1] or k for k in s.target_surface_ids[:3])
        lines.append(
            f"{i}. {s.category} on [{tgt}] "
            f"(score {s.final_priority:.2f}, cost {s.estimated_cost:.2f}, "
            f"gain {s.expected_information_gain:.2f}) — {s.rationale}")
    lines.append(
        "RULE: the top strategy's surface is probed deterministically before "
        "any other validation step; do not repeat an exhausted surface.")
    return "\n".join(lines)


def record_strategy_events(state: MissionState, n: int = 5) -> List[Dict[str, Any]]:
    """Bounded telemetry: append the top-n ranked strategies to
    ``state.strategy_events`` (redacted records, capped)."""
    ranked = rank_strategies(state)
    if not ranked:
        return []
    events = getattr(state, "strategy_events", None)
    if events is None:
        events = []
        state.strategy_events = events
    recs = [_with_reason(state, s, ranked).as_telemetry() for s in ranked[:n]]
    for r in recs:
        r["ts"] = getattr(state, "start_time", 0.0)
    events.extend(recs)
    if len(events) > STRATEGY_EVENTS_CAP:
        del events[:len(events) - STRATEGY_EVENTS_CAP]
    return recs