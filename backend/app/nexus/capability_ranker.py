"""Sections 5-6 — Capability ranking with diminishing returns.

Every task gets a numeric utility / value score derived from:

    expected_information_gain      (a-priori expected value of the result)
    novelty                         (no prior attempt this mission)
    attack_surface_relevance       (does it target a discovered surface?)
    hypothesis_relevance           (does it advance an OPEN hypothesis?)
    validation_value               (does it advance a CONFIRMABLE candidate?)
    coverage_value                  (does it cover a NEW asset graph kind?)
    cost / time                     (estimated time in seconds)
    duplicate_penalty               (high if semantically a duplicate)
    recent_failure_penalty          (high if the same family recently failed)
    scanner_overlap_penalty         (high if a scanner family already exhausted)

Generic scanners lose priority when the same surface has already been
enumerated by another scanner, the same wordlist failed, the tool
family already produced no useful information, a more direct capability
now exists, or a concrete application surface has already been
discovered. They are NOT banned — the planner can still select them
when they provide unique information or are justified by current
hypotheses.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


# ─── Capability family taxonomy ───────────────────────────────────────────────

class CapabilityFamily(str, Enum):
    HTTP_REACHABILITY = "http_reachability"
    APPLICATION_IDENTIFICATION = "application_identification"
    APPLICATION_DISCOVERY = "application_discovery"
    SPA_DISCOVERY = "spa_discovery"
    API_DISCOVERY = "api_discovery"
    AUTHENTICATION_DISCOVERY = "authentication_discovery"
    ROUTE_ENUMERATION = "route_enumeration"
    CONTENT_ENUMERATION = "content_enumeration"
    VULNERABILITY_SCANNING = "vulnerability_scanning"
    INJECTION_TESTING = "injection_testing"
    AUTHORIZATION_TESTING = "authorization_testing"
    CLIENT_SIDE_ANALYSIS = "client_side_analysis"
    DOCUMENTATION_ANALYSIS = "documentation_analysis"


# Capability -> family mapping. Generic; no tool names hardcoded.
_CAPABILITY_FAMILY: Dict[str, CapabilityFamily] = {
    "WEB_RECON": CapabilityFamily.HTTP_REACHABILITY,
    "APPLICATION_IDENTIFICATION": CapabilityFamily.APPLICATION_IDENTIFICATION,
    "APPLICATION_DISCOVERY": CapabilityFamily.APPLICATION_DISCOVERY,
    "SPA_DISCOVERY": CapabilityFamily.SPA_DISCOVERY,
    "API_DISCOVERY": CapabilityFamily.API_DISCOVERY,
    "AUTHENTICATION_DISCOVERY": CapabilityFamily.AUTHENTICATION_DISCOVERY,
    "SESSION_ANALYSIS": CapabilityFamily.AUTHENTICATION_DISCOVERY,
    "AUTHORIZATION_TESTING": CapabilityFamily.AUTHORIZATION_TESTING,
    "BUSINESS_LOGIC_TESTING": CapabilityFamily.AUTHORIZATION_TESTING,
    "INPUT_INJECTION": CapabilityFamily.INJECTION_TESTING,
    "FILE_ACCESS_TESTING": CapabilityFamily.INJECTION_TESTING,
    "ERROR_DISCLOSURE_ANALYSIS": CapabilityFamily.VULNERABILITY_SCANNING,
    "WEBSOCKET_DISCOVERY": CapabilityFamily.SPA_DISCOVERY,
    "ROUTE_ENUMERATION": CapabilityFamily.ROUTE_ENUMERATION,
    "CONTENT_ENUMERATION": CapabilityFamily.CONTENT_ENUMERATION,
    "VULNERABILITY_SCANNING": CapabilityFamily.VULNERABILITY_SCANNING,
    "CUSTOM_SECURITY_TEST": CapabilityFamily.INJECTION_TESTING,
}


# Tools that belong to a scanner family. The exact tool name is just a
# hint for diagnostics; the FAMILY is what matters for diminishing
# returns.
_SCANNER_TOOLS = {
    "ffuf", "dirsearch", "gobuster", "dirb", "feroxbuster", "wfuzz",
    "katana", "dirbuster", "nikto", "nuclei", "wpscan",
}

_VULN_TEST_TOOLS = {"sqlmap", "dalfox", "commix", "ssrfprobe", "sandbox_python"}


def family_of_capability(capability_id: str) -> CapabilityFamily:
    return _CAPABILITY_FAMILY.get(capability_id or "",
                                   CapabilityFamily.ROUTE_ENUMERATION)


def family_of_tool(tool: str) -> CapabilityFamily:
    t = (tool or "").lower()
    if t in {"local_http_fetch", "curl", "wget"}:
        return CapabilityFamily.HTTP_REACHABILITY
    if t in _VULN_TEST_TOOLS:
        return CapabilityFamily.INJECTION_TESTING
    if t in _SCANNER_TOOLS:
        return CapabilityFamily.ROUTE_ENUMERATION
    if t in {"hydra", "medusa", "ncrack", "john", "hashcat"}:
        return CapabilityFamily.AUTHENTICATION_DISCOVERY
    if t in {"whatweb", "nmap"}:
        return CapabilityFamily.APPLICATION_IDENTIFICATION
    if t in {"browser_observe"}:
        return CapabilityFamily.CLIENT_SIDE_ANALYSIS
    return CapabilityFamily.ROUTE_ENUMERATION


_COMPLEMENTARY_PAIRS = {
    frozenset({"ffuf", "browser_observe"}),
    frozenset({"browser_observe", "local_http_fetch"}),
    frozenset({"nuclei", "local_http_fetch"}),
    frozenset({"ffuf", "local_http_fetch"}),
    frozenset({"browser_observe", "curl"}),
    frozenset({"dalfox", "local_http_fetch"}),
    frozenset({"sqlmap", "local_http_fetch"}),
    frozenset({"whatweb", "local_http_fetch"}),
}


def are_tools_complementary(tool_a: str, tool_b: str) -> bool:
    """True when two tools test different security properties of the same surface."""
    ta, tb = (tool_a or "").lower(), (tool_b or "").lower()
    if ta == tb:
        return False
    if frozenset({ta, tb}) in _COMPLEMENTARY_PAIRS:
        return True
    fam_a = family_of_tool(ta)
    fam_b = family_of_tool(tb)
    return fam_a != fam_b


def are_tools_redundant(tool_a: str, tool_b: str, path_a: str = "", path_b: str = "") -> bool:
    """True when two tools perform essentially the same operation on the same surface."""
    ta, tb = (tool_a or "").lower(), (tool_b or "").lower()
    from app.nexus.surface_tracker import normalize_path
    same_path = normalize_path(path_a) == normalize_path(path_b)
    if ta in _SCANNER_TOOLS and tb in _SCANNER_TOOLS and same_path:
        return True
    return False


# ─── Scoring ──────────────────────────────────────────────────────────────────

@dataclass
class RankedTask:
    capability_id: str
    family: CapabilityFamily
    score: float
    components: Dict[str, float]
    rationale: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "capability_id": self.capability_id,
            "family": self.family.value,
            "score": round(self.score, 4),
            "components": {k: round(v, 4) for k, v in self.components.items()},
            "rationale": self.rationale,
        }


@dataclass
class CapabilityContext:
    """Inputs to the ranking function.

    All counters are kept generic — no per-tool absolute numbers, only
    *relative* indicators. Callers (planner) populate the counters from
    the existing telemetry.
    """

    attempted_capabilities: set = field(default_factory=set)
    attempted_targets: set = field(default_factory=set)
    open_hypotheses: int = 0
    confirmable_candidates: int = 0
    application_surfaces_known: int = 0
    asset_kinds_known: set = field(default_factory=set)
    family_history: Dict[str, Dict[str, int]] = field(default_factory=dict)  # family -> counters
    recent_failure_streak: Dict[str, int] = field(default_factory=dict)       # capability -> streak
    remaining_budget: float = 600.0
    estimated_cost: float = 25.0
    is_duplicate: bool = False
    capability_id: str = ""
    target: str = ""
    # P42 F-07: optional reference to the live MissionState so the
    # ranker can derive family counters from ``execution_outcomes``
    # when ``family_history`` is empty. Pure functions still work
    # when this is ``None``.
    state_ref: Any = None
    # P42 F-06: solver-aware admission context. The admission layer
    # uses these counters to prefer capabilities whose family still has
    # unsolved challenges — these are real coverage gaps; capabilities
    # whose families are exhausted should lose priority (but remain
    # admissible). ``unsolved_families`` is the set of category strings
    # from the challenge catalog that have unsolved challenges.
    unsolved_challenges: int = 0
    solved_challenges: int = 0
    unsolved_families: set = field(default_factory=set)
    high_value_unsolved_endpoints: list = field(default_factory=list)
    # P42 F-21: deferred candidates from the previous round may also
    # compete in dominance. The admission pipeline reads this list to
    # include deferred candidates in the dominance comparison set
    # instead of letting them vanish silently.
    deferred_competitors: list = field(default_factory=list)

    def family_counts(self, family: str) -> Dict[str, int]:
        return dict(self.family_history.get(family, {}))


def rank_capability(capability_id: str, ctx: CapabilityContext, *,
                    base_gain: float = 0.6,
                    base_priority_hint: int = 3) -> RankedTask:
    """Score a single capability against the current mission context.

    The components returned are:
        expected_information_gain
        novelty
        attack_surface_relevance
        hypothesis_relevance
        validation_value
        coverage_value
        cost_penalty
        duplicate_penalty
        recent_failure_penalty
        scanner_overlap_penalty

    The final score is a weighted sum clamped to [0.0, 1.0]; ``1.0`` is
    the most promising next move. ``0.0`` means "do not pick this".
    """
    family = family_of_capability(capability_id)
    components: Dict[str, float] = {
        "expected_information_gain": float(base_gain),
        "novelty": 0.0,
        "attack_surface_relevance": 0.0,
        "hypothesis_relevance": 0.0,
        "validation_value": 0.0,
        "coverage_value": 0.0,
        "cost_penalty": 0.0,
        "duplicate_penalty": 0.0,
        "recent_failure_penalty": 0.0,
        "scanner_overlap_penalty": 0.0,
    }

    # Novelty: lower if already attempted.
    if capability_id in ctx.attempted_capabilities:
        components["novelty"] = 0.05
    else:
        components["novelty"] = 0.85

    # Attack-surface relevance — high when application surfaces already
    # known and this capability targets one of them.
    # APPLICATION_DISCOVERY is the inverse: highest when structure is UNKNOWN.
    fam = family.value
    if fam == CapabilityFamily.APPLICATION_DISCOVERY.value:
        # Maximum priority when we know little about the application structure.
        # This is the "discovery guard" — ensures discovery runs before scanners.
        if ctx.application_surfaces_known == 0:
            components["attack_surface_relevance"] = 0.95
        elif ctx.application_surfaces_known <= 2:
            components["attack_surface_relevance"] = 0.8
        elif ctx.application_surfaces_known <= 5:
            components["attack_surface_relevance"] = 0.5
        else:
            components["attack_surface_relevance"] = 0.2
    elif fam in {CapabilityFamily.SPA_DISCOVERY.value,
                 CapabilityFamily.API_DISCOVERY.value,
                 CapabilityFamily.AUTHENTICATION_DISCOVERY.value,
                 CapabilityFamily.APPLICATION_IDENTIFICATION.value}:
        components["attack_surface_relevance"] = (
            0.85 if ctx.application_surfaces_known > 0 else 0.45
        )
    elif fam == CapabilityFamily.ROUTE_ENUMERATION.value:
        components["attack_surface_relevance"] = (
            0.6 if ctx.application_surfaces_known > 0 else 0.85
        )
    elif fam in {CapabilityFamily.VULNERABILITY_SCANNING.value,
                 CapabilityFamily.INJECTION_TESTING.value,
                 CapabilityFamily.AUTHORIZATION_TESTING.value}:
        components["attack_surface_relevance"] = (
            0.85 if ctx.application_surfaces_known > 0 else 0.3
        )
    else:
        components["attack_surface_relevance"] = 0.5

    # Hypothesis relevance: bumps if open hypotheses exist.
    if ctx.open_hypotheses > 0:
        components["hypothesis_relevance"] = min(0.9, 0.4 + ctx.open_hypotheses * 0.1)
    else:
        components["hypothesis_relevance"] = 0.15

    # Validation value: bumps if there are confirmable candidates.
    if ctx.confirmable_candidates > 0:
        components["validation_value"] = min(0.9, 0.3 + ctx.confirmable_candidates * 0.15)
        # Validation-class capabilities benefit twice.
        if fam in {CapabilityFamily.INJECTION_TESTING.value,
                   CapabilityFamily.AUTHORIZATION_TESTING.value}:
            components["validation_value"] += 0.1
    else:
        components["validation_value"] = 0.1

    # Coverage value: prefers capabilities that cover a NEW asset kind.
    target_kinds = {
        "spa": {"SPA_DISCOVERY", "CLIENT_SIDE_ANALYSIS",
                "AUTHENTICATION_DISCOVERY", "API_DISCOVERY", "APPLICATION_DISCOVERY"},
        "api": {"API_DISCOVERY", "API_ENDPOINT", "AUTHENTICATION_DISCOVERY", "APPLICATION_DISCOVERY"},
        "unknown": {"APPLICATION_DISCOVERY", "APPLICATION_IDENTIFICATION"},
    }
    coverage_targets = target_kinds.get(_detected_class(ctx), set())
    if capability_id in coverage_targets:
        if ctx.asset_kinds_known & coverage_targets:
            components["coverage_value"] = 0.25
        else:
            components["coverage_value"] = 0.7
    else:
        components["coverage_value"] = 0.4

    # P42 F-06: solver-aware boost. Applied AFTER the coverage-value
    # default so the boost is not silently overwritten by the
    # coverage_targets branch above. When the catalog has been
    # ingested and there are still unsolved challenges, prefer
    # capabilities whose family matches an unsolved family. The
    # boost is capped at 0.15 so it never overrides security / cost.
    if ctx.unsolved_challenges > 0 and ctx.unsolved_families:
        _family_aliases = {
            CapabilityFamily.AUTHENTICATION_DISCOVERY.value: {
                "Broken Authentication", "Authentication",
            },
            CapabilityFamily.INJECTION_TESTING.value: {
                "Injection", "SQL Injection", "XSS",
                "Cross-Site Scripting (XSS)",
                "Sensitive Data Exposure",
            },
            CapabilityFamily.AUTHORIZATION_TESTING.value: {
                "Broken Access Control", "Authorization",
                "Broken Authentication",
            },
            CapabilityFamily.VULNERABILITY_SCANNING.value: {
                "Vulnerabilities", "Vulnerability",
            },
            CapabilityFamily.SPA_DISCOVERY.value: {
                "Client-Side", "SPA",
            },
            CapabilityFamily.API_DISCOVERY.value: {
                "API", "REST API",
            },
            CapabilityFamily.APPLICATION_DISCOVERY.value: {
                "Discovery", "Reconnaissance", "API", "Catalog",
            },
        }
        aliases = _family_aliases.get(fam, set())
        if aliases & ctx.unsolved_families:
            boost = min(0.15, 0.05 + 0.03 * min(ctx.unsolved_challenges, 4))
            components["coverage_value"] = min(
                0.95, components["coverage_value"] + boost
            )

    # Cost penalty — heavy work costs more.
    cost = max(1.0, float(ctx.estimated_cost))
    if cost <= 10:
        components["cost_penalty"] = 0.0
    elif cost <= 30:
        components["cost_penalty"] = 0.15
    elif cost <= 90:
        components["cost_penalty"] = 0.35
    else:
        components["cost_penalty"] = 0.55

    # Budget awareness — when little time remains, prefer cheap tasks
    # and validation.
    if ctx.remaining_budget > 0:
        if ctx.remaining_budget < 60:
            # Last minute — prefer targeted validation, kill scanners.
            if fam == CapabilityFamily.ROUTE_ENUMERATION.value:
                components["scanner_overlap_penalty"] = 0.6
            else:
                components["cost_penalty"] += 0.2
        elif ctx.remaining_budget < 180:
            if fam == CapabilityFamily.ROUTE_ENUMERATION.value:
                components["scanner_overlap_penalty"] = 0.25

    # Duplicate penalty — guaranteed high when caller flagged.
    if ctx.is_duplicate:
        components["duplicate_penalty"] = 0.95

    # Recent failure penalty — capability-level streak.
    streak = int(ctx.recent_failure_streak.get(capability_id, 0))
    if streak > 0:
        components["recent_failure_penalty"] = min(0.9, 0.25 * streak)

    # Scanner overlap penalty — the family already produced no useful info.
    fam_hist = ctx.family_counts(fam)
    if not fam_hist and getattr(ctx, "state_ref", None) is not None:
        # P42 F-07: derive family counters from execution_outcomes when
        # the explicit ledger is empty. Each outcome's tool is mapped
        # via family_of_tool; outcomes marked success/confirmed become
        # ``useful``, low-value outcomes (no_match / denied) bump the
        # respective counter.
        try:
            from app.nexus.capability_ranker import family_of_tool
            outcomes = getattr(ctx.state_ref, "execution_outcomes", None) or []
            derived: Dict[str, int] = {"useful": 0, "no_match": 0, "denied": 0}
            for o in outcomes:
                if isinstance(o, dict):
                    tool = (o.get("tool") or "")
                    decision = (o.get("decision") or "")
                    success = bool(o.get("success"))
                else:
                    tool = getattr(o, "tool", "") or ""
                    decision = getattr(o, "decision", "") or ""
                    success = bool(getattr(o, "success", False))
                if family_of_tool(tool or "").value != fam:
                    continue
                if success or decision == "allow":
                    derived["useful"] += 1
                elif decision in ("denied", "blocked"):
                    derived["denied"] += 1
                else:
                    derived["no_match"] += 1
            fam_hist = derived
        except Exception:
            pass
    if fam_hist:
        useful = int(fam_hist.get("useful", 0))
        no_match = int(fam_hist.get("no_match", 0))
        denied = int(fam_hist.get("denied", 0))
        if no_match + denied > useful + 1:
            components["scanner_overlap_penalty"] = min(
                0.85, 0.2 + 0.15 * (no_match + denied - useful)
            )

    # Surface-specific scoping for scanner overlap: if ctx.target is a new,
    # previously unscanned path, do not apply a blanket scanner overlap penalty.
    if ctx.target and fam == CapabilityFamily.ROUTE_ENUMERATION.value:
        from urllib.parse import urlsplit
        from app.nexus.surface_tracker import normalize_path
        target_path = normalize_path(urlsplit(ctx.target).path if "://" in ctx.target else ctx.target)
        outcomes = getattr(ctx.state_ref, "execution_outcomes", None) or []
        scanned_target = False
        for o in outcomes:
            otool = (o.get("tool", "") if isinstance(o, dict) else getattr(o, "tool", "")).lower()
            if otool in _SCANNER_TOOLS:
                otarget = o.get("target", "") if isinstance(o, dict) else getattr(o, "target", "")
                oargv = o.get("argv", []) if isinstance(o, dict) else getattr(o, "argv", [])
                ourl = otarget
                for oa in oargv:
                    if oa.startswith("http://") or oa.startswith("https://"):
                        ourl = oa
                        break
                opath = normalize_path(urlsplit(ourl).path if "://" in ourl else ourl)
                if opath == target_path:
                    scanned_target = True
                    break
        if not scanned_target:
            components["scanner_overlap_penalty"] = 0.0

    # P42 F-07: family-diversity penalty. When a family has been
    # attempted >3 times in this mission, the ranker penalises
    # additional attempts in the same family — the planner should
    # prefer an unexplored family. The penalty is Bounded (0.4 max)
    # so it never hard-bans the family. A repeated family remains
    # admissible when new evidence (different target, different
    # surface, different hypothesis) justifies another attempt.
    _fam_total_attempts = (
        int(fam_hist.get("useful", 0))
        + int(fam_hist.get("no_match", 0))
        + int(fam_hist.get("denied", 0))
    )
    if _fam_total_attempts > 3:
        # Linear penalty per attempt beyond 3, capped at 0.4.
        _fam_penalty = min(0.4, 0.1 * (_fam_total_attempts - 3))
        components["scanner_overlap_penalty"] = min(
            0.85, max(
                components.get("scanner_overlap_penalty", 0.0),
                _fam_penalty,
            )
        )

    # Final weighted sum.
    weights = {
        "expected_information_gain": 0.20,
        "novelty": 0.15,
        "attack_surface_relevance": 0.15,
        "hypothesis_relevance": 0.12,
        "validation_value": 0.10,
        "coverage_value": 0.08,
        "cost_penalty": 0.05,
        "duplicate_penalty": 0.07,
        "recent_failure_penalty": 0.04,
        "scanner_overlap_penalty": 0.04,
    }
    raw = sum(weights[k] * components[k] for k in weights)
    # Penalties subtract directly (already encoded as 0..1 penalties).
    penalty_total = (
        components["cost_penalty"]
        + components["duplicate_penalty"]
        + components["recent_failure_penalty"]
        + components["scanner_overlap_penalty"]
    )
    score = max(0.0, min(1.0, raw - 0.25 * penalty_total))
    if score < 0.05 and components["duplicate_penalty"] > 0.5:
        score = 0.0

    rationale_bits = []
    if components["duplicate_penalty"] > 0.5:
        rationale_bits.append("semantic duplicate")
    if components["recent_failure_penalty"] > 0.3:
        rationale_bits.append("recent failures")
    if components["scanner_overlap_penalty"] > 0.3:
        rationale_bits.append("scanner family overlap")
    if components["cost_penalty"] > 0.3:
        rationale_bits.append("expensive")
    if components["hypothesis_relevance"] > 0.5:
        rationale_bits.append("advances open hypothesis")
    if components["validation_value"] > 0.5:
        rationale_bits.append("advances confirmable candidate")
    if components["novelty"] > 0.5:
        rationale_bits.append("novel")
    if not rationale_bits:
        rationale_bits.append("neutral")

    return RankedTask(
        capability_id=capability_id,
        family=family,
        score=score,
        components=components,
        rationale="; ".join(rationale_bits),
    )


def rank_capabilities(capability_ids: List[str], ctx: CapabilityContext, *,
                      top_k: Optional[int] = None) -> List[RankedTask]:
    """Rank a list of capabilities and return them highest-score first.

    When ``top_k`` is provided, the result is truncated to that length.
    """
    ranked = [rank_capability(c, ctx) for c in capability_ids]
    ranked.sort(key=lambda r: r.score, reverse=True)
    if top_k is not None:
        ranked = ranked[:top_k]
    return ranked


# ─── Helpers ──────────────────────────────────────────────────────────────────

def _detected_class(ctx: CapabilityContext) -> str:
    """Best-effort target class hint from the capability context."""
    if not ctx.asset_kinds_known:
        return "unknown"
    if "API_SPEC" in ctx.asset_kinds_known or "API_ENDPOINT" in ctx.asset_kinds_known:
        return "api"
    if "FRONTEND_ROUTE" in ctx.asset_kinds_known:
        return "spa"
    return "unknown"


def update_family_history(history: Dict[str, Dict[str, int]],
                          family: str,
                          *, useful: int = 0, no_match: int = 0,
                          denied: int = 0) -> Dict[str, Dict[str, int]]:
    """Convenience: bump family-level counters and return the history."""
    entry = dict(history.get(family, {}))
    entry["useful"] = int(entry.get("useful", 0)) + int(useful)
    entry["no_match"] = int(entry.get("no_match", 0)) + int(no_match)
    entry["denied"] = int(entry.get("denied", 0)) + int(denied)
    history[family] = entry
    return history