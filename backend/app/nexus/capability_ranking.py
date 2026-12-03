"""P6-F: deterministic, fact-aware capability ranking.

The planner currently orders candidate capabilities from the mission GOAL
string alone (``capabilities.get_capabilities``). This module adds a second,
state-aware ranking pass so that when the mission already holds structured
facts (application facts, potential findings, phase, tool history, policy
outcomes, remaining budget), the cheapest discriminating test outranks an
expensive broad scan.

Design rules (P6-F):

- Deterministic and pure: no LLM calls, no I/O, no execution, no network.
- Structure-driven: the ranker consumes GENERIC signals and capability
  categories — never endpoint names, never challenge identifiers, never payloads.
- The LLM remains the decision maker: ranking only reorders the capability
  menu the model sees and adds a compact <ranking-guidance> note.
- Security-neutral: every ranked capability is still a registry capability
  that must pass CommandProposal -> exec_gate -> RiskClass -> HITL. This
  module can never bypass or weaken the gate (it never executes anything).
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from app.nexus.capabilities import (
    Capability,
    build_capabilities,
    get_capabilities,
    matching_categories,
)
from app.nexus.validation import VALIDATION_CLASS_LABELS, VALIDATION_TOOL_CATEGORIES

# ── Phase -> preferred capability categories ──────────────────────────────────

_PHASE_CATEGORIES: Dict[str, Set[str]] = {
    "RECON": {"service_discovery", "port_scanning", "http_fingerprinting"},
    "ENUMERATION": {"http_enumeration", "http_fingerprinting", "http_request",
                    "service_discovery"},
    "HYPOTHESIS": {"http_request", "web_vuln", "http_enumeration"},
    "VALIDATION": {"http_request", "web_vuln"},
    "CONFIRMATION": {"http_request"},
    "REPORT": set(),
}

_PHASE_AVOID: Dict[str, Set[str]] = {
    "VALIDATION": {"credential_cracking", "http_enumeration"},
    "CONFIRMATION": {"credential_cracking", "http_enumeration", "web_vuln",
                     "port_scanning", "service_discovery", "dns", "smb",
                     "tcp_interaction", "network_general", "binary_analysis",
                     "file_search"},
    "REPORT": {"service_discovery", "port_scanning", "http_fingerprinting",
               "http_enumeration", "http_request", "web_vuln", "dns", "smb",
               "tcp_interaction", "network_general", "credential_cracking",
               "file_read", "file_search", "binary_analysis"},
}

# Generic application-fact signal -> capability-category score deltas.
# Only GENERIC signals; never endpoint names or vulnerability payloads.
_SIGNAL_CATEGORY_BOOST: Dict[str, Dict[str, float]] = {
    "object_reference": {"http_request": 2.5, "web_vuln": 0.5},
    "authorization_candidate": {"http_request": 2.5, "web_vuln": 0.5},
    "injection_candidate": {"http_request": 1.5, "web_vuln": 1.5},
    "authentication_signal": {"http_request": 2.0,
                              "credential_cracking": -1.5,
                              "http_enumeration": -0.5},
    "session_context": {"http_request": 2.0, "credential_cracking": -1.0},
    "traversal_signal": {"http_request": 1.5, "file_read": 1.0},
    "reflected": {"http_request": 1.5, "web_vuln": 0.5},
}

# Static per-tool cost estimates (seconds) — used when no measured duration
# exists yet. Cheap discriminating tests win over expensive broad scans.
_COST_EST: Dict[str, float] = {
    "local_http_fetch": 2.0, "curl": 2.0, "wget": 2.0,
    "cat": 2.0, "head": 2.0, "tail": 2.0, "ls": 2.0, "grep": 2.0, "find": 2.0,
    "file": 3.0, "strings": 3.0, "xxd": 3.0, "exiftool": 3.0, "nm": 3.0,
    "objdump": 3.0, "readelf": 3.0, "checksec": 3.0, "dig": 3.0, "host": 3.0,
    "nslookup": 3.0, "ping": 3.0, "traceroute": 3.0,
    "httpx": 5.0, "whatweb": 5.0, "whois": 5.0, "searchsploit": 5.0,
    "nc": 5.0, "ncat": 5.0, "socat": 5.0,
    "gdb": 8.0, "radare2": 8.0, "rustscan": 8.0, "ssh": 8.0, "sshpass": 8.0,
    "dnsrecon": 10.0, "dnsenum": 10.0, "fierce": 10.0, "enum4linux": 10.0,
    "smbmap": 10.0, "rpcclient": 10.0, "smbclient": 10.0, "netexec": 10.0,
    "crackmapexec": 10.0, "masscan": 10.0, "tshark": 10.0,
    "nmap": 15.0, "binwalk": 15.0,
    "dalfox": 20.0, "katana": 25.0, "nuclei": 25.0, "ffuf": 25.0,
    "nikto": 30.0, "gobuster": 30.0, "dirb": 30.0, "dirsearch": 30.0,
    "feroxbuster": 30.0, "wfuzz": 30.0, "dirbuster": 30.0, "wpscan": 40.0,
    "sqlmap": 40.0, "hydra": 45.0, "medusa": 45.0, "ncrack": 45.0,
    "john": 60.0, "hashcat": 60.0,
}

# Expensive broad scanners — penalized when strong facts/findings already exist.
_HEAVY_SCANNERS: Set[str] = {
    "nuclei", "nikto", "gobuster", "ffuf", "dirb", "dirsearch", "feroxbuster",
    "wfuzz", "dirbuster", "katana", "hydra", "medusa", "ncrack", "john",
    "hashcat", "sqlmap", "wpscan", "dalfox",
}
_HEAVY_CATEGORIES: Set[str] = {"web_vuln", "http_enumeration",
                               "credential_cracking"}

# weights
_GOAL_BASE = 2.0
_PHASE_MATCH = 2.5
_PHASE_AVOID_PENALTY = -2.0
_FINDING_BOOST = 1.5
_FINDING_BOOST_CAP = 3.0
_VALIDATION_PRIORITY = 3.0
_LOCALFETCH_EXTRA = 1.0
_COST_FACTOR = 0.12
_DUPLICATE_PENALTY = 1.2
_FAILURE_PENALTY = 1.5
_FAILURE_CAP = 4.5
_POLICY_DEADEND = -6.0
_LOCALFETCH_LOOPBACK = 2.0
_SCANNER_BURN = -2.0
_UNAFFORDABLE = -8.0


@dataclass
class RankContext:
    """Deterministic snapshot of mission state used for ranking."""

    goal: str = ""
    objective_phase: str = "RECON"
    facts_signals: Set[str] = field(default_factory=set)
    has_object_ref: bool = False
    has_form: bool = False
    has_principal: bool = False
    finding_categories: List[str] = field(default_factory=list)
    pending_validation: bool = False
    tool_attempts: Dict[str, int] = field(default_factory=dict)
    tool_durations: Dict[str, float] = field(default_factory=dict)
    failed_tools: List[str] = field(default_factory=list)
    remaining_time: float = 180.0
    scope_localhost: bool = True
    has_authenticated_api: bool = False
    has_parameterized_urls: bool = False
    has_reflected_input: bool = False
    technologies: Set[str] = field(default_factory=set)
    information_gain_history: List[Dict[str, Any]] = field(default_factory=list)
    state: Any = None

    @property
    def strong_facts(self) -> bool:
        return bool(self.facts_signals) or bool(self.finding_categories)


@dataclass
class RankedCapability:
    cap: Capability
    score: float
    reasons: List[str] = field(default_factory=list)


def _pf_attr(pf: Any, name: str, default: Any = None) -> Any:
    """Read a potential-finding attribute whether it is a dict or a model."""
    if isinstance(pf, dict):
        return pf.get(name, default)
    return getattr(pf, name, default)


def build_rank_context(state: Any, *, scope_localhost: Optional[bool] = None,
                       now: Optional[float] = None) -> RankContext:
    """Build a RankContext from mission state (deterministic, no I/O)."""
    ctx = RankContext(
        goal=getattr(state, "goal", "") or "",
        objective_phase=getattr(state, "objective_phase", "RECON") or "RECON",
        tool_attempts=dict(getattr(state, "tool_attempts", None) or {}),
        tool_durations=dict(getattr(state, "tool_durations", None) or {}),
    )
    # scope: explicit param > mission_context > default
    if scope_localhost is None:
        mc = getattr(state, "mission_context", None) or {}
        mode = mc.get("network_mode") if isinstance(mc, dict) else \
            getattr(mc, "network_mode", None)
        ctx.scope_localhost = (mode != "network") if mode else True
    else:
        ctx.scope_localhost = scope_localhost

    # application facts -> generic signals/structure
    af = getattr(state, "application_facts", None) or {}
    for _facts in af.values():
        if not isinstance(_facts, dict):
            continue
        for sig in _facts.get("signals") or []:
            ctx.facts_signals.add(sig)
        for p in _facts.get("parameters") or []:
            if p.get("location") == "form":
                ctx.has_form = True
        if _facts.get("object_refs"):
            ctx.has_object_ref = True
        auth = _facts.get("authentication")
        if auth and (auth.get("principal") or auth.get("principal_id")):
            ctx.has_principal = True

    # potential findings -> categories + pending validation
    for pf in getattr(state, "potential_findings", None) or []:
        cat = _pf_attr(pf, "category")
        if cat:
            ctx.finding_categories.append(cat)
        if _pf_attr(pf, "validation_candidates"):
            ctx.pending_validation = True
    if ctx.objective_phase in ("VALIDATION", "CONFIRMATION"):
        ctx.pending_validation = True

    # failed strategies / policy denials
    for fs in getattr(state, "failed_strategies", None) or []:
        tool = fs.get("tool") if isinstance(fs, dict) else getattr(fs, "tool", None)
        if tool:
            ctx.failed_tools.append(tool)
    for oc in getattr(state, "execution_outcomes", None) or []:
        if isinstance(oc, dict) and oc.get("success") is False:
            tool = oc.get("tool")
            if tool and tool not in ctx.failed_tools:
                ctx.failed_tools.append(tool)

    # Token vault or active principal -> authenticated API
    tv = getattr(state, "token_vault", None) or {}
    ctx.has_authenticated_api = bool(tv) or ctx.has_principal

    # Check surfaces for parameters
    reg = getattr(state, "surfaces", None) or {}
    for s in reg.values():
        p = s.get("path", "")
        if "?" in p or s.get("parameters"):
            ctx.has_parameterized_urls = True
            break
    if not ctx.has_parameterized_urls:
        for _facts in af.values():
            if isinstance(_facts, dict):
                if _facts.get("parameters"):
                    ctx.has_parameterized_urls = True
                    break
                for _e in _facts.get("endpoints") or []:
                    if "?" in (_e.get("path") or ""):
                        ctx.has_parameterized_urls = True
                        break

    ctx.has_reflected_input = "reflected" in ctx.facts_signals
    ctx.technologies = set(str(t).lower() for t in (getattr(state, "technologies", None) or []))
    for sig in ctx.facts_signals:
        if sig in ("express", "angular", "node", "wordpress", "php"):
            ctx.technologies.add(sig)

    # remaining budget (report reserve is protected downstream by the loop;
    # here it makes unaffordable actions lose rank)
    start = getattr(state, "start_time", 0) or 0
    max_dur = getattr(state, "max_duration", 180) or 180
    if start and now is None:
        now = time.time()
    elapsed = (now - start) if start and now else 0.0
    ctx.remaining_time = max(0.0, max_dur - elapsed)
    ctx.information_gain_history = list(getattr(state, "information_gain_history", []) or [])
    ctx.state = state
    return ctx


def _measured_cost(ctx: RankContext, tool: str) -> float:
    est = _COST_EST.get(tool, 10.0)
    n = ctx.tool_attempts.get(tool, 0)
    if n and ctx.tool_durations.get(tool):
        measured = ctx.tool_durations[tool] / n
        return max(est, measured)
    return est


def score_capability(cap: Capability, ctx: RankContext) -> Tuple[float, List[str]]:
    """Deterministic multi-dimension score for one capability."""
    score = 0.0
    reasons: List[str] = []

    # 1. BASE_RELEVANCE — goal-keyword categories (existing P4-B.2 behavior).
    goal_cats = matching_categories(ctx.goal)
    if cap.category in goal_cats:
        score += _GOAL_BASE

    # 2. PHASE_FIT
    if cap.category in _PHASE_CATEGORIES.get(ctx.objective_phase, set()):
        score += _PHASE_MATCH
    if cap.category in _PHASE_AVOID.get(ctx.objective_phase, set()):
        score += _PHASE_AVOID_PENALTY
        reasons.append(f"phase {ctx.objective_phase} favors different classes")

    # 3. FACT_RELEVANCE — generic application-fact signals.
    sig_delta = 0.0
    for sig in sorted(ctx.facts_signals):
        delta = (_SIGNAL_CATEGORY_BOOST.get(sig, {}) or {}).get(cap.category, 0.0)
        if delta:
            sig_delta += delta
    if sig_delta:
        score += sig_delta
        if sig_delta > 0:
            reasons.append("directly tests discovered application structure")

    # 4. FINDING_RELEVANCE — categories that can validate current findings.
    f_boost = 0.0
    for cat in set(ctx.finding_categories):
        classes = VALIDATION_TOOL_CATEGORIES.get(cat, ())
        if cap.category in classes:
            f_boost += _FINDING_BOOST
    if f_boost:
        f_boost = min(f_boost, _FINDING_BOOST_CAP)
        score += f_boost
        reasons.append("can validate an open hypothesis")

    # 5. VALIDATION_PRIORITY — a pending validation exists: cheap http first.
    if ctx.pending_validation and cap.category == "http_request":
        score += _VALIDATION_PRIORITY
        if cap.tool == "local_http_fetch":
            score += _LOCALFETCH_EXTRA
            reasons.append("validation priority: cheapest discriminating test")

    # 6. COST_PENALTY — estimated seconds, measured when available.
    cost = _measured_cost(ctx, cap.tool)
    score -= cost * _COST_FACTOR

    # 7. DUPLICATE_PENALTY
    attempts = ctx.tool_attempts.get(cap.tool, 0)
    if attempts:
        score -= attempts * _DUPLICATE_PENALTY
        reasons.append(f"already attempted {attempts}x")

    # 8. FAILURE_PENALTY
    n_fail = ctx.failed_tools.count(cap.tool)
    if n_fail:
        penalty = min(n_fail * _FAILURE_PENALTY, _FAILURE_CAP)
        score -= penalty
        reasons.append("repeated failures on this strategy")

    # 9. POLICY_DENIAL_PENALTY — loopback: curl/wget are dead-ends; the
    # sandboxed fetcher is the sanctioned alternative.
    if ctx.scope_localhost:
        if cap.tool in ("curl", "wget"):
            score += _POLICY_DEADEND
            reasons.append("policy dead-end for loopback; use the fetcher")
        elif cap.tool == "local_http_fetch":
            score += _LOCALFETCH_LOOPBACK

    # 10. SCANNER_BURN_PENALTY — when strong facts exist, broad scanners lose.
    if ctx.strong_facts and ctx.objective_phase in (
            "HYPOTHESIS", "VALIDATION", "CONFIRMATION"):
        if cap.tool in _HEAVY_SCANNERS and cap.category in _HEAVY_CATEGORIES:
            score += _SCANNER_BURN
            reasons.append("broad scan while a cheap discriminating test exists")

    # 11. TIME — unaffordable actions cannot run within remaining budget.
    if cost > ctx.remaining_time:
        score += _UNAFFORDABLE
        reasons.append("not affordable within remaining budget")

    # 12. DYNAMIC DISCOVERY BOOSTS (Section 5)
    # A. Authenticated API / session captured
    if getattr(ctx, "has_authenticated_api", False):
        if cap.tool in ("local_http_fetch", "http_request"):
            score += 2.0
            reasons.append("promoted: tests authenticated API endpoints")
        elif cap.category in ("authorization_testing", "web_vuln"):
            score += 1.5
            reasons.append("promoted: tests access control with captured credentials")

    # B. Parameterized URLs discovered
    if getattr(ctx, "has_parameterized_urls", False):
        if cap.category in ("web_vuln", "http_request"):
            score += 1.8
            reasons.append("promoted: parameterized URL discovered")
        if cap.tool in ("sqlmap", "ffuf", "wfuzz"):
            score += 1.5
            reasons.append("promoted: parameter fuzzing/injection")
        if getattr(ctx, "has_reflected_input", False) and cap.tool == "dalfox":
            score += 2.0
            reasons.append("promoted: input reflection observed")

    # C. Technology indicators
    if getattr(ctx, "technologies", None):
        if "wordpress" in ctx.technologies and cap.tool == "wpscan":
            score += 2.5
            reasons.append("promoted: WordPress technology detected")
        elif "wordpress" not in ctx.technologies and cap.tool == "wpscan":
            score -= 3.0
            reasons.append("unsuitable: target does not run WordPress")

    # D. Capability Failure Learning (Section 3 & 13)
    from app.nexus.tool_failure_learning import get_tool_penalty, get_tool_health_status, TOOL_STATE_AVAILABLE
    penalty = get_tool_penalty(getattr(ctx, "state", None), cap.tool)
    if penalty < 0:
        score += penalty
        health = get_tool_health_status(getattr(ctx, "state", None), cap.tool)
        reasons.append(f"failure learning penalty: health={health} ({penalty:+.1f})")

    # E. Zero-Information Action Diminishing Returns (Section 14)
    info_hist = getattr(ctx, "information_gain_history", None)
    if info_hist is None and getattr(ctx, "state", None):
        info_hist = getattr(ctx.state, "information_gain_history", []) or []
    if info_hist:
        zero_info_count = sum(
            1 for entry in info_hist
            if isinstance(entry, dict) and entry.get("tool") == cap.tool and not entry.get("has_new_information", False)
        )
        if zero_info_count > 0:
            zero_penalty = min(zero_info_count * 1.5, 6.0)
            score -= zero_penalty
            reasons.append(f"diminishing priority: {zero_info_count} prior zero-information action(s) (-{zero_penalty:.1f})")

    return round(score, 3), reasons


def rank_capabilities(caps: List[Capability], ctx: RankContext,
                      max_items: int = 24) -> List[RankedCapability]:
    """Reorder capabilities by deterministic score.

    Usable capabilities always rank above unusable ones (unusable = not
    installed or not policy-allowed) so the model never sees a menu that
    preflight would reject. Ties break by tool name for determinism.
    """
    scored: List[RankedCapability] = []
    for cap in caps:
        s, reasons = score_capability(cap, ctx)
        scored.append(RankedCapability(cap=cap, score=s, reasons=reasons))
    scored.sort(key=lambda rc: (0 if (rc.cap.installed and rc.cap.policy_allowed) else 1,
                                -rc.score, rc.cap.tool))
    return scored[:max_items]


def _guidance(ranked: List[RankedCapability], ctx: RankContext) -> str:
    """Compact prefer/avoid guidance derived ONLY from generic state."""
    lines: List[str] = [f"Current phase: {ctx.objective_phase}"]
    usable = [rc for rc in ranked if rc.cap.installed and rc.cap.policy_allowed]
    if not usable:
        lines.append("No usable capabilities remain within scope/budget.")
        return "\n".join(lines)
    top = usable[0]
    reason = top.reasons[0] if top.reasons else "low-cost, in-scope"
    lines.append(f"High-value next action: {top.cap.tool} ({reason})")
    # No application facts collected yet + web-ish goal + early phase: the
    # single cheapest high-information action is fetching the target root.
    if not ctx.strong_facts and ctx.objective_phase in ("RECON", "ENUMERATION"):
        web_cats = {"http_request", "http_fingerprinting", "http_enumeration"}
        if web_cats & matching_categories(ctx.goal):
            lines.append(
                "No application facts collected yet: one local_http_fetch of the "
                "target root is the cheapest high-information action before "
                "broad scans.")
    # avoid list: policy dead-ends, unaffordable, or heavy scanners beaten by facts
    avoid = [rc.cap.tool for rc in usable[1:] if rc.score < 0.0]
    if avoid:
        lines.append("Low-value / avoid unless new evidence: " + ", ".join(avoid[:5]))
    return "\n".join(lines)


def open_hypotheses_render(state: Any, max_items: int = 6) -> str:
    """Deterministic 'open hypotheses' block for the reflection prompt.

    Surfaces live potential findings (including file-access candidates) with
    their concrete target URLs, plus discovered parameterized endpoints that
    have NOT yet been probed. Also lists repeatedly-blocked endpoints so the
    model pivots away from decoys. Pure state-derived; never proof.
    """
    lines: List[str] = []
    pfs = list(getattr(state, "potential_findings", None) or [])
    seen: set = set()
    for pf in pfs:
        tgt = _pf_attr(pf, "target", "")
        cat = _pf_attr(pf, "category", "")
        if not tgt or tgt in seen:
            continue
        seen.add(tgt)
        label = VALIDATION_CLASS_LABELS.get(cat, cat)
        lines.append(f"- {label}: {tgt}")
    # discovered parameterized endpoints not yet probed
    af = getattr(state, "application_facts", None) or {}
    probed = set(getattr(state, "probed_urls", None) or [])
    for _facts in af.values():
        if not isinstance(_facts, dict):
            continue
        for _e in _facts.get("endpoints") or []:
            _path = _e.get("path") or ""
            if "?" not in _path:
                continue
            _probe = _path.split("?")[0].rstrip("/")
            if any(_probe in p or p.endswith(_probe) for p in probed):
                continue
            _key = f"unprobed-{_path}"
            if _key in seen:
                continue
            seen.add(_key)
            lines.append(f"- unprobed parameterized endpoint: {_path}")
    decoys = getattr(state, "candidate_decoy_hits", None) or {}
    blocked = sorted((u for u, n in decoys.items() if n >= 2),
                     key=lambda u: -decoys[u])
    for u in blocked[:4]:
        lines.append(f"- repeatedly blocked ({decoys[u]}x): {u}")
    if not lines:
        return "- none yet"
    return "\n".join(lines[:max_items])


def render_capability_prompt_stateful(state: Any, *, scope_localhost: bool = True,
                                      max_items: int = 24) -> str:
    """State-aware capability block: reordered registry + ranking guidance.

    The tool set is EXACTLY the goal-based registry menu (same preflight/gate
    contract); ranking only changes the order the model sees and appends a
    deterministic <ranking-guidance> note. The LLM still chooses the action.
    """
    ctx = build_rank_context(state, scope_localhost=scope_localhost)
    caps = get_capabilities(getattr(state, "goal", "") or "", scope_localhost=scope_localhost,
                            max_items=max_items)
    ranked = rank_capabilities(caps, ctx, max_items=max_items)
    guide = _guidance(ranked, ctx)
    lines = [
        "<available-capabilities>",
        "ONLY the tools below are executable. Tools not listed DO NOT EXIST "
        "and are rejected before execution.",
        "",
        "<ranking-guidance>",
        guide,
        "</ranking-guidance>",
        "",
    ]
    for i, rc in enumerate(ranked, start=1):
        lines.append(rc.cap.render_for_model(i))
    lines.append("</available-capabilities>")
    return "\n".join(lines)


def score_tool(tool: str, ctx: RankContext) -> float:
    """Convenience: score one named tool against the registry (tests/audit)."""
    caps = build_capabilities(scope_localhost=ctx.scope_localhost)
    cap = caps.get(tool)
    if cap is None:
        return float("-inf")
    return score_capability(cap, ctx)[0]
