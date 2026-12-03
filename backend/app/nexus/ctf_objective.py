"""Phase 4: CTF Objective Engine — deterministic objective modeling.

Gives the planner an explicit, evidence-driven model of WHAT the mission is
trying to achieve (not merely "what vulnerability looks interesting"):
objective type, progress, gain, blocked paths, and deterministic
verification.

Properties (all enforced by tests):

  - PURE and DETERMINISTIC: never executes anything, never calls
    subprocess/HTTP/tools/LLM; completion is never set by the LLM — it
    requires the existing deterministic gates (flag capture via the shared
    ``_FLAG_RE`` detector, credential/answer retrieval, confirmed
    vulnerability).
  - Reuses existing CTF infrastructure: ``validation.capture_flags``,
    ``_FLAG_RE``, ``objective_requirements(_met)``, the V5.1 completion
    gate, the objective_phase pipeline. No second flag detector.
  - Mission-isolated: the objective lives on MissionState; generic
    non-CTF missions get a CHALLENGE_COMPLETION objective whose progress
    is derived from the existing pipeline and whose verification is
    trivially absent — nothing about their behavior changes.
  - Never forces a strategy with no supporting surface/evidence: relevance
    is a BOUNDED bonus on top of the Phase-3 strategy score, and blocked
    paths are only penalized (never resurrected).
"""

from __future__ import annotations

import re as _re
import time as _time
from typing import Any, Dict, List, Optional, Set, Tuple

from app.nexus.models import CTFObjective, MissionState, PotentialFinding

# ── vocabulary (small, generic; no application names) ────────────────────────
OBJECTIVE_TYPES = (
    "FLAG_CAPTURE",
    "CHALLENGE_COMPLETION",
    "PROOF_OF_EXPLOIT",
    "EVIDENCE_COLLECTION",
    "ACCESS_ACQUISITION",
)

OBJECTIVE_STATES = (
    "DISCOVERY", "ENUMERATION", "HYPOTHESIS", "VALIDATION",
    "EXPLOITATION", "VERIFY", "COMPLETE",
)

OBJECTIVE_EVENTS_CAP = 100

# Generic goal-word hints -> objective type (deterministic; no target names).
_TYPE_HINTS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("FLAG_CAPTURE", ("flag", "capture the flag", "capture flag", "recover the flag",
                      "capture all flags", "find the flag", "get the flag")),
    ("ACCESS_ACQUISITION", ("log in as", "login as", "ssh into", "ssh as",
                            "obtain access", "gain access", "authenticate as")),
    ("EVIDENCE_COLLECTION", ("retrieve the password", "find the password",
                             "get the password", "obtain the password",
                             "the password for", "the answer", "retrieve the answer",
                             "the secret", "extract the", "dump the")),
    ("PROOF_OF_EXPLOIT", ("vulnerab", "exploit", "validate", "security weakness",
                          "sqli", "injection", "bypass", "assessment",
                          "penetration test", "proof of exploit")),
)

# Generic strategy affinity per objective type (bounded bonus only).
_STRATEGY_AFFINITY: Dict[str, Tuple[str, ...]] = {
    "FLAG_CAPTURE": ("FILE_EXPOSURE", "API_ENUMERATION", "PARAMETER_ANALYSIS",
                     "AUTHENTICATION_ANALYSIS", "BINARY_ANALYSIS",
                     "ENDPOINT_ANALYSIS", "ACCESS_CONTROL_ANALYSIS"),
    "PROOF_OF_EXPLOIT": ("INJECTION_ANALYSIS", "ACCESS_CONTROL_ANALYSIS",
                         "AUTHENTICATION_ANALYSIS", "PARAMETER_ANALYSIS",
                         "API_ENUMERATION", "ENDPOINT_ANALYSIS"),
    "ACCESS_ACQUISITION": ("AUTHENTICATION_ANALYSIS", "ACCESS_CONTROL_ANALYSIS",
                           "PARAMETER_ANALYSIS"),
    "EVIDENCE_COLLECTION": ("FILE_EXPOSURE", "CONFIGURATION_ANALYSIS",
                            "BINARY_ANALYSIS", "SERVICE_ANALYSIS",
                            "NETWORK_SERVICE_ANALYSIS", "TECHNOLOGY_ANALYSIS"),
    "CHALLENGE_COMPLETION": (),
}

# Generic surface value classes relevant per objective type.
_SURFACE_AFFINITY: Dict[str, Tuple[str, ...]] = {
    "FLAG_CAPTURE": ("api", "file", "data", "auth", "config"),
    "PROOF_OF_EXPLOIT": ("api", "auth", "data", "file", "config"),
    "ACCESS_ACQUISITION": ("auth", "api", "data"),
    "EVIDENCE_COLLECTION": ("file", "config", "data", "api"),
    "CHALLENGE_COMPLETION": ("api", "file", "auth", "data", "config", "regular"),
}

# Progress scale (evidence-driven; LLM assertions can never move it):
#   0.0 nothing known
#   0.2 recon relevant to the objective
#   0.4 relevant attack surface discovered
#   0.6 credible candidate
#   0.8 validated vulnerability/access path
#   1.0 objective verified
_PROGRESS_RECON = 0.2
_PROGRESS_SURFACE = 0.4
_PROGRESS_CANDIDATE = 0.6
_PROGRESS_VALIDATED = 0.8
_PROGRESS_VERIFIED = 1.0

# Bounded objective bonus/penalty terms used by the strategy/candidate
# ranking integrations (never allowed to override security/cost/time).
_MAX_RELEVANCE_BONUS = 0.6
_MAX_BLOCKED_PENALTY = 0.5
_MAX_DEAD_END_PENALTY = 0.4


# ── objective construction ───────────────────────────────────────────────────

_NEGATED_CONTEXT: Tuple[str, ...] = (
    "not given", "you are not given", "do not assume", "don't assume",
    "unknown to you", "no flags", "no expected", "not told",
)


def infer_objective_type(goal: str) -> str:
    """Deterministic objective-type inference from the goal wording.

    Hint matches inside negated/contextual clauses are ignored, so a brief
    that says "the expected flag is NOT given" does NOT infer a flag
    objective — the wording must actively name the objective."""
    text = (goal or "")
    sentences = [s for s in _re.split(r"[.\n]+", text)
                 if s and not any(n in s.lower() for n in _NEGATED_CONTEXT)]
    low = " ".join(sentences).lower()
    for otype, hints in _TYPE_HINTS:
        if any(h in low for h in hints):
            return otype
    return "CHALLENGE_COMPLETION"


def relevant_surface_types(obj: CTFObjective) -> List[str]:
    return list(_SURFACE_AFFINITY.get(obj.objective_type, ("api", "file", "auth")))


def success_conditions_for(state: MissionState, obj: CTFObjective) -> List[str]:
    """Deterministic success conditions for the objective type (no LLM)."""
    t = obj.objective_type
    if t == "FLAG_CAPTURE":
        return ["valid flag observed in evidence", "flag validated by the "
                "existing deterministic flag detector"]
    if t == "ACCESS_ACQUISITION":
        return ["required access state achieved", "supporting evidence recorded"]
    if t == "EVIDENCE_COLLECTION":
        return ["required credential/answer retrieved", "evidence recorded"]
    if t == "PROOF_OF_EXPLOIT":
        return ["exploit condition met", "authoritative evidence",
                "successful verification"]
    return ["objective satisfied per mission goal"]


def _resolve_objective(state: MissionState) -> Optional[CTFObjective]:
    """Return the mission CTFObjective, converting from dict if deserialized."""
    obj = getattr(state, "ctf_objective", None)
    if obj is None:
        return None
    if isinstance(obj, dict):
        try:
            obj = CTFObjective(**obj)
            state.ctf_objective = obj
        except Exception:
            return None
    return obj


def ensure_objective(state: MissionState) -> CTFObjective:
    """Create (or reuse) the mission's CTFObjective deterministically."""
    obj = _resolve_objective(state)
    if obj is not None:
        return obj
    otype = infer_objective_type(state.goal or "")
    obj = CTFObjective(
        objective_id=f"obj-{otype.lower().replace('_', '-')}",
        objective_type=otype,
        mission_goal=(state.goal or "")[:2000],
        target=state.target or "127.0.0.1",
        flag_patterns=[],
        objective_relevance=1.0 if otype != "CHALLENGE_COMPLETION" else 0.5,
        provenance="deterministic",
    )
    obj.success_conditions = success_conditions_for(state, obj)
    obj.relevant_surface_types = relevant_surface_types(obj)
    state.ctf_objective = obj
    _record(state, "objective_created", obj, progress_after=0.0,
            reason=f"objective type inferred deterministically from goal "
                   f"({otype})")
    return obj


# ── flag handling (reuses the existing detector, never duplicates it) ───────

def _flag_re():
    from app.nexus.validation import _FLAG_RE
    return _FLAG_RE


def flag_candidates(state: MissionState) -> List[Dict[str, Any]]:
    """Unverified flag tokens present in evidence (value kept internal; only
    presence + evidence ids are telemetry)."""
    out = []
    re_ = _flag_re()
    for item in getattr(state, "evidence_items", None) or []:
        text = " ".join(x for x in (item.normalized_fact, item.observation) if x)
        m = re_.search(text)
        if m:
            out.append({"evidence_id": item.id, "flag": m.group(1),
                        "source_tool": item.source_tool})
    return out


def _flag_candidate_reported(state: MissionState, evidence_id: str) -> bool:
    for e in getattr(state, "objective_events", None) or []:
        if e.get("event") == "objective_flag_candidate" \
                and evidence_id in (e.get("evidence_ids") or []):
            return True
    return False


# ── verification (deterministic, existing gates only) ───────────────────────

def objective_verified(state: MissionState, obj: CTFObjective) -> bool:
    """Deterministic verification. The LLM can never set this — it derives
    exclusively from existing verified state: captured flags (the shared
    flag detector), retrieved credentials/answers, or confirmed findings."""
    t = obj.objective_type
    if t == "FLAG_CAPTURE":
        return bool(getattr(state, "flags_captured", None) or [])
    if t == "EVIDENCE_COLLECTION":
        from app.nexus.validation import objective_requirements_met
        reqs = [r for r in _requirements(state)
                if r in ("retrieve_credential", "retrieve_answer")]
        if reqs:
            return objective_requirements_met(state)
        return bool(getattr(state, "credential_results", None) or [])
    if t == "ACCESS_ACQUISITION":
        if _confirmed(state) is not None:
            return True
        return bool(getattr(state, "credential_results", None) or [])
    if t == "PROOF_OF_EXPLOIT":
        return _confirmed(state) is not None
    # CHALLENGE_COMPLETION: any deterministic completion signal.
    return (bool(getattr(state, "flags_captured", None) or [])
            or _confirmed(state) is not None
            or bool(getattr(state, "credential_results", None) or []))


def _requirements(state: MissionState) -> List[str]:
    from app.nexus.validation import objective_requirements
    return objective_requirements(state)


def _confirmed(state: MissionState) -> Any:
    from app.nexus.validation import confirmed_vulnerability
    return confirmed_vulnerability(state)


# ── progress (evidence-driven) ───────────────────────────────────────────────

def objective_progress(state: MissionState, obj: CTFObjective) -> float:
    """Deterministic evidence-driven progress on the 0..1 scale."""
    if obj.completed or objective_verified(state, obj):
        return _PROGRESS_VERIFIED
    p = 0.0
    items = list(getattr(state, "evidence_items", None) or [])
    facts = " ".join((i.normalized_fact or "") for i in items).lower()
    re_ = _flag_re()
    # 0.2 — recon relevant to the objective
    if items and (_surface_hits(state) or bool(re_.search(facts))):
        p = max(p, _PROGRESS_RECON)
    # 0.4 — relevant attack surface discovered
    if _relevant_surfaces(state, obj):
        p = max(p, _PROGRESS_SURFACE)
    # 0.6 — credible candidate
    from app.nexus.validation import VALIDATION_CONFIDENCE_THRESHOLD
    if any(pf.confidence >= VALIDATION_CONFIDENCE_THRESHOLD
           for pf in getattr(state, "potential_findings", None) or []):
        p = max(p, _PROGRESS_CANDIDATE)
    # 0.8 — validated vulnerability/access path (informative result,
    # escalation, flag capture record, artifact milestone (P15: progress
    # only — never completion), or any confirmed finding)
    if any(r.get("result_class") in ("INFORMATIVE", "CONFIRMED")
           or r.get("type") in ("flag_captured", "artifact_retrieved")
           for r in getattr(state, "validation_results", None) or []):
        p = max(p, _PROGRESS_VALIDATED)
    if any(_finding_status(f) == "confirmed"
           for f in getattr(state, "findings", None) or []):
        p = max(p, _PROGRESS_VALIDATED)
    return round(p, 2)


def _surface_hits(state: MissionState) -> bool:
    reg = getattr(state, "surfaces", None) or {}
    return any(bool(s.get("evidence_refs") or s.get("evidence_item_refs"))
               for s in reg.values())


def _relevant_surfaces(state: MissionState, obj: CTFObjective) -> bool:
    aff = set(_SURFACE_AFFINITY.get(obj.objective_type, ()))
    reg = getattr(state, "surfaces", None) or {}
    return any(s.get("value_class") in aff for s in reg.values())


def objective_state_from(progress: float) -> str:
    if progress >= 1.0:
        return "COMPLETE"
    if progress >= 0.8:
        return "VERIFY"
    if progress >= 0.6:
        return "VALIDATION"
    if progress >= 0.4:
        return "HYPOTHESIS"
    if progress >= 0.2:
        return "ENUMERATION"
    return "DISCOVERY"


# ── blocked paths (P8-integrated) ────────────────────────────────────────────

def _path_of_target(target: str) -> str:
    if "://" in target:
        after = target.split("://", 1)[1]
        return "/" + after.split("/", 1)[1] if "/" in after else "/"
    if target.startswith("/"):
        return target
    return "/" + target if target else "/"


def blocked_key(decision: Dict[str, Any]) -> Optional[str]:
    """Deterministic key of a validation decision: category|surface."""
    cat = decision.get("category") or decision.get("candidate") or ""
    if "|" in cat:
        cat = cat.split("|", 1)[0]
    tgt = decision.get("target") or decision.get("candidate") or ""
    if "|" in tgt:
        tgt = tgt.split("|", 1)[1] if "|" in tgt else tgt
    if not cat or not tgt:
        return None
    return f"{cat}|{_path_of_target(tgt)}"


def record_blocked_paths(state: MissionState) -> int:
    """Scan deterministic validation outcomes and record refuted/abandoned
    paths on the objective. Returns the number of NEWLY blocked paths."""
    obj = _resolve_objective(state)
    if obj is None:
        return 0
    seen = {b.get("key") for b in obj.blocked_paths}
    new = 0
    for rec in getattr(state, "validation_results", None) or []:
        if rec.get("result_class") not in ("REFUTED",):
            continue
        key = blocked_key(rec)
        if key and key not in seen:
            obj.blocked_paths.append({
                "key": key, "category": key.split("|", 1)[0],
                "surface": key.split("|", 1)[1],
                "reason": rec.get("fact", "")[:300],
                "decision": "REFUTED", "ts": _time.time(),
            })
            seen.add(key)
            new += 1
    for ev in getattr(state, "validation_events", None) or []:
        if ev.get("decision") not in ("ABANDON", "REFUTED"):
            continue
        key = ev.get("candidate") or ""
        if key:
            cat, tgt = key.split("|", 1) if "|" in key else (key, "")
            bkey = f"{cat}|{_path_of_target(tgt)}" if tgt else key
            if bkey not in seen:
                obj.blocked_paths.append({
                    "key": bkey, "category": cat, "surface": _path_of_target(tgt),
                    "reason": ev.get("reason", "")[:300],
                    "decision": ev.get("decision"), "ts": _time.time(),
                })
                seen.add(bkey)
                new += 1
    return new


def surface_new_evidence(state: MissionState, path: str) -> bool:
    """True when a blocked surface received evidence newer than its block."""
    reg = getattr(state, "surfaces", None) or {}
    s = None
    for v in reg.values():
        if (v.get("path") or "") == path:
            s = v
            break
    if s is None:
        return False
    changed = float(s.get("status_changed") or 0.0)
    if changed <= 0:
        return False
    for item in getattr(state, "evidence_items", None) or []:
        if item.id in (s.get("evidence_item_refs") or []):
            if float(getattr(item, "timestamp", 0.0) or 0.0) > changed:
                return True
    return False


def blocked_path_penalty(state: MissionState, strategy: Any) -> float:
    """Penalty for a strategy that would repeat a blocked objective path.
    Zero when the surface received materially new evidence (the path may
    reopen, matching the P8 rule)."""
    obj = _resolve_objective(state)
    if obj is None or not obj.blocked_paths:
        return 0.0
    penalty = 0.0
    surfaces = set()
    for key in getattr(strategy, "target_surface_ids", ()) or ():
        surfaces.add(key.split("|", 1)[1] if "|" in key else key)
    for b in obj.blocked_paths:
        if b.get("surface") in surfaces or b.get("category") == getattr(strategy, "category", ""):
            if surface_new_evidence(state, b.get("surface", "")):
                continue
            penalty += 0.25
    return min(_MAX_BLOCKED_PENALTY, penalty)


def _finding_status(f: Any) -> str:
    """validation_status of a finding, dict or model — deterministic."""
    if isinstance(f, dict):
        return f.get("validation_status") or ""
    return getattr(f, "validation_status", None) or ""


def _finding_asset(f: Any) -> str:
    if isinstance(f, dict):
        return f.get("affected_asset") or ""
    return getattr(f, "affected_asset", None) or ""


def dead_end_penalty(state: MissionState, pf: PotentialFinding) -> float:
    """Penalty for a candidate whose confirmed finding did not advance the
    objective ("interesting finding -> endless analysis" guard)."""
    obj = _resolve_objective(state)
    if obj is None or objective_verified(state, obj):
        return 0.0
    if obj.progress >= _PROGRESS_VALIDATED:
        return 0.0
    target = (pf.target or "").split("?", 1)[0].rstrip("/")
    for f in getattr(state, "findings", None) or []:
        if _finding_status(f) != "confirmed":
            continue
        asset = (_finding_asset(f) or "").split("?", 1)[0].rstrip("/")
        if asset == target:
            return _MAX_DEAD_END_PENALTY
    return 0.0


# ── objective-aware signals for ranking (bounded, never overriding) ──────────

def objective_bonus_active(state: MissionState) -> bool:
    """True when the objective engine's bounded bonus terms may apply.

    Generic missions (inferred CHALLENGE_COMPLETION with no flag/
    credential/confirmation signals and no blocked paths) get NO ranking
    adjustment — their behavior is byte-identical to a mission without a
    CTFObjective."""
    obj = _resolve_objective(state)
    if obj is None:
        return False
    if obj.objective_type != "CHALLENGE_COMPLETION":
        return True
    return (bool(getattr(state, "flags_captured", None) or [])
            or bool(getattr(state, "credential_results", None) or [])
            or _confirmed(state) is not None
            or bool(obj.blocked_paths))


def objective_relevance_for_strategy(state: MissionState, strategy: Any) -> float:
    """Bounded objective-relevance bonus for a Phase-3 strategy (0..0.6)."""
    obj = _resolve_objective(state)
    if obj is None:
        return 0.0
    bonus = 0.0
    aff_surfaces = set(_SURFACE_AFFINITY.get(obj.objective_type, ()))
    reg = getattr(state, "surfaces", None) or {}
    for key in getattr(strategy, "target_surface_ids", ()) or ():
        s = reg.get(key)
        if s is not None and s.get("value_class") in aff_surfaces:
            bonus += 0.3
            break
    if strategy.category in _STRATEGY_AFFINITY.get(obj.objective_type, ()):
        bonus += 0.15
    if obj.progress < _PROGRESS_SURFACE:
        bonus += 0.1          # discovery still valuable early
    return min(_MAX_RELEVANCE_BONUS, bonus)


def objective_gain_for_surface(state: MissionState, surface: Dict[str, Any]) -> float:
    """Deterministic objective-gain estimate for acting on a surface
    (-0.5..1.0): relevant + untested + flag proximity + prerequisite
    progress, minus unrelated activity."""
    obj = _resolve_objective(state)
    if obj is None or surface is None:
        return 0.0
    vc = surface.get("value_class", "regular")
    aff = set(_SURFACE_AFFINITY.get(obj.objective_type, ()))
    gain = 0.0
    if vc in aff:
        gain += 0.3
    else:
        gain -= 0.2
    if not surface.get("probed"):
        gain += 0.2
    if vc in aff and not surface.get("probed") and obj.progress >= _PROGRESS_SURFACE:
        gain += 0.2            # completion proximity: prerequisites met
    ev_refs = set((surface.get("evidence_item_refs") or [])
                  + (surface.get("evidence_refs") or []))
    for fc in flag_candidates(state):
        if fc["evidence_id"] in ev_refs:
            gain += 0.4        # flag proximity
            break
    return max(-0.5, min(1.0, round(gain, 2)))


def objective_gain_for_candidate(state: MissionState, pf: PotentialFinding) -> float:
    """Objective-gain for a candidate, derived from its surface + category."""
    obj = _resolve_objective(state)
    if obj is None:
        return 0.0
    reg = getattr(state, "surfaces", None) or {}
    target = pf.target or ""
    path = ""
    if "://" in target:
        path = "/" + target.split("://", 1)[1].split("/", 1)[1] if "/" in target.split("://", 1)[1] else "/"
    elif target.startswith("/"):
        path = target
    surface = None
    for v in reg.values():
        if (v.get("path") or "") == path:
            surface = v
            break
    gain = objective_gain_for_surface(state, surface)
    if pf.category in _CATEGORY_GAIN:
        gain += _CATEGORY_GAIN[pf.category]
    return max(-0.5, min(1.0, round(gain, 2)))


_CATEGORY_GAIN = {
    "web_file_access": 0.15, "web_authentication": 0.15,
    "sql_injection": 0.15, "web_authorization": 0.15,
}


# ── evaluation / telemetry ───────────────────────────────────────────────────

def evaluate_objective(state: MissionState) -> List[Dict[str, Any]]:
    """Update the objective from current state and return telemetry records
    (also appended bounded to ``state.objective_events``). Deterministic."""
    obj = ensure_objective(state)
    events: List[Dict[str, Any]] = []

    new_blocked = record_blocked_paths(state)
    if new_blocked:
        events.append(_record(state, "objective_blocked", obj,
                              progress_after=obj.progress,
                              reason=f"{new_blocked} blocked objective path(s)"))

    before = obj.progress
    progress = objective_progress(state, obj)
    if progress != before:
        obj.progress = progress
        obj.state = objective_state_from(progress)
        events.append(_record(state, "objective_progressed", obj,
                              progress_before=before, progress_after=progress,
                              reason="evidence-driven progress update"))

    # flag candidates (presence only in telemetry — values stay redacted)
    for fc in flag_candidates(state):
        if fc["flag"] in (getattr(state, "flags_captured", None) or []):
            continue
        if _flag_candidate_reported(state, fc["evidence_id"]):
            continue
        events.append(_record(state, "objective_flag_candidate", obj,
                              progress_after=progress,
                              evidence_ids=[fc["evidence_id"]],
                              related_surface_ids=_surfaces_for_evidence(state, fc["evidence_id"]),
                              reason="unverified flag token observed in evidence"))

    # verification (existing deterministic gates only)
    if not obj.completed and objective_verified(state, obj):
        obj.completed = True
        obj.progress = _PROGRESS_VERIFIED
        obj.state = "COMPLETE"
        obj.completion_reason = "objective verified by deterministic gate"
        events.append(_record(state, "objective_verified", obj,
                              progress_before=progress, progress_after=1.0,
                              reason=obj.completion_reason))

    # tamper self-healing: completed only holds while the deterministic
    # gate holds (LLM/model output can never mark the objective complete)
    if obj.completed and not objective_verified(state, obj):
        obj.completed = False
        obj.completion_reason = ""
        progress = objective_progress(state, obj)
        obj.progress = progress
        obj.state = objective_state_from(progress)
        events.append(_record(state, "objective_failed", obj,
                              progress_before=1.0, progress_after=progress,
                              reason="completed state no longer supported by "
                                     "deterministic verification"))

    # candidate signals refresh
    _refresh_candidate_signals(state, obj)

    for e in events:
        _append_event(state, e)
    return events


def _surfaces_for_evidence(state: MissionState, evidence_id: str) -> List[str]:
    out = []
    reg = getattr(state, "surfaces", None) or {}
    for key, s in reg.items():
        if evidence_id in (s.get("evidence_refs") or []) \
                or evidence_id in (s.get("evidence_item_refs") or []):
            out.append(key)
    return out[:10]


def _refresh_candidate_signals(state: MissionState, obj: CTFObjective) -> None:
    """Fill the objective-aware fields on potential findings (generic
    missions keep the 0.0 defaults — behavior unchanged)."""
    for pf in getattr(state, "potential_findings", None) or []:
        if getattr(pf, "objective_relevance", 0.0) > 0.0:
            continue
        pf.objective_relevance = round(min(
            _MAX_RELEVANCE_BONUS,
            0.3 + (0.15 if pf.category in _CATEGORY_GAIN else 0.0)), 3)
        pf.objective_gain = objective_gain_for_candidate(state, pf)
        pf.objective_progress = obj.progress
        pen = dead_end_penalty(state, pf)
        if pen > 0:
            pf.objective_blocked_reason = \
                "confirmed finding did not advance objective progress"
            pf.objective_gain = round(max(-0.5, pf.objective_gain - pen), 3)


def _record(state: MissionState, event: str, obj: CTFObjective,
            *, progress_before: float = 0.0, progress_after: Optional[float] = None,
            related_surface_ids: Optional[List[str]] = None,
            related_candidate_id: str = "",
            evidence_ids: Optional[List[str]] = None,
            reason: str = "") -> Dict[str, Any]:
    return {
        "event": event,
        "mission_id": getattr(state, "mission_id", "") or "",
        "objective_id": obj.objective_id,
        "objective_type": obj.objective_type,
        "progress_before": round(progress_before, 3),
        "progress_after": round(obj.progress if progress_after is None else progress_after, 3),
        "related_surface_ids": related_surface_ids or [],
        "related_candidate_id": related_candidate_id,
        "evidence_ids": evidence_ids or [],
        "reason": reason[:400],
        "ts": getattr(state, "start_time", 0.0),
    }


def _append_event(state: MissionState, rec: Dict[str, Any]) -> None:
    events = getattr(state, "objective_events", None)
    if events is None:
        events = []
        state.objective_events = events
    events.append(rec)
    if len(events) > OBJECTIVE_EVENTS_CAP:
        del events[:len(events) - OBJECTIVE_EVENTS_CAP]


# ── planner surface ──────────────────────────────────────────────────────────

def objective_block_render(state: MissionState) -> str:
    """Prompt block: deterministic objective status (authoritative)."""
    obj = _resolve_objective(state)
    if obj is None:
        return ""
    lines = [f"OBJECTIVE STATUS (deterministic — the model cannot change it):"]
    lines.append(f"type: {obj.objective_type}")
    lines.append(f"progress: {obj.progress * 100:.0f}%  "
                 f"state: {obj.state}")
    if obj.completed:
        lines.append(f"completed: yes ({obj.completion_reason})")
    lines.append("success conditions: " + "; ".join(obj.success_conditions))
    lines.append("relevant surface types: "
                 + ", ".join(obj.relevant_surface_types))
    if obj.blocked_paths:
        lines.append("blocked paths: " + "; ".join(
            f"{b['category']} on {b['surface'] or '?'}" for b in obj.blocked_paths[:5]))
    lines.append("RULE: pursue surfaces that advance this objective; do not "
                 "repeat blocked paths; do not re-validate abandoned candidates.")
    return "\n".join(lines)


def objective_telemetry_fields(state: MissionState) -> Dict[str, Any]:
    """Compact objective summary for status/report payloads (no secrets)."""
    obj = _resolve_objective(state)
    if obj is None:
        return {}
    return {
        "objective_id": obj.objective_id,
        "objective_type": obj.objective_type,
        "progress": round(obj.progress, 3),
        "state": obj.state,
        "completed": obj.completed,
        "relevant_surfaces": len(obj.relevant_surface_types),
        "blocked_paths": len(obj.blocked_paths),
    }