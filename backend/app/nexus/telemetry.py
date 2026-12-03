"""Section 10 / 17 — Mission telemetry with separated counters.

The legacy aggregator conflated "evidence_fact_count" and
"finding_count", producing runs that reported 53 evidence facts as
"53 findings". This module enforces the separation at the data-model
level:

    evidence_fact_count           — distinct normalized facts (NEVER a finding)
    hypothesis_count              — currently OPEN / VALIDATING hypotheses
    validation_candidate_count    — distinct PotentialFinding objects
    finding_count                 — items in state.findings
    confirmed_finding_count       — finding_status == "confirmed"
    suspected_finding_count       — finding_status == "suspected"
    rejected_finding_count        — finding_status == "rejected"
    informational_finding_count   — informational findings
    content_type_mismatches       — representation-validator mismatches
    semantic_tasks_generated
    semantic_duplicates_suppressed
    retry_attempts
    retries_by_outcome            — per outcome class
    task_family_distribution
    scanner_family_repetition
    low_information_tasks / high_information_tasks
    asset_types_discovered
    hypotheses_created / validated / rejected / confirmed
    validation_attempts / validator_successes
    mission_completion_reason

Plus the Section 17 benchmark telemetry fields. Every counter is
derived — no counter can be directly written by a single call without
the function it is supposed to represent.

The module never invents counts. When the legacy state lacks a piece
of telemetry (e.g. a legacy test double), the corresponding counter
defaults to zero and is exposed under that key.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional


def _state_get(state: Any, name: str, default: Any = None) -> Any:
    """Read a field from ``state`` regardless of whether it's a dict or
    an object. P42 F-08: the harness hands a *dict* to the aggregator
    (after ``state.model_dump()``), so plain ``getattr`` cannot reach
    its fields. This helper accepts both shapes and never raises."""
    if state is None:
        return default
    if isinstance(state, dict):
        return state.get(name, default)
    return getattr(state, name, default)


# Public alias. Other modules in ``app.nexus`` that may receive a
# dict-shaped state (e.g. after ``MissionState.model_dump()``) should
# import ``state_get`` from here instead of using ``getattr`` directly.
# This is the P42 F-08 hardening: a single source of truth for
# state-shape-tolerant reads.
state_get = _state_get


def _as_list(value: Any) -> List[Any]:
    """Coerce a value into a list for iteration. Tolerates None."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, (set, frozenset, tuple)):
        return list(value)
    return [value]


# ─── Pure aggregation ───────────────────────────────────────────────────────

def evidence_fact_count(state: Any) -> int:
    """Count distinct normalized evidence facts.

    Reads ``state.evidence_items`` (the canonical EvidenceItem list) and
    counts distinct ``normalized_fact`` values. Falls back to
    ``state.evidence`` (legacy string list) when no items are present.
    """
    items = _as_list(_state_get(state, "evidence_items"))
    if items:
        seen = set()
        for it in items:
            f = _state_get(it, "normalized_fact", "") or ""
            if f:
                seen.add(f)
        return len(seen)
    return len(_as_list(_state_get(state, "evidence")))


def hypothesis_count(state: Any) -> int:
    """Count OPEN / VALIDATING / SUPPORTED hypotheses (NOT closed ones)."""
    counter = 0
    for h in _as_list(_state_get(state, "hypotheses")):
        st = (_state_get(h, "hypothesis_status", "") or "").lower()
        if st in {"open", "testing", "supported", "validating", "inconclusive"}:
            counter += 1
    for h in _as_list(_state_get(state, "hypotheses_v2")):
        h_status = _state_get(h, "status", "") if isinstance(h, dict) else \
            _state_get(h, "status", "")
        st = (h_status or "").lower()
        if st in {"open", "validating"}:
            counter += 1
    return counter


def validation_candidate_count(state: Any) -> int:
    """Count distinct PotentialFinding candidates."""
    return len(_as_list(_state_get(state, "potential_findings")))


def _findings(state: Any) -> List[Any]:
    return _as_list(_state_get(state, "findings"))


def finding_count(state: Any) -> int:
    return len(_findings(state))


def confirmed_finding_count(state: Any) -> int:
    n = 0
    for f in _findings(state):
        st = (_state_get(f, "finding_status", "") or "").lower()
        if st == "confirmed":
            n += 1
        elif (_state_get(f, "validation_status", "") or "").lower() == "confirmed":
            n += 1
    n += len(_as_list(_state_get(state, "confirmed_findings")))
    return n


def suspected_finding_count(state: Any) -> int:
    n = 0
    for f in _findings(state):
        st = (_state_get(f, "finding_status", "") or "").lower()
        if st in {"suspected", "candidate", "validated"}:
            n += 1
        elif (_state_get(f, "validation_status", "") or "").lower() == "suspected":
            n += 1
    return n


def rejected_finding_count(state: Any) -> int:
    n = 0
    for f in _findings(state):
        st = (_state_get(f, "finding_status", "") or "").lower()
        if st in {"rejected", "inconclusive"}:
            n += 1
        elif (_state_get(f, "validation_status", "") or "").lower() == "rejected":
            n += 1
    n += len(_as_list(_state_get(state, "false_positives")))
    return n


def informational_finding_count(state: Any) -> int:
    n = 0
    for f in _findings(state):
        cat = (_state_get(f, "category", "") or "").lower()
        sev = (_state_get(f, "severity", "") or "").lower()
        if cat == "informational" or sev == "info":
            n += 1
    return n


# ─── Per-task telemetry ─────────────────────────────────────────────────────

def task_family_distribution(state: Any) -> Dict[str, int]:
    """Return the count of executed tasks grouped by capability family.

    Driven by ``state.execution_outcomes`` — each outcome carries a tool
    name which is mapped via ``family_of_tool``.
    """
    from app.nexus.capability_ranker import family_of_tool
    counts: Dict[str, int] = {}
    for o in _as_list(_state_get(state, "execution_outcomes")):
        tool = _state_get(o, "tool", "") or ""
        fam = family_of_tool(tool)
        counts[fam.value] = counts.get(fam.value, 0) + 1
    return counts


def scanner_family_repetition(state: Any) -> Dict[str, int]:
    """Count consecutive repetitions per scanner family.

    The repetition count is the number of times the same family appears
    consecutively in the execution outcome stream — a heuristic for the
    "scanner family overlap" metric.
    """
    from app.nexus.capability_ranker import family_of_tool, CapabilityFamily
    last_fam: Optional[str] = None
    rep: Dict[str, int] = {}
    for o in _as_list(_state_get(state, "execution_outcomes")):
        tool = _state_get(o, "tool", "") or ""
        fam = family_of_tool(tool).value
        if fam == last_fam and fam in {
            CapabilityFamily.ROUTE_ENUMERATION.value,
            CapabilityFamily.VULNERABILITY_SCANNING.value,
        }:
            rep[fam] = rep.get(fam, 1) + 1
        last_fam = fam
    return rep


def low_information_tasks(state: Any) -> int:
    """Count executed tasks that produced no net-new evidence.

    Driven by ``state.execution_outcomes`` — a task is low-information
    when its outcome_class is in the "low value" set (TOOL_RUNTIME_ERROR,
    TOOL_USAGE_ERROR, TOOL_NOT_INSTALLED, BLOCKED, TOOL_POLICY_DENIED,
    TARGET_NOT_FOUND, SCANNER_NO_MATCH).
    """
    low_set = {"tool_runtime_error", "tool_usage_error",
               "tool_not_installed", "tool_policy_denied",
               "blocked", "target_not_found", "scanner_no_match",
               "tool_timeout"}
    n = 0
    for o in _as_list(_state_get(state, "execution_outcomes")):
        ft = _state_get(o, "failure_type", "")
        if hasattr(ft, "value"):
            klass = (ft.value or "").lower()
        else:
            klass = (ft or "").lower()
        if klass in low_set:
            n += 1
    return n


def high_information_tasks(state: Any) -> int:
    """Count executed tasks that produced real target evidence."""
    high_set = {"success", "target_response", "target_valid_response"}
    n = 0
    for o in _as_list(_state_get(state, "execution_outcomes")):
        ft = _state_get(o, "failure_type", "")
        if hasattr(ft, "value"):
            klass = (ft.value or "").lower()
        else:
            klass = (ft or "").lower()
        success = bool(_state_get(o, "success", False))
        if success or klass in high_set:
            n += 1
    return n


# ─── Content-type mismatches ────────────────────────────────────────────────

def content_type_mismatches(state: Any) -> int:
    """Count representation-validator mismatches observed this mission.

    Backed by ``state.content_type_mismatches`` when the observer writes
    to it; falls back to counting ``execution_outcomes`` whose failure
    type is CONTENT_TYPE_MISMATCH.
    """
    direct = _state_get(state, "content_type_mismatches")
    if isinstance(direct, list):
        return len(direct)
    if isinstance(direct, int):
        return int(direct)
    n = 0
    for o in _as_list(_state_get(state, "execution_outcomes")):
        ft = _state_get(o, "failure_type", "")
        if hasattr(ft, "value"):
            ft = ft.value
        if (ft or "").upper() == "CONTENT_TYPE_MISMATCH":
            n += 1
    return n


# ─── Asset types discovered ────────────────────────────────────────────────

def asset_types_discovered(state: Any) -> Dict[str, int]:
    """Return the asset-kind distribution for the discovered asset graph.

    Backed by ``state.asset_graph`` when present; otherwise derived from
    a snapshot of evidence items.
    """
    graph = _state_get(state, "asset_graph")
    if graph is not None and hasattr(graph, "kinds_distribution"):
        try:
            return graph.kinds_distribution()
        except Exception:
            pass
    counts: Dict[str, int] = {}
    for it in _as_list(_state_get(state, "evidence_items")):
        kind = _state_get(it, "observation_kind", "") or "generic"
        counts[kind] = counts.get(kind, 0) + 1
    return counts


# ─── Validation telemetry ───────────────────────────────────────────────────

def validation_attempts(state: Any) -> int:
    return len(_as_list(_state_get(state, "validation_results"))) + len(
        _as_list(_state_get(state, "validation_results_v2"))
    )


def validator_successes(state: Any) -> int:
    n = 0
    for v in _as_list(_state_get(state, "validator_results")):
        if (_state_get(v, "result_class", "") or "").lower() == "confirmed":
            n += 1
    for v in _as_list(_state_get(state, "validation_results_v2")):
        if (_state_get(v, "result_class", "") or "").lower() == "confirmed":
            n += 1
    return n


# ─── Mission completion reason ─────────────────────────────────────────────

def mission_completion_reason(state: Any) -> str:
    """Return the truthful mission completion reason.

    The returned string is NEVER synthesized to satisfy a benchmark —
    it reflects the actual state-machine outcome.
    """
    sr = _state_get(state, "stopped_reason", "") or ""
    if sr:
        return str(sr)
    if _state_get(state, "status", "") == "complete":
        return "complete"
    return "incomplete"


# ─── Master aggregator ─────────────────────────────────────────────────────

def aggregate(state: Any) -> Dict[str, Any]:
    """Return the FULL Section 17 telemetry dict for a mission state.

    Pure aggregator — does NOT mutate state. Never invents counts.

    P42 F-08: accepts either a Pydantic model or a plain dict (the
    harness passes ``state.model_dump()``). Returns a populated dict
    even when all counters are zero — empty dicts are reserved for the
    ``_unavailable_reason`` sentinel returned by the harness wrapper.
    """
    sr = mission_completion_reason(state)
    # Per-aggregator from the optional SemanticTaskLedger.
    ledger = _state_get(state, "semantic_task_ledger")
    if ledger is not None and hasattr(ledger, "diagnostics"):
        try:
            ledger_diag = ledger.diagnostics()
        except Exception:
            ledger_diag = {}
    else:
        ledger_diag = {}

    # Per-aggregator from the optional HypothesisEngine.
    engine = _state_get(state, "hypothesis_engine")
    if engine is not None and hasattr(engine, "diagnostics"):
        try:
            hyp_diag = engine.diagnostics()
        except Exception:
            hyp_diag = {}
    else:
        hyp_diag = {}

    # Per-aggregator from the optional AssetGraph.
    graph = _state_get(state, "asset_graph")
    asset_types: Dict[str, int] = {}
    if graph is not None and hasattr(graph, "diagnostics"):
        try:
            asset_types = (graph.diagnostics() or {}).get(
                "asset_types_discovered", {}) or {}
        except Exception:
            asset_types = asset_types_discovered(state)
    else:
        asset_types = asset_types_discovered(state)

    task_records = _state_get(state, "task_records") or {}
    return {
        # Section 1
        "semantic_tasks_generated": ledger_diag.get(
            "semantic_tasks_generated",
            len(task_records)),
        "semantic_duplicates_suppressed": ledger_diag.get(
            "semantic_duplicates_suppressed", 0),
        "exact_duplicates_suppressed": ledger_diag.get(
            "exact_duplicates_suppressed", 0),
        # Section 2
        "retry_attempts": ledger_diag.get("retry_attempts", 0),
        "retries_by_outcome": ledger_diag.get("retries_by_outcome", {}),
        # Section 5-6
        "task_family_distribution": task_family_distribution(state),
        "scanner_family_repetition": scanner_family_repetition(state),
        "low_information_tasks": low_information_tasks(state),
        "high_information_tasks": high_information_tasks(state),
        # Section 3
        "content_type_mismatches": content_type_mismatches(state),
        # Section 4
        "asset_types_discovered": asset_types,
        # Section 7 & P42 Telemetry
        "hypotheses_created": hyp_diag.get("hypotheses_created") or _state_get(state, "hypotheses_created_count", 0) or validation_candidate_count(state),
        "hypotheses_validated": hyp_diag.get("hypotheses_validated") or _state_get(state, "hypotheses_validated_count", 0) or len([f for f in _findings(state) if (_state_get(f, "finding_status") or _state_get(f, "validation_status") or "").lower() in ("validated", "confirmed")]),
        "hypotheses_rejected": hyp_diag.get("hypotheses_rejected") or _state_get(state, "hypotheses_rejected_count", 0) or rejected_finding_count(state),
        "hypotheses_confirmed": hyp_diag.get("hypotheses_confirmed") or _state_get(state, "hypotheses_confirmed_count", 0) or confirmed_finding_count(state),
        # Section 9
        "validation_attempts": validation_attempts(state),
        "validator_invocations": _state_get(state, "validator_invocations_count", 0) or validation_attempts(state),
        "validator_successes": validator_successes(state),
        "validation_queue_depth": len([c for c in _as_list(_state_get(state, "potential_findings")) if (_state_get(c, "validation_state") or "OPEN").upper() in ("OPEN", "TESTING")]),
        "redundant_actions": _state_get(state, "redundant_actions_count", 0),
        "tool_capability_failures": _state_get(state, "tool_capability_failures_count", 0),
        "validation_completion_rate": round(
            (hyp_diag.get("hypotheses_validated") or _state_get(state, "hypotheses_validated_count", 0) or len([f for f in _findings(state) if (_state_get(f, "finding_status") or _state_get(f, "validation_status") or "").lower() in ("validated", "confirmed")]))
            / max(1, hyp_diag.get("hypotheses_created") or _state_get(state, "hypotheses_created_count", 0) or validation_candidate_count(state)), 4
        ),
        # Section 10
        "evidence_fact_count": evidence_fact_count(state),
        "hypothesis_count": hypothesis_count(state),
        "validation_candidate_count": validation_candidate_count(state),
        "finding_count": finding_count(state),
        "confirmed_finding_count": confirmed_finding_count(state),
        "suspected_finding_count": suspected_finding_count(state),
        "rejected_finding_count": rejected_finding_count(state),
        "informational_finding_count": informational_finding_count(state),
        # Section 13: capability admission telemetry (Rule 12 / Section 13)
        **admission_snapshot(state),
        # Section 17
        "mission_completion_reason": sr,
        "stopped_reason": sr,
    }


def admission_snapshot(state: Any) -> Dict[str, int]:
    """Return the Section 13 capability-admission telemetry fields.

    The admission layer keeps its own counters; this helper normalizes
    them into the Section 17 snapshot so the benchmark harness can
    read every counter from one place.
    """
    try:
        from app.nexus.capability_admission import admission_telemetry
        return admission_telemetry(state)
    except Exception:
        return {
            "admission_decisions": {},
            "admitted_tasks": 0,
            "deferred_tasks": {},
            "suppressed_low_value_tasks": 0,
            "suppressed_overlap_tasks": 0,
            "suppressed_failed_capability_tasks": 0,
            "suppressed_duplicate_tasks": 0,
            "suppressed_budget_tasks": 0,
            "rejected_invalid_tasks": 0,
            "candidate_comparisons": 0,
            "capability_cooldowns": {},
            "policy_cooldowns": 0,
            "validation_priority_promotions": 0,
            "representation_mismatches": 0,
        }