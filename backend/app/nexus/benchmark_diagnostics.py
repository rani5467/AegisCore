"""P41-PL — Benchmark diagnostics (Phase 15).

Exposes the per-mission counters the audit requires:

    initial_plan_size
    ready_tasks / running_tasks / completed_tasks / failed_tasks /
        blocked_tasks / superseded_tasks / duplicate_tasks

    tool_usage_errors / tool_runtime_errors / compatibility_rejections /
        policy_denials

    observations / hypotheses / validated_findings / false_positives /
        inconclusive_results

    reachability_score / recon_score / enumeration_score /
        validation_score / exploitation_score

    plateau_blocked_count / premature_termination_count

The exporter is pure: it reads from the mission ``state`` and returns
a flat dict. No I/O, no side effects.

The AegisScore additions (Sections 10, 17) are layered ON TOP of the
legacy counter set, never replacing it. ``total_findings`` from the
legacy exporter is kept as an alias of ``finding_count`` so existing
consumers stay byte-identical, but ``evidence_fact_count`` is now an
EXPLICITLY SEPARATE counter and never conflates with finding count.
"""
from __future__ import annotations

from typing import Any, Dict, List


def _safe_int(obj: Any, default: int = 0) -> int:
    if obj is None:
        return default
    try:
        return int(obj)
    except Exception:
        try:
            return len(obj)
        except Exception:
            return default


def _count_by(outcomes: List[Dict[str, Any]], key: str, value: str) -> int:
    return sum(1 for o in outcomes
               if (o.get(key) or "").lower() == value.lower())


def benchmark_diagnostics(state) -> Dict[str, Any]:
    """Return the full diagnostic dict for a mission ``state``."""

    steps = list(getattr(state, "steps", []) or [])
    outcomes = list(getattr(state, "execution_outcomes", []) or [])
    findings = list(getattr(state, "findings", []) or [])
    confirmed_findings = list(getattr(state, "confirmed_findings", []) or [])
    evidence_items = list(getattr(state, "evidence_items", []) or [])
    hypotheses = list(getattr(state, "hypotheses", []) or [])
    hypotheses_v2 = list(getattr(state, "hypotheses_v2", []) or [])
    observations = list(getattr(state, "observations", []) or [])
    failed_commands = list(getattr(state, "failed_commands", []) or [])
    validation_results = list(getattr(state, "validation_results", []) or [])
    validation_results_v2 = list(getattr(state, "validation_results_v2", []) or [])

    # Task queue counters — read from the canonical ``mission_queue``
    # field (NOT ``task_queue``, which never existed on MissionState).
    queue = getattr(state, "mission_queue", None)
    if queue is None:
        # Back-compat fallback for legacy test doubles that set
        # ``state.task_queue`` instead.
        queue = getattr(state, "task_queue", None)
    try:
        queue_counts = queue.counts() if queue else {}
    except Exception:
        try:
            tasks = queue.all_tasks() if queue else []
            queue_counts = {
                "pending": sum(1 for t in tasks
                               if str(getattr(t.status, "value", t.status)) == "pending"),
                "ready": sum(1 for t in tasks
                             if str(getattr(t.status, "value", t.status)) == "pending"),
                "running": sum(1 for t in tasks
                               if str(getattr(t.status, "value", t.status)) == "running"),
                "success": sum(1 for t in tasks
                               if str(getattr(t.status, "value", t.status)) == "success"),
                "failed": sum(1 for t in tasks
                              if str(getattr(t.status, "value", t.status)) == "failed"),
                "blocked": sum(1 for t in tasks
                               if str(getattr(t.status, "value", t.status)) == "blocked"),
            }
        except Exception:
            queue_counts = {}
    duplicate_tasks = 0

    # Failure class counters — read both the new taxonomy values AND
    # the legacy alias names so the diagnostic stays stable across
    # both code paths.
    tool_usage = (
        _count_by(outcomes, "failure_type", "TOOL_USAGE_ERROR")
        + _count_by(outcomes, "failure_type", "INVALID_ARGUMENT")
        + _count_by(outcomes, "failure_type", "INVALID_COMMAND")
    )
    tool_runtime = (
        _count_by(outcomes, "failure_type", "TOOL_RUNTIME_ERROR")
        + _count_by(outcomes, "failure_type", "TOOL_ERROR")
        + _count_by(outcomes, "failure_type", "TOOL_FAILURE")
    )
    compat = (
        _count_by(outcomes, "failure_type", "TOOL_COMPATIBILITY_REJECTED")
    )
    policy = (
        _count_by(outcomes, "failure_type", "TOOL_POLICY_DENIED")
        + _count_by(outcomes, "failure_type", "POLICY_DENIED")
        + _count_by(outcomes, "failure_type", "HITL_REJECTED")
        + _count_by(outcomes, "failure_type", "HITL_TIMEOUT")
        + _count_by(outcomes, "failure_type", "SSRF_DENIED")
        + _count_by(outcomes, "failure_type", "PATH_DENIED")
    )
    missing_tools = (
        _count_by(outcomes, "failure_type", "TOOL_NOT_INSTALLED")
    )

    # Finding counts by validation status.
    confirmed_n = (
        sum(1 for f in findings
            if getattr(f, "validation_status", "") == "confirmed")
        + len(confirmed_findings)
    )
    suspected_n = sum(1 for f in findings
                      if getattr(f, "validation_status", "") == "suspected")
    rejected_n = sum(1 for f in findings
                     if getattr(f, "validation_status", "") == "rejected")
    false_positives = rejected_n + len(getattr(state, "false_positives", []) or [])
    inconclusive = (
        suspected_n
        + len(getattr(state, "inconclusive_results", []) or [])
    )

    # Hypothesis counts.
    proposed_n = sum(1 for h in (hypotheses + hypotheses_v2)
                     if getattr(h, "status", "PROPOSED") in
                     ("PROPOSED", "active", "candidate"))
    confirmed_h_n = sum(1 for h in (hypotheses + hypotheses_v2)
                         if getattr(h, "status", "") in
                         ("CONFIRMED", "confirmed"))
    rejected_h_n = sum(1 for h in (hypotheses + hypotheses_v2)
                        if getattr(h, "status", "") in
                        ("REJECTED", "refuted", "rejected"))

    # Score pass-through. ``objective_scores`` is now a Pydantic model
    # (Fix #1) so attribute access works directly — no dict lookups.
    scores = getattr(state, "objective_scores", None)
    proof_markers = [
        (m.value if hasattr(m, "value") else str(m))
        for m in (getattr(state, "proof_markers", []) or [])
    ]

    def _score(name: str) -> float:
        if scores is None:
            return 0.0
        try:
            return float(getattr(scores, name, 0.0) or 0.0)
        except Exception:
            return 0.0

    # ARCHITECTURE (RULE 6 / Rule R): the score mutation log is the
    # auditable trail of which production event moved which score.
    score_events = list(getattr(state, "score_events", []) or [])
    score_mutation_count = len(score_events)
    score_mutation_dimensions = sorted({
        e.get("dimension") for e in score_events if e.get("dimension")
    })
    # Count by dimension for the dashboard.
    score_mutation_breakdown: Dict[str, int] = {}
    for ev in score_events:
        d = ev.get("dimension") or "unknown"
        score_mutation_breakdown[d] = score_mutation_breakdown.get(d, 0) + 1
    # Detect exploit-delta events: any score_event with dimension
    # "exploitation_score" whose delta is > 0 must be backed by a
    # validator_confirmed payload (RULE 6: the only path to bump
    # exploitation is a proof-grade validator).
    exploit_score_events = [
        e for e in score_events
        if e.get("dimension") == "exploitation_score" and (e.get("delta") or 0) > 0
    ]
    validator_backed_exploit_bumps = sum(
        1 for e in exploit_score_events
        if (e.get("source") or "").startswith("validator:")
    )

    # Premature termination counter
    premature = 0
    sr = getattr(state, "stopped_reason", "") or ""
    if sr == "plateau":
        # Invariant: plateau only fires when READY tasks == 0 AND
        # original plan is exhausted. We can't directly check the
        # invariant here, but we expose the counter for the test harness.
        ready = queue_counts.get("ready") or 0
        if ready > 0:
            premature += 1

    out: Dict[str, Any] = {
        # ``original_plan_size`` is now an int, so just cast it.
        "initial_plan_size": _safe_int(
            getattr(state, "original_plan_size", None), default=len(steps)),
        "ready_tasks": queue_counts.get("ready", 0),
        "running_tasks": queue_counts.get("running", 0),
        "completed_tasks": queue_counts.get("succeeded", 0),
        "failed_tasks": queue_counts.get("failed", 0),
        "blocked_tasks": queue_counts.get("blocked", 0),
        "superseded_tasks": queue_counts.get("superseded", 0),
        "duplicate_tasks": duplicate_tasks,

        "tool_usage_errors": tool_usage,
        "tool_runtime_errors": tool_runtime,
        "compatibility_rejections": compat,
        "policy_denials": policy,
        "missing_tools": missing_tools,

        "observations": len(observations),
        "observation_clusters": len(getattr(state, "observation_clusters", []) or []),
        "evidence_items": len(evidence_items),
        "hypotheses": len(hypotheses) + len(hypotheses_v2),
        "validation_tasks": len(validation_results) + len(validation_results_v2),
        "validated_findings": confirmed_n,
        "suspected_findings": suspected_n,
        "rejected_findings": rejected_n,
        "false_positives": false_positives,
        "inconclusive_results": inconclusive,
        "validated_results": len(validation_results) + len(validation_results_v2),
        "failed_commands": len(failed_commands),

        "reachability_score": _score("reachability_score"),
        "recon_score": _score("recon_score"),
        "enumeration_score": _score("enumeration_score"),
        "attack_surface_score": _score("attack_surface_score"),
        "validation_score": _score("validation_score"),
        "exploitation_score": _score("exploitation_score"),
        "evidence_score": _score("evidence_score"),
        "hypothesis_score": _score("hypothesis_score"),

        "proof_markers": proof_markers,
        "score_mutation_count": score_mutation_count,
        "score_mutation_dimensions": score_mutation_dimensions,
        "score_mutation_breakdown": score_mutation_breakdown,
        "validator_backed_exploit_bumps": validator_backed_exploit_bumps,
        "hypothesis_count": sum(1 for h in (hypotheses + hypotheses_v2)
                                if getattr(h, "hypothesis_status", "open")
                                not in ("closed", "disproven")),
        "task_records": len(getattr(state, "task_records", {}) or {}),
        "task_retries": sum(
            int(v.get("attempts_used", 0))
            for v in (getattr(state, "retry_policy", {}) or {}).values()
        ),
        "validator_results": len(getattr(state, "validator_results", []) or []),
        "duplicate_planning_blocked": 0,  # populated by queue metrics
        "plateau_blocked_count": int(getattr(state, "plateau_blocked_count", 0) or 0),
        "premature_termination_count": premature,
        "stopped_reason": sr,
        "actual_stop_reason": getattr(state, "actual_stop_reason", "") or "",
        "iteration": getattr(state, "iteration", 0) or 0,
        "executed_steps": sum(1 for s in steps if getattr(s, "status", "") in ("done", "failed")),
    }

    # ── AegisScore Section 10/17 — separated counters ──
    # The legacy block above is preserved byte-for-byte. The AegisScore
    # additions live in a NESTED dict so existing tests / dashboards
    # that only look at the top-level keys are unaffected. New
    # consumers should consult ``aegis_telemetry`` which separates
    # evidence-fact count from finding count by design.
    try:
        from app.nexus.telemetry import aggregate as _telemetry_aggregate
        aegis: Dict[str, Any] = _telemetry_aggregate(state) or {}
    except Exception:
        aegis = {}
    out["aegis_telemetry"] = aegis
    out["finding_count"] = aegis.get("finding_count", len(findings))
    out["confirmed_finding_count"] = aegis.get("confirmed_finding_count", confirmed_n)
    out["evidence_fact_count"] = aegis.get("evidence_fact_count", len(evidence_items))
    return out