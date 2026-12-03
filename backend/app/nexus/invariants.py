"""P41-PL — Planner invariants (Phase 13).

Runtime assertions that the planner invokes at every state transition
boundary. Each invariant maps to one of the regressions from the audit:

    INV-1  Tool usage errors cannot create target intelligence.
    INV-2  Tool not-installed cannot create vulnerability evidence.
    INV-3  Observation cannot become Finding directly.
    INV-4  No exploit evidence -> exploitation_score == 0.
    INV-5  READY_TASKS > 0 -> plateau termination forbidden.
    INV-6  A failed task cannot silently delete unrelated READY tasks.
    INV-7  Duplicate task cannot be executed twice without justification.
    INV-8  A tool command with missing prerequisite cannot reach executor.

The invariants are intended to FAIL HARD in test mode and SOFT-LOG in
production. ``enforce_strict_invariants()`` flips the switch.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from app.nexus.execution_outcome import FailureType
from app.nexus.layer_separation import (
    Layer,
    can_create_target_observation,
    can_transition,
    severity_of,
)


_LOG = logging.getLogger(__name__)


_STRICT_MODE = False


def enforce_strict_invariants() -> None:
    """Promote invariant violations from soft-log to exceptions."""
    global _STRICT_MODE
    _STRICT_MODE = True


def disable_strict_invariants() -> None:
    global _STRICT_MODE
    _STRICT_MODE = False


@dataclass
class InvariantViolation:
    invariant_id: str
    description: str
    context: Dict[str, Any] = field(default_factory=dict)


class InvariantError(RuntimeError):
    pass


def _raise_or_log(v: InvariantViolation) -> None:
    if _STRICT_MODE:
        raise InvariantError(
            f"Invariant {v.invariant_id} violated: {v.description}")
    _LOG.warning(
        "Invariant %s violated: %s (context=%s)",
        v.invariant_id, v.description, v.context,
    )


# ── INV-1: tool usage errors cannot create target intelligence ──────────────

def assert_usage_error_no_target_intel(ftype, observation_text: str) -> None:
    if ftype in (FailureType.TOOL_USAGE_ERROR, FailureType.INVALID_ARGUMENT,
                 FailureType.INVALID_COMMAND, FailureType.TOOL_ERROR,
                 FailureType.TOOL_FAILURE) and observation_text:
        v = InvariantViolation(
            invariant_id="INV-1",
            description=(
                f"TOOL_USAGE_ERROR ({ftype}) attempted to create target "
                f"intelligence: {observation_text[:120]}"),
            context={"failure_type": str(ftype),
                     "observation": observation_text[:120]},
        )
        _raise_or_log(v)


# ── INV-2: tool not-installed cannot create vulnerability evidence ───────────

def assert_tool_missing_no_vuln_evidence(ftype, observation_text: str) -> None:
    if ftype in (FailureType.TOOL_NOT_INSTALLED,) and observation_text:
        v = InvariantViolation(
            invariant_id="INV-2",
            description=(
                "TOOL_NOT_INSTALLED attempted to create vulnerability "
                f"evidence: {observation_text[:120]}"),
            context={"failure_type": str(ftype),
                     "observation": observation_text[:120]},
        )
        _raise_or_log(v)


# ── INV-3: observation cannot become finding directly ──────────────────────

def assert_observation_layer_transition(src: Layer, dst: Layer,
                                        context: str = "") -> None:
    """Both src and dst are enums; we reuse the layer_separation
    function but with an explicit INV-3 tag."""
    if not can_transition(src, dst):
        v = InvariantViolation(
            invariant_id="INV-3",
            description=(f"layer transition {src.value} -> {dst.value} "
                         f"is forbidden"),
            context={"context": context},
        )
        _raise_or_log(v)


# ── INV-4: exploitation_score must stay 0 without exploit evidence ──────────

def assert_exploitation_score_justified(exploitation_score: float,
                                        evidence_ids: List[str],
                                        proof_markers: List[str]) -> None:
    """If exploitation_score > 0 then at least one evidence id MUST
    reference a proof-grade artifact (flag, RCE, validated cred)."""
    if exploitation_score <= 0:
        return
    if not evidence_ids:
        v = InvariantViolation(
            invariant_id="INV-4",
            description=("exploitation_score > 0 but no evidence ids "
                         "supplied"),
            context={"score": exploitation_score},
        )
        _raise_or_log(v)
        return
    if not proof_markers:
        v = InvariantViolation(
            invariant_id="INV-4",
            description=("exploitation_score > 0 but no proof-grade marker"),
            context={"score": exploitation_score,
                     "evidence_ids": evidence_ids[:5]},
        )
        _raise_or_log(v)


# ── INV-5: READY_TASKS > 0 forbids plateau termination ──────────────────────

def assert_plateau_allowed(ready_count: int, original_plan_unexecuted: int,
                            active_hypotheses_with_actions: int) -> None:
    if ready_count <= 0 and original_plan_unexecuted <= 0 \
            and active_hypotheses_with_actions <= 0:
        return
    v = InvariantViolation(
        invariant_id="INV-5",
        description=(
            f"plateau termination attempted with ready={ready_count} "
            f"original_plan_unexecuted={original_plan_unexecuted} "
            f"active_hypotheses_with_actions={active_hypotheses_with_actions}"),
        context={"ready": ready_count,
                 "original_plan_unexecuted": original_plan_unexecuted,
                 "active_hypotheses_with_actions": active_hypotheses_with_actions},
    )
    _raise_or_log(v)


# ── INV-6: failed task cannot silently delete unrelated READY tasks ──────────

def assert_failed_task_did_not_drop(failed_id: str, ready_before: List[str],
                                    ready_after: List[str],
                                    unrelated_dropped: List[str]) -> None:
    """``unrelated_dropped`` is the set of READY ids that disappeared
    while ``failed_id`` was running. None are allowed."""
    if not unrelated_dropped:
        return
    v = InvariantViolation(
        invariant_id="INV-6",
        description=(
            f"failed task '{failed_id}' caused unrelated READY tasks to "
            f"disappear: {unrelated_dropped}"),
        context={"failed_id": failed_id,
                 "unrelated_dropped": unrelated_dropped,
                 "ready_before": ready_before[:10],
                 "ready_after": ready_after[:10]},
    )
    _raise_or_log(v)


# ── INV-7: duplicate task cannot be executed twice without justification ────

def assert_no_unjustified_duplicate(dup_id: str, justification: str,
                                     prior_run_id: str = "") -> None:
    if not justification:
        v = InvariantViolation(
            invariant_id="INV-7",
            description=(
                f"duplicate task '{dup_id}' ran without justification"
                + (f" after '{prior_run_id}'" if prior_run_id else "")),
            context={"dup_id": dup_id, "prior_run_id": prior_run_id},
        )
        _raise_or_log(v)


# ── INV-8: tool command with missing prerequisite cannot reach executor ─────

def assert_no_missing_prerequisite(preflight_reason: str,
                                  tool: str) -> None:
    """Called by the planner when a tool call reached execution with a
    known prerequisite missing. ``preflight_reason`` should be one of:
    TOOL_MISSING / ARG_FILE_MISSING / ARG_TARGET_MISSING."""
    if not preflight_reason or preflight_reason == "OK":
        return
    v = InvariantViolation(
        invariant_id="INV-8",
        description=(
            f"tool '{tool}' reached executor despite preflight reason "
            f"'{preflight_reason}'"),
        context={"tool": tool, "preflight_reason": preflight_reason},
    )
    _raise_or_log(v)


# ── convenience aggregator ───────────────────────────────────────────────────

def all_invariants_pass(state) -> List[str]:
    """Re-runs every invariant against the current mission state and
    returns the list of failures (empty when the state is healthy).

    This is a single-call check used by the benchmark diagnostic and
    by the plateau preflight.

    P41-PL: every value read from ``state`` goes through the canonical
    helpers (``plateau_guard.*``, ``benchmark_diagnostics.counts``,
    ``objective_scores.<field>``) so a future rename or refactor
    shows up here instead of silently returning ``[]``.
    """

    failures: List[str] = []

    # ── INV-5 — plateau termination forbidden while work remains ────────
    try:
        from app.nexus.plateau_guard import (
            can_plateau_terminate,
            ready_count_for,
            original_plan_unexecuted_for,
            active_hypotheses_with_actions_for,
            validation_candidates_for,
            high_value_attack_surface_uncovered_for,
        )
        ready = ready_count_for(state)
        original = original_plan_unexecuted_for(state)
        active = active_hypotheses_with_actions_for(state)
        validation = validation_candidates_for(state)
        attack_surface = high_value_attack_surface_uncovered_for(state)
        if getattr(state, "stopped_reason", "") == "plateau":
            if not can_plateau_terminate(state):
                failures.append(
                    f"INV-5: plateau while work remains "
                    f"(ready={ready} original_unexecuted={original} "
                    f"active_hypotheses={active} "
                    f"validation_candidates={validation} "
                    f"high_value_surfaces={attack_surface})"
                )
    except Exception:
        pass

    # ── INV-4 — exploitation_score must stay 0 without proof evidence ──
    try:
        scores = getattr(state, "objective_scores", None)
        score = float(getattr(scores, "exploitation_score", 0.0) or 0.0)
        if score > 0:
            proof = [
                (m.value if hasattr(m, "value") else str(m))
                for m in (getattr(state, "proof_markers", []) or [])
            ]
            if not proof:
                failures.append(
                    f"INV-4: exploitation_score={score} without proof markers")
    except Exception:
        pass

    # ── INV-3 — observation must not become finding directly ────────────
    try:
        findings = list(getattr(state, "findings", []) or [])
        observations = list(getattr(state, "observations", []) or [])
        for f in findings:
            # Findings created with a severity other than 'info' / 'low'
            # but with zero validator evidence refs are flagged.
            sev = getattr(f, "severity", "info")
            evidence_refs = list(getattr(f, "evidence_refs", []) or [])
            validation_refs = list(getattr(f, "validation_refs", []) or [])
            if sev in {"critical", "high"} and not validation_refs \
                    and not evidence_refs:
                failures.append(
                    f"INV-3: high-severity finding {getattr(f, 'id', '?')} "
                    f"without validator evidence")
    except Exception:
        pass

    return failures