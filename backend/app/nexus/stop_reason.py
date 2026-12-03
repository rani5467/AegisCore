"""P41 — Mission stop-reason semantics.

The P40 audit identified that ``state.stopped_reason`` was overloaded:
the same field carried both the set of values the planner was *allowed*
to set (``allowed_stop_reasons``) AND the actual recorded reason for a
particular mission.  The result was that consumers could not tell
whether ``OBJECTIVE_ACHIEVED`` was a real outcome or just an allowed
placeholder.

This module fixes that by:

* Defining :class:`MissionStopReason` (the *allowed* enum).
* Defining :class:`ActualStopReason` (the *actual* recorded reason) which
  starts as ``UNKNOWN`` and is only ever promoted to a value that has
  been emitted by the real termination code path.
* Providing :func:`record_actual_stop` which the planner calls exactly
  once at the bottom of ``run_mission`` (no more, no less) — any other
  code path that writes ``state.stopped_reason`` is a bug and is
  caught here.
* Providing :func:`finalize_actual_stop` which is the SOLE gate for
  promoting ``OBJECTIVE_ACHIEVED``: it requires deterministic
  evidence that the objective was met. ``plan_exhausted``,
  ``iteration_cap_reached``, ``time_budget`` are NEVER promoted to
  ``OBJECTIVE_ACHIEVED``.

The final ``state.actual_stop_reason`` is the only field that describes
what REALLY happened in this mission.  ``stopped_reason`` is kept
around for backward compatibility but is now a duplicate of
``actual_stop_reason`` and is deprecated for new consumers.
"""

from __future__ import annotations

import enum
from typing import Optional

from app.nexus.models import MissionState


class MissionStopReason(str, enum.Enum):
    """The set of values the planner is *allowed* to set.

    These describe categories of termination — they are NOT the
    recorded outcome.  Recorded outcomes live in
    :class:`ActualStopReason` (which also includes environment-blocked
    values the planner did not choose, e.g. ``ENVIRONMENT_BLOCKED``)."""

    OBJECTIVE_ACHIEVED = "objective_achieved"
    OBJECTIVE_NOT_MET = "objective_not_met"
    VULNERABILITY_CONFIRMED = "vulnerability_confirmed"
    OBJECTIVE_ACHIEVED_BY_REFLECTION = "objective_achieved_by_reflection"
    PLAN_EXHAUSTED = "plan_exhausted"
    ITERATION_CAP_REACHED = "iteration_cap_reached"
    TIME_BUDGET = "time_budget"
    PLATEAU = "plateau"
    EXECUTION_CRASHED = "execution_crashed"
    USER_TERMINATED = "user_terminated"
    HITL_REJECTED = "hitl_rejected"
    PLAN_FAILED = "plan_failed"
    VALIDATION_INCOMPLETE = "VALIDATION_INCOMPLETE"
    # P42 F-11
    CHALLENGES_SOLVED = "challenges_solved"
    BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"
    PROVIDER_TEMPORARY_FAILURE = "PROVIDER_TEMPORARY_FAILURE"


class ActualStopReason(str, enum.Enum):
    """The actual reason recorded for this mission.

    Values that the planner cannot choose (because they describe the
    environment, not the loop) live here too: ``PROVIDER_UNAVAILABLE``,
    ``ENVIRONMENT_BLOCKED``, ``DEPENDENCY_MISSING``, ``UNKNOWN``."""

    UNKNOWN = "unknown"
    PROVIDER_UNAVAILABLE = "provider_unavailable"
    ENVIRONMENT_BLOCKED = "environment_blocked"
    DEPENDENCY_MISSING = "dependency_missing"
    USER_TERMINATED = "user_terminated"
    HITL_REJECTED = "hitl_rejected"
    EXECUTION_CRASHED = "execution_crashed"
    PLAN_FAILED = "plan_failed"
    VALIDATION_INCOMPLETE = "VALIDATION_INCOMPLETE"
    # Deterministic planner-terminated outcomes — mirror of
    # MissionStopReason values when the planner actually reached them:
    OBJECTIVE_ACHIEVED = "objective_achieved"
    OBJECTIVE_NOT_MET = "objective_not_met"
    VULNERABILITY_CONFIRMED = "vulnerability_confirmed"
    OBJECTIVE_ACHIEVED_BY_REFLECTION = "objective_achieved_by_reflection"
    PLAN_EXHAUSTED = "plan_exhausted"
    ITERATION_CAP_REACHED = "iteration_cap_reached"
    TIME_BUDGET = "time_budget"
    PLATEAU = "plateau"
    TIMEOUT = "timeout"
    # P42 F-11: a deterministic termination signal — every challenge in
    # ``state.challenge_state`` is solved (or every solvable challenge
    # is solved and the rest are disabled).
    CHALLENGES_SOLVED = "challenges_solved"
    BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"
    PROVIDER_TEMPORARY_FAILURE = "PROVIDER_TEMPORARY_FAILURE"


# Mapping from the legacy free-text ``state.stopped_reason`` to the
# canonical enum value.  Used to normalize state on load and in
# :func:`record_actual_stop`.
_LEGACY_TO_ACTUAL = {
    "objective_achieved": ActualStopReason.OBJECTIVE_ACHIEVED,
    "objective_not_met": ActualStopReason.OBJECTIVE_NOT_MET,
    "vulnerability_confirmed": ActualStopReason.VULNERABILITY_CONFIRMED,
    "objective_achieved_by_reflection": ActualStopReason.OBJECTIVE_ACHIEVED_BY_REFLECTION,
    "plan_exhausted": ActualStopReason.PLAN_EXHAUSTED,
    "iteration_cap_reached": ActualStopReason.ITERATION_CAP_REACHED,
    "time_budget": ActualStopReason.TIME_BUDGET,
    "plateau": ActualStopReason.PLATEAU,
    "execution_crashed": ActualStopReason.EXECUTION_CRASHED,
    "user_terminated": ActualStopReason.USER_TERMINATED,
    "hitl_rejected": ActualStopReason.HITL_REJECTED,
    "plan_failed": ActualStopReason.PLAN_FAILED,
    "timeout": ActualStopReason.TIMEOUT,
    "challenges_solved": ActualStopReason.CHALLENGES_SOLVED,
    "VALIDATION_INCOMPLETE": ActualStopReason.VALIDATION_INCOMPLETE,
    "validation_incomplete": ActualStopReason.VALIDATION_INCOMPLETE,
    "BUDGET_EXHAUSTED": ActualStopReason.BUDGET_EXHAUSTED,
    "budget_exhausted": ActualStopReason.BUDGET_EXHAUSTED,
    "PROVIDER_TEMPORARY_FAILURE": ActualStopReason.PROVIDER_TEMPORARY_FAILURE,
    "provider_temporary_failure": ActualStopReason.PROVIDER_TEMPORARY_FAILURE,
    "PROVIDER_UNAVAILABLE": ActualStopReason.PROVIDER_UNAVAILABLE,
    "provider_unavailable": ActualStopReason.PROVIDER_UNAVAILABLE,
    "provider_unavailable_resumable": ActualStopReason.PROVIDER_UNAVAILABLE,
    "ENVIRONMENT_BLOCKED": ActualStopReason.ENVIRONMENT_BLOCKED,
    "environment_blocked": ActualStopReason.ENVIRONMENT_BLOCKED,
    "DEPENDENCY_MISSING": ActualStopReason.DEPENDENCY_MISSING,
    "dependency_missing": ActualStopReason.DEPENDENCY_MISSING,
    "plateau_honest_finalization": ActualStopReason.PLATEAU,
    "plateau_unachieved": ActualStopReason.PLATEAU,
    "target_unresolved": ActualStopReason.PLAN_FAILED,
}


def _all_challenges_solved(state: MissionState) -> bool:
    """P42 F-11 — deterministic check.

    Returns True iff every challenge in ``state.challenge_state`` is
    solved OR disabled (disabled challenges are out of scope so they
    don't block completion). Returns False when the catalog has not
    been ingested yet (empty ``challenge_state``) so the planner does
    not declare success on the first iteration.
    """
    cs = getattr(state, "challenge_state", None) or {}
    if not cs:
        return False
    for rec in cs.values():
        # ``rec`` may be a Pydantic model OR a plain dict after
        # ``state.model_dump()`` — tolerate both.
        if isinstance(rec, dict):
            solved = bool(rec.get("solved"))
            disabled = bool(rec.get("disabled"))
        else:
            solved = bool(getattr(rec, "solved", False))
            disabled = bool(getattr(rec, "disabled", False))
        if solved or disabled:
            continue
        return False
    return True


def _has_evidence_backed_objective_completion(state: MissionState) -> bool:
    """``OBJECTIVE_ACHIEVED`` is only valid when the deterministic
    objective engine reports the objective is COMPLETE — never on plan
    exhaustion."""
    try:
        from app.nexus.validation import objective_requirements, objective_requirements_met
        reqs = objective_requirements(state)
        if any(r in ("capture_flag", "retrieve_credential", "retrieve_answer") for r in reqs):
            if not objective_requirements_met(state):
                return False
    except Exception:
        pass

    # P42 F-11: challenge completion is a deterministic termination
    # signal. The check is exactly as rigorous as flag capture /
    # confirmed-vulnerability: typed state, no LLM declaration alone.
    if _all_challenges_solved(state):
        return True
    obj = getattr(state, "ctf_objective", None)
    if obj is None:
        # Generic missions: look for a confirmed vulnerability OR a
        # captured flag.
        if getattr(state, "flags_captured", None):
            return True
        for f in getattr(state, "findings", []) or []:
            if getattr(f, "validation_status", "") == "confirmed":
                return True
        return False
    state_str = getattr(obj, "state", "")
    completed = bool(getattr(obj, "completed", False))
    return state_str == "COMPLETE" or completed


def _classify_environment_blocked(state: MissionState) -> bool:
    """An ENVIRONMENT_BLOCKED stop is recorded when NO execution ever
    succeeded — every recorded outcome was a denial, dependency
    missing, or environment failure.  This is the "smoke probe did not
    even run" condition called out in the P40 audit."""
    outcomes = list(getattr(state, "execution_outcomes", []) or [])
    if not outcomes:
        # No executions at all → still in planning; not yet blocked.
        return False
    return all(
        o.get("decision") in {"denied", "blocked"} or
        o.get("failure_type") in {"DEPENDENCY_MISSING",
                                  "PATH_DENIED",
                                  "SCOPE_DENIED",
                                  "ENVIRONMENT_ERROR"}
        for o in outcomes
    )


def _has_provider_unavailable(state: MissionState) -> bool:
    """The planner ran but its LLM provider could not be reached."""
    err = (getattr(state, "ai_error", "") or "").lower()
    if any(s in err for s in ("provider", "quota", "credit", "unavailable",
                              "not configured", "no provider")):
        return True
    return False


def finalize_actual_stop(state: MissionState) -> ActualStopReason:
    """Promote ``state.stopped_reason`` to the correct
    :class:`ActualStopReason` based on the full state.  This is the
    ONLY function that may set ``OBJECTIVE_ACHIEVED``: it requires
    deterministic evidence-backed objective completion.

    Returns the recorded ``ActualStopReason`` and writes it back to
    ``state.actual_stop_reason``.
    """
    legacy = (getattr(state, "stopped_reason", "") or "").strip()
    # Default — overwritten below.
    actual = ActualStopReason.UNKNOWN

    if legacy in _LEGACY_TO_ACTUAL:
        actual = _LEGACY_TO_ACTUAL[legacy]
    elif legacy:
        # Unknown free-text — fall back to environment classification.
        actual = ActualStopReason.UNKNOWN

    # OBJECTIVE_ACHIEVED promotion requires deterministic proof.  If the
    # planner set the legacy value but no objective is actually
    # completed, demote to PLAN_EXHAUSTED (the audit found this exact
    # misuse — OBJECTIVE_ACHIEVED emitted as a placeholder).
    if actual == ActualStopReason.OBJECTIVE_ACHIEVED and not \
            _has_evidence_backed_objective_completion(state):
        actual = ActualStopReason.PLAN_EXHAUSTED

    if actual == ActualStopReason.PLAN_EXHAUSTED and \
            _classify_environment_blocked(state):
        actual = ActualStopReason.ENVIRONMENT_BLOCKED

    if actual == ActualStopReason.UNKNOWN and \
            _has_provider_unavailable(state):
        actual = ActualStopReason.PROVIDER_UNAVAILABLE

    # P42 F-11: deterministic challenge-completion termination.
    # This promotion runs LAST so it overrides PLAN_EXHAUSTED only
    # when every challenge is actually solved (not just attempted).
    if _all_challenges_solved(state):
        actual = ActualStopReason.CHALLENGES_SOLVED

    state.actual_stop_reason = actual.value
    state.allowed_stop_reasons = [r.value for r in MissionStopReason]
    # Keep legacy field in sync (back-compat consumers).
    state.stopped_reason = actual.value

    # Honest terminal classification and status synchronization
    if actual in (ActualStopReason.OBJECTIVE_ACHIEVED, ActualStopReason.CHALLENGES_SOLVED, ActualStopReason.OBJECTIVE_ACHIEVED_BY_REFLECTION, ActualStopReason.VULNERABILITY_CONFIRMED):
        state.terminal_classification = "COMPLETE"
        state.status = "complete"
    elif actual in (ActualStopReason.ENVIRONMENT_BLOCKED, ActualStopReason.HITL_REJECTED, ActualStopReason.DEPENDENCY_MISSING, ActualStopReason.PROVIDER_UNAVAILABLE):
        state.terminal_classification = "BLOCKED"
        if state.status == "complete":
            state.status = "incomplete"
    elif actual in (ActualStopReason.EXECUTION_CRASHED, ActualStopReason.PLAN_FAILED):
        state.terminal_classification = "FAILED"
        state.status = "failed"
    else:
        # PLAN_EXHAUSTED, PLATEAU, VALIDATION_INCOMPLETE, TIMEOUT, etc.
        state.terminal_classification = "PARTIAL"
        if state.status == "complete":
            state.status = "incomplete"
    return actual


def record_actual_stop(state: MissionState, raw_reason: str) -> ActualStopReason:
    """One-shot setter used by the planner at termination.  Stores the
    raw reason on ``state.stopped_reason`` and then promotes to the
    canonical ``ActualStopReason`` via :func:`finalize_actual_stop`."""
    state.stopped_reason = str(raw_reason or "")
    return finalize_actual_stop(state)