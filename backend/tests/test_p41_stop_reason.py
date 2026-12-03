"""P41 — Mission stop-reason semantics.

Locks the contract that ``actual_stop_reason`` (the *real* recorded
reason) and ``allowed_stop_reasons`` (the *allowed* enum) are
distinct, and that ``OBJECTIVE_ACHIEVED`` is only ever recorded when
the deterministic objective engine reports the objective as COMPLETE.
"""

import pytest

from app.nexus.models import MissionState, CTFObjective, EvidenceItem, Finding
from app.nexus.stop_reason import (
    ActualStopReason,
    MissionStopReason,
    finalize_actual_stop,
    record_actual_stop,
)


def _empty_state():
    return MissionState(goal="test", target="127.0.0.1")


def test_finalize_records_unknown_for_empty_state():
    s = _empty_state()
    out = finalize_actual_stop(s)
    assert out == ActualStopReason.UNKNOWN
    assert s.actual_stop_reason == "unknown"
    assert "objective_achieved" in s.allowed_stop_reasons


def test_finalize_demotes_objective_achieved_without_evidence():
    """The P40 audit bug: planner sets ``stopped_reason=objective_achieved``
    as a placeholder when the loop just runs out of iterations.  The
    finalizer must demote this to ``PLAN_EXHAUSTED`` because no
    objective is actually completed."""
    s = _empty_state()
    s.iteration = 25
    s.steps = []
    s.stopped_reason = "objective_achieved"
    out = finalize_actual_stop(s)
    assert out == ActualStopReason.PLAN_EXHAUSTED
    assert s.actual_stop_reason == "plan_exhausted"


def test_finalize_promotes_objective_achieved_when_ctf_objective_complete():
    s = _empty_state()
    s.ctf_objective = CTFObjective(
        objective_id="o1",
        objective_type="FLAG_CAPTURE",
        mission_goal="test",
        target="127.0.0.1",
        state="COMPLETE",
        completed=True,
    )
    s.flags_captured = ["flag{abc}"]
    s.stopped_reason = "objective_achieved"
    out = finalize_actual_stop(s)
    assert out == ActualStopReason.OBJECTIVE_ACHIEVED
    assert s.actual_stop_reason == "objective_achieved"


def test_finalize_promotes_objective_achieved_when_finding_confirmed():
    s = _empty_state()
    s.findings = [Finding(
        id="f1", title="XSS",
        affected_asset="http://127.0.0.1",
        severity="high",
        confidence=0.9,
        validation_status="confirmed",
    )]
    s.stopped_reason = "objective_achieved"
    out = finalize_actual_stop(s)
    assert out == ActualStopReason.OBJECTIVE_ACHIEVED


def test_finalize_classifies_environment_blocked_when_all_outcomes_denied():
    s = _empty_state()
    s.iteration = 1
    s.execution_outcomes = [
        {"decision": "denied", "failure_type": "DEPENDENCY_MISSING",
         "tool": "ffuf", "argv": ["ffuf"]},
        {"decision": "denied", "failure_type": "DEPENDENCY_MISSING",
         "tool": "gobuster", "argv": ["gobuster"]},
    ]
    s.stopped_reason = "plan_exhausted"
    out = finalize_actual_stop(s)
    assert out == ActualStopReason.ENVIRONMENT_BLOCKED


def test_finalize_classifies_provider_unavailable_from_ai_error():
    s = _empty_state()
    s.ai_error = "All configured providers failed: gemini quota exhausted"
    s.stopped_reason = ""
    out = finalize_actual_stop(s)
    assert out == ActualStopReason.PROVIDER_UNAVAILABLE


def test_finalize_preserves_known_values():
    s = _empty_state()
    s.stopped_reason = "time_budget"
    out = finalize_actual_stop(s)
    assert out == ActualStopReason.TIME_BUDGET


def test_record_actual_stop_is_canonical_path():
    s = _empty_state()
    s.execution_outcomes = []
    out = record_actual_stop(s, "plan_exhausted")
    assert out == ActualStopReason.PLAN_EXHAUSTED
    assert s.stopped_reason == "plan_exhausted"
    assert s.actual_stop_reason == "plan_exhausted"


def test_actual_stop_reason_appears_in_persisted_state():
    from app.services import mission_persistence
    s = _empty_state()
    s.stopped_reason = "time_budget"
    finalize_actual_stop(s)
    final = s.model_dump()
    final["actual_stop_reason"] = s.actual_stop_reason
    final["allowed_stop_reasons"] = s.allowed_stop_reasons
    mid = mission_persistence.persist_final_state("admin", final)
    assert mid is not None
    row = mission_persistence.get_mission(mid)
    assert row is not None
    assert row["stopped_reason"] == "time_budget"
    state = row["state"]
    assert state["actual_stop_reason"] == "time_budget"
    assert "objective_achieved" in state["allowed_stop_reasons"]


def test_mission_stop_reason_enum_is_complete():
    """The allowed enum must include every documented category."""
    expected = {
        "objective_achieved", "objective_not_met",
        "vulnerability_confirmed", "objective_achieved_by_reflection",
        "plan_exhausted", "iteration_cap_reached", "time_budget",
        "plateau", "execution_crashed", "user_terminated",
        "hitl_rejected", "plan_failed",
    }
    actual = {r.value for r in MissionStopReason}
    assert expected.issubset(actual)


def test_actual_stop_reason_enum_distinguishes_environment_values():
    """ActualStopReason must include environment-blocked values the
    planner cannot choose itself."""
    actual = {r.value for r in ActualStopReason}
    assert "provider_unavailable" in actual
    assert "environment_blocked" in actual
    assert "dependency_missing" in actual
    assert "timeout" in actual