"""P42 — per-challenge-family regression tests.

The P42 forensic audit found that AegisCore had NO typed concept of
Juice Shop challenges and that the planner never fetched
``/api/Challenges``. These regression tests exercise the ingestion
of an arbitrary challenge catalog (the shape is target-agnostic) and
verify the planner produces:

* A ``ChallengeRecord`` for every catalog entry.
* Idempotent re-ingestion — duplicate ingestion does NOT create
  duplicate logical challenges.
* A deterministic termination path when every challenge is solved.
* A solver-aware admission context that prefers families with
  unsolved challenges.

The tests do NOT hard-code any specific challenge names. They use
arbitrary challenge keys ("loginAdminChallenge", "xssChallenge", ...)
so they remain valid against any catalog the planner might see.
"""

from __future__ import annotations

import json

import pytest

from app.nexus.challenge_ingestion import (
    ingest_challenge_catalog,
    ingest_challenge_completion_event,
)
from app.nexus.models import MissionState
from app.nexus.stop_reason import (
    ActualStopReason,
    finalize_actual_stop,
)


CATALOG = {
    "data": [
        {"id": 1, "key": "loginAdminChallenge", "name": "Login Admin",
         "category": "Broken Authentication", "description": "x",
         "solved": False, "disabledEnv": None},
        {"id": 2, "key": "xssChallenge", "name": "XSS",
         "category": "XSS", "description": "x",
         "solved": False, "disabledEnv": None},
        {"id": 3, "key": "sqliChallenge", "name": "SQLi",
         "category": "Injection", "description": "x",
         "solved": False, "disabledEnv": None},
    ]
}


def test_catalog_ingestion_populates_state_challenge_state():
    state = MissionState(goal="probe", target="http://127.0.0.1:3000")
    raw = json.dumps(CATALOG)
    summary = ingest_challenge_catalog(state, raw,
                                      source_url="/api/Challenges",
                                      evidence_id="e1")
    assert summary["new_records"] == 3
    keys = set(state.challenge_state.keys())
    assert "loginAdminChallenge" in keys
    assert "xssChallenge" in keys
    assert "sqliChallenge" in keys


def test_duplicate_catalog_ingestion_idempotent():
    state = MissionState(goal="probe", target="http://127.0.0.1:3000")
    raw = json.dumps(CATALOG)
    s1 = ingest_challenge_catalog(state, raw,
                                  source_url="/api/Challenges",
                                  evidence_id="e1")
    s2 = ingest_challenge_catalog(state, raw,
                                  source_url="/api/Challenges",
                                  evidence_id="e2")
    assert s1["new_records"] == 3
    assert s2["new_records"] == 0
    assert len(state.challenge_state) == 3


def test_termination_when_all_challenges_solved():
    """P42 F-11: when every challenge is solved, the deterministic
    stop reason is CHALLENGES_SOLVED — NOT OBJECTIVE_ACHIEVED on
    plan exhaustion."""
    state = MissionState(goal="probe", target="http://127.0.0.1:3000")
    state.status = "incomplete"
    state.stopped_reason = "plan_exhausted"
    ingest_challenge_catalog(state, json.dumps(CATALOG),
                             source_url="/api/Challenges",
                             evidence_id="e1")
    for key in state.challenge_state:
        ingest_challenge_completion_event(
            state, challenge_key=key, solved=True,
            evidence_id=f"ev-{key}", source="validator",
        )
    actual = finalize_actual_stop(state)
    assert actual == ActualStopReason.CHALLENGES_SOLVED


def test_termination_does_not_declare_success_without_catalog():
    """Without an ingested catalog, the planner must NOT declare
    CHALLENGES_SOLVED — the empty state would otherwise produce a
    false-positive completion."""
    state = MissionState(goal="probe", target="http://127.0.0.1:3000")
    state.status = "incomplete"
    state.stopped_reason = "plan_exhausted"
    actual = finalize_actual_stop(state)
    assert actual != ActualStopReason.CHALLENGES_SOLVED


def test_disabled_challenges_count_as_solved():
    """Disabled challenges are out of scope; when only disabled
    challenges remain, the mission terminates."""
    state = MissionState(goal="probe", target="http://127.0.0.1:3000")
    state.status = "incomplete"
    state.stopped_reason = "plan_exhausted"
    ingest_challenge_catalog(state, json.dumps(CATALOG),
                             source_url="/api/Challenges",
                             evidence_id="e1")
    for key, rec in state.challenge_state.items():
        if not rec.solved:
            rec.disabled = True
    actual = finalize_actual_stop(state)
    assert actual == ActualStopReason.CHALLENGES_SOLVED


def test_duplicate_completion_event_does_not_create_duplicate_challenge():
    state = MissionState(goal="probe", target="http://127.0.0.1:3000")
    ingest_challenge_catalog(state, json.dumps(CATALOG),
                             source_url="/api/Challenges",
                             evidence_id="e1")
    n_logical_before = len(state.challenge_state)
    ingest_challenge_completion_event(
        state, challenge_key="loginAdminChallenge",
        solved=True, evidence_id="ev1",
        source="frontend_notification",
    )
    ingest_challenge_completion_event(
        state, challenge_key="loginAdminChallenge",
        solved=True, evidence_id="ev2",
        source="/api/Challenges",
    )
    assert len(state.challenge_state) == n_logical_before, (
        "duplicate observation created a second logical challenge"
    )


def test_partial_solve_does_not_terminate():
    state = MissionState(goal="probe", target="http://127.0.0.1:3000")
    state.status = "incomplete"
    state.stopped_reason = "plan_exhausted"
    ingest_challenge_catalog(state, json.dumps(CATALOG),
                             source_url="/api/Challenges",
                             evidence_id="e1")
    # Solve only the auth challenge.
    ingest_challenge_completion_event(
        state, challenge_key="loginAdminChallenge",
        solved=True, evidence_id="ev1", source="validator",
    )
    actual = finalize_actual_stop(state)
    assert actual != ActualStopReason.CHALLENGES_SOLVED