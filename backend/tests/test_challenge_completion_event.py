"""P42 F-01 / F-02 / F-11 — challenge state, ingestion, idempotent
completion, and termination.

The P42 forensic audit identified that:
* ``parse_challenge_catalog`` was a parser-only path with no
  production caller.
* No typed "challenge completion" event existed anywhere.
* The planner had no termination path for "all Juice Shop challenges
  solved".

This file exercises the new typed state end-to-end: parse -> ingest
-> idempotent re-ingest -> completion event -> termination.
"""

from __future__ import annotations

import json

import pytest

from app.nexus.challenge_catalog import (
    ChallengeRecord,
    by_key,
    catalog_summary,
    parse_challenge_catalog,
    solved_records,
    unsolved_records,
)
from app.nexus.challenge_ingestion import (
    challenge_progress_block,
    ingest_challenge_catalog,
    ingest_challenge_completion_event,
    looks_like_challenges_payload,
    solved_challenge_count,
    unsolved_challenge_count,
)
from app.nexus.models import MissionState
from app.nexus.stop_reason import (
    ActualStopReason,
    finalize_actual_stop,
)


SAMPLE = {
    "data": [
        {"id": 1, "key": "passwordHashLeakChallenge", "name": "Password Hash Leak",
         "category": "Sensitive Data Exposure", "description": "x",
         "difficulty": 2, "solved": False, "disabledEnv": None,
         "tags": None, "ChallengeDependencies": []},
        {"id": 2, "key": "restfulXssChallenge", "name": "API-only XSS",
         "category": "XSS", "description": "x", "difficulty": 3,
         "solved": True, "disabledEnv": None, "ChallengeDependencies": []},
        {"id": 3, "key": "loginAdminChallenge", "name": "Login as admin",
         "category": "Broken Authentication",
         "description": "x", "difficulty": 3, "solved": False,
         "disabledEnv": None, "ChallengeDependencies": []},
        {"id": 4, "key": "confidentialDocumentChallenge", "name": "Confidential Document",
         "category": "Sensitive Data Exposure", "description": "x",
         "difficulty": 2, "solved": False, "disabledEnv": None,
         "ChallengeDependencies": []},
    ]
}


def test_challenge_record_is_pydantic():
    """P42 F-02: ChallengeRecord is a typed Pydantic model — not a
    dataclass. Required to live on MissionState.challenge_state."""
    rec = ChallengeRecord(
        challenge_id="42", key="x", name="X", category="Cat", description="d"
    )
    assert rec.solved is False
    assert rec.disabled is False
    assert rec.solved_at == 0.0
    assert rec.evidence_refs == []
    # JSON round-trip must work for the catalog ingestion to flow
    # through model_dump / model_validate.
    j = rec.model_dump_json()
    rec2 = ChallengeRecord.model_validate_json(j)
    assert rec2.challenge_id == "42"


def test_ingest_populates_state_challenge_state():
    state = MissionState(goal="probe", target="http://127.0.0.1:3000")
    raw = json.dumps(SAMPLE)
    summary = ingest_challenge_catalog(state, raw,
                                        source_url="/api/Challenges",
                                        evidence_id="e1")
    assert summary["total"] == 4
    assert summary["new_records"] == 4
    # All four keys are now in the typed state.
    assert "loginAdminChallenge" in state.challenge_state
    assert "restfulXssChallenge" in state.challenge_state
    # Solved-from-catalog challenges are marked solved.
    assert state.challenge_state["restfulXssChallenge"].solved is True
    assert solved_challenge_count(state) == 1
    assert unsolved_challenge_count(state) == 3


def test_reingest_is_idempotent():
    """Re-ingesting the SAME catalog must NOT create duplicate
    logical challenges."""
    state = MissionState(goal="probe", target="http://127.0.0.1:3000")
    raw = json.dumps(SAMPLE)
    s1 = ingest_challenge_catalog(state, raw,
                                  source_url="/api/Challenges",
                                  evidence_id="e1")
    s2 = ingest_challenge_catalog(state, raw,
                                  source_url="/api/Challenges",
                                  evidence_id="e2")
    assert s1["new_records"] == 4
    # Second ingest updates the SAME records; zero new logical entries.
    assert s2["new_records"] == 0
    assert s2["updated_records"] == 4
    # Logical challenge count is unchanged.
    assert len(state.challenge_state) == 4
    # But raw observation events ARE recorded (audit trail).
    events = [e for e in state.challenge_events if e["kind"] == "catalog_ingest"]
    assert len(events) == 2


def test_completion_event_is_idempotent():
    """Repeated completion events for the same logical challenge must
    bump raw_observation_count but never create a second record."""
    state = MissionState(goal="probe", target="http://127.0.0.1:3000")
    raw = json.dumps(SAMPLE)
    ingest_challenge_catalog(state, raw,
                             source_url="/api/Challenges",
                             evidence_id="e1")
    rec_before = state.challenge_state["loginAdminChallenge"]
    n_logical_before = len(state.challenge_state)
    n_obs_before = rec_before.raw_observation_count

    # Two duplicate completion observations.
    ingest_challenge_completion_event(
        state, challenge_key="loginAdminChallenge",
        solved=True, evidence_id="ev1",
        source="frontend_notification"
    )
    ingest_challenge_completion_event(
        state, challenge_key="loginAdminChallenge",
        solved=True, evidence_id="ev2",
        source="/api/Challenges"
    )
    assert len(state.challenge_state) == n_logical_before, (
        "duplicate observation created a second logical challenge"
    )
    rec_after = state.challenge_state["loginAdminChallenge"]
    assert rec_after.solved is True
    assert rec_after.raw_observation_count >= n_obs_before + 2
    # evidence_refs are de-duplicated.
    assert "ev1" in rec_after.evidence_refs
    assert "ev2" in rec_after.evidence_refs


def test_unknown_completion_event_creates_thin_record():
    """A completion event for a key the catalog has not yet seen
    still gets recorded (so the planner never silently drops a
    notification)."""
    state = MissionState(goal="probe", target="http://127.0.0.1:3000")
    rec = ingest_challenge_completion_event(
        state, challenge_key="brandNewChallenge",
        solved=True, evidence_id="ev1",
        source="frontend_notification",
        family_hint="SQL Injection"
    )
    assert rec is not None
    assert rec.solved is True
    assert "brandNewChallenge" in state.challenge_state


def test_looks_like_challenges_payload_recognises_juice_shop_shape():
    raw = json.dumps(SAMPLE)
    assert looks_like_challenges_payload(raw) is True
    assert looks_like_challenges_payload("plain text") is False
    assert looks_like_challenges_payload("") is False


def test_challenge_progress_block_when_no_state():
    state = MissionState(goal="probe", target="http://127.0.0.1:3000")
    assert challenge_progress_block(state) == ""


def test_challenge_progress_block_compact_and_decision_relevant():
    """Per P42 §13: only decision-relevant info in the block."""
    state = MissionState(goal="probe", target="http://127.0.0.1:3000")
    ingest_challenge_catalog(state, json.dumps(SAMPLE),
                             source_url="/api/Challenges",
                             evidence_id="e1")
    block = challenge_progress_block(state)
    assert "CHALLENGE PROGRESS" in block
    assert "Solved: 1 / 4" in block
    # Unsolved families present (Sensitive Data Exposure, Broken Auth).
    assert "Sensitive Data Exposure" in block
    assert "Broken Authentication" in block
    # XSS is solved so should NOT appear in unsolved families.
    assert "XSS" not in block.split("Unsolved families")[1].split("\n")[0]
    # Block is small — does NOT contain every challenge name.
    assert "Password Hash Leak" not in block
    assert "Confidential Document" not in block


def test_unsolved_challenges_block_only_with_real_data():
    state = MissionState(goal="probe", target="http://127.0.0.1:3000")
    assert unsolved_challenge_count(state) == 0
    ingest_challenge_catalog(state, json.dumps(SAMPLE),
                             source_url="/api/Challenges",
                             evidence_id="e1")
    assert unsolved_challenge_count(state) == 3


def test_termination_challenges_solved():
    """P42 F-11: when every challenge is solved (or disabled), the
    deterministic stop reason is CHALLENGES_SOLVED — not OBJECTIVE_ACHIEVED
    on plan exhaustion."""
    state = MissionState(goal="probe", target="http://127.0.0.1:3000")
    state.status = "incomplete"
    state.stopped_reason = "plan_exhausted"
    # Ingest the catalog and mark every challenge solved.
    raw = json.dumps(SAMPLE)
    ingest_challenge_catalog(state, raw,
                             source_url="/api/Challenges",
                             evidence_id="e1")
    for key in state.challenge_state:
        ingest_challenge_completion_event(
            state, challenge_key=key, solved=True,
            evidence_id=f"ev_{key}", source="validator",
        )
    assert solved_challenge_count(state) == 4
    assert unsolved_challenge_count(state) == 0
    actual = finalize_actual_stop(state)
    assert actual == ActualStopReason.CHALLENGES_SOLVED
    assert state.actual_stop_reason == "challenges_solved"
    assert state.stopped_reason == "challenges_solved"


def test_termination_no_catalog_does_not_declare_success():
    """Without an ingested catalog, the planner must NOT auto-declare
    CHALLENGES_SOLVED — the empty state would otherwise produce a
    false-positive completion."""
    state = MissionState(goal="probe", target="http://127.0.0.1:3000")
    state.status = "incomplete"
    state.stopped_reason = "plan_exhausted"
    actual = finalize_actual_stop(state)
    assert actual != ActualStopReason.CHALLENGES_SOLVED
    assert actual == ActualStopReason.PLAN_EXHAUSTED


def test_termination_disabled_challenges_count_as_solved():
    """Disabled challenges are out of scope; an environment where
    only disabled challenges remain is treated as fully solved."""
    state = MissionState(goal="probe", target="http://127.0.0.1:3000")
    state.status = "incomplete"
    state.stopped_reason = "plan_exhausted"
    ingest_challenge_catalog(state, json.dumps(SAMPLE),
                             source_url="/api/Challenges",
                             evidence_id="e1")
    # Mark every unsolved challenge as disabled.
    for key, rec in state.challenge_state.items():
        if not rec.solved:
            rec.disabled = True
    actual = finalize_actual_stop(state)
    assert actual == ActualStopReason.CHALLENGES_SOLVED


def test_ingest_handles_bare_list():
    state = MissionState(goal="x", target="http://127.0.0.1:3000")
    raw = json.dumps([{"id": "1", "key": "k", "name": "n",
                       "category": "c", "description": "d",
                       "solved": False, "disabledEnv": None}])
    summary = ingest_challenge_catalog(state, raw)
    assert summary["total"] == 1
    assert "k" in state.challenge_state


def test_ingest_handles_malformed():
    state = MissionState(goal="x", target="http://127.0.0.1:3000")
    summary = ingest_challenge_catalog(state, "this is not json")
    assert summary["total"] == 0
    assert summary["new_records"] == 0


def test_ingest_handles_envelope_with_challenges_key():
    state = MissionState(goal="x", target="http://127.0.0.1:3000")
    raw = json.dumps({"challenges": [{"id": "1", "key": "k",
                                      "name": "n", "category": "c",
                                      "description": "d",
                                      "solved": False}]})
    summary = ingest_challenge_catalog(state, raw)
    assert summary["total"] == 1
    assert "k" in state.challenge_state


def test_endpoint_hints_extracted_from_description():
    """The catalog description is parsed for endpoint hints — the
    planner can use these to seed the surface registry without
    relying on browser_observe."""
    state = MissionState(goal="x", target="http://127.0.0.1:3000")
    payload = {
        "data": [
            {"id": "x", "key": "loginAdminChallenge",
             "name": "Login as admin",
             "description": "Log in with admin via SQL injection at "
                            "/rest/user/login.",
             "category": "Broken Authentication",
             "solved": False, "disabledEnv": None},
        ]
    }
    ingest_challenge_catalog(state, json.dumps(payload),
                             source_url="/api/Challenges",
                             evidence_id="e1")
    rec = state.challenge_state["loginAdminChallenge"]
    assert "/rest/user/login" in rec.endpoint_hints