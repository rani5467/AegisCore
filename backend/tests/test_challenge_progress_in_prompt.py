"""P42 §13 — challenge progress in reflection.

The P42 audit found that the reflection prompt never told the LLM
which challenges were solved, which families still needed work, or
which high-value endpoint hints came from the catalog. The LLM
therefore could not prioritize families with unsolved challenges.

The fix:
* ``challenge_progress_block(state)`` renders a compact decision-
  relevant block: solved count, unsolved families, top
  high-value unsolved endpoint hints. The full catalog stays on
  ``state.challenge_state`` but never reaches the prompt.
* The reflection prompt appends this block when ``state.challenge_state``
  is non-empty.
"""

from __future__ import annotations

import json

import pytest

from app.nexus.challenge_ingestion import (
    challenge_progress_block,
    ingest_challenge_catalog,
)
from app.nexus.models import MissionState


SAMPLE = {
    "data": [
        {"id": 1, "key": "loginAdminChallenge", "name": "Login Admin",
         "category": "Broken Authentication", "description": "x",
         "solved": False, "disabledEnv": None},
        {"id": 2, "key": "restfulXssChallenge", "name": "API XSS",
         "category": "XSS", "description": "x", "solved": True,
         "disabledEnv": None},
        {"id": 3, "key": "confidentialDocumentChallenge",
         "name": "Confidential Document",
         "category": "Sensitive Data Exposure", "description": "x",
         "solved": False, "disabledEnv": None},
    ]
}


def test_challenge_progress_block_empty_state_returns_empty_string():
    state = MissionState(goal="x", target="http://127.0.0.1:3000")
    assert challenge_progress_block(state) == ""


def test_challenge_progress_block_contains_solved_count():
    state = MissionState(goal="x", target="http://127.0.0.1:3000")
    ingest_challenge_catalog(state, json.dumps(SAMPLE),
                             source_url="/api/Challenges",
                             evidence_id="e1")
    block = challenge_progress_block(state)
    assert "Solved: 1 / 3" in block


def test_challenge_progress_block_lists_unsolved_families():
    state = MissionState(goal="x", target="http://127.0.0.1:3000")
    ingest_challenge_catalog(state, json.dumps(SAMPLE),
                             source_url="/api/Challenges",
                             evidence_id="e1")
    block = challenge_progress_block(state)
    # XSS was solved — must NOT appear in unsolved families.
    assert "Unsolved families:" in block
    families_line = block.split("Unsolved families:")[1].split("\n")[0]
    assert "XSS" not in families_line
    # Broken Authentication and Sensitive Data Exposure are unsolved.
    assert "Broken Authentication" in families_line
    assert "Sensitive Data Exposure" in families_line


def test_challenge_progress_block_includes_endpoint_hints():
    """The block surfaces the high-value endpoint hints so the LLM
    can use them as candidate probing targets."""
    state = MissionState(goal="x", target="http://127.0.0.1:3000")
    payload = {
        "data": [
            {"id": 1, "key": "loginAdminChallenge", "name": "Login Admin",
             "category": "Broken Authentication",
             "description": "x", "solved": False, "disabledEnv": None},
        ]
    }
    # Inject a hint into the record directly (catalog description
    # did not contain /rest/user/login).
    ingest_challenge_catalog(state, json.dumps(payload),
                             source_url="/api/Challenges",
                             evidence_id="e1")
    state.challenge_state["loginAdminChallenge"].endpoint_hints.append(
        "/rest/user/login"
    )
    block = challenge_progress_block(state)
    assert "/rest/user/login" in block


def test_challenge_progress_block_compact_under_500_chars():
    """Per P42 §13: the block is compact. Even with 4 challenges it
    stays small enough to fit alongside the other prompt blocks."""
    state = MissionState(goal="x", target="http://127.0.0.1:3000")
    payload = {
        "data": [
            {"id": i, "key": f"k{i}", "name": f"Challenge {i}",
             "category": "Test", "description": "x", "solved": False,
             "disabledEnv": None}
            for i in range(4)
        ]
    }
    ingest_challenge_catalog(state, json.dumps(payload),
                             source_url="/api/Challenges",
                             evidence_id="e1")
    block = challenge_progress_block(state)
    assert len(block) < 500


def test_challenge_progress_block_handles_dict_state():
    """The block must also work when state has been model_dump()'d
    (i.e. the planner reflects over a dict representation)."""
    state = MissionState(goal="x", target="http://127.0.0.1:3000")
    ingest_challenge_catalog(state, json.dumps(SAMPLE),
                             source_url="/api/Challenges",
                             evidence_id="e1")
    dumped = state.model_dump()
    block = challenge_progress_block(dumped)
    assert "Solved: 1 / 3" in block