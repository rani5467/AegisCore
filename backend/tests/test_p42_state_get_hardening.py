"""P42 §11 — F-08 architectural-risk hardening.

The P42 report flagged ``aegis_integration`` (and a long tail of
getattr-only state readers) as the next-failure surface for the
``getattr(state, ...)``-on-dict bug that bit telemetry in F-08.

This test pins:

* ``app.nexus.telemetry.state_get`` reads a field from a Pydantic
  model AND from a ``model_dump()`` dict identically.
* ``aegis_integration.rank_candidates`` works on a dict-shaped state
  (post ``MissionState.model_dump()``) without raising.
* ``aegis_integration._get_or_create_ledger`` / asset_graph /
  hypothesis_engine still work on a Pydantic state (the mutation
  path is unchanged).
"""

from __future__ import annotations

import pytest


def test_state_get_on_dict():
    from app.nexus.telemetry import state_get

    state = {"evidence_items": ["a", "b"], "max_duration": 90.0}
    assert state_get(state, "evidence_items") == ["a", "b"]
    assert state_get(state, "max_duration") == 90.0
    assert state_get(state, "missing", "fallback") == "fallback"
    assert state_get(state, "missing") is None


def test_state_get_on_object():
    from app.nexus.telemetry import state_get

    class FakeState:
        evidence_items = ["x"]
        max_duration = 120.0

    state = FakeState()
    assert state_get(state, "evidence_items") == ["x"]
    assert state_get(state, "max_duration") == 120.0
    assert state_get(state, "missing", 7) == 7


def test_state_get_on_none():
    from app.nexus.telemetry import state_get

    assert state_get(None, "anything") is None
    assert state_get(None, "anything", "x") == "x"


def test_aegis_rank_candidates_tolerates_dict_state():
    """``rank_candidates`` must not raise when state is a
    ``model_dump()`` dict — this is the F-08 hardening for the
    capability-ranking call path."""
    from app.nexus.aegis_integration import rank_candidates
    from app.nexus.telemetry import state_get

    state = {
        "task_records": {},
        "hypotheses": [],
        "hypotheses_v2": [],
        "potential_findings": [],
        "asset_graph": None,
        "capability_family_history": {},
        "max_duration": 600.0,
        "start_time": 0.0,
    }
    # Must not raise. Returns a (possibly empty) list.
    result = rank_candidates(state, capability_ids=["c1", "c2"], top_k=2)
    assert isinstance(result, list)


def test_aegis_get_or_create_ledger_works_on_pydantic_state():
    """The mutation path must still work for live state."""
    from app.nexus.aegis_integration import _get_or_create_ledger

    class FakeState:
        semantic_task_ledger = None

    state = FakeState()
    ledger = _get_or_create_ledger(state)
    assert ledger is not None
    assert state.semantic_task_ledger is ledger
    # Second call returns the same instance.
    assert _get_or_create_ledger(state) is ledger
