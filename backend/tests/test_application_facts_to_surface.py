"""P42 F-04 — application facts feed surface registry.

The P42 audit found that ``application_facts`` was keyed by evidence
id and consumed only by ``_candidate_from_item``, ``_surface_candidate``,
``target_profile``, ``capability_ranking``, and ``strategy_engine``.
The structured endpoints NEVER became first-class surfaces in
``state.surfaces``, so the planner could not reason about them as
probing targets.

The fix:
* ``register_surfaces_from_application_facts`` reads
  ``application_facts[evidence_id]`` and registers every endpoint
  hint + every object_ref path into ``state.surfaces`` with
  ``source="application_facts"``.
* The planner's ``execute_step`` calls this hook right after
  ``extract_application_facts``.
"""

from __future__ import annotations

import pytest

from app.nexus.models import MissionState
from app.nexus.surface_tracker import (
    register_surfaces_from_application_facts,
    registry,
)


def _state():
    st = MissionState(goal="x", target="http://127.0.0.1:3000")
    st.max_duration = 600.0
    return st


def test_application_facts_endpoints_register_surfaces():
    state = _state()
    app_facts = {
        "e1": {
            "endpoints": [
                {"path": "/rest/products/search", "status": 200},
                {"path": "/rest/user/login", "status": None},
            ],
            "object_refs": [],
            "parameters": [],
            "signals": [],
        }
    }
    n = register_surfaces_from_application_facts(
        state, app_facts, host="127.0.0.1:3000", evidence_ref="e1",
    )
    assert n >= 2
    reg = registry(state)
    paths = sorted(s["path"] for s in reg.values())
    assert "/rest/products/search" in paths
    assert "/rest/user/login" in paths


def test_application_facts_object_refs_register_surfaces():
    """Object refs describe parameterized endpoints — they must also
    become first-class surfaces."""
    state = _state()
    app_facts = {
        "e2": {
            "endpoints": [],
            "object_refs": [
                {"path": "/profile", "parameter": "id",
                 "current_identifier": "1", "principal": "user"},
            ],
            "parameters": [],
            "signals": [],
        }
    }
    n = register_surfaces_from_application_facts(
        state, app_facts, host="127.0.0.1:3000", evidence_ref="e2",
    )
    assert n >= 1
    reg = registry(state)
    assert "/profile" in [s["path"] for s in reg.values()]


def test_application_facts_mark_source_provenance():
    state = _state()
    app_facts = {
        "e3": {"endpoints": [{"path": "/api/foo", "status": 200}],
               "object_refs": [], "parameters": [], "signals": []}
    }
    register_surfaces_from_application_facts(
        state, app_facts, host="127.0.0.1:3000", evidence_ref="e3",
    )
    reg = registry(state)
    s = reg.get("/api/foo") or next(
        s for s in reg.values() if s.get("path") == "/api/foo"
    )
    assert s.get("source") == "application_facts", (
        "surface provenance must record application_facts as the source"
    )


def test_application_facts_empty_registers_nothing():
    state = _state()
    n = register_surfaces_from_application_facts(state, {}, host="x")
    assert n == 0
    n = register_surfaces_from_application_facts(state, None, host="x")
    assert n == 0


def test_application_facts_skips_malformed_entries():
    state = _state()
    app_facts = {
        "e4": "not a dict",
        "e5": {"endpoints": ["not a dict", {"path": ""}, {"path": "/ok"}],
               "object_refs": [], "parameters": [], "signals": []}
    }
    n = register_surfaces_from_application_facts(
        state, app_facts, host="127.0.0.1:3000", evidence_ref="e4",
    )
    # Only the well-formed endpoint survives.
    assert n >= 1
    reg = registry(state)
    paths = sorted(s["path"] for s in reg.values())
    assert "/ok" in paths


def test_application_facts_idempotent():
    """Re-registering the same facts does not duplicate surfaces."""
    state = _state()
    app_facts = {
        "e6": {"endpoints": [{"path": "/foo", "status": 200}],
               "object_refs": [], "parameters": [], "signals": []}
    }
    n1 = register_surfaces_from_application_facts(
        state, app_facts, host="127.0.0.1:3000", evidence_ref="e6",
    )
    n2 = register_surfaces_from_application_facts(
        state, app_facts, host="127.0.0.1:3000", evidence_ref="e6",
    )
    assert n1 >= 1
    assert n2 == 0, (
        "second registration must not create a new surface — the "
        "registry dedup key is the canonical surface key"
    )