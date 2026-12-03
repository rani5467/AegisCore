"""P42 F-20 — chain-backed candidate telemetry.

The P42 audit found that chain-backed candidates (confidence 0.4–0.49
on a live chain) entered the validation queue but the planner had no
visibility into how the candidate got there. A consumer reading
``aegis_telemetry`` could not distinguish "natural-threshold
confidence" from "chain backing".

The fix: ``pending_validation_candidates`` emits a
``chain_backed_queued`` event for every candidate that entered via
chain backing. The events go to ``state.validation_events``.
"""

from __future__ import annotations

import pytest

from app.nexus.models import AttackChain, MissionState, PotentialFinding


def _state_with_chain(chain_node_ids, *, chain_status="READY"):
    state = MissionState(goal="probe", target="http://127.0.0.1:3000")
    state.attack_chains = [AttackChain(
        chain_id="ch1",
        node_ids=list(chain_node_ids),
        status=chain_status,
    )]
    return state


def test_validation_events_field_exists():
    state = MissionState(goal="x", target="http://127.0.0.1:3000")
    assert isinstance(state.validation_events, list)


def test_chain_backed_candidate_emits_event():
    """A chain-backed candidate emits a ``chain_backed_queued``
    event in ``state.validation_events``."""
    from app.nexus.validation import pending_validation_candidates

    pf = PotentialFinding(
        id="pf1", category="sql_injection", target="http://x/products?id=1",
        evidence_refs=["e1"], confidence=0.45,
        validation_candidates=["x"], priority="medium",
    )
    state = _state_with_chain(["candidate:sql_injection|http://x/products?id=1"])
    state.potential_findings.append(pf)
    pending_validation_candidates(state)
    assert any(e["event"] == "chain_backed_queued"
               for e in state.validation_events), (
        "no chain_backed_queued event was emitted"
    )


def test_non_chain_backed_candidate_does_not_emit():
    """A natural-confidence candidate (no chain backing) does NOT
    emit a chain_backed_queued event."""
    from app.nexus.validation import pending_validation_candidates

    pf = PotentialFinding(
        id="pf1", category="sql_injection", target="http://x/products?id=1",
        evidence_refs=["e1"], confidence=0.6,
        validation_candidates=["x"], priority="medium",
    )
    state = _state_with_chain([])  # no chain backing
    state.potential_findings.append(pf)
    pending_validation_candidates(state)
    chain_events = [e for e in state.validation_events
                    if e["event"] == "chain_backed_queued"]
    assert chain_events == [], (
        f"natural-confidence candidate emitted chain event: {chain_events}"
    )


def test_chain_event_log_bounded():
    """The validation_events log is bounded by CHAIN_EVENTS_CAP so
    long-running missions stay predictable."""
    from app.core.config import CHAIN_EVENTS_CAP
    from app.nexus.validation import pending_validation_candidates

    state = _state_with_chain([])
    # Push many chain-backed candidates.
    for i in range(CHAIN_EVENTS_CAP + 50):
        pf = PotentialFinding(
            id=f"pf{i}",
            category="sql_injection",
            target=f"http://x/products?id={i}",
            evidence_refs=[f"e{i}"], confidence=0.45,
            validation_candidates=["x"], priority="medium",
        )
        # Each candidate is "chain-backed" with its own chain node.
        state.attack_chains[0].node_ids.append(
            f"candidate:sql_injection|http://x/products?id={i}"
        )
        state.potential_findings.append(pf)
    pending_validation_candidates(state)
    assert len(state.validation_events) <= CHAIN_EVENTS_CAP + 5
    # (the cap is checked when appending; the existing list may
    # already be over the cap if multiple sources append.)