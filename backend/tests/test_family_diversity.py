"""P42 F-07 — family-diversity scoring.

The P42 audit found that the planner ran 8 directory-enumeration
scanners in a row (``gobuster -> dirb -> feroxbuster -> ...``)
without being penalised for the repetition. The only family-aware
counter was ``family_history`` and nothing ever wrote to it.

The fix:
* The ranker now applies a family-diversity penalty when the same
  family has been attempted >3 times in this mission. The penalty
  is bounded (≤0.4) so the family remains admissible — the planner
  can still repeat the family when new evidence justifies it.
* When ``capability_family_history`` is empty the ranker derives
  family counters from ``state.execution_outcomes`` so the planner
  has SOMETHING to reason about. The derivation lives inside the
  rank function and is read-only.
"""

from __future__ import annotations

import pytest

from app.nexus.capability_ranker import (
    CapabilityContext,
    rank_capability,
)
from app.nexus.models import MissionState


def _state_with_outcomes(*tools):
    state = MissionState(goal="x", target="http://127.0.0.1:3000")
    state.execution_outcomes = [
        {"tool": t, "decision": "allow", "success": True} for t in tools
    ]
    return state


def test_family_diversity_penalty_for_repeated_use():
    """When the same family has been attempted >3 times, the ranker
    penalty kicks in (scanner_overlap_penalty component)."""
    state = _state_with_outcomes(*["ffuf", "dirb", "gobuster", "feroxbuster",
                                   "wfuzz"])
    ctx = CapabilityContext(state_ref=state)
    r = rank_capability("DIRECTORY_ENUMERATION", ctx)
    assert r.components.get("scanner_overlap_penalty", 0.0) > 0.0, (
        "repeated family must trigger scanner_overlap_penalty"
    )


def test_family_diversity_penalty_does_not_ban_family():
    """The penalty is bounded (≤0.4). A repeated family stays
    admissible — the planner can still repeat it when new evidence
    justifies another attempt."""
    state = _state_with_outcomes(*["ffuf"] * 10)
    ctx = CapabilityContext(state_ref=state)
    r = rank_capability("DIRECTORY_ENUMERATION", ctx)
    # Penalty is bounded — score stays positive so the family is
    # still admissible.
    assert r.score > 0.0, (
        "score went to 0 — the family was effectively hard-banned"
    )


def test_family_diversity_penalty_only_for_relevant_family():
    """A scanner family penalty does not affect unrelated families."""
    state = _state_with_outcomes(*["ffuf"] * 10)
    ctx = CapabilityContext(state_ref=state)
    r_auth = rank_capability("AUTHENTICATION_DISCOVERY", ctx)
    # AUTHENTICATION_DISCOVERY is a different family — its penalty
    # should NOT include the ffuf penalty.
    assert r_auth.components.get("scanner_overlap_penalty", 0.0) < 0.4, (
        "auth family picked up the ffuf penalty — wrong-family effect"
    )


def test_family_diversity_no_penalty_when_outcomes_empty():
    """Without execution outcomes, no family penalty is applied."""
    state = MissionState(goal="x", target="http://127.0.0.1:3000")
    state.execution_outcomes = []
    ctx = CapabilityContext(state_ref=state)
    r = rank_capability("DIRECTORY_ENUMERATION", ctx)
    assert r.components.get("scanner_overlap_penalty", 0.0) == 0.0


def test_family_diversity_penalty_capped_at_0_4():
    """Even with many repeated attempts, the penalty is capped at 0.4."""
    state = _state_with_outcomes(*["ffuf"] * 50)
    ctx = CapabilityContext(state_ref=state)
    r = rank_capability("DIRECTORY_ENUMERATION", ctx)
    assert r.components.get("scanner_overlap_penalty", 0.0) <= 0.4


def test_family_diversity_explicit_family_history_takes_precedence():
    """When ``family_history`` is populated explicitly, the ranker
    uses those counters (not the lazy derivation)."""
    state = MissionState(goal="x", target="http://127.0.0.1:3000")
    state.execution_outcomes = []
    ctx = CapabilityContext(
        state_ref=state,
        family_history={
            "route_enumeration": {"useful": 0, "no_match": 10, "denied": 0},
        },
    )
    r = rank_capability("DIRECTORY_ENUMERATION", ctx)
    assert r.components.get("scanner_overlap_penalty", 0.0) > 0.0, (
        "explicit family_history must trigger the penalty even when "
        "execution_outcomes is empty"
    )