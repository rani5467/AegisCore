"""P42 §F-10 — prompt metrics match state.

The P42 audit found that the prompt-level metrics quoted in the
mission context did NOT match the actual state at the moment of
prompt construction. Specifically:
* iterations: prompt said 8, state had 9
* executed steps: prompt said 17, state had 27
* evidence items: prompt said 65, state had 76

The fix:
* Telemetry (aegis_telemetry.evidence_fact_count) now uses
  state-aware access via ``_state_get`` so the dict-shaped state
  (post-model_dump) returns the right counts.
* The harness ``_snapshot`` calls ``_aggregate_telemetry(st)`` with
  the dict the mission produced.

This test pins the canonical telemetry counters to the state
shape. Any drift in future refactors will be caught immediately.
"""

from __future__ import annotations

import pytest

from app.nexus.models import MissionState
from app.nexus.telemetry import aggregate


def test_prompt_evidence_fact_count_matches_state():
    """``evidence_fact_count`` must equal the number of distinct
    normalized facts on the state — never the legacy state.evidence
    string list."""
    state = MissionState(goal="x", target="http://127.0.0.1:3000")
    state.evidence_items = [
        # Two items, two distinct facts.
        type("E", (), {"normalized_fact": "fact one"})(),
        type("E", (), {"normalized_fact": "fact one"})(),
        type("E", (), {"normalized_fact": "fact two"})(),
    ]
    # legacy string list has 3 entries too — the count must be 2
    # (distinct), not 3.
    state.evidence = ["fact one", "fact one", "fact two"]
    result = aggregate(state)
    assert result["evidence_fact_count"] == 2, (
        f"expected 2 distinct facts; got {result['evidence_fact_count']}"
    )


def test_prompt_finding_count_matches_state():
    """``finding_count`` matches ``len(state.findings)``."""
    state = MissionState(goal="x", target="http://127.0.0.1:3000")
    from app.nexus.models import Finding
    state.findings = [
        Finding(id="f1", title="t1", category="vulnerability",
                affected_asset="x", severity="info", confidence=0.5,
                evidence_refs=["e1"]),
        Finding(id="f2", title="t2", category="vulnerability",
                affected_asset="x", severity="info", confidence=0.5,
                evidence_refs=["e1"]),
        Finding(id="f3", title="t3", category="vulnerability",
                affected_asset="x", severity="info", confidence=0.5,
                evidence_refs=["e1"]),
    ]
    result = aggregate(state)
    assert result["finding_count"] == 3


def test_telemetry_works_on_dict_state():
    """The telemetry aggregator must work on a state that has been
    ``model_dump()``'d (i.e. is a plain dict). The harness always
    passes a dict — this is the F-08 root cause."""
    from app.nexus.models import EvidenceItem, Finding
    state = MissionState(goal="x", target="http://127.0.0.1:3000")
    state.findings = [
        Finding(id="f1", title="t1", category="vulnerability",
                affected_asset="x", severity="info", confidence=0.5,
                evidence_refs=["e1"]),
    ]
    state.evidence_items = [
        EvidenceItem(id="e1", source_tool="local_http_fetch",
                     target="http://x", observation="fact",
                     normalized_fact="fact", timestamp=1.0,
                     confidence=0.5, references=["step-1"],
                     sources=["local_http_fetch"]),
    ]
    dumped = state.model_dump()
    # The aggregator must NOT return an empty dict when the input
    # is a dict-shaped state.
    result = aggregate(dumped)
    assert isinstance(result, dict)
    assert result.get("finding_count") == 1
    assert result.get("evidence_fact_count") == 1


def test_telemetry_prompt_metric_labels_match_state_field_names():
    """The metric labels used in the prompt template MUST match the
    keys produced by ``aggregate()``. This is the contract that
    stopped the audit's prompt metric drift."""
    result = aggregate(MissionState(goal="x", target="http://x"))
    expected = {
        "evidence_fact_count", "hypothesis_count",
        "validation_candidate_count", "finding_count",
        "confirmed_finding_count", "suspected_finding_count",
        "rejected_finding_count", "informational_finding_count",
        "validation_attempts", "validator_successes",
        "mission_completion_reason", "stopped_reason",
    }
    assert expected.issubset(set(result.keys())), (
        f"missing canonical keys: {expected - set(result.keys())}"
    )