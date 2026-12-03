"""P42 F-15 — candidate drop telemetry.

The P42 audit found that ``_candidate_from_item`` in
``app.nexus.validation`` returned ``None`` for several categories of
structured facts (Stage 2 disambiguation gates, no-category-match,
unbound-without-injection-grade) and the planner had no record of
what was dropped. A dropped fact is not lost forever — it could be
re-introduced by a later reflection if the planner knew it existed.

The fix:
* Every ``return None`` branch in ``_candidate_from_item`` appends a
  record to ``state.candidate_drop_log`` so the planner / telemetry
  can see WHY the fact did not become a candidate. The log is
  bounded to ``_CANDIDATE_DROP_LOG_CAP`` entries.
* Each record carries ``evidence_id``, ``reason``, ``kind``,
  ``surface``, ``candidate_category``, ``source_tool`` — enough to
  debug without flooding the report.
"""

from __future__ import annotations

import pytest

from app.nexus.models import EvidenceItem, MissionState


def _make_item(*, fact="x", eid="e1", tool="local_http_fetch", target="http://127.0.0.1:3000"):
    return EvidenceItem(
        id=eid, source_tool=tool, target=target,
        observation=fact, normalized_fact=fact,
        timestamp=1.0, confidence=0.5,
        references=["step-1"], sources=[tool],
    )


def test_candidate_drop_log_field_exists():
    state = MissionState(goal="x", target="http://127.0.0.1:3000")
    assert isinstance(state.candidate_drop_log, list)
    assert state.candidate_drop_log == []


def test_candidate_drop_log_records_no_category_match():
    """A fact that has no category match should be logged."""
    from app.nexus.validation import _candidate_from_item
    state = MissionState(goal="x", target="http://127.0.0.1:3000")
    counter = [0]
    # Plain text with no category keywords → no_category_match.
    item = _make_item(fact="the weather is nice today",
                      eid="e-1")
    result = _candidate_from_item(item, "http://127.0.0.1:3000", counter,
                                  state=state)
    assert result is None
    assert len(state.candidate_drop_log) >= 1
    drop = state.candidate_drop_log[0]
    assert drop["evidence_id"] == "e-1"
    assert "no_category_match" in drop["reason"]


def test_candidate_drop_log_records_unbound_no_injection_grade():
    """An unbound fact with attack-class keywords but no injection
    language is dropped and logged."""
    from app.nexus.validation import _candidate_from_item
    state = MissionState(goal="x", target="http://127.0.0.1:3000")
    counter = [0]
    # 'sql error signature' alone without 'inject' on an UNBOUND
    # fact with no path => unbound_no_injection_grade drop.
    item = _make_item(
        fact="sql error signature observed in the page response",
        eid="e-2",
    )
    result = _candidate_from_item(item, "http://127.0.0.1:3000", counter,
                                  state=state)
    assert result is None
    reasons = [d["reason"] for d in state.candidate_drop_log]
    assert any("unbound_no_injection_grade" in r for r in reasons), (
        f"expected unbound_no_injection_grade drop; got {reasons}"
    )


def test_candidate_drop_log_bounded():
    """The log is bounded to a sensible cap."""
    from app.nexus.validation import _CANDIDATE_DROP_LOG_CAP, _candidate_from_item
    state = MissionState(goal="x", target="http://127.0.0.1:3000")
    counter = [0]
    # Push many drops; log should not exceed the cap.
    for i in range(_CANDIDATE_DROP_LOG_CAP + 50):
        item = _make_item(fact=f"weather is nice today {i}", eid=f"e-{i}")
        _candidate_from_item(item, "http://127.0.0.1:3000", counter,
                             state=state)
    assert len(state.candidate_drop_log) <= _CANDIDATE_DROP_LOG_CAP


def test_candidate_drop_log_records_surface_and_kind():
    """Each drop entry carries the structural context."""
    from app.nexus.validation import _candidate_from_item
    state = MissionState(goal="x", target="http://127.0.0.1:3000")
    counter = [0]
    item = _make_item(fact="the weather is nice", eid="e-x",
                      tool="nikto")
    _candidate_from_item(item, "http://127.0.0.1:3000", counter,
                         state=state)
    drop = state.candidate_drop_log[0]
    assert drop["source_tool"] == "nikto"
    assert drop["evidence_id"] == "e-x"
    assert "kind" in drop
    assert "surface" in drop


def test_candidate_drop_log_optional_state():
    """``state=None`` is supported — the drop is silently ignored."""
    from app.nexus.validation import _candidate_from_item
    counter = [0]
    item = _make_item(fact="the weather is nice today", eid="e-none")
    # Must NOT raise when state is None.
    result = _candidate_from_item(item, "http://127.0.0.1:3000", counter,
                                  state=None)
    assert result is None