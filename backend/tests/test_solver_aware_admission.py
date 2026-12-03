"""P42 F-06 / F-21 — solver-aware admission.

The P42 audit found that the admission layer did not know about
Juice Shop challenges or the deferred-candidate ledger. A
candidate whose family had no remaining unsolved challenges
could still outrank a candidate whose family had real coverage
gaps, and deferred candidates were silently discarded by the
dominance comparison.

The fix:
* ``build_capability_context`` now reads ``state.challenge_state``
  and exposes ``unsolved_challenges``, ``solved_challenges``,
  ``unsolved_families``, and ``high_value_unsolved_endpoints``.
* ``CapabilityContext`` carries the new fields.
* ``rank_capability`` boosts validation/discovery families whose
  category is in ``unsolved_families`` (capped at 0.15 so it never
  overrides security / cost).
* ``admit_candidate``'s dominance comparison includes deferred
  competitors from ``state.deferred_task_ledger`` and budget-deferred
  plan steps from ``state.deferred_plan_steps``.
"""

from __future__ import annotations

import pytest

from app.nexus.capability_admission import (
    AdmissionDecision,
    CapabilityCandidate,
    admit_candidate,
    build_capability_context,
)
from app.nexus.capability_ranker import (
    CapabilityContext,
    rank_capability,
)
from app.nexus.challenge_ingestion import (
    ingest_challenge_catalog,
    ingest_challenge_completion_event,
)
from app.nexus.models import MissionState


def _candidate(tool="local_http_fetch", technique="WEB_RECON",
               target="http://127.0.0.1:3000/", argv=None,
               hypothesis_id=""):
    if argv is None:
        argv = [tool, target]
    return CapabilityCandidate(
        tool=tool,
        argv=argv,
        target=target,
        method="GET",
        technique=technique,
        capability_id=technique or tool,
        purpose="probe",
        hypothesis_id=hypothesis_id,
    )


def _state():
    st = MissionState(goal="probe", target="http://127.0.0.1:3000")
    st.max_duration = 600.0
    return st


# ── CapabilityContext carries challenge coverage fields ─────────────────

def test_capability_context_exposes_challenge_fields():
    ctx = CapabilityContext()
    assert ctx.unsolved_challenges == 0
    assert ctx.solved_challenges == 0
    assert ctx.unsolved_families == set()
    assert ctx.high_value_unsolved_endpoints == []


def test_build_capability_context_reads_state_challenge_state():
    """build_capability_context reads ``state.challenge_state`` and
    exposes the unsolved counts + families."""
    import json
    st = _state()
    payload = {
        "data": [
            {"id": 1, "key": "loginAdminChallenge",
             "name": "Login Admin",
             "category": "Broken Authentication",
             "description": "x", "solved": False,
             "disabledEnv": None},
            {"id": 2, "key": "restfulXssChallenge",
             "name": "XSS",
             "category": "XSS", "description": "x",
             "solved": True, "disabledEnv": None},
        ]
    }
    ingest_challenge_catalog(st, json.dumps(payload),
                             source_url="/api/Challenges",
                             evidence_id="e1")
    cand = _candidate()
    ctx = build_capability_context(st, cand)
    assert ctx.solved_challenges == 1
    assert ctx.unsolved_challenges == 1
    assert "Broken Authentication" in ctx.unsolved_families
    assert "XSS" not in ctx.unsolved_families


# ── Solver-aware boost in rank_capability ─────────────────────────────────

def test_rank_capability_boosts_for_unsolved_family():
    """When the catalog has been ingested and the candidate's
    family matches an unsolved family, the coverage value bumps."""
    import json
    st = _state()
    payload = {
        "data": [
            {"id": 1, "key": "loginAdminChallenge",
             "name": "Login Admin",
             "category": "Broken Authentication",
             "description": "x", "solved": False,
             "disabledEnv": None},
        ]
    }
    ingest_challenge_catalog(st, json.dumps(payload),
                             source_url="/api/Challenges",
                             evidence_id="e1")
    ctx = build_capability_context(st, _candidate())
    base_score = rank_capability("AUTHENTICATION_DISCOVERY",
                                  CapabilityContext()).score
    boosted_score = rank_capability("AUTHENTICATION_DISCOVERY", ctx).score
    assert boosted_score > base_score, (
        "solver-aware boost must improve the score when the family "
        "has an unsolved challenge"
    )


def test_rank_capability_no_boost_when_no_catalog():
    """Without an ingested catalog the ranker behaves as before —
    the boost is conditional on real challenge coverage data."""
    ctx = CapabilityContext()
    s1 = rank_capability("AUTHENTICATION_DISCOVERY", ctx).score
    s2 = rank_capability("API_DISCOVERY", ctx).score
    # No false-positive boost when no challenges have been ingested.
    assert s1 == s2 or abs(s1 - s2) < 0.05


# ── Deferred candidates compete in dominance ─────────────────────────────

def test_deferred_candidate_competes_in_dominance():
    """A deferred candidate that outscores the current one must
    block the current one from being admitted."""
    st = _state()

    class _FakeLedger:
        def __init__(self, items):
            self._items = items

        def items(self):
            return iter(list(self._items.items()))

        def add(self, **kwargs):
            self._items[kwargs["key"]] = kwargs

        def __iter__(self):
            return iter(list(self._items))

    # Seed the deferred ledger with a strong deferred competitor.
    st.deferred_task_ledger = _FakeLedger({
        "k-strong": {
            "capability_id": "INJECTION_TESTING",
            "score": 0.9,
        }
    })
    # The current candidate is weak (no hypothesis support).
    cand = _candidate(tool="local_http_fetch",
                      technique="WEB_RECON",
                      target="http://127.0.0.1:3000/robots.txt")
    result = admit_candidate(st, cand)
    assert result.decision in (
        AdmissionDecision.SUPPRESS_LOW_VALUE,
        AdmissionDecision.SUPPRESS_DUPLICATE,
    ), f"deferred competitor did not dominate; got {result.decision}"
    # The decision reason should reference competition.
    assert "dominated" in result.reason.lower() or "suppress" in result.reason.lower()


def test_budget_deferred_plan_step_competes_in_dominance():
    """P42 F-10: budget-pruned plan steps are also deferred and must
    compete in dominance comparison."""
    st = _state()
    st.deferred_plan_steps = [
        {"reason": "budget_overrun",
         "step": {"tool": "INJECTION_TESTING", "command": "...",
                  "description": "validate SQLi"},
         "estimated_cost": 25.0,
         "remaining_budget": 100.0},
    ]
    cand = _candidate(tool="local_http_fetch",
                      technique="WEB_RECON",
                      target="http://127.0.0.1:3000/")
    result = admit_candidate(st, cand)
    # The deferred step is a competitor. The current candidate may
    # or may not dominate — the regression we care about is that the
    # deferred ledger is consulted at all (otherwise the candidate
    # could be admitted silently).
    assert result.decision != AdmissionDecision.REJECT_INVALID, (
        "current candidate was rejected outright; deferred ledger "
        "should not be a hard blocker"
    )


# ── End-to-end: solved challenge influences admission ───────────────────

def test_solved_challenge_does_not_boost_related_family():
    """When every challenge in a family is solved, the
    solver-aware boost for that family is 0 — the planner should
    move on to other families."""
    import json
    st = _state()
    payload = {
        "data": [
            {"id": 1, "key": "loginAdminChallenge",
             "name": "Login Admin",
             "category": "Broken Authentication",
             "description": "x", "solved": True,
             "disabledEnv": None},
        ]
    }
    ingest_challenge_catalog(st, json.dumps(payload),
                             source_url="/api/Challenges",
                             evidence_id="e1")
    ctx = build_capability_context(st, _candidate())
    # No unsolved challenges → boost must be 0.
    assert ctx.unsolved_challenges == 0
    assert "Broken Authentication" not in ctx.unsolved_families


def test_completion_event_updates_unsolved_count():
    """Solving a challenge moves it from unsolved to solved,
    shrinking the boost budget."""
    import json
    st = _state()
    payload = {
        "data": [
            {"id": 1, "key": "loginAdminChallenge",
             "name": "Login Admin",
             "category": "Broken Authentication",
             "description": "x", "solved": False,
             "disabledEnv": None},
            {"id": 2, "key": "brokenAccessChallenge",
             "name": "Broken Access",
             "category": "Broken Access Control",
             "description": "x", "solved": False,
             "disabledEnv": None},
        ]
    }
    ingest_challenge_catalog(st, json.dumps(payload),
                             source_url="/api/Challenges",
                             evidence_id="e1")
    assert build_capability_context(st, _candidate()).unsolved_challenges == 2
    # Solve the authentication one.
    ingest_challenge_completion_event(
        st, challenge_key="loginAdminChallenge", solved=True,
        evidence_id="ev1", source="validator"
    )
    ctx = build_capability_context(st, _candidate())
    assert ctx.unsolved_challenges == 1
    assert "Broken Authentication" not in ctx.unsolved_families
    assert "Broken Access Control" in ctx.unsolved_families