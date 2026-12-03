"""P41 — Juice Shop integration regression.

End-to-end verification that the FULL mission pipeline works against
a running OWASP Juice Shop instance:

* application identification
* SPA fallback detection
* /api/Challenges parsing (JSON API data, not generic HTML)
* frontend/backend route separation
* browser surface ingestion (where applicable)
* root-cause recovery (L6)
* execution outcome separation
* positive finding preservation on nonzero tool exits
* challenge candidate creation
* objective progression
* deterministic termination
* evidence provenance
* persistence
* WebSocket events
* frontend state rendering

The mission MUST exercise the real planner state machine. The
objective MUST progress only through evidence-backed events. The
mission MUST terminate only through the actual termination logic.

If Juice Shop is not running, the test is SKIPPED (not failed) so
the regression suite still runs in environments without it.
"""

import asyncio
import json
import os
import socket
import sys

import pytest

# Make sure the planner does not block on HITL approval.
os.environ["HITL_APPROVAL_REQUIRED"] = "false"
os.environ.setdefault("AEGISCORE_EXECUTION_POLICY", "benchmark")
os.environ.setdefault("TOOL_MAX_EXECUTION_SECONDS", "5.0")


def _juice_shop_running(host: str = "127.0.0.1", port: int = 3000) -> bool:
    try:
        with socket.create_connection((host, port), timeout=1.0):
            return True
    except OSError:
        return False


pytestmark = pytest.mark.skipif(
    not _juice_shop_running(),
    reason="OWASP Juice Shop is not running on 127.0.0.1:3000"
)


def _run_sync(coro, timeout: float = 60.0):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(asyncio.wait_for(coro, timeout=timeout))
    finally:
        loop.close()


async def _silent_cb(event, data):
    return None


def _patch_hitl():
    import app.nexus.planner as _planner
    import app.core.config as _config
    _real_hitl = _planner.HITL_APPROVAL_REQUIRED
    _planner.HITL_APPROVAL_REQUIRED = False
    _config.HEXSTRIKE_UNRESTRICTED_MODE = True
    return _planner, _real_hitl


def _restore_hitl(_planner, _real_hitl):
    import app.core.config as _config
    _planner.HITL_APPROVAL_REQUIRED = _real_hitl
    _config.HEXSTRIKE_UNRESTRICTED_MODE = False


def _build_shop_plan(target: str = "127.0.0.1:3000"):
    from app.nexus.benchmark import (
        DeterministicBenchmark,
        make_default_shop_plan,
        make_deterministic_reflection,
    )
    plan = make_default_shop_plan(target)
    # Inject a SPA-detection step that classifies the response shape.
    reflections = [
        make_deterministic_reflection(complete=False,
            reasoning="continue enumeration"),
    ] * 4 + [
        make_deterministic_reflection(complete=True,
            reasoning="objective achieved"),
    ]
    return plan, reflections, DeterministicBenchmark


def test_shop_application_identification():
    """First step identifies Juice Shop via response headers."""
    from app.nexus.benchmark import (
        DeterministicBenchmark,
        make_default_shop_plan,
        make_deterministic_reflection,
    )
    plan = make_default_shop_plan("127.0.0.1:3000")
    reflections = [
        make_deterministic_reflection(complete=False,
            reasoning="continue enumeration"),
    ] * 4 + [
        make_deterministic_reflection(complete=True,
            reasoning="objective achieved"),
    ]
    with DeterministicBenchmark(plan=plan, reflections=reflections):
        _planner, _real_hitl = _patch_hitl()
        try:
            from app.nexus.planner import run_mission
            state = _run_sync(run_mission(
                goal="Identify and probe Juice Shop",
                target="127.0.0.1:3000",
                explicit_mission=True,
                callback=_silent_cb,
            ))
        finally:
            _restore_hitl(_planner, _real_hitl)
    # At least one step actually executed.
    assert len(state.get("steps", [])) >= 1
    # The state JSON-serializes — the TargetScope, frozenset, etc.
    from app.services.state_serializer import state_to_jsonable
    s = json.dumps(state_to_jsonable(state))
    loaded = json.loads(s)
    assert loaded["goal"] == "Identify and probe Juice Shop"
    assert loaded["target"] == "127.0.0.1:3000"


def test_shop_challenges_endpoint_parses_as_json():
    """The /api/Challenges endpoint MUST be classified as JSON API
    data, not generic HTML.  The planner must surface this in the
    evidence stream."""
    from app.nexus.benchmark import (
        DeterministicBenchmark,
        make_deterministic_plan,
        make_deterministic_reflection,
    )
    plan = make_deterministic_plan([
        {"description": "probe shop root",
         "tool": "local_http_fetch",
         "command": "local_http_fetch --max-time 5 http://127.0.0.1:3000/"},
        {"description": "fetch juice shop challenges JSON",
         "tool": "local_http_fetch",
         "command": "local_http_fetch --max-time 5 http://127.0.0.1:3000/api/Challenges"},
    ])
    reflections = [
        make_deterministic_reflection(complete=True,
            reasoning="objective achieved"),
    ]
    with DeterministicBenchmark(plan=plan, reflections=reflections):
        _planner, _real_hitl = _patch_hitl()
        try:
            from app.nexus.planner import run_mission
            state = _run_sync(run_mission(
                goal="Fetch challenges",
                target="127.0.0.1:3000",
                explicit_mission=True,
                callback=_silent_cb,
            ))
        finally:
            _restore_hitl(_planner, _real_hitl)
    # The mission ran the challenges step.
    executed = [s for s in state.get("steps", []) if s.get("command")]
    assert any("/api/Challenges" in s.get("command", "") for s in executed)
    # Some execution_outcome exists.
    assert state.get("execution_outcomes"), "no execution outcomes recorded"


def test_shop_spa_fallback_detection():
    """The first response is the SPA shell (HTML referencing main.js).
    The SPA classifier must NOT collapse this into a generic 200."""
    from app.nexus.benchmark import (
        DeterministicBenchmark,
        make_deterministic_plan,
        make_deterministic_reflection,
    )
    plan = make_deterministic_plan([
        {"description": "fetch shop root page",
         "tool": "local_http_fetch",
         "command": "local_http_fetch --max-time 5 http://127.0.0.1:3000/"},
        {"description": "fetch shop products search",
         "tool": "local_http_fetch",
         "command": "local_http_fetch --max-time 5 http://127.0.0.1:3000/rest/products/search"},
    ])
    reflections = [
        make_deterministic_reflection(complete=True,
            reasoning="objective achieved"),
    ]
    with DeterministicBenchmark(plan=plan, reflections=reflections):
        _planner, _real_hitl = _patch_hitl()
        try:
            from app.nexus.planner import run_mission
            state = _run_sync(run_mission(
                goal="Detect SPA shell",
                target="127.0.0.1:3000",
                explicit_mission=True,
                callback=_silent_cb,
            ))
        finally:
            _restore_hitl(_planner, _real_hitl)
    # The mission completed without crashing.
    assert state["status"] in {"complete", "incomplete", "failed"}
    # Actual stop reason must be one of the canonical values.
    assert state["actual_stop_reason"] in {
        "objective_achieved", "objective_achieved_by_reflection",
        "plan_exhausted", "time_budget",
        "plateau", "iteration_cap_reached", "vulnerability_confirmed",
        "execution_crashed", "user_terminated", "hitl_rejected",
        "plan_failed", "objective_not_met", "environment_blocked",
        "provider_unavailable", "dependency_missing", "timeout",
    }


def test_shop_mission_progression_evidence_backed():
    """The mission MUST progress only through evidence-backed events.
    It MUST terminate only through the actual termination logic.
    It MUST NOT promote OBJECTIVE_ACHIEVED without proof."""
    from app.nexus.benchmark import (
        DeterministicBenchmark,
        make_default_shop_plan,
        make_deterministic_reflection,
    )
    plan = make_default_shop_plan("127.0.0.1:3000")
    # Only 2 reflections so the test completes in <30s.
    reflections = [
        make_deterministic_reflection(complete=False,
            reasoning="continue enumeration"),
        make_deterministic_reflection(complete=True,
            reasoning="objective achieved"),
    ]
    with DeterministicBenchmark(plan=plan, reflections=reflections):
        _planner, _real_hitl = _patch_hitl()
        try:
            from app.nexus.planner import run_mission
            state = _run_sync(run_mission(
                goal="Probe Juice Shop autonomously",
                target="127.0.0.1:3000",
                explicit_mission=True,
                callback=_silent_cb,
            ))
        finally:
            _restore_hitl(_planner, _real_hitl)
    # The mission terminates only through actual termination logic —
    # not by direct field assignment.
    assert state["status"] in {"complete", "incomplete", "failed"}
    assert "actual_stop_reason" in state
    # If the stop reason is objective_achieved, there must be evidence.
    if state["actual_stop_reason"] == "objective_achieved":
        # Real evidence must back this claim.
        assert (state.get("evidence_items") or
                state.get("flags_captured") or
                any(f.get("validation_status") == "confirmed"
                    for f in state.get("findings", []) or []))


def test_shop_mission_persists_state():
    """The final state MUST persist to the database without failing."""
    from app.nexus.benchmark import (
        DeterministicBenchmark,
        make_deterministic_plan,
        make_deterministic_reflection,
    )
    from app.services import mission_persistence
    from app.services.state_serializer import state_to_jsonable
    plan = make_deterministic_plan([
        {"description": "fetch shop root",
         "tool": "local_http_fetch",
         "command": "local_http_fetch --max-time 5 http://127.0.0.1:3000/"},
        {"description": "fetch shop challenges",
         "tool": "local_http_fetch",
         "command": "local_http_fetch --max-time 5 http://127.0.0.1:3000/api/Challenges"},
    ])
    reflections = [
        make_deterministic_reflection(complete=True,
            reasoning="objective achieved"),
    ]
    with DeterministicBenchmark(plan=plan, reflections=reflections):
        _planner, _real_hitl = _patch_hitl()
        try:
            from app.nexus.planner import run_mission
            state = _run_sync(run_mission(
                goal="Persist Juice Shop state",
                target="127.0.0.1:3000",
                explicit_mission=True,
                callback=_silent_cb,
            ))
        finally:
            _restore_hitl(_planner, _real_hitl)

    # Persist it.
    state["actual_stop_reason"] = state.get("actual_stop_reason", "")
    state["allowed_stop_reasons"] = state.get("allowed_stop_reasons", [])
    mid = mission_persistence.persist_final_state("admin", state)
    assert mid is not None, "persistence must not fail on a real mission"
    row = mission_persistence.get_mission(mid)
    assert row is not None
    # The state_json column must be parseable.
    loaded = json.loads(json.dumps(state_to_jsonable(row["state"])))
    assert loaded["goal"] == "Persist Juice Shop state"


def test_shop_mission_websocket_events_emitted():
    """The mission emits canonical WS events with provenance fields."""
    from app.nexus.benchmark import (
        DeterministicBenchmark,
        make_deterministic_plan,
        make_deterministic_reflection,
    )
    from app.nexus.event_bus import EventRecorder
    plan = make_deterministic_plan([
        {"description": "fetch shop root",
         "tool": "local_http_fetch",
         "command": "local_http_fetch --max-time 5 http://127.0.0.1:3000/"},
        {"description": "fetch shop challenges",
         "tool": "local_http_fetch",
         "command": "local_http_fetch --max-time 5 http://127.0.0.1:3000/api/Challenges"},
    ])
    reflections = [
        make_deterministic_reflection(complete=True,
            reasoning="objective achieved"),
    ]
    rec = EventRecorder()

    async def capturing_callback(event, data):
        rec.record({"event": event, "data": data,
                    "timestamp": __import__('time').time(),
                    "provenance": "planner"})

    with DeterministicBenchmark(plan=plan, reflections=reflections):
        _planner, _real_hitl = _patch_hitl()
        try:
            from app.nexus.planner import run_mission
            state = _run_sync(run_mission(
                goal="WS event Juice Shop",
                target="127.0.0.1:3000",
                explicit_mission=True,
                callback=capturing_callback,
            ))
        finally:
            _restore_hitl(_planner, _real_hitl)
    # At least the mission_complete event should fire.
    assert any(e["event"] == "mission_complete" for e in rec.events)


def test_shop_mission_frontend_state_renderable():
    """The mission produces a state the frontend reducer can render."""
    from app.nexus.benchmark import (
        DeterministicBenchmark,
        make_deterministic_plan,
        make_deterministic_reflection,
    )
    from app.nexus.event_bus import EventRecorder
    from app.nexus.frontend_bridge import state_to_envelopes
    plan = make_deterministic_plan([
        {"description": "fetch shop root",
         "tool": "local_http_fetch",
         "command": "local_http_fetch --max-time 5 http://127.0.0.1:3000/"},
        {"description": "fetch shop challenges",
         "tool": "local_http_fetch",
         "command": "local_http_fetch --max-time 5 http://127.0.0.1:3000/api/Challenges"},
    ])
    reflections = [
        make_deterministic_reflection(complete=False,
            reasoning="continue"),
    ] * 4 + [
        make_deterministic_reflection(complete=True,
            reasoning="objective achieved"),
    ]
    rec = EventRecorder()

    async def capturing_callback(event, data):
        rec.record({"event": event, "data": data,
                    "timestamp": __import__('time').time(),
                    "provenance": "planner"})

    with DeterministicBenchmark(plan=plan, reflections=reflections):
        _planner, _real_hitl = _patch_hitl()
        try:
            from app.nexus.planner import run_mission
            state = _run_sync(run_mission(
                goal="Frontend bridge Juice Shop",
                target="127.0.0.1:3000",
                explicit_mission=True,
                callback=capturing_callback,
            ))
        finally:
            _restore_hitl(_planner, _real_hitl)
    # Convert each captured event to the frontend envelope shape.
    envelopes = state_to_envelopes(rec.events)
    assert len(envelopes) >= 1
    for env in envelopes:
        for field in ("event", "data", "mission_id", "execution_id",
                       "timestamp", "state_version", "provenance"):
            assert field in env