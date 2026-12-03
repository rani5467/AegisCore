"""P41 — WebSocket event contract.

Locks the canonical event surface and the provenance envelope
required on every event.
"""

import pytest

from app.nexus.event_bus import (
    CANONICAL_EVENTS,
    REQUIRED_ENVELOPE_FIELDS,
    EventEmitter,
    EventEnvelope,
    EventRecorder,
    MissionEvent,
)


def test_required_envelope_fields():
    assert set(REQUIRED_ENVELOPE_FIELDS) == {
        "mission_id", "iteration", "step_id", "attempt_id",
        "execution_id", "timestamp", "state_version", "provenance",
    }


def test_canonical_event_set_includes_all_required():
    expected = {
        "execution_start", "execution_end",
        "observation_created", "evidence_created",
        "hypothesis_created", "finding_updated",
        "failure_recorded", "recovery_started", "recovery_completed",
        "objective_updated", "mission_stop", "mission_complete",
    }
    assert expected.issubset(CANONICAL_EVENTS)


def test_envelope_to_dict_has_all_required_fields():
    env = EventEnvelope(
        event="execution_start",
        data={"step_id": "s1", "tool": "nmap"},
        mission_id="m123",
        iteration=2,
        step_id="s1",
        execution_id="e-abc",
    )
    out = env.to_dict()
    for k in REQUIRED_ENVELOPE_FIELDS:
        assert k in out
    assert out["mission_id"] == "m123"
    assert out["iteration"] == 2
    assert out["step_id"] == "s1"
    assert out["execution_id"] == "e-abc"
    assert out["event"] == "execution_start"
    assert out["data"]["tool"] == "nmap"


def test_envelope_auto_generates_execution_id():
    env = EventEnvelope(event="x")
    assert env.execution_id.startswith("e-")
    assert env.timestamp > 0


def test_event_recorder_collects_events():
    rec = EventRecorder()
    rec.record({"event": "execution_start", "data": {}})
    rec.record({"event": "execution_end", "data": {}})
    rec.record({"event": "execution_start", "data": {}})
    assert len(rec.events) == 3
    assert len(rec.by_event("execution_start")) == 2
    assert rec.has_event("execution_end")
    assert not rec.has_event("objective_updated")
    rec.reset()
    assert rec.events == []


def test_event_emitter_emits_envelope():
    rec = EventRecorder()
    em = EventEmitter(mission_id="m1", recorder=rec)
    em.emit_sync("execution_start", {"tool": "nmap"}, step_id="s1")
    assert len(rec.events) == 1
    e = rec.events[0]
    assert e["event"] == "execution_start"
    assert e["mission_id"] == "m1"
    assert e["step_id"] == "s1"
    assert e["provenance"] == "planner"


def test_mission_event_enum_lists_canonical_values():
    actual = {r.value for r in MissionEvent}
    for name in (
        "execution_start", "execution_end",
        "observation_created", "evidence_created",
        "hypothesis_created", "finding_updated",
        "failure_recorded", "recovery_started",
        "recovery_completed", "objective_updated",
        "mission_stop", "mission_complete",
    ):
        assert name in actual


def test_emitter_async_path_records_events():
    import asyncio
    rec = EventRecorder()

    class FakeWS:
        def __init__(self):
            self.sent = []

        async def __call__(self, event, data):
            self.sent.append((event, data))

    ws = FakeWS()
    em = EventEmitter(mission_id="m1", recorder=rec, ws_broadcast=ws)

    async def run():
        await em.emit("objective_updated", {"objective_id": "o1"},
                      step_id="s1", provenance="ctf_objective")

    asyncio.run(run())
    assert len(rec.events) == 1
    # ws_broadcast called with (event, data) for back-compat
    assert ws.sent[0][0] == "objective_updated"