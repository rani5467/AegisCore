"""P41 — MissionState JSON serialization must be deterministic.

The P40 audit identified that ``state.target_scope`` (a frozen
``TargetScope`` dataclass with a ``frozenset`` of hosts and a ``tuple``
of ``ipaddress.ip_network`` instances) was not safely
JSON-serializable. ``persist_final_state`` wrote ``final_state`` as the
raw dict, which breaks whenever the dataclass leaks into the dump.

These tests lock in the contract:

* :func:`state_to_jsonable` always returns JSON-dumpable values.
* Round-trip TargetScope -> JSON -> TargetScope preserves membership.
* ``persist_final_state`` never raises on a state that contains a
  TargetScope-shaped object.
* The persisted row carries ``state_json`` as a valid JSON string.
"""

import json
import pytest

from app.core.exec_gate import TargetScope
from app.services.state_serializer import (
    safe_json_dumps,
    state_to_jsonable,
)


def _target_scope():
    return TargetScope.from_target("127.0.0.1,10.0.0.0/24,localhost")


def test_state_to_jsonable_converts_target_scope_explicitly():
    scope = _target_scope()
    out = state_to_jsonable(scope)
    assert isinstance(out, dict)
    assert "hosts" in out and "networks" in out and "loopback" in out
    assert out["loopback"] is True
    assert "127.0.0.1" in out["hosts"]
    assert "localhost" in out["hosts"]
    assert "10.0.0.0/24" in out["networks"]
    assert out["provenance"] == "target_scope_v1"


def test_state_to_jsonable_handles_frozenset_and_networks():
    scope = _target_scope()
    out = state_to_jsonable(scope)
    # hosts list is plain strings (json-dumpable).
    for h in out["hosts"]:
        assert isinstance(h, str)
    for n in out["networks"]:
        assert isinstance(n, str)


def test_state_to_jsonable_handles_nested_state():
    state = {
        "goal": "test",
        "target": "127.0.0.1",
        "target_scope": _target_scope(),
        "evidence_items": [
            {"id": "e1", "request_urls": frozenset(["a", "b", "c"])},
        ],
        "flags": {"a", "b"},
        "iteration": 3,
        "canonical_asset": {
            "asset_id": "x",
            "canonical_name": "y",
            "host": "127.0.0.1",
        },
    }
    out = state_to_jsonable(state)
    s = json.dumps(out)
    loaded = json.loads(s)
    assert loaded["target_scope"]["provenance"] == "target_scope_v1"
    assert loaded["target_scope"]["loopback"] is True
    # frozenset dumped as sorted list of strings.
    assert loaded["flags"] == ["a", "b"]
    assert loaded["evidence_items"][0]["request_urls"] == ["a", "b", "c"]


def test_state_to_jsonable_handles_dataclass_with_nested_frozenset():
    """The exact failure mode reported in the P40 audit."""
    import dataclasses

    @dataclasses.dataclass(frozen=True)
    class FakeScope:
        hosts: frozenset
        networks: tuple = ()
        loopback: bool = False

    scope = FakeScope(hosts=frozenset({"127.0.0.1", "localhost"}),
                      loopback=True)
    out = state_to_jsonable({"target_scope": scope})
    s = json.dumps(out)
    assert "127.0.0.1" in s and "localhost" in s


def test_safe_json_dumps_never_raises():
    """Even for the worst case (a totally opaque object), the
    serializer must return a JSON string rather than raising."""
    class Opaque:
        def __repr__(self):
            return "<opaque 0xdeadbeef>"

    s = safe_json_dumps(Opaque())
    loaded = json.loads(s)
    # Empty object → empty dict, but it MUST be valid JSON.
    assert isinstance(loaded, dict)

    class WithDict:
        def __init__(self):
            self.marker = "marker-value-xyz"

    obj = WithDict()
    s2 = safe_json_dumps(obj)
    loaded2 = json.loads(s2)
    assert loaded2.get("marker") == "marker-value-xyz"


def test_persist_final_state_does_not_fail_with_target_scope():
    """The full persistence path must accept a final state containing
    a real ``TargetScope`` without falling back to a logged error."""
    from app.services import mission_persistence

    final_state = {
        "goal": "test mission",
        "target": "127.0.0.1",
        "status": "complete",
        "stopped_reason": "objective_achieved",
        "iteration": 2,
        "steps": [],
        "evidence_items": [],
        "findings": [],
        "flags_captured": [],
        "target_scope": _target_scope(),
    }
    mid = mission_persistence.persist_final_state("admin", final_state)
    assert mid is not None
    row = mission_persistence.get_mission(mid)
    assert row is not None
    # state_json must be JSON-parseable.
    state_json = row["state"]
    assert isinstance(state_json, dict)
    assert "target_scope" in state_json
    scope = state_json["target_scope"]
    assert scope["provenance"] == "target_scope_v1"
    assert "127.0.0.1" in scope["hosts"]
    assert "10.0.0.0/24" in scope["networks"]


def test_target_scope_round_trip_serialization():
    scope = _target_scope()
    d = scope.to_dict()
    s = json.dumps(d)
    loaded_dict = json.loads(s)
    reconstructed = TargetScope.from_dict(loaded_dict)
    assert reconstructed.hosts == scope.hosts
    assert reconstructed.networks == scope.networks
    assert reconstructed.loopback == scope.loopback
    assert reconstructed.contains("127.0.0.1")
    assert reconstructed.contains("localhost")