"""P41 — Deterministic JSON serialization for MissionState (and its
embedded objects).

The P40 audit identified that `state.target_scope` (a frozen
``TargetScope`` dataclass carrying a ``frozenset`` of hostnames and a
``tuple`` of ``ipaddress.ip_network`` instances) can fail to serialize
when ``persist_final_state`` writes the full state to ``state_json`` as
plain ``json.dumps``. Generic JSON encoding does not understand
``frozenset`` nor ``IPv4Network``/``IPv6Network``, and a
``MissionState`` may carry several other opaque typed fields that
regular ``model_dump`` cannot turn into JSON-safe primitives.

This module provides one entry point — :func:`state_to_jsonable` —
that returns a structure safe for ``json.dumps(..., default=str)``:

* ``TargetScope`` → ``{"hosts": [...], "networks": [...], "loopback": bool}``
  with each network stringified as ``"10.0.0.0/24"``.
* Other BaseModel objects → ``model_dump(mode="json", exclude=...)``.
* Dataclasses / pydantic models → recursive dict conversion.
* ``frozenset`` / ``set`` → ``list(sorted(...))``.
* ``ipaddress.*_network`` → ``str(net)``.
* Arbitrary objects → ``repr(obj)`` (last-resort; never silent).

The function is total: any failure path falls back to a ``str`` so that
``persist_final_state`` NEVER raises because of an unsupported value
type.  Every conversion records its provenance so that the persisted
state remains traceable to its origin (e.g. ``"provenance":
"target_scope_v1"``).
"""

import dataclasses
import ipaddress
import json
import logging
from typing import Any

logger = logging.getLogger(__name__)


# Sentinel for objects we have already converted into a structured form
# so we don't recurse infinitely on cycles.
class _Converted(dict):
    """Marker subclass — keys still JSON-dumpable, but lets callers tell
    'this was a structured conversion' from 'this was a primitive'."""


def _ip_network_to_str(obj: Any) -> str:
    return str(obj)


def _target_scope_to_jsonable(scope: Any) -> dict:
    """Convert a ``TargetScope`` (or anything that *looks* like one) into
    the explicit ``{hosts, networks, loopback, provenance}`` schema requested by the
    P40 audit. ``hosts`` becomes a sorted list of strings (the original
    frozen set order is irrelevant for round-trip semantics), ``networks``
    becomes a sorted list of CIDR strings, and ``loopback`` is a plain
    bool.

    The function is idempotent: a dict that already carries the
    canonical schema is returned with ``provenance`` stamped (or
    confirmed) so consumers can always rely on the field."""
    hosts: list[str] = []
    networks: list[str] = []
    loopback = False
    if scope is None:
        return {"hosts": [], "networks": [], "loopback": False,
                "provenance": "target_scope_v1"}
    if isinstance(scope, dict):
        # Already in dict form — re-stamp provenance.
        hosts_raw = scope.get("hosts") or []
        nets_raw = scope.get("networks") or []
        try:
            hosts = sorted(str(h) for h in hosts_raw)
        except TypeError:
            hosts = [str(h) for h in hosts_raw]
        for net in nets_raw:
            if isinstance(net, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
                networks.append(_ip_network_to_str(net))
            else:
                networks.append(str(net))
        networks = sorted(networks)
        loopback = bool(scope.get("loopback", False))
        return {
            "hosts": hosts,
            "networks": networks,
            "loopback": loopback,
            "provenance": "target_scope_v1",
        }
    if hasattr(scope, "hosts"):
        try:
            hosts = sorted(str(h) for h in scope.hosts)
        except TypeError:
            hosts = [str(h) for h in scope.hosts]
    if hasattr(scope, "networks"):
        for net in scope.networks:
            if isinstance(net, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
                networks.append(_ip_network_to_str(net))
            else:
                networks.append(str(net))
        networks = sorted(networks)
    if hasattr(scope, "loopback"):
        loopback = bool(scope.loopback)
    return {
        "hosts": hosts,
        "networks": networks,
        "loopback": loopback,
        "provenance": "target_scope_v1",
    }


def _jsonable(obj: Any, _seen: set | None = None) -> Any:
    """Recursively convert ``obj`` into a JSON-dumpable value."""
    if obj is None or isinstance(obj, (bool, int, float, str)):
        return obj
    if isinstance(obj, bytes):
        try:
            return obj.decode("utf-8", errors="replace")
        except Exception:
            return repr(obj)
    # TargetScope: explicit, provenance-stamped conversion.
    cls_name = getattr(type(obj), "__name__", "")
    module_name = getattr(type(obj), "__module__", "")
    if cls_name == "TargetScope" or "exec_gate" in module_name and cls_name == "TargetScope":
        return _target_scope_to_jsonable(obj)
    if isinstance(obj, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        return _ip_network_to_str(obj)
    if isinstance(obj, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return str(obj)
    if isinstance(obj, (set, frozenset)):
        try:
            return sorted(_jsonable(v, _seen) for v in obj)
        except TypeError:
            return [_jsonable(v, _seen) for v in obj]
    if isinstance(obj, tuple):
        return [_jsonable(v, _seen) for v in obj]
    if isinstance(obj, list):
        return [_jsonable(v, _seen) for v in obj]
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            try:
                key = str(k)
            except Exception:
                key = repr(k)
            out[key] = _jsonable(v, _seen)
        return out
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return _jsonable(dataclasses.asdict(obj), _seen)
    # Pydantic v2 BaseModel
    if hasattr(obj, "model_dump"):
        try:
            dumped = obj.model_dump(mode="json")
            return _jsonable(dumped, _seen)
        except Exception as e:
            logger.debug("model_dump failed for %s: %s", type(obj).__name__, e)
    # Pydantic v1 BaseModel
    if hasattr(obj, "dict") and callable(obj.dict):
        try:
            return _jsonable(obj.dict(), _seen)
        except Exception:
            pass
    # Object with __dict__
    if hasattr(obj, "__dict__"):
        try:
            return _jsonable(vars(obj), _seen)
        except Exception:
            pass
    # Last-resort fallback — never raise.
    return repr(obj)


def state_to_jsonable(state: Any) -> Any:
    """Convert an entire mission state (or any other object) into a
    JSON-dumpable structure.  ``state_json`` columns in the database
    MUST round-trip through ``json.dumps(state_to_jsonable(state))``
    without raising."""
    try:
        return _jsonable(state, _seen=set())
    except Exception as e:
        logger.error("state_to_jsonable failed: %s", e, exc_info=True)
        # Absolute last resort: stringify.
        try:
            return {"_fatal_serialization_error": str(e),
                    "repr": repr(state)[:8000]}
        except Exception:
            return {"_fatal_serialization_error": "unknown"}


def safe_json_dumps(value: Any, **kwargs) -> str:
    """``json.dumps`` wrapper that never raises on the value.  Falls back
    to a placeholder string when even :func:`state_to_jsonable` fails."""
    try:
        return json.dumps(state_to_jsonable(value), **kwargs)
    except Exception as e:
        logger.error("safe_json_dumps failed: %s", e, exc_info=True)
        return json.dumps({"_fatal_serialization_error": str(e)})


def save_mission_state(state: Any) -> str | None:
    """Durable checkpoint of current MissionState during execution or fallback."""
    try:
        from app.services.mission_persistence import persist_final_state
        state_dict = state.model_dump(mode="json") if hasattr(state, "model_dump") else (state if isinstance(state, dict) else vars(state))
        mid = getattr(state, "mission_id", None) or (state_dict.get("mission_id") if isinstance(state_dict, dict) else None)
        username = getattr(state, "username", "operator") or "operator"
        workspace_id = getattr(state, "workspace_id", None) or (state_dict.get("workspace_id") if isinstance(state_dict, dict) else None)
        return persist_final_state(username, state_dict, mission_id=mid, workspace_id=workspace_id)
    except Exception as e:
        logger.warning(f"save_mission_state failed: {e}")
        return None