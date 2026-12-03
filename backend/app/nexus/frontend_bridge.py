"""P41 — frontend bridge helpers.

Convert mission event dicts (the in-process shape) to the canonical
:mod:`app.nexus.event_bus.EventEnvelope` shape the frontend reducer
consumes.  This module exists so the Juice Shop integration test (and
future frontend bridges) can verify the contract end-to-end without
booting the actual WebSocket bus.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Iterable, List

from app.nexus.event_bus import EventEnvelope

logger = logging.getLogger(__name__)


def state_to_envelopes(events: Iterable[Dict[str, Any]],
                       mission_id: str = "",
                       iteration: int = 0) -> List[Dict[str, Any]]:
    """Convert raw event dicts to canonical envelopes.

    Each input dict MUST contain at least ``event`` and ``data``.  Any
    missing provenance fields default to safe values so the frontend
    reducer never crashes on partial payloads.
    """
    out: List[Dict[str, Any]] = []
    for raw in events:
        env = EventEnvelope(
            event=raw.get("event", ""),
            data=raw.get("data", {}),
            mission_id=raw.get("mission_id", mission_id),
            iteration=raw.get("iteration", iteration),
            step_id=raw.get("step_id", ""),
            attempt_id=raw.get("attempt_id", ""),
            execution_id=raw.get("execution_id", ""),
            state_version=raw.get("state_version", 0),
            provenance=raw.get("provenance", "planner"),
        )
        out.append(env.to_dict())
    return out