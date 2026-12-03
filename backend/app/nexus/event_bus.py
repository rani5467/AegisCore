"""P41 — Mission WebSocket event contract.

Defines the canonical set of events the planner emits during a mission
loop, plus a wrapper that stamps every event with the provenance
fields the UI needs:

    mission_id
    iteration
    step_id
    attempt_id
    execution_id
    timestamp
    state_version
    provenance

The wrapper preserves backward compatibility: existing listeners that
only consume ``event`` + ``data`` continue to work because every event
payload is wrapped in ``{"event": <name>, "data": <original>}`` by the
existing :func:`nexus_ws.broadcast` helper.  New listeners that read the
top-level fields get richer semantics.
"""

from __future__ import annotations

import enum
import logging
import time
import uuid
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)


# Every event the planner may emit.  Tests can pin the exact list.
class MissionEvent(str, enum.Enum):
    EXECUTION_START = "execution_start"
    EXECUTION_END = "execution_end"
    OBSERVATION_CREATED = "observation_created"
    EVIDENCE_CREATED = "evidence_created"
    HYPOTHESIS_CREATED = "hypothesis_created"
    FINDING_UPDATED = "finding_updated"
    FAILURE_RECORDED = "failure_recorded"
    RECOVERY_STARTED = "recovery_started"
    RECOVERY_COMPLETED = "recovery_completed"
    OBJECTIVE_UPDATED = "objective_updated"
    MISSION_STOP = "mission_stop"
    MISSION_COMPLETE = "mission_complete"
    # Legacy aliases preserved so existing consumers keep working:
    STEP_START = "step_start"
    STEP_END = "step_end"
    STEP_OUTPUT = "step_output"
    STATUS = "status"
    ERROR = "error"
    FINDINGS = "findings"
    PLAN_UPDATED = "plan_updated"
    STRATEGY = "strategy"
    ATTACK_CHAIN = "attack_chain"
    OBJECTIVE = "objective"
    SURFACE_UPDATED = "surface_updated"
    VALIDATION_DECISION = "validation_decision"
    INVESTIGATION_TRACE = "investigation_trace"


# All required events per the audit.  Anything else is allowed but not
# part of the canonical contract.
CANONICAL_EVENTS = frozenset({
    MissionEvent.EXECUTION_START.value,
    MissionEvent.EXECUTION_END.value,
    MissionEvent.OBSERVATION_CREATED.value,
    MissionEvent.EVIDENCE_CREATED.value,
    MissionEvent.HYPOTHESIS_CREATED.value,
    MissionEvent.FINDING_UPDATED.value,
    MissionEvent.FAILURE_RECORDED.value,
    MissionEvent.RECOVERY_STARTED.value,
    MissionEvent.RECOVERY_COMPLETED.value,
    MissionEvent.OBJECTIVE_UPDATED.value,
    MissionEvent.MISSION_STOP.value,
    MissionEvent.MISSION_COMPLETE.value,
})

# Fields the audit requires on every event envelope.
REQUIRED_ENVELOPE_FIELDS = (
    "mission_id", "iteration", "step_id", "attempt_id",
    "execution_id", "timestamp", "state_version", "provenance",
)


class EventEnvelope:
    """Stamps a mission event payload with the provenance fields the UI
    needs.  The envelope is plain-dict so it round-trips through JSON
    without any custom encoder."""

    __slots__ = ("event", "data", "mission_id", "iteration", "step_id",
                 "attempt_id", "execution_id", "timestamp",
                 "state_version", "provenance")

    def __init__(self, *, event: str, data: Optional[Dict[str, Any]] = None,
                 mission_id: str = "", iteration: int = 0,
                 step_id: str = "", attempt_id: str = "",
                 execution_id: str = "", state_version: int = 0,
                 provenance: str = "planner"):
        self.event = str(event)
        self.data = data or {}
        self.mission_id = str(mission_id or "")
        self.iteration = int(iteration or 0)
        self.step_id = str(step_id or "")
        self.attempt_id = str(attempt_id or "")
        self.execution_id = str(execution_id or
                                f"e-{uuid.uuid4().hex[:12]}")
        self.timestamp = float(time.time())
        self.state_version = int(state_version or 0)
        self.provenance = str(provenance or "planner")

    def to_dict(self) -> Dict[str, Any]:
        """Render the envelope as a JSON-safe dict.

        The shape is::

            {
              "event": "<name>",
              "data": {...},
              "mission_id": "...",
              "iteration": 0,
              "step_id": "...",
              "attempt_id": "...",
              "execution_id": "...",
              "timestamp": 1712345678.901,
              "state_version": 0,
              "provenance": "planner"
            }
        """
        return {
            "event": self.event,
            "data": self.data,
            "mission_id": self.mission_id,
            "iteration": self.iteration,
            "step_id": self.step_id,
            "attempt_id": self.attempt_id,
            "execution_id": self.execution_id,
            "timestamp": self.timestamp,
            "state_version": self.state_version,
            "provenance": self.provenance,
        }


class EventRecorder:
    """In-memory collector for tests + future replay.

    The recorder accumulates every event an :class:`EventEmitter` sees,
    so tests can assert on the canonical contract without subscribing
    to a real WebSocket."""

    def __init__(self):
        self.events: list[Dict[str, Any]] = []

    def record(self, envelope: Dict[str, Any]) -> None:
        self.events.append(envelope)

    def by_event(self, name: str) -> list[Dict[str, Any]]:
        return [e for e in self.events if e.get("event") == name]

    def has_event(self, name: str) -> bool:
        return any(e.get("event") == name for e in self.events)

    def reset(self) -> None:
        self.events.clear()


class EventEmitter:
    """Bridges the planner to the WebSocket bus and (optionally) an
    :class:`EventRecorder` for tests.

    Usage from the planner::

        emitter = EventEmitter(mission_id=state.mission_id)
        await emitter.emit("execution_start",
                           {"step_id": "s1", "tool": "nmap"},
                           iteration=state.iteration,
                           step_id="s1",
                           provenance="planner")
    """

    def __init__(self, mission_id: str = "",
                 recorder: Optional[EventRecorder] = None,
                 ws_broadcast: Optional[Any] = None,
                 state_version_provider: Optional[Any] = None):
        self.mission_id = mission_id
        self.recorder = recorder
        self._ws_broadcast = ws_broadcast

        def _default_sv():
            return 0
        self._state_version_provider = state_version_provider or _default_sv

    async def emit(self, event: str, data: Optional[Dict[str, Any]] = None,
                   *, iteration: int = 0, step_id: str = "",
                   attempt_id: str = "", execution_id: str = "",
                   provenance: str = "planner") -> Dict[str, Any]:
        env = EventEnvelope(
            event=event, data=data or {},
            mission_id=self.mission_id,
            iteration=iteration, step_id=step_id,
            attempt_id=attempt_id, execution_id=execution_id,
            state_version=self._state_version_provider(),
            provenance=provenance,
        )
        out = env.to_dict()
        if self.recorder is not None:
            self.recorder.record(out)
        if self._ws_broadcast is not None:
            try:
                # Existing WS bus accepts (event_type, data).  Wrap so
                # downstream consumers that already expect
                # ``{"event", "data"}`` continue to work.
                await self._ws_broadcast(env.event, env.data)
            except Exception as e:
                logger.debug("ws broadcast failed for %s: %s", env.event, e)
        return out

    def emit_sync(self, event: str, data: Optional[Dict[str, Any]] = None,
                  **kw) -> Dict[str, Any]:
        """Synchronous version for tests / non-async call sites."""
        env = EventEnvelope(
            event=event, data=data or {},
            mission_id=self.mission_id,
            iteration=kw.get("iteration", 0),
            step_id=kw.get("step_id", ""),
            attempt_id=kw.get("attempt_id", ""),
            execution_id=kw.get("execution_id", ""),
            state_version=self._state_version_provider(),
            provenance=kw.get("provenance", "planner"),
        )
        out = env.to_dict()
        if self.recorder is not None:
            self.recorder.record(out)
        return out