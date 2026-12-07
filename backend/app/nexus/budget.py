"""NEXUS budget allocation and per-step execution time accounting.

Extracted from ``app.nexus.validation`` for modularity; public helpers remain
re-exported from ``app.nexus.validation`` for backward compatibility.
"""
from __future__ import annotations

import sys
import time
from typing import Dict, Optional

from app.core.config import (
    ESTIMATED_STEP_COST_DEFAULT,
    MISSION_BUDGET_ALLOCATION,
    TOOL_MAX_EXECUTION_SECONDS,
)
from app.nexus.models import MissionState, MissionStep


def phase_allocation() -> Dict[str, float]:
    """The configurable budget split (validated to sum ~1.0)."""
    return dict(MISSION_BUDGET_ALLOCATION)


def remaining_mission_time(state: MissionState, now: float = None) -> float:
    """Seconds of mission budget still available."""
    if (
        getattr(state, "no_time_limit", False)
        or getattr(state, "max_duration", 0) <= 0
        or getattr(state, "max_duration", 0) >= 999999.0
    ):
        return 999999.0
    if now is not None:
        if not getattr(state, "start_time", 0.0):
            return state.max_duration
        return max(0.0, state.max_duration - (now - state.start_time))
    _pm = sys.modules.get("app.nexus.planner")
    if _pm is not None and hasattr(_pm, "time") and hasattr(_pm.time, "time"):
        cur_time = _pm.time.time()
    else:
        cur_time = time.time()
    time_used_wall = (cur_time - state.start_time) if getattr(state, "start_time", 0.0) else 0.0
    start_mono = getattr(state, "start_monotonic", 0.0)
    elapsed_mono = (time.monotonic() - start_mono) if (start_mono and start_mono > 0.0) else 0.0
    elapsed = max(time_used_wall, elapsed_mono)
    return max(0.0, state.max_duration - elapsed)


def phase_budget(state: MissionState, phase: str) -> float:
    """Seconds reserved for ``phase`` out of ``max_duration``."""
    if getattr(state, "max_duration", 0) <= 0:
        return 999999.0
    return state.max_duration * phase_allocation().get(phase, 0.0)


def phase_time_used(state: MissionState, phase: str) -> float:
    return float(state.phase_times.get(phase, 0.0))


def report_reserve(state: MissionState) -> float:
    """Time always kept for reporting/finalization."""
    if getattr(state, "max_duration", 0) <= 0:
        return 0.0
    return phase_budget(state, "REPORT")


def estimated_next_step_cost(state: MissionState, tool: str) -> float:
    """History-based cost estimate for one run of ``tool``."""
    attempts = int(state.tool_attempts.get(tool, 0))
    total = float(state.tool_durations.get(tool, 0.0))
    if attempts > 0 and total > 0:
        return total / attempts
    return ESTIMATED_STEP_COST_DEFAULT


def tool_time_budget(state: MissionState, tool: str) -> float:
    """Per-tool execution budget bounded by remaining time minus report reserve."""
    remaining = remaining_mission_time(state)
    usable = max(0.0, remaining - report_reserve(state))
    return min(TOOL_MAX_EXECUTION_SECONDS, usable)


def tool_budget_check(state: MissionState, tool: str) -> tuple[bool, str]:
    """Refuse a step BEFORE execution when its estimated cost cannot fit."""
    if not tool:
        return True, ""
    est = estimated_next_step_cost(state, tool)
    used = float(state.tool_durations.get(tool, 0.0))
    budget = tool_time_budget(state, tool)
    cap = TOOL_MAX_EXECUTION_SECONDS
    if used + est > cap:
        return False, (
            f"tool '{tool}' would consume {used + est:.0f}s total vs per-tool "
            f"budget {cap:.0f}s"
        )
    reserved = 0.0
    if not _validation_tool_exempt(state, tool):
        reserved = validation_reservation(state)
    if est > budget - reserved:
        return False, (
            f"estimated cost {est:.0f}s exceeds available tool budget "
            f"{budget - reserved:.0f}s (remaining mission time {remaining_mission_time(state):.0f}s "
            f"minus reporting reserve {report_reserve(state):.0f}s"
            + (f" minus validation reservation {reserved:.0f}s" if reserved else "")
            + ")"
        )
    return True, ""


def queued_validation_step(state: MissionState) -> Optional[MissionStep]:
    """The probe/validation step already queued at the current position, if any."""
    steps = getattr(state, "steps", None) or []
    idx = getattr(state, "current_step", 0)
    if not steps or idx is None or idx >= len(steps):
        return None
    step = steps[idx]
    if step is not None and (step.description or "").startswith(("probe:", "validation:")):
        return step
    return None


def validation_reservation(state: MissionState) -> float:
    """Seconds reserved for the next deterministic validation action."""
    from app.nexus.validation import (
        VALIDATION_TOOL_CATEGORIES,
        pending_validation_candidates,
        validation_tool_for,
    )

    pending = pending_validation_candidates(state)
    if not pending:
        return 0.0
    pf = pending[0]
    if "http_request" in VALIDATION_TOOL_CATEGORIES.get(pf.category, ()):
        _tool = "local_http_fetch"
    else:
        _tool = validation_tool_for(state, pf)
    if not _tool:
        return 0.0
    est = estimated_next_step_cost(state, _tool)
    usable = max(0.0, remaining_mission_time(state) - report_reserve(state))
    return min(est, usable)


def _validation_tool_exempt(state: MissionState, tool: str) -> bool:
    """True when ``tool`` IS the pending deterministic validation action."""
    if not tool:
        return False
    _q = queued_validation_step(state)
    if _q is not None and _q.tool == tool:
        return True
    from app.nexus.validation import (
        VALIDATION_TOOL_CATEGORIES,
        pending_validation_candidates,
    )

    pending = pending_validation_candidates(state)
    if not pending:
        return False
    pf = pending[0]
    return (
        tool == "local_http_fetch"
        and "http_request" in VALIDATION_TOOL_CATEGORIES.get(pf.category, ())
    )


def budget_status_render(state: MissionState, next_tool: str = "") -> str:
    """Human-readable budget state exposed to the planner/reflection."""
    lines = [f"- remaining mission time: {remaining_mission_time(state):.0f}s of {state.max_duration:.0f}s"]
    for phase in ("RECON", "ENUMERATION", "VALIDATION", "REPORT"):
        used = phase_time_used(state, phase)
        lines.append(
            f"- {phase}: {used:.0f}s used of {phase_budget(state, phase):.0f}s reserved"
        )
    lines.append(f"- validation time reserved: {phase_budget(state, 'VALIDATION'):.0f}s")
    lines.append(f"- reporting reserve kept: {report_reserve(state):.0f}s")
    lines.append(
        f"- per-tool cap: {TOOL_MAX_EXECUTION_SECONDS:.0f}s | "
        f"estimated next step cost: {estimated_next_step_cost(state, next_tool or 'unknown'):.0f}s"
    )
    if next_tool:
        ok, reason = tool_budget_check(state, next_tool)
        lines.append(
            f"- next step ({next_tool}) budget: {tool_time_budget(state, next_tool):.0f}s "
            + ("OK" if ok else f"REFUSED: {reason}")
        )
    return "\n".join(lines)
