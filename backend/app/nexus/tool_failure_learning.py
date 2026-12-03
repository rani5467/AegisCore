"""Additive hardening: capability failure telemetry and adaptive learning.

Health states:
- AVAILABLE
- DEGRADED
- UNAVAILABLE
- DENIED
- TIMEOUT
- MISCONFIGURED
- REDUNDANT

Records tool failure telemetry and applies bounded, surface- and mission-aware
ranking discounts to avoid budget waste on repetitive failures.
"""
from __future__ import annotations

import logging
import time
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

TOOL_STATE_AVAILABLE = "AVAILABLE"
TOOL_STATE_DEGRADED = "DEGRADED"
TOOL_STATE_UNAVAILABLE = "UNAVAILABLE"
TOOL_STATE_DENIED = "DENIED"
TOOL_STATE_TIMEOUT = "TIMEOUT"
TOOL_STATE_MISCONFIGURED = "MISCONFIGURED"
TOOL_STATE_REDUNDANT = "REDUNDANT"

_DEFAULT_COOLDOWNS = {
    TOOL_STATE_TIMEOUT: 120.0,
    TOOL_STATE_MISCONFIGURED: 300.0,
    TOOL_STATE_DEGRADED: 600.0,
    TOOL_STATE_DENIED: 600.0,
    TOOL_STATE_UNAVAILABLE: 1800.0,
}

_TOOL_ALTERNATIVES = {
    "dirbuster": ["ffuf", "dirsearch", "gobuster"],
    "dirb": ["ffuf", "dirsearch"],
    "nuclei": ["local_http_fetch", "sqlmap", "dalfox"],
    "feroxbuster": ["ffuf", "dirsearch"],
    "wfuzz": ["ffuf", "local_http_fetch"],
}


def record_tool_failure(
    state: Any,
    tool: str,
    failure_type: str,
    command_signature: str = "",
    target_surface: str = "",
    alternative: Optional[str] = None,
) -> Dict[str, Any]:
    """Record structured capability failure telemetry on MissionState."""
    telemetry = getattr(state, "tool_failure_telemetry", None)
    if telemetry is None:
        telemetry = {}
        state.tool_failure_telemetry = telemetry

    key = f"{tool}:{target_surface}" if target_surface else tool
    entry = telemetry.setdefault(key, {
        "tool": tool,
        "failure_type": failure_type,
        "command_signature": command_signature,
        "target_surface": target_surface,
        "failure_count": 0,
        "last_failure": 0.0,
        "cooldown_until": 0.0,
        "health_state": TOOL_STATE_AVAILABLE,
        "alternative_capability": alternative or _TOOL_ALTERNATIVES.get(tool, [None])[0],
    })

    entry["failure_count"] = int(entry.get("failure_count", 0)) + 1
    now = time.time()
    entry["last_failure"] = now
    entry["failure_type"] = failure_type

    # Map failure type to health state
    f_up = failure_type.upper()
    if "TIMEOUT" in f_up:
        health = TOOL_STATE_TIMEOUT
    elif "RESOLUTION" in f_up or "DNS" in f_up:
        health = TOOL_STATE_UNAVAILABLE
    elif "HEADLESS" in f_up or "GUI" in f_up:
        health = TOOL_STATE_DEGRADED
    elif "DENIED" in f_up or "POLICY" in f_up:
        health = TOOL_STATE_DENIED
    elif "MISCONFIGURED" in f_up or "SYNTAX" in f_up or "USAGE" in f_up:
        health = TOOL_STATE_MISCONFIGURED
    elif "UNAVAILABLE" in f_up or "NOT_FOUND" in f_up:
        health = TOOL_STATE_UNAVAILABLE
    else:
        health = TOOL_STATE_DEGRADED

    entry["health_state"] = health
    cooldown_secs = _DEFAULT_COOLDOWNS.get(health, 60.0)
    entry["cooldown_until"] = now + cooldown_secs

    # Also record on tool-level entry if surface-specific
    if target_surface and tool in telemetry:
        tool_entry = telemetry[tool]
        tool_entry["failure_count"] = int(tool_entry.get("failure_count", 0)) + 1
        tool_entry["last_failure"] = now

    logger.warning(
        f"[TOOL_LEARNING] Tool {tool} on surface '{target_surface}' marked {health} "
        f"(count={entry['failure_count']}, cooldown={cooldown_secs}s)"
    )
    return entry


def get_tool_health_status(state: Any, tool: str, target_surface: str = "") -> str:
    """Return health state of the tool (surface-specific first, then tool-wide)."""
    telemetry = getattr(state, "tool_failure_telemetry", {}) or {}
    now = time.time()

    # Check surface-specific first
    if target_surface:
        key = f"{tool}:{target_surface}"
        if key in telemetry:
            entry = telemetry[key]
            if now < float(entry.get("cooldown_until", 0.0)):
                return entry.get("health_state", TOOL_STATE_AVAILABLE)

    # Check tool-wide
    if tool in telemetry:
        entry = telemetry[tool]
        if now < float(entry.get("cooldown_until", 0.0)):
            return entry.get("health_state", TOOL_STATE_AVAILABLE)

    return TOOL_STATE_AVAILABLE


def get_tool_penalty(state: Any, tool: str, target_surface: str = "") -> float:
    """Compute score penalty for capability ranking based on failure learning."""
    health = get_tool_health_status(state, tool, target_surface)
    if health == TOOL_STATE_UNAVAILABLE:
        return -10.0
    if health == TOOL_STATE_DEGRADED:
        return -3.5
    if health == TOOL_STATE_DENIED:
        return -4.0
    if health == TOOL_STATE_MISCONFIGURED:
        return -3.0
    if health == TOOL_STATE_TIMEOUT:
        return -2.5
    if health == TOOL_STATE_REDUNDANT:
        return -2.0
    return 0.0


def get_suggested_alternatives(state: Any, tool: str) -> List[str]:
    """Return available alternative tools for a degraded/suppressed tool."""
    return _TOOL_ALTERNATIVES.get(tool, [])
