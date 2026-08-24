"""P0-5 / P1-E: UNRESTRICTED_MODE hardening.

The unrestricted switch disables typed tool validation. Benchmarks need it,
so it survives — but it can no longer be enabled by a stray env var alone:

1. the base flag (AEGISCORE_UNRESTRICTED_MODE) must be ON, AND
2. an explicit per-boot acknowledgment must exist — either the
   AEGISCORE_UNRESTRICTED_ACK env var or /etc/aegiscore/unrestricted —
   whose value equals the current boot id, AND
3. the acknowledgment auto-expires after ``ttl_hours`` from first use in
   this process.

The effective mode is exposed via :func:`status` for /api/v1/health and a
persistent red banner is emitted at startup and into every mission trace
(:func:`banner_lines`).
"""
from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Dict, Optional

ACK_ENV = "AEGISCORE_UNRESTRICTED_ACK"
ACK_FILE = Path("/etc/aegiscore/unrestricted")
TTL_HOURS = float(os.environ.get("AEGISCORE_UNRESTRICTED_TTL_HOURS", "4"))

_state: Dict[str, Optional[float]] = {"first_seen": None}


def _boot_id() -> str:
    """Identity of the current boot (systemd boot id when available)."""
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except Exception:
        return f"pid-{os.getpid()}"


def acknowledged_boot_id() -> Optional[str]:
    """The explicit per-boot ack, from env or the dedicated file."""
    v = os.environ.get(ACK_ENV, "").strip()
    if v:
        return v
    try:
        return ACK_FILE.read_text().strip()
    except Exception:
        return None


def effective_mode(flag_value: bool) -> tuple[bool, str]:
    """Decide whether unrestricted mode is REALLY active.

    ``flag_value`` is the raw config flag; the ack + freshness gates are
    applied on top. Returns (active, reason).
    """
    if not flag_value:
        return False, "flag_off"
    ack = acknowledged_boot_id()
    if not ack:
        return False, "missing_ack"
    if ack != _boot_id():
        return False, "stale_ack"
    if _state["first_seen"] is None:
        _state["first_seen"] = time.monotonic()
    elapsed_h = (time.monotonic() - _state["first_seen"]) / 3600.0
    if elapsed_h > TTL_HOURS:
        return False, "ack_expired"
    return True, f"operator_acknowledged (expires in {TTL_HOURS - elapsed_h:.1f}h)"


def status(flag_value: bool) -> dict:
    active, reason = effective_mode(flag_value)
    return {
        "unrestricted_mode": bool(active),
        "reason": reason,
        "ack_required_env": ACK_ENV,
        "ack_file": str(ACK_FILE),
        "ttl_hours": TTL_HOURS,
    }


def banner_lines(flag_value: bool) -> list[str]:
    """Persistent red banner for logs and mission traces."""
    active, reason = effective_mode(flag_value)
    if not active:
        return []
    return [
        "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!",
        "!!  RED ZONE: AEGISCORE UNRESTRICTED MODE IS ACTIVE       !!",
        "!!  Typed tool validation is DISABLED for this process.   !!",
        "!!  This event is recorded in every mission trace.        !!",
        f"!!  {reason:<55}!!",
        "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!",
    ]
