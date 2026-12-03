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
UNRESTRICTED_BREAKGLASS_ENV = "AEGISCORE_UNRESTRICTED_BREAKGLASS"
DEV_SANDBOX_ENV = "AEGISCORE_DEV_SANDBOX"
OPERATOR_ENV = "AEGISCORE_UNRESTRICTED_OPERATOR"

_PRODUCTION_ENVS = frozenset({"production", "prod", "staging"})
_HOST_DEPLOYMENTS = frozenset({"host", "baremetal", "bare-metal", "systemd", "server", "appliance"})
_DISALLOWED_ACK_TOKENS = frozenset({"auto", "test", "current", "true", "1", "yes"})


def _configured_envs() -> set[str]:
    vals = {
        os.environ.get("AEGISCORE_ENV", "").strip().lower(),
        os.environ.get("ENVIRONMENT", "").strip().lower(),
        os.environ.get("NODE_ENV", "").strip().lower(),
        os.environ.get("APP_ENV", "").strip().lower(),
        os.environ.get("HEXSTRIKE_ENV", "").strip().lower(),
    }
    try:
        from app.core import config as _cfg
        cfg_env = getattr(_cfg, "RUNTIME_ENV", "")
        if cfg_env:
            vals.add(str(cfg_env).strip().lower())
    except Exception:
        pass
    vals.discard("")
    return vals


def is_production_deployment() -> bool:
    if _configured_envs() & _PRODUCTION_ENVS:
        return True
    try:
        from app.core import config as _cfg
        if getattr(_cfg, "PRODUCTION_MODE", False):
            return True
    except Exception:
        pass
    return False


def is_host_deployment() -> bool:
    deployments = {
        os.environ.get("AEGISCORE_DEPLOYMENT", "").strip().lower(),
        os.environ.get("DEPLOYMENT_MODE", "").strip().lower(),
        os.environ.get("AEGISCORE_RUNTIME_TARGET", "").strip().lower(),
    }
    if (deployments | _configured_envs()) & _HOST_DEPLOYMENTS:
        return True
    if os.environ.get("AEGISCORE_HOST_DEPLOYMENT", "").strip().lower() in ("true", "1", "yes"):
        return True
    if not _in_isolated_dev_sandbox():
        return True
    return False


def _in_isolated_dev_sandbox() -> bool:
    raw_env = os.environ.get("AEGISCORE_ENV", "").strip().lower()
    if raw_env != "development":
        return False
    if os.environ.get(DEV_SANDBOX_ENV, "").strip().lower() not in ("true", "1", "yes"):
        return False
    in_container = (
        Path("/.dockerenv").exists()
        or Path("/run/.containerenv").exists()
        or os.environ.get("AEGISCORE_CONTAINER_ISOLATION", "").strip().lower() in ("true", "1", "yes")
    )
    return in_container


def _current_process_operator() -> str:
    try:
        import pwd
        return pwd.getpwuid(os.geteuid()).pw_name
    except Exception:
        return os.environ.get("USER", "").strip()


def _dev_operator_authorized() -> bool:
    designated = os.environ.get(OPERATOR_ENV, "").strip()
    if not designated or designated.lower() in ("*", "auto", "any", "all"):
        return False
    current = _current_process_operator()
    return bool(current) and designated == current

# Startup immutable flag captured at process import time from OS environment.
# Runtime API calls MUST NOT be able to toggle this security boundary.
STARTUP_UNRESTRICTED_FLAG: bool = (
    os.environ.get("AEGISCORE_UNRESTRICTED_MODE", "").strip().lower() in ("true", "1", "yes")
    or os.environ.get("HEXSTRIKE_UNRESTRICTED_MODE", "").strip().lower() in ("true", "1", "yes")
)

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

    # Production fail-closed invariant: unrestricted mode is strictly prohibited
    # in production/staging regardless of acks or legacy breakglass variables.
    if is_production_deployment():
        if ack.lower() in _DISALLOWED_ACK_TOKENS:
            return False, "production_auto_ack_rejected"
        breakglass = (
            os.environ.get("AEGISCORE_UNRESTRICTED_BREAKGLASS", "")
            or os.environ.get("AEGISCORE_PRODUCTION_BREAKGLASS", "")
        ).strip().lower()
        if breakglass not in ("true", "1", "yes"):
            return False, "production_breakglass_required"
        return False, "production_unrestricted_forbidden"

    # Reject placeholder / automatic acknowledgments in every environment.
    if ack.lower() in _DISALLOWED_ACK_TOKENS:
        return False, "auto_ack_rejected"

    if ack != _boot_id():
        return False, "stale_ack"

    if _state["first_seen"] is not None:
        elapsed_h = (time.monotonic() - _state["first_seen"]) / 3600.0
        if elapsed_h > TTL_HOURS:
            return False, "ack_expired"

    # Host deployment fail-closed invariant: unrestricted mode is prohibited on
    # host deployments and requires explicit isolated development sandbox flags.
    if is_host_deployment():
        return False, "host_deployment_forbidden"

    # Explicit operator binding required for narrowly scoped dev sandbox usage.
    if not _dev_operator_authorized():
        return False, "operator_authorization_required"

    if _state["first_seen"] is None:
        _state["first_seen"] = time.monotonic()
    elapsed_h = (time.monotonic() - _state["first_seen"]) / 3600.0
    if elapsed_h > TTL_HOURS:
        return False, "ack_expired"
    return True, f"operator_acknowledged (expires in {TTL_HOURS - elapsed_h:.1f}h)"


def is_unrestricted_active(flag_value: Optional[bool] = None) -> bool:
    """Canonical server-wide check for unrestricted execution mode.

    If flag_value is omitted, checks config.HEXSTRIKE_UNRESTRICTED_MODE
    (validated via effective_mode). Runtime API mutations are blocked at the
    router boundary, preserving startup configuration integrity.
    """
    if flag_value is None:
        from app.core import config as _cfg
        flag = getattr(_cfg, "HEXSTRIKE_UNRESTRICTED_MODE", getattr(_cfg, "UNRESTRICTED_MODE_STARTUP", STARTUP_UNRESTRICTED_FLAG))
    else:
        flag = flag_value
    active, _ = effective_mode(flag)
    return bool(active)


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
