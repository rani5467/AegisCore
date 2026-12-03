"""P0-5 / P1-E regressions: UNRESTRICTED_MODE requires per-boot ack + expires.

Old behavior (vulnerable):
- a single env var (AEGISCORE_UNRESTRICTED_MODE=true) silently disabled ALL
  typed tool validation for the process — any env leak (compose file, CI
  matrix, copied .env) turned off the execution boundary.
- the active mode was not observable via the API and left no trace.

Contract:
- flag ON without ack        -> typed validation STILL ENFORCED
- flag ON, ack != boot id    -> STILL ENFORCED (stale/replayed ack useless)
- flag ON, ack == boot id    -> unrestricted active (validation skipped)
- health endpoint exposes the effective mode
"""
import pytest

from app.core import config as cfg
from app.core.exec_gate import ExecRequest, validate_exec_request, GateDenied
from app.core.unrestricted import (
    ACK_ENV, acknowledged_boot_id, _boot_id, status, _state,
)


def _reset_ack(monkeypatch):
    monkeypatch.delenv(ACK_ENV, raising=False)
    _state["first_seen"] = None


def _deny_cmd():
    """A command the restricted gate always refuses."""
    return "python3 -c 'print(1)'"


def test_flag_off_always_restricted(monkeypatch):
    _reset_ack(monkeypatch)
    monkeypatch.setattr(cfg, "HEXSTRIKE_UNRESTRICTED_MODE", False)
    with pytest.raises(GateDenied):
        validate_exec_request(ExecRequest.from_string(_deny_cmd(), source="test"))


def test_flag_on_without_ack_still_restricted(monkeypatch):
    """THE P0-5 fix: the bare flag no longer disables the gate."""
    _reset_ack(monkeypatch)
    monkeypatch.setattr(cfg, "HEXSTRIKE_UNRESTRICTED_MODE", True)
    active, reason = __import__("app.core.unrestricted", fromlist=["x"]) \
        .effective_mode(True)
    assert not active and reason == "missing_ack"
    with pytest.raises(GateDenied):
        validate_exec_request(ExecRequest.from_string(_deny_cmd(), source="test"))


def test_flag_on_with_matching_boot_ack_still_enforces_host_and_gate(monkeypatch):
    """Phase 1.3 hardening: matching boot ACK on host is rejected, and even in
    isolated dev sandbox mode unrestricted config cannot bypass ToolSpec or interpreter bans."""
    _reset_ack(monkeypatch)
    monkeypatch.setattr(cfg, "HEXSTRIKE_UNRESTRICTED_MODE", True)
    monkeypatch.setenv(ACK_ENV, _boot_id())
    from app.core.unrestricted import effective_mode
    active, reason = effective_mode(True)
    assert not active
    assert reason in ("host_deployment_forbidden", "operator_authorization_required")
    with pytest.raises(GateDenied):
        validate_exec_request(ExecRequest.from_string(_deny_cmd(), source="test"))


def test_flag_on_with_stale_ack_denied(monkeypatch):
    _reset_ack(monkeypatch)
    monkeypatch.setattr(cfg, "HEXSTRIKE_UNRESTRICTED_MODE", True)
    monkeypatch.setenv(ACK_ENV, "not-this-boot")
    from app.core.unrestricted import effective_mode
    active, reason = effective_mode(True)
    assert not active and reason == "stale_ack"
    with pytest.raises(GateDenied):
        validate_exec_request(ExecRequest.from_string(_deny_cmd(), source="test"))


def test_ack_expires_after_ttl(monkeypatch):
    _reset_ack(monkeypatch)
    monkeypatch.setattr(cfg, "HEXSTRIKE_UNRESTRICTED_MODE", True)
    monkeypatch.setenv(ACK_ENV, _boot_id())
    import time as _t
    import app.core.unrestricted as U
    # simulate an ack first observed TTL hours ago
    _state["first_seen"] = _t.monotonic() - (U.TTL_HOURS + 0.01) * 3600
    try:
        active, reason = U.effective_mode(True)
        assert not active and reason == "ack_expired"
    finally:
        _state["first_seen"] = None


def test_status_shape():
    s = status(False)
    assert s["unrestricted_mode"] is False
    assert s["ack_required_env"] == ACK_ENV
