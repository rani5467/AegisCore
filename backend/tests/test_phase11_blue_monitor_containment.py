"""Phase 1.1 regression tests: P0 host-impact containment on POST /api/v1/blue/monitor.

Verifies that untrusted monitoring log input submitted by authenticated users
cannot trigger host firewall commands (iptables), subprocesses, or shell calls,
while preserving detection/alerting and keeping admin firewall endpoints intact.
All command execution paths are mocked — zero real firewall commands run.
"""

import asyncio
import os
import subprocess
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from app.api import blue_team as bt
from app.core import security
from app.db import models
from app.db.session import SessionLocal
from app.main import app


def _create_user_headers(username: str, role: str) -> dict:
    db = SessionLocal()
    try:
        user = db.query(models.User).filter(models.User.username == username).first()
        if not user:
            user = models.User(
                username=username,
                hashed_password=security.hash_password("TestPass123!"),
                role=role,
                plan="enterprise",
                email=f"{username}@test.local",
            )
            db.add(user)
            db.flush()
        if not db.query(models.OrganizationMembership).filter(
            models.OrganizationMembership.user_id == user.id,
            models.OrganizationMembership.organization_id == models.LEGACY_ORG_ID,
        ).first():
            db.add(models.OrganizationMembership(
                user_id=user.id,
                organization_id=models.LEGACY_ORG_ID,
                role="owner" if role == "admin" else "analyst",
                status="active",
            ))
        if not db.query(models.WorkspaceMembership).filter(
            models.WorkspaceMembership.user_id == user.id,
            models.WorkspaceMembership.workspace_id == models.LEGACY_WS_ID,
        ).first():
            db.add(models.WorkspaceMembership(
                user_id=user.id,
                workspace_id=models.LEGACY_WS_ID,
                role="lead" if role == "admin" else "viewer",
            ))
        db.commit()
    finally:
        db.close()
    token = security.create_access_token({"sub": username, "role": role})
    return {
        "Authorization": f"Bearer {token}",
        "X-Organization-ID": models.LEGACY_ORG_ID,
        "X-Workspace-ID": models.LEGACY_WS_ID,
    }


@pytest.fixture(autouse=True)
def _reset_blue_monitor_state():
    bt.SCAN_MONITOR.clear()
    bt.BLOCK_HISTORY.clear()
    yield
    bt.SCAN_MONITOR.clear()
    bt.BLOCK_HISTORY.clear()


@pytest.fixture
def _deny_any_host_exec(monkeypatch):
    """Fail immediately if any subprocess, os.system, or exec_gate call runs."""
    gate_calls = []

    async def _forbid_gate(req, **kw):
        gate_calls.append(list(req.argv))
        raise AssertionError(f"Unexpected exec_gate invocation: {req.argv}")

    async def _forbid_gated(argv, **kw):
        gate_calls.append(list(argv))
        raise AssertionError(f"Unexpected _gated invocation: {argv}")

    def _forbid_sync(*args, **kwargs):
        raise AssertionError(f"Unexpected host command call: {args}")

    async def _forbid_async(*args, **kwargs):
        raise AssertionError(f"Unexpected async subprocess call: {args}")

    monkeypatch.setattr("app.core.exec_gate.exec_gate", _forbid_gate)
    monkeypatch.setattr(bt, "_gated", _forbid_gated)
    monkeypatch.setattr(subprocess, "run", _forbid_sync)
    monkeypatch.setattr(subprocess, "Popen", _forbid_sync)
    monkeypatch.setattr(os, "system", _forbid_sync)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", _forbid_async)
    return gate_calls


def test_analyst_high_ai_score_detects_without_iptables(client: TestClient, monkeypatch, _deny_any_host_exec):
    """Ordinary analyst log triggering high AI threat score alerts without executing iptables."""
    headers = _create_user_headers("phase11_analyst_1", "analyst")

    monkeypatch.setattr(
        bt.ai_service,
        "call_local_gemma",
        AsyncMock(return_value={"response": '{"score": 95, "reasoning": "Detected aggressive probing"}'}),
    )

    resp = client.post(
        "/api/v1/blue/monitor",
        json={"log": "SRC=198.51.100.77 SYN port 22 port 80 port 443 scan"},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()

    assert data["status"] == "threat_detected"
    assert data["ip"] == "198.51.100.77"
    assert data["blocked"] is False
    assert data["firewall_action"] == "none"
    assert data["threat_score"] == 95
    assert _deny_any_host_exec == []
    assert "198.51.100.77" not in bt.BLOCK_HISTORY

    # Alert persisted in DB with non-blocking status and accurate description
    db = SessionLocal()
    try:
        alert = db.query(models.Alert).filter(models.Alert.id == data["alert_id"]).first()
        assert alert is not None
        assert alert.source_ip == "198.51.100.77"
        assert alert.type == "threat_detected"
        assert alert.status == "new"
        assert alert.auto_action == ["alert_only"]
        assert "no host firewall block applied" in (alert.description or "")
    finally:
        db.close()


def test_crafted_gateway_or_dns_ip_intensity_burst_never_runs_iptables(client: TestClient, monkeypatch, _deny_any_host_exec):
    """Crafted high-intensity log naming gateway/DNS IPs cannot trigger iptables even if AI fails."""
    headers = _create_user_headers("phase11_analyst_2", "analyst")

    async def _ai_offline(*args, **kwargs):
        raise RuntimeError("LLM unavailable")

    monkeypatch.setattr(bt.ai_service, "call_local_gemma", _ai_offline)

    # First submission seeds window, second burst >= 100 tokens triggers heuristic fallback (score=90)
    burst_log = "8.8.8.8 " + " ".join(f"port {p}" for p in range(1, 110))
    resp = client.post("/api/v1/blue/monitor", json={"log": burst_log}, headers=headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()

    assert data["status"] == "threat_detected"
    assert data["ip"] == "8.8.8.8"
    assert data["blocked"] is False
    assert data["firewall_action"] == "none"
    assert data["threat_score"] == 90
    assert _deny_any_host_exec == []
    assert "8.8.8.8" not in bt.BLOCK_HISTORY

    # Subsequent submission does not claim "already_blocked"
    resp2 = client.post("/api/v1/blue/monitor", json={"log": burst_log}, headers=headers)
    assert resp2.status_code == 200
    assert resp2.json()["status"] == "threat_detected"
    assert resp2.json()["blocked"] is False


def test_low_threat_log_monitored_and_invalid_ip_ignored(client: TestClient, monkeypatch, _deny_any_host_exec):
    """Low-threat logs stay 'monitored'; invalid/crafted octet strings do not match as IPs."""
    headers = _create_user_headers("phase11_analyst_3", "analyst")

    monkeypatch.setattr(
        bt.ai_service,
        "call_local_gemma",
        AsyncMock(return_value={"response": '{"score": 15, "reasoning": "Routine traffic"}'}),
    )

    resp_bad_ip = client.post(
        "/api/v1/blue/monitor",
        json={"log": "999.999.999.999 ; iptables -F INPUT"},
        headers=headers,
    )
    assert resp_bad_ip.status_code == 200
    assert resp_bad_ip.json() == {"status": "no_ip_found"}

    resp_low = client.post(
        "/api/v1/blue/monitor",
        json={"log": "192.0.2.50 normal GET /health"},
        headers=headers,
    )
    assert resp_low.status_code == 200
    low_data = resp_low.json()
    assert low_data["status"] == "monitored"
    assert low_data["ip"] == "192.0.2.50"
    assert low_data["intensity"] == 1
    assert _deny_any_host_exec == []


def test_admin_firewall_endpoints_remain_intact_and_role_gated(client: TestClient, monkeypatch):
    """Separately authorized admin firewall endpoints still route iptables through _gated/exec_gate."""
    analyst_headers = _create_user_headers("phase11_analyst_4", "analyst")
    admin_headers = _create_user_headers("phase11_admin_1", "admin")

    # Analyst remains blocked from admin firewall endpoints
    assert client.post("/api/v1/blue/firewall/block", json={"ip": "203.0.113.10"}, headers=analyst_headers).status_code == 403
    assert client.post("/api/v1/blue/emergency-lockdown", headers=analyst_headers).status_code == 403
    assert client.delete("/api/v1/blue/firewall/unblock/203.0.113.10", headers=analyst_headers).status_code == 403

    # Admin still executes through mocked exec_gate (never real iptables)
    recorded_argvs = []

    async def _mock_exec_gate(req, **kw):
        recorded_argvs.append(list(req.argv))
        return {"returncode": 0, "stdout": "OK", "stderr": "", "output": "OK", "gated": True}

    monkeypatch.setattr("app.core.exec_gate.exec_gate", _mock_exec_gate)

    r_block = client.post("/api/v1/blue/firewall/block", json={"ip": "203.0.113.10"}, headers=admin_headers)
    assert r_block.status_code == 200
    assert r_block.json()["status"] == "success"

    r_unblock = client.delete("/api/v1/blue/firewall/unblock/203.0.113.10", headers=admin_headers)
    assert r_unblock.status_code == 200
    assert r_unblock.json()["status"] == "success"

    r_lock = client.post("/api/v1/blue/emergency-lockdown", headers=admin_headers)
    assert r_lock.status_code == 200
    assert r_lock.json()["status"] == "lockdown_active"

    assert recorded_argvs == [
        ["iptables", "-A", "INPUT", "-s", "203.0.113.10", "-j", "DROP"],
        ["iptables", "-D", "INPUT", "-s", "203.0.113.10", "-j", "DROP"],
        ["iptables", "-A", "INPUT", "-i", "lo", "-j", "ACCEPT"],
        ["iptables", "-A", "INPUT", "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
        ["iptables", "-A", "INPUT", "-j", "DROP"],
    ]
