"""Phase 1.3 regression tests: ExecGate, ToolSpec, HITL, and host-control hardening.

Covers all 13 security verification requirements:
1. Unrestricted mode disabled when configuration is absent.
2. ACK=auto (and test/current) never authorizes unrestricted mode.
3. Unrestricted mode rejected in production and host deployments.
4. Unrestricted configuration cannot bypass ToolSpec validation.
5. Unknown or unregistered tools remain rejected.
6. SAFE_READ cannot authorize arbitrary command execution or action downgrades.
7. Privileged operations still require appropriate authorization.
8. HITL cannot be disabled by unrestricted-mode configuration.
9. Invalid, expired, or context-mismatched approval tokens fail closed.
10. Single-use approval token and separation-of-duties behavior remain intact.
11. Existing legitimate SAFE_READ operations still work.
12. Existing authorized firewall and host-control paths remain correctly gated.
13. Zero real subprocess, shell, network, or host firewall commands execute.
"""
from __future__ import annotations

import asyncio
import hashlib
import importlib
import os
import subprocess
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import dotenv
import pytest
from jose import jwt

from app.core import config as cfg
from app.core import security
from app.core.exec_gate import (
    ExecRequest,
    GateDenied,
    RiskClass,
    TargetScope,
    exec_gate,
    validate_exec_request,
)
from app.core.tenant_context import TenantContext, current_tenant_ctx
from app.db import models
from app.db.session import SessionLocal
from app.main import app


# ── Autouse safety fence: zero real host commands may run in Phase 1.3 tests ──


@pytest.fixture(autouse=True)
def _forbid_real_host_commands(monkeypatch):
    """Fail immediately if any test triggers a real subprocess, os.system, or os.kill."""

    def _deny_sync(*args, **kwargs):
        raise AssertionError(f"Real synchronous host execution forbidden in tests: {args}")

    async def _deny_async(*args, **kwargs):
        raise AssertionError(f"Real async host execution forbidden in tests: {args}")

    monkeypatch.setattr(subprocess, "run", _deny_sync)
    monkeypatch.setattr(subprocess, "Popen", _deny_sync)
    monkeypatch.setattr(subprocess, "check_output", _deny_sync)
    monkeypatch.setattr(os, "system", _deny_sync)
    monkeypatch.setattr(os, "kill", _deny_sync)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", _deny_async)
    monkeypatch.setattr(asyncio, "create_subprocess_shell", _deny_async)


@pytest.fixture
def _reset_unrestricted_state(monkeypatch):
    import app.core.unrestricted as U

    orig_first = U._state.get("first_seen")
    U._state["first_seen"] = None
    yield U
    U._state["first_seen"] = orig_first


def _reload_config_isolated(monkeypatch, env_overrides: dict[str, str]):
    """Run importlib.reload(cfg) inside an isolated monkeypatch context without leaking."""
    clean = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("AEGISCORE_", "HEXSTRIKE_", "HITL_", "ENVIRONMENT", "NODE_ENV", "APP_ENV", "DEPLOYMENT_MODE"))
    }
    clean.update(env_overrides)
    if clean.get("AEGISCORE_ENV", "").strip().lower() in ("production", "prod", "staging"):
        # CI runners without a .env lack SECRET_KEY; provide a strong test secret so
        # production flag validation does not raise and leave cfg.PRODUCTION_MODE leaked.
        clean.setdefault("SECRET_KEY", "test-production-signing-key-minimum-32-chars-verified")
    try:
        with monkeypatch.context() as mp:
            mp.setattr(dotenv, "load_dotenv", lambda *a, **k: False)
            mp.setattr(os, "environ", clean)
            reloaded = importlib.reload(cfg)
            result = SimpleNamespace(
                PRODUCTION_MODE=reloaded.PRODUCTION_MODE,
                UNRESTRICTED_MODE_STARTUP=reloaded.UNRESTRICTED_MODE_STARTUP,
                HEXSTRIKE_UNRESTRICTED_MODE=reloaded.HEXSTRIKE_UNRESTRICTED_MODE,
                HITL_APPROVAL_REQUIRED=reloaded.HITL_APPROVAL_REQUIRED,
            )
    finally:
        importlib.reload(cfg)
    return result


def _create_user_headers(username: str, role: str) -> dict[str, str]:
    db = SessionLocal()
    try:
        user = db.query(models.User).filter(models.User.username == username).first()
        if not user:
            user = models.User(
                username=username,
                hashed_password=security.hash_password("Phase13Pass123!"),
                role=role,
                plan="enterprise",
                email=f"{username}@phase13.local",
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


def _make_lead_ctx(
    *,
    user_id: int = 201,
    username: str = "phase13_lead",
    org_id: str = "org-alpha",
    ws_id: str = "ws-alpha-1",
) -> TenantContext:
    return TenantContext(
        user_id=user_id,
        username=username,
        organization_id=org_id,
        workspace_id=ws_id,
        organization_role="owner",
        workspace_role="lead",
    )


# ── 1-3: Secure defaults, ACK=auto rejection, production & host rejection ──────


def test_01_unrestricted_disabled_when_configuration_absent(monkeypatch, _reset_unrestricted_state):
    U = _reset_unrestricted_state
    reloaded = _reload_config_isolated(monkeypatch, {})
    assert reloaded.UNRESTRICTED_MODE_STARTUP is False
    assert reloaded.HEXSTRIKE_UNRESTRICTED_MODE is False
    assert reloaded.HITL_APPROVAL_REQUIRED is True
    monkeypatch.delenv(U.ACK_ENV, raising=False)
    monkeypatch.delenv("AEGISCORE_UNRESTRICTED_MODE", raising=False)
    monkeypatch.delenv("HEXSTRIKE_UNRESTRICTED_MODE", raising=False)
    assert U.effective_mode(False) == (False, "flag_off")
    active, reason = U.effective_mode(True)
    assert active is False
    assert reason == "missing_ack"
    assert U.is_unrestricted_active() is False


@pytest.mark.parametrize("bad_ack", ["auto", "AUTO", "test", "current", "true", "1", "yes"])
@pytest.mark.parametrize("env_name", ["development", "test", "host", "production"])
def test_02_auto_and_placeholder_acks_never_authorize(monkeypatch, _reset_unrestricted_state, bad_ack, env_name):
    U = _reset_unrestricted_state
    monkeypatch.setenv("AEGISCORE_ENV", env_name)
    monkeypatch.setenv(U.ACK_ENV, bad_ack)
    monkeypatch.setenv("AEGISCORE_DEV_SANDBOX", "true")
    monkeypatch.setenv("AEGISCORE_CONTAINER_ISOLATION", "true")
    monkeypatch.setenv(U.OPERATOR_ENV, U._current_process_operator() or "kam")

    active, reason = U.effective_mode(True)
    assert active is False
    assert "rejected" in reason or "forbidden" in reason


def test_03_rejected_in_production_and_host_deployments(monkeypatch, _reset_unrestricted_state):
    U = _reset_unrestricted_state
    boot = U._boot_id()

    # Production rejects even with matching boot_id and legacy breakglass env vars
    for prod_env in ("production", "prod", "staging"):
        monkeypatch.setenv("AEGISCORE_ENV", prod_env)
        monkeypatch.setenv(U.ACK_ENV, boot)
        monkeypatch.setenv("AEGISCORE_UNRESTRICTED_BREAKGLASS", "true")
        monkeypatch.setenv("AEGISCORE_PRODUCTION_BREAKGLASS", "true")
        monkeypatch.setenv("AEGISCORE_DEV_SANDBOX", "true")
        monkeypatch.setenv("AEGISCORE_CONTAINER_ISOLATION", "true")
        monkeypatch.setenv(U.OPERATOR_ENV, U._current_process_operator() or "kam")
        active, reason = U.effective_mode(True)
        assert active is False
        assert reason == "production_unrestricted_forbidden"

    # Host deployments reject even with matching boot_id in development
    monkeypatch.delenv("AEGISCORE_UNRESTRICTED_BREAKGLASS", raising=False)
    monkeypatch.delenv("AEGISCORE_PRODUCTION_BREAKGLASS", raising=False)
    monkeypatch.setenv("AEGISCORE_ENV", "development")
    monkeypatch.setenv(U.ACK_ENV, boot)

    # Default host deployment (no isolated dev sandbox)
    monkeypatch.delenv("AEGISCORE_DEV_SANDBOX", raising=False)
    monkeypatch.delenv("AEGISCORE_CONTAINER_ISOLATION", raising=False)
    active, reason = U.effective_mode(True)
    assert active is False
    assert reason == "host_deployment_forbidden"

    # Explicit host deployment flags override everything else
    with monkeypatch.context() as mp:
        mp.setenv("AEGISCORE_DEV_SANDBOX", "true")
        mp.setenv("AEGISCORE_CONTAINER_ISOLATION", "true")
        mp.setenv("AEGISCORE_DEPLOYMENT", "host")
        active, reason = U.effective_mode(True)
        assert active is False
        assert reason == "host_deployment_forbidden"

    # Reloaded config in production or host forces flags False and HITL True
    prod_cfg = _reload_config_isolated(
        monkeypatch,
        {
            "AEGISCORE_ENV": "production",
            "AEGISCORE_UNRESTRICTED_MODE": "true",
            "HEXSTRIKE_UNRESTRICTED_MODE": "true",
            "AEGISCORE_UNRESTRICTED_ACK": "auto",
            "HITL_APPROVAL_REQUIRED": "false",
        },
    )
    assert prod_cfg.PRODUCTION_MODE is True
    assert prod_cfg.UNRESTRICTED_MODE_STARTUP is False
    assert prod_cfg.HEXSTRIKE_UNRESTRICTED_MODE is False
    assert prod_cfg.HITL_APPROVAL_REQUIRED is True

    host_cfg = _reload_config_isolated(
        monkeypatch,
        {
            "AEGISCORE_ENV": "development",
            "AEGISCORE_DEPLOYMENT": "host",
            "AEGISCORE_UNRESTRICTED_MODE": "true",
            "HITL_APPROVAL_REQUIRED": "false",
        },
    )
    assert host_cfg.UNRESTRICTED_MODE_STARTUP is False
    assert host_cfg.HEXSTRIKE_UNRESTRICTED_MODE is False
    assert host_cfg.HITL_APPROVAL_REQUIRED is True


# ── 4-6: ToolSpec enforcement, unknown tool rejection, SAFE_READ non-downgrade ─


def test_04_unrestricted_configuration_cannot_bypass_toolspec(monkeypatch):
    monkeypatch.setattr("app.core.unrestricted.is_unrestricted_active", lambda flag_value=None: True)
    monkeypatch.setattr(cfg, "HEXSTRIKE_UNRESTRICTED_MODE", True)

    for bad_argv in (
        ["python3", "-c", "print(1)"],
        ["bash", "-c", "id"],
        ["/tmp/evil.sh"],
        ["sudo", "id"],
        ["systemctl", "stop", "ssh"],
        ["nmap", "--evil-unknown-flag", "127.0.0.1"],
        ["iptables", "-F", "INPUT"],
        ["xargs", "-n", "1", "python3", "-c", "print(1)"],
    ):
        with pytest.raises(GateDenied):
            validate_exec_request(ExecRequest(argv=bad_argv, source="test", user="alice", target="127.0.0.1"))

    # Also prove local_http_fetch, verifier, and local_gemma_agent reject unrestricted bypasses
    from app.core.local_http_fetch import local_http_ports, validate_local_http_url
    from app.nexus.verifier import verify_command

    monkeypatch.setenv("AEGISCORE_UNRESTRICTED_MODE", "true")
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.delenv("AEGISCORE_LOCAL_HTTP_PORTS", raising=False)
    monkeypatch.delenv("HEXSTRIKE_LOCAL_HTTP_PORTS", raising=False)
    assert 22 not in local_http_ports()
    with pytest.raises(GateDenied):
        validate_local_http_url("http://169.254.169.254/latest/meta-data/")

    ok, reason = verify_command("totally_unknown_cmd --flag")
    assert ok is False
    assert "not in the allowed list" in reason


def test_05_unknown_and_unregistered_tools_rejected(monkeypatch):
    monkeypatch.setattr("app.core.unrestricted.is_unrestricted_active", lambda flag_value=None: True)

    for argv in (
        ["completely_unknown_binary", "arg1"],
        ["completely_unknown_binary", "--version"],
        ["completely_unknown_binary", "--help"],
        ["mkfs.ext4", "/dev/sda1"],
        ["xargs", "unregistered_tool", "arg"],
    ):
        with pytest.raises(GateDenied):
            validate_exec_request(ExecRequest(argv=argv, source="test", user="alice"))


def test_06_safe_read_cannot_authorize_arbitrary_or_downgraded_commands(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name, *a, **kw: f"/usr/bin/{name}")
    # Privileged/destructive/unknown tools cannot downgrade via --version / --help
    for argv in (
        ["python3", "--version"],
        ["bash", "--help"],
        ["/tmp/payload.py", "--version"],
        ["iptables", "--help"],
        ["rm", "--help"],
    ):
        with pytest.raises(GateDenied):
            validate_exec_request(ExecRequest(argv=argv, source="test", user="alice"))

    # Caller-supplied SAFE_READ labels or require_hitl=False cannot downgrade privileged/network tools
    for argv in (
        ["nmap", "-sT", "-p", "80", "127.0.0.1"],
        ["iptables", "-L", "INPUT", "-n"],
        ["rfkill", "block", "wifi"],
        ["ethtool", "-K", "eth0", "rx", "off"],
        ["env", "nmap", "-sT", "-p", "80", "127.0.0.1"],
    ):
        with pytest.raises(GateDenied):
            validate_exec_request(
                ExecRequest(
                    argv=argv,
                    source="test",
                    user="alice",
                    target="127.0.0.1",
                    require_hitl=False,
                    tags={"action": "SAFE_READ"},
                )
            )
        # Even without tags, require_hitl=False never eliminates HITL
        v = validate_exec_request(
            ExecRequest(argv=argv, source="test", user="alice", target="127.0.0.1", require_hitl=False)
        )
        assert v.risk != RiskClass.SAFE_READ
        assert v.hitl_required is True


# ── 7-8: Host-impacting authorization & HITL enforcement under unrestricted ────


def test_07_host_impacting_operations_classified_and_process_pool_denied(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name, *a, **kw: f"/usr/bin/{name}")
    # Host-impacting network/wireless/firewall mutators require HITL
    for mut_argv, expected_risk in (
        (["iptables", "-A", "INPUT", "-s", "198.51.100.9", "-j", "DROP"], RiskClass.DESTRUCTIVE),
        (["rfkill", "block", "all"], RiskClass.PRIVILEGED),
        (["ethtool", "-K", "eth0", "gro", "off"], RiskClass.PRIVILEGED),
        (["hostapd", "/tmp/hostapd.conf"], RiskClass.PRIVILEGED),
        (["aireplay-ng", "-0", "1", "-a", "AA:BB:CC:DD:EE:FF", "wlan0"], RiskClass.NETWORK),
        (["ip", "link", "set", "eth0", "down"], RiskClass.NETWORK),
        (["iw", "dev", "wlan0", "set", "type", "monitor"], RiskClass.NETWORK),
    ):
        v = validate_exec_request(ExecRequest(argv=mut_argv, source="test", user="admin", target="localhost"))
        assert v.risk == expected_risk
        assert v.hitl_required is True

    # ProcessPool must never execute commands even if unrestricted mode is mocked active
    monkeypatch.setattr("app.core.unrestricted.is_unrestricted_active", lambda flag_value=None: True)
    from app.services.process_manager_service import _process_pool

    tid = _process_pool.submit_task(
        "whoami", use_cache=False, organization_id=models.LEGACY_ORG_ID, workspace_id=models.LEGACY_WS_ID
    )
    deadline = time.monotonic() + 3.0
    res = None
    while time.monotonic() < deadline:
        res = _process_pool.get_task_result(
            tid, organization_id=models.LEGACY_ORG_ID, workspace_id=models.LEGACY_WS_ID
        )
        if res is not None:
            break
        time.sleep(0.05)
    assert res is not None
    assert "[DENIED] process pool execution disabled by security policy" in res.get("output", "")


@pytest.mark.asyncio
async def test_08_hitl_cannot_be_disabled_by_unrestricted_or_skip_hitl(monkeypatch):
    monkeypatch.setattr("app.core.unrestricted.is_unrestricted_active", lambda flag_value=None: True)
    monkeypatch.setattr(cfg, "HEXSTRIKE_UNRESTRICTED_MODE", True)

    mock_run = AsyncMock(return_value={"returncode": 0, "stdout": "should not run", "stderr": ""})
    mock_hitl = AsyncMock(return_value=False)
    monkeypatch.setattr("app.core.exec_gate._run_argv", mock_run)
    monkeypatch.setattr("app.core.exec_gate._request_hitl", mock_hitl)

    req = ExecRequest(
        argv=["iptables", "-A", "INPUT", "-s", "198.51.100.10", "-j", "DROP"],
        source="blue-team",
        user="admin",
        target="198.51.100.10",
    )
    with pytest.raises(GateDenied, match="HITL approval not granted"):
        await exec_gate(req)
    assert mock_hitl.await_count == 1
    assert mock_run.await_count == 0

    # Even skip_hitl=True must NOT skip HITL for PRIVILEGED/DESTRUCTIVE operations
    mock_hitl.reset_mock()
    with pytest.raises(GateDenied, match="HITL approval not granted"):
        await exec_gate(req, skip_hitl=True)
    assert mock_hitl.await_count == 1
    assert mock_run.await_count == 0


# ── 9-10: Token bindings, expiry, invalid context, single-use & SoD ────────────


@pytest.mark.asyncio
async def test_09_invalid_expired_and_unbound_tokens_fail_closed(monkeypatch):
    from app.nexus.enterprise.gate import (
        PendingApproval,
        generate_hitl_approval_token,
        verify_hitl_approval_token,
    )

    mock_run = AsyncMock(return_value={"returncode": 0, "stdout": "should not run", "stderr": ""})
    monkeypatch.setattr("app.core.exec_gate._run_argv", mock_run)

    cmd = "iptables -A INPUT -i lo -s 127.0.0.1 -j DROP"
    approver_ctx = _make_lead_ctx(org_id="org-alpha", ws_id="ws-alpha-1")
    req_hitl = PendingApproval(
        id="p13_tok_09",
        command=cmd,
        requester_user_id=301,
        requester_username="alpha_operator",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        mission_id="mission-99",
        created_at=time.time(),
        target="10.0.0.99",
    )
    tok = generate_hitl_approval_token(req_hitl, approver_ctx)

    # Missing TenantContext must NOT fall back to "org-alpha" / "ws-alpha-1"
    reset_tok = current_tenant_ctx.set(None)
    try:
        with pytest.raises(GateDenied, match="ORGANIZATION_MISMATCH"):
            await exec_gate(
                ExecRequest(
                    argv=["iptables", "-A", "INPUT", "-i", "lo", "-s", "127.0.0.1", "-j", "DROP"],
                    source="terminal",
                    user="alpha_operator",
                    target="10.0.0.99",
                    mission_id="mission-99",
                    approval_token=tok,
                )
            )
    finally:
        current_tenant_ctx.reset(reset_tok)

    # Strict mission & target binding cannot be bypassed by omitting target/mission_id
    ctx_tok = current_tenant_ctx.set(approver_ctx)
    try:
        with pytest.raises(GateDenied, match="TARGET_MISMATCH"):
            await exec_gate(
                ExecRequest(
                    argv=["iptables", "-A", "INPUT", "-i", "lo", "-s", "127.0.0.1", "-j", "DROP"],
                    source="terminal",
                    user="alpha_operator",
                    target="",
                    mission_id="mission-99",
                    approval_token=tok,
                )
            )
        with pytest.raises(GateDenied, match="MISSION_MISMATCH"):
            await exec_gate(
                ExecRequest(
                    argv=["iptables", "-A", "INPUT", "-i", "lo", "-s", "127.0.0.1", "-j", "DROP"],
                    source="terminal",
                    user="alpha_operator",
                    target="10.0.0.99",
                    mission_id=None,
                    approval_token=tok,
                )
            )
    finally:
        current_tenant_ctx.reset(ctx_tok)

    # Requester identity mismatch rejected
    ok_user, err_user, _ = verify_hitl_approval_token(
        token=tok,
        expected_action=cmd,
        expected_organization_id="org-alpha",
        expected_workspace_id="ws-alpha-1",
        expected_mission_id="mission-99",
        expected_target="10.0.0.99",
        expected_requester_username="other_user",
    )
    assert ok_user is False
    assert err_user == "REQUESTER_MISMATCH"

    # Expired token fails closed
    expired_jwt = jwt.encode(
        {
            "sub": "hitl_approval:exp13",
            "type": "hitl_approval",
            "request_id": "exp13",
            "action_hash": hashlib.sha256(cmd.encode()).hexdigest(),
            "organization_id": "org-alpha",
            "workspace_id": "ws-alpha-1",
            "iat": time.time() - 400,
            "exp": time.time() - 50,
        },
        cfg.SECRET_KEY,
        algorithm=cfg.ALGORITHM,
    )
    ok_exp, err_exp, _ = verify_hitl_approval_token(
        token=expired_jwt,
        expected_action=cmd,
        expected_organization_id="org-alpha",
        expected_workspace_id="ws-alpha-1",
    )
    assert ok_exp is False
    assert err_exp == "TOKEN_EXPIRED"
    assert mock_run.await_count == 0


@pytest.mark.asyncio
async def test_10_single_use_and_production_separation_of_duties(monkeypatch):
    from app.nexus.enterprise.gate import (
        PendingApproval,
        approval_store,
        generate_hitl_approval_token,
    )

    # Single-use enforcement through ExecGate
    cmd = "iptables -A INPUT -i lo -s 127.0.0.1 -j DROP"
    lead_ctx = _make_lead_ctx(org_id="org-alpha", ws_id="ws-alpha-1")
    req_hitl = PendingApproval(
        id="p13_single_use_10",
        command=cmd,
        requester_user_id=301,
        requester_username="alpha_operator",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        created_at=time.time(),
    )
    tok = generate_hitl_approval_token(req_hitl, lead_ctx)

    mock_run = AsyncMock(return_value={"returncode": 0, "stdout": "ok", "stderr": ""})
    monkeypatch.setattr("app.core.exec_gate._run_argv", mock_run)

    ctx_tok = current_tenant_ctx.set(lead_ctx)
    try:
        res1 = await exec_gate(
            ExecRequest(
                argv=["iptables", "-A", "INPUT", "-i", "lo", "-s", "127.0.0.1", "-j", "DROP"],
                source="terminal",
                user="alpha_operator",
                approval_token=tok,
            )
        )
        assert res1["returncode"] == 0
        with pytest.raises(GateDenied, match="TOKEN_ALREADY_CONSUMED"):
            await exec_gate(
                ExecRequest(
                    argv=["iptables", "-A", "INPUT", "-i", "lo", "-s", "127.0.0.1", "-j", "DROP"],
                    source="terminal",
                    user="alpha_operator",
                    approval_token=tok,
                )
            )
    finally:
        current_tenant_ctx.reset(ctx_tok)

    # Separation of duties enforced whenever RUNTIME_ENV == "production" even without PRODUCTION_MODE
    monkeypatch.setattr(cfg, "PRODUCTION_MODE", False, raising=False)
    monkeypatch.setattr(cfg, "RUNTIME_ENV", "production")
    fut = asyncio.get_running_loop().create_future()
    req_id = "p13_sod_10"
    approval_store.requests[req_id] = PendingApproval(
        id=req_id,
        command="nmap -sV 10.0.0.5",
        requester_user_id=lead_ctx.user_id,
        requester_username=lead_ctx.username,
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        created_at=time.time(),
        future=fut,
    )
    approval_store.pending[req_id] = fut
    ok_sod, err_sod, code_sod, *_ = await approval_store.try_consume_approval(req_id, lead_ctx, True)
    assert ok_sod is False
    assert err_sod == "SEPARATION_OF_DUTIES_VIOLATION"
    assert code_sod == 403
    approval_store.requests.pop(req_id, None)
    approval_store.pending.pop(req_id, None)


# ── 11-12: Legitimate SAFE_READ & authorized firewall/host-control paths ──────


@pytest.mark.asyncio
async def test_11_legitimate_safe_read_operations_work(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name, *a, **kw: f"/usr/bin/{name}")
    safe_cmds = [
        ["ls", "-la", "/tmp"],
        ["ip", "addr", "show"],
        ["ip", "route", "show"],
        ["iw", "dev", "wlan0", "link"],
        ["rfkill", "list"],
        ["ethtool", "eth0"],
        ["bluetoothctl", "devices"],
        ["nmap", "--version"],
        ["sqlmap", "--version"],
    ]
    for argv in safe_cmds:
        v = validate_exec_request(ExecRequest(argv=argv, source="test", user="analyst", target="localhost"))
        assert v.risk == RiskClass.SAFE_READ
        assert v.hitl_required is False

    mock_run = AsyncMock(return_value={"returncode": 0, "stdout": "lo: ... ", "stderr": ""})
    monkeypatch.setattr("app.core.exec_gate._run_argv", mock_run)
    res = await exec_gate(ExecRequest(argv=["ip", "addr", "show"], source="test", user="analyst"))
    assert res["gated"] is True
    assert res["risk_class"] == "SAFE_READ"
    assert mock_run.await_count == 1


def test_12_authorized_firewall_and_host_control_paths_gated(client, monkeypatch):
    analyst_headers = _create_user_headers("phase13_analyst", "analyst")
    admin_headers = _create_user_headers("phase13_admin", "admin")

    gate_calls = []

    async def _mock_gate(req, **kw):
        gate_calls.append(list(req.argv))
        return {"returncode": 0, "stdout": "mock-iptables-ok", "stderr": "", "gated": True}

    monkeypatch.setattr("app.core.exec_gate.exec_gate", _mock_gate)

    # Non-admin analysts are forbidden on host firewall & process signal endpoints
    assert client.post("/api/v1/blue/firewall/block", json={"ip": "203.0.113.10"}, headers=analyst_headers).status_code == 403
    assert client.post("/api/v1/blue/emergency-lockdown", headers=analyst_headers).status_code == 403
    assert client.post("/api/v1/processes/terminate/99999", headers=analyst_headers).status_code == 403
    assert client.post("/api/v1/terminal/exec", json={"command": "ls -la /tmp"}, headers=analyst_headers).status_code == 403
    assert gate_calls == []

    # Admin firewall endpoints route typed iptables commands through mocked exec_gate
    r_block = client.post("/api/v1/blue/firewall/block", json={"ip": "203.0.113.10"}, headers=admin_headers)
    assert r_block.status_code == 200
    assert r_block.json()["status"] == "success"
    assert ["iptables", "-A", "INPUT", "-s", "203.0.113.10", "-j", "DROP"] in gate_calls

    r_unblock = client.delete("/api/v1/blue/firewall/unblock/203.0.113.10", headers=admin_headers)
    assert r_unblock.status_code == 200
    assert ["iptables", "-D", "INPUT", "-s", "203.0.113.10", "-j", "DROP"] in gate_calls


# ── 13: Non-builtin argv never escalates to /bin/bash -c via operator tokens ──


@pytest.mark.parametrize(
    "argv",
    [
        ["echo", "ok", ";", "id"],
        ["echo", "ok", "&&", "id"],
        ["echo", "ok", "||", "id"],
        ["echo", "ok", "|", "cat"],
        ["grep", "root", "|", "id"],
        ["ls", "-la", ";", "id"],
    ],
)
def test_13_build_command_does_not_wrap_non_builtin_operator_tokens(argv):
    from app.services.subprocess_runner import build_command

    built = build_command(argv)
    assert built == argv
    assert built[0] != "/bin/bash"


def test_13_build_command_preserves_explicit_shell_builtins():
    from app.services.subprocess_runner import build_command

    loop_cmd = ["for", "i", "in", "1", "2;", "do", "echo", "$i;", "done"]
    built = build_command(loop_cmd)
    assert built[:2] == ["/bin/bash", "-c"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad_argv",
    [
        ["echo", "ok", ";", "id"],
        ["echo", "ok", "&&", "id"],
        ["echo", "ok", "||", "id"],
        ["echo", "ok", "|", "cat"],
        ["echo", "--", ";", "id"],
        ["grep", "root", "|", "cat"],
        ["cat", "/etc/hostname", "&&", "id"],
        ["ncrack", "--weird", ";", "id"],
    ],
)
async def test_14_exec_gate_rejects_standalone_shell_operators_and_blocks_escalation(monkeypatch, bad_argv):
    mock_run = AsyncMock(return_value={"returncode": 0, "stdout": "should not run", "stderr": ""})
    monkeypatch.setattr("app.core.exec_gate._run_argv", mock_run)

    with pytest.raises(GateDenied):
        validate_exec_request(ExecRequest(argv=bad_argv, source="test", user="analyst", target="127.0.0.1"))

    with pytest.raises(GateDenied):
        await exec_gate(ExecRequest(argv=bad_argv, source="test", user="analyst", target="127.0.0.1"))

    assert mock_run.await_count == 0


def test_15_legitimate_data_and_scoped_constructs_not_rejected_for_operators():
    # Benign SAFE_READ parsing and data flags containing operator characters stay valid
    v_echo = validate_exec_request(ExecRequest(argv=["echo", "hello world"], source="test", user="analyst"))
    assert v_echo.risk == RiskClass.SAFE_READ

    v_awk = validate_exec_request(
        ExecRequest(argv=["awk", "/err|warn/{print $1; next}", "/etc/hostname"], source="test", user="analyst")
    )
    assert v_awk.risk == RiskClass.SAFE_READ

    v_grep = validate_exec_request(
        ExecRequest(argv=["grep", "-E", "foo|bar", "/etc/hostname"], source="test", user="analyst")
    )
    assert v_grep.risk == RiskClass.SAFE_READ

    # Typed data payload flags are exempt from standalone operator rejection
    v_tcp = validate_exec_request(
        ExecRequest(
            argv=["tcp_client", "127.0.0.1", "8080", "--data", "|"],
            source="test",
            user="analyst",
            target="127.0.0.1",
        )
    )
    assert v_tcp.risk == RiskClass.NETWORK

    # Explicitly scoped remote SSH commands retain remote-command handling
    v_ssh = validate_exec_request(
        ExecRequest(
            argv=["ssh", "user@10.0.0.11", "echo", "ok", "&&", "id"],
            source="test",
            user="analyst",
            target="10.0.0.11",
        )
    )
    assert v_ssh.risk == RiskClass.CODE_EXECUTION
