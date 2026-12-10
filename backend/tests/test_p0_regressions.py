"""Regression tests for the P0 security patches.

Covers: register role hardening, exec gate policy (argv schemas, HITL path,
interpreters/metachar bans, audit marker), and the removal of RCE surfaces.
All execution paths are mocked — nothing is actually run.
"""
import asyncio
import sys
from pathlib import Path
from unittest.mock import AsyncMock, patch

_BACKEND_DIR = Path(__file__).resolve().parent.parent
_ROOT_DIR = _BACKEND_DIR.parent

sys.path.insert(0, str(_BACKEND_DIR))

import pytest

from app.core.deps import require_role, require_user
from app.core.exec_gate import (
    ExecRequest,
    GateDenied,
    RiskClass,
    exec_gate,
    validate_exec_request,
)


# ── P0-1: register role hardening ─────────────────────────────────────────────

def test_register_forces_analyst_role():
    from app.api import auth as auth_api
    import inspect
    src = inspect.getsource(auth_api)
    assert 'role="analyst"' in src, "register must force analyst role"
    assert 'role=req.role' not in src, "client-supplied role must be dropped"


def test_seed_admin_requires_secure_input_mode_when_non_interactive():
    import subprocess
    proc = subprocess.run(
        [sys.executable, str(_ROOT_DIR / "seed_admin.py")],
        capture_output=True, text=True, cwd=str(_ROOT_DIR))
    assert proc.returncode == 2, "seed_admin must reject non-interactive password prompts"
    assert "password" in (proc.stderr or "").lower()


def test_ci_uses_secrets():
    workflow = (_ROOT_DIR / ".github/workflows/ci.yml").read_text()
    assert "admin123" not in workflow, "CI must not hardcode credentials"
    assert "secrets.CI_ADMIN_PASSWORD" in workflow


def test_env_permissions():
    import os
    env_path = _ROOT_DIR / ".env"
    if not env_path.exists():
        pytest.skip(".env file not present in CI checkout")
    mode = os.stat(env_path).st_mode & 0o777
    assert mode == 0o600, f".env must be 600, got {oct(mode)}"


# ── P0-2: auth wiring on formerly-bare routers ────────────────────────────────

@pytest.mark.parametrize("router_name", [
    "ad_security_api", "api_security_api", "automation_api", "bug_bounty_api",
    "cloud_security_api", "collaboration_api", "container_security_api",
    "ctf_workflow_api", "decision_api", "file_upload_api", "linux_pe_api",
    "notes", "orchestrator_api", "osint_api", "payload_extras_api",
    "pivoting_api", "process_api", "report_gen_api", "strix_api",
    "vuln_aggregator_api", "windows_pe_api", "wireless_iot_api", "upload_api",
])
def test_router_has_auth_dependency(router_name):
    import importlib
    mod = importlib.import_module(f"app.api.{router_name}")
    assert mod.router.dependencies, f"{router_name} router must require auth"


def test_mcp_mount_requires_token():
    from app.main import app
    src = (_BACKEND_DIR / "app/main.py").read_text()
    # P1-F: validation now goes through decode_token_payload so the
    # authenticated principal can be propagated into gated executions.
    assert "decode_token_payload(token)" in src, "MCP mount must validate a JWT"
    assert "MCP requires authentication" in src


# ── P0-3: RCE surfaces removed ────────────────────────────────────────────────

def test_strix_python_exec_routes_removed():
    src = (_BACKEND_DIR / "app/api/strix_api.py").read_text()
    assert "python_execute_code" not in src, "strix python exec must be removed"
    assert "proxy_send_request" not in src, "strix SSRF send must be removed"
    assert "proxy_repeat_request" not in src, "strix SSRF repeat must be removed"


def test_process_execute_async_removed():
    src = (_BACKEND_DIR / "app/api/process_api.py").read_text()
    assert "execute_command_async" not in src, "process execute-async must be removed"


def test_mcp_run_command_removed():
    src = (_BACKEND_DIR / "app/services/mcp_bridge.py").read_text()
    for tool in ("async def run_command(", "async def execute_command_async(",
                 "async def run_strix_python_execute(", "async def run_strix_proxy_send_request("):
        assert tool not in src, f"MCP tool {tool!r} must be removed"


# ── P0-4: exec gate policy ────────────────────────────────────────────────────

def _run_gate(command_or_req, **kw):
    req = command_or_req if isinstance(command_or_req, ExecRequest) else ExecRequest.from_string(command_or_req)
    return asyncio.run(exec_gate(req, audit=False, **kw))


def test_gate_bans_interpreters():
    with pytest.raises(GateDenied):
        _run_gate("python3 -c 'print(1)'")


def test_gate_bans_metacharacters():
    with pytest.raises(GateDenied) as exc:
        _run_gate("nmap -sV x; rm -rf /")
    assert "not" in str(exc.value) or "positional" in str(exc.value)


def test_gate_schema_flag_rejection():
    with pytest.raises(GateDenied) as exc:
        _run_gate("nmap --evil-flag host")
    assert "Flag not allowed" in str(exc.value)


def test_gate_requires_hitl_for_ai_and_network():
    req = ExecRequest.from_string("nmap -sV target", require_hitl=True)
    with patch("app.nexus.enterprise.gate.approval_store.request_approval", new=AsyncMock(return_value=False)):
        with pytest.raises(GateDenied) as exc:
            _run_gate(req)
    assert "approval" in str(exc.value)


def test_gate_audits_and_marks_gated():
    req = ExecRequest.from_string("ls -la /tmp")
    with patch("app.services.kali.run_kali_tool", new=AsyncMock(return_value={"output": "x", "stderr": "", "returncode": 0})), \
         patch("app.nexus.enterprise.gate.approval_store.request_approval", new=AsyncMock(return_value=True)), \
         patch("app.services.audit.audit_event") as mock_audit:
        result = asyncio.run(exec_gate(req, audit=True))
    assert result["gated"] is True
    assert result["source"] == "unknown"
    assert mock_audit.call_count >= 1, "exec gate must emit audit events"


def test_risk_classifier_levels():
    # P1 rewrite: risk derives from typed argv schemas (RiskClass)
    assert RiskClass.SAFE_READ.value == "SAFE_READ"
    assert RiskClass.NETWORK.value == "NETWORK"
    assert RiskClass.DESTRUCTIVE.value == "DESTRUCTIVE"
    assert RiskClass.CODE_EXECUTION.value == "CODE_EXECUTION"


def test_interpreter_and_socket_tools_not_in_allowed_set():
    from app.core.exec_gate import TOOL_SPECS
    for banned in ("python3", "perl", "ruby", "bash", "sh"):
        with pytest.raises(GateDenied):
            validate_exec_request(ExecRequest(argv=[banned, "-c", "print(1)"], source="test"))
    for banned in ("ncat", "socat", "nc"):
        # exec primitives must be rejected through the gate
        with pytest.raises(GateDenied):
            validate_exec_request(ExecRequest(argv=[banned, "localhost", "4444", "-e", "/bin/sh"], source="test"))
        with pytest.raises(GateDenied):
            validate_exec_request(ExecRequest(argv=[banned, "EXEC:/bin/sh", "localhost", "4444"], source="test"))


def test_ensure_default_admin_tenant_provisions_fresh_admin(tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.db.session import Base
    from app.db import models
    from app.db.bootstrap import ensure_default_admin_tenant

    engine = create_engine(f"sqlite:///{tmp_path}/fresh.db", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine)
    db = Session()
    try:
        admin = models.User(
            username="admin",
            hashed_password="x",
            role="admin",
            plan="enterprise",
            email="admin@cyberai.local",
        )
        db.add(admin)
        db.commit()
        db.refresh(admin)

        assert ensure_default_admin_tenant(db, admin) is True
        db.refresh(admin)
        assert admin.default_org_id == models.LEGACY_ORG_ID
        assert admin.default_ws_id == models.LEGACY_WS_ID
        assert db.query(models.Organization).filter_by(id=models.LEGACY_ORG_ID).first() is not None
        assert db.query(models.Workspace).filter_by(id=models.LEGACY_WS_ID).first() is not None
        org_m = db.query(models.OrganizationMembership).filter_by(user_id=admin.id, organization_id=models.LEGACY_ORG_ID).first()
        ws_m = db.query(models.WorkspaceMembership).filter_by(user_id=admin.id, workspace_id=models.LEGACY_WS_ID).first()
        assert org_m is not None and org_m.role == "owner" and org_m.status == "active"
        assert ws_m is not None and ws_m.role == "lead"
        # Idempotent on repeat run
        assert ensure_default_admin_tenant(db, admin) is False
    finally:
        db.close()
        engine.dispose()


def test_ensure_default_admin_tenant_preserves_custom_org_admin(tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.db.session import Base
    from app.db import models
    from app.db.bootstrap import ensure_default_admin_tenant

    engine = create_engine(f"sqlite:///{tmp_path}/custom.db", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine)
    db = Session()
    try:
        org = models.Organization(id="custom-org-1", slug="custom", name="Custom Org", status="active")
        admin = models.User(username="admin", hashed_password="x", role="admin", email="admin@custom.local")
        db.add_all([org, admin])
        db.flush()
        db.add(models.OrganizationMembership(user_id=admin.id, organization_id=org.id, role="owner", status="active"))
        db.commit()

        assert ensure_default_admin_tenant(db, admin) is False
        assert db.query(models.Organization).filter_by(id=models.LEGACY_ORG_ID).first() is None
    finally:
        db.close()
        engine.dispose()


def test_seed_admin_provisions_user_and_default_tenant(tmp_path):
    import os
    import subprocess
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.db import models

    db_file = tmp_path / "seeded.db"
    env = os.environ.copy()
    env["DATABASE_URL"] = f"sqlite:///{db_file}"
    env["SECRET_KEY"] = "test-secret-key-at-least-32-characters-long"
    proc = subprocess.run(
        [sys.executable, str(_ROOT_DIR / "seed_admin.py"), "--password-stdin"],
        input="StrongPass123!\n", capture_output=True, text=True, cwd=str(_ROOT_DIR), env=env,
    )
    assert proc.returncode == 0, proc.stderr

    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    Session = sessionmaker(bind=engine)
    db = Session()
    try:
        admin = db.query(models.User).filter_by(username="admin").first()
        assert admin is not None
        assert admin.default_org_id == models.LEGACY_ORG_ID
        assert admin.default_ws_id == models.LEGACY_WS_ID
        assert db.query(models.OrganizationMembership).filter_by(user_id=admin.id, status="active").count() == 1
        assert db.query(models.WorkspaceMembership).filter_by(user_id=admin.id).count() == 1
    finally:
        db.close()
        engine.dispose()


def test_guided_juice_shop_benchmark_steps_pass_exec_gate():
    from app.nexus.benchmark import build_guided_juice_shop_benchmark_state, make_default_shop_plan

    for steps in (
        build_guided_juice_shop_benchmark_state("juice shop benchmark", "127.0.0.1:3000").steps,
        make_default_shop_plan("127.0.0.1:3000").steps,
    ):
        for step in steps:
            req = ExecRequest.from_string(step.command, source="nexus", target="127.0.0.1:3000")
            validate_exec_request(req)


def test_planner_execute_step_degrades_gracefully_on_observer_cooldown():
    from app.nexus import planner as planner_mod
    from app.nexus.models import MissionState, MissionStep

    state = MissionState(goal="juice shop benchmark", target="127.0.0.1:3000", is_benchmark=True)
    step = MissionStep(id=1, description="probe root", tool="local_http_fetch", command="local_http_fetch --max-time 3 http://127.0.0.1:3000/")
    state.steps.append(step)

    p = planner_mod.Planner()

    async def _raise_cooldown(*a, **kw):
        raise RuntimeError("Requested strict model 'gemini/gemini-3.1-flash-lite-preview' is currently in cooldown.")

    with patch("app.nexus.planner.HITL_APPROVAL_REQUIRED", False), \
         patch("app.nexus.planner.exec_gate", new=AsyncMock(return_value={"returncode": 0, "stdout": "HTTP/1.1 200 OK\n<html>OWASP Juice Shop</html>", "stderr": "", "error": None})), \
         patch("app.nexus.planner.observe", new=_raise_cooldown), \
         patch("app.api.ws.broadcast", new=AsyncMock()):
        asyncio.run(p.execute_step(step, state))

    assert step.status == "done"
    assert step.findings == []


def test_token_tracker_records_active_mission_context():
    from app.nexus.executor import get_mission_id, set_mission_id
    from app.nexus.token_tracker import token_tracker

    prev = get_mission_id()
    test_mid = "bench_tok_ctx_test"
    set_mission_id(test_mid)
    try:
        token_tracker.record_call(
            model="gemini/gemini-3.1-flash-lite-preview",
            prompt_tokens=120,
            completion_tokens=30,
            operation="planning",
            latency_ms=42.0,
        )
        summary = token_tracker.get_mission_summary(test_mid)
        assert summary["prompt_tokens"] >= 120
        assert summary["completion_tokens"] >= 30
        assert summary["total_tokens"] >= 150
    finally:
        set_mission_id(prev)


def test_guided_benchmark_reflect_finishes_cleanly_on_cooldown():
    from app.nexus import planner as planner_mod
    from app.nexus.models import MissionState, MissionStep

    state = MissionState(
        goal="juice shop benchmark",
        target="127.0.0.1:3000",
        is_benchmark=True,
        benchmark_profile="juice_shop_10m",
        current_step=1,
    )
    state.steps.append(
        MissionStep(
            id=1,
            description="probe root",
            tool="local_http_fetch",
            command="local_http_fetch --max-time 3 http://127.0.0.1:3000/",
            status="done",
        )
    )

    p = planner_mod.Planner()

    async def _raise_cooldown(*a, **kw):
        raise RuntimeError("Requested strict model 'gemini/gemini-3.1-flash-lite-preview' is currently in cooldown.")

    with patch("app.nexus.planner.generate_validated", new=_raise_cooldown), \
         patch("app.nexus.work_item.get_eligible_work_items", return_value=[{"id": "wi-login", "hypothesis": "auth_bypass", "target": "127.0.0.1:3000", "port": 3000, "application_path": "/login"}]), \
         patch("app.api.ws.broadcast", new=AsyncMock()):
        res = asyncio.run(p.reflect(state))

    assert res is True
    assert state.status == "complete"
    assert state.stopped_reason == "objective_achieved"
    assert len(state.steps) == 1


def test_observer_timeout_raises_temporary_failure_without_fallback_call():
    from app.nexus import observer as observer_mod
    from app.nexus.router import ProviderTemporaryFailure

    async def _hang(*a, **kw):
        raise asyncio.TimeoutError("simulated slow model")

    fallback_mock = AsyncMock()
    with patch("app.nexus.observer.generate_validated", new=_hang), \
         patch("app.nexus.observer.generate_ai_response", new=fallback_mock):
        try:
            asyncio.run(observer_mod.observe(1, "browser_observe", "browser_observe http://127.0.0.1:3000", "HTML output", strict_model=True))
            assert False, "Expected ProviderTemporaryFailure"
        except ProviderTemporaryFailure:
            pass
    assert fallback_mock.call_count == 0


def test_dashboard_report_routes_have_no_duplicate_prefix():
    """Dashboard paths compose correctly without relying on global app state.

    Other tests may import or replace ``app.main.app`` while exercising startup
    behavior.  Build a fresh router composition here so this regression test
    checks the dashboard contract rather than test-order-dependent state.
    """
    from fastapi import FastAPI
    from app.api.dashboard import router as dashboard_router

    app = FastAPI()
    app.include_router(dashboard_router, prefix="/api/v1")
    paths = {getattr(r, "path", "") for r in app.routes}
    assert "/api/v1/dashboard/report/generate" in paths
    assert "/api/v1/dashboard/report/generate-pdf" in paths
    assert "/api/v1/dashboard/dashboard/report/generate" not in paths
