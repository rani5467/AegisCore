"""D-9 / P1-G regressions: process signals restricted to the service registry.

Old behavior (vulnerable):
- POST /processes/pause/{pid} sent SIGSTOP to ANY pid — one authenticated
  request froze PID 1, a teammate's scan, or the database writer.
- resume likewise; get_process_usage introspected arbitrary processes.

Contract:
- pause/resume/usage only operate on pids registered by this service
  (same guard terminate_process always had)
- unregistered pid -> error result, NO signal delivered
- signal endpoints require the admin role
"""
import pytest

from app.services import process_manager_service as pms


@pytest.fixture(autouse=True)
def _clean_registry():
    from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx

    lifecycle = ContextLifecycle(context_type="test")
    ctx = TenantContext(
        user_id=1,
        username="p1g_admin",
        organization_id="org-p1g-test",
        workspace_id="ws-p1g-test",
        organization_role="owner",
        workspace_role="lead",
        scope="workspace",
        lifecycle=lifecycle,
    )
    tok = current_tenant_ctx.set(ctx)
    with pms._registry_lock:
        pms._active_processes.clear()
    try:
        yield
    finally:
        with pms._registry_lock:
            pms._active_processes.clear()
        current_tenant_ctx.reset(tok)
        lifecycle.close(reason="test_cleanup")


def _register_fake(pid):
    pms.register_process(pid, "fake-tool", process_obj=None)


def test_pause_unregistered_pid_never_signals(monkeypatch):
    sent = []
    monkeypatch.setattr(pms.os, "kill",
                        lambda pid, sig: sent.append((pid, sig)))
    res = pms.pause_process(999999)
    assert "error" in res
    assert not sent, "SIGSTOP must never be delivered to an unregistered pid"


def test_resume_unregistered_pid_never_signals(monkeypatch):
    sent = []
    monkeypatch.setattr(pms.os, "kill",
                        lambda pid, sig: sent.append((pid, sig)))
    res = pms.resume_process(1)   # PID 1 — the audit's exact DoS scenario
    assert "error" in res
    assert not sent


def test_pause_registered_pid_works(monkeypatch):
    sent = []
    monkeypatch.setattr(pms.os, "kill",
                        lambda pid, sig: sent.append((pid, sig)))
    _register_fake(4242)
    res = pms.pause_process(4242)
    assert res.get("success") is True
    assert sent == [(4242, pms.signal.SIGSTOP)]
    assert pms.get_process_status(4242)["status"] == "paused"


def test_resume_registered_pid_works(monkeypatch):
    sent = []
    monkeypatch.setattr(pms.os, "kill",
                        lambda pid, sig: sent.append((pid, sig)))
    _register_fake(4242)
    assert pms.pause_process(4242)["success"]
    res = pms.resume_process(4242)
    assert res.get("success") is True
    assert sent[-1] == (4242, pms.signal.SIGCONT)


def test_get_process_usage_guarded():
    res = pms._resource_monitor.get_process_usage(999999)
    assert res.get("error") == "Not a managed process"


# ── router role gating ────────────────────────────────────────────────────────

def test_signal_endpoints_require_admin_role():
    from app.api import process_api
    admin_paths = {r.path for r in process_api._signal_router.routes}
    user_paths = {r.path for r in process_api.router.routes}
    overlap = admin_paths & user_paths
    assert not overlap, f"signal routes must exist ONLY on the admin router: {overlap}"
    for p in ("/processes/pause/{pid}", "/processes/resume/{pid}",
              "/processes/terminate/{pid}"):
        assert p in admin_paths
        assert p not in user_paths
