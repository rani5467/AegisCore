"""Phase 2.3.2.3 security regression suite: Credential Lifecycle & Deployment Safety."""

import asyncio
from pathlib import Path
import time
from unittest.mock import AsyncMock, patch

import pytest

from app.core import security
from app.core.deployment import validate_single_worker_deployment
from app.core.exec_gate import GateDenied
from app.core.tenant_context import TenantContext, current_tenant_ctx
from app.db import models
from app.db.session import SessionLocal
from app.nexus import executor as executor_mod
from app.nexus.enterprise.gate import (
    PendingSSHRequest,
    PendingSudoRequest,
    SSHStore,
    SudoStore,
    ssh_store,
    sudo_store,
)


@pytest.fixture(autouse=True)
def _clean_stores():
    sudo_store.requests.clear()
    sudo_store.pending.clear()
    sudo_store.request_user.clear()
    sudo_store.clear_all()
    ssh_store.requests.clear()
    ssh_store.pending.clear()
    ssh_store.request_user.clear()
    ssh_store.clear()
    yield
    sudo_store.requests.clear()
    sudo_store.pending.clear()
    sudo_store.request_user.clear()
    sudo_store.clear_all()
    ssh_store.requests.clear()
    ssh_store.pending.clear()
    ssh_store.request_user.clear()
    ssh_store.clear()


def _ctx(
    user_id: int = 10,
    username: str = "op_2323",
    org_id: str = "org-2323-a",
    ws_id: str = "ws-2323-a1",
    ws_role: str = "operator",
) -> TenantContext:
    return TenantContext(
        user_id=user_id,
        username=username,
        organization_id=org_id,
        workspace_id=ws_id,
        organization_role="analyst",
        workspace_role=ws_role,
    )


class TestCredentialRetentionAndCleanup:
    def test_sudo_credential_cleared_after_successful_consumption(self):
        async def _run():
            ctx = _ctx()
            tok = current_tenant_ctx.set(ctx)
            executor_mod.set_mission_target("10.0.0.5")
            executor_mod.set_mission_id("m-2323-1")
            try:
                fut = asyncio.get_running_loop().create_future()
                sudo_store.requests["req_s1"] = PendingSudoRequest(
                    id="req_s1",
                    reason="remote sudo",
                    requester_user_id=10,
                    requester_username="op_2323",
                    organization_id="org-2323-a",
                    workspace_id="ws-2323-a1",
                    mission_id="m-2323-1",
                    created_at=time.time(),
                    future=fut,
                )
                sudo_store.pending["req_s1"] = fut
                ok, code, status = await sudo_store.try_consume_sudo(
                    "req_s1", "TransientSudoPass!1", ctx, mission_id="m-2323-1"
                )
                assert ok and code is None and status == 200
                assert sudo_store.get_cached_password(user="op_2323", mission_id="m-2323-1") == "TransientSudoPass!1"

                seen_stdin = []

                async def fake_exec_gate(req, callback=None, **kwargs):
                    seen_stdin.append(req.stdin_input)
                    return {"output": "uid=0(root)", "stderr": "", "returncode": 0}

                with patch.object(executor_mod, "exec_gate", side_effect=fake_exec_gate):
                    res = await executor_mod.shell_exec("sudo ssh -o StrictHostKeyChecking=no 10.0.0.5 'id'", user="op_2323")

                assert res.return_code == 0
                assert seen_stdin == ["TransientSudoPass!1\n"]
                # Cleared immediately after consumer completed
                assert sudo_store.get_cached_password(user="op_2323", mission_id="m-2323-1") is None
                assert sudo_store.consume_cached_password(user="op_2323", mission_id="m-2323-1") is None
                assert sudo_store.cached == {}
            finally:
                executor_mod.set_mission_id(None)
                current_tenant_ctx.reset(tok)

        asyncio.run(_run())

    def test_ssh_credential_cleared_after_success_failure_and_cancellation(self):
        async def _run():
            ctx = _ctx()
            tok = current_tenant_ctx.set(ctx)
            executor_mod.set_mission_target("10.0.0.5")
            executor_mod.set_mission_id("m-2323-ssh")
            try:
                # Case 1: Success clears cache immediately
                call_num = {"n": 0}

                async def fake_exec_success(req, callback=None, **kwargs):
                    call_num["n"] += 1
                    if call_num["n"] == 1:
                        return {"output": "root@10.0.0.5's password:", "stderr": "", "returncode": 255}
                    return {"output": "Linux target", "stderr": "", "returncode": 0}

                async def fake_req_creds(host, port, username, reason="", **kwargs):
                    # Verify executor requests one_time consumption and scoped cleanup
                    assert kwargs.get("one_time") is True
                    assert kwargs.get("organization_id") == "org-2323-a"
                    assert kwargs.get("workspace_id") == "ws-2323-a1"
                    assert kwargs.get("mission_id") == "m-2323-ssh"
                    fut = asyncio.get_running_loop().create_future()
                    ssh_store.requests["ssh_ok"] = PendingSSHRequest(
                        id="ssh_ok",
                        host=host,
                        port=port,
                        target_username=username,
                        reason=reason,
                        requester_user_id=10,
                        requester_username="op_2323",
                        organization_id="org-2323-a",
                        workspace_id="ws-2323-a1",
                        mission_id="m-2323-ssh",
                        created_at=time.time(),
                        future=fut,
                    )
                    ssh_store.pending["ssh_ok"] = fut
                    await ssh_store.try_consume_ssh("ssh_ok", "TransientSsh!1", ctx, mission_id="m-2323-ssh")
                    return "TransientSsh!1"

                with patch.object(executor_mod, "exec_gate", side_effect=fake_exec_success), \
                     patch.object(ssh_store, "request_credentials", side_effect=fake_req_creds):
                    res = await executor_mod.shell_exec("ssh -o StrictHostKeyChecking=no root@10.0.0.5 'id'", user="op_2323")

                assert res.return_code == 0
                assert "TransientSsh!1" not in res.command
                assert ssh_store.host_credentials == {}

                # Case 2: Execution failure (GateDenied) still clears cache in finally
                call_num["n"] = 0

                async def fake_exec_denied(req, callback=None, **kwargs):
                    call_num["n"] += 1
                    if call_num["n"] == 1:
                        return {"output": "root@10.0.0.5's password:", "stderr": "", "returncode": 255}
                    raise GateDenied("denied by policy")

                with patch.object(executor_mod, "exec_gate", side_effect=fake_exec_denied), \
                     patch.object(ssh_store, "request_credentials", side_effect=fake_req_creds):
                    res_fail = await executor_mod.shell_exec("ssh -o StrictHostKeyChecking=no root@10.0.0.5 'id'", user="op_2323")

                assert res_fail.return_code == -2
                assert ssh_store.host_credentials == {}

                # Case 3: Cancelled execution clears cache in finally
                call_num["n"] = 0

                async def fake_exec_cancel(req, callback=None, **kwargs):
                    call_num["n"] += 1
                    if call_num["n"] == 1:
                        return {"output": "root@10.0.0.5's password:", "stderr": "", "returncode": 255}
                    raise asyncio.CancelledError()

                with patch.object(executor_mod, "exec_gate", side_effect=fake_exec_cancel), \
                     patch.object(ssh_store, "request_credentials", side_effect=fake_req_creds):
                    with pytest.raises(asyncio.CancelledError):
                        await executor_mod.shell_exec("ssh -o StrictHostKeyChecking=no root@10.0.0.5 'id'", user="op_2323")

                assert ssh_store.host_credentials == {}
            finally:
                executor_mod.set_mission_id(None)
                current_tenant_ctx.reset(tok)

        asyncio.run(_run())

    def test_sudo_cleared_on_execution_failure_and_cancellation(self):
        async def _run():
            ctx = _ctx()
            tok = current_tenant_ctx.set(ctx)
            executor_mod.set_mission_target("10.0.0.5")
            executor_mod.set_mission_id("m-sudo-fail")
            try:
                sudo_store.cached["org-2323-a|ws-2323-a1|m-sudo-fail|op_2323"] = ("SudoSecret!F", time.monotonic())
                with patch.object(executor_mod, "exec_gate", side_effect=GateDenied("blocked")):
                    res = await executor_mod.shell_exec("sudo ssh -o StrictHostKeyChecking=no 10.0.0.5 'id'", user="op_2323")
                assert res.return_code == -2
                assert sudo_store.cached == {}

                sudo_store.cached["org-2323-a|ws-2323-a1|m-sudo-fail|op_2323"] = ("SudoSecret!C", time.monotonic())
                with patch.object(executor_mod, "exec_gate", side_effect=asyncio.CancelledError()):
                    with pytest.raises(asyncio.CancelledError):
                        await executor_mod.shell_exec("sudo ssh -o StrictHostKeyChecking=no 10.0.0.5 'id'", user="op_2323")
                assert sudo_store.cached == {}
            finally:
                executor_mod.set_mission_id(None)
                current_tenant_ctx.reset(tok)

        asyncio.run(_run())

    def test_request_waiter_timeout_and_cancellation_clear_state(self):
        async def _run():
            ctx = _ctx()
            tok = current_tenant_ctx.set(ctx)
            try:
                # Cancelled sudo request_password cleans up pending & cached state
                sudo_task = asyncio.create_task(
                    sudo_store.request_password("need sudo", user="op_2323", mission_id="m-cancel-1")
                )
                await asyncio.sleep(0)
                assert len(sudo_store.pending) == 1
                sudo_task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await sudo_task
                assert sudo_store.pending == {}
                assert sudo_store.cached == {}

                # Cancelled ssh request_credentials cleans up pending & host_credentials
                ssh_task = asyncio.create_task(
                    ssh_store.request_credentials("10.0.0.5", 22, "root", user="op_2323", mission_id="m-cancel-1")
                )
                await asyncio.sleep(0)
                assert len(ssh_store.pending) == 1
                ssh_task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await ssh_task
                assert ssh_store.pending == {}
                assert ssh_store.host_credentials == {}

                # Timeout cleans up pending & cached state
                local_sudo = SudoStore(ttl=120)
                with patch("app.nexus.enterprise.gate.asyncio.wait_for", side_effect=asyncio.TimeoutError()):
                    res_s = await local_sudo.request_password("sudo", user="op_2323", mission_id="m-to")
                assert res_s is None
                assert local_sudo.pending == {} and local_sudo.cached == {}

                local_ssh = SSHStore(ttl=120)
                with patch("app.nexus.enterprise.gate.asyncio.wait_for", side_effect=asyncio.TimeoutError()):
                    res_h = await local_ssh.request_credentials("10.0.0.5", 22, "root", user="op_2323", mission_id="m-to")
                assert res_h is None
                assert local_ssh.pending == {} and local_ssh.host_credentials == {}
            finally:
                current_tenant_ctx.reset(tok)

        asyncio.run(_run())

    def test_expired_credentials_cannot_be_reused_and_are_purged(self):
        local_sudo = SudoStore(ttl=10)
        k_sudo = local_sudo._cache_key("op_2323", "org-a", "ws-a1", "m-1")
        local_sudo.cached[k_sudo] = ("ExpiredSudoSecret", time.monotonic() - 20)
        assert local_sudo.get_cached_password("op_2323", "org-a", "ws-a1", "m-1") is None
        assert k_sudo not in local_sudo.cached
        assert local_sudo.consume_cached_password("op_2323", "org-a", "ws-a1", "m-1") is None

        local_ssh = SSHStore(ttl=10)
        k_ssh = local_ssh._cache_key("op_2323", "root", "10.0.0.5", 22, "org-a", "ws-a1", "m-1")
        local_ssh.host_credentials[k_ssh] = ("ExpiredSshSecret", time.monotonic() - 20)
        assert local_ssh.get_cached_credentials("10.0.0.5", 22, "root", "op_2323", "org-a", "ws-a1", "m-1") is None
        assert k_ssh not in local_ssh.host_credentials
        assert local_ssh.consume_cached_credentials("10.0.0.5", 22, "root", "op_2323", "org-a", "ws-a1", "m-1") is None

    def test_credentials_isolated_across_tenants_and_missions(self):
        async def _run():
            ctx_a1 = _ctx(user_id=10, username="shared_op", org_id="org-a", ws_id="ws-a1")
            ctx_a2 = _ctx(user_id=10, username="shared_op", org_id="org-a", ws_id="ws-a2")
            ctx_b1 = _ctx(user_id=10, username="shared_op", org_id="org-b", ws_id="ws-b1")

            fut_s = asyncio.get_running_loop().create_future()
            sudo_store.requests["s_iso"] = PendingSudoRequest(
                id="s_iso",
                reason="sudo",
                requester_user_id=10,
                requester_username="shared_op",
                organization_id="org-a",
                workspace_id="ws-a1",
                mission_id="mission-1",
                created_at=time.time(),
                future=fut_s,
            )
            ok, _, _ = await sudo_store.try_consume_sudo("s_iso", "SecretAlphaM1", ctx_a1, mission_id="mission-1")
            assert ok

            # Same user in different org, different workspace, or different mission sees None
            assert sudo_store.get_cached_password("shared_op", "org-b", "ws-b1", "mission-1") is None
            assert sudo_store.get_cached_password("shared_op", "org-a", "ws-a2", "mission-1") is None
            assert sudo_store.get_cached_password("shared_op", "org-a", "ws-a1", "mission-2") is None
            assert sudo_store.get_cached_password("shared_op", None, None, None) is None
            assert sudo_store.get_cached_password("shared_op", "org-a", "ws-a1", "mission-1") == "SecretAlphaM1"

            # SSHStore isolation across orgs, workspaces, and missions
            fut_h = asyncio.get_running_loop().create_future()
            ssh_store.requests["h_iso"] = PendingSSHRequest(
                id="h_iso",
                host="10.0.0.9",
                port=22,
                target_username="root",
                reason="ssh",
                requester_user_id=10,
                requester_username="shared_op",
                organization_id="org-a",
                workspace_id="ws-a1",
                mission_id="mission-1",
                created_at=time.time(),
                future=fut_h,
            )
            ok2, _, _ = await ssh_store.try_consume_ssh("h_iso", "SshAlphaM1", ctx_a1, mission_id="mission-1")
            assert ok2

            assert ssh_store.get_cached_credentials("10.0.0.9", 22, "root", "shared_op", "org-b", "ws-b1", "mission-1") is None
            assert ssh_store.get_cached_credentials("10.0.0.9", 22, "root", "shared_op", "org-a", "ws-a2", "mission-1") is None
            assert ssh_store.get_cached_credentials("10.0.0.9", 22, "root", "shared_op", "org-a", "ws-a1", "mission-2") is None
            assert ssh_store.get_cached_credentials("10.0.0.9", 22, "root", "shared_op", "org-a", "ws-a1", "mission-1") == "SshAlphaM1"

            # Mission-scoped cleanup removes mission-1 without leaking or needing global flush
            sudo_store.clear_scope(organization_id="org-a", workspace_id="ws-a1", mission_id="mission-1")
            ssh_store.clear_scope(organization_id="org-a", workspace_id="ws-a1", mission_id="mission-1")
            assert sudo_store.get_cached_password("shared_op", "org-a", "ws-a1", "mission-1") is None
            assert ssh_store.get_cached_credentials("10.0.0.9", 22, "root", "shared_op", "org-a", "ws-a1", "mission-1") is None

        asyncio.run(_run())

    def test_abandoned_requests_are_rejected_and_never_cached(self):
        async def _run():
            ctx = _ctx()
            abandoned_sudo_fut = asyncio.get_running_loop().create_future()
            abandoned_sudo_fut.cancel()
            sudo_store.requests["ab_s"] = PendingSudoRequest(
                id="ab_s",
                reason="sudo",
                requester_user_id=10,
                requester_username="op_2323",
                organization_id="org-2323-a",
                workspace_id="ws-2323-a1",
                mission_id="m-ab",
                created_at=time.time(),
                future=abandoned_sudo_fut,
            )
            ok, err, status = await sudo_store.try_consume_sudo("ab_s", "NeverCacheSudo!", ctx, mission_id="m-ab")
            assert not ok and err == "REQUEST_NOT_FOUND" and status == 404
            assert sudo_store.cached == {}
            assert sudo_store.requests["ab_s"].consumed is True
            assert sudo_store.requests["ab_s"].future is None

            abandoned_ssh_fut = asyncio.get_running_loop().create_future()
            abandoned_ssh_fut.cancel()
            ssh_store.requests["ab_h"] = PendingSSHRequest(
                id="ab_h",
                host="10.0.0.5",
                port=22,
                target_username="root",
                reason="ssh",
                requester_user_id=10,
                requester_username="op_2323",
                organization_id="org-2323-a",
                workspace_id="ws-2323-a1",
                mission_id="m-ab",
                created_at=time.time(),
                future=abandoned_ssh_fut,
            )
            ok2, err2, status2 = await ssh_store.try_consume_ssh("ab_h", "NeverCacheSsh!", ctx, mission_id="m-ab")
            assert not ok2 and err2 == "REQUEST_NOT_FOUND" and status2 == 404
            assert ssh_store.host_credentials == {}
            assert ssh_store.requests["ab_h"].consumed is True
            assert ssh_store.requests["ab_h"].future is None

            # purge_expired sweeps stale unconsumed requests
            sudo_store.requests["stale_s"] = PendingSudoRequest(
                id="stale_s",
                reason="stale",
                requester_user_id=10,
                requester_username="op_2323",
                organization_id="org-2323-a",
                workspace_id="ws-2323-a1",
                created_at=time.time() - 300,
                future=asyncio.get_running_loop().create_future(),
            )
            assert sudo_store.purge_expired() >= 1
            assert sudo_store.requests["stale_s"].consumed is True

        asyncio.run(_run())

    def test_no_secret_exposure_in_errors_or_audit_logs(self, client):
        db = SessionLocal()
        try:
            org = models.Organization(
                id="org-aud-2323", slug="org-aud-2323", name="Aud 2323", status="active", plan="enterprise"
            )
            ws = models.Workspace(
                id="ws-aud-2323", organization_id="org-aud-2323", slug="ws-aud", name="WS Aud", environment="production"
            )
            viewer = models.User(
                username="viewer_aud_2323",
                hashed_password=security.hash_password("pw123456"),
                role="viewer",
                plan="enterprise",
                email="viewer_aud@sec.local",
            )
            db.add_all([org, ws, viewer])
            db.flush()
            db.add_all([
                models.OrganizationMembership(user_id=viewer.id, organization_id="org-aud-2323", role="analyst", status="active"),
                models.WorkspaceMembership(user_id=viewer.id, workspace_id="ws-aud-2323", role="viewer"),
            ])
            db.commit()
        finally:
            db.close()

        tok = client.post("/api/auth/login", data={"username": "viewer_aud_2323", "password": "pw123456"}).json()["access_token"]
        secret_sudo = "DO_NOT_LEAK_SUDO_SECRET_987"
        secret_ssh = "DO_NOT_LEAK_SSH_SECRET_654"

        r1 = client.post(
            "/api/v1/enterprise/sudo_password",
            json={"request_id": "missing_req", "password": secret_sudo},
            headers={
                "Authorization": f"Bearer {tok}",
                "X-Organization-ID": "org-aud-2323",
                "X-Workspace-ID": "ws-aud-2323",
            },
        )
        r2 = client.post(
            "/api/v1/enterprise/ssh_credentials",
            json={"request_id": "missing_req", "password": secret_ssh},
            headers={
                "Authorization": f"Bearer {tok}",
                "X-Organization-ID": "org-aud-2323",
                "X-Workspace-ID": "ws-aud-2323",
            },
        )
        assert r1.status_code == 403 and secret_sudo not in r1.text
        assert r2.status_code == 403 and secret_ssh not in r2.text

        # Verify audit log rows contain zero credential plaintext
        db = SessionLocal()
        try:
            logs = db.query(models.AuditLog).all()
            for entry in logs:
                blob = f"{entry.action} {entry.target} {entry.command}"
                assert secret_sudo not in blob
                assert secret_ssh not in blob
        finally:
            db.close()


class TestSingleWorkerDeploymentGuard:
    @pytest.mark.parametrize(
        "env,argv,parent_cmd",
        [
            ({"WEB_CONCURRENCY": "4"}, ["uvicorn", "app.main:app"], []),
            ({"UVICORN_WORKERS": "2"}, ["uvicorn", "app.main:app"], []),
            ({"GUNICORN_WORKERS": "3"}, ["gunicorn", "app.main:app"], []),
            ({"AEGISCORE_WORKERS": "2"}, ["python3", "run.py"], []),
            ({"GUNICORN_CMD_ARGS": "--workers 4 --bind 0.0.0.0:8005"}, ["gunicorn", "app.main:app"], []),
            ({"GUNICORN_CMD_ARGS": "-w 2"}, ["gunicorn", "app.main:app"], []),
            ({}, ["uvicorn", "app.main:app", "--workers", "4"], []),
            ({}, ["uvicorn", "app.main:app", "--workers=2"], []),
            ({}, ["gunicorn", "-w", "4", "app.main:app"], []),
            ({}, ["python3", "-c", "worker"], ["/usr/bin/python3", "-m", "uvicorn", "app.main:app", "--workers", "2"]),
            ({"WEB_CONCURRENCY": "invalid"}, ["uvicorn", "app.main:app"], []),
            ({"WEB_CONCURRENCY": "0"}, ["uvicorn", "app.main:app"], []),
        ],
    )
    def test_unsupported_multi_worker_configurations_fail_visibly(self, env, argv, parent_cmd):
        with pytest.raises(RuntimeError, match="single-worker|Invalid worker count"):
            validate_single_worker_deployment(env=env, argv=argv, parent_cmdline=parent_cmd)

    @pytest.mark.parametrize(
        "env,argv,parent_cmd",
        [
            ({}, ["pytest", "backend/tests"], []),
            ({"WEB_CONCURRENCY": "1"}, ["uvicorn", "app.main:app", "--workers", "1"], []),
            ({}, ["uvicorn", "app.main:app", "--reload"], []),
            ({"GUNICORN_CMD_ARGS": "--workers=1"}, ["gunicorn", "app.main:app"], []),
        ],
    )
    def test_supported_single_worker_configurations_succeed(self, env, argv, parent_cmd):
        assert validate_single_worker_deployment(env=env, argv=argv, parent_cmdline=parent_cmd) == 1

    def test_deployment_artifacts_pin_single_worker(self):
        repo_root = Path(__file__).resolve().parents[2]
        start_sh = (repo_root / "backend" / "start.sh").read_text(encoding="utf-8")
        dockerfile = (repo_root / "backend" / "Dockerfile").read_text(encoding="utf-8")
        compose = (repo_root / "docker-compose.yml").read_text(encoding="utf-8")

        assert "--workers 1" in start_sh
        assert "WEB_CONCURRENCY=1" in start_sh
        assert "--workers 1" in dockerfile
        assert "WEB_CONCURRENCY=1" in dockerfile
        assert "WEB_CONCURRENCY=1" in compose
