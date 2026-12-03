"""Phase 2.4.6 Batch 7A-3 — Workspace Whitelist REST API Integration Tests.

Covers RBAC, strict tenant/cross-org isolation, validation, SQLAlchemy JSON persistence,
optimistic concurrency (409 WHITELIST_CONFLICT), atomic AuditLog rollback on failure,
post-commit tenant-scoped cache invalidation, and zero real network scans.
"""

from datetime import datetime, timedelta, timezone
import ipaddress
import json
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core import security
from app.core.tenant_context import ContextLifecycle, TenantContext, get_tenant_context
from app.db import models
from app.db.session import Base, get_db
from app.main import app
from app.services.network_daemon import NetworkDiscoveryDaemon


@pytest.fixture
def whitelist_api_env(tmp_path):
    db_path = str(tmp_path / "ws_whitelist_api.db")
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    IsoSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    pwd_hash = security.hash_password("ApiTest123!")
    db = IsoSession()
    try:
        org_a = models.Organization(id="org-wl-a", slug="org-wl-a", name="Org Alpha", status="active")
        org_b = models.Organization(id="org-wl-b", slug="org-wl-b", name="Org Beta", status="active")
        db.add_all([org_a, org_b])
        db.flush()

        ws_a1 = models.Workspace(
            id="ws-wl-a1",
            organization_id="org-wl-a",
            slug="ws-wl-a1",
            name="Alpha Primary",
            environment="production",
            target_whitelist=[],
        )
        ws_a2 = models.Workspace(
            id="ws-wl-a2",
            organization_id="org-wl-a",
            slug="ws-wl-a2",
            name="Alpha Secondary",
            environment="staging",
            target_whitelist=["10.99.0.0/24"],
        )
        ws_a_arch = models.Workspace(
            id="ws-wl-arch",
            organization_id="org-wl-a",
            slug="ws-wl-arch",
            name="Alpha Archived",
            environment="production",
            target_whitelist=["10.77.0.0/24"],
            is_archived=True,
        )
        ws_b1 = models.Workspace(
            id="ws-wl-b1",
            organization_id="org-wl-b",
            slug="ws-wl-b1",
            name="Beta Primary",
            environment="production",
            target_whitelist=["172.16.10.0/24"],
        )
        db.add_all([ws_a1, ws_a2, ws_a_arch, ws_b1])
        db.flush()

        users = [
            models.User(id=7101, username="wl_lead", hashed_password=pwd_hash, role="admin", is_active=True),
            models.User(id=7102, username="wl_operator", hashed_password=pwd_hash, role="analyst", is_active=True),
            models.User(id=7103, username="wl_viewer", hashed_password=pwd_hash, role="analyst", is_active=True),
            models.User(id=7104, username="wl_org_owner_nows", hashed_password=pwd_hash, role="admin", is_active=True),
            models.User(id=7105, username="wl_global_admin_nomember", hashed_password=pwd_hash, role="admin", is_active=True),
            models.User(id=7106, username="wl_beta_lead", hashed_password=pwd_hash, role="admin", is_active=True),
        ]
        db.add_all(users)
        db.flush()

        db.add_all([
            models.OrganizationMembership(user_id=7101, organization_id="org-wl-a", role="owner", status="active"),
            models.OrganizationMembership(user_id=7102, organization_id="org-wl-a", role="analyst", status="active"),
            models.OrganizationMembership(user_id=7103, organization_id="org-wl-a", role="analyst", status="active"),
            models.OrganizationMembership(user_id=7104, organization_id="org-wl-a", role="owner", status="active"),
            models.OrganizationMembership(user_id=7106, organization_id="org-wl-b", role="owner", status="active"),
            models.WorkspaceMembership(user_id=7101, workspace_id="ws-wl-a1", role="lead"),
            models.WorkspaceMembership(user_id=7101, workspace_id="ws-wl-a2", role="lead"),
            models.WorkspaceMembership(user_id=7101, workspace_id="ws-wl-arch", role="lead"),
            models.WorkspaceMembership(user_id=7102, workspace_id="ws-wl-a1", role="operator"),
            models.WorkspaceMembership(user_id=7103, workspace_id="ws-wl-a1", role="viewer"),
            models.WorkspaceMembership(user_id=7106, workspace_id="ws-wl-b1", role="lead"),
        ])
        db.commit()
    finally:
        db.close()

    def _override_db():
        s = IsoSession()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = _override_db
    tokens = {
        "lead": security.create_access_token({"sub": "wl_lead", "role": "admin"}),
        "operator": security.create_access_token({"sub": "wl_operator", "role": "analyst"}),
        "viewer": security.create_access_token({"sub": "wl_viewer", "role": "analyst"}),
        "org_owner": security.create_access_token({"sub": "wl_org_owner_nows", "role": "admin"}),
        "global_admin": security.create_access_token({"sub": "wl_global_admin_nomember", "role": "admin"}),
        "beta_lead": security.create_access_token({"sub": "wl_beta_lead", "role": "admin"}),
    }

    daemon = NetworkDiscoveryDaemon(interval_seconds=60)
    with patch("app.api.workspaces.network_daemon", daemon), \
         patch("app.api.network_api.network_daemon", daemon), \
         patch("app.services.network_daemon.network_daemon", daemon):
        yield TestClient(app), tokens, IsoSession, daemon

    app.dependency_overrides.clear()
    engine.dispose()


def _hdr(token: str, org_id: str | None = "org-wl-a", ws_id: str | None = "ws-wl-a1") -> dict[str, str]:
    headers = {"Authorization": f"Bearer {token}"}
    if org_id is not None:
        headers["X-Organization-ID"] = org_id
    if ws_id is not None:
        headers["X-Workspace-ID"] = ws_id
    return headers


# ──────────────────────────────────────────────────────────────────────────────
# 1. RBAC & Tenant Isolation Tests
# ──────────────────────────────────────────────────────────────────────────────

def test_rbac_and_tenant_isolation_for_get_and_put(whitelist_api_env):
    client, tokens, IsoSession, _ = whitelist_api_env

    # Unauthenticated -> 401
    assert client.get("/api/v1/workspaces/current/whitelist").status_code == 401
    assert client.put("/api/v1/workspaces/current/whitelist", json={"entries": ["10.10.0.0/24"]}).status_code == 401

    # Workspace lead -> GET and PUT allowed
    r_lead_get = client.get("/api/v1/workspaces/current/whitelist", headers=_hdr(tokens["lead"]))
    assert r_lead_get.status_code == 200
    body_get = r_lead_get.json()
    assert body_get["organization_id"] == "org-wl-a"
    assert body_get["workspace_id"] == "ws-wl-a1"
    assert body_get["workspace_name"] == "Alpha Primary"
    assert body_get["environment"] == "production"
    assert body_get["entries"] == []
    assert body_get["raw_count"] == 0
    assert body_get["policy_valid"] is True
    assert body_get["validation_error"] is None
    assert body_get["can_update"] is True
    assert body_get["updated_at"].endswith("Z")

    # Operator & viewer -> GET allowed (can_update=False), PUT denied (403 + AuditLog rbac denial)
    for role_key in ("operator", "viewer"):
        r_get = client.get("/api/v1/workspaces/current/whitelist", headers=_hdr(tokens[role_key]))
        assert r_get.status_code == 200
        assert r_get.json()["can_update"] is False

        r_put = client.put(
            "/api/v1/workspaces/current/whitelist",
            headers=_hdr(tokens[role_key]),
            json={"entries": ["10.10.0.0/24"]},
        )
        assert r_put.status_code == 403
        assert "PERMISSION_DENIED" in r_put.json()["detail"]

    # Org-only context (no workspace selected) -> 403 TENANT_SCOPE_REQUIRED
    assert client.get("/api/v1/workspaces/current/whitelist", headers=_hdr(tokens["org_owner"], "org-wl-a", None)).status_code == 403
    assert client.put(
        "/api/v1/workspaces/current/whitelist",
        headers=_hdr(tokens["org_owner"], "org-wl-a", None),
        json={"entries": ["10.10.0.0/24"]},
    ).status_code == 403

    # Global admin without WorkspaceMembership -> 403
    assert client.get("/api/v1/workspaces/current/whitelist", headers=_hdr(tokens["global_admin"])).status_code == 403
    assert client.put(
        "/api/v1/workspaces/current/whitelist",
        headers=_hdr(tokens["global_admin"]),
        json={"entries": ["10.10.0.0/24"]},
    ).status_code == 403

    # Cross-org access (Alpha lead passing Beta workspace, or Beta lead passing Alpha workspace) -> 403
    assert client.get("/api/v1/workspaces/current/whitelist", headers=_hdr(tokens["lead"], "org-wl-a", "ws-wl-b1")).status_code == 403
    assert client.put(
        "/api/v1/workspaces/current/whitelist",
        headers=_hdr(tokens["beta_lead"], "org-wl-a", "ws-wl-a1"),
        json={"entries": ["10.10.0.0/24"]},
    ).status_code == 403

    # Archived workspace -> 403 at TenantContext gate AND 404 at endpoint if ctx resolved
    assert client.get("/api/v1/workspaces/current/whitelist", headers=_hdr(tokens["lead"], "org-wl-a", "ws-wl-arch")).status_code == 403
    arch_ctx = TenantContext(
        user_id=7101,
        username="wl_lead",
        organization_id="org-wl-a",
        workspace_id="ws-wl-arch",
        organization_role="owner",
        workspace_role="lead",
        scope="workspace",
        lifecycle=ContextLifecycle("test"),
    )
    app.dependency_overrides[get_tenant_context] = lambda: arch_ctx
    try:
        assert client.get("/api/v1/workspaces/current/whitelist").status_code == 404
        assert (
            client.put(
                "/api/v1/workspaces/current/whitelist",
                json={"entries": ["10.10.0.0/24"], "expected_updated_at": "2026-12-03T12:00:00Z"},
            ).status_code
            == 404
        )
    finally:
        app.dependency_overrides.pop(get_tenant_context, None)

    # Confirm RBAC denial entries were logged via log_rbac_denial() and Beta workspace stayed untouched
    db = IsoSession()
    try:
        denial_actions = [r.action for r in db.query(models.AuditLog).filter(models.AuditLog.action.like("rbac:denied:%")).all()]
        assert "rbac:denied:ws:whitelist:update" in denial_actions
        beta_ws = db.query(models.Workspace).filter(models.Workspace.id == "ws-wl-b1").first()
        assert beta_ws.target_whitelist == ["172.16.10.0/24"]
    finally:
        db.close()


# ──────────────────────────────────────────────────────────────────────────────
# 2. Validation & No-Partial-Write Tests
# ──────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize(
    "bad_entries,expected_code",
    [
        (["10.10.0.5/24"], "INVALID_WHITELIST_TARGET"),
        (["127.0.0.1"], "RESERVED_NETWORK_DENIED"),
        (["::1"], "RESERVED_NETWORK_DENIED"),
        (["169.254.169.254"], "RESERVED_NETWORK_DENIED"),
        (["fe80::1"], "RESERVED_NETWORK_DENIED"),
        (["224.0.0.1"], "RESERVED_NETWORK_DENIED"),
        (["240.0.0.1"], "RESERVED_NETWORK_DENIED"),
        (["192.0.2.0/24"], "RESERVED_NETWORK_DENIED"),
        (["0.0.0.0/0"], "NETWORK_TARGET_TOO_BROAD"),
        (["10.0.0.0/8"], "NETWORK_TARGET_TOO_BROAD"),
        (["evil.example.com"], "INVALID_WHITELIST_TARGET"),
        (["http://10.10.0.1"], "INVALID_WHITELIST_TARGET"),
        ([f"10.10.{i}.0/24" for i in range(65)], "WHITELIST_LIMIT_EXCEEDED"),
        (["10.10.0.0/24", "evil.example.com"], "INVALID_WHITELIST_TARGET"),  # mixed invalid -> reject all
    ],
)
def test_validation_rejects_invalid_entries_with_no_partial_writes(whitelist_api_env, bad_entries, expected_code):
    client, tokens, IsoSession, _ = whitelist_api_env

    ts_0 = client.get("/api/v1/workspaces/current/whitelist", headers=_hdr(tokens["lead"])).json()["updated_at"]

    # Seed valid state in ws-wl-a1 first
    seed = client.put(
        "/api/v1/workspaces/current/whitelist",
        headers=_hdr(tokens["lead"]),
        json={"entries": ["10.10.0.0/24"], "expected_updated_at": ts_0},
    )
    assert seed.status_code == 200
    ts_1 = seed.json()["updated_at"]

    res = client.put(
        "/api/v1/workspaces/current/whitelist",
        headers=_hdr(tokens["lead"]),
        json={"entries": bad_entries, "expected_updated_at": ts_1},
    )
    assert res.status_code == 422
    assert res.json()["detail"]["code"] == expected_code

    # Verify zero partial writes occurred in database
    db = IsoSession()
    try:
        ws = db.query(models.Workspace).filter(models.Workspace.id == "ws-wl-a1").first()
        assert ws.target_whitelist == ["10.10.0.0/24"]
    finally:
        db.close()


# ──────────────────────────────────────────────────────────────────────────────
# 3. Persistence, Normalization, Tenant Override Rejection & Optimistic Concurrency
# ──────────────────────────────────────────────────────────────────────────────

def test_persistence_clear_body_override_rejection_and_concurrency_conflict(whitelist_api_env):
    client, tokens, IsoSession, daemon = whitelist_api_env

    # Stub discovery probes so GET /network/devices never touches real sockets
    daemon._discover_routes_and_interfaces = lambda: ([], [], [])
    daemon._read_arp_and_neigh_cache = lambda: {}
    daemon._discover_ssdp_devices = lambda: {}
    daemon._scan_subnet_range = AsyncMock(return_value=[])
    daemon._deep_profile_device = AsyncMock(return_value={})

    ts_0 = client.get("/api/v1/workspaces/current/whitelist", headers=_hdr(tokens["lead"])).json()["updated_at"]

    # 1. Valid IPv4 + IPv6 + duplicate normalization persisted cleanly to DB
    r_put = client.put(
        "/api/v1/workspaces/current/whitelist",
        headers=_hdr(tokens["lead"]),
        json={
            "entries": ["10.20.0.5", "10.20.0.5/32", "2606:4700::1", "10.30.0.0/24"],
            "reason": "Authorize lab subnet",
            "expected_updated_at": ts_0,
        },
    )
    assert r_put.status_code == 200
    data1 = r_put.json()
    assert data1["entries"] == ["10.20.0.5/32", "10.30.0.0/24", "2606:4700::1/128"]
    assert data1["policy_valid"] is True
    assert data1["validation_error"] is None
    assert data1["audit_logged"] is True
    assert data1["cache_invalidated"] is True
    ts_1 = data1["updated_at"]

    db = IsoSession()
    try:
        ws_reloaded = db.query(models.Workspace).filter(models.Workspace.id == "ws-wl-a1").first()
        assert ws_reloaded.target_whitelist == ["10.20.0.5/32", "10.30.0.0/24", "2606:4700::1/128"]
    finally:
        db.close()

    # 2. Body-supplied tenant overrides MUST be rejected (422) and NEVER redirect mutation
    r_override = client.put(
        "/api/v1/workspaces/current/whitelist",
        headers=_hdr(tokens["lead"], "org-wl-a", "ws-wl-a1"),
        json={
            "entries": ["10.88.0.0/24"],
            "organization_id": "org-wl-b",
            "workspace_id": "ws-wl-b1",
        },
    )
    assert r_override.status_code == 422
    db = IsoSession()
    try:
        assert db.query(models.Workspace).filter(models.Workspace.id == "ws-wl-a1").first().target_whitelist == [
            "10.20.0.5/32",
            "10.30.0.0/24",
            "2606:4700::1/128",
        ]
        assert db.query(models.Workspace).filter(models.Workspace.id == "ws-wl-b1").first().target_whitelist == [
            "172.16.10.0/24"
        ]
    finally:
        db.close()

    # 3. Optimistic concurrency: Writer A succeeds with ts_1; Writer B with stale ts_1 fails 409
    r_win = client.put(
        "/api/v1/workspaces/current/whitelist",
        headers=_hdr(tokens["lead"]),
        json={"entries": ["10.40.0.0/24"], "expected_updated_at": ts_1},
    )
    assert r_win.status_code == 200
    ts_2 = r_win.json()["updated_at"]
    assert ts_2 != ts_1

    r_stale = client.put(
        "/api/v1/workspaces/current/whitelist",
        headers=_hdr(tokens["lead"]),
        json={"entries": ["10.50.0.0/24"], "expected_updated_at": ts_1},
    )
    assert r_stale.status_code == 409
    assert r_stale.json()["detail"]["code"] == "WHITELIST_CONFLICT"

    # Winner state remains preserved
    db = IsoSession()
    try:
        assert db.query(models.Workspace).filter(models.Workspace.id == "ws-wl-a1").first().target_whitelist == ["10.40.0.0/24"]
    finally:
        db.close()

    # 4. Clearing whitelist (entries=[]) persists [] and locks Network Map (403 NETWORK_TARGET_SCOPE_REQUIRED)
    r_clear = client.put(
        "/api/v1/workspaces/current/whitelist",
        headers=_hdr(tokens["lead"]),
        json={"entries": [], "expected_updated_at": ts_2, "reason": "End engagement"},
    )
    assert r_clear.status_code == 200
    assert r_clear.json()["entries"] == []
    r_net = client.get("/api/v1/network/devices", headers=_hdr(tokens["lead"]))
    assert r_net.status_code == 403
    assert "NETWORK_TARGET_SCOPE_REQUIRED" in r_net.json()["detail"]


# ──────────────────────────────────────────────────────────────────────────────
# 4. Atomic Audit Logging & Cache Invalidation Tests
# ──────────────────────────────────────────────────────────────────────────────

def test_atomic_audit_logging_and_rollback_on_audit_failure(whitelist_api_env):
    client, tokens, IsoSession, daemon = whitelist_api_env

    # Populate snapshots across org-a/ws-a1, org-a/ws-a2, and org-b/ws-b1
    daemon._snapshots_by_tenant[("org-wl-a", "ws-wl-a1")] = {
        "generation": 0,
        "devices": {"dev_1": {"ip": "10.10.0.5"}},
        "gateways": [],
        "local_interfaces": [],
        "scan_count": 1,
    }
    daemon._snapshots_by_tenant[("org-wl-a", "ws-wl-a2")] = {
        "generation": 0,
        "devices": {"dev_2": {"ip": "10.99.0.5"}},
        "gateways": [],
        "local_interfaces": [],
        "scan_count": 1,
    }
    daemon._snapshots_by_tenant[("org-wl-b", "ws-wl-b1")] = {
        "generation": 0,
        "devices": {"dev_3": {"ip": "172.16.10.5"}},
        "gateways": [],
        "local_interfaces": [],
        "scan_count": 1,
    }

    ts_0 = client.get("/api/v1/workspaces/current/whitelist", headers=_hdr(tokens["lead"])).json()["updated_at"]

    # Invalid request does NOT invalidate cache
    r_bad = client.put(
        "/api/v1/workspaces/current/whitelist",
        headers=_hdr(tokens["lead"]),
        json={"entries": ["127.0.0.1"], "expected_updated_at": ts_0},
    )
    assert r_bad.status_code == 422
    assert daemon.get_snapshot_generation("org-wl-a", "ws-wl-a1") == 0
    assert len(daemon.get_devices("org-wl-a", "ws-wl-a1")) == 1

    # Audit persistence failure rolls back Workspace.target_whitelist and NEVER invalidates cache
    class _BrokenAuditLog:
        def __init__(self, *args, **kwargs):
            raise RuntimeError("Simulated audit write failure")

    with patch("app.api.workspaces.models.AuditLog", _BrokenAuditLog):
        r_fail = client.put(
            "/api/v1/workspaces/current/whitelist",
            headers=_hdr(tokens["lead"]),
            json={"entries": ["10.60.0.0/24"], "reason": "Should rollback", "expected_updated_at": ts_0},
        )
    assert r_fail.status_code == 500
    assert r_fail.json()["detail"]["code"] == "AUDIT_LOG_FAILURE"
    assert daemon.get_snapshot_generation("org-wl-a", "ws-wl-a1") == 0
    assert len(daemon.get_devices("org-wl-a", "ws-wl-a1")) == 1

    # Simulated DB commit() failure also rolls back Workspace.target_whitelist and never invalidates cache
    from sqlalchemy.orm import Session as _OrmSession
    orig_commit = _OrmSession.commit

    def _failing_audit_commit(self):
        pending_and_flushed = list(self.new) + list(self.identity_map.values())
        if any(
            isinstance(obj, models.AuditLog) and obj.action == "workspace:whitelist:update"
            for obj in pending_and_flushed
        ):
            raise RuntimeError("Simulated DB commit failure on AuditLog")
        return orig_commit(self)

    with patch.object(_OrmSession, "commit", _failing_audit_commit):
        r_commit_fail = client.put(
            "/api/v1/workspaces/current/whitelist",
            headers=_hdr(tokens["lead"]),
            json={"entries": ["10.60.0.0/24"], "reason": "Commit rollback check", "expected_updated_at": ts_0},
        )
    assert r_commit_fail.status_code == 500
    assert r_commit_fail.json()["detail"]["code"] == "AUDIT_LOG_FAILURE"
    assert daemon.get_snapshot_generation("org-wl-a", "ws-wl-a1") == 0
    assert len(daemon.get_devices("org-wl-a", "ws-wl-a1")) == 1
    db = IsoSession()
    try:
        assert db.query(models.Workspace).filter(models.Workspace.id == "ws-wl-a1").first().target_whitelist == []
        assert (
            db.query(models.AuditLog)
            .filter(models.AuditLog.workspace_id == "ws-wl-a1", models.AuditLog.action == "workspace:whitelist:update")
            .count()
            == 0
        )
    finally:
        db.close()

    db = IsoSession()
    try:
        assert db.query(models.Workspace).filter(models.Workspace.id == "ws-wl-a1").first().target_whitelist == []
    finally:
        db.close()

    # Successful update commits BOTH Workspace + redacted AuditLog and invalidates ONLY (org-wl-a, ws-wl-a1)
    r_ok = client.put(
        "/api/v1/workspaces/current/whitelist",
        headers=_hdr(tokens["lead"]),
        json={"entries": ["10.60.0.0/24"], "reason": "Engage\nscope\r\nAuthorization", "expected_updated_at": ts_0},
    )
    assert r_ok.status_code == 200
    ts_after_ok = r_ok.json()["updated_at"]
    assert r_ok.json()["audit_logged"] is True
    assert r_ok.json()["cache_invalidated"] is True
    assert daemon.get_snapshot_generation("org-wl-a", "ws-wl-a1") == 1
    assert daemon.get_devices("org-wl-a", "ws-wl-a1") == []
    # Unrelated workspaces / orgs stay completely untouched
    assert daemon.get_snapshot_generation("org-wl-a", "ws-wl-a2") == 0
    assert len(daemon.get_devices("org-wl-a", "ws-wl-a2")) == 1
    assert daemon.get_snapshot_generation("org-wl-b", "ws-wl-b1") == 0
    assert len(daemon.get_devices("org-wl-b", "ws-wl-b1")) == 1

    db = IsoSession()
    try:
        audit_row = (
            db.query(models.AuditLog)
            .filter(
                models.AuditLog.organization_id == "org-wl-a",
                models.AuditLog.workspace_id == "ws-wl-a1",
                models.AuditLog.action == "workspace:whitelist:update",
            )
            .order_by(models.AuditLog.id.desc())
            .first()
        )
        assert audit_row is not None
        assert audit_row.username == "wl_lead"
        assert audit_row.target == "workspace:ws-wl-a1"
        assert audit_row.status == "success"
        cmd = json.loads(audit_row.command)
        assert cmd["added"] == ["10.60.0.0/24"]
        assert cmd["removed"] == []
        assert cmd["previous_count"] == 0
        assert cmd["new_count"] == 1
        assert "\n" not in (cmd["reason"] or "")
    finally:
        db.close()

    # Post-commit cache invalidation failure returns degraded warning without claiming rollback
    with patch.object(daemon, "invalidate_tenant_snapshot", side_effect=RuntimeError("cache busy")):
        r_degraded = client.put(
            "/api/v1/workspaces/current/whitelist",
            headers=_hdr(tokens["lead"]),
            json={"entries": [], "expected_updated_at": ts_after_ok},
        )
    assert r_degraded.status_code == 200
    assert r_degraded.json()["audit_logged"] is True
    assert r_degraded.json()["cache_invalidated"] is False
    assert "CACHE_INVALIDATION_FAILED" in r_degraded.json()["warning"]
    db = IsoSession()
    try:
        assert db.query(models.Workspace).filter(models.Workspace.id == "ws-wl-a1").first().target_whitelist == []
    finally:
        db.close()


# ──────────────────────────────────────────────────────────────────────────────
# 5. Mandatory Optimistic Concurrency & Missing/Invalid Version Tests (Batch 7A-3R)
# ──────────────────────────────────────────────────────────────────────────────

def test_stale_client_a_cannot_overwrite_client_b(whitelist_api_env):
    client, tokens, IsoSession, daemon = whitelist_api_env

    # 1. Client A reads whitelist and receives T0
    r_a_get = client.get("/api/v1/workspaces/current/whitelist", headers=_hdr(tokens["lead"]))
    assert r_a_get.status_code == 200
    t0 = r_a_get.json()["updated_at"]

    # 2. Client B reads T0 and successfully updates whitelist, advancing timestamp to T1
    r_b_get = client.get("/api/v1/workspaces/current/whitelist", headers=_hdr(tokens["lead"]))
    assert r_b_get.status_code == 200
    assert r_b_get.json()["updated_at"] == t0

    r_b_put = client.put(
        "/api/v1/workspaces/current/whitelist",
        headers=_hdr(tokens["lead"]),
        json={"entries": ["10.70.0.0/24"], "expected_updated_at": t0, "reason": "Client B update"},
    )
    assert r_b_put.status_code == 200
    t1 = r_b_put.json()["updated_at"]
    assert t1 != t0
    assert daemon.get_snapshot_generation("org-wl-a", "ws-wl-a1") == 1

    # 3. Client A submits stale PUT with expected_updated_at=T0 -> 409 WHITELIST_CONFLICT
    r_a_put = client.put(
        "/api/v1/workspaces/current/whitelist",
        headers=_hdr(tokens["lead"]),
        json={"entries": ["10.80.0.0/24"], "expected_updated_at": t0, "reason": "Client A stale"},
    )
    assert r_a_put.status_code == 409
    assert r_a_put.json()["detail"]["code"] == "WHITELIST_CONFLICT"

    # 4. Fresh DB session proves Client B's entries stay unchanged, only 1 audit event written, no 2nd cache invalidation
    db = IsoSession()
    try:
        ws = db.query(models.Workspace).filter(models.Workspace.id == "ws-wl-a1").first()
        assert ws.target_whitelist == ["10.70.0.0/24"]

        audit_rows = (
            db.query(models.AuditLog)
            .filter(
                models.AuditLog.organization_id == "org-wl-a",
                models.AuditLog.workspace_id == "ws-wl-a1",
                models.AuditLog.action == "workspace:whitelist:update",
            )
            .all()
        )
        assert len(audit_rows) == 1
        assert json.loads(audit_rows[0].command)["added"] == ["10.70.0.0/24"]
    finally:
        db.close()

    assert daemon.get_snapshot_generation("org-wl-a", "ws-wl-a1") == 1


@pytest.mark.parametrize(
    "payload",
    [
        {"entries": ["10.90.0.0/24"]},                                         # missing
        {"entries": ["10.90.0.0/24"], "expected_updated_at": None},            # explicit null
        {"entries": ["10.90.0.0/24"], "expected_updated_at": ""},              # empty string
        {"entries": ["10.90.0.0/24"], "expected_updated_at": "   "},           # whitespace-only
        {"entries": ["10.90.0.0/24"], "expected_updated_at": "not-a-date"},    # malformed
        {"entries": ["10.90.0.0/24"], "expected_updated_at": "2026-12-03"},    # date-only unsupported
    ],
)
def test_missing_null_empty_or_invalid_expected_updated_at_rejected_422(whitelist_api_env, payload):
    client, tokens, IsoSession, daemon = whitelist_api_env

    # Seed a cached snapshot to confirm rejected requests never invalidate cache
    daemon._snapshots_by_tenant[("org-wl-a", "ws-wl-a1")] = {
        "generation": 0,
        "devices": {"dev_keep": {"ip": "10.10.0.2"}},
        "gateways": [],
        "local_interfaces": [],
        "scan_count": 1,
    }

    res = client.put(
        "/api/v1/workspaces/current/whitelist",
        headers=_hdr(tokens["lead"]),
        json=payload,
    )
    assert res.status_code == 422

    # Workspace untouched, zero success AuditLog rows, cache intact
    db = IsoSession()
    try:
        ws = db.query(models.Workspace).filter(models.Workspace.id == "ws-wl-a1").first()
        assert ws.target_whitelist == []
        assert (
            db.query(models.AuditLog)
            .filter(
                models.AuditLog.workspace_id == "ws-wl-a1",
                models.AuditLog.action == "workspace:whitelist:update",
            )
            .count()
            == 0
        )
    finally:
        db.close()

    assert daemon.get_snapshot_generation("org-wl-a", "ws-wl-a1") == 0
    assert len(daemon.get_devices("org-wl-a", "ws-wl-a1")) == 1
