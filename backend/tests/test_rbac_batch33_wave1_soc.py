"""
AegisCore Phase 3B.3 Wave 1 — SOC Multi-Tenant Security & RBAC Regression Test Suite.

Target Endpoints Under Test:
1. GET /api/v1/soc/incidents
2. GET /api/v1/soc/incidents/{incident_id}
3. POST /api/v1/soc/incidents
4. PUT /api/v1/soc/incidents/{incident_id}/status
5. PUT /api/v1/soc/incidents/{incident_id}/assign
6. POST /api/v1/soc/incidents/{incident_id}/notes
7. POST /api/v1/soc/incidents/{incident_id}/link-alerts
8. GET /api/v1/soc/dashboard
9. GET /api/v1/soc/metrics
10. GET /api/v1/dashboard/stats

Verifies:
- Scenario A: Unassigned analyst denied under missing and spoofed headers.
- Scenario B: Organization-scoped member boundary and dual-scope ownership enforcement.
- Scenario C: Workspace member boundary and RBAC permissions.
- Scenario D: Platform admin without tenant membership fails closed.
- Scenario E: Cross-tenant incident retrieval and mutation returns HTTP 404.
- Scenario F: Aggregate isolation on SOC dashboard, metrics, and dashboard stats.
"""

import os
import datetime
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

TEST_DB_PATH = "/tmp/aegiscore_test_phase3b3_wave1.db"
TEST_DB_URL = f"sqlite:///{TEST_DB_PATH}"

test_engine = create_engine(
    TEST_DB_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)

from app.main import app
from app.db import models, session
from app.core import security


def override_get_db():
    db = TestSessionLocal()
    try:
        yield db
    finally:
        db.close()


@pytest.fixture(scope="module", autouse=True)
def setup_wave1_database():
    """Seed isolated SQLite database with organizations, workspaces, users, memberships, incidents, alerts, and scans."""
    if os.path.exists(TEST_DB_PATH):
        try:
            os.remove(TEST_DB_PATH)
        except OSError:
            pass

    models.Base.metadata.create_all(bind=test_engine)
    app.dependency_overrides[session.get_db] = override_get_db

    db = TestSessionLocal()
    now = datetime.datetime.now(datetime.timezone.utc)
    pwd_hash = security.hash_password("wave1_test_pass")

    # 1. Organizations
    org_alpha = models.Organization(id="org-alpha", slug="org-alpha", name="Alpha Security Org", status="active")
    org_beta = models.Organization(id="org-beta", slug="org-beta", name="Beta Defense Org", status="active")
    db.add_all([org_alpha, org_beta])
    db.flush()

    # 2. Workspaces
    ws_alpha = models.Workspace(id="ws-alpha-1", organization_id="org-alpha", name="Alpha Ops WS", slug="alpha-ops-1")
    ws_beta = models.Workspace(id="ws-beta-1", organization_id="org-beta", name="Beta Ops WS", slug="beta-ops-1")
    db.add_all([ws_alpha, ws_beta])
    db.flush()

    # 3. Users
    users = [
        # Unassigned analyst (no memberships, no defaults)
        models.User(id=301, username="unassigned_analyst", hashed_password=pwd_hash, role="analyst", is_active=True),
        # Org Alpha analyst (org-level only, no workspace membership)
        models.User(id=302, username="alpha_analyst_org", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha", is_active=True),
        # Org Alpha workspace operator
        models.User(id=303, username="alpha_operator_ws", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha", default_ws_id="ws-alpha-1", is_active=True),
        # Org Alpha workspace viewer
        models.User(id=304, username="alpha_viewer_ws", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha", default_ws_id="ws-alpha-1", is_active=True),
        # Org Alpha lead (owner + ws lead)
        models.User(id=305, username="alpha_lead_ws", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha", default_ws_id="ws-alpha-1", is_active=True),
        # Org Beta workspace operator
        models.User(id=306, username="beta_operator_ws", hashed_password=pwd_hash, role="analyst", default_org_id="org-beta", default_ws_id="ws-beta-1", is_active=True),
        # Platform admin without memberships
        models.User(id=307, username="platform_admin_no_membership", hashed_password=pwd_hash, role="admin", is_active=True),
    ]
    db.add_all(users)
    db.flush()

    # 4. Organization Memberships
    org_mems = [
        models.OrganizationMembership(user_id=302, organization_id="org-alpha", role="analyst", status="active"),
        models.OrganizationMembership(user_id=303, organization_id="org-alpha", role="analyst", status="active"),
        models.OrganizationMembership(user_id=304, organization_id="org-alpha", role="analyst", status="active"),
        models.OrganizationMembership(user_id=305, organization_id="org-alpha", role="owner", status="active"),
        models.OrganizationMembership(user_id=306, organization_id="org-beta", role="admin", status="active"),
    ]
    db.add_all(org_mems)
    db.flush()

    # 5. Workspace Memberships
    ws_mems = [
        models.WorkspaceMembership(user_id=303, workspace_id="ws-alpha-1", role="operator"),
        models.WorkspaceMembership(user_id=304, workspace_id="ws-alpha-1", role="viewer"),
        models.WorkspaceMembership(user_id=305, workspace_id="ws-alpha-1", role="lead"),
        models.WorkspaceMembership(user_id=306, workspace_id="ws-beta-1", role="operator"),
    ]
    db.add_all(ws_mems)
    db.flush()

    # 6. Incidents
    inc_alpha_org = models.Incident(
        id="inc_alpha_org",
        organization_id="org-alpha",
        workspace_id=None,
        title="Alpha Enterprise Policy Drift",
        description="Org wide policy change detected",
        severity="medium",
        status="open",
        assignee="alpha_analyst_org",
        created_at=now,
        updated_at=now,
        timeline=[],
        related_alert_ids=[],
        notes=[],
    )
    inc_alpha_ws = models.Incident(
        id="inc_alpha_ws",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        title="Alpha Workspace Lateral Movement",
        description="Internal lateral movement detected",
        severity="high",
        status="open",
        assignee="alpha_operator_ws",
        created_at=now,
        updated_at=now,
        timeline=[],
        related_alert_ids=[],
        notes=[],
    )
    inc_beta_ws = models.Incident(
        id="inc_beta_ws",
        organization_id="org-beta",
        workspace_id="ws-beta-1",
        title="Beta Database Injection Alert",
        description="SQL injection attempted",
        severity="critical",
        status="open",
        assignee="beta_operator_ws",
        created_at=now,
        updated_at=now,
        timeline=[],
        related_alert_ids=[],
        notes=[],
    )
    db.add_all([inc_alpha_org, inc_alpha_ws, inc_beta_ws])
    db.flush()

    # 7. Alerts
    alert_alpha = models.Alert(
        id="alert_alpha_ws",
        workspace_id="ws-alpha-1",
        severity="high",
        type="port_scan",
        source_ip="192.168.1.100",
        description="Reconnaissance scan against host",
        timestamp=now,
        status="new",
        assignee=None,
        updated_at=now,
    )
    alert_beta = models.Alert(
        id="alert_beta_ws",
        workspace_id="ws-beta-1",
        severity="critical",
        type="sql_injection",
        source_ip="10.0.0.50",
        description="SQL injection in login parameter",
        timestamp=now,
        status="new",
        assignee=None,
        updated_at=now,
    )
    db.add_all([alert_alpha, alert_beta])
    db.flush()

    # 8. ScanResults
    scan_alpha = models.ScanResult(
        id="scan_alpha_1",
        workspace_id="ws-alpha-1",
        type="nmap",
        target="192.168.1.10",
        scan_type="syn",
        command="nmap -sS 192.168.1.10",
        output="22/tcp open ssh",
        ports=[22],
        vulnerabilities=[],
        elapsed=1.2,
        timestamp=now,
        username="alpha_operator_ws",
    )
    scan_beta = models.ScanResult(
        id="scan_beta_1",
        workspace_id="ws-beta-1",
        type="nmap",
        target="10.0.0.1",
        scan_type="syn",
        command="nmap -sS 10.0.0.1",
        output="80/tcp open http",
        ports=[80],
        vulnerabilities=[],
        elapsed=1.5,
        timestamp=now,
        username="beta_operator_ws",
    )
    db.add_all([scan_alpha, scan_beta])
    db.commit()
    db.close()

    yield

    app.dependency_overrides.pop(session.get_db, None)
    test_engine.dispose()
    if os.path.exists(TEST_DB_PATH):
        try:
            os.remove(TEST_DB_PATH)
        except OSError:
            pass


def _token(username: str) -> str:
    return security.create_access_token(data={"sub": username})


# ── Scenario A: Unassigned Analyst Denied ─────────────────────────────────────

def test_scenario_a_unassigned_analyst_fails_closed_no_headers():
    """Unassigned analyst with no memberships or defaults is rejected with HTTP 400."""
    client = TestClient(app)
    token = _token("unassigned_analyst")
    headers = {"Authorization": f"Bearer {token}"}

    endpoints = [
        ("GET", "/api/v1/soc/incidents", None),
        ("POST", "/api/v1/soc/incidents", {"title": "X", "description": "Y"}),
        ("GET", "/api/v1/soc/incidents/inc_alpha_org", None),
        ("GET", "/api/v1/soc/dashboard", None),
        ("GET", "/api/v1/soc/metrics", None),
        ("GET", "/api/v1/dashboard/stats", None),
    ]

    for method, path, json_data in endpoints:
        if method == "GET":
            resp = client.get(path, headers=headers)
        else:
            resp = client.post(path, json=json_data, headers=headers)
        assert resp.status_code == 400, f"Expected 400 on {method} {path}, got {resp.status_code}"
        assert "TENANT_SELECTION_REQUIRED" in resp.text


def test_scenario_a_unassigned_analyst_fails_closed_spoofed_headers():
    """Unassigned analyst supplying arbitrary organization/workspace headers is rejected with HTTP 403."""
    client = TestClient(app)
    token = _token("unassigned_analyst")
    headers = {
        "Authorization": f"Bearer {token}",
        "X-Organization-ID": "org-alpha",
        "X-Workspace-ID": "ws-alpha-1",
    }

    endpoints = [
        ("GET", "/api/v1/soc/incidents", None),
        ("POST", "/api/v1/soc/incidents", {"title": "X", "description": "Y"}),
        ("GET", "/api/v1/soc/incidents/inc_alpha_ws", None),
        ("GET", "/api/v1/soc/dashboard", None),
        ("GET", "/api/v1/soc/metrics", None),
        ("GET", "/api/v1/dashboard/stats", None),
    ]

    for method, path, json_data in endpoints:
        if method == "GET":
            resp = client.get(path, headers=headers)
        else:
            resp = client.post(path, json=json_data, headers=headers)
        assert resp.status_code == 403, f"Expected 403 on {method} {path}, got {resp.status_code}"
        assert "Unauthorized" in resp.text


# ── Scenario B: Organization-Scoped Member Boundary ───────────────────────────

def test_scenario_b_org_analyst_lists_only_org_level_incidents():
    """Org analyst lists only org-level incidents; workspace and cross-org incidents are hidden."""
    client = TestClient(app)
    token = _token("alpha_analyst_org")
    headers = {"Authorization": f"Bearer {token}", "X-Organization-ID": "org-alpha"}

    resp = client.get("/api/v1/soc/incidents", headers=headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    ids = [i["id"] for i in data["incidents"]]
    assert "inc_alpha_org" in ids
    assert "inc_alpha_ws" not in ids
    assert "inc_beta_ws" not in ids
    assert data["total"] == 1


def test_scenario_b_org_analyst_reads_org_level_incident():
    """Org analyst reads organization-level incident successfully."""
    client = TestClient(app)
    token = _token("alpha_analyst_org")
    headers = {"Authorization": f"Bearer {token}", "X-Organization-ID": "org-alpha"}

    resp = client.get("/api/v1/soc/incidents/inc_alpha_org", headers=headers)
    assert resp.status_code == 200
    assert resp.json()["id"] == "inc_alpha_org"


def test_scenario_b_org_analyst_accessing_workspace_incident_denied():
    """Org analyst lacking workspace membership is denied access to workspace incidents (403 TENANT_SCOPE_REQUIRED)."""
    client = TestClient(app)
    token = _token("alpha_analyst_org")
    headers = {"Authorization": f"Bearer {token}", "X-Organization-ID": "org-alpha"}

    resp = client.get("/api/v1/soc/incidents/inc_alpha_ws", headers=headers)
    assert resp.status_code == 403
    assert "TENANT_SCOPE_REQUIRED" in resp.json()["detail"]


def test_scenario_b_org_analyst_accessing_cross_org_incident_returns_404():
    """Org analyst attempting to access cross-org incident receives HTTP 404."""
    client = TestClient(app)
    token = _token("alpha_analyst_org")
    headers = {"Authorization": f"Bearer {token}", "X-Organization-ID": "org-alpha"}

    resp = client.get("/api/v1/soc/incidents/inc_beta_ws", headers=headers)
    assert resp.status_code == 404


def test_scenario_b_org_analyst_create_incident_denied():
    """Org analyst lacks org:update and workspace membership, cannot create incident."""
    client = TestClient(app)
    token = _token("alpha_analyst_org")
    headers = {"Authorization": f"Bearer {token}", "X-Organization-ID": "org-alpha"}

    # Attempt to create workspace incident without membership
    resp1 = client.post(
        "/api/v1/soc/incidents",
        json={"title": "Test", "description": "Desc", "workspace_id": "ws-alpha-1"},
        headers=headers,
    )
    assert resp1.status_code == 403

    # Attempt to create org-level incident without org:update
    resp2 = client.post(
        "/api/v1/soc/incidents",
        json={"title": "Test", "description": "Desc"},
        headers=headers,
    )
    assert resp2.status_code == 403
    assert "PERMISSION_DENIED" in resp2.json()["detail"]


# ── Scenario C: Workspace Member Boundary & RBAC Permissions ──────────────────

def test_scenario_c_workspace_operator_lists_only_workspace_incidents():
    """Workspace operator lists only their workspace incidents."""
    client = TestClient(app)
    token = _token("alpha_operator_ws")
    headers = {
        "Authorization": f"Bearer {token}",
        "X-Organization-ID": "org-alpha",
        "X-Workspace-ID": "ws-alpha-1",
    }

    resp = client.get("/api/v1/soc/incidents", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    ids = [i["id"] for i in data["incidents"]]
    assert "inc_alpha_ws" in ids
    assert "inc_alpha_org" not in ids
    assert "inc_beta_ws" not in ids
    assert data["total"] == 1


def test_scenario_c_workspace_operator_incident_mutations():
    """Workspace operator creates, updates status, assigns, adds notes, and links alerts."""
    client = TestClient(app)
    token = _token("alpha_operator_ws")
    headers = {
        "Authorization": f"Bearer {token}",
        "X-Organization-ID": "org-alpha",
        "X-Workspace-ID": "ws-alpha-1",
    }

    # 1. Create incident in workspace
    resp_create = client.post(
        "/api/v1/soc/incidents",
        json={"title": "Operator Incident", "description": "Detected by operator", "severity": "medium"},
        headers=headers,
    )
    assert resp_create.status_code == 200, resp_create.text
    created_id = resp_create.json()["id"]

    # 2. Update status
    resp_status = client.put(
        f"/api/v1/soc/incidents/{created_id}/status",
        json={"status": "investigating"},
        headers=headers,
    )
    assert resp_status.status_code == 200
    assert resp_status.json()["new_status"] == "investigating"

    # 3. Assign incident
    resp_assign = client.put(
        f"/api/v1/soc/incidents/{created_id}/assign",
        json={"assignee": "alpha_operator_ws"},
        headers=headers,
    )
    assert resp_assign.status_code == 200
    assert resp_assign.json()["assignee"] == "alpha_operator_ws"

    # 4. Add note
    resp_note = client.post(
        f"/api/v1/soc/incidents/{created_id}/notes",
        json={"author": "alpha_operator_ws", "text": "Investigation confirmed malicious IP"},
        headers=headers,
    )
    assert resp_note.status_code == 200
    assert resp_note.json()["note"]["text"] == "Investigation confirmed malicious IP"

    # 5. Link valid workspace alert
    resp_link = client.post(
        f"/api/v1/soc/incidents/{created_id}/link-alerts",
        json={"alert_ids": ["alert_alpha_ws"]},
        headers=headers,
    )
    assert resp_link.status_code == 200
    assert "alert_alpha_ws" in resp_link.json()["linked"]


def test_scenario_c_workspace_operator_cannot_link_cross_workspace_alerts():
    """Linking an alert belonging to another workspace/organization fails with HTTP 404."""
    client = TestClient(app)
    token = _token("alpha_operator_ws")
    headers = {
        "Authorization": f"Bearer {token}",
        "X-Organization-ID": "org-alpha",
        "X-Workspace-ID": "ws-alpha-1",
    }

    resp = client.post(
        "/api/v1/soc/incidents/inc_alpha_ws/link-alerts",
        json={"alert_ids": ["alert_beta_ws"]},
        headers=headers,
    )
    assert resp.status_code == 404
    assert "not found in workspace" in resp.json()["detail"]


def test_scenario_c_workspace_viewer_read_allowed_mutations_denied():
    """Workspace viewer has incident:read but lacks incident:create and incident:update."""
    client = TestClient(app)
    token = _token("alpha_viewer_ws")
    headers = {
        "Authorization": f"Bearer {token}",
        "X-Organization-ID": "org-alpha",
        "X-Workspace-ID": "ws-alpha-1",
    }

    # Read allowed
    resp_get = client.get("/api/v1/soc/incidents/inc_alpha_ws", headers=headers)
    assert resp_get.status_code == 200

    # Create denied
    resp_create = client.post(
        "/api/v1/soc/incidents",
        json={"title": "Viewer Incident", "description": "Attempted by viewer"},
        headers=headers,
    )
    assert resp_create.status_code == 403
    assert "PERMISSION_DENIED" in resp_create.json()["detail"]

    # Status update denied
    resp_status = client.put(
        "/api/v1/soc/incidents/inc_alpha_ws/status",
        json={"status": "closed"},
        headers=headers,
    )
    assert resp_status.status_code == 403
    assert "PERMISSION_DENIED" in resp_status.json()["detail"]


# ── Scenario D: Platform Admin Without Membership Fails Closed ────────────────

def test_scenario_d_platform_admin_without_membership_fails_closed():
    """Platform admin role does not bypass OrganizationMembership or tenant scoping."""
    client = TestClient(app)
    token = _token("platform_admin_no_membership")
    headers = {
        "Authorization": f"Bearer {token}",
        "X-Organization-ID": "org-alpha",
    }

    endpoints = [
        ("GET", "/api/v1/soc/incidents"),
        ("GET", "/api/v1/soc/incidents/inc_alpha_ws"),
        ("POST", "/api/v1/soc/incidents"),
        ("GET", "/api/v1/soc/dashboard"),
        ("GET", "/api/v1/dashboard/stats"),
    ]

    for method, path in endpoints:
        if method == "GET":
            resp = client.get(path, headers=headers)
        else:
            resp = client.post(path, json={"title": "Admin Incident", "description": "X"}, headers=headers)
        assert resp.status_code == 403, f"Expected 403 for platform admin on {method} {path}, got {resp.status_code}"
        assert "Unauthorized" in resp.text


# ── Scenario E: Cross-Tenant Mutation & Retrieval Isolation ───────────────────

def test_scenario_e_cross_tenant_access_returns_404():
    """Beta tenant member attempting to access Alpha tenant incident receives HTTP 404."""
    client = TestClient(app)
    token = _token("beta_operator_ws")
    headers = {
        "Authorization": f"Bearer {token}",
        "X-Organization-ID": "org-beta",
        "X-Workspace-ID": "ws-beta-1",
    }

    # Retrieval
    resp_get = client.get("/api/v1/soc/incidents/inc_alpha_ws", headers=headers)
    assert resp_get.status_code == 404

    # Status mutation
    resp_status = client.put(
        "/api/v1/soc/incidents/inc_alpha_ws/status",
        json={"status": "closed"},
        headers=headers,
    )
    assert resp_status.status_code == 404

    # Assign mutation
    resp_assign = client.put(
        "/api/v1/soc/incidents/inc_alpha_ws/assign",
        json={"assignee": "beta_operator_ws"},
        headers=headers,
    )
    assert resp_assign.status_code == 404

    # Notes mutation
    resp_notes = client.post(
        "/api/v1/soc/incidents/inc_alpha_ws/notes",
        json={"author": "beta_operator_ws", "text": "cross tenant inject"},
        headers=headers,
    )
    assert resp_notes.status_code == 404

    # Link alerts mutation
    resp_link = client.post(
        "/api/v1/soc/incidents/inc_alpha_ws/link-alerts",
        json={"alert_ids": ["alert_beta_ws"]},
        headers=headers,
    )
    assert resp_link.status_code == 404


def test_scenario_e_cross_workspace_incident_creation_target_mismatch():
    """Specifying mismatched workspace_id in request body returns HTTP 400."""
    client = TestClient(app)
    token = _token("beta_operator_ws")
    headers = {
        "Authorization": f"Bearer {token}",
        "X-Organization-ID": "org-beta",
        "X-Workspace-ID": "ws-beta-1",
    }

    resp = client.post(
        "/api/v1/soc/incidents",
        json={"title": "Cross WS Create", "description": "X", "workspace_id": "ws-alpha-1"},
        headers=headers,
    )
    assert resp.status_code == 400
    assert "BAD_REQUEST" in resp.json()["detail"]


# ── Scenario F: Aggregate Isolation on Dashboard and Metrics ──────────────────

def test_scenario_f_soc_dashboard_and_metrics_workspace_isolation():
    """SOC dashboard and metrics strictly isolate telemetry to the active workspace."""
    client = TestClient(app)

    # 1. Alpha Workspace Metrics
    token_alpha = _token("alpha_operator_ws")
    headers_alpha = {
        "Authorization": f"Bearer {token_alpha}",
        "X-Organization-ID": "org-alpha",
        "X-Workspace-ID": "ws-alpha-1",
    }

    resp_alpha_dash = client.get("/api/v1/soc/dashboard", headers=headers_alpha)
    assert resp_alpha_dash.status_code == 200
    data_a = resp_alpha_dash.json()
    assert data_a["total_alerts"] == 1
    # Check top source IP is Alpha's IP
    ips_a = [entry["ip"] for entry in data_a["top_source_ips"]]
    assert "192.168.1.100" in ips_a
    assert "10.0.0.50" not in ips_a

    resp_alpha_metrics = client.get("/api/v1/soc/metrics", headers=headers_alpha)
    assert resp_alpha_metrics.status_code == 200

    resp_alpha_stats = client.get("/api/v1/dashboard/stats", headers=headers_alpha)
    assert resp_alpha_stats.status_code == 200
    stats_a = resp_alpha_stats.json()
    assert stats_a["alerts_count"] == 1
    assert stats_a["scan_count"] == 1
    assert stats_a["hosts_monitored"] == 1

    # 2. Beta Workspace Metrics
    token_beta = _token("beta_operator_ws")
    headers_beta = {
        "Authorization": f"Bearer {token_beta}",
        "X-Organization-ID": "org-beta",
        "X-Workspace-ID": "ws-beta-1",
    }

    resp_beta_dash = client.get("/api/v1/soc/dashboard", headers=headers_beta)
    assert resp_beta_dash.status_code == 200
    data_b = resp_beta_dash.json()
    assert data_b["total_alerts"] == 1
    ips_b = [entry["ip"] for entry in data_b["top_source_ips"]]
    assert "10.0.0.50" in ips_b
    assert "192.168.1.100" not in ips_b

    resp_beta_stats = client.get("/api/v1/dashboard/stats", headers=headers_beta)
    assert resp_beta_stats.status_code == 200
    stats_b = resp_beta_stats.json()
    assert stats_b["alerts_count"] == 1
    assert stats_b["scan_count"] == 1
    assert stats_b["hosts_monitored"] == 1


def test_scenario_f_cannot_link_alerts_to_org_level_incident():
    """Linking workspace alerts to an organization-level incident fails closed with HTTP 400."""
    client = TestClient(app)
    token = _token("alpha_lead_ws")
    headers = {
        "Authorization": f"Bearer {token}",
        "X-Organization-ID": "org-alpha",
    }

    resp = client.post(
        "/api/v1/soc/incidents/inc_alpha_org/link-alerts",
        json={"alert_ids": ["alert_alpha_ws"]},
        headers=headers,
    )
    assert resp.status_code == 400
    assert "Cannot link alerts to organization-level incident" in resp.json()["detail"]
