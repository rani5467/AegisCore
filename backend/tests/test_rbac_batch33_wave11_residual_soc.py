"""
AegisCore Phase 3B.3 Wave 1.1 — Residual SOC Multi-Tenant Security & RBAC Regression Test Suite.

Target Endpoints Under Test:
1. GET /api/v1/soc/alerts
2. PUT /api/v1/soc/alerts/{alert_id}/status
3. PUT /api/v1/soc/alerts/{alert_id}/assign
4. POST /api/v1/soc/alerts/bulk
5. GET /api/v1/soc/evidence
6. GET /api/v1/soc/telemetry/risk-history

Verifies:
- Scenario 1: Unassigned analyst denied under missing and spoofed headers (400 / 403).
- Scenario 2: Organization Alpha scoped retrieval reads all org workspace alerts and scans.
- Scenario 3: Workspace Alpha-1 scoped retrieval strictly partitioned to ws-alpha-1.
- Scenario 4: Organization Beta scoped retrieval strictly isolated to Beta tenant.
- Scenario 5: Workspace Beta scoped retrieval strictly isolated to ws-beta-1.
- Scenario 6: Arbitrary and cross-tenant spoofing headers rejected with HTTP 403.
- Scenario 7: Cross-tenant single alert mutations fail closed with HTTP 404 (status & assign).
- Scenario 8: Cross-tenant bulk alert update fails closed (HTTP 404) with zero modifications.
- Scenario 9: Assignee boundary validation enforces workspace membership (404 / 400).
- Scenario 10: Evidence and risk telemetry aggregate isolation across workspaces and orgs.
- Scenario 11: Platform admin without tenant membership fails closed (400 / 403).
- Scenario 12: Workspace viewer role allows reads but fails closed on mutations (HTTP 403).
"""

import os
import datetime
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

TEST_DB_PATH = "/tmp/aegiscore_test_phase3b3_wave11.db"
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
def setup_wave11_database():
    """Seed isolated SQLite database with organizations, workspaces, users, memberships, alerts, and scans."""
    if os.path.exists(TEST_DB_PATH):
        try:
            os.remove(TEST_DB_PATH)
        except OSError:
            pass

    models.Base.metadata.create_all(bind=test_engine)
    app.dependency_overrides[session.get_db] = override_get_db

    db = TestSessionLocal()
    now = datetime.datetime.now(datetime.timezone.utc)
    pwd_hash = security.hash_password("wave11_test_pass")

    # 1. Organizations
    org_alpha = models.Organization(id="org-alpha", slug="org-alpha", name="Alpha Enterprise Org", status="active")
    org_beta = models.Organization(id="org-beta", slug="org-beta", name="Beta Enterprise Org", status="active")
    db.add_all([org_alpha, org_beta])
    db.flush()

    # 2. Workspaces
    ws_alpha_1 = models.Workspace(id="ws-alpha-1", organization_id="org-alpha", name="Alpha WS 1", slug="alpha-ws-1")
    ws_alpha_2 = models.Workspace(id="ws-alpha-2", organization_id="org-alpha", name="Alpha WS 2", slug="alpha-ws-2")
    ws_beta_1 = models.Workspace(id="ws-beta-1", organization_id="org-beta", name="Beta WS 1", slug="beta-ws-1")
    db.add_all([ws_alpha_1, ws_alpha_2, ws_beta_1])
    db.flush()

    # 3. Users
    users = [
        # Unassigned analyst (no memberships, no defaults)
        models.User(id=401, username="unassigned_analyst", hashed_password=pwd_hash, role="analyst", is_active=True),
        # Platform admin without memberships
        models.User(id=402, username="platform_admin_no_membership", hashed_password=pwd_hash, role="admin", is_active=True),
        # Org Alpha owner
        models.User(id=403, username="alpha_owner_org", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha", is_active=True),
        # Org Alpha analyst (org-level only, no workspace membership)
        models.User(id=404, username="alpha_analyst_org", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha", is_active=True),
        # Org Alpha workspace 1 lead
        models.User(id=405, username="alpha_lead_ws1", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha", default_ws_id="ws-alpha-1", is_active=True),
        # Org Alpha workspace 1 operator
        models.User(id=406, username="alpha_operator_ws1", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha", default_ws_id="ws-alpha-1", is_active=True),
        # Org Alpha workspace 1 viewer
        models.User(id=407, username="alpha_viewer_ws1", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha", default_ws_id="ws-alpha-1", is_active=True),
        # Org Alpha workspace 2 operator
        models.User(id=408, username="alpha_operator_ws2", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha", default_ws_id="ws-alpha-2", is_active=True),
        # Org Beta workspace 1 operator
        models.User(id=409, username="beta_operator_ws1", hashed_password=pwd_hash, role="analyst", default_org_id="org-beta", default_ws_id="ws-beta-1", is_active=True),
    ]
    db.add_all(users)
    db.flush()

    # 4. Organization Memberships
    org_mems = [
        models.OrganizationMembership(user_id=403, organization_id="org-alpha", role="owner", status="active"),
        models.OrganizationMembership(user_id=404, organization_id="org-alpha", role="analyst", status="active"),
        models.OrganizationMembership(user_id=405, organization_id="org-alpha", role="analyst", status="active"),
        models.OrganizationMembership(user_id=406, organization_id="org-alpha", role="analyst", status="active"),
        models.OrganizationMembership(user_id=407, organization_id="org-alpha", role="analyst", status="active"),
        models.OrganizationMembership(user_id=408, organization_id="org-alpha", role="analyst", status="active"),
        models.OrganizationMembership(user_id=409, organization_id="org-beta", role="admin", status="active"),
    ]
    db.add_all(org_mems)
    db.flush()

    # 5. Workspace Memberships
    ws_mems = [
        models.WorkspaceMembership(user_id=405, workspace_id="ws-alpha-1", role="lead"),
        models.WorkspaceMembership(user_id=406, workspace_id="ws-alpha-1", role="operator"),
        models.WorkspaceMembership(user_id=407, workspace_id="ws-alpha-1", role="viewer"),
        models.WorkspaceMembership(user_id=408, workspace_id="ws-alpha-2", role="operator"),
        models.WorkspaceMembership(user_id=409, workspace_id="ws-beta-1", role="operator"),
    ]
    db.add_all(ws_mems)
    db.flush()

    # 6. Alerts
    alerts = [
        # ws-alpha-1 alerts
        models.Alert(
            id="alert_a1_ws1",
            workspace_id="ws-alpha-1",
            severity="high",
            type="port_scan",
            source_ip="10.1.1.5",
            description="Alpha WS1 Port Scan",
            timestamp=now - datetime.timedelta(hours=2),
            status="new",
            assignee=None,
            updated_at=now - datetime.timedelta(hours=2),
        ),
        models.Alert(
            id="alert_a2_ws1",
            workspace_id="ws-alpha-1",
            severity="critical",
            type="sql_injection",
            source_ip="10.1.1.6",
            description="Alpha WS1 SQL Injection",
            timestamp=now - datetime.timedelta(hours=1),
            status="new",
            assignee=None,
            updated_at=now - datetime.timedelta(hours=1),
        ),
        # ws-alpha-2 alert
        models.Alert(
            id="alert_a3_ws2",
            workspace_id="ws-alpha-2",
            severity="medium",
            type="brute_force",
            source_ip="10.1.2.7",
            description="Alpha WS2 Brute Force",
            timestamp=now - datetime.timedelta(minutes=30),
            status="new",
            assignee=None,
            updated_at=now - datetime.timedelta(minutes=30),
        ),
        # ws-beta-1 alert
        models.Alert(
            id="alert_b1_ws1",
            workspace_id="ws-beta-1",
            severity="critical",
            type="rce",
            source_ip="10.2.1.8",
            description="Beta WS1 RCE Attempt",
            timestamp=now - datetime.timedelta(hours=1),
            status="new",
            assignee=None,
            updated_at=now - datetime.timedelta(hours=1),
        ),
    ]
    db.add_all(alerts)
    db.flush()

    # 7. ScanResults
    scans = [
        models.ScanResult(
            id="scan_a1_ws1",
            workspace_id="ws-alpha-1",
            type="nmap",
            target="10.1.1.10",
            scan_type="syn",
            command="nmap -sS 10.1.1.10",
            output="22/tcp open ssh, 80/tcp open http",
            ports=[22, 80],
            vulnerabilities=[],
            elapsed=1.2,
            timestamp=now - datetime.timedelta(hours=1),
            username="alpha_operator_ws1",
        ),
        models.ScanResult(
            id="scan_a2_ws2",
            workspace_id="ws-alpha-2",
            type="nuclei",
            target="10.1.2.10",
            scan_type="cve",
            command="nuclei -u 10.1.2.10",
            output="443/tcp open https",
            ports=[443],
            vulnerabilities=[],
            elapsed=2.1,
            timestamp=now - datetime.timedelta(minutes=30),
            username="alpha_operator_ws2",
        ),
        models.ScanResult(
            id="scan_b1_ws1",
            workspace_id="ws-beta-1",
            type="nmap",
            target="10.2.1.10",
            scan_type="syn",
            command="nmap -sS 10.2.1.10",
            output="8080/tcp open http-proxy",
            ports=[8080],
            vulnerabilities=[],
            elapsed=0.8,
            timestamp=now - datetime.timedelta(hours=1),
            username="beta_operator_ws1",
        ),
    ]
    db.add_all(scans)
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


# ── Scenario 1: Unassigned Analyst Denied ─────────────────────────────────────

def test_scenario_1_unassigned_analyst_fails_closed_no_headers():
    """Unassigned analyst with no memberships or defaults is rejected with HTTP 400."""
    client = TestClient(app)
    token = _token("unassigned_analyst")
    headers = {"Authorization": f"Bearer {token}"}

    endpoints = [
        ("GET", "/api/v1/soc/alerts", None),
        ("PUT", "/api/v1/soc/alerts/alert_a1_ws1/status", {"status": "investigating"}),
        ("PUT", "/api/v1/soc/alerts/alert_a1_ws1/assign", {"assignee": "alpha_operator_ws1"}),
        ("POST", "/api/v1/soc/alerts/bulk", {"ids": ["alert_a1_ws1"], "status": "investigating"}),
        ("GET", "/api/v1/soc/evidence", None),
        ("GET", "/api/v1/soc/telemetry/risk-history", None),
    ]

    for method, path, json_data in endpoints:
        if method == "GET":
            resp = client.get(path, headers=headers)
        elif method == "PUT":
            resp = client.put(path, headers=headers, json=json_data)
        elif method == "POST":
            resp = client.post(path, headers=headers, json=json_data)
        assert resp.status_code == 400, f"Expected 400 for unassigned analyst on {method} {path}, got {resp.status_code}"
        assert "TENANT_SELECTION_REQUIRED" in resp.text


def test_scenario_1_unassigned_analyst_fails_closed_spoofed_headers():
    """Unassigned analyst attempting to spoof Organization/Workspace headers is denied with HTTP 403."""
    client = TestClient(app)
    token = _token("unassigned_analyst")
    headers = {
        "Authorization": f"Bearer {token}",
        "X-Organization-ID": "org-alpha",
        "X-Workspace-ID": "ws-alpha-1",
    }

    endpoints = [
        ("GET", "/api/v1/soc/alerts", None),
        ("PUT", "/api/v1/soc/alerts/alert_a1_ws1/status", {"status": "investigating"}),
        ("PUT", "/api/v1/soc/alerts/alert_a1_ws1/assign", {"assignee": "alpha_operator_ws1"}),
        ("POST", "/api/v1/soc/alerts/bulk", {"ids": ["alert_a1_ws1"], "status": "investigating"}),
        ("GET", "/api/v1/soc/evidence", None),
        ("GET", "/api/v1/soc/telemetry/risk-history", None),
    ]

    for method, path, json_data in endpoints:
        if method == "GET":
            resp = client.get(path, headers=headers)
        elif method == "PUT":
            resp = client.put(path, headers=headers, json=json_data)
        elif method == "POST":
            resp = client.post(path, headers=headers, json=json_data)
        assert resp.status_code == 403, f"Expected 403 for spoofed tenant on {method} {path}, got {resp.status_code}"


# ── Scenario 2: Organization Alpha Scoped Retrieval ───────────────────────────

def test_scenario_2_org_alpha_scoped_alerts_and_scans():
    """Org-scoped analyst retrieves all alerts and scans across all workspaces within org-alpha, with zero Beta data."""
    client = TestClient(app)
    token = _token("alpha_analyst_org")
    headers = {
        "Authorization": f"Bearer {token}",
        "X-Organization-ID": "org-alpha",
    }

    # 1. Alerts: should see alert_a1_ws1, alert_a2_ws1, and alert_a3_ws2 (total 3)
    resp = client.get("/api/v1/soc/alerts", headers=headers)
    assert resp.status_code == 200, resp.text
    alerts = resp.json()["alerts"]
    alert_ids = [a["id"] for a in alerts]
    assert len(alert_ids) == 3
    assert "alert_a1_ws1" in alert_ids
    assert "alert_a2_ws1" in alert_ids
    assert "alert_a3_ws2" in alert_ids
    assert "alert_b1_ws1" not in alert_ids

    # 2. Evidence: should see scan_a1_ws1 and scan_a2_ws2 (total 2)
    resp_ev = client.get("/api/v1/soc/evidence", headers=headers)
    assert resp_ev.status_code == 200, resp_ev.text
    evidence = resp_ev.json()
    assert len(evidence) == 2
    assert any("10.1.1.10" in e for e in evidence)
    assert any("10.1.2.10" in e for e in evidence)
    assert not any("10.2.1.10" in e for e in evidence)

    # 3. Telemetry risk history: computed for org-alpha
    resp_risk = client.get("/api/v1/soc/telemetry/risk-history", headers=headers)
    assert resp_risk.status_code == 200, resp_risk.text
    data = resp_risk.json()
    assert len(data["risk_history"]) == 12
    assert 0 <= data["current_risk"] <= 100


# ── Scenario 3: Workspace Alpha-1 Scoped Retrieval ────────────────────────────

def test_scenario_3_ws_alpha1_scoped_alerts_and_scans():
    """Workspace-scoped operator retrieves strictly ws-alpha-1 alerts and scans."""
    client = TestClient(app)
    token = _token("alpha_operator_ws1")
    headers = {
        "Authorization": f"Bearer {token}",
        "X-Organization-ID": "org-alpha",
        "X-Workspace-ID": "ws-alpha-1",
    }

    # 1. Alerts: should only see ws-alpha-1 alerts (alert_a1_ws1, alert_a2_ws1)
    resp = client.get("/api/v1/soc/alerts", headers=headers)
    assert resp.status_code == 200, resp.text
    alerts = resp.json()["alerts"]
    alert_ids = [a["id"] for a in alerts]
    assert len(alert_ids) == 2
    assert "alert_a1_ws1" in alert_ids
    assert "alert_a2_ws1" in alert_ids
    assert "alert_a3_ws2" not in alert_ids
    assert "alert_b1_ws1" not in alert_ids

    # 2. Evidence: should only see ws-alpha-1 scan (scan_a1_ws1)
    resp_ev = client.get("/api/v1/soc/evidence", headers=headers)
    assert resp_ev.status_code == 200, resp_ev.text
    evidence = resp_ev.json()
    assert len(evidence) == 1
    assert "10.1.1.10" in evidence[0]
    assert not any("10.1.2.10" in e for e in evidence)
    assert not any("10.2.1.10" in e for e in evidence)

    # 3. Telemetry risk history: computed strictly for ws-alpha-1
    resp_risk = client.get("/api/v1/soc/telemetry/risk-history", headers=headers)
    assert resp_risk.status_code == 200, resp_risk.text
    data = resp_risk.json()
    assert len(data["risk_history"]) == 12


# ── Scenario 4 & 5: Organization and Workspace Beta Isolation ─────────────────

def test_scenario_4_5_beta_scoped_isolation():
    """Org Beta and Workspace Beta see only Beta records, with zero Alpha leakage."""
    client = TestClient(app)
    token = _token("beta_operator_ws1")

    # 1. Org-scoped query
    org_headers = {
        "Authorization": f"Bearer {token}",
        "X-Organization-ID": "org-beta",
    }
    resp_org = client.get("/api/v1/soc/alerts", headers=org_headers)
    assert resp_org.status_code == 200, resp_org.text
    alerts_org = resp_org.json()["alerts"]
    assert len(alerts_org) == 1
    assert alerts_org[0]["id"] == "alert_b1_ws1"

    # 2. Workspace-scoped query
    ws_headers = {
        "Authorization": f"Bearer {token}",
        "X-Organization-ID": "org-beta",
        "X-Workspace-ID": "ws-beta-1",
    }
    resp_ws = client.get("/api/v1/soc/alerts", headers=ws_headers)
    assert resp_ws.status_code == 200, resp_ws.text
    alerts_ws = resp_ws.json()["alerts"]
    assert len(alerts_ws) == 1
    assert alerts_ws[0]["id"] == "alert_b1_ws1"

    # 3. Evidence isolated
    resp_ev = client.get("/api/v1/soc/evidence", headers=ws_headers)
    assert resp_ev.status_code == 200, resp_ev.text
    evidence = resp_ev.json()
    assert len(evidence) == 1
    assert "10.2.1.10" in evidence[0]
    assert not any("10.1.1.10" in e for e in evidence)


# ── Scenario 6: Arbitrary and Spoofed Tenant Headers Rejected ─────────────────

def test_scenario_6_cross_tenant_spoofing_rejected():
    """Attempting to access unauthorized tenants or workspaces via headers yields HTTP 403."""
    client = TestClient(app)
    token_alpha = _token("alpha_operator_ws1")

    # Alpha operator trying to query Org Beta
    resp1 = client.get("/api/v1/soc/alerts", headers={
        "Authorization": f"Bearer {token_alpha}",
        "X-Organization-ID": "org-beta",
    })
    assert resp1.status_code == 403

    # Alpha operator trying to query ws-alpha-2 (member of ws-alpha-1 only)
    resp2 = client.get("/api/v1/soc/alerts", headers={
        "Authorization": f"Bearer {token_alpha}",
        "X-Organization-ID": "org-alpha",
        "X-Workspace-ID": "ws-alpha-2",
    })
    assert resp2.status_code == 403

    # Beta operator trying to query Org Alpha
    token_beta = _token("beta_operator_ws1")
    resp3 = client.get("/api/v1/soc/alerts", headers={
        "Authorization": f"Bearer {token_beta}",
        "X-Organization-ID": "org-alpha",
    })
    assert resp3.status_code == 403


# ── Scenario 7: Cross-Tenant Single Resource Mutation Denied (404) ────────────

def test_scenario_7_cross_tenant_single_resource_mutation_fails_closed():
    """Mutating cross-tenant or foreign workspace alerts returns HTTP 404 without modifying records."""
    client = TestClient(app)
    token = _token("alpha_operator_ws1")
    headers = {
        "Authorization": f"Bearer {token}",
        "X-Organization-ID": "org-alpha",
        "X-Workspace-ID": "ws-alpha-1",
    }

    # 1. Cross-tenant alert (Beta alert from Alpha operator)
    resp_status_beta = client.put(
        "/api/v1/soc/alerts/alert_b1_ws1/status",
        headers=headers,
        json={"status": "investigating"}
    )
    assert resp_status_beta.status_code == 404, resp_status_beta.text

    resp_assign_beta = client.put(
        "/api/v1/soc/alerts/alert_b1_ws1/assign",
        headers=headers,
        json={"assignee": "alpha_operator_ws1"}
    )
    assert resp_assign_beta.status_code == 404, resp_assign_beta.text

    # 2. Cross-workspace alert in same org (ws-alpha-2 alert from ws-alpha-1 operator)
    resp_status_ws2 = client.put(
        "/api/v1/soc/alerts/alert_a3_ws2/status",
        headers=headers,
        json={"status": "investigating"}
    )
    assert resp_status_ws2.status_code == 404, resp_status_ws2.text

    # 3. Verify in DB that no mutations occurred
    db = TestSessionLocal()
    b1 = db.query(models.Alert).filter(models.Alert.id == "alert_b1_ws1").first()
    assert b1.status == "new"
    a3 = db.query(models.Alert).filter(models.Alert.id == "alert_a3_ws2").first()
    assert a3.status == "new"
    db.close()


# ── Scenario 8: Cross-Tenant Bulk Alert Update Fail-Closed & Atomic ───────────

def test_scenario_8_bulk_update_atomic_fail_closed():
    """POST /alerts/bulk fails closed with HTTP 404 if any alert ID is foreign, mutating zero records."""
    client = TestClient(app)
    token = _token("alpha_operator_ws1")
    headers = {
        "Authorization": f"Bearer {token}",
        "X-Organization-ID": "org-alpha",
        "X-Workspace-ID": "ws-alpha-1",
    }

    # 1. Mixed batch: alert_a1_ws1 (valid) + alert_b1_ws1 (foreign Beta alert)
    resp = client.post(
        "/api/v1/soc/alerts/bulk",
        headers=headers,
        json={"ids": ["alert_a1_ws1", "alert_b1_ws1"], "status": "investigating"}
    )
    assert resp.status_code == 404, f"Expected 404 on mixed batch, got {resp.status_code}"

    # Verify zero modifications occurred
    db = TestSessionLocal()
    a1 = db.query(models.Alert).filter(models.Alert.id == "alert_a1_ws1").first()
    assert a1.status == "new", "Atomic rollback failed: valid alert was modified despite mixed batch!"
    b1 = db.query(models.Alert).filter(models.Alert.id == "alert_b1_ws1").first()
    assert b1.status == "new"
    db.close()

    # 2. Entirely non-existent alert ID
    resp_ghost = client.post(
        "/api/v1/soc/alerts/bulk",
        headers=headers,
        json={"ids": ["alert_non_existent"], "status": "investigating"}
    )
    assert resp_ghost.status_code == 404

    # 3. Valid batch within ws-alpha-1 succeeds
    resp_valid = client.post(
        "/api/v1/soc/alerts/bulk",
        headers=headers,
        json={"ids": ["alert_a1_ws1", "alert_a2_ws1"], "status": "investigating"}
    )
    assert resp_valid.status_code == 200, resp_valid.text
    assert resp_valid.json()["updated"] == 2

    # Verify updates in DB
    db = TestSessionLocal()
    ref_a1 = db.query(models.Alert).filter(models.Alert.id == "alert_a1_ws1").first()
    ref_a2 = db.query(models.Alert).filter(models.Alert.id == "alert_a2_ws1").first()
    assert ref_a1.status == "investigating"
    assert ref_a2.status == "investigating"
    db.close()


# ── Scenario 9: Assignee Boundary Validation ──────────────────────────────────

def test_scenario_9_assignee_validation_boundary():
    """PUT /alerts/{id}/assign validates that assignee is an active WorkspaceMembership member."""
    client = TestClient(app)
    token = _token("alpha_operator_ws1")
    headers = {
        "Authorization": f"Bearer {token}",
        "X-Organization-ID": "org-alpha",
        "X-Workspace-ID": "ws-alpha-1",
    }

    # 1. Non-existent user -> 404
    resp_ghost = client.put(
        "/api/v1/soc/alerts/alert_a1_ws1/assign",
        headers=headers,
        json={"assignee": "ghost_analyst"}
    )
    assert resp_ghost.status_code == 404, resp_ghost.text
    assert "Assignee 'ghost_analyst' not found" in resp_ghost.text

    # 2. Unassigned analyst (no workspace membership) -> 400
    resp_unassigned = client.put(
        "/api/v1/soc/alerts/alert_a1_ws1/assign",
        headers=headers,
        json={"assignee": "unassigned_analyst"}
    )
    assert resp_unassigned.status_code == 400, resp_unassigned.text
    assert "not an authorized member of workspace" in resp_unassigned.text

    # 3. User in different workspace (alpha_operator_ws2 is member of ws-alpha-2, not ws-alpha-1) -> 400
    resp_ws2_member = client.put(
        "/api/v1/soc/alerts/alert_a1_ws1/assign",
        headers=headers,
        json={"assignee": "alpha_operator_ws2"}
    )
    assert resp_ws2_member.status_code == 400, resp_ws2_member.text
    assert "not an authorized member of workspace" in resp_ws2_member.text

    # 4. User in foreign organization (beta_operator_ws1) -> 400
    resp_beta_member = client.put(
        "/api/v1/soc/alerts/alert_a1_ws1/assign",
        headers=headers,
        json={"assignee": "beta_operator_ws1"}
    )
    assert resp_beta_member.status_code == 400, resp_beta_member.text
    assert "not an authorized member of workspace" in resp_beta_member.text

    # 5. Legitimate workspace member (alpha_lead_ws1) -> 200 OK
    resp_valid = client.put(
        "/api/v1/soc/alerts/alert_a1_ws1/assign",
        headers=headers,
        json={"assignee": "alpha_lead_ws1"}
    )
    assert resp_valid.status_code == 200, resp_valid.text
    assert resp_valid.json()["assignee"] == "alpha_lead_ws1"

    # Verify DB state
    db = TestSessionLocal()
    check_a1 = db.query(models.Alert).filter(models.Alert.id == "alert_a1_ws1").first()
    assert check_a1.assignee == "alpha_lead_ws1"
    db.close()


# ── Scenario 10: Evidence and Risk History Aggregate Isolation ────────────────

def test_scenario_10_evidence_and_risk_history_isolation():
    """Evidence and Risk History return strictly partitioned tenant metrics."""
    client = TestClient(app)

    # 1. WS-Alpha-2 operator retrieves evidence
    token_ws2 = _token("alpha_operator_ws2")
    headers_ws2 = {
        "Authorization": f"Bearer {token_ws2}",
        "X-Organization-ID": "org-alpha",
        "X-Workspace-ID": "ws-alpha-2",
    }
    resp_ev_ws2 = client.get("/api/v1/soc/evidence", headers=headers_ws2)
    assert resp_ev_ws2.status_code == 200, resp_ev_ws2.text
    ev_ws2 = resp_ev_ws2.json()
    assert len(ev_ws2) == 1
    assert "10.1.2.10" in ev_ws2[0]
    assert not any("10.1.1.10" in e for e in ev_ws2)
    assert not any("10.2.1.10" in e for e in ev_ws2)

    # 2. Risk history for WS-Alpha-2
    resp_risk_ws2 = client.get("/api/v1/soc/telemetry/risk-history", headers=headers_ws2)
    assert resp_risk_ws2.status_code == 200, resp_risk_ws2.text
    risk_data_ws2 = resp_risk_ws2.json()
    assert len(risk_data_ws2["risk_history"]) == 12


# ── Scenario 11: Platform Admin Without Membership Denied ─────────────────────

def test_scenario_11_platform_admin_without_membership_fails_closed():
    """User with global role='admin' but no OrganizationMembership fails closed."""
    client = TestClient(app)
    token = _token("platform_admin_no_membership")

    # 1. Without headers -> 400
    resp_no_headers = client.get("/api/v1/soc/alerts", headers={"Authorization": f"Bearer {token}"})
    assert resp_no_headers.status_code == 400
    assert "TENANT_SELECTION_REQUIRED" in resp_no_headers.text

    # 2. With spoofed headers -> 403
    resp_spoofed = client.get(
        "/api/v1/soc/alerts",
        headers={"Authorization": f"Bearer {token}", "X-Organization-ID": "org-alpha"}
    )
    assert resp_spoofed.status_code == 403


# ── Scenario 12: Workspace Viewer Mutation Denial (RBAC) ──────────────────────

def test_scenario_12_workspace_viewer_read_allowed_mutation_denied():
    """Workspace viewer role holds INCIDENT_READ but lacks INCIDENT_UPDATE, failing closed with 403 on mutations."""
    client = TestClient(app)
    token = _token("alpha_viewer_ws1")
    headers = {
        "Authorization": f"Bearer {token}",
        "X-Organization-ID": "org-alpha",
        "X-Workspace-ID": "ws-alpha-1",
    }

    # 1. Reads are allowed
    resp_get_alerts = client.get("/api/v1/soc/alerts", headers=headers)
    assert resp_get_alerts.status_code == 200, resp_get_alerts.text

    resp_get_ev = client.get("/api/v1/soc/evidence", headers=headers)
    assert resp_get_ev.status_code == 200, resp_get_ev.text

    resp_get_risk = client.get("/api/v1/soc/telemetry/risk-history", headers=headers)
    assert resp_get_risk.status_code == 200, resp_get_risk.text

    # 2. Mutations are denied with HTTP 403
    resp_put_status = client.put(
        "/api/v1/soc/alerts/alert_a1_ws1/status",
        headers=headers,
        json={"status": "resolved"}
    )
    assert resp_put_status.status_code == 403, f"Expected 403 for viewer on status update, got {resp_put_status.status_code}"
    assert "PERMISSION_DENIED" in resp_put_status.text

    resp_put_assign = client.put(
        "/api/v1/soc/alerts/alert_a1_ws1/assign",
        headers=headers,
        json={"assignee": "alpha_lead_ws1"}
    )
    assert resp_put_assign.status_code == 403, f"Expected 403 for viewer on assign, got {resp_put_assign.status_code}"
    assert "PERMISSION_DENIED" in resp_put_assign.text

    resp_post_bulk = client.post(
        "/api/v1/soc/alerts/bulk",
        headers=headers,
        json={"ids": ["alert_a1_ws1"], "status": "resolved"}
    )
    assert resp_post_bulk.status_code == 403, f"Expected 403 for viewer on bulk update, got {resp_post_bulk.status_code}"
    assert "PERMISSION_DENIED" in resp_post_bulk.text
