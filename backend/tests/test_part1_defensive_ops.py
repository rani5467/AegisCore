import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.db import models
from app.db.session import SessionLocal

@pytest.fixture
def auth_client(admin_token):
    db = SessionLocal()
    admin = db.query(models.User).filter(models.User.username == "admin").first()
    if admin:
        om = db.query(models.OrganizationMembership).filter(
            models.OrganizationMembership.user_id == admin.id,
            models.OrganizationMembership.organization_id == models.LEGACY_ORG_ID
        ).first()
        if not om:
            db.add(models.OrganizationMembership(
                user_id=admin.id,
                organization_id=models.LEGACY_ORG_ID,
                role="owner",
                status="active"
            ))
        wm = db.query(models.WorkspaceMembership).filter(
            models.WorkspaceMembership.user_id == admin.id,
            models.WorkspaceMembership.workspace_id == models.LEGACY_WS_ID
        ).first()
        if not wm:
            db.add(models.WorkspaceMembership(
                user_id=admin.id,
                workspace_id=models.LEGACY_WS_ID,
                role="lead"
            ))
        db.commit()
    db.close()
    return TestClient(app, headers={
        "Authorization": f"Bearer {admin_token}",
        "X-Organization-ID": models.LEGACY_ORG_ID,
        "X-Workspace-ID": models.LEGACY_WS_ID,
    })

def test_delete_automation_rule(auth_client):
    db = SessionLocal()
    # 1. Create a rule
    rule = models.AutomationRule(
        id="test_del_rule_1",
        condition="test condition",
        action="test action",
        priority="high",
        created_by="admin",
        organization_id=models.LEGACY_ORG_ID
    )
    db.add(rule)
    db.commit()
    db.close()

    # 2. Delete the rule via API
    resp = auth_client.delete("/api/v1/soc/rules/test_del_rule_1")
    assert resp.status_code == 200, resp.text
    assert resp.json()["status"] == "ok"
    assert resp.json()["deleted"] == "test_del_rule_1"

    # 3. Verify it is gone
    db = SessionLocal()
    check = db.query(models.AutomationRule).filter(models.AutomationRule.id == "test_del_rule_1").first()
    assert check is None
    db.close()

def test_create_incident_with_alert_ids_alias(auth_client):
    db = SessionLocal()
    # 1. Create a test alert
    alert = models.Alert(
        id="test_alert_inc_1",
        severity="high",
        type="brute_force",
        source_ip="192.168.1.100",
        description="SSH brute force attempt",
        status="new",
        workspace_id=models.LEGACY_WS_ID
    )
    db.add(alert)
    db.commit()
    db.close()

    # 2. Create incident using alertIds frontend alias
    payload = {
        "title": "Incident with Alert Alias",
        "description": "Investigating brute force",
        "severity": "high",
        "alertIds": ["test_alert_inc_1"]
    }
    resp = auth_client.post("/api/v1/soc/incidents", json=payload)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert "test_alert_inc_1" in data["related_alert_ids"]

    # 3. Verify the alert status was updated to investigating
    db = SessionLocal()
    refreshed_alert = db.query(models.Alert).filter(models.Alert.id == "test_alert_inc_1").first()
    assert refreshed_alert.status == "investigating"
    db.close()

def test_blue_decoys_endpoints(auth_client):
    # 1. Get decoys
    resp = auth_client.get("/api/v1/blue/decoys")
    assert resp.status_code == 200, resp.text
    decoys = resp.json()["decoys"]
    assert len(decoys) >= 3

    # 2. Toggle decoy
    resp_toggle = auth_client.post("/api/v1/blue/decoys/toggle", json={"decoy_id": "ssh"})
    assert resp_toggle.status_code == 200, resp_toggle.text
    assert "active" in resp_toggle.json()

def test_blue_logs_endpoint(auth_client):
    resp = auth_client.get("/api/v1/blue/logs")
    assert resp.status_code == 200, resp.text
    assert "logs" in resp.json()
    assert isinstance(resp.json()["logs"], str)

def test_soc_dashboard_and_metrics(auth_client):
    resp_dash = auth_client.get("/api/v1/soc/dashboard")
    assert resp_dash.status_code == 200, resp_dash.text
    assert "total_alerts" in resp_dash.json()

    resp_metrics = auth_client.get("/api/v1/soc/metrics")
    assert resp_metrics.status_code == 200, resp_metrics.text
    assert "sla_breach_count" in resp_metrics.json()
