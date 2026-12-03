from app.main import app

def test_legacy_endpoints_exist(client):
    """Legacy /api/* endpoints should still work."""
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "operational"

def test_v1_endpoints_exist(client):
    """Versioned /api/v1/* endpoints should work."""
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json()["status"] == "operational"

def test_v1_login_exists(client, admin_token):
    """V1 auth login endpoint should exist."""
    assert admin_token is not None
    response = client.post("/api/v1/auth/login", data={
        "username": "admin",
        "password": "admin123",
    })
    assert response.status_code == 200
    assert "access_token" in response.json()

def test_v1_red_team_exists(client, auth_headers):
    """V1 red team endpoints should work."""
    from app.db import models
    from app.db.session import SessionLocal

    db = SessionLocal()
    try:
        admin = db.query(models.User).filter(models.User.username == "admin").first()
        if admin:
            if not db.query(models.OrganizationMembership).filter(
                models.OrganizationMembership.user_id == admin.id,
                models.OrganizationMembership.organization_id == models.LEGACY_ORG_ID,
            ).first():
                db.add(models.OrganizationMembership(
                    user_id=admin.id,
                    organization_id=models.LEGACY_ORG_ID,
                    role="owner",
                    status="active",
                ))
            if not db.query(models.WorkspaceMembership).filter(
                models.WorkspaceMembership.user_id == admin.id,
                models.WorkspaceMembership.workspace_id == models.LEGACY_WS_ID,
            ).first():
                db.add(models.WorkspaceMembership(
                    user_id=admin.id,
                    workspace_id=models.LEGACY_WS_ID,
                    role="lead",
                ))
            db.commit()
    finally:
        db.close()

    ws_headers = {
        **auth_headers,
        "X-Organization-ID": models.LEGACY_ORG_ID,
        "X-Workspace-ID": models.LEGACY_WS_ID,
    }
    response = client.get("/api/v1/red/loot", headers=ws_headers)
    assert response.status_code == 200
