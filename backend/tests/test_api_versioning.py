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
    response = client.get("/api/v1/red/loot", headers=auth_headers)
    assert response.status_code == 200
