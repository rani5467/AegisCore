def test_login_success(client):
    from app.core import security
    from app.db.session import SessionLocal
    from app.db import models
    db = SessionLocal()
    existing = db.query(models.User).filter(models.User.username == "admin").first()
    if not existing:
        admin = models.User(username="admin", hashed_password=security.hash_password("admin123"), role="admin", plan="enterprise", email="admin@test.local")
        db.add(admin)
        db.commit()
    db.close()
    response = client.post("/api/auth/login", data={
        "username": "admin",
        "password": "admin123",
    })
    assert response.status_code == 200
    data = response.json()
    assert "access_token" in data
    assert data["token_type"] == "bearer"
    assert data["role"] == "admin"

def test_login_invalid(client):
    response = client.post("/api/auth/login", data={
        "username": "admin",
        "password": "wrong_password",
    })
    assert response.status_code == 401

def test_health_check(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "operational"
