import os

# Test isolation: never touch the real application database. FORCE the env
# var (not setdefault) — an ambient DATABASE_URL would otherwise point the
# test engine at the real cyberai.db and the autouse drop_all fixture would
# wipe it. Must be set before any app module reads config at import time.
os.environ["DATABASE_URL"] = "sqlite:////tmp/aegiscore_test_cyberai.db"

import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.db.session import Base, engine, SessionLocal
from app.db import models
from app.core import security



@pytest.fixture(autouse=True)
def setup_db():
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)

@pytest.fixture
def client():
    return TestClient(app)

@pytest.fixture
def admin_token(client):
    from app.core import security
    db = SessionLocal()
    existing = db.query(models.User).filter(models.User.username == "admin").first()
    if not existing:
        admin = models.User(
            username="admin",
            hashed_password=security.hash_password("admin123"),
            role="admin", plan="enterprise", email="admin@cyberai.local"
        )
        db.add(admin)
        db.commit()
    db.close()
    response = client.post("/api/auth/login", data={
        "username": "admin",
        "password": "admin123",
    })
    return response.json()["access_token"]

@pytest.fixture
def auth_headers(admin_token):
    return {"Authorization": f"Bearer {admin_token}"}
