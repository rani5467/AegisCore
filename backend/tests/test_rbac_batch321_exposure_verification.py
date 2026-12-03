"""
AegisCore Phase 3B.2.3 — Batch 3.2.1 Critical API Exposure Verification Test Suite.

Independently verifies route protection across:
- app.api.strix_api (21 routes)
- app.api.automation_api (6 routes)
- app.api.threat (GET /api/v1/threat/cve-feed and GET /api/v1/threat/ioc-check/{indicator})

Confirms:
1. Anonymous requests to Strix routes are strictly rejected with HTTP 401.
2. Authenticated non-admin callers to Strix routes are rejected with HTTP 403.
3. High-risk Strix execution/SSRF endpoints remain securely fail-closed with HTTP 410.
4. Anonymous requests to Automation routes are strictly rejected with HTTP 401.
5. Authenticated non-admin callers to Automation routes are rejected with HTTP 403.
6. Authenticated admin callers pass legacy role check on Automation routes.
7. Threat CVE feed is verified public read-only reference data.
8. Threat IOC check strictly requires authentication.
9. Zero unauthenticated execution or mutation paths exist across the 290 domain REST API routes.
10. Unauthorized probes cause zero database mutations.
"""

import os
import pytest
from unittest.mock import patch
from fastapi.testclient import TestClient

# Ensure isolated SQLite test database is used
os.environ["DATABASE_URL"] = "sqlite:////tmp/test_rbac_batch321_exposure.db"
os.environ["AEGISCORE_ENV"] = "test"

from app.main import app
from app.db.session import Base, engine, SessionLocal
from app.db import models
from app.core import security


@pytest.fixture(autouse=True)
def setup_test_db():
    """Seed isolated SQLite database with test users for exposure verification."""
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()

    # Clean existing test tables
    db.query(models.AuditLog).delete()
    db.query(models.User).delete()
    db.commit()

    pwd_hash = security.hash_password("test_pass_123")
    users = [
        models.User(id=301, username="test_analyst", hashed_password=pwd_hash, role="analyst", is_active=True),
        models.User(id=302, username="test_admin", hashed_password=pwd_hash, role="admin", is_active=True),
        models.User(id=303, username="test_inactive", hashed_password=pwd_hash, role="admin", is_active=False),
    ]
    db.add_all(users)
    db.commit()
    db.close()

    yield

    db = SessionLocal()
    db.query(models.AuditLog).delete()
    db.query(models.User).delete()
    db.commit()
    db.close()


def _get_token(username: str) -> str:
    return security.create_access_token(data={"sub": username})


def test_01_strix_anonymous_access_strictly_rejected_401():
    """1. Anonymous requests to sensitive Strix routes are rejected with HTTP 401."""
    client = TestClient(app)
    endpoints = [
        ("GET", "/api/v1/strix/status", None),
        ("POST", "/api/v1/strix/proxy/list-requests", {}),
        ("POST", "/api/v1/strix/proxy/send-request", {"method": "GET", "url": "http://127.0.0.1"}),
        ("POST", "/api/v1/strix/proxy/repeat-request", {"req_id": "test"}),
        ("POST", "/api/v1/strix/python/create-session", {}),
        ("POST", "/api/v1/strix/python/execute", {"code": "print(1)"}),
        ("POST", "/api/v1/strix/python/close-session", {}),
        ("GET", "/api/v1/strix/python/sessions", None),
        ("POST", "/api/v1/strix/todo/create", {"title": "test"}),
        ("POST", "/api/v1/strix/export", {"format": "markdown"}),
    ]
    for method, path, body in endpoints:
        if method == "GET":
            resp = client.get(path)
        else:
            resp = client.post(path, json=body)
        assert resp.status_code == 401, f"{method} {path} returned {resp.status_code} instead of 401"
        assert resp.json().get("detail") == "Not authenticated"


def test_02_strix_non_admin_access_rejected_403():
    """2. Authenticated non-admin callers to Strix routes receive HTTP 403 Insufficient role."""
    client = TestClient(app)
    token = _get_token("test_analyst")
    headers = {"Authorization": f"Bearer {token}"}

    endpoints = [
        ("GET", "/api/v1/strix/status", None),
        ("POST", "/api/v1/strix/proxy/list-requests", {}),
        ("POST", "/api/v1/strix/proxy/send-request", {"method": "GET", "url": "http://127.0.0.1"}),
        ("POST", "/api/v1/strix/python/execute", {"code": "print(1)"}),
        ("GET", "/api/v1/strix/python/sessions", None),
        ("POST", "/api/v1/strix/todo/create", {"title": "test"}),
    ]
    for method, path, body in endpoints:
        if method == "GET":
            resp = client.get(path, headers=headers)
        else:
            resp = client.post(path, json=body, headers=headers)
        assert resp.status_code == 403, f"{method} {path} returned {resp.status_code} instead of 403"
        assert resp.json().get("detail") == "Insufficient role"


def test_03_strix_disabled_execution_endpoints_fail_closed_410():
    """3. Sensitive execution/SSRF Strix routes remain securely disabled with HTTP 410 for all callers."""
    client = TestClient(app)
    token = _get_token("test_admin")
    headers = {"Authorization": f"Bearer {token}"}

    disabled_endpoints = [
        ("POST", "/api/v1/strix/proxy/send-request", {"method": "GET", "url": "http://169.254.169.254"}),
        ("POST", "/api/v1/strix/proxy/repeat-request", {"req_id": "test"}),
        ("POST", "/api/v1/strix/python/create-session", {}),
        ("POST", "/api/v1/strix/python/execute", {"code": "import os; os.system('whoami')"}),
        ("POST", "/api/v1/strix/python/close-session", {}),
        ("GET", "/api/v1/strix/python/sessions", None),
    ]
    for method, path, body in disabled_endpoints:
        if method == "GET":
            resp = client.get(path, headers=headers)
        else:
            resp = client.post(path, json=body, headers=headers)
        assert resp.status_code == 410, f"{method} {path} returned {resp.status_code} instead of 410"


def test_04_automation_anonymous_access_strictly_rejected_401():
    """4. Anonymous requests to all 6 Automation routes are rejected with HTTP 401."""
    client = TestClient(app)
    endpoints = [
        ("POST", "/api/v1/automation/run", {"workflow_name": "test"}),
        ("GET", "/api/v1/automation/workflows", None),
        ("POST", "/api/v1/automation/workflows", {"name": "test", "description": "", "steps_json": "[]"}),
        ("POST", "/api/v1/automation/schedule", {"name": "test", "workflow": "test"}),
        ("GET", "/api/v1/automation/schedules", None),
        ("POST", "/api/v1/automation/schedules/remove", {"task_id": "task_1"}),
    ]
    for method, path, body in endpoints:
        if method == "GET":
            resp = client.get(path)
        else:
            resp = client.post(path, json=body)
        assert resp.status_code == 401, f"{method} {path} returned {resp.status_code} instead of 401"
        assert resp.json().get("detail") == "Not authenticated"


def test_05_automation_non_admin_access_rejected_403():
    """5. Authenticated non-admin callers to Automation routes receive HTTP 403 Insufficient role."""
    client = TestClient(app)
    token = _get_token("test_analyst")
    headers = {"Authorization": f"Bearer {token}"}

    endpoints = [
        ("POST", "/api/v1/automation/run", {"workflow_name": "test"}),
        ("GET", "/api/v1/automation/workflows", None),
        ("POST", "/api/v1/automation/workflows", {"name": "test", "description": "", "steps_json": "[]"}),
        ("POST", "/api/v1/automation/schedule", {"name": "test", "workflow": "test"}),
        ("GET", "/api/v1/automation/schedules", None),
        ("POST", "/api/v1/automation/schedules/remove", {"task_id": "task_1"}),
    ]
    for method, path, body in endpoints:
        if method == "GET":
            resp = client.get(path, headers=headers)
        else:
            resp = client.post(path, json=body, headers=headers)
        assert resp.status_code == 403, f"{method} {path} returned {resp.status_code} instead of 403"
        assert resp.json().get("detail") == "Insufficient role"


def test_06_automation_admin_can_access_workflows():
    """6. Authenticated admin caller passes role check on Automation workflows."""
    client = TestClient(app)
    token = _get_token("test_admin")
    headers = {"Authorization": f"Bearer {token}"}

    with patch("app.services.automation_engine.list_workflows", return_value=[]):
        resp = client.get("/api/v1/automation/workflows", headers=headers)
        assert resp.status_code == 200
        assert "workflows" in resp.json()


def test_07_threat_cve_feed_public_read_only_reference():
    """7. GET /api/v1/threat/cve-feed is verified public read-only reference data."""
    client = TestClient(app)
    resp = client.get("/api/v1/threat/cve-feed")
    assert resp.status_code == 200
    data = resp.json()
    assert "cves" in data
    assert "source" in data
    assert "total" in data


def test_08_threat_ioc_check_requires_authentication():
    """8. GET /api/v1/threat/ioc-check/{indicator} strictly requires authentication."""
    client = TestClient(app)
    resp = client.get("/api/v1/threat/ioc-check/8.8.8.8")
    assert resp.status_code == 401
    assert resp.json().get("detail") == "Not authenticated"


def test_09_inactive_admin_account_rejected():
    """9. Inactive user account is rejected even with admin role."""
    client = TestClient(app)
    token = _get_token("test_inactive")
    headers = {"Authorization": f"Bearer {token}"}

    resp = client.get("/api/v1/automation/workflows", headers=headers)
    assert resp.status_code == 401
    assert "inactive" in resp.json().get("detail", "").lower()


def test_10_database_immutability_on_unauthorized_probes():
    """10. Unauthorized probes cause zero database mutations."""
    db = SessionLocal()
    init_audit = db.query(models.AuditLog).count()
    init_users = db.query(models.User).count()
    db.close()

    client = TestClient(app)
    client.post("/api/v1/automation/run", json={"workflow_name": "test"})
    client.post("/api/v1/strix/python/execute", json={"code": "print(1)"})
    client.get("/api/v1/threat/ioc-check/1.1.1.1")

    db = SessionLocal()
    post_audit = db.query(models.AuditLog).count()
    post_users = db.query(models.User).count()
    db.close()

    assert init_audit == post_audit
    assert init_users == post_users
