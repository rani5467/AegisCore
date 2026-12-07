"""Verify CORS tenant header preflight and runtime capability reporting."""
from __future__ import annotations

import uuid

from fastapi.testclient import TestClient

from app.core import security
from app.db import models
from app.db.session import SessionLocal
from app.main import app


def test_cors_preflight_allows_tenant_headers_and_frontend_ports():
    client = TestClient(app)
    for origin in (
        "http://localhost:5173",
        "http://localhost:3001",
        "http://localhost:4173",
    ):
        resp = client.options(
            "/api/v1/soc/dashboard",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "Authorization, Content-Type, X-Organization-ID, X-Workspace-ID",
            },
        )
        assert resp.status_code == 200, f"Preflight failed for {origin}: {resp.text}"
        assert resp.headers.get("access-control-allow-origin") == origin
        allowed_headers = (resp.headers.get("access-control-allow-headers") or "").lower()
        assert "x-organization-id" in allowed_headers
        assert "x-workspace-id" in allowed_headers
        assert "authorization" in allowed_headers


def test_system_capabilities_endpoint_auth_and_shape():
    client = TestClient(app)
    unauth = client.get("/api/v1/system/capabilities")
    assert unauth.status_code == 401

    db = SessionLocal()
    uname = f"cap_tester_{uuid.uuid4().hex[:8]}"
    try:
        user = models.User(
            username=uname,
            hashed_password=security.hash_password("CapTester!2026"),
            role="admin",
            plan="enterprise",
            email=f"{uname}@aegiscore.local",
        )
        db.add(user)
        db.commit()
    finally:
        db.close()

    token = security.create_access_token(data={"sub": uname})
    resp = client.get(
        "/api/v1/system/capabilities",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "operational"
    assert isinstance(data.get("binaries"), dict)
    assert "nmap" in data["binaries"]
    assert "ghidra_headless" in data["binaries"]
    assert isinstance(data.get("domains"), dict)
    assert "reverse_engineering" in data["domains"]
    assert "core_nexus" in data["domains"]
