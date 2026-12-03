"""
AegisCore Phase 3B.2.3 — Batch 3.1R Integration & Authorization Test Suite.

Target Endpoint:
- GET /api/v1/config/vault/status (vault:metadata:read, Scope.ORGANIZATION)

Validates all 12 mandatory security and tenant isolation scenarios:
1. Authorized Organization Owner.
2. Authorized Organization Admin.
3. Organization Analyst according to canonical Permission mapping.
4. Missing authentication.
5. Missing tenant selection.
6. Inactive Organization membership.
7. Platform admin without tenant membership.
8. Cross-Organization credential isolation.
9. No secret values in the response.
10. No unscoped VaultCredential query.
11. Permission denial before credential metadata access.
12. Existing response-contract compatibility.
"""

import os
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event

# Ensure isolated SQLite test database is used
os.environ["DATABASE_URL"] = "sqlite:////tmp/test_rbac_batch31_vault_status.db"
os.environ["AEGISCORE_ENV"] = "test"

from app.main import app
from app.db.session import Base, engine, SessionLocal
from app.db import models
from app.core import security, vault


@pytest.fixture(autouse=True)
def setup_test_db():
    """Seed test database with isolated organizations, users, memberships, and vault credentials."""
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()

    # Clean existing test tables
    db.query(models.AuditLog).delete()
    db.query(models.VaultCredential).delete()
    db.query(models.WorkspaceMembership).delete()
    db.query(models.OrganizationMembership).delete()
    db.query(models.Workspace).delete()
    db.query(models.Organization).delete()
    db.query(models.User).delete()
    db.commit()

    # 1. Organizations
    org_alpha = models.Organization(id="org-alpha", slug="org-alpha", name="Alpha Security Org", status="active")
    org_beta = models.Organization(id="org-beta", slug="org-beta", name="Beta Security Org", status="active")
    db.add_all([org_alpha, org_beta])
    db.flush()

    # 2. Users
    pwd_hash = security.hash_password("test_pass_123")
    users = [
        models.User(id=101, username="vault_owner", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha"),
        models.User(id=102, username="vault_admin", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha"),
        models.User(id=103, username="vault_analyst", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha"),
        models.User(id=104, username="vault_suspended", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha"),
        models.User(id=105, username="platform_admin_only", hashed_password=pwd_hash, role="admin"),
        models.User(id=106, username="beta_admin", hashed_password=pwd_hash, role="analyst", default_org_id="org-beta"),
        models.User(id=107, username="no_default_user", hashed_password=pwd_hash, role="analyst", default_org_id=None),
        models.User(id=108, username="org_sys_admin", hashed_password=pwd_hash, role="admin", default_org_id="org-alpha"),
    ]
    db.add_all(users)
    db.flush()

    # 3. Organization Memberships
    org_mems = [
        models.OrganizationMembership(user_id=101, organization_id="org-alpha", role="owner", status="active"),
        models.OrganizationMembership(user_id=102, organization_id="org-alpha", role="admin", status="active"),
        models.OrganizationMembership(user_id=103, organization_id="org-alpha", role="analyst", status="active"),
        models.OrganizationMembership(user_id=104, organization_id="org-alpha", role="admin", status="suspended"),
        models.OrganizationMembership(user_id=106, organization_id="org-beta", role="admin", status="active"),
        models.OrganizationMembership(user_id=107, organization_id="org-alpha", role="admin", status="active"),
        models.OrganizationMembership(user_id=108, organization_id="org-alpha", role="admin", status="active"),
    ]
    db.add_all(org_mems)
    db.flush()

    # 4. Seed Organization-Scoped Vault Credentials
    from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx

    def _seed_secret(org_id: str, provider: str, secret: str, user: str = "admin"):
        lifecycle = ContextLifecycle(context_type="test")
        ctx = TenantContext(
            user_id=1,
            username=user,
            organization_id=org_id,
            workspace_id=None,
            organization_role="owner",
            workspace_role=None,
            scope="organization",
            lifecycle=lifecycle,
        )
        token = current_tenant_ctx.set(ctx)
        try:
            vault.store_secret(
                db=db,
                provider=provider,
                secret=secret,
                user=user,
                organization_id=org_id,
            )
        finally:
            lifecycle.close(reason="test_seed_done")
            current_tenant_ctx.reset(token)

    _seed_secret("org-alpha", "claude", "sk-ant-alpha-secret-key-12345", "vault_admin")
    _seed_secret("org-alpha", "openai", "sk-openai-alpha-secret-key-67890", "vault_admin")
    _seed_secret("org-beta", "claude", "sk-ant-beta-secret-key-99999", "beta_admin")
    _seed_secret("org-beta", "virustotal", "vt-secret-beta-key-55555", "beta_admin")

    db.commit()
    db.close()
    yield
    # Cleanup
    db = SessionLocal()
    db.query(models.VaultCredential).delete()
    db.query(models.OrganizationMembership).delete()
    db.query(models.Organization).delete()
    db.query(models.User).delete()
    db.commit()
    db.close()


@pytest.fixture
def client():
    return TestClient(app)


def make_headers(username: str, org_id: str = "org-alpha") -> dict:
    token = security.create_access_token(data={"sub": username})
    h = {"Authorization": f"Bearer {token}"}
    if org_id:
        h["X-Organization-ID"] = org_id
    return h


# ── Scenario 1: Authorized Organization Owner ─────────────────────────────────
def test_01_authorized_org_owner_can_read_vault_status(client):
    headers = make_headers("vault_owner", org_id="org-alpha")
    resp = client.get("/api/v1/config/vault/status", headers=headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["status"] == "success"
    assert "providers" in data
    assert data["providers"]["claude"]["configured"] is True
    assert data["providers"]["claude"]["source"] == "vault"
    assert "sk-a" in data["providers"]["claude"]["masked_preview"]
    assert data["providers"]["openai"]["configured"] is True


# ── Scenario 2: Authorized Organization Admin ─────────────────────────────────
def test_02_authorized_org_admin_can_read_vault_status(client):
    headers = make_headers("vault_admin", org_id="org-alpha")
    resp = client.get("/api/v1/config/vault/status", headers=headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["status"] == "success"
    assert data["providers"]["claude"]["configured"] is True
    assert data["providers"]["openai"]["configured"] is True


# ── Scenario 3: Organization Analyst Denied (Canonical RBAC Mapping) ──────────
def test_03_org_analyst_denied_vault_status(client):
    headers = make_headers("vault_analyst", org_id="org-alpha")
    resp = client.get("/api/v1/config/vault/status", headers=headers)
    assert resp.status_code == 403, resp.text
    assert "PERMISSION_DENIED" in resp.json()["detail"]
    assert "vault:metadata:read" in resp.json()["detail"]


# ── Scenario 4: Missing Authentication Denied ─────────────────────────────────
def test_04_missing_authentication_denied(client):
    resp = client.get("/api/v1/config/vault/status")
    assert resp.status_code == 401, resp.text


# ── Scenario 5: Missing Tenant Selection Denied ───────────────────────────────
def test_05_missing_tenant_selection_denied(client):
    # user_no_default has no default_org_id and passes no X-Organization-ID
    token = security.create_access_token(data={"sub": "no_default_user"})
    resp = client.get("/api/v1/config/vault/status", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 400, resp.text
    assert "TENANT_SELECTION_REQUIRED" in resp.json()["detail"]


# ── Scenario 6: Inactive Organization Membership Denied ───────────────────────
def test_06_inactive_organization_membership_denied(client):
    headers = make_headers("vault_suspended", org_id="org-alpha")
    resp = client.get("/api/v1/config/vault/status", headers=headers)
    assert resp.status_code == 403, resp.text
    detail = resp.json()["detail"].lower()
    assert "unauthorized organization selection" in detail or "suspended" in detail


# ── Scenario 7: Platform Admin Without Tenant Membership Denied ───────────────
def test_07_platform_admin_without_tenant_membership_denied(client):
    headers = make_headers("platform_admin_only", org_id="org-alpha")
    resp = client.get("/api/v1/config/vault/status", headers=headers)
    assert resp.status_code == 403, resp.text
    # Platform admin role="admin" has no membership in org-alpha; must be rejected
    assert "Unauthorized organization selection" in resp.json()["detail"] or "TENANT_SCOPE_REQUIRED" in resp.json()["detail"]


# ── Scenario 8: Cross-Organization Credential Isolation ───────────────────────
def test_08_cross_organization_credential_isolation(client):
    # Org-Alpha Admin sees Org-Alpha credentials only
    headers_alpha = make_headers("vault_admin", org_id="org-alpha")
    resp_alpha = client.get("/api/v1/config/vault/status", headers=headers_alpha)
    assert resp_alpha.status_code == 200
    providers_alpha = resp_alpha.json()["providers"]
    assert providers_alpha["claude"]["configured"] is True
    assert providers_alpha["openai"]["configured"] is True
    # virustotal was configured ONLY in org-beta; must be False in org-alpha
    assert providers_alpha["virustotal"]["configured"] is False

    # Org-Beta Admin sees Org-Beta credentials only
    headers_beta = make_headers("beta_admin", org_id="org-beta")
    resp_beta = client.get("/api/v1/config/vault/status", headers=headers_beta)
    assert resp_beta.status_code == 200
    providers_beta = resp_beta.json()["providers"]
    assert providers_beta["claude"]["configured"] is True
    assert providers_beta["virustotal"]["configured"] is True
    # openai was configured ONLY in org-alpha; must be False in org-beta
    assert providers_beta["openai"]["configured"] is False

    # Previews must differ between orgs
    assert providers_alpha["claude"]["masked_preview"] != providers_beta["claude"]["masked_preview"]


# ── Scenario 9: No Secret Values in Response ──────────────────────────────────
def test_09_no_secret_values_in_response(client):
    headers = make_headers("vault_admin", org_id="org-alpha")
    resp = client.get("/api/v1/config/vault/status", headers=headers)
    assert resp.status_code == 200
    resp_text = resp.text

    # None of the raw secrets should appear in the JSON payload
    assert "sk-ant-alpha-secret-key-12345" not in resp_text
    assert "sk-openai-alpha-secret-key-67890" not in resp_text
    assert "sk-ant-beta-secret-key-99999" not in resp_text
    assert "vt-secret-beta-key-55555" not in resp_text


# ── Scenario 10: No Unscoped VaultCredential Query ────────────────────────────
def test_10_no_unscoped_vault_credential_query(client):
    queries = []

    def capture_queries(conn, cursor, statement, parameters, context, executemany):
        if "vault_credentials" in statement.lower():
            queries.append((statement, parameters))

    event.listen(engine, "before_cursor_execute", capture_queries)
    try:
        headers = make_headers("vault_admin", org_id="org-alpha")
        resp = client.get("/api/v1/config/vault/status", headers=headers)
        assert resp.status_code == 200

        # Assert every query touching vault_credentials explicitly filters by organization_id
        assert len(queries) > 0, "Expected queries touching vault_credentials table"
        for stmt, params in queries:
            stmt_lower = stmt.lower()
            if "select" in stmt_lower:
                assert "organization_id" in stmt_lower, f"Unscoped query detected: {stmt}"
                # Parameters must contain org-alpha
                assert "org-alpha" in str(params), f"Organization filter missing in parameters: {params}"
    finally:
        event.remove(engine, "before_cursor_execute", capture_queries)


# ── Scenario 11: Permission Denial Before Credential Metadata Access ──────────
def test_11_permission_denial_before_credential_metadata_access(client):
    queries = []

    def capture_queries(conn, cursor, statement, parameters, context, executemany):
        if "vault_credentials" in statement.lower():
            queries.append(statement)

    event.listen(engine, "before_cursor_execute", capture_queries)
    try:
        headers = make_headers("vault_analyst", org_id="org-alpha")
        resp = client.get("/api/v1/config/vault/status", headers=headers)
        assert resp.status_code == 403

        # Confirm that zero queries on vault_credentials occurred
        assert len(queries) == 0, f"VaultCredential table was queried despite RBAC denial: {queries}"
    finally:
        event.remove(engine, "before_cursor_execute", capture_queries)


# ── Scenario 12: Existing Response Contract Compatibility ─────────────────────
def test_12_existing_response_contract_compatibility(client):
    headers = make_headers("vault_admin", org_id="org-alpha")
    resp = client.get("/api/v1/config/vault/status", headers=headers)
    assert resp.status_code == 200
    data = resp.json()

    # Canonical schema top-level
    assert set(data.keys()) == {"status", "providers"}
    assert data["status"] == "success"
    assert isinstance(data["providers"], dict)

    # Provider object contract
    for provider_name in ["claude", "gemini", "deepseek", "openai", "virustotal"]:
        assert provider_name in data["providers"]
        p_info = data["providers"][provider_name]
        assert "configured" in p_info and isinstance(p_info["configured"], bool)
        assert "masked_preview" in p_info and isinstance(p_info["masked_preview"], str)
        assert "updated_at" in p_info
        assert "source" in p_info and p_info["source"] in {"vault", "environment", "none"}


# ── Scenario 13: Helper Fails Closed on Missing organization_id ────────────────
def test_13_helper_rejects_missing_organization_id():
    """Task 2 & 4: get_vault_status fails closed with ValueError when organization_id is None."""
    db = SessionLocal()
    try:
        with pytest.raises(ValueError, match="organization_id is mandatory and non-empty"):
            vault.get_vault_status(db, organization_id=None)

        with pytest.raises(ValueError, match="organization_id is mandatory and non-empty"):
            vault.get_vault_status(db)
    finally:
        db.close()


# ── Scenario 14: Helper Fails Closed on Empty/Whitespace organization_id ───────
def test_14_helper_rejects_empty_or_whitespace_organization_id():
    """Task 2 & 4: get_vault_status fails closed with ValueError on empty or whitespace strings."""
    db = SessionLocal()
    try:
        with pytest.raises(ValueError, match="organization_id is mandatory and non-empty"):
            vault.get_vault_status(db, organization_id="")

        with pytest.raises(ValueError, match="organization_id is mandatory and non-empty"):
            vault.get_vault_status(db, organization_id="   ")
    finally:
        db.close()


# ── Scenario 15: Helper SQL Query Scoping Enforcement ─────────────────────────
def test_15_helper_scoped_sql_query_enforcement():
    """Task 4: Confirm helper SQL queries are strictly filtered by organization_id."""
    queries = []

    def capture_queries(conn, cursor, statement, parameters, context, executemany):
        if "vault_credentials" in statement.lower():
            queries.append((statement, parameters))

    event.listen(engine, "before_cursor_execute", capture_queries)
    db = SessionLocal()
    try:
        status_alpha = vault.get_vault_status(db, organization_id="org-alpha")
        assert isinstance(status_alpha, dict)
        assert len(queries) > 0

        for stmt, params in queries:
            stmt_lower = stmt.lower()
            if "select" in stmt_lower:
                assert "organization_id" in stmt_lower, f"Unscoped helper query: {stmt}"
                assert "org-alpha" in str(params), f"org-alpha parameter missing: {params}"
    finally:
        db.close()
        event.remove(engine, "before_cursor_execute", capture_queries)


# ── Scenario 16: Internal Platform Helper get_global_vault_status ─────────────
def test_16_internal_get_global_vault_status():
    """Task 2: Internal global helper aggregates across all orgs without raw secrets."""
    db = SessionLocal()
    try:
        global_status = vault.get_global_vault_status(db)
        assert isinstance(global_status, dict)
        # Aggregates credentials from both org-alpha (openai) and org-beta (virustotal)
        assert global_status["openai"]["configured"] is True
        assert global_status["virustotal"]["configured"] is True
        assert global_status["claude"]["configured"] is True

        # Never exposes raw secret material
        status_str = str(global_status)
        assert "sk-ant-alpha-secret-key-12345" not in status_str
        assert "sk-openai-alpha-secret-key-67890" not in status_str
        assert "sk-ant-beta-secret-key-99999" not in status_str
        assert "vt-secret-beta-key-55555" not in status_str
    finally:
        db.close()


# ── Scenario 17: GET /config/current Tenant Isolation ─────────────────────────
def test_17_get_current_config_tenant_isolation(client):
    """Task 1 & 4: /config/current scopes credential metadata to caller's org and leaks nothing to unattached users."""
    # 1. User with default_org_id = org-beta sees virustotal (configured in org-beta)
    token_beta = security.create_access_token(data={"sub": "beta_admin"})
    resp_beta = client.get("/api/v1/config/current", headers={"Authorization": f"Bearer {token_beta}"})
    assert resp_beta.status_code == 200
    data_beta = resp_beta.json()
    assert data_beta["virustotalKeyConfigured"] is True
    assert "vt-s" in data_beta["virustotalKeyMasked"]

    # 2. User with default_org_id = org-alpha does NOT see virustotal (only configured in org-beta)
    token_alpha = security.create_access_token(data={"sub": "vault_admin"})
    resp_alpha = client.get("/api/v1/config/current", headers={"Authorization": f"Bearer {token_alpha}"})
    assert resp_alpha.status_code == 200
    data_alpha = resp_alpha.json()
    assert data_alpha["virustotalKeyConfigured"] is False
    assert data_alpha["virustotalKeyMasked"] == ""

    # 3. User without default_org_id (no_default_user) sees ZERO vault credential metadata
    token_nodef = security.create_access_token(data={"sub": "no_default_user"})
    resp_nodef = client.get("/api/v1/config/current", headers={"Authorization": f"Bearer {token_nodef}"})
    assert resp_nodef.status_code == 200
    data_nodef = resp_nodef.json()
    assert data_nodef["virustotalKeyConfigured"] is False
    assert data_nodef["virustotalKeyMasked"] == ""


# ── Scenario 18: store_secret Scoped Isolation and Overwrite Protection ────────
def test_18_store_secret_scoped_and_no_cross_tenant_overwrite():
    """Task 3: store_secret preserves tenant isolation and prevents cross-tenant overwrites."""
    db = SessionLocal()
    from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx
    try:
        # Store same provider in two different orgs with distinct values under valid ambient contexts
        lifecycle_a = ContextLifecycle(context_type="test")
        ctx_a = TenantContext(
            user_id=1,
            username="admin_alpha",
            organization_id="org-alpha",
            workspace_id=None,
            organization_role="owner",
            workspace_role=None,
            scope="organization",
            lifecycle=lifecycle_a,
        )
        token_a = current_tenant_ctx.set(ctx_a)
        try:
            vault.store_secret(db, provider="virustotal", secret="vt-alpha-key-1111", user="admin", organization_id="org-alpha")
        finally:
            lifecycle_a.close(reason="test_done")
            current_tenant_ctx.reset(token_a)

        lifecycle_b = ContextLifecycle(context_type="test")
        ctx_b = TenantContext(
            user_id=2,
            username="admin_beta",
            organization_id="org-beta",
            workspace_id=None,
            organization_role="owner",
            workspace_role=None,
            scope="organization",
            lifecycle=lifecycle_b,
        )
        token_b = current_tenant_ctx.set(ctx_b)
        try:
            vault.store_secret(db, provider="virustotal", secret="vt-beta-key-2222", user="admin", organization_id="org-beta")
        finally:
            lifecycle_b.close(reason="test_done")
            current_tenant_ctx.reset(token_b)

        status_alpha = vault.get_vault_status(db, organization_id="org-alpha")
        status_beta = vault.get_vault_status(db, organization_id="org-beta")

        assert status_alpha["virustotal"]["configured"] is True
        assert status_beta["virustotal"]["configured"] is True
        # Previews must reflect their respective organization's distinct secrets
        assert status_alpha["virustotal"]["masked_preview"] == "vt-a...1111"
        assert status_beta["virustotal"]["masked_preview"] == "vt-b...2222"
        assert status_alpha["virustotal"]["masked_preview"] != status_beta["virustotal"]["masked_preview"]
    finally:
        db.close()


# ── Scenario 19: Organization Owner Writes Vault Credentials ───────────────────
def test_19_org_owner_writes_credentials(client):
    """Task 7.1: Org Owner can store credentials in their own org."""
    headers = make_headers("vault_owner", org_id="org-alpha")
    payload = {"provider": "gemini", "secret": "AIzaSy-OwnerKey-12345"}
    resp = client.post("/api/v1/config/vault/credentials", json=payload, headers=headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["status"] == "success"
    assert data["provider"] == "gemini"
    assert "AIza" in data["masked_preview"]
    # Never returns raw secret
    assert "AIzaSy-OwnerKey-12345" not in resp.text


# ── Scenario 20: Organization Admin Writes Vault Credentials ───────────────────
def test_20_org_admin_writes_credentials(client):
    """Task 7.2: Org Admin can store credentials in their own org."""
    headers = make_headers("vault_admin", org_id="org-alpha")
    payload = {"provider": "grok", "secret": "xai-AdminKey-99999"}
    resp = client.post("/api/v1/config/vault/credentials", json=payload, headers=headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["status"] == "success"
    assert data["provider"] == "grok"


# ── Scenario 21: Organization Analyst Denied Writing Credentials ───────────────
def test_21_org_analyst_denied_writing_credentials(client):
    """Task 7.3: Org Analyst is denied vault:secret:create (403 Forbidden)."""
    headers = make_headers("vault_analyst", org_id="org-alpha")
    payload = {"provider": "gemini", "secret": "AIzaSy-AnalystAttempt-000"}
    resp = client.post("/api/v1/config/vault/credentials", json=payload, headers=headers)
    assert resp.status_code == 403, resp.text
    assert "PERMISSION_DENIED" in resp.json()["detail"]
    assert "vault:secret:create" in resp.json()["detail"]


# ── Scenario 22: Platform Admin Without Tenant Membership Denied ───────────────
def test_22_platform_admin_without_tenant_membership_denied(client):
    """Task 7.4: Platform admin without tenant membership is rejected (403 Forbidden)."""
    headers = make_headers("platform_admin_only", org_id="org-alpha")
    payload = {"provider": "gemini", "secret": "AIzaSy-PlatformAdmin-111"}
    resp = client.post("/api/v1/config/vault/credentials", json=payload, headers=headers)
    assert resp.status_code == 403, resp.text


# ── Scenario 23: Missing Tenant Selection Rejected ─────────────────────────────
def test_23_missing_tenant_selection_rejected(client):
    """Task 7.5: Missing tenant selection is rejected with 400 Bad Request."""
    token = security.create_access_token(data={"sub": "no_default_user"})
    resp = client.post(
        "/api/v1/config/vault/credentials",
        json={"provider": "gemini", "secret": "AIzaSy-NoTenant-222"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 400, resp.text
    assert "TENANT_SELECTION_REQUIRED" in resp.json()["detail"]


# ── Scenario 24: Stale or Unauthorized default_org_id Cannot Write ─────────────
def test_24_stale_or_unauthorized_default_org_cannot_write(client):
    """Task 7.6: Suspended membership cannot select write destination."""
    token = security.create_access_token(data={"sub": "vault_suspended"})
    resp = client.post(
        "/api/v1/config/vault/credentials",
        json={"provider": "gemini", "secret": "AIzaSy-SuspendedAttempt-333"},
        headers={"Authorization": f"Bearer {token}", "X-Organization-ID": "org-alpha"},
    )
    assert resp.status_code == 403, resp.text


# ── Scenario 25: Tenant Alpha Cannot Overwrite Tenant Beta Credentials ─────────
def test_25_cross_tenant_overwrite_prevented(client):
    """Task 7.7: Writing a credential in Org Alpha does not overwrite Org Beta's credential."""
    # Org Alpha writes claude key
    headers_alpha = make_headers("vault_admin", org_id="org-alpha")
    resp_a = client.post(
        "/api/v1/config/vault/credentials",
        json={"provider": "claude", "secret": "sk-ant-alpha-new-111111"},
        headers=headers_alpha,
    )
    assert resp_a.status_code == 200

    # Org Beta writes claude key
    headers_beta = make_headers("beta_admin", org_id="org-beta")
    resp_b = client.post(
        "/api/v1/config/vault/credentials",
        json={"provider": "claude", "secret": "sk-ant-beta-new-222222"},
        headers=headers_beta,
    )
    assert resp_b.status_code == 200

    # Check vault status in both orgs
    status_alpha = client.get("/api/v1/config/vault/status", headers=headers_alpha).json()["providers"]
    status_beta = client.get("/api/v1/config/vault/status", headers=headers_beta).json()["providers"]

    assert status_alpha["claude"]["masked_preview"] != status_beta["claude"]["masked_preview"]
    assert "sk-a" in status_alpha["claude"]["masked_preview"]
    assert "sk-a" in status_beta["claude"]["masked_preview"]


# ── Scenario 26: Missing organization_id Fails Closed for store_secret ─────────
def test_26_missing_organization_id_fails_closed():
    """Task 7.8: store_secret raises ValueError when organization_id is None/empty."""
    db = SessionLocal()
    try:
        # Tenant user calling without organization_id
        with pytest.raises(ValueError, match="(organization_id is mandatory|Authenticated user operation|Active, validated TenantContext)"):
            vault.store_secret(db, provider="gemini", secret="AIzaSy-MissingOrg-Test", user="user:101")

        # Explicitly empty organization_id
        with pytest.raises(ValueError, match="(organization_id is mandatory|Active, validated TenantContext)"):
            vault.store_secret(db, provider="gemini", secret="AIzaSy-EmptyOrg-Test", user="vault_admin", organization_id="")

        # Missing organization_id with system user fails closed
        with pytest.raises(ValueError, match="(organization_id is mandatory|Active, validated TenantContext)"):
            vault.store_secret(db, provider="gemini", secret="AIzaSy-DefaultSystem-Test", user="system", organization_id=None)
    finally:
        db.close()


# ── Scenario 27: Trusted Recovery Workflow Explicitly Supported ────────────────
def test_27_trusted_recovery_workflow_supported(monkeypatch):
    """Task 7.9: Offline recovery CLI store_secret_recovery stores under explicit LEGACY_ORG_ID."""
    import os
    from app.cli import vault_recovery

    legacy_org_id = getattr(models, "LEGACY_ORG_ID", "00000000-0000-4000-8000-000000000001")
    monkeypatch.setattr(vault_recovery, "_policy_uids_loader", lambda: {os.geteuid()})

    db = SessionLocal()
    try:
        if not db.query(models.Organization).filter(models.Organization.id == legacy_org_id).first():
            db.add(models.Organization(id=legacy_org_id, slug="legacy-recovery-org", name="Legacy Recovery Org", status="active"))
            db.commit()

        with vault_recovery.authorized_vault_recovery(
            reason="Task 7.9 single-org recovery credential restore",
            scope=vault_recovery.RECOVERY_SCOPE_SINGLE_ORG_MAINTENANCE,
            target_organization_id=legacy_org_id,
        ):
            cred = vault_recovery.store_secret_recovery(
                db=db,
                provider="ollama",
                secret="ollama-internal-recovery-key-12345",
                organization_id=legacy_org_id,
            )
        assert cred.organization_id == legacy_org_id
        assert cred.provider == "ollama"
        assert cred.masked_preview != ""
    finally:
        db.close()


# ── Scenario 28: POST /config/update Credential Tenant Authorization ───────────
def test_28_config_update_credential_tenant_authorization(client):
    """Task 7.10: /config/update cannot write tenant credentials without valid tenant authorization."""
    # 1. Platform admin only (no org context) sending keys is rejected with 400
    token_platform = security.create_access_token(data={"sub": "platform_admin_only"})
    resp_no_org = client.post(
        "/api/v1/config/update",
        json={"geminiKey": "AIzaSy-UnscopedAttempt-999"},
        headers={"Authorization": f"Bearer {token_platform}"},
    )
    assert resp_no_org.status_code == 400, resp_no_org.text
    assert "TENANT_SELECTION_REQUIRED" in resp_no_org.json()["detail"]

    # 2. Platform settings WITHOUT keys by platform admin succeed
    resp_plat_ok = client.post(
        "/api/v1/config/update",
        json={"geminiModel": "gemini-2.0-flash"},
        headers={"Authorization": f"Bearer {token_platform}"},
    )
    assert resp_plat_ok.status_code == 200, resp_plat_ok.text

    # 3. Authorized Org Admin sending keys with X-Organization-ID succeeds
    token_admin = security.create_access_token(data={"sub": "org_sys_admin"})
    resp_auth_ok = client.post(
        "/api/v1/config/update",
        json={"geminiKey": "AIzaSy-AuthorizedUpdate-777"},
        headers={"Authorization": f"Bearer {token_admin}", "X-Organization-ID": "org-alpha"},
    )
    assert resp_auth_ok.status_code == 200, resp_auth_ok.text


# ── Scenario 29: GET /config/current Safe Fallback Verification ────────────────
def test_29_config_current_safe_fallback(client):
    """Task 7.11: /config/current does not expose metadata for inactive or unauthorized orgs."""
    # 1. Suspended membership user gets empty vault status
    token_susp = security.create_access_token(data={"sub": "vault_suspended"})
    resp_susp = client.get("/api/v1/config/current", headers={"Authorization": f"Bearer {token_susp}"})
    assert resp_susp.status_code == 200
    assert resp_susp.json()["virustotalKeyConfigured"] is False
    assert resp_susp.json()["virustotalKeyMasked"] == ""

    # 2. Analyst role user (lacks vault:metadata:read) gets empty vault status
    token_analyst = security.create_access_token(data={"sub": "vault_analyst"})
    resp_analyst = client.get("/api/v1/config/current", headers={"Authorization": f"Bearer {token_analyst}"})
    assert resp_analyst.status_code == 200
    assert resp_analyst.json()["virustotalKeyConfigured"] is False
    assert resp_analyst.json()["virustotalKeyMasked"] == ""


# ── Scenario 30: DELETE /vault/credentials Requires Owner ─────────────────────
def test_30_delete_vault_credential_requires_owner(client):
    """Task 7: DELETE /vault/credentials requires vault:secret:delete (Owner only)."""
    # 1. Analyst is forbidden
    headers_analyst = make_headers("vault_analyst", org_id="org-alpha")
    resp_an = client.delete("/api/v1/config/vault/credentials/claude", headers=headers_analyst)
    assert resp_an.status_code == 403

    # 2. Admin is forbidden (vault:secret:delete is owner-only)
    headers_admin = make_headers("vault_admin", org_id="org-alpha")
    resp_adm = client.delete("/api/v1/config/vault/credentials/claude", headers=headers_admin)
    assert resp_adm.status_code == 403

    # 3. Owner succeeds
    headers_owner = make_headers("vault_owner", org_id="org-alpha")
    resp_own = client.delete("/api/v1/config/vault/credentials/claude", headers=headers_owner)
    assert resp_own.status_code == 200
    assert resp_own.json()["status"] == "success"


# ── Scenario 31: store_secret Tenant Identity Mismatch (Batch 3.1R.2.1 Task 3) ──
def test_31_store_secret_ambient_identity_mismatch():
    """Task 3: Caller user_id must match active ambient TenantContext user_id."""
    from app.core.tenant_context import TenantContext, ContextLifecycle, current_tenant_ctx
    lifecycle = ContextLifecycle(context_type="request")
    ctx = TenantContext(
        user_id=101,
        username="vault_owner",
        organization_id="org-alpha",
        workspace_id=None,
        organization_role="owner",
        workspace_role=None,
        request_id="test-req-31",
        scope="organization",
        lifecycle=lifecycle,
    )
    token = current_tenant_ctx.set(ctx)
    db = SessionLocal()
    try:
        # Caller user:102 (mismatch with ctx.user_id=101) calling without explicit org_id fails closed
        with pytest.raises(ValueError, match="Tenant identity mismatch"):
            vault.store_secret(
                db=db,
                provider="gemini",
                secret="AIzaSy-MismatchSecret-111",
                user="user:102",
                organization_id=None,
            )
    finally:
        db.close()
        lifecycle.close()
        current_tenant_ctx.reset(token)


# ── Scenario 32: Explicit Organization ID Cross-Tenant Mismatch Fails Closed ─
def test_32_explicit_organization_id_mismatch_fails_closed():
    """Batch 3.1R.2.2: Explicit organization_id differing from ambient Context fails closed."""
    from app.core.tenant_context import TenantContext, ContextLifecycle, current_tenant_ctx
    lifecycle = ContextLifecycle(context_type="request")
    ctx = TenantContext(
        user_id=101,
        username="vault_owner",
        organization_id="org-alpha",
        workspace_id=None,
        organization_role="owner",
        workspace_role=None,
        request_id="test-req-32",
        scope="organization",
        lifecycle=lifecycle,
    )
    token = current_tenant_ctx.set(ctx)
    db = SessionLocal()
    try:
        # Cross-tenant mismatch fails closed
        with pytest.raises(ValueError, match="Cross-tenant mismatch"):
            vault.store_secret(
                db=db,
                provider="gemini",
                secret="AIzaSy-ExplicitBeta-222",
                user="user:101",
                organization_id="org-beta",
            )
        # Matching explicit organization_id succeeds
        cred = vault.store_secret(
            db=db,
            provider="gemini",
            secret="AIzaSy-ExplicitAlpha-333",
            user="user:101",
            organization_id="org-alpha",
        )
        assert cred.organization_id == "org-alpha"
    finally:
        db.close()
        lifecycle.close()
        current_tenant_ctx.reset(token)


# ── Scenario 33: ContextVar Lifecycle Cleanup in config/update (Task 4) ────────
def test_33_config_update_contextvar_cleanup(client):
    """Task 4: ContextVar is strictly reset after successful or failed /config/update."""
    from app.core.tenant_context import current_tenant_ctx
    assert current_tenant_ctx.get(None) is None

    # 1. Failed request (missing org selection)
    token_platform = security.create_access_token(data={"sub": "platform_admin_only"})
    client.post(
        "/api/v1/config/update",
        json={"claudeKey": "sk-ant-test-unscoped-key"},
        headers={"Authorization": f"Bearer {token_platform}"},
    )
    assert current_tenant_ctx.get(None) is None

    # 2. Successful request with valid org header
    token_admin = security.create_access_token(data={"sub": "org_sys_admin"})
    resp_ok = client.post(
        "/api/v1/config/update",
        json={"claudeKey": "sk-ant-test-valid-cleanup"},
        headers={"Authorization": f"Bearer {token_admin}", "X-Organization-ID": "org-alpha"},
    )
    assert resp_ok.status_code == 200
    assert current_tenant_ctx.get(None) is None

    # 3. Platform-only update (no secrets)
    resp_plat = client.post(
        "/api/v1/config/update",
        json={"geminiModel": "gemini-2.0-flash"},
        headers={"Authorization": f"Bearer {token_platform}"},
    )
    assert resp_plat.status_code == 200
    assert current_tenant_ctx.get(None) is None


# ── Scenario 34: Mixed Payload Atomicity & Order (Task 5) ─────────────────────
def test_34_mixed_payload_atomicity_and_fail_first(client):
    """Task 5: Mixed payload fails closed before modifying platform settings if credential check fails."""
    from app.core import config
    orig_model = config.GEMINI_MODEL_NAME

    token_platform = security.create_access_token(data={"sub": "platform_admin_only"})
    resp = client.post(
        "/api/v1/config/update",
        json={
            "geminiModel": "malicious-unscoped-model-name",
            "geminiKey": "AIzaSy-UnscopedKey-333",
        },
        headers={"Authorization": f"Bearer {token_platform}"},
    )
    assert resp.status_code == 400
    assert "TENANT_SELECTION_REQUIRED" in resp.json()["detail"]
    # Verify platform setting was NOT updated
    assert config.GEMINI_MODEL_NAME == orig_model


# ── Scenario 35: Response Never Exposes Raw Secret Values (Task 5) ─────────────
def test_35_response_never_exposes_raw_secrets(client):
    """Task 5: /config/update and /vault/credentials responses never echo raw secret."""
    raw_secret = "AIzaSy-SuperSecretValueToNeverLeak-999"
    token_admin = security.create_access_token(data={"sub": "org_sys_admin"})

    # 1. POST /config/update
    resp_update = client.post(
        "/api/v1/config/update",
        json={"geminiKey": raw_secret},
        headers={"Authorization": f"Bearer {token_admin}", "X-Organization-ID": "org-alpha"},
    )
    assert resp_update.status_code == 200
    assert raw_secret not in resp_update.text

    # 2. POST /vault/credentials
    headers_owner = make_headers("vault_owner", org_id="org-alpha")
    resp_cred = client.post(
        "/api/v1/config/vault/credentials",
        json={"provider": "grok", "secret": raw_secret},
        headers=headers_owner,
    )
    assert resp_cred.status_code == 200
    assert raw_secret not in resp_cred.text
    assert resp_cred.json()["masked_preview"] != raw_secret


# ── Scenario 36: Tenant Alpha Context Cannot Write to Tenant Beta (Task 4.1) ──
def test_36_cross_tenant_mismatch_write_rejected():
    """Task 4.1: Tenant Alpha ambient context cannot write to Tenant Beta via explicit organization_id."""
    db = SessionLocal()
    from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx
    lifecycle = ContextLifecycle(context_type="test")
    ctx = TenantContext(
        user_id=101,
        username="alpha_user",
        organization_id="org-alpha",
        workspace_id=None,
        organization_role="admin",
        workspace_role=None,
        scope="organization",
        lifecycle=lifecycle,
    )
    token = current_tenant_ctx.set(ctx)
    try:
        # Pre-count records in org-beta
        count_beta_before = db.query(models.VaultCredential).filter(
            models.VaultCredential.organization_id == "org-beta",
            models.VaultCredential.provider == "claude"
        ).count()

        with pytest.raises(ValueError, match="Cross-tenant mismatch"):
            vault.store_secret(
                db=db,
                provider="claude",
                secret="sk-ant-mismatch-key-attempt",
                user="user:101",
                organization_id="org-beta",
            )

        # Verify DB is unchanged
        count_beta_after = db.query(models.VaultCredential).filter(
            models.VaultCredential.organization_id == "org-beta",
            models.VaultCredential.provider == "claude"
        ).count()
        assert count_beta_after == count_beta_before
    finally:
        lifecycle.close()
        current_tenant_ctx.reset(token)
        db.close()


# ── Scenario 37: Tenant Alpha Context Cannot Delete Tenant Beta (Task 4.2) ────
def test_37_cross_tenant_mismatch_delete_rejected():
    """Task 4.2: Tenant Alpha ambient context cannot delete Tenant Beta credentials."""
    db = SessionLocal()
    from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx
    # First seed a credential in org-beta via explicit system write under org-beta context
    lifecycle_seed = ContextLifecycle(context_type="test")
    ctx_seed = TenantContext(
        user_id=202,
        username="beta_admin",
        organization_id="org-beta",
        workspace_id=None,
        organization_role="owner",
        workspace_role=None,
        scope="organization",
        lifecycle=lifecycle_seed,
    )
    token_seed = current_tenant_ctx.set(ctx_seed)
    try:
        vault.store_secret(db=db, provider="grok", secret="xai-grok-beta-valid", user="system", organization_id="org-beta")
    finally:
        lifecycle_seed.close(reason="test_done")
        current_tenant_ctx.reset(token_seed)

    beta_cred = db.query(models.VaultCredential).filter(
        models.VaultCredential.organization_id == "org-beta",
        models.VaultCredential.provider == "grok"
    ).first()
    assert beta_cred is not None

    lifecycle = ContextLifecycle(context_type="test")
    ctx = TenantContext(
        user_id=101,
        username="alpha_user",
        organization_id="org-alpha",
        workspace_id=None,
        organization_role="admin",
        workspace_role=None,
        scope="organization",
        lifecycle=lifecycle,
    )
    token = current_tenant_ctx.set(ctx)
    try:
        with pytest.raises(ValueError, match="Cross-tenant mismatch"):
            vault.delete_secret(
                db=db,
                provider="grok",
                user="user:101",
                organization_id="org-beta",
            )

        # Verify org-beta credential still exists untouched
        cred_still_there = db.query(models.VaultCredential).filter(
            models.VaultCredential.organization_id == "org-beta",
            models.VaultCredential.provider == "grok"
        ).first()
        assert cred_still_there is not None
    finally:
        lifecycle.close()
        current_tenant_ctx.reset(token)
        # Cleanup
        db.delete(beta_cred)
        db.commit()
        db.close()


# ── Scenario 38: Mismatched User Identity Cannot Use Ambient Context (Task 4.3)
def test_38_mismatched_user_identity_fails_closed():
    """Task 4.3: Mismatched caller user identity cannot hijack ambient TenantContext."""
    db = SessionLocal()
    from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx
    lifecycle = ContextLifecycle(context_type="test")
    ctx = TenantContext(
        user_id=101,
        username="alpha_user",
        organization_id="org-alpha",
        workspace_id=None,
        organization_role="admin",
        workspace_role=None,
        scope="organization",
        lifecycle=lifecycle,
    )
    token = current_tenant_ctx.set(ctx)
    try:
        # store_secret with mismatched user
        with pytest.raises(ValueError, match="Tenant identity mismatch"):
            vault.store_secret(
                db=db,
                provider="gemini",
                secret="AIzaSy-HijackAttempt",
                user="user:102",
            )

        # delete_secret with mismatched user
        with pytest.raises(ValueError, match="Tenant identity mismatch"):
            vault.delete_secret(
                db=db,
                provider="gemini",
                user="user:102",
            )
    finally:
        lifecycle.close()
        current_tenant_ctx.reset(token)
        db.close()


# ── Scenario 39: Invalid or Expired Context Fails Closed (Task 4.4) ────────────
def test_39_invalid_or_expired_context_fails_closed():
    """Task 4.4: Expired or inactive TenantContext fails closed without unscoped fallback."""
    db = SessionLocal()
    from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx
    lifecycle = ContextLifecycle(context_type="test")
    ctx = TenantContext(
        user_id=101,
        username="alpha_user",
        organization_id="org-alpha",
        workspace_id=None,
        organization_role="admin",
        workspace_role=None,
        scope="organization",
        lifecycle=lifecycle,
    )
    token = current_tenant_ctx.set(ctx)
    # Expire/close the lifecycle
    lifecycle.close(reason="token_expired")
    assert not ctx.is_valid

    try:
        # Authenticated user call with expired context fails
        with pytest.raises(ValueError):
            vault.store_secret(
                db=db,
                provider="gemini",
                secret="AIzaSy-ExpiredContextSecret",
                user="user:101",
            )

        # Default system call without org_id also fails closed
        with pytest.raises(ValueError, match="(organization_id is mandatory|Active, validated TenantContext)"):
            vault.store_secret(
                db=db,
                provider="gemini",
                secret="AIzaSy-ExpiredContextSecret",
                user="system",
            )
    finally:
        current_tenant_ctx.reset(token)
        db.close()


# ── Scenario 40: Missing organization_id with Default System Fails Closed (Task 4.5)
def test_40_missing_org_with_default_system_fails_closed():
    """Task 4.5: Missing organization_id with default user='system' does NOT silently enter legacy write path."""
    db = SessionLocal()
    try:
        # store_secret with user="system" and no organization_id
        with pytest.raises(ValueError, match="(organization_id is mandatory|Active, validated TenantContext)"):
            vault.store_secret(
                db=db,
                provider="virustotal",
                secret="vt-system-unscoped-attempt-999",
                user="system",
                organization_id=None,
            )

        # delete_secret with user="system" and no organization_id
        with pytest.raises(ValueError, match="(organization_id is mandatory|Active, validated TenantContext)"):
            vault.delete_secret(
                db=db,
                provider="virustotal",
                user="system",
                organization_id=None,
            )
    finally:
        db.close()


# ── Scenario 41: Internal Recovery Tools Still Functional (Task 4.6) ───────────
def test_41_internal_recovery_tools_functional(monkeypatch):
    """Task 4.6: Offline recovery CLI helpers store, retrieve, and delete under explicit org safely."""
    import os
    from app.cli import vault_recovery

    legacy_org_id = models.LEGACY_ORG_ID
    monkeypatch.setattr(vault_recovery, "_policy_uids_loader", lambda: {os.geteuid()})

    db = SessionLocal()
    try:
        if not db.query(models.Organization).filter(models.Organization.id == legacy_org_id).first():
            db.add(models.Organization(id=legacy_org_id, slug="legacy-recovery-org", name="Legacy Recovery Org", status="active"))
            db.commit()

        with vault_recovery.authorized_vault_recovery(
            reason="Task 4.6 platform disaster recovery maintenance",
            scope=vault_recovery.RECOVERY_SCOPE_SINGLE_ORG_MAINTENANCE,
            target_organization_id=legacy_org_id,
        ):
            cred = vault_recovery.store_secret_recovery(
                db=db,
                provider="openrouter",
                secret="sk-or-recovery-valid-key",
                organization_id=legacy_org_id,
            )
            assert cred is not None
            assert cred.organization_id == legacy_org_id
            assert cred.provider == "openrouter"

            # Verify retrieval via recovery helper
            val = vault_recovery.retrieve_secret_recovery(
                db,
                "openrouter",
                organization_id=legacy_org_id,
            )
            assert val == "sk-or-recovery-valid-key"

            # Verify deletion via recovery helper
            deleted = vault_recovery.delete_secret_recovery(
                db,
                "openrouter",
                organization_id=legacy_org_id,
            )
            assert deleted is True

        # Verify gone
        cred_check = db.query(models.VaultCredential).filter(
            models.VaultCredential.organization_id == legacy_org_id,
            models.VaultCredential.provider == "openrouter",
        ).first()
        assert cred_check is None
    finally:
        db.close()


# ── Scenario 42: Existing Owner/Admin Writes Remain Functional (Task 4.7) ─────
def test_42_existing_owner_admin_writes_functional(client):
    """Task 4.7: Owner and Admin credential writes remain functional through API routes."""
    headers_owner = make_headers("vault_owner", org_id="org-alpha")
    resp_owner = client.post(
        "/api/v1/config/vault/credentials",
        json={"provider": "virustotal", "secret": "vt-owner-valid-key-111"},
        headers=headers_owner,
    )
    assert resp_owner.status_code == 200
    assert resp_owner.json()["provider"] == "virustotal"

    # Admin write via /config/update
    token_admin = security.create_access_token(data={"sub": "org_sys_admin"})
    resp_admin = client.post(
        "/api/v1/config/update",
        json={"claudeKey": "sk-ant-admin-valid-key-222"},
        headers={"Authorization": f"Bearer {token_admin}", "X-Organization-ID": "org-alpha"},
    )
    assert resp_admin.status_code == 200


# ── Scenario 43: Analyst and Unauthorized Users Denied (Task 4.8) ────
def test_43_analyst_and_unauthorized_users_denied(client):
    """Task 4.8: Analyst and unauthorized users remain denied on Vault mutation routes."""
    headers_analyst = make_headers("vault_analyst", org_id="org-alpha")

    # Analyst POST credential denied (403)
    resp_post = client.post(
        "/api/v1/config/vault/credentials",
        json={"provider": "virustotal", "secret": "vt-analyst-forbidden-key"},
        headers=headers_analyst,
    )
    assert resp_post.status_code == 403
    assert "PERMISSION_DENIED" in resp_post.json()["detail"]

    # Analyst DELETE credential denied (403)
    resp_del = client.delete(
        "/api/v1/config/vault/credentials/virustotal",
        headers=headers_analyst,
    )
    assert resp_del.status_code == 403
    assert "PERMISSION_DENIED" in resp_del.json()["detail"]

    # Unauthorized user denied (401)
    resp_anon = client.post(
        "/api/v1/config/vault/credentials",
        json={"provider": "virustotal", "secret": "vt-anon-key"},
    )
    assert resp_anon.status_code == 401


# ── Scenario 44: Context with None user_id Fails Closed for Authenticated Caller (Batch 3.1R.2.3 Task A) ────
def test_44_context_with_none_user_id_fails_closed():
    """Task A: Caller user='user:101' fails closed when active TenantContext has user_id=None."""
    db = SessionLocal()
    from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx

    lifecycle = ContextLifecycle(context_type="test")
    # Ambient context with user_id=None (e.g. system/daemon context)
    ctx = TenantContext(
        user_id=None,
        username="system_daemon",
        organization_id="org-alpha",
        workspace_id=None,
        organization_role="admin",
        workspace_role=None,
        scope="organization",
        lifecycle=lifecycle,
    )
    token = current_tenant_ctx.set(ctx)
    try:
        # store_secret with user="user:101" must fail closed because context has no user_id
        with pytest.raises(ValueError, match=r"Tenant identity mismatch: ambient context user \(None\) does not match caller user \(101\)"):
            vault.store_secret(
                db=db,
                provider="gemini",
                secret="AIzaSy-NoneUserId-Test",
                user="user:101",
                organization_id="org-alpha",
            )

        # delete_secret with user="user:101" must also fail closed
        with pytest.raises(ValueError, match=r"Tenant identity mismatch: ambient context user \(None\) does not match caller user \(101\)"):
            vault.delete_secret(
                db=db,
                provider="gemini",
                user="user:101",
                organization_id="org-alpha",
            )
    finally:
        lifecycle.close(reason="test_done")
        current_tenant_ctx.reset(token)
        db.close()


# ── Scenario 45: Context-Free System Call with Explicit Org Rejected (Batch 3.1R.2.3 Task B) ────
def test_45_context_free_system_call_with_explicit_org_rejected():
    """Task B: Context-free user='system' call with explicit organization_id fails closed."""
    db = SessionLocal()
    from app.core.tenant_context import current_tenant_ctx

    # Ensure no ambient TenantContext is active
    assert current_tenant_ctx.get() is None

    try:
        # Unscoped context-free store_secret must fail closed even with explicit organization_id
        with pytest.raises(ValueError, match="Active, validated TenantContext is required for store_secret; unscoped write rejected"):
            vault.store_secret(
                db=db,
                provider="virustotal",
                secret="vt-context-free-forged-999",
                user="system",
                organization_id="org-victim",
            )

        # Unscoped context-free delete_secret must fail closed even with explicit organization_id
        with pytest.raises(ValueError, match="Active, validated TenantContext is required for delete_secret; unscoped deletion rejected"):
            vault.delete_secret(
                db=db,
                provider="virustotal",
                user="system",
                organization_id="org-victim",
            )
    finally:
        db.close()




