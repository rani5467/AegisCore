"""
AegisCore Phase 3B.2.1 TenantContext & Membership Verification P0 Test Suite.

Validates the complete 29-requirement security test contract on a disposable database:
1. Valid explicit Organization + Workspace selection.
2. Valid Organization-only context.
3. Explicit unauthorized Organization selector denied (403).
4. Explicit unauthorized Workspace selector denied (403).
5. Workspace belonging to a different Organization denied (403).
6. Inactive User denied (403).
7. Suspended OrganizationMembership denied (403).
8. Missing OrganizationMembership denied (403).
9. Missing WorkspaceMembership denied (403).
10. Archived Organization denied (403).
11. Archived Workspace denied (403).
12. Valid persisted defaults accepted after database verification.
13. Invalid or stale default Organization rejected (403).
14. Invalid or stale default Workspace rejected (403).
15. Workspace default belonging to a different selected Organization rejected (403).
16. Organization owner without WorkspaceMembership denied from workspace-required context (403).
17. Legacy platform admin without tenant membership denied from workspace context (403).
18. No fallback to legacy UUIDs (400).
19. Context reset after successful request.
20. Context reset after exception.
21. Concurrent async requests/tasks with alternating tenants do not leak context.
22. Missing required workspace selection rejected (400).
23. Request cancellation / lifecycle cleanup verification.
24. TenantContext dataclass immutability (frozen dataclass).
25. Child asyncio task cannot use inherited stale TenantContext as authorization.
26. Background execution context database revalidation and independent lifecycle.
27. require_workspace successful resolution and previous ContextVar state restoration.
28. require_workspace cleanup after endpoint exception.
29. require_workspace cleanup after task cancellation.
30. Architectural test: deps.py and tenant_context.py do not expose generic set_tenant_context helper.
31. Security invariant: application code validated getter enforces lifecycle over raw ContextVar.
32. Test-local scoped context helper lifecycle safety & child task invalidation upon scope closure.
33. Captured stale TenantContext reference rejected by validated security execution paths.
"""

import asyncio
from contextlib import asynccontextmanager, contextmanager
import os
import uuid
from typing import AsyncGenerator, Generator

import pytest
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.api.auth import get_current_user
from app.core.tenant_context import (
    ContextLifecycle,
    TenantContext,
    background_tenant_context,
    current_tenant_ctx,
    get_current_tenant_context,
    get_tenant_context,
    get_validated_tenant_context,
    require_organization,
    require_workspace,
    resolve_tenant_context,
)
from app.db import models
from app.db.session import get_db

# ── Test-Local Scope Helper ──────────────────────────────────────────────────

@contextmanager
def _test_scoped_tenant_context(ctx: TenantContext) -> Generator[TenantContext, None, None]:
    """
    Test-only fixture helper for binding a TenantContext within unit tests.
    Strictly local to test suite. Not part of application code or authorization APIs.
    Guarantees lifecycle closure on exit so child tasks cannot reuse context.
    """
    token = current_tenant_ctx.set(ctx)
    try:
        yield ctx
    finally:
        ctx.lifecycle.close(reason="test_scope_closed")
        current_tenant_ctx.reset(token)

# ── Disposable In-Memory Database Fixture ─────────────────────────────────────

@pytest.fixture(scope="function")
def db_session() -> Generator[Session, None, None]:
    """Provides a pristine, disposable SQLite in-memory database per test."""
    test_db_url = "sqlite:///:memory:"
    engine = create_engine(
        test_db_url,
        connect_args={"check_same_thread": False},
    )
    models.Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        models.Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture(scope="function")
def seed_data(db_session: Session):
    """Seeds canonical multi-tenant topology for testing."""
    # ── Organizations ──
    org1 = models.Organization(
        id="11111111-1111-4111-8111-111111111111",
        slug="org-alpha",
        name="Organization Alpha",
        status="active",
        plan="enterprise",
        max_workspaces=10,
        max_users=50,
        features={},
        is_archived=False,
    )
    org2 = models.Organization(
        id="22222222-2222-4222-8222-222222222222",
        slug="org-beta",
        name="Organization Beta",
        status="active",
        plan="standard",
        max_workspaces=5,
        max_users=20,
        features={},
        is_archived=False,
    )
    org_archived = models.Organization(
        id="33333333-3333-4333-8333-333333333333",
        slug="org-archived",
        name="Archived Org",
        status="active",
        plan="standard",
        max_workspaces=5,
        max_users=20,
        features={},
        is_archived=True,
    )
    org_suspended = models.Organization(
        id="44444444-4444-4444-8444-444444444444",
        slug="org-suspended",
        name="Suspended Org",
        status="suspended",
        plan="standard",
        max_workspaces=5,
        max_users=20,
        features={},
        is_archived=False,
    )
    db_session.add_all([org1, org2, org_archived, org_suspended])
    db_session.commit()

    # ── Workspaces ──
    ws1 = models.Workspace(
        id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        organization_id=org1.id,
        slug="ws-alpha-prod",
        name="Alpha Prod",
        description="Production Workspace",
        environment="production",
        target_whitelist=["10.0.0.0/24"],
        is_archived=False,
    )
    ws2 = models.Workspace(
        id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        organization_id=org2.id,
        slug="ws-beta-staging",
        name="Beta Staging",
        description="Staging Workspace",
        environment="staging",
        target_whitelist=["192.168.1.0/24"],
        is_archived=False,
    )
    ws_archived = models.Workspace(
        id="cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        organization_id=org1.id,
        slug="ws-alpha-archived",
        name="Alpha Archived",
        description="Archived Workspace",
        environment="development",
        target_whitelist=[],
        is_archived=True,
    )
    db_session.add_all([ws1, ws2, ws_archived])
    db_session.commit()

    # ── Users ──
    user1 = models.User(
        id=1,
        username="alice",
        role="analyst",
        is_active=True,
        default_org_id=org1.id,
        default_ws_id=ws1.id,
    )
    user2 = models.User(
        id=2,
        username="bob",
        role="analyst",
        is_active=True,
        default_org_id=None,
        default_ws_id=None,
    )
    user3 = models.User(
        id=3,
        username="charlie",
        role="analyst",
        is_active=False,
        default_org_id=org1.id,
        default_ws_id=ws1.id,
    )
    user4 = models.User(
        id=4,
        username="diana_owner",
        role="analyst",
        is_active=True,
        default_org_id=org1.id,
        default_ws_id=None,
    )
    user5 = models.User(
        id=5,
        username="superadmin",
        role="admin",
        is_active=True,
        default_org_id=None,
        default_ws_id=None,
    )
    user6 = models.User(
        id=6,
        username="frank_suspended",
        role="analyst",
        is_active=True,
        default_org_id=org1.id,
        default_ws_id=ws1.id,
    )
    user7 = models.User(
        id=7,
        username="george_mismatched",
        role="analyst",
        is_active=True,
        default_org_id=org1.id,
        default_ws_id=ws2.id,
    )
    db_session.add_all([user1, user2, user3, user4, user5, user6, user7])
    db_session.commit()

    # ── Memberships ──
    om_alice = models.OrganizationMembership(
        id=1,
        user_id=user1.id,
        organization_id=org1.id,
        role="member",
        status="active",
    )
    wm_alice = models.WorkspaceMembership(
        id=1,
        user_id=user1.id,
        workspace_id=ws1.id,
        role="analyst",
    )

    om_bob = models.OrganizationMembership(
        id=2,
        user_id=user2.id,
        organization_id=org2.id,
        role="member",
        status="active",
    )
    wm_bob = models.WorkspaceMembership(
        id=2,
        user_id=user2.id,
        workspace_id=ws2.id,
        role="operator",
    )

    om_diana = models.OrganizationMembership(
        id=3,
        user_id=user4.id,
        organization_id=org1.id,
        role="owner",
        status="active",
    )

    om_frank = models.OrganizationMembership(
        id=4,
        user_id=user6.id,
        organization_id=org1.id,
        role="member",
        status="suspended",
    )
    wm_frank = models.WorkspaceMembership(
        id=3,
        user_id=user6.id,
        workspace_id=ws1.id,
        role="analyst",
    )

    om_george_org1 = models.OrganizationMembership(
        id=5,
        user_id=user7.id,
        organization_id=org1.id,
        role="member",
        status="active",
    )
    om_george_org2 = models.OrganizationMembership(
        id=6,
        user_id=user7.id,
        organization_id=org2.id,
        role="member",
        status="active",
    )
    wm_george_ws2 = models.WorkspaceMembership(
        id=4,
        user_id=user7.id,
        workspace_id=ws2.id,
        role="analyst",
    )

    db_session.add_all([
        om_alice, wm_alice,
        om_bob, wm_bob,
        om_diana,
        om_frank, wm_frank,
        om_george_org1, om_george_org2, wm_george_ws2,
    ])
    db_session.commit()

    return {
        "org1": org1,
        "org2": org2,
        "org_archived": org_archived,
        "org_suspended": org_suspended,
        "ws1": ws1,
        "ws2": ws2,
        "ws_archived": ws_archived,
        "user1": user1,
        "user2": user2,
        "user3": user3,
        "user4": user4,
        "user5": user5,
        "user6": user6,
        "user7": user7,
    }


# ── TEST SUITE ───────────────────────────────────────────────────────────────

def test_01_valid_explicit_org_and_ws_selection(db_session: Session, seed_data: dict):
    """Test 1: Valid explicit Organization + Workspace selection."""
    user = seed_data["user1"]
    org = seed_data["org1"]
    ws = seed_data["ws1"]

    ctx = resolve_tenant_context(
        db=db_session,
        current_user=user,
        org_selector=org.id,
        ws_selector=ws.id,
        request_id="req-101",
    )
    assert ctx.user_id == user.id
    assert ctx.organization_id == org.id
    assert ctx.workspace_id == ws.id
    assert ctx.organization_role == "member"
    assert ctx.workspace_role == "analyst"
    assert ctx.scope == "workspace"
    assert ctx.is_workspace_scoped is True
    assert ctx.is_organization_scoped is True
    assert ctx.request_id == "req-101"
    assert ctx.is_valid is True


def test_02_valid_organization_only_context(db_session: Session, seed_data: dict):
    """Test 2: Valid Organization-only context."""
    user = seed_data["user1"]
    org = seed_data["org1"]

    ctx = resolve_tenant_context(
        db=db_session,
        current_user=user,
        org_selector=org.id,
        ws_selector=None,
    )
    assert ctx.user_id == user.id
    assert ctx.organization_id == org.id
    assert ctx.workspace_id is None
    assert ctx.workspace_role is None
    assert ctx.organization_role == "member"
    assert ctx.scope == "organization"
    assert ctx.is_workspace_scoped is False
    assert ctx.is_organization_scoped is True


def test_03_explicit_unauthorized_org_selector_denied(db_session: Session, seed_data: dict):
    """Test 3: Explicit unauthorized Organization selector denied."""
    user = seed_data["user1"]
    org2 = seed_data["org2"]  # Alice has no membership in Org 2

    with pytest.raises(HTTPException) as exc_info:
        resolve_tenant_context(
            db=db_session,
            current_user=user,
            org_selector=org2.id,
        )
    assert exc_info.value.status_code == 403
    assert "Unauthorized organization selection" in exc_info.value.detail


def test_04_explicit_unauthorized_workspace_selector_denied(db_session: Session, seed_data: dict):
    """Test 4: Explicit unauthorized Workspace selector denied."""
    user = seed_data["user1"]
    ws2 = seed_data["ws2"]  # Alice has no membership in WS 2

    with pytest.raises(HTTPException) as exc_info:
        resolve_tenant_context(
            db=db_session,
            current_user=user,
            ws_selector=ws2.id,
        )
    assert exc_info.value.status_code == 403
    assert "Unauthorized workspace selection" in exc_info.value.detail


def test_05_workspace_belonging_to_different_org_denied(db_session: Session, seed_data: dict):
    """Test 5: Workspace belonging to a different Organization denied."""
    user = seed_data["user7"]  # Member of Org 1, Org 2, and WS 2 (which belongs to Org 2)
    org1 = seed_data["org1"]
    ws2 = seed_data["ws2"]     # Belongs to Org 2

    with pytest.raises(HTTPException) as exc_info:
        resolve_tenant_context(
            db=db_session,
            current_user=user,
            org_selector=org1.id,
            ws_selector=ws2.id,
        )
    assert exc_info.value.status_code == 403
    assert "Workspace does not belong to selected organization" in exc_info.value.detail


def test_06_inactive_user_denied(db_session: Session, seed_data: dict):
    """Test 6: Inactive User denied."""
    inactive_user = seed_data["user3"]
    org1 = seed_data["org1"]

    with pytest.raises(HTTPException) as exc_info:
        resolve_tenant_context(
            db=db_session,
            current_user=inactive_user,
            org_selector=org1.id,
        )
    assert exc_info.value.status_code == 403
    assert "Inactive user account" in exc_info.value.detail


def test_07_suspended_organization_membership_denied(db_session: Session, seed_data: dict):
    """Test 7: Suspended OrganizationMembership denied."""
    user6 = seed_data["user6"]  # Suspended membership in Org 1
    org1 = seed_data["org1"]
    ws1 = seed_data["ws1"]

    with pytest.raises(HTTPException) as exc_info:
        resolve_tenant_context(
            db=db_session,
            current_user=user6,
            org_selector=org1.id,
            ws_selector=ws1.id,
        )
    assert exc_info.value.status_code == 403
    assert "Unauthorized organization selection" in exc_info.value.detail


def test_08_missing_organization_membership_denied(db_session: Session, seed_data: dict):
    """Test 8: Missing OrganizationMembership denied."""
    user = seed_data["user2"]  # Bob has no membership in Org 1
    org1 = seed_data["org1"]

    with pytest.raises(HTTPException) as exc_info:
        resolve_tenant_context(
            db=db_session,
            current_user=user,
            org_selector=org1.id,
        )
    assert exc_info.value.status_code == 403
    assert "Unauthorized organization selection" in exc_info.value.detail


def test_09_missing_workspace_membership_denied(db_session: Session, seed_data: dict):
    """Test 9: Missing WorkspaceMembership denied."""
    user = seed_data["user4"]  # Diana is Org Owner of Org 1, but has NO membership in WS 1
    org1 = seed_data["org1"]
    ws1 = seed_data["ws1"]

    with pytest.raises(HTTPException) as exc_info:
        resolve_tenant_context(
            db=db_session,
            current_user=user,
            org_selector=org1.id,
            ws_selector=ws1.id,
        )
    assert exc_info.value.status_code == 403
    assert "Unauthorized workspace selection" in exc_info.value.detail


def test_10_archived_organization_denied(db_session: Session, seed_data: dict):
    """Test 10: Archived Organization denied."""
    user = seed_data["user1"]
    org_archived = seed_data["org_archived"]

    with pytest.raises(HTTPException) as exc_info:
        resolve_tenant_context(
            db=db_session,
            current_user=user,
            org_selector=org_archived.id,
        )
    assert exc_info.value.status_code == 403
    assert "Unauthorized organization selection" in exc_info.value.detail


def test_11_archived_workspace_denied(db_session: Session, seed_data: dict):
    """Test 11: Archived Workspace denied."""
    user = seed_data["user1"]
    org1 = seed_data["org1"]
    ws_archived = seed_data["ws_archived"]

    with pytest.raises(HTTPException) as exc_info:
        resolve_tenant_context(
            db=db_session,
            current_user=user,
            org_selector=org1.id,
            ws_selector=ws_archived.id,
        )
    assert exc_info.value.status_code == 403
    assert "Unauthorized workspace selection" in exc_info.value.detail


def test_12_valid_persisted_defaults_accepted(db_session: Session, seed_data: dict):
    """Test 12: Valid persisted defaults accepted after database verification."""
    user = seed_data["user1"]  # Has default_org_id=Org 1, default_ws_id=WS 1

    ctx = resolve_tenant_context(
        db=db_session,
        current_user=user,
        org_selector=None,
        ws_selector=None,
    )
    assert ctx.organization_id == seed_data["org1"].id
    assert ctx.workspace_id == seed_data["ws1"].id
    assert ctx.scope == "workspace"


def test_13_invalid_or_stale_default_org_rejected(db_session: Session, seed_data: dict):
    """Test 13: Invalid or stale default Organization rejected."""
    user = seed_data["user1"]
    user.default_org_id = "99999999-9999-4999-8999-999999999999"  # Nonexistent
    db_session.commit()

    with pytest.raises(HTTPException) as exc_info:
        resolve_tenant_context(
            db=db_session,
            current_user=user,
            org_selector=None,
            ws_selector=None,
        )
    assert exc_info.value.status_code == 403
    assert "Default organization is invalid or inactive" in exc_info.value.detail


def test_14_invalid_or_stale_default_workspace_rejected(db_session: Session, seed_data: dict):
    """Test 14: Invalid or stale default Workspace rejected."""
    user = seed_data["user1"]
    user.default_ws_id = "88888888-8888-4888-8888-888888888888"  # Nonexistent
    db_session.commit()

    with pytest.raises(HTTPException) as exc_info:
        resolve_tenant_context(
            db=db_session,
            current_user=user,
            org_selector=None,
            ws_selector=None,
        )
    assert exc_info.value.status_code == 403
    assert "Default workspace is invalid or inactive" in exc_info.value.detail


def test_15_workspace_default_belonging_to_different_selected_org_rejected(
    db_session: Session, seed_data: dict
):
    """Test 15: Workspace default belonging to a different selected Organization rejected."""
    user = seed_data["user7"]  # default_org_id=Org 1, default_ws_id=WS 2 (which belongs to Org 2)
    ctx_org1 = resolve_tenant_context(
        db=db_session,
        current_user=user,
        org_selector=seed_data["org1"].id,
        ws_selector=None,
    )

    async def _invoke():
        async for item in require_workspace(ctx=ctx_org1, current_user=user, db=db_session):
            return item

    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(_invoke())
    assert exc_info.value.status_code == 403
    assert "Workspace default does not belong to selected organization" in exc_info.value.detail


def test_16_org_owner_without_workspace_membership_denied(db_session: Session, seed_data: dict):
    """Test 16: Organization owner without WorkspaceMembership denied from workspace-required context."""
    owner = seed_data["user4"]  # Org Owner in Org 1, no membership in WS 1
    org1 = seed_data["org1"]
    ws1 = seed_data["ws1"]

    with pytest.raises(HTTPException) as exc_info:
        resolve_tenant_context(
            db=db_session,
            current_user=owner,
            org_selector=org1.id,
            ws_selector=ws1.id,
        )
    assert exc_info.value.status_code == 403
    assert "Unauthorized workspace selection" in exc_info.value.detail


def test_17_legacy_platform_admin_without_membership_denied(db_session: Session, seed_data: dict):
    """Test 17: Legacy platform admin without tenant membership denied from workspace context."""
    admin = seed_data["user5"]  # role='admin', but 0 memberships
    org1 = seed_data["org1"]
    ws1 = seed_data["ws1"]

    with pytest.raises(HTTPException) as exc_info:
        resolve_tenant_context(
            db=db_session,
            current_user=admin,
            org_selector=org1.id,
            ws_selector=ws1.id,
        )
    assert exc_info.value.status_code == 403
    assert "Unauthorized organization selection" in exc_info.value.detail


def test_18_no_fallback_to_legacy_uuids(db_session: Session, seed_data: dict):
    """Test 18: No fallback to legacy UUIDs."""
    user = seed_data["user2"]  # default_org_id=None, default_ws_id=None

    with pytest.raises(HTTPException) as exc_info:
        resolve_tenant_context(
            db=db_session,
            current_user=user,
            org_selector=None,
            ws_selector=None,
        )
    assert exc_info.value.status_code == 400
    assert "TENANT_SELECTION_REQUIRED" in exc_info.value.detail


def test_19_context_reset_after_successful_request(db_session: Session, seed_data: dict):
    """Test 19: Context reset after successful request."""
    user = seed_data["user1"]
    org = seed_data["org1"]
    ws = seed_data["ws1"]

    app = FastAPI()

    @app.get("/test/context")
    async def sample_endpoint(ctx: TenantContext = Depends(get_tenant_context)):
        assert get_current_tenant_context() is not None
        assert get_current_tenant_context().workspace_id == ws.id
        return {"status": "ok", "workspace_id": ctx.workspace_id}

    app.dependency_overrides[get_current_user] = lambda: user
    app.dependency_overrides[get_db] = lambda: db_session

    client = TestClient(app)
    assert get_current_tenant_context() is None

    response = client.get(
        "/test/context",
        headers={"X-Organization-ID": org.id, "X-Workspace-ID": ws.id},
    )
    assert response.status_code == 200
    assert get_current_tenant_context() is None


def test_20_context_reset_after_exception(db_session: Session, seed_data: dict):
    """Test 20: Context reset after exception."""
    user = seed_data["user1"]
    org = seed_data["org1"]
    ws = seed_data["ws1"]

    app = FastAPI()

    @app.get("/test/failing")
    async def failing_endpoint(ctx: TenantContext = Depends(get_tenant_context)):
        assert get_current_tenant_context() is not None
        raise RuntimeError("Simulated internal explosion")

    app.dependency_overrides[get_current_user] = lambda: user
    app.dependency_overrides[get_db] = lambda: db_session

    client = TestClient(app, raise_server_exceptions=False)
    assert get_current_tenant_context() is None

    response = client.get(
        "/test/failing",
        headers={"X-Organization-ID": org.id, "X-Workspace-ID": ws.id},
    )
    assert response.status_code == 500
    assert get_current_tenant_context() is None


@pytest.mark.asyncio
async def test_21_concurrent_async_tasks_no_context_leak(db_session: Session, seed_data: dict):
    """Test 21: Concurrent async requests/tasks with alternating tenants do not leak context."""
    user1 = seed_data["user1"]
    user2 = seed_data["user2"]
    org1 = seed_data["org1"]
    org2 = seed_data["org2"]
    ws1 = seed_data["ws1"]
    ws2 = seed_data["ws2"]

    async def worker(task_idx: int):
        target_org = org1.id if task_idx % 2 == 0 else org2.id
        target_ws = ws1.id if task_idx % 2 == 0 else ws2.id
        target_user = user1 if task_idx % 2 == 0 else user2

        ctx = resolve_tenant_context(
            db=db_session,
            current_user=target_user,
            org_selector=target_org,
            ws_selector=target_ws,
            request_id=f"task-{task_idx}",
        )
        with _test_scoped_tenant_context(ctx):
            assert get_current_tenant_context().workspace_id == target_ws
            await asyncio.sleep(0.01)
            assert get_current_tenant_context().workspace_id == target_ws
            assert get_current_tenant_context().request_id == f"task-{task_idx}"

        assert get_current_tenant_context() is None

    tasks = [worker(i) for i in range(100)]
    await asyncio.gather(*tasks)
    assert get_current_tenant_context() is None


def test_22_missing_required_workspace_selection_rejected(db_session: Session, seed_data: dict):
    """Test 22: Missing required workspace selection rejected."""
    user = seed_data["user1"]
    user.default_ws_id = None
    db_session.commit()

    app = FastAPI()

    @app.get("/test/workspace-required")
    async def ws_required_endpoint(ctx: TenantContext = Depends(require_workspace)):
        return {"workspace_id": ctx.workspace_id}

    app.dependency_overrides[get_current_user] = lambda: user
    app.dependency_overrides[get_db] = lambda: db_session

    client = TestClient(app)
    response = client.get(
        "/test/workspace-required",
        headers={"X-Organization-ID": seed_data["org1"].id},
    )
    assert response.status_code == 400
    assert "TENANT_SELECTION_REQUIRED" in response.json()["detail"]


@pytest.mark.asyncio
async def test_23_request_cancellation_lifecycle_cleanup(db_session: Session, seed_data: dict):
    """Test 23: Request cancellation lifecycle cleanup guarantees ContextVar reset & lifecycle closure."""
    user = seed_data["user1"]
    org = seed_data["org1"]
    ws = seed_data["ws1"]

    started_event = asyncio.Event()
    captured_ctx = None

    async def simulated_running_handler():
        nonlocal captured_ctx
        req = Request(
            scope={
                "type": "http",
                "method": "GET",
                "path": "/test/cancellation",
                "headers": [
                    (b"x-organization-id", org.id.encode()),
                    (b"x-workspace-id", ws.id.encode()),
                ],
            }
        )
        cm = asynccontextmanager(get_tenant_context)(request=req, current_user=user, db=db_session)
        async with cm as ctx:
            captured_ctx = ctx
            assert get_current_tenant_context() is not None
            assert ctx.is_valid is True
            started_event.set()
            # Simulate waiting on long-running network or database operation
            await asyncio.Event().wait()

    task = asyncio.create_task(simulated_running_handler())
    await started_event.wait()

    # Cancel task mid-execution
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    # Post-cancellation assertions:
    assert get_current_tenant_context() is None
    assert captured_ctx is not None
    assert captured_ctx.is_valid is False
    assert captured_ctx.lifecycle.is_active is False
    assert captured_ctx.lifecycle.closed_reason == "request_completed"


def test_24_immutability_frozen_dataclass(seed_data: dict):
    """Test 24: TenantContext dataclass is strictly immutable (frozen)."""
    ctx = TenantContext(
        user_id=1,
        username="alice",
        organization_id="11111111-1111-4111-8111-111111111111",
        workspace_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        organization_role="member",
        workspace_role="analyst",
    )
    with pytest.raises(Exception):
        ctx.workspace_id = "mutated-workspace-id"


@pytest.mark.asyncio
async def test_25_child_task_cannot_use_inherited_stale_context(db_session: Session, seed_data: dict):
    """Test 25: Child asyncio task cannot use inherited stale TenantContext after parent completes."""
    user = seed_data["user1"]
    org = seed_data["org1"]
    ws = seed_data["ws1"]

    child_ready = asyncio.Event()
    parent_finished = asyncio.Event()
    child_observed_context = []

    async def child_task_worker():
        child_ready.set()
        # Initial check while parent request is running
        child_observed_context.append(("while_parent_active", get_current_tenant_context()))
        # Await parent completion
        await parent_finished.wait()
        # Second check after parent request has completed and closed its lifecycle
        child_observed_context.append(("after_parent_closed", get_current_tenant_context()))

    async def parent_request_handler():
        req = Request(
            scope={
                "type": "http",
                "method": "GET",
                "path": "/test/parent",
                "headers": [
                    (b"x-organization-id", org.id.encode()),
                    (b"x-workspace-id", ws.id.encode()),
                ],
            }
        )
        cm = asynccontextmanager(get_tenant_context)(request=req, current_user=user, db=db_session)
        async with cm as ctx:
            child_task = asyncio.create_task(child_task_worker())
            await child_ready.wait()
            # Parent finishes request here
        return child_task

    child_task = await parent_request_handler()
    # At this point, parent_request_handler context manager has exited, calling lifecycle.close()
    parent_finished.set()
    await child_task

    # Verification:
    # 1. While parent was active, child saw context
    assert child_observed_context[0][0] == "while_parent_active"
    assert child_observed_context[0][1] is not None
    assert child_observed_context[0][1].workspace_id == ws.id

    # 2. After parent closed, child task MUST observe None (stale context rejected!)
    assert child_observed_context[1][0] == "after_parent_closed"
    assert child_observed_context[1][1] is None


def test_26_background_tenant_context_revalidation(db_session: Session, seed_data: dict):
    """Test 26: Background execution context establishes independent verified lifecycle."""
    user1 = seed_data["user1"]
    user3 = seed_data["user3"]  # Inactive user
    user6 = seed_data["user6"]  # Suspended org membership
    org1 = seed_data["org1"]
    ws1 = seed_data["ws1"]

    # 1. Valid background context runs and cleans up
    with background_tenant_context(
        db=db_session,
        user_id=user1.id,
        organization_id=org1.id,
        workspace_id=ws1.id,
    ) as bg_ctx:
        assert get_current_tenant_context() is not None
        assert get_current_tenant_context().workspace_id == ws1.id
        assert bg_ctx.scope == "workspace"
        assert bg_ctx.is_valid is True

    assert get_current_tenant_context() is None
    assert bg_ctx.is_valid is False

    # 2. Inactive user denied background execution
    with pytest.raises(HTTPException) as exc_info:
        with background_tenant_context(
            db=db_session,
            user_id=user3.id,
            organization_id=org1.id,
            workspace_id=ws1.id,
        ):
            pass
    assert exc_info.value.status_code == 403
    assert "user is inactive" in exc_info.value.detail

    # 3. Suspended org membership denied background execution
    with pytest.raises(HTTPException) as exc_info:
        with background_tenant_context(
            db=db_session,
            user_id=user6.id,
            organization_id=org1.id,
            workspace_id=ws1.id,
        ):
            pass
    assert exc_info.value.status_code == 403
    assert "Unauthorized organization selection" in exc_info.value.detail


@pytest.mark.asyncio
async def test_27_require_workspace_lifecycle_and_state_restoration(
    db_session: Session, seed_data: dict
):
    """Test 27: require_workspace upgrades context and guarantees LIFO ContextVar restoration."""
    user1 = seed_data["user1"]
    org1 = seed_data["org1"]
    ws1 = seed_data["ws1"]

    req = Request(
        scope={
            "type": "http",
            "method": "GET",
            "path": "/test/upgrade",
            "headers": [(b"x-organization-id", org1.id.encode())],
        }
    )

    # 1. get_tenant_context yields organization-only context
    cm_org = asynccontextmanager(get_tenant_context)(request=req, current_user=user1, db=db_session)
    async with cm_org as org_ctx:
        assert org_ctx.workspace_id is None
        assert get_current_tenant_context().workspace_id is None
        assert get_current_tenant_context().organization_id == org1.id

        # 2. require_workspace upgrades to workspace-scoped context using default_ws_id
        cm_ws = asynccontextmanager(require_workspace)(
            ctx=org_ctx, current_user=user1, db=db_session
        )
        async with cm_ws as ws_ctx:
            assert ws_ctx.workspace_id == ws1.id
            assert get_current_tenant_context().workspace_id == ws1.id

        # 3. Upon exiting require_workspace, ContextVar is restored to org_ctx!
        assert get_current_tenant_context() is not None
        assert get_current_tenant_context().workspace_id is None
        assert get_current_tenant_context().organization_id == org1.id

    # 4. Upon exiting get_tenant_context, ContextVar is restored to None!
    assert get_current_tenant_context() is None


@pytest.mark.asyncio
async def test_28_require_workspace_exception_cleanup(db_session: Session, seed_data: dict):
    """Test 28: require_workspace guaranteed cleanup on endpoint exception."""
    user1 = seed_data["user1"]
    org1 = seed_data["org1"]
    ws1 = seed_data["ws1"]

    req = Request(
        scope={
            "type": "http",
            "method": "GET",
            "path": "/test/exception",
            "headers": [(b"x-organization-id", org1.id.encode())],
        }
    )

    cm_org = asynccontextmanager(get_tenant_context)(request=req, current_user=user1, db=db_session)
    with pytest.raises(RuntimeError):
        async with cm_org as org_ctx:
            cm_ws = asynccontextmanager(require_workspace)(
                ctx=org_ctx, current_user=user1, db=db_session
            )
            async with cm_ws as ws_ctx:
                assert get_current_tenant_context().workspace_id == ws1.id
                raise RuntimeError("Boom inside route")

    assert get_current_tenant_context() is None


@pytest.mark.asyncio
async def test_29_require_workspace_cancellation_cleanup(db_session: Session, seed_data: dict):
    """Test 29: require_workspace guaranteed cleanup on task cancellation."""
    user1 = seed_data["user1"]
    org1 = seed_data["org1"]
    ws1 = seed_data["ws1"]

    started = asyncio.Event()

    async def cancelable_handler():
        req = Request(
            scope={
                "type": "http",
                "method": "GET",
                "path": "/test/cancel",
                "headers": [(b"x-organization-id", org1.id.encode())],
            }
        )
        cm_org = asynccontextmanager(get_tenant_context)(request=req, current_user=user1, db=db_session)
        async with cm_org as org_ctx:
            cm_ws = asynccontextmanager(require_workspace)(
                ctx=org_ctx, current_user=user1, db=db_session
            )
            async with cm_ws as ws_ctx:
                assert get_current_tenant_context().workspace_id == ws1.id
                started.set()
                await asyncio.Event().wait()

    task = asyncio.create_task(cancelable_handler())
    await started.wait()

    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    assert get_current_tenant_context() is None


def test_30_deps_does_not_expose_raw_contextvar_or_set_helper():
    """Test 30: Architectural test proving deps.py and tenant_context.py do not expose generic set_tenant_context."""
    import app.core.deps as deps
    import app.core.tenant_context as tc

    # 1. current_tenant_ctx must NOT be present as an attribute in deps
    assert not hasattr(deps, "current_tenant_ctx"), "deps.py must not expose raw current_tenant_ctx"

    # 2. set_tenant_context must NOT be present in deps or tenant_context
    assert not hasattr(deps, "set_tenant_context"), "deps.py must not expose set_tenant_context helper"
    assert not hasattr(tc, "set_tenant_context"), "tenant_context.py must not expose generic set_tenant_context"

    # 3. Explicit __all__ checks
    assert hasattr(deps, "__all__"), "deps.py should explicitly define __all__"
    assert "current_tenant_ctx" not in deps.__all__
    assert "set_tenant_context" not in deps.__all__

    # 4. Confirm authorized exports exist
    expected_exports = {
        "TenantContext",
        "get_current_tenant_context",
        "get_validated_tenant_context",
        "get_tenant_context",
        "require_organization",
        "require_workspace",
        "resolve_tenant_context",
        "require_user",
        "require_role",
        "require_admin",
    }
    assert set(deps.__all__) == expected_exports


def test_31_validated_getter_enforces_lifecycle_over_raw_contextvar():
    """Test 31: Application code validated getter get_current_tenant_context enforces lifecycle over raw ContextVar."""
    from app.core.tenant_context import ContextLifecycle, current_tenant_ctx

    lifecycle = ContextLifecycle(context_type="test")
    ctx = TenantContext(
        user_id=42,
        username="auditor",
        organization_id="11111111-1111-4111-8111-111111111111",
        workspace_id=None,
        organization_role="member",
        workspace_role=None,
        lifecycle=lifecycle,
    )

    # When context is set in ContextVar and active
    token = current_tenant_ctx.set(ctx)
    try:
        assert get_current_tenant_context() is not None
        assert get_current_tenant_context().username == "auditor"

        # When lifecycle expires (e.g. parent request completes or cancelled)
        lifecycle.close(reason="scope_expired")

        # Raw ContextVar still holds object reference:
        raw_val = current_tenant_ctx.get(None)
        assert raw_val is not None
        assert raw_val.is_valid is False

        # But the authoritative, validated getter strictly returns None!
        assert get_current_tenant_context() is None
    finally:
        current_tenant_ctx.reset(token)

    assert get_current_tenant_context() is None


@pytest.mark.asyncio
async def test_32_test_scoped_context_helper_lifecycle_safety_and_child_task_invalidation(
    db_session: Session, seed_data: dict
):
    """Test 32: _test_scoped_tenant_context closes lifecycle on exit so inherited child tasks cannot reuse context."""
    user = seed_data["user1"]
    org = seed_data["org1"]
    ws = seed_data["ws1"]

    lifecycle = ContextLifecycle(context_type="bounded_scope")
    ctx = resolve_tenant_context(
        db=db_session,
        current_user=user,
        org_selector=org.id,
        ws_selector=ws.id,
        request_id="test-32",
        lifecycle=lifecycle,
    )

    child_ready = asyncio.Event()
    parent_scope_exited = asyncio.Event()
    child_observations = []

    async def child_worker():
        child_ready.set()
        # 1. Observation while parent scope is open
        child_observations.append(("during_parent_scope", get_current_tenant_context()))
        await parent_scope_exited.wait()
        # 2. Observation after parent scope has closed
        child_observations.append(("after_parent_scope_closed", get_current_tenant_context()))

    with _test_scoped_tenant_context(ctx):
        assert ctx.is_valid is True
        assert get_current_tenant_context() is not None
        assert get_current_tenant_context().workspace_id == ws.id

        # Spawn child task within active scope
        child_task = asyncio.create_task(child_worker())
        await child_ready.wait()

    # Outside the with block:
    # 1. Current context is reset to None
    assert get_current_tenant_context() is None
    # 2. Lifecycle was explicitly closed by finally block
    assert ctx.lifecycle.is_active is False
    assert ctx.lifecycle.closed_reason == "test_scope_closed"
    assert ctx.is_valid is False

    # Notify child task to continue
    parent_scope_exited.set()
    await child_task

    # Verify child task observations
    assert child_observations[0][0] == "during_parent_scope"
    assert child_observations[0][1] is not None
    assert child_observations[0][1].workspace_id == ws.id

    # Child task MUST observe None after parent scope closure!
    assert child_observations[1][0] == "after_parent_scope_closed"
    assert child_observations[1][1] is None


@pytest.mark.asyncio
async def test_33_captured_stale_object_reference_rejected_by_security_paths(
    db_session: Session, seed_data: dict
):
    """Test 33: Captured TenantContext reference is rejected by validated security execution paths after scope closure."""
    user = seed_data["user1"]
    org = seed_data["org1"]
    ws = seed_data["ws1"]

    captured_ctx = None
    req = Request(
        scope={
            "type": "http",
            "method": "GET",
            "path": "/test/stale-capture",
            "headers": [
                (b"x-organization-id", org.id.encode()),
                (b"x-workspace-id", ws.id.encode()),
            ],
        }
    )

    # 1. Request scope runs and captures context reference
    cm = asynccontextmanager(get_tenant_context)(request=req, current_user=user, db=db_session)
    async with cm as ctx:
        captured_ctx = ctx
        assert captured_ctx.is_valid is True
        # While active, get_current_tenant_context() and get_validated_tenant_context() succeed
        assert get_current_tenant_context() is captured_ctx
        assert get_validated_tenant_context() is captured_ctx
        assert captured_ctx.validate() is captured_ctx

    # 2. Scope has now exited (request finished)
    # Python object remains in memory, so attributes can be read:
    assert captured_ctx is not None
    assert captured_ctx.workspace_id == ws.id  # Reading raw dataclass field in Python memory
    assert captured_ctx.username == "alice"

    # BUT security state is completely invalidated:
    assert captured_ctx.is_valid is False
    assert captured_ctx.lifecycle.is_active is False
    assert captured_ctx.lifecycle.closed_reason == "request_completed"

    # 3. Security-sensitive helper paths reject the stale reference:
    # A. get_current_tenant_context() strictly returns None:
    assert get_current_tenant_context() is None

    # B. get_validated_tenant_context() raises 401 UNAUTHORIZED:
    with pytest.raises(HTTPException) as exc_info1:
        get_validated_tenant_context()
    assert exc_info1.value.status_code == 401
    assert "TENANT_CONTEXT_REQUIRED" in exc_info1.value.detail

    # C. captured_ctx.validate() raises 401 UNAUTHORIZED:
    with pytest.raises(HTTPException) as exc_info2:
        captured_ctx.validate()
    assert exc_info2.value.status_code == 401
    assert "TENANT_CONTEXT_EXPIRED" in exc_info2.value.detail

    # D. Background execution path MUST revalidate against DB rather than trusting captured context:
    # Revoke user access in database to prove revalidation:
    user.is_active = False
    db_session.commit()

    with pytest.raises(HTTPException) as exc_bg:
        with background_tenant_context(
            db=db_session,
            user_id=captured_ctx.user_id,
            organization_id=captured_ctx.organization_id,
            workspace_id=captured_ctx.workspace_id,
        ):
            pass
    assert exc_bg.value.status_code == 403
    assert "user is inactive" in exc_bg.value.detail
