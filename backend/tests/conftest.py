import atexit
import os
import shutil
import tempfile

# Test isolation: never touch the real application database. FORCE the env
# var (not setdefault) - an ambient DATABASE_URL would otherwise point the
# test engine at the real cyberai.db and the autouse drop_all fixture would
# wipe it. Must be set before any app module reads config at import time.
os.environ["DATABASE_URL"] = "sqlite:////tmp/aegiscore_test_cyberai.db"
# Test isolation: force ChromaDB / NEXUS memory onto a disposable /tmp directory
# before app.main / app.core.config / app.nexus.memory are imported.
_TEST_NEXUS_MEMORY_DIR = tempfile.mkdtemp(prefix="aegiscore_test_nexus_memory_")
os.environ["NEXUS_MEMORY_DIR"] = _TEST_NEXUS_MEMORY_DIR
atexit.register(shutil.rmtree, _TEST_NEXUS_MEMORY_DIR, ignore_errors=True)
os.environ["ADAPTIVE_SUPPRESS_THRESHOLD"] = "2"
os.environ["ADAPTIVE_STRATEGY_VALUELESS_LIMIT"] = "3"
os.environ["AEGISCORE_UNRESTRICTED_MODE"] = "false"
os.environ["HEXSTRIKE_UNRESTRICTED_MODE"] = "false"
os.environ["AEGISCORE_DISABLE_BLOCKERS"] = "false"
os.environ["HITL_APPROVAL_REQUIRED"] = "true"
os.environ.setdefault("AEGISCORE_ENV", "test")

import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.db.session import Base, engine, SessionLocal
from app.db import models
from app.core import security



@pytest.fixture(autouse=True)
def setup_db():
    Base.metadata.create_all(bind=engine, checkfirst=True)
    # Seed deterministic legacy organization and workspace for tests
    _s = SessionLocal()
    try:
        _org = _s.query(models.Organization).filter(models.Organization.id == models.LEGACY_ORG_ID).first()
        if not _org:
            _org = models.Organization(
                id=models.LEGACY_ORG_ID,
                slug="default",
                name="Default Organization",
                status="active",
                plan="enterprise",
                max_workspaces=10,
                max_users=50,
                features={},
            )
            _s.add(_org)
            _s.flush()
        _ws = _s.query(models.Workspace).filter(models.Workspace.id == models.LEGACY_WS_ID).first()
        if not _ws:
            _ws = models.Workspace(
                id=models.LEGACY_WS_ID,
                organization_id=models.LEGACY_ORG_ID,
                slug="default",
                name="Default Workspace",
                description="Adopted legacy operational workspace",
                environment="production",
                target_whitelist=[],
            )
            _s.add(_ws)
            _s.commit()
    except Exception:
        _s.rollback()
    finally:
        _s.close()
    # Ensure sample binary for binary analysis tests exists
    crackme_path = "/tmp/sample_crackme.elf"
    if not os.path.exists(crackme_path):
        c_code = """
#include <stdio.h>
#include <string.h>
const char *secret_flag = "FLAG{ghidra_re_master_2026}";
int verify_key(const char *key) {
    if (strcmp(key, secret_flag) == 0) return 1;
    return 0;
}
int main(int argc, char **argv) {
    if (argc > 1 && verify_key(argv[1])) {
        printf("Access granted!\\n");
        return 0;
    }
    printf("Access denied!\\n");
    return 1;
}
"""
        import subprocess, tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".c", delete=False) as tf:
            tf.write(c_code)
            c_name = tf.name
        try:
            subprocess.run(["gcc", "-O0", c_name, "-o", crackme_path], check=False)
        except Exception:
            pass
        finally:
            if os.path.exists(c_name):
                os.remove(c_name)
    yield
    engine.dispose()
    Base.metadata.drop_all(bind=engine, checkfirst=True)


@pytest.fixture(autouse=True)
def legacy_vault_test_context(request):
    """Explicit test fixture providing ambient TenantContext for legacy pre-multitenancy test suites.

    Isolates legacy test compatibility to the test harness without production fallbacks.
    """
    legacy_modules = [
        "test_p0_security_phase3a.",
        "test_p0_security_phase3a13",
        "test_p0_security_phase3a_final_gate",
        "test_p0_security_phase3a12",
        "test_p0_security_phase3a1",
        "test_persistent_security_memory.py",
        "test_p0_secret_redaction.py",
        "test_evidence_trust_boundary_remediation.py",
        "test_p41_state_serialization.py",
        "test_p41_stop_reason.py",
        "test_p41_juice_shop_integration.py",
    ]
    if any(m in request.node.nodeid for m in legacy_modules):
        from app.core.tenant_context import TenantContext, ContextLifecycle, current_tenant_ctx
        lifecycle = ContextLifecycle(context_type="test")
        ctx = TenantContext(
            user_id=1,
            username="admin",
            organization_id=models.LEGACY_ORG_ID,
            workspace_id=models.LEGACY_WS_ID,
            organization_role="owner",
            workspace_role="lead",
            scope="organization",
            lifecycle=lifecycle,
        )
        token = current_tenant_ctx.set(ctx)
        try:
            yield
        finally:
            lifecycle.close(reason="test_cleanup")
            current_tenant_ctx.reset(token)
    else:
        yield

@pytest.fixture
def db():
    _s = SessionLocal()
    try:
        yield _s
    finally:
        _s.close()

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


def pytest_pyfunc_call(pyfuncitem):
    """Run async test coroutines automatically without requiring pytest-asyncio plugin."""
    import inspect
    import asyncio
    if inspect.iscoroutinefunction(pyfuncitem.obj):
        testfunction = pyfuncitem.obj
        funcargs = pyfuncitem.funcargs
        testargs = {arg: funcargs[arg] for arg in pyfuncitem._fixtureinfo.argnames if arg in funcargs}
        asyncio.run(testfunction(**testargs))
        return True
    return None

