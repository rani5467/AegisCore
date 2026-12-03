"""Phase 1.2.2.2 regression tests: Offline Vault Recovery CLI, OS-Identity Boundary,
Transaction Atomicity, and Conflict Policy.

Covers all 15 mandatory scenarios:
1. Recovery functions fail closed outside `authorized_vault_recovery()`.
2. Missing, empty, wildcard, or `user:*` `AEGISCORE_VAULT_RECOVERY_OPERATORS` fails closed.
3. Unauthorized OS identity fails closed; caller-supplied operator spoofing is unsupported.
4. Empty, whitespace, non-string, or >500-char recovery reason fails closed.
5. Active `TenantContext` blocks recovery entry and helpers (`RecoveryAuthorizationError`).
6. Single-org export requires `scope='single_org_export'`, matching org, and audits distinctly.
7. Full-platform export requires explicit `allow_full_platform_export=True` + scope and audits distinctly.
8. Multi-credential restore with mid-batch validation or DB failure rolls back the entire transaction
   (zero partial credentials and zero AuditLog rows persisted).
9. Default restore conflict policy (`on_conflict='reject'`) raises `VaultConflictError` without
   overwriting existing secrets, leaking secrets, or leaving partial earlier writes.
10. Explicit `on_conflict='overwrite'` updates existing credentials atomically and logs
    `vault_credential_overwritten` in `AuditLog`.
11. Unknown, suspended, archived, or missing `organization_id` fails closed atomically.
12. Legacy flat v1 backups fail unless both explicit `allow_legacy_v1=True` AND validated
    `legacy_target_organization_id` are supplied (never auto-assigning `LEGACY_ORG_ID`).
13. Zero plaintext secrets appear in logs, exceptions, or `AuditLog` entries.
14. Zero Python call-stack / `inspect.currentframe()` inspection in Vault or recovery modules.
15. FastAPI web runtime (`app.main`, `app.api.*`) never imports `app.cli.vault_recovery` and
    exposes zero HTTP recovery/export/import paths.
"""

from __future__ import annotations

import ast
import base64
import getpass
import json
import logging
import os
import pwd
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

TEST_DB_PATH = "/tmp/aegiscore_test_phase1222_cli.db"
TEST_DB_URL = f"sqlite:///{TEST_DB_PATH}"

test_engine = create_engine(
    TEST_DB_URL,
    connect_args={"check_same_thread": False},
)
TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)

from app.cli import vault_recovery
from app.core import vault
from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx
from app.db import models

BACKEND_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module", autouse=True)
def isolated_cli_db():
    """Create disposable SQLite DB for Phase 1.2.2.2 tests and remove on teardown."""
    if os.path.exists(TEST_DB_PATH):
        os.remove(TEST_DB_PATH)

    models.Base.metadata.create_all(bind=test_engine)
    db = TestSessionLocal()
    try:
        db.add_all(
            [
                models.Organization(
                    id=models.LEGACY_ORG_ID,
                    slug="legacy-org",
                    name="Legacy Org",
                    status="active",
                    is_archived=False,
                ),
                models.Organization(
                    id="org-1222-alpha",
                    slug="org-1222-alpha",
                    name="Phase 1222 Alpha",
                    status="active",
                    is_archived=False,
                ),
                models.Organization(
                    id="org-1222-beta",
                    slug="org-1222-beta",
                    name="Phase 1222 Beta",
                    status="active",
                    is_archived=False,
                ),
                models.Organization(
                    id="org-1222-gamma",
                    slug="org-1222-gamma",
                    name="Phase 1222 Gamma",
                    status="active",
                    is_archived=False,
                ),
                models.Organization(
                    id="org-1222-suspended",
                    slug="org-1222-suspended",
                    name="Suspended Org",
                    status="suspended",
                    is_archived=False,
                ),
                models.Organization(
                    id="org-1222-archived",
                    slug="org-1222-archived",
                    name="Archived Org",
                    status="active",
                    is_archived=True,
                ),
            ]
        )
        db.commit()
    finally:
        db.close()

    try:
        yield
    finally:
        test_engine.dispose()
        if os.path.exists(TEST_DB_PATH):
            try:
                os.remove(TEST_DB_PATH)
            except OSError:
                pass


@pytest.fixture(autouse=True)
def clean_vault_and_default_allowlist(monkeypatch, tmp_path):
    """Reset VaultCredential & AuditLog tables and configure test policy loader + separate key file."""
    assert current_tenant_ctx.get(None) is None
    monkeypatch.setattr(vault_recovery, "_policy_uids_loader", lambda: {os.geteuid()})

    key_dir = tmp_path / "_default_keys"
    key_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    key_file = key_dir / "default_backup.key"
    key_file.write_text(os.urandom(32).hex(), encoding="utf-8")
    key_file.chmod(0o600)
    monkeypatch.setenv(vault_recovery.BACKUP_KEY_FILE_ENV, str(key_file))

    db = TestSessionLocal()
    try:
        db.query(models.VaultCredential).delete()
        db.query(models.AuditLog).delete()
        db.commit()
    finally:
        db.close()

    yield
    assert current_tenant_ctx.get(None) is None


def _write_encrypted_v3_backup(path: Path, credentials: list[dict[str, str]], key_hex: str | None = None) -> None:
    """Create a schema v3 AEAD-encrypted backup envelope for import validation tests."""
    raw_hex = key_hex or Path(os.environ[vault_recovery.BACKUP_KEY_FILE_ENV]).read_text(encoding="utf-8").strip()
    key_bytes = bytes.fromhex(raw_hex)
    aad = f"aegiscore:vault_backup:v3:{vault_recovery.BACKUP_KEY_MODE_DEDICATED}"
    nonce = os.urandom(12)
    inner = {
        "schema_version": vault_recovery.VAULT_BACKUP_SCHEMA_VERSION,
        "inner_format": vault_recovery.VAULT_BACKUP_INNER_FORMAT,
        "exported_at": "2026-11-25T00:00:00+00:00",
        "credential_count": len(credentials),
        "credentials": credentials,
    }
    ct = AESGCM(key_bytes).encrypt(nonce, json.dumps(inner).encode("utf-8"), aad.encode("utf-8"))
    envelope = {
        "schema_version": vault_recovery.VAULT_BACKUP_SCHEMA_VERSION,
        "format": vault_recovery.VAULT_BACKUP_ENVELOPE_FORMAT,
        "exported_at": "2026-11-25T00:00:00+00:00",
        "cipher": vault_recovery.VAULT_BACKUP_CIPHER,
        "key_mode": vault_recovery.BACKUP_KEY_MODE_DEDICATED,
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "aad": aad,
        "ciphertext": base64.b64encode(ct).decode("ascii"),
    }
    path.write_text(json.dumps(envelope), encoding="utf-8")
    path.chmod(0o600)


def _store_for_org(db, user_id: int, org_id: str, provider: str, secret: str) -> None:
    lc = ContextLifecycle(context_type="test")
    ctx = TenantContext(
        user_id=user_id,
        username=f"user_{user_id}",
        organization_id=org_id,
        workspace_id=None,
        organization_role="owner",
        workspace_role=None,
        request_id=f"req-{org_id}",
        scope="organization",
        lifecycle=lc,
    )
    tok = current_tenant_ctx.set(ctx)
    try:
        vault.store_secret(
            db=db,
            provider=provider,
            secret=secret,
            user=f"user:{user_id}",
            organization_id=org_id,
        )
    finally:
        lc.close()
        current_tenant_ctx.reset(tok)


def _retrieve_for_org(db, user_id: int, org_id: str, provider: str) -> str | None:
    lc = ContextLifecycle(context_type="test")
    ctx = TenantContext(
        user_id=user_id,
        username=f"user_{user_id}",
        organization_id=org_id,
        workspace_id=None,
        organization_role="owner",
        workspace_role=None,
        request_id=f"req-{org_id}",
        scope="organization",
        lifecycle=lc,
    )
    tok = current_tenant_ctx.set(ctx)
    try:
        return vault.retrieve_secret(
            db=db,
            provider=provider,
            user=f"user:{user_id}",
            organization_id=org_id,
        )
    finally:
        lc.close()
        current_tenant_ctx.reset(tok)


def test_01_direct_recovery_calls_without_context_fail_closed(tmp_path):
    """Scenario 1: Recovery helpers reject direct calls without authorized_vault_recovery()."""
    db = TestSessionLocal()
    try:
        backup_file = tmp_path / "dummy.json"
        backup_file.write_text(json.dumps({"schema_version": 2, "credentials": []}), encoding="utf-8")
        backup_file.chmod(0o600)

        with pytest.raises(vault_recovery.RecoveryAuthorizationError):
            vault_recovery.store_secret_recovery(db, "gemini", "synth-k", organization_id="org-1222-alpha")
        with pytest.raises(vault_recovery.RecoveryAuthorizationError):
            vault_recovery.retrieve_secret_recovery(db, "gemini", organization_id="org-1222-alpha")
        with pytest.raises(vault_recovery.RecoveryAuthorizationError):
            vault_recovery.delete_secret_recovery(db, "gemini", organization_id="org-1222-alpha")
        with pytest.raises(vault_recovery.RecoveryAuthorizationError):
            vault_recovery.export_vault_credentials(db, str(tmp_path / "out.json"), organization_id="org-1222-alpha")
        with pytest.raises(vault_recovery.RecoveryAuthorizationError):
            vault_recovery.export_vault_credentials(db, str(tmp_path / "full.json"))
        with pytest.raises(vault_recovery.RecoveryAuthorizationError):
            vault_recovery.import_vault_credentials(db, str(backup_file))
    finally:
        db.close()


@pytest.mark.parametrize(
    "bad_policy_text",
    ["", "   \n# comment only", "*", "ops*", "user:101", "admin", "-1", "uid:abc", "999999999999999"],
)
def test_02_operator_allowlist_policy_fails_closed(monkeypatch, tmp_path, bad_policy_text):
    """Scenario 2 & Case 6: Missing or malformed root policy fails closed; env cannot override."""
    monkeypatch.setattr(vault_recovery, "_policy_uids_loader", None)
    monkeypatch.setenv(vault_recovery.DISALLOWED_RECOVERY_OPERATORS_ENV, f"{os.geteuid()},uid:{os.geteuid()}")

    pol_dir = tmp_path / "etc_aegiscore"
    pol_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    pol_file = pol_dir / "vault_recovery_operators.conf"
    pol_file.write_text(bad_policy_text, encoding="utf-8")
    pol_file.chmod(0o640)
    monkeypatch.setattr(vault_recovery, "_RECOVERY_POLICY_PATH", str(pol_file))

    real_fstat = os.fstat
    monkeypatch.setattr(
        os,
        "fstat",
        lambda fd: (
            os.stat_result([real_fstat(fd)[i] if i != 4 else 0 for i in range(len(real_fstat(fd)))])
            if isinstance(real_fstat(fd), os.stat_result)
            else real_fstat(fd)
        ),
    )

    with pytest.raises(vault_recovery.RecoveryAuthorizationError):
        with vault_recovery.authorized_vault_recovery(
            reason="Should fail malformed policy validation",
            scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
        ):
            pass


def test_03_untrusted_os_identity_rejected_and_caller_spoofing_impossible(monkeypatch):
    """Scenario 3: Unlisted effective OS UID fails closed; numeric UID policy matches os.geteuid()."""
    with pytest.raises(TypeError):
        vault_recovery.authorized_vault_recovery(  # type: ignore[call-arg]
            operator="spoofed_operator",
            reason="Attempting caller identity injection",
            scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
        )

    # Effective UID 65534 fails when policy only permits {1000}
    monkeypatch.setattr(vault_recovery, "_policy_uids_loader", lambda: {1000})
    monkeypatch.setattr(os, "geteuid", lambda: 65534)
    monkeypatch.setattr(pwd, "getpwuid", lambda uid: SimpleNamespace(pw_name="nobody"))
    with pytest.raises(vault_recovery.RecoveryAuthorizationError, match="not listed"):
        with vault_recovery.authorized_vault_recovery(
            reason="Unauthorized OS UID attempt",
            scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
        ):
            pass

    # Setting caller env var with UID 65534 still fails when policy only has {1000}
    monkeypatch.setenv(vault_recovery.DISALLOWED_RECOVERY_OPERATORS_ENV, "nobody,uid:65534,65534")
    with pytest.raises(vault_recovery.RecoveryAuthorizationError, match="not listed"):
        with vault_recovery.authorized_vault_recovery(
            reason="Caller env spoofing attempt",
            scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
        ):
            pass

    # Listed UID 65534 succeeds
    monkeypatch.setattr(vault_recovery, "_policy_uids_loader", lambda: {65534})
    with vault_recovery.authorized_vault_recovery(
        reason="UID policy authorized test",
        scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
    ) as grant:
        assert grant.os_operator == "nobody"
        assert grant.os_uid == 65534

    # Mid-context EUID change triggers rejection on next operation
    db = TestSessionLocal()
    try:
        with vault_recovery.authorized_vault_recovery(
            reason="Mid-context EUID drift check",
            scope=vault_recovery.RECOVERY_SCOPE_SINGLE_ORG_MAINTENANCE,
            target_organization_id="org-1222-alpha",
        ):
            monkeypatch.setattr(os, "geteuid", lambda: 1000)
            monkeypatch.setattr(pwd, "getpwuid", lambda uid: SimpleNamespace(pw_name="other_os_user"))
            with pytest.raises(vault_recovery.RecoveryAuthorizationError, match="identity changed"):
                vault_recovery.retrieve_secret_recovery(db, "gemini", organization_id="org-1222-alpha")
    finally:
        db.close()


@pytest.mark.parametrize("bad_reason", ["", "   ", "\t\n ", None, 12345, "r" * 501])
def test_04_recovery_reason_mandatory_and_length_bounded(bad_reason):
    """Scenario 4: Empty, whitespace, non-string, or >500-char reason fails closed."""
    with pytest.raises(vault_recovery.RecoveryAuthorizationError):
        with vault_recovery.authorized_vault_recovery(
            reason=bad_reason,  # type: ignore[arg-type]
            scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
        ):
            pass


def test_04b_valid_max_length_reason_succeeds_and_redacts_secrets(tmp_path):
    """Scenario 4 supplement: 500-char reason works and accidental secret pattern is redacted in AuditLog."""
    db = TestSessionLocal()
    fake_pattern = "AIzaSySyntheticPatternForRedactionCheck123"
    reason_text = f"DR restore with accidental pattern {fake_pattern} ".ljust(500, "x")
    assert len(reason_text) == 500
    try:
        out_path = tmp_path / "reason_check.json"
        with vault_recovery.authorized_vault_recovery(
            reason=reason_text,
            scope=vault_recovery.RECOVERY_SCOPE_SINGLE_ORG_EXPORT,
            target_organization_id="org-1222-alpha",
        ) as ctx:
            assert fake_pattern not in ctx.reason
            assert "[REDACTED_API_KEY]" in ctx.reason
            vault_recovery.export_vault_credentials(db, str(out_path), organization_id="org-1222-alpha")

        audit = db.query(models.AuditLog).filter(models.AuditLog.action == "vault_single_org_exported").first()
        assert audit is not None
        assert fake_pattern not in audit.command
        assert "[REDACTED_API_KEY]" in audit.command
    finally:
        db.close()


def test_05_active_tenant_context_blocks_recovery(tmp_path):
    """Scenario 5: Active TenantContext blocks entry and execution of every recovery function."""
    db = TestSessionLocal()
    try:
        lc = ContextLifecycle(context_type="request")
        ctx = TenantContext(
            user_id=101,
            username="web_tenant_user",
            organization_id="org-1222-alpha",
            workspace_id=None,
            organization_role="owner",
            workspace_role=None,
            request_id="req-web-ctx",
            scope="organization",
            lifecycle=lc,
        )
        tok = current_tenant_ctx.set(ctx)
        try:
            with pytest.raises(vault_recovery.RecoveryAuthorizationError, match="TenantContext"):
                with vault_recovery.authorized_vault_recovery(
                    reason="Web request context forbidden",
                    scope=vault_recovery.RECOVERY_SCOPE_SINGLE_ORG_MAINTENANCE,
                    target_organization_id="org-1222-alpha",
                ):
                    pass

            with pytest.raises(vault_recovery.RecoveryAuthorizationError, match="TenantContext"):
                vault_recovery.store_secret_recovery(db, "gemini", "synth-k", organization_id="org-1222-alpha")
            with pytest.raises(vault_recovery.RecoveryAuthorizationError, match="TenantContext"):
                vault_recovery.retrieve_secret_recovery(db, "gemini", organization_id="org-1222-alpha")
            with pytest.raises(vault_recovery.RecoveryAuthorizationError, match="TenantContext"):
                vault_recovery.delete_secret_recovery(db, "gemini", organization_id="org-1222-alpha")
            with pytest.raises(vault_recovery.RecoveryAuthorizationError, match="TenantContext"):
                vault_recovery.export_vault_credentials(
                    db, str(tmp_path / "blocked.json"), organization_id="org-1222-alpha"
                )
        finally:
            lc.close()
            current_tenant_ctx.reset(tok)
    finally:
        db.close()


def test_06_single_org_export_scope_isolation_and_distinct_audit(tmp_path):
    """Scenario 6: Single-org export requires single_org_export scope + matching org and logs distinct AuditLog."""
    db = TestSessionLocal()
    try:
        _store_for_org(db, 101, "org-1222-alpha", "gemini", "synth-alpha-only-001")
        _store_for_org(db, 202, "org-1222-beta", "gemini", "synth-beta-excluded-002")

        # Cannot combine allow_full_platform_export=True with single_org_export
        with pytest.raises(vault_recovery.RecoveryAuthorizationError):
            with vault_recovery.authorized_vault_recovery(
                reason="Invalid mix of full flag with single org",
                scope=vault_recovery.RECOVERY_SCOPE_SINGLE_ORG_EXPORT,
                target_organization_id="org-1222-alpha",
                allow_full_platform_export=True,
            ):
                pass

        alpha_export = tmp_path / "alpha_export.json"
        with vault_recovery.authorized_vault_recovery(
            reason="Customer offboarding single-org export",
            scope=vault_recovery.RECOVERY_SCOPE_SINGLE_ORG_EXPORT,
            target_organization_id="org-1222-alpha",
        ):
            # Cross-org export within alpha scope fails closed
            with pytest.raises(vault_recovery.RecoveryAuthorizationError, match="scoped to organization"):
                vault_recovery.export_vault_credentials(
                    db, str(tmp_path / "beta_forbidden.json"), organization_id="org-1222-beta"
                )
            # Full-platform export inside single-org scope fails closed
            with pytest.raises(vault_recovery.RecoveryAuthorizationError):
                vault_recovery.export_vault_credentials(db, str(tmp_path / "full_forbidden.json"))

            count = vault_recovery.export_vault_credentials(db, str(alpha_export), organization_id="org-1222-alpha")
        assert count == 1

        raw_text = alpha_export.read_text(encoding="utf-8")
        assert "synth-alpha-only-001" not in raw_text
        assert "synth-beta-excluded-002" not in raw_text
        assert "org-1222-alpha" not in raw_text

        envelope = json.loads(raw_text)
        assert envelope["schema_version"] == 3
        assert envelope["format"] == vault_recovery.VAULT_BACKUP_ENVELOPE_FORMAT
        assert envelope["cipher"] == vault_recovery.VAULT_BACKUP_CIPHER

        # Restore into clean DB confirms only org-1222-alpha record was exported
        db.query(models.VaultCredential).delete()
        db.commit()
        with vault_recovery.authorized_vault_recovery(
            reason="Verify single-org encrypted backup contents",
            scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
        ):
            assert vault_recovery.import_vault_credentials(db, str(alpha_export)) == 1
        assert _retrieve_for_org(db, 101, "org-1222-alpha", "gemini") == "synth-alpha-only-001"
        assert _retrieve_for_org(db, 202, "org-1222-beta", "gemini") is None

        audit = db.query(models.AuditLog).filter(models.AuditLog.action == "vault_single_org_exported").one()
        assert audit.organization_id == "org-1222-alpha"
        assert "Customer offboarding single-org export" in audit.command
        assert db.query(models.AuditLog).filter(models.AuditLog.action == "vault_full_platform_exported").count() == 0
    finally:
        db.close()


def test_07_full_platform_export_requires_explicit_flag_and_audits_distinctly(tmp_path):
    """Scenario 7: Full-platform export fails without allow_full_platform_export=True and logs distinct action."""
    db = TestSessionLocal()
    try:
        _store_for_org(db, 101, "org-1222-alpha", "gemini", "synth-fp-alpha")
        _store_for_org(db, 202, "org-1222-beta", "claude", "synth-fp-beta")

        with pytest.raises(vault_recovery.RecoveryAuthorizationError, match="allow_full_platform_export=True"):
            with vault_recovery.authorized_vault_recovery(
                reason="Missing explicit full platform flag",
                scope=vault_recovery.RECOVERY_SCOPE_FULL_PLATFORM_EXPORT,
                allow_full_platform_export=False,
            ):
                pass

        with pytest.raises(vault_recovery.RecoveryAuthorizationError):
            with vault_recovery.authorized_vault_recovery(
                reason="Restore scope cannot run full export",
                scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
            ):
                vault_recovery.export_vault_credentials(db, str(tmp_path / "denied.json"))

        full_path = tmp_path / "full_platform.json"
        with vault_recovery.authorized_vault_recovery(
            reason="Approved disaster recovery snapshot",
            scope=vault_recovery.RECOVERY_SCOPE_FULL_PLATFORM_EXPORT,
            allow_full_platform_export=True,
        ):
            count = vault_recovery.export_vault_credentials(db, str(full_path))
        assert count == 2

        audit = db.query(models.AuditLog).filter(models.AuditLog.action == "vault_full_platform_exported").one()
        assert audit.organization_id is None
        assert "Approved disaster recovery snapshot" in audit.command
        assert "count=2, org_count=2" in audit.command
    finally:
        db.close()


def test_08_atomic_multi_credential_restore_rolls_back_completely_on_mid_batch_failure(tmp_path, monkeypatch):
    """Scenario 8: Failure mid-batch after writing earlier rows rolls back all VaultCredential and AuditLog rows."""
    db = TestSessionLocal()
    observer_db = TestSessionLocal()
    try:
        backup_path = tmp_path / "atomic_fail.json"
        _write_encrypted_v3_backup(
            backup_path,
            [
                {"organization_id": "org-1222-alpha", "provider": "gemini", "secret": "synth-rollback-1"},
                {"organization_id": "org-1222-beta", "provider": "claude", "secret": "synth-rollback-2"},
                {"organization_id": "org-1222-gamma", "provider": "openai", "secret": "synth-rollback-3"},
            ],
        )

        real_upsert = vault._upsert_encrypted_credential
        call_counter = {"n": 0}

        def _failing_on_second_upsert(*args, **kwargs):
            call_counter["n"] += 1
            if call_counter["n"] == 2:
                raise RuntimeError("Simulated database failure on second credential write")
            return real_upsert(*args, **kwargs)

        monkeypatch.setattr(vault, "_upsert_encrypted_credential", _failing_on_second_upsert)

        with vault_recovery.authorized_vault_recovery(
            reason="Atomicity rollback stress test",
            scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
        ):
            with pytest.raises(RuntimeError, match="Simulated database failure"):
                vault_recovery.import_vault_credentials(db, str(backup_path))

        # Both session and independent observer session see zero partial credentials & zero AuditLog rows
        assert db.query(models.VaultCredential).count() == 0
        assert db.query(models.AuditLog).count() == 0
        assert observer_db.query(models.VaultCredential).count() == 0
        assert observer_db.query(models.AuditLog).count() == 0
    finally:
        observer_db.close()
        db.close()


def test_09_10_conflict_policy_default_reject_and_explicit_overwrite(tmp_path):
    """Scenarios 9 & 10: Default on_conflict='reject' raises VaultConflictError atomically; 'overwrite' updates + audits."""
    db = TestSessionLocal()
    existing_secret = "synth-original-beta-secret-999"
    new_alpha_secret = "synth-new-alpha-secret-111"
    replacement_beta_secret = "synth-replaced-beta-secret-888"
    try:
        _store_for_org(db, 202, "org-1222-beta", "gemini", existing_secret)
        initial_audit_count = db.query(models.AuditLog).count()

        backup_path = tmp_path / "conflict_backup.json"
        _write_encrypted_v3_backup(
            backup_path,
            [
                {"organization_id": "org-1222-alpha", "provider": "gemini", "secret": new_alpha_secret},
                {"organization_id": "org-1222-beta", "provider": "gemini", "secret": replacement_beta_secret},
            ],
        )

        with vault_recovery.authorized_vault_recovery(
            reason="Conflict policy reject then overwrite verification",
            scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
        ):
            # 1. Default policy rejects conflict and rolls back earlier org-1222-alpha write cleanly
            with pytest.raises(vault.VaultConflictError) as exc_info:
                vault_recovery.import_vault_credentials(db, str(backup_path))

            assert existing_secret not in str(exc_info.value)
            assert replacement_beta_secret not in str(exc_info.value)
            assert _retrieve_for_org(db, 202, "org-1222-beta", "gemini") == existing_secret
            assert _retrieve_for_org(db, 101, "org-1222-alpha", "gemini") is None
            assert db.query(models.AuditLog).count() == initial_audit_count

            # 2. Explicit overwrite replaces conflicting record and stores new record in single transaction
            restored = vault_recovery.import_vault_credentials(
                db,
                str(backup_path),
                on_conflict=vault_recovery.CONFLICT_POLICY_OVERWRITE,
            )
            assert restored == 2

        assert _retrieve_for_org(db, 101, "org-1222-alpha", "gemini") == new_alpha_secret
        assert _retrieve_for_org(db, 202, "org-1222-beta", "gemini") == replacement_beta_secret

        overwritten_audits = (
            db.query(models.AuditLog)
            .filter(models.AuditLog.action == "vault_credential_overwritten")
            .all()
        )
        assert len(overwritten_audits) == 1
        assert overwritten_audits[0].organization_id == "org-1222-beta"
        assert overwritten_audits[0].target == "gemini"

        summary_audit = (
            db.query(models.AuditLog)
            .filter(models.AuditLog.action == "vault_credentials_imported")
            .one()
        )
        assert "overwritten=1" in summary_audit.command
        assert "inserted=1" in summary_audit.command
    finally:
        db.close()


def test_11_unknown_inactive_archived_or_missing_org_fails_closed(tmp_path):
    """Scenario 11: Unknown, suspended, archived, or missing organization_id fails closed with zero writes."""
    db = TestSessionLocal()
    try:
        invalid_batches = [
            [
                {"organization_id": "org-1222-alpha", "provider": "gemini", "secret": "synth-1"},
                {"organization_id": "org-unknown-xyz", "provider": "gemini", "secret": "synth-2"},
            ],
            [
                {"organization_id": "org-1222-suspended", "provider": "gemini", "secret": "synth-3"},
            ],
            [
                {"organization_id": "org-1222-archived", "provider": "gemini", "secret": "synth-4"},
            ],
            [
                {"provider": "gemini", "secret": "synth-5"},
            ],
        ]

        with vault_recovery.authorized_vault_recovery(
            reason="Validate strict org checks during restore",
            scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
        ):
            for idx, creds in enumerate(invalid_batches):
                f = tmp_path / f"invalid_org_{idx}.json"
                _write_encrypted_v3_backup(f, creds)  # type: ignore[arg-type]
                with pytest.raises(ValueError):
                    vault_recovery.import_vault_credentials(db, str(f))
                assert db.query(models.VaultCredential).count() == 0
                assert db.query(models.AuditLog).count() == 0
    finally:
        db.close()


def test_12_legacy_v1_requires_explicit_allow_flag_and_target_org(tmp_path):
    """Scenario 12: Legacy flat v1 backups reject missing allow_legacy_v1=True or missing target org."""
    db = TestSessionLocal()
    try:
        legacy_file = tmp_path / "legacy_v1.json"
        legacy_file.write_text(json.dumps({"gemini": "synth-v1-gem", "claude": "synth-v1-cld"}), encoding="utf-8")
        legacy_file.chmod(0o600)

        with vault_recovery.authorized_vault_recovery(
            reason="Legacy flat v1 backup gate check",
            scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
        ):
            with pytest.raises(ValueError, match="allow_legacy_v1=True"):
                vault_recovery.import_vault_credentials(
                    db, str(legacy_file), legacy_target_organization_id="org-1222-alpha"
                )
            with pytest.raises(ValueError, match="explicit validated legacy_target_organization_id"):
                vault_recovery.import_vault_credentials(db, str(legacy_file), allow_legacy_v1=True)

            assert (
                vault_recovery.import_vault_credentials(
                    db,
                    str(legacy_file),
                    allow_legacy_v1=True,
                    legacy_target_organization_id="org-1222-alpha",
                )
                == 2
            )

        assert _retrieve_for_org(db, 101, "org-1222-alpha", "gemini") == "synth-v1-gem"
        assert (
            db.query(models.VaultCredential)
            .filter(models.VaultCredential.organization_id == models.LEGACY_ORG_ID)
            .count()
            == 0
        )
    finally:
        db.close()


def test_13_zero_secrets_in_logs_exceptions_and_audit(tmp_path, caplog):
    """Scenario 13: Plaintext secrets never appear in logs, exceptions, or AuditLog records."""
    db = TestSessionLocal()
    secret_alpha = "synth-secret-zero-leak-alpha-777"
    secret_new = "synth-secret-zero-leak-new-888"
    try:
        _store_for_org(db, 101, "org-1222-alpha", "gemini", secret_alpha)

        export_path = tmp_path / "clean_export.json"
        conflict_path = tmp_path / "conflict_export.json"
        _write_encrypted_v3_backup(
            conflict_path,
            [
                {"organization_id": "org-1222-alpha", "provider": "gemini", "secret": secret_new},
            ],
        )

        with caplog.at_level(logging.DEBUG):
            with vault_recovery.authorized_vault_recovery(
                reason="Verify secret non-disclosure across logs and audits",
                scope=vault_recovery.RECOVERY_SCOPE_SINGLE_ORG_EXPORT,
                target_organization_id="org-1222-alpha",
            ):
                vault_recovery.export_vault_credentials(db, str(export_path), organization_id="org-1222-alpha")

            with vault_recovery.authorized_vault_recovery(
                reason="Verify conflict exception omits secret material",
                scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
            ):
                with pytest.raises(vault.VaultConflictError) as conflict_exc:
                    vault_recovery.import_vault_credentials(db, str(conflict_path))
                assert secret_alpha not in str(conflict_exc.value)
                assert secret_new not in str(conflict_exc.value)

                vault_recovery.import_vault_credentials(
                    db,
                    str(conflict_path),
                    on_conflict=vault_recovery.CONFLICT_POLICY_OVERWRITE,
                )

        assert secret_alpha not in caplog.text
        assert secret_new not in caplog.text

        for row in db.query(models.AuditLog).all():
            combined = f"{row.action} {row.target} {row.command} {row.username} {row.status}"
            assert secret_alpha not in combined
            assert secret_new not in combined
    finally:
        db.close()


def test_14_zero_call_stack_inspection_in_vault_or_recovery_code():
    """Scenario 14: Neither app.core.vault nor app.cli.vault_recovery uses inspect or stack-frame checks."""
    files_to_check = [
        BACKEND_ROOT / "app" / "core" / "vault.py",
        BACKEND_ROOT / "app" / "cli" / "vault_recovery.py",
    ]
    forbidden_attrs = {"currentframe", "stack", "getouterframes", "getinnerframes", "_getframe"}

    for path in files_to_check:
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name != "inspect", f"Forbidden `import inspect` in {path}"
            elif isinstance(node, ast.ImportFrom):
                assert node.module != "inspect", f"Forbidden `from inspect import ...` in {path}"
            elif isinstance(node, ast.Attribute):
                assert node.attr not in forbidden_attrs, f"Forbidden frame call {node.attr} in {path}"
            elif isinstance(node, ast.Name):
                assert node.id not in forbidden_attrs, f"Forbidden frame identifier {node.id} in {path}"
        assert "is_internal_recovery" not in src
        assert "_assert_internal_recovery_boundary" not in src


def test_15_fastapi_runtime_never_imports_cli_recovery_and_exposes_no_http_routes(tmp_path, monkeypatch):
    """Scenario 15: Web runtime cannot reach offline CLI recovery, and CLI main subcommands work offline."""
    # 1. Fresh Python subprocess importing app.main must NOT load app.cli or app.cli.vault_recovery
    probe = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; "
                "from app.main import app; "
                "loaded = [m for m in sys.modules if m == 'app.cli' or m.startswith('app.cli.')]; "
                "assert not loaded, f'CLI modules loaded by app.main: {loaded}'; "
                "paths = [getattr(r, 'path', '') for r in app.routes]; "
                "bad = [p for p in paths if any(k in p.lower() for k in ('recovery', 'export', 'import', 'backup')) and 'vault' in p.lower()]; "
                "assert not bad, f'Unexpected vault recovery routes: {bad}'; "
                "print('OK')"
            ),
        ],
        cwd=str(BACKEND_ROOT),
        env={
            **os.environ,
            "PYTHONPATH": str(BACKEND_ROOT),
            "DATABASE_URL": TEST_DB_URL,
            "AEGISCORE_ENV": "test",
            "PYTHONDONTWRITEBYTECODE": "1",
        },
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert probe.returncode == 0, f"Subprocess failed: stdout={probe.stdout!r}, stderr={probe.stderr!r}"
    assert "OK" in probe.stdout

    # 2. Static AST check across backend/app (outside app/cli) confirms zero app.cli imports
    app_dir = BACKEND_ROOT / "app"
    for py_file in app_dir.rglob("*.py"):
        if py_file.is_relative_to(app_dir / "cli") or py_file.is_relative_to(app_dir / "skills"):
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith("app.cli"), f"{py_file} imports {alias.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith("app.cli"), f"{py_file} imports {node.module}"

    # 3. Verify cli_main single-org export and import subcommands end-to-end against TestSessionLocal
    import app.db.session as db_session

    monkeypatch.setattr(db_session, "SessionLocal", TestSessionLocal)
    db = TestSessionLocal()
    try:
        _store_for_org(db, 101, "org-1222-alpha", "gemini", "synth-cli-end2end-001")
    finally:
        db.close()

    cli_export = tmp_path / "cli_out.json"
    rc_export = vault_recovery.cli_main(
        [
            "export",
            "--output",
            str(cli_export),
            "--reason",
            "CLI subcommand single-org export test",
            "--organization-id",
            "org-1222-alpha",
        ]
    )
    assert rc_export == 0
    assert cli_export.exists()

    db = TestSessionLocal()
    try:
        db.query(models.VaultCredential).delete()
        db.commit()
    finally:
        db.close()

    rc_import = vault_recovery.cli_main(
        [
            "import",
            "--input",
            str(cli_export),
            "--reason",
            "CLI subcommand atomic restore test",
        ]
    )
    assert rc_import == 0

    db = TestSessionLocal()
    try:
        assert _retrieve_for_org(db, 101, "org-1222-alpha", "gemini") == "synth-cli-end2end-001"
    finally:
        db.close()


def test_16_encrypted_backup_envelope_confidentiality_and_tamper_rejection(tmp_path, monkeypatch):
    """Phase 1.2.2.3: Exported backups are AES-256-GCM encrypted at rest and reject tampering/wrong keys."""
    db = TestSessionLocal()
    synth_secret = "synth-confidential-secret-998877"
    try:
        _store_for_org(db, 101, "org-1222-alpha", "gemini", synth_secret)

        key_dir = tmp_path / "keys"
        key_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        key_file = key_dir / "dedicated_backup.key"
        key_file.write_text(os.urandom(32).hex(), encoding="utf-8")
        key_file.chmod(0o600)

        wrong_key_file = key_dir / "wrong_backup.key"
        wrong_key_file.write_text(os.urandom(32).hex(), encoding="utf-8")
        wrong_key_file.chmod(0o600)

        monkeypatch.delenv(vault_recovery.BACKUP_KEY_ENV, raising=False)

        backup_dir = tmp_path / "backups"
        backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        enc_path = backup_dir / "vault_v3.enc.json"

        with vault_recovery.authorized_vault_recovery(
            reason="Encrypted backup confidentiality test",
            scope=vault_recovery.RECOVERY_SCOPE_SINGLE_ORG_EXPORT,
            target_organization_id="org-1222-alpha",
        ):
            count = vault_recovery.export_vault_credentials(
                db, str(enc_path), organization_id="org-1222-alpha", key_file=str(key_file)
            )
        assert count == 1

        raw_text = enc_path.read_text(encoding="utf-8")
        assert synth_secret not in raw_text
        assert "org-1222-alpha" not in raw_text
        assert "gemini" not in raw_text

        envelope = json.loads(raw_text)
        assert envelope["schema_version"] == 3
        assert envelope["format"] == vault_recovery.VAULT_BACKUP_ENVELOPE_FORMAT
        assert envelope["cipher"] == "AES-256-GCM"
        assert envelope["key_mode"] == vault_recovery.BACKUP_KEY_MODE_DEDICATED
        assert "kdf" not in envelope

        db.query(models.VaultCredential).delete()
        db.commit()

        with vault_recovery.authorized_vault_recovery(
            reason="Reject wrong key and tampered encrypted envelopes",
            scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
        ):
            # 1. Wrong dedicated key fails closed before any DB writes
            with pytest.raises(vault_recovery.BackupEncryptionError, match="decryption failed"):
                vault_recovery.import_vault_credentials(db, str(enc_path), key_file=str(wrong_key_file))
            assert db.query(models.VaultCredential).count() == 0

            # 2. Tampered ciphertext fails AEAD tag check
            tampered = dict(envelope)
            ct_bytes = bytearray(base64.b64decode(tampered["ciphertext"]))
            ct_bytes[0] ^= 0xFF
            tampered["ciphertext"] = base64.b64encode(bytes(ct_bytes)).decode("ascii")
            tampered_path = backup_dir / "tampered_ct.json"
            tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
            tampered_path.chmod(0o600)
            with pytest.raises(vault_recovery.BackupEncryptionError, match="decryption failed"):
                vault_recovery.import_vault_credentials(db, str(tampered_path), key_file=str(key_file))

            # 3. Tampered AAD fails closed
            bad_aad = dict(envelope)
            bad_aad["aad"] = "aegiscore:vault_backup:v3:tampered"
            bad_aad_path = backup_dir / "tampered_aad.json"
            bad_aad_path.write_text(json.dumps(bad_aad), encoding="utf-8")
            bad_aad_path.chmod(0o600)
            with pytest.raises(vault_recovery.BackupEncryptionError, match="AAD"):
                vault_recovery.import_vault_credentials(db, str(bad_aad_path), key_file=str(key_file))

            # 4. Plaintext v2 backup rejected by default unless allow_plaintext_v2=True
            plain_v2_path = backup_dir / "legacy_plain_v2.json"
            plain_v2_path.write_text(
                json.dumps(
                    {
                        "schema_version": 2,
                        "credential_count": 1,
                        "credentials": [
                            {"organization_id": "org-1222-alpha", "provider": "gemini", "secret": synth_secret}
                        ],
                    }
                ),
                encoding="utf-8",
            )
            plain_v2_path.chmod(0o600)
            with pytest.raises(vault_recovery.BackupEncryptionError, match="allow_plaintext_v2"):
                vault_recovery.import_vault_credentials(db, str(plain_v2_path))

            # 5. Correct dedicated key decrypts & restores atomically
            assert vault_recovery.import_vault_credentials(db, str(enc_path), key_file=str(key_file)) == 1
        assert _retrieve_for_org(db, 101, "org-1222-alpha", "gemini") == synth_secret
    finally:
        db.close()


def test_17_backup_key_isolation_and_file_separation_enforced(tmp_path, monkeypatch):
    """Phase 1.2.2.3: Reject missing keys, co-located key files, loose permissions, symlinks, and Vault KEK reuse."""
    db = TestSessionLocal()
    try:
        _store_for_org(db, 101, "org-1222-alpha", "gemini", "synth-key-isolation-001")
        monkeypatch.delenv(vault_recovery.BACKUP_KEY_ENV, raising=False)
        monkeypatch.delenv(vault_recovery.BACKUP_KEY_FILE_ENV, raising=False)

        backup_dir = tmp_path / "backups"
        backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        out_path = backup_dir / "out.enc.json"

        with vault_recovery.authorized_vault_recovery(
            reason="Key isolation negative test suite",
            scope=vault_recovery.RECOVERY_SCOPE_SINGLE_ORG_EXPORT,
            target_organization_id="org-1222-alpha",
        ):
            # 1. Missing backup key fails closed without creating output file
            monkeypatch.delenv(vault_recovery.BACKUP_KEY_FILE_ENV, raising=False)
            with pytest.raises(vault_recovery.BackupEncryptionError, match="separately managed backup key"):
                vault_recovery.export_vault_credentials(db, str(out_path), organization_id="org-1222-alpha")
            assert not out_path.exists()

            # 2. Key file in SAME directory as backup fails closed
            colocated_key = backup_dir / "colocated.key"
            colocated_key.write_text(os.urandom(32).hex(), encoding="utf-8")
            colocated_key.chmod(0o600)
            with pytest.raises(PermissionError, match="stored separately"):
                vault_recovery.export_vault_credentials(
                    db, str(out_path), organization_id="org-1222-alpha", key_file=str(colocated_key)
                )

            # 3. Loose key file permissions (0644) fail closed
            sep_dir = tmp_path / "keys"
            sep_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            loose_key = sep_dir / "loose.key"
            loose_key.write_text(os.urandom(32).hex(), encoding="utf-8")
            loose_key.chmod(0o644)
            with pytest.raises(PermissionError, match="Insecure permissions"):
                vault_recovery.export_vault_credentials(
                    db, str(out_path), organization_id="org-1222-alpha", key_file=str(loose_key)
                )

            # 4. Symlink key file fails closed
            good_key = sep_dir / "good.key"
            good_key.write_text(os.urandom(32).hex(), encoding="utf-8")
            good_key.chmod(0o600)
            sym_key = sep_dir / "sym.key"
            sym_key.symlink_to(good_key)
            with pytest.raises(PermissionError, match="symlink"):
                vault_recovery.export_vault_credentials(
                    db, str(out_path), organization_id="org-1222-alpha", key_file=str(sym_key)
                )

            # 5. Reusing active Vault database KEK as backup key fails closed
            db_kek = vault.get_active_kms_provider().get_master_key(1)
            kek_reuse_file = sep_dir / "db_kek_reuse.key"
            kek_reuse_file.write_text(db_kek.hex(), encoding="utf-8")
            kek_reuse_file.chmod(0o600)
            with pytest.raises(vault_recovery.BackupEncryptionError, match="distinct from the Vault database KEK"):
                vault_recovery.export_vault_credentials(
                    db, str(out_path), organization_id="org-1222-alpha", key_file=str(kek_reuse_file)
                )
    finally:
        db.close()


def test_18_interactive_passphrase_prompt_and_no_cli_arg_secrets(tmp_path, monkeypatch):
    """Phase 1.2.2.3: Interactive passphrase encryption via getpass works; CLI exposes zero key/passphrase value args."""
    monkeypatch.delenv(vault_recovery.BACKUP_KEY_ENV, raising=False)
    monkeypatch.delenv(vault_recovery.BACKUP_KEY_FILE_ENV, raising=False)

    # CLI must NEVER expose raw secret value arguments like --passphrase or --key
    rc_bad_arg = vault_recovery.cli_main(["export", "--passphrase", "forbidden-cli-secret", "--output", "x", "--reason", "y", "--organization-id", "z"])
    assert rc_bad_arg == vault_recovery.EXIT_USAGE_ERROR
    rc_bad_arg2 = vault_recovery.cli_main(["export", "--key", "forbidden-cli-key", "--output", "x", "--reason", "y", "--organization-id", "z"])
    assert rc_bad_arg2 == vault_recovery.EXIT_USAGE_ERROR

    db = TestSessionLocal()
    synth_val = "synth-passphrase-protected-secret-555"
    passphrase_val = "correct-horse-battery-staple-99"
    try:
        _store_for_org(db, 101, "org-1222-alpha", "gemini", synth_val)
        enc_path = tmp_path / "backups" / "passphrase_v3.enc.json"

        with vault_recovery.authorized_vault_recovery(
            reason="Interactive passphrase encryption check",
            scope=vault_recovery.RECOVERY_SCOPE_SINGLE_ORG_EXPORT,
            target_organization_id="org-1222-alpha",
        ):
            # Mismatch confirmation rejects
            mismatch_answers = iter([passphrase_val, "different-passphrase-123"])
            monkeypatch.setattr(getpass, "getpass", lambda _prompt="": next(mismatch_answers))
            with pytest.raises(vault_recovery.BackupEncryptionError, match="do not match"):
                vault_recovery.export_vault_credentials(
                    db, str(enc_path), organization_id="org-1222-alpha", prompt_passphrase=True
                )

            # Short passphrase rejects
            monkeypatch.setattr(getpass, "getpass", lambda _prompt="": "too-short")
            with pytest.raises(vault_recovery.BackupEncryptionError, match="at least 12"):
                vault_recovery.export_vault_credentials(
                    db, str(enc_path), organization_id="org-1222-alpha", prompt_passphrase=True
                )

            # Matching strong interactive passphrase succeeds
            monkeypatch.setattr(getpass, "getpass", lambda _prompt="": passphrase_val)
            count = vault_recovery.export_vault_credentials(
                db, str(enc_path), organization_id="org-1222-alpha", prompt_passphrase=True
            )
            assert count == 1

        raw_text = enc_path.read_text(encoding="utf-8")
        assert synth_val not in raw_text
        assert passphrase_val not in raw_text
        env_obj = json.loads(raw_text)
        assert env_obj["key_mode"] == vault_recovery.BACKUP_KEY_MODE_PASSPHRASE
        assert env_obj["kdf"]["algorithm"] == "scrypt"

        db.query(models.VaultCredential).delete()
        db.commit()

        with vault_recovery.authorized_vault_recovery(
            reason="Interactive passphrase decryption check",
            scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
        ):
            monkeypatch.setattr(getpass, "getpass", lambda _prompt="": "wrong-passphrase-12345")
            with pytest.raises(vault_recovery.BackupEncryptionError, match="decryption failed"):
                vault_recovery.import_vault_credentials(db, str(enc_path), prompt_passphrase=True)

            monkeypatch.setattr(getpass, "getpass", lambda _prompt="": passphrase_val)
            assert vault_recovery.import_vault_credentials(db, str(enc_path), prompt_passphrase=True) == 1

        assert _retrieve_for_org(db, 101, "org-1222-alpha", "gemini") == synth_val
    finally:
        db.close()


def test_19_subprocess_cli_entrypoint_and_exit_codes(tmp_path, monkeypatch):
    """Phase 1.2.2.3/1.2.2.5: Subprocess `python3 -m app.cli.vault_recovery` fail-closed & CLI exit codes."""
    op_name, uid_val = vault_recovery.resolve_trusted_os_operator()
    base_env = {
        **os.environ,
        "PYTHONPATH": str(BACKEND_ROOT),
        "DATABASE_URL": TEST_DB_URL,
        "AEGISCORE_ENV": "test",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    base_env.pop(vault_recovery.DISALLOWED_RECOVERY_OPERATORS_ENV, None)
    base_env.pop(vault_recovery.BACKUP_KEY_ENV, None)
    base_env.pop(vault_recovery.BACKUP_KEY_FILE_ENV, None)

    def _run_raw_cli(args: list[str], extra_env: dict[str, str] | None = None):
        env = dict(base_env)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, "-m", "app.cli.vault_recovery", *args],
            cwd=str(BACKEND_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def _run_authorized_subproc_cli(
        args: list[str],
        extra_env: dict[str, str] | None = None,
        pass_fds: tuple[int, ...] = (),
    ):
        env = dict(base_env)
        if extra_env:
            env.update(extra_env)
        runner = (
            "import os, sys; "
            "from app.cli import vault_recovery; "
            "vault_recovery._policy_uids_loader = lambda: {os.geteuid()}; "
            "raise SystemExit(vault_recovery.cli_main(sys.argv[1:]))"
        )
        return subprocess.run(
            [sys.executable, "-c", runner, *args],
            cwd=str(BACKEND_ROOT),
            env=env,
            capture_output=True,
            text=True,
            pass_fds=pass_fds,
            timeout=60,
        )

    db = TestSessionLocal()
    synth_cli_secret = "synth-subprocess-cli-secret-2026"
    try:
        _store_for_org(db, 101, "org-1222-alpha", "gemini", synth_cli_secret)
    finally:
        db.close()

    key_dir = tmp_path / "cli_keys"
    key_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    key_file = key_dir / "cli_backup.key"
    key_file.write_text(os.urandom(32).hex(), encoding="utf-8")
    key_file.chmod(0o600)

    wrong_key_file = key_dir / "wrong_cli_backup.key"
    wrong_key_file.write_text(os.urandom(32).hex(), encoding="utf-8")
    wrong_key_file.chmod(0o600)

    out_dir = tmp_path / "cli_backups"
    out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    backup_file = out_dir / "alpha_subproc.enc.json"

    # 1. Real unmocked CLI --help returns 0
    res_help = _run_raw_cli(["--help"])
    assert res_help.returncode == vault_recovery.EXIT_OK

    # 2. Real unmocked CLI fails closed (exit 3) even when caller injects AEGISCORE_VAULT_RECOVERY_OPERATORS
    res_env_bypass = _run_raw_cli(
        [
            "export",
            "--output",
            str(backup_file),
            "--reason",
            "Caller env self-authorization attempt",
            "--full-platform",
            "--key-file",
            str(key_file),
        ],
        extra_env={vault_recovery.DISALLOWED_RECOVERY_OPERATORS_ENV: f"{op_name},uid:{uid_val},{uid_val}"},
    )
    assert res_env_bypass.returncode == vault_recovery.EXIT_AUTH_ERROR
    assert not backup_file.exists()

    # 3. Mutually exclusive --organization-id and --full-platform returns usage exit code 2
    res_bad_flags = _run_raw_cli(
        [
            "export",
            "--output",
            str(backup_file),
            "--reason",
            "Bad mutex flags",
            "--organization-id",
            "org-1222-alpha",
            "--full-platform",
        ]
    )
    assert res_bad_flags.returncode == vault_recovery.EXIT_USAGE_ERROR

    # 4. Authorized single-org export with separate --key-file returns 0 & encrypts at rest
    res_export = _run_authorized_subproc_cli(
        [
            "export",
            "--output",
            str(backup_file),
            "--reason",
            "Authorized subprocess single-org export",
            "--organization-id",
            "org-1222-alpha",
            "--key-file",
            str(key_file),
        ]
    )
    assert res_export.returncode == vault_recovery.EXIT_OK, res_export.stderr
    assert backup_file.exists()
    assert synth_cli_secret not in backup_file.read_text(encoding="utf-8")

    # 5. Re-export to pre-existing path returns file error exit code 4
    res_exists = _run_authorized_subproc_cli(
        [
            "export",
            "--output",
            str(backup_file),
            "--reason",
            "Overwrite refusal check",
            "--organization-id",
            "org-1222-alpha",
            "--key-file",
            str(key_file),
        ]
    )
    assert res_exists.returncode == vault_recovery.EXIT_FILE_ERROR

    # 6. Import conflict under default reject policy returns conflict exit code 5 without leaking secret
    res_conflict = _run_authorized_subproc_cli(
        [
            "import",
            "--input",
            str(backup_file),
            "--reason",
            "Conflict reject exit code check",
            "--key-file",
            str(key_file),
        ]
    )
    assert res_conflict.returncode == vault_recovery.EXIT_CONFLICT_ERROR
    assert synth_cli_secret not in (res_conflict.stdout + res_conflict.stderr)

    # 7. Wrong key returns crypto/validation exit code 6
    res_wrong_key = _run_authorized_subproc_cli(
        [
            "import",
            "--input",
            str(backup_file),
            "--reason",
            "Wrong key decryption failure check",
            "--key-file",
            str(wrong_key_file),
        ]
    )
    assert res_wrong_key.returncode == vault_recovery.EXIT_CRYPTO_OR_VALIDATION_ERROR

    # 8. Wipe DB & restore via subprocess import returns 0
    db = TestSessionLocal()
    try:
        db.query(models.VaultCredential).delete()
        db.commit()
    finally:
        db.close()

    res_import = _run_authorized_subproc_cli(
        [
            "import",
            "--input",
            str(backup_file),
            "--reason",
            "Authorized subprocess restore",
            "--key-file",
            str(key_file),
        ]
    )
    assert res_import.returncode == vault_recovery.EXIT_OK, res_import.stderr

    db = TestSessionLocal()
    try:
        assert _retrieve_for_org(db, 101, "org-1222-alpha", "gemini") == synth_cli_secret
    finally:
        db.close()

    # 9. Subprocess --passphrase-fd encrypted full-platform export + overwrite restore
    pass_file = out_dir / "full_pass_subproc.enc.json"
    cli_passphrase = "offline-dr-passphrase-2026-strong\n".encode("utf-8")

    r_fd, w_fd = os.pipe()
    try:
        os.write(w_fd, cli_passphrase)
        os.close(w_fd)
        w_fd = -1
        res_fd_exp = _run_authorized_subproc_cli(
            [
                "export",
                "--output",
                str(pass_file),
                "--reason",
                "Subprocess full-platform FD passphrase export",
                "--full-platform",
                "--passphrase-fd",
                str(r_fd),
            ],
            pass_fds=(r_fd,),
        )
    finally:
        if w_fd != -1:
            os.close(w_fd)
        os.close(r_fd)
    assert res_fd_exp.returncode == vault_recovery.EXIT_OK, res_fd_exp.stderr
    assert synth_cli_secret not in pass_file.read_text(encoding="utf-8")

    r_fd2, w_fd2 = os.pipe()
    try:
        os.write(w_fd2, cli_passphrase)
        os.close(w_fd2)
        w_fd2 = -1
        res_fd_imp = _run_authorized_subproc_cli(
            [
                "import",
                "--input",
                str(pass_file),
                "--reason",
                "Subprocess overwrite restore via FD passphrase",
                "--on-conflict",
                "overwrite",
                "--passphrase-fd",
                str(r_fd2),
            ],
            pass_fds=(r_fd2,),
        )
    finally:
        if w_fd2 != -1:
            os.close(w_fd2)
        os.close(r_fd2)
    assert res_fd_imp.returncode == vault_recovery.EXIT_OK, res_fd_imp.stderr

    db = TestSessionLocal()
    try:
        assert _retrieve_for_org(db, 101, "org-1222-alpha", "gemini") == synth_cli_secret
    finally:
        db.close()


def test_20_trusted_root_policy_file_security_and_uid_checks(tmp_path, monkeypatch):
    """Phase 1.2.2.5 Cases 1-6: Policy requires root ownership, safe dir, non-writable/non-symlink/non-hardlink."""
    monkeypatch.setattr(vault_recovery, "_policy_uids_loader", None)
    euid = os.geteuid()
    monkeypatch.setenv(vault_recovery.DISALLOWED_RECOVERY_OPERATORS_ENV, f"{euid},uid:{euid}")

    # 1. Non-root-owned policy file is rejected cleanly (real kam UID != 0)
    non_root_dir = tmp_path / "non_root_dir"
    non_root_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    pol = non_root_dir / "vault_recovery_operators.conf"
    pol.write_text(f"uid:{euid}\n", encoding="utf-8")
    pol.chmod(0o600)
    monkeypatch.setattr(vault_recovery, "_RECOVERY_POLICY_PATH", str(pol))
    with pytest.raises(vault_recovery.RecoveryAuthorizationError, match="Unsafe ownership"):
        vault_recovery.get_authorized_os_operators()

    # Track real FDs for policy dir & file so we can selectively simulate root st_uid=0
    real_open = os.open
    real_fstat = os.fstat
    root_sim_fds: set[int] = set()

    def _stat_as_root(st):
        vals = list(st)
        vals[4] = 0  # st_uid = 0
        return os.stat_result(vals)

    def _fstat_wrapper(fd):
        st = real_fstat(fd)
        if fd in root_sim_fds:
            return _stat_as_root(st)
        return st

    # 2. Group/world writable policy file rejected even when root-owned
    pol.chmod(0o660)
    root_sim_fds.clear()

    def _open_marking_root(path_or_name, flags, mode=0o777, *, dir_fd=None):
        fd = real_open(path_or_name, flags, mode, dir_fd=dir_fd) if dir_fd is not None else real_open(path_or_name, flags, mode)
        if path_or_name in {str(non_root_dir), "vault_recovery_operators.conf", "hard_policy.conf"}:
            root_sim_fds.add(fd)
        return fd

    monkeypatch.setattr(os, "open", _open_marking_root)
    monkeypatch.setattr(os, "fstat", _fstat_wrapper)
    with pytest.raises(vault_recovery.RecoveryAuthorizationError, match="writable"):
        vault_recovery.get_authorized_os_operators()

    pol.chmod(0o646)
    with pytest.raises(vault_recovery.RecoveryAuthorizationError, match="writable"):
        vault_recovery.get_authorized_os_operators()

    # 3. Unsafe parent directory (group/world writable 0770) rejected even when policy file is 0640 root
    pol.chmod(0o640)
    non_root_dir.chmod(0o770)
    with pytest.raises(vault_recovery.RecoveryAuthorizationError, match="parent directory"):
        vault_recovery.get_authorized_os_operators()

    # 4. Symlinked policy file and hardlinked policy file rejected
    non_root_dir.chmod(0o755)
    sym_pol = non_root_dir / "sym_policy.conf"
    sym_pol.symlink_to(pol)
    monkeypatch.setattr(vault_recovery, "_RECOVERY_POLICY_PATH", str(sym_pol))
    with pytest.raises(vault_recovery.RecoveryAuthorizationError, match="symlink"):
        vault_recovery.get_authorized_os_operators()

    hard_pol = non_root_dir / "hard_policy.conf"
    os.link(pol, hard_pol)
    monkeypatch.setattr(vault_recovery, "_RECOVERY_POLICY_PATH", str(hard_pol))
    with pytest.raises(vault_recovery.RecoveryAuthorizationError, match="hardlinked"):
        vault_recovery.get_authorized_os_operators()
    hard_pol.unlink()

    # 5. Unreadable policy file fails closed
    monkeypatch.setattr(vault_recovery, "_RECOVERY_POLICY_PATH", str(pol))
    pol.chmod(0o000)
    if euid != 0:
        with pytest.raises(vault_recovery.RecoveryAuthorizationError):
            vault_recovery.get_authorized_os_operators()

    # 6. Valid root-owned 0640 policy inside root-owned 0755 dir permits ONLY listed UIDs
    pol.chmod(0o640)
    pol.write_text("# Other operator only\nuid:65534\n", encoding="utf-8")
    with pytest.raises(vault_recovery.RecoveryAuthorizationError, match="not listed"):
        with vault_recovery.authorized_vault_recovery(
            reason="Unlisted UID must fail even when env set",
            scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
        ):
            pass

    pol.write_text(f"# Approved operators\nuid:{euid}\n65534\n", encoding="utf-8")
    with vault_recovery.authorized_vault_recovery(
        reason="Listed UID in valid root policy succeeds",
        scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
    ) as grant:
        assert grant.os_uid == euid


def test_21_scrypt_budgets_and_validation_before_allocation(tmp_path, monkeypatch):
    """Phase 1.2.2.5 Cases 8-14: Reject invalid/expensive Scrypt KDF BEFORE Scrypt() construction."""
    import app.cli.vault_recovery as vr

    db = TestSessionLocal()
    key_dir = tmp_path / "backups"
    key_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    passphrase = "strong-test-passphrase-2026"
    try:
        # Prepare a baseline encrypted envelope helper with bad KDF params
        def _write_bad_kdf_envelope(name: str, kdf_dict: dict) -> Path:
            p = key_dir / name
            env = {
                "schema_version": 3,
                "format": vr.VAULT_BACKUP_ENVELOPE_FORMAT,
                "exported_at": "2026-11-25T00:00:00+00:00",
                "cipher": vr.VAULT_BACKUP_CIPHER,
                "key_mode": vr.BACKUP_KEY_MODE_PASSPHRASE,
                "nonce": base64.b64encode(os.urandom(12)).decode("ascii"),
                "aad": f"aegiscore:vault_backup:v3:{vr.BACKUP_KEY_MODE_PASSPHRASE}",
                "ciphertext": base64.b64encode(b"0" * 32).decode("ascii"),
                "kdf": kdf_dict,
            }
            p.write_text(json.dumps(env), encoding="utf-8")
            p.chmod(0o600)
            return p

        # First verify legitimate default Schema v3 export & restore works unpatched (Case 8 & 29)
        _store_for_org(db, 101, "org-1222-alpha", "gemini", "synth-scrypt-compat-key")
        valid_backup = key_dir / "valid_v3_scrypt.enc.json"
        monkeypatch.setattr(getpass, "getpass", lambda _prompt="": passphrase)
        with vr.authorized_vault_recovery(reason="Valid v3 Scrypt export", scope=vr.RECOVERY_SCOPE_SINGLE_ORG_EXPORT, target_organization_id="org-1222-alpha"):
            assert vr.export_vault_credentials(db, str(valid_backup), organization_id="org-1222-alpha", prompt_passphrase=True) == 1
        db.query(models.VaultCredential).delete()
        db.commit()
        with vr.authorized_vault_recovery(reason="Valid v3 Scrypt restore", scope=vr.RECOVERY_SCOPE_RESTORE):
            assert vr.import_vault_credentials(db, str(valid_backup), prompt_passphrase=True) == 1
        assert _retrieve_for_org(db, 101, "org-1222-alpha", "gemini") == "synth-scrypt-compat-key"

        # Now prove Scrypt(...) is NEVER constructed for any out-of-budget or malformed KDF!
        class _FailIfConstructedScrypt:
            def __init__(self, *args, **kwargs):
                raise AssertionError(f"Scrypt constructed prior to validation! args={args}, kwargs={kwargs}")

        monkeypatch.setattr(vr, "Scrypt", _FailIfConstructedScrypt)
        good_salt_b64 = base64.b64encode(os.urandom(16)).decode("ascii")

        bad_cases = [
            # Case 9: Excessive N (> MAX_SCRYPT_N = 131072)
            ("excess_n.json", {"algorithm": "scrypt", "salt": good_salt_b64, "n": 262144, "r": 8, "p": 1, "length": 32}, "outside allowed bounds"),
            # Case 10: Excessive r (> MAX_SCRYPT_R = 8) and excessive p (> MAX_SCRYPT_P = 4)
            ("excess_r.json", {"algorithm": "scrypt", "salt": good_salt_b64, "n": 16384, "r": 16, "p": 1, "length": 32}, "outside allowed bounds"),
            ("excess_p.json", {"algorithm": "scrypt", "salt": good_salt_b64, "n": 16384, "r": 1, "p": 8, "length": 32}, "outside allowed bounds"),
            # Case 11: Within individual N<=131072, r<=8, p<=4, yet combined memory > 64 MiB
            ("excess_mem.json", {"algorithm": "scrypt", "salt": good_salt_b64, "n": 131072, "r": 8, "p": 1, "length": 32}, "memory budget"),
            # Case 12: Within memory (32 MiB) & individual bounds, yet N*r*p > 524288 work budget
            ("excess_work.json", {"algorithm": "scrypt", "salt": good_salt_b64, "n": 32768, "r": 8, "p": 3, "length": 32}, "work-factor budget"),
            # Case 13: Short (<16B), oversized (>64B), and overlong encoded salt
            ("short_salt.json", {"algorithm": "scrypt", "salt": base64.b64encode(b"a" * 8).decode(), "n": 32768, "r": 8, "p": 1, "length": 32}, "salt length"),
            ("big_salt.json", {"algorithm": "scrypt", "salt": base64.b64encode(b"a" * 65).decode(), "n": 32768, "r": 8, "p": 1, "length": 32}, "salt length"),
            ("huge_b64_salt.json", {"algorithm": "scrypt", "salt": "A" * 200, "n": 32768, "r": 8, "p": 1, "length": 32}, "maximum encoded length"),
            # Case 14: Malformed KDF fields
            ("bad_alg.json", {"algorithm": "pbkdf2", "salt": good_salt_b64, "n": 32768, "r": 8, "p": 1, "length": 32}, "KDF algorithm"),
            ("non_pow2.json", {"algorithm": "scrypt", "salt": good_salt_b64, "n": 24576, "r": 8, "p": 1, "length": 32}, "outside allowed bounds"),
            ("bool_n.json", {"algorithm": "scrypt", "salt": good_salt_b64, "n": True, "r": 8, "p": 1, "length": 32}, "outside allowed bounds"),
            ("extra_key.json", {"algorithm": "scrypt", "salt": good_salt_b64, "n": 32768, "r": 8, "p": 1, "length": 32, "evil": 1}, "Unsupported fields"),
            ("bad_len.json", {"algorithm": "scrypt", "salt": good_salt_b64, "n": 32768, "r": 8, "p": 1, "length": 64}, "derived length"),
        ]

        with vr.authorized_vault_recovery(reason="Verify pre-allocation KDF rejections", scope=vr.RECOVERY_SCOPE_RESTORE):
            for fname, kdf_obj, msg_regex in bad_cases:
                p = _write_bad_kdf_envelope(fname, kdf_obj)
                with pytest.raises(vr.BackupEncryptionError, match=msg_regex):
                    vr.import_vault_credentials(db, str(p), prompt_passphrase=True)
    finally:
        db.close()


def test_22_filesystem_bounds_ownership_hardlinks_and_toctou_checks(tmp_path, monkeypatch):
    """Phase 1.2.2.5 Cases 15-24: Size caps, symlinks, hardlinks, ownership, perms, TOCTOU immunity."""
    db = TestSessionLocal()
    try:
        key_dir = tmp_path / "keys"
        key_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        valid_key = key_dir / "valid.key"
        valid_key.write_text(os.urandom(32).hex(), encoding="utf-8")
        valid_key.chmod(0o600)

        bdir = tmp_path / "backups"
        bdir.mkdir(mode=0o700, parents=True, exist_ok=True)

        _store_for_org(db, 101, "org-1222-alpha", "gemini", "synth-fs-check-001")
        valid_backup = bdir / "valid.enc.json"
        with vault_recovery.authorized_vault_recovery(
            reason="Create valid backup for FS attack cases",
            scope=vault_recovery.RECOVERY_SCOPE_SINGLE_ORG_EXPORT,
            target_organization_id="org-1222-alpha",
        ):
            assert vault_recovery.export_vault_credentials(
                db, str(valid_backup), organization_id="org-1222-alpha", key_file=str(valid_key)
            ) == 1

        with vault_recovery.authorized_vault_recovery(
            reason="Filesystem hardening attack matrix",
            scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
        ):
            # Case 15: Oversized backup file (> 32 MiB) rejected BEFORE json.loads using sparse file
            oversized = bdir / "oversized_sparse.enc.json"
            fd_sp = os.open(str(oversized), os.O_CREAT | os.O_WRONLY, 0o600)
            try:
                os.ftruncate(fd_sp, vault_recovery.MAX_BACKUP_FILE_BYTES + 1)
            finally:
                os.close(fd_sp)
            oversized.chmod(0o600)
            with monkeypatch.context() as mp:
                mp.setattr(json, "loads", lambda *a, **k: (_ for _ in ()).throw(AssertionError("json.loads called on oversized file!")))
                with pytest.raises(ValueError, match="maximum allowed size"):
                    vault_recovery.import_vault_credentials(db, str(oversized), key_file=str(valid_key))
            oversized.unlink()

            # Case 16: Oversized ciphertext string rejected without base64 decoding arbitrary bulk
            monkeypatch.setattr(vault_recovery, "MAX_BACKUP_CIPHERTEXT_B64_BYTES", 1024)
            big_ct_file = bdir / "big_ct.enc.json"
            big_ct_file.write_text(json.dumps({**json.loads(valid_backup.read_text()), "ciphertext": "A" * 2048}), encoding="utf-8")
            big_ct_file.chmod(0o600)
            with pytest.raises(vault_recovery.BackupEncryptionError, match="ciphertext exceeds"):
                vault_recovery.import_vault_credentials(db, str(big_ct_file), key_file=str(valid_key))
            monkeypatch.setattr(vault_recovery, "MAX_BACKUP_CIPHERTEXT_B64_BYTES", vault_recovery.MAX_BACKUP_FILE_BYTES)

            # Case 17 & 18: Symlink backup file rejected via kernel O_NOFOLLOW even if Path.is_symlink/stat spoofed
            sym_backup = bdir / "sym_backup.enc.json"
            sym_backup.symlink_to(valid_backup)
            real_path_stat = Path.stat

            def _spoofed_stat(self, *, follow_symlinks=True):
                target = valid_backup if self == sym_backup else self
                return real_path_stat(target, follow_symlinks=follow_symlinks)

            with monkeypatch.context() as mp:
                mp.setattr(Path, "is_symlink", lambda self: False)
                mp.setattr(Path, "stat", _spoofed_stat)
                with pytest.raises(PermissionError, match="symlink"):
                    vault_recovery.import_vault_credentials(db, str(sym_backup), key_file=str(valid_key))

            # Case 19: Hardlinked key file rejected
            hard_key = key_dir / "hard_link.key"
            os.link(valid_key, hard_key)
            try:
                with pytest.raises(PermissionError, match="hardlinked"):
                    vault_recovery.import_vault_credentials(db, str(valid_backup), key_file=str(hard_key))
            finally:
                hard_key.unlink()

            # Case 20: Hardlinked backup file rejected
            hard_backup = bdir / "hard_backup.enc.json"
            os.link(valid_backup, hard_backup)
            try:
                with pytest.raises(PermissionError, match="hardlinked"):
                    vault_recovery.import_vault_credentials(db, str(hard_backup), key_file=str(valid_key))
            finally:
                hard_backup.unlink()

            # Case 21: Unsafe ownership on key file and backup file (uid != {0, euid}) rejected via fstat
            real_fstat = os.fstat
            target_mode_spoof = {"uid": 65534}

            def _bad_uid_on_file_fstat(fd):
                st = real_fstat(fd)
                if stat.S_ISREG(st.st_mode) and st.st_size < 10000 and st.st_uid == os.geteuid():
                    # Note lock file is size 0, key file / backup file > 10 bytes
                    if st.st_size > 0:
                        vals = list(st)
                        vals[4] = target_mode_spoof["uid"]
                        return os.stat_result(vals)
                return st

            with monkeypatch.context() as mp:
                mp.setattr(os, "fstat", _bad_uid_on_file_fstat)
                with pytest.raises(PermissionError, match="Unsafe ownership"):
                    vault_recovery.import_vault_credentials(db, str(valid_backup), key_file=str(valid_key))

            # Case 22: Unsafe permissions on parent dir (0777) rejected
            bdir.chmod(0o777)
            try:
                with pytest.raises(PermissionError, match="parent directory"):
                    vault_recovery.import_vault_credentials(db, str(valid_backup), key_file=str(valid_key))
            finally:
                bdir.chmod(0o700)

            # Case 23: Path replacement right before dir_fd-relative os.open cannot bypass descriptor check
            race_file = bdir / "race_target.enc.json"
            race_file.write_text(valid_backup.read_text(encoding="utf-8"), encoding="utf-8")
            race_file.chmod(0o600)
            real_open = os.open

            def _swap_before_file_open(path_arg, flags, mode=0o777, *, dir_fd=None):
                if dir_fd is not None and path_arg == "race_target.enc.json":
                    # Attacker chmods file to 0644 right after parent dir was opened
                    os.chmod(race_file, 0o644)
                return real_open(path_arg, flags, mode, dir_fd=dir_fd) if dir_fd is not None else real_open(path_arg, flags, mode)

            with monkeypatch.context() as mp:
                mp.setattr(os, "open", _swap_before_file_open)
                with pytest.raises(PermissionError, match="Insecure permissions"):
                    vault_recovery.import_vault_credentials(db, str(race_file), key_file=str(valid_key))
    finally:
        db.close()


def test_23_env_backup_key_rejection_dotenv_filtering_and_concurrency_lock(tmp_path, monkeypatch, caplog):
    """Phase 1.2.2.5: Reject raw backup keys from .env / unflagged env, and enforce concurrency lock."""
    import fcntl
    import importlib
    import app.core.config as cfg

    # 1. Verify config.py refuses to load recovery policy or backup keys from CWD .env
    cwd_env_dir = tmp_path / "evil_cwd"
    cwd_env_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    raw_hex_key = os.urandom(32).hex()
    (cwd_env_dir / ".env").write_text(
        f"{vault_recovery.DISALLOWED_RECOVERY_OPERATORS_ENV}=99999\n"
        f"{vault_recovery.BACKUP_KEY_ENV}={raw_hex_key}\n"
        f"{vault_recovery.BACKUP_KEY_FILE_ENV}=/tmp/evil.key\n",
        encoding="utf-8",
    )

    monkeypatch.chdir(cwd_env_dir)
    monkeypatch.delenv(vault_recovery.DISALLOWED_RECOVERY_OPERATORS_ENV, raising=False)
    monkeypatch.delenv(vault_recovery.BACKUP_KEY_ENV, raising=False)
    monkeypatch.delenv(vault_recovery.BACKUP_KEY_FILE_ENV, raising=False)
    importlib.reload(cfg)
    assert vault_recovery.DISALLOWED_RECOVERY_OPERATORS_ENV not in os.environ
    assert vault_recovery.BACKUP_KEY_ENV not in os.environ
    assert vault_recovery.BACKUP_KEY_FILE_ENV not in os.environ

    # 2. Even if externally placed in os.environ matching .env or without opt-in flag, reject raw key
    db = TestSessionLocal()
    try:
        _store_for_org(db, 101, "org-1222-alpha", "gemini", "synth-env-key-test")
        out_path = tmp_path / "backups" / "out.enc.json"
        monkeypatch.setenv(vault_recovery.BACKUP_KEY_ENV, raw_hex_key)

        with vault_recovery.authorized_vault_recovery(
            reason="Env raw key default rejection test",
            scope=vault_recovery.RECOVERY_SCOPE_SINGLE_ORG_EXPORT,
            target_organization_id="org-1222-alpha",
        ):
            # Rejected because present in CWD .env AND because env key is disabled by default
            with pytest.raises(vault_recovery.BackupEncryptionError, match="prohibited|disabled"):
                vault_recovery.export_vault_credentials(db, str(out_path), organization_id="org-1222-alpha")
            with pytest.raises(vault_recovery.BackupEncryptionError, match="prohibited"):
                vault_recovery.export_vault_credentials(
                    db, str(out_path), organization_id="org-1222-alpha", allow_env_backup_key=True
                )

        # Remove .env: unflagged env key STILL rejected; explicit opt-in warns and succeeds without logging key
        (cwd_env_dir / ".env").unlink()
        with vault_recovery.authorized_vault_recovery(
            reason="Explicit env key opt-in test",
            scope=vault_recovery.RECOVERY_SCOPE_SINGLE_ORG_EXPORT,
            target_organization_id="org-1222-alpha",
        ):
            with pytest.raises(vault_recovery.BackupEncryptionError, match="disabled by default"):
                vault_recovery.export_vault_credentials(db, str(out_path), organization_id="org-1222-alpha")
            with caplog.at_level(logging.WARNING):
                assert vault_recovery.export_vault_credentials(
                    db, str(out_path), organization_id="org-1222-alpha", allow_env_backup_key=True
                ) == 1
        assert raw_hex_key not in caplog.text

        # 3. Advisory cross-process lock blocks concurrent import cleanly
        lock_dir = tmp_path / "locks"
        lock_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        lock_file = lock_dir / "vault_recovery.lock"
        monkeypatch.setattr(vault_recovery, "_RECOVERY_LOCK_PATH_OVERRIDE", str(lock_file))
        monkeypatch.setattr(vault_recovery, "_RECOVERY_LOCK_TIMEOUT_SECONDS", 0.05)

        holder = subprocess.Popen(
            [
                sys.executable,
                "-c",
                (
                    "import fcntl, os, sys, time; "
                    "fd = os.open(sys.argv[1], os.O_CREAT | os.O_RDWR, 0o600); "
                    "os.fchmod(fd, 0o600); "
                    "fcntl.flock(fd, fcntl.LOCK_EX); "
                    "print('LOCKED', flush=True); "
                    "time.sleep(5)"
                ),
                str(lock_file),
            ],
            stdout=subprocess.PIPE,
            text=True,
        )
        try:
            ready = holder.stdout.readline().strip() if holder.stdout else ""
            assert ready == "LOCKED"
            lock_file.chmod(0o600)
            with vault_recovery.authorized_vault_recovery(
                reason="Concurrent import lock contention check",
                scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
            ):
                with pytest.raises(vault_recovery.RecoveryConcurrencyError, match="held by another process"):
                    vault_recovery.import_vault_credentials(db, str(out_path), allow_env_backup_key=True)
        finally:
            holder.terminate()
            holder.wait(timeout=5)
    finally:
        db.close()
        importlib.reload(cfg)


