"""Phase 1.2.2 regression tests (updated for Phase 1.2.2.2 CLI boundary): Vault backup & restore.

Covers:
1. Duplicate provider names across organizations export cleanly without collision.
2. Version-2 export format preserves organization_id and all records.
3. Restore preserves original organization IDs without cross-org overwrites.
4. Export and import counts reflect exact record counts across organizations.
5. Unknown, inactive, or archived organization IDs fail closed before writes.
6. Missing or blank organization_id in backup fails closed (no LEGACY_ORG_ID fallback).
7. Legacy flat v1 backups reject implicit flags/target and require explicit allow_legacy_v1=True + validated org.
8. Zero silent credential reassignment to LEGACY_ORG_ID.
9. Zero secret values in logs, AuditLog rows, or exception messages.
10. File permissions (0700 dir, 0600 file, O_EXCL, O_NOFOLLOW/symlinks), AuditLog
    organization attribution, and offline CLI recovery guards remain intact.
"""

from __future__ import annotations

import json
import logging
import os
import stat

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

TEST_DB_PATH = "/tmp/aegiscore_test_phase122_backup.db"
TEST_DB_URL = f"sqlite:///{TEST_DB_PATH}"

test_engine = create_engine(
    TEST_DB_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)

from app.cli import vault_recovery
from app.core import vault
from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx
from app.db import models


@pytest.fixture(scope="module", autouse=True)
def isolated_backup_db():
    """Disposable SQLite DB with active, inactive, archived, and legacy orgs."""
    if os.path.exists(TEST_DB_PATH):
        os.remove(TEST_DB_PATH)

    models.Base.metadata.create_all(bind=test_engine)
    db = TestSessionLocal()
    try:
        orgs = [
            models.Organization(id=models.LEGACY_ORG_ID, slug="legacy", name="Legacy Default", status="active", is_archived=False),
            models.Organization(id="org-b122-alpha", slug="b122-alpha", name="Backup Alpha", status="active", is_archived=False),
            models.Organization(id="org-b122-beta", slug="b122-beta", name="Backup Beta", status="active", is_archived=False),
            models.Organization(id="org-b122-gamma", slug="b122-gamma", name="Backup Gamma", status="active", is_archived=False),
            models.Organization(id="org-b122-suspended", slug="b122-suspended", name="Suspended Org", status="suspended", is_archived=False),
            models.Organization(id="org-b122-archived", slug="b122-archived", name="Archived Org", status="active", is_archived=True),
        ]
        db.add_all(orgs)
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
def clean_vault_tables(monkeypatch, tmp_path):
    assert current_tenant_ctx.get(None) is None
    monkeypatch.setattr(vault_recovery, "_policy_uids_loader", lambda: {os.geteuid()})

    key_dir = tmp_path / "_vault_keys"
    key_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    key_file = key_dir / "backup.key"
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


def test_01_02_04_multi_org_duplicate_provider_export_preserves_all_records(tmp_path):
    """Scenarios 1, 2, 4: Org A and B export identical provider names with exact record counts."""
    db = TestSessionLocal()
    try:
        _store_for_org(db, 101, "org-b122-alpha", "gemini", "synth-alpha-gemini-key-001")
        _store_for_org(db, 101, "org-b122-alpha", "claude", "synth-alpha-claude-key-002")
        _store_for_org(db, 202, "org-b122-beta", "gemini", "synth-beta-gemini-key-003")
        _store_for_org(db, 202, "org-b122-beta", "claude", "synth-beta-claude-key-004")

        export_path = tmp_path / "secure_dir" / "multi_org_backup.json"
        with vault_recovery.authorized_vault_recovery(
            reason="Full platform export test across multiple tenants",
            scope=vault_recovery.RECOVERY_SCOPE_FULL_PLATFORM_EXPORT,
            allow_full_platform_export=True,
        ):
            count = vault_recovery.export_vault_credentials(db, str(export_path))
        assert count == 4

        raw_text = export_path.read_text(encoding="utf-8")
        for leaked_val in (
            "synth-alpha-gemini-key-001",
            "synth-alpha-claude-key-002",
            "synth-beta-gemini-key-003",
            "synth-beta-claude-key-004",
        ):
            assert leaked_val not in raw_text

        envelope = json.loads(raw_text)
        assert envelope["schema_version"] == vault_recovery.VAULT_BACKUP_SCHEMA_VERSION == 3
        assert envelope["format"] == vault_recovery.VAULT_BACKUP_ENVELOPE_FORMAT
        assert envelope["cipher"] == vault_recovery.VAULT_BACKUP_CIPHER

        # Restore into clean DB and confirm all 4 (org, provider) credentials survive without collision
        db.query(models.VaultCredential).delete()
        db.commit()
        with vault_recovery.authorized_vault_recovery(
            reason="Verify multi-org encrypted restore preserves all duplicate providers",
            scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
        ):
            restored = vault_recovery.import_vault_credentials(db, str(export_path))
        assert restored == 4
        assert _retrieve_for_org(db, 101, "org-b122-alpha", "gemini") == "synth-alpha-gemini-key-001"
        assert _retrieve_for_org(db, 101, "org-b122-alpha", "claude") == "synth-alpha-claude-key-002"
        assert _retrieve_for_org(db, 202, "org-b122-beta", "gemini") == "synth-beta-gemini-key-003"
        assert _retrieve_for_org(db, 202, "org-b122-beta", "claude") == "synth-beta-claude-key-004"
    finally:
        db.close()


def test_03_08_restore_preserves_original_org_ids_and_never_uses_legacy_org(tmp_path):
    """Scenarios 3, 8: Restore assigns every credential to its original org, never LEGACY_ORG_ID, and preserves unrelated orgs."""
    db = TestSessionLocal()
    try:
        _store_for_org(db, 101, "org-b122-alpha", "gemini", "synth-alpha-gem-111")
        _store_for_org(db, 202, "org-b122-beta", "gemini", "synth-beta-gem-222")

        export_path = tmp_path / "dr_backup.json"
        with vault_recovery.authorized_vault_recovery(
            reason="DR drill full-platform export",
            scope=vault_recovery.RECOVERY_SCOPE_FULL_PLATFORM_EXPORT,
            allow_full_platform_export=True,
        ):
            assert vault_recovery.export_vault_credentials(db, str(export_path)) == 2

        # Wipe alpha and beta credentials, and leave an untouched org-gamma secret in DB
        db.query(models.VaultCredential).delete()
        db.commit()
        _store_for_org(db, 303, "org-b122-gamma", "gemini", "synth-gamma-untouched-333")

        with vault_recovery.authorized_vault_recovery(
            reason="DR drill restore verification",
            scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
        ):
            restored = vault_recovery.import_vault_credentials(db, str(export_path))
        assert restored == 2

        assert _retrieve_for_org(db, 101, "org-b122-alpha", "gemini") == "synth-alpha-gem-111"
        assert _retrieve_for_org(db, 202, "org-b122-beta", "gemini") == "synth-beta-gem-222"
        assert _retrieve_for_org(db, 303, "org-b122-gamma", "gemini") == "synth-gamma-untouched-333"

        legacy_count = (
            db.query(models.VaultCredential)
            .filter(models.VaultCredential.organization_id == models.LEGACY_ORG_ID)
            .count()
        )
        assert legacy_count == 0
    finally:
        db.close()


def test_05_06_08_rejects_unknown_inactive_missing_or_duplicate_org_atomically(tmp_path):
    """Scenarios 5, 6, 8: Unknown, inactive, archived, missing, or duplicate entries fail closed atomically."""
    db = TestSessionLocal()
    try:
        bad_payloads = [
            {
                "schema_version": 2,
                "credentials": [
                    {"organization_id": "org-b122-alpha", "provider": "gemini", "secret": "synth-should-rollback"},
                    {"organization_id": "org-does-not-exist", "provider": "gemini", "secret": "synth-bad-org"},
                ],
            },
            {
                "schema_version": 2,
                "credentials": [
                    {"organization_id": "org-b122-suspended", "provider": "gemini", "secret": "synth-susp"},
                ],
            },
            {
                "schema_version": 2,
                "credentials": [
                    {"organization_id": "org-b122-archived", "provider": "gemini", "secret": "synth-arch"},
                ],
            },
            {
                "schema_version": 2,
                "credentials": [
                    {"provider": "gemini", "secret": "synth-missing-org"},
                ],
            },
            {
                "schema_version": 2,
                "credentials": [
                    {"organization_id": "   ", "provider": "gemini", "secret": "synth-blank-org"},
                ],
            },
            {
                "schema_version": 2,
                "credentials": [
                    {"organization_id": "org-b122-alpha", "provider": "gemini", "secret": "synth-one"},
                    {"organization_id": "org-b122-alpha", "provider": "GEMINI", "secret": "synth-two"},
                ],
            },
            {
                "schema_version": 99,
                "credentials": [
                    {"organization_id": "org-b122-alpha", "provider": "gemini", "secret": "synth-v99"},
                ],
            },
        ]

        with vault_recovery.authorized_vault_recovery(
            reason="Validate rejection of malformed restore payloads",
            scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
        ):
            for idx, payload in enumerate(bad_payloads):
                f = tmp_path / f"bad_backup_{idx}.json"
                f.write_text(json.dumps(payload), encoding="utf-8")
                f.chmod(0o600)
                with pytest.raises(ValueError):
                    vault_recovery.import_vault_credentials(db, str(f))
                with pytest.raises(ValueError):
                    vault_recovery.import_vault_credentials(db, str(f), allow_plaintext_v2=True)
                assert db.query(models.VaultCredential).count() == 0
    finally:
        db.close()


def test_07_08_legacy_flat_backup_requires_explicit_allow_flag_and_validated_org(tmp_path):
    """Scenarios 7, 8: Legacy flat v1 JSON backups reject missing flag/target and never auto-map to LEGACY_ORG_ID."""
    db = TestSessionLocal()
    try:
        legacy_file = tmp_path / "legacy_flat_v1.json"
        legacy_file.write_text(
            json.dumps({"gemini": "synth-legacy-gem-123", "virustotal": "synth-legacy-vt-456"}),
            encoding="utf-8",
        )
        legacy_file.chmod(0o600)

        with vault_recovery.authorized_vault_recovery(
            reason="Legacy v1 import policy verification",
            scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
        ):
            # 1. Legacy v1 rejected by default even if target org omitted or passed without allow_legacy_v1=True
            with pytest.raises(ValueError, match="allow_legacy_v1=True"):
                vault_recovery.import_vault_credentials(db, str(legacy_file))
            with pytest.raises(ValueError, match="allow_legacy_v1=True"):
                vault_recovery.import_vault_credentials(
                    db, str(legacy_file), legacy_target_organization_id="org-b122-alpha"
                )
            assert db.query(models.VaultCredential).count() == 0

            # 2. allow_legacy_v1=True without target org fails closed
            with pytest.raises(ValueError, match="explicit validated legacy_target_organization_id"):
                vault_recovery.import_vault_credentials(db, str(legacy_file), allow_legacy_v1=True)

            # 3. Blank legacy_target_organization_id fails closed
            with pytest.raises(ValueError, match="explicit validated legacy_target_organization_id"):
                vault_recovery.import_vault_credentials(
                    db,
                    str(legacy_file),
                    allow_legacy_v1=True,
                    legacy_target_organization_id="  ",
                )

            # 4. Unknown organization fails closed
            with pytest.raises(ValueError, match="Unknown target organization"):
                vault_recovery.import_vault_credentials(
                    db,
                    str(legacy_file),
                    allow_legacy_v1=True,
                    legacy_target_organization_id="org-fake",
                )

            # 5. Explicit allow_legacy_v1=True + valid org restores cleanly without touching LEGACY_ORG_ID
            imported = vault_recovery.import_vault_credentials(
                db,
                str(legacy_file),
                allow_legacy_v1=True,
                legacy_target_organization_id="org-b122-alpha",
            )
            assert imported == 2
            assert _retrieve_for_org(db, 101, "org-b122-alpha", "gemini") == "synth-legacy-gem-123"
            assert _retrieve_for_org(db, 101, "org-b122-alpha", "virustotal") == "synth-legacy-vt-456"
            assert (
                db.query(models.VaultCredential)
                .filter(models.VaultCredential.organization_id == models.LEGACY_ORG_ID)
                .count()
                == 0
            )

        # 6. Cannot mix legacy_target_organization_id with an encrypted v3 backup
        v3_file = tmp_path / "v3_export.json"
        with vault_recovery.authorized_vault_recovery(
            reason="Export single org v3 backup for negative mix test",
            scope=vault_recovery.RECOVERY_SCOPE_SINGLE_ORG_EXPORT,
            target_organization_id="org-b122-alpha",
        ):
            assert vault_recovery.export_vault_credentials(db, str(v3_file), organization_id="org-b122-alpha") == 2

        with vault_recovery.authorized_vault_recovery(
            reason="Reject legacy org override on encrypted v3 backup",
            scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
        ):
            with pytest.raises(ValueError, match="only valid for legacy unencrypted backups"):
                vault_recovery.import_vault_credentials(
                    db,
                    str(v3_file),
                    legacy_target_organization_id="org-b122-beta",
                )
    finally:
        db.close()


def test_09_10_no_secrets_in_logs_audit_attribution_and_file_protections(tmp_path, caplog):
    """Scenarios 9, 10: Permissions, symlinks, O_EXCL, org-attributed AuditLog, and zero secret disclosure."""
    db = TestSessionLocal()
    synth_a = "AIzaSySyntheticAlphaSecretBackup987654321"
    synth_b = "sk-ant-api03-SyntheticBetaSecretBackup123456"
    try:
        _store_for_org(db, 101, "org-b122-alpha", "gemini", synth_a)
        _store_for_org(db, 202, "org-b122-beta", "claude", synth_b)

        secure_dir = tmp_path / "vault_backups"
        export_file = secure_dir / "backup_v2.json"

        with caplog.at_level(logging.DEBUG):
            with vault_recovery.authorized_vault_recovery(
                reason="Scheduled DR full platform verification",
                scope=vault_recovery.RECOVERY_SCOPE_FULL_PLATFORM_EXPORT,
                allow_full_platform_export=True,
            ):
                count = vault_recovery.export_vault_credentials(db, str(export_file))
                assert count == 2

                assert (secure_dir.stat().st_mode & 0o777) == 0o700
                assert (export_file.stat().st_mode & 0o777) == 0o600
                assert stat.S_ISREG(export_file.stat().st_mode)

                # Exclusive O_EXCL overwrite refusal
                with pytest.raises(FileExistsError):
                    vault_recovery.export_vault_credentials(db, str(export_file))

            # Symlink and loose-permission rejection on import
            sym_path = tmp_path / "sym_backup.json"
            sym_path.symlink_to(export_file)
            loose_file = tmp_path / "loose_backup.json"
            loose_file.write_text(export_file.read_text(encoding="utf-8"), encoding="utf-8")
            loose_file.chmod(0o644)

            with vault_recovery.authorized_vault_recovery(
                reason="DR file permission and symlink negative checks",
                scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
            ):
                with pytest.raises(PermissionError):
                    vault_recovery.import_vault_credentials(db, str(sym_path))
                with pytest.raises(PermissionError, match="Insecure permissions"):
                    vault_recovery.import_vault_credentials(db, str(loose_file))

                db.query(models.VaultCredential).delete()
                db.commit()

                restored = vault_recovery.import_vault_credentials(db, str(export_file))
                assert restored == 2

        # Single-org export preserves organization attribution & distinct action in AuditLog
        single_org_export = secure_dir / "alpha_only.json"
        with vault_recovery.authorized_vault_recovery(
            reason="Single-org audit attribution verification",
            scope=vault_recovery.RECOVERY_SCOPE_SINGLE_ORG_EXPORT,
            target_organization_id="org-b122-alpha",
        ):
            assert (
                vault_recovery.export_vault_credentials(
                    db, str(single_org_export), organization_id="org-b122-alpha"
                )
                == 1
            )

        # Verify exported file, logs, and AuditLog rows never contain plaintext secrets
        raw_export = export_file.read_text(encoding="utf-8")
        assert synth_a not in raw_export
        assert synth_b not in raw_export
        assert synth_a not in caplog.text
        assert synth_b not in caplog.text

        audit_rows = db.query(models.AuditLog).all()
        assert any(
            a.action == "vault_single_org_exported" and a.organization_id == "org-b122-alpha"
            for a in audit_rows
        )
        assert any(
            a.action == "vault_full_platform_exported" and a.organization_id is None
            for a in audit_rows
        )
        assert any(a.action == "vault_credentials_imported" for a in audit_rows)
        assert any(
            a.action == "vault_credential_stored" and a.organization_id == "org-b122-beta"
            for a in audit_rows
        )
        for row in audit_rows:
            joined = f"{row.action} {row.target} {row.command} {row.username}"
            assert synth_a not in joined
            assert synth_b not in joined
    finally:
        db.close()


def test_internal_recovery_boundary_enforced(tmp_path, monkeypatch):
    """Recovery helpers fail closed outside authorized context, under TenantContext, or removed from vault.py."""
    db = TestSessionLocal()
    try:
        export_path = tmp_path / "blocked.json"

        # 1. Runtime app.core.vault must not expose removed recovery/backup helpers
        for removed_name in (
            "export_vault_credentials",
            "import_vault_credentials",
            "authorized_internal_recovery",
            "store_secret_internal_recovery",
            "retrieve_secret_internal_recovery",
            "delete_secret_internal_recovery",
            "_assert_internal_recovery_boundary",
            "RecoveryAuthorizationError",
        ):
            assert not hasattr(vault, removed_name), f"app.core.vault unexpectedly exposes {removed_name}"

        # 2. Active TenantContext blocks recovery entry & helper calls
        lc = ContextLifecycle(context_type="request")
        ctx = TenantContext(
            user_id=101,
            username="alpha_owner",
            organization_id="org-b122-alpha",
            workspace_id=None,
            organization_role="owner",
            workspace_role=None,
            request_id="req-blocked",
            scope="organization",
            lifecycle=lc,
        )
        tok = current_tenant_ctx.set(ctx)
        try:
            with pytest.raises(vault_recovery.RecoveryAuthorizationError):
                with vault_recovery.authorized_vault_recovery(
                    reason="Should fail while TenantContext active",
                    scope=vault_recovery.RECOVERY_SCOPE_SINGLE_ORG_MAINTENANCE,
                    target_organization_id="org-b122-alpha",
                ):
                    pass
            with pytest.raises(vault_recovery.RecoveryAuthorizationError):
                vault_recovery.store_secret_recovery(
                    db, "gemini", "synth-k", organization_id="org-b122-alpha"
                )
            with pytest.raises(vault_recovery.RecoveryAuthorizationError):
                vault_recovery.retrieve_secret_recovery(
                    db, "gemini", organization_id="org-b122-alpha"
                )
            with pytest.raises(vault_recovery.RecoveryAuthorizationError):
                vault_recovery.delete_secret_recovery(
                    db, "gemini", organization_id="org-b122-alpha"
                )
            with pytest.raises(vault_recovery.RecoveryAuthorizationError):
                vault_recovery.export_vault_credentials(
                    db, str(export_path), organization_id="org-b122-alpha"
                )
        finally:
            lc.close()
            current_tenant_ctx.reset(tok)

        # 3. Direct recovery calls without authorized_vault_recovery fail closed
        with pytest.raises(vault_recovery.RecoveryAuthorizationError):
            vault_recovery.export_vault_credentials(
                db, str(export_path), organization_id="org-b122-alpha"
            )
        with pytest.raises(vault_recovery.RecoveryAuthorizationError):
            vault_recovery.store_secret_recovery(
                db, "gemini", "synth-k", organization_id="org-b122-alpha"
            )

        # 4. Missing trusted policy fails closed even if caller sets legacy env var
        monkeypatch.setattr(vault_recovery, "_policy_uids_loader", None)
        monkeypatch.setenv(vault_recovery.DISALLOWED_RECOVERY_OPERATORS_ENV, str(os.geteuid()))
        monkeypatch.setattr(vault_recovery, "_RECOVERY_POLICY_PATH", str(tmp_path / "missing_policy.conf"))
        with pytest.raises(vault_recovery.RecoveryAuthorizationError):
            with vault_recovery.authorized_vault_recovery(
                reason="Missing trusted policy file",
                scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
            ):
                pass
    finally:
        db.close()
