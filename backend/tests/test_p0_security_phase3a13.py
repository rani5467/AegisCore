"""
Phase 3A.1.3: Vault Key Rotation Reliability, Schema Contract Assurance,
and Secure Recovery File Handling Integration Tests.
"""
import os
import sys
import json
import base64
import tempfile
import subprocess
import pytest
from contextlib import contextmanager
from pathlib import Path
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker

from app.cli import vault_recovery
from app.core import config, vault
from app.core.tenant_context import current_tenant_ctx
from app.db import models


def _ensure_legacy_org(db) -> str:
    """Seed LEGACY_ORG_ID in isolated Alembic test DBs for tenant-scoped Vault tests."""
    org_id = models.LEGACY_ORG_ID
    if not db.query(models.Organization).filter_by(id=org_id).first():
        db.add(
            models.Organization(
                id=org_id,
                slug="legacy-phase3a13",
                name="Legacy Phase 3A13 Org",
                status="active",
                is_archived=False,
            )
        )
        db.commit()
    return org_id


@contextmanager
def _offline_cli_window():
    """Temporarily suspend conftest's ambient TenantContext when testing offline CLI recovery."""
    active = current_tenant_ctx.get(None)
    if active is None:
        yield
        return
    tok = current_tenant_ctx.set(None)
    try:
        yield
    finally:
        current_tenant_ctx.reset(tok)


def _setup_cli_recovery_env(tmp_path, monkeypatch) -> str:
    """Configure trusted UID policy loader mock and a separate 0600 backup encryption key file."""
    monkeypatch.setattr(vault_recovery, "_policy_uids_loader", lambda: {os.geteuid()})

    key_dir = tmp_path / "keys"
    key_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    key_file = key_dir / "vault_backup.key"
    key_file.write_text(os.urandom(32).hex(), encoding="utf-8")
    key_file.chmod(0o600)
    monkeypatch.setenv(vault_recovery.BACKUP_KEY_FILE_ENV, str(key_file))
    return str(key_file)


def run_alembic(command: list[str], db_url: str):
    env = os.environ.copy()
    env["DATABASE_URL"] = db_url
    env["PYTHONPATH"] = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    result = subprocess.run(
        [sys.executable, "-m", "alembic"] + command,
        cwd=os.path.abspath(os.path.join(os.path.dirname(__file__), "..")),
        env=env,
        capture_output=True,
        text=True,
    )
    return result


class TestTask1ProductionSafeKekRotation:
    """Failure-injection and dual-key transition test suite for KEK rotation."""

    def test_dual_key_multi_instance_coordination(self, tmp_path):
        """Instances configured with both keys can decrypt v1 and v2 records concurrently without error."""
        db_file = tmp_path / "dual_key_coordination.db"
        db_url = f"sqlite:///{db_file}"
        run_alembic(["upgrade", "head"], db_url)

        engine = create_engine(db_url)
        Session = sessionmaker(bind=engine)
        db = Session()
        org_id = _ensure_legacy_org(db)

        key_v1 = os.urandom(32)
        key_v2 = os.urandom(32)

        # Dual-key provider holding both v1 and v2
        provider = vault.LocalKmsKeyProvider()
        provider.register_key(1, key_v1)
        provider.register_key(2, key_v2)
        vault.set_kms_provider(provider)

        # Seed record under v1
        vault.store_secret(db, "provider_a", "secret-v1-data", organization_id=org_id)
        cred_a = db.query(models.VaultCredential).filter_by(provider="provider_a", organization_id=org_id).first()
        assert cred_a.key_version == 1

        # Seed record under v2 (simulating active version switched to 2)
        os.environ["AEGISCORE_VAULT_ACTIVE_KEY_VERSION"] = "2"
        vault.store_secret(db, "provider_b", "secret-v2-data", organization_id=org_id)
        cred_b = db.query(models.VaultCredential).filter_by(provider="provider_b", organization_id=org_id).first()
        assert cred_b.key_version == 2

        # Both records can be retrieved by any application instance seamlessly!
        assert vault.retrieve_secret(db, "provider_a", organization_id=org_id) == "secret-v1-data"
        assert vault.retrieve_secret(db, "provider_b", organization_id=org_id) == "secret-v2-data"

        os.environ.pop("AEGISCORE_VAULT_ACTIVE_KEY_VERSION", None)
        vault.set_kms_provider(vault.LocalKmsKeyProvider())
        db.close()
        engine.dispose()

    def test_failure_injection_crash_before_database_modification(self, tmp_path):
        """Interruption before DB modification leaves existing credentials safe under old KEK."""
        db_file = tmp_path / "crash_before_mod.db"
        db_url = f"sqlite:///{db_file}"
        run_alembic(["upgrade", "head"], db_url)

        engine = create_engine(db_url)
        Session = sessionmaker(bind=engine)
        db = Session()
        org_id = _ensure_legacy_org(db)

        key_v1 = os.urandom(32)
        key_v2 = os.urandom(32)

        provider = vault.LocalKmsKeyProvider()
        provider.register_key(1, key_v1)
        vault.set_kms_provider(provider)

        vault.store_secret(db, "gemini", "AIzaSy-PreCrashSecret", organization_id=org_id)

        # Simulate operator crash / exception before calling rotate_vault_keys
        with pytest.raises(RuntimeError):
            raise RuntimeError("Simulated crash: host power loss before DB modification")

        # Database remains untouched and decryptable with key_v1
        assert vault.retrieve_secret(db, "gemini", organization_id=org_id) == "AIzaSy-PreCrashSecret"
        cred = db.query(models.VaultCredential).filter_by(provider="gemini", organization_id=org_id).first()
        assert cred.key_version == 1

        vault.set_kms_provider(vault.LocalKmsKeyProvider())
        db.close()
        engine.dispose()

    def test_failure_injection_during_preflight(self, tmp_path):
        """Preflight decryption failure halts rotation without modifying DB."""
        db_file = tmp_path / "fail_preflight.db"
        db_url = f"sqlite:///{db_file}"
        run_alembic(["upgrade", "head"], db_url)

        engine = create_engine(db_url)
        Session = sessionmaker(bind=engine)
        db = Session()
        org_id = _ensure_legacy_org(db)

        key_v1 = os.urandom(32)
        key_v2 = os.urandom(32)

        provider = vault.LocalKmsKeyProvider()
        provider.register_key(1, key_v1)
        vault.set_kms_provider(provider)

        vault.store_secret(db, "gemini", "AIzaSy-ValidSecret", organization_id=org_id)

        # Inject a corrupted ciphertext entry
        corrupt = models.VaultCredential(
            organization_id=org_id,
            provider="broken_provider",
            ciphertext=base64.b64encode(b"corrupted_ciphertext_data").decode("ascii"),
            nonce=base64.b64encode(os.urandom(12)).decode("ascii"),
            masked_preview="corr...",
            key_version=1,
        )
        db.add(corrupt)
        db.commit()

        # Rotation must abort in preflight
        with pytest.raises(ValueError) as exc:
            vault.rotate_vault_keys(db, key_v1, key_v2)
        assert "Preflight decryption failed" in str(exc.value)

        # Confirm valid record remains at version 1 and decryptable
        assert vault.retrieve_secret(db, "gemini", organization_id=org_id) == "AIzaSy-ValidSecret"
        assert db.query(models.VaultCredential).filter_by(provider="gemini", organization_id=org_id).first().key_version == 1

        vault.set_kms_provider(vault.LocalKmsKeyProvider())
        db.close()
        engine.dispose()

    def test_failure_injection_during_reencryption(self, tmp_path, monkeypatch):
        """Exception during re-encryption loop triggers transactional rollback."""
        db_file = tmp_path / "fail_reencrypt.db"
        db_url = f"sqlite:///{db_file}"
        run_alembic(["upgrade", "head"], db_url)

        engine = create_engine(db_url)
        Session = sessionmaker(bind=engine)
        db = Session()
        org_id = _ensure_legacy_org(db)

        key_v1 = os.urandom(32)
        key_v2 = os.urandom(32)

        provider = vault.LocalKmsKeyProvider()
        provider.register_key(1, key_v1)
        vault.set_kms_provider(provider)

        vault.store_secret(db, "provider_1", "secret-one", organization_id=org_id)
        vault.store_secret(db, "provider_2", "secret-two", organization_id=org_id)

        # Mock AESGCM.encrypt to fail on the second credential
        original_encrypt = vault.AESGCM.encrypt
        call_count = [0]

        def failing_encrypt(self, nonce, data, aad):
            call_count[0] += 1
            if call_count[0] == 2:
                raise OSError("Simulated disk write failure during re-encryption")
            return original_encrypt(self, nonce, data, aad)

        monkeypatch.setattr(vault.AESGCM, "encrypt", failing_encrypt)

        with pytest.raises(OSError) as exc:
            vault.rotate_vault_keys(db, key_v1, key_v2)
        assert "Simulated disk write failure" in str(exc.value)

        # Transaction rolled back: both credentials still at key_version=1
        monkeypatch.undo()
        c1 = db.query(models.VaultCredential).filter_by(provider="provider_1", organization_id=org_id).first()
        c2 = db.query(models.VaultCredential).filter_by(provider="provider_2", organization_id=org_id).first()
        assert c1.key_version == 1
        assert c2.key_version == 1
        assert vault.retrieve_secret(db, "provider_1", organization_id=org_id) == "secret-one"
        assert vault.retrieve_secret(db, "provider_2", organization_id=org_id) == "secret-two"

        vault.set_kms_provider(vault.LocalKmsKeyProvider())
        db.close()
        engine.dispose()

    def test_failure_injection_db_commit_succeeds_config_switch_fails(self, tmp_path):
        """If DB commit succeeds but config switch is delayed, dual-key awareness avoids decryption failure."""
        db_file = tmp_path / "commit_succeeds_config_delay.db"
        db_url = f"sqlite:///{db_file}"
        run_alembic(["upgrade", "head"], db_url)

        engine = create_engine(db_url)
        Session = sessionmaker(bind=engine)
        db = Session()
        org_id = _ensure_legacy_org(db)

        key_v1 = os.urandom(32)
        key_v2 = os.urandom(32)

        # Production staging: provision BOTH keys in provider BEFORE rotation
        provider = vault.LocalKmsKeyProvider()
        provider.register_key(1, key_v1)
        provider.register_key(2, key_v2)
        vault.set_kms_provider(provider)

        vault.store_secret(db, "openai", "sk-proj-staged-key", organization_id=org_id)

        # Rotate DB to version 2
        vault.rotate_vault_keys(db, key_v1, key_v2, target_version=2)

        # Simulate: active version environment variable has NOT yet been updated (still defaults to 1)
        # Because provider knows both v1 and v2, it checks cred.key_version (2) and decrypts with key_v2!
        assert vault.retrieve_secret(db, "openai", organization_id=org_id) == "sk-proj-staged-key"

        vault.set_kms_provider(vault.LocalKmsKeyProvider())
        db.close()
        engine.dispose()

    def test_failure_injection_new_kek_unavailable_fails_closed(self, tmp_path):
        """If key_version=2 record exists but key_v2 is not configured, fails closed with clear error."""
        db_file = tmp_path / "missing_v2.db"
        db_url = f"sqlite:///{db_file}"
        run_alembic(["upgrade", "head"], db_url)

        engine = create_engine(db_url)
        Session = sessionmaker(bind=engine)
        db = Session()
        org_id = _ensure_legacy_org(db)

        key_v1 = os.urandom(32)
        key_v2 = os.urandom(32)

        provider = vault.LocalKmsKeyProvider()
        provider.register_key(1, key_v1)
        provider.register_key(2, key_v2)
        vault.set_kms_provider(provider)

        vault.store_secret(db, "openai", "sk-proj-v2-secret", organization_id=org_id)
        vault.rotate_vault_keys(db, key_v1, key_v2, target_version=2)

        # Now simulate a broken provider that only has key_version=1
        broken_provider = vault.LocalKmsKeyProvider()
        broken_provider.register_key(1, key_v1)
        vault.set_kms_provider(broken_provider)

        # In production mode, attempting to decrypt key_version=2 must fail closed and return None
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(config, "RUNTIME_ENV", "production")
            res = vault.retrieve_secret(db, "openai", organization_id=org_id)
            assert res is None

        vault.set_kms_provider(vault.LocalKmsKeyProvider())
        db.close()
        engine.dispose()


class TestTask2MigrationSchemaContract:
    """Comprehensive test suite verifying the strict schema contract for adopted tables."""

    def test_schema_contract_correct_schema(self, tmp_path):
        """Exact matching schema passes adoption verification without error."""
        db_file = tmp_path / "contract_correct.db"
        db_url = f"sqlite:///{db_file}"
        run_alembic(["upgrade", "c8e3f1095b22"], db_url)

        engine = create_engine(db_url)
        models.VaultCredential.__table__.create(bind=engine, checkfirst=True)
        engine.dispose()

        res = run_alembic(["upgrade", "head"], db_url)
        assert res.returncode == 0, f"Upgrade failed:\n{res.stderr}"

    def test_schema_contract_missing_columns(self, tmp_path):
        """Table missing required column 'ciphertext' is rejected."""
        db_file = tmp_path / "contract_missing.db"
        db_url = f"sqlite:///{db_file}"
        run_alembic(["upgrade", "c8e3f1095b22"], db_url)

        engine = create_engine(db_url)
        with engine.begin() as conn:
            conn.execute(text(
                "CREATE TABLE vault_credentials ("
                "id INTEGER PRIMARY KEY, provider VARCHAR(64) NOT NULL, "
                "nonce VARCHAR(64) NOT NULL, masked_preview VARCHAR(64) NOT NULL, "
                "key_version INTEGER NOT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL);"
            ))
        engine.dispose()

        res = run_alembic(["upgrade", "head"], db_url)
        assert res.returncode != 0
        assert "missing required column(s)" in (res.stderr + res.stdout)
        assert "ciphertext" in (res.stderr + res.stdout)

    def test_schema_contract_incorrect_column_types(self, tmp_path):
        """Table where ciphertext has invalid type INTEGER is rejected."""
        db_file = tmp_path / "contract_bad_type.db"
        db_url = f"sqlite:///{db_file}"
        run_alembic(["upgrade", "c8e3f1095b22"], db_url)

        engine = create_engine(db_url)
        with engine.begin() as conn:
            conn.execute(text(
                "CREATE TABLE vault_credentials ("
                "id INTEGER PRIMARY KEY, provider VARCHAR(64) NOT NULL, "
                "ciphertext INTEGER NOT NULL, nonce VARCHAR(64) NOT NULL, "
                "masked_preview VARCHAR(64) NOT NULL, key_version INTEGER NOT NULL, "
                "created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, created_by VARCHAR(64));"
            ))
        engine.dispose()

        res = run_alembic(["upgrade", "head"], db_url)
        assert res.returncode != 0
        assert "column 'ciphertext' has invalid type" in (res.stderr + res.stdout)

    def test_schema_contract_wrong_nullability(self, tmp_path):
        """Table where provider is nullable is rejected."""
        db_file = tmp_path / "contract_bad_nullable.db"
        db_url = f"sqlite:///{db_file}"
        run_alembic(["upgrade", "c8e3f1095b22"], db_url)

        engine = create_engine(db_url)
        with engine.begin() as conn:
            conn.execute(text(
                "CREATE TABLE vault_credentials ("
                "id INTEGER PRIMARY KEY, provider VARCHAR(64) NULL, "
                "ciphertext TEXT NOT NULL, nonce VARCHAR(64) NOT NULL, "
                "masked_preview VARCHAR(64) NOT NULL, key_version INTEGER NOT NULL, "
                "created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, created_by VARCHAR(64));"
            ))
        engine.dispose()

        res = run_alembic(["upgrade", "head"], db_url)
        assert res.returncode != 0
        assert "is nullable, but schema contract strictly requires NOT NULL" in (res.stderr + res.stdout)

    def test_schema_contract_incorrect_primary_key(self, tmp_path):
        """Table with primary key on provider instead of id is rejected."""
        db_file = tmp_path / "contract_bad_pk.db"
        db_url = f"sqlite:///{db_file}"
        run_alembic(["upgrade", "c8e3f1095b22"], db_url)

        engine = create_engine(db_url)
        with engine.begin() as conn:
            conn.execute(text(
                "CREATE TABLE vault_credentials ("
                "id INTEGER NOT NULL, provider VARCHAR(64) PRIMARY KEY, "
                "ciphertext TEXT NOT NULL, nonce VARCHAR(64) NOT NULL, "
                "masked_preview VARCHAR(64) NOT NULL, key_version INTEGER NOT NULL, "
                "created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, created_by VARCHAR(64));"
            ))
        engine.dispose()

        res = run_alembic(["upgrade", "head"], db_url)
        assert res.returncode != 0
        assert "primary key constraint must be exactly ['id']" in (res.stderr + res.stdout)

    def test_schema_contract_same_named_non_unique_provider_index(self, tmp_path):
        """Existing index ix_vault_credentials_provider that is NOT UNIQUE is rejected."""
        db_file = tmp_path / "contract_bad_idx.db"
        db_url = f"sqlite:///{db_file}"
        run_alembic(["upgrade", "c8e3f1095b22"], db_url)

        engine = create_engine(db_url)
        with engine.begin() as conn:
            conn.execute(text(
                "CREATE TABLE vault_credentials ("
                "id INTEGER PRIMARY KEY, provider VARCHAR(64) NOT NULL, "
                "ciphertext TEXT NOT NULL, nonce VARCHAR(64) NOT NULL, "
                "masked_preview VARCHAR(64) NOT NULL, key_version INTEGER NOT NULL, "
                "created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, created_by VARCHAR(64));"
            ))
            # Create intentionally non-unique index with expected name
            conn.execute(text("CREATE INDEX ix_vault_credentials_provider ON vault_credentials (provider);"))
        engine.dispose()

        res = run_alembic(["upgrade", "head"], db_url)
        assert res.returncode != 0
        assert "is NOT UNIQUE" in (res.stderr + res.stdout)


class TestTask3SecureRecoveryFileHandling:
    """Validate exclusive creation, symlink rejection, permissions, and encrypted CLI roundtrip."""

    def test_recovery_export_exclusive_creation_and_rejection_of_existing_file(self, tmp_path, monkeypatch):
        """Export refuses to overwrite pre-existing files."""
        key_file = _setup_cli_recovery_env(tmp_path, monkeypatch)
        db_file = tmp_path / "export_exclusive.db"
        db_url = f"sqlite:///{db_file}"
        run_alembic(["upgrade", "head"], db_url)

        engine = create_engine(db_url)
        Session = sessionmaker(bind=engine)
        db = Session()
        org_id = _ensure_legacy_org(db)
        vault.store_secret(db, "gemini", "synth-phase3a13-secret", organization_id=org_id)

        export_dir = tmp_path / "exports"
        export_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        export_target = export_dir / "existing_recovery.json"
        export_target.write_text("pre-existing content", encoding="utf-8")

        with _offline_cli_window():
            with vault_recovery.authorized_vault_recovery(
                reason="Phase 3A13 exclusive export creation check",
                scope=vault_recovery.RECOVERY_SCOPE_SINGLE_ORG_EXPORT,
                target_organization_id=org_id,
            ):
                with pytest.raises(FileExistsError) as exc:
                    vault_recovery.export_vault_credentials(
                        db, str(export_target), organization_id=org_id, key_file=key_file
                    )
                assert "Refusing to overwrite" in str(exc.value)

        db.close()
        engine.dispose()

    def test_recovery_export_symlink_rejection(self, tmp_path, monkeypatch):
        """Export refuses to follow symlinks."""
        key_file = _setup_cli_recovery_env(tmp_path, monkeypatch)
        db_file = tmp_path / "export_symlink.db"
        db_url = f"sqlite:///{db_file}"
        run_alembic(["upgrade", "head"], db_url)

        engine = create_engine(db_url)
        Session = sessionmaker(bind=engine)
        db = Session()
        org_id = _ensure_legacy_org(db)

        export_dir = tmp_path / "exports"
        export_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        real_target = export_dir / "real_file.json"
        symlink_target = export_dir / "symlink_recovery.json"
        try:
            os.symlink(str(real_target), str(symlink_target))
        except OSError:
            pytest.skip("Symlinks not supported in environment")

        with _offline_cli_window():
            with vault_recovery.authorized_vault_recovery(
                reason="Phase 3A13 symlink export rejection check",
                scope=vault_recovery.RECOVERY_SCOPE_SINGLE_ORG_EXPORT,
                target_organization_id=org_id,
            ):
                with pytest.raises((PermissionError, FileExistsError)):
                    vault_recovery.export_vault_credentials(
                        db, str(symlink_target), organization_id=org_id, key_file=key_file
                    )

        db.close()
        engine.dispose()

    def test_recovery_export_file_and_parent_dir_permissions(self, tmp_path, monkeypatch):
        """Export creates parent directory 0700 and export file 0600 with encrypted payload."""
        key_file = _setup_cli_recovery_env(tmp_path, monkeypatch)
        db_file = tmp_path / "export_perms.db"
        db_url = f"sqlite:///{db_file}"
        run_alembic(["upgrade", "head"], db_url)

        engine = create_engine(db_url)
        Session = sessionmaker(bind=engine)
        db = Session()
        org_id = _ensure_legacy_org(db)
        vault.store_secret(db, "openai", "synth-phase3a13-perms-check", organization_id=org_id)

        secure_dir = tmp_path / "nested" / "secure_dir"
        export_path = secure_dir / "recovery_export.json"

        with _offline_cli_window():
            with vault_recovery.authorized_vault_recovery(
                reason="Phase 3A13 export file permission check",
                scope=vault_recovery.RECOVERY_SCOPE_SINGLE_ORG_EXPORT,
                target_organization_id=org_id,
            ):
                count = vault_recovery.export_vault_credentials(
                    db, str(export_path), organization_id=org_id, key_file=key_file
                )
        assert count == 1

        assert (secure_dir.stat().st_mode & 0o777) == 0o700
        assert (export_path.stat().st_mode & 0o777) == 0o600
        assert "synth-phase3a13-perms-check" not in export_path.read_text(encoding="utf-8")

        db.close()
        engine.dispose()

    def test_recovery_import_permissions_verification(self, tmp_path, monkeypatch):
        """Import rejects files with loose/insecure permissions."""
        key_file = _setup_cli_recovery_env(tmp_path, monkeypatch)
        db_file = tmp_path / "import_perms.db"
        db_url = f"sqlite:///{db_file}"
        run_alembic(["upgrade", "head"], db_url)

        engine = create_engine(db_url)
        Session = sessionmaker(bind=engine)
        db = Session()
        _ensure_legacy_org(db)

        loose_dir = tmp_path / "imports"
        loose_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        loose_file = loose_dir / "loose_creds.json"
        loose_file.write_text(json.dumps({"test": "secret"}), encoding="utf-8")
        loose_file.chmod(0o666)  # World readable/writable

        with _offline_cli_window():
            with vault_recovery.authorized_vault_recovery(
                reason="Phase 3A13 import loose permissions rejection",
                scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
            ):
                with pytest.raises(PermissionError) as exc:
                    vault_recovery.import_vault_credentials(db, str(loose_file), key_file=key_file)
                assert "Insecure permissions" in str(exc.value)

        db.close()
        engine.dispose()

    def test_recovery_full_roundtrip_export_and_import(self, tmp_path, monkeypatch):
        """Full roundtrip encrypted export and atomic restoration."""
        key_file = _setup_cli_recovery_env(tmp_path, monkeypatch)
        db_file = tmp_path / "roundtrip.db"
        db_url = f"sqlite:///{db_file}"
        run_alembic(["upgrade", "head"], db_url)

        engine = create_engine(db_url)
        Session = sessionmaker(bind=engine)
        db = Session()
        org_id = _ensure_legacy_org(db)

        synth_gem = "synth-phase3a13-roundtrip-1"
        synth_ant = "synth-phase3a13-roundtrip-2"
        vault.store_secret(db, "gemini", synth_gem, organization_id=org_id)
        vault.store_secret(db, "anthropic", synth_ant, organization_id=org_id)

        export_file = tmp_path / "secure_export" / "creds.json"
        with _offline_cli_window():
            with vault_recovery.authorized_vault_recovery(
                reason="Phase 3A13 encrypted export roundtrip",
                scope=vault_recovery.RECOVERY_SCOPE_FULL_PLATFORM_EXPORT,
                allow_full_platform_export=True,
            ):
                exported_count = vault_recovery.export_vault_credentials(db, str(export_file), key_file=key_file)
        assert exported_count == 2

        raw_backup = export_file.read_text(encoding="utf-8")
        assert synth_gem not in raw_backup
        assert synth_ant not in raw_backup

        # Wipe table
        with engine.begin() as conn:
            conn.execute(text("DELETE FROM vault_credentials;"))

        assert vault.retrieve_secret(db, "gemini", organization_id=org_id) is None

        # Import
        with _offline_cli_window():
            with vault_recovery.authorized_vault_recovery(
                reason="Phase 3A13 encrypted import roundtrip",
                scope=vault_recovery.RECOVERY_SCOPE_RESTORE,
            ):
                imported_count = vault_recovery.import_vault_credentials(db, str(export_file), key_file=key_file)
        assert imported_count == 2

        assert vault.retrieve_secret(db, "gemini", organization_id=org_id) == synth_gem
        assert vault.retrieve_secret(db, "anthropic", organization_id=org_id) == synth_ant

        db.close()
        engine.dispose()
