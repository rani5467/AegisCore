"""Offline administrative Vault backup, restore, and disaster-recovery CLI.

SECURITY & TRUST BOUNDARY:
- Kept strictly separate from FastAPI web runtime modules (`app.main`, `app.api.*`).
- Never expose export, import, or recovery helpers via HTTP routes.
- Requires active `authorized_vault_recovery` context validated against the real
  effective OS UID (`os.geteuid()`) and a fixed root-owned policy file
  (`/etc/aegiscore/vault_recovery_operators.conf`). Environment variables (`AEGISCORE_VAULT_RECOVERY_OPERATORS`),
  `.env` files, and caller-supplied identities cannot authorize recovery.
- Exported backups are encrypted at rest with AES-256-GCM (Schema v3) using an
  externally managed 256-bit key file (`--key-file` / `AEGISCORE_VAULT_BACKUP_KEY_FILE`)
  or an explicit interactive / FD passphrase (`--prompt-passphrase` / `--passphrase-fd`)
  derived via Scrypt. Raw keys from `.env` are rejected.
- All policy, key, and backup file reads use directory-descriptor-relative
  `O_NOFOLLOW | O_CLOEXEC` opening and `os.fstat()` inode/ownership/link verification.
"""

from __future__ import annotations

import argparse
import base64
import errno
import fcntl
import getpass
import hmac
import json
import logging
import os
import pwd
import stat
import sys
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from dotenv import dotenv_values
from sqlalchemy.orm import Session

from app.core import config, vault
from app.core.tenant_context import get_current_tenant_context
from app.db import models

logger = logging.getLogger(__name__)

# Versioned Schema & Approved Crypto Profile
VAULT_BACKUP_SCHEMA_VERSION = 3
VAULT_LEGACY_V2_SCHEMA_VERSION = 2
VAULT_BACKUP_ENVELOPE_FORMAT = "aegiscore-vault-backup-encrypted"
VAULT_BACKUP_INNER_FORMAT = "aegiscore-vault-backup-payload-v3"
VAULT_BACKUP_CIPHER = "AES-256-GCM"
SCRYPT_PROFILE_V3 = "scrypt-v3-standard"

# Recovery Authorization Policy (root-owned fixed configuration; never caller env)
RECOVERY_POLICY_PATH = "/etc/aegiscore/vault_recovery_operators.conf"
_RECOVERY_POLICY_PATH: str = RECOVERY_POLICY_PATH
_policy_uids_loader: Optional[Callable[[], Set[int]]] = None
MAX_RECOVERY_POLICY_BYTES = 65536
MAX_RECOVERY_REASON_LENGTH = 500
MAX_UID_VALUE = 2**32 - 1

# Deprecated/disallowed env names kept as constants only to assert non-acceptance in tests
DISALLOWED_RECOVERY_OPERATORS_ENV = "AEGISCORE_VAULT_RECOVERY_OPERATORS"

# Backup key configuration
BACKUP_KEY_ENV = "AEGISCORE_VAULT_BACKUP_KEY"
BACKUP_KEY_FILE_ENV = "AEGISCORE_VAULT_BACKUP_KEY_FILE"
BACKUP_KEY_MODE_DEDICATED = "dedicated_key"
BACKUP_KEY_MODE_PASSPHRASE = "passphrase_scrypt"
VALID_BACKUP_KEY_MODES = frozenset({BACKUP_KEY_MODE_DEDICATED, BACKUP_KEY_MODE_PASSPHRASE})

# Approved Schema v3 Scrypt profile & strict pre-allocation resource budgets:
#   Default export: N=32768, r=8, p=1 -> ROMix memory ~32 MiB, work factor=262,144
#   Import budget:  memory = 128 * N * r + 128 * r * p <= 64 MiB (well below 128 MiB limit)
#                   work factor = N * r * p <= 524,288 (max 2x default CPU work)
MIN_BACKUP_PASSPHRASE_LENGTH = 12
SCRYPT_N = 32768
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_LENGTH = 32
MIN_SCRYPT_N = 16384
MAX_SCRYPT_N = 131072
MIN_SCRYPT_R = 1
MAX_SCRYPT_R = 8
MIN_SCRYPT_P = 1
MAX_SCRYPT_P = 4
MIN_SCRYPT_SALT_BYTES = 16
MAX_SCRYPT_SALT_BYTES = 64
MAX_SCRYPT_MEMORY_BYTES = 64 * 1024 * 1024
MAX_SCRYPT_WORK_FACTOR = 524288
ALLOWED_SCRYPT_KDF_KEYS = frozenset({"algorithm", "salt", "n", "r", "p", "length"})

# File, envelope, and key input limits
MAX_KEY_FILE_BYTES = 4096
MAX_BACKUP_FILE_BYTES = 32 * 1024 * 1024  # 32 MiB documented operational limit
MAX_BACKUP_CIPHERTEXT_B64_BYTES = MAX_BACKUP_FILE_BYTES
MAX_BACKUP_CIPHERTEXT_RAW_BYTES = 24 * 1024 * 1024
MAX_BACKUP_NONCE_B64_BYTES = 32
MAX_BACKUP_AAD_BYTES = 128
MAX_BACKUP_SALT_B64_BYTES = 128

# Advisory cross-process import lock settings (private override only for tests)
_RECOVERY_LOCK_PATH_OVERRIDE: Optional[str] = None
_RECOVERY_LOCK_TIMEOUT_SECONDS: float = 10.0

CONFLICT_POLICY_REJECT = "reject"
CONFLICT_POLICY_OVERWRITE = "overwrite"
VALID_CONFLICT_POLICIES = frozenset({CONFLICT_POLICY_REJECT, CONFLICT_POLICY_OVERWRITE})

RECOVERY_SCOPE_SINGLE_ORG_EXPORT = "single_org_export"
RECOVERY_SCOPE_FULL_PLATFORM_EXPORT = "full_platform_export"
RECOVERY_SCOPE_RESTORE = "restore"
RECOVERY_SCOPE_SINGLE_ORG_MAINTENANCE = "single_org_maintenance"
VALID_RECOVERY_SCOPES = frozenset(
    {
        RECOVERY_SCOPE_SINGLE_ORG_EXPORT,
        RECOVERY_SCOPE_FULL_PLATFORM_EXPORT,
        RECOVERY_SCOPE_RESTORE,
        RECOVERY_SCOPE_SINGLE_ORG_MAINTENANCE,
    }
)

# Deterministic CLI exit codes
EXIT_OK = 0
EXIT_RUNTIME_ERROR = 1
EXIT_USAGE_ERROR = 2
EXIT_AUTH_ERROR = 3
EXIT_FILE_ERROR = 4
EXIT_CONFLICT_ERROR = 5
EXIT_CRYPTO_OR_VALIDATION_ERROR = 6
EXIT_CONCURRENCY_ERROR = 7


class RecoveryAuthorizationError(PermissionError):
    """Raised when Vault recovery lacks valid OS-UID authorization from trusted policy."""
    pass


class BackupEncryptionError(ValueError):
    """Raised when backup key management, envelope crypto, or KDF budget validation fails."""
    pass


class RecoveryConcurrencyError(RuntimeError):
    """Raised when concurrent recovery import lock cannot be acquired safely."""
    pass


@dataclass(frozen=True)
class RecoveryAuthorizationContext:
    """Immutable authorization grant bound to the current OS UID and recovery scope."""

    os_operator: str
    os_uid: int
    reason: str
    scope: str
    target_organization_id: Optional[str] = None
    allow_full_platform_export: bool = False
    grant_id: str = field(default_factory=lambda: uuid.uuid4().hex)


_recovery_auth_ctx: ContextVar[Optional[RecoveryAuthorizationContext]] = ContextVar(
    "vault_offline_recovery_auth_ctx",
    default=None,
)


def resolve_trusted_os_operator() -> Tuple[str, int]:
    """Resolve current operating-system execution identity via effective UID."""
    uid = os.geteuid()
    try:
        pw_entry = pwd.getpwuid(uid)
        os_name = (pw_entry.pw_name or "").strip()
    except KeyError as exc:
        raise RecoveryAuthorizationError(
            f"Unable to resolve OS user identity for effective UID {uid}."
        ) from exc

    if not os_name or os_name.lower().startswith("user:"):
        raise RecoveryAuthorizationError(
            f"Resolved OS operator identity for UID {uid} is invalid."
        )
    return os_name, uid


def _open_verified_parent_dir(
    parent_dir: Path,
    *,
    allowed_uids: Set[int],
    require_owner_only_perms: bool = False,
    label: str,
) -> Tuple[int, os.stat_result]:
    """Safely open a parent directory with O_NOFOLLOW|O_DIRECTORY and verify fstat ownership/mode."""
    dir_flags = os.O_RDONLY
    for flag_name in ("O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC"):
        dir_flags |= getattr(os, flag_name, 0)

    try:
        dir_fd = os.open(str(parent_dir), dir_flags)
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"Parent directory for {label} does not exist: {parent_dir}") from exc
    except OSError as exc:
        if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
            raise PermissionError(
                f"Unsafe or symlinked parent directory rejected for {label}: {parent_dir}"
            ) from exc
        raise PermissionError(f"Cannot safely open parent directory for {label}: {parent_dir}") from exc

    try:
        dir_st = os.fstat(dir_fd)
        if not stat.S_ISDIR(dir_st.st_mode):
            raise PermissionError(f"Parent path for {label} is not a directory: {parent_dir}")
        if dir_st.st_uid not in allowed_uids:
            raise PermissionError(
                f"Unsafe ownership (uid={dir_st.st_uid}) on parent directory for {label}: {parent_dir}"
            )
        if os.name == "posix":
            if require_owner_only_perms and (dir_st.st_mode & 0o077) != 0:
                raise PermissionError(
                    f"Insecure permissions on parent directory for {label} ({oct(dir_st.st_mode & 0o777)}); "
                    "expected 0700 or stricter."
                )
            if (dir_st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)) != 0:
                raise PermissionError(
                    f"Unsafe group/world writable parent directory for {label}: {parent_dir} "
                    f"({oct(dir_st.st_mode & 0o777)})."
                )
        return dir_fd, dir_st
    except Exception:
        os.close(dir_fd)
        raise


def _open_verified_regular_file_ro(
    path_obj: Path,
    *,
    allowed_file_uids: Set[int],
    allowed_dir_uids: Set[int],
    max_bytes: int,
    require_owner_only_perms: bool,
    label: str,
) -> Tuple[int, os.stat_result, int, os.stat_result]:
    """Open a regular file safely relative to its verified parent dir_fd and inspect os.fstat(fd).

    Prevents path-replacement TOCTOU, symlinks (O_NOFOLLOW), hardlinks (st_nlink != 1),
    unsafe directory writability, unsafe ownership, and oversized files before reading.
    """
    filename = path_obj.name
    if not filename or filename in {".", ".."}:
        raise PermissionError(f"Invalid filename for {label}: {path_obj}")

    dir_fd, dir_st = _open_verified_parent_dir(
        path_obj.parent,
        allowed_uids=allowed_dir_uids,
        label=label,
    )
    file_fd: Optional[int] = None
    try:
        file_flags = os.O_RDONLY
        for flag_name in ("O_NOFOLLOW", "O_CLOEXEC"):
            file_flags |= getattr(os, flag_name, 0)

        try:
            file_fd = os.open(filename, file_flags, dir_fd=dir_fd)
        except FileNotFoundError as exc:
            raise FileNotFoundError(f"{label.capitalize()} not found: {path_obj}") from exc
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise PermissionError(f"Refusing symlink {label}: {path_obj}") from exc
            raise PermissionError(f"Cannot safely open {label} {path_obj}: {exc}") from exc

        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"{label.capitalize()} is not a regular file: {path_obj}")
        if st.st_nlink != 1:
            raise PermissionError(
                f"Refusing hardlinked {label} (st_nlink={st.st_nlink}): {path_obj}"
            )
        if st.st_uid not in allowed_file_uids:
            raise PermissionError(
                f"Unsafe ownership (uid={st.st_uid}) on {label}: {path_obj}"
            )
        if os.name == "posix":
            if require_owner_only_perms and (st.st_mode & 0o077) != 0:
                raise PermissionError(
                    f"Insecure permissions on {label}: {oct(st.st_mode & 0o777)}. Must be 0600 or stricter."
                )
            if (st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)) != 0:
                raise PermissionError(
                    f"Insecure group/world writable permissions on {label}: {oct(st.st_mode & 0o777)}."
                )
        if st.st_size > max_bytes:
            raise ValueError(
                f"{label.capitalize()} exceeds maximum allowed size ({st.st_size} > {max_bytes} bytes)."
            )

        return file_fd, st, dir_fd, dir_st
    except Exception:
        if file_fd is not None:
            try:
                os.close(file_fd)
            except OSError:
                pass
        os.close(dir_fd)
        raise


def _read_bounded_fd(fd: int, max_bytes: int, *, label: str) -> bytes:
    """Read up to max_bytes from an already-validated descriptor; abort if exceeded."""
    chunks: List[bytes] = []
    total = 0
    chunk_size = min(65536, max_bytes + 1)
    while True:
        chunk = os.read(fd, chunk_size)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(
                f"{label.capitalize()} exceeds maximum bounded read limit ({max_bytes} bytes)."
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _parse_policy_uids(raw_policy_text: str) -> Set[int]:
    """Parse strict numeric UID entries (<N> or uid:<N>) from root-owned policy file."""
    allowed_uids: Set[int] = set()
    for line_no, raw_line in enumerate(raw_policy_text.splitlines(), start=1):
        stripped = raw_line.split("#", 1)[0].strip()
        if not stripped:
            continue
        for token in stripped.replace(",", " ").split():
            item = token.strip()
            if not item:
                continue
            if item == "*" or "*" in item:
                raise RecoveryAuthorizationError(
                    f"Wildcard policy entry is prohibited on line {line_no} of recovery policy."
                )
            if item.lower().startswith("user:"):
                raise RecoveryAuthorizationError(
                    f"Application selector '{item}' is prohibited in recovery policy; numeric UIDs only."
                )
            if item.lower().startswith("uid:"):
                num_part = item[4:].strip()
            else:
                num_part = item

            if not num_part or not num_part.isascii() or not num_part.isdigit():
                raise RecoveryAuthorizationError(
                    f"Invalid non-numeric recovery operator entry '{item}' on line {line_no}; expected numeric OS UID."
                )
            uid_val = int(num_part)
            if uid_val < 0 or uid_val > MAX_UID_VALUE:
                raise RecoveryAuthorizationError(
                    f"Out-of-range UID '{uid_val}' on line {line_no} of recovery policy."
                )
            allowed_uids.add(uid_val)

    if not allowed_uids:
        raise RecoveryAuthorizationError(
            "Trusted recovery operator policy contains no valid numeric UIDs; failing closed."
        )
    return allowed_uids


def _load_recovery_policy_uids(policy_path_str: str = _RECOVERY_POLICY_PATH) -> Set[int]:
    """Load authorized OS UIDs strictly from the root-owned, non-writable fixed policy file."""
    if not policy_path_str or not os.path.isabs(policy_path_str):
        raise RecoveryAuthorizationError(
            f"Vault recovery policy path must be absolute: {policy_path_str!r}."
        )

    policy_path = Path(policy_path_str)
    file_fd: Optional[int] = None
    dir_fd: Optional[int] = None
    try:
        file_fd, _st, dir_fd, _dir_st = _open_verified_regular_file_ro(
            policy_path,
            allowed_file_uids={0},
            allowed_dir_uids={0},
            max_bytes=MAX_RECOVERY_POLICY_BYTES,
            require_owner_only_perms=False,
            label="vault recovery policy file",
        )
        raw_bytes = _read_bounded_fd(
            file_fd,
            MAX_RECOVERY_POLICY_BYTES,
            label="vault recovery policy file",
        )
        raw_text = raw_bytes.decode("utf-8")
    except RecoveryAuthorizationError:
        raise
    except FileNotFoundError as exc:
        raise RecoveryAuthorizationError(
            f"Trusted recovery policy file missing ({policy_path_str}); failing closed."
        ) from exc
    except (PermissionError, ValueError, UnicodeDecodeError, OSError) as exc:
        raise RecoveryAuthorizationError(
            f"Trusted recovery policy file rejected ({policy_path_str}): {exc}"
        ) from exc
    finally:
        if file_fd is not None:
            try:
                os.close(file_fd)
            except OSError:
                pass
        if dir_fd is not None:
            try:
                os.close(dir_fd)
            except OSError:
                pass

    return _parse_policy_uids(raw_text)


def get_authorized_os_operators() -> Set[int]:
    """Resolve authorized numeric OS UIDs from trusted root-owned policy (never from env)."""
    if _policy_uids_loader is not None:
        raw_uids = set(_policy_uids_loader())
        if not raw_uids or any(isinstance(u, bool) or not isinstance(u, int) or u < 0 for u in raw_uids):
            raise RecoveryAuthorizationError("Invalid UID set returned by policy loader.")
        return raw_uids
    return _load_recovery_policy_uids(_RECOVERY_POLICY_PATH)


def _validate_reason(reason: str) -> str:
    """Require a non-empty, non-whitespace recovery reason bounded to 500 characters."""
    if not isinstance(reason, str):
        raise RecoveryAuthorizationError("Vault recovery reason is mandatory and must be a string.")
    if len(reason) > MAX_RECOVERY_REASON_LENGTH:
        raise RecoveryAuthorizationError(
            f"Vault recovery reason exceeds maximum length of {MAX_RECOVERY_REASON_LENGTH} characters."
        )
    clean_reason = reason.strip()
    if not clean_reason:
        raise RecoveryAuthorizationError(
            "Vault recovery reason is mandatory and cannot be empty or whitespace-only."
        )
    return vault.redact_secrets(clean_reason)


@contextmanager
def authorized_vault_recovery(
    *,
    reason: str,
    scope: str,
    target_organization_id: Optional[str] = None,
    allow_full_platform_export: bool = False,
):
    """Mandatory authorization context for offline administrative Vault recovery operations.

    Identity is resolved strictly from os.geteuid(), and authorized strictly against
    trusted numeric UIDs in `/etc/aegiscore/vault_recovery_operators.conf`.
    """
    if get_current_tenant_context() is not None:
        raise RecoveryAuthorizationError(
            "Offline Vault recovery cannot run while an application TenantContext is active."
        )

    clean_scope = (scope or "").strip()
    if clean_scope not in VALID_RECOVERY_SCOPES:
        raise RecoveryAuthorizationError(f"Invalid Vault recovery scope: {scope!r}.")

    os_operator, os_uid = resolve_trusted_os_operator()
    allowed_uids = get_authorized_os_operators()
    if os_uid not in allowed_uids:
        raise RecoveryAuthorizationError(
            f"Effective OS UID {os_uid} ('{os_operator}') is not listed in trusted recovery policy."
        )

    clean_reason = _validate_reason(reason)

    clean_target_org: Optional[str] = None
    if target_organization_id is not None:
        clean_target_org = str(target_organization_id).strip()
        if not clean_target_org:
            raise RecoveryAuthorizationError("target_organization_id cannot be empty or whitespace.")

    if clean_scope in {RECOVERY_SCOPE_SINGLE_ORG_EXPORT, RECOVERY_SCOPE_SINGLE_ORG_MAINTENANCE}:
        if not clean_target_org:
            raise RecoveryAuthorizationError(
                f"Recovery scope '{clean_scope}' requires an explicit target_organization_id."
            )
        if allow_full_platform_export:
            raise RecoveryAuthorizationError(
                f"allow_full_platform_export cannot be enabled for single-organization scope '{clean_scope}'."
            )
    elif clean_scope == RECOVERY_SCOPE_FULL_PLATFORM_EXPORT:
        if not allow_full_platform_export:
            raise RecoveryAuthorizationError(
                "Full-platform Vault export requires explicit allow_full_platform_export=True."
            )
        if clean_target_org is not None:
            raise RecoveryAuthorizationError(
                "Full-platform Vault export scope cannot specify a single target_organization_id."
            )
    elif clean_scope == RECOVERY_SCOPE_RESTORE and allow_full_platform_export:
        raise RecoveryAuthorizationError(
            "allow_full_platform_export is only valid for scope='full_platform_export'."
        )

    ctx = RecoveryAuthorizationContext(
        os_operator=os_operator,
        os_uid=os_uid,
        reason=clean_reason,
        scope=clean_scope,
        target_organization_id=clean_target_org,
        allow_full_platform_export=bool(allow_full_platform_export),
    )
    token = _recovery_auth_ctx.set(ctx)
    try:
        yield ctx
    finally:
        _recovery_auth_ctx.reset(token)


def _require_recovery_authorization(
    expected_scopes: Tuple[str, ...],
    *,
    organization_id: Optional[str] = None,
    require_full_platform: bool = False,
) -> RecoveryAuthorizationContext:
    """Enforce mandatory active OS-UID-authorized recovery context."""
    if get_current_tenant_context() is not None:
        raise RecoveryAuthorizationError(
            "Offline Vault recovery cannot run while an application TenantContext is active."
        )

    auth_ctx = _recovery_auth_ctx.get(None)
    if auth_ctx is None:
        raise RecoveryAuthorizationError(
            "Mandatory authorized_vault_recovery context is missing; recovery rejected."
        )

    current_op, current_uid = resolve_trusted_os_operator()
    if current_op != auth_ctx.os_operator or current_uid != auth_ctx.os_uid:
        raise RecoveryAuthorizationError(
            "OS execution identity changed since recovery authorization was granted."
        )

    if auth_ctx.scope not in expected_scopes:
        raise RecoveryAuthorizationError(
            f"Recovery context scope '{auth_ctx.scope}' does not permit operation expecting {expected_scopes}."
        )

    if require_full_platform:
        if (
            auth_ctx.scope != RECOVERY_SCOPE_FULL_PLATFORM_EXPORT
            or not auth_ctx.allow_full_platform_export
        ):
            raise RecoveryAuthorizationError(
                "Full-platform export requires explicit scope='full_platform_export' and allow_full_platform_export=True."
            )
    elif organization_id is not None and auth_ctx.target_organization_id is not None:
        if organization_id != auth_ctx.target_organization_id:
            raise RecoveryAuthorizationError(
                f"Recovery context is scoped to organization '{auth_ctx.target_organization_id}', not '{organization_id}'."
            )

    return auth_ctx


def _validate_recovery_organization(db: Session, organization_id: str) -> models.Organization:
    """Verify target organization exists, is active, and is unarchived."""
    clean_org = (organization_id or "").strip()
    if not clean_org:
        raise ValueError("Target organization_id must be non-empty for Vault recovery.")
    org = (
        db.query(models.Organization)
        .filter(models.Organization.id == clean_org)
        .first()
    )
    if not org:
        raise ValueError(f"Unknown target organization for Vault recovery: '{clean_org}'.")
    if getattr(org, "is_archived", False) or getattr(org, "status", "active") != "active":
        raise ValueError(f"Target organization '{clean_org}' is archived or inactive.")
    return org


@contextmanager
def _acquire_recovery_import_lock():
    """Acquire an exclusive advisory cross-process lock before KDF derivation or DB restore."""
    euid = os.geteuid()
    allowed_uids = {0, euid}

    if _RECOVERY_LOCK_PATH_OVERRIDE:
        lock_path = Path(_RECOVERY_LOCK_PATH_OVERRIDE)
        lock_dir = lock_path.parent
        lock_name = lock_path.name
    else:
        run_dir = Path("/run/aegiscore")
        xdg_dir = os.environ.get("XDG_RUNTIME_DIR", "").strip()
        if run_dir.exists() and not run_dir.is_symlink():
            lock_dir = run_dir
        elif xdg_dir and os.path.isabs(xdg_dir) and Path(xdg_dir).is_dir() and not Path(xdg_dir).is_symlink():
            lock_dir = Path(xdg_dir) / "aegiscore"
            lock_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        else:
            pw_dir = Path(pwd.getpwuid(euid).pw_dir)
            if pw_dir.is_dir() and os.access(str(pw_dir), os.W_OK):
                lock_dir = pw_dir / ".aegiscore" / "run"
            else:
                lock_dir = Path(f"/tmp/aegiscore-recovery-lock-{euid}")
            lock_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        lock_name = "vault_recovery.lock"

    dir_fd: Optional[int] = None
    lock_fd: Optional[int] = None
    locked = False
    try:
        dir_fd, _dir_st = _open_verified_parent_dir(
            lock_dir,
            allowed_uids=allowed_uids,
            require_owner_only_perms=not (lock_dir == Path("/run/aegiscore")),
            label="recovery concurrency lock directory",
        )
        lock_flags = os.O_CREAT | os.O_RDWR
        for flag_name in ("O_NOFOLLOW", "O_CLOEXEC"):
            lock_flags |= getattr(os, flag_name, 0)
        try:
            lock_fd = os.open(lock_name, lock_flags, 0o600, dir_fd=dir_fd)
        except OSError as exc:
            raise RecoveryConcurrencyError(
                f"Cannot safely open recovery lock file: {exc}"
            ) from exc

        st = os.fstat(lock_fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise RecoveryConcurrencyError("Recovery lock target must be a non-hardlinked regular file.")
        if st.st_uid not in allowed_uids:
            raise RecoveryConcurrencyError(f"Unsafe ownership (uid={st.st_uid}) on recovery lock file.")
        if os.name == "posix" and (st.st_mode & 0o077) != 0:
            raise RecoveryConcurrencyError(
                f"Insecure permissions on recovery lock file: {oct(st.st_mode & 0o777)}."
            )

        deadline = time.monotonic() + max(0.0, _RECOVERY_LOCK_TIMEOUT_SECONDS)
        while True:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except BlockingIOError as exc:
                if time.monotonic() >= deadline:
                    raise RecoveryConcurrencyError(
                        "Vault recovery import lock is held by another process; concurrent import rejected."
                    ) from exc
                time.sleep(0.02)
        yield
    finally:
        if locked and lock_fd is not None:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
        if lock_fd is not None:
            try:
                os.close(lock_fd)
            except OSError:
                pass
        if dir_fd is not None:
            try:
                os.close(dir_fd)
            except OSError:
                pass


def _parse_backup_key_bytes(raw_str: str, source: str) -> bytes:
    """Decode and validate a 256-bit backup key without exposing key content on error."""
    cleaned = (raw_str or "").strip()
    if not cleaned:
        raise BackupEncryptionError(f"Empty backup encryption key from {source}.")
    try:
        if len(cleaned) == 64:
            key_bytes = bytes.fromhex(cleaned)
        else:
            key_bytes = base64.b64decode(cleaned, validate=True)
    except Exception as exc:
        raise BackupEncryptionError(
            f"Invalid backup encryption key encoding from {source}: expected 64-char hex or base64."
        ) from exc

    if len(key_bytes) != 32:
        raise BackupEncryptionError(
            f"Invalid backup encryption key from {source}: expected 32 bytes (256 bits), got {len(key_bytes)}."
        )
    if len(set(key_bytes)) < 8:
        raise BackupEncryptionError(
            f"Insecure low-entropy backup encryption key from {source}: insufficient byte diversity."
        )
    return key_bytes


def _assert_key_not_vault_db_kek(key_bytes: bytes) -> None:
    """Ensure backup encryption key is cryptographically distinct from Vault DB KEKs."""
    kms = vault.get_active_kms_provider()
    versions: Set[int] = {1}
    if hasattr(kms, "get_available_versions"):
        try:
            versions.update(kms.get_available_versions())
        except Exception:
            pass

    for ver in sorted(versions):
        try:
            db_kek = kms.get_master_key(key_version=ver)
        except Exception:
            continue
        if isinstance(db_kek, (bytes, bytearray)) and len(db_kek) == len(key_bytes):
            if hmac.compare_digest(key_bytes, db_kek):
                raise BackupEncryptionError(
                    "Dedicated backup encryption key must be distinct from the Vault database KEK."
                )

    app_secret = (getattr(config, "SECRET_KEY", "") or "").encode("utf-8")
    if len(app_secret) == len(key_bytes) and hmac.compare_digest(key_bytes, app_secret):
        raise BackupEncryptionError(
            "Dedicated backup encryption key must not reuse application SECRET_KEY."
        )
    if app_secret:
        derived_v1 = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"aegiscore-vault-kek-salt-v1",
            info=b"aegiscore-provider-credential-vault-kek",
        ).derive(app_secret)
        if hmac.compare_digest(key_bytes, derived_v1):
            raise BackupEncryptionError(
                "Dedicated backup encryption key must be distinct from the derived Vault KEK."
            )


def _dotenv_defines_key(key_name: str, expected_val: Optional[str] = None) -> bool:
    """Check whether repo or CWD .env defines a prohibited backup-key setting."""
    project_root = getattr(config, "_PROJECT_ROOT", Path(__file__).resolve().parents[3])
    candidates = [Path(project_root) / ".env", Path.cwd() / ".env"]
    seen_dirs: Set[Path] = set()
    for env_path in candidates:
        try:
            resolved = env_path.resolve()
        except OSError:
            continue
        if resolved in seen_dirs or not resolved.is_file():
            continue
        seen_dirs.add(resolved)
        try:
            vals = dotenv_values(resolved)
        except Exception:
            continue
        if key_name in vals and vals[key_name] is not None:
            if expected_val is None or hmac.compare_digest(str(vals[key_name]).strip(), expected_val.strip()):
                return True
    return False


def _load_dedicated_backup_key_from_file(
    key_file_str: str,
    backup_path: Path,
    *,
    backup_dir_st: Optional[os.stat_result] = None,
) -> bytes:
    """Load and validate 256-bit key from external 0600 file via safe dir_fd opening & fstat."""
    clean_path = (key_file_str or "").strip()
    if not clean_path:
        raise BackupEncryptionError("Backup key file path cannot be empty.")

    key_path = Path(clean_path)
    allowed_uids = {0, os.geteuid()}
    file_fd: Optional[int] = None
    dir_fd: Optional[int] = None
    raw_content = ""
    try:
        file_fd, st, dir_fd, key_dir_st = _open_verified_regular_file_ro(
            key_path,
            allowed_file_uids=allowed_uids,
            allowed_dir_uids=allowed_uids,
            max_bytes=MAX_KEY_FILE_BYTES,
            require_owner_only_perms=True,
            label="backup encryption key file",
        )

        # Verify physical directory separation via opened directory inodes (and path check)
        if backup_dir_st is not None and (
            key_dir_st.st_dev == backup_dir_st.st_dev and key_dir_st.st_ino == backup_dir_st.st_ino
        ):
            raise PermissionError(
                "Backup encryption key file must not reside in the same directory as the backup file."
            )
        if backup_path.parent.exists():
            try:
                b_dir_fd, b_st = _open_verified_parent_dir(
                    backup_path.parent,
                    allowed_uids=allowed_uids,
                    label="backup directory",
                )
                try:
                    if key_dir_st.st_dev == b_st.st_dev and key_dir_st.st_ino == b_st.st_ino:
                        raise PermissionError(
                            "Backup encryption key file must be stored separately from the backup file and its parent directory."
                        )
                finally:
                    os.close(b_dir_fd)
            except FileNotFoundError:
                pass
        if key_path.parent.resolve() == backup_path.parent.resolve():
            raise PermissionError(
                "Backup encryption key file must be stored separately from the backup file and its parent directory."
            )

        raw_bytes = _read_bounded_fd(file_fd, MAX_KEY_FILE_BYTES, label="backup encryption key file")
        raw_content = raw_bytes.decode("utf-8")
        key_bytes = _parse_backup_key_bytes(raw_content, f"key file '{clean_path}'")
        _assert_key_not_vault_db_kek(key_bytes)
        return key_bytes
    finally:
        del raw_content
        if file_fd is not None:
            try:
                os.close(file_fd)
            except OSError:
                pass
        if dir_fd is not None:
            try:
                os.close(dir_fd)
            except OSError:
                pass


def _load_dedicated_backup_key(
    backup_path: Path,
    *,
    key_file: Optional[str] = None,
    backup_dir_st: Optional[os.stat_result] = None,
    allow_env_backup_key: bool = False,
) -> bytes:
    """Resolve dedicated 256-bit backup key (key file preferred; .env raw keys blocked)."""
    explicit_file = (key_file or "").strip() if key_file is not None else ""
    env_file = os.environ.get(BACKUP_KEY_FILE_ENV, "").strip()
    env_raw = os.environ.get(BACKUP_KEY_ENV, "").strip()

    if key_file is not None and not explicit_file:
        raise BackupEncryptionError("Explicit key_file path cannot be empty.")
    if explicit_file:
        return _load_dedicated_backup_key_from_file(
            explicit_file, backup_path, backup_dir_st=backup_dir_st
        )
    if env_file:
        if _dotenv_defines_key(BACKUP_KEY_FILE_ENV, env_file):
            raise BackupEncryptionError(
                f"{BACKUP_KEY_FILE_ENV} cannot be supplied via .env; pass --key-file or set a protected process env."
            )
        return _load_dedicated_backup_key_from_file(
            env_file, backup_path, backup_dir_st=backup_dir_st
        )
    if env_raw:
        if _dotenv_defines_key(BACKUP_KEY_ENV):
            raise BackupEncryptionError(
                f"Raw {BACKUP_KEY_ENV} in .env is prohibited; use --key-file or --prompt-passphrase / --passphrase-fd."
            )
        if not allow_env_backup_key:
            raise BackupEncryptionError(
                f"Raw {BACKUP_KEY_ENV} from process environment is disabled by default "
                "(visible via /proc/<pid>/environ). Use --key-file, --prompt-passphrase, "
                "or --passphrase-fd instead (or explicit --allow-env-backup-key compatibility opt-in)."
            )
        logger.warning(
            "Using compatibility raw backup key from %s environment variable; "
            "note that environment variables are exposed in process metadata (/proc/<pid>/environ).",
            BACKUP_KEY_ENV,
        )
        try:
            key_bytes = _parse_backup_key_bytes(env_raw, BACKUP_KEY_ENV)
            _assert_key_not_vault_db_kek(key_bytes)
            return key_bytes
        finally:
            del env_raw

    raise BackupEncryptionError(
        f"Encrypted backup requires a separately managed backup key: provide --key-file / {BACKUP_KEY_FILE_ENV} "
        "or an interactive/FD passphrase (--prompt-passphrase / --passphrase-fd)."
    )


def _read_passphrase_from_fd(fd: int) -> str:
    """Read backup passphrase from a non-CLI pipe/file descriptor without leaking in argv."""
    if isinstance(fd, bool) or not isinstance(fd, int) or fd < 0:
        raise BackupEncryptionError(f"Invalid passphrase file descriptor: {fd!r}.")
    chunks: List[bytes] = []
    total = 0
    while total < 4096:
        data = os.read(fd, 4096 - total)
        if not data:
            break
        chunks.append(data)
        total += len(data)
        if b"\n" in data:
            break
    raw = b"".join(chunks).decode("utf-8").splitlines()[0] if chunks else ""
    if not raw.strip():
        raise BackupEncryptionError("Empty passphrase received from passphrase file descriptor.")
    return raw


def _obtain_passphrase(
    *,
    confirm: bool = False,
    prompt_passphrase: bool = False,
    passphrase_fd: Optional[int] = None,
) -> str:
    """Acquire backup encryption passphrase interactively or via FD (never via CLI value arguments)."""
    if passphrase_fd is not None and prompt_passphrase:
        raise BackupEncryptionError("Specify either prompt_passphrase or passphrase_fd, not both.")

    if passphrase_fd is not None:
        passphrase = _read_passphrase_from_fd(passphrase_fd)
    elif prompt_passphrase:
        passphrase = getpass.getpass("Vault backup passphrase: ")
        if confirm:
            confirm_pw = getpass.getpass("Confirm vault backup passphrase: ")
            matches = hmac.compare_digest(passphrase.encode("utf-8"), confirm_pw.encode("utf-8"))
            del confirm_pw
            if not matches:
                del passphrase
                raise BackupEncryptionError("Backup passphrases do not match.")
    else:
        raise BackupEncryptionError(
            "Passphrase-protected backup requires prompt_passphrase or passphrase_fd."
        )

    if not isinstance(passphrase, str) or not passphrase.strip():
        raise BackupEncryptionError("Vault backup passphrase cannot be empty or whitespace.")
    if confirm and len(passphrase) < MIN_BACKUP_PASSPHRASE_LENGTH:
        raise BackupEncryptionError(
            f"Vault backup passphrase must be at least {MIN_BACKUP_PASSPHRASE_LENGTH} characters."
        )
    return passphrase


def _derive_key_from_passphrase(
    passphrase: str,
    salt: bytes,
    *,
    n: int = SCRYPT_N,
    r: int = SCRYPT_R,
    p: int = SCRYPT_P,
    length: int = SCRYPT_LENGTH,
) -> bytes:
    """Derive 256-bit AEAD key using validated bounded Scrypt parameters."""
    kdf = Scrypt(salt=salt, length=length, n=n, r=r, p=p)
    return kdf.derive(passphrase.encode("utf-8"))


def _validate_and_parse_scrypt_kdf(kdf_meta: Any) -> Tuple[bytes, int, int, int, int]:
    """Strictly validate Scrypt KDF parameters and memory/CPU budgets BEFORE Scrypt construction."""
    if not isinstance(kdf_meta, dict):
        raise BackupEncryptionError("Missing or invalid Scrypt KDF metadata in backup envelope.")
    unexpected_keys = set(kdf_meta.keys()) - ALLOWED_SCRYPT_KDF_KEYS
    if unexpected_keys:
        raise BackupEncryptionError(
            f"Unsupported fields in Scrypt KDF metadata: {sorted(unexpected_keys)}."
        )
    if kdf_meta.get("algorithm") != "scrypt":
        raise BackupEncryptionError("Missing or unsupported KDF algorithm; expected 'scrypt'.")

    raw_salt = kdf_meta.get("salt")
    if not isinstance(raw_salt, str) or not raw_salt:
        raise BackupEncryptionError("Missing KDF salt in backup envelope.")
    if len(raw_salt) > MAX_BACKUP_SALT_B64_BYTES:
        raise BackupEncryptionError("KDF salt exceeds maximum encoded length.")
    try:
        salt = base64.b64decode(raw_salt, validate=True)
    except Exception as exc:
        raise BackupEncryptionError("Malformed KDF salt in backup envelope.") from exc
    if len(salt) < MIN_SCRYPT_SALT_BYTES or len(salt) > MAX_SCRYPT_SALT_BYTES:
        raise BackupEncryptionError(
            f"KDF salt length ({len(salt)} bytes) must be within {MIN_SCRYPT_SALT_BYTES}-{MAX_SCRYPT_SALT_BYTES} bytes."
        )

    n_val = kdf_meta.get("n")
    r_val = kdf_meta.get("r")
    p_val = kdf_meta.get("p")
    len_val = kdf_meta.get("length")

    if (
        isinstance(n_val, bool)
        or not isinstance(n_val, int)
        or n_val < MIN_SCRYPT_N
        or n_val > MAX_SCRYPT_N
        or (n_val & (n_val - 1)) != 0
    ):
        raise BackupEncryptionError(
            f"Scrypt parameter N={n_val!r} outside allowed bounds [{MIN_SCRYPT_N}, {MAX_SCRYPT_N}] power-of-2."
        )
    if isinstance(r_val, bool) or not isinstance(r_val, int) or not (MIN_SCRYPT_R <= r_val <= MAX_SCRYPT_R):
        raise BackupEncryptionError(
            f"Scrypt parameter r={r_val!r} outside allowed bounds [{MIN_SCRYPT_R}, {MAX_SCRYPT_R}]."
        )
    if isinstance(p_val, bool) or not isinstance(p_val, int) or not (MIN_SCRYPT_P <= p_val <= MAX_SCRYPT_P):
        raise BackupEncryptionError(
            f"Scrypt parameter p={p_val!r} outside allowed bounds [{MIN_SCRYPT_P}, {MAX_SCRYPT_P}]."
        )
    if isinstance(len_val, bool) or len_val != SCRYPT_LENGTH:
        raise BackupEncryptionError(
            f"Scrypt derived length must be {SCRYPT_LENGTH} bytes, got {len_val!r}."
        )

    estimated_mem_bytes = (128 * n_val * r_val) + (128 * r_val * p_val)
    if estimated_mem_bytes > MAX_SCRYPT_MEMORY_BYTES:
        raise BackupEncryptionError(
            f"Envelope exceeds Scrypt memory budget ({estimated_mem_bytes} > {MAX_SCRYPT_MEMORY_BYTES} bytes)."
        )

    work_factor = n_val * r_val * p_val
    if work_factor > MAX_SCRYPT_WORK_FACTOR:
        raise BackupEncryptionError(
            f"Envelope exceeds Scrypt work-factor budget ({work_factor} > {MAX_SCRYPT_WORK_FACTOR})."
        )

    return salt, n_val, r_val, p_val, len_val


def _resolve_export_crypto_material(
    export_path: Path,
    *,
    key_file: Optional[str] = None,
    prompt_passphrase: bool = False,
    passphrase_fd: Optional[int] = None,
    allow_env_backup_key: bool = False,
) -> Tuple[str, bytes, Optional[Dict[str, Any]]]:
    """Resolve dedicated key or Scrypt-derived passphrase key prior to creating backup."""
    uses_passphrase = bool(prompt_passphrase or passphrase_fd is not None)
    if key_file is not None and uses_passphrase:
        raise BackupEncryptionError(
            "Cannot combine --key-file with passphrase mode; choose one external backup key source."
        )

    if uses_passphrase:
        passphrase = _obtain_passphrase(
            confirm=True,
            prompt_passphrase=prompt_passphrase,
            passphrase_fd=passphrase_fd,
        )
        salt = os.urandom(16)
        try:
            key_bytes = _derive_key_from_passphrase(passphrase, salt)
        finally:
            del passphrase
        _assert_key_not_vault_db_kek(key_bytes)
        kdf_meta: Dict[str, Any] = {
            "algorithm": "scrypt",
            "salt": base64.b64encode(salt).decode("ascii"),
            "n": SCRYPT_N,
            "r": SCRYPT_R,
            "p": SCRYPT_P,
            "length": SCRYPT_LENGTH,
        }
        return BACKUP_KEY_MODE_PASSPHRASE, key_bytes, kdf_meta

    key_bytes = _load_dedicated_backup_key(
        export_path,
        key_file=key_file,
        allow_env_backup_key=allow_env_backup_key,
    )
    return BACKUP_KEY_MODE_DEDICATED, key_bytes, None


def _decrypt_v3_envelope(
    envelope: Dict[str, Any],
    import_path: Path,
    *,
    backup_dir_st: Optional[os.stat_result] = None,
    key_file: Optional[str] = None,
    prompt_passphrase: bool = False,
    passphrase_fd: Optional[int] = None,
    allow_env_backup_key: bool = False,
) -> Dict[str, Any]:
    """Verify AEAD envelope metadata, enforce KDF budgets, and decrypt Schema v3 backup."""
    if envelope.get("format") != VAULT_BACKUP_ENVELOPE_FORMAT:
        raise BackupEncryptionError("Invalid encrypted backup format identifier.")
    if envelope.get("cipher") != VAULT_BACKUP_CIPHER:
        raise BackupEncryptionError(f"Unsupported backup cipher: {envelope.get('cipher')!r}.")

    key_mode = envelope.get("key_mode")
    if key_mode not in VALID_BACKUP_KEY_MODES:
        raise BackupEncryptionError(f"Unsupported backup key_mode: {key_mode!r}.")

    expected_aad = f"aegiscore:vault_backup:v3:{key_mode}"
    raw_aad = envelope.get("aad")
    if not isinstance(raw_aad, str) or len(raw_aad) > MAX_BACKUP_AAD_BYTES or raw_aad != expected_aad:
        raise BackupEncryptionError("Invalid or tampered encrypted backup AAD metadata.")

    raw_nonce = envelope.get("nonce")
    raw_ciphertext = envelope.get("ciphertext")
    if not isinstance(raw_nonce, str) or not isinstance(raw_ciphertext, str):
        raise BackupEncryptionError("Encrypted backup envelope is missing nonce or ciphertext.")
    if len(raw_nonce) > MAX_BACKUP_NONCE_B64_BYTES:
        raise BackupEncryptionError("Encrypted backup nonce exceeds maximum encoded size.")
    if len(raw_ciphertext) > MAX_BACKUP_CIPHERTEXT_B64_BYTES:
        raise BackupEncryptionError("Encrypted backup ciphertext exceeds maximum encoded size.")

    try:
        nonce = base64.b64decode(raw_nonce, validate=True)
        ciphertext = base64.b64decode(raw_ciphertext, validate=True)
    except Exception as exc:
        raise BackupEncryptionError("Malformed base64 encoding in encrypted backup envelope.") from exc

    if len(nonce) != 12:
        raise BackupEncryptionError("Invalid nonce length in encrypted backup envelope.")
    if len(ciphertext) > MAX_BACKUP_CIPHERTEXT_RAW_BYTES or len(ciphertext) < 16:
        raise BackupEncryptionError("Encrypted backup ciphertext length is invalid or exceeds limit.")

    key_bytes: Optional[bytes] = None
    try:
        if key_mode == BACKUP_KEY_MODE_DEDICATED:
            if prompt_passphrase or passphrase_fd is not None:
                raise BackupEncryptionError(
                    "Backup requires a dedicated backup key, not a passphrase."
                )
            key_bytes = _load_dedicated_backup_key(
                import_path,
                key_file=key_file,
                backup_dir_st=backup_dir_st,
                allow_env_backup_key=allow_env_backup_key,
            )
        else:
            if key_file is not None:
                raise BackupEncryptionError(
                    "Passphrase-protected backup cannot be decrypted using --key-file."
                )
            salt, n_val, r_val, p_val, key_len = _validate_and_parse_scrypt_kdf(envelope.get("kdf"))

            passphrase = _obtain_passphrase(
                confirm=False,
                prompt_passphrase=prompt_passphrase,
                passphrase_fd=passphrase_fd,
            )
            try:
                key_bytes = _derive_key_from_passphrase(
                    passphrase,
                    salt,
                    n=n_val,
                    r=r_val,
                    p=p_val,
                    length=key_len,
                )
            finally:
                del passphrase

        aesgcm = AESGCM(key_bytes)
        try:
            plaintext_bytes = aesgcm.decrypt(nonce, ciphertext, expected_aad.encode("utf-8"))
        except InvalidTag as exc:
            raise BackupEncryptionError(
                "Backup decryption failed: incorrect backup key/passphrase or tampered backup payload."
            ) from exc
    finally:
        if key_bytes is not None:
            del key_bytes

    try:
        inner = json.loads(plaintext_bytes.decode("utf-8"))
    except Exception as exc:
        raise BackupEncryptionError("Decrypted backup payload is not valid UTF-8 JSON.") from exc
    finally:
        del plaintext_bytes

    if not isinstance(inner, dict):
        raise BackupEncryptionError("Invalid decrypted backup payload: expected JSON object.")
    if inner.get("schema_version") != VAULT_BACKUP_SCHEMA_VERSION:
        raise BackupEncryptionError("Mismatched inner backup schema version.")
    if inner.get("inner_format") != VAULT_BACKUP_INNER_FORMAT:
        raise BackupEncryptionError("Invalid inner backup payload format identifier.")
    return inner


def store_secret_recovery(
    db: Session,
    provider: str,
    secret: str,
    *,
    organization_id: str,
    on_conflict: str = CONFLICT_POLICY_OVERWRITE,
) -> models.VaultCredential:
    """Authorized offline single-organization recovery credential write."""
    if on_conflict not in VALID_CONFLICT_POLICIES:
        raise ValueError(f"Unsupported conflict policy: {on_conflict!r}.")
    clean_org = (organization_id or "").strip()
    if not clean_org:
        raise ValueError("organization_id is mandatory and non-empty for store_secret_recovery.")
    auth_ctx = _require_recovery_authorization(
        (RECOVERY_SCOPE_SINGLE_ORG_MAINTENANCE,),
        organization_id=clean_org,
    )
    _validate_recovery_organization(db, clean_org)
    return vault._upsert_encrypted_credential(
        db=db,
        provider=provider,
        secret=secret,
        organization_id=clean_org,
        actor=auth_ctx.os_operator,
        allow_overwrite=(on_conflict == CONFLICT_POLICY_OVERWRITE),
        commit=True,
        write_audit=True,
    )


def retrieve_secret_recovery(
    db: Session,
    provider: str,
    *,
    organization_id: str,
) -> Optional[str]:
    """Authorized offline single-organization recovery credential read."""
    clean_org = (organization_id or "").strip()
    if not clean_org:
        raise ValueError("organization_id is mandatory and non-empty for retrieve_secret_recovery.")
    _require_recovery_authorization(
        (
            RECOVERY_SCOPE_SINGLE_ORG_MAINTENANCE,
            RECOVERY_SCOPE_SINGLE_ORG_EXPORT,
            RECOVERY_SCOPE_FULL_PLATFORM_EXPORT,
        ),
        organization_id=clean_org,
    )
    return vault._decrypt_credential_value(db=db, provider=provider, organization_id=clean_org)


def delete_secret_recovery(
    db: Session,
    provider: str,
    *,
    organization_id: str,
) -> bool:
    """Authorized offline single-organization recovery credential revocation."""
    clean_org = (organization_id or "").strip()
    if not clean_org:
        raise ValueError("organization_id is mandatory and non-empty for delete_secret_recovery.")
    auth_ctx = _require_recovery_authorization(
        (RECOVERY_SCOPE_SINGLE_ORG_MAINTENANCE,),
        organization_id=clean_org,
    )
    return vault._delete_credential_row(
        db=db,
        provider=provider,
        organization_id=clean_org,
        actor=auth_ctx.os_operator,
        commit=True,
        write_audit=True,
    )


def _validate_structured_credentials_list(
    db: Session,
    payload: Dict[str, Any],
    *,
    expected_schema_version: int,
) -> List[Tuple[str, str, str]]:
    """Validate structured credentials list, duplicate pairs, and active/unarchived DB orgs."""
    schema_ver = payload.get("schema_version")
    if (
        isinstance(schema_ver, bool)
        or not isinstance(schema_ver, int)
        or schema_ver != expected_schema_version
    ):
        raise ValueError(
            f"Unsupported vault backup schema_version: {schema_ver!r}; expected {expected_schema_version}."
        )
    raw_creds = payload.get("credentials")
    if not isinstance(raw_creds, list):
        raise ValueError(f"Invalid version-{expected_schema_version} vault backup: 'credentials' must be a list.")
    declared_count = payload.get("credential_count")
    if declared_count is not None:
        if (
            isinstance(declared_count, bool)
            or not isinstance(declared_count, int)
            or declared_count != len(raw_creds)
        ):
            raise ValueError(
                f"Invalid version-{expected_schema_version} vault backup: credential_count does not match credentials length."
            )

    validated_items: List[Tuple[str, str, str]] = []
    seen_pairs: Set[Tuple[str, str]] = set()
    validated_orgs: Set[str] = set()

    for idx, entry in enumerate(raw_creds):
        if not isinstance(entry, dict):
            raise ValueError(f"Invalid credential entry at index {idx}: expected object.")
        raw_org = entry.get("organization_id")
        if not isinstance(raw_org, str) or not raw_org.strip():
            raise ValueError(
                f"Missing or invalid organization_id at credential index {idx}; refusing silent LEGACY_ORG_ID fallback."
            )
        raw_prov = entry.get("provider")
        if not isinstance(raw_prov, str) or not raw_prov.strip():
            raise ValueError(f"Missing or invalid provider at credential index {idx}.")
        raw_sec = entry.get("secret")
        if not isinstance(raw_sec, str) or not raw_sec.strip():
            raise ValueError(f"Missing or empty secret at credential index {idx}.")

        clean_org = raw_org.strip()
        clean_prov = raw_prov.lower().strip()
        clean_sec = raw_sec.strip()

        if (clean_org, clean_prov) in seen_pairs:
            raise ValueError(
                f"Ambiguous duplicate credential entry for organization '{clean_org}', provider '{clean_prov}'."
            )
        seen_pairs.add((clean_org, clean_prov))

        if clean_org not in validated_orgs:
            _validate_recovery_organization(db, clean_org)
            validated_orgs.add(clean_org)

        validated_items.append((clean_org, clean_prov, clean_sec))

    return validated_items


def _parse_and_validate_backup_payload(
    db: Session,
    data: Any,
    import_path: Path,
    *,
    backup_dir_st: Optional[os.stat_result] = None,
    legacy_target_organization_id: Optional[str] = None,
    allow_legacy_v1: bool = False,
    allow_plaintext_v2: bool = False,
    key_file: Optional[str] = None,
    prompt_passphrase: bool = False,
    passphrase_fd: Optional[int] = None,
    allow_env_backup_key: bool = False,
) -> Tuple[int, Optional[str], List[Tuple[str, str, str]]]:
    """Authenticate/decrypt (v3) or explicitly validate legacy (v2/v1) backup payload before DB writes."""
    if not isinstance(data, dict):
        raise ValueError("Invalid vault backup payload: expected a JSON object.")

    schema_ver = data.get("schema_version")
    is_v3_envelope = schema_ver == VAULT_BACKUP_SCHEMA_VERSION or data.get("format") == VAULT_BACKUP_ENVELOPE_FORMAT
    if is_v3_envelope:
        if allow_legacy_v1 or allow_plaintext_v2 or legacy_target_organization_id is not None:
            raise ValueError(
                "Legacy compatibility options are only valid for legacy unencrypted backups."
            )
        if isinstance(schema_ver, bool) or schema_ver != VAULT_BACKUP_SCHEMA_VERSION:
            raise ValueError(
                f"Unsupported vault backup schema_version: {schema_ver!r}; expected {VAULT_BACKUP_SCHEMA_VERSION}."
            )
        key_mode_used = str(data.get("key_mode") or "")
        inner = _decrypt_v3_envelope(
            data,
            import_path,
            backup_dir_st=backup_dir_st,
            key_file=key_file,
            prompt_passphrase=prompt_passphrase,
            passphrase_fd=passphrase_fd,
            allow_env_backup_key=allow_env_backup_key,
        )
        try:
            validated_items = _validate_structured_credentials_list(
                db,
                inner,
                expected_schema_version=VAULT_BACKUP_SCHEMA_VERSION,
            )
        finally:
            if isinstance(inner.get("credentials"), list):
                for item in inner["credentials"]:
                    if isinstance(item, dict) and "secret" in item:
                        item["secret"] = ""
            inner.clear()
        return VAULT_BACKUP_SCHEMA_VERSION, key_mode_used, validated_items

    is_structured_v2 = "schema_version" in data or "credentials" in data
    if is_structured_v2:
        if allow_legacy_v1 or legacy_target_organization_id is not None:
            raise ValueError(
                "Legacy v1 compatibility options are only valid for legacy flat v1 backups."
            )
        if not isinstance(schema_ver, int) or isinstance(schema_ver, bool) or schema_ver != VAULT_LEGACY_V2_SCHEMA_VERSION:
            raise ValueError(
                f"Unsupported vault backup schema_version: {schema_ver!r}; expected {VAULT_BACKUP_SCHEMA_VERSION}."
            )
        if not allow_plaintext_v2:
            raise BackupEncryptionError(
                "Unencrypted schema v2 vault backup rejected by default; pass allow_plaintext_v2=True "
                "or --allow-legacy-plaintext-v2 only for audited historical migration."
            )
        validated_items = _validate_structured_credentials_list(
            db,
            data,
            expected_schema_version=VAULT_LEGACY_V2_SCHEMA_VERSION,
        )
        return VAULT_LEGACY_V2_SCHEMA_VERSION, "legacy_plaintext_v2", validated_items

    # Legacy v1 flat format requires BOTH explicit allow_legacy_v1=True AND validated target org
    if not allow_legacy_v1:
        raise ValueError(
            "Legacy flat v1 vault backup rejected: explicit allow_legacy_v1=True and "
            "validated legacy_target_organization_id are required."
        )
    if legacy_target_organization_id is None or not str(legacy_target_organization_id).strip():
        raise ValueError(
            "Legacy flat v1 vault backup lacks organization_id; explicit validated "
            "legacy_target_organization_id is required (no automatic LEGACY_ORG_ID assignment)."
        )

    clean_target_org = str(legacy_target_organization_id).strip()
    _validate_recovery_organization(db, clean_target_org)

    validated_items = []
    seen_pairs: Set[Tuple[str, str]] = set()
    for raw_prov, raw_sec in data.items():
        if not isinstance(raw_prov, str) or not raw_prov.strip():
            raise ValueError("Invalid provider key in legacy flat vault backup.")
        if not isinstance(raw_sec, str) or not raw_sec.strip():
            raise ValueError(
                f"Invalid or empty secret value for provider '{raw_prov.strip()}' in legacy backup."
            )
        clean_prov = raw_prov.lower().strip()
        clean_sec = raw_sec.strip()
        if (clean_target_org, clean_prov) in seen_pairs:
            raise ValueError(f"Ambiguous duplicate normalized provider '{clean_prov}' in legacy backup.")
        seen_pairs.add((clean_target_org, clean_prov))
        validated_items.append((clean_target_org, clean_prov, clean_sec))

    return 1, "legacy_plaintext_v1", validated_items


def export_vault_credentials(
    db: Session,
    export_path: str,
    *,
    organization_id: Optional[str] = None,
    key_file: Optional[str] = None,
    prompt_passphrase: bool = False,
    passphrase_fd: Optional[int] = None,
    allow_env_backup_key: bool = False,
) -> int:
    """Export AES-256-GCM encrypted schema v3 Vault backup under trusted OS-UID authorization."""
    is_full_platform = organization_id is None
    if is_full_platform:
        auth_ctx = _require_recovery_authorization(
            (RECOVERY_SCOPE_FULL_PLATFORM_EXPORT,),
            require_full_platform=True,
        )
        clean_org_filter = None
    else:
        clean_org_filter = str(organization_id).strip()
        if not clean_org_filter:
            raise ValueError("organization_id cannot be empty or whitespace when scoping Vault export.")
        auth_ctx = _require_recovery_authorization(
            (RECOVERY_SCOPE_SINGLE_ORG_EXPORT,),
            organization_id=clean_org_filter,
        )
        _validate_recovery_organization(db, clean_org_filter)

    path_obj = Path(export_path)
    filename = path_obj.name
    if not filename or filename in {".", ".."}:
        raise PermissionError(f"Invalid export filename: {export_path}")
    if path_obj.is_symlink():
        raise PermissionError(f"Symlink detected at export path: {export_path}. Exclusive creation rejected.")

    key_mode, encryption_key, kdf_meta = _resolve_export_crypto_material(
        path_obj,
        key_file=key_file,
        prompt_passphrase=prompt_passphrase,
        passphrase_fd=passphrase_fd,
        allow_env_backup_key=allow_env_backup_key,
    )

    euid = os.geteuid()
    parent_dir = path_obj.parent
    dir_fd: Optional[int] = None
    fd: Optional[int] = None
    created_file = False
    exported_records: List[Dict[str, str]] = []
    exported_orgs: Set[str] = set()

    try:
        if not parent_dir.exists():
            if parent_dir.is_symlink():
                raise PermissionError(f"Refusing symlink parent directory for export: {parent_dir}")
            parent_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

        dir_fd, dir_st = _open_verified_parent_dir(
            parent_dir,
            allowed_uids={0, euid},
            label="export directory",
        )
        if os.name == "posix" and (dir_st.st_mode & 0o077) != 0 and dir_st.st_uid == euid:
            os.fchmod(dir_fd, 0o700)

        # Verify physical key-vs-backup directory separation via opened directory inodes
        effective_key_file = (key_file or "").strip() or os.environ.get(BACKUP_KEY_FILE_ENV, "").strip()
        if key_mode == BACKUP_KEY_MODE_DEDICATED and effective_key_file:
            k_dir_fd, k_dir_st = _open_verified_parent_dir(
                Path(effective_key_file).parent,
                allowed_uids={0, euid},
                label="backup key directory",
            )
            try:
                if k_dir_st.st_dev == dir_st.st_dev and k_dir_st.st_ino == dir_st.st_ino:
                    raise PermissionError(
                        "Backup encryption key file must be stored separately from the export directory."
                    )
            finally:
                os.close(k_dir_fd)

        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        for flag_name in ("O_NOFOLLOW", "O_CLOEXEC"):
            flags |= getattr(os, flag_name, 0)

        try:
            fd = os.open(filename, flags, 0o600, dir_fd=dir_fd)
            created_file = True
        except FileExistsError as exc:
            logger.error("Export file already exists: %s. Refusing to overwrite.", export_path)
            raise FileExistsError(f"Refusing to overwrite pre-existing recovery file: {export_path}") from exc
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise PermissionError(f"Symlink detected at export path: {export_path}.") from exc
            raise

        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"Export target is not a regular file: {export_path}")
        if st.st_uid != euid:
            raise PermissionError(f"Unexpected export file owner uid={st.st_uid}")
        if (st.st_mode & 0o777) != 0o600:
            raise PermissionError(f"Insecure file permissions on export target: {oct(st.st_mode & 0o777)}")

        query = db.query(models.VaultCredential)
        if clean_org_filter is not None:
            query = query.filter(models.VaultCredential.organization_id == clean_org_filter)
        creds = query.order_by(
            models.VaultCredential.organization_id.asc(),
            models.VaultCredential.provider.asc(),
        ).all()

        for c in creds:
            if not c.organization_id or not str(c.organization_id).strip():
                raise ValueError(f"Refusing to export credential id={c.id} with missing organization_id.")
            row_org_id = str(c.organization_id).strip()
            sec = vault._decrypt_credential_value(
                db=db,
                provider=c.provider,
                organization_id=row_org_id,
            )
            if sec:
                exported_records.append(
                    {
                        "organization_id": row_org_id,
                        "provider": c.provider.lower().strip(),
                        "secret": sec,
                    }
                )
                exported_orgs.add(row_org_id)
                del sec

        count = len(exported_records)
        now_iso = datetime.now(timezone.utc).isoformat()
        inner_payload = {
            "schema_version": VAULT_BACKUP_SCHEMA_VERSION,
            "inner_format": VAULT_BACKUP_INNER_FORMAT,
            "exported_at": now_iso,
            "credential_count": count,
            "credentials": exported_records,
        }
        inner_json_bytes = json.dumps(inner_payload).encode("utf-8")
        for rec in exported_records:
            rec["secret"] = ""
        exported_records.clear()
        inner_payload.clear()

        aad_str = f"aegiscore:vault_backup:v3:{key_mode}"
        nonce = os.urandom(12)
        aesgcm = AESGCM(encryption_key)
        ciphertext = aesgcm.encrypt(nonce, inner_json_bytes, aad_str.encode("utf-8"))
        del inner_json_bytes

        envelope: Dict[str, Any] = {
            "schema_version": VAULT_BACKUP_SCHEMA_VERSION,
            "format": VAULT_BACKUP_ENVELOPE_FORMAT,
            "exported_at": now_iso,
            "cipher": VAULT_BACKUP_CIPHER,
            "key_mode": key_mode,
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "aad": aad_str,
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        }
        if kdf_meta is not None:
            envelope["kdf"] = kdf_meta

        with os.fdopen(fd, "w", encoding="utf-8") as f:
            fd = None  # closed by fdopen context manager
            json.dump(envelope, f)
            f.flush()
            os.fsync(f.fileno())
        envelope.clear()

        if is_full_platform:
            action_name = "vault_full_platform_exported"
            audit_org_id = None
        else:
            action_name = "vault_single_org_exported"
            audit_org_id = clean_org_filter

        audit_entry = models.AuditLog(
            organization_id=audit_org_id,
            username=auth_ctx.os_operator,
            action=action_name,
            target=str(export_path),
            command=(
                f"vault_recovery.export(op={action_name}, scope={auth_ctx.scope}, "
                f"schema_version={VAULT_BACKUP_SCHEMA_VERSION}, key_mode={key_mode}, "
                f"count={count}, org_count={len(exported_orgs)}, os_uid={auth_ctx.os_uid}, "
                f"grant={auth_ctx.grant_id}, reason={auth_ctx.reason})"
            ),
            status="success",
            timestamp=datetime.now(timezone.utc),
        )
        db.add(audit_entry)
        db.commit()
        return count
    except Exception:
        db.rollback()
        for rec in exported_records:
            rec["secret"] = ""
        exported_records.clear()
        if created_file and dir_fd is not None:
            try:
                os.unlink(filename, dir_fd=dir_fd)
            except OSError:
                pass
        raise
    finally:
        del encryption_key
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if dir_fd is not None:
            try:
                os.close(dir_fd)
            except OSError:
                pass


def import_vault_credentials(
    db: Session,
    import_path: str,
    *,
    legacy_target_organization_id: Optional[str] = None,
    allow_legacy_v1: bool = False,
    allow_plaintext_v2: bool = False,
    on_conflict: str = CONFLICT_POLICY_REJECT,
    key_file: Optional[str] = None,
    prompt_passphrase: bool = False,
    passphrase_fd: Optional[int] = None,
    allow_env_backup_key: bool = False,
) -> int:
    """Atomically restore credentials from an encrypted v3 (or opt-in legacy) backup.

    Acceptable ownership policy for backup & key files: root (UID 0) or the active
    authorized OS recovery operator (os.geteuid()), regular files only, st_nlink == 1,
    owner-only permissions (0600 or stricter), non-writable safe parent directory, opened
    via dir_fd + O_NOFOLLOW | O_CLOEXEC and verified with os.fstat(fd).
    Protected by an exclusive advisory cross-process lock prior to file/KDF processing.
    """
    if on_conflict not in VALID_CONFLICT_POLICIES:
        raise ValueError(
            f"Unsupported conflict policy {on_conflict!r}; expected one of {sorted(VALID_CONFLICT_POLICIES)}."
        )

    auth_ctx = _require_recovery_authorization((RECOVERY_SCOPE_RESTORE,))

    path_obj = Path(import_path)
    allowed_uids = {0, auth_ctx.os_uid}

    with _acquire_recovery_import_lock():
        file_fd: Optional[int] = None
        dir_fd: Optional[int] = None
        try:
            file_fd, _st, dir_fd, backup_dir_st = _open_verified_regular_file_ro(
                path_obj,
                allowed_file_uids=allowed_uids,
                allowed_dir_uids=allowed_uids,
                max_bytes=MAX_BACKUP_FILE_BYTES,
                require_owner_only_perms=True,
                label="recovery import file",
            )
            raw_bytes = _read_bounded_fd(
                file_fd,
                MAX_BACKUP_FILE_BYTES,
                label="recovery import file",
            )
            data = json.loads(raw_bytes.decode("utf-8"))
        finally:
            if file_fd is not None:
                try:
                    os.close(file_fd)
                except OSError:
                    pass
            if dir_fd is not None:
                try:
                    os.close(dir_fd)
                except OSError:
                    pass

        try:
            schema_used, key_mode_used, validated_items = _parse_and_validate_backup_payload(
                db,
                data,
                path_obj,
                backup_dir_st=backup_dir_st,
                legacy_target_organization_id=legacy_target_organization_id,
                allow_legacy_v1=allow_legacy_v1,
                allow_plaintext_v2=allow_plaintext_v2,
                key_file=key_file,
                prompt_passphrase=prompt_passphrase,
                passphrase_fd=passphrase_fd,
                allow_env_backup_key=allow_env_backup_key,
            )
        finally:
            if isinstance(data, dict):
                data.clear()

        if auth_ctx.target_organization_id is not None:
            mismatched = [org for org, _, _ in validated_items if org != auth_ctx.target_organization_id]
            if mismatched:
                for idx in range(len(validated_items)):
                    validated_items[idx] = ("", "", "")
                validated_items.clear()
                raise RecoveryAuthorizationError(
                    f"Restore context is scoped to organization '{auth_ctx.target_organization_id}', "
                    f"cannot restore records for '{mismatched[0]}'."
                )

        allow_overwrite = on_conflict == CONFLICT_POLICY_OVERWRITE
        now = datetime.now(timezone.utc)
        count = 0
        inserted_count = 0
        overwritten_count = 0
        restored_orgs: Set[str] = set()

        try:
            for target_org, provider, secret in validated_items:
                existing_row = (
                    db.query(models.VaultCredential.id)
                    .filter(
                        models.VaultCredential.organization_id == target_org,
                        models.VaultCredential.provider == provider,
                    )
                    .first()
                )
                was_existing = existing_row is not None
                if was_existing and not allow_overwrite:
                    raise vault.VaultConflictError(
                        f"Credential already exists for organization '{target_org}', provider '{provider}' "
                        "(conflict policy: reject)."
                    )

                vault._upsert_encrypted_credential(
                    db=db,
                    provider=provider,
                    secret=secret,
                    organization_id=target_org,
                    actor=auth_ctx.os_operator,
                    allow_overwrite=allow_overwrite,
                    commit=False,
                    write_audit=False,
                )
                row_action = "vault_credential_overwritten" if was_existing else "vault_credential_stored"
                db.add(
                    models.AuditLog(
                        organization_id=target_org,
                        username=auth_ctx.os_operator,
                        action=row_action,
                        target=provider,
                        command=(
                            f"vault_recovery.import(op={row_action}, org={target_org}, provider={provider}, "
                            f"schema_version={schema_used}, key_mode={key_mode_used}, "
                            f"os_uid={auth_ctx.os_uid}, grant={auth_ctx.grant_id}, reason={auth_ctx.reason})"
                        ),
                        status="success",
                        timestamp=now,
                    )
                )
                if was_existing:
                    overwritten_count += 1
                else:
                    inserted_count += 1
                restored_orgs.add(target_org)
                count += 1

            summary_org_id = next(iter(restored_orgs)) if len(restored_orgs) == 1 else None
            db.add(
                models.AuditLog(
                    organization_id=summary_org_id,
                    username=auth_ctx.os_operator,
                    action="vault_credentials_imported",
                    target=str(import_path),
                    command=(
                        f"vault_recovery.import(op=restore, schema_version={schema_used}, "
                        f"key_mode={key_mode_used}, on_conflict={on_conflict}, count={count}, "
                        f"inserted={inserted_count}, overwritten={overwritten_count}, "
                        f"org_count={len(restored_orgs)}, os_uid={auth_ctx.os_uid}, "
                        f"grant={auth_ctx.grant_id}, reason={auth_ctx.reason})"
                    ),
                    status="success",
                    timestamp=now,
                )
            )
            db.flush()
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            for idx in range(len(validated_items)):
                validated_items[idx] = ("", "", "")
            validated_items.clear()

        vault.sync_configured_providers_cache(db)
        return count


def _add_backup_crypto_args(parser: argparse.ArgumentParser) -> None:
    """Register external backup key/passphrase flags (never raw key/passphrase strings on argv)."""
    crypto_group = parser.add_mutually_exclusive_group()
    crypto_group.add_argument(
        "--key-file",
        default=None,
        help="Path to external 0600 256-bit backup key file (stored outside the backup directory).",
    )
    crypto_group.add_argument(
        "--prompt-passphrase",
        action="store_true",
        help="Prompt interactively for backup encryption passphrase via secure terminal input.",
    )
    crypto_group.add_argument(
        "--passphrase-fd",
        type=int,
        default=None,
        help="Read backup passphrase from open file descriptor (e.g. pipe), never via CLI argument.",
    )
    parser.add_argument(
        "--allow-env-backup-key",
        action="store_true",
        help=(
            "Explicit legacy compatibility opt-in to accept raw AEGISCORE_VAULT_BACKUP_KEY "
            "from process environment (not .env). Exposed in /proc/<pid>/environ; prefer --key-file."
        ),
    )


def _has_dedicated_key_configured(key_file: Optional[str], *, allow_env_backup_key: bool = False) -> bool:
    return bool(
        (key_file and key_file.strip())
        or os.environ.get(BACKUP_KEY_FILE_ENV, "").strip()
        or (allow_env_backup_key and os.environ.get(BACKUP_KEY_ENV, "").strip())
    )


def cli_main(argv: Optional[List[str]] = None) -> int:
    """Offline command-line entrypoint (`python3 -m app.cli.vault_recovery`).

    Exit codes:
      0 - success
      2 - invalid CLI arguments
      3 - authorization / policy error
      4 - file permission, symlink/hardlink/ownership, missing file, or overwrite refusal error
      5 - credential conflict under reject policy
      6 - encryption key, decryption, KDF budget, or payload validation error
      7 - recovery lock concurrency conflict
      1 - unexpected operational error
    """
    parser = argparse.ArgumentParser(
        prog="python3 -m app.cli.vault_recovery",
        description="AegisCore Offline Administrative Vault Backup/Restore CLI",
        allow_abbrev=False,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    exp = sub.add_parser(
        "export",
        help="Export Vault credentials into AES-256-GCM encrypted schema v3 backup.",
        allow_abbrev=False,
    )
    exp.add_argument("--output", required=True, help="Output encrypted backup file path (created 0600).")
    exp.add_argument("--reason", required=True, help="Mandatory audit reason (<= 500 chars).")
    exp_scope = exp.add_mutually_exclusive_group(required=True)
    exp_scope.add_argument("--organization-id", help="Export credentials for a single organization.")
    exp_scope.add_argument("--full-platform", action="store_true", help="Explicitly export all organizations.")
    _add_backup_crypto_args(exp)

    imp = sub.add_parser(
        "import",
        help="Atomically restore Vault credentials from encrypted backup JSON.",
        allow_abbrev=False,
    )
    imp.add_argument("--input", required=True, help="Input backup file path (must be 0600 regular file).")
    imp.add_argument("--reason", required=True, help="Mandatory audit reason (<= 500 chars).")
    imp.add_argument(
        "--on-conflict",
        choices=sorted(VALID_CONFLICT_POLICIES),
        default=CONFLICT_POLICY_REJECT,
        help="Behavior if (organization_id, provider) already exists (default: reject).",
    )
    imp.add_argument("--allow-legacy-v1", action="store_true", help="Explicitly allow legacy flat v1 format.")
    imp.add_argument("--legacy-organization-id", default=None, help="Explicit target organization for legacy v1.")
    imp.add_argument(
        "--allow-legacy-plaintext-v2",
        action="store_true",
        help="Explicitly allow historical unencrypted schema v2 backup import.",
    )
    _add_backup_crypto_args(imp)

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else EXIT_USAGE_ERROR

    use_prompt = bool(args.prompt_passphrase)
    if (
        not use_prompt
        and args.passphrase_fd is None
        and not _has_dedicated_key_configured(
            args.key_file, allow_env_backup_key=bool(args.allow_env_backup_key)
        )
        and sys.stdin.isatty()
        and (args.command == "export" or (not args.allow_legacy_v1 and not args.allow_legacy_plaintext_v2))
    ):
        use_prompt = True

    db: Optional[Session] = None
    try:
        if args.command == "export":
            if args.full_platform:
                with authorized_vault_recovery(
                    reason=args.reason,
                    scope=RECOVERY_SCOPE_FULL_PLATFORM_EXPORT,
                    allow_full_platform_export=True,
                ):
                    from app.db.session import SessionLocal
                    db = SessionLocal()
                    count = export_vault_credentials(
                        db,
                        args.output,
                        key_file=args.key_file,
                        prompt_passphrase=use_prompt,
                        passphrase_fd=args.passphrase_fd,
                        allow_env_backup_key=bool(args.allow_env_backup_key),
                    )
            else:
                with authorized_vault_recovery(
                    reason=args.reason,
                    scope=RECOVERY_SCOPE_SINGLE_ORG_EXPORT,
                    target_organization_id=args.organization_id,
                ):
                    from app.db.session import SessionLocal
                    db = SessionLocal()
                    count = export_vault_credentials(
                        db,
                        args.output,
                        organization_id=args.organization_id,
                        key_file=args.key_file,
                        prompt_passphrase=use_prompt,
                        passphrase_fd=args.passphrase_fd,
                        allow_env_backup_key=bool(args.allow_env_backup_key),
                    )
            print(f"Exported {count} vault credential record(s) (encrypted schema v{VAULT_BACKUP_SCHEMA_VERSION}).")
            return EXIT_OK

        if args.command == "import":
            with authorized_vault_recovery(
                reason=args.reason,
                scope=RECOVERY_SCOPE_RESTORE,
            ):
                from app.db.session import SessionLocal
                db = SessionLocal()
                count = import_vault_credentials(
                    db,
                    args.input,
                    legacy_target_organization_id=args.legacy_organization_id,
                    allow_legacy_v1=args.allow_legacy_v1,
                    allow_plaintext_v2=args.allow_legacy_plaintext_v2,
                    on_conflict=args.on_conflict,
                    key_file=args.key_file,
                    prompt_passphrase=use_prompt,
                    passphrase_fd=args.passphrase_fd,
                    allow_env_backup_key=bool(args.allow_env_backup_key),
                )
            print(f"Restored {count} vault credential record(s).")
            return EXIT_OK
    except RecoveryAuthorizationError as exc:
        print(f"Authorization error: {vault.redact_secrets(str(exc))}", file=sys.stderr)
        return EXIT_AUTH_ERROR
    except RecoveryConcurrencyError as exc:
        print(f"Concurrency error: {vault.redact_secrets(str(exc))}", file=sys.stderr)
        return EXIT_CONCURRENCY_ERROR
    except (PermissionError, FileExistsError, FileNotFoundError) as exc:
        print(f"File/permission error: {vault.redact_secrets(str(exc))}", file=sys.stderr)
        return EXIT_FILE_ERROR
    except vault.VaultConflictError as exc:
        print(f"Conflict error: {vault.redact_secrets(str(exc))}", file=sys.stderr)
        return EXIT_CONFLICT_ERROR
    except (BackupEncryptionError, ValueError, json.JSONDecodeError) as exc:
        print(f"Validation/crypto error: {vault.redact_secrets(str(exc))}", file=sys.stderr)
        return EXIT_CRYPTO_OR_VALIDATION_ERROR
    except Exception as exc:
        print(f"Unexpected recovery error: {vault.redact_secrets(str(exc))}", file=sys.stderr)
        return EXIT_RUNTIME_ERROR
    finally:
        if db is not None:
            db.close()
    return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(cli_main(sys.argv[1:]))
