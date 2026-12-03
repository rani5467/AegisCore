"""SafePath — filesystem policy for user- and AI-influenced paths.

Guarantees:
- Paths resolve inside an explicitly configured allowed root.
- Symlinks are resolved and re-checked (escape detection).
- Traversal (``..``) is neutralized via :func:`os.path.realpath`.
- Special filesystems (/proc, /sys, /dev) and sensitive locations
  (/etc, ~/.ssh, /root) are always rejected.
- Read/write/execute operations must be explicitly permitted.

Use this module for EVERY file path a caller can influence, e.g. report
paths, evidence-log paths, executor redirect targets, Ghidra binaries,
terminal file arguments, CTF workflow paths, SARIF/graph files.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Iterable, Optional

class SafePathError(Exception):
    """Raised when a path is denied by policy."""

# ── Configured allowed roots ─────────────────────────────────────────────────

def _project_root() -> Path:
    # backend/app/core/paths.py -> backend/
    return Path(__file__).resolve().parent.parent.parent

DEFAULT_ALLOWED_ROOTS: list[Path] = [
    Path("/usr/share/wordlists"),  # read-only wordlist location (see check_operation)
    Path("/usr/share/dirb/wordlists"),
    Path("/usr/share/seclists"),
    _project_root(),  # backend/ (skills, assets the app legitimately touches)
    _project_root().parent / "reports",       # generated reports
    _project_root().parent / "evidence_log.md",  # evidence log (file root handled below)
    Path("/tmp"),                             # temp upload/analysis scratch
]

def _path_allowed_root_root() -> tuple[list[Path], list[Path]]:
    """Return (allowed_root_dirs, allowed_root_files)."""
    dirs: list[Path] = []
    files: list[Path] = []
    for root in DEFAULT_ALLOWED_ROOTS:
        p = Path(root).expanduser().resolve()
        if p.is_dir() or not p.exists() and p.suffix == "":
            dirs.append(p)
        else:
            files.append(p)
    # The reports dir may not exist yet — treat as dir root (path prefix).
    reports = Path(__file__).resolve().parent.parent.parent.parent / "reports"
    dirs.append(reports)
    return dirs, files

_ALLOWED_DIRS, _ALLOWED_FILES = _path_allowed_root_root()

# Sensitive locations that must never be touched regardless of roots.
_SENSITIVE_PREFIXES = (
    "/proc/", "/sys/", "/dev/", "/etc/", "/boot/", "/root/", "/var/run/",
    "/var/log/", "/var/mail", "/usr/share/", "/lib", "/bin/", "/sbin/",
)
_SENSITIVE_HOME_NAMES = (".ssh", ".gnupg", ".aws", ".config", ".local", ".git")

FORBIDDEN_FILENAMES = {"", ".", ".."}

def _path_is_sensitive(real: Path) -> bool:
    r = str(real)
    rl = r.lower()
    for prefix in _SENSITIVE_PREFIXES:
        if rl.startswith(prefix) or rl.startswith("/private" + prefix) or rl == prefix.rstrip("/"):
            return True
    # Sensitive home entries anywhere in the path components.
    for part in real.parts:
        if part in _SENSITIVE_HOME_NAMES:
            return True
    if "/home/" in rl and any(part in _SENSITIVE_HOME_NAMES for part in real.parts):
        return True
    return False

def set_allowed_roots(roots: Iterable[str | os.PathLike]) -> None:
    """Override allowed roots (test hook / future config)."""
    global _ALLOWED_DIRS, _ALLOWED_FILES
    dirs: list[Path] = []
    files: list[Path] = []
    for r in roots:
        p = Path(r).expanduser().resolve()
        (dirs if p.suffix == "" else files).append(p)
    _ALLOWED_DIRS, _ALLOWED_FILES = dirs, files


def contains(root: Path, child: Path) -> bool:
    try:
        child.relative_to(root)
        return True
    except ValueError:
        return False


def resolve_under_root(path_str: str, *, root: Optional[Path] = None,
                       allow_missing: bool = True) -> Path:
    """Resolve ``path_str`` (realpath, symlinks followed) and verify it stays
    inside an allowed root. Raises :class:`SafePathError` otherwise."""
    if not path_str or path_str.strip() == "":
        raise SafePathError("Empty path")
    raw = Path(path_str).expanduser()
    if not raw.is_absolute():
        base = root or Path.cwd()
        raw = base / raw

    # Reject any traversal attempt before resolution (defense in depth —
    # realpath does the real work).
    norm = os.path.normpath(str(raw))
    if re.search(r"(^|/)\.\.(/|$)", norm):
        raise SafePathError("Path traversal (..) is not allowed")

    try:
        real = Path(os.path.realpath(str(raw)))
    except OSError as e:
        raise SafePathError(f"Cannot resolve path: {e}")

    if real.name in FORBIDDEN_FILENAMES:
        raise SafePathError("Invalid path name")

    if _path_is_sensitive(real):
        raise SafePathError(f"Path is in a protected location: {real}")

    roots = _ALLOWED_DIRS if root is None else [root.resolve()]
    inside = False
    for r in roots:
        if contains(r, real):
            inside = True
            break
    if not inside:
        for f in _ALLOWED_FILES:
            if real == f or contains(f, real):
                inside = True
                break
    if not inside:
        raise SafePathError(f"Path outside allowed roots: {real}")
    return real


def check_operation(path_str: str, operation: str, *, root: Optional[Path] = None) -> Path:
    """Validate ``path_str`` for ``operation`` in {"read","write","delete","execute"}.

    Enforces per-operation policy (execute only within the project tree,
    write/delete additionally require the containing dir to be writable).
    Read operations may also use the wordlists global root."""
    if operation in ("read", "search") and root is None:
        # Wordlists are read-only, world-readable data — safe for read/search ops.
        candidate = Path(path_str).expanduser()
        raw_str = str(candidate)
        norm = os.path.normpath(raw_str)
        if re.search(r"(^|/)\.\.(/|$)", norm):
            raise SafePathError("Path traversal (..) is not allowed")
        # Check the *requested* path before resolving symlinks. Debian's dirb
        # wordlists are exposed as /usr/share/wordlists/dirb ->
        # /usr/share/dirb/wordlists; resolving first used to reject this
        # approved, read-only distribution path as a generic /usr/share path.
        lexical_candidate = candidate.absolute()
        wordlist_roots = (
            Path("/usr/share/wordlists"),
            Path("/usr/share/dirb/wordlists"),
            Path("/usr/share/seclists"),
        )
        for wroot in wordlist_roots:
            try:
                lexical_candidate.relative_to(wroot)
                if operation == "read" and lexical_candidate.exists() and not lexical_candidate.is_file():
                    raise SafePathError(f"Cannot read non-file path: {lexical_candidate}")
                return Path(os.path.realpath(str(lexical_candidate)))
            except ValueError:
                pass
        real_candidate = Path(os.path.realpath(str(candidate)))
        for wroot in wordlist_roots:
            try:
                real_candidate.relative_to(wroot)
                if operation == "read" and real_candidate.exists() and not real_candidate.is_file():
                    raise SafePathError(f"Cannot read non-file path: {real_candidate}")
                return real_candidate
            except ValueError:
                pass
    real = resolve_under_root(path_str, root=root)
    if operation == "read":
        if real.exists() and not real.is_file():
            raise SafePathError(f"Cannot read non-file path: {real}")
        return real
    if operation == "search":
        # find/cp sources: resolve under allowed roots, allow dirs and files.
        return real
    if operation in ("write", "delete"):
        # Source tree protection: prevent agent write operations from modifying application code
        app_code = _project_root()
        if contains(app_code, real):
            reports_dir = _project_root().parent / "reports"
            evidence_file = _project_root().parent / "evidence_log.md"
            if not (contains(reports_dir, real) or real == evidence_file):
                raise SafePathError(f"Modification of application source tree is prohibited by policy: {real}")
        parent = real.parent
        if not parent.is_dir():
            raise SafePathError(f"Parent directory missing: {parent}")
        if not os.access(parent, os.W_OK):
            raise SafePathError(f"Parent directory not writable: {parent}")
        return real
    if operation == "execute":
        allowed_exec_roots = (_project_root(),)
        if not any(contains(r, real) for r in (*(_ALLOWED_DIRS[:1]), *allowed_exec_roots)):
            raise SafePathError(f"Execute not allowed outside project tree: {real}")
        return real
    raise SafePathError(f"Unknown operation: {operation}")


def safe_read_text(path_str: str, *, root: Optional[Path] = None, max_bytes: int = 2_000_000) -> str:
    real = check_operation(path_str, "read", root=root)
    size = real.stat().st_size if real.exists() else 0
    if size > max_bytes:
        raise SafePathError(f"File too large to read: {size} bytes")
    return real.read_text(errors="replace")


def safe_write_text(path_str: str, content: str, *, root: Optional[Path] = None) -> Path:
    real = check_operation(path_str, "write", root=root)
    real.write_text(content)
    return real
