"""Deployment invariants and single-worker startup guard.

AegisCore's in-memory HITL and privileged credential stores
(:class:`app.nexus.enterprise.gate.ApprovalStore`, ``SudoStore``, ``SSHStore``)
hold live ``asyncio.Future`` waiters and ephemeral in-process state. Multi-worker
ASGI deployments split those in-process objects across OS processes, causing
approval/credential requests to fail or target the wrong worker.

This module validates at startup that the backend is not launched in an
unsupported multi-worker configuration.
"""

from __future__ import annotations

import os
import shlex
import sys
from pathlib import Path
from typing import Mapping, Optional, Sequence

SUPPORTED_WORKER_COUNT = 1


def _parse_positive_int(raw: str, source: str) -> int:
    try:
        val = int(str(raw).strip())
    except (TypeError, ValueError) as exc:
        raise RuntimeError(
            f"FATAL: Invalid worker count {raw!r} from {source}. "
            f"AegisCore supports only single-worker deployment (workers={SUPPORTED_WORKER_COUNT})."
        ) from exc
    if val < 1:
        raise RuntimeError(
            f"FATAL: Invalid worker count {val} from {source}. "
            f"AegisCore requires workers={SUPPORTED_WORKER_COUNT}."
        )
    return val


def _extract_workers_from_argv(argv: Sequence[str], *, require_server_hint: bool = False) -> Optional[int]:
    """Return explicit --workers / -w count from an argv sequence if present."""
    tokens = [str(a) for a in argv if a is not None]
    if not tokens:
        return None

    if require_server_hint:
        joined = " ".join(tokens).lower()
        if "uvicorn" not in joined and "gunicorn" not in joined:
            return None

    for idx, tok in enumerate(tokens):
        if tok == "--workers" and idx + 1 < len(tokens):
            return _parse_positive_int(tokens[idx + 1], f"command flag '{tok} {tokens[idx + 1]}'")
        if tok.startswith("--workers="):
            return _parse_positive_int(tok.split("=", 1)[1], f"command flag '{tok}'")
        if tok == "-w" and idx + 1 < len(tokens):
            return _parse_positive_int(tokens[idx + 1], f"command flag '{tok} {tokens[idx + 1]}'")
        if tok.startswith("-w") and len(tok) > 2 and tok[2:].lstrip("=").isdigit():
            val_str = tok[2:].lstrip("=")
            return _parse_positive_int(val_str, f"command flag '{tok}'")
    return None


def _read_parent_cmdline() -> list[str]:
    """Read parent process cmdline from /proc/<ppid>/cmdline on Linux when available."""
    try:
        ppid = os.getppid()
        cmdline_path = Path(f"/proc/{ppid}/cmdline")
        if not cmdline_path.exists():
            return []
        raw = cmdline_path.read_bytes()
        if not raw:
            return []
        return [part for part in raw.decode("utf-8", errors="ignore").split("\x00") if part]
    except Exception:
        return []


def validate_single_worker_deployment(
    env: Optional[Mapping[str, str]] = None,
    argv: Optional[Sequence[str]] = None,
    parent_cmdline: Optional[Sequence[str]] = None,
) -> int:
    """Fail visibly if an unsupported multi-worker ASGI configuration is detected.

    Checks:
    - ``WEB_CONCURRENCY``, ``UVICORN_WORKERS``, ``GUNICORN_WORKERS``, ``AEGISCORE_WORKERS``
    - ``GUNICORN_CMD_ARGS`` (``--workers`` / ``-w``)
    - Process ``argv`` and parent process cmdline for uvicorn/gunicorn worker flags

    Returns ``1`` when the configuration is valid.
    Raises ``RuntimeError`` when worker count != 1 is configured.
    """
    env_map = env if env is not None else os.environ
    argv_seq = list(argv) if argv is not None else list(sys.argv)
    parent_seq = list(parent_cmdline) if parent_cmdline is not None else _read_parent_cmdline()

    for var_name in ("WEB_CONCURRENCY", "UVICORN_WORKERS", "GUNICORN_WORKERS", "AEGISCORE_WORKERS"):
        raw = env_map.get(var_name)
        if raw is not None and str(raw).strip() != "":
            count = _parse_positive_int(str(raw), f"environment variable {var_name}")
            if count != SUPPORTED_WORKER_COUNT:
                raise RuntimeError(
                    f"FATAL: Unsupported multi-worker deployment ({var_name}={count}). "
                    "AegisCore in-memory ApprovalStore, SudoStore, and SSHStore require a single-worker "
                    "backend process (WEB_CONCURRENCY=1 / --workers 1)."
                )

    gunicorn_args = env_map.get("GUNICORN_CMD_ARGS", "").strip()
    if gunicorn_args:
        try:
            parsed_gunicorn = shlex.split(gunicorn_args)
        except ValueError:
            parsed_gunicorn = gunicorn_args.split()
        count = _extract_workers_from_argv(parsed_gunicorn, require_server_hint=False)
        if count is not None and count != SUPPORTED_WORKER_COUNT:
            raise RuntimeError(
                f"FATAL: Unsupported multi-worker deployment (GUNICORN_CMD_ARGS workers={count}). "
                "AegisCore requires single-worker mode (--workers 1)."
            )

    for label, cmdline, require_hint in (
        ("argv", argv_seq, True),
        ("parent process", parent_seq, True),
    ):
        count = _extract_workers_from_argv(cmdline, require_server_hint=require_hint)
        if count is not None and count != SUPPORTED_WORKER_COUNT:
            raise RuntimeError(
                f"FATAL: Unsupported multi-worker deployment detected in {label} (workers={count}). "
                "AegisCore in-memory ApprovalStore, SudoStore, and SSHStore require single-worker mode (--workers 1)."
            )

    return SUPPORTED_WORKER_COUNT
