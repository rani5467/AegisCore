import logging
import os
import socket
import subprocess
import sys
import time

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_VENV_PY = os.path.join(_REPO_ROOT, ".venv", "bin", "python")
if sys.prefix == sys.base_prefix and os.path.isfile(_VENV_PY):
    try:
        import uvicorn  # noqa: F401
        import fastapi  # noqa: F401
    except ImportError:
        os.execv(_VENV_PY, [_VENV_PY] + sys.argv)

import uvicorn
from app.core import config


PORT = int(os.environ.get("AEGISCORE_PORT", "8005"))


def _port_is_available(host: str, port: int) -> bool:
    """Check bindability without changing the process currently using a port."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind((host, port))
        return True
    except OSError:
        return False
    finally:
        probe.close()


def _replace_port_owner(port: int) -> None:
    """Stop only a same-user AegisCore development process on ``port``.

    This legacy escape hatch must never terminate an unrelated process merely
    because it happens to use the development port.
    """
    result = subprocess.run(
        ["fuser", f"{port}/tcp"], check=False, timeout=5,
        capture_output=True, text=True,
    )
    pids = {token for token in result.stdout.split() if token.isdigit()}
    current_uid = os.getuid()
    stopped = 0
    for pid in pids:
        proc_dir = f"/proc/{pid}"
        try:
            if os.stat(proc_dir).st_uid != current_uid:
                continue
            with open(f"{proc_dir}/cmdline", "rb") as proc_file:
                command = proc_file.read().replace(b"\0", b" ").decode("utf-8", "replace")
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
        if "backend/run.py" not in command and "uvicorn app.main:app" not in command:
            continue
        try:
            os.kill(int(pid), 15)
            stopped += 1
        except ProcessLookupError:
            continue
    if stopped:
        time.sleep(1.0)
    if not _port_is_available("127.0.0.1", port):
        raise RuntimeError(
            f"port {port} is owned by a process that is not an AegisCore development server; "
            "stop it manually before starting AegisCore"
        )

if __name__ == "__main__":
    print(f"""
╔══════════════════════════════════════════════════════════════╗
║         {config.TITLE}                  ║
║         {config.PLATFORM} Edition — Refactored             ║
╚══════════════════════════════════════════════════════════════╝
    """)
    
    if not _port_is_available("127.0.0.1", PORT):
        if os.environ.get("AEGISCORE_REPLACE_PORT_OWNER", "").lower() in {"1", "true", "yes"}:
            logging.getLogger(__name__).warning(
                "Replacing the process using port %d because AEGISCORE_REPLACE_PORT_OWNER is enabled.", PORT)
            try:
                _replace_port_owner(PORT)
            except RuntimeError as exc:
                print(f"AegisCore did not start: {exc}", file=sys.stderr)
                raise SystemExit(1) from exc
        else:
            print(
                f"AegisCore did not start: port {PORT} is already in use. "
                "Stop the owning process or set AEGISCORE_REPLACE_PORT_OWNER=true "
                "for an explicit local-development replacement.",
                file=sys.stderr,
            )
            raise SystemExit(1)
    
    logging.getLogger(__name__).info("Starting %s on port %d...", config.TITLE, PORT)
    uvicorn.run("app.main:app", host="127.0.0.1", port=PORT, reload=True)
