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
    """Explicit opt-in compatibility escape hatch for local development."""
    subprocess.run(["fuser", "-k", f"{port}/tcp"], check=False, timeout=5)
    time.sleep(1.0)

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
            _replace_port_owner(PORT)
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
