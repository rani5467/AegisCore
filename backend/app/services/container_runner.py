"""AegisCore Isolated Sandboxed Container Runner.

Provides strictly isolated, unprivileged container execution for agent-generated
custom security test code.

Isolation Guarantees:
- Unprivileged user (UID/GID 1000:1000, never root)
- No Docker socket mount (/var/run/docker.sock is never exposed)
- No host source-code write access (only the specific script mounted read-only)
- Read-only root filesystem (--read-only)
- Narrowly defined writable temporary workspace (--tmpfs /tmp:rw,noexec,nosuid,size=64m)
- Dropped Linux capabilities (--cap-drop=ALL, --security-opt=no-new-privileges:true)
- Resource limits: CPU (--cpus=1.0), memory (--memory=512m), pids (--pids-limit=64)
- Network isolation: dedicated internal bridge network (aegiscore-sandbox-net)
  authorizing ONLY the local lab Juice Shop service (juice-shop-bench:3000).
  All external/public, cloud metadata, host admin services are strictly unreachable.
- Automatic cleanup of containers (--rm)
- Strict timeout enforcement and output size truncation (MAX_OUTPUT_BYTES = 65536)
- Controlled environment variables and secret redaction
- Invariant: NO fallback to host subprocess execution.
"""
from __future__ import annotations

import asyncio
import os
import shutil
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
import logging

logger = logging.getLogger("nexus.container")

SANDBOX_IMAGE = "aegiscore-sandbox:latest"
SANDBOX_NETWORK = "aegiscore-sandbox-net"
MAX_OUTPUT_BYTES = 65536
DEFAULT_TIMEOUT = 30

_env_initialized = False


async def ensure_sandbox_environment() -> None:
    """Ensure the internal sandbox network and image are prepared and lab container is connected."""
    global _env_initialized
    if _env_initialized:
        return

    # 1. Ensure internal network exists
    proc = await asyncio.create_subprocess_exec(
        "docker", "network", "inspect", SANDBOX_NETWORK,
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )
    await proc.communicate()
    if proc.returncode != 0:
        logger.info(f"Creating internal sandbox network {SANDBOX_NETWORK}...")
        proc = await asyncio.create_subprocess_exec(
            "docker", "network", "create", "--internal", SANDBOX_NETWORK,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        await proc.communicate()
        if proc.returncode != 0:
            raise RuntimeError(f"Failed to create internal Docker network {SANDBOX_NETWORK}")

    # 2. Connect authorized lab target (juice-shop-bench) to sandbox network if running
    proc = await asyncio.create_subprocess_exec(
        "docker", "ps", "-q", "-f", "name=juice-shop-bench",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    stdout, _ = await proc.communicate()
    if stdout.strip():
        # Connect juice-shop-bench to the internal sandbox network if not already connected
        connect_proc = await asyncio.create_subprocess_exec(
            "docker", "network", "connect", SANDBOX_NETWORK, "juice-shop-bench",
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await connect_proc.communicate()

    # 3. Ensure sandbox image exists
    proc = await asyncio.create_subprocess_exec(
        "docker", "image", "inspect", SANDBOX_IMAGE,
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )
    await proc.communicate()
    if proc.returncode != 0:
        logger.info(f"Building sandbox image {SANDBOX_IMAGE}...")
        dockerfile_path = Path(__file__).resolve().parent.parent.parent / "container" / "Dockerfile.sandbox"
        proc = await asyncio.create_subprocess_exec(
            "docker", "build", "-t", SANDBOX_IMAGE, "-f", str(dockerfile_path), ".",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        await proc.communicate()
        if proc.returncode != 0:
            raise RuntimeError(f"Failed to build sandbox image {SANDBOX_IMAGE}")

    _env_initialized = True


async def run_in_sandbox(
    script_path: str,
    argv: Optional[List[str]] = None,
    timeout: int = DEFAULT_TIMEOUT,
    callback: Optional[Callable] = None,
    user: str = "system",
) -> Dict[str, Any]:
    """Execute a script inside the isolated Docker sandbox.

    CRITICAL INVARIANT: Never falls back to host execution.
    If container initialization or execution fails, returns a structured error.
    """
    # Resolve and validate script path before attempting Docker environment initialization
    real_script = Path(script_path).expanduser().resolve()
    if not real_script.is_file():
        return {
            "stdout": "",
            "stderr": f"[SANDBOX ERROR] Script file does not exist: {script_path}",
            "output": f"[SANDBOX ERROR] Script file does not exist: {script_path}",
            "return_code": -1,
            "returncode": -1,
            "status": "error",
        }

    try:
        await ensure_sandbox_environment()
    except Exception as e:
        logger.error(f"Failed to prepare Docker sandbox environment: {e}")
        return {
            "stdout": "",
            "stderr": f"[SANDBOX ERROR] Failed to initialize sandbox environment: {e}",
            "output": f"[SANDBOX ERROR] Failed to initialize sandbox environment: {e}",
            "return_code": -1,
            "returncode": -1,
            "status": "error",
        }

    # Audit execution
    try:
        from app.services.audit import audit_event
        audit_event("system", "sandbox:exec", {
            "script": str(real_script),
            "argv": argv or [],
            "timeout": timeout,
            "user": user,
        })
    except Exception:
        pass

    extra_args = argv or []

    # Assemble strictly isolated docker run command
    docker_cmd = [
        "docker", "run", "--rm",
        "--network", SANDBOX_NETWORK,
        "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--user", "1000:1000",
        "--cpus=1.0",
        "--memory=512m",
        "--pids-limit=64",
        "-e", "TARGET_URL=http://juice-shop-bench:3000",
        "-e", "PYTHONUNBUFFERED=1",
        "-v", f"{real_script}:/sandbox/test.py:ro",
        SANDBOX_IMAGE,
        "python3", "/sandbox/test.py",
        *extra_args,
    ]

    try:
        proc = await asyncio.create_subprocess_exec(
            *docker_cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except Exception as e:
        logger.error(f"Failed to spawn Docker sandbox container: {e}")
        return {
            "stdout": "",
            "stderr": f"[SANDBOX ERROR] Failed to launch sandbox container: {e}",
            "output": f"[SANDBOX ERROR] Failed to launch sandbox container: {e}",
            "return_code": -1,
            "returncode": -1,
            "status": "error",
        }

    stdout_chunks: List[str] = []
    stderr_chunks: List[str] = []
    total_bytes = 0

    async def read_stream(stream, collection, label):
        nonlocal total_bytes
        while True:
            line = await stream.readline()
            if not line:
                break
            decoded = line.decode(errors="replace")
            total_bytes += len(line)
            if total_bytes <= MAX_OUTPUT_BYTES:
                collection.append(decoded)
            elif collection and not collection[-1].endswith("[OUTPUT TRUNCATED]\n"):
                collection.append("\n[OUTPUT TRUNCATED - EXCEEDED MAX BUFFER SIZE]\n")
            if callback:
                await callback(decoded)

    try:
        await asyncio.wait_for(
            asyncio.gather(
                read_stream(proc.stdout, stdout_chunks, "stdout"),
                read_stream(proc.stderr, stderr_chunks, "stderr"),
            ),
            timeout=timeout,
        )
        await proc.wait()
    except (asyncio.TimeoutError, asyncio.CancelledError) as exc:
        try:
            proc.kill()
            await proc.wait()
        except Exception:
            pass
        if isinstance(exc, asyncio.CancelledError):
            raise
        return {
            "stdout": "".join(stdout_chunks),
            "stderr": f"[SANDBOX ERROR] Execution timed out after {timeout} seconds",
            "output": "".join(stdout_chunks) + f"\n[SANDBOX ERROR] TIMEOUT after {timeout}s",
            "return_code": -1,
            "returncode": -1,
            "status": "timeout",
        }

    # Redact sensitive values from output
    raw_stdout = "".join(stdout_chunks)
    raw_stderr = "".join(stderr_chunks)
    try:
        from app.core.secret_redaction import redact_sshpass_commands
        clean_stdout = redact_sshpass_commands(raw_stdout)
        clean_stderr = redact_sshpass_commands(raw_stderr)
    except Exception:
        clean_stdout = raw_stdout
        clean_stderr = raw_stderr

    combined = (clean_stdout + ("\n" + clean_stderr if clean_stderr else "")).strip()

    return {
        "stdout": clean_stdout,
        "stderr": clean_stderr,
        "output": combined,
        "return_code": proc.returncode,
        "returncode": proc.returncode,
        "status": "success" if proc.returncode == 0 else "failed",
    }


# Backwards compatibility helpers
async def ensure_image():
    await ensure_sandbox_environment()

async def create_mission_container(mission_id: str) -> str:
    raise RuntimeError("Direct persistent container creation is deprecated. Use run_in_sandbox.")

async def exec_in_container(container_id: str, argv: list, timeout: int = 300, callback: Optional[Callable] = None) -> dict:
    raise RuntimeError("exec_in_container is deprecated. Use run_in_sandbox.")

async def destroy_container(container_id: str):
    pass

async def destroy_mission_containers(mission_id: str):
    pass
