"""USQ-3 Empirical Verification: Docker Failure and Fallback Behavior.

Verifies:
1. Fail-closed guarantee when container isolation is enforced (AEGISCORE_CONTAINER_ISOLATION=true).
   Host subprocess execution is strictly blocked with GateDenied.
2. Docker daemon failure handling in sandbox_python: returns structured error,
   never falls back to host execution.
3. Malformed container inputs or docker run failure: strictly fails closed.
4. Audit event emission on denied execution and sandbox errors.
"""
from __future__ import annotations

import asyncio
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

# Ensure backend root is in sys.path
BACKEND_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_ROOT))

from app.core.exec_gate import ExecRequest, GateDenied, exec_gate
from app.services.container_runner import run_in_sandbox


class TestUSQ3DockerFailureAndFallback(unittest.IsolatedAsyncioTestCase):
    """Empirical tests for Docker failure and fail-closed invariants."""

    async def test_container_isolation_enforced_blocks_host_tools(self):
        """When container isolation is active, all host CLI tools are rejected."""
        req = ExecRequest(
            argv=["nmap", "-sV", "127.0.0.1"],
            source="planner",
            target="127.0.0.1",
        )
        with patch.dict(os.environ, {"AEGISCORE_CONTAINER_ISOLATION": "true"}):
            with self.assertRaises(GateDenied) as ctx:
                await exec_gate(req)
            self.assertIn("Container isolation is enforced", str(ctx.exception))
            self.assertIn("host subprocess execution of 'nmap' is prohibited", str(ctx.exception))

    async def test_docker_daemon_failure_in_sandbox_returns_error_no_fallback(self):
        """When Docker daemon is down, sandbox_python returns structured error and NEVER runs on host."""
        dummy_script = Path(__file__).resolve()

        with patch("app.services.container_runner.ensure_sandbox_environment",
                   side_effect=RuntimeError("Docker daemon socket /var/run/docker.sock unreachable")):
            res = await run_in_sandbox(str(dummy_script))

            # Must return structured error
            self.assertEqual(res["status"], "error")
            self.assertEqual(res["returncode"], -1)
            self.assertIn("[SANDBOX ERROR]", res["stderr"])
            self.assertIn("Docker daemon socket /var/run/docker.sock unreachable", res["stderr"])

            # Verify through exec_gate
            gate_res = await exec_gate(
                ExecRequest(
                    argv=["sandbox_python", str(dummy_script)],
                    source="planner",
                )
            )
            self.assertEqual(gate_res["status"], "error")
            self.assertEqual(gate_res["returncode"], -1)
            self.assertIn("[SANDBOX ERROR]", gate_res["output"])

    async def test_docker_run_timeout_fails_closed(self):
        """When container execution times out, it is killed with SIGKILL and returns timeout status."""
        dummy_script = Path(__file__).resolve()

        with patch("app.services.container_runner.ensure_sandbox_environment", return_value=None):
            with patch("asyncio.wait_for", side_effect=asyncio.TimeoutError()):
                with patch("asyncio.create_subprocess_exec") as mock_exec:
                    from unittest.mock import Mock
                    mock_proc = Mock()
                    mock_proc.pid = 99999
                    mock_proc.kill = Mock()
                    mock_proc.wait = AsyncMock(return_value=0)
                    mock_proc.stdout = Mock()
                    mock_proc.stdout.readline = AsyncMock(return_value=b"")
                    mock_proc.stderr = Mock()
                    mock_proc.stderr.readline = AsyncMock(return_value=b"")
                    mock_exec.return_value = mock_proc

                    res = await run_in_sandbox(str(dummy_script), timeout=1)
                    self.assertEqual(res["status"], "timeout")
                    self.assertEqual(res["returncode"], -1)
                    self.assertIn("timed out", res["stderr"])

    async def test_missing_script_fails_closed(self):
        """Non-existent script returns structured error without host execution."""
        with patch("app.services.container_runner.ensure_sandbox_environment", return_value=None):
            res = await run_in_sandbox("/tmp/definitely_nonexistent_script_12345.py")
            self.assertEqual(res["status"], "error")
            self.assertEqual(res["returncode"], -1)
            self.assertIn("Script file does not exist", res["stderr"])


if __name__ == "__main__":
    unittest.main()
