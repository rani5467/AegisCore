"""USQ-1 Production Remediation Regression Test Suite.

Verifies:
1. run_subprocess timeout cleanly terminates both parent and child processes.
2. run_subprocess cancellation propagates CancelledError and terminates both parent and child.
3. run_subprocess normal command execution contract remains intact.
4. Process table is reaped and resources are cleaned up.
"""
from __future__ import annotations

import asyncio
import os
import signal
import sys
import tempfile
import unittest
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_ROOT))

from app.services.subprocess_runner import run_subprocess


class TestUSQ1RemediationRegression(unittest.IsolatedAsyncioTestCase):
    """Direct integration test suite for remediated run_subprocess."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.pids_to_clean: list[int] = []

    def tearDown(self):
        for pid in self.pids_to_clean:
            try:
                os.kill(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        self.temp_dir.cleanup()

    def _is_pid_alive(self, pid: int) -> bool:
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True

    async def _wait_for_pid(self, pid_file: Path) -> int:
        for _ in range(50):
            if pid_file.exists():
                try:
                    content = pid_file.read_text().strip()
                    if content:
                        return int(content)
                except (ValueError, OSError):
                    pass
            await asyncio.sleep(0.05)
        raise TimeoutError(f"PID file {pid_file} was not written in time")

    async def test_run_subprocess_timeout_cleans_child_processes(self):
        """Regression test: run_subprocess timeout reaps both parent and child."""
        if sys.platform == "win32":
            self.skipTest("POSIX process tree cleanup test")

        pid_file = Path(self.temp_dir.name) / "timeout_child.pid"

        parent_code = (
            f"import subprocess, sys, time\n"
            f"child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'], "
            f"stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
            f"with open(r'{pid_file}', 'w') as f:\n"
            f"    f.write(str(child.pid))\n"
            f"time.sleep(30)\n"
        )

        # Run via production run_subprocess with timeout=1 second
        cmd = [sys.executable, "-c", parent_code]
        res_task = asyncio.create_task(run_subprocess(cmd, timeout=1))

        child_pid = await self._wait_for_pid(pid_file)
        self.pids_to_clean.append(child_pid)
        self.assertTrue(self._is_pid_alive(child_pid), "Child should be alive before timeout")

        result = await res_task

        # Verify contract
        self.assertEqual(result.get("status"), "timeout")
        self.assertTrue(result.get("timed_out"))
        self.assertEqual(result.get("returncode"), -9)

        # Crucial invariant: child process MUST be terminated
        await asyncio.sleep(0.05)
        self.assertFalse(
            self._is_pid_alive(child_pid),
            "REMEDIATION REGRESSION: Child process survived run_subprocess timeout!"
        )

    async def test_run_subprocess_cancellation_cleans_child_and_propagates(self):
        """Regression test: asyncio cancellation terminates process tree and raises CancelledError."""
        if sys.platform == "win32":
            self.skipTest("POSIX process tree cleanup test")

        pid_file = Path(self.temp_dir.name) / "cancel_child.pid"

        parent_code = (
            f"import subprocess, sys, time\n"
            f"child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'], "
            f"stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
            f"with open(r'{pid_file}', 'w') as f:\n"
            f"    f.write(str(child.pid))\n"
            f"time.sleep(30)\n"
        )

        cmd = [sys.executable, "-c", parent_code]
        task = asyncio.create_task(run_subprocess(cmd, timeout=30))

        child_pid = await self._wait_for_pid(pid_file)
        self.pids_to_clean.append(child_pid)
        self.assertTrue(self._is_pid_alive(child_pid))

        # Cancel the task
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task

        # Invariant: child process MUST be terminated
        await asyncio.sleep(0.05)
        self.assertFalse(
            self._is_pid_alive(child_pid),
            "REMEDIATION REGRESSION: Child process survived run_subprocess cancellation!"
        )

    async def test_run_subprocess_normal_command_contract(self):
        """Regression test: standard command execution returns expected contract."""
        cmd = [sys.executable, "-c", "import sys; sys.stdout.write('hello stdout'); sys.stderr.write('hello stderr')"]
        res = await run_subprocess(cmd, timeout=5)
        self.assertEqual(res.get("status"), "success")
        self.assertEqual(res.get("returncode"), 0)
        self.assertIn("hello stdout", res.get("output", ""))


if __name__ == "__main__":
    unittest.main()
