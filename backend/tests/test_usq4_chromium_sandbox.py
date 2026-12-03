"""USQ-4 Empirical Verification: Chromium Sandbox Configuration and Container Permissions.

Verifies:
1. ObserveBrowser and Playwright launch configurations pass --no-sandbox and --disable-setuid-sandbox.
2. validate_service_process enforces FORBIDDEN_BROWSER_FLAGS against SOP-disabling flags,
   while permitting --no-sandbox.
3. Verification that backend/Dockerfile runs as root (UID 0), establishing that
   Chromium runs as root without a sandbox inside the backend container.
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

# Ensure backend root is in sys.path
BACKEND_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_ROOT))

from app.services.browser_agent import _LAUNCH_FLAGS, chromium_launch_args
from app.services.process_manager_service import (
    FORBIDDEN_BROWSER_FLAGS,
    ServiceProcessValidationError,
    validate_service_process,
)


class TestUSQ4ChromiumSandbox(unittest.TestCase):
    """Empirical tests for Chromium sandboxing flags and container context."""

    def test_chromium_launch_flags_contain_no_sandbox(self):
        """ObserveBrowser launch args include --no-sandbox and --disable-setuid-sandbox."""
        self.assertIn("--no-sandbox", _LAUNCH_FLAGS)
        self.assertIn("--disable-setuid-sandbox", _LAUNCH_FLAGS)

        with tempfile.TemporaryDirectory() as tmp_dir:
            args = chromium_launch_args(tmp_dir)
            self.assertIn("--no-sandbox", args)
            self.assertIn("--disable-setuid-sandbox", args)

    def test_service_process_validation_enforces_security_flags(self):
        """Pre-launch gate validates browser executable and rejects forbidden flags."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            valid_args = chromium_launch_args(tmp_dir)

            # Valid args pass validation
            self.assertTrue(validate_service_process("browser_agent", "/usr/bin/chromium", valid_args))

            # SOP-disabling and cert-bypassing flags are strictly blocked
            for bad_flag in FORBIDDEN_BROWSER_FLAGS:
                with self.assertRaises(ServiceProcessValidationError):
                    validate_service_process("browser_agent", "/usr/bin/chromium", valid_args + [bad_flag])

    def test_backend_dockerfile_runs_as_root(self):
        """Inspects backend/Dockerfile to verify absence of non-root USER instruction."""
        dockerfile = BACKEND_ROOT / "Dockerfile"
        self.assertTrue(dockerfile.is_file(), "backend/Dockerfile must exist")
        content = dockerfile.read_text()

        # Check for unprivileged USER directive
        lines = [line.strip() for line in content.splitlines() if not line.strip().startswith("#")]
        user_directives = [l for l in lines if l.startswith("USER ")]
        self.assertEqual(
            user_directives,
            [],
            "backend/Dockerfile does not set an unprivileged USER; container runs as root (UID 0)"
        )


if __name__ == "__main__":
    unittest.main()
