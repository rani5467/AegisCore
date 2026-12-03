"""USQ-4 Chromium Sandbox Containment Regression Test Suite.

Verifies:
1. Refusal to launch Chromium with disabled sandbox under root context (UID 0).
2. Fail-closed behavior occurs before any browser process is spawned.
3. Fail-closed rejection applies consistently to both Playwright and ObserveBrowser CDP paths.
4. Structured error returned without crashing unrelated services.
5. Audit event emitted upon launch refusal.
6. Permitted execution under unprivileged UID (!= 0).
"""
from __future__ import annotations

import asyncio
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

BACKEND_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_ROOT))

from app.services.browser_agent import (
    BrowserInstance,
    BrowserSecurityError,
    ObserveBrowser,
    check_browser_sandbox_safety,
)
from app.services.process_manager_service import (
    ServiceProcessValidationError,
    validate_service_process,
)


class TestUSQ4ContainmentRegression(unittest.IsolatedAsyncioTestCase):
    """Direct integration test suite for USQ-4 Chromium containment safeguards."""

    def test_check_browser_sandbox_safety_rejects_root_with_no_sandbox(self):
        """Root context with --no-sandbox is strictly refused before launch."""
        with patch("os.geteuid", return_value=0):
            with patch("app.services.audit.audit_event") as mock_audit:
                with self.assertRaises(BrowserSecurityError) as ctx:
                    check_browser_sandbox_safety(["--no-sandbox", "--disable-setuid-sandbox"])
                self.assertIn("Refusing to launch Chromium with disabled sandbox", str(ctx.exception))
                self.assertIn("in a root context (UID 0)", str(ctx.exception))
                mock_audit.assert_called_once()
                args, kwargs = mock_audit.call_args
                self.assertEqual(args[1], "browser:launch_denied")

    def test_check_browser_sandbox_safety_allows_unprivileged_user(self):
        """Unprivileged user (euid != 0) is permitted to proceed."""
        with patch("os.geteuid", return_value=1000):
            # Must not raise
            check_browser_sandbox_safety(["--no-sandbox", "--disable-setuid-sandbox"])

    async def test_playwright_launch_path_refuses_root_execution(self):
        """BrowserInstance.launch fails closed under root before starting playwright."""
        instance = BrowserInstance()
        with patch("os.geteuid", return_value=0):
            with patch("app.services.browser_agent.async_playwright") as mock_pw:
                with self.assertRaises(BrowserSecurityError):
                    await instance.launch()
                # Zero processes or playwright drivers started
                mock_pw.assert_not_called()

    async def test_observe_browser_cdp_path_returns_structured_rejection(self):
        """ObserveBrowser.run returns structured failure under root before spawning process."""
        browser = ObserveBrowser("http://example.com")
        with patch("os.geteuid", return_value=0):
            with patch("subprocess.Popen") as mock_popen:
                with patch("app.core.url_policy.validate_url", return_value=("example.com", 80, "http")):
                    res = await browser.run()

                    # Must return structured failure
                    self.assertTrue(res.get("scope_blocked"))
                    self.assertIn("Refusing to launch Chromium with disabled sandbox", res.get("scope_block_reason", ""))
                    self.assertTrue(any("Refusing to launch Chromium" in e for e in res.get("errors", [])))

                    # Zero subprocesses spawned
                    mock_popen.assert_not_called()

    def test_service_process_gate_rejects_root_no_sandbox(self):
        """ServiceProcessGate also enforces fail-closed safeguard on browser_agent executable."""
        with patch("os.geteuid", return_value=0):
            with self.assertRaises(ServiceProcessValidationError) as ctx:
                validate_service_process(
                    "browser_agent",
                    "/usr/bin/chromium",
                    ["--headless=new", "--remote-debugging-port=0", "--no-sandbox"]
                )
            self.assertIn("Refusing to launch Chromium with disabled sandbox", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
