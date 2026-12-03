"""Browser Sidecar Architecture and Trust Boundary Test Suite.

Verifies:
1. Fail-closed rejection when browser sidecar is unreachable.
2. Token authentication enforcement and rejection on 401/403.
3. Fail-closed rejection when AEGISCORE_BROWSER_MODE=sidecar but URL is missing.
4. Complete disabling when AEGISCORE_BROWSER_MODE=disabled.
5. Host root execution safeguard is preserved (UID 0 cannot launch local Chromium).
6. Playwright CDP connection delegation with auth headers.
7. ObserveBrowser CDP handshake and WebSocket delegation with auth headers.
"""
from __future__ import annotations

import asyncio
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

BACKEND_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_ROOT))

from app.core import config as app_cfg
from app.services.browser_agent import (
    BrowserInstance,
    BrowserSecurityError,
    ObserveBrowser,
    check_browser_sandbox_safety,
)


class TestBrowserSidecarArchitecture(unittest.IsolatedAsyncioTestCase):
    """Verifies browser sidecar integration, auth, and fail-closed security properties."""

    async def test_sidecar_fail_closed_when_unreachable(self):
        """When sidecar URL is configured but endpoint is unreachable, fail-closed with BrowserSecurityError."""
        import subprocess as real_subprocess
        orig_popen = real_subprocess.Popen

        def no_chromium_popen(*args, **kwargs):
            cmd = args[0] if args else kwargs.get("args")
            if cmd and any("chromium" in str(c) for c in (cmd if isinstance(cmd, (list, tuple)) else [cmd])):
                raise AssertionError(f"Host Chromium subprocess spawned unexpectedly: {cmd}")
            return orig_popen(*args, **kwargs)

        with patch.object(app_cfg, "AEGISCORE_BROWSER_SIDECAR_URL", "http://127.0.0.1:59999"), \
             patch.object(app_cfg, "AEGISCORE_BROWSER_SIDECAR_TOKEN", "test-token"), \
             patch.object(app_cfg, "AEGISCORE_BROWSER_CONNECT_TIMEOUT", 0.5), \
             patch("subprocess.Popen", side_effect=no_chromium_popen):

            browser = ObserveBrowser("http://example.com")
            with patch("app.core.url_policy.validate_url", return_value=("example.com", 80, "http")):
                result = await browser.run()

                # Must return structured failure and NOT spawn host process
                self.assertTrue(result.get("scope_blocked"))
                self.assertIn("Browser sidecar unavailable", result.get("scope_block_reason", ""))
                self.assertTrue(any("sidecar unavailable" in e.lower() for e in result.get("errors", [])))
                self.assertIsNone(browser.proc)

    async def test_sidecar_token_rejected_401(self):
        """Sidecar returning HTTP 401 raises BrowserSecurityError with explicit auth failure message."""
        mock_resp_401 = MagicMock()
        mock_resp_401.status_code = 401

        mock_client = AsyncMock()
        mock_client.get = AsyncMock(return_value=mock_resp_401)
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock(return_value=None)

        with patch.object(app_cfg, "AEGISCORE_BROWSER_SIDECAR_URL", "http://browser-sidecar:9222"), \
             patch.object(app_cfg, "AEGISCORE_BROWSER_SIDECAR_TOKEN", "bad-token"), \
             patch("httpx.AsyncClient", return_value=mock_client):

            browser = ObserveBrowser("http://example.com")
            with self.assertRaises(BrowserSecurityError) as ctx:
                await browser._launch()
            self.assertIn("Unauthorized access to browser sidecar", str(ctx.exception))
            self.assertIn("HTTP 401", str(ctx.exception))

    async def test_sidecar_token_rejected_403(self):
        """Sidecar returning HTTP 403 raises BrowserSecurityError."""
        mock_resp_403 = MagicMock()
        mock_resp_403.status_code = 403

        mock_client = AsyncMock()
        mock_client.get = AsyncMock(return_value=mock_resp_403)
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock(return_value=None)

        with patch.object(app_cfg, "AEGISCORE_BROWSER_SIDECAR_URL", "http://browser-sidecar:9222"), \
             patch.object(app_cfg, "AEGISCORE_BROWSER_SIDECAR_TOKEN", "forbidden-token"), \
             patch("httpx.AsyncClient", return_value=mock_client):

            browser = ObserveBrowser("http://example.com")
            with self.assertRaises(BrowserSecurityError) as ctx:
                await browser._launch()
            self.assertIn("Unauthorized access to browser sidecar", str(ctx.exception))
            self.assertIn("HTTP 403", str(ctx.exception))

    async def test_sidecar_mode_without_url_fails_closed(self):
        """When AEGISCORE_BROWSER_MODE=sidecar but URL is omitted, fail-closed immediately."""
        with patch.object(app_cfg, "AEGISCORE_BROWSER_MODE", "sidecar"), \
             patch.object(app_cfg, "AEGISCORE_BROWSER_SIDECAR_URL", ""):

            browser = ObserveBrowser("http://example.com")
            with self.assertRaises(BrowserSecurityError) as ctx:
                await browser._launch()
            self.assertIn("Browser sidecar mode requested but AEGISCORE_BROWSER_SIDECAR_URL is not set", str(ctx.exception))

            instance = BrowserInstance()
            with self.assertRaises(BrowserSecurityError) as ctx_pw:
                await instance.launch()
            self.assertIn("Browser sidecar mode requested but AEGISCORE_BROWSER_SIDECAR_URL is not set", str(ctx_pw.exception))

    async def test_browser_disabled_mode_fails_closed(self):
        """When AEGISCORE_BROWSER_MODE=disabled, any launch attempt raises BrowserSecurityError."""
        with patch.object(app_cfg, "AEGISCORE_BROWSER_MODE", "disabled"):
            browser = ObserveBrowser("http://example.com")
            with self.assertRaises(BrowserSecurityError) as ctx:
                await browser._launch()
            self.assertIn("Browser execution is explicitly disabled", str(ctx.exception))

            instance = BrowserInstance()
            with self.assertRaises(BrowserSecurityError) as ctx_pw:
                await instance.launch()
            self.assertIn("Browser execution is explicitly disabled", str(ctx_pw.exception))

    async def test_playwright_delegates_to_sidecar_with_token(self):
        """BrowserInstance.launch connects over CDP with X-AegisCore-Browser-Token header."""
        mock_browser = AsyncMock()
        mock_context = MagicMock()
        mock_context.on = MagicMock()
        mock_context.new_page = AsyncMock()
        mock_browser.new_context = AsyncMock(return_value=mock_context)

        mock_chromium = MagicMock()
        mock_chromium.connect_over_cdp = AsyncMock(return_value=mock_browser)

        mock_pw_obj = MagicMock()
        mock_pw_obj.chromium = mock_chromium

        mock_pw_start = AsyncMock(return_value=mock_pw_obj)
        mock_pw_builder = MagicMock()
        mock_pw_builder.start = mock_pw_start

        with patch.object(app_cfg, "AEGISCORE_BROWSER_SIDECAR_URL", "http://browser-sidecar:9222"), \
             patch.object(app_cfg, "AEGISCORE_BROWSER_SIDECAR_TOKEN", "sidecar-secret-xyz"), \
             patch("app.services.browser_agent._HAS_PLAYWRIGHT", True), \
             patch("app.services.browser_agent.async_playwright", return_value=mock_pw_builder):

            instance = BrowserInstance()
            await instance.launch()

            mock_chromium.connect_over_cdp.assert_awaited_once_with(
                "http://browser-sidecar:9222",
                headers={"X-AegisCore-Browser-Token": "sidecar-secret-xyz"},
                timeout=10000.0,
            )

    async def test_observe_browser_delegates_to_sidecar_with_token(self):
        """ObserveBrowser._launch queries sidecar CDP endpoint and connects via WebSocket."""
        mock_v_resp = MagicMock()
        mock_v_resp.status_code = 200
        mock_v_resp.raise_for_status = MagicMock()

        mock_new_resp = MagicMock()
        mock_new_resp.status_code = 200
        mock_new_resp.raise_for_status = MagicMock()
        mock_new_resp.json = MagicMock(return_value={
            "webSocketDebuggerUrl": "ws://browser-sidecar:9222/devtools/page/target-id-123"
        })

        mock_client = AsyncMock()
        mock_client.get = AsyncMock(return_value=mock_v_resp)
        mock_client.put = AsyncMock(return_value=mock_new_resp)
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock(return_value=None)

        mock_ws = AsyncMock()

        with patch.object(app_cfg, "AEGISCORE_BROWSER_SIDECAR_URL", "http://browser-sidecar:9222"), \
             patch.object(app_cfg, "AEGISCORE_BROWSER_SIDECAR_TOKEN", "sidecar-secret-456"), \
             patch("httpx.AsyncClient", return_value=mock_client), \
             patch("websockets.connect", new_callable=AsyncMock, return_value=mock_ws) as mock_ws_connect, \
             patch.object(ObserveBrowser, "_enable_domains", new_callable=AsyncMock) as mock_enable, \
             patch.object(ObserveBrowser, "_read_loop", new_callable=AsyncMock):

            browser = ObserveBrowser("http://example.com")
            await browser._launch()

            # Verify GET /json/version sent with auth header
            mock_client.get.assert_awaited_once_with(
                "http://browser-sidecar:9222/json/version",
                headers={"X-AegisCore-Browser-Token": "sidecar-secret-456"}
            )
            # Verify PUT /json/new sent with auth header
            mock_client.put.assert_awaited_once_with(
                "http://browser-sidecar:9222/json/new?about:blank",
                headers={"X-AegisCore-Browser-Token": "sidecar-secret-456"}
            )
            # Verify WebSocket connected with auth header
            mock_ws_connect.assert_awaited_once_with(
                "ws://browser-sidecar:9222/devtools/page/target-id-123",
                additional_headers={"X-AegisCore-Browser-Token": "sidecar-secret-456"},
                max_size=browser.max_bytes,
                open_timeout=10.0
            )
            mock_enable.assert_awaited_once()

            # Clean up task
            if browser._reader and not browser._reader.done():
                browser._reader.cancel()

    def test_root_sandbox_safeguard_remains_active_when_sidecar_not_configured(self):
        """When running directly without sidecar, UID 0 running --no-sandbox is strictly rejected."""
        with patch("os.geteuid", return_value=0), \
             patch("app.services.audit.audit_event") as mock_audit:
            with self.assertRaises(BrowserSecurityError) as ctx:
                check_browser_sandbox_safety(["--no-sandbox"])
            self.assertIn("Refusing to launch Chromium with disabled sandbox", str(ctx.exception))
            self.assertIn("in a root context (UID 0)", str(ctx.exception))
            mock_audit.assert_called_once()


if __name__ == "__main__":
    unittest.main()
