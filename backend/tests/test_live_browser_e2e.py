"""Real headless Chromium + live FastAPI/SQLite + WebSocket full-stack E2E suite.

Addresses REQ-FE-04 by verifying:
1. Live single-worker FastAPI uvicorn startup against an isolated SQLite DB + built frontend.
2. Interactive login through the real <LoginScreen /> form and tenant org/workspace hydration.
3. Live WebSocket (/ws/{client_id}) 101 handshake in Chromium.
4. Multi-tab navigation across domain panels without runtime JS exceptions or 5xx responses.
5. Persistent database write + DOM verification via the Sovereignty Rules workflow.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

import pytest

try:
    import websockets
except ImportError:  # pragma: no cover
    websockets = None

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
FRONTEND_DIST = REPO_ROOT / "cyberai-frontend" / "dist"


def _find_chromium_binary() -> str | None:
    for candidate in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
        found = shutil.which(candidate)
        if found:
            return found
    return None


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _seed_isolated_db(db_path: Path, username: str, password: str) -> None:
    """Create schema and seed deterministic E2E admin + org + workspace."""
    env_backup = os.environ.get("DATABASE_URL")
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    try:
        sys.path.insert(0, str(BACKEND_DIR))
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        from app.db.session import Base
        from app.db.models import (
            Organization,
            OrganizationMembership,
            User,
            Workspace,
            WorkspaceMembership,
        )
        from app.core.security import hash_password

        engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
        Base.metadata.create_all(bind=engine)
        LocalSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
        db = LocalSession()
        try:
            org = Organization(
                id=str(uuid.uuid4()),
                name="E2E Security Org",
                slug="e2e-security-org",
                plan="enterprise",
            )
            ws = Workspace(
                id=str(uuid.uuid4()),
                organization_id=org.id,
                name="E2E Primary Workspace",
                slug="e2e-primary-ws",
                target_whitelist=["93.184.216.34"],
            )
            user = User(
                username=username,
                email=f"{username}@e2e.local",
                hashed_password=hash_password(password),
                role="admin",
                plan="enterprise",
                is_active=True,
                default_org_id=org.id,
                default_ws_id=ws.id,
            )
            db.add_all([org, ws, user])
            db.commit()
            db.refresh(user)
            db.add(OrganizationMembership(organization_id=org.id, user_id=user.id, role="owner", status="active"))
            db.add(WorkspaceMembership(workspace_id=ws.id, user_id=user.id, role="lead"))
            db.commit()
        finally:
            db.close()
            engine.dispose()
    finally:
        if env_backup is None:
            os.environ.pop("DATABASE_URL", None)
        else:
            os.environ["DATABASE_URL"] = env_backup


def _wait_http_ok(url: str, timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2.0) as resp:
                if resp.status == 200:
                    return
        except (urllib.error.URLError, OSError):
            time.sleep(0.25)
    raise RuntimeError(f"Server did not become ready within {timeout}s: {url}")


class _CDPSession:
    """Minimal async Chrome DevTools Protocol client over WebSocket."""

    def __init__(self, ws_url: str):
        self.ws_url = ws_url
        self.ws = None
        self._seq = 0
        self._pending: dict[int, asyncio.Future] = {}
        self.exceptions: list[str] = []
        self.console_errors: list[str] = []
        self.http_5xx: list[dict] = []
        self.ws_created: list[dict] = []
        self.ws_handshakes: list[dict] = []
        self.console_logs: list[str] = []
        self._reader_task: asyncio.Task | None = None

    async def __aenter__(self) -> "_CDPSession":
        self.ws = await websockets.connect(self.ws_url, max_size=16 * 1024 * 1024)
        self._reader_task = asyncio.create_task(self._reader())
        await self.send("Page.enable")
        await self.send("Runtime.enable")
        await self.send("Network.enable")
        await self.send("Emulation.setDeviceMetricsOverride", {
            "width": 1440,
            "height": 900,
            "deviceScaleFactor": 1,
            "mobile": False,
        })
        return self

    async def __aexit__(self, *args) -> None:
        if self._reader_task:
            self._reader_task.cancel()
        if self.ws:
            await self.ws.close()

    async def _reader(self) -> None:
        try:
            async for raw in self.ws:
                msg = json.loads(raw)
                if "id" in msg and msg["id"] in self._pending:
                    fut = self._pending.pop(msg["id"])
                    if "error" in msg:
                        fut.set_exception(RuntimeError(str(msg["error"])))
                    else:
                        fut.set_result(msg.get("result", {}))
                    continue

                method = msg.get("method")
                params = msg.get("params", {})
                if method == "Runtime.exceptionThrown":
                    details = params.get("exceptionDetails", {})
                    self.exceptions.append(details.get("text") or json.dumps(details)[:200])
                elif method == "Runtime.consoleAPICalled":
                    args = [str(a.get("value", a.get("description", ""))) for a in params.get("args", [])]
                    line = " ".join(args)
                    self.console_logs.append(f"[{params.get('type')}] {line}")
                    if params.get("type") == "error":
                        self.console_errors.append(line)
                elif method == "Network.responseReceived":
                    resp = params.get("response", {})
                    if int(resp.get("status", 0)) >= 500:
                        self.http_5xx.append({"url": resp.get("url"), "status": resp.get("status")})
                elif method == "Network.webSocketCreated":
                    self.ws_created.append({"url": params.get("url"), "requestId": params.get("requestId")})
                elif method == "Network.webSocketHandshakeResponseReceived":
                    resp = params.get("response", {})
                    self.ws_handshakes.append({"status": resp.get("status"), "requestId": params.get("requestId")})
        except asyncio.CancelledError:
            pass

    async def send(self, method: str, params: dict | None = None) -> dict:
        self._seq += 1
        cid = self._seq
        fut: asyncio.Future = asyncio.get_running_loop().create_future()
        self._pending[cid] = fut
        await self.ws.send(json.dumps({"id": cid, "method": method, "params": params or {}}))
        return await asyncio.wait_for(fut, timeout=15.0)

    async def eval_js(self, expr: str):
        res = await self.send(
            "Runtime.evaluate",
            {"expression": expr, "awaitPromise": True, "returnByValue": True},
        )
        if "exceptionDetails" in res:
            raise AssertionError(f"JS eval error: {res['exceptionDetails']}")
        return res.get("result", {}).get("value")

    async def wait_for(self, js_predicate: str, timeout: float = 12.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            val = await self.eval_js(js_predicate)
            if val:
                return val
            await asyncio.sleep(0.2)
        snippet = await self.eval_js("document.body ? document.body.innerText : ''")
        raise AssertionError(
            f"Timed out waiting for DOM predicate: {js_predicate}\n"
            f"DOM tail: {snippet[-800:]!r}\nExceptions: {self.exceptions}\nConsole errors: {self.console_errors}"
        )


@pytest.mark.e2e
def test_live_chromium_login_ws_navigation_and_rule_persistence():
    chromium_bin = _find_chromium_binary()
    if not chromium_bin:
        pytest.skip("No Chromium binary available on PATH")
    if websockets is None:
        pytest.skip("websockets package unavailable")
    if not (FRONTEND_DIST / "index.html").exists():
        pytest.skip("Frontend dist bundle not built; run npm run build first")

    tmp_dir = Path(tempfile.mkdtemp(prefix="aegiscore_e2e_"))
    chrome_profile = tmp_dir / "chrome_profile"
    chrome_profile.mkdir(parents=True, exist_ok=True)
    db_path = tmp_dir / "e2e.db"
    port = _pick_free_port()
    cdp_port = _pick_free_port()

    e2e_user = "e2e_operator"
    e2e_pass = "E2E_StrongPass!2026"
    _seed_isolated_db(db_path, e2e_user, e2e_pass)

    server_env = os.environ.copy()
    server_env["DATABASE_URL"] = f"sqlite:///{db_path}"
    server_env["AEGISCORE_ENV"] = "test"
    server_env["WEB_CONCURRENCY"] = "1"
    server_env["AEGISCORE_REDIS_URL"] = ""
    server_env["CORS_ORIGINS"] = f"http://127.0.0.1:{port},http://localhost:{port}"

    uvicorn_log_path = tmp_dir / "uvicorn.log"
    uvicorn_log_file = uvicorn_log_path.open("w", encoding="utf-8")
    server_proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "app.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--workers",
            "1",
        ],
        cwd=str(BACKEND_DIR),
        env=server_env,
        stdout=uvicorn_log_file,
        stderr=subprocess.STDOUT,
        text=True,
    )
    chrome_proc = None
    try:
        base_url = f"http://127.0.0.1:{port}"
        try:
            _wait_http_ok(f"{base_url}/api/health", timeout=35.0)
        except Exception as exc:
            uvicorn_log_file.flush()
            raise RuntimeError(f"{exc}\n--- uvicorn log ---\n{uvicorn_log_path.read_text(errors='ignore')}") from exc

        chrome_proc = subprocess.Popen(
            [
                chromium_bin,
                "--headless=new",
                "--disable-gpu",
                "--no-first-run",
                "--no-default-browser-check",
                f"--remote-debugging-port={cdp_port}",
                f"--user-data-dir={chrome_profile}",
                "--window-size=1440,900",
                f"{base_url}/",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

        # Fetch WebSocket debugger URL for the opened page target
        ws_debugger_url = None
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{cdp_port}/json", timeout=1.5) as r:
                    targets = json.loads(r.read().decode("utf-8"))
                    page_targets = [t for t in targets if t.get("type") == "page" and t.get("webSocketDebuggerUrl")]
                    if page_targets:
                        ws_debugger_url = page_targets[0]["webSocketDebuggerUrl"]
                        break
            except (urllib.error.URLError, OSError, json.JSONDecodeError):
                time.sleep(0.2)
        if not ws_debugger_url:
            raise RuntimeError("Chromium CDP target did not become ready")

        async def _drive_browser():
            async with _CDPSession(ws_debugger_url) as cdp:
                # 1. Wait for LoginScreen username input
                await cdp.wait_for("Boolean(document.querySelector('input[autocomplete=\"username\"]'))")

                # 2. Fill credentials using React native value setter and submit
                await cdp.eval_js(
                    f"""
                    (() => {{
                      const setVal = (sel, val) => {{
                        const el = document.querySelector(sel);
                        const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
                        setter.call(el, val);
                        el.dispatchEvent(new Event('input', {{ bubbles: true }}));
                      }};
                      setVal('input[autocomplete="username"]', {json.dumps(e2e_user)});
                      setVal('input[autocomplete="current-password"]', {json.dumps(e2e_pass)});
                      document.querySelector('form button[type="submit"]').click();
                    }})()
                    """
                )

                # 3. Verify authenticated shell, onboarding workflow & org/workspace hydration
                await cdp.wait_for(
                    "document.body.innerText.includes('Enterprise Overview') && "
                    "document.body.innerText.includes('Quick Start Workflow') && "
                    "!document.querySelector('input[autocomplete=\"username\"]')",
                    timeout=15.0,
                )

                # 4. Verify live WebSocket handshake 101 occurred
                deadline_ws = time.monotonic() + 10.0
                while time.monotonic() < deadline_ws:
                    if any(h.get("status") == 101 for h in cdp.ws_handshakes):
                        break
                    await asyncio.sleep(0.2)
                assert any(h.get("status") == 101 for h in cdp.ws_handshakes), (
                    f"Expected WebSocket 101 handshake, created={cdp.ws_created}, handshakes={cdp.ws_handshakes}, console={cdp.console_logs}"
                )

                # 4b. Verify collapsible AI drawer & Command Palette (Quick Jump)
                await cdp.eval_js("document.querySelector('button[aria-label=\"Collapse AI Drawer\"]').click()")
                await cdp.wait_for("Boolean(document.querySelector('button[aria-label=\"Expand AI Drawer\"]'))", timeout=5.0)
                await cdp.eval_js("document.querySelector('button[aria-label=\"Expand AI Drawer\"]').click()")
                await cdp.wait_for("Boolean(document.querySelector('button[aria-label=\"Collapse AI Drawer\"]'))", timeout=5.0)

                await cdp.eval_js("document.querySelector('button[aria-label=\"Quick Jump\"]').click()")
                await cdp.wait_for("Boolean(document.querySelector('input[aria-label=\"Command palette search\"]'))", timeout=5.0)
                await cdp.eval_js(
                    """
                    (() => {
                      const inp = document.querySelector('input[aria-label="Command palette search"]');
                      const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
                      setter.call(inp, 'Automation Engine');
                      inp.dispatchEvent(new Event('input', { bubbles: true }));
                      setTimeout(() => {
                        const hit = Array.from(document.querySelectorAll('[role="dialog"] button')).find(
                          b => b.innerText && b.innerText.includes('Automation Engine')
                        );
                        if (hit) hit.click();
                      }, 50);
                    })()
                    """
                )
                await cdp.wait_for("document.body.innerText.toLowerCase().includes('workflow')", timeout=8.0)

                # 5. Navigate across key domain tabs and verify zero horizontal overflow & real render
                for tab_label, marker_text in [
                    ("Threat Intel", "IOC"),
                    ("Ghidra RE Lab", "Headless Decompiler"),
                    ("Sovereignty", "Action Policy"),
                ]:
                    clicked = await cdp.eval_js(
                        f"""
                        (() => {{
                          const btns = Array.from(document.querySelectorAll('aside button, nav button, button'));
                          const target = btns.find(b => b.innerText && b.innerText.trim().includes({json.dumps(tab_label)}));
                          if (!target) return false;
                          target.scrollIntoView({{ block: 'center' }});
                          target.click();
                          return true;
                        }})()
                        """
                    )
                    assert clicked, f"Sidebar button not found for tab: {tab_label}"
                    await cdp.wait_for(
                        f"document.body.innerText.toLowerCase().includes({json.dumps(marker_text.lower())})",
                        timeout=10.0,
                    )
                    overflow = await cdp.eval_js(
                        "document.documentElement.scrollWidth - window.innerWidth"
                    )
                    assert overflow <= 2, f"Horizontal overflow detected on tab {tab_label}: {overflow}px"

                # 6. Create and persist a Sovereignty Rule via real UI controls
                unique_cond = "e2e_chromium_sqli_probe"
                unique_action = "alert_soc_lead && isolate_test_node"
                await cdp.eval_js(
                    f"""
                    (() => {{
                      const setInput = (ph, val) => {{
                        const el = Array.from(document.querySelectorAll('input')).find(i => (i.placeholder || '').includes(ph));
                        if (!el) throw new Error('Missing input: ' + ph);
                        const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
                        setter.call(el, val);
                        el.dispatchEvent(new Event('input', {{ bubbles: true }}));
                      }};
                      setInput('SQLi detected', {json.dumps(unique_cond)});
                      setInput('alert_soc_lead', {json.dumps(unique_action)});
                    }})()
                    """
                )
                await cdp.wait_for(
                    """
                    (() => {
                      const btn = Array.from(document.querySelectorAll('button')).find(
                        b => (b.innerText || '').toLowerCase().includes('save rule')
                      );
                      return Boolean(btn && !btn.disabled);
                    })()
                    """,
                    timeout=5.0,
                )
                await cdp.eval_js(
                    """
                    (() => {
                      const btn = Array.from(document.querySelectorAll('button')).find(
                        b => (b.innerText || '').toLowerCase().includes('save rule')
                      );
                      if (!btn || btn.disabled) throw new Error('Save Rule button unavailable or disabled');
                      btn.click();
                    })()
                    """
                )
                await cdp.wait_for(
                    f"document.body.innerText.toLowerCase().includes({json.dumps(unique_cond.lower())})",
                    timeout=10.0,
                )

                assert not cdp.exceptions, f"Uncaught browser JS exceptions: {cdp.exceptions}"
                assert not cdp.http_5xx, f"HTTP >=500 responses observed in browser: {cdp.http_5xx}"

        asyncio.run(_drive_browser())
    finally:
        if chrome_proc and chrome_proc.poll() is None:
            chrome_proc.terminate()
            try:
                chrome_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                chrome_proc.kill()
        if server_proc.poll() is None:
            server_proc.terminate()
            try:
                server_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server_proc.kill()
        uvicorn_log_file.close()
        shutil.rmtree(tmp_dir, ignore_errors=True)
