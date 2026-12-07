#!/usr/bin/env python3
"""Live headless Chromium E2E audit across all AegisCore UI domains and key workflows.

Launches an isolated temporary FastAPI backend (SQLite in /tmp) + Vite dev server
and drives ``/usr/bin/chromium`` directly via Chrome DevTools Protocol (CDP),
so live port :8005 and cyberai.db are untouched. Logs in through LoginScreen,
walks all 43 rendered tabs in navigation.ts, verifies zero uncaught exceptions,
zero ErrorBoundary renders, zero HTTP >= 400 API responses, and tests interactive UI actions.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import websockets

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = REPO_ROOT / "backend"
FRONTEND_DIR = REPO_ROOT / "cyberai-frontend"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_http(url: str, timeout: float = 30.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as r:
                if r.status < 500:
                    return
        except Exception:
            pass
        time.sleep(0.35)
    raise RuntimeError(f"Timed out waiting for {url}")


def _extract_nav_tabs() -> list[tuple[str, str]]:
    nav_txt = (FRONTEND_DIR / "src" / "data" / "navigation.ts").read_text(encoding="utf-8")
    items_block = nav_txt.split("export const NAV_ITEMS", 1)[1]
    pairs = re.findall(
        r"\{\s*id:\s*'([^']+)',\s*group:\s*'[^']+',\s*label:\s*'([^']+)'",
        items_block,
    )
    return [(tid, lbl) for tid, lbl in pairs if tid != "report"]


def _seed_isolated_db(db_path: Path, username: str, password: str) -> None:
    sys.path.insert(0, str(BACKEND_DIR))
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    os.environ["AEGISCORE_ENV"] = "test"
    os.environ["SECRET_KEY"] = "e2e-audit-secret-key-at-least-32-chars-long"

    from app.core import security
    from app.db import models
    from app.db.session import Base, SessionLocal, engine

    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        org = db.query(models.Organization).filter(models.Organization.id == models.LEGACY_ORG_ID).first()
        if not org:
            org = models.Organization(
                id=models.LEGACY_ORG_ID,
                slug="default",
                name="Default Organization",
                status="active",
                plan="enterprise",
                max_workspaces=10,
                max_users=50,
                features={},
            )
            db.add(org)
            db.flush()
        ws = db.query(models.Workspace).filter(models.Workspace.id == models.LEGACY_WS_ID).first()
        if not ws:
            ws = models.Workspace(
                id=models.LEGACY_WS_ID,
                organization_id=models.LEGACY_ORG_ID,
                slug="default",
                name="Default Workspace",
                description="E2E audit workspace",
                environment="testing",
                target_whitelist=["10.10.10.0/24", "192.168.10.0/24"],
            )
            db.add(ws)
            db.flush()
        user = db.query(models.User).filter(models.User.username == username).first()
        if not user:
            user = models.User(
                username=username,
                hashed_password=security.hash_password(password),
                role="admin",
                plan="enterprise",
                email=f"{username}@aegiscore.local",
            )
            db.add(user)
            db.flush()
        if hasattr(models, "OrganizationMembership"):
            om = (
                db.query(models.OrganizationMembership)
                .filter(
                    models.OrganizationMembership.organization_id == org.id,
                    models.OrganizationMembership.user_id == user.id,
                )
                .first()
            )
            if not om:
                db.add(models.OrganizationMembership(organization_id=org.id, user_id=user.id, role="owner", status="active"))
        if hasattr(models, "WorkspaceMembership"):
            wm = (
                db.query(models.WorkspaceMembership)
                .filter(
                    models.WorkspaceMembership.workspace_id == ws.id,
                    models.WorkspaceMembership.user_id == user.id,
                )
                .first()
            )
            if not wm:
                db.add(models.WorkspaceMembership(workspace_id=ws.id, user_id=user.id, role="lead"))
        db.commit()
    finally:
        db.close()


class CDPClient:
    """Minimal async Chrome DevTools Protocol client over websockets."""

    def __init__(self, ws_url: str):
        self.ws_url = ws_url
        self.ws = None
        self._id = 0
        self._pending: dict[int, asyncio.Future] = {}
        self._reader_task = None
        self.page_errors: list[str] = []
        self.console_errors: list[str] = []
        self.http_failures: list[dict] = []

    async def connect(self) -> None:
        self.ws = await websockets.connect(self.ws_url, max_size=16 * 1024 * 1024)
        self._reader_task = asyncio.create_task(self._reader())
        await self.send("Page.enable")
        await self.send("Runtime.enable")
        await self.send("Network.enable")

    async def close(self) -> None:
        if self._reader_task:
            self._reader_task.cancel()
        if self.ws:
            await self.ws.close()

    async def _reader(self) -> None:
        try:
            async for raw in self.ws:
                msg = json.loads(raw)
                if "id" in msg:
                    fut = self._pending.pop(msg["id"], None)
                    if fut and not fut.done():
                        fut.set_result(msg)
                else:
                    method = msg.get("method", "")
                    params = msg.get("params", {})
                    if method == "Runtime.exceptionThrown":
                        det = params.get("exceptionDetails", {})
                        ex = det.get("exception", {}).get("description") or det.get("text") or str(det)
                        self.page_errors.append(str(ex)[:300])
                    elif method == "Runtime.consoleAPICalled" and params.get("type") == "error":
                        args = [str(a.get("value", a.get("description", ""))) for a in params.get("args", [])]
                        self.console_errors.append(" ".join(args)[:300])
                    elif method == "Network.responseReceived":
                        resp = params.get("response", {})
                        status = int(resp.get("status", 0))
                        url = resp.get("url", "")
                        if status >= 400 and "/api/" in url:
                            self.http_failures.append({"status": status, "url": url})
        except asyncio.CancelledError:
            pass

    async def send(self, method: str, params: dict | None = None, timeout: float = 15.0) -> dict:
        self._id += 1
        cid = self._id
        fut = asyncio.get_running_loop().create_future()
        self._pending[cid] = fut
        await self.ws.send(json.dumps({"id": cid, "method": method, "params": params or {}}))
        res = await asyncio.wait_for(fut, timeout=timeout)
        if "error" in res:
            raise RuntimeError(f"CDP {method} error: {res['error']}")
        return res.get("result", {})

    async def eval(self, expr: str, timeout: float = 15.0):
        res = await self.send(
            "Runtime.evaluate",
            {
                "expression": expr,
                "awaitPromise": True,
                "returnByValue": True,
            },
            timeout=timeout,
        )
        if "exceptionDetails" in res:
            raise RuntimeError(f"JS exception: {res['exceptionDetails']}")
        return res.get("result", {}).get("value")


async def _drive_browser(cdp_port: int, fe_url: str, username: str, password: str, nav_tabs: list[tuple[str, str]]) -> dict:
    # Discover first page target
    _wait_http(f"http://127.0.0.1:{cdp_port}/json/list", timeout=15)
    targets = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{cdp_port}/json/list", timeout=3).read())
    page_target = next(t for t in targets if t.get("type") == "page")
    cdp = CDPClient(page_target["webSocketDebuggerUrl"])
    await cdp.connect()
    try:
        await cdp.send("Emulation.setDeviceMetricsOverride", {"width": 1440, "height": 900, "deviceScaleFactor": 1, "mobile": False})
        await cdp.send("Page.navigate", {"url": fe_url})
        await asyncio.sleep(2.0)

        # Wait for LoginScreen inputs
        for _ in range(30):
            has_login = await cdp.eval("Boolean(document.querySelector('input[type=\"password\"]'))")
            if has_login:
                break
            await asyncio.sleep(0.4)

        # Fill username & password using React native value setter and submit
        login_js = f"""(() => {{
            const setVal = (el, val) => {{
                const proto = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value');
                proto.set.call(el, val);
                el.dispatchEvent(new Event('input', {{ bubbles: true }}));
                el.dispatchEvent(new Event('change', {{ bubbles: true }}));
            }};
            const u = document.querySelector('input[type="text"], input[name="username"]');
            const p = document.querySelector('input[type="password"]');
            const btn = document.querySelector('button[type="submit"]');
            if (!u || !p || !btn) return 'missing_login_controls';
            setVal(u, {json.dumps(username)});
            setVal(p, {json.dumps(password)});
            setTimeout(() => btn.click(), 50);
            return 'submitted';
        }})()"""
        login_res = await cdp.eval(login_js)
        assert login_res == "submitted", f"Login form not ready: {login_res}"

        # Wait for sidebar nav to appear
        logged_in = False
        for _ in range(40):
            logged_in = await cdp.eval("document.body.innerText.includes('Enterprise Overview')")
            if logged_in:
                break
            await asyncio.sleep(0.5)
        if not logged_in:
            raise RuntimeError("Timed out waiting for authenticated UI sidebar")
        await asyncio.sleep(0.8)

        # Select Organization and Workspace in TopHudBar if not already active
        await cdp.eval("""(() => {
            const setSel = (sel, val) => {
                const proto = Object.getOwnPropertyDescriptor(window.HTMLSelectElement.prototype, 'value');
                proto.set.call(sel, val);
                sel.dispatchEvent(new Event('change', { bubbles: true }));
            };
            const orgSel = document.querySelector("select[aria-label='Organization']");
            if (orgSel && !orgSel.value) {
                const opt = Array.from(orgSel.options).find(o => o.value);
                if (opt) setSel(orgSel, opt.value);
            }
        })()""")
        await asyncio.sleep(0.8)
        await cdp.eval("""(() => {
            const setSel = (sel, val) => {
                const proto = Object.getOwnPropertyDescriptor(window.HTMLSelectElement.prototype, 'value');
                proto.set.call(sel, val);
                sel.dispatchEvent(new Event('change', { bubbles: true }));
            };
            const wsSel = document.querySelector("select[aria-label='Workspace']");
            if (wsSel && !wsSel.value) {
                const opt = Array.from(wsSel.options).find(o => o.value);
                if (opt) setSel(wsSel, opt.value);
            }
        })()""")
        # Wait for full sidebar nav (e.g. Exploit DB) to unlock after workspace selection
        for _ in range(30):
            unlocked = await cdp.eval("document.body.innerText.includes('Exploit DB')")
            if unlocked:
                break
            await asyncio.sleep(0.4)
        await asyncio.sleep(0.8)

        tabs_visited: list[str] = []
        tabs_missing: list[str] = []
        boundary_hits: list[str] = []

        # Expand any collapsed nav groups in aside first
        await cdp.eval("""(() => {
            const groups = new Set(['Command Center', 'Offensive Ops', 'Cloud, API & Advanced', 'Post-Exploitation', 'Defense & SOC', 'Intel, Workflows & Reports']);
            for (const btn of document.querySelectorAll('aside button')) {
                const t = (btn.innerText || '').trim();
                if (groups.has(t) && btn.getAttribute('aria-expanded') === 'false') {
                    btn.click();
                }
            }
        })()""")
        await asyncio.sleep(0.3)

        for tid, label in nav_tabs:
            clicked = await cdp.eval(f"""(() => {{
                const btns = Array.from(document.querySelectorAll('aside button'));
                const btn = btns.find(b => (b.innerText || '').trim().includes({json.dumps(label)}));
                if (!btn) return false;
                btn.scrollIntoView({{ block: 'center' }});
                btn.click();
                return true;
            }})()""")
            if not clicked:
                tabs_missing.append(f"{tid} ({label})")
                continue
            await asyncio.sleep(0.45)
            check = await cdp.eval("""(() => {
                const main = document.querySelector('main');
                const txt = main ? main.innerText : document.body.innerText;
                return {
                    err: txt.includes('Module Execution Error'),
                    restricted: txt.includes('Access Restricted'),
                };
            })()""")
            if check.get("err"):
                boundary_hits.append(f"{tid}: Module Execution Error")
            if check.get("restricted"):
                boundary_hits.append(f"{tid}: Access Restricted")
            tabs_visited.append(tid)

        workflows_verified: dict[str, str] = {}

        # Workflow 1: AI Decision Engine interactive evaluate
        await cdp.eval("""(() => {
            const btn = Array.from(document.querySelectorAll('aside button')).find(b => (b.innerText || '').includes('AI Decision Engine'));
            if (btn) btn.click();
        })()""")
        await asyncio.sleep(0.5)
        dec_ok = await cdp.eval("""(() => {
            const evalBtn = Array.from(document.querySelectorAll('main button')).find(b => /evaluate|profile|analyze|run/i.test(b.innerText || ''));
            if (!evalBtn) return false;
            evalBtn.click();
            return true;
        })()""")
        if dec_ok:
            await asyncio.sleep(0.9)
            workflows_verified["decision_engine"] = "evaluated"

        # Workflow 2: ConfigModal open (aria-label='Settings') & verify stale gemini-3.8-flash preset removed
        cfg_opened = await cdp.eval("""(() => {
            const btn = document.querySelector("button[aria-label='Settings'], button[title='Settings']");
            if (!btn) return false;
            btn.click();
            return true;
        })()""")
        if cfg_opened:
            await asyncio.sleep(0.7)
            has_stale = await cdp.eval("document.body.innerHTML.includes('gemini-3.8-flash')")
            workflows_verified["config_modal_no_gemini_3_8"] = str(not has_stale)
            await cdp.eval("""(() => {
                const c = document.querySelector("button[aria-label='Close']") ||
                          Array.from(document.querySelectorAll('button')).find(b => /^(Cancel|Close|Save|Done)$/i.test((b.innerText || '').trim()));
                if (c) c.click();
            })()""")
            await asyncio.sleep(0.3)

        # Workflow 3: System Capabilities endpoint via active browser JWT
        cap_res = await cdp.eval("""(async () => {
            const tok = localStorage.getItem('cyberai_token');
            const r = await fetch('/api/v1/system/capabilities', {
                headers: tok ? { Authorization: 'Bearer ' + tok } : {}
            });
            const body = await r.json();
            return { status: r.status, domains: body.domains ? Object.keys(body.domains).length : 0 };
        })()""")
        workflows_verified["system_capabilities_api"] = f"HTTP {cap_res.get('status')} ({cap_res.get('domains')} domains)"

        # Workflow 4: SOC Dashboard API check with active tenant headers from UI state
        soc_res = await cdp.eval("""(async () => {
            const tok = localStorage.getItem('cyberai_token');
            const orgSel = document.querySelector("select[aria-label='Organization']");
            const wsSel = document.querySelector("select[aria-label='Workspace']");
            const hdrs = {};
            if (tok) hdrs['Authorization'] = 'Bearer ' + tok;
            if (orgSel?.value) hdrs['X-Organization-ID'] = orgSel.value;
            if (wsSel?.value) hdrs['X-Workspace-ID'] = wsSel.value;
            const r = await fetch('/api/v1/soc/dashboard', { headers: hdrs });
            return r.status;
        })()""")
        workflows_verified["soc_dashboard_api"] = f"HTTP {soc_res}"

        # Workflow 5: Automation Engine workflows + schedule sub-tabs (exercises both .map renders)
        await cdp.eval("""(() => {
            const btn = Array.from(document.querySelectorAll('aside button')).find(b => (b.innerText || '').includes('Automation Engine'));
            if (btn) btn.click();
        })()""")
        await asyncio.sleep(0.5)
        sched_ok = await cdp.eval("""(() => {
            const sbtn = Array.from(document.querySelectorAll('main button')).find(b => /schedule/i.test((b.innerText || '').trim()));
            if (!sbtn) return false;
            sbtn.click();
            return true;
        })()""")
        if sched_ok:
            await asyncio.sleep(0.5)
            workflows_verified["automation_engine_schedule_tab"] = "rendered"

        return {
            "tabs_expected": len(nav_tabs),
            "tabs_visited": len(tabs_visited),
            "tabs_missing": tabs_missing,
            "boundary_or_access_hits": boundary_hits,
            "page_errors": cdp.page_errors,
            "console_errors": cdp.console_errors,
            "http_failures": cdp.http_failures,
            "workflows_verified": workflows_verified,
        }
    finally:
        await cdp.close()


def run_e2e_audit() -> int:
    chromium_bin = shutil.which("chromium") or shutil.which("chromium-browser") or shutil.which("google-chrome")
    if not chromium_bin:
        print("ERROR: chromium binary not found in PATH", file=sys.stderr)
        return 1

    tmpdir = Path(tempfile.mkdtemp(prefix="aegiscore_e2e_"))
    db_path = tmpdir / "e2e.db"
    mem_dir = tmpdir / "nexus_mem"
    chrome_dir = tmpdir / "chrome_profile"
    mem_dir.mkdir(parents=True, exist_ok=True)
    chrome_dir.mkdir(parents=True, exist_ok=True)

    username = "e2eadmin"
    password = "E2eAuditPassword!2026"
    be_port = _free_port()
    fe_port = _free_port()
    cdp_port = _free_port()

    _seed_isolated_db(db_path, username, password)

    be_env = os.environ.copy()
    be_env.update({
        "DATABASE_URL": f"sqlite:///{db_path}",
        "NEXUS_MEMORY_DIR": str(mem_dir),
        "AEGISCORE_ENV": "test",
        "SECRET_KEY": "e2e-audit-secret-key-at-least-32-chars-long",
        "CORS_ORIGINS": f"http://127.0.0.1:{fe_port},http://localhost:{fe_port}",
        "PYTHONDONTWRITEBYTECODE": "1",
    })
    fe_env = os.environ.copy()
    fe_env["VITE_PROXY_TARGET"] = f"http://127.0.0.1:{be_port}"

    be_proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(be_port)],
        cwd=str(BACKEND_DIR),
        env=be_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    fe_proc = subprocess.Popen(
        ["npx", "vite", "--host", "127.0.0.1", "--port", str(fe_port), "--strictPort"],
        cwd=str(FRONTEND_DIR),
        env=fe_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    chrome_proc = subprocess.Popen(
        [
            chromium_bin,
            "--headless=new",
            "--no-sandbox",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            f"--remote-debugging-port={cdp_port}",
            f"--user-data-dir={chrome_dir}",
            "about:blank",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )

    try:
        _wait_http(f"http://127.0.0.1:{be_port}/api/v1/health", timeout=40)
        _wait_http(f"http://127.0.0.1:{fe_port}/", timeout=40)
        nav_tabs = _extract_nav_tabs()

        summary = asyncio.run(
            _drive_browser(
                cdp_port,
                f"http://127.0.0.1:{fe_port}/",
                username,
                password,
                nav_tabs,
            )
        )
        print(json.dumps(summary, indent=2))
        ok = (
            not summary["tabs_missing"]
            and not summary["boundary_or_access_hits"]
            and not summary["page_errors"]
            and not summary["http_failures"]
            and summary["tabs_visited"] == summary["tabs_expected"]
        )
        return 0 if ok else 1
    finally:
        for proc in (chrome_proc, fe_proc, be_proc):
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(run_e2e_audit())
