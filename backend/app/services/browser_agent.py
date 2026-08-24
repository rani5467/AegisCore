import asyncio
import json
import logging
import base64
import os
import shutil
import socket
import subprocess
import tempfile
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

try:
    import websockets
except ImportError:  # pragma: no cover
    websockets = None

try:
    import httpx
except ImportError:  # pragma: no cover
    httpx = None

_HAS_PLAYWRIGHT = False
try:
    from playwright.async_api import async_playwright, Page, Browser, BrowserContext
    _HAS_PLAYWRIGHT = True
except ImportError:
    logger.warning("playwright not installed. Browser agent unavailable.")


class BrowserInstance:
    def __init__(self):
        self._playwright = None
        self._browser: Browser | None = None
        self._context: BrowserContext | None = None
        self._pages: dict[str, Page] = {}
        self._active_tab_id: str | None = None
        self._tab_counter = 0
        # P0-6/P1-F: navigation scope. Pinned by the FIRST gated goto; every
        # later goto/new_tab/JS execution is clamped to this origin.
        self._pinned_origin: str | None = None

    async def launch(self, headless: bool = True) -> None:
        if not _HAS_PLAYWRIGHT:
            raise RuntimeError("playwright is not installed")
        self._playwright = await async_playwright().start()
        # Scope discipline (P1-F): no same-origin-policy-disabling switch and
        # no certificate-validation bypass — either would turn the browser
        # into an exfiltration primitive. --no-sandbox stays: the process
        # runs inside a container as an unprivileged user.
        self._browser = await self._playwright.chromium.launch(
            headless=headless,
            args=[
                "--no-sandbox",
                "--disable-setuid-sandbox",
                "--disable-dev-shm-usage",
            ],
        )
        self._context = await self._browser.new_context(
            viewport={"width": 1280, "height": 720},
            user_agent="AegisCore-BrowserAgent/1.0",
        )
        self._context.on("page", self._on_page_created)
        page = await self._context.new_page()
        self._add_page(page)

    async def close(self) -> None:
        for pid in list(self._pages.keys()):
            try:
                await self._pages[pid].close()
            except Exception:
                pass
        self._pages.clear()
        if self._context:
            try:
                await self._context.close()
            except Exception:
                pass
        if self._browser:
            try:
                await self._browser.close()
            except Exception:
                pass
        if self._playwright:
            try:
                await self._playwright.stop()
            except Exception:
                pass

    async def goto(self, url: str, timeout: int = 30000) -> dict[str, Any]:
        # P0-6/P1-F: every navigation passes the shared scope policy — SSRF
        # validation plus same-origin clamp after the first navigation.
        from app.core.browser_scope import validate_navigation, ScopeViolation
        try:
            validate_navigation(url, self._pinned_origin)
        except ScopeViolation as e:
            return {"error": f"[scope] {e}", "url": url}
        if self._pinned_origin is None:
            self._pinned_origin = url
        page = self._active_page()
        try:
            resp = await page.goto(url, timeout=timeout, wait_until="networkidle")
            status = resp.status if resp else 0
        except Exception:
            try:
                resp = await page.goto(url, timeout=timeout, wait_until="load")
                status = resp.status if resp else 0
            except Exception as e:
                return {"error": str(e), "url": url}

        await asyncio.sleep(0.5)
        final_url = page.url
        from app.core.browser_scope import same_origin
        if not same_origin(final_url, self._pinned_origin):
            return {"error":
                    "[scope] page left the pinned origin after load",
                    "url": final_url}
        return {
            "url": final_url,
            "title": await page.title(),
            "status": status,
            "content_type": await self._get_content_type(page),
        }

    def _scope_check_active_page(self) -> str | None:
        """F-8: shared gate for every page-touching method.

        Returns an error string when the active page may not be touched:
        - no pinned origin yet (an unvalidated navigation must never be
          interacted with — the old code let execute_js navigate anywhere
          pre-pin and then read the result through these scope-blind
          methods); pinning happens ONLY through the validated goto/new_tab;
        - pinned origin exists but the page has left it.
        """
        from app.core.browser_scope import same_origin
        page = self._active_page()
        url = getattr(page, "url", "") or ""
        if self._pinned_origin is None:
            return ("[scope] no pinned origin yet — refusing to touch page "
                    f"at {url[:80]!r}; navigate first")
        if not same_origin(url, self._pinned_origin):
            return (f"[scope] active page {url[:80]!r} is outside the "
                    f"pinned origin {self._pinned_origin[:80]!r}")
        return None

    async def screenshot(self, full_page: bool = True) -> str:
        err = self._scope_check_active_page()
        if err:
            return err
        page = self._active_page()
        raw = await page.screenshot(full_page=full_page, type="png")
        return base64.b64encode(raw).decode("utf-8")

    async def get_page_source(self, max_length: int = 30000) -> str:
        err = self._scope_check_active_page()
        if err:
            return err
        page = self._active_page()
        source = await page.content()
        return source[:max_length]

    async def click(self, selector: str) -> dict[str, Any]:
        err = self._scope_check_active_page()
        if err:
            return {"error": err}
        page = self._active_page()
        try:
            await page.click(selector, timeout=5000)
            await asyncio.sleep(0.3)
            return {"success": True, "url": page.url}
        except Exception as e:
            return {"error": str(e)}

    async def type_text(self, selector: str, text: str) -> dict[str, Any]:
        err = self._scope_check_active_page()
        if err:
            return {"error": err}
        page = self._active_page()
        try:
            await page.fill(selector, text, timeout=5000)
            return {"success": True}
        except Exception as e:
            return {"error": str(e)}

    async def press_key(self, key: str) -> dict[str, Any]:
        err = self._scope_check_active_page()
        if err:
            return {"error": err}
        page = self._active_page()
        try:
            await page.press("body", key)
            return {"success": True}
        except Exception as e:
            return {"error": str(e)}

    async def execute_js(self, script: str) -> Any:
        # P0-6/P1-F: JS may only run on a page inside the pinned origin, and
        # the origin is re-verified afterwards (a redirect mid-JS counts).
        # F-8: JS on an UNPINNED session was entirely unvalidated — a script
        # could navigate anywhere first and the old post-check compared the
        # page with itself. Pin-or-blank is now mandatory before any JS.
        from app.core.browser_scope import same_origin
        err = self._scope_check_active_page()
        if err:
            return {"error": err}
        page = self._active_page()
        try:
            result = await page.evaluate(script)
        except Exception as e:
            return {"error": str(e)}
        if not same_origin(page.url, self._pinned_origin):
            return {"error":
                    "[scope] page left the pinned origin during JS execution"}
        return result

    async def get_console_logs(self) -> list[dict[str, str]]:
        return getattr(self._active_page(), "_console_logs", [])

    async def new_tab(self, url: str | None = None) -> str:
        from app.core.browser_scope import validate_navigation, ScopeViolation
        if url:
            try:
                validate_navigation(url, self._pinned_origin)
            except ScopeViolation as e:
                raise ScopeViolation(f"[scope] new_tab denied: {e}")
        page = await self._context.new_page()
        tab_id = self._add_page(page)
        if url:
            if self._pinned_origin is None:
                self._pinned_origin = url
            await page.goto(url, timeout=15000, wait_until="domcontentloaded")
        return tab_id

    async def switch_tab(self, tab_id: str) -> dict[str, Any]:
        if tab_id in self._pages and self._pages[tab_id]:
            self._active_tab_id = tab_id
            return {"success": True, "tab_id": tab_id}
        return {"error": f"Tab {tab_id} not found"}

    async def close_tab(self, tab_id: str) -> dict[str, Any]:
        if tab_id in self._pages:
            try:
                await self._pages[tab_id].close()
            except Exception:
                pass
            del self._pages[tab_id]
            if self._active_tab_id == tab_id:
                self._active_tab_id = next(iter(self._pages.keys()), None)
            return {"success": True}
        return {"error": f"Tab {tab_id} not found"}

    def list_tabs(self) -> list[dict[str, Any]]:
        result = []
        for tid, p in self._pages.items():
            try:
                result.append({
                    "tab_id": tid,
                    "url": p.url,
                    "active": tid == self._active_tab_id,
                })
            except Exception:
                result.append({"tab_id": tid, "url": "<error>", "active": False})
        return result

    async def extract_links(self) -> list[str]:
        err = self._scope_check_active_page()
        if err:
            return []
        page = self._active_page()
        return await page.evaluate("Array.from(document.querySelectorAll('a[href]')).map(a => a.href)")

    async def extract_forms(self) -> list[dict[str, Any]]:
        err = self._scope_check_active_page()
        if err:
            return []
        page = self._active_page()
        return await page.evaluate("""() => {
            return Array.from(document.forms).map(f => ({
                action: f.action,
                method: f.method,
                inputs: Array.from(f.elements).map(e => ({
                    name: e.name,
                    type: e.type,
                    placeholder: e.placeholder,
                }))
            }))
        }""")

    def _active_page(self) -> Page:
        if self._active_tab_id and self._active_tab_id in self._pages:
            return self._pages[self._active_tab_id]
        if self._pages:
            tid = next(iter(self._pages.keys()))
            self._active_tab_id = tid
            return self._pages[tid]
        raise RuntimeError("No open browser tabs")

    def _add_page(self, page: Page) -> str:
        self._tab_counter += 1
        tab_id = f"tab_{self._tab_counter}"
        self._pages[tab_id] = page
        self._active_tab_id = tab_id
        return tab_id

    def _on_page_created(self, page: Page) -> None:
        logs: list[dict[str, str]] = []
        page._console_logs = logs

        async def on_console(msg):
            logs.append({
                "type": msg.type,
                "text": msg.text,
                "location": str(msg.location) if hasattr(msg, "location") else "",
            })
        page.on("console", on_console)

    @staticmethod
    async def _get_content_type(page: Page) -> str:
        try:
            ctype = await page.evaluate("document.contentType")
            return ctype or "unknown"
        except Exception:
            return "unknown"


class BrowserManager:
    def __init__(self):
        self._instances: dict[str, BrowserInstance] = {}

    async def get_or_create(self, agent_id: str = "default") -> BrowserInstance:
        if agent_id not in self._instances:
            instance = BrowserInstance()
            await instance.launch(headless=True)
            self._instances[agent_id] = instance
        return self._instances[agent_id]

    async def close_agent(self, agent_id: str) -> None:
        if agent_id in self._instances:
            await self._instances[agent_id].close()
            del self._instances[agent_id]

    async def close_all(self) -> None:
        for agent_id in list(self._instances.keys()):
            await self.close_agent(agent_id)


browser_manager = BrowserManager()


# ── P5: bounded CDP observation driver ───────────────────────────────────────
# The gate-integrated "browser_observe" capability uses a small self-contained
# Chrome DevTools Protocol driver over the system chromium (no node, no pip
# driver). Properties, in contrast to the legacy BrowserInstance above:
#   * fresh per-call profile (no cookies/storage carried between calls),
#   * SSRF-clamped: every request (incl. redirects/subresources) is
#     intercepted and only allowed when its host equals the observed URL's
#     host,
#   * metadata-first: cookie VALUES are discarded in the driver and never
#     appear in any observation; storage keys only; console/title text is
#     scrubbed at render time,
#   * no arbitrary JS: collection uses only the fixed extraction snippets
#     below; the driver never accepts script input,
#   * bounded: one page per call, per-call request/time caps.

_SECURITY_HEADERS = (
    "content-security-policy", "strict-transport-security",
    "x-content-type-options", "x-frame-options",
    "referrer-policy", "permissions-policy",
)

_CHROMIUM = os.environ.get("AEGISCORE_CHROMIUM", "/usr/bin/chromium")

_LAUNCH_FLAGS = (
    "--headless=new",
    "--no-sandbox",
    "--disable-setuid-sandbox",
    "--disable-dev-shm-usage",
    "--disable-gpu",
    "--no-first-run",
    "--disable-background-networking",
    "--remote-debugging-port=0",
)


def chromium_launch_args(user_data_dir: str) -> List[str]:
    """Fixed chromium launch arguments (scope discipline: deliberately no
    same-origin-policy-disabling or certificate-bypassing switches)."""
    return [_CHROMIUM, *_LAUNCH_FLAGS,
            f"--user-data-dir={user_data_dir}", "about:blank"]

_TECH_RULES: List[tuple] = [
    ("React", ("react", "react-dom")),
    ("Vue", ("vue",)),
    ("Angular", ("angular",)),
    ("jQuery", ("jquery",)),
    ("Bootstrap", ("bootstrap",)),
    ("Next.js", ("_next",)),
    ("Laravel", ("laravel",)),
    ("Django", ("django",)),
    ("Flask", ("flask",)),
    ("Express", ("express",)),
    ("Ruby on Rails", ("rails",)),
]

_LINKS_EXPR = ("Array.from(document.querySelectorAll('a[href]'))"
               ".map(a => a.getAttribute('href'))"
               ".filter(h => h && !h.startsWith('javascript:')"
               " && !h.startsWith('mailto:') && !h.startsWith('data:'))")
_FORMS_EXPR = ("Array.from(document.querySelectorAll('form')).map(f => ({"
               "action: f.getAttribute('action') || '',"
               "method: (f.getAttribute('method') || 'GET').toUpperCase(),"
               "enctype: f.getAttribute('enctype') || '',"
               "inputs: Array.from(f.querySelectorAll('input')).map(i => ({"
               "name: i.name || '', type: i.type || 'text',"
               "hidden: i.type === 'hidden'}))}))")
_SCRIPTS_EXPR = ("Array.from(document.querySelectorAll('script[src]'))"
                 ".map(s => s.getAttribute('src') || '')")
_STORAGE_EXPR = ("{local: Object.keys(localStorage),"
                 " session: Object.keys(sessionStorage)}")
_META_EXPR = ("document.querySelector('meta[name=generator]')"
              "?.getAttribute('content') || ''")
_TITLE_EXPR = "document.title"
_HREF_EXPR = "location.href"


class ObserveBrowser:
    """One-shot headless chromium session for a single in-scope page."""

    def __init__(self, url: str, *, timeout_ms: int = 15000,
                 max_requests: int = 40, max_bytes: int = 2_000_000):
        self.url = url
        self.timeout_ms = timeout_ms
        self.max_requests = max_requests
        self.max_bytes = max_bytes
        self.host = ""
        self.proc: Optional[subprocess.Popen] = None
        self.user_data_dir: Optional[str] = None
        self.ws = None
        self._next_id = 0
        self._pending: Dict[int, asyncio.Future] = {}
        self._ready = asyncio.Event()
        self._events: Dict[str, List[Dict[str, Any]]] = {}
        self._requests: Dict[str, Dict[str, Any]] = {}
        self._intercepted: Dict[str, Dict[str, Any]] = {}
        self._console: List[Dict[str, str]] = []
        self._nav_done = asyncio.Event()
        self._cookies: List[Dict[str, str]] = []
        self._main_response: Dict[str, Any] = {}
        self._scope_blocked: bool = False
        self._scope_reason: str = ""

    # ── lifecycle ────────────────────────────────────────────────────────────
    async def run(self) -> Dict[str, Any]:
        from app.core.url_policy import validate_url, SSRFError
        self._t0 = time.time()
        try:
            host, port, _ = validate_url(self.url, allow_loopback=True)
        except SSRFError as e:
            return {"scope_blocked": True,
                    "scope_block_reason": f"URL policy: {e}",
                    "errors": [f"URL policy: {e}"]}
        self.host = host
        try:
            await self._launch()
            await self._observe_page()
        finally:
            await self._shutdown()
        return self._observation()

    async def _launch(self) -> None:
        if not os.path.exists(_CHROMIUM):
            raise RuntimeError(f"chromium not available at {_CHROMIUM}")
        self.user_data_dir = tempfile.mkdtemp(prefix="aegiscore-browser-")
        args = chromium_launch_args(self.user_data_dir)
        self.proc = subprocess.Popen(
            args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        port_path = os.path.join(self.user_data_dir, "DevToolsActivePort")
        deadline = time.time() + 15.0
        port = None
        ws_path = None
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError("chromium exited during launch")
            if os.path.exists(port_path):
                try:
                    with open(port_path, "r") as fh:
                        lines = fh.read().splitlines()
                    if len(lines) >= 2:
                        port, ws_path = int(lines[0]), lines[1]
                        break
                except (ValueError, OSError):
                    pass
            await asyncio.sleep(0.1)
        if port is None:
            raise RuntimeError("chromium did not expose DevToolsActivePort")
        if httpx is None:
            raise RuntimeError("httpx required for the browser driver")
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.put(
                f"http://127.0.0.1:{port}/json/new?about:blank")
            resp.raise_for_status()
            target = resp.json()
        ws_url = target["webSocketDebuggerUrl"]
        if websockets is None:
            raise RuntimeError("websockets required for the browser driver")
        self.ws = await websockets.connect(
            ws_url, max_size=self.max_bytes, open_timeout=10.0)
        self._reader = asyncio.create_task(self._read_loop())
        await self._enable_domains()

    async def _enable_domains(self) -> None:
        for domain in ("Page", "Runtime", "Network"):
            await self._send(f"{domain}.enable")
        await self._send("Network.setRequestInterception",
                         {"patterns": [{"urlPattern": "*"}]})
        await self._send("Network.setCacheDisabled", {"cacheDisabled": True})
        await self._send("Page.setLifecycleEventsEnabled", {"enabled": True})

    async def _read_loop(self) -> None:
        try:
            async for raw in self.ws:
                try:
                    msg = json.loads(raw)
                except (ValueError, TypeError):
                    continue
                if "id" in msg and msg["id"] in self._pending:
                    fut = self._pending.pop(msg["id"])
                    if not fut.done():
                        fut.set_result(msg)
                    continue
                if msg.get("method"):
                    await self._on_event(msg["method"], msg.get("params") or {})
        except Exception:
            pass

    async def _on_event(self, method: str, params: Dict[str, Any]) -> None:
        if method == "Page.loadEventFired":
            self._nav_done.set()
        elif method == "Network.requestWillBeSent":
            req = params.get("request") or {}
            rid = params.get("requestId") or ""
            url = req.get("url") or ""
            if url and self._in_scope(url):
                self._requests[rid] = {
                    "method": (req.get("method") or "GET").upper(),
                    "url": url,
                    "status": None,
                    "content_type": "",
                    "bytes": 0,
                }
        elif method == "Network.responseReceived":
            rid = params.get("requestId") or ""
            resp = params.get("response") or {}
            if rid in self._requests:
                entry = self._requests[rid]
                entry["status"] = resp.get("status")
                hdrs = resp.get("headers") or {}
                entry["content_type"] = (
                    hdrs.get("content-type", "") if isinstance(hdrs, dict)
                    else "")
                if params.get("type") == "Document" and not self._main_response:
                    self._main_response = {
                        "url": resp.get("url") or "",
                        "status": resp.get("status"),
                        "headers": hdrs if isinstance(hdrs, dict) else {},
                    }
        elif method == "Network.loadingFinished":
            rid = params.get("requestId") or ""
            if rid in self._requests:
                self._requests[rid]["bytes"] = int(
                    params.get("encodedDataLength") or 0)
        elif method == "Network.requestIntercepted":
            rid = params.get("interceptionId") or ""
            req = params.get("request") or {}
            url = req.get("url") or ""
            if len(self._intercepted) >= self.max_requests:
                await self._send_noreply("Network.continueInterceptedRequest",
                                         {"interceptionId": rid,
                                          "errorReason": "blockedbyclient"})
                return
            if self._in_scope(url):
                self._intercepted[rid] = {"url": url}
                await self._send_noreply("Network.continueInterceptedRequest",
                                         {"interceptionId": rid})
            else:
                self._scope_blocked = True
                self._scope_reason = f"out-of-scope request blocked: {url[:200]}"
                await self._send_noreply("Network.continueInterceptedRequest",
                                         {"interceptionId": rid,
                                          "errorReason": "blockedbyclient"})
        elif method == "Runtime.consoleAPICalled":
            if len(self._console) >= 12:
                return
            args = params.get("args") or []
            text = " ".join(
                str(a.get("value", a.get("description", "")))[:200]
                for a in args)
            self._console.append({"level": params.get("type") or "log",
                                  "text": text[:200]})

    @staticmethod
    def _cookies_metadata(cookies: List[Dict[str, Any]]) -> List[Dict[str, str]]:
        """Metadata-only cookie projection: VALUES ARE DISCARDED HERE."""
        out = []
        for c in cookies[:16]:
            out.append({
                "name": str(c.get("name") or "")[:64],
                "domain": str(c.get("domain") or "")[:128],
                "path": str(c.get("path") or "")[:128],
                "secure": "true" if c.get("secure") else "",
                "httponly": "true" if c.get("httpOnly") else "",
                "samesite": str(c.get("sameSite") or "")[:16],
            })
        return out

    def _in_scope(self, url: str) -> bool:
        # P1-F: shared scope checker — one policy for every browser surface.
        from app.core.browser_scope import same_origin_strict
        return same_origin_strict(url, self.url)

    # ── navigation + fixed extraction ────────────────────────────────────────
    async def _observe_page(self) -> None:
        self._nav_done.clear()
        await self._send("Page.navigate", {"url": self.url})
        try:
            await asyncio.wait_for(self._nav_done.wait(),
                                   timeout=self.timeout_ms / 1000.0)
        except asyncio.TimeoutError:
            pass
        href = await self._evaluate(_HREF_EXPR) or ""
        if href and not self._in_scope(href):
            self._scope_blocked = True
            self._scope_reason = \
                f"navigation left mission host: {href[:200]}"
            return
        self._events["links"] = await self._evaluate(_LINKS_EXPR) or []
        self._events["forms"] = await self._evaluate(_FORMS_EXPR) or []
        self._events["scripts"] = await self._evaluate(_SCRIPTS_EXPR) or []
        self._events["storage"] = await self._evaluate(_STORAGE_EXPR) or {}
        self._events["meta"] = await self._evaluate(_META_EXPR) or ""
        self._events["title"] = await self._evaluate(_TITLE_EXPR) or ""
        resp = await self._send("Network.getAllCookies")
        self._cookies = self._cookies_metadata(
            (resp.get("result") or {}).get("allCookies") or [])

    async def _evaluate(self, expression: str) -> Any:
        resp = await self._send(
            "Runtime.evaluate",
            {"expression": expression, "returnByValue": True,
             "awaitPromise": True})
        result = resp.get("result", {})
        if "exceptionDetails" in result:
            return None
        return result.get("result", {}).get("value")

    # ── result assembly ──────────────────────────────────────────────────────
    def _observation(self) -> Dict[str, Any]:
        links, forms, inputs, scripts = [], [], [], []
        for href in self._events.get("links") or []:
            if isinstance(href, str) and href.strip():
                links.append({"path": href.strip()[:500], "status": None})
        for f in self._events.get("forms") or []:
            if not isinstance(f, dict):
                continue
            path = f.get("action") or ""
            forms.append({"path": path, "method": f.get("method") or "GET",
                          "status": None})
            for i in f.get("inputs") or []:
                if isinstance(i, dict) and i.get("name"):
                    inputs.append({"name": str(i["name"])[:64],
                                   "type": str(i.get("type") or "text")[:32],
                                   "form": path})
        for src in self._events.get("scripts") or []:
            if isinstance(src, str) and src.strip():
                scripts.append({"path": src.strip()[:500], "type": "",
                                "status": None})
        api = []
        for rid, entry in self._requests.items():
            if entry.get("url"):
                api.append({"method": entry["method"], "url": entry["url"],
                            "status": entry.get("status"),
                            "content_type": entry.get("content_type", "")})
        storage = self._events.get("storage") or {}
        storage_meta = []
        for kind, keys in (("local", storage.get("local") or []),
                           ("session", storage.get("session") or [])):
            if keys:
                storage_meta.append({"kind": kind,
                                     "keys": [str(k)[:64] for k in keys][:16]})
        headers = self._main_response.get("headers") or {}
        security_headers = {}
        missing = []
        for name in _SECURITY_HEADERS:
            value = ""
            for k, v in headers.items():
                if str(k).lower() == name:
                    value = str(v)[:200]
                    break
            if value:
                security_headers[name] = value
            else:
                missing.append(name)
        technologies = self._detect_tech(headers, scripts)
        budget_pages = 1
        budget_requests = len(api)
        elapsed = max(0.0, time.time() - getattr(self, "_t0", time.time()))
        return {
            "page": {"url": self.url,
                     "status": self._main_response.get("status"),
                     "title": self._events.get("title", "")},
            "links": links,
            "forms": forms,
            "inputs": inputs,
            "scripts": scripts,
            "api_requests": api,
            "security_headers": security_headers,
            "missing_security_headers": missing,
            "cookies_metadata": self._cookies,
            "storage_metadata": storage_meta,
            "console_events": self._console,
            "technologies": technologies,
            "scope_blocked": self._scope_blocked,
            "scope_block_reason": self._scope_reason,
            "budget": {"pages": budget_pages, "depth": 0,
                       "requests": min(budget_requests, self.max_requests),
                       "seconds": round(elapsed, 1)},
            "errors": [],
        }

    def _detect_tech(self, headers: Dict[str, Any],
                     scripts: List[Dict[str, str]]) -> List[Dict[str, str]]:
        found: List[Dict[str, str]] = []
        observed = []
        for hname in ("server", "x-powered-by", "via"):
            val = headers.get(hname)
            if isinstance(val, str) and val.strip():
                observed.append(val.strip()[:64])
        for val in observed:
            found.append({"provenance": "observed", "name": val})
        meta = str(self._events.get("meta") or "")
        if meta:
            found.append({"provenance": "observed", "name": meta[:64]})
        blob = " ".join(s.get("path", "") for s in scripts).lower()
        for name, needles in _TECH_RULES:
            if any(n in blob for n in needles) and not any(
                    name.lower() in f["name"].lower() for f in found):
                found.append({"provenance": "inferred", "name": name})
        return found[:16]

    async def _shutdown(self) -> None:
        if getattr(self, "_reader", None):
            self._reader.cancel()
            try:
                await self._reader
            except (asyncio.CancelledError, Exception):
                pass
        if self.ws is not None:
            try:
                await self.ws.close()
            except Exception:
                pass
            self.ws = None
        if self.proc is not None:
            try:
                self.proc.terminate()
            except Exception:
                pass
            try:
                self.proc.wait(timeout=5)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
            self.proc = None
        if self.user_data_dir and os.path.isdir(self.user_data_dir):
            try:
                shutil.rmtree(self.user_data_dir, ignore_errors=True)
            except Exception:
                pass
            self.user_data_dir = None

    async def _send(self, method: str, params: Optional[Dict[str, Any]] = None
                    ) -> Dict[str, Any]:
        if self.ws is None:
            return {}
        self._next_id += 1
        msg_id = self._next_id
        fut = asyncio.get_running_loop().create_future()
        self._pending[msg_id] = fut
        try:
            await self.ws.send(json.dumps({"id": msg_id, "method": method,
                                           "params": params or {}}))
            return await asyncio.wait_for(fut, timeout=self.timeout_ms / 1000.0 + 5.0)
        except Exception:
            if not fut.done():
                fut.cancel()
            return {}

    async def _send_noreply(self, method: str,
                            params: Optional[Dict[str, Any]] = None) -> None:
        """Fire-and-forget CDP command (unique id, no response tracking).
        Used ONLY for interception acks: awaiting a reply here would
        deadlock the reader task that dispatches interception events, and
        id-less commands are silently ignored by recent Chromium."""
        if self.ws is None:
            return
        self._next_id += 1
        try:
            await self.ws.send(json.dumps(
                {"id": self._next_id, "method": method, "params": params or {}}))
        except Exception:
            pass


async def observe_mission_page(url: str, *, timeout_ms: int = 15000,
                               max_requests: int = 40) -> str:
    """Observe one in-scope page (P5). Bounded, metadata-first, redacted.

    Returns the deterministic ``[browser]`` dump text (never cookie values,
    never raw content, always same-origin)."""
    driver = ObserveBrowser(url, timeout_ms=timeout_ms,
                            max_requests=max_requests)
    obs = await driver.run()
    from app.nexus.browser_intelligence import render_browser_dump
    return render_browser_dump(obs)
