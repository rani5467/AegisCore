import asyncio
import logging
import base64
from typing import Any

logger = logging.getLogger(__name__)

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

    async def launch(self, headless: bool = True) -> None:
        if not _HAS_PLAYWRIGHT:
            raise RuntimeError("playwright is not installed")
        self._playwright = await async_playwright().start()
        self._browser = await self._playwright.chromium.launch(
            headless=headless,
            args=[
                "--no-sandbox",
                "--disable-setuid-sandbox",
                "--disable-dev-shm-usage",
                "--disable-web-security",
                "--ignore-certificate-errors",
            ],
        )
        self._context = await self._browser.new_context(
            viewport={"width": 1280, "height": 720},
            user_agent="HexStrike-BrowserAgent/1.0",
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
        return {
            "url": page.url,
            "title": await page.title(),
            "status": status,
            "content_type": await self._get_content_type(page),
        }

    async def screenshot(self, full_page: bool = True) -> str:
        page = self._active_page()
        raw = await page.screenshot(full_page=full_page, type="png")
        return base64.b64encode(raw).decode("utf-8")

    async def get_page_source(self, max_length: int = 30000) -> str:
        page = self._active_page()
        source = await page.content()
        return source[:max_length]

    async def click(self, selector: str) -> dict[str, Any]:
        page = self._active_page()
        try:
            await page.click(selector, timeout=5000)
            await asyncio.sleep(0.3)
            return {"success": True, "url": page.url}
        except Exception as e:
            return {"error": str(e)}

    async def type_text(self, selector: str, text: str) -> dict[str, Any]:
        page = self._active_page()
        try:
            await page.fill(selector, text, timeout=5000)
            return {"success": True}
        except Exception as e:
            return {"error": str(e)}

    async def press_key(self, key: str) -> dict[str, Any]:
        page = self._active_page()
        try:
            await page.press("body", key)
            return {"success": True}
        except Exception as e:
            return {"error": str(e)}

    async def execute_js(self, script: str) -> Any:
        page = self._active_page()
        try:
            return await page.evaluate(script)
        except Exception as e:
            return {"error": str(e)}

    async def get_console_logs(self) -> list[dict[str, str]]:
        return getattr(self._active_page(), "_console_logs", [])

    async def new_tab(self, url: str | None = None) -> str:
        page = await self._context.new_page()
        tab_id = self._add_page(page)
        if url:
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
        page = self._active_page()
        return await page.evaluate("Array.from(document.querySelectorAll('a[href]')).map(a => a.href)")

    async def extract_forms(self) -> list[dict[str, Any]]:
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
