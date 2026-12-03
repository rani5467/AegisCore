"""P0-6 / P1-F regressions: MCP + browser surface repair.

Old behavior (vulnerable / broken):
- BrowserInstance.goto/execute_js/new_tab had NO scope policy: an MCP client
  could navigate to the cloud metadata IP or run arbitrary JS in a browser
  launched with --disable-web-security --ignore-certificate-errors.
- waybackurls/hakrawler built argv with literal "|" tokens (never worked).
- run_find appended "2>/dev/null" as an argv element (never worked).
- run_metasploit passed a ;-joined script via -x (unconstrainable).
- tcp tools built python3 -c one-liners (interpreter-banned = dead code).
- every gated MCP execution was attributed to hardcoded user="mcp".

Contract:
- navigation policy lives in ONE module and gates all browser surfaces
- metadata IPs are denied; same-origin clamp applies after first navigation
- repaired tools produce gate-valid argv and parseable results
"""
import pytest

from app.core.browser_scope import (
    validate_navigation, same_origin, same_origin_strict, ScopeViolation,
)


# ── shared scope checker ──────────────────────────────────────────────────────

def test_metadata_ip_denied():
    with pytest.raises(ScopeViolation):
        validate_navigation("http://169.254.169.254/latest/meta-data/")


def test_non_http_scheme_denied():
    with pytest.raises(ScopeViolation):
        validate_navigation("file:///etc/passwd")
    with pytest.raises(ScopeViolation):
        validate_navigation("gopher://127.0.0.1")


def test_first_navigation_pins_origin():
    h, p = validate_navigation("http://127.0.0.1:3000/")
    assert h == "127.0.0.1" and p == 3000
    # pinned: different host denied even if SSRF-clean
    with pytest.raises(ScopeViolation):
        validate_navigation("http://example.com/", "http://127.0.0.1:3000")
    # pinned: different port denied when explicit on both
    with pytest.raises(ScopeViolation):
        validate_navigation("http://127.0.0.1:8081/", "http://127.0.0.1:3000")
    # same host+port allowed
    assert validate_navigation("http://127.0.0.1:3000/admin",
                               "http://127.0.0.1:3000")[0] == "127.0.0.1"


def test_same_origin_variants():
    assert same_origin("http://h:8080/a", "http://h:8080/b")
    assert not same_origin("http://h:8080/", "http://h:9999/")
    assert not same_origin("ftp://h/", "http://h/")
    # strict variant expands implicit default ports
    assert not same_origin_strict("http://h:8080/", "http://h/")
    assert same_origin_strict("http://h/", "http://h/x")


# ── BrowserInstance launch flags ──────────────────────────────────────────────

def test_launch_flags_do_not_disable_security():
    import inspect
    from app.services import browser_agent
    src = inspect.getsource(browser_agent.BrowserInstance.launch)
    assert "--disable-web-security" not in src
    assert "--ignore-certificate-errors" not in src


# ── repaired MCP tool argv construction ───────────────────────────────────────

def _tool_fn(name):
    from app.services import mcp_bridge
    return getattr(mcp_bridge, name)


@pytest.mark.asyncio
async def test_run_find_argv_is_gate_valid(tmp_path, monkeypatch):
    from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx

    captured = {}
    monkeypatch.setenv("AEGISCORE_UPLOADS_DIR", str(tmp_path / "uploads"))

    async def fake_run_tool(tool, cmd, **kw):
        captured.update(cmd=cmd)
        return "ok"

    monkeypatch.setattr(mcp_bridge_module(), "run_tool", fake_run_tool)
    lc = ContextLifecycle(context_type="test")
    ctx = TenantContext(
        user_id=1,
        username="tester",
        organization_id="org-p1f",
        workspace_id="ws-p1f",
        organization_role="admin",
        workspace_role="operator",
        scope="workspace",
        lifecycle=lc,
    )
    tok = current_tenant_ctx.set(ctx)
    try:
        await _tool_fn("run_find")(".", pattern="*.pcap", type="f")
    finally:
        lc.close(reason="test_done")
        current_tenant_ctx.reset(tok)
    assert "2>/dev/null" not in captured["cmd"]
    assert captured["cmd"][0] == "find"
    assert "/tenants/" in captured["cmd"][1]


def mcp_bridge_module():
    import app.services.mcp_bridge as m
    return m


@pytest.mark.asyncio
async def test_waybackurls_uses_stdin_not_pipe(monkeypatch):
    captured = {}

    async def fake_run_tool(tool, cmd, **kw):
        captured.update(tool=tool, cmd=cmd, stdin=kw.get("stdin_input"))
        return "url-list"

    monkeypatch.setattr(mcp_bridge_module(), "run_tool", fake_run_tool)
    out = await _tool_fn("run_waybackurls")("http://10.0.0.11:3000")
    assert "|" not in captured["cmd"]
    assert captured["cmd"][0] == "waybackurls"
    assert "10.0.0.11" in captured["stdin"]


@pytest.mark.asyncio
async def test_hakrawler_uses_stdin_not_pipe(monkeypatch):
    captured = {}

    async def fake_run_tool(tool, cmd, **kw):
        captured.update(cmd=cmd, stdin=kw.get("stdin_input"))
        return "links"

    monkeypatch.setattr(mcp_bridge_module(), "run_tool", fake_run_tool)
    await _tool_fn("run_hakrawler")("http://127.0.0.1:3000", depth=3)
    assert "|" not in captured["cmd"]
    assert "-d" in captured["cmd"] and "3" in captured["cmd"]
    assert "127.0.0.1" in captured["stdin"]


@pytest.mark.asyncio
async def test_metasploit_uses_resource_file_with_verbs_allowlisted(monkeypatch, tmp_path):
    captured = {}
    written = {}

    async def fake_run_tool(tool, cmd, **kw):
        captured.update(cmd=cmd)
        res = [c for c in cmd if c.endswith(".rc")]
        written["content"] = open(res[0]).read() if res else ""
        return "msf done"

    monkeypatch.setattr(mcp_bridge_module(), "run_tool", fake_run_tool)
    out = await _tool_fn("run_metasploit")(
        "10.0.0.11", "exploit/multi/http/x",
        options="set RPORT 3000; set SSL false")
    # resource-file form, not -x script string
    assert "-x" not in captured["cmd"] and "-r" in captured["cmd"]
    content = written["content"]
    assert "use exploit/multi/http/x" in content
    assert "set RHOSTS 10.0.0.11" in content
    assert "set RPORT 3000" in content
    assert content.strip().endswith("exit")
    for forbidden in ("irb", "to_handler", "loadpath"):
        assert forbidden not in content


@pytest.mark.asyncio
async def test_metasploit_rejects_disallowed_verbs(monkeypatch):
    async def fake_run_tool(tool, cmd, **kw):
        raise AssertionError("must not execute")

    monkeypatch.setattr(mcp_bridge_module(), "run_tool", fake_run_tool)
    out = await _tool_fn("run_metasploit")(
        "10.0.0.11", "x", options="irb")
    assert "[!]" in out and "not allowed" in out


from contextlib import contextmanager


@contextmanager
def _p1f_tenant_ctx(tmp_path=None, monkeypatch=None):
    from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx

    if tmp_path is not None and monkeypatch is not None:
        monkeypatch.setenv("AEGISCORE_UPLOADS_DIR", str(tmp_path / "uploads"))
        monkeypatch.setenv("AEGISCORE_REPORTS_DIR", str(tmp_path / "reports"))
        monkeypatch.setenv("AEGISCORE_EVIDENCE_LOG_DIR", str(tmp_path / "evidence_logs"))

    lc = ContextLifecycle(context_type="test")
    ctx = TenantContext(
        user_id=1,
        username="tester",
        organization_id="org-p1f",
        workspace_id="ws-p1f",
        organization_role="admin",
        workspace_role="operator",
        scope="workspace",
        lifecycle=lc,
    )
    tok = current_tenant_ctx.set(ctx)
    try:
        yield ctx
    finally:
        lc.close(reason="test_done")
        current_tenant_ctx.reset(tok)


@pytest.mark.asyncio
async def test_tcp_client_no_longer_builds_python_command(tmp_path, monkeypatch):
    """The native service is used directly — no subprocess at all."""
    import asyncio as _aio

    async def fake_server(reader, writer):
        writer.write(b"hello\n")
        await writer.drain()
        writer.close()

    server = await _aio.start_server(fake_server, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        with _p1f_tenant_ctx(tmp_path, monkeypatch):
            out = await _tool_fn("run_tcp_client")("127.0.0.1", port,
                                                   send_data="ping\n")
        assert "hello" in out


@pytest.mark.asyncio
async def test_tcp_interact_multi_step_single_connection(tmp_path, monkeypatch):
    import asyncio as _aio
    lines = [b"name:", b"menu:"]
    conns = []

    async def fake_server(reader, writer):
        conns.append(1)
        writer.write(lines[0])
        await writer.drain()
        await reader.read(100)
        writer.write(lines[1])
        await writer.drain()
        await reader.read(100)
        writer.close()

    server = await _aio.start_server(fake_server, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    # the server's first write ("name:") is consumed as the connection
    # banner; step expectations target what arrives AFTER each send.
    steps = [{"send": "admin\n", "expect": "menu:"},
             {"send": "secret\n"}]
    async with server:
        with _p1f_tenant_ctx(tmp_path, monkeypatch):
            out = await _tool_fn("run_tcp_interact")(
                "127.0.0.1", port, steps_json=__import__("json").dumps(steps))
        parsed = __import__("json").loads(out)
    assert parsed["success"] is True
    assert len(conns) == 1          # ONE connection for the whole session


# ── identity propagation ──────────────────────────────────────────────────────

def test_identity_defaults_to_explicit_unauthenticated_name():
    from app.core.request_identity import current_user_name, set_current_user
    set_current_user("")
    assert current_user_name() == "mcp-unauthenticated"
    set_current_user("kam")
    assert current_user_name() == "kam"


@pytest.mark.asyncio
async def test_run_tool_uses_context_identity(tmp_path, monkeypatch):
    from app.core.request_identity import set_current_user
    set_current_user("analyst-9")
    captured = {}
    import app.core.exec_gate as eg

    real_exec_gate = eg.exec_gate

    async def spy_exec_gate(req, **kw):
        captured["user"] = req.user
        return {"output": "", "status": "done"}

    monkeypatch.setattr(eg, "exec_gate", spy_exec_gate)
    import importlib
    m = mcp_bridge_module()
    importlib.reload  # keep reference stable
    with _p1f_tenant_ctx(tmp_path, monkeypatch):
        out = await m.run_tool("ls", ["ls"])
    assert captured["user"] == "analyst-9"


class TestF8UnpinnedJsChain:
    """F-8: an unpinned browser session allowed execute_js to navigate
    anywhere (post-check compared the page with itself) and the passive
    read methods had no scope check at all — a full SSRF-read chain."""

    def _instance(self):
        from app.services.browser_agent import BrowserInstance

        class FakePage:
            url = "about:blank"

            async def evaluate(self, script):
                if "location" in script:
                    self.url = "http://169.254.169.254/latest/meta-data/"
                return "eval-ok"

            async def content(self):
                return "PAGE-CANARY-CONTENT"

        bi = BrowserInstance()
        fp = FakePage()
        bi._pages = {"t1": fp}
        bi._active_tab_id = "t1"
        return bi, fp

    def test_unpinned_js_navigation_denied(self):
        import asyncio
        bi, fp = self._instance()
        r = asyncio.run(bi.execute_js("location.href='http://evil'"))
        assert "[scope]" in str(r.get("error", "")), r
        # page never navigated
        assert fp.url == "about:blank"

    def test_unpinned_passive_reads_denied(self):
        import asyncio
        bi, _ = self._instance()
        assert "[scope]" in asyncio.run(bi.get_page_source())
        assert "[scope]" in asyncio.run(bi.screenshot())

    def test_offpin_page_read_denied(self):
        import asyncio
        bi, fp = self._instance()
        bi._pinned_origin = "http://127.0.0.1:3000/"
        fp.url = "http://10.9.9.9/"           # left the pin without JS help
        assert "[scope]" in asyncio.run(bi.get_page_source())
        out = asyncio.run(bi.execute_js("1+1"))
        assert "[scope]" in str(out)

    def test_blank_tab_then_pin_flow_still_works(self):
        """Benign path: goto pins; same-origin JS + reads succeed."""
        import asyncio
        from unittest.mock import AsyncMock

        async def main():
            bi, fp = self._instance()
            fp.url = "about:blank"
            async def fake_goto(url, timeout=30000, wait_until="networkidle"):
                from app.core.browser_scope import validate_navigation
                validate_navigation(url, bi._pinned_origin)
                bi._pinned_origin = url
                fp.url = url
                return type("R", (), {"status": 200})()
            bi._active_page = lambda: fp
            bi.goto = fake_goto
            await bi.goto("http://127.0.0.1:3000/")
            assert bi._pinned_origin == "http://127.0.0.1:3000/"
            fp.evaluate = AsyncMock(return_value=42)
            assert await bi.execute_js("2*21") == 42

        asyncio.run(main())
