"""P5a — Execution boundary consolidation regression tests.

Verifies that every migrated execution surface converges on the authoritative
gate (exec_gate) and that previously-ungated paths are no longer reachable.
All execution is mocked — no real commands, no firewall changes, no network,
no subprocesses.
"""
import asyncio
import inspect
from types import SimpleNamespace

import pytest

from app.core.exec_gate import (
    ExecRequest, GateDenied, RiskClass, validate_exec_request,
)


# ── 1. iptables TOOL_SPEC gating (authoritative gate, typed argv) ─────────────

def test_iptables_read_is_privileged_never_safe_read():
    v = validate_exec_request(ExecRequest(
        argv=["iptables", "-L", "INPUT", "-n"], source="blue-team", user="u"))
    assert v.risk == RiskClass.PRIVILEGED
    assert v.hitl_required is True


def test_iptables_mutation_is_destructive():
    v = validate_exec_request(ExecRequest(
        argv=["iptables", "-A", "INPUT", "-s", "1.2.3.4", "-j", "DROP"],
        source="blue-team", user="u"))
    assert v.risk == RiskClass.DESTRUCTIVE
    assert v.hitl_required is True


def test_iptables_unblock_is_destructive():
    v = validate_exec_request(ExecRequest(
        argv=["iptables", "-D", "INPUT", "-s", "10.0.0.1", "-j", "DROP"],
        source="blue-team", user="u"))
    assert v.risk == RiskClass.DESTRUCTIVE


def test_iptables_flush_denied():
    with pytest.raises(GateDenied):
        validate_exec_request(ExecRequest(
            argv=["iptables", "-F", "INPUT"], source="blue-team", user="u"))


def test_iptables_policy_change_denied():
    with pytest.raises(GateDenied):
        validate_exec_request(ExecRequest(
            argv=["iptables", "-P", "INPUT", "DROP"], source="blue-team", user="u"))


def test_iptables_bad_target_denied():
    with pytest.raises(GateDenied):
        validate_exec_request(ExecRequest(
            argv=["iptables", "-A", "INPUT", "-s", "1.2.3.4", "-j", "REJECTALL"],
            source="blue-team", user="u"))


def test_iptables_hostname_source_denied():
    with pytest.raises(GateDenied):
        validate_exec_request(ExecRequest(
            argv=["iptables", "-A", "INPUT", "-s", "evil.example", "-j", "DROP"],
            source="blue-team", user="u"))


def test_iptables_non_lo_interface_denied():
    with pytest.raises(GateDenied):
        validate_exec_request(ExecRequest(
            argv=["iptables", "-A", "INPUT", "-i", "eth0", "-j", "ACCEPT"],
            source="blue-team", user="u"))


def test_iptables_unknown_chain_denied():
    with pytest.raises(GateDenied):
        validate_exec_request(ExecRequest(
            argv=["iptables", "-A", "CUSTOMCHAIN", "-j", "DROP"],
            source="blue-team", user="u"))


# ── 2. Blue-team endpoints route through exec_gate (mocked) ──────────────────

def _fake_user():
    return SimpleNamespace(username="alice")


@pytest.fixture(autouse=True)
def _no_unrestricted(monkeypatch):
    from app.core import config
    monkeypatch.setattr(config, "HEXSTRIKE_UNRESTRICTED_MODE", False)


async def test_blue_team_lockdown_routes_through_exec_gate(monkeypatch):
    from app.api import blue_team as bt
    reqs = []

    async def _gate(req, **kw):
        reqs.append(list(req.argv))
        return {"returncode": 0, "stdout": "OK", "stderr": "", "output": "OK", "gated": True}

    monkeypatch.setattr("app.core.exec_gate.exec_gate", _gate)
    res = await bt.emergency_lockdown(_fake_user())
    assert res["status"] == "lockdown_active"
    assert reqs == [
        ["iptables", "-A", "INPUT", "-i", "lo", "-j", "ACCEPT"],
        ["iptables", "-A", "INPUT", "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
        ["iptables", "-A", "INPUT", "-j", "DROP"],
    ]


async def test_blue_team_block_ip_routes_through_exec_gate(monkeypatch):
    from app.api import blue_team as bt
    reqs = []

    async def _gate(req, **kw):
        reqs.append(list(req.argv))
        return {"returncode": 0, "stdout": "ok", "stderr": "", "gated": True}

    monkeypatch.setattr("app.core.exec_gate.exec_gate", _gate)
    res = await bt.block_ip(bt.FirewallRequest(ip="1.2.3.4"), _fake_user())
    assert res["status"] == "success"
    assert reqs == [["iptables", "-A", "INPUT", "-s", "1.2.3.4", "-j", "DROP"]]


async def test_blue_team_unblock_routes_through_exec_gate(monkeypatch):
    from app.api import blue_team as bt
    reqs = []

    async def _gate(req, **kw):
        reqs.append(list(req.argv))
        return {"returncode": 0, "stdout": "ok", "stderr": "", "gated": True}

    monkeypatch.setattr("app.core.exec_gate.exec_gate", _gate)
    await bt.unblock_ip("10.0.0.1", _fake_user())
    assert reqs == [["iptables", "-D", "INPUT", "-s", "10.0.0.1", "-j", "DROP"]]


async def test_blue_team_firewall_rules_gated_read(monkeypatch):
    from app.api import blue_team as bt
    reqs = []

    async def _gate(req, **kw):
        reqs.append(list(req.argv))
        return {"returncode": 0, "stdout": "Chain INPUT (policy DROP)", "stderr": "", "gated": True}

    monkeypatch.setattr("app.core.exec_gate.exec_gate", _gate)
    res = await bt.get_firewall_rules(_fake_user())
    assert reqs == [["iptables", "-L", "INPUT", "-n"]]
    assert "Chain INPUT" in res["rules"]


async def test_blue_team_blacklist_gated_read(monkeypatch):
    from app.api import blue_team as bt
    reqs = []

    async def _gate(req, **kw):
        reqs.append(list(req.argv))
        out = ("Chain INPUT (policy ACCEPT)\nnum target prot opt source destination\n"
               "1 DROP all -- 1.2.3.4 0.0.0.0/0\n")
        return {"returncode": 0, "stdout": out, "stderr": "", "gated": True}

    monkeypatch.setattr("app.core.exec_gate.exec_gate", _gate)
    res = await bt.get_blacklist(_fake_user())
    assert reqs == [["iptables", "-L", "INPUT", "-n", "--line-numbers"]]
    assert any(b["ip"] == "1.2.3.4" for b in res["blacklist"])


async def test_blue_team_network_scan_gated(monkeypatch):
    from app.api import blue_team as bt
    reqs = []

    async def _gate(req, **kw):
        reqs.append(list(req.argv))
        return {"returncode": 0, "stdout": "Nmap done", "stderr": "", "gated": True}

    monkeypatch.setattr("app.core.exec_gate.exec_gate", _gate)
    await bt.network_ping_sweep(bt.NetScanRequest(target="127.0.0.1"), _fake_user())
    assert reqs == [["nmap", "-sn", "127.0.0.1"]]


async def test_blue_team_monitor_never_executes_firewall_commands(monkeypatch):
    """Phase 1.1: /blue/monitor detects & alerts only; never routes iptables through exec_gate."""
    from app.api import blue_team as bt
    reqs = []
    bt.BLOCK_HISTORY.clear()
    bt.SCAN_MONITOR.clear()

    async def _gate(req, **kw):
        reqs.append(list(req.argv))
        return {"returncode": 0, "stdout": "ok", "stderr": "", "gated": True}

    async def _ai(*a, **k):
        return {"response": '{"score": 90, "reasoning": "high"}'}

    monkeypatch.setattr("app.core.exec_gate.exec_gate", _gate)
    monkeypatch.setattr(bt.ai_service, "call_local_gemma", _ai)

    class _FakeDB:
        def __init__(self):
            self.added = []
        def add(self, obj, *a, **k):
            self.added.append(obj)
        def commit(self, *a, **k):
            pass
        def query(self, *a, **k):
            return SimpleNamespace(all=lambda: [])

    fake_db = _FakeDB()
    res = await bt.monitor_and_quarantine(
        bt.LogAnalysisRequest(log="1.2.3.4 port 80 scan syn probe"),
        _fake_user(), fake_db)
    assert res["status"] == "threat_detected"
    assert res["blocked"] is False
    assert res["firewall_action"] == "none"
    assert reqs == []
    assert "1.2.3.4" not in bt.BLOCK_HISTORY
    assert len(fake_db.added) == 1


async def test_blue_team_forensic_metadata_gated_and_safepath(monkeypatch):
    from app.api import blue_team as bt
    reqs = []

    async def _gate(req, **kw):
        reqs.append(list(req.argv))
        return {"returncode": 0, "stdout": "exif ok", "stderr": "", "gated": True}

    monkeypatch.setattr("app.core.exec_gate.exec_gate", _gate)
    # SafePath denies sensitive locations
    res = await bt.analyze_metadata("/etc/passwd", user=_fake_user())
    assert res["status"] == "error"
    assert reqs == []
    # Allowed root (/tmp) routes through the gate
    await bt.analyze_metadata("/tmp/p5a_test.bin", user=_fake_user())
    assert len(reqs) == 1 and reqs[0][0] == "exiftool"


async def test_blue_team_discovery_uses_gated_reads(monkeypatch):
    from app.api import blue_team as bt
    reqs = []

    async def _gate(req, **kw):
        reqs.append(list(req.argv))
        if req.argv[1] == "neigh":
            out = "192.168.1.5 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n"
        else:
            out = ""  # no subnet → the TCP sweep must not run
        return {"returncode": 0, "stdout": out, "stderr": "", "gated": True}

    monkeypatch.setattr("app.core.exec_gate.exec_gate", _gate)

    class _FakeDB:
        def add(self, *a, **k):
            pass
        def commit(self, *a, **k):
            pass
        def query(self, *a, **k):
            return SimpleNamespace(all=lambda: [])

    assets = await bt.discover_local_network(_FakeDB(), "alice")
    tools = [r[0] for r in reqs]
    assert tools == ["ip", "ip"]
    assert all("neigh" in r or "route" in r for r in reqs)
    assert any(a["ip"] == "192.168.1.5" and a["source"] == "ip_neigh" for a in assets)


async def test_blue_team_gate_denial_is_loud(monkeypatch):
    from app.api import blue_team as bt

    async def _deny(*a, **k):
        raise GateDenied("not allowed by policy")

    monkeypatch.setattr("app.core.exec_gate.exec_gate", _deny)
    res = await bt.block_ip(bt.FirewallRequest(ip="9.9.9.9"), _fake_user())
    assert res["status"] == "security_violation"
    assert "Gate denial" in res["output"]


# ── 3. exec_gate HITL + audit for blue-team actions ───────────────────────────

async def test_exec_gate_blue_team_hitl_and_audit(monkeypatch):
    import app.core.exec_gate as gate_mod
    from app.core import config
    monkeypatch.setattr(config, "HEXSTRIKE_UNRESTRICTED_MODE", False)

    ran = []
    hitl_requests = []

    async def _run(argv, timeout, callback=None):
        ran.append(list(argv))
        return {"returncode": 0, "stdout": "ok", "stderr": ""}

    async def _hitl(*a, **k):
        hitl_requests.append(a)
        return True

    audited = []

    def _audit(v, **kw):
        audited.append((v.tool, v.risk.value, kw.get("decision")))

    monkeypatch.setattr(gate_mod, "_run_argv", _run)
    monkeypatch.setattr(gate_mod, "_request_hitl", _hitl)
    monkeypatch.setattr(gate_mod, "audit_exec_event", _audit)

    res = await gate_mod.exec_gate(ExecRequest(
        argv=["iptables", "-A", "INPUT", "-s", "1.2.3.4", "-j", "DROP"],
        source="blue-team", user="u"))
    assert res["gated"] is True
    assert res["risk_class"] == "DESTRUCTIVE"
    # HITL was requested for the DESTRUCTIVE action
    assert len(hitl_requests) == 1
    # Audit recorded the privileged action
    assert ("iptables", "DESTRUCTIVE", "validate") in audited
    assert ("iptables", "DESTRUCTIVE", "hitl") in audited


# ── 4. MCP wrapper consolidation ──────────────────────────────────────────────

async def test_mcp_crtsh_uses_ssrf_policy_fetcher(monkeypatch):
    from app.services.mcp_bridge import run_crtsh_subdomains
    from app.core.url_policy import SSRFError
    calls = []

    async def _fetch(url, **kw):
        calls.append(url)
        return {"status": 200, "body": "certificate json body"}

    monkeypatch.setattr("app.core.url_policy.fetch_with_policy", _fetch)
    out = await run_crtsh_subdomains("example.com")
    assert len(calls) == 1
    assert "crt.sh" in calls[0]
    assert "certificate json body" in out

    # SSRF denial is loud
    async def _deny(url, **kw):
        raise SSRFError("loopback not allowed")

    monkeypatch.setattr("app.core.url_policy.fetch_with_policy", _deny)
    out2 = await run_crtsh_subdomains("example.com")
    assert "[POLICY]" in out2


# ── 5. Legacy executor: interpreter ban must hold ─────────────────────────────

async def test_shell_exec_denies_python3():
    from app.nexus.executor import shell_exec
    r = await shell_exec("python3 -c 'print(1)'")
    assert r.return_code != 0
    assert "not allowed" in r.stderr


async def test_shell_exec_denies_skill_scripts():
    from app.nexus.executor import shell_exec
    r = await shell_exec("python3 /some/path/skills/analyzing-malware/scripts/agent.py")
    assert r.return_code != 0
    assert "not allowed" in r.stderr


# ── 6. Static regressions: disabled surfaces stay disabled ────────────────────

def test_blue_team_has_no_raw_execution_sinks():
    import app.api.blue_team as bt
    src = inspect.getsource(bt)
    for bad in ("create_subprocess_exec", "subprocess.run", "subprocess.Popen",
                "os.system", "os.popen", "shell_exec", "run_kali_tool"):
        assert bad not in src, f"blue_team still contains {bad}"


def test_strix_python_and_proxy_send_routes_remain_disabled():
    import app.api.strix_api as s
    src = inspect.getsource(s)
    # python execution + SSRF proxy surfaces must stay 410
    assert src.count("status_code=410") >= 6
    assert "disabled for security" in src
    # the raw exec() service functions must remain unreachable: no API route
    # may call them (the 410 stubs must stay; no new route may invoke them)
    for route in ("strix_python_execute", "strix_python_create",
                  "strix_python_close", "strix_python_sessions"):
        assert "HTTPException(status_code=410" in src


def test_process_execute_async_remains_disabled():
    import app.api.process_api as p
    src = inspect.getsource(p)
    assert "status_code=410" in src
    assert "process/execute-async" in src


def test_mcp_bridge_has_no_direct_shell_exec():
    import app.services.mcp_bridge as m
    src = inspect.getsource(m)
    # no direct calls to the legacy executor and no import of it
    assert "shell_exec(" not in src
    assert "import shell_exec" not in src
    assert "from app.nexus.executor import" not in src
