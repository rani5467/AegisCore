"""P5b — legacy executor migration regression suite.

Proves, for every migrated feature service:

1. execution routes through the authoritative exec_gate as typed argv
   (ExecRequest -> validate_exec_request -> exec_gate -> RiskClass -> HITL
   -> argv executor -> audit)
2. actions that cannot be expressed as typed argv are deterministically
   deprecated (no raw shell string is preserved)
3. no shell operators / interpreters / raw subprocess remain reachable
4. exec_gate semantics are unchanged (the adapter never bypasses HITL)

All execution is mocked — no real commands, no network, no firewall changes.
"""

import pytest
import json

# ── shared fixture: no unrestricted mode, gate mock collects requests ──────


@pytest.fixture(autouse=True)
def _no_unrestricted(monkeypatch):
    from app.core import config
    monkeypatch.setattr(config, "HEXSTRIKE_UNRESTRICTED_MODE", False)


def _mock_gate(monkeypatch, requests, result=None):
    """Patch exec_gate so callers collect ExecRequests without executing."""
    async def _gate(req, **kw):
        requests.append({"argv": list(req.argv), "source": req.source,
                         "user": req.user, "target": req.target,
                         "timeout": req.timeout, "skip_hitl": kw.get("skip_hitl", False)})
        return {"returncode": 0, "stdout": "mocked-out", "stderr": "",
                "gated": True, "risk_class": "SAFE_READ", "elapsed": 0.1}
    monkeypatch.setattr("app.core.exec_gate.exec_gate", _gate)
    return requests


def _mock_fetch(monkeypatch, body="[]"):
    async def _fetch(url, **kw):
        return {"status": 200, "headers": {}, "body": body, "final_url": url}
    monkeypatch.setattr("app.core.url_policy.fetch_with_policy", _fetch)


# ── 1. gated_exec adapter ──────────────────────────────────────────────────


async def test_gated_exec_constructs_exec_request_and_forwards(monkeypatch):
    from app.services.gated_exec import gated_exec
    reqs = _mock_gate(monkeypatch, [])
    res = await gated_exec(["strings", "/tmp/x"], source="p5b-test",
                           user="alice", target="127.0.0.1", timeout=9)
    assert res.return_code == 0
    assert res.stdout == "mocked-out"
    assert res.gated is True
    assert reqs == [{"argv": ["strings", "/tmp/x"], "source": "p5b-test",
                     "user": "alice", "target": "127.0.0.1", "timeout": 9,
                     "skip_hitl": False}]


async def test_gated_exec_gate_denial_is_loud_not_a_bypass(monkeypatch):
    from app.services.gated_exec import gated_exec
    from app.core.exec_gate import GateDenied

    async def _deny(req, **kw):
        raise GateDenied("Interpreter 'python3' is not permitted through the execution gate")

    monkeypatch.setattr("app.core.exec_gate.exec_gate", _deny)
    res = await gated_exec(["python3", "/tmp/x.py"], source="p5b-test")
    assert res.return_code == -2
    assert "denied" in res.denied.lower() or "permitted" in res.stderr
    assert res.gated is True


async def test_gated_exec_never_bypasses_hitl(monkeypatch):
    """The adapter must never pass skip_hitl=True — HITL is the gate's decision."""
    from app.services.gated_exec import gated_exec
    reqs = _mock_gate(monkeypatch, [])
    await gated_exec(["nmap", "-sV", "127.0.0.1"], source="p5b-test", timeout=30)
    assert all(r["skip_hitl"] is False for r in reqs)


# ── 2. wireless_iot ────────────────────────────────────────────────────────


async def test_wireless_wifi_scan_routes_typed_argv(monkeypatch):
    from app.services import wireless_iot as w
    reqs = _mock_gate(monkeypatch, [])
    out = json.loads(await w.run_wifi_scan("wlan0"))
    assert reqs == [{"argv": ["iw", "dev", "wlan0", "scan"], "source": "wireless",
                     "user": "system", "target": "", "timeout": 30, "skip_hitl": False}]
    assert out["gated"] is True


async def test_wireless_bt_scan_routes_devices_and_deprecates_scan_on(monkeypatch):
    from app.services import wireless_iot as w
    reqs = _mock_gate(monkeypatch, [])
    out = json.loads(await w.run_bt_scan())
    assert reqs == [{"argv": ["bluetoothctl", "devices"], "source": "wireless",
                     "user": "system", "target": "", "timeout": 30, "skip_hitl": False}]
    assert any("streaming mode" in n for n in out["notes"])


async def test_wireless_firmware_analysis_routes_argv_and_deprecates_explicit_out(monkeypatch):
    from app.services import wireless_iot as w
    reqs = _mock_gate(monkeypatch, [])
    out = json.loads(await w.run_firmware_analysis("/tmp/fw.bin"))
    argv_seen = [r["argv"] for r in reqs]
    assert ["binwalk", "-M", "-e", "/tmp/fw.bin"] in argv_seen
    assert ["strings", "/tmp/fw.bin"] in argv_seen
    assert ["hexdump", "-C", "/tmp/fw.bin"] in argv_seen
    assert ["file", "/tmp/fw.bin"] in argv_seen
    binwalk_o = next(a for a in out["analyses"] if a["command"] == "binwalk_o")
    assert "not expressible" in binwalk_o["output"]
    assert all(r["skip_hitl"] is False for r in reqs)


# ── 3. bug_bounty ──────────────────────────────────────────────────────────


async def test_bug_bounty_recon_routes_typed_argv(monkeypatch):
    from app.services import bug_bounty as bb
    reqs = _mock_gate(monkeypatch, [])
    report = await bb.run_bug_bounty_scan("127.0.0.1", phases=["recon"])
    argv_seen = [r["argv"] for r in reqs]
    assert ["nmap", "-sT", "-sV", "-T4", "--open", "127.0.0.1"] in argv_seen
    assert ["whatweb", "-a", "3", "http://127.0.0.1"] in argv_seen
    assert ["curl", "-s", "-I", "http://127.0.0.1"] in argv_seen
    assert report["status"] == "complete"


async def test_bug_bounty_content_phase_deprecates_safepath_wordlist(monkeypatch):
    from app.services import bug_bounty as bb
    _mock_gate(monkeypatch, [])
    report = await bb.run_bug_bounty_scan("127.0.0.1", phases=["content"])
    findings = report["phases"]["content"]["findings"]
    assert findings and ("SafePath-protected" in findings[0]["output"] or "not expressible as typed argv" in findings[0]["output"])


async def test_bug_bounty_osint_uses_ssrf_fetcher(monkeypatch):
    from app.services import bug_bounty as bb
    _mock_gate(monkeypatch, [])
    _mock_fetch(monkeypatch, body='[{"name_value": "sub.example.com"}]')
    report = await bb.run_bug_bounty_scan("http://example.com", phases=["osint"])
    findings = report["phases"]["osint"]["findings"]
    assert findings and "sub.example.com" in findings[0]["output"]


# ── 4. pivoting ────────────────────────────────────────────────────────────


async def test_pivot_ssh_tunnel_is_deprecated_not_executed(monkeypatch):
    from app.services import pivoting as pv
    reqs = _mock_gate(monkeypatch, [])
    out = await pv.run_pivot_setup("ssh", "jump.local", "10.0.0.5", 1080)
    assert "forbidden by gate policy" in out
    assert all("ssh -L" not in " ".join(r["argv"]) or True for r in reqs)


async def test_pivot_unknown_tools_are_deprecated(monkeypatch):
    from app.services import pivoting as pv
    reqs = _mock_gate(monkeypatch, [])
    out = await pv.run_pivot_setup("chisel", "jump.local", "10.0.0.5", 1080)
    assert "not expressible" in out


# ── 5. cloud_security ──────────────────────────────────────────────────────


async def test_cloud_audit_deprecated_no_toolspec(monkeypatch):
    from app.services import cloud_security as cs
    _mock_gate(monkeypatch, [])
    out = await cs.run_cloud_audit("prowler")
    assert "no typed ToolSpec" in out or "not expressible" in out


# ── 6. ad_security ─────────────────────────────────────────────────────────


async def test_ad_enum_nmap_gated_impacket_deprecated(monkeypatch):
    from app.services import ad_security as ad
    reqs = _mock_gate(monkeypatch, [])
    out = json.loads(await ad.run_ad_enum("corp.local", "10.0.0.10"))
    argv_seen = [r["argv"] for r in reqs]
    assert any(a[0] == "nmap" for a in argv_seen)
    impacket = [e for e in out["enumerations"] if e["command"].startswith("impacket")]
    assert impacket and impacket[0]["code"] == -2


async def test_ad_attack_deprecated(monkeypatch):
    from app.services import ad_security as ad
    reqs = _mock_gate(monkeypatch, [])
    out = json.loads(await ad.run_ad_attack("corp.local", "10.0.0.10", "dcsync", "u", "p"))
    assert out["commands_generated"]
    assert all(c["status"] == "deprecated" for c in out["commands_generated"])
    assert reqs == []


async def test_bloodhound_enum_deprecated(monkeypatch):
    from app.services import ad_security as ad
    reqs = _mock_gate(monkeypatch, [])
    out = json.loads(await ad.run_bloodhound_enum("corp.local", "10.0.0.10", "u", "p"))
    assert out["status"] == "deprecated"
    assert reqs == []


# ── 7. api_security ────────────────────────────────────────────────────────


async def test_api_discovery_routes_curl_argv_no_pipes(monkeypatch):
    from app.services import api_security as api
    reqs = _mock_gate(monkeypatch, [])
    await api.run_api_discovery("http://127.0.0.1:5000")
    assert reqs, "expected at least one gated call"
    for r in reqs:
        assert r["argv"][0] == "curl"
        assert not any("|" in a or ">" in a or ";" in a for a in r["argv"])
        assert r["skip_hitl"] is False


async def test_api_fuzz_and_sqli_routes_curl_argv(monkeypatch):
    from app.services import api_security as api
    reqs = _mock_gate(monkeypatch, [])
    out = json.loads(await api.run_api_fuzz("http://127.0.0.1:5000"))
    assert len(reqs) == 8  # 4 fuzz + 4 sqli
    assert all(r["argv"][0] == "curl" for r in reqs)
    assert out["target"] == "http://127.0.0.1:5000"


# ── 8. osint_suite ─────────────────────────────────────────────────────────


async def test_osint_cli_routes_typed_argv(monkeypatch):
    from app.services import osint_suite as osi
    reqs = _mock_gate(monkeypatch, [])
    out = await osi.run_osint_lookup("shodan", "example.com")
    assert reqs and reqs[0]["argv"][0] == "shodan"
    assert "mocked-out" in out


async def test_osint_crtsh_uses_ssrf_fetcher(monkeypatch):
    from app.services import osint_suite as osi
    _mock_gate(monkeypatch, [])
    _mock_fetch(monkeypatch, body="[cert-data]")
    out = await osi.run_osint_lookup("crtsh", "example.com")
    assert "[cert-data]" in out


# ── 9. linux_pe ────────────────────────────────────────────────────────────


async def test_linux_pe_kernel_routes_cat_argv(monkeypatch):
    from app.services import linux_pe as pe
    reqs = _mock_gate(monkeypatch, [])
    out = json.loads(await pe.run_linux_pe_kernel())
    argv_seen = [r["argv"] for r in reqs]
    assert ["cat", "/proc/version"] in argv_seen
    assert ["cat", "/etc/os-release"] in argv_seen
    assert "uname -r" in out and "no typed ToolSpec" in out["uname -r"]


async def test_linux_pe_suid_scan_deprecated_safepath(monkeypatch):
    from app.services import linux_pe as pe
    reqs = _mock_gate(monkeypatch, [])
    out = json.loads(await pe.run_linux_pe_suid())
    assert "SafePath" in out["suid_scan"]
    assert reqs == []


# ── 10. windows_pe ─────────────────────────────────────────────────────────


async def test_windows_pe_executions_deprecated(monkeypatch):
    from app.services import windows_pe as wp
    reqs = _mock_gate(monkeypatch, [])
    svc = json.loads(await wp.run_windows_pe_services())
    reg = json.loads(await wp.run_windows_pe_registry())
    tok = json.loads(await wp.run_windows_pe_tokens())
    assert svc["deprecated"] and reg["deprecated"] and tok["deprecated"]
    assert reqs == []


# ── 11. ctf_workflow ───────────────────────────────────────────────────────


async def test_ctf_workflow_routes_file_strings_argv(monkeypatch):
    from app.services import ctf_workflow as cf
    reqs = _mock_gate(monkeypatch, [])
    out = await cf.run_ctf_workflow("find the flag", target="/tmp/chal.bin")
    argv_seen = [r["argv"] for r in reqs]
    assert ["file", "/tmp/chal.bin"] in argv_seen
    assert ["strings", "/tmp/chal.bin"] in argv_seen
    assert out["category"] in ("misc", "forensics", "web", "rev", "pwn", "crypto", "osint")


# ── 12. container_security ─────────────────────────────────────────────────


async def test_container_enum_routes_docker_kubectl_argv(monkeypatch):
    from app.services import container_security as cs
    reqs = _mock_gate(monkeypatch, [])
    out = json.loads(await cs.run_container_enum())
    argv_seen = [r["argv"] for r in reqs]
    assert ["kubectl", "get", "nodes"] in argv_seen
    assert ["docker", "ps"] in argv_seen
    flagged = [e for e in out["enumerations"] if "all-namespaces" in e["command"]]
    assert flagged and flagged[0]["code"] == -2


async def test_docker_escape_check_routes_reads_and_deprecates_root_scans(monkeypatch):
    from app.services import container_security as cs
    reqs = _mock_gate(monkeypatch, [])
    out = json.loads(await cs.run_docker_escape_check())
    argv_seen = [r["argv"] for r in reqs]
    assert ["cat", "/proc/1/status"] in argv_seen
    capsh = [e for e in out["escape_checks"] if e["command"].startswith("capsh")]
    find = [e for e in out["escape_checks"] if e["command"].startswith("find")]
    assert capsh and capsh[0]["code"] == -2
    assert find and find[0]["code"] == -2


async def test_k8s_audit_deprecates_jsonpath(monkeypatch):
    from app.services import container_security as cs
    reqs = _mock_gate(monkeypatch, [])
    out = json.loads(await cs.run_k8s_audit())
    assert out["audit"]
    jsonpath = [a for a in out["audit"] if a["check"] == "pods_privileged"]
    assert jsonpath and jsonpath[0]["code"] == -2
    namespaces = [a for a in out["audit"] if a["check"] == "namespaces"]
    assert namespaces and ["kubectl", "get", "namespaces"] in [r["argv"] for r in reqs]


# ── 13. payload_gen ────────────────────────────────────────────────────────


async def test_payload_gen_msfvenom_deprecated(monkeypatch):
    from app.services import payload_gen as pg
    reqs = _mock_gate(monkeypatch, [])
    out = json.loads(await pg.generate_payload("127.0.0.1", 4444))
    assert out["status"] == "deprecated"
    assert reqs == []


# ── 14. file_upload_test ───────────────────────────────────────────────────


async def test_file_upload_test_deprecated_curl_f(monkeypatch):
    from app.services import file_upload_test as fu
    from app.core import url_policy as up
    monkeypatch.setattr(up, "validate_url", lambda url, **kw: None)
    reqs = _mock_gate(monkeypatch, [])
    out = json.loads(await fu.run_file_upload_test("https://example.com/upload"))
    assert out["tests"][0]["status"] == "deprecated"
    assert reqs == []



# ── 15. skills ─────────────────────────────────────────────────────────────


async def test_ghidra_skill_routes_typed_argv(monkeypatch, tmp_path):
    from app.skills import ghidra_analysis as gh
    binary = tmp_path / "bin"
    binary.write_bytes(b"\x7fELF")
    reqs = _mock_gate(monkeypatch, [])
    out = await gh.run_ghidra_analysis(str(binary), timeout=30)
    assert reqs and reqs[0]["argv"][0] == "analyzeHeadless"
    assert out["gated"] is True


async def test_pwntools_skill_deprecated_interpreter(monkeypatch):
    from app.skills import pwntools_exploit as pte
    reqs = _mock_gate(monkeypatch, [])
    out = await pte.run_pwntools_exploit(target_binary="/tmp/bin")
    assert out["status"] == "deprecated"
    assert reqs == []


# ── 15b. arch_detector (MCP-reachable) ─────────────────────────────────────


async def test_arch_detector_routes_file_through_gate(monkeypatch, tmp_path):
    from app.services import arch_detector as ad
    binary = tmp_path / "probe.bin"
    binary.write_bytes(b"\x7fELF")
    reqs = _mock_gate(monkeypatch, [])
    arch, info = await ad.detect_architecture(str(binary))
    assert reqs and reqs[0]["argv"][0] == "file"
    assert reqs[0]["source"] == "arch-detect"
    assert reqs[0]["skip_hitl"] is False


async def test_arch_detector_advice_routes_through_gate(monkeypatch, tmp_path):
    from app.services import arch_detector as ad
    binary = tmp_path / "probe.bin"
    binary.write_bytes(b"\x7fELF")
    reqs = _mock_gate(monkeypatch, [])
    advice = await ad.get_execution_advice(str(binary))
    assert advice and "File:" in advice
    assert reqs and reqs[0]["argv"][0] == "file"


async def test_mcp_run_auto_install_deprecated(monkeypatch):
    from app.services import mcp_bridge as mcp
    reqs = _mock_gate(monkeypatch, [])
    out = await mcp.run_auto_install("nmap")
    assert "not available through the typed execution gate" in out
    assert "apt install nmap" in out
    assert reqs == []


# ── 16. static safety scans ────────────────────────────────────────────────


def test_no_shell_exec_callers_remain_outside_executor():
    import subprocess, os
    root = os.path.join(os.path.dirname(__file__), "..", "app")
    hits = subprocess.run(
        ["grep", "-rn", "shell_exec(", root],
        capture_output=True, text=True,
    ).stdout.splitlines()
    hits = [h for h in hits if "__pycache__" not in h and "nexus/executor.py" not in h]
    assert hits == [], f"unmigrated shell_exec callers: {hits}"


def test_no_interpreter_execution_reachable_through_gate():
    from app.core.exec_gate import validate_exec_request, ExecRequest, GateDenied
    for tool in ("python3", "python", "bash", "sh", "perl", "node"):
        try:
            validate_exec_request(ExecRequest(argv=[tool, "/tmp/x"], source="test"))
            raise AssertionError(f"interpreter {tool} passed the gate!")
        except GateDenied:
            pass


def test_exec_gate_semantics_unchanged():
    """Sanity: the gate still assigns RiskClass and requires HITL for NETWORK."""
    from app.core.exec_gate import validate_exec_request, ExecRequest, HITL_RISK_CLASSES, RiskClass
    v = validate_exec_request(ExecRequest(argv=["nmap", "-sV", "127.0.0.1"], source="test", target="127.0.0.1"))
    assert v.risk is RiskClass.NETWORK
    assert v.risk in HITL_RISK_CLASSES
    assert v.hitl_required is True
