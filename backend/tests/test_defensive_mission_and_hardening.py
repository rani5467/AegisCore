"""Tests for defensive assessment enforcement, target extraction precedence,
bash builtin loop support, SSH/NC hardening, and eliminating OSINT derailment.
"""
import pytest
import asyncio
from app.api.ai import extract_target_from_prompt
from app.nexus.capability_admission import (
    is_defensive_mission,
    _check_tool_suitability,
    CapabilityCandidate,
)
from app.nexus.command_validator import validate_command_before_execution, STATUS_VALID
from app.services.subprocess_runner import build_command, run_subprocess


def test_target_extraction_google_tv_prompt():
    """Verify that a prompt containing 'Current LAN address: 192.168.100.19'
    extracts 192.168.100.19 even when words like 'find' or 'search' appear."""
    prompt = """# AegisCore — Google TV LAN Security and Internet Exposure Assessment
## Mission
Perform an evidence-driven security assessment of my Google TV on my own home network.
Determine what the listening services do, whether they are properly protected, and whether any of them are exposed to the public internet.
This is a defensive assessment of my own device and home router. Do not attempt exploitation, authentication bypass, credential guessing, or changes to device configuration.
## 1. Authorized Scope
Target device: Google TV / Google Cast device
Current LAN address: 192.168.100.19
Known device name: GoogleTV9595
Investigate these TCP ports: 6465, 6466, 6467, 8008, 8009, 8443, 9000, 36245, 38205, 56789, 56790
Search for standard web metadata files that often disclose site structure or hidden directories.
"""
    target = extract_target_from_prompt(prompt, "")
    assert target == "192.168.100.19", f"Expected 192.168.100.19 but got {target}"


def test_target_extraction_osint_prompt():
    """Verify that a pure OSINT query without any IP/host falls back to osint_entity."""
    prompt = "find me in the internet somwane his name is si tayeb toufik from algeria"
    target = extract_target_from_prompt(prompt, "")
    assert target == "osint_entity", f"Expected osint_entity but got {target}"


def test_is_defensive_mission_detection():
    """Verify that defensive scope triggers are detected accurately."""
    defensive_prompt = (
        "This is a defensive assessment of my own device and home router. "
        "Do not launch directory brute-force scans, fuzzers, or exploit modules."
    )
    assert is_defensive_mission(defensive_prompt) is True

    pentest_prompt = "Perform full offensive penetration test against 10.10.10.5 to find SQL injection and RCE."
    assert is_defensive_mission(pentest_prompt) is False


def test_defensive_mission_rejects_fuzzers_and_exploits():
    """In a defensive mission, aggressive tools (ffuf, dirsearch, gobuster, masscan, sqlmap, hydra) must be rejected."""
    class DummyState:
        goal = "Defensive assessment of home router: do not launch directory brute-force scans or fuzzers"

    state = DummyState()

    for offensive_tool in ["ffuf", "dirsearch", "gobuster", "masscan", "sqlmap", "hydra"]:
        cand = CapabilityCandidate(
            tool=offensive_tool,
            argv=[offensive_tool, "-u", "http://192.168.100.19/"],
            target="192.168.100.19",
            method="GET",
            technique="fuzzing",
            capability_id="ROUTE_ENUMERATION",
        )
        issue = _check_tool_suitability(state, cand)
        assert issue is not None, f"Expected {offensive_tool} to be rejected in defensive mode"
        assert "defensive assessment constraints" in issue


def test_rejection_of_network_tools_against_osint_entity():
    """Network scanning tools must be rejected when targeted at osint_entity."""
    class DummyState:
        goal = "Investigate username john_doe"

    state = DummyState()
    for net_tool in ["curl", "nmap", "ffuf", "dirsearch"]:
        cand = CapabilityCandidate(
            tool=net_tool,
            argv=[net_tool, "http://osint_entity/"],
            target="osint_entity",
            method="GET",
            technique="recon",
            capability_id="WEB_RECON",
        )
        issue = _check_tool_suitability(state, cand)
        assert issue is not None
        assert "osint_entity" in issue


def test_browser_observe_rejected_on_non_http_port():
    """browser_observe must be rejected when targeted at binary RPC ports like Google Cast 8009."""
    class DummyState:
        goal = "Inspect Google TV services"

    state = DummyState()
    cand = CapabilityCandidate(
        tool="browser_observe",
        argv=["browser_observe", "http://192.168.100.19:8009"],
        target="http://192.168.100.19:8009",
        method="GET",
        technique="browser_observe",
        capability_id="APPLICATION_IDENTIFICATION",
    )
    issue = _check_tool_suitability(state, cand)
    assert issue is not None
    assert "8009" in issue
    assert "not an HTTP web application" in issue


def test_build_command_bash_loop_wrapping():
    """Commands starting with bash keywords ('for', 'while', 'if') must be wrapped in bash -c."""
    cmd = ["for", "port", "in", "80", "443;", "do", "echo", "$port;", "done"]
    final = build_command(cmd)
    assert final[0] == "/bin/bash"
    assert final[1] == "-c"
    assert "for port in 80 443; do echo $port; done" in final[2]


def test_build_command_ssh_hardening():
    """SSH commands must automatically be injected with -o BatchMode=yes and -o ConnectTimeout=5."""
    cmd = ["ssh", "-o", "StrictHostKeyChecking=no", "kam@192.168.100.1", "uname -a"]
    final = build_command(cmd)
    cmd_str = " ".join(final)
    assert "BatchMode=yes" in cmd_str
    assert "ConnectTimeout=5" in cmd_str


def test_build_command_netcat_hardening():
    """Netcat commands without a wait timeout must automatically be injected with -w 3."""
    cmd = ["nc", "-zv", "192.168.100.19", "8008"]
    final = build_command(cmd)
    assert "-w" in final
    assert "3" in final


@pytest.mark.asyncio
async def test_run_subprocess_bash_loop_execution():
    """Executing a bash loop via run_subprocess must succeed without 'for not installed'."""
    cmd = ["for", "i", "in", "1", "2", "3;", "do", "echo", "$i;", "done"]
    res = await run_subprocess(cmd, timeout=5)
    assert res.get("status") == "success"
    assert "1\n2\n3" in res.get("output", "")


@pytest.mark.asyncio
async def test_run_subprocess_ssh_non_blocking_on_unreachable():
    """SSH against unreachable or key-less host must fail fast without hanging 120s."""
    # Using a 192.0.2.1 TEST-NET address which drops packets
    cmd = ["ssh", "nonexistentuser@192.0.2.1", "uptime"]
    res = await run_subprocess(cmd, timeout=8)
    assert res.get("status") in ("partial", "error", "timeout")
    # Must finish within reasonable time (ConnectTimeout=5 ensures fast exit)
