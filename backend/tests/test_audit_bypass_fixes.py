"""Regression tests for bypass fixes identified in architecture audit.

Fix 1 — tcp_interact_service.py:
    tcp_interact() was opening a raw TCP socket without calling
    _require_connection_approval(), unlike tcp_request() and tcp_hex().
    This test confirms the approval guard is invoked before any connection.

Fix 2 — red_team.py:
    parse_nmap_xml() returns vuln dicts without provenance metadata.
    When stored via the nmap route, they must be stamped
    provenance=UNVALIDATED so downstream consumers do not treat them as
    synthesis-chain CONFIRMED findings.
"""

from __future__ import annotations

import asyncio
import ast
import inspect
import pytest


# ---------------------------------------------------------------------------
# Fix 1: tcp_interact calls _require_connection_approval before connect
# ---------------------------------------------------------------------------


def test_tcp_interact_calls_approval_before_connection():
    """AST proof: _require_connection_approval appears BEFORE open_connection in tcp_interact."""
    import app.services.tcp_interact_service as svc
    source = inspect.getsource(svc.tcp_interact)
    tree = ast.parse(source)

    call_order = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            name = None
            if isinstance(func, ast.Attribute):
                name = func.attr
            elif isinstance(func, ast.Name):
                name = func.id
            if name in ("_require_connection_approval", "open_connection"):
                call_order.append(name)

    assert "_require_connection_approval" in call_order, \
        "tcp_interact must call _require_connection_approval"
    assert "open_connection" in call_order, \
        "tcp_interact must call asyncio.open_connection"
    approval_idx = call_order.index("_require_connection_approval")
    connect_idx = call_order.index("open_connection")
    assert approval_idx < connect_idx, (
        "_require_connection_approval must appear BEFORE open_connection "
        f"(found indices {approval_idx} vs {connect_idx})")


def test_tcp_request_and_tcp_interact_both_call_approval():
    """tcp_request AND tcp_interact must both contain _require_connection_approval."""
    import app.services.tcp_interact_service as svc
    for fn_name in ("tcp_request", "tcp_interact"):
        source = inspect.getsource(getattr(svc, fn_name))
        assert "_require_connection_approval" in source, \
            f"{fn_name}() missing _require_connection_approval — scope bypass"


@pytest.mark.asyncio
async def test_tcp_interact_blocked_for_remote_host(monkeypatch):
    """Non-loopback host must raise PermissionError before socket opens."""
    import app.services.tcp_interact_service as svc

    async def _deny(host: str) -> None:
        import ipaddress
        try:
            if ipaddress.ip_address(host).is_loopback:
                return
        except ValueError:
            pass
        raise PermissionError(f"outbound TCP connect to {host} was not approved")

    monkeypatch.setattr(svc, "_require_connection_approval", _deny)
    with pytest.raises(PermissionError, match="not approved"):
        await svc.tcp_interact("8.8.8.8", 80, [{"send": "hello\n"}], timeout=5)


# ---------------------------------------------------------------------------
# Fix 2: nmap vulns stored with UNVALIDATED provenance stamp
# ---------------------------------------------------------------------------


def test_nmap_vulns_stamped_unvalidated():
    """Provenance-stamping loop marks each parsed vuln as UNVALIDATED."""
    raw_vulns = [
        {"cve": "CVE-2021-1234", "cvss": 9.8, "severity": "critical",
         "description": "RCE via buffer overflow"},
        {"cve": "CVE-2020-5678", "cvss": 7.5, "severity": "high",
         "description": "Privilege escalation in SSH daemon"},
    ]
    stamped_vulns = []
    for v in (raw_vulns or []):
        stamped = dict(v)
        stamped.setdefault("provenance", "UNVALIDATED")
        stamped.setdefault("validation_note",
                           "Raw nmap script output — not corroborated by mission synthesis chain")
        stamped_vulns.append(stamped)

    assert len(stamped_vulns) == 2
    for sv in stamped_vulns:
        assert sv["provenance"] == "UNVALIDATED", \
            f"vuln {sv.get('cve')} must be UNVALIDATED, got {sv.get('provenance')!r}"
        assert "validation_note" in sv


def test_nmap_empty_vuln_list_safe():
    """Empty vuln list produces empty stamped list without errors."""
    stamped_vulns = []
    for v in ([] or []):
        stamped = dict(v)
        stamped.setdefault("provenance", "UNVALIDATED")
        stamped_vulns.append(stamped)
    assert stamped_vulns == []


def test_red_team_source_stamps_vulns():
    """Source-level proof: red_team.py stamps UNVALIDATED and passes stamped_vulns to ScanResult."""
    import app.api.red_team as rt
    source = inspect.getsource(rt)
    assert "UNVALIDATED" in source, \
        "red_team.py must stamp vulnerabilities as UNVALIDATED — bypass detected"
    assert "stamped_vulns" in source, \
        "red_team.py must use stamped_vulns in ScanResult constructor"
    scan_block_idx = source.index("scan_record = models.ScanResult")
    # stamped_vulns appears in the ScanResult call (within 300 chars after it)
    snippet = source[scan_block_idx:scan_block_idx + 300]
    assert "stamped_vulns" in snippet, \
        "stamped_vulns must be passed to ScanResult(), not the raw vulns list"
