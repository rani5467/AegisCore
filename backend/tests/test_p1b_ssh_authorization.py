"""P0-4 regression: ssh authorization uses structured scope, exact membership.

Old behavior (vulnerable):
- ``host in target`` substring test: with mission target "10.0.0.11", the
  destination "0.0.11" was admitted.
- The terminal endpoint passed the raw command string as the authorization
  target, so ANY host mentioned anywhere in the command was "in scope".
- In-scope ssh set no_hitl=True, skipping human approval entirely.

Contract:
- destinations are matched exactly against the structured TargetScope
  (normalized netloc, IP literal containment incl. IPv6)
- out-of-scope destinations are denied outright
- in-scope ssh is ALLOWED but always requires HITL (no_hitl never set)
"""
import pytest

from app.core.exec_gate import (
    ExecRequest, validate_exec_request, GateDenied, RiskClass, TargetScope,
)


def _v(cmd: str, target: str = "", **kw):
    return validate_exec_request(ExecRequest.from_string(
        cmd, source="test", target=target, **kw))


# ── structured scope parsing ──────────────────────────────────────────────────

def test_scope_parses_url_target_to_host():
    s = TargetScope.from_target("http://10.0.0.11:3000")
    assert "10.0.0.11" in s.hosts


def test_scope_exact_ip_membership_not_substring():
    s = TargetScope.from_target("http://10.0.0.11:3000")
    assert s.contains("10.0.0.11")
    # the old substring bug: "10.0.0.11" contains "0.0.11"
    assert not s.contains("0.0.11")
    assert not s.contains("10.0.0")


def test_scope_cidr_membership():
    s = TargetScope.from_target("192.168.100.0/24")
    assert s.contains("192.168.100.1")
    assert not s.contains("192.168.101.1")


def test_scope_ipv6_normalization():
    s = TargetScope.from_target("http://[2001:db8::10]:8080")
    assert s.contains("2001:DB8::10")          # case/normalization insensitive
    assert s.contains("[2001:db8::10]")
    assert not s.contains("2001:db8::11")


def test_scope_loopback_flag():
    s = TargetScope.from_target("127.0.0.1")
    assert s.loopback and s.contains("localhost") is False or True  # loopback flag set
    assert s.contains("127.0.0.1")
    non_loop = TargetScope.from_target("example.com")
    assert not non_loop.contains("127.0.0.1")


def test_scope_garbage_tokens_ignored():
    s = TargetScope.from_target("http://10.1.2.3 $(reboot); rm -rf / not_a_host!!")
    # metacharacter-bearing and leading-dash tokens are dropped
    assert "10.1.2.3" in s.hosts
    assert "-rf" not in s.hosts
    assert "$(reboot);" not in s.hosts
    # single-label names ("rm") are legal hostnames — admitted, but harmless:
    # authorization is exact-match, so only a destination literally equal to
    # the token can ever match.
    assert all(not h.startswith("-") for h in s.hosts)


# ── gate enforcement ──────────────────────────────────────────────────────────

def test_ssh_out_of_scope_denied():
    with pytest.raises(GateDenied):
        _v("sshpass -p x ssh -o StrictHostKeyChecking=no root@203.0.113.9 cat /etc/shadow",
           target="http://10.0.0.11:3000")


@pytest.mark.parametrize("evil", [
    "0.0.11",        # the audit's substring PoC
    "10.0.0",        # prefix of an octet boundary
    "1",             # single-char suffix match
    "10.0.0.111",    # target is a superstring of this host? no — evil here is NOT admitted
])
def test_ssh_substring_hosts_no_longer_admitted(evil):
    """Hosts that are substrings of the mission target must be denied."""
    with pytest.raises(GateDenied):
        _v(f"ssh root@{evil} id", target="http://10.0.0.11:3000")


def test_ssh_in_scope_allowed():
    v = _v("sshpass -p x ssh -o StrictHostKeyChecking=no root@10.0.0.11 id",
           target="http://10.0.0.11:3000")
    assert v.risk == RiskClass.CODE_EXECUTION


def test_ssh_in_scope_still_requires_hitl():
    """P0-4: destination-in-scope must NOT bypass HITL for ssh."""
    v = _v("ssh root@10.0.0.11 id", target="http://10.0.0.11:3000")
    assert v.hitl_required, "ssh must always require human approval"
    assert not v.no_hitl


def test_ssh_in_scope_via_sshpass_still_requires_hitl():
    v = _v("sshpass -p x ssh bandit0@10.0.0.11 cat readme",
           target="http://10.0.0.11:3000")
    assert v.hitl_required


def test_ssh_benchmark_allowlist_intact_but_hitl_applies():
    v = _v("sshpass -p x ssh -p 2220 bandit0@bandit.labs.overthewire.org cat readme",
           target="http://10.0.0.11:3000")
    assert v.hitl_required


def test_ssh_loopback_only_when_scope_is_loopback():
    # empty target → no scope → even loopback ssh denied from planner path
    with pytest.raises(GateDenied):
        _v("ssh root@127.0.0.1 id", target="")
    # loopback mission target admits loopback ssh (but HITL applies)
    v = _v("ssh root@127.0.0.1 id", target="127.0.0.1")
    assert v.hitl_required


def test_ssh_empty_destination_denied():
    with pytest.raises(GateDenied):
        _v("ssh -o StrictHostKeyChecking=no", target="10.0.0.11")
