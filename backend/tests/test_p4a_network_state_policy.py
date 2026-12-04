"""P4-A regressions: state-changing ip/iw/iwconfig commands must be
NETWORK (or PRIVILEGED) and require HITL — never SAFE_READ, never executed
without approval. Read-only variants stay SAFE_READ.
"""
import pytest

from app.core.exec_gate import (
    ExecRequest,
    GateDenied,
    RiskClass,
    validate_exec_request,
)

STATE_CHANGING = [
    "ip link set wlan0 down",
    "ip link set wlan0 up",
    "ip link set dev wlan0 down",
    "ip link set wlan0 mtu 1400",
    "ip link add veth0 type dummy",
    "ip link del veth0",
    "ip addr add 192.168.1.5/24 dev eth0",
    "ip addr del 192.168.1.5/24 dev eth0",
    "ip addr flush dev eth0",
    "ip route add 10.0.0.0/8 via 192.168.1.1",
    "ip route del 10.0.0.0/8",
    "ip route change 10.0.0.0/8 via 192.168.1.2",
    "ip route replace 10.0.0.0/8 via 192.168.1.2",
    "ip route flush table main",
    "ip neigh add 10.0.0.1 lladdr 00:11:22:33:44:55 dev eth0",
    "ip neigh del 10.0.0.1 dev eth0",
    "ip maddr add 01:00:5e:00:00:01 dev eth0",
    "iw dev wlan0 set channel 40",
    "iw dev wlan0 set essid TESTNET",
    "iw dev wlan0 set power_save on",
    "iw dev wlan0 set type monitor",
    "iwconfig wlan0 essid TESTNET",
    "iwconfig wlan0 mode monitor",
    "iwconfig wlan0 channel 40",
    "iwconfig wlan0 rate 11M",
]

READ_ONLY = [
    "ip addr show",
    "ip addr",
    "ip link show",
    "ip link",
    "ip route show",
    "ip route",
    "ip neigh show",
    "ip neigh",
    "ip maddr show",
    "ip link show wlan0",
    "ip addr show eth0",
    "iw dev wlan0 link",
    "iw dev wlan0 info",
    "iw list",
    "iw phy phy0 info",
    "iwconfig wlan0",
    "iwlist wlan0 scan",
    "iwgetid wlan0",
]


@pytest.mark.parametrize("cmd", STATE_CHANGING)
def test_state_changing_commands_require_hitl(cmd, monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name, *a, **kw: f"/usr/bin/{name}")
    v = validate_exec_request(ExecRequest(
        argv=cmd.split(), user="u", source="test", target="localhost", reason="t"))
    assert v.risk in (RiskClass.NETWORK, RiskClass.PRIVILEGED), cmd
    assert v.hitl_required, f"{cmd} must require HITL"


@pytest.mark.parametrize("cmd", READ_ONLY)
def test_read_only_commands_stay_safe(cmd, monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name, *a, **kw: f"/usr/bin/{name}")
    v = validate_exec_request(ExecRequest(
        argv=cmd.split(), user="u", source="test", target="localhost", reason="t"))
    assert v.risk == RiskClass.SAFE_READ, cmd
    assert not v.hitl_required, cmd


def _deny_all(*a, **kw):
    """Approval store that always denies — tests must never wait on humans."""
    import asyncio
    fut = asyncio.get_event_loop().create_future()
    fut.set_result(False)
    return fut


@pytest.mark.parametrize("cmd", STATE_CHANGING)
def test_state_changing_never_executes_without_approval(cmd, monkeypatch):
    """Gate-level check: exec_gate must refuse without HITL approval."""
    import asyncio
    from app.core.exec_gate import exec_gate, GateDenied

    monkeypatch.setattr("shutil.which", lambda name, *a, **kw: f"/usr/bin/{name}")
    from app.nexus.enterprise.gate import approval_store as _store
    monkeypatch.setattr(_store, "request_approval", _deny_all)

    async def _run():
        try:
            await exec_gate(ExecRequest(
                argv=cmd.split(), user="u", source="test", target="localhost", reason="t"),
                skip_hitl=False)
            return "EXECUTED"
        except GateDenied as e:
            return f"DENIED: {str(e)[:60]}"
        except Exception as e:
            return f"ERROR: {type(e).__name__}: {str(e)[:60]}"

    outcome = asyncio.new_event_loop().run_until_complete(_run())
    assert outcome.startswith("DENIED: Execution denied: HITL approval not granted"), (cmd, outcome)


def test_read_only_commands_pass_gate_without_hitl():
    import asyncio
    from app.core.exec_gate import exec_gate, GateDenied

    async def _run():
        try:
            r = await exec_gate(ExecRequest(
                argv=["ip", "addr", "show"], user="u", source="test",
                target="localhost", reason="t"), skip_hitl=False)
            return f"PASS:{r.get('status')}"
        except GateDenied as e:
            return f"DENIED: {str(e)[:60]}"

    outcome = asyncio.new_event_loop().run_until_complete(_run())
    assert outcome in ("PASS:success", "PASS:partial"), outcome