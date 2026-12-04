"""P3 regressions: ip/iw state-change risk, TOOL_SPEC argument shapes,
version/help flags, NEXUS model-queue provider gating, plan_source metadata."""
import pytest

from app.core.exec_gate import (
    ExecRequest,
    GateDenied,
    RiskClass,
    validate_exec_request,
)


@pytest.fixture(autouse=True)
def _mock_which(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name, *a, **kw: f"/usr/bin/{name}")


def _v(argv: str):
    return validate_exec_request(
        ExecRequest(user="audit", source="test", argv=argv.split(), target=argv)
    )


# P3 task 1: ip/iw state-changing operations => NETWORK + HITL

@pytest.mark.parametrize("cmd", [
    "ip link set wlan0 down",
    "ip link set wlan0 up",
    "ip addr add 10.99.0.1/24 dev lo",
    "ip addr del 10.99.0.1/24 dev lo",
    "ip route add 10.99.0.0/24 via 127.0.0.1",
    "ip route del 10.99.0.0/24",
    "ip link set dev docker0 down",
    "ip neigh flush all",
])
def test_ip_state_change_is_network_hitl(cmd):
    v = _v(cmd)
    assert v.risk == RiskClass.NETWORK
    assert v.hitl_required is True


@pytest.mark.parametrize("cmd", [
    "ip addr show",
    "ip addr show dev lo",
    "ip link show",
    "ip route show",
    "ip neigh show",
])
def test_ip_read_only_stays_safe_read(cmd):
    v = _v(cmd)
    assert v.risk == RiskClass.SAFE_READ
    assert v.hitl_required is False


@pytest.mark.parametrize("cmd", [
    "iw dev wlan0 set type monitor",
    "iw dev wlan0 set type managed",
    "iw dev wlan0 set channel 6",
    "iw reg set US",
])
def test_iw_state_change_is_network_hitl(cmd):
    v = _v(cmd)
    assert v.risk == RiskClass.NETWORK
    assert v.hitl_required is True


@pytest.mark.parametrize("cmd", [
    "iw dev wlan0 scan",
    "iw dev wlan0 link",
    "iw list",
    "iw phy phy0 info",
])
def test_iw_read_only_stays_safe_read(cmd):
    v = _v(cmd)
    assert v.risk == RiskClass.SAFE_READ
    assert v.hitl_required is False


# P3 task 3: TOOL_SPEC argument shapes

@pytest.mark.parametrize("cmd", [
    "nmap -sT -p 8000 127.0.0.1",
    "nmap -p 8000 127.0.0.1",
    "nmap -p 1-1000 127.0.0.1",
    "nmap -T4 -sT 127.0.0.1",
    "nmap -sV -p 80,443 127.0.0.1",
    "ping -c 1 127.0.0.1",
    "ping -c 3 -W 1 127.0.0.1",
    "head -n 2 /tmp/x",
    "tail -n 1 /tmp/x",
    "tail -f /tmp/x",
])
def test_common_argument_shapes_valid(cmd):
    v = _v(cmd)
    assert v.tool in ("nmap", "ping", "head", "tail")


@pytest.mark.parametrize("cmd", [
    "medusa -h 127.0.0.1 -u root -P /tmp/pw.txt -M ssh",
    "medusa -h 127.0.0.1 -u root -p toor -M ssh -t 4",
    "aireplay-ng -0 10 -a AA:BB:CC:DD:EE:FF wlan0",
    "aireplay-ng -3 -b AA:BB:CC:DD:EE:FF wlan0",
    "whatweb -a 3 http://127.0.0.1:8000",
    "whatweb http://127.0.0.1:8000",
    "curl -iv http://example.com/",
    "curl -sS -L http://example.com/",
])
def test_medusa_aireplay_valid_shapes(cmd):
    v = _v(cmd)
    assert v.risk == RiskClass.NETWORK
    assert v.hitl_required is True
    assert v.tool in ("medusa", "aireplay-ng", "whatweb", "curl")


@pytest.mark.parametrize("cmd", [
    "nmap -p 8000 127.0.0.1 10.0.0.1",
])
def test_nmap_extra_positional_still_rejected(cmd):
    with pytest.raises(GateDenied):
        _v(cmd)


# P3 task 4: version/help flags allowed where appropriate

@pytest.mark.parametrize("cmd", [
    "curl --version", "curl -V", "curl -h",
    "wget --version", "wget -V", "wget -h", "wget -qO- https://example.com/",
    "nmap --version", "nmap -V", "nmap -h", "nmap --help",
    "nikto -Version",
    "ffuf -V",
    "hydra -h",
    "tshark --version",
    "socat -V", "socat -h",
    "ncat --version",
    "searchsploit --version", "searchsploit -h",
    "sqlmap -h", "sqlmap --version",
    "bettercap --version", "bettercap -h",
    "dalfox --version", "dalfox --help",
])
def test_version_help_flags_valid(cmd):
    v = _v(cmd)
    assert v.risk in (RiskClass.SAFE_READ, RiskClass.NETWORK,
                      RiskClass.PRIVILEGED)


# P3 task 5: model queue provider gating

from app.services import local_gemma_agent as lga  # noqa: E402


def test_provider_gating_uses_key_presence(monkeypatch):
    monkeypatch.setattr("app.core.config.GEMINI_API_KEY", "test-key")
    monkeypatch.setattr("app.core.config.HEXSTRIKE_CLOUD_API_KEY", "")
    monkeypatch.setattr("app.core.config.DEEPSEEK_API_KEY", "")
    monkeypatch.setattr("app.core.config.ANTHROPIC_API_KEY", "")
    monkeypatch.setattr("app.core.config.XAI_API_KEY", "")
    assert lga._provider_ok("gemini/gemini-3.5-flash") is True
    assert lga._provider_ok("openrouter/auto") is False
    assert lga._provider_ok("deepseek/deepseek-chat") is False
    assert lga._provider_ok("anthropic/claude-3-haiku-20240307") is False
    assert lga._provider_ok("xai/grok-2-1212") is False


# P3 task 7: planner surfaces plan_source / ai_error metadata

def test_mission_state_has_plan_metadata():
    from app.nexus.models import MissionState
    st = MissionState(goal="x", target="127.0.0.1")
    assert st.plan_source == "ai"
    assert st.model_used == ""
    assert st.ai_error == ""