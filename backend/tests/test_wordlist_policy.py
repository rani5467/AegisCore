"""Distribution wordlists remain usable through the typed execution gate."""

from app.core.exec_gate import ExecRequest, validate_exec_request
from app.nexus.capabilities import DEFAULT_RUNTIME_WORDLIST, required_resource_status


def test_system_wordlist_is_ready_and_allowed_for_reading():
    ready, reason = required_resource_status("ffuf")
    assert ready, reason
    assert DEFAULT_RUNTIME_WORDLIST == "/usr/share/wordlists/dirb/common.txt"
    result = validate_exec_request(ExecRequest(
        argv=["ffuf", "-w", DEFAULT_RUNTIME_WORDLIST,
              "-u", "http://127.0.0.1:3000/FUZZ"],
        source="test", target="http://127.0.0.1:3000",
    ))
    assert result.tool == "ffuf"
