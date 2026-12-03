"""Capability registry must not advertise unavailable scanner resources."""

from app.nexus.capabilities import build_capabilities, render_capability_prompt


def test_missing_runtime_wordlist_marks_scanners_unavailable(monkeypatch):
    monkeypatch.setenv("AEGISCORE_WORDLIST_PATH", "/tmp/no-such-aegis-wordlist.txt")
    cap = build_capabilities()["ffuf"]
    assert cap.resource_ready is False
    assert "wordlist unavailable" in cap.unavailable_reason
    assert "ffuf [" not in render_capability_prompt("web enumeration")


def test_existing_runtime_wordlist_makes_scanner_resource_ready(monkeypatch, tmp_path):
    wordlist = tmp_path / "common.txt"
    wordlist.write_text("admin\nlogin\n", encoding="utf-8")
    monkeypatch.setenv("AEGISCORE_WORDLIST_PATH", str(wordlist))
    assert build_capabilities()["ffuf"].resource_ready is True
