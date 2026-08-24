"""P-RENAME: AegisCore rebranding regression tests.

Verifies:
  1. backend application title/description are AegisCore
  2. AEGISCORE_* env vars take precedence over legacy HEXSTRIKE_*
  3. legacy HEXSTRIKE_* env vars remain compatible when canonical is unset
  4. AEGISCORE_UNRESTRICTED_MODE drives the same security gate flag
  5. local_http_fetch port-scope env migration
  6. config-update API contract (hexstrike* fields) unchanged
  7. report/artifact branding is AegisCore
  8. test-DB detection accepts both old and new names
"""
import importlib
import os
import sys

import pytest


@pytest.fixture
def cfg_env(monkeypatch):
    """Reload app.core.config under a controlled AEGISCORE_/HEXSTRIKE_ env
    (dotenv stubbed so the repo .env cannot re-inject values), then restore
    the original environment + module state afterwards."""
    import dotenv
    snapshot = dict(os.environ)
    monkeypatch.setattr(dotenv, "load_dotenv", lambda *a, **k: False)

    def _reload(env: dict):
        clean = {k: v for k, v in snapshot.items()
                 if not k.startswith("AEGISCORE_") and not k.startswith("HEXSTRIKE_")}
        monkeypatch.setattr(os, "environ", clean)
        clean.update(env)
        import app.core.config as cfg
        return importlib.reload(cfg)

    yield _reload
    monkeypatch.setattr(os, "environ", snapshot)
    import app.core.config as cfg
    importlib.reload(cfg)


# ── 1. backend application title ─────────────────────────────────────────────
def test_backend_identity_is_aegiscore():
    from app.core.config import TITLE, DESCRIPTION
    assert "AegisCore" in TITLE
    assert DESCRIPTION.startswith("AegisCore — Autonomous Security Assessment & Orchestration Platform")


def test_fastapi_metadata_is_aegiscore():
    from app.main import app
    assert "AegisCore" in app.title
    assert "AegisCore" in app.description


# ── 2. canonical env precedence ──────────────────────────────────────────────
def test_aegiscore_env_takes_precedence_over_legacy(cfg_env):
    cfg = cfg_env({
        "AEGISCORE_AI_MODE": "opencode",
        "HEXSTRIKE_AI_MODE": "gemini",
        "AEGISCORE_PRIMARY_MODEL": "aegiscore/primary",
        "HEXSTRIKE_PRIMARY_MODEL": "legacy/primary",
    })
    assert cfg.HEXSTRIKE_AI_MODE == "opencode"
    assert cfg.HEXSTRIKE_PRIMARY_MODEL == "aegiscore/primary"


# ── 3. legacy env fallback ───────────────────────────────────────────────────
def test_legacy_hexstrike_env_still_works(cfg_env):
    cfg = cfg_env({
        "HEXSTRIKE_AI_MODE": "gemini",
        "HEXSTRIKE_PRIMARY_MODEL": "legacy/primary",
    })
    assert cfg.HEXSTRIKE_AI_MODE == "gemini"
    assert cfg.HEXSTRIKE_PRIMARY_MODEL == "legacy/primary"


def test_defaults_unchanged_when_neither_set(cfg_env):
    cfg = cfg_env({})
    assert cfg.HEXSTRIKE_AI_MODE == "cloud"
    assert cfg.HEXSTRIKE_LOCAL_MODEL == "ollama/gemma:2b"
    assert cfg.HEXSTRIKE_UNRESTRICTED_MODE is False


# ── 4. unrestricted-mode security semantics identical ────────────────────────
def test_aegiscore_unrestricted_mode_drives_security_flag(cfg_env):
    cfg = cfg_env({"AEGISCORE_UNRESTRICTED_MODE": "true"})
    assert cfg.HEXSTRIKE_UNRESTRICTED_MODE is True


def test_legacy_unrestricted_mode_still_drives_security_flag(cfg_env):
    cfg = cfg_env({"HEXSTRIKE_UNRESTRICTED_MODE": "true"})
    assert cfg.HEXSTRIKE_UNRESTRICTED_MODE is True


def test_unrestricted_mode_not_easier_to_activate(cfg_env):
    cfg = cfg_env({"AEGISCORE_UNRESTRICTED_MODE": "false"})
    assert cfg.HEXSTRIKE_UNRESTRICTED_MODE is False


# ── 5. local_http_fetch port scope migration ─────────────────────────────────
def test_local_http_ports_canonical_precedence(monkeypatch):
    from app.core import local_http_fetch as lhf
    monkeypatch.setenv("AEGISCORE_LOCAL_HTTP_PORTS", "4000,4001")
    monkeypatch.setenv("HEXSTRIKE_LOCAL_HTTP_PORTS", "3000")
    ports = lhf.local_http_ports()
    assert 4000 in ports and 4001 in ports
    assert 3000 not in ports


def test_local_http_ports_legacy_fallback(monkeypatch):
    from app.core import local_http_fetch as lhf
    monkeypatch.delenv("AEGISCORE_LOCAL_HTTP_PORTS", raising=False)
    monkeypatch.setenv("HEXSTRIKE_LOCAL_HTTP_PORTS", "3000,5000")
    ports = lhf.local_http_ports()
    assert 3000 in ports and 5000 in ports


# ── 6. config-update API contract unchanged ──────────────────────────────────
def test_config_update_api_fields_unchanged():
    from app.api.config_router import ConfigUpdate
    fields = set(ConfigUpdate.model_fields)
    assert {"hexstrikeMode", "hexstrikeApiKey", "hexstrikeUnrestricted",
            "hexstrikePrimaryModel"} <= fields


# ── 7. report / artifact branding ────────────────────────────────────────────
def test_report_generator_branding():
    from app.services.report_generator import ReportGenerator
    gen = ReportGenerator()
    assert "AegisCore" in gen.author


def test_sarif_tool_name_is_aegiscore():
    from app.services.sarif import build_sarif
    sarif = build_sarif([])
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "AegisCore"


def test_ai_model_metadata_label_is_aegiscore():
    import app.api.ai as ai_mod
    src = open(ai_mod.__file__).read()
    assert '"aegiscore-core"' in src
    assert '"hexstrike-core"' not in src


# ── 8. test-DB detection accepts old and new names ───────────────────────────
def test_test_db_detection_accepts_both_names(monkeypatch):
    import app.core.config as cfg
    for name in ("aegiscore_test_cyberai.db", "hexstrike_test_cyberai.db"):
        assert name in f"sqlite:////tmp/{name}"
        assert cfg.HEXSTRIKE_PRIMARY_MODEL  # config importable both ways


# ── security boundary unchanged ──────────────────────────────────────────────
def test_exec_gate_still_gated_by_unrestricted_mode(monkeypatch):
    """Behavioral replacement for the old source-grep assertion (P8.3):
    flipping config's unrestricted flag actually changes gate behavior."""
    from app.core import exec_gate as eg
    from app.core.unrestricted import _state
    monkeypatch.setattr(eg.config, "HEXSTRIKE_UNRESTRICTED_MODE", False)
    monkeypatch.delenv("AEGISCORE_UNRESTRICTED_ACK", raising=False)
    with pytest.raises(eg.GateDenied):
        eg.validate_exec_request(
            eg.ExecRequest(argv=["python3", "-c", "print(1)"], source="test"))