"""Regression & contract tests for the root `cyberai` CLI script."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import stat
from importlib.machinery import SourceFileLoader
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

_ROOT_DIR = Path(__file__).resolve().parents[2]
_CLI_PATH = _ROOT_DIR / "cyberai"


def _load_cli():
    loader = SourceFileLoader("cyberai_cli", str(_CLI_PATH))
    spec = importlib.util.spec_from_loader("cyberai_cli", loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_help_commands_match_dispatch_table():
    cli = _load_cli()
    doc = cli.__doc__ or ""
    for name in cli.COMMANDS:
        assert name in doc, f"CLI command '{name}' must be documented in usage help"
    assert "enum4linux" not in doc, "Stale undocumented command must not appear in CLI help"


def test_login_stores_secure_session_and_resolves_tenant(tmp_path, monkeypatch):
    cli = _load_cli()
    session_file = tmp_path / "cfg" / "session.json"
    monkeypatch.setenv("AEGISCORE_SESSION_FILE", str(session_file))
    monkeypatch.setenv("AEGISCORE_CLI_PASSWORD", "StrongTestPass123!")

    requests_seen = []

    def fake_urlopen(req, timeout=30):
        requests_seen.append((req.get_method(), req.full_url, dict(req.header_items()), req.data))
        resp = MagicMock()
        if req.full_url.endswith("/auth/login"):
            payload = {"access_token": "cli-tok-abc", "token_type": "bearer", "role": "admin", "plan": "enterprise"}
        elif req.full_url.endswith("/auth/context"):
            payload = {
                "user": {"username": "operator", "default_org_id": "org-1", "default_ws_id": "ws-2"},
                "organizations": [{"id": "org-1", "name": "Org One", "role": "owner"}],
                "workspaces": [
                    {"id": "ws-1", "organization_id": "org-1", "name": "WS 1", "role": "lead"},
                    {"id": "ws-2", "organization_id": "org-1", "name": "WS 2", "role": "lead"},
                ],
                "active_context": None,
            }
        else:
            payload = {}
        resp.read.return_value = json.dumps(payload).encode("utf-8")
        resp.__enter__ = MagicMock(return_value=resp)
        resp.__exit__ = MagicMock(return_value=None)
        return resp

    with patch("urllib.request.urlopen", side_effect=fake_urlopen):
        cli.cmd_login(["operator"])

    assert session_file.exists()
    mode = stat.S_IMODE(os.stat(session_file).st_mode)
    assert mode == 0o600
    saved = json.loads(session_file.read_text(encoding="utf-8"))
    assert saved["access_token"] == "cli-tok-abc"
    assert saved["organization_id"] == "org-1"
    assert saved["workspace_id"] == "ws-2"

    # Login used OAuth2 form encoding, not JSON
    assert requests_seen[0][2]["Content-type"] == "application/x-www-form-urlencoded"
    assert b"username=operator" in requests_seen[0][3]


def test_authenticated_api_call_forwards_bearer_and_tenant_headers(tmp_path, monkeypatch):
    cli = _load_cli()
    session_file = tmp_path / "session.json"
    session_file.write_text(
        json.dumps({"access_token": "tok-xyz", "organization_id": "org-9", "workspace_id": "ws-4"}),
        encoding="utf-8",
    )
    monkeypatch.setenv("AEGISCORE_SESSION_FILE", str(session_file))

    captured = {}

    def fake_urlopen(req, timeout=30):
        captured["headers"] = {k.lower(): v for k, v in req.header_items()}
        resp = MagicMock()
        resp.read.return_value = json.dumps({"response": "ok", "status": "done"}).encode("utf-8")
        resp.__enter__ = MagicMock(return_value=resp)
        resp.__exit__ = MagicMock(return_value=None)
        return resp

    with patch("urllib.request.urlopen", side_effect=fake_urlopen):
        cli.cmd_chat(["status check"])

    assert captured["headers"]["authorization"] == "Bearer tok-xyz"
    assert captured["headers"]["x-organization-id"] == "org-9"
    assert captured["headers"]["x-workspace-id"] == "ws-4"


def test_logout_removes_session_file(tmp_path, monkeypatch):
    cli = _load_cli()
    session_file = tmp_path / "session.json"
    session_file.write_text("{}", encoding="utf-8")
    monkeypatch.setenv("AEGISCORE_SESSION_FILE", str(session_file))
    cli.cmd_logout([])
    assert not session_file.exists()
