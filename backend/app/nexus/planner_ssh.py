"""NEXUS planner utility helpers for command normalization, JSON extraction, and SSH credentials.

Extracted from ``app.nexus.planner`` for modularity; public names remain
re-exported from ``app.nexus.planner`` for backward compatibility.
"""
from __future__ import annotations

import os
import re
from typing import List

from app.nexus.models import MissionState, MissionStep

_SSHPASS_PLACEHOLDERS = (
    "None", "<PASSWORD>", "YOUR_PASSWORD", "PASSWORD", "password", "CHANGE_ME",
)
_PASSWORD_EXTRACT_RE = re.compile(
    r"[Pp]assword[^\n]{0,80}?(?:is|:|=)\s+([A-Za-z0-9]{8,64})"
)
_SSHPASS_P_VALUE_RE = re.compile(r"(sshpass\s+-p\s+)(['\"]?)([^\s'\"]+)(\2)")


def normalize_local_http_fetch_command(command: str) -> str:
    """Normalize common model syntax variations for local_http_fetch into standard URL form."""
    if not command or "local_http_fetch" not in command:
        return command
    command = re.sub(r"`+", "", command).strip()
    parts = command.split()
    if not parts or parts[0] != "local_http_fetch":
        return command
    # Form: local_http_fetch <host> <port> <path>
    if len(parts) >= 4 and not parts[1].startswith("-") and not parts[1].startswith("http"):
        host, port, path = parts[1], parts[2], parts[3]
        if port.isdigit() and (path.startswith("/") or path == "/"):
            rest = " ".join(parts[4:])
            return f"local_http_fetch http://{host}:{port}{path}" + (f" {rest}" if rest else "")
    # Form: local_http_fetch <host:port/path>
    elif len(parts) >= 2 and not parts[1].startswith("-") and not parts[1].startswith("http"):
        tok = parts[1]
        if ":" in tok or tok.startswith("localhost") or tok.startswith("127."):
            rest = " ".join(parts[2:])
            return f"local_http_fetch http://{tok}" + (f" {rest}" if rest else "")
    return command


def extract_json(text: str) -> str:
    """Robustly extract the first JSON object from a string."""
    if not text:
        return ""
    text = text.strip()
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1:
        return text[start : end + 1]
    return text


def _extract_ssh_password_candidates(text: str) -> List[str]:
    """Deterministic credential candidates from observed mission text."""
    if not text:
        return []
    return list(dict.fromkeys(_PASSWORD_EXTRACT_RE.findall(text)))


def _rewrite_unobtained_sshpass_password(step: MissionStep, state: MissionState) -> None:
    """Rewrite placeholder or unobtained passwords in sshpass commands with available credentials."""
    if not step or not step.command or "sshpass" not in step.command:
        return
    m = _SSHPASS_P_VALUE_RE.search(step.command)
    if not m:
        return
    current = (m.group(3) or "").strip("'\"")
    goal_lower = (state.goal or "").lower()
    observed = "\n".join([s.output or "" for s in state.steps] + list(state.evidence))

    ssh_pass = os.environ.get("AEGISCORE_FALLBACK_SSH_PASS") or os.environ.get("HEXSTRIKE_FALLBACK_SSH_PASS")
    if (not current or current in _SSHPASS_PLACEHOLDERS) and ssh_pass:
        step.command = _SSHPASS_P_VALUE_RE.sub(
            lambda mm: f"{mm.group(1)}{mm.group(2)}{ssh_pass}{mm.group(4)}",
            step.command,
        )
        return

    candidates = _extract_ssh_password_candidates(observed)
    if not candidates:
        return
    if current.lower() in goal_lower:
        return
    if current in observed and current.lower() != candidates[0].lower():
        return
    step.command = _SSHPASS_P_VALUE_RE.sub(
        lambda mm: f"{mm.group(1)}{mm.group(2)}{candidates[0]}{mm.group(4)}",
        step.command,
    )


def _redact_sshpass_passwords(text: str) -> str:
    """Scrub raw passwords from sshpass command strings for model prompts, logs, and callbacks."""
    from app.core.secret_redaction import redact_sshpass_commands
    return redact_sshpass_commands(text)
