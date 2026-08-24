"""P1-F / F-L: authenticated identity propagation into MCP tool calls.

The MCP bridge previously hardcoded ``user="mcp"`` on every gated execution —
the audit trail could not say WHO ran a command. The HTTP middleware already
validates the JWT before any /mcp request is dispatched; it now records the
authenticated principal in a ContextVar that flows into the async tool-call
task, where :func:`current_user_name` reads it.
"""
from __future__ import annotations

from contextvars import ContextVar

_current_user: ContextVar[str] = ContextVar("aegiscore_mcp_user", default="")


def set_current_user(username: str) -> None:
    _current_user.set(username or "")


def current_user_name() -> str:
    """Authenticated principal for the in-flight request, else a name that
    makes unauthenticated use explicit in the audit trail."""
    return _current_user.get() or "mcp-unauthenticated"
