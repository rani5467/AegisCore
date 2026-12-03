"""P1-E: Typed AI command proposal model.

The AI never controls a free-form shell string; every executable command is
represented as a :class:`CommandProposal` (tool + typed arguments + target +
rationale) which is then validated by the execution gate before any execution
path can run it.
"""
import re
import shlex
from dataclasses import dataclass, field
from typing import List, Optional

from app.core.exec_gate import GateDenied

_SHELL_OPERATOR_RE = re.compile(r"[;&|`$()\n]|&&|\|\|")


@dataclass(frozen=True)
class CommandProposal:
    """A typed, non-shell command proposal produced by an AI planner.

    ``tool`` is the executable name, ``arguments`` are the individual argv
    elements (never a shell command line). ``target`` and ``reason`` are
    metadata for HITL and audit.
    """

    tool: str
    arguments: List[str] = field(default_factory=list)
    target: Optional[str] = None
    reason: str = ""
    source: str = "planner"

    @property
    def argv(self) -> List[str]:
        return [self.tool, *self.arguments]

    @property
    def command_line(self) -> str:
        return shlex.join(self.argv)


def proposal_from_command_string(command: str, *, target: Optional[str] = None,
                                 reason: str = "", source: str = "planner") -> CommandProposal:
    """Convert an AI-generated command string into a typed CommandProposal.

    Rejects any shell operator (``;``, ``&``, ``|``, backticks, ``$()``,
    parentheses, newlines, ``&&``/``||``) outside of quoted strings so the
    string can never reach a shell. Quoted payloads (e.g. JSON bodies, URLs)
    are preserved safely.
    """
    if not command or not command.strip():
        raise GateDenied("Empty command proposed")
    command = command.strip().rstrip("\\")
    # Auto-quote unquoted URLs containing '&' (e.g. query strings in ffuf, curl)
    # so they are parsed as literal arguments rather than shell background operators.
    def _quote_unquoted_url(match):
        u = match.group(0)
        if "&" in u and not any(c in u for c in (";", "|", "`", "$", "(", ")", "\n")):
            return shlex.quote(u)
        return u

    command = re.sub(r'(?<![\'"])(https?://[^\s\'"]+)(?![\'"])', _quote_unquoted_url, command)
    unquoted = re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', '', command)
    if _SHELL_OPERATOR_RE.search(unquoted):
        raise GateDenied("Command proposal contains shell operators (; & | ` $ ( ) newline)")
    try:
        parts = shlex.split(command)
    except ValueError as e:
        msg = str(e).lower()
        if "no closing quotation" in msg or "quotation" in msg:
            if command.count('"') % 2 != 0:
                command += '"'
            elif command.count("'") % 2 != 0:
                command += "'"
            try:
                parts = shlex.split(command)
            except Exception:
                raise GateDenied(f"Command proposal is not parseable: {e}")
        elif "no escaped character" in msg:
            try:
                parts = shlex.split(command.rstrip("\\"))
            except Exception:
                raise GateDenied(f"Command proposal is not parseable: {e}")
        else:
            raise GateDenied(f"Command proposal is not parseable: {e}")
    if not parts:
        raise GateDenied("Empty command proposal")
    return CommandProposal(
        tool=parts[0],
        arguments=parts[1:],
        target=target,
        reason=reason,
        source=source,
    )