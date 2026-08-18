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

_SHELL_OPERATOR_RE = re.compile(r"[;&|`$(){}\n]|&&|\|\|")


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
    braces, newlines, ``&&``/``||``) so the string can never reach a shell.
    """
    if not command or not command.strip():
        raise GateDenied("Empty command proposed")
    if _SHELL_OPERATOR_RE.search(command):
        raise GateDenied("Command proposal contains shell operators (; & | ` $ { } newline)")
    try:
        parts = shlex.split(command)
    except ValueError as e:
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