"""P5b — shared call-site adapter for legacy feature services.

Every reachable feature-service execution funnels through the ONE authoritative
boundary:

    ExecRequest -> validate_exec_request -> exec_gate -> RiskClass -> HITL
    -> argv executor -> audit

This module is NOT a second gate / allowlist / verifier / HITL / executor. It is
a thin constructor around :func:`app.core.exec_gate.exec_gate` plus result-shape
normalization so legacy callers (which historically consumed
``ExecutionResult.stdout / .stderr / .return_code``) keep working unchanged.

Deprecation policy (P5b): actions that cannot be expressed as typed argv through
the gate — shell operators, pipes, interpreters, flags outside a ToolSpec —
must NOT be preserved as raw shell strings. They are replaced with a
deterministic, loud ``deprecated_action()`` result that executes nothing and
documents why the path is unavailable.
"""

import time
from typing import Any, Dict, List

from app.core import exec_gate as _gate_module

# Denial / deprecation return code — consistent with the gate's own -2 denial
# convention and the legacy executor's authorization-block convention.
_DENIED = -2


class GatedResult:
    """Result surface compatible with legacy ExecutionResult attributes while
    carrying gate metadata. Denials are loud: stderr carries the reason and
    return_code is -2."""

    def __init__(
        self,
        *,
        command: str = "",
        stdout: str = "",
        stderr: str = "",
        return_code: int = 0,
        execution_time: float = 0.0,
        denied: str = "",
        risk_class: str = "",
        gated: bool = True,
    ) -> None:
        self.command = command
        self.stdout = stdout
        self.stderr = stderr
        self.return_code = return_code
        self.execution_time = execution_time
        self.denied = denied
        self.risk_class = risk_class
        self.gated = gated

    def to_dict(self) -> Dict[str, Any]:
        return {
            "command": self.command,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "return_code": self.return_code,
            "execution_time": self.execution_time,
            "denied": self.denied,
            "risk_class": self.risk_class,
            "gated": self.gated,
        }


async def gated_exec(
    argv: List[str],
    *,
    source: str,
    user: str = "system",
    target: str = "",
    timeout: int = 60,
    reason: str = "",
) -> GatedResult:
    """Run typed argv through the authoritative gate.

    The gate itself decides RiskClass, HITL, audit, and execution. A
    ``GateDenied`` becomes a loud failed result (never a crash, never a bypass).
    """
    command = " ".join(argv)
    start = time.time()
    try:
        result = await _gate_module.exec_gate(
            _gate_module.ExecRequest(
                argv=argv,
                source=source,
                user=user,
                target=target,
                timeout=timeout,
                reason=reason,
            )
        )
        stdout_val = result.get("stdout") or result.get("output", "")
        stderr_val = result.get("stderr") or ("" if result.get("returncode", 0) == 0 else result.get("output", ""))
        return GatedResult(
            command=command,
            stdout=stdout_val,
            stderr=stderr_val,
            return_code=result.get("returncode", -1),
            execution_time=round(time.time() - start, 2),
            risk_class=result.get("risk_class", ""),
            gated=result.get("gated", True),
        )
    except _gate_module.GateDenied as e:
        return GatedResult(
            command=command,
            stderr=f"Gate denial: {e}",
            return_code=_DENIED,
            execution_time=round(time.time() - start, 2),
            denied=str(e),
        )


def deprecated_action(reason: str) -> GatedResult:
    """Deterministic, loud deprecation for an action that cannot be expressed
    as typed argv through the gate. Executes nothing."""
    return GatedResult(
        stderr=f"Action not available through the typed execution gate: {reason}",
        return_code=_DENIED,
        denied=reason,
    )


def static_result(*, stdout: str = "", stderr: str = "", return_code: int = 0) -> GatedResult:
    """Deterministic in-process result for pure knowledge / read-only paths."""
    return GatedResult(stdout=stdout, stderr=stderr, return_code=return_code)
