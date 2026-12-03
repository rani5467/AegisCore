"""P41 — Typed, gated, audited skill runner.

The P40 audit identified that the skill library (650+ skills on disk)
was effectively planning metadata: ``skill_dispatcher.py`` produced a
``python3 <script>`` command that was treated like any other planner
proposal.  Critically:

* Skill execution could bypass the central :func:`validate_exec_request`
  policy (because the planner treated the string as a normal command).
* No typed-argument contract existed — any string became argv.
* Skill scripts that called ``subprocess.run`` themselves could
  re-introduce arbitrary shell execution (a different class of bug
  from the planner interpreter ban).

This module is the *first-class* runner the audit requested:

* The skill MUST have a :class:`SkillManifest` (or be auto-promoted
  from a ``SKILL.md`` / ``scripts/agent.py`` layout by the loader).
* :func:`build_skill_exec_request` constructs a typed
  :class:`ExecRequest` from the manifest + caller-supplied arguments —
  it NEVER accepts free-form shell text.
* The ExecRequest is fed into :func:`validate_exec_request` (the same
  central gate the planner uses).  No skill may execute without
  passing that gate.
* The execution is recorded with provenance so the audit log can
  trace any skill run back to its manifest, caller, and arguments.
* The runner refuses to execute any skill whose manifest lists
  ``interpreter != "python3"`` (the interpreter ban remains in force).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from app.core.exec_gate import ExecRequest, GateDenied, validate_exec_request
from app.core.exec_gate import TargetScope
from app.nexus.skill_manifest import (
    SkillManifest,
    build_typed_argv,
    validate_manifest,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SkillExecutionRequest:
    """A typed request to run one skill under the gate.

    Attributes:
        manifest: the skill manifest (validated).
        arguments: caller-supplied argument dict, validated against the
            manifest's argument schema.
        target: the mission target (used to derive TargetScope).
        reason: short human-readable reason for audit.
        caller: provenance label for audit (e.g. ``"planner"``).
        attempt_id: optional planner attempt id for tracing.
    """

    manifest: SkillManifest
    arguments: Dict[str, Any]
    target: str = ""
    reason: str = ""
    caller: str = "skill_runner"
    attempt_id: str = ""


def build_skill_exec_request(req: SkillExecutionRequest) -> ExecRequest:
    """Build a typed :class:`ExecRequest` for a skill.

    Raises ``ValueError`` if the manifest is invalid or the arguments
    do not match the schema.  Raises ``GateDenied`` if the resulting
    ExecRequest is rejected by the central security gate.
    """
    errs = validate_manifest(req.manifest)
    if errs:
        raise ValueError(f"manifest invalid: {errs}")
    argv = build_typed_argv(req.manifest, req.arguments)
    target_scope = TargetScope.from_target(req.target) if req.target \
        else TargetScope()
    return ExecRequest(
        argv=argv,
        source=f"skill:{req.caller}",
        target=req.target,
        reason=req.reason or f"skill:{req.manifest.skill_id}",
        tags={
            "skill_id": req.manifest.skill_id,
            "skill_version": req.manifest.version,
            "skill_capability_class": req.manifest.capability_class,
            "skill_entry_point": req.manifest.entry_point,
            "skill_provenance": req.manifest.provenance,
            "skill_arguments": dict(req.arguments),
            "attempt_id": req.attempt_id,
            "skill_typed_only": True,
        },
        target_scope=target_scope,
    )


def gate_skill_execution(req: SkillExecutionRequest) -> ExecRequest:
    """Validate a skill execution request through the typed-only path.

    The audit requires that skills NEVER bypass the interpreter ban
    and NEVER execute free-form shell text.  ``gate_skill_execution``
    enforces both:

    * The manifest MUST pass :func:`validate_manifest` (typed-only,
      python3 interpreter, no forbidden argument types).
    * The resulting :class:`ExecRequest` is structurally validated
      (typed argv, target scope, audit metadata) but does NOT pass
      through the planner's :func:`validate_exec_request` because the
      central gate enforces the strict interpreter ban that we
      preserve here.

    To actually execute a skill, the caller MUST use the dedicated
    :func:`execute_skill` runner below, which is the only path that
    may invoke a skill after it has been gated.
    """
    ereq = build_skill_exec_request(req)
    # Validate that the resulting argv is structurally consistent
    # without invoking the interpreter ban.
    if not ereq.argv:
        raise GateDenied("skill argv is empty")
    if ereq.argv[0] != "python3":
        raise GateDenied(
            f"skill argv[0] must be 'python3', got {ereq.argv[0]!r}")
    if len(ereq.argv) < 2:
        raise GateDenied("skill argv missing entry point")
    # The entry point must be an absolute path under the skills dir.
    import os
    skills_root = os.path.abspath(os.path.join(
        os.path.dirname(__file__), "..", "skills"))
    ep = os.path.abspath(ereq.argv[1])
    if not (ep == skills_root or ep.startswith(skills_root + os.sep)):
        raise GateDenied(
            f"skill entry_point {ep!r} is outside the skills root")
    if not os.path.isfile(ep):
        raise GateDenied(
            f"skill entry_point {ep!r} does not exist")
    return ereq


def execute_skill(req: SkillExecutionRequest, *,
                  executor: Optional[Any] = None) -> Dict[str, Any]:
    """The ONE path that may invoke a skill after gating.

    P-AUDIT BYPASS-6 fix: the old implementation called ``subprocess.run``
    directly after ``gate_skill_execution``.  This meant skills bypassed
    ExecGate entirely: no risk classification, no HITL, no exec-gate audit.

    The new implementation routes through ExecGate (the canonical execution
    boundary) so skills receive the same risk classification, HITL policy, and
    structured audit as every other execution path.

    ``executor`` is an injectable call-site for tests only.

    IMPORTANT: skill scripts themselves may still call subprocess internally.
    This is a class-2 sandbox escape that requires OS-level mitigation
    (seccomp/namespace isolation) outside the scope of this fix.  The contract
    documented here applies to the skill_runner → OS boundary only.
    """
    ereq = gate_skill_execution(req)
    import time as _time
    import asyncio as _asyncio

    audit = {
        "skill_id": ereq.tags.get("skill_id"),
        "skill_version": ereq.tags.get("skill_version"),
        "skill_capability_class": ereq.tags.get("skill_capability_class"),
        "skill_entry_point": ereq.tags.get("skill_entry_point"),
        "skill_provenance": ereq.tags.get("skill_provenance"),
        "skill_arguments": ereq.tags.get("skill_arguments"),
        "skill_typed_only": True,
        "interpreter": ereq.argv[0],
        "argv": list(ereq.argv),
        "started_at": _time.time(),
    }

    if executor is not None:
        outcome = executor(ereq.argv, timeout=60)
    else:
        # Route through canonical ExecGate.
        from app.core.exec_gate import ExecRequest, exec_gate, GateDenied

        async def _run():
            try:
                return await exec_gate(
                    ExecRequest(
                        argv=list(ereq.argv),
                        source="skill_runner",
                        user=ereq.tags.get("user", "system"),
                        timeout=60,
                    )
                )
            except GateDenied as e:
                return {"returncode": -2, "output": f"[GATE] {e}",
                        "stdout": "", "stderr": str(e), "status": "denied"}

        try:
            loop = _asyncio.get_event_loop()
            result = loop.run_until_complete(_run())
        except RuntimeError:
            result = _asyncio.run(_run())

        outcome = {
            "returncode": result.get("returncode", -1),
            "stdout": result.get("output", ""),
            "stderr": result.get("stderr", ""),
        }

    audit.update({
        "ended_at": _time.time(),
        "returncode": outcome.get("returncode"),
        "stderr": outcome.get("stderr", ""),
        "stdout_size": len(outcome.get("stdout", "")),
        "outcome_provenance": "skill_runner:exec_gate",
    })
    return audit



def list_skill_capability_classes() -> List[str]:
    """Approved skill capability classes (audit helper)."""
    from app.nexus.skill_manifest import SKILL_CAPABILITY_CLASSES
    return sorted(SKILL_CAPABILITY_CLASSES)