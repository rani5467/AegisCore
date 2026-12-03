"""P41-PL — Hard separation of intelligence layers.

This module enforces the architectural invariant called out in the
P41 regression investigation:

    RAW_RESULT
      → EXECUTION_RESULT
      → OBSERVATION
      → HYPOTHESIS
      → VALIDATION_RESULT
      → FINDING

The previous regression violated this ordering at two places:

1. ``ExecutionOutcome`` failures were allowed to set
   ``retryable=True`` even when the failure was structurally non-retryable
   (TOOL_USAGE_ERROR, TOOL_NOT_INSTALLED, TOOL_POLICY_DENIED,
   TOOL_COMPATIBILITY_REJECTED). The planner then retried the same
   command with identical args, never reaching the executor and never
   progressing.

2. ``observe()`` was given the raw tool output (or worse, the LLM's
   interpretation of the raw output) and the result was treated as
   authoritative target intelligence. The intelligence layer then
   produced a "vulnerability finding" from a tool error.

This file owns:

* the canonical failure-class taxonomy (failure_class.py);
* a single ``retryable()`` decision function (so the same rule is used
  in every caller);
* the public ``layer_*`` constants every layer's contract is checked
  against.

No I/O. No execution. Pure functions and enums.
"""
from __future__ import annotations

import enum
from typing import Optional

from app.nexus.execution_outcome import FailureType


# ── Layer ordering (single source of truth) ──────────────────────────────────

class Layer(str, enum.Enum):
    RAW_RESULT = "raw_result"
    EXECUTION_RESULT = "execution_result"
    OBSERVATION = "observation"
    HYPOTHESIS = "hypothesis"
    VALIDATION_RESULT = "validation_result"
    FINDING = "finding"


# Layer precedence rules. A given layer may only feed into a higher
# (later) layer; reverse-flow is a bug. The validator in this module
# asserts every transition matches one of these edges.
#
# P41-PL: a Finding may NEVER be created from an Observation directly
# (the regression that converted "no actionable CVEs" into a CRITICAL
# finding). The path is:
#     observation -> hypothesis -> validation_result -> finding
# OR:
#     observation -> validation_result -> finding
# (when the observation is itself proof-grade, e.g. a captured flag
# token). The hypothesis layer is the mandatory bridge for everything
# else.
_LAYER_GRAPH: dict = {
    Layer.RAW_RESULT: {Layer.EXECUTION_RESULT},
    Layer.EXECUTION_RESULT: {Layer.OBSERVATION},
    Layer.OBSERVATION: {Layer.HYPOTHESIS, Layer.VALIDATION_RESULT},
    Layer.HYPOTHESIS: {Layer.VALIDATION_RESULT},
    Layer.VALIDATION_RESULT: {Layer.FINDING},
    Layer.FINDING: set(),
}


def can_transition(src: Layer, dst: Layer) -> bool:
    """True when ``src -> dst`` is an allowed transition in the layer
    graph. ``src == dst`` is allowed (idempotent updates)."""
    if src == dst:
        return True
    return dst in _LAYER_GRAPH.get(src, set())


# ── Failure class severity (single source of truth) ──────────────────────────

class FailureClassSeverity(str, enum.Enum):
    """Ordered severity of failure classes — anything that is NOT a
    target response is a control-plane failure and must NEVER be
    interpreted as evidence about the target."""
    NON_RETRYABLE = "non_retryable"
    BOUNDED_RETRYABLE = "bounded_retryable"
    RETRYABLE = "retryable"


# Each FailureType maps to (retryable?, severity). The planner uses the
# canonical retryable flag rather than the legacy ``retryable`` field on
# ExecutionOutcome (which the legacy code mis-set to True on usage
# errors). Adding a new FailureType without updating this table is a
# regression risk.
#
# P41-PL: keys are STRINGS, not the FailureType enum, because the
# legacy FailureType has aliases (PROVIDER_ERROR = "TOOL_RUNTIME_ERROR"
# = TOOL_ERROR = TOOL_FAILURE = UNKNOWN_FAILURE). Using the enum as a
# key would collapse those aliases to one entry — a PROVIDER_ERROR
# would inherit the same retryability as a runtime error, which is
# wrong. String keys let us treat every alias independently.
#
# Two useful properties:
#   * The TEST 2 lock-down (TOOL_USAGE_ERROR / TOOL_NOT_INSTALLED /
#     TOOL_RUNTIME_ERROR etc. must NEVER be retryable) holds even when
#     callers pass any of the legacy alias names.
#   * A new FailureType added without updating this table defaults to
#     NON_RETRYABLE (the regression-resistant default).
_FAILURE_CLASS_TABLE: dict = {
    "SUCCESS": (False, FailureClassSeverity.NON_RETRYABLE),
    "TOOL_SUCCESS": (False, FailureClassSeverity.NON_RETRYABLE),
    "TARGET_RESPONSE": (False, FailureClassSeverity.NON_RETRYABLE),
    "TARGET_VALID_RESPONSE": (False, FailureClassSeverity.NON_RETRYABLE),
    "TARGET_CONNECTION_ERROR": (False, FailureClassSeverity.NON_RETRYABLE),
    "TARGET_HTTP_ERROR": (False, FailureClassSeverity.NON_RETRYABLE),
    "TARGET_EMPTY_RESULT": (False, FailureClassSeverity.NON_RETRYABLE),
    "TOOL_USAGE_ERROR": (False, FailureClassSeverity.NON_RETRYABLE),
    "TOOL_NOT_INSTALLED": (False, FailureClassSeverity.NON_RETRYABLE),
    "TOOL_POLICY_DENIED": (False, FailureClassSeverity.NON_RETRYABLE),
    "TOOL_COMPATIBILITY_REJECTED": (False, FailureClassSeverity.NON_RETRYABLE),
    # A runtime error (missing file, network glitch, etc.) is
    # NON-retryable for the SAME command — the legacy planner kept
    # re-proposing ffuf/dirsearch with the same argv against the same
    # missing wordlist, and the "retryable=True" hint on the runtime
    # class was the cause. Different commands (or a later tool that
    # fixes the dependency) may still be attempted; that's a different
    # decision and lives in root_cause.py, not here.
    "TOOL_RUNTIME_ERROR": (False, FailureClassSeverity.NON_RETRYABLE),
    "TARGET_TIMEOUT": (True, FailureClassSeverity.BOUNDED_RETRYABLE),
    "TIMEOUT": (True, FailureClassSeverity.BOUNDED_RETRYABLE),
    # Legacy aliases — kept at their historical semantics. PROVIDER_ERROR
    # and UNKNOWN_FAILURE are the bounded retry classes; everything
    # else is locked non-retryable.
    "INVALID_ARGUMENT": (False, FailureClassSeverity.NON_RETRYABLE),
    "POLICY_DENIED": (False, FailureClassSeverity.NON_RETRYABLE),
    "INVALID_COMMAND": (False, FailureClassSeverity.NON_RETRYABLE),
    "TOOL_ERROR": (False, FailureClassSeverity.NON_RETRYABLE),
    "TOOL_FAILURE": (False, FailureClassSeverity.NON_RETRYABLE),
    "PROVIDER_ERROR": (True, FailureClassSeverity.BOUNDED_RETRYABLE),
    "UNKNOWN_FAILURE": (True, FailureClassSeverity.BOUNDED_RETRYABLE),
    "HITL_TIMEOUT": (False, FailureClassSeverity.NON_RETRYABLE),
    "HITL_REJECTED": (False, FailureClassSeverity.NON_RETRYABLE),
    "TARGET_REFUSED": (False, FailureClassSeverity.NON_RETRYABLE),
    "AUTH_FAILURE": (False, FailureClassSeverity.NON_RETRYABLE),
    "TARGET_FAILURE": (False, FailureClassSeverity.NON_RETRYABLE),
    "SSRF_DENIED": (False, FailureClassSeverity.NON_RETRYABLE),
    "PATH_DENIED": (False, FailureClassSeverity.NON_RETRYABLE),
}


def _lookup(ftype) -> tuple:
    """Resolve a FailureType (or string) to its (retryable, severity)
    entry. Uses the string VALUE of the enum so legacy aliases map
    correctly. Default: (False, NON_RETRYABLE) — a regression-resistant
    fallback that keeps the test suite strict by default."""
    if ftype is None:
        return (False, FailureClassSeverity.NON_RETRYABLE)
    if isinstance(ftype, FailureType):
        key = ftype.value
    elif isinstance(ftype, str):
        key = ftype
    else:
        return (False, FailureClassSeverity.NON_RETRYABLE)
    return _FAILURE_CLASS_TABLE.get(
        key, (False, FailureClassSeverity.NON_RETRYABLE))


def is_retryable(ftype) -> bool:
    """Single source of truth for retryability of a FailureType.

    Returns True only for transient, bounded-retry failures (timeouts,
    provider hiccups). Returns False for ALL usage/installation/policy
    errors — repeating an identical command in those cases is a bug.
    """
    return bool(_lookup(ftype)[0])


def severity_of(ftype) -> FailureClassSeverity:
    """Severity tag for a failure type — used by the planner to decide
    whether a failure can ever become a finding."""
    return _lookup(ftype)[1]


# ── Layer-creation rules (used by planner/observer) ─────────────────────────

# Observation: ONLY target responses (real target behaviour) may create
# target observations. Failure-classified executions NEVER create target
# observations, regardless of what their stdout/stderr looks like.
TARGET_OBSERVATION_ELIGIBLE_FAILURES = frozenset({
    FailureType.SUCCESS,
    FailureType.TARGET_RESPONSE,
    FailureType.TARGET_VALID_RESPONSE,
    FailureType.TARGET_TIMEOUT,        # liveness is observable
    FailureType.TARGET_CONNECTION_ERROR,  # "connection refused" IS observable
    FailureType.TARGET_HTTP_ERROR,
    FailureType.TARGET_EMPTY_RESULT,
    FailureType.TARGET_REFUSED,
    FailureType.AUTH_FAILURE,
    FailureType.TARGET_FAILURE,
})


def can_create_target_observation(ftype) -> bool:
    """True when an execution with this FailureType may produce a target
    observation. A usage error, missing tool, denied policy, or runtime
    error may NEVER produce a target observation — that was the root
    cause of "tool failure -> finding" regressions."""
    if ftype is None:
        return False
    if isinstance(ftype, str):
        try:
            ftype = FailureType(ftype)
        except ValueError:
            return False
    return ftype in TARGET_OBSERVATION_ELIGIBLE_FAILURES


# Findings: ONLY the validation subsystem may create findings.
EVERYONE_ELSE_CAN_CREATE_FINDING: bool = False  # explicit constant


# Hypotheses: can be created from observations OR from
# negative-scan findings, but NEVER from a raw tool output without an
# observation step.
HYPOTHESIS_FROM_RAW_RESULT: bool = False  # explicit constant

# Validation results: can be created from observations OR hypotheses,
# but NEVER from a raw tool output.
VALIDATION_FROM_RAW_RESULT: bool = False  # explicit constant


# INV-3 / Phase 7: an Observation MAY NOT directly become a Finding.
# The single allowed direct paths are:
#   observation -> hypothesis -> validation_result -> finding
#   observation -> validation_result -> finding (proof-grade only)
def observation_can_become_finding_directly(observation: str) -> bool:
    """True when an observation is itself proof-grade AND may bypass
    the hypothesis layer (used by the validator only — never the
    generic observer).

    A normal "Angular detected" / "HTTP 200" / "no CVEs" observation
    MUST go through hypothesis + validation. The validator that
    catches a flag token is the only caller that should rely on
    this short-circuit.
    """
    if not observation:
        return False
    text = observation.strip().lower()
    proof_markers = (
        "captured flag", "validation succeeded: flag",
        "extracted archive key", "rce achieved", "root shell",
        "credentials captured",
    )
    return any(m in text for m in proof_markers)


# ── Layer-transition runtime assertion (for invariants) ─────────────────────

class LayerViolation(RuntimeError):
    """Raised when a code path attempts to violate the layer graph.

    The planner's invariants (P41-PL-13) call :func:`assert_transition`
    after every layer creation so a regression shows up immediately
    instead of producing a wrong finding."""

    def __init__(self, src: Layer, dst: Layer, context: str = ""):
        self.src = src
        self.dst = dst
        self.context = context
        super().__init__(
            f"Layer violation: {src.value} -> {dst.value} ({context})"
        )


def assert_transition(src: Layer, dst: Layer, context: str = "") -> None:
    """Raise :class:`LayerViolation` when ``src -> dst`` is not allowed.

    Soft by default (warns) unless :func:`enable_strict` is called."""
    if can_transition(src, dst):
        return
    if _STRICT:
        raise LayerViolation(src, dst, context)
    # Soft mode: surface via the module logger so unit tests can detect
    # regressions without crashing production paths.
    import logging
    _LOG = logging.getLogger(__name__)
    _LOG.warning("Layer violation (soft): %s -> %s (%s)",
                src.value, dst.value, context)


_STRICT = False


def enable_strict() -> None:
    """Promote :func:`assert_transition` to hard enforcement (raises)."""
    global _STRICT
    _STRICT = True


def disable_strict() -> None:
    global _STRICT
    _STRICT = False