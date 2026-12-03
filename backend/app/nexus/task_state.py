"""RULE 7 / RULE 8 — persistent semantic task state and outcome-aware retry.

The planner uses a bounded mission-level ledger of task records so
"already attempted" work is NOT re-enqueued blindly. Each record is
keyed by the canonical semantic dedup key (see :mod:`semantic_task_identity`)
and carries the typed outcome class of the last attempt; the planner
consults this ledger before enqueueing.

This module is the legacy shim kept for back-compat — the new code path
uses :class:`app.nexus.semantic_task_identity.SemanticTaskLedger` for
deduplication and :mod:`app.nexus.outcome_taxonomy` for the strict
outcome classification. The helpers here remain available for tests
and external callers.

Outcome classes (RULE 8):

    SUCCESS / TARGET_RESPONSE
    NEGATIVE               — target refusal recorded as evidence
    TARGET_REFUSED
    TARGET_TIMEOUT
    TOOL_USAGE_ERROR
    TOOL_NOT_INSTALLED
    TOOL_POLICY_DENIED     — never blindly retried
    TOOL_RUNTIME_ERROR     — bounded retry
    BLOCKED
    ABANDONED
    CONTENT_TYPE_MISMATCH  — representation mismatch (NEW)
    TARGET_NOT_FOUND       — 404 (NEW)
    RESPONSE_FORMAT_MISMATCH (NEW)
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Optional

from app.nexus.execution_outcome import ExecutionOutcome, FailureType
from app.nexus.outcome_taxonomy import (
    OutcomeClass,
    classify_outcome_strict,
    retry_budget_for,
)


class TaskOutcomeClass(str, Enum):
    SUCCESS = "success"
    NEGATIVE = "negative"
    TARGET_REFUSED = "target_refused"
    TARGET_RESPONSE = "target_response"
    TOOL_TIMEOUT = "tool_timeout"
    TOOL_USAGE_ERROR = "tool_usage_error"
    TOOL_NOT_INSTALLED = "tool_not_installed"
    TOOL_RUNTIME_ERROR = "tool_runtime_error"
    TOOL_POLICY_DENIED = "tool_policy_denied"
    BLOCKED = "blocked"
    ABANDONED = "abandoned"
    CONTENT_TYPE_MISMATCH = "content_type_mismatch"
    RESPONSE_FORMAT_MISMATCH = "response_format_mismatch"
    TARGET_NOT_FOUND = "target_not_found"
    UNKNOWN = "unknown"


# Bounded retry policy — sourced from outcome_taxonomy.RETRY_POLICY but
# kept here for back-compat with tests/serialization that import this
# dict directly.
DEFAULT_RETRY_POLICY: Dict[str, Any] = {
    k: dict(v) for k, v in [
        ("TARGET_RESPONSE", {"max_attempts": 0, "retry": False, "note": "already done"}),
        ("TARGET_REFUSED", {"max_attempts": 1, "retry": True, "note": "treat as evidence"}),
        ("TOOL_TIMEOUT", {"max_attempts": 2, "retry": True, "note": "reduce scope"}),
        ("TOOL_USAGE_ERROR", {"max_attempts": 2, "retry": True, "note": "repair invocation"}),
        ("TOOL_NOT_INSTALLED", {"max_attempts": 1, "retry": True, "note": "select alternate"}),
        ("TOOL_RUNTIME_ERROR", {"max_attempts": 2, "retry": True, "note": "bounded retry"}),
        ("TOOL_POLICY_DENIED", {"max_attempts": 1, "retry": False, "note": "policy denial"}),
        ("BLOCKED", {"max_attempts": 1, "retry": False, "note": "policy denial"}),
        ("SUCCESS", {"max_attempts": 0, "retry": False, "note": "already done"}),
        ("NEGATIVE", {"max_attempts": 1, "retry": True, "note": "record evidence"}),
        ("ABANDONED", {"max_attempts": 0, "retry": False, "note": "validation abandoned"}),
        ("CONTENT_TYPE_MISMATCH", {"max_attempts": 1, "retry": True,
                                    "note": "representation mismatch"}),
        ("RESPONSE_FORMAT_MISMATCH", {"max_attempts": 1, "retry": True,
                                       "note": "format mismatch"}),
        ("TARGET_NOT_FOUND", {"max_attempts": 1, "retry": True,
                              "note": "endpoint absent; planner may probe alt"}),
        ("UNKNOWN", {"max_attempts": 1, "retry": False, "note": "never blindly retry"}),
    ]
}


def _failure_type_to_outcome_class(ftype: Any, *,
                                    success: bool) -> TaskOutcomeClass:
    """Map an ExecutionOutcome / FailureType to a TaskOutcomeClass.

    Uses the strict post-fix taxonomy via :func:`classify_outcome_strict`
    so the legacy module stays in lock-step with the new code path.
    """
    if success:
        return TaskOutcomeClass.SUCCESS
    # Legacy direct mapping — TIMEOUT was historically TOOL_TIMEOUT in
    # this enum; the new outcome_taxonomy module exposes TARGET_TIMEOUT
    # for stricter classification. Both stay in lock-step because the
    # retry policy entries share the same max_attempts.
    if isinstance(ftype, FailureType) and ftype == FailureType.TIMEOUT:
        return TaskOutcomeClass.TOOL_TIMEOUT
    # Use the strict classifier so the legacy enum stays consistent
    # with the new outcome_taxonomy module.
    if isinstance(ftype, FailureType):
        enum_val = ftype
    else:
        enum_val = ftype
    klass = classify_outcome_strict({"failure_type": enum_val,
                                      "success": False,
                                      "decision": "denied"})
    try:
        return TaskOutcomeClass(klass.value)
    except ValueError:
        return TaskOutcomeClass.UNKNOWN


def record_task_outcome(state, *, semantic_key: str,
                        outcome: ExecutionOutcome) -> TaskOutcomeClass:
    """Update the mission task ledger for ``semantic_key`` with the
    typed outcome of an attempt.

    Returns the new outcome class. The planner can use this to decide
    whether to retry (RULE 8)."""
    recs = getattr(state, "task_records", None)
    if recs is None:
        recs = {}
        state.task_records = recs
    policy = getattr(state, "retry_policy", None)
    if policy is None:
        policy = {}
        state.retry_policy = policy

    klass = _failure_type_to_outcome_class(outcome.failure_type,
                                          success=outcome.success)
    rec = recs.get(semantic_key) or {
        "semantic_key": semantic_key,
        "attempts": 0,
        "successes": 0,
        "first_attempt_at": time.time(),
        "status": "pending",
        "last_outcome_class": TaskOutcomeClass.UNKNOWN.value,
        "last_outcome_reason": "",
        "evidence_refs": [],
        "surfaces_touched": [],
        "history": [],
    }
    rec["attempts"] = int(rec.get("attempts", 0)) + 1
    rec["last_outcome_class"] = klass.value
    rec["last_outcome_reason"] = (outcome.denial_reason or outcome.stderr or "")[:200]
    rec["last_attempt_at"] = time.time()
    if outcome.success:
        rec["successes"] = int(rec.get("successes", 0)) + 1
        rec["status"] = TaskOutcomeClass.SUCCESS.value
    else:
        # First-wins classification: a failure that is not a benign
        # informational refusal still counts as failure; a benign
        # refusal (TARGET_REFUSED) is recorded as NEGATIVE so the
        # planner keeps it as target evidence.
        if klass == TaskOutcomeClass.TARGET_REFUSED:
            rec["status"] = TaskOutcomeClass.NEGATIVE.value
        else:
            rec["status"] = klass.value
    rec.setdefault("history", []).append({
        "ts": time.time(),
        "class": klass.value,
        "reason": rec["last_outcome_reason"],
    })
    rec["history"] = rec["history"][-8:]  # bounded
    recs[semantic_key] = rec

    # Update the per-key retry budget.
    default = DEFAULT_RETRY_POLICY.get(
        "UNKNOWN", {"max_attempts": 1, "retry": False,
                     "note": "never blindly retry unknown"})
    # The DEFAULT_RETRY_POLICY keys are upper-cased FailureType-ish names;
    # TaskOutcomeClass values are lowercased. Normalize to upper case for
    # the lookup.
    pr = DEFAULT_RETRY_POLICY.get(klass.value.upper(), default)
    policy[semantic_key] = {
        "max_attempts": pr.get("max_attempts", 1),
        "retry": pr.get("retry", False),
        "note": pr.get("note", ""),
        "attempts_used": rec["attempts"],
    }
    return klass


def should_re_enqueue(state, *, semantic_key: str,
                      attempts: int = 0) -> tuple[bool, str]:
    """RULE 7: consult the task ledger before enqueueing.

    Returns ``(should_enqueue, reason)``. ``False`` means the planner
    must NOT enqueue this work again (already succeeded, abandoned, or
    already retried enough times). ``True`` means the planner MAY
    re-attempt with whatever modifications the reason recommends.
    """
    recs = getattr(state, "task_records", None) or {}
    policy = getattr(state, "retry_policy", None) or {}
    rec = recs.get(semantic_key)
    if rec is None:
        return True, "no prior attempt"
    klass = rec.get("last_outcome_class") or TaskOutcomeClass.UNKNOWN.value
    pr = policy.get(semantic_key) or DEFAULT_RETRY_POLICY.get(
        klass.upper(), DEFAULT_RETRY_POLICY.get("UNKNOWN", {}))
    max_attempts = pr.get("max_attempts", 1)
    used = int(rec.get("attempts", 0))
    if used >= max(1, int(max_attempts)):
        return False, f"exhausted retry budget ({used}/{max_attempts})"
    if klass == TaskOutcomeClass.SUCCESS.value:
        return False, "already succeeded"
    if klass == TaskOutcomeClass.ABANDONED.value:
        return False, "abandoned by validation control"
    if klass == TaskOutcomeClass.TOOL_POLICY_DENIED.value:
        return False, "policy denial not retryable; choose alternative"
    if pr.get("retry") is False:
        return False, f"outcome {klass} not retryable"
    return True, f"retry allowed ({used}/{max_attempts})"


def get_task_status(state, *, semantic_key: str) -> Optional[str]:
    """Return the cached status of a previously-attempted task, or None."""
    recs = getattr(state, "task_records", None) or {}
    rec = recs.get(semantic_key)
    return rec.get("status") if rec else None


def register_outcome(state, *, semantic_key: str,
                     outcome: ExecutionOutcome) -> None:
    """Convenience wrapper — record + persist under the mission key."""
    record_task_outcome(state, semantic_key=semantic_key, outcome=outcome)