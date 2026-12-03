"""Section 2 — Strict Tool Failure / Target Failure Outcome Taxonomy.

The legacy outcome classifier let ``TOOL_RUNTIME_ERROR`` swallow every
runtime hiccup, including policy denials and missing tools, which caused
the planner to keep retrying work that was NEVER going to succeed.

This module is the single source of truth for the post-fix outcome
taxonomy:

    TOOL_SUCCESS                - command ran and exited 0
    TOOL_USAGE_ERROR            - invocation malformed; planner MAY repair
    TOOL_NOT_INSTALLED          - binary missing; planner MUST switch tools
    TOOL_POLICY_DENIED          - gate denied; planner MUST choose compliant alt
    TOOL_RUNTIME_ERROR          - transient runtime; bounded retry ONLY
    TARGET_RESPONSE                 - target responded with usable content
    TARGET_TIMEOUT              - target connection timeout; bounded retry
    CONTENT_TYPE_MISMATCH       - target returned wrong representation (NEW)
    RESPONSE_FORMAT_MISMATCH    - target body did not match expected schema (NEW)
    TARGET_NOT_FOUND            - target returned HTTP 404 (NEW)
    TARGET_REFUSED              - other 4xx (preserved)

The taxonomy is enforced by :func:`classify_outcome_strict` (the canonical
classifier) which NEVER returns ``"retryable"`` as a default — the planner
must consult the explicit retry budget before re-attempting.

The module also exposes :func:`retry_budget_for` so callers (planner,
task ledger) share a single source of truth for retry budgets.
"""
from __future__ import annotations

import re
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


# ─── Outcome classes (post-fix taxonomy) ──────────────────────────────────────

class OutcomeClass(str, Enum):
    """Canonical post-fix outcome classes.

    Each class has explicit retry semantics encoded in
    :data:`RETRY_POLICY` — the planner must never invent a retryable
    verdict on its own.
    """

    TOOL_SUCCESS = "tool_success"
    TOOL_USAGE_ERROR = "tool_usage_error"
    TOOL_NOT_INSTALLED = "tool_not_installed"
    TOOL_POLICY_DENIED = "tool_policy_denied"
    TOOL_RUNTIME_ERROR = "tool_runtime_error"
    TARGET_RESPONSE = "target_response"
    TARGET_TIMEOUT = "target_timeout"
    TARGET_REFUSED = "target_refused"
    TARGET_NOT_FOUND = "target_not_found"
    CONTENT_TYPE_MISMATCH = "content_type_mismatch"
    RESPONSE_FORMAT_MISMATCH = "response_format_mismatch"
    UNKNOWN = "unknown"


# Mapping from the existing legacy ``FailureType`` strings to the new
# outcome classes. A new key NEVER silently inherits a default — every
# legacy token is enumerated here.
_LEGACY_TO_NEW: Dict[str, OutcomeClass] = {
    "SUCCESS": OutcomeClass.TOOL_SUCCESS,
    "TARGET_RESPONSE": OutcomeClass.TARGET_RESPONSE,
    "TARGET_VALID_RESPONSE": OutcomeClass.TARGET_RESPONSE,
    "TIMEOUT": OutcomeClass.TARGET_TIMEOUT,
    "TARGET_TIMEOUT": OutcomeClass.TARGET_TIMEOUT,
    "TARGET_REFUSED": OutcomeClass.TARGET_REFUSED,
    "TOOL_USAGE_ERROR": OutcomeClass.TOOL_USAGE_ERROR,
    "INVALID_ARGUMENT": OutcomeClass.TOOL_USAGE_ERROR,
    "INVALID_COMMAND": OutcomeClass.TOOL_USAGE_ERROR,
    "TOOL_NOT_INSTALLED": OutcomeClass.TOOL_NOT_INSTALLED,
    "TOOL_RUNTIME_ERROR": OutcomeClass.TOOL_RUNTIME_ERROR,
    "TOOL_ERROR": OutcomeClass.TOOL_RUNTIME_ERROR,
    "TOOL_FAILURE": OutcomeClass.TOOL_RUNTIME_ERROR,
    "POLICY_DENIED": OutcomeClass.TOOL_POLICY_DENIED,
    "TOOL_POLICY_DENIED": OutcomeClass.TOOL_POLICY_DENIED,
    "SSRF_DENIED": OutcomeClass.TOOL_POLICY_DENIED,
    "PATH_DENIED": OutcomeClass.TOOL_POLICY_DENIED,
    "HITL_REJECTED": OutcomeClass.TOOL_POLICY_DENIED,
    "HITL_TIMEOUT": OutcomeClass.TOOL_POLICY_DENIED,
    "TARGET_HTTP_ERROR": OutcomeClass.TARGET_RESPONSE,
    "TARGET_CONNECTION_ERROR": OutcomeClass.TOOL_RUNTIME_ERROR,
    "TARGET_EMPTY_RESULT": OutcomeClass.TOOL_RUNTIME_ERROR,
    "AUTH_FAILURE": OutcomeClass.TOOL_POLICY_DENIED,
    "TARGET_FAILURE": OutcomeClass.TOOL_RUNTIME_ERROR,
    "TOOL_COMPATIBILITY_REJECTED": OutcomeClass.TOOL_USAGE_ERROR,
    "PROVIDER_ERROR": OutcomeClass.TOOL_RUNTIME_ERROR,
    "UNKNOWN_FAILURE": OutcomeClass.UNKNOWN,
    "CONTENT_TYPE_MISMATCH": OutcomeClass.CONTENT_TYPE_MISMATCH,
    "RESPONSE_FORMAT_MISMATCH": OutcomeClass.RESPONSE_FORMAT_MISMATCH,
    "TARGET_NOT_FOUND": OutcomeClass.TARGET_NOT_FOUND,
}


# ─── Retry policy (explicit, NOT default-retryable) ───────────────────────────

RETRY_POLICY: Dict[str, Dict[str, Any]] = {
    OutcomeClass.TOOL_SUCCESS.value:              {"max_attempts": 0, "retry": False, "note": "already done"},
    OutcomeClass.TOOL_USAGE_ERROR.value:         {"max_attempts": 2, "retry": True,  "note": "planner may repair invocation"},
    OutcomeClass.TOOL_NOT_INSTALLED.value:       {"max_attempts": 1, "retry": True,  "note": "select alternate tool"},
    OutcomeClass.TOOL_POLICY_DENIED.value:       {"max_attempts": 1, "retry": False, "note": "choose policy-compliant alternative"},
    OutcomeClass.TOOL_RUNTIME_ERROR.value:       {"max_attempts": 2, "retry": True,  "note": "bounded retry only"},
    OutcomeClass.TARGET_RESPONSE.value:          {"max_attempts": 0, "retry": False, "note": "already observed"},
    OutcomeClass.TARGET_TIMEOUT.value:           {"max_attempts": 2, "retry": True,  "note": "bounded retry per target timeout policy"},
    OutcomeClass.TARGET_REFUSED.value:           {"max_attempts": 1, "retry": True,  "note": "treat as evidence"},
    OutcomeClass.TARGET_NOT_FOUND.value:         {"max_attempts": 1, "retry": True,  "note": "endpoint absent; planner may probe alt"},
    OutcomeClass.CONTENT_TYPE_MISMATCH.value:    {"max_attempts": 1, "retry": True,  "note": "representation mismatch; create validation task"},
    OutcomeClass.RESPONSE_FORMAT_MISMATCH.value: {"max_attempts": 1, "retry": True,  "note": "parser failure; create validation task"},
    OutcomeClass.UNKNOWN.value:                  {"max_attempts": 1, "retry": False, "note": "never blindly retry unknown"},
}


# ─── Strict classifier ────────────────────────────────────────────────────────

_HTTP_404_RE = re.compile(r"\b(?:HTTP\s*404|HTTP_404|status[: ]+404|404\s+not\s+found)\b", re.I)
_POLICY_DENIED_RE = re.compile(
    r"(policy denied|policy denied:|gate denied|gate_denied|"
    r"safe.?path|safepath|ssrf|hitl|interpreter|shell operators|"
    r"flag not allowed|too many positional|"
    r"requires a value|not a url|invalid value|"
    r"dangerous option|not permitted|not allowed|"
    r"command proposal|shell escape|"
    r"hitl_(?:denied|rejected|expired|timeout))",
    re.I,
)
_TOOL_NOT_INSTALLED_RE = re.compile(
    r"(command not found|no such file or directory.*(?:sh:|bash:|which:)|"
    r"tool_missing|tooll? not installed)",
    re.I,
)
_TOOL_USAGE_RE = re.compile(
    r"(usage:|options:|fuzz faster u fool|invalid option|"
    r"invalid url|options is required|options are required|"
    r"fatal: invalid|one of the following options)",
    re.I,
)
_TIMEOUT_RE = re.compile(
    r"(timed out|timeout|connection reset|connection refused|"
    r"all connection attempts failed|network is unreachable|"
    r"no route to host|connection timed out|exec_timeout)",
    re.I,
)


def _legacy_failure_type(outcome_or_ftype: Any) -> str:
    """Best-effort extraction of the legacy failure-type token.

    Accepts a FailureType enum, a string, or a dict/outcome whose
    ``failure_type`` is one of those. Returns the UPPERCASE token.
    """
    if outcome_or_ftype is None:
        return ""
    ft = outcome_or_ftype
    if isinstance(ft, dict):
        ft = ft.get("failure_type")
    elif hasattr(ft, "failure_type"):
        ft = getattr(ft, "failure_type", None)
    if ft is None:
        return ""
    if hasattr(ft, "value"):
        return str(ft.value)
    return str(ft or "")


def _legacy_outcome(outcome: Any) -> Dict[str, Any]:
    """Extract a uniform dict from an :class:`ExecutionOutcome` (or dict)."""
    if outcome is None:
        return {}
    if isinstance(outcome, dict):
        return dict(outcome)
    out: Dict[str, Any] = {
        "tool": getattr(outcome, "tool", "") or "",
        "argv": list(getattr(outcome, "argv", []) or []),
        "success": bool(getattr(outcome, "success", False)),
        "stdout": getattr(outcome, "stdout", "") or "",
        "stderr": getattr(outcome, "stderr", "") or "",
        "exit_code": getattr(outcome, "exit_code", None),
        "failure_type": getattr(outcome, "failure_type", None),
        "denial_reason": getattr(outcome, "denial_reason", "") or "",
        "policy_rule": getattr(outcome, "policy_rule", "") or "",
        "decision": getattr(outcome, "decision", "") or "",
        "http_status": getattr(outcome, "http_status", None),
    }
    return out


def classify_outcome_strict(outcome_or_result: Any,
                            *,
                            http_status: Optional[int] = None,
                            content_type: Optional[str] = None,
                            expected_content_type: Optional[str] = None) -> OutcomeClass:
    """Canonical post-fix outcome classifier.

    Inputs may be either:
      * an :class:`ExecutionOutcome` instance;
      * a dict with ``failure_type``/``stdout``/``stderr``/``success``;
      * the legacy ``FailureType`` enum member directly.

    ``http_status`` / ``content_type`` / ``expected_content_type`` allow
    callers to upgrade a generic outcome into a finer taxonomy class when
    they actually know the response shape (e.g. the planner observes the
    target returned ``text/html`` for a request that was supposed to be
    ``application/json``).
    """
    payload = _legacy_outcome(outcome_or_result)
    if http_status is None:
        http_status = payload.get("http_status")
        if http_status is None and payload.get("exit_code") is not None:
            try:
                code = int(payload["exit_code"])
                if 100 <= code < 600:
                    http_status = code
            except Exception:
                pass

    # ── Representation mismatch upgrades ──
    if content_type and expected_content_type:
        if not _content_type_matches(content_type, expected_content_type):
            return OutcomeClass.CONTENT_TYPE_MISMATCH

    # ── 404 promotion ──
    if http_status == 404:
        return OutcomeClass.TARGET_NOT_FOUND
    stderr_low = (payload.get("stderr") or "").lower()
    stdout_low = (payload.get("stdout") or "").lower()
    combined = stderr_low + "\n" + stdout_low
    if _HTTP_404_RE.search(combined):
        return OutcomeClass.TARGET_NOT_FOUND

    # ── Policy denial (must come BEFORE tool/runtime heuristics, but ONLY
    #    when the legacy failure_type genuinely indicates a denial) ──
    legacy_ft = _legacy_failure_type(outcome_or_result)
    if legacy_ft in {"POLICY_DENIED", "TOOL_POLICY_DENIED",
                     "SSRF_DENIED", "PATH_DENIED",
                     "HITL_REJECTED", "HITL_TIMEOUT", "AUTH_FAILURE"}:
        return OutcomeClass.TOOL_POLICY_DENIED
    if payload.get("decision") in {"denied", "blocked"}:
        # ``decision`` is set by ExecRequest when the gate refused to
        # construct the request. This is a TRUE policy denial even when
        # the failure_type wasn't one of the above (covers cases where
        # downstream code forgot to tag it).
        if not legacy_ft or legacy_ft in {"SUCCESS", "TOOL_ERROR"}:
            return OutcomeClass.TOOL_POLICY_DENIED
        # Otherwise fall through to the legacy mapping below.

    # ── Tool success / target response ──
    if payload.get("success") or _legacy_failure_type(outcome_or_result) == "SUCCESS":
        return OutcomeClass.TOOL_SUCCESS

    # ── Tool not installed ──
    if _TOOL_NOT_INSTALLED_RE.search(combined) or _TOOL_NOT_INSTALLED_RE.search(
            (payload.get("denial_reason") or "").lower()):
        return OutcomeClass.TOOL_NOT_INSTALLED

    # ── Tool usage error ──
    if _TOOL_USAGE_RE.search(combined):
        return OutcomeClass.TOOL_USAGE_ERROR

    # ── Timeout ──
    if _legacy_failure_type(outcome_or_result) in {"TIMEOUT", "TARGET_TIMEOUT"}:
        return OutcomeClass.TARGET_TIMEOUT
    if _TIMEOUT_RE.search(combined):
        return OutcomeClass.TARGET_TIMEOUT

    # ── 4xx from target ──
    if http_status is not None and 400 <= int(http_status) < 500:
        return OutcomeClass.TARGET_REFUSED
    if _legacy_failure_type(outcome_or_result) == "TARGET_REFUSED":
        return OutcomeClass.TARGET_REFUSED

    # ── 5xx from target (still a response — treat as runtime) ──
    if http_status is not None and 500 <= int(http_status) < 600:
        return OutcomeClass.TOOL_RUNTIME_ERROR

    # ── Legacy FAILURE-TYPE token mapping ──
    legacy_ft = _legacy_failure_type(outcome_or_result)
    if legacy_ft in _LEGACY_TO_NEW:
        return _LEGACY_TO_NEW[legacy_ft]

    # ── Parser / format mismatch ──
    if _RESPONSE_FORMAT_HINT_RE.search(combined):
        return OutcomeClass.RESPONSE_FORMAT_MISMATCH

    return OutcomeClass.UNKNOWN


_RESPONSE_FORMAT_HINT_RE = re.compile(
    r"(json decode|jsondecodeerror|unexpected token|"
    r"expected (?:a )?object|expected (?:a )?list|"
    r"not a valid (?:json|yaml|xml)|"
    r"xml parse|yaml parse|invalid schema|"
    r"parser (?:error|failure))",
    re.I,
)


# ─── Helpers ──────────────────────────────────────────────────────────────────

def retry_budget_for(outcome_class: str) -> Dict[str, Any]:
    """Return the retry-budget entry for an outcome class.

    Returns the UNKNOWN policy for unknown classes — never a default
    retry of True.
    """
    return dict(RETRY_POLICY.get(str(outcome_class),
                                  RETRY_POLICY[OutcomeClass.UNKNOWN.value]))


def retry_allowed(outcome_class: str) -> bool:
    return bool(retry_budget_for(outcome_class).get("retry", False))


def max_attempts_for(outcome_class: str) -> int:
    return int(retry_budget_for(outcome_class).get("max_attempts", 1))


# ─── Content-type matching ────────────────────────────────────────────────────

def _content_type_matches(actual: str, expected: str) -> bool:
    """Loose matching: ``application/json`` matches ``application/json;
    charset=utf-8``; wildcards supported (only ``*`` for now)."""
    if not actual or not expected:
        return True
    a = actual.split(";", 1)[0].strip().lower()
    e = expected.split(";", 1)[0].strip().lower()
    if not a or not e:
        return True
    if e == "*" or a == "*":
        return True
    if "/" in e:
        e_major, _, e_sub = e.partition("/")
        a_major, _, a_sub = a.partition("/")
        if e_sub == "*":
            return a_major == e_major
        return a == e
    return a == e


# ─── Diagnostic snapshot ─────────────────────────────────────────────────────

def outcome_diagnostics(counts: Dict[str, int]) -> Dict[str, int]:
    """Pass-through helper for the benchmark telemetry. Given a dict of
    ``{outcome_class: int}`` returns the same dict normalized — never
    invents new keys."""
    if not isinstance(counts, dict):
        return {}
    return {str(k): int(v) for k, v in counts.items() if v}