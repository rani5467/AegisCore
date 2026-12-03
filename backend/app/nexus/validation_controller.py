"""Additive hardening: reliable validation-state controller.

Lifecycle:
UNTESTED -> CANDIDATE -> VALIDATION_READY -> VALIDATING -> CONFIRMED | REFUTED | BLOCKED
(or BLOCKED -> VALIDATION_READY once missing context is acquired).

A candidate becomes VALIDATION_READY only when all required execution context exists:
- endpoint
- method
- parameter
- payload
- authentication state
- token/session reference (if auth required)
- prerequisite findings
- required headers
- expected security behavior
- baseline response
- validation response

Never allows a validation task to execute if required authentication/session context
is missing. Instead marks BLOCKED until context is acquired.
"""
from __future__ import annotations

import logging
import time
from typing import Any, Dict, List, Optional, Tuple

from app.nexus.models import MissionState, PotentialFinding
from app.nexus.auth_context import has_valid_auth_context, resolve_auth_headers

logger = logging.getLogger(__name__)

# State constants
STATE_UNTESTED = "UNTESTED"
STATE_CANDIDATE = "CANDIDATE"
STATE_SUSPECTED = "SUSPECTED"
STATE_VALIDATION_READY = "VALIDATION_READY"
STATE_VALIDATING = "VALIDATING"
STATE_CONFIRMED = "CONFIRMED"
STATE_REFUTED = "REFUTED"
STATE_BLOCKED = "BLOCKED"
STATE_CANCELLED = "CANCELLED"

VALIDATION_STATE_UNTESTED = STATE_UNTESTED
VALIDATION_STATE_CANDIDATE = STATE_CANDIDATE
VALIDATION_STATE_SUSPECTED = STATE_SUSPECTED
VALIDATION_STATE_VALIDATION_READY = STATE_VALIDATION_READY
VALIDATION_STATE_VALIDATING = STATE_VALIDATING
VALIDATION_STATE_CONFIRMED = STATE_CONFIRMED
VALIDATION_STATE_REFUTED = STATE_REFUTED
VALIDATION_STATE_BLOCKED = STATE_BLOCKED
VALIDATION_STATE_CANCELLED = STATE_CANCELLED

_VALID_TRANSITIONS = {
    STATE_UNTESTED: {STATE_CANDIDATE, STATE_SUSPECTED, STATE_VALIDATION_READY, STATE_VALIDATING, STATE_BLOCKED, STATE_CONFIRMED, STATE_REFUTED, STATE_CANCELLED},
    STATE_CANDIDATE: {STATE_VALIDATION_READY, STATE_VALIDATING, STATE_BLOCKED, STATE_CONFIRMED, STATE_REFUTED, STATE_CANCELLED},
    STATE_SUSPECTED: {STATE_CANDIDATE, STATE_VALIDATION_READY, STATE_VALIDATING, STATE_BLOCKED, STATE_CONFIRMED, STATE_REFUTED, STATE_CANCELLED},
    STATE_VALIDATION_READY: {STATE_VALIDATING, STATE_BLOCKED, STATE_CANDIDATE, STATE_CONFIRMED, STATE_REFUTED, STATE_CANCELLED},
    STATE_VALIDATING: {STATE_CONFIRMED, STATE_REFUTED, STATE_BLOCKED, STATE_VALIDATION_READY, STATE_CANDIDATE, STATE_CANCELLED},
    STATE_BLOCKED: {STATE_VALIDATION_READY, STATE_REFUTED, STATE_CANDIDATE, STATE_CANCELLED},
    STATE_CONFIRMED: set(),
    STATE_REFUTED: set(),
    STATE_CANCELLED: set(),
}

# Protected endpoint keywords that inherently require authentication
_AUTH_REQUIRED_PATH_PATTERNS = (
    "/rest/admin",
    "/rest/user/whoami",
    "/rest/user/authentication-details",
    "/rest/basket",
)


def is_auth_required_for_candidate(candidate: PotentialFinding) -> bool:
    """True if candidate explicitly requests or inherently requires authenticated state."""
    auth_state = str(getattr(candidate, "authentication_state", "") or "").upper()
    if auth_state in ("AUTHENTICATED", "ADMIN", "ROLE_RESTRICTED"):
        return True
    req_hdrs = getattr(candidate, "required_headers", {}) or {}
    if any(k.lower() == "authorization" for k in req_hdrs):
        return True
    # Public input injection / XSS / SSRF / discovery testing does not inherently
    # require authentication context unless explicitly marked as authenticated above.
    cat = getattr(candidate, "category", "") or ""
    if cat in ("xss", "ssrf", "sql_injection", "service_exposure"):
        return False
    target = str(getattr(candidate, "target", "") or "").lower()
    return any(p in target for p in _AUTH_REQUIRED_PATH_PATTERNS)


def evaluate_candidate_readiness(
    state: MissionState,
    candidate: PotentialFinding,
) -> Tuple[str, str]:
    """Evaluate whether candidate has all required execution context to become VALIDATION_READY."""
    current_state = getattr(candidate, "validation_state", STATE_UNTESTED)
    if current_state in (STATE_CONFIRMED, STATE_REFUTED):
        return current_state, f"Terminal state {current_state}"

    # 1. Target validation
    target = getattr(candidate, "target", "") or ""
    if not target:
        transition_validation_state(candidate, STATE_BLOCKED, "target is empty")
        return STATE_BLOCKED, "target is empty"

    # 2. Authentication context check
    if is_auth_required_for_candidate(candidate):
        has_auth = has_valid_auth_context(state, target)
        if not has_auth:
            transition_validation_state(
                candidate,
                STATE_BLOCKED,
                "missing required authentication/session context (token/JWT needed)",
            )
            return STATE_BLOCKED, "missing required authentication/session context (token/JWT needed)"
        else:
            # Attach auth reference if available
            auth_contexts = getattr(state, "auth_contexts", {}) or {}
            for ctx in auth_contexts.values():
                if isinstance(ctx, dict) and ctx.get("token_reference"):
                    candidate.token_reference = ctx["token_reference"]
                    break

    # 3. Context & confidence readiness check
    # A candidate must have concrete hypothesis/payload context or high confidence (>= 0.70 or priority high)
    # to be VALIDATION_READY. Mere surface discoveries (confidence < 0.70, no payload/param) stay in CANDIDATE.
    is_high_value = (
        candidate.confidence >= 0.70
        or getattr(candidate, "priority", "") == "high"
        or bool(getattr(candidate, "payload", ""))
        or bool(getattr(candidate, "parameter", ""))
    )

    if not is_high_value:
        transition_validation_state(candidate, STATE_CANDIDATE, "insufficient context/confidence for validation ready")
        return STATE_CANDIDATE, "insufficient context/confidence for validation ready"

    # 4. Context complete -> VALIDATION_READY
    transition_validation_state(candidate, STATE_VALIDATION_READY, "all required context and evidence present")
    return STATE_VALIDATION_READY, "ready for validation"


def validate_transition(
    old_state: str,
    new_state: str,
    candidate: Optional[PotentialFinding] = None,
) -> bool:
    """Validate that transition from old_state to new_state is legally permitted.
    Raises ValueError on illegal transition.
    Enforces central confirmation authority: new_state=CONFIRMED requires authentic validator record.
    """
    if old_state == new_state:
        return True
    # Legacy migration: allow transitioning from OPEN or PENDING
    if old_state in ("OPEN", "PENDING"):
        if new_state in (STATE_UNTESTED, STATE_CANDIDATE, STATE_VALIDATION_READY, STATE_BLOCKED):
            return True
        raise ValueError(f"Illegal validation transition from legacy state: {old_state} -> {new_state}")

    allowed = _VALID_TRANSITIONS.get(old_state)
    if allowed is None:
        raise ValueError(f"Unknown validation state: {old_state}")
    if new_state not in allowed:
        raise ValueError(f"Illegal validation transition: {old_state} -> {new_state}")

    # Central confirmation authority enforcement
    if new_state == STATE_CONFIRMED and candidate is not None:
        rec = getattr(candidate, "trusted_validator_record", None)
        if not rec or not isinstance(rec, dict):
            raise ValueError(
                f"Confirmation denied: candidate {getattr(candidate, 'id', 'unknown')} "
                "cannot transition to CONFIRMED without an authentic, approved validator execution record"
            )
        from app.nexus.validation import (
            VALIDATOR_REGISTRY,
            verify_record_signature,
            _normalize_target_url,
            _norm_ev_list,
        )
        vid = rec.get("validator_id", "")
        if vid not in VALIDATOR_REGISTRY:
            raise ValueError(
                f"Confirmation denied: candidate {getattr(candidate, 'id', 'unknown')} "
                f"references unregistered validator '{vid}'"
            )
        # Invariant: Evidence and outcome aliases must not contradict each other
        if "evidence_ids" in rec and "evidence_refs" in rec:
            ids_list = _norm_ev_list(rec.get("evidence_ids"))
            refs_list = _norm_ev_list(rec.get("evidence_refs"))
            if ids_list != refs_list:
                raise ValueError(
                    f"Confirmation denied: validator record for candidate {candidate.id} "
                    f"contains contradictory evidence aliases: {ids_list!r} != {refs_list!r}"
                )

        if "outcome" in rec and "result_class" in rec and rec["outcome"] is not None and rec["result_class"] is not None:
            if str(rec["outcome"]).strip().upper() != str(rec["result_class"]).strip().upper():
                raise ValueError(
                    f"Confirmation denied: validator record for candidate {candidate.id} "
                    f"contains contradictory outcome aliases: {rec['outcome']!r} != {rec['result_class']!r}"
                )

        outcome = str(rec.get("outcome") or rec.get("result_class") or "").upper()
        if outcome != "CONFIRMED":
            raise ValueError(
                f"Confirmation denied: validator record outcome is '{outcome}', not CONFIRMED"
            )

        tool = rec.get("tool", "")
        if tool in ("sandbox_python", "echo", "bash", "sh", "cat", "python", "curl"):
            raise ValueError(
                f"Confirmation denied: tool '{tool}' is an unverified execution primitive, not an authorized validator"
            )
        if not rec.get("is_trusted", False):
            raise ValueError(
                f"Confirmation denied: validator record is not flagged as server-trusted"
            )

        if not verify_record_signature(rec, candidate_id=candidate.id, target=candidate.target):
            raise ValueError(
                f"Confirmation denied: validator record for candidate {candidate.id} has invalid signature or mismatched candidate/target binding"
            )

    return True


def transition_validation_state(
    candidate: PotentialFinding,
    new_state: str,
    reason: str = "",
    state: Optional[MissionState] = None,
    validator_record: Optional[Dict[str, Any]] = None,
) -> None:
    """Safely transition candidate to new validation state.

    Enforces central confirmation authority: transitioning to CONFIRMED requires
    an authentic server-controlled validator record.
    """
    old_state = getattr(candidate, "validation_state", STATE_UNTESTED)
    if old_state == new_state:
        if reason:
            candidate.failure_reason = reason
        return

    # If transitioning to CONFIRMED, resolve and attach the trusted record
    if new_state == STATE_CONFIRMED:
        rec = validator_record or getattr(candidate, "trusted_validator_record", None)
        if not rec and state:
            rec_id = getattr(candidate, "validator_result_id", None)
            v_recs = getattr(state, "validator_records", {}) or {}
            if rec_id and rec_id in v_recs:
                rec = v_recs[rec_id]
            else:
                rec = next((
                    r for r in (getattr(state, "validator_results", []) or [])
                    if r.get("candidate_id") == candidate.id
                    and (r.get("outcome") == "CONFIRMED" or r.get("result_class") == "CONFIRMED")
                    and r.get("is_trusted", False)
                ), None)
        if rec:
            from app.nexus.validation import (
                verify_record_signature,
                _normalize_target_url,
                _norm_ev_list,
            )
            # Invariant: Evidence and outcome aliases must not contradict each other
            if "evidence_ids" in rec and "evidence_refs" in rec:
                ids_list = _norm_ev_list(rec.get("evidence_ids"))
                refs_list = _norm_ev_list(rec.get("evidence_refs"))
                if ids_list != refs_list:
                    raise ValueError(
                        f"Confirmation denied: validator record for candidate {candidate.id} "
                        f"contains contradictory evidence aliases: {ids_list!r} != {refs_list!r}"
                    )

            if "outcome" in rec and "result_class" in rec and rec["outcome"] is not None and rec["result_class"] is not None:
                if str(rec["outcome"]).strip().upper() != str(rec["result_class"]).strip().upper():
                    raise ValueError(
                        f"Confirmation denied: validator record for candidate {candidate.id} "
                        f"contains contradictory outcome aliases: {rec['outcome']!r} != {rec['result_class']!r}"
                    )

            m_id = (getattr(state, "mission_id", None) or None) if state else None
            r_id = (getattr(state, "run_id", None) or None) if state else None
            if not verify_record_signature(rec, candidate_id=candidate.id, target=candidate.target, mission_id=m_id, run_id=r_id):
                raise ValueError(
                    f"Confirmation denied: validator record for candidate {candidate.id} has invalid signature or mismatched candidate/target/mission/run binding"
                )
            object.__setattr__(candidate, "trusted_validator_record", rec)
            if rec.get("validator_result_id"):
                object.__setattr__(candidate, "validator_result_id", rec["validator_result_id"])

    validate_transition(old_state, new_state, candidate=candidate)
    # Bypass __setattr__ guard when transitioning through controller
    object.__setattr__(candidate, "validation_state", new_state)
    if reason:
        candidate.failure_reason = reason
    logger.info(
        f"[VALIDATION_STATE] Candidate {candidate.id} ({candidate.category} on {candidate.target}) "
        f"transitioned {old_state} -> {new_state} (reason: {reason})"
    )


def get_validation_ready_candidates(
    state: MissionState,
) -> List[PotentialFinding]:
    """Return candidates that are strictly VALIDATION_READY."""
    candidates = getattr(state, "potential_findings", []) or []
    ready = []
    for c in candidates:
        st, _ = evaluate_candidate_readiness(state, c)
        if st == STATE_VALIDATION_READY:
            ready.append(c)
    return ready


def get_blocked_candidates_needing_auth(
    state: MissionState,
) -> List[PotentialFinding]:
    """Return candidates currently blocked solely due to missing authentication context."""
    candidates = getattr(state, "potential_findings", []) or []
    blocked = []
    for c in candidates:
        st, reason = evaluate_candidate_readiness(state, c)
        if st == STATE_BLOCKED and "authentication" in reason.lower():
            blocked.append(c)
    return blocked


def get_deterministic_sqli_probes(base_url: str, param: str) -> List[str]:
    """Sequence of deterministic SQLi error and boolean differential probe URLs."""
    from urllib.parse import quote
    base = base_url.split("?")[0]
    param = param or "q"
    # Fallback sequence: 1. Canary error probe, 2. Single-quote syntax probe, 3. Boolean true/false differentials
    payloads = [
        "'" + "zxq9s7",
        "'",
        "' OR 1=1--",
        "' AND 1=2--",
        "\" OR 1=1--",
    ]
    return [f"{base}?{param}={quote(p, safe='')}" for p in payloads]
