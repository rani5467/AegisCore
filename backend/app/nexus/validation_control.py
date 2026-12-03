"""
P8: Bounded validation control for the deterministic validation chain.

The Shop CTF benchmark showed a VALIDATION death spiral: a single candidate
(web_configuration on http://127.0.0.1:3000) kept its confidence at/above
the VALIDATION threshold while the deterministic chain cycled through every
distinct TOOL NAME in its approved capability classes (up to 16 for
web_configuration: ffuf -> dirsearch -> gobuster -> dirb -> feroxbuster ->
wfuzz -> dirbuster -> katana -> sqlmap -> nuclei -> nikto -> ...). Tool-name
dedup cannot see that 8 of those tools are semantically the same action
(directory enumeration), and every scanner run refreshed the candidate with
new endpoint facts (+0.1 "found", +0.15 per extra source).

This module adds, deterministically and without any new execution path:

  1. a per-candidate validation budget (attempts, strategy uses, null/error
     counts, time spent) — Phase 3;
  2. result classification (CONFIRMED / REFUTED / INFORMATIVE / NO_SIGNAL /
     ERROR) from execution outcomes and net-new evidence only — Phase 4;
  3. semantic repetition detection (tool -> strategy class) — Phase 5;
  4. an escalation decision (CONTINUE / ESCALATE / ABANDON / CONFIRMED)
     with a hard invariant: a candidate can never remain in VALIDATION
     forever (per-candidate budget + EXPLOITATION phase + chain cap) — Phase 6;
  5. time-aware candidate ordering (a candidate that consumed a large share
     of the mission loses priority to untouched candidates) — Phase 7.

Security-neutral by construction: pure functions over MissionState, no I/O,
no execution, no new tools, no gate interaction, no LLM calls. Every
validation step still passes the full CommandProposal -> exec_gate -> HITL
-> executor -> audit chain (exec_gate.py is untouched).
"""
from __future__ import annotations

import time
from typing import Any, Dict, Optional, Tuple

from app.core import config
from app.nexus.models import MissionState, PotentialFinding
from app.nexus.synthesis import _negative_verdict
from app.nexus.validation import (
    fact_contains_flag,
    fact_is_proof_grade,
    remaining_mission_time,
    confirmed_vulnerability,
)

# ── Tool -> semantic strategy class ──────────────────────────────────────────
# Distinct tool names that perform the SAME kind of validation action map to
# one strategy so the budget cannot be spent by name variants.
STRATEGY_OF_TOOL: Dict[str, str] = {
    "local_http_fetch": "endpoint_inspection",
    "curl": "endpoint_inspection",
    "wget": "endpoint_inspection",
    "http_request": "endpoint_inspection",
    "ffuf": "directory_enumeration",
    "dirsearch": "directory_enumeration",
    "gobuster": "directory_enumeration",
    "dirb": "directory_enumeration",
    "feroxbuster": "directory_enumeration",
    "wfuzz": "directory_enumeration",
    "dirbuster": "directory_enumeration",
    "katana": "directory_enumeration",
    "sqlmap": "vuln_scanning",
    "nuclei": "vuln_scanning",
    "nikto": "vuln_scanning",
    "dalfox": "vuln_scanning",
    "wpscan": "vuln_scanning",
    "hydra": "credential_testing",
    "medusa": "credential_testing",
    "ncrack": "credential_testing",
    "john": "credential_testing",
    "hashcat": "credential_testing",
    "whatweb": "fingerprinting",
    "httpx": "fingerprinting",
    "nmap": "service_discovery",
    "masscan": "service_discovery",
    "rustscan": "service_discovery",
}

# Capability class -> strategy class (mirror of STRATEGY_OF_TOOL, used when
# the tool name is unknown to the map above).
STRATEGY_OF_CAPCAT: Dict[str, str] = {
    "http_request": "endpoint_inspection",
    "http_enumeration": "directory_enumeration",
    "web_vuln": "vuln_scanning",
    "credential_cracking": "credential_testing",
    "http_fingerprinting": "fingerprinting",
    "service_discovery": "service_discovery",
    "port_scanning": "service_discovery",
}

_EMPTY_TRACKER: Dict[str, Any] = {
    "attempts": 0,
    "strategy_uses": {},
    "informative_results": 0,
    "null_results": 0,
    "error_results": 0,
    "timeout_results": 0,
    "time_spent": 0.0,
    "confidence_track": [],
    "abandoned": False,
    "abandoned_reason": "",
    "escalated": False,
    "escalated_attempts": 0,
    "last_result_class": "",
    "last_tool": "",
}


def strategy_for(tool: str) -> str:
    """Semantic strategy class for a tool (never the raw tool name)."""
    return STRATEGY_OF_TOOL.get(tool or "", "unknown")


# ── P15: mission-wide strategy health ────────────────────────────────────────

def record_strategy_outcome(state: MissionState, strategy: str,
                            result_class: str,
                            new_evidence_delta: int) -> None:
    """Update the bounded mission-wide health record of a semantic strategy
    class. A class that keeps getting step-budget-killed without producing
    value is a cross-candidate fact that per-candidate budgets cannot see."""
    import time as _t
    health = getattr(state, "strategy_health", None)
    if health is None:
        health = {}
        state.strategy_health = health
    h = health.setdefault(strategy, {
        "timeouts": 0, "errors": 0,
        "first_timeout_ts": 0.0, "last_net_new_evidence_ts": 0.0})
    now = _t.time()
    if result_class == "TIMEOUT":
        h["timeouts"] = int(h.get("timeouts", 0)) + 1
        if not h.get("first_timeout_ts"):
            h["first_timeout_ts"] = now
    elif result_class == "ERROR":
        h["errors"] = int(h.get("errors", 0)) + 1
    # P16: valueless attempts include gate-denied and no-information runs —
    # a class that only ever returns these burns budget without results.
    if result_class in ("NO_SIGNAL", "TIMEOUT", "ERROR"):
        h["valueless"] = int(h.get("valueless", 0)) + 1
        if not h.get("first_valueless_ts"):
            h["first_valueless_ts"] = now
    if result_class in ("INFORMATIVE", "CONFIRMED") \
            and int(new_evidence_delta or 0) > 0:
        h["last_net_new_evidence_ts"] = now


def strategy_suppressed(state: MissionState, strategy: str) -> bool:
    """True when a strategy class has ≥2 step-budget kills, or ≥3 consecutive
    valueless attempts (P16), with NO net-new evidence since the first bad
    attempt — selecting it again would just burn the budget."""
    health = getattr(state, "strategy_health", None) or {}
    h = health.get(strategy)
    if not h:
        return False
    last_good = float(h.get("last_net_new_evidence_ts") or 0.0)
    timeouts = int(h.get("timeouts", 0))
    if timeouts >= config.VALIDATION_TIMEOUT_ABANDON_THRESHOLD:
        first_t = float(h.get("first_timeout_ts") or 0.0)
        if last_good <= first_t:
            return True
    vl = int(h.get("valueless", 0))
    if vl >= config.ADAPTIVE_STRATEGY_VALUELESS_LIMIT:
        first_v = float(h.get("first_valueless_ts") or 0.0)
        if last_good <= first_v:
            return True
    return False


def canonical_target(target: str) -> str:
    """Phase 7 fix (benchmark shop_ctf_postfix_oxalpha_v3): canonical target
    identity for candidate keys and probe dedup.

    Equivalent URL forms MUST map to one candidate so the semantic strategy
    budget cannot be bypassed by spelling variants. Observed failure: the
    same root target validated as ``http://127.0.0.1:3000/`` (ffuf,
    dirsearch), ``http://127.0.0.1:3000`` (gobuster) and
    ``http://127.0.0.1:3000/configuration``-style variants — three tracker
    identities for one real target.

    Normalization (order matters):
    - strip whitespace + surrounding quotes
    - lowercase scheme and host, never the path/query (paths are case-
      sensitive on real servers)
    - drop the fragment (#...)
    - split the query off BEFORE host/path handling so it is preserved verbatim
    - collapse duplicate slashes in the path (//x -> /x)
    - strip trailing slashes from the path (root keeps a single "/")
    """
    t = (target or "").strip().strip("\"'")
    if not t:
        return ""
    t = t.split("#", 1)[0]
    if not t:
        return ""
    scheme = ""
    rest = t
    if "://" in t:
        scheme, rest = t.split("://", 1)
        scheme = scheme.lower()
        host_part, _, path_part = rest.partition("/")
        host_part = host_part.lower()
        prefix = f"{scheme}://{host_part}"
    else:
        prefix = ""
        path_part = rest
    query = ""
    if "?" in path_part:
        path_part, _, query = path_part.partition("?")
        query = f"?{query}"
    while "//" in path_part:
        path_part = path_part.replace("//", "/")
    path_part = path_part.rstrip("/")
    if prefix:
        return f"{prefix}/{path_part.lstrip('/')}{query}" \
            if path_part else f"{prefix}{query}"
    return (path_part or "/") + query


def candidate_key(category: str, target: str) -> str:
    """Stable per-candidate key (category + CANONICAL target)."""
    return f"{category}|{canonical_target(target)}"


def candidate_key_of(pf: PotentialFinding) -> str:
    return candidate_key(pf.category, pf.target or "")


def tracker_for(state: MissionState, key: str) -> Dict[str, Any]:
    """Read/create the per-candidate validation tracker."""
    d = getattr(state, "candidate_validation", None)
    if d is None:
        d = {}
        state.candidate_validation = d
    t = d.get(key)
    if t is None:
        t = dict(_EMPTY_TRACKER)
        t["strategy_uses"] = {}
        t["confidence_track"] = []
        d[key] = t
    return t


def candidate_abandoned(state: MissionState, pf: PotentialFinding) -> bool:
    """True when the candidate has been abandoned by the validation control."""
    return key_abandoned(state, candidate_key_of(pf))


def key_abandoned(state: MissionState, key: str) -> bool:
    t = tracker_for(state, key)
    return bool(t["abandoned"])


def candidate_escalated(state: MissionState, pf: PotentialFinding) -> bool:
    """True when the candidate has been escalated to EXPLOITATION."""
    t = tracker_for(state, candidate_key_of(pf))
    return bool(t["escalated"]) and not bool(t["abandoned"])


def effective_confidence(state: MissionState, pf: PotentialFinding) -> float:
    """Time-aware confidence used for candidate ordering.

    A candidate that consumed a large share of the mission loses priority to
    untouched candidates, so the remaining budget is not sunk into the same
    target again and again.
    """
    t = tracker_for(state, candidate_key_of(pf))
    duration = max(1.0, float(getattr(state, "max_duration", 600.0)))
    penalty = config.VALIDATION_TIME_PENALTY * min(
        1.0, float(t["time_spent"]) / duration)
    return round(max(0.0, pf.confidence - penalty), 3)


def classify_validation_result(state: MissionState,
                               pf: PotentialFinding,
                               tool: str,
                               success: bool,
                               new_evidence_delta: int,
                               output: str,
                               outcome: Optional[Dict[str, Any]] = None) -> str:
    """Deterministic result classification for one validation attempt.

    - CONFIRMED : the vulnerability is confirmed (proof-grade evidence) or a
                  flag token was captured;
    - REFUTED   : an authoritative negative verdict ("no vulnerabilities
                  found", "not vulnerable", "no results", ...) OR the target
                  itself authoritatively refused the request (HTTP 404/410/412
                  on a file-access candidate — P15);
    - TIMEOUT   : the step budget killed the action (P15: never an ERROR —
                  the tool did not fail, the scan did not finish);
    - ERROR     : genuine tool/runtime failure (non-timeout, non-refusal);
    - INFORMATIVE: executed successfully and produced net-new evidence
                  (includes HTTP 401/403 access-control boundaries — P15);
    - NO_SIGNAL : executed successfully but produced no net-new evidence and
                  no verdict (the attempt cannot raise the candidate).
    """
    if confirmed_vulnerability(state) is not None:
        from app.nexus.planner import is_full_pentest_mission, pentest_target_findings_met
        if not (is_full_pentest_mission(state) and not pentest_target_findings_met(state)):
            return "CONFIRMED"
        for f in getattr(state, "findings", []):
            if getattr(f, "validation_status", "") == "confirmed" and getattr(f, "category", "") == "vulnerability":
                _ft = str(getattr(f, "target", "") or "").split("?")[0].rstrip("/")
                _pt = (pf.target or "").split("?")[0].rstrip("/")
                if _ft and _ft == _pt:
                    return "CONFIRMED"
    # ── P18 (C3): derived proof records are authoritative ──
    # The planner derives structural proof records (e.g.
    # auth_bypass_confirmed: HTTP 200 + credential material on an auth path
    # where anonymous access was refused). Those facts are proof-grade but
    # invisible in the RAW output this function used to grade — the classic
    # "real attack executed, INFORMATIVE returned" failure. A record matching
    # this candidate's target IS the confirmation.
    for _r in getattr(state, "validation_results", None) or []:
        if _r.get("result_class") == "CONFIRMED" or _r.get("type") in ("auth_bypass_confirmed", "sqli_error_confirmed", "flag_captured"):
            _rt = str(_r.get("target") or "").split("?")[0].rstrip("/")
            _pt = (pf.target or "").split("?")[0].rstrip("/")
            if _rt and _rt == _pt:
                return "CONFIRMED"

    for _vr in getattr(state, "validator_results", None) or []:
        if (_vr.get("result_class") == "CONFIRMED" or _vr.get("outcome") == "CONFIRMED") and _vr.get("is_trusted", False):
            if _vr.get("candidate_id") == pf.id or str(_vr.get("target") or "").split("?")[0].rstrip("/") == (pf.target or "").split("?")[0].rstrip("/"):
                return "CONFIRMED"

    text = output or ""
    oc = outcome or {}
    ftype = str(oc.get("failure_type") or "")
    # P15: step-budget kill — distinct class, never ERROR.
    if ftype == "TIMEOUT" or oc.get("policy_rule") == "EXEC_TIMEOUT":
        return "TIMEOUT"

    # Swallowed crash / traceback check: internal exceptions exiting 0 must not confirm
    if "Traceback (most recent call last):" in text or "SyntaxError:" in text:
        return "ERROR"

    # Contradictory HTTP response detection (whether process exited 0 or not)
    import re
    status_code = None
    if oc.get("http_status"):
        try:
            status_code = int(oc["http_status"])
        except (ValueError, TypeError):
            pass
    if status_code is None and oc.get("exit_code"):
        try:
            ec = int(oc["exit_code"])
            if 400 <= ec < 600:
                status_code = ec
        except (ValueError, TypeError):
            pass
    if status_code is None:
        pr = str(oc.get("policy_rule") or "")
        if pr.startswith("HTTP_"):
            try:
                status_code = int(pr.split("_", 1)[1])
            except ValueError:
                status_code = None
    if status_code is None:
        m_st = re.search(r"HTTP/(?:1\.[01]|2)\s+(\d{3})", text)
        if not m_st:
            m_st = re.search(r"\bHTTP_STATUS_WAS_(\d{3})\b", text)
        if not m_st:
            m_st = re.search(r"\bHTTP\s+(\d{3})\b", text)
        if m_st:
            try:
                status_code = int(m_st.group(1))
            except ValueError:
                pass

    if status_code and 400 <= status_code < 600:
        if pf.category == "web_file_access" and status_code in (404, 410, 412):
            return "REFUTED"
        if status_code in (401, 403):
            return "INFORMATIVE"
        if not success:
            return "ERROR"

    if not success:
        return "ERROR"

    if fact_contains_flag(text):
        return "CONFIRMED"

    if fact_is_proof_grade(text):
        from app.nexus.validation import VALIDATOR_REGISTRY
        is_registered_validator = tool in VALIDATOR_REGISTRY
        # Untrusted execution primitives (sandbox_python, echo, bash, python) cannot confirm
        if not is_registered_validator and tool != "local_http_fetch":
            return "INFORMATIVE"
        if tool == "local_http_fetch":
            # Generic local_http_fetch must be backed by certified probe verification
            has_probe_proof = (
                getattr(pf, "validation_state", "") in ("VALIDATING", "VALIDATION_READY", "CANDIDATE", "UNTESTED", "PENDING")
                and any(
                    k in text.lower() for k in ("authentication bypass confirmed", "sql injection confirmed", "flag")
                )
            ) or any(
                (_r.get("result_class") == "CONFIRMED" or _r.get("type") in ("auth_bypass_confirmed", "sqli_error_confirmed", "flag_captured"))
                and str(_r.get("target") or "").split("?")[0].rstrip("/") == (pf.target or "").split("?")[0].rstrip("/")
                for _r in (getattr(state, "validation_results", []) or [])
            ) or any(
                (_vr.get("result_class") == "CONFIRMED" or _vr.get("outcome") == "CONFIRMED")
                and _vr.get("is_trusted", False)
                and (_vr.get("candidate_id") == pf.id or str(_vr.get("target") or "").split("?")[0].rstrip("/") == (pf.target or "").split("?")[0].rstrip("/"))
                for _vr in (getattr(state, "validator_results", []) or [])
            )
            if not has_probe_proof and not fact_contains_flag(text):
                return "INFORMATIVE"
        return "CONFIRMED"
    if _negative_verdict(text):
        return "REFUTED"
    if int(new_evidence_delta or 0) > 0:
        return "INFORMATIVE"
    return "NO_SIGNAL"


def validation_decision(state: MissionState,
                        pf: PotentialFinding,
                        t: Dict[str, Any],
                        result_class: str,
                        confidence_for_escalation: Optional[float] = None) -> Tuple[str, str]:
    """Escalation decision for a candidate after one validation attempt.

    Returns (decision, reason) with decision in
    {"CONFIRMED", "REFUTED", "ESCALATE", "ABANDON", "CONTINUE"}.

    Hard invariant: the decision is always terminal for the candidate
    (CONFIRMED/REFUTED/ESCALATE/ABANDON) once the per-candidate budget is
    exhausted, so no candidate can stay in VALIDATION forever.
    """
    attempts = int(t.get("attempts", 0))
    nulls = int(t.get("null_results", 0))
    errors = int(t.get("error_results", 0))
    informative = int(t.get("informative_results", 0))
    timeouts = int(t.get("timeout_results", 0) or 0)
    if result_class == "CONFIRMED":
        return "CONFIRMED", "vulnerability confirmed by evidence"
    if result_class == "REFUTED":
        return "ABANDON", "authoritative negative verdict from validation tool"
    # P15: repeated step-budget kills without completion abandon the
    # candidate through its own rule (never via the ERROR threshold).
    if timeouts >= config.VALIDATION_TIMEOUT_ABANDON_THRESHOLD \
            and informative == 0:
        return "ABANDON", (
            f"{timeouts} scan-budget kills without completion")
    if (nulls >= config.VALIDATION_NULL_ABANDON_THRESHOLD
            or errors >= config.VALIDATION_ERROR_ABANDON_THRESHOLD
            or attempts >= config.VALIDATION_MAX_ATTEMPTS_PER_CANDIDATE):
        # The escalation check uses the confidence accumulated BEFORE this
        # final attempt's decay — the decision judges the evidence gathered
        # so far, not the null result that merely exhausted the budget.
        conf = (confidence_for_escalation if confidence_for_escalation is not None
                else pf.confidence)
        if (informative >= 1
                and conf >= config.VALIDATION_EXPLOIT_CONFIDENCE):
            return "ESCALATE", (
                f"budget exhausted with {informative} informative result(s) "
                f"and confidence {conf:.2f}; escalate to exploitation")
        if attempts >= config.VALIDATION_MAX_ATTEMPTS_PER_CANDIDATE:
            return "ABANDON", (
                f"validation budget exhausted ({attempts} attempts, "
                f"{informative} informative)")
        if nulls >= config.VALIDATION_NULL_ABANDON_THRESHOLD:
            return "ABANDON", (
                f"{nulls} no-signal results without confirmation")
        return "ABANDON", f"{errors} error results without confirmation"
    return "CONTINUE", "validation budget remains"


def apply_validation_control(state: MissionState,
                             pf: PotentialFinding,
                             tool: str,
                             success: bool,
                             new_evidence_delta: int,
                             output: str,
                             elapsed: float = 0.0,
                             outcome: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Record one validation attempt and apply the resulting decision.

    Mutates the candidate tracker and, on ABANDON, clamps the candidate's
    confidence below the abandon floor so regeneration cannot resurrect it
    (generate_validation_candidates also skips abandoned keys outright).
    Returns a redactable telemetry record.
    """
    key = candidate_key_of(pf)
    t = tracker_for(state, key)
    result_class = classify_validation_result(
        state, pf, tool, success, new_evidence_delta, output, outcome=outcome)
    strategy = strategy_for(tool)
    conf_before = pf.confidence

    t["attempts"] = int(t.get("attempts", 0)) + 1
    t["strategy_uses"][strategy] = int(t["strategy_uses"].get(strategy, 0)) + 1
    t["last_result_class"] = result_class
    t["last_tool"] = tool or ""
    t["time_spent"] = float(t.get("time_spent", 0.0)) + max(0.0, float(elapsed or 0.0))
    t["confidence_track"].append(round(pf.confidence, 3))

    if result_class == "INFORMATIVE":
        t["informative_results"] = int(t.get("informative_results", 0)) + 1
        # P15: a fresh INFORMATIVE result clears the timeout doom counter —
        # the strategy class produced value again.
        t["timeout_results"] = 0
    elif result_class == "NO_SIGNAL":
        t["null_results"] = int(t.get("null_results", 0)) + 1
        pf.confidence = max(config.VALIDATION_ABANDON_CONFIDENCE,
                            round(pf.confidence - config.VALIDATION_DECAY_NULL, 3))
    elif result_class == "TIMEOUT":
        # P15: step-budget kill — decays like a null result but is counted
        # separately so it can never trigger the ERROR-abandon cascade.
        t["timeout_results"] = int(t.get("timeout_results", 0)) + 1
        pf.confidence = max(config.VALIDATION_ABANDON_CONFIDENCE,
                            round(pf.confidence - config.VALIDATION_DECAY_NULL, 3))
    elif result_class == "ERROR":
        t["error_results"] = int(t.get("error_results", 0)) + 1
    elif result_class == "REFUTED":
        pf.confidence = max(0.1, config.VALIDATION_ABANDON_CONFIDENCE - 0.15)

    # Semantic repetition penalty: re-using a saturated strategy (forced
    # because a class was skipped) decays confidence instead of raising it.
    if (int(t["strategy_uses"].get(strategy, 0))
            >= config.VALIDATION_MAX_STRATEGY_REPEATS
            and result_class in ("NO_SIGNAL", "INFORMATIVE")):
        pf.confidence = max(config.VALIDATION_ABANDON_CONFIDENCE,
                            round(pf.confidence - config.VALIDATION_DECAY_REPEAT, 3))

    decision, reason = validation_decision(
        state, pf, t, result_class,
        confidence_for_escalation=conf_before)
    if decision == "ABANDON":
        t["abandoned"] = True
        t["abandoned_reason"] = reason
        if pf.confidence > config.VALIDATION_ABANDON_CONFIDENCE:
            pf.confidence = max(0.1, config.VALIDATION_ABANDON_CONFIDENCE - 0.05)
    elif decision == "ESCALATE":
        t["escalated"] = True

    pf.priority = _priority_for(pf.confidence)

    return {
        "candidate": key,
        "category": pf.category,
        "target": pf.target,
        "phase": getattr(state, "objective_phase", "VALIDATION"),
        "attempt": t["attempts"],
        "strategy": strategy,
        "tool": tool or "",
        "result_class": result_class,
        "new_evidence": int(new_evidence_delta or 0),
        "confidence_before": t["confidence_track"][-1] if t["confidence_track"] else pf.confidence,
        "confidence_after": pf.confidence,
        "repetition_detected": int(t["strategy_uses"].get(strategy, 0)) > 1,
        "time_spent": round(float(t["time_spent"]), 2),
        "time_remaining": round(max(0.0, remaining_mission_time(state)), 2),
        "decision": decision,
        "reason": reason,
    }


def apply_escalation_step(state: MissionState, elapsed: float = 0.0) -> bool:
    """Record an EXPLOITATION-phase regular step against escalated candidates.

    Guarantees termination: after VALIDATION_ESCALATION_LIMIT exploitation
    steps without proof, every escalated candidate is abandoned. Returns True
    when at least one candidate was abandoned by this call.
    """
    if getattr(state, "objective_phase", "") != "EXPLOITATION":
        return False
    if confirmed_vulnerability(state) is not None:
        from app.nexus.planner import is_full_pentest_mission, pentest_target_findings_met
        if not (is_full_pentest_mission(state) and not pentest_target_findings_met(state)):
            return False
    abandoned_any = False
    for pf in list(getattr(state, "potential_findings", None) or []):
        t = tracker_for(state, candidate_key_of(pf))
        if not t["escalated"] or t["abandoned"]:
            continue
        t["escalated_attempts"] = int(t.get("escalated_attempts", 0)) + 1
        if t["escalated_attempts"] >= config.VALIDATION_ESCALATION_LIMIT:
            t["abandoned"] = True
            t["abandoned_reason"] = (
                f"{t['escalated_attempts']} exploitation step(s) without proof")
            if pf.confidence > config.VALIDATION_ABANDON_CONFIDENCE:
                pf.confidence = max(0.1, config.VALIDATION_ABANDON_CONFIDENCE - 0.05)
            abandoned_any = True
    return abandoned_any


def _priority_for(conf: float) -> str:
    if conf >= 0.7:
        return "high"
    if conf >= 0.5:
        return "medium"
    return "low"


def render_control_line(state: MissionState, pf: PotentialFinding) -> str:
    """Compact validation-control status for prompt rendering."""
    t = tracker_for(state, candidate_key_of(pf))
    status = "validating"
    if t["abandoned"]:
        status = f"abandoned ({t['abandoned_reason']})"
    elif t["escalated"]:
        status = "escalated-to-exploitation"
    return (
        f"    validation control: {status} — attempts {t['attempts']}"
        f"/{config.VALIDATION_MAX_ATTEMPTS_PER_CANDIDATE}, "
        f"informative {t['informative_results']}, null {t['null_results']}, "
        f"error {t['error_results']}, strategies {', '.join(sorted(t['strategy_uses'])) or 'none'}"
    )


def refresh_candidate_abandonment(state: MissionState) -> None:
    """Re-apply abandonment decisions to regenerated candidates.

    Called after generate_validation_candidates/update_potential_findings so
    a tracker-level abandonment is always reflected on the live objects
    (confidence clamp + priority), even when the candidate key is still
    present in the list.
    """
    for pf in list(getattr(state, "potential_findings", None) or []):
        t = tracker_for(state, candidate_key_of(pf))
        if t["abandoned"] and pf.confidence > config.VALIDATION_ABANDON_CONFIDENCE:
            pf.confidence = max(0.1, config.VALIDATION_ABANDON_CONFIDENCE - 0.05)
            pf.priority = _priority_for(pf.confidence)


def is_candidate_skipped_by_memory(state: MissionState, pf: PotentialFinding) -> Tuple[bool, str]:
    """Check if a candidate corresponds to an already-confirmed test signature on an unchanged target.

    Enforces cross-mission persistent memory:
    - Skips identical test signature on unchanged target.
    - Does NOT skip other vulnerability classes on the same endpoint.
    - Does NOT skip different endpoints with the same vulnerability class.
    - Does NOT skip if target version fingerprint changed.
    """
    sec_mem = getattr(state, "security_memory", None)
    if not sec_mem or not isinstance(sec_mem, dict):
        return False, ""
    if sec_mem.get("is_fingerprint_changed", False):
        return False, ""
    skipped_sigs = sec_mem.get("skipped_test_signatures") or set()
    if not skipped_sigs:
        return False, ""

    from app.services.security_memory import normalize_endpoint_path
    target_url = getattr(pf, "target", "") or ""
    ep = normalize_endpoint_path(target_url)
    cat = (getattr(pf, "category", "") or "").lower().strip()

    for sig in skipped_sigs:
        parts = sig.split("|")
        if len(parts) >= 4:
            s_meth, s_ep, s_fam, s_val = parts[0], parts[1], parts[2], parts[3]
            if s_ep == ep:
                fam_match = (
                    s_fam == cat
                    or (cat in ("web_authentication", "sql_injection") and s_fam in ("web_authentication", "sql_injection") and "login" in ep)
                )
                if fam_match:
                    return True, f"previously confirmed finding ({sig}) on unchanged target"
    return False, ""