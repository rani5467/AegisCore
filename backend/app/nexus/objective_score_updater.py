"""P41-PL: Authoritative ObjectiveScoreUpdater (RULE 6).

The only entry point that mutates the mission's ``ObjectiveScoresModel``.
Every other piece of code reads the scores; nothing else calls
``bump_*`` on a live model.

Each call records a ``score_event`` in ``state.score_events`` so the
benchmark can prove which production outcome changed which score and
why. Negative evidence, recon evidence, and observations from non-
exploit tools can NEVER move ``exploitation_score`` or
``validation_score`` forward — the only positive signal for those two
dimensions is a typed validator's ``CONFIRMED`` result.

The mutation log is bounded (``SCORE_EVENTS_CAP``); old events are
evicted in FIFO order so serialization cost stays predictable.

Architectural rules this module enforces:
  * port discovery != exploitation
  * HTTP 200 != exploitation
  * directory discovery != exploitation
  * technology identification != exploitation
  * multi-tool agreement != exploitation
  * negative evidence != validation / exploitation
  * only explicit proof-grade evidence may increase exploitation
  * only a validator's CONFIRMED result may increase validation
"""
from __future__ import annotations

import time
from typing import Any, Dict, Optional

from app.nexus.execution_outcome import (
    ExecutionOutcome, FailureType, is_target_response,
)
from app.nexus.models import (
    EvidenceItem, EvidencePolarity, MissionState, ObjectiveScoresModel,
)


SCORE_EVENTS_CAP = 200


def _ensure_scores(state: MissionState) -> ObjectiveScoresModel:
    """Lazily create the authoritative scores object on the state."""
    scores = getattr(state, "objective_scores", None)
    if scores is None:
        scores = ObjectiveScoresModel()
        state.objective_scores = scores
    return scores


def _record_event(state: MissionState, dimension: str, before: float,
                  after: float, source: str, reason: str,
                  evidence_refs: Optional[list] = None,
                  extra: Optional[Dict[str, Any]] = None) -> None:
    """Append a redacted record to ``state.score_events`` (bounded)."""
    events = getattr(state, "score_events", None)
    if events is None:
        events = []
        state.score_events = events
    record = {
        "ts": time.time(),
        "dimension": dimension,
        "before": round(before, 4),
        "after": round(after, 4),
        "delta": round(after - before, 4),
        "source": source,
        "reason": reason[:240],
    }
    if evidence_refs:
        record["evidence_refs"] = list(evidence_refs)[:8]
    if extra:
        record["extra"] = {k: str(v)[:200] for k, v in extra.items()}
    events.append(record)
    if len(events) > SCORE_EVENTS_CAP:
        del events[: len(events) - SCORE_EVENTS_CAP]


# ── Dimension helpers (the ONLY writers) ─────────────────────────────────────

def bump_reachability(state: MissionState, *, source: str = "tool",
                      reason: str = "target reached",
                      evidence_refs: Optional[list] = None) -> None:
    """Reachability proof: a tool that proves the target is alive."""
    s = _ensure_scores(state)
    before = s.reachability_score
    s.bump_reachability(0.1)
    _record_event(state, "reachability_score", before, s.reachability_score,
                  source, reason, evidence_refs)


def bump_recon(state: MissionState, *, source: str = "tool",
               reason: str = "banner / fingerprint",
               evidence_refs: Optional[list] = None) -> None:
    """Recon evidence: header, banner, technology fingerprint, directory.

    Never touches exploitation / validation."""
    s = _ensure_scores(state)
    before = s.recon_score
    s.bump_recon(0.05)
    _record_event(state, "recon_score", before, s.recon_score,
                  source, reason, evidence_refs)


def bump_enumeration(state: MissionState, *, source: str = "tool",
                     reason: str = "endpoint / parameter discovered",
                     evidence_refs: Optional[list] = None) -> None:
    s = _ensure_scores(state)
    before = s.enumeration_score
    s.bump_enumeration(0.05)
    _record_event(state, "enumeration_score", before, s.enumeration_score,
                  source, reason, evidence_refs)


def bump_hypothesis(state: MissionState, *, source: str = "hypothesis",
                    reason: str = "candidate created from evidence",
                    evidence_refs: Optional[list] = None) -> None:
    s = _ensure_scores(state)
    before = s.hypothesis_score
    s.bump_hypothesis(0.05)
    _record_event(state, "hypothesis_score", before, s.hypothesis_score,
                  source, reason, evidence_refs)


def bump_validation(state: MissionState, *, source: str,
                    reason: str,
                    evidence_refs: Optional[list] = None) -> None:
    """Validation proof: an AUTHORITATIVE validator (not inference)
    emitted a CONFIRMED result for the candidate.

    RULE 6: only validator CONFIRMED may move validation_score.
    ``source`` MUST be a registered validator id; the planner code
    calls this from validation.py when a deterministic validator
    runs successfully, never from observation text.
    """
    s = _ensure_scores(state)
    before = s.validation_score
    s.bump_validation(0.1)
    _record_event(state, "validation_score", before, s.validation_score,
                  source, reason, evidence_refs)


def bump_exploitation(state: MissionState, *, source: str,
                      reason: str,
                      evidence_refs: Optional[list] = None) -> None:
    """Exploitation proof: a validator CONFIRMED proof-grade exploitation
    (flag token, RCE, credential dump). Only explicit proof-grade evidence
    from a registered validator may invoke this entry point.
    """
    s = _ensure_scores(state)
    before = s.exploitation_score
    s.bump_exploitation(0.1)
    _record_event(state, "exploitation_score", before, s.exploitation_score,
                  source, reason, evidence_refs)


# ── Single authoritative entry point ─────────────────────────────────────────

# Tools whose success counts as reachability proof.
_REACHABILITY_TOOLS = {
    "local_http_fetch", "nmap", "ping", "nc", "ncat", "curl", "wget",
    "sqlmap", "nuclei", "nikto", "gobuster", "ffuf", "dirsearch",
    "dirb", "wfuzz", "whatweb", "wpscan",
}

# Tools whose success counts as a recon-class observation (banner, header,
# tech fingerprint, directory listing). These may bump recon_score ONLY,
# not exploitation / validation.
_RECON_ONLY_TOOLS = {
    "nmap", "whatweb", "wpscan", "nikto", "gobuster", "ffuf", "dirsearch",
    "dirb", "wfuzz", "nuclei", "katana",
}


def apply_outcome(state: MissionState, outcome: ExecutionOutcome,
                  *, evidence_refs: Optional[list] = None,
                  validator_id: Optional[str] = None,
                  validator_confirmed: bool = False,
                  polarity: Optional[str] = None) -> None:
    """THE authoritative outcome -> score entry point.

    The planner / executor MUST call this for every step it executes
    so the benchmark diagnostics can prove which production event
    moved each score.

    Decisions:
      * a successful reachability tool (TCP connect / HTTP fetch / nmap)
        bumps ``reachability_score``;
      * any tool that returns a banner, header, technology hint or
        directory listing bumps ``recon_score`` — and ONLY recon_score
        (never exploitation or validation);
      * evidence polarity NEGATIVE is recorded but does not move
        exploitation / validation scores in either direction;
      * ``validator_confirmed=True`` with a non-empty ``validator_id``
        bumps ``validation_score`` and may bump ``exploitation_score``
        if the validator's category is proof-grade exploitation.
    """
    if outcome is None:
        return
    tool = outcome.tool or ""
    success = bool(outcome.success)
    src = f"tool:{tool}" if not validator_id else f"validator:{validator_id}"
    refs = list(evidence_refs or [])

    # Reachability proof
    if success and tool in _REACHABILITY_TOOLS:
        bump_reachability(state, source=src,
                          reason=f"{tool} reached the target",
                          evidence_refs=refs)

    # Recon-only tools
    if success and tool in _RECON_ONLY_TOOLS:
        bump_recon(state, source=src,
                   reason=f"{tool} produced recon observation",
                   evidence_refs=refs)

    # Negative evidence: recorded, but never moves exploitation/validation.
    if (polarity or "").lower() == EvidencePolarity.NEGATIVE.value:
        _record_event(state, "polarity", 0.0, 0.0, src,
                      "negative evidence observed; no score change",
                      refs, extra={"polarity": "negative"})

    # Validator-driven confirmation. Only validator CONFIRMED may bump
    # validation / exploitation — and only when a validator id is present.
    if validator_confirmed and validator_id:
        bump_validation(state, source=src,
                        reason=f"validator {validator_id} confirmed",
                        evidence_refs=refs)
        # Exploitation only for proof-grade validators (flag capture,
        # RCE, dump). Other validators (auth bypass) bump validation
        # but not exploitation — exploitation stays a separate gate.
        if (validator_id.startswith("flag_")
                or validator_id.startswith("rce_")
                or validator_id.startswith("dump_")):
            bump_exploitation(state, source=src,
                              reason=f"validator {validator_id} confirmed proof-grade exploitation",
                              evidence_refs=refs)


def apply_evidence(state: MissionState, item: EvidenceItem) -> None:
    """Single entry point for adding a new evidence item to the score
    model. Enforces RULE 2 (negative evidence never bumps validation /
    exploitation) and RULE 6 (only proof-grade positive evidence may
    bump exploitation, and only via a validator)."""
    if item is None:
        return
    pol = (getattr(item, "polarity", "") or "neutral").lower()
    kind = (getattr(item, "observation_kind", "") or "generic").lower()
    from app.nexus.benchmark import is_benchmark_mode, is_benchmark_metadata_endpoint
    if (kind == "benchmark_metadata"
            or getattr(item, "reconciled_state", "") == "BENCHMARK_METADATA"
            or (is_benchmark_mode(state) and (
                is_benchmark_metadata_endpoint(getattr(item, "target", "") or "")
                or is_benchmark_metadata_endpoint(getattr(item, "request_url", "") or "")
                or is_benchmark_metadata_endpoint(getattr(item, "endpoint", "") or "")
            ))):
        return

    # A new evidence item always nudges the evidence_score so the
    # benchmark can observe raw accumulation (RULE 6 / R).
    s = _ensure_scores(state)
    before = s.evidence_score
    s.evidence_score = min(1.0, s.evidence_score + 0.02)
    _record_event(state, "evidence_score", before, s.evidence_score,
                  f"tool:{item.source_tool}", "new evidence item",
                  [item.id], extra={"kind": kind, "polarity": pol})

    if pol == EvidencePolarity.NEGATIVE.value:
        return  # RULE 2 — do not touch exploitation / validation
    if pol == EvidencePolarity.POSITIVE.value and item.validator_id:
        if kind in ("injection_indicator", "ssrf_indicator",
                    "xss_reflection", "authentication_signal"):
            bump_hypothesis(state, source=f"tool:{item.source_tool}",
                            reason="positive observation; candidate strengthened",
                            evidence_refs=[item.id])


def ensure_scores(state: MissionState) -> ObjectiveScoresModel:
    """Public accessor used by invariants/diagnostics to lazily
    attach the score model without writing to it."""
    return _ensure_scores(state)
