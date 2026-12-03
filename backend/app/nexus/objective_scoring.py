"""P41-PL — Objective scoring (Phase 8).

The legacy ``PROOF_OF_EXPLOIT`` was a single scalar that the planner
silently inflated on every generic evidence accumulation — root-page
retrieval was enough to push it to 60%.

This module replaces it with independent dimensions:

    reachability_score        (target alive, port reachable)
    recon_score                (banner, headers, technology identified)
    enumeration_score          (endpoints, parameters, attack surface)
    attack_surface_score       (registry + surfaces + JS bundles)
    hypothesis_score           (hypotheses materialised from evidence)
    validation_score           (validated observations — not findings yet)
    exploitation_score         (PROVEN exploitation: flag, RCE, dump)
    evidence_score             (raw evidence items accumulated)

Each dimension is a float in [0.0, 1.0]. ``exploitation_score`` STARTS
AT 0.0 and is ONLY bumped by a proof-grade artifact. Examples that
MUST NOT increase exploitation_score:

* HTTP 200
* "application detected"
* "Angular detected"
* "route discovered"
* "directory found"
* "scanner ran"
* "scanner found no CVEs"
* "negative CVE search"

The planner consults :func:`exploit_progress` to render the UI.

P41-PL: the actual score object is the Pydantic
:class:`app.nexus.models.ObjectiveScoresModel` so model_dump /
validate / serialization work. The dataclass in this module is the
legacy API used by callers that operate on a transient bump-target;
it is converted to/from the Pydantic model at the field boundary.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

# Re-export the Pydantic model under the historical name so legacy
# imports keep working.
from app.nexus.models import ObjectiveScoresModel as ObjectiveScores  # noqa: F401


# ── Dimension weights (single source of truth) ──────────────────────────────
# Not used for arithmetic today; provided so the UI can render a stable
# bar. Kept intentionally tiny.

DIMENSION_NAMES = (
    "reachability_score",
    "recon_score",
    "enumeration_score",
    "attack_surface_score",
    "hypothesis_score",
    "validation_score",
    "exploitation_score",
    "evidence_score",
)


# ── bump helpers used by the planner ─────────────────────────────────────────

# Reachability proof patterns — only a real liveness signal bumps this.
REACHABILITY_TOOL_SUCCESS = {"local_http_fetch", "curl", "nmap", "ping"}
# Hypothesis keywords — these bump hypothesis_score only.
HYPOTHESIS_KEYWORDS = (
    "sql_injection", "xss", "ssrf", "auth_bypass", "idor",
    "injection", "vulnerable", "exploit", "bypass",
)


def exploit_progress(scores: ObjectiveScores) -> float:
    """Back-compat consumer of the old scalar ``PROOF_OF_EXPLOIT``.

    Returns ``scores.exploitation_score`` so existing UIs do not break.
    A future consumer must not pass this scalar anywhere that previously
    inflated it on recon evidence."""
    return float(scores.exploitation_score or 0.0)


# ── disallowed patterns (Phase 8 — exploitation MUST NOT increase from) ─────

# Strings that, when found in raw tool output, MUST NOT increase
# exploitation_score. The planner consults this list when classifying a
# new piece of evidence.
EXPLOITATION_DISALLOWED_OBSERVATIONS = frozenset({
    "http 200", "http ok", "application detected", "angular detected",
    "react detected", "framework detected", "service detected",
    "version disclosure", "no cvss",
})


def observation_increments_exploitation(observation_text: str) -> bool:
    """True when an observation contains proof of exploitation. The
    default behaviour (no pattern match) is False — i.e. NO observation
    increments exploitation_score without explicit positive proof."""
    if not observation_text:
        return False
    text = observation_text.strip().lower()
    # Disallowed: explicit "no CVE" / "service detected" patterns are
    # never proof of exploitation.
    for d in EXPLOITATION_DISALLOWED_OBSERVATIONS:
        if d in text:
            return False
    # Proof patterns: explicit flag capture, RCE, dump, "confirmed"
    # in the proof sense (never the procedural "sql injection tests
    # performed").
    proof_markers = (
        "flag ", "captured flag", "proof-grade", "shell obtained",
        "rce achieved", "root shell", "credentials captured",
        "exploit successful", "validated: flag",
        "extracted archive key",
    )
    return any(m in text for m in proof_markers)


def observation_increments_recon(observation_text: str) -> bool:
    """True when an observation is a banner / header / technology
    detection (counts toward recon_score, never exploitation_score)."""
    if not observation_text:
        return False
    text = observation_text.lower()
    return any(k in text for k in (
        "server:", "x-powered-by:", "framework", "version",
        "identified as", "detected", "running", "header",
    ))