"""P42 (F-01, F-02, F-11) — challenge ingestion.

Pure functions that take the raw output of a ``local_http_fetch``
(or any HTTP-evidence) call against ``/api/Challenges`` and update
``state.challenge_state``. Idempotent: re-ingesting the same
catalog does NOT create duplicate logical challenges; it updates
the existing ones. Multiple completion events for the same
challenge bump ``raw_observation_count`` but the logical record
remains one.

Architecturally this module is the SOLE bridge between the
HTTP-evidence flow and ``MissionState.challenge_state``. Any other
caller is a duplicate path and is forbidden.
"""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional

from app.nexus.challenge_catalog import (
    ChallengeRecord,
    by_key,
    catalog_summary,
    merge_completion_observation,
    parse_challenge_catalog,
    solved_records,
    unsolved_records,
)
from app.nexus.models import MissionState


_CHALLENGES_PATHS = (
    "/api/challenges",
    "/api/challenges/",
    "/api/challenges?",
    "/challenges",
    "/rest/challenges",
)


def looks_like_challenges_payload(text: str) -> bool:
    """Cheap heuristic for the Juice Shop /api/Challenges response.

    Returns True when ``text`` parses as JSON and contains at least
    one object with a "name" or "key" field, or is a list of such
    objects. Used by the planner to decide whether a step's output
    should be ingested as a challenge catalog.
    """
    if not text:
        return False
    # Look for either {"data": [...]} (Juice Shop) or {"challenges": [...]}.
    if '"data"' in text and "[" in text:
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                if isinstance(obj.get("data"), list) and obj["data"]:
                    first = obj["data"][0]
                    if isinstance(first, dict) and (
                        "name" in first or "key" in first
                    ):
                        return True
                if isinstance(obj.get("challenges"), list) and obj["challenges"]:
                    first = obj["challenges"][0]
                    if isinstance(first, dict) and (
                        "name" in first or "key" in first
                    ):
                        return True
        except Exception:
            pass
    if text.lstrip().startswith("[") and (
        '"name"' in text or '"key"' in text
    ):
        try:
            obj = json.loads(text)
            if isinstance(obj, list) and obj and isinstance(obj[0], dict):
                if "name" in obj[0] or "key" in obj[0]:
                    return True
        except Exception:
            pass
    return False


def ingest_challenge_catalog(state: MissionState, raw_output: str,
                             source_url: str = "/api/Challenges",
                             evidence_id: str = "") -> Dict[str, Any]:
    """Parse the raw HTTP response and populate ``state.challenge_state``.

    Returns a small dict describing the ingestion outcome (count of
    new / updated / solved records) so the planner can decide whether
    to escalate. Never raises — a malformed catalog is treated as
    "no catalog ingested".
    """
    summary: Dict[str, Any] = {
        "new_records": 0,
        "updated_records": 0,
        "solved_records": 0,
        "total": 0,
    }
    if not raw_output:
        return summary
    try:
        payload = json.loads(raw_output)
    except Exception:
        return summary
    records = parse_challenge_catalog(payload, source_url=source_url)
    if not records:
        return summary

    # Existing records indexed by key OR id so we update rather than
    # duplicate.
    existing = by_key(list(state.challenge_state.values()))
    for rec in records:
        prev = existing.get(rec.key) or existing.get(rec.challenge_id)
        if prev is None:
            state.challenge_state[rec.key] = rec
            if rec.solved:
                merge_completion_observation(rec, True, time.time(),
                                             evidence_id)
                summary["solved_records"] += 1
            summary["new_records"] += 1
            continue
        # Merge: keep the older metadata (categories, descriptions),
        # but refresh the solved flag — the catalog is the source of
        # truth for the current solved status.
        was_solved = bool(getattr(prev, "solved", False))
        if rec.solved:
            merge_completion_observation(prev, True, time.time(),
                                         evidence_id)
        if prev.solved != rec.solved:
            prev.solved = rec.solved
            prev.disabled = rec.disabled
            prev.solved_at = time.time() if rec.solved else 0.0
        # Track the raw observation explicitly so duplicate ingestion
        # events still register.
        prev.raw_observation_count = (prev.raw_observation_count or 0) + 1
        if evidence_id and evidence_id not in (prev.evidence_refs or []):
            prev.evidence_refs = list(prev.evidence_refs or []) + [evidence_id]
        # Refresh hint fields in case the catalog updated.
        for h in rec.endpoint_hints:
            if h not in prev.endpoint_hints:
                prev.endpoint_hints.append(h)
        if rec.solved and not was_solved:
            summary["solved_records"] += 1
        summary["updated_records"] += 1

    # Always append a raw event so the audit trail records the
    # ingestion (multiple observations of the same logical
    # challenge stay separate at the raw level).
    state.challenge_events.append({
        "kind": "catalog_ingest",
        "source_url": source_url,
        "evidence_id": evidence_id,
        "ts": time.time(),
        "total": len(records),
        "solved": sum(1 for r in records if r.solved),
    })
    summary["total"] = len(records)
    summary["summary"] = catalog_summary(records)
    return summary


def ingest_challenge_completion_event(state: MissionState, *,
                                      challenge_key: str,
                                      solved: bool,
                                      evidence_id: str = "",
                                      source: str = "frontend_notification",
                                      family_hint: str = "",
                                      name: str = "",
                                      category: str = "") -> Optional[ChallengeRecord]:
    """Record a completion observation (frontend toast, /api/Challenges poll,
    validator success) for a specific challenge.

    Idempotent: repeated observations of the same key NEVER create a
    second logical challenge. If the challenge is unknown (not yet in
    ``state.challenge_state``) a thin record is created so the
    observation is still tracked; subsequent catalog ingestion merges
    the metadata.

    Returns the (mutated) record, or None if the key is empty.
    """
    if not challenge_key:
        return None
    existing = state.challenge_state.get(challenge_key)
    if existing is None:
        rec = ChallengeRecord(
            challenge_id=challenge_key,
            key=challenge_key,
            name=name or challenge_key,
            category=category or family_hint or "Unknown",
            description="",
            family_hint=family_hint or category or "",
        )
        state.challenge_state[challenge_key] = rec
        existing = rec
    merge_completion_observation(existing, solved, time.time(), evidence_id)
    state.challenge_events.append({
        "kind": "completion_event",
        "challenge_key": challenge_key,
        "solved": bool(solved),
        "evidence_id": evidence_id,
        "source": source,
        "family_hint": family_hint,
        "ts": time.time(),
    })
    return existing


def challenge_progress_block(state: MissionState) -> str:
    """Render a compact progress block for the reflection prompt.

    Per P42 §13: do NOT flood the prompt with the entire challenge
    catalog. Return only decision-relevant information:
    * total / solved / unsolved counts
    * unsolved families (categories)
    * high-value unsolved endpoint_hints

    Returns an empty string when no challenges have been ingested.
    """
    # Accept both a MissionState object and a dict (post-model_dump).
    if isinstance(state, dict):
        cs = state.get("challenge_state") or {}
    else:
        cs = getattr(state, "challenge_state", None) or {}
    if not cs:
        return ""
    total = len(cs)
    solved = 0
    unsolved = 0
    families: Dict[str, int] = {}
    high_value_hints: List[str] = []
    for k, r in cs.items():
        if isinstance(r, dict):
            rec_solved = bool(r.get("solved"))
            rec_disabled = bool(r.get("disabled"))
        else:
            rec_solved = bool(getattr(r, "solved", False))
            rec_disabled = bool(getattr(r, "disabled", False))
        if rec_solved:
            solved += 1
        else:
            unsolved += 1
        if rec_solved or rec_disabled:
            continue
        if isinstance(r, dict):
            cat = r.get("category") or ""
            hints = r.get("endpoint_hints") or []
        else:
            cat = getattr(r, "category", "") or ""
            hints = getattr(r, "endpoint_hints", []) or []
        if cat:
            families[cat] = families.get(cat, 0) + 1
        for h in hints[:2]:
            if h and h not in high_value_hints:
                high_value_hints.append(h)
    lines = [
        "",
        "CHALLENGE PROGRESS",
        f"Solved: {solved} / {total}",
        f"Unsolved families: {', '.join(sorted(families)) or '(none)'}",
    ]
    if high_value_hints:
        lines.append(f"High-value unsolved surfaces: {', '.join(high_value_hints[:8])}")
    lines.append("")
    return "\n".join(lines)


def unsolved_challenge_count(state: MissionState) -> int:
    if isinstance(state, dict):
        cs = state.get("challenge_state") or {}
    else:
        cs = getattr(state, "challenge_state", None) or {}
    if not cs:
        return 0
    n = 0
    for r in cs.values():
        if isinstance(r, dict):
            rec_solved = bool(r.get("solved"))
            rec_disabled = bool(r.get("disabled"))
        else:
            rec_solved = bool(getattr(r, "solved", False))
            rec_disabled = bool(getattr(r, "disabled", False))
        if not rec_solved and not rec_disabled:
            n += 1
    return n


def solved_challenge_count(state: MissionState) -> int:
    if isinstance(state, dict):
        cs = state.get("challenge_state") or {}
    else:
        cs = getattr(state, "challenge_state", None) or {}
    if not cs:
        return 0
    return sum(
        1 for r in cs.values()
        if (r.get("solved") if isinstance(r, dict) else getattr(r, "solved", False))
    )