"""P40 (Part 13): Challenge catalog parser.

OWASP Juice Shop exposes a challenge catalog at ``/api/Challenges``. This
module parses that catalog into structured ``ChallengeRecord`` entries and
produces a challenge candidate graph. It does NOT mark challenges solved
— actual completion still requires objective-specific proof.

The parser is generic over any JSON object that has the documented
challenge shape (id, key, name, category, description, difficulty,
solved, disabled, references, tags, etc.) so other applications exposing
similar catalogs can be ingested by the same path.

P42 (F-01, F-02, F-11) — typed challenge state:
* ``ChallengeRecord`` is now a Pydantic model (was a dataclass) so it
  can live on ``MissionState.challenge_state`` without bespoke
  serialization.
* The record carries ``solved_at`` (timestamp of the most recent
  completion observation) and ``evidence_refs`` (ids of evidence
  items that observed the completion) so idempotent updates from
  duplicate observations never create duplicate logical challenges.
* The record is intentionally GENERIC: it works for Juice Shop, for
  any other catalog exposing a similar shape, and for tests using
  arbitrary challenge names. Do NOT hard-code specific challenge
  names here — the P42 audit specifically forbids that.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


class ChallengeRecord(BaseModel):
    """A typed, first-class challenge record.

    This is the SOLE object that represents a Juice Shop (or
    equivalent) challenge inside AegisCore. It is intentionally
    generic over challenge names so the same type covers every
    challenge the planner may encounter.
    """

    model_config = ConfigDict(extra="ignore")

    challenge_id: str
    key: str
    name: str
    category: str
    description: str
    difficulty: int = 0
    solved: bool = False
    disabled: bool = False
    # Timestamp of the most recent completion observation. 0 = unsolved.
    solved_at: float = 0.0
    # Ids of evidence items that observed this challenge being solved.
    # Idempotent — repeated observations append but the logical record
    # remains one.
    evidence_refs: List[str] = Field(default_factory=list)
    # How many raw completion events have been observed for this challenge.
    raw_observation_count: int = 0
    tags: List[str] = Field(default_factory=list)
    references: List[str] = Field(default_factory=list)
    coding_challenge_status: int = 0
    has_coding_challenge: bool = False
    dependencies: List[str] = Field(default_factory=list)
    mitigation_url: str = ""
    endpoint_hints: List[str] = Field(default_factory=list)
    # Provenance
    source_url: str = ""
    # Family hint used by the capability ranker to prefer families
    # whose challenges are unsolved.
    family_hint: str = ""
    raw: Dict[str, Any] = Field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return self.model_dump()


def parse_challenge_catalog(payload: Any, source_url: str = "") -> List[ChallengeRecord]:
    """Parse a challenge catalog response.

    Accepts:
      * a bare list of challenge dicts
      * a dict with a ``data`` key (the Juice Shop shape)
      * a dict with a ``challenges`` key
    """
    challenges: List[Dict[str, Any]] = []
    if isinstance(payload, list):
        challenges = [c for c in payload if isinstance(c, dict)]
    elif isinstance(payload, dict):
        if isinstance(payload.get("data"), list):
            challenges = [c for c in payload["data"] if isinstance(c, dict)]
        elif isinstance(payload.get("challenges"), list):
            challenges = [c for c in payload["challenges"] if isinstance(c, dict)]
        else:
            challenges = [payload]
    out: List[ChallengeRecord] = []
    for ch in challenges:
        cid = str(ch.get("id") or ch.get("challengeId") or ch.get("key") or "")
        if not cid:
            continue
        rec = ChallengeRecord(
            challenge_id=cid,
            key=str(ch.get("key") or ch.get("id") or cid),
            name=str(ch.get("name") or ""),
            category=str(ch.get("category") or "Uncategorized"),
            description=str(ch.get("description") or ""),
            difficulty=int(ch.get("difficulty") or 0),
            solved=bool(ch.get("solved") or ch.get("isSolved") or False),
            disabled=bool(ch.get("disabled") or ch.get("disabledEnv") or False),
            tags=[str(t) for t in (ch.get("tags") or []) if t is not None],
            references=[str(r) for r in (ch.get("references") or []) if r],
            coding_challenge_status=int(ch.get("codingChallengeStatus") or 0),
            has_coding_challenge=bool(ch.get("hasCodingChallenge") or False),
            dependencies=[str(d) for d in (ch.get("ChallengeDependencies") or [])
                         if d is not None],
            mitigation_url=str(ch.get("mitigationUrl") or ""),
            source_url=source_url,
            family_hint=str(ch.get("category") or ""),
            raw=ch,
        )
        # Heuristic: many challenge names contain the endpoint path
        # (e.g. "Login Admin" -> /rest/user/login). This is informational;
        # the actual surface is not "confirmed" because the catalog is
        # metadata, not a probe.
        for hint in _extract_endpoint_hints(rec.name, rec.description,
                                            rec.references):
            if hint not in rec.endpoint_hints:
                rec.endpoint_hints.append(hint)
        out.append(rec)
    return out


def _extract_endpoint_hints(name: str, description: str,
                            references: List[str]) -> List[str]:
    import re
    hints: List[str] = []
    text = " ".join([name or "", description or ""] + references)
    # Heuristic: a /rest/... or /api/... path mentioned anywhere
    for m in re.finditer(r"(/rest/[A-Za-z0-9_/\-{}:.]+)", text):
        p = m.group(1).rstrip(".,)")
        if p and p not in hints:
            hints.append(p)
    for m in re.finditer(r"(/api/[A-Za-z0-9_/\-{}:.]+)", text):
        p = m.group(1).rstrip(".,)")
        if p and p not in hints:
            hints.append(p)
    return hints


def unsolved_records(records: List[ChallengeRecord]) -> List[ChallengeRecord]:
    return [r for r in records if not r.solved and not r.disabled]


def solved_records(records: List[ChallengeRecord]) -> List[ChallengeRecord]:
    return [r for r in records if r.solved]


def by_key(records: List[ChallengeRecord]) -> Dict[str, ChallengeRecord]:
    out: Dict[str, ChallengeRecord] = {}
    for r in records:
        # First writer wins for the same key, but we also index by
        # ``challenge_id`` so two records with different keys but the
        # same id (legacy data) still collapse.
        out.setdefault(r.key, r)
        out.setdefault(r.challenge_id, r)
    return out


def catalog_summary(records: List[ChallengeRecord]) -> Dict[str, Any]:
    unsolved = unsolved_records(records)
    by_category: Dict[str, int] = {}
    for r in records:
        by_category[r.category] = by_category.get(r.category, 0) + 1
    return {
        "total": len(records),
        "solved": sum(1 for r in records if r.solved),
        "unsolved": len(unsolved),
        "disabled": sum(1 for r in records if r.disabled),
        "by_category": by_category,
        "source_url": records[0].source_url if records else "",
    }


def merge_completion_observation(record: ChallengeRecord,
                                 solved: bool, ts: float,
                                 evidence_id: str) -> ChallengeRecord:
    """Apply a completion observation idempotently.

    The same challenge may be observed multiple times (e.g. a
    notification, an /api/Challenges poll, a frontend toast). This
    function never creates a second record — it updates the existing
    one in place. Repeated solved observations bump
    ``raw_observation_count`` but do not duplicate ``evidence_refs``;
    an unsolved observation that follows a solved one is recorded but
    does NOT downgrade ``solved``.

    Returns the (mutated) record.
    """
    record.raw_observation_count = (record.raw_observation_count or 0) + 1
    if solved:
        record.solved = True
        if ts > (record.solved_at or 0.0):
            record.solved_at = ts
        if evidence_id and evidence_id not in (record.evidence_refs or []):
            record.evidence_refs = list(record.evidence_refs or []) + [evidence_id]
    return record
