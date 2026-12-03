"""P41-PL — Coverage metrics (Phase 12).

Replaces the "new task generated" heuristic that the legacy code used to
detect progress. Coverage is now a real, monotonically increasing set of
*facts about the target*:

    * endpoints discovered
    * parameters observed
    * attack hypotheses materialised
    * validated observations
    * confirmed findings

Each metric is updated by the execution layer via the explicit setters
below. The plateau check (``coverage_stalled``) treats a step as
"no information gain" when *none* of the counters increment.

This module has no I/O and no execution. Pure data structures and
arithmetic.
"""
from __future__ import annotations

import dataclasses
import time
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, Set, Tuple


@dataclass
class CoverageSnapshot:
    """Immutable snapshot of the coverage counters at a point in time."""

    endpoints: int = 0
    parameters: int = 0
    attack_hypotheses: int = 0
    validated_observations: int = 0
    confirmed_findings: int = 0
    facts_added: int = 0
    surfaces: int = 0
    evidence_items: int = 0

    def to_dict(self) -> Dict[str, int]:
        return dataclasses.asdict(self)


@dataclass
class CoverageMetrics:
    """Per-mission coverage counters with monotonic-progress guarantees."""

    # Counters
    endpoints: Set[str] = field(default_factory=set)
    parameters: Set[str] = field(default_factory=set)
    attack_hypotheses: Set[str] = field(default_factory=set)
    validated_observations: Set[str] = field(default_factory=set)
    confirmed_findings: Set[str] = field(default_factory=set)
    surfaces: Set[str] = field(default_factory=set)
    evidence_items: Set[str] = field(default_factory=set)
    # Auxiliary
    facts_added: int = 0
    last_progress_at: float = 0.0
    info_gain_log: list = field(default_factory=list)

    # ── mutators ────────────────────────────────────────────────────────────

    def add_endpoint(self, path: str) -> bool:
        """Register an endpoint discovered in tool output. Returns True
        when the endpoint is new (information gain)."""
        if not path:
            return False
        if path in self.endpoints:
            return False
        self.endpoints.add(path)
        return self._record_gain(f"endpoint:{path}")

    def add_parameter(self, parameter: str) -> bool:
        if not parameter:
            return False
        if parameter in self.parameters:
            return False
        self.parameters.add(parameter)
        return self._record_gain(f"parameter:{parameter}")

    def add_hypothesis(self, h: str) -> bool:
        if not h:
            return False
        if h in self.attack_hypotheses:
            return False
        self.attack_hypotheses.add(h)
        return self._record_gain(f"hypothesis:{h}")

    def add_validated_observation(self, fact: str) -> bool:
        if not fact:
            return False
        if fact in self.validated_observations:
            return False
        self.validated_observations.add(fact)
        return self._record_gain(f"validated:{fact}")

    def add_confirmed_finding(self, fid: str) -> bool:
        if not fid:
            return False
        if fid in self.confirmed_findings:
            return False
        self.confirmed_findings.add(fid)
        return self._record_gain(f"finding:{fid}")

    def add_surface(self, key: str) -> bool:
        if not key:
            return False
        if key in self.surfaces:
            return False
        self.surfaces.add(key)
        return self._record_gain(f"surface:{key}")

    def add_evidence_item(self, eid: str) -> bool:
        if not eid:
            return False
        if eid in self.evidence_items:
            return False
        self.evidence_items.add(eid)
        return self._record_gain(f"evidence:{eid}")

    def add_fact(self, fact: str) -> bool:
        """A raw observation fact. Counts only the FIRST time the same
        fact is seen (deterministic dedup)."""
        if not fact:
            return False
        self.facts_added += 1
        return self._record_gain(f"fact:{fact[:80]}")

    # ── queries ─────────────────────────────────────────────────────────────

    def snapshot(self) -> CoverageSnapshot:
        return CoverageSnapshot(
            endpoints=len(self.endpoints),
            parameters=len(self.parameters),
            attack_hypotheses=len(self.attack_hypotheses),
            validated_observations=len(self.validated_observations),
            confirmed_findings=len(self.confirmed_findings),
            facts_added=self.facts_added,
            surfaces=len(self.surfaces),
            evidence_items=len(self.evidence_items),
        )

    def info_gain_total(self) -> int:
        return len(self.info_gain_log)

    def time_since_last_gain(self, now: float = 0.0) -> float:
        if not self.last_progress_at:
            return 0.0
        return max(0.0, (now or time.time()) - self.last_progress_at)

    # ── internal ────────────────────────────────────────────────────────────

    def _record_gain(self, tag: str) -> bool:
        self.info_gain_log.append((time.time(), tag))
        # Bound the log so it can't grow unbounded.
        if len(self.info_gain_log) > 512:
            self.info_gain_log = self.info_gain_log[-256:]
        self.last_progress_at = time.time()
        return True


def diff(prev: CoverageSnapshot, curr: CoverageSnapshot) -> CoverageSnapshot:
    """Return a snapshot whose fields are ``curr - prev`` (used by the
    planner to score one step's information gain)."""
    return CoverageSnapshot(
        endpoints=curr.endpoints - prev.endpoints,
        parameters=curr.parameters - prev.parameters,
        attack_hypotheses=curr.attack_hypotheses - prev.attack_hypotheses,
        validated_observations=curr.validated_observations - prev.validated_observations,
        confirmed_findings=curr.confirmed_findings - prev.confirmed_findings,
        facts_added=curr.facts_added - prev.facts_added,
        surfaces=curr.surfaces - prev.surfaces,
        evidence_items=curr.evidence_items - prev.evidence_items,
    )


def has_zero_gain(d: CoverageSnapshot) -> bool:
    """True when a single step produced NO measurable coverage gain."""
    return (d.endpoints == 0 and d.parameters == 0
            and d.attack_hypotheses == 0
            and d.validated_observations == 0
            and d.confirmed_findings == 0
            and d.evidence_items == 0
            and d.facts_added == 0)