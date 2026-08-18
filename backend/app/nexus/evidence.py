"""P4-B.7: Evidence normalization + deduplication.

One fact per :class:`EvidenceItem`; the same fact from repeated scans becomes
ONE item with multiple references. ``MissionState.evidence`` (the flat string
list) is derived from the deduplicated facts, so its length equals the number
of *unique* facts — the P4 problem of "10 evidence items for 3 facts" is
eliminated.

The ``new_fact`` signal returned by :meth:`EvidenceStore.add` is the measurable
"new evidence" signal used by the plateau logic (P4-B.5).
"""
from __future__ import annotations

import re
import time
from typing import List, Tuple

from app.nexus.models import EvidenceItem


def normalize_fact(text: str) -> str:
    """Canonical fact key: lowercased, whitespace-collapsed, punctuation-stripped."""
    if not text:
        return ""
    t = re.sub(r"\s+", " ", text).strip()
    t = t.lower().rstrip(".!?")
    t = t.replace(" 127.0.0.1 ", " <host> ").replace(" 127.0.0.1:", " <host>:")
    t = re.sub(r"^the ", "", t)
    return t


class EvidenceStore:
    """Bounded deduplicating evidence store for one mission."""

    def __init__(self, max_items: int = 200) -> None:
        self._items: List[EvidenceItem] = []
        self._index: dict = {}
        self._counter = 0
        self.max_items = max_items

    def _next_id(self) -> str:
        self._counter += 1
        return f"e{self._counter}"

    def add(self, step_id: str, tool: str, target: str,
            observations: List[str], *, confidence: float = 0.5) -> Tuple[List[EvidenceItem], int]:
        """Add observations (deduplicated). Returns (new_or_updated_items,
        count_of_new_facts)."""
        new_items: List[EvidenceItem] = []
        new_facts = 0
        for obs in observations:
            obs = (obs or "").strip()
            if not obs:
                continue
            fact = normalize_fact(obs)
            if not fact:
                continue
            key = fact
            if key in self._index:
                idx = self._index[key]
                ref = f"step-{step_id}"
                if ref not in self._items[idx].references:
                    self._items[idx].references.append(ref)
                # corroboration: record every distinct tool that observed this
                # fact (P4-B.8 — confirmation requires ≥2 source tools)
                if tool not in self._items[idx].sources:
                    self._items[idx].sources.append(tool)
                new_items.append(self._items[idx])
                continue
            item = EvidenceItem(
                id=self._next_id(),
                source_tool=tool,
                target=target or "",
                observation=obs[:500],
                normalized_fact=fact[:300],
                timestamp=time.time(),
                confidence=confidence,
                references=[f"step-{step_id}"],
                sources=[tool],
            )
            if len(self._items) >= self.max_items:
                # evict oldest
                self._items.pop(0)
            self._items.append(item)
            self._index[key] = len(self._items) - 1
            new_items.append(item)
            new_facts += 1
        return new_items, new_facts

    def items(self) -> List[EvidenceItem]:
        return list(self._items)

    def facts(self) -> List[str]:
        return [i.normalized_fact for i in self._items]

    def find(self, pattern: str) -> List[EvidenceItem]:
        return [i for i in self._items if re.search(pattern, i.normalized_fact, re.I)]


def sync_state_evidence(state, store: EvidenceStore) -> int:
    """Sync ``state.evidence`` (flat deduplicated fact strings) from the store.
    Returns the number of unique facts."""
    state.evidence = store.facts()
    state.evidence_items = store.items()
    return len(state.evidence_items)