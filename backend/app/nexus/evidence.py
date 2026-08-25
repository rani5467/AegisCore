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


def parse_request_binding(request_url: str) -> Tuple[str, str]:
    """Stage 1: split an observed request URL into its structural cell.

    Returns (endpoint_path, parameter_name). The endpoint is the PATH ONLY
    ("/products"); the parameter the first query-parameter NAME ("id").
    Values are deliberately NOT part of the binding — /product?id=a and
    /product?id=b share one endpoint/parameter identity while their URLs
    stay recorded per item."""
    if not request_url:
        return "", ""
    from urllib.parse import urlsplit, parse_qs
    try:
        s = urlsplit(request_url)
    except Exception:
        return "", ""
    path = s.path or ""
    names = list(parse_qs(s.query, keep_blank_values=True).keys()) \
        if s.query else []
    return path, (names[0] if names else "")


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
            observations: List[str], *, confidence: float = 0.5,
            request_url: str = "", method: str = "") -> Tuple[List[EvidenceItem], int]:
        """Add observations (deduplicated). Returns (new_or_updated_items,
        count_of_new_facts).

        Stage 1: evidence IDENTITY remains the normalized fact text (P4-B
        corroboration semantics unchanged — new-fact counting and plateau
        signals are untouched), but every item is ANNOTATED with the
        structural cell(s) of the request(s) that observed it:
        endpoint/method/parameter plus an append-only ``cells`` ledger of
        distinct "METHOD /path?param" identities. Prose can no longer
        re-bind a fact to an unrelated path, and one fact observed on two
        endpoints keeps both bindings."""
        _endpoint, _parameter = parse_request_binding(request_url)
        _cell = f"{(method or 'GET').upper()} {_endpoint}" \
            f"{'?' + _parameter if _parameter else ''}" if _endpoint else ""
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
                it = self._items[idx]
                if request_url and request_url not in it.request_urls \
                        and len(it.request_urls) < 8:
                    it.request_urls.append(request_url)
                if _cell and _cell not in it.cells and len(it.cells) < 8:
                    it.cells.append(_cell)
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
                endpoint=_endpoint,
                method=method or "",
                parameter=_parameter,
                request_url=request_url or "",
                request_urls=[request_url] if request_url else [],
                cells=[_cell] if _cell else [],
            )
            if len(self._items) >= self.max_items:
                # evict oldest and rebuild positional index (stale positions
                # after shift would corrupt corroboration)
                self._items.pop(0)
                self._index = {i.normalized_fact: n
                               for n, i in enumerate(self._items)}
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