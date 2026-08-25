"""Stage 4: contradiction-aware evidence (PHASE-2 case G).

Later observations must never erase earlier ones. AegisCore already keeps
every distinct fact forever (append-only store); what was missing is an
explicit RELATION between a positive vulnerability-flavored fact and an
authoritative negative verdict about the SAME structural cell.

Guarantees tested here:
  R4-1  contradictory pair on the same cell gets reciprocal `contradicts`
        relations; BOTH facts survive verbatim;
  R4-2  different cells are never related;
  R4-3  relating is idempotent;
  R4-4  relations are bounded (no unbounded growth).
"""
import time

import pytest

from app.nexus.evidence import EvidenceStore
from app.nexus.models import MissionState


def _store_with_pair(same_cell=True):
    es = EvidenceStore()
    es.add("1", "local_http_fetch", "http://h",
           ["sql error signature observed at /products?id: backend "
            "rejected altered value"],
           request_url="http://h/products?id=1")
    url2 = "http://h/products?id=1" if same_cell else "http://h/other?id=1"
    es.add("2", "nikto", "http://h",
           ["all tested parameters appear not injectable"],
           request_url=url2)
    return es


def test_r4_1_same_cell_contradictions_are_related_and_kept():
    from app.nexus.evidence import relate_contradictions
    es = _store_with_pair(same_cell=True)
    n = relate_contradictions(es)
    assert n >= 1
    pos = next(i for i in es.items() if "error signature" in i.normalized_fact)
    neg = next(i for i in es.items() if "not injectable" in i.normalized_fact)
    assert any(r.startswith("contradicts:") for r in pos.relations)
    assert any(r.split(":", 1)[1] == pos.id for r in neg.relations)
    assert "backend rejected altered value" in pos.normalized_fact
    assert "not injectable" in neg.normalized_fact


def test_r4_2_different_cells_never_related():
    from app.nexus.evidence import relate_contradictions
    es = _store_with_pair(same_cell=False)
    assert relate_contradictions(es) == 0
    assert all(not i.relations for i in es.items())


def test_r4_3_idempotent():
    from app.nexus.evidence import relate_contradictions
    es = _store_with_pair(same_cell=True)
    first = relate_contradictions(es)
    second = relate_contradictions(es)
    assert first >= 1 and second == 0


def test_r4_4_relations_bounded():
    from app.nexus.evidence import relate_contradictions
    es = _store_with_pair(same_cell=True)
    pos = es.items()[0]
    pos.relations = [f"contradicts:neg{i}" for i in range(16)]
    relate_contradictions(es)
    assert len(pos.relations) <= 20  # hard cap guard
