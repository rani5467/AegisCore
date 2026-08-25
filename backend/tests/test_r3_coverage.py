"""Stage 3: canonical probe identity + coverage controller
(reasoning study §12/§26; PHASE-2 cases F).

Guarantees tested here:
  R3-1  one authoritative structural cell function: values/fragments are
        irrelevant, method/host/path-base/param/class are identity;
  R3-2  adaptive suppression is CELL-scoped — repeated identical probes
        suppress, but a new parameter or a new hypothesis class on the
        same endpoint is a DIFFERENT cell (never suppressed);
  R3-3  execution-time class derivation from validation step descriptions;
  R3-4  coverage snapshot counts tested/untested cells and per-class
        validation coverage deterministically;
  R3-5  the reflection coverage block names untested high-value surfaces
        and untested hypothesis classes, bounded.
"""
import time

import pytest

from app.nexus.models import MissionState, MissionStep, PotentialFinding


def _mission() -> MissionState:
    return MissionState(
        goal="assess", target="http://127.0.0.1:3000",
        start_time=time.time(), max_duration=600.0)


def test_r3_1_structural_cell_identity():
    from app.nexus.probe_identity import structural_cell
    a = structural_cell("http://h/product?id=a", "GET", "sql_injection")
    b = structural_cell("http://h/product?id=b", "GET", "sql_injection")
    c = structural_cell("http://h/product?name=x", "GET", "sql_injection")
    d = structural_cell("http://h/product?id=a", "GET", "xss")
    e = structural_cell("http://h/product?id=a", "POST", "sql_injection")
    f = structural_cell("http://h/product/?id=a#frag", "GET",
                        "sql_injection")
    assert a == b == f, "values, fragments, trailing slash: not identity"
    assert a != c, "parameter name IS identity"
    assert a != d, "hypothesis class IS identity"
    assert a != e, "HTTP method IS identity"


def test_r3_2_suppression_is_cell_scoped():
    from app.nexus.planner import _adaptive_suppressed, \
        _record_tool_path_result
    st = _mission()
    argv_id = ["local_http_fetch", "http://127.0.0.1:3000/product?id=1"]
    # two valueless probes of the SAME cell -> that cell is suppressed
    for _ in range(2):
        _record_tool_path_result(st, argv_id, valuable=False,
                                 hypothesis_class="web_authorization")
    assert _adaptive_suppressed(st, argv_id,
                                hypothesis_class="web_authorization")
    # ...but a NEW CLASS on the same endpoint+param is a fresh cell
    assert not _adaptive_suppressed(st, argv_id,
                                    hypothesis_class="sql_injection"), (
        "meaningful strategy variation must not inherit another class's "
        "suppression streak")
    # ...and a DIFFERENT PARAMETER on the same endpoint is a fresh cell too
    argv_name = ["local_http_fetch", "http://127.0.0.1:3000/product?name=x"]
    assert not _adaptive_suppressed(st, argv_name,
                                    hypothesis_class="sql_injection")


def test_r3_3_class_derived_from_validation_description():
    from app.nexus.planner import _hypothesis_class_of_step
    s = MissionStep(id=9, description="validation: sql_injection on "
                    "http://h/product?id=1", command="local_http_fetch "
                    "http://h/product?id=%27zxq9s7", tool="local_http_fetch")
    assert _hypothesis_class_of_step(s) == "sql_injection"
    plain = MissionStep(id=10, description="Fetch homepage",
                        command="local_http_fetch http://h/", tool="t")
    assert _hypothesis_class_of_step(plain) == ""


def test_r3_4_coverage_snapshot_counts_cells_and_classes():
    from app.nexus.investigation import coverage_snapshot
    st = _mission()
    st.surfaces = {
        "h|/products?id=1": {"path": "/products?id=1", "host": "h",
                             "value_class": "data", "value_score": 0.7,
                             "probed": True},
        "h|/admin7441": {"path": "/admin7441", "host": "h",
                         "value_class": "auth", "value_score": 0.8,
                         "probed": False},
    }
    st.potential_findings = [
        PotentialFinding(id="pf1", category="sql_injection",
                         target="http://h/products?id=1",
                         confidence=0.6),
        PotentialFinding(id="pf2", category="xss",
                         target="http://h/search?q=", confidence=0.5),
    ]
    st.candidate_validation = {
        "sql_injection|http://h/products?id=1": {"attempts": 2},
    }
    snap = coverage_snapshot(st)
    classes = snap["classes"]
    assert classes["sql_injection"]["tested"] is True
    assert classes["xss"]["tested"] is False
    assert any("/search" in c for c in snap["untested_class_surfaces"]), \
        "xss-class surface without attempts must appear as an uncovered cell"
    assert any("/admin7441" in s for s in snap["unprobed_high_value"])


def test_r3_5_coverage_block_bounded_and_deterministic():
    from app.nexus.investigation import coverage_gaps_render
    st = _mission()
    for i in range(30):
        st.potential_findings.append(PotentialFinding(
            id=f"pf{i}", category="xss" if i % 2 else "ssrf",
            target=f"http://h/p{i}?q=", confidence=0.55))
        st.surfaces[f"h|/p{i}"] = {"path": f"/p{i}", "host": "h",
                                   "value_class": "regular",
                                   "value_score": 0.35, "probed": False}
    block = coverage_gaps_render(st)
    assert block.startswith("COVERAGE GAPS")
    lines = [ln for ln in block.splitlines() if ln.strip()]
    assert len(lines) <= 14, "reflection blocks must stay bounded"
    again = coverage_gaps_render(st)
    assert again == block
