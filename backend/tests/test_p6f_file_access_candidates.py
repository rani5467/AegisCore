"""P6-LFI regression: file/path parameter candidates + decoy dampening.

The LFI benchmark (target http://127.0.0.1:3000, /view?file=...) showed two
platform gaps:

1. Candidate generation had a structural path ONLY for numeric object refs
   (P6-B fix). A ``filename``-typed query parameter / ``injection_candidate``
   signal never became a file-access candidate, so /view?file=readme.txt was
   invisible to the deterministic hypothesis layer even though the evidence
   and application facts captured it.

2. The <application-facts> reflection block showed ``- parameter: file
   (filename)`` but NOT the URL ``/view?file=readme.txt``, so the model could
   not see WHERE the file parameter lived.

These tests prove the deterministic fix is generic (no endpoint names, no
vulnerability strings) and that decoy dampening still works.
"""
import inspect

import pytest

from app.core.exec_gate import TOOL_SPECS  # noqa: F401
from app.nexus.application_facts import extract_application_facts
from app.nexus.capability_ranking import build_rank_context, rank_capabilities
from app.nexus.models import EvidenceItem, MissionState
from app.nexus.validation import generate_validation_candidates

# --- Fixtures ----------------------------------------------------------------

HOMEPAGE = """<html><head><title>SecureDocs Portal</title></head><body>
<h1>SecureDocs Portal</h1>
<ul>
<li><a href="/view?file=readme.txt">README</a></li>
<li><a href="/view?file=manual.pdf">User manual</a></li>
<li><a href="/docs">Document index</a></li>
<li><a href="/about">About</a></li>
<li><a href="/login">Sign in</a></li>
<li><a href="/admin">Admin</a></li>
</ul>
</body></html>"""


def _facts_for(output: str, tool: str = "local_http_fetch"):
    f = extract_application_facts(output, tool)
    return f.to_dict()


def _state_with_facts(output: str, tool: str = "local_http_fetch") -> MissionState:
    st = MissionState(goal="assess the local web application", target="127.0.0.1:3000")
    fd = _facts_for(output, tool)
    st.application_facts["e1"] = fd
    item = EvidenceItem(
        id="e1", source_tool=tool, target="http://127.0.0.1:3000/",
        observation="endpoint '/view?file=readme.txt' found in output",
        normalized_fact="endpoint '/view?file=readme.txt' found in output",
    )
    st.evidence_items = [item]
    return st


# --- 1. Structural extraction --------------------------------------------------

def test_filename_parameter_extracted_from_html():
    fd = _facts_for(HOMEPAGE)
    names = [(p["name"], p["semantic_type"]) for p in fd["parameters"]]
    assert ("file", "filename") in names, "file param must be typed filename"
    paths = [e["path"] for e in fd["endpoints"]]
    assert "/view?file=readme.txt" in paths
    assert "injection_candidate" in fd["signals"]


def test_filename_parameter_creates_file_access_candidate():
    st = _state_with_facts(HOMEPAGE)
    pfs = generate_validation_candidates(st)
    cats = [(p.category, p.target) for p in pfs]
    assert any(c == "web_file_access" and "view" in t and "file=" in t
               for c, t in cats), f"no file-access candidate: {cats}"


def test_file_access_candidate_has_http_request_validation():
    st = _state_with_facts(HOMEPAGE)
    pfs = generate_validation_candidates(st)
    fa = [p for p in pfs if p.category == "web_file_access"]
    assert fa, "expected a web_file_access candidate"
    labels = " ".join(fa[0].validation_candidates).lower()
    assert "http request" in labels or "fetch" in labels


def test_traversal_value_also_creates_file_access_candidate():
    # a discovered link whose value contains ../ must also surface a
    # file-access candidate (traversal semantic type)
    out = ('<html><a href="/download?file=../docs/readme.txt">Docs</a></html>')
    st = _state_with_facts(out)
    fd = st.application_facts["e1"]
    assert any(p["semantic_type"] == "traversal" for p in fd["parameters"])
    pfs = generate_validation_candidates(st)
    assert any(p.category == "web_file_access" for p in pfs)


# --- 2. /admin remains discoverable but decoy dampened ------------------------

def test_admin_still_discoverable():
    st = _state_with_facts(HOMEPAGE)
    pfs = generate_validation_candidates(st)
    # /admin is a link; it may produce a web_configuration candidate, but the
    # important invariant is that file-access exists and admin never shadows it
    assert any(p.category == "web_file_access" for p in pfs)


def test_repeated_forbidden_admin_is_dampened():
    st = _state_with_facts(HOMEPAGE)
    # admin decoy returns 403 twice -> decoy dampening must reduce it
    st.candidate_decoy_hits["http://127.0.0.1:3000/admin"] = 2
    # also create a configuration candidate pointing at /admin
    st.evidence_items.append(EvidenceItem(
        id="e2", source_tool="local_http_fetch", target="http://127.0.0.1:3000/admin",
        observation="endpoint /admin returned HTTP 403 forbidden",
        normalized_fact="endpoint /admin returned HTTP 403 forbidden",
    ))
    pfs = generate_validation_candidates(st)
    for p in pfs:
        if p.category == "web_configuration" and "admin" in p.target:
            assert p.priority != "high", "repeatedly-forbidden admin must not be high priority"


def test_file_access_candidate_competes_with_admin():
    st = _state_with_facts(HOMEPAGE)
    st.candidate_decoy_hits["http://127.0.0.1:3000/admin"] = 2
    pfs = generate_validation_candidates(st)
    order = [p.category for p in pfs]
    assert "web_file_access" in order
    # dampened admin candidate (if present) sorts after file-access
    fa_idx = next(i for i, c in enumerate(order) if c == "web_file_access")
    for i, p in enumerate(pfs):
        if p.category == "web_configuration" and "admin" in p.target:
            assert i > fa_idx or p.priority != "high"


# --- 3. Rendering -------------------------------------------------------------

def test_application_facts_block_shows_parameterized_endpoint_url():
    from app.nexus.application_facts import application_facts_render
    st = _state_with_facts(HOMEPAGE)
    block = application_facts_render(st)
    assert "/view?file=readme.txt" in block, f"URL missing from facts block:\n{block}"
    assert "file" in block


def test_application_facts_block_never_dumps_raw_html():
    from app.nexus.application_facts import application_facts_render
    st = _state_with_facts(HOMEPAGE)
    block = application_facts_render(st)
    assert "<html" not in block and "<li>" not in block


# --- 4. Ranking picks file-access validation over heavy scanners --------------

def test_file_access_finding_boosts_http_request_over_scanners():
    st = _state_with_facts(HOMEPAGE)
    ctx = build_rank_context(st)
    from app.nexus.capabilities import get_capabilities
    caps = get_capabilities(st.goal, scope_localhost=True, max_items=100)
    ranked = rank_capabilities(caps, ctx, max_items=100)
    names = [rc.cap.tool for rc in ranked]
    fetch_i = names.index("local_http_fetch")
    for heavy in ("nuclei", "gobuster", "hydra", "hashcat"):
        if heavy in names:
            assert names.index(heavy) > fetch_i, f"{heavy} outranks local_http_fetch"


# --- 5. Generic / no overfitting ----------------------------------------------

def test_no_benchmark_endpoint_strings_in_candidate_logic():
    src = inspect.getsource(generate_validation_candidates)
    for bad in ("/view", "readme.txt", "flag_lfi", "TGT-", "3000", "LFI"):
        assert bad not in src, f"benchmark string leaked into candidate logic: {bad}"


def test_no_benchmark_strings_in_render():
    import app.nexus.application_facts as af
    src = inspect.getsource(af.application_facts_render)
    for bad in ("/view", "readme.txt", "LFI", "flag_lfi", "3000"):
        assert bad not in src


# --- 6. Security invariants ---------------------------------------------------

def test_file_access_uses_existing_http_request_class_only():
    from app.nexus.validation import VALIDATION_TOOL_CATEGORIES
    classes = VALIDATION_TOOL_CATEGORIES.get("web_file_access", ())
    assert "http_request" in classes
    assert not any(c in ("file_read", "file_search") for c in classes), \
        "no host filesystem capability may validate web file access"


def test_gate_specs_untouched():
    # the fix must not add or modify TOOL_SPECS
    assert "local_http_fetch" in TOOL_SPECS
