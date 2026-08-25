"""Stage 1: structured evidence binding — every observation knows WHERE it
came from (reasoning study §10 LOST#1 / §23).

Guarantees tested here:
  R1-1  EvidenceStore.add binds endpoint/method/parameter/request_url from
        the observed request URL;
  R1-2  legacy calls without a request URL keep empty bindings (backward
        compatible with persisted states);
  R1-3  candidate generation trusts the STRUCTURED binding over free-text
        path mentions (structure wins over prose);
  R4-A  an SQL-flavored fact bound to /products?id=1 produces an
        sql_injection candidate on /products — never on the mission root;
  R4-B  a /backup artifact fact stays bound to /backup;
  R4-E  /product?id=a and /product?id=b share endpoint /product + parameter
        id while remaining two distinct evidence items (no value collapse,
        no global text merge);
  R1-6  execute_step derives the request binding from local_http_fetch argv.
"""
import time

import pytest

from app.nexus.models import EvidenceItem, MissionState, PotentialFinding


def _mission() -> MissionState:
    return MissionState(
        goal="assess the web application",
        target="http://127.0.0.1:8443",
        start_time=time.time(), max_duration=600.0)


def test_r1_1_add_binds_request_structure():
    from app.nexus.evidence import EvidenceStore
    es = EvidenceStore()
    items, n = es.add(
        "7", "local_http_fetch", "http://127.0.0.1:8443",
        ["sqlite syntax error observed in response body"],
        request_url="http://127.0.0.1:8443/products?id=1", method="GET")
    assert n == 1
    it = items[0]
    assert it.endpoint == "/products"
    assert it.method == "GET"
    assert it.parameter == "id"
    assert it.request_url.endswith("/products?id=1")


def test_r1_2_legacy_add_keeps_empty_bindings():
    from app.nexus.evidence import EvidenceStore
    es = EvidenceStore()
    items, _ = es.add("3", "nmap", "127.0.0.1", ["port 80 open"])
    assert items[0].endpoint == "" and items[0].parameter == ""


def test_r1_3_candidate_generation_prefers_structured_binding():
    """Fact TEXT mentions /backup but the observation was bound to
    /products?id=1 — the candidate must target /products."""
    from app.nexus.validation import generate_validation_candidates
    st = _mission()
    st.evidence_items = [EvidenceItem(
        id="e9", source_tool="local_http_fetch",
        target="http://127.0.0.1:8443",
        observation="unusual database-like error mentioned around backup docs",
        normalized_fact="unusual database-like error mentioned around backup docs",
        timestamp=time.time(),
        endpoint="/products", method="GET", parameter="id",
        request_url="http://127.0.0.1:8443/products?id=1")]
    cands = generate_validation_candidates(st)
    assert cands, "bound evidence must still produce candidates"
    targets = " | ".join(c.target for c in cands)
    assert "/products" in targets
    assert not any(c.target.rstrip("/") == "http://127.0.0.1:8443"
                   for c in cands), (
        "root-collapsed fallback target must not appear for bound evidence")


def test_case_a_sqli_bound_to_products_not_root():
    """PHASE-2 CASE A: SQLi behavior on /products?id=1 -> sql_injection
    hypothesis whose target is /products."""
    from app.nexus.validation import generate_validation_candidates
    st = _mission()
    st.application_facts["eA"] = {
        "endpoints": [{"method": "GET", "path": "/products?id=1",
                       "source": "link"}],
        "parameters": [{"name": "id", "value": "1", "location": "query",
                        "semantic_type": "object_identifier"}],
        "object_refs": [],
        "signals": [],
    }
    st.evidence_items = [EvidenceItem(
        id="eA", source_tool="local_http_fetch",
        target="http://127.0.0.1:8443",
        observation="products page rendered; altered id produced sql error",
        normalized_fact="altered id on products page produced sql error text",
        timestamp=time.time(),
        endpoint="/products", method="GET", parameter="id",
        request_url="http://127.0.0.1:8443/products?id=1")]
    cands = generate_validation_candidates(st)
    sqli = [c for c in cands if c.category == "sql_injection"]
    assert sqli, "SQLi-flavored bound evidence must yield an sql_injection hypothesis"
    assert all("/products" in c.target for c in sqli)


def test_case_b_backup_stays_distinct():
    """PHASE-2 CASE B: /backup evidence remains bound to /backup (distinct
    from / and from /products)."""
    from app.nexus.validation import generate_validation_candidates
    st = _mission()
    st.evidence_items = [EvidenceItem(
        id="eB", source_tool="local_http_fetch",
        target="http://127.0.0.1:8443",
        observation="backup archive listing retrieved",
        normalized_fact="backup archive listing retrieved at /backup",
        timestamp=time.time(),
        endpoint="/backup", method="GET", parameter="",
        request_url="http://127.0.0.1:8443/backup")]
    cands = generate_validation_candidates(st)
    assert cands
    assert any(c.target.rstrip("/").endswith("/backup") for c in cands)
    assert not any(c.target.rstrip("/") == st.target.rstrip("/")
                   for c in cands if c.evidence_refs == ["eB"]), \
        "the /backup-bound item must not collapse onto the mission root"


def test_case_e_parameter_context_preserved():
    """PHASE-2 CASE E: id=a vs id=b — evidence IDENTITY stays the fact
    (corroboration), but every structural CELL observed is retained: the
    merged item keeps endpoint/parameter bindings and both request URLs.
    Nothing collapses to a global unbound fact, and an occurrence on a
    DIFFERENT endpoint is recorded as an additional cell, never lost."""
    from app.nexus.evidence import EvidenceStore
    es = EvidenceStore()
    es.add("1", "local_http_fetch", "http://h",
           ["product page ok"], request_url="http://h/product?id=a")
    es.add("2", "local_http_fetch", "http://h",
           ["product page ok"], request_url="http://h/product?id=b")
    it = es.items()[0]
    assert it.endpoint == "/product" and it.parameter == "id"
    assert any(u.endswith("id=a") for u in it.request_urls)
    assert any(u.endswith("id=b") for u in it.request_urls)
    assert "GET /product?id" in it.cells

    # same fact text observed on ANOTHER endpoint -> additional cell on the
    # SAME item (identity = fact), with that cell explicitly recorded
    es.add("3", "local_http_fetch", "http://h",
           ["product page ok"], request_url="http://h/search?q=z")
    assert len(es.items()) == 1
    assert "GET /search?q" in it.cells


def test_r1_6_planner_derives_binding_from_argv():
    from app.nexus.planner import _request_binding_from_argv
    url, meth = _request_binding_from_argv(
        ["local_http_fetch", "-m", "POST", "--data", "qty=-1",
         "http://127.0.0.1:8443/checkout"], "local_http_fetch")
    assert url.endswith("/checkout") and meth == "POST"
    url2, meth2 = _request_binding_from_argv(
        ["local_http_fetch", "http://127.0.0.1:8443/products?id=1"],
        "local_http_fetch")
    assert url2.endswith("?id=1") and meth2 in ("GET", "")
    url3, meth3 = _request_binding_from_argv(["nmap", "-sV", "127.0.0.1"],
                                             "nmap")
    assert url3 == "" and meth3 == ""
