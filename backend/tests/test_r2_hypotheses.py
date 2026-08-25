"""Stage 2: target-bound hypothesis layer — SSRF/XSS become first-class,
payload probes are deterministic, percent-encoded and marker-gated
(reasoning study §11/§14; PHASE-2 cases C, D, B).

Guarantees tested here:
  R2-1  a bound url-parameter observation yields an ssrf hypothesis on its
        own endpoint (PHASE-2 CASE C);
  R2-2  the REAL API-mission phrasing ("identified ssrf risk vector:
        /fetch?url=") converts to a target-bound ssrf candidate (F-16 fix);
  R2-3  reflected-input evidence yields an xss hypothesis bound to the
        reflected endpoint (PHASE-2 CASE D);
  R2-4  a /backup artifact fact binds to /backup as FILE ACCESS, not a
        misplaced sql_injection (PHASE-2 CASE B, misattribution kill);
  R2-5  XSS probe URLs are gate-charset-safe (no raw <>'"() space;&);
  R2-6  the XSS reflection detector distinguishes raw vs encoded echo and
        ONLY fires on our marked probes;
  R2-7  the SQL error-signature detector is marker-gated;
  R2-8  the SSRF detector requires marker + 200 + HTML body;
  R2-9  next_validation_step emits the class-specific payload probe once
        plain/neutral probes are consumed, and never repeats it;
  R2-10 text-derived categories recognize ssrf/xss phrasing (legacy path).
"""
import time
from urllib.parse import quote

import pytest

from app.nexus.models import EvidenceItem, MissionState, PotentialFinding


def _mission() -> MissionState:
    return MissionState(
        goal="assess the web application", target="http://127.0.0.1:5000",
        start_time=time.time(), max_duration=600.0)


_PLAIN_OK = set("abcdefghijklmnopqrstuvwxyz"
                "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.,:@/+=~%*?[]-")


def _charset_safe(url: str) -> bool:
    from urllib.parse import unquote
    raw = url
    if not all(c in _PLAIN_OK for c in raw):
        return False
    return True


def test_r2_1_bound_url_param_yields_ssrf_candidate():
    from app.nexus.validation import generate_validation_candidates
    st = _mission()
    st.evidence_items = [EvidenceItem(
        id="eC", source_tool="local_http_fetch", target=st.target,
        observation="fetch endpoint proxies arbitrary url parameter",
        normalized_fact="endpoint accepts url parameter for server-side fetch",
        timestamp=time.time(), endpoint="/fetch", method="GET",
        parameter="url", request_url=f"{st.target}/fetch?url=")]
    cands = generate_validation_candidates(st)
    ssrf = [c for c in cands if c.category == "ssrf"]
    assert ssrf, "url-parameter binding must produce an SSRF hypothesis"
    assert all("/fetch" in c.target for c in ssrf)


def test_r2_2_real_mission_fact_converts():
    """The verbatim api-one failure: the fact existed, the candidate didn't."""
    from app.nexus.validation import generate_validation_candidates
    st = _mission()
    st.evidence_items = [EvidenceItem(
        id="eR2", source_tool="local_http_fetch", target=st.target,
        observation="identified ssrf risk vector: /fetch?url=",
        normalized_fact="identified ssrf risk vector: /fetch?url=",
        timestamp=time.time())]          # deliberately UNBOUND legacy item
    cands = generate_validation_candidates(st)
    ssrf = [c for c in cands if c.category == "ssrf"]
    assert ssrf, "risk-vector phrasing must convert (F-16)"
    assert any("/fetch?url" in c.target for c in ssrf), (
        f"candidate must bind to /fetch?url=, got {[c.target for c in ssrf]}")


def test_r2_3_reflected_input_yields_xss_candidate():
    from app.nexus.validation import generate_validation_candidates
    st = _mission()
    st.evidence_items = [EvidenceItem(
        id="eD", source_tool="local_http_fetch", target=st.target,
        observation="search query reflected in page body unencoded",
        normalized_fact="search query reflected in page body",
        timestamp=time.time(), endpoint="/search", method="GET",
        parameter="q", request_url=f"{st.target}/search?q=test")]
    cands = generate_validation_candidates(st)
    xss = [c for c in cands if c.category == "xss"]
    assert xss, "reflection evidence must yield an xss hypothesis"
    assert all("/search" in c.target for c in xss)


def test_r2_4_backup_artifact_is_file_access_not_sqli():
    from app.nexus.validation import generate_validation_candidates
    st = _mission()
    st.evidence_items = [EvidenceItem(
        id="eB", source_tool="local_http_fetch", target=st.target,
        observation="credential database backup listing retrieved",
        normalized_fact="credential database backup listing retrieved",
        timestamp=time.time(), endpoint="/backup", method="GET",
        request_url=f"{st.target}/backup")]
    cands = [c for c in generate_validation_candidates(st)
             if "eB" in c.evidence_refs]
    assert cands
    assert all(c.category != "sql_injection" for c in cands), (
        "artifact wording ('database') must not mislabel a file surface "
        "as injectable")
    assert any(c.category == "web_file_access" and
               c.target.rstrip("/").endswith("/backup") for c in cands)


def test_r2_5_xss_probe_is_gate_charset_safe():
    from app.nexus.validation import xss_probe_url
    u = xss_probe_url("http://127.0.0.1:8443/search", "q")
    assert _charset_safe(u), f"raw charset violation in {u}"
    assert "%3C" in u and quote("<", safe="") in u
    assert "<" not in u.split("?q=", 1)[1]


def test_r2_6_xss_detector_marker_gated_and_classifies_echo():
    from app.nexus.validation import (
        xss_probe_url, detect_payload_probe_facts)
    probe = xss_probe_url("http://h/search", "q")
    raw_body = "<div>results for <svg/onload=alert(zxq9k7)> nothing</div>"
    enc_body = "<div>results for &lt;svg/onload=alert(zxq9k7)&gt;</div>"
    facts_raw = detect_payload_probe_facts(f"local_http_fetch {probe}",
                                           raw_body, 200, "http://h")
    facts_enc = detect_payload_probe_facts(f"local_http_fetch {probe}",
                                           enc_body, 200, "http://h")
    assert any("unencoded" in f for f in facts_raw)
    assert any("encoded" in f for f in facts_enc)
    # no marker in command -> never fires (user's own fetches untouched)
    assert detect_payload_probe_facts(
        "local_http_fetch http://h/search?q=%3Cscript%3E", raw_body,
        200, "http://h") == []


def test_r2_7_sql_error_detector_marker_gated():
    from app.nexus.validation import sqli_error_probe_url, \
        detect_payload_probe_facts
    probe = sqli_error_probe_url("http://127.0.0.1:8443/product", "id")
    assert "%27zxq9s7" in probe and _charset_safe(probe)
    body = ("sqlite3.OperationalError: unrecognized token: \"'zxq9s7'\"")
    facts = detect_payload_probe_facts(f"local_http_fetch {probe}", body,
                                       200, "http://127.0.0.1:8443")
    assert any("sql error signature" in f and "/product" in f for f in facts)
    assert detect_payload_probe_facts(
        f"local_http_fetch http://h/product?id=%27plain", body, 200,
        "http://h") == [], "detector must be marker-gated"


def test_r2_8_ssrf_detector_requires_marker_status_html():
    from app.nexus.validation import ssrf_self_probe_url, \
        detect_payload_probe_facts
    probe = ssrf_self_probe_url("http://h/fetch", "url", "http://h:5000")
    assert "%23ssrfzxq9" in probe
    html = "<html><body>internal metrics service</body></html>"
    ok = detect_payload_probe_facts(f"local_http_fetch {probe}", html, 200,
                                    "http://h:5000")
    assert any("server-side fetch" in f for f in ok)
    assert detect_payload_probe_facts(f"local_http_fetch {probe}", html,
                                      403, "http://h:5000") == []
    assert detect_payload_probe_facts(f"local_http_fetch {probe}",
                                      "plain text no html", 200,
                                      "http://h:5000") == []


def test_r2_9_validation_step_emits_payload_probe_once():
    from app.nexus.validation import next_validation_step
    st = _mission()
    pf = PotentialFinding(id="pfX", category="xss",
                          target="http://127.0.0.1:5000/search?q=test",
                          evidence_refs=["e1"], confidence=0.55,
                          validation_candidates=["http_request"])
    st.potential_findings = [pf]
    st.probed_urls.append("http://127.0.0.1:5000/search?q=test")
    st.probed_urls.append("http://127.0.0.1:5000/search?q=a")
    s1 = next_validation_step(st, pf)
    assert s1 is not None and "local_http_fetch" in (s1.command or "")
    assert "%3Csvg%2Fonload" in s1.command
    st.probed_urls.append(s1.command.split()[-1])
    s2 = next_validation_step(st, pf)
    assert s2 is None or "%3Csvg%2Fonload" not in (s2.command or ""), \
        "the same payload probe must never repeat"


def test_r2_10_text_categories_recognize_ssrf_and_xss():
    from app.nexus.validation import _category_of
    assert _category_of("identified ssrf risk vector on host", None) == "ssrf"
    assert _category_of("input reflected in response without encoding",
                        None) == "xss"


def test_r2_11_data_surface_needs_signal_for_sql_class():
    """A bare data-surface link ('search?q=test') must NOT become an
    sql_injection hypothesis without any injection-corroborating wording
    or a numeric identifier; the misattributed-SQLi cluster came from this."""
    from app.nexus.validation import generate_validation_candidates
    st = _mission()
    st.evidence_items = [EvidenceItem(
        id="eS", source_tool="local_http_fetch", target=st.target,
        observation="search results page rendered",
        normalized_fact="search results page rendered for query",
        timestamp=time.time(), endpoint="/search", method="GET",
        parameter="q", request_url=f"{st.target}/search?q=test")]
    cands = [c for c in generate_validation_candidates(st)
             if "/search" in c.target]
    assert cands
    assert all(c.category != "sql_injection" for c in cands)


def test_r2_12_numeric_or_injective_data_surfaces_stay_sql():
    from app.nexus.validation import generate_validation_candidates
    st = _mission()
    st.evidence_items = [
        EvidenceItem(id="eN", source_tool="local_http_fetch", target=st.target,
                     normalized_fact="endpoint '/products?id=1' found in local_http_fetch output",
                     timestamp=time.time()),
        EvidenceItem(id="eI", source_tool="local_http_fetch", target=st.target,
                     normalized_fact="database error observed on products listing while injecting quote",
                     timestamp=time.time(), endpoint="/products"),
    ]
    cands = generate_validation_candidates(st)
    sql_targets = [c.target for c in cands if c.category == "sql_injection"]
    assert any("products?id=1" in t for t in sql_targets), \
        f"numeric-id data surface should stay sql: {sql_targets}"
    assert any(t.rstrip('/').endswith('/products') for t in sql_targets), \
        f"explicit injection evidence should stay sql: {sql_targets}"


def test_r2_13_sql_dump_extension_is_file_access():
    from app.nexus.validation import generate_validation_candidates
    st = _mission()
    st.evidence_items = [EvidenceItem(
        id="eQ", source_tool="local_http_fetch", target=st.target,
        observation="robots.txt lists backup.sql",
        normalized_fact="robots.txt disallows /backup.sql",
        timestamp=time.time())]
    cands = [c for c in generate_validation_candidates(st)
             if "backup.sql" in c.target and "eQ" in c.evidence_refs]
    assert all(c.category != "sql_injection" for c in cands), \
        "a .sql artifact path must never be labeled injectable"


def test_r2_14_unbound_search_link_not_sql_via_surface_route():
    from app.nexus.validation import generate_validation_candidates
    st = _mission()
    st.evidence_items = [EvidenceItem(
        id="eU", source_tool="local_http_fetch", target=st.target,
        normalized_fact="endpoint '/search?q=test' found in local_http_fetch output",
        timestamp=time.time())]
    cands = [c for c in generate_validation_candidates(st)
             if c.category == "sql_injection"]
    assert not any("/search" in c.target for c in cands), (
        "bare search link must not join the misattributed SQLi cluster")


def test_r2_15_injection_wording_inside_file_cell_stays_file():
    """A9 live finding: the .sql dump CONTENT contained 'insert into' /
    'sql injection output' phrasing — the FILE is still not injectable."""
    from app.nexus.validation import generate_validation_candidates
    st = _mission()
    st.evidence_items = [EvidenceItem(
        id="eF", source_tool="local_http_fetch", target=st.target,
        normalized_fact=("detected potential sql injection output: "
                         "'insert into users' inside retrieved dump"),
        timestamp=time.time(), endpoint="/backup.sql", method="GET",
        request_url=f"{st.target}/backup.sql")]
    cands = [c for c in generate_validation_candidates(st)
             if "eF" in c.evidence_refs]
    assert all(c.category != "sql_injection" for c in cands)
    assert any(c.category == "web_file_access" and
               "/backup.sql" in c.target for c in cands)


def test_r2_16_unbound_pathless_weak_attack_fact_yields_nothing():
    from app.nexus.validation import generate_validation_candidates
    st = _mission()
    st.evidence_items = [EvidenceItem(
        id="eW", source_tool="nmap", target=st.target,
        normalized_fact="sql injection may be possible somewhere on host",
        timestamp=time.time())]
    cands = [c for c in generate_validation_candidates(st)
             if "eW" in c.evidence_refs]
    assert not any(c.category in ("sql_injection", "ssrf", "xss")
                   for c in cands), \
        "weak unbound pathless wording must not mint a root attack candidate"


def test_r2_17_unbound_pathless_explicit_evidence_still_surfaces():
    from app.nexus.validation import generate_validation_candidates
    st = _mission()
    st.evidence_items = [EvidenceItem(
        id="eG", source_tool="local_http_fetch", target=st.target,
        normalized_fact="sql injection confirmed: altered id produced sql "
                        "syntax error", timestamp=time.time())]
    cands = [c for c in generate_validation_candidates(st)
             if c.category == "sql_injection"]
    assert cands, "explicit positive-injection evidence must survive"
