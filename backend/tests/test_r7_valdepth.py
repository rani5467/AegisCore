"""Validation-depth fixes (post-outcome-campaign): the three boundaries
measured in docs/FULL_ATTACK_OUTCOME_VALIDATION.md.

  R7-A  SQLi error-oracle CONFIRMED record: OUR marker-gated quote probe
        returning HTTP <400 with an SQL-engine error signature that ECHOES
        the unique marker token produces a structural proof record
        ("sqli_error_confirmed"), mirroring the auth_bypass precedent.
        Without the marker echo (e.g. a static error page) it must stay
        silent; without the marker in the command it is inert.
  R7-B  SSRF probe ordering: an ssrf candidate goes DIRECTLY to the
        self-reference probe — the guaranteed-useless plain/neutral
        attempts may no longer consume the per-candidate ERROR budget.
  R7-C  Passive reflection detection: a successful GET whose query value
        (>=4 chars, contains a letter) appears verbatim in the response
        body emits one reflection fact feeding the existing xss rule;
        numeric/short values never trigger.
"""
import time

import pytest

from app.nexus.models import EvidenceItem, MissionState, MissionStep, \
    PotentialFinding


def _mission() -> MissionState:
    return MissionState(goal="g", target="http://127.0.0.1:8443",
                        start_time=time.time(), max_duration=600.0)


# ── R7-A ─────────────────────────────────────────────────────────────────────

_MARKED_CMD = ("local_http_fetch http://127.0.0.1:8443/product?"
               "id=%27zxq9s7")
_ORACLE_OUT = ('[local_http_fetch] GET ... -> HTTP 200\n'
               '<p>SQL ERROR: unrecognized token: "\'zxq9s7"</p>')


def test_r7a_sqli_confirmation_record_emitted():
    from app.nexus.validation import sqli_error_confirmation
    rec = sqli_error_confirmation(_MARKED_CMD, _ORACLE_OUT, 200)
    assert rec is not None
    assert rec["type"] == "sqli_error_confirmed"
    assert "/product" in rec["target"]
    assert rec["result_class"] == "CONFIRMED"
    assert "error-based differential" in rec["fact"]


def test_r7a_no_echo_no_record():
    """Static/generic error pages that do NOT echo our token prove nothing."""
    from app.nexus.validation import sqli_error_confirmation
    static = ('[local_http_fetch] GET ... -> HTTP 200\n'
              '<p>SQL ERROR: unrecognized token</p>')
    assert sqli_error_confirmation(_MARKED_CMD, static, 200) is None


def test_r7a_unmarked_command_inert():
    from app.nexus.validation import sqli_error_confirmation
    assert sqli_error_confirmation(
        "local_http_fetch http://127.0.0.1:8443/product?id=1",
        _ORACLE_OUT, 200) is None
    # 4xx client errors refuse, but 500 database syntax errors confirm
    assert sqli_error_confirmation(_MARKED_CMD, _ORACLE_OUT, 404) is None
    assert sqli_error_confirmation(_MARKED_CMD, _ORACLE_OUT, 500) is not None


def test_r7a_fact_is_proof_grade_and_negation_guarded():
    from app.nexus.validation import fact_is_proof_grade
    fact = ("sql injection confirmed by deterministic error-based "
            "differential via local_http_fetch at /product?id")
    assert fact_is_proof_grade(fact)
    assert not fact_is_proof_grade(
        "sql injection was not confirmed by differential")


def test_r7a_classifier_treats_matching_record_as_confirmed():
    from app.nexus.validation_control import classify_validation_result
    st = _mission()
    pf = PotentialFinding(id="pfS", category="sql_injection",
                          target="http://127.0.0.1:8443/product?id=1",
                          confidence=0.6)
    st.potential_findings = [pf]
    st.validation_results.append({
        "type": "sqli_error_confirmed", "result_class": "CONFIRMED",
        "target": "http://127.0.0.1:8443/product?id=1",
        "fact": "sql injection confirmed by deterministic error-based "
                "differential via local_http_fetch"})
    assert classify_validation_result(
        st, pf, tool="local_http_fetch", success=True,
        new_evidence_delta=0, output=_ORACLE_OUT) == "CONFIRMED"


def test_r7a_planner_helper_appends_record():
    """The planner-side helper appends the structural record + observation."""
    from app.nexus.planner import append_sqli_confirmation
    st = _mission()
    step = MissionStep(id=21, tool="local_http_fetch", command=_MARKED_CMD,
                       description="validation: sql_injection on "
                                   "http://127.0.0.1:8443/product?id=1")
    obs = []
    append_sqli_confirmation(st, step, _ORACLE_OUT, 200, observations=obs)
    types = [r.get("type") for r in st.validation_results]
    assert "sqli_error_confirmed" in types
    assert any("error-based differential" in o for o in obs)
    # idempotent per step: second call must not duplicate the record
    append_sqli_confirmation(st, step, _ORACLE_OUT, 200, observations=obs)
    assert sum(1 for r in st.validation_results
               if r.get("type") == "sqli_error_confirmed") == 1


# ── R7-B ─────────────────────────────────────────────────────────────────────

def test_r7b_ssrf_goes_straight_to_self_probe():
    from app.nexus.validation import next_validation_step
    st = _mission()
    st.target = "http://127.0.0.1:5000"
    pf = PotentialFinding(id="pfSS", category="ssrf",
                          target="http://127.0.0.1:5000/fetch?url=",
                          evidence_refs=["e1"], confidence=0.6,
                          validation_candidates=["http_request"])
    st.potential_findings = [pf]
    step = next_validation_step(st, pf)
    assert step is not None
    cmd = step.command or ""
    assert "%23ssrfzxq9" in cmd, (
        f"first ssrf attempt must be the self-reference probe, got: {cmd}")
    assert "?url=a" not in cmd and "url=%27" not in cmd


def test_r7b_ssrf_never_falls_back_to_neutral():
    from app.nexus.validation import next_validation_step
    st = _mission()
    st.target = "http://127.0.0.1:5000"
    pf = PotentialFinding(id="pfSS2", category="ssrf",
                          target="http://127.0.0.1:5000/fetch?url=",
                          evidence_refs=["e1"], confidence=0.6,
                          validation_candidates=["http_request"])
    st.potential_findings = [pf]
    first = next_validation_step(st, pf)
    st.probed_urls.append(first.command.split()[-1])
    second = next_validation_step(st, pf)
    if second is not None:
        assert "?url=a" not in second.command and \
            "url=%27" not in second.command


# ── R7-C ─────────────────────────────────────────────────────────────────────

def test_r7c_passive_reflection_fact():
    from app.nexus.validation import passive_reflection_fact
    f = passive_reflection_fact(
        "http://127.0.0.1:8443/search?q=test",
        "<html><body>Results for: test</body></html>")
    assert f is not None and "reflected" in f and "/search" in f


def test_r7c_numeric_short_or_absent_never_reflects():
    from app.nexus.validation import passive_reflection_fact
    assert passive_reflection_fact(
        "http://h/product?id=1", "<ul><li>1 Widget $9.99</li></ul>") is None
    # >=4-char PURE-NUMERIC echo (order id in a table) must also never
    # trigger — only values containing letters indicate reflected input.
    assert passive_reflection_fact(
        "http://h/orders?oid=10023",
        "<table><tr><td>10023</td></tr></table>") is None
    assert passive_reflection_fact(
        "http://h/search?q=a", "<html>Results for: a</html>") is None
    assert passive_reflection_fact(
        "http://h/search?q=test", "<html><body>nothing here</body></html>") \
        is None
