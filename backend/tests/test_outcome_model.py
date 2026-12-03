"""P40 — Typed outcome model tests (Part 2)."""

import pytest

from app.nexus.outcome_model import (
    ApplicationArtifactType,
    ExecutionRecord,
    ExecutionStatus,
    EvidenceStrength,
    FailureCause,
    MissionStopReason,
    ObservationStatus,
    ProcessStatus,
    WORDLIST_TOOLS,
    artifact_type_from_response,
    classify_failure_cause,
    looks_like_spa_fallback,
    path_looks_like_js,
)


def test_execution_status_enum_is_stable():
    for v in ("EXECUTED", "BLOCKED_POLICY", "TOOL_NOT_FOUND",
              "INVALID_ARGUMENTS", "TARGET_REJECTED", "TIMEOUT",
              "RUNTIME_ERROR", "DEPENDENCY_MISSING", "AUTH_FAILURE",
              "CANCELLED"):
        assert ExecutionStatus(v).value == v


def test_process_status_enum_is_stable():
    for v in ("NOT_RUN", "EXIT_0", "EXIT_NONZERO", "SIGNALLED", "TIMEOUT", "UNKNOWN"):
        assert ProcessStatus(v).value == v


def test_observation_status_enum_is_stable():
    for v in ("NONE", "INFORMATIONAL", "SUSPICIOUS", "POSITIVE", "PROOF"):
        assert ObservationStatus(v).value == v


def test_evidence_strength_enum_is_stable():
    for v in ("NONE", "WEAK", "STRONG", "PROOF"):
        assert EvidenceStrength(v).value == v


def test_failure_cause_enum_is_stable():
    for v in ("NONE", "TOOL_MISSING", "WORDLIST_MISSING", "FILE_MISSING",
              "DEPENDENCY_MISSING", "INVALID_ARGUMENTS", "INVALID_HTTP_METHOD",
              "TARGET_INACCESSIBLE", "TARGET_OUT_OF_SCOPE", "AUTH_REQUIRED",
              "AUTH_FAILED", "BASELINE_MISSING", "SPA_FALLBACK", "NO_ROUTE",
              "EMPTY_RESULT", "TOOL_POLICY_BLOCK", "ADAPTIVE_SUPPRESSION",
              "TIMEOUT", "RUNTIME_ERROR", "RATE_LIMIT",
              "UNAVAILABLE_SERVICE", "UNKNOWN"):
        assert FailureCause(v).value == v


def test_mission_stop_reasons_are_distinct():
    seen = set()
    for r in MissionStopReason:
        assert r.value not in seen, f"duplicate stop reason {r.value}"
        seen.add(r.value)


def test_execution_record_default_id_is_unique():
    r1 = ExecutionRecord()
    r2 = ExecutionRecord()
    assert r1.execution_id != r2.execution_id
    assert r1.execution_id.startswith("exec-")


def test_execution_record_carries_provenance_fields():
    r = ExecutionRecord(
        mission_id="m1", step_id="s1", attempt_id="a1",
        tool="ffuf", argv=["ffuf", "-w", "/w.txt", "http://x/"],
        target="http://x/",
    )
    d = r.to_dict()
    for k in ("execution_id", "mission_id", "step_id", "attempt_id",
              "tool", "argv", "target", "execution_status",
              "process_status", "observation_status", "evidence_strength",
              "failure_cause"):
        assert k in d
    assert d["execution_id"].startswith("exec-")
    assert d["tool"] == "ffuf"


def test_nonzero_exit_does_not_collapse_to_failure():
    """A process can exit nonzero while still having positive observation
    (e.g. nmap done; 0 hosts up). The two statuses must remain independent."""
    r = ExecutionRecord(
        tool="nmap",
        execution_status=ExecutionStatus.EXECUTED,
        process_status=ProcessStatus.EXIT_NONZERO,
        return_code=1,
        stdout="Nmap done: 1 IP address (0 hosts up) scanned in 2.1 seconds",
    )
    d = r.to_dict()
    assert d["execution_status"] == "EXECUTED"
    assert d["process_status"] == "EXIT_NONZERO"
    # The two dimensions are NOT collapsed into a single boolean
    assert d["execution_status"] != d["process_status"]


def test_blocked_policy_carries_no_process_outcome():
    r = ExecutionRecord(
        tool="sqlmap",
        execution_status=ExecutionStatus.BLOCKED_POLICY,
        process_status=ProcessStatus.NOT_RUN,
        block_reason="URL_POLICY",
    )
    d = r.to_dict()
    assert d["execution_status"] == "BLOCKED_POLICY"
    assert d["process_status"] == "NOT_RUN"
    assert d["block_reason"] == "URL_POLICY"


def test_dependency_missing_wordlist_vs_file():
    r_wl = ExecutionRecord(
        tool="ffuf",
        execution_status=ExecutionStatus.DEPENDENCY_MISSING,
        dependency_path="/usr/share/wordlists/does_not_exist.txt",
    )
    r_wl.failure_cause = classify_failure_cause(r_wl)
    assert r_wl.failure_cause == FailureCause.WORDLIST_MISSING

    r_f = ExecutionRecord(
        tool="sqlmap",
        execution_status=ExecutionStatus.DEPENDENCY_MISSING,
        dependency_path="/etc/shadow",
        stderr="No such file or directory",
    )
    r_f.failure_cause = classify_failure_cause(r_f)
    assert r_f.failure_cause == FailureCause.FILE_MISSING


def test_timeout_classification():
    r = ExecutionRecord(
        tool="nmap", execution_status=ExecutionStatus.TIMEOUT)
    r.failure_cause = classify_failure_cause(r)
    assert r.failure_cause == FailureCause.TIMEOUT


def test_blocked_policy_url_policy_out_of_scope():
    r = ExecutionRecord(
        tool="curl",
        execution_status=ExecutionStatus.BLOCKED_POLICY,
        block_reason="URL_POLICY",
    )
    r.failure_cause = classify_failure_cause(r)
    assert r.failure_cause == FailureCause.TARGET_OUT_OF_SCOPE


def test_blocked_policy_baseline():
    r = ExecutionRecord(
        tool="sqlmap",
        execution_status=ExecutionStatus.BLOCKED_POLICY,
        block_reason="BASELINE_REQUIRED",
    )
    r.failure_cause = classify_failure_cause(r)
    assert r.failure_cause == FailureCause.BASELINE_MISSING


def test_blocked_policy_interpreter():
    r = ExecutionRecord(
        tool="python3",
        execution_status=ExecutionStatus.BLOCKED_POLICY,
        block_reason="INTERPRETER_DENIED",
    )
    r.failure_cause = classify_failure_cause(r)
    assert r.failure_cause == FailureCause.TOOL_POLICY_BLOCK


def test_runtime_error_unreachable():
    r = ExecutionRecord(
        tool="nmap",
        execution_status=ExecutionStatus.RUNTIME_ERROR,
        stderr="Failed to connect: connection refused",
    )
    r.failure_cause = classify_failure_cause(r)
    assert r.failure_cause == FailureCause.TARGET_INACCESSIBLE


def test_spa_artifact_marks_failure_cause():
    r = ExecutionRecord(
        tool="ffuf",
        execution_status=ExecutionStatus.EXECUTED,
        process_status=ProcessStatus.EXIT_0,
        artifact_type=ApplicationArtifactType.SPA_FALLBACK,
    )
    r.failure_cause = classify_failure_cause(r)
    assert r.failure_cause == FailureCause.SPA_FALLBACK


def test_spa_classifier_real_juice_shop_login():
    body = (
        '<!doctype html>\n<html lang="en" data-beasties-container>\n'
        '<head><title>OWASP Juice Shop</title></head>\n'
        '<body><app-root></app-root></body></html>'
    )
    headers = {"content-type": "text/html; charset=UTF-8"}
    assert looks_like_spa_fallback(headers, body, "/login") is True
    assert artifact_type_from_response(headers, body, 200) == \
        ApplicationArtifactType.SPA_FALLBACK


def test_spa_classifier_fake_route():
    """Any path that returns the SPA shell is an SPA fallback, not a
    confirmed endpoint. /configuration is not a backend API just because
    it returned 200."""
    body = (
        '<!doctype html>\n<html lang="en" data-beasties-container>\n'
        '<head><title>OWASP Juice Shop</title></head>\n'
        '<body><app-root></app-root></body></html>'
    )
    headers = {"content-type": "text/html; charset=UTF-8"}
    assert artifact_type_from_response(headers, body, 200) == \
        ApplicationArtifactType.SPA_FALLBACK
    # a non-SPA HTML page should not be misclassified
    plain_html = "<!doctype html><html><body>Hello world</body></html>"
    assert artifact_type_from_response(headers, plain_html, 200) == \
        ApplicationArtifactType.HTML_DOCUMENT


def test_json_classifier():
    headers = {"content-type": "application/json"}
    assert artifact_type_from_response(headers, '{"a":1}', 200) == \
        ApplicationArtifactType.JSON_API
    assert artifact_type_from_response(headers, '{"err":1}', 500) == \
        ApplicationArtifactType.API_ERROR


def test_redirect_classifier():
    headers = {"location": "/x", "content-type": "text/html"}
    assert artifact_type_from_response(headers, "<html></html>", 302) == \
        ApplicationArtifactType.REDIRECT


def test_javascript_bundle_classifier():
    headers = {"content-type": "text/javascript"}
    js = "function foo(){return 1;}"
    assert artifact_type_from_response(headers, js, 200) == \
        ApplicationArtifactType.JAVASCRIPT


def test_path_looks_like_js_heuristic():
    assert path_looks_like_js("function foo(){return 1}") is True
    assert path_looks_like_js("const x = 1;") is True
    assert path_looks_like_js("import {x} from 'a'") is True
    assert path_looks_like_js("") is False
    assert path_looks_like_js("just a sentence.") is False


def test_wordlist_tools_constant_includes_main_scanners():
    assert {"ffuf", "gobuster", "feroxbuster", "dirb", "dirsearch",
            "wfuzz"} <= WORDLIST_TOOLS
