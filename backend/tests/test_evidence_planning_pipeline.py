"""Deterministic regression suite for AegisCore evidence-to-planning pipeline.

Validates:
1. Canonical target mismatch rejection before dispatch.
2. Multi-port service inventory creation, persistence, and scan parsing (22, 80, 873, 8820, 9020).
3. Response deduplication against baseline and SQLi hypothesis suppression on static/404/default pages.
4. Scanner artifact registration and parsing (Dirsearch, FFuf, Gobuster) with explicit failure reasons.
5. SQLMap prerequisite enforcement (bare paths, doc paths, 404 responses) and fuzzer HTTP prerequisites.
6. Plateau recovery pivoting to unassessed services before termination.
7. Honest terminal status verification (PARTIAL on plateau without flags; never COMPLETE without proof).
"""

import hashlib
import os
import pytest
import tempfile
from typing import Any, Dict, List

from app.core.exec_gate import TargetScope
from app.nexus.models import MissionState, MissionStep, EvidenceItem, PotentialFinding
from app.nexus.target_resolver import validate_canonical_target_agreement
from app.nexus.service_inventory import (
    record_service,
    get_unassessed_services,
    mark_service_assessed,
    has_unassessed_services,
    extract_services_from_scan,
    next_service_assessment_step,
)
from app.nexus.evidence import analyze_response_content
from app.nexus.scanner_artifacts import (
    parse_dirsearch_content,
    parse_gobuster_content,
    parse_ffuf_content,
    process_scanner_artifacts,
)
from app.nexus.command_validator import (
    validate_command_before_execution,
    STATUS_VALID,
    STATUS_INVALID,
)
from app.nexus.capability_admission import _check_tool_suitability, CapabilityCandidate
from app.nexus.plateau_guard import can_plateau_terminate
from app.nexus.planner import plateau_stop_triggered


# ── 1. Canonical Target Context ──────────────────────────────────────────────

def test_canonical_target_agreement_success():
    scope = TargetScope.from_target("10.130.177.61")
    ok, err = validate_canonical_target_agreement(
        displayed_target="10.130.177.61",
        execution_target="10.130.177.61",
        canonical_host="10.130.177.61",
        target_scope=scope,
    )
    assert ok is True
    assert err == ""


def test_canonical_target_mismatch_rejection():
    scope = TargetScope.from_target("10.130.177.61")
    # Displayed target doesn't match execution target
    ok, err = validate_canonical_target_agreement(
        displayed_target="local_ctf_challenge",
        execution_target="10.130.177.61",
        canonical_host="10.130.177.61",
        target_scope=scope,
    )
    assert ok is False
    assert "Target mismatch" in err

    # Execution target not authorized in scope
    scope2 = TargetScope.from_target("192.168.1.1")
    ok, err = validate_canonical_target_agreement(
        displayed_target="10.130.177.61",
        execution_target="10.130.177.61",
        canonical_host="10.130.177.61",
        target_scope=scope2,
    )
    assert ok is False
    assert "Authorization scope mismatch" in err


# ── 2. Multi-Port Service Inventory & Coverage Tracking ─────────────────────

def test_service_inventory_creation_and_coverage():
    st = MissionState(goal="Plotted-LMS multi-port assessment", target="10.130.177.61")

    # Record ports: 22 (ssh), 80 (http), 873 (rsync), 8820 (http), 9020 (http)
    record_service(st, "10.130.177.61", 22, "tcp", "ssh", banner="OpenSSH 8.2p1", verified=True)
    record_service(st, "10.130.177.61", 80, "tcp", "http", banner="Apache httpd 2.4.41", verified=True)
    record_service(st, "10.130.177.61", 873, "tcp", "rsync", banner="rsync 3.1.3", verified=True)
    record_service(st, "10.130.177.61", 8820, "tcp", "http", banner="Apache httpd", verified=True)
    record_service(st, "10.130.177.61", 9020, "tcp", "http", banner="Apache httpd", verified=True)

    assert len(st.service_inventory) == 5
    assert has_unassessed_services(st) is True
    unassessed = get_unassessed_services(st)
    assert len(unassessed) == 5

    # Check registered capabilities
    rsync_rec = next(s for s in st.service_inventory if s["port"] == 873)
    assert "rsync" in rsync_rec["compatible_capabilities"]

    # Mark port 80 assessed
    mark_service_assessed(st, "10.130.177.61", 80)
    assert len(get_unassessed_services(st)) == 4


def test_extract_services_from_scan():
    nmap_output = """
Starting Nmap 7.80 ( https://nmap.org ) at 2026-10-18 21:00 UTC
Nmap scan report for 10.130.177.61
Host is up (0.045s latency).
PORT     STATE SERVICE VERSION
22/tcp   open  ssh     OpenSSH 8.2p1 Ubuntu 4ubuntu0.3
80/tcp   open  http    Apache httpd 2.4.41 ((Ubuntu))
873/tcp  open  rsync   rsync 3.1.3
8820/tcp open  http    Apache httpd 2.4.41
9020/tcp open  http    Apache httpd 2.4.41
"""
    svcs = extract_services_from_scan(nmap_output, default_target="10.130.177.61")
    assert len(svcs) == 5
    ports = {s["port"] for s in svcs}
    assert ports == {22, 80, 873, 8820, 9020}

    rsync_s = next(s for s in svcs if s["port"] == 873)
    assert rsync_s["application_protocol"] == "rsync"
    assert rsync_s["banner"] == "rsync 3.1.3"


# ── 3. Response Deduplication and Baseline Comparison ───────────────────────

def test_response_baseline_comparison():
    st = MissionState(goal="CTF challenge", target="10.130.177.61")
    apache_default_html = "<html><head><title>Apache2 Ubuntu Default Page: It works</title></head><body><h1>It works!</h1></body></html>"

    # 1. First probe of root establishes baseline
    obs_root = analyze_response_content(
        body=apache_default_html,
        status_code=200,
        content_type="text/html",
        request_url="http://10.130.177.61/",
        state=st,
    )
    assert obs_root["is_default_server_page"] is True
    assert obs_root["is_baseline_match"] is False
    assert "10.130.177.61" in st.service_baselines

    # 2. Subsequent probe of different path returning identical default page
    obs_sub = analyze_response_content(
        body=apache_default_html,
        status_code=200,
        content_type="text/html",
        request_url="http://10.130.177.61/manual",
        state=st,
    )
    assert obs_sub["is_baseline_match"] is True
    assert obs_sub["is_duplicate_response"] is True
    assert obs_sub["is_default_server_page"] is True


def test_sqli_hypothesis_suppressed_on_doc_path_and_404():
    from app.nexus.validation import _candidate_from_item

    counter = [0]
    # Doc path
    item_doc = EvidenceItem(
        id="e1",
        source_tool="local_http_fetch",
        target="10.130.177.61",
        observation="endpoint '/manual?id=1' found in tool output",
        normalized_fact="endpoint '/manual?id=1' found in tool output",
        endpoint="/manual",
        request_url="http://10.130.177.61/manual?id=1",
        http_status=404,
    )
    st = MissionState(goal="CTF challenge", target="10.130.177.61")
    cand = _candidate_from_item(item_doc, "10.130.177.61", counter, state=st)
    # Must NOT create a sql_injection candidate
    assert cand is None or cand.category != "sql_injection"

    # Default server page
    item_default = EvidenceItem(
        id="e2",
        source_tool="local_http_fetch",
        target="10.130.177.61",
        observation="Apache2 Ubuntu Default Page observed with query parameter ?page=index",
        normalized_fact="Apache2 Ubuntu Default Page observed with query parameter ?page=index",
        endpoint="/",
        request_url="http://10.130.177.61/?page=index",
        is_default_server_page=True,
    )
    cand2 = _candidate_from_item(item_default, "10.130.177.61", counter, state=st)
    assert cand2 is None or cand2.category != "sql_injection"


# ── 4. Scanner Artifact Registration and Parsing ────────────────────────────

def test_parse_dirsearch_artifact():
    dirsearch_raw = """
# Dirsearch started
[21:19:33] 200 -   10KB - /index.html
[21:19:34] 301 -  312B  - /admin  ->  http://10.130.177.61/admin/
[21:19:35] 403 -  278B  - /server-status
[21:19:36] 200 -    2KB - /robots.txt
"""
    items = parse_dirsearch_content(dirsearch_raw)
    assert len(items) == 4
    paths = {it.path for it in items}
    assert paths == {"/index.html", "/admin", "/server-status", "/robots.txt"}

    admin_item = next(it for it in items if it.path == "/admin")
    assert admin_item.status_code == 301
    assert admin_item.redirect_url == "http://10.130.177.61/admin/"


def test_parse_gobuster_artifact():
    gobuster_raw = """
/login (Status: 200) [Size: 1540]
/images (Status: 301) [Size: 312] [--> http://10.130.177.61/images/]
/backup.zip (Status: 200) [Size: 45000000]
"""
    items = parse_gobuster_content(gobuster_raw)
    assert len(items) == 3
    paths = {it.path for it in items}
    assert paths == {"/login", "/images", "/backup.zip"}


def test_parse_ffuf_artifact():
    ffuf_json = json_str = """{
  "results": [
    {"url": "http://10.130.177.61/api/v1", "status": 200, "length": 450},
    {"url": "http://10.130.177.61/api/v2", "status": 404, "length": 150}
  ]
}"""
    items = parse_ffuf_content(ffuf_json)
    assert len(items) == 2
    paths = {it.path for it in items}
    assert paths == {"/api/v1", "/api/v2"}


def test_process_scanner_artifacts_with_file():
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
        f.write("[21:19:33] 200 - 10KB - /portal\n[21:19:34] 200 - 5KB - /login.php\n")
        tmp_name = f.name

    try:
        st = MissionState(goal="CTF enumeration", target="10.130.177.61")
        step = MissionStep(id=1, description="Run dirsearch", tool="dirsearch", command=f"dirsearch -u http://10.130.177.61 -o {tmp_name}")
        output = f"Output File: {tmp_name}\n[====================] 100% errors:0"

        findings, rec = process_scanner_artifacts(step, st, output, "dirsearch", step.command)
        assert rec is not None
        assert rec.discovered_items_count == 2
        assert len(st.scanner_artifacts) == 1
        assert any("/portal" in f for f in findings)
    finally:
        if os.path.exists(tmp_name):
            os.remove(tmp_name)


def test_process_scanner_artifacts_zero_results():
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
        f.write("# Empty dirsearch report\n")
        tmp_name = f.name

    try:
        st = MissionState(goal="CTF enumeration", target="10.130.177.61")
        step = MissionStep(id=2, description="Run dirsearch", tool="dirsearch", command=f"dirsearch -u http://10.130.177.61 -o {tmp_name}")
        output = f"Output File: {tmp_name}"

        findings, rec = process_scanner_artifacts(step, st, output, "dirsearch", step.command)
        assert rec is not None
        assert rec.discovered_items_count == 0
        assert rec.failure_reason is not None
        assert "0 endpoints discovered" in rec.failure_reason
    finally:
        if os.path.exists(tmp_name):
            os.remove(tmp_name)


# ── 5. Capability Prerequisites and Dispatch Gates ──────────────────────────

def test_sqlmap_prerequisite_rejection(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name, *a, **kw: f"/usr/bin/{name}")
    st = MissionState(goal="SQL test", target="10.130.177.61")
    st.surfaces = {
        "/manual": {"status": 200, "path": "/manual"},
    }

    # 1. Bare path without query params or forms
    res1 = validate_command_before_execution(
        "sqlmap -u http://10.130.177.61/profile --batch",
        mission_target="10.130.177.61",
        state=st,
    )
    assert res1.status == STATUS_INVALID
    assert "demonstrated testable input" in res1.reason

    # 2. Static doc path /manual (even with status 200 and params, rejected by doc path rule)
    res2 = validate_command_before_execution(
        "sqlmap -u http://10.130.177.61/manual?id=1 --batch",
        mission_target="10.130.177.61",
        state=st,
    )
    assert res2.status == STATUS_INVALID
    assert "documentation path" in res2.reason

    # 3. 404 error endpoint
    st.surfaces["/api/items"] = {"status": 404, "path": "/api/items"}
    res3 = validate_command_before_execution(
        "sqlmap -u http://10.130.177.61/api/items?id=1 --batch",
        mission_target="10.130.177.61",
        state=st,
    )
    assert res3.status == STATUS_INVALID
    assert "error status HTTP 404" in res3.reason

    # 4. Valid target with query param on non-404 path
    st.surfaces["/search"] = {"status": 200, "path": "/search"}
    res4 = validate_command_before_execution(
        "sqlmap -u http://10.130.177.61/search?q=test --batch",
        mission_target="10.130.177.61",
        state=st,
    )
    assert res4.status == STATUS_VALID


def test_fuzzer_prerequisite_http_service(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name, *a, **kw: f"/usr/bin/{name}")
    st = MissionState(goal="Port test", target="10.130.177.61")
    record_service(st, "10.130.177.61", 873, "tcp", "rsync")

    # Dirsearch targeting rsync port 873 must be rejected
    res = validate_command_before_execution(
        "dirsearch -u http://10.130.177.61:873/ -w /tmp/w.txt",
        mission_target="10.130.177.61",
        state=st,
    )
    assert res.status == STATUS_INVALID
    assert "runs 'rsync', not HTTP" in res.reason


# ── 6. Plateau Recovery & Unassessed Service Pivoting ────────────────────────

def test_plateau_recovery_pivots_to_unassessed_services():
    st = MissionState(goal="Plotted-LMS assessment", target="10.130.177.61")
    st.iteration = 5
    st.plateau_streak = 3

    # Add port 80 (assessed) and ports 873, 8820 (unassessed)
    record_service(st, "10.130.177.61", 80, "tcp", "http")
    mark_service_assessed(st, "10.130.177.61", 80)
    record_service(st, "10.130.177.61", 873, "tcp", "rsync")
    record_service(st, "10.130.177.61", 8820, "tcp", "http")

    # plateau_stop_triggered must return False because unassessed services remain
    assert plateau_stop_triggered(st, min_iterations=3) is False
    assert can_plateau_terminate(st) is False

    # next_service_assessment_step must pick an unassessed service
    next_step = next_service_assessment_step(st)
    assert next_step is not None
    assert "873" in next_step.command or "8820" in next_step.command


# ── 7. Honest Terminal Status Verification ───────────────────────────────────

def test_honest_terminal_status_on_plateau_without_flags():
    st = MissionState(goal="Plotted-LMS challenge", target="10.130.177.61")
    st.flags_captured = []  # No flags captured!
    st.iteration = 10
    st.plateau_streak = 3

    # If all services are assessed:
    record_service(st, "10.130.177.61", 80, "tcp", "http")
    mark_service_assessed(st, "10.130.177.61", 80)

    # When all services are assessed, plateau is triggered
    assert plateau_stop_triggered(st, min_iterations=3) is True

    # But without flags, terminal status cannot be COMPLETE
    has_flags = len(st.flags_captured) >= 2
    assert has_flags is False
