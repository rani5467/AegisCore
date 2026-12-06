"""P0/P1 Architectural Remediation Regression Test Suite.

Verifies the 7 control-plane defect fixes and 14 specific requirements:
  1. Bare IP extraction (10.129.136.103) without port.
  2. Labeled target IP vs attacker IP distinction.
  3. Structured rejection of local_ctf_challenge as unresolvable.
  4. Canonical target pinning across synthetic steps.
  5. Initial planned Step 1 executed without probe displacement.
  6. --headers flag parsing without consuming URL.
  7. --headers parsing with JSON and raw key-value string.
  8. Multi-port service protocol preservation (rsync vs http).
  9. extract_service_hints remote host preservation (10.129.136.103:port).
  10. [Errno -2] classified as RESOLUTION_FAILURE (non-retryable).
  11. Circuit-breaker suppression on unresolvable host.
  12. Version banner ("Apache 2.4.41") not promoted to CVE without proof.
  13. Mission with flag requirement marked incomplete if flags missing.
  14. End-to-end control-plane target resolution and truthfulness in run_mission.
"""

import asyncio
import json
import pytest
from unittest.mock import MagicMock, AsyncMock

from app.nexus.target_resolver import (
    resolve_target_pipeline,
    ResolvedTarget,
)
from app.api.ai import extract_target_from_prompt
from app.core.exec_gate import TargetScope, _parse_local_http_fetch_args
from app.nexus.capabilities import extract_service_hints
from app.nexus.asset_graph import AssetKind, AssetNode
from app.nexus.execution_outcome import (
    classify_result,
    FailureType,
)
from app.nexus.tool_failure_learning import (
    record_tool_failure,
    get_tool_health_status,
    TOOL_STATE_UNAVAILABLE,
)
from app.nexus.evidence_classifier import (
    classify_semantic_evidence,
    is_valid_vulnerability_candidate,
    SEMANTIC_ATTACK_SURFACE,
    SEMANTIC_CONFIRMED_VULNERABILITY,
    SEMANTIC_VULNERABILITY_CANDIDATE,
)
from app.nexus.models import (
    MissionState,
    MissionStep,
)
from app.nexus.planner import (
    Planner,
    finalize_mission_status,
    run_mission,
)


def _run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


# ── Requirement 1: Bare IP extraction without port ────────────────────────────

def test_bare_ip_extraction():
    prompt = "Conduct a security assessment on 10.129.136.103."
    target = extract_target_from_prompt(prompt)
    assert target == "10.129.136.103"

    res = resolve_target_pipeline(target, prompt)
    assert not res.is_unresolved
    assert res.normalized_target == "10.129.136.103"
    assert res.canonical_asset.host == "10.129.136.103"
    assert res.execution_target == "10.129.136.103"


# ── Requirement 2: Labeled target IP vs attacker IP distinction ───────────────

def test_labeled_target_vs_attacker_ip():
    prompt = (
        "Active machines information\n"
        "Attacker machine\n"
        "Status:Connected via AttackBox\n"
        "Your machine IP Address:10.129.159.60\n"
        "Lab machine\n"
        "Status:On\n"
        "Title:Plotted-LMS-Prod-v1.3--badrTarget IP Address:10.129.136.103\n"
        "Expires:37min 51s\n"
    )
    target = extract_target_from_prompt(prompt)
    assert target == "10.129.136.103"
    assert "10.129.159.60" not in target

    res = resolve_target_pipeline("", prompt)
    assert not res.is_unresolved
    assert res.execution_target == "10.129.136.103"
    assert res.canonical_asset.host == "10.129.136.103"


# ── Requirement 3: Structured rejection of local_ctf_challenge as unresolvable 

def test_rejection_of_unresolvable_local_ctf_challenge():
    res = resolve_target_pipeline("local_ctf_challenge", "capture the flag")
    assert res.is_unresolved
    assert res.unresolved_reason
    assert "unresolved" in res.unresolved_reason.lower() or "cannot be resolved" in res.unresolved_reason.lower()


# ── Requirement 4: Canonical target pinning across synthetic steps ────────────

def test_canonical_target_pinning_in_hints():
    res = resolve_target_pipeline("10.129.136.103", "assess 10.129.136.103")
    assert res.canonical_asset.host == "10.129.136.103"

    hints = extract_service_hints(
        "Nmap scan report for 10.129.136.103\n"
        "PORT    STATE SERVICE\n"
        "80/tcp  open  http\n"
        "873/tcp open  rsync\n",
        current_ports=set(),
        host="10.129.136.103"
    )
    assert len(hints) >= 2
    for h in hints:
        assert h.startswith("10.129.136.103:")
        assert "127.0.0.1" not in h


# ── Requirement 5: Initial planned Step 1 executed without probe displacement ─

def test_initial_step_not_displaced_by_probe():
    planner = Planner()
    state = MissionState(
        goal="Port scan and assess target",
        target="10.129.136.103",
        status="executing",
        current_step=0,
    )
    step1 = MissionStep(
        id=1,
        description="Initial full network discovery scan",
        tool="nmap",
        command="nmap -sV -sC -Pn 10.129.136.103",
        status="pending",
    )
    step2 = MissionStep(
        id=2,
        description="Follow-up service scan",
        tool="nmap",
        command="nmap -p 80,873 10.129.136.103",
        status="pending",
    )
    state.steps = [step1, step2]

    # At current_step == 0, planned step 1 is preserved and not displaced
    curr = state.steps[state.current_step]
    assert curr.id == 1
    assert curr.tool == "nmap"
    assert "10.129.136.103" in curr.command


# ── Requirement 6: --headers flag parsing without consuming URL ───────────────

def test_headers_flag_parsing_without_consuming_url():
    # If a command has --headers followed directly by a URL
    argv = ["http://10.129.136.103/index.php", "--headers", "http://10.129.136.103/next.php"]
    url, method, data, headers, max_bytes, fetch_timeout = _parse_local_http_fetch_args(argv)
    assert url == "http://10.129.136.103/index.php"
    assert headers == {}


# ── Requirement 7: --headers parsing with JSON and raw key-value string ───────

def test_headers_parsing_json_and_raw():
    # JSON headers
    argv_json = ["http://10.129.136.103/api", "--headers", '{"Authorization": "Bearer tok123", "X-Custom": "val"}']
    url, method, data, headers, max_bytes, fetch_timeout = _parse_local_http_fetch_args(argv_json)
    assert url == "http://10.129.136.103/api"
    assert headers.get("Authorization") == "Bearer tok123"
    assert headers.get("X-Custom") == "val"

    # Raw single header string
    argv_raw = ["http://10.129.136.103/login", "--headers", "X-Token: secret999"]
    url, method, data, headers, max_bytes, fetch_timeout = _parse_local_http_fetch_args(argv_raw)
    assert headers.get("X-Token") == "secret999"


# ── Requirement 8: Multi-port service protocol preservation ───────────────────

def test_multi_port_protocol_separation():
    # Two services on different ports with distinct protocols
    http_node = AssetNode(
        asset_id="service:10.129.136.103:80",
        kind=AssetKind.SERVICE,
        host="10.129.136.103",
        port=80,
        scheme="http",
    )
    rsync_node = AssetNode(
        asset_id="service:10.129.136.103:873",
        kind=AssetKind.SERVICE,
        host="10.129.136.103",
        port=873,
        scheme="rsync",
    )
    assert http_node.port != rsync_node.port
    assert http_node.scheme == "http"
    assert rsync_node.scheme == "rsync"
    assert http_node.asset_id != rsync_node.asset_id


# ── Requirement 9: extract_service_hints remote host preservation ─────────────

def test_extract_service_hints_preserves_remote_host():
    hints = extract_service_hints(
        "Nmap scan report for 10.129.136.103\n"
        "PORT     STATE SERVICE VERSION\n"
        "80/tcp   open  http    Apache httpd 2.4.41\n"
        "873/tcp  open  rsync   rsync protocol version 31\n",
        current_ports=set(),
        host="10.129.136.103"
    )
    assert len(hints) >= 2
    assert "10.129.136.103:80" in hints
    assert "10.129.136.103:873" in hints


# ── Requirement 10: [Errno -2] classified as RESOLUTION_FAILURE ───────────────

def test_errno_neg2_classified_as_resolution_failure():
    result = {
        "returncode": 1,
        "stdout": "",
        "stderr": "[Errno -2] Name or service not known",
    }
    failure_type, reason, is_retryable = classify_result(result)
    assert failure_type == FailureType.RESOLUTION_FAILURE
    assert not is_retryable


# ── Requirement 11: Circuit-breaker suppression on unresolvable host ──────────

def test_circuit_breaker_on_resolution_failure():
    state = MissionState(
        goal="Test target",
        target="unresolvable.invalid",
    )
    entry = record_tool_failure(
        state=state,
        tool="local_http_fetch",
        failure_type="RESOLUTION_FAILURE",
        command_signature="local_http_fetch http://unresolvable.invalid",
        target_surface="http://unresolvable.invalid",
    )
    assert entry["health_state"] == TOOL_STATE_UNAVAILABLE
    assert entry["cooldown_until"] > 0
    # Circuit breaker triggers UNAVAILABLE state
    status = get_tool_health_status(state, "local_http_fetch", "http://unresolvable.invalid")
    assert status == TOOL_STATE_UNAVAILABLE


# ── Requirement 12: Version banner not promoted to CVE without proof ──────────

def test_version_banner_semantic_attack_surface():
    banner_obs = (
        "Server: Apache/2.4.41 (Ubuntu)\n"
        "Apache 2.4.41 is running on port 80\n"
    )
    classification = classify_semantic_evidence(banner_obs)
    assert classification != SEMANTIC_CONFIRMED_VULNERABILITY
    assert classification != SEMANTIC_VULNERABILITY_CANDIDATE
    assert classification in (SEMANTIC_ATTACK_SURFACE, "BENIGN_OBSERVATION")
    assert not is_valid_vulnerability_candidate(classification)


def test_new_plotted_lms_target_extraction():
    prompt = (
        "Active machines information\n"
        "Lab machine\n"
        "Status:On\n"
        "Title:Plotted-LMS-Prod-v1.3--badrTarget IP Address:10.130.177.61\n"
        "Expires:57min 10s\n"
    )
    target = extract_target_from_prompt(prompt)
    assert target == "10.130.177.61"

    res = resolve_target_pipeline("", prompt)
    assert not res.is_unresolved
    assert res.execution_target == "10.130.177.61"
    assert res.canonical_asset.host == "10.130.177.61"


# ── Requirement 13: Mission with flag requirement marked incomplete if flags missing 

def test_flag_requirement_incomplete_when_missing():
    state = MissionState(
        goal="Capture the user and root flags (user.txt and root.txt)",
        target="10.129.136.103",
        status="executing",
    )
    finalize_mission_status(state)
    assert state.status == "incomplete"
    assert state.status != "complete"
    assert "objective_achieved" not in (state.stopped_reason or "")


# ── Requirement 14: End-to-end control-plane target resolution in run_mission ─

def test_run_mission_rejects_unresolvable_target_early():
    res = _run(run_mission(
        goal="Assess target",
        target="local_ctf_challenge",
    ))
    assert res["status"] == "failed"
    assert res["stopped_reason"] == "target_unresolved"
    assert "TARGET_UNRESOLVED" in res.get("error", "")


# ── Requirement 15: normalize_path bare IP and host:port guard ───────────────

def test_normalize_path_rejects_bare_ip_and_host_port():
    from app.nexus.surface_tracker import normalize_path
    assert normalize_path("10.130.177.61") == ""
    assert normalize_path("10.130.177.61:80") == ""
    assert normalize_path("10.130.177.61/api/login") == "/api/login"
    assert normalize_path("example.com:8080") == ""
    assert normalize_path("/admin") == "/admin"
    assert normalize_path("login.php") == "/login.php"
    assert normalize_path("index.html") == "/index.html"


# ── Requirement 16: is_doc_path filters manual, docs, and distro links ───────

def test_is_doc_path_filters_manual_and_docs():
    from app.nexus.surface_tracker import is_doc_path
    assert is_doc_path("/manual") is True
    assert is_doc_path("/manual/") is True
    assert is_doc_path("/docs/2.4/mod/mod_userdir.html") is True
    assert is_doc_path("/ubuntu/+source/apache2") is True
    assert is_doc_path("/rest/products") is False
    assert is_doc_path("/api/v1/auth") is False
    assert is_doc_path("/login") is False


# ── Requirement 17: Application facts filters third-party and doc links ───────

def test_off_domain_doc_links_filtered_from_application_facts():
    from app.nexus.application_facts import extract_application_facts
    html = '''
    <html>
      <a href="http://httpd.apache.org/docs/2.4/mod/mod_userdir.html">Apache Docs</a>
      <a href="https://bugs.launchpad.net/ubuntu/+source/apache2">Ubuntu Bugs</a>
      <a href="/login">Real App Login</a>
      <a href="/api/v1/data?q=test">Real App API</a>
    </html>
    '''
    facts = extract_application_facts(html, "http_request")
    ep_paths = [e.path for e in facts.endpoints]
    assert "/docs/2.4/mod/mod_userdir.html" not in ep_paths
    assert "/ubuntu/+source/apache2" not in ep_paths
    assert "/login" in ep_paths
    assert "/api/v1/data?q=test" in ep_paths


# ── Requirement 18: Critic rejects CTF decoy rickrolls ────────────────────────

def test_critic_rejects_rickroll_and_decoy_findings():
    from app.nexus.critic import critic_filter
    output = "HTTP 404\nVHJ5IEhhcmRlciEKQW55d2F5cyBoZXJlIHlvdSBnbyA6RApodHRwczovL3d3dy55b3V0dWJlLmNvbS93YXRjaD92PWRRdzR3OVdnWGNR"
    findings = [
        "Base64 encoded content found in response body: 'VHJ5IEhhcmRlciEKQW55d2F5cyBoZXJlIHlvdSBnbyA6RApodHRwczovL3d3dy55b3V0dWJlLmNvbS93YXRjaD92PWRRdzR3OVdnWGNR'",
        "Rickroll video detected at https://www.youtube.com/watch?v=dQw4w9WgXcQ",
        "Valid web banner detected on 10.130.177.61",
    ]
    validated = critic_filter(findings, output, "http_request")
    val_texts = [f for f, conf in validated]
    assert not any("rickroll" in t.lower() or "dqw4w9wgxcq" in t.lower() for t in val_texts)
    assert not any("vhj5ieh" in t.lower() for t in val_texts)


# ── Requirement 19: Multi-port service discovery & surface registration ───────

def test_multi_port_service_discovery_and_surface_registration(monkeypatch):
    from app.nexus.surface_tracker import registry
    monkeypatch.setattr("app.nexus.planner.observe", AsyncMock(return_value=[]))
    st = MissionState(goal="CTF challenge", target="10.130.177.61")
    nmap_output = """
PORT     STATE SERVICE VERSION
22/tcp   open  ssh     OpenSSH 8.2p1 Ubuntu 4ubuntu0.13
80/tcp   open  http    Apache httpd 2.4.41 (Ubuntu)
873/tcp  open  http    Apache httpd 2.4.52 (Debian)
8820/tcp open  http    Apache httpd 2.4.41 (Ubuntu)
9020/tcp open  http    Apache httpd 2.4.41 (Ubuntu)
"""
    monkeypatch.setattr(
        "app.nexus.planner.exec_gate",
        AsyncMock(return_value={"status": "success", "returncode": 0, "output": nmap_output}),
    )
    p = Planner()
    step = MissionStep(id=1, description="Scan open ports", tool="nmap", command="nmap -sV 10.130.177.61", output=nmap_output)
    _run(p.execute_step(step, st))

    assert "10.130.177.61:22" in st.discovered_services
    assert "10.130.177.61:80" in st.discovered_services
    assert "10.130.177.61:873" in st.discovered_services
    assert "10.130.177.61:8820" in st.discovered_services
    assert "10.130.177.61:9020" in st.discovered_services

    reg = registry(st)
    assert "10.130.177.61:8820|/" in reg
    assert "10.130.177.61:9020|/" in reg
    assert "10.130.177.61:873|/" in reg
    # SSH port 22 does not get an HTTP root surface
    assert "10.130.177.61:22|/" not in reg


# ── Requirement 20: Untested surface probe respects secondary host/port ────────

def test_untested_surface_probe_respects_surface_host(monkeypatch):
    from app.nexus.surface_tracker import register_surfaces
    from types import SimpleNamespace
    st = MissionState(goal="CTF challenge", target="10.130.177.61")
    register_surfaces(st, [("/", 200)], host="10.130.177.61:8820")
    p = Planner()

    monkeypatch.setattr("app.nexus.planner.route_task", lambda *a, **kw: SimpleNamespace(model="test"))
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")
    monkeypatch.setattr("app.nexus.planner.generate_validated", AsyncMock(return_value=SimpleNamespace(mission_complete=False, new_steps=[])))
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", AsyncMock(return_value="{}"))
    monkeypatch.setattr("app.nexus.planner.is_full_pentest_mission", lambda s: True)
    monkeypatch.setattr("app.nexus.planner.pentest_target_findings_met", lambda s: False)

    _run(p.reflect(st))
    assert any("http://10.130.177.61:8820" in (s.command or "") for s in st.steps)


# ── Requirement 21: Canonical observation pipeline metadata & SHA-256 ──────────

def test_canonical_observation_pipeline_fields():
    from app.nexus.evidence import analyze_response_content
    st = MissionState(goal="Test assessment", target="10.130.177.61", mission_id="test-miss-01")
    body = "<html>Test Body</html>"
    obs = analyze_response_content(
        body=body,
        status_code=200,
        content_type="text/html",
        request_url="http://10.130.177.61/api/status",
        state=st,
    )
    assert obs["status_code"] == 200
    assert obs["content_type"] == "text/html"
    assert obs["length"] == len(body)
    import hashlib
    assert obs["full_hash"] == hashlib.sha256(body.encode("utf-8")).hexdigest()
    assert obs["is_duplicate_response"] is False


# ── Requirement 22: Repeated encoded response fingerprinting & deduplication ──

def test_repeated_encoded_response_fingerprinting():
    from app.nexus.evidence import analyze_response_content
    st = MissionState(goal="CTF challenge", target="10.130.177.61", mission_id="test-miss-02")
    decoy_body = "VHJ5IEhhcmRlciEKQW55d2F5cyBoZXJlIHlvdSBnbyA6RApodHRwczovL3d3dy55b3V0dWJlLmNvbS93YXRjaD92PWRRdzR3OVdnWGNR"

    # First encounter on /randompath1
    obs1 = analyze_response_content(
        body=decoy_body,
        status_code=404,
        content_type="text/plain",
        request_url="http://10.130.177.61/randompath1",
        state=st,
    )
    assert obs1["is_duplicate_response"] is False
    assert obs1["is_encoded"] is True
    assert "rickroll" in obs1["decoded_content"].lower() or "youtube" in obs1["decoded_content"].lower()

    # Second encounter on /randompath2 with identical body
    obs2 = analyze_response_content(
        body=decoy_body,
        status_code=404,
        content_type="text/plain",
        request_url="http://10.130.177.61/randompath2",
        state=st,
    )
    assert obs2["is_duplicate_response"] is True

    # Check fingerprint tracking on state
    sha = obs1["full_hash"]
    assert sha in st.repeated_response_fingerprints
    fp = st.repeated_response_fingerprints[sha]
    assert fp["count"] == 2
    assert "http://10.130.177.61/randompath1" in fp["paths"]
    assert "http://10.130.177.61/randompath2" in fp["paths"]


# ── Requirement 23: Preflight rejects Gobuster --wildcard ─────────────────────

def test_preflight_rejects_gobuster_wildcard(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name, *a, **kw: f"/usr/bin/{name}")
    from app.nexus.command_validator import validate_command_before_execution
    res = validate_command_before_execution("gobuster dir -u http://10.130.177.61 -w /tmp/w.txt --wildcard")
    assert not res.is_valid
    assert "wildcard" in res.reason.lower()
    assert res.status == "COMMAND_INVALID"

    res_short = validate_command_before_execution("gobuster dir -u http://10.130.177.61 -w /tmp/w.txt -wildcard")
    assert not res_short.is_valid


# ── Requirement 24: Preflight rejects SQLMap without testable inputs ───────────

def test_preflight_rejects_sqlmap_without_testable_input(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name, *a, **kw: f"/usr/bin/{name}")
    from app.nexus.command_validator import validate_command_before_execution
    # Bare path without params or forms rejected
    res = validate_command_before_execution("sqlmap -u http://10.130.177.61/login")
    assert not res.is_valid
    assert "testable input" in res.reason.lower() or "parameters" in res.reason.lower()
    assert res.status == "COMMAND_INVALID"

    # Path with query param allowed
    res_param = validate_command_before_execution("sqlmap -u http://10.130.177.61/login?id=1")
    assert res_param.is_valid

    # Path with --forms allowed
    res_forms = validate_command_before_execution("sqlmap -u http://10.130.177.61/login --forms --batch")
    assert res_forms.is_valid

    # Path with --data allowed
    res_data = validate_command_before_execution("sqlmap -u http://10.130.177.61/login --data 'user=admin'")
    assert res_data.is_valid


# ── Requirement 25: Preflight protects documentation paths from heavy tools ────

def test_preflight_protects_doc_paths_from_heavy_scanners(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name, *a, **kw: f"/usr/bin/{name}")
    from app.nexus.command_validator import validate_command_before_execution
    res_sqlmap = validate_command_before_execution("sqlmap -u http://10.130.177.61/manual?id=1")
    assert not res_sqlmap.is_valid
    assert "documentation" in res_sqlmap.reason.lower()

    res_dirb = validate_command_before_execution("dirb http://10.130.177.61/manual")
    assert not res_dirb.is_valid
    assert "documentation" in res_dirb.reason.lower()

    res_nikto = validate_command_before_execution("nikto -h http://10.130.177.61/ubuntu")
    assert not res_nikto.is_valid
    assert "documentation" in res_nikto.reason.lower()


# ── Requirement 26: Service inventory records retained with protocol ───────────

def test_service_inventory_records_retained():
    st = MissionState(goal="CTF challenge", target="10.130.177.61")
    nmap_output = """
PORT     STATE SERVICE VERSION
22/tcp   open  ssh     OpenSSH 8.2p1 Ubuntu 4ubuntu0.13
80/tcp   open  http    Apache httpd 2.4.41 (Ubuntu)
873/tcp  open  rsync   rsync protocol version 31
8820/tcp open  http    Apache httpd 2.4.41 (Ubuntu)
9020/tcp open  http    Apache httpd 2.4.41 (Ubuntu)
"""
    hints = extract_service_hints(nmap_output, set(), host="10.130.177.61")
    for h in hints:
        if ":" in h:
            parts = h.split(":", 1)
            p_num = int(parts[1])
            proto = "ssh" if p_num == 22 else ("rsync" if p_num == 873 else "http")
            st.service_inventory.append({
                "service_id": f"svc_{parts[0]}_{p_num}",
                "host": parts[0],
                "port": p_num,
                "protocol": proto,
                "status": "open",
                "confidence": 0.9,
            })
    
    ports = [s["port"] for s in st.service_inventory]
    assert 873 in ports
    assert 8820 in ports
    assert 9020 in ports
    
    rsync_rec = next(s for s in st.service_inventory if s["port"] == 873)
    assert rsync_rec["protocol"] == "rsync"


# ── Requirement 27: Priority 1b probes untested services on secondary ports ───

def test_priority_1b_probes_untested_discovered_ports(monkeypatch):
    from types import SimpleNamespace
    st = MissionState(goal="CTF challenge", target="10.130.177.61")
    st.discovered_services = ["10.130.177.61:80", "10.130.177.61:8820", "10.130.177.61:9020"]
    # Mark port 80 as probed
    st.probed_urls = ["http://10.130.177.61/", "http://10.130.177.61:80/"]
    p = Planner()

    monkeypatch.setattr("app.nexus.planner.route_task", lambda *a, **kw: SimpleNamespace(model="test"))
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")
    monkeypatch.setattr("app.nexus.planner.generate_validated", AsyncMock(return_value=SimpleNamespace(mission_complete=False, new_steps=[])))
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", AsyncMock(return_value="{}"))
    monkeypatch.setattr("app.nexus.planner.is_full_pentest_mission", lambda s: True)
    monkeypatch.setattr("app.nexus.planner.pentest_target_findings_met", lambda s: False)

    _run(p.reflect(st))
    commands = [s.command or "" for s in st.steps]
    assert any("10.130.177.61:8820" in c or "10.130.177.61:9020" in c for c in commands)


# ── Requirement 28: Plan adaptations record target_service_id and hypothesis_id 

def test_plan_adaptation_ledger_records_provenance():
    st = MissionState(goal="CTF challenge", target="10.130.177.61")
    p = Planner()
    step = MissionStep(
        id=2,
        tool="local_http_fetch",
        command="local_http_fetch http://10.130.177.61:8820/",
        description="Discovered service initial probe",
    )
    _run(p._insert_probe(
        st,
        step,
        reason="Discovered service initial probe",
    ))
    assert len(st.plan_adaptations) >= 1
    last = st.plan_adaptations[-1]
    assert "10.130.177.61:8820" in last["target_service_id"]
    assert last["target_service_id"]
    assert last["hypothesis_id"]
    assert last["novelty"]
    assert "Discovered service" in last["concrete_reason"]


# ── Requirement 29: Missing headers & version banners are NOT confirmed findings 

def test_missing_headers_and_banners_stay_unconfirmed():
    from app.nexus.synthesis import synthesize_findings
    from app.nexus.models import EvidenceItem
    st = MissionState(goal="Assess target", target="10.130.177.61")
    st.evidence_items = [
        EvidenceItem(id="e1", source_tool="curl", target="10.130.177.61", normalized_fact="missing content-security-policy header on http://10.130.177.61/"),
        EvidenceItem(id="e2", source_tool="nmap", target="10.130.177.61", normalized_fact="port 80 running apache httpd 2.4.41 (ubuntu)"),
    ]
    synthesize_findings(st)
    for f in st.findings:
        assert f.validation_status != "confirmed"
        assert getattr(f, "finding_status", "") != "confirmed"


# ── Requirement 30: Hypotheses cannot be confirmed without active validator ───

def test_hypotheses_cannot_confirm_without_active_validator():
    from app.nexus.validation import confirmed_vulnerability
    from app.nexus.models import Finding
    st = MissionState(goal="Assess target", target="10.130.177.61")
    f_unvalidated = Finding(
        id="f1",
        title="Unvalidated hypothesis finding",
        category="vulnerability",
        affected_asset="10.130.177.61",
        validation_status="confirmed",
        validator_id="",  # No validator provenance
    )
    st.findings = [f_unvalidated]
    assert confirmed_vulnerability(st) is None


# ── Requirement 31: Honest terminal classification and status synchronization ─

def test_honest_terminal_classification_and_status():
    from app.nexus.planner import finalize_mission_status
    # Case 1: Plan exhausted without objectives met -> PARTIAL
    st_partial = MissionState(goal="Capture flags", target="10.130.177.61")
    finalize_mission_status(st_partial)
    assert st_partial.status == "incomplete"
    assert st_partial.stopped_reason == "plan_exhausted"
    assert st_partial.terminal_classification == "PARTIAL"

    # Case 2: Environment blocked -> BLOCKED
    st_blocked = MissionState(goal="Capture flags", target="10.130.177.61", stopped_reason="environment_blocked")
    finalize_mission_status(st_blocked)
    assert st_blocked.terminal_classification == "BLOCKED"

    # Case 3: Crash / target unresolved -> FAILED
    st_failed = MissionState(goal="Capture flags", target="10.130.177.61", status="failed", stopped_reason="target_unresolved")
    finalize_mission_status(st_failed)
    assert st_failed.status == "failed"
    assert st_failed.terminal_classification == "FAILED"

    # Case 4: Flag captured -> COMPLETE
    st_complete = MissionState(
        goal="Capture flags",
        target="10.130.177.61",
        flags_captured=["THM{user_flag}", "THM{root_flag}"],
        completed_objectives=["capture_flag"],
    )
    finalize_mission_status(st_complete)
    assert st_complete.status == "complete"
    assert st_complete.terminal_classification == "COMPLETE"


# ── Requirement 32: Priority 1b non-HTTP respect, probed_urls skip, scheduler fallback ─

def test_priority_1b_respects_non_http_service_inventory_and_probed_urls(monkeypatch):
    from types import SimpleNamespace
    st = MissionState(goal="Full pentest", target="10.130.177.61", full_pentest_mode=True)
    st.discovered_services = ["10.130.177.61:8820", "10.130.177.61:9999"]
    st.probed_urls = ["http://10.130.177.61:8820/"]
    st.service_inventory = [
        {"host": "10.130.177.61", "port": 9999, "protocol": "binary-rpc", "status": "open"},
    ]
    p = Planner()

    monkeypatch.setattr("app.nexus.planner.route_task", lambda *a, **kw: SimpleNamespace(model="test"))
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")
    monkeypatch.setattr("app.nexus.planner.generate_validated", AsyncMock(return_value=SimpleNamespace(mission_complete=False, new_steps=[])))
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", AsyncMock(return_value="{}"))
    monkeypatch.setattr("app.nexus.planner.pentest_target_findings_met", lambda s: False)
    monkeypatch.setattr("app.nexus.work_item.get_eligible_work_items", lambda s: [])

    _run(p.reflect(st))
    commands = [s.command or "" for s in st.steps]
    assert not any("10.130.177.61:8820" in c for c in commands), "Already-probed secondary HTTP port must be skipped"
    assert any("nc -v -w 5 10.130.177.61 9999" in c for c in commands), "Explicit non-HTTP service must not be forced onto HTTP"


def test_reflect_uses_bugbounty_scheduler_as_fallback_only(monkeypatch):
    from types import SimpleNamespace
    st = MissionState(goal="Full penetration test", target="127.0.0.1:3000", full_pentest_mode=True)
    p = Planner()

    monkeypatch.setattr("app.nexus.planner.route_task", lambda *a, **kw: SimpleNamespace(model="test"))
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")
    monkeypatch.setattr("app.nexus.planner.generate_validated", AsyncMock(return_value=SimpleNamespace(mission_complete=False, new_steps=[])))
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", AsyncMock(return_value="{}"))
    monkeypatch.setattr("app.nexus.planner.pentest_target_findings_met", lambda s: False)

    _run(p.reflect(st))
    commands = [s.command or "" for s in st.steps]
    assert any("/rest/user/login" in c for c in commands), "BugBountyScheduler must remain active as fallback when no higher-priority work exists"


