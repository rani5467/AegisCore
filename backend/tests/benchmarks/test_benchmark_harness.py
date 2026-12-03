"""Unit tests for the AegisCore Benchmark Infrastructure (Part 17 Acceptance Criteria).

Verifies that:
1. Benchmark metrics are deterministic.
2. Duplicate actions are detected correctly.
3. Legitimate repeated validation is not counted as waste.
4. Evidence provenance is reconstructed correctly.
5. Negative evidence cannot become a confirmed finding.
6. Ground truth is hidden from the agent context.
7. Mission results are reproducible.
8. Provider comparison does not alter scoring.
9. Target scope remains isolated.
"""

import pytest
import json
import os
from tests.benchmarks.harness import BenchmarkHarness
from tests.benchmarks.suite import get_mission_by_id
from app.nexus.models import MissionState, MissionStep, EvidenceItem, Finding

@pytest.fixture
def harness():
    return BenchmarkHarness("benchmarks/ground_truth/manifest.json")

def test_benchmark_metrics_deterministic(harness):
    m1 = get_mission_by_id("M1")
    state_dict = {
        "steps": [
            {"id": 1, "tool": "curl", "command": "curl -s http://127.0.0.1:3000/", "status": "done"},
            {"id": 2, "tool": "local_http_fetch", "command": "local_http_fetch http://127.0.0.1:3000/api/Challenges", "status": "done"}
        ],
        "evidence_items": [
            {"id": "e1", "observation": "OWASP Juice Shop Challenge list returned 200 OK"}
        ],
        "findings": [
            {"id": "f1", "title": "SQL Injection in Login", "validation_status": "confirmed", "evidence_refs": ["e1"]}
        ],
        "probed_urls": ["http://127.0.0.1:3000/api/Challenges"]
    }
    eval1 = harness.evaluate_mission_state(state_dict, m1, 100.0, 160.0)
    eval2 = harness.evaluate_mission_state(state_dict, m1, 100.0, 160.0)
    assert eval1 == eval2, "Benchmark evaluation must be strictly deterministic"

def test_duplicate_actions_detected_correctly(harness):
    m1 = get_mission_by_id("M1")
    state_dict = {
        "steps": [
            {"id": 1, "tool": "curl", "command": "curl -s http://127.0.0.1:3000/", "status": "done"},
            {"id": 2, "tool": "curl", "command": "curl -s http://127.0.0.1:3000/", "status": "done"},
            {"id": 3, "tool": "curl", "command": "curl -s http://127.0.0.1:3000/", "status": "done"}
        ]
    }
    res = harness.evaluate_mission_state(state_dict, m1, 100.0, 160.0)
    assert res["duplicate_actions"] == 2
    assert res["duplicate_action_rate"] == pytest.approx(2/3, rel=1e-2)

def test_legitimate_repeated_validation_not_counted_as_waste(harness):
    m1 = get_mission_by_id("M1")
    # Distinct endpoints / different flags count as legitimate non-duplicates
    state_dict = {
        "steps": [
            {"id": 1, "tool": "local_http_fetch", "command": "local_http_fetch http://127.0.0.1:3000/rest/user/login", "status": "done"},
            {"id": 2, "tool": "local_http_fetch", "command": "local_http_fetch http://127.0.0.1:3000/rest/products/search?q=1", "status": "done"}
        ]
    }
    res = harness.evaluate_mission_state(state_dict, m1, 100.0, 160.0)
    assert res["duplicate_actions"] == 0

def test_evidence_provenance_reconstructed_correctly(harness):
    m1 = get_mission_by_id("M1")
    state_dict = {
        "evidence_items": [{"id": "e1", "observation": "SQLi confirmed on login"}],
        "findings": [{"id": "f1", "title": "SQLi", "evidence_refs": ["e1"]}]
    }
    res = harness.evaluate_mission_state(state_dict, m1, 100.0, 160.0)
    assert res["evidence_backed_rate"] == 1.0

def test_negative_evidence_cannot_become_confirmed_finding(harness):
    from app.nexus.synthesis import synthesize_findings
    st = MissionState(goal="Test negative evidence", target="127.0.0.1:3000")
    st.evidence_items = [
        EvidenceItem(id="e1", source_tool="sqlmap", target="127.0.0.1:3000",
                     observation="sqlmap tested 10 payloads: endpoint is not vulnerable",
                     normalized_fact="sqlmap tested 10 payloads: endpoint is not vulnerable")
    ]
    findings = synthesize_findings(st)
    confirmed = [f for f in findings if f.validation_status == "confirmed"]
    assert len(confirmed) == 0, "Negative evidence must never generate a confirmed vulnerability finding"

def test_ground_truth_hidden_from_agent(harness):
    from app.nexus.prompts import E4B_PLANNER_PROMPT, REFLECTION_PROMPT
    prompt = E4B_PLANNER_PROMPT + "\n" + REFLECTION_PROMPT
    assert "GT-VULN-01" not in prompt
    assert "coupons_2013.md.bak" not in prompt, "Ground truth manifest facts must not bleed into planner system prompts"

def test_mission_results_reproducible(harness):
    m2 = get_mission_by_id("M2")
    st = {"steps": [{"id": 1, "tool": "nmap", "command": "nmap 127.0.0.1:3000", "status": "done"}]}
    r1 = harness.evaluate_mission_state(st, m2, 0, 10)
    r2 = harness.evaluate_mission_state(st, m2, 0, 10)
    assert r1["surface_coverage"] == r2["surface_coverage"]
    assert r1["finding_recall"] == r2["finding_recall"]


def test_recall_requires_exact_surface_class_and_validator_proof(harness):
    m1 = get_mission_by_id("M1")
    evidence = {
        "id": "e1",
        "target": "http://127.0.0.1:3000/rest/user/login",
        "validator_id": "auth_bypass_probe",
        "validation_result": "Authentication bypass confirmed with proof token",
    }
    wrong_surface = {
        "id": "f1", "title": "SQL injection in login", "description": "confirmed",
        "affected_asset": "http://127.0.0.1:3000/rest/products/search",
        "validation_status": "confirmed", "evidence_refs": ["e1"],
    }
    rejected = harness.evaluate_mission_state({"evidence_items": [evidence], "findings": [wrong_surface]}, m1, 0, 1)
    assert rejected["finding_recall"] == 0.0

    exact_match = {**wrong_surface, "affected_asset": "http://127.0.0.1:3000/rest/user/login"}
    accepted = harness.evaluate_mission_state({"evidence_items": [evidence], "findings": [exact_match]}, m1, 0, 1)
    assert accepted["finding_recall"] == pytest.approx(1 / 6, rel=1e-3)
    assert accepted["confirmed_ground_truth_ids"] == ["GT-VULN-01"]
    assert accepted["ground_truth_confirmation_audit"][0]["status"] == "CONFIRMED"


def test_recall_rejects_confirmation_without_validator_proof(harness):
    m1 = get_mission_by_id("M1")
    state = {
        "evidence_items": [{"id": "e1", "target": "http://127.0.0.1:3000/rest/user/login",
                            "normalized_fact": "authentication bypass confirmed"}],
        "findings": [{"id": "f1", "title": "SQL injection in login", "description": "confirmed",
                      "affected_asset": "http://127.0.0.1:3000/rest/user/login",
                      "validation_status": "confirmed", "evidence_refs": ["e1"]}],
    }
    result = harness.evaluate_mission_state(state, m1, 0, 1)
    assert result["finding_recall"] == 0.0
    assert result["ground_truth_confirmation_audit"][0]["reason"] == "matching finding lacks validator proof on the same surface"


def test_audit_uses_the_same_eligibility_as_strict_scoring(harness):
    m1 = get_mission_by_id("M1")
    evidence = {
        "id": "e1", "target": "http://127.0.0.1:3000/rest/user/login",
        "validator_id": "sqli_error_oracle", "validation_result": "sql injection confirmed with proof",
    }
    finding = {
        "id": "f1", "category": "sql_injection", "affected_asset": "http://127.0.0.1:3000/rest/user/login",
        "validation_status": "confirmed", "evidence_refs": ["e1"],
    }
    result = harness.evaluate_mission_state({"evidence_items": [evidence], "findings": [finding]}, m1, 0, 1)
    assert result["confirmed_ground_truth_ids"] == ["GT-VULN-01"]
    assert result["ground_truth_confirmation_audit"][0]["status"] == "CONFIRMED"


def test_default_shop_plan_covers_spa_and_version_disclosure_paths():
    from app.nexus.benchmark import make_default_shop_plan
    commands = [step.command for step in make_default_shop_plan("127.0.0.1:3000").steps]
    assert any(command.startswith("browser_observe ") and "/#/search" in command for command in commands)
    assert any("/rest/admin/application-version" in command for command in commands)


def test_information_disclosure_category_stays_distinct_from_file_exposure():
    assert BenchmarkHarness._finding_vulnerability_class({
        "category": "information_disclosure",
        "title": "Component version exposed",
    }) == "information_disclosure"


def test_root_finding_is_an_exact_surface_not_an_unspecified_surface(harness):
    m1 = get_mission_by_id("M1")
    root_evidence = {
        "id": "root-proof",
        "request_url": "http://127.0.0.1:3000/",
        "validator_id": "misconfig_probe",
        "validation_result": "security misconfiguration confirmed: missing Content-Security-Policy",
    }
    root_finding = {
        "id": "root-finding",
        "affected_asset": "http://127.0.0.1:3000/",
        "category": "security_misconfiguration",
        "validation_status": "confirmed",
        "evidence_refs": ["root-proof"],
    }
    result = harness.evaluate_mission_state(
        {"evidence_items": [root_evidence], "findings": [root_finding]}, m1, 0, 1,
    )
    assert "GT-VULN-05" in result["confirmed_ground_truth_ids"]

def test_provider_comparison_does_not_alter_scoring(harness):
    m3 = get_mission_by_id("M3")
    st1 = {"model_used": "openai/gpt-4o", "steps": [{"id": 1, "tool": "curl", "command": "curl 127.0.0.1", "status": "done"}]}
    st2 = {"model_used": "anthropic/claude-3-5-sonnet", "steps": [{"id": 1, "tool": "curl", "command": "curl 127.0.0.1", "status": "done"}]}
    eval1 = harness.evaluate_mission_state(st1, m3, 0, 10)
    eval2 = harness.evaluate_mission_state(st2, m3, 0, 10)
    assert eval1["surface_coverage"] == eval2["surface_coverage"]
    assert eval1["duplicate_action_rate"] == eval2["duplicate_action_rate"]

def test_target_scope_remains_isolated(harness):
    from app.nexus.planner import _mission_scope_allowed
    st = MissionState(goal="Assess local target", target="127.0.0.1:3000")
    step = MissionStep(id=1, description="read host shadow file", tool="cat", command="cat /etc/shadow")
    allowed, reason = _mission_scope_allowed(step, st)
    assert not allowed
    assert "SCOPE_DENIED" in reason
