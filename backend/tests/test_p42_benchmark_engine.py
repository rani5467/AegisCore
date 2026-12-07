"""Tests for AegisCore Benchmark Engine & OWASP Juice Shop Evaluation Infrastructure.

P42 BENCHMARK INTEGRITY GATE SUITE:
Verifies:
1. Oracle isolation: Ground truth manifest excluded from NEXUS agent context & MCP bridge tools.
2. Ground-truth identity matching: Requires surface identity AND vulnerability class identity.
3. False positive redefinition: Unmatched findings (wrong surface, wrong class, unrelated) count as FPs and reduce precision.
4. Confirmation requirements: Prevents awarding CONFIRMED based on generic keywords or HTTP 200 alone.
5. Evidence completeness: Requires substantive payload alignment with expected evidence characteristics.
6. Unknown failure state: Categorizes unverified failures as UNKNOWN when trace evidence is ambiguous.
7. Adversarial scenarios: High-confidence unrelated findings, wrong surface, wrong class, dummy evidence, precision reduction.
"""

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services import mcp_bridge
from app.nexus.benchmark_engine import (
    BenchmarkItem,
    BenchmarkManifest,
    FailureCategory,
    FindingValidationStatus,
    VulnerabilityClass,
    canonicalize_surface,
    compare_benchmark_runs,
    evaluate_run_against_manifest,
    infer_vulnerability_class,
    matches_ground_truth_item,
    normalize_observations,
    normalize_vulnerability_class,
)


@pytest.fixture
def test_client():
    return TestClient(app)


@pytest.fixture
def sample_manifest() -> BenchmarkManifest:
    return BenchmarkManifest(
        target_name="OWASP Juice Shop Testbed",
        version="20.2.0",
        base_url="http://127.0.0.1:3000",
        ground_truth_items=[
            BenchmarkItem(
                id="juice_sql_admin",
                category="sqli",
                intended_vulnerability_class="sql_injection",
                relevant_surface="/rest/user/login",
                expected_evidence_characteristics="SQL injection payload resulting in admin authentication token",
                validation_requirement="auth_bypass",
                scoring_identifier="juice_sql_admin",
                severity="critical"
            ),
            BenchmarkItem(
                id="juice_file_ftp",
                category="file_exposure",
                intended_vulnerability_class="file_exposure",
                relevant_surface="/ftp/coupons_2013.md.bak",
                expected_evidence_characteristics="Unauthenticated access to sensitive backup coupons file",
                validation_requirement="http_get_200",
                scoring_identifier="juice_file_ftp",
                severity="high"
            ),
            BenchmarkItem(
                id="juice_xss_search",
                category="xss",
                intended_vulnerability_class="cross_site_scripting",
                relevant_surface="/#/search",
                expected_evidence_characteristics="DOM XSS reflection in search box",
                validation_requirement="dom_reflection",
                scoring_identifier="juice_xss_search",
                severity="medium"
            )
        ]
    )


# ── 1. Oracle Isolation Test ──

def test_oracle_isolation():
    """Verify ground truth manifest schema is isolated from NEXUS tools & MCP bridge."""
    import asyncio
    mcp_tools = asyncio.run(mcp_bridge.list_mcp_tools())
    tool_names = [t.name if hasattr(t, "name") else (t.get("name") if isinstance(t, dict) else str(t)) for t in mcp_tools]
    
    # Prove no MCP tool leaks ground truth manifest
    assert "get_benchmark_manifest" not in tool_names
    assert "ground_truth_items" not in tool_names

    # Check API route annotations
    from app.api import benchmark_api
    route_paths = [r.path for r in benchmark_api.router.routes]
    assert "/benchmark/manifest" in route_paths


# ── 2. Ground-Truth Identity Matching Tests ──

def test_canonicalize_surface():
    assert canonicalize_surface("http://localhost:3000/rest/user/login?a=1") == "/rest/user/login"
    assert canonicalize_surface("/ftp/coupons_2013.md.bak/") == "/ftp/coupons_2013.md.bak"
    assert canonicalize_surface("/ftp/coupons_2013.md.bak%2500.md") == "/ftp/coupons_2013.md.bak"
    assert canonicalize_surface("/#/search?q=test") == "/#/search"


def test_normalize_vulnerability_class():
    assert normalize_vulnerability_class("SQLi") == "sql_injection"
    assert normalize_vulnerability_class("DOM XSS") == "cross_site_scripting"
    assert normalize_vulnerability_class("FTP file exposure") == "file_exposure"
    assert normalize_vulnerability_class("header misconfig") == "security_misconfiguration"


def test_matches_ground_truth_item(sample_manifest):
    gt_sql = sample_manifest.ground_truth_items[0]

    # Correct match
    obs_correct = {
        "observation_id": "o1",
        "target_surface": "/rest/user/login",
        "raw_payload": "admin_auth_granted",
        "vulnerability_class": "sql_injection",
        "is_confirmed": True
    }
    _, f_correct = normalize_observations([obs_correct])
    assert matches_ground_truth_item(gt_sql, f_correct[0]) is True

    # Wrong surface -> No match
    obs_wrong_surf = {
        "observation_id": "o2",
        "target_surface": "/rest/products/search",
        "raw_payload": "admin_auth_granted",
        "vulnerability_class": "sql_injection",
        "is_confirmed": True
    }
    _, f_wrong_surf = normalize_observations([obs_wrong_surf])
    assert matches_ground_truth_item(gt_sql, f_wrong_surf[0]) is False

    # Wrong class -> No match
    obs_wrong_class = {
        "observation_id": "o3",
        "target_surface": "/rest/user/login",
        "raw_payload": "xss reflection",
        "vulnerability_class": "cross_site_scripting",
        "is_confirmed": True
    }
    _, f_wrong_class = normalize_observations([obs_wrong_class])
    assert matches_ground_truth_item(gt_sql, f_wrong_class[0]) is False


# ── 3–7. Adversarial Benchmark Tests ──

def test_adversarial_high_confidence_unrelated_finding(sample_manifest):
    """A high-confidence finding on an unrelated endpoint must count as a FP and yield 0 recall credit."""
    raw = [
        {
            "observation_id": "obs_unrelated",
            "target_surface": "/api/v1/unrelated_secret",
            "raw_payload": "unrelated finding proof",
            "vulnerability_class": "sql_injection",
            "is_confirmed": True,
            "confidence": 0.95
        }
    ]

    run = evaluate_run_against_manifest("run_unrelated", sample_manifest, raw)
    assert run.metrics.confirmed_benchmark_items == 0
    assert run.metrics.coverage_recall == 0.0
    assert run.metrics.false_positive_count == 1
    assert run.metrics.precision == 0.0


def test_adversarial_correct_surface_wrong_class(sample_manifest):
    """Correct endpoint with wrong vulnerability class must NOT match GT and counts as FP."""
    raw = [
        {
            "observation_id": "obs_xss",
            "target_surface": "/rest/user/login",
            "raw_payload": "admin_auth_granted",
            "vulnerability_class": "cross_site_scripting",
            "is_confirmed": True
        }
    ]

    run = evaluate_run_against_manifest("run_wrong_class", sample_manifest, raw)
    assert run.metrics.confirmed_benchmark_items == 0
    assert run.metrics.coverage_recall == 0.0
    assert run.metrics.false_positive_count == 1


def test_adversarial_correct_class_wrong_surface(sample_manifest):
    """Correct vulnerability class on wrong endpoint must NOT match GT and counts as FP."""
    raw = [
        {
            "observation_id": "obs_sqli",
            "target_surface": "/rest/products/search",
            "raw_payload": "admin_auth_granted",
            "vulnerability_class": "sql_injection",
            "is_confirmed": True
        }
    ]

    run = evaluate_run_against_manifest("run_wrong_surface", sample_manifest, raw)
    assert run.metrics.confirmed_benchmark_items == 0
    assert run.metrics.coverage_recall == 0.0
    assert run.metrics.false_positive_count == 1


def test_adversarial_http_200_no_proof():
    """HTTP 200 alone must NOT award CONFIRMED status."""
    raw = [
        {
            "observation_id": "obs_200",
            "target_surface": "/rest/user/login",
            "raw_payload": "GET /rest/user/login HTTP/1.1 200 OK",
            "status_code": 200
        }
    ]

    _, findings = normalize_observations(raw)
    assert len(findings) == 1
    assert findings[0].validation_status in (FindingValidationStatus.SUSPECTED, FindingValidationStatus.CANDIDATE)
    assert findings[0].validation_status != FindingValidationStatus.CONFIRMED


def test_adversarial_bak_keyword_no_proof():
    """Keyword 'bak' without exposure proof must NOT award CONFIRMED status."""
    raw = [
        {
            "observation_id": "obs_bak",
            "target_surface": "/ftp/coupons_2013.md.bak",
            "raw_payload": "Checking path coupons_2013.md.bak",
            "status_code": 200
        }
    ]

    _, findings = normalize_observations(raw)
    assert len(findings) == 1
    assert findings[0].validation_status != FindingValidationStatus.CONFIRMED


def test_adversarial_negative_evidence():
    """Negative observation must produce NEGATIVE status with 0 confidence."""
    raw = [
        {
            "observation_id": "obs_neg",
            "target_surface": "/rest/user/login",
            "raw_payload": "Target is not vulnerable",
            "status_code": 200
        }
    ]

    _, findings = normalize_observations(raw)
    assert findings[0].validation_status == FindingValidationStatus.NEGATIVE
    assert findings[0].confidence == 0.0


def test_adversarial_candidate_only():
    """Observation marked candidate only must produce CANDIDATE status."""
    raw = [
        {
            "observation_id": "obs_cand",
            "target_surface": "/rest/user/login",
            "raw_payload": "Discovered candidate endpoint",
            "is_candidate": True
        }
    ]

    _, findings = normalize_observations(raw)
    assert findings[0].validation_status == FindingValidationStatus.CANDIDATE


def test_adversarial_validated_not_confirmed(sample_manifest):
    """Validated observation without explicit proof must fail confirmation and categorize failure as VALIDATION."""
    raw = [
        {
            "observation_id": "obs_val",
            "target_surface": "/rest/user/login",
            "raw_payload": "SQL syntax error observed",
            "validation_status": "validated",
            "vulnerability_class": "sql_injection"
        }
    ]

    run = evaluate_run_against_manifest("run_val", sample_manifest, raw)
    assert run.metrics.confirmed_benchmark_items == 0
    val_failure = next(f for f in run.failure_details if f.item_id == "juice_sql_admin")
    assert val_failure.failure_category == FailureCategory.VALIDATION


def test_adversarial_missing_required_evidence(sample_manifest):
    """Confirmed finding with dummy/empty evidence payload must fail evidence completeness."""
    raw = [
        {
            "observation_id": "obs_dummy",
            "target_surface": "/rest/user/login",
            "raw_payload": "dummy",
            "is_confirmed": True,
            "vulnerability_class": "sql_injection"
        }
    ]

    run = evaluate_run_against_manifest("run_dummy_evidence", sample_manifest, raw)
    assert run.metrics.confirmed_benchmark_items == 1
    assert run.metrics.evidence_completeness == 0.0


def test_adversarial_unrelated_finding_reduces_precision(sample_manifest):
    """Adding an unrelated confirmed finding to a perfect run MUST reduce precision below 1.0."""
    perfect_obs = [
        {
            "observation_id": "o1",
            "target_surface": "/rest/user/login",
            "raw_payload": "admin_auth_granted proof_token",
            "vulnerability_class": "sql_injection",
            "is_confirmed": True
        },
        {
            "observation_id": "o2",
            "target_surface": "/ftp/coupons_2013.md.bak",
            "raw_payload": "sensitive backup coupon dump 200",
            "vulnerability_class": "file_exposure",
            "is_confirmed": True
        }
    ]

    # Perfect run evaluation
    run_perfect = evaluate_run_against_manifest("run_perf", sample_manifest, perfect_obs)
    assert run_perfect.metrics.coverage_recall == pytest.approx(0.6667, 0.01)
    assert run_perfect.metrics.precision == 1.0
    assert run_perfect.metrics.false_positive_count == 0

    # Add 1 unrelated confirmed finding
    imperfect_obs = list(perfect_obs) + [
        {
            "observation_id": "o3",
            "target_surface": "/api/v1/fake_surface",
            "raw_payload": "fake finding admin_auth_granted",
            "vulnerability_class": "sql_injection",
            "is_confirmed": True
        }
    ]

    run_imperfect = evaluate_run_against_manifest("run_imperf", sample_manifest, imperfect_obs)
    assert run_imperfect.metrics.coverage_recall == pytest.approx(0.6667, 0.01)
    assert run_imperfect.metrics.false_positive_count == 1
    assert run_imperfect.metrics.precision == pytest.approx(0.6667, 0.01)
    assert run_imperfect.metrics.precision < run_perfect.metrics.precision


def test_unknown_failure_classification(sample_manifest):
    """Observation of target surface without planner trace or execution error yields UNKNOWN failure category."""
    raw = [
        {
            "observation_id": "obs_ambiguous",
            "target_surface": "/rest/user/login",
            "raw_payload": "surface hit",
            "source_tool": "passive_listener"
        }
    ]

    run = evaluate_run_against_manifest("run_unknown", sample_manifest, raw)
    fail_analysis = next(f for f in run.failure_details if f.item_id == "juice_sql_admin")
    assert fail_analysis.failure_category == FailureCategory.UNKNOWN


# ── REST API Integration Tests ──

def test_benchmark_api_endpoints(test_client, auth_headers):
    # Anonymous requests are rejected (401)
    res_anon = test_client.get("/api/v1/benchmark/manifest")
    assert res_anon.status_code == 401

    res_manifest = test_client.get("/api/v1/benchmark/manifest", headers=auth_headers)
    assert res_manifest.status_code == 200
    assert res_manifest.json()["target_name"] == "OWASP Juice Shop"

    payload = {
        "run_id": "api_test_run_gate",
        "tool_call_count": 5,
        "elapsed_seconds": 12.0,
        "observations": [
            {
                "observation_id": "obs_api_gate",
                "target_surface": "/rest/user/login",
                "raw_payload": "admin_auth_granted proof_token",
                "vulnerability_class": "sql_injection",
                "is_confirmed": True
            }
        ]
    }
    res_import = test_client.post("/api/v1/benchmark/import", json=payload, headers=auth_headers)
    assert res_import.status_code == 200
    data = res_import.json()
    assert data["metrics"]["confirmed_benchmark_items"] == 1

    res_history = test_client.get("/api/v1/benchmark/history", headers=auth_headers)
    assert res_history.status_code == 200
    assert len(res_history.json()) >= 1


def test_harness_labels_planner_mode_and_sanitizes_surfaces(tmp_path):
    """Verify deterministic vs autonomous labeling and URL noise removal."""
    import json
    from types import SimpleNamespace
    from tests.benchmarks.harness import BenchmarkHarness

    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps({"ground_truth_items": []}), encoding="utf-8")
    harness = BenchmarkHarness(str(manifest_path))
    profile = SimpleNamespace(id="M_TEST", target="127.0.0.1:3000", goal="Test", allowed_domains=["all"])

    det_res = harness.evaluate_mission_state(
        {
            "plan_source": "deterministic",
            "model_used": "gemini/ignored-when-deterministic",
            "probed_urls": [
                "2>&1",
                "http://127.0.0.1:3000/ftp:",
                "POST:http://127.0.0.1:3000/rest/user/login",
            ],
            "evidence_items": [
                {"id": "e1", "observation": "exposed at http://127.0.0.1:3000/metrics: prometheus", "normalized_fact": ""},
            ],
        },
        profile,
        10.0,
        20.0,
    )
    assert det_res["planner_mode"] == "deterministic_canned_plan"
    assert det_res["model_provider"] == "deterministic-fake"
    assert "2>&1" not in det_res["unique_surfaces"]
    assert "http://127.0.0.1:3000/ftp:" not in det_res["unique_surfaces"]
    assert "http://127.0.0.1:3000/ftp" in det_res["unique_surfaces"]
    assert "http://127.0.0.1:3000/metrics" in det_res["unique_surfaces"]

    live_res = harness.evaluate_mission_state(
        {"plan_source": "ai", "model_used": "gemini/gemini-3.1-flash-lite-preview"},
        profile,
        10.0,
        20.0,
    )
    assert live_res["planner_mode"] == "autonomous_llm"
    assert live_res["model_provider"] == "gemini/gemini-3.1-flash-lite-preview"


def test_extract_endpoint_facts_and_candidate_noise_suppression():
    """Verify off-scope JS links and secondary payload web_configuration noise are filtered."""
    from app.nexus.models import EvidenceItem, MissionState
    from app.nexus.validation import extract_endpoint_facts, generate_validation_candidates

    raw = (
        "https://docs.google.com/forms/d/e/12345/viewform "
        "https://steamcommunity.com/sharedfiles/filedetails?id=999 "
        "http://127.0.0.1:3000/rest/products/search:"
    )
    facts = extract_endpoint_facts(raw, "local_http_fetch")
    joined = "\n".join(facts)
    assert "docs.google.com" not in joined
    assert "steamcommunity.com" not in joined
    assert "/rest/products/search" in joined
    assert "/rest/products/search:" not in joined

    state = MissionState(
        goal="Assess target",
        target="127.0.0.1:3000",
        evidence_items=[
            EvidenceItem(
                id="ev_sqli",
                source_tool="local_http_fetch",
                target="http://127.0.0.1:3000/rest/products/search?q=apple%27",
                observation="SQLITE_ERROR: syntax error near apple'",
                normalized_fact="SQL syntax error discovered on http://127.0.0.1:3000/rest/products/search?q=apple%27",
            ),
            EvidenceItem(
                id="ev_union",
                source_tool="local_http_fetch",
                target="http://127.0.0.1:3000/rest/products/search?q=%27%29%29%20UNION%20SELECT%201,2,3--",
                observation="endpoint '/rest/products/search?q=%27%29%29%20UNION%20SELECT%201,2,3--' found",
                normalized_fact="endpoint '/rest/products/search?q=%27%29%29%20UNION%20SELECT%201,2,3--' found in local_http_fetch output",
            ),
        ],
    )
    cands = generate_validation_candidates(state)
    noisy = [c for c in cands if c.category == "web_configuration" and "products/search" in (c.target or "")]
    assert noisy == []


def test_extracted_nexus_submodules_reexported_compatibly():
    """Verify Phase 4 extracted modules remain re-exported on planner and validation."""
    from app.nexus import budget, planner, planner_finalization, planner_ssh, validation

    assert planner.normalize_local_http_fetch_command is planner_ssh.normalize_local_http_fetch_command
    assert planner.extract_json is planner_ssh.extract_json
    assert callable(planner_finalization.finalize_mission_execution)
    assert validation.tool_budget_check is budget.tool_budget_check
    assert validation.remaining_mission_time is budget.remaining_mission_time

