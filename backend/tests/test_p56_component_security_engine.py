"""P56: Software Composition & Component Security Engine Tests.

Verifies:
1. Manifest parsing from standard JSON and malformed text dumps.
2. Advisory catalog matching for vulnerable dependencies and typosquatted libraries.
3. Probe generation for manifest discovery and disclosure feedback.
4. Evaluator logic for manifest content and advisory acknowledgments.
5. Registration of vulnerable_component_probe in validation registry.
6. Validation fact extraction for confirmed component disclosures.
7. BugBountyScheduler Priority 7 integration for supply chain disclosures.
"""
import json
import pytest

from app.nexus.component_security_engine import (
    DependencyAdvisory,
    ComponentAuditFinding,
    ComponentSecurityProbe,
    ComponentAuditResult,
    KNOWN_COMPONENT_ADVISORIES,
    parse_manifest_dependencies,
    audit_dependencies_against_catalog,
    generate_manifest_discovery_probes,
    generate_component_disclosure_probes,
    generate_all_component_security_probes,
    evaluate_component_security_result,
)
from app.nexus.validation import (
    VALIDATOR_REGISTRY,
    CATEGORY_TO_VALIDATOR_MAP,
    validation_result_facts,
)
from app.nexus.models import MissionState, MissionStep
from app.nexus.recon_scheduler import BugBountyScheduler


# ── Test 1: Manifest Dependency Parsing ──────────────────────────────────────

def test_parse_manifest_dependencies_json():
    """Verify parsing valid JSON manifest with dependencies and devDependencies."""
    manifest_data = {
        "name": "juice-shop",
        "version": "12.0.0",
        "dependencies": {
            "sanitize-html": "^1.4.2",
            "express": "4.17.1",
            "epilogue-js": "*",
        },
        "devDependencies": {
            "eslint-scope": "npm:eslint-scope:20180712",
        },
    }
    manifest_str = json.dumps(manifest_data)
    deps = parse_manifest_dependencies(manifest_str)

    assert "sanitize-html" in deps
    assert deps["sanitize-html"] == "1.4.2"
    assert deps["express"] == "4.17.1"
    assert deps["epilogue-js"] == "*"
    assert deps["eslint-scope"] == "npm:eslint-scope:20180712"


def test_parse_manifest_dependencies_regex_fallback():
    """Verify fallback regex extraction when input is not valid JSON."""
    raw_text = """
    Some header text
    "sanitize-html": "1.4.2",
    "mongo": "<=4.4.29",
    "ngy-cookie": "^1.0.0",
    trailing broken stuff
    """
    deps = parse_manifest_dependencies(raw_text)
    assert deps.get("sanitize-html") == "1.4.2"
    assert deps.get("mongo") == "4.4.29"
    assert deps.get("ngy-cookie") == "1.0.0"


# ── Test 2: Dependency Advisory Catalog Matching ─────────────────────────────

def test_audit_dependencies_against_catalog():
    """Verify known vulnerabilities and typosquats are flagged accurately."""
    deps = {
        "sanitize-html": "1.4.2",
        "epilogue-js": "0.1.0",
        "express": "4.17.1",  # Benign
        "ngy-cookie": "0.0.1",
        "eslint-scope": "npm:eslint-scope:20180712",
    }
    findings = audit_dependencies_against_catalog(deps)
    flagged_pkgs = {f.package_name for f in findings}

    assert "sanitize-html" in flagged_pkgs
    assert "epilogue-js" in flagged_pkgs
    assert "ngy-cookie" in flagged_pkgs
    assert "eslint-scope" in flagged_pkgs
    assert "express" not in flagged_pkgs

    sanitize_finding = next(f for f in findings if f.package_name == "sanitize-html")
    assert sanitize_finding.severity == "High"
    assert sanitize_finding.cve_identifier == "CVE-2017-16016"
    assert "remediation" in sanitize_finding.model_dump()


def test_audit_dependencies_safe_versions():
    """Verify up-to-date dependencies do not trigger false positives."""
    deps = {
        "sanitize-html": "2.12.1",
        "express-jwt": "8.4.1",
        "eslint-scope": "3.7.2",
    }
    findings = audit_dependencies_against_catalog(deps)
    assert len(findings) == 0


# ── Test 3: Probe Generators ─────────────────────────────────────────────────

def test_generate_manifest_discovery_probes():
    """Verify manifest discovery probes check for package.json and backups."""
    probes = generate_manifest_discovery_probes("http://127.0.0.1:3000")
    assert len(probes) >= 2
    endpoints = [p.endpoint for p in probes]
    assert any("package.json.bak" in ep for ep in endpoints)
    assert any("package.json" in ep for ep in endpoints)

    for p in probes:
        assert p.category == "vulnerable_components"
        assert p.validator_id == "vulnerable_component_probe"


def test_generate_component_disclosure_probes():
    """Verify feedback disclosure probes are generated for all known challenges."""
    probes = generate_component_disclosure_probes("http://127.0.0.1:3000")
    assert len(probes) == 4
    ch_names = {p.challenge_name for p in probes}
    assert "knownVulnerableComponentChallenge" in ch_names
    assert "typosquattingNpmChallenge" in ch_names
    assert "typosquattingAngularChallenge" in ch_names
    assert "supplyChainAttackChallenge" in ch_names

    for p in probes:
        assert p.method == "POST"
        assert "/api/Feedbacks" in p.endpoint
        assert "comment" in p.payload
        assert p.payload["rating"] == 5


def test_generate_all_component_security_probes():
    """Verify combined probe generator returns both discovery and disclosure probes."""
    probes = generate_all_component_security_probes("http://127.0.0.1:3000")
    assert len(probes) >= 6


# ── Test 4: Evaluator Logic ──────────────────────────────────────────────────

def test_evaluate_component_security_result_manifest_success():
    """Verify evaluating a valid manifest disclosure confirms the finding."""
    probe = ComponentSecurityProbe(
        probe_id="test_manifest",
        challenge_name="forgottenBackupChallenge",
        endpoint="http://127.0.0.1:3000/ftp/package.json.bak%2500.md",
    )
    manifest_body = json.dumps({
        "name": "juice-shop",
        "dependencies": {"sanitize-html": "1.4.2"},
        "devDependencies": {"eslint-scope": "npm:eslint-scope:20180712"}
    })
    result = evaluate_component_security_result(probe, manifest_body, 200)
    assert result.confirmed is True
    assert len(result.findings) >= 2
    assert "Discovered manifest" in result.evidence


def test_evaluate_component_security_result_disclosure_success():
    """Verify evaluating an accepted feedback disclosure confirms the finding."""
    probe = ComponentSecurityProbe(
        probe_id="test_disclosure",
        challenge_name="knownVulnerableComponentChallenge",
        method="POST",
        endpoint="http://127.0.0.1:3000/api/Feedbacks",
        payload={"comment": "sanitize-html 1.4.2", "rating": 5},
    )
    response_body = json.dumps({"status": "success", "data": {"id": 42, "comment": "sanitize-html 1.4.2"}})
    result = evaluate_component_security_result(probe, response_body, 201)
    assert result.confirmed is True
    assert "Vulnerability advisory acknowledged" in result.evidence


def test_evaluate_component_security_result_failure():
    """Verify non-200/201 status or unrelated content returns confirmed=False."""
    probe = ComponentSecurityProbe(
        probe_id="test_fail",
        challenge_name="knownVulnerableComponentChallenge",
        endpoint="http://127.0.0.1:3000/api/Feedbacks",
    )
    result = evaluate_component_security_result(probe, "Internal Server Error", 500)
    assert result.confirmed is False
    assert "Server returned status 500" in result.evidence


# ── Test 5: Validation Registry & Fact Extraction ────────────────────────────

def test_validation_registry_registration():
    """Verify vulnerable_component_probe is properly registered in registry and map."""
    assert "vulnerable_component_probe" in VALIDATOR_REGISTRY
    assert VALIDATOR_REGISTRY["vulnerable_component_probe"]["kind"] == "validation"
    assert CATEGORY_TO_VALIDATOR_MAP.get("vulnerable_components") == "vulnerable_component_probe"
    assert CATEGORY_TO_VALIDATOR_MAP.get("supply_chain") == "vulnerable_component_probe"


def test_extract_validation_facts_component_confirmed():
    """Verify validation_result_facts extracts component_confirmed fact for feedback submissions."""
    stdout = json.dumps({
        "status": "success",
        "data": {
            "id": 99,
            "comment": "Identified high-severity vulnerability in dependency sanitize-html 1.4.2"
        }
    })
    facts = validation_result_facts(
        output=stdout,
        tool="local_http_fetch",
        evidence_ref="step-99",
        command='local_http_fetch -m POST --data \'{"rating": 5, "comment": "sanitize-html 1.4.2"}\' http://127.0.0.1:3000/api/Feedbacks',
        target_url="http://127.0.0.1:3000/api/Feedbacks",
        http_status=201,
    )
    comp_facts = [f for f in facts if f.get("type") == "component_confirmed"]
    assert len(comp_facts) == 1
    assert comp_facts[0]["validator_id"] == "vulnerable_component_probe"
    assert comp_facts[0]["result_class"] == "CONFIRMED"
    assert comp_facts[0]["vulnerability_class"] == "vulnerable_components"


# ── Test 6: BugBountyScheduler Priority 7 Execution ──────────────────────────

def test_recon_scheduler_priority_7_component_security():
    """Verify BugBountyScheduler emits Priority 7 component security steps."""
    state = MissionState(goal="Full pentest", target="127.0.0.1:3000", full_pentest_mode=True)
    test_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJkYXRhIjp7ImlkIjoxfX0.sig"
    state.token_vault = {"127.0.0.1:3000": {"Authorization": f"Bearer {test_jwt}"}}

    commands = []
    found_priority_7 = False
    for _ in range(80):
        step = BugBountyScheduler.schedule_next_step(state)
        if step is None:
            break
        commands.append(step.command)
        state.steps.append(step)

        if "Component Security Audit" in step.description or ("sanitize-html" in step.command and "/api/Feedbacks" in step.command):
            found_priority_7 = True
            assert step.tool == "local_http_fetch"
            assert "/api/Feedbacks" in step.command
            break

    assert found_priority_7 is True, "Expected Priority 7 component security step in scheduler"
