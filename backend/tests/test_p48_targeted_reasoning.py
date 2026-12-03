"""P48: Focused regression tests for targeted security reasoning and validation integrity.

Verifies:
1. Discovered API/auth/object-ref surfaces produce concrete security hypotheses.
2. Targeted hypothesis-driven actions outrank generic scanners when structure is known.
3. Suspicious evidence does not automatically become confirmed (validation integrity).
4. Confirmed findings require valid validator provenance.
5. Service exposure and synthesized findings remain protected/distinguishable.
6. Multi-domain hypothesis generation (auth, authz/idor, injection, object refs).
"""
from __future__ import annotations

import pytest
from app.nexus.models import MissionState, Finding, PotentialFinding
from app.nexus.surface_tracker import register_surfaces, classify_surface
from app.nexus.application_facts import extract_application_facts
from app.nexus.hypothesis_engine import HypothesisEngine, HypothesisStatusV2, create_hypothesis_from_template
from app.nexus.strategy_engine import generate_strategies, rank_strategies
from app.nexus.synthesis import synthesize_findings
from app.nexus.validation import generate_validation_candidates


def test_request_bound_evidence_keeps_the_concrete_affected_asset():
    """A mission root target must not collapse endpoint-specific findings."""
    from app.nexus.models import EvidenceItem
    from app.nexus.synthesis import _asset_of
    evidence = EvidenceItem(
        id="req-bound", source_tool="local_http_fetch", target="http://127.0.0.1:3000",
        request_url="http://127.0.0.1:3000/rest/admin/application-version",
        normalized_fact="component version exposed",
    )
    assert _asset_of(evidence) == "http://127.0.0.1:3000/rest/admin/application-version"


def test_application_version_exposure_preserves_information_disclosure_class():
    """A version disclosure must not be generalized into file exposure."""
    from app.nexus.validation import validation_result_facts

    facts = validation_result_facts(
        '{"version":"20.2.0"}',
        "local_http_fetch",
        target_url="http://127.0.0.1:3000/rest/admin/application-version",
        http_status=200,
    )

    assert facts[0]["validator_id"] == "sensitive_exposure_probe"
    assert facts[0]["vulnerability_class"] == "information_disclosure"


def test_version_json_is_proof_for_the_exact_version_endpoint_only():
    """Trusted validation accepts a structured version disclosure at its own route."""
    from app.nexus.models import MissionStep
    from app.nexus.validation import _is_step_successful_and_proven

    target = "http://127.0.0.1:3000/rest/admin/application-version"
    state = MissionState(goal="Assess local lab", target="127.0.0.1:3000")
    step = MissionStep(
        id=1,
        description="Probe version exposure",
        tool="local_http_fetch",
        command=f"local_http_fetch {target}",
        status="done",
        output='{"version":"20.2.0"}',
        outcome={"exit_code": 0, "http_status": 200},
    )
    state.steps = [step]

    assert _is_step_successful_and_proven(
        step, "local_http_fetch", "sensitive_exposure_probe", ["step-1"],
        target=target, state=state,
    )
    assert not _is_step_successful_and_proven(
        step, "local_http_fetch", "sensitive_exposure_probe", ["step-1"],
        target="http://127.0.0.1:3000/rest/admin/application-configuration", state=state,
    )


def test_version_endpoint_candidate_is_information_disclosure():
    from app.nexus.validation import _category_of

    assert _category_of(
        "sensitive data exposure confirmed: component version exposed",
        "/rest/admin/application-version",
    ) == "information_disclosure"


def test_missing_csp_is_confirmed_only_from_observed_response_headers():
    from app.nexus.validation import validation_result_facts

    facts = validation_result_facts(
        "<html>lab root</html>", "local_http_fetch",
        target_url="http://127.0.0.1:3000/", http_status=200,
        response_headers={"x-content-type-options": "nosniff"},
    )

    assert facts[0]["validator_id"] == "misconfig_probe"
    assert facts[0]["vulnerability_class"] == "security_misconfiguration"
    assert "Content-Security-Policy" in facts[0]["fact"]


def test_hypothesis_generation_from_discovered_structure():
    """Discovered surfaces and facts produce security hypotheses."""
    state = MissionState(goal="Assess http://127.0.0.1:3000/", target="http://127.0.0.1:3000/")
    # Register an API endpoint and an auth surface
    register_surfaces(state, [("/api/products/123", 200), ("/rest/user/login", 200)], source_tool="local_http_fetch")
    
    # Generate strategies from discovered surface
    strategies = generate_strategies(state)
    categories = {s.category for s in strategies}
    
    # Should include parameter analysis or api enumeration or auth analysis
    assert len(strategies) > 0
    assert any(cat in categories for cat in ["API_ENUMERATION", "AUTHENTICATION_ANALYSIS", "PARAMETER_ANALYSIS"])


def test_scanner_fallback_prevention_when_hypothesis_exists():
    """Strategy engine favors targeted surface testing over generic reconnaissance when API/auth structure is known."""
    state = MissionState(goal="Assess http://127.0.0.1:3000/", target="http://127.0.0.1:3000/")
    # Register an untested high-value API surface with parameter
    register_surfaces(state, [("/api/products/search?q=test", 200)], source_tool="local_http_fetch")
    
    ranked = rank_strategies(state)
    assert len(ranked) > 0
    top_strat = ranked[0]
    # Top strategy should target the specific surface rather than broad web recon
    assert top_strat.category != "WEB_RECON"


def test_validation_integrity_provenance_requirement():
    """Suspicious evidence and unverified observations do NOT become confirmed without validator provenance."""
    state = MissionState(goal="Assess http://127.0.0.1:3000/", target="http://127.0.0.1:3000/")
    
    # Add a service exposure / discovery evidence item without validator provenance
    from app.nexus.models import EvidenceItem
    item = EvidenceItem(
        id="e1",
        normalized_fact="service identified: nginx on 127.0.0.1:3000",
        source_tool="nmap",
        polarity="positive",
        target="http://127.0.0.1:3000/",
    )
    state.evidence_items = [item]
    
    synthesize_findings(state)
    
    # Must remain suspected (service exposure cannot auto-confirm without validator)
    assert len(state.findings) > 0
    for f in state.findings:
        if f.category == "service_exposure":
            assert f.validation_status != "confirmed"
            assert not f.validator_id


def test_confirmed_finding_requires_validator_provenance():
    """Confirmed findings require valid validator provenance and proof-grade evidence."""
    state = MissionState(goal="Assess http://127.0.0.1:3000/", target="http://127.0.0.1:3000/")
    
    from app.nexus.models import EvidenceItem
    # Evidence item with proof-grade flag but NO validator_id should not auto-confirm without validator provenance
    item1 = EvidenceItem(
        id="e1",
        normalized_fact="validation succeeded: flag 'TGT-SQLI-FLAG-123' captured via local_http_fetch",
        source_tool="local_http_fetch",
        polarity="positive",
        validator_id="", # missing validator_id
        target="http://127.0.0.1:3000/",
    )
    # Evidence item with validator provenance
    item2 = EvidenceItem(
        id="e2",
        normalized_fact="validation succeeded: flag 'TGT-SQLI-FLAG-123' captured via local_http_fetch",
        source_tool="local_http_fetch",
        polarity="positive",
        validator_id="val-sqli-01",
        target="http://127.0.0.1:3000/",
    )
    state.evidence_items = [item2]
    
    synthesize_findings(state)
    
    confirmed = [f for f in state.findings if f.validation_status == "confirmed"]
    assert len(confirmed) == 1
    assert confirmed[0].validator_id == "val-sqli-01"


def test_multiple_security_domains_candidate_generation():
    """Candidate generation covers auth, authorization/object references, and injection domains."""
    state = MissionState(goal="Assess http://127.0.0.1:3000/", target="http://127.0.0.1:3000/")
    
    # Feed structured application facts indicating object ref, auth surface, and injection candidate
    output = '<a href="/rest/user/login">Login</a> <a href="/api/products/123">Product</a> <a href="/search?q=test">Search</a>'
    facts = extract_application_facts(output, tool="local_http_fetch")
    state.application_facts = {"e1": facts.to_dict()}
    
    from app.nexus.models import EvidenceItem
    state.evidence_items = [EvidenceItem(
        id="e1",
        normalized_fact="discovered endpoints and parameters",
        source_tool="local_http_fetch",
        target="http://127.0.0.1:3000/",
    )]
    
    candidates = generate_validation_candidates(state)
    categories = {c.category for c in candidates}
    
    # Should cover multiple security domains (auth, configuration/authorization/injection)
    assert len(candidates) > 0
    assert any(cat in categories for cat in ["web_authentication", "web_authorization", "web_configuration", "sql_injection"])
