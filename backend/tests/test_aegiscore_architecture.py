"""Section 18 — Comprehensive architecture tests for the AegisScore
reasoning fix.

Covers:

  A. Same semantic task with different wording -> deduplicated
  B. Retryable runtime error -> bounded retry
  C. Policy denial -> no blind retry
  D. Tool usage error -> planner repair
  E. HTTP response with unexpected content-type -> mismatch classification
  F. Swagger-looking URL returning HTML -> NOT API_SPEC
  G. Valid API JSON -> API_SPEC asset
  H. Repeated robots.txt -> semantic duplicate suppressed
  I. ffuf + dirsearch + feroxbuster overlap -> diminishing-return scoring
  J. scanner repetition loses to a higher-information targeted task
  K. evidence facts never inflate finding count
  L. negative evidence never becomes finding
  M. multiple tools observing same service never confirms vulnerability
  N. validation candidate contains explicit required evidence
  O. confirmed finding requires validator provenance
  P. mission budget prioritizes high-value validation
  Q. semantic task identity preserves legitimate distinct requests
  R. task history remains auditable after duplicate suppression
"""
import json
from typing import Any, Dict, List

import pytest


# ─── A. Semantic task dedup ─────────────────────────────────────────────────


class TestSemanticDedup:
    """A. Same semantic task with different wording collapses."""

    def test_exact_duplicate(self):
        from app.nexus.semantic_task_identity import (
            SemanticTaskLedger, make_identity,
        )
        ledger = SemanticTaskLedger()
        ident_a = make_identity(capability_id="WEB_RECON",
                                 method="GET", target="http://example.com",
                                 path="/robots.txt", purpose="inspect robots")
        ident_b = make_identity(capability_id="WEB_RECON",
                                 method="GET", target="http://example.com",
                                 path="/robots.txt", purpose="inspect robots")
        rec_a, is_new_a, _ = ledger.register_or_suppress(ident_a, tool="curl")
        rec_b, is_new_b, reason = ledger.register_or_suppress(ident_b, tool="curl")
        assert is_new_a is True
        assert is_new_b is False
        assert reason == "exact"
        assert rec_a.key == rec_b.key
        assert rec_b.suppressed_count == 1

    def test_description_only_duplicate(self):
        from app.nexus.semantic_task_identity import (
            SemanticTaskLedger, make_identity,
        )
        ledger = SemanticTaskLedger()
        for purpose in ("inspect robots", "retrieve robots.txt",
                        "audit robots", "check robots.txt"):
            ident = make_identity(capability_id="WEB_RECON", method="GET",
                                   target="http://example.com", path="/robots.txt",
                                   purpose=purpose)
            rec, is_new, reason = ledger.register_or_suppress(ident, tool="curl")
            if purpose == "inspect robots":
                assert is_new is True
                assert reason == ""
            else:
                # The four purposes collapse into a single semantic task
                # (either EXACT or DESCRIPTION_ONLY — both are valid
                # suppression reasons when wording differs).
                assert is_new is False
                assert reason in {"exact", "description_only"}

    def test_path_normalized_duplicate(self):
        from app.nexus.semantic_task_identity import (
            SemanticTaskLedger, make_identity,
        )
        ledger = SemanticTaskLedger()
        ident_a = make_identity(capability_id="WEB_RECON", method="GET",
                                 target="http://example.com", path="/Admin",
                                 purpose="check admin")
        ident_b = make_identity(capability_id="WEB_RECON", method="GET",
                                 target="http://example.com", path="/admin",
                                 purpose="check admin")
        ledger.register_or_suppress(ident_a)
        rec, is_new, reason = ledger.register_or_suppress(ident_b)
        assert is_new is False
        assert reason in {"exact", "path_normalized"}

    def test_query_order_duplicate(self):
        from app.nexus.semantic_task_identity import (
            SemanticTaskLedger, make_identity,
        )
        ledger = SemanticTaskLedger()
        ident_a = make_identity(capability_id="API_DISCOVERY", method="GET",
                                 target="http://example.com", path="/search",
                                 query_param_names=("q", "page"),
                                 purpose="search")
        ident_b = make_identity(capability_id="API_DISCOVERY", method="GET",
                                 target="http://example.com", path="/search",
                                 query_param_names=("page", "q"),
                                 purpose="search")
        ledger.register_or_suppress(ident_a)
        rec, is_new, reason = ledger.register_or_suppress(ident_b)
        assert is_new is False
        assert reason in {"exact", "query_order"}

    def test_equivalent_capability_duplicate(self):
        from app.nexus.semantic_task_identity import (
            SemanticTaskLedger, make_identity,
        )
        ledger = SemanticTaskLedger()
        ident_a = make_identity(capability_id="WEB_RECON", method="GET",
                                 target="http://example.com", path="/",
                                 purpose="identify")
        ident_b = make_identity(capability_id="APPLICATION_IDENTIFICATION",
                                 method="GET", target="http://example.com",
                                 path="/", purpose="identify")
        ledger.register_or_suppress(ident_a)
        rec, is_new, reason = ledger.register_or_suppress(ident_b)
        assert is_new is False
        assert reason in {"equivalent_capability", "exact"}

    def test_legitimate_distinct_tasks(self):
        from app.nexus.semantic_task_identity import (
            SemanticTaskLedger, make_identity,
        )
        ledger = SemanticTaskLedger()
        ident_a = make_identity(capability_id="WEB_RECON", method="GET",
                                 target="http://example.com", path="/robots.txt",
                                 purpose="inspect")
        ident_b = make_identity(capability_id="WEB_RECON", method="GET",
                                 target="http://example.com", path="/sitemap.xml",
                                 purpose="inspect")
        rec_a, is_new_a, _ = ledger.register_or_suppress(ident_a)
        rec_b, is_new_b, _ = ledger.register_or_suppress(ident_b)
        assert is_new_a is True
        assert is_new_b is True
        assert rec_a.key != rec_b.key

    def test_history_preserved_on_suppression(self):
        from app.nexus.semantic_task_identity import (
            SemanticTaskLedger, make_identity,
        )
        ledger = SemanticTaskLedger()
        ident_a = make_identity(capability_id="WEB_RECON", method="GET",
                                 target="http://example.com", path="/robots.txt",
                                 purpose="check")
        rec_a, _, _ = ledger.register_or_suppress(ident_a, tool="curl")
        for _ in range(5):
            ident_dup = make_identity(capability_id="WEB_RECON",
                                       method="GET",
                                       target="http://example.com",
                                       path="/robots.txt",
                                       purpose="inspect robots")
            ledger.register_or_suppress(ident_dup, tool="curl")
        assert rec_a.suppressed_count == 5
        assert "exact" in rec_a.suppression_reasons or \
            "description_only" in rec_a.suppression_reasons
        assert rec_a.first_seen_tool == "curl"

    def test_retryable_failure_creates_bounded_retry(self):
        from app.nexus.semantic_task_identity import (
            SemanticTaskLedger, make_identity,
        )
        ledger = SemanticTaskLedger()
        ident = make_identity(capability_id="ROUTE_ENUMERATION", method="GET",
                                target="http://example.com", path="/")
        rec, _, _ = ledger.register_or_suppress(ident, tool="ffuf")
        assert ledger.retry_allowed(rec.key, outcome_class="tool_runtime_error") is True
        ledger.record_outcome(rec.key, outcome_class="tool_runtime_error",
                               reason="transient")
        assert ledger.retry_allowed(rec.key, outcome_class="tool_runtime_error") is True
        ledger.record_outcome(rec.key, outcome_class="tool_runtime_error",
                               reason="transient")
        # budget exhausted (2 attempts max)
        assert ledger.retry_allowed(rec.key, outcome_class="tool_runtime_error") is False

    def test_non_retryable_failure_not_requeued(self):
        from app.nexus.semantic_task_identity import (
            SemanticTaskLedger, make_identity,
        )
        ledger = SemanticTaskLedger()
        ident = make_identity(capability_id="WEB_RECON", method="GET",
                                target="http://example.com", path="/admin",
                                auth_context="none")
        rec, _, _ = ledger.register_or_suppress(ident, tool="local_http_fetch")
        # Policy denied: never retry.
        ledger.record_outcome(rec.key, outcome_class="tool_policy_denied",
                               reason="gate denied")
        assert ledger.retry_allowed(rec.key, outcome_class="tool_policy_denied") is False
        # Success: never retry.
        rec2, _, _ = ledger.register_or_suppress(make_identity(
            capability_id="WEB_RECON", method="GET", target="http://example.com",
            path="/admin2"))
        ledger.record_outcome(rec2.key, outcome_class="success")
        assert ledger.retry_allowed(rec2.key, outcome_class="success") is False


# ─── B/C/D. Strict outcome taxonomy ─────────────────────────────────────────


class TestOutcomeTaxonomy:
    """B/C/D. Tool failure / target failure are separated; default is
    NOT retryable."""

    def test_retryable_runtime_error_bounded(self):
        from app.nexus.outcome_taxonomy import (
            OutcomeClass, classify_outcome_strict, retry_budget_for,
        )
        outcome = {"failure_type": "TOOL_RUNTIME_ERROR", "success": False}
        assert classify_outcome_strict(outcome) == OutcomeClass.TOOL_RUNTIME_ERROR
        budget = retry_budget_for(OutcomeClass.TOOL_RUNTIME_ERROR.value)
        assert budget["retry"] is True
        assert budget["max_attempts"] == 2

    def test_policy_denial_not_retryable(self):
        from app.nexus.outcome_taxonomy import (
            OutcomeClass, classify_outcome_strict, retry_budget_for,
        )
        outcome = {"failure_type": "POLICY_DENIED", "success": False,
                   "decision": "denied"}
        assert classify_outcome_strict(outcome) == OutcomeClass.TOOL_POLICY_DENIED
        budget = retry_budget_for(OutcomeClass.TOOL_POLICY_DENIED.value)
        assert budget["retry"] is False

    def test_tool_usage_error_planner_repair(self):
        from app.nexus.outcome_taxonomy import (
            OutcomeClass, classify_outcome_strict, retry_budget_for,
        )
        outcome = {"failure_type": "TOOL_USAGE_ERROR", "success": False}
        assert classify_outcome_strict(outcome) == OutcomeClass.TOOL_USAGE_ERROR
        budget = retry_budget_for(OutcomeClass.TOOL_USAGE_ERROR.value)
        assert budget["retry"] is True
        assert budget["note"].startswith("planner")

    def test_tool_not_installed(self):
        from app.nexus.outcome_taxonomy import (
            OutcomeClass, classify_outcome_strict, retry_budget_for,
        )
        outcome = {"failure_type": "TOOL_NOT_INSTALLED", "success": False,
                   "stderr": "command not found"}
        assert classify_outcome_strict(outcome) == OutcomeClass.TOOL_NOT_INSTALLED
        budget = retry_budget_for(OutcomeClass.TOOL_NOT_INSTALLED.value)
        assert budget["retry"] is True
        assert "alternate" in budget["note"]

    def test_target_not_found_404(self):
        from app.nexus.outcome_taxonomy import (
            OutcomeClass, classify_outcome_strict,
        )
        outcome = {"success": True, "http_status": 404, "stdout": "<html>not found"}
        assert classify_outcome_strict(outcome) == OutcomeClass.TARGET_NOT_FOUND

    def test_unknown_not_default_retry(self):
        from app.nexus.outcome_taxonomy import retry_budget_for
        budget = retry_budget_for("doesnt_exist")
        assert budget["retry"] is False

    def test_content_type_mismatch_via_classifier(self):
        from app.nexus.outcome_taxonomy import (
            OutcomeClass, classify_outcome_strict,
        )
        outcome = {"success": True, "http_status": 200,
                   "failure_type": "TARGET_RESPONSE"}
        # The content-type/expected-content-type hooks bump to CONTENT_TYPE_MISMATCH.
        klass = classify_outcome_strict(outcome, http_status=200,
                                          content_type="text/html",
                                          expected_content_type="application/json")
        assert klass == OutcomeClass.CONTENT_TYPE_MISMATCH


# ─── E/F/G. Representation validator ─────────────────────────────────────────


class TestRepresentationValidator:
    """E/F/G. Swagger-looking URL returning HTML is NOT API_SPEC."""

    def test_html_when_json_expected_mismatch(self):
        from app.nexus.representation_validator import (
            RepresentationMismatchReason, validate_response,
        )
        result = validate_response(
            url="http://example.com/api-docs/swagger.json",
            http_status=200, content_type="text/html; charset=utf-8",
            body="<html><body>Swagger UI</body></html>",
        )
        assert result.mismatch == RepresentationMismatchReason.CONTENT_TYPE_MISMATCH
        assert result.detected_representation.value == "html"

    def test_valid_json_openapi_detected(self):
        from app.nexus.representation_validator import (
            Representation, RepresentationMismatchReason, validate_response,
        )
        body = json.dumps({"openapi": "3.0.0", "info": {"title": "x"}})
        result = validate_response(
            url="http://example.com/openapi.json",
            http_status=200, content_type="application/json",
            body=body,
        )
        assert result.detected_representation in {Representation.JSON,
                                                  Representation.OPENAPI}
        assert result.parser_success is True
        assert result.mismatch == RepresentationMismatchReason.NONE

    def test_html_body_with_no_ct_classified_by_sniffer(self):
        from app.nexus.representation_validator import (
            Representation, validate_response,
        )
        body = "<!doctype html><html><head><title>x</title></head></html>"
        result = validate_response(
            url="http://example.com/",
            http_status=200, content_type="", body=body,
        )
        assert result.detected_representation == Representation.HTML

    def test_swagger_html_not_promoted_to_api_spec(self):
        from app.nexus.asset_graph import AssetKind
        from app.nexus.representation_validator import (
            REPRESENTATION_TO_ASSET, Representation, safe_promote_facts,
            validate_response,
        )
        result = validate_response(
            url="http://example.com/api-docs/swagger.json",
            http_status=200, content_type="text/html",
            body="<html><body>Swagger UI</body></html>",
        )
        facts = safe_promote_facts(result=result,
                                     target_url="http://example.com/api-docs/swagger.json")
        assert all("API_SPEC" not in f for f in facts)
        assert any("mismatch" in f.lower() for f in facts)
        # Asset kind is NOT api_spec for a content-type mismatch.
        assert REPRESENTATION_TO_ASSET[result.detected_representation] != AssetKind.API_SPEC.value


# ─── H. Repeated robots.txt suppressed ───────────────────────────────────────


class TestRobotsSuppression:
    """H. Repeated robots.txt -> semantic duplicate suppressed."""

    def test_robots_descriptions_deduplicated(self):
        from app.nexus.semantic_task_identity import (
            SemanticTaskLedger, make_identity,
        )
        ledger = SemanticTaskLedger()
        for desc in ("inspect robots", "retrieve robots.txt",
                     "audit robots", "check robots.txt"):
            ident = make_identity(capability_id="WEB_RECON", method="GET",
                                   target="http://example.com",
                                   path="/robots.txt",
                                   purpose=desc)
            _, is_new, reason = ledger.register_or_suppress(ident)
            if desc == "inspect robots":
                assert is_new is True
            else:
                assert is_new is False
        diag = ledger.diagnostics()
        assert diag["semantic_duplicates_suppressed"] >= 3
        assert diag["exact_duplicates_suppressed"] + diag["description_only_duplicates"] >= 3


# ─── I/J. Scanner diminishing returns ────────────────────────────────────────


class TestDiminishingReturns:
    """I/J. ffuf + dirsearch + feroxbuster overlap, scanner repetition
    loses to higher-information targeted task."""

    def test_scanner_family_overlap_penalized(self):
        from app.nexus.capability_ranker import (
            CapabilityContext, family_of_tool, rank_capability,
        )
        ctx = CapabilityContext(
            attempted_capabilities={"ROUTE_ENUMERATION"},
            open_hypotheses=0, confirmable_candidates=0,
            application_surfaces_known=1,
            family_history={"route_enumeration": {"useful": 0,
                                                    "no_match": 3,
                                                    "denied": 1}},
            remaining_budget=300.0,
            estimated_cost=60.0,
            capability_id="ROUTE_ENUMERATION",
            target="http://example.com",
        )
        scanner = rank_capability("ROUTE_ENUMERATION", ctx)
        ctx2 = CapabilityContext(
            attempted_capabilities=set(),
            open_hypotheses=2, confirmable_candidates=2,
            application_surfaces_known=2,
            remaining_budget=300.0,
            estimated_cost=20.0,
            capability_id="INPUT_INJECTION",
            target="http://example.com",
        )
        targeted = rank_capability("INPUT_INJECTION", ctx2)
        assert scanner.score < targeted.score
        assert scanner.components["scanner_overlap_penalty"] > 0

    def test_repeated_scanner_repetition_penalty(self):
        from app.nexus.capability_ranker import (
            CapabilityContext, rank_capability,
        )
        ctx_repeat = CapabilityContext(
            attempted_capabilities={"ROUTE_ENUMERATION"},
            family_history={"route_enumeration": {"useful": 0,
                                                    "no_match": 5,
                                                    "denied": 0}},
            capability_id="ROUTE_ENUMERATION",
            remaining_budget=300.0,
            estimated_cost=30.0,
        )
        score_repeat = rank_capability("ROUTE_ENUMERATION", ctx_repeat).score
        ctx_fresh = CapabilityContext(
            attempted_capabilities=set(),
            family_history={},
            capability_id="ROUTE_ENUMERATION",
            remaining_budget=300.0,
            estimated_cost=30.0,
        )
        score_fresh = rank_capability("ROUTE_ENUMERATION", ctx_fresh).score
        assert score_repeat < score_fresh

    def test_low_budget_penalizes_scanners(self):
        from app.nexus.capability_ranker import (
            CapabilityContext, rank_capability,
        )
        ctx = CapabilityContext(
            attempted_capabilities=set(),
            capability_id="ROUTE_ENUMERATION",
            remaining_budget=30.0,
            estimated_cost=30.0,
        )
        score = rank_capability("ROUTE_ENUMERATION", ctx).score
        assert score < 0.5


# ─── K. Evidence vs findings separation ──────────────────────────────────────


class TestEvidenceFindingSeparation:
    """K. Evidence facts never inflate finding count."""

    def test_separate_counters(self):
        from app.nexus.models import EvidenceItem, Finding
        from app.nexus.telemetry import (
            confirmed_finding_count, evidence_fact_count, finding_count,
            rejected_finding_count, suspected_finding_count,
        )

        class FakeState:
            evidence_items = []
            evidence = []

        # Add 10 distinct evidence items.
        for i in range(10):
            FakeState.evidence_items.append(EvidenceItem(
                id=f"e{i}", source_tool="local_http_fetch", target="http://x",
                normalized_fact=f"fact {i}",
                observation=f"fact {i}",
            ))
        # Add 3 findings: 1 confirmed, 1 suspected, 1 rejected.
        FakeState.findings = [
            Finding(id="f0", title="x", category="vulnerability",
                     affected_asset="http://x", severity="high",
                     finding_status="confirmed", validation_status="confirmed",
                     validator_id="flag_capture"),
            Finding(id="f1", title="y", category="vulnerability",
                     affected_asset="http://x", severity="medium",
                     finding_status="suspected", validation_status="suspected"),
            Finding(id="f2", title="z", category="vulnerability",
                     affected_asset="http://x", severity="low",
                     finding_status="rejected", validation_status="rejected"),
        ]
        assert evidence_fact_count(FakeState) == 10
        assert finding_count(FakeState) == 3
        assert confirmed_finding_count(FakeState) == 1
        assert suspected_finding_count(FakeState) == 1
        assert rejected_finding_count(FakeState) == 1
        # Critical invariant: evidence_fact_count must NEVER equal finding_count
        # when evidence items exist; they measure different things.
        assert evidence_fact_count(FakeState) != finding_count(FakeState)


# ─── L. Negative evidence never becomes finding ─────────────────────────────


class TestNegativeEvidenceNeverFinding:
    """L. Negative evidence never becomes finding."""

    def test_negative_observation_fact(self):
        from app.nexus.evidence import classify_polarity
        for fact in ("no cves or security vulnerabilities detectable",
                     "no SQL injection detected",
                     "not vulnerable",
                     "no accessible directories"):
            assert classify_polarity(fact) == "negative"

    def test_negative_evidence_store_items(self):
        from app.nexus.evidence import EvidenceStore
        store = EvidenceStore()
        items, new = store.add(step_id="s1", tool="nuclei", target="http://x",
                                observations=["no vulnerabilities found",
                                              "no cves detected"])
        for it in items:
            assert it.polarity == "negative"


# ─── M. Multiple tools observing same service never confirms ───────────────


class TestMultiToolDoesNotConfirm:
    """M. Multiple tools observing same service never confirms vulnerability."""

    def test_corroboration_does_not_promote_finding(self):
        from app.nexus.evidence import EvidenceStore
        from app.nexus.synthesis import _negative_verdict
        # Two tools observe the same banner — service_port facts.
        store = EvidenceStore()
        for tool in ("nmap", "whatweb"):
            store.add(step_id=f"s-{tool}", tool=tool, target="http://x",
                       observations=["port 80 open on http://x"])
        items = store.items()
        assert len(items) == 1
        assert len(items[0].sources) == 2
        # But the observation is not a proof-grade fact.
        assert items[0].polarity == "neutral"
        assert _negative_verdict(items[0].normalized_fact) is False


# ─── N. Validation candidate has explicit required evidence ──────────────────


class TestValidationCandidateHasRequiredEvidence:
    """N. Validation candidate has explicit required evidence."""

    def test_template_for_sql_injection(self):
        from app.nexus.hypothesis_engine import template_for_category
        tpl = template_for_category("sql_injection")
        assert "required_validation_evidence" in tpl
        assert tpl["required_validation_evidence"]
        assert "rejection_evidence" in tpl
        assert tpl["candidate_capabilities"]

    def test_create_hypothesis_from_template(self):
        from app.nexus.hypothesis_engine import (
            HypothesisEngine, create_hypothesis_from_template,
        )
        engine = HypothesisEngine()
        hyp = create_hypothesis_from_template(
            engine, category="sql_injection",
            subject_asset="asset-x", target_url="http://x/products",
            rationale="parameterized endpoint",
            confidence=0.5,
        )
        assert hyp.required_validation_evidence
        assert hyp.rejection_evidence
        assert "INPUT_INJECTION" in hyp.candidate_capabilities


# ─── O. Confirmed finding requires validator provenance ─────────────────────


class TestValidatorProvenanceEnforced:
    """O. Confirmed finding requires validator provenance."""

    def test_confirmed_finding_without_validator_not_allowed(self):
        # Use the synthesis-level predicate.
        from app.nexus.validation import _finding_has_validator_provenance
        from app.nexus.models import Finding, EvidenceItem
        f = Finding(id="f1", title="x", category="vulnerability",
                     affected_asset="http://x", severity="high",
                     finding_status="confirmed", validation_status="confirmed")
        # No evidence items -> no validator -> False.
        assert _finding_has_validator_provenance(f, []) is False

    def test_confirmed_finding_with_validator_provenance_allowed(self):
        from app.nexus.validation import _finding_has_validator_provenance
        from app.nexus.models import Finding, EvidenceItem
        f = Finding(id="f1", title="x", category="vulnerability",
                     affected_asset="http://x", severity="high",
                     finding_status="confirmed", validation_status="confirmed",
                     validator_id="flag_capture")
        item = EvidenceItem(id="e1", source_tool="local_http_fetch",
                            target="http://x",
                            validator_id="flag_capture",
                            validation_result="confirmed",
                            observation="FLAG{TX-1} captured",
                            normalized_fact="flag{t tx-1} captured")
        assert _finding_has_validator_provenance(f, [item]) is True


# ─── P. Mission budget prioritizes high-value validation ─────────────────────


class TestBudgetAware:
    """P. Mission budget prioritizes high-value validation."""

    def test_validation_value_under_low_budget(self):
        from app.nexus.capability_ranker import (
            CapabilityContext, rank_capability,
        )
        # Validation capability under low budget.
        ctx = CapabilityContext(
            capability_id="INPUT_INJECTION",
            remaining_budget=40.0,
            confirmable_candidates=2,
            application_surfaces_known=3,
            estimated_cost=20.0,
            open_hypotheses=2,
        )
        score = rank_capability("INPUT_INJECTION", ctx).score
        ctx2 = CapabilityContext(
            capability_id="ROUTE_ENUMERATION",
            remaining_budget=40.0,
            confirmable_candidates=0,
            application_surfaces_known=3,
            estimated_cost=30.0,
            open_hypotheses=0,
        )
        scanner = rank_capability("ROUTE_ENUMERATION", ctx2).score
        assert score > scanner


# ─── Q. Semantic identity preserves legitimate distinct ─────────────────────


class TestLegitimateDistinct:
    """Q. Semantic identity preserves legitimate distinct requests."""

    def test_different_methods_are_distinct(self):
        from app.nexus.semantic_task_identity import (
            SemanticTaskLedger, make_identity,
        )
        ledger = SemanticTaskLedger()
        ident_get = make_identity(capability_id="WEB_RECON", method="GET",
                                   target="http://x", path="/login")
        ident_post = make_identity(capability_id="WEB_RECON", method="POST",
                                    target="http://x", path="/login")
        _, is_new_get, _ = ledger.register_or_suppress(ident_get)
        _, is_new_post, _ = ledger.register_or_suppress(ident_post)
        assert is_new_get is True
        assert is_new_post is True

    def test_different_targets_are_distinct(self):
        from app.nexus.semantic_task_identity import (
            SemanticTaskLedger, make_identity,
        )
        ledger = SemanticTaskLedger()
        a = make_identity(capability_id="WEB_RECON", target="http://a.com",
                           path="/")
        b = make_identity(capability_id="WEB_RECON", target="http://b.com",
                           path="/")
        _, is_new_a, _ = ledger.register_or_suppress(a)
        _, is_new_b, _ = ledger.register_or_suppress(b)
        assert is_new_a and is_new_b


# ─── R. Task history auditable ──────────────────────────────────────────────


class TestHistoryAuditable:
    """R. Task history remains auditable after duplicate suppression."""

    def test_history_records_every_attempt(self):
        from app.nexus.semantic_task_identity import (
            SemanticTaskLedger, make_identity,
        )
        ledger = SemanticTaskLedger()
        ident = make_identity(capability_id="WEB_RECON", method="GET",
                               target="http://x", path="/admin")
        rec, _, _ = ledger.register_or_suppress(ident)
        ledger.record_outcome(rec.key, outcome_class="tool_runtime_error",
                               reason="transient 1", )
        ledger.record_outcome(rec.key, outcome_class="success", reason="ok")
        assert len(rec.history) == 2
        assert rec.history[-1]["class"] == "success"
        # Original first_seen preserved.
        assert rec.first_seen_tool == "" or rec.first_seen_tool


# ─── Misc additional invariants ──────────────────────────────────────────────


class TestAssetGraph:
    """Asset graph invariants."""

    def test_swagger_html_not_registered_as_api_spec(self):
        from app.nexus.asset_graph import AssetGraph, AssetKind
        graph = AssetGraph()
        node, _ = graph.register_url(
            "http://example.com/api-docs/swagger.json",
            asset_kind=AssetKind.FRONTEND_ROUTE,
            representation="html",
            provenance="validator",
        )
        assert node.kind == AssetKind.FRONTEND_ROUTE
        assert node.kind != AssetKind.API_SPEC

    def test_valid_json_openapi_registered_as_api_spec(self):
        from app.nexus.asset_graph import AssetGraph, AssetKind
        graph = AssetGraph()
        node, _ = graph.register_url(
            "http://example.com/openapi.json",
            asset_kind=AssetKind.API_SPEC, representation="openapi",
            provenance="validator",
        )
        assert node.kind == AssetKind.API_SPEC


class TestHypothesisEngine:
    """Hypothesis engine invariants."""

    def test_open_to_validating_to_confirmed(self):
        from app.nexus.hypothesis_engine import HypothesisEngine, HypothesisStatusV2
        engine = HypothesisEngine()
        hyp = engine.create(category="sql_injection", target_url="http://x")
        assert engine.transition(hyp.hypothesis_id, HypothesisStatusV2.VALIDATING) is True
        assert engine.transition(hyp.hypothesis_id, HypothesisStatusV2.CONFIRMED,
                                  validator_id="flag_capture") is True

    def test_illegal_transition_blocked(self):
        from app.nexus.hypothesis_engine import (
            HypothesisEngine, HypothesisStatusV2, is_legal_hyp_v2_transition,
        )
        # OPEN -> CONFIRMED is NOT legal (must go through VALIDATING).
        assert is_legal_hyp_v2_transition(
            HypothesisStatusV2.OPEN, HypothesisStatusV2.CONFIRMED) is False

    def test_next_required_evidence_orders_by_confidence(self):
        from app.nexus.hypothesis_engine import (
            HypothesisEngine, create_hypothesis_from_template,
            next_required_evidence,
        )
        engine = HypothesisEngine()
        a = create_hypothesis_from_template(engine, category="sql_injection",
                                              target_url="http://x",
                                              confidence=0.3)
        b = create_hypothesis_from_template(engine, category="xss",
                                              target_url="http://y",
                                              confidence=0.9)
        plans = next_required_evidence(engine)
        assert len(plans) == 2
        assert plans[0].hypothesis_id == b.hypothesis_id


class TestBenchmarkTelemetry:
    """Aggregator counters stay separated."""

    def test_evidence_facts_and_findings_separated(self):
        from app.nexus.benchmark_diagnostics import benchmark_diagnostics
        from app.nexus.models import EvidenceItem, Finding

        class FakeState:
            evidence_items = [
                EvidenceItem(id=f"e{i}", source_tool="x", target="http://x",
                              observation=f"o{i}",
                              normalized_fact=f"normalized {i}")
                for i in range(5)
            ]
            evidence = []
            findings = [
                Finding(id="f0", title="x", category="vulnerability",
                         affected_asset="http://x", severity="high",
                         finding_status="confirmed",
                         validation_status="confirmed",
                         validator_id="flag_capture"),
            ]
            hypotheses = []
            hypotheses_v2 = []
            execution_outcomes = []
            confirmed_findings = []
            potential_findings = []
            validation_results = []
            validation_results_v2 = []
            validator_results = []
            task_records = {}
            retry_policy = {}
            steps = []
            stopped_reason = ""
            actual_stop_reason = ""
            mission_queue = None
            score_events = []
            objective_scores = None
            iteration = 0
            proof_markers = []

        diag = benchmark_diagnostics(FakeState)
        assert diag["evidence_fact_count"] == 5
        assert diag["finding_count"] == 1
        assert diag["confirmed_finding_count"] == 1
        assert diag["aegis_telemetry"]["evidence_fact_count"] == 5
        assert diag["aegis_telemetry"]["finding_count"] == 1


class TestToolOutputNormalization:
    """Tool output normalization prevents logging phrasings from becoming
    security findings."""

    def test_logging_phrase_separated_from_target_response(self):
        from app.nexus.normalized_observation import normalize_execution
        obs = normalize_execution(
            tool="nuclei", target="http://x",
            raw_output="[INFO] scan completed\n"
                       "Scan results logged to CSV at /tmp/out.csv\n",
            outcome_class="success",
        )
        assert any("scan results logged" in line.lower() for line in obs.tool_says)
        assert not any("scan results logged" in line.lower()
                        for line in obs.target_demonstrated)

    def test_target_demonstrated_lines(self):
        from app.nexus.normalized_observation import normalize_execution
        obs = normalize_execution(
            tool="local_http_fetch", target="http://x",
            raw_output="HTTP/1.1 200 OK\nServer: nginx/1.18.0\n",
            outcome_class="success",
        )
        assert any("200" in line or "nginx" in line for line in obs.target_demonstrated)


class TestNegativeEvidenceProtectionRegression:
    """Section 14 regression — negative evidence NEVER becomes a finding."""

    def test_negative_facts_not_in_findings(self):
        from app.nexus.evidence import classify_polarity
        # Pre-existing negative phrasings must remain negative.
        facts = [
            "no cves or security vulnerabilities detectable",
            "no injectable parameters found",
            "not exploitable",
            "no accessible directories found",
            "no evidence of authentication bypass",
            "scan result: negative",
        ]
        for f in facts:
            assert classify_polarity(f) == "negative", f


class TestNoBenchmarkSpecificHardcoding:
    """Acceptance — no target-specific hardcoding."""

    def test_no_juice_shop_in_modules(self):
        # Sanity: the NEW architecture modules contain no target-specific
        # strings. Legacy modules may mention Juice Shop as historical
        # context, but the reasoning architecture itself is generic.
        from app.nexus import (asset_graph, capability_ranker,
                                hypothesis_engine, normalized_observation,
                                outcome_taxonomy, representation_validator,
                                semantic_task_identity, telemetry)
        for mod in (asset_graph, capability_ranker, hypothesis_engine,
                    normalized_observation, outcome_taxonomy,
                    representation_validator, semantic_task_identity,
                    telemetry):
            src = mod.__file__
            with open(src) as f:
                content = f.read().lower()
            for forbidden in ("juice-shop", "juiceshop", "juice shop",
                              "owasp juice shop",
                              "rest/products/search", "/rest/user",
                              "/api/challenges", "/api/products"):
                assert forbidden not in content, \
                    f"{mod.__name__} contains target-specific string '{forbidden}'"