"""End-to-end AegisScore integration scenarios.

These tests exercise the cross-module flow:

  * semantic dedup BEFORE enqueue
  * outcome classifier AFTER execution
  * asset-graph update AFTER observation
  * representation validation
  * capability ranking with diminishing returns
  * telemetry aggregation across all modules
"""
import json
import time

import pytest


# ─── End-to-end dedup flow ─────────────────────────────────────────────────


class TestEndToEndDedup:
    """Planner hook -> ledger -> suppression counter."""

    def test_before_enqueue_suppresses_duplicate(self):
        from app.nexus.aegis_integration import before_enqueue

        class FakeState:
            pass

        state = FakeState()
        argv = ["curl", "http://example.com/robots.txt"]
        # First call: should be enqueued.
        enq1, reason1, key1 = before_enqueue(
            state, tool="curl", argv=argv,
            target="http://example.com", method="GET",
            capability_id="WEB_RECON", purpose="inspect robots",
        )
        # Second call with the same identity: suppressed.
        enq2, reason2, key2 = before_enqueue(
            state, tool="curl", argv=argv,
            target="http://example.com", method="GET",
            capability_id="WEB_RECON", purpose="inspect robots",
        )
        assert enq1 is True
        assert enq2 is False
        assert key1 == key2
        assert reason2 in {"exact", "description_only"}

    def test_after_execute_records_outcome(self):
        from app.nexus.aegis_integration import after_execute, before_enqueue

        class FakeState:
            pass

        state = FakeState()
        _, _, key = before_enqueue(
            state, tool="curl", argv=["curl", "http://x/"],
            target="http://x", capability_id="WEB_RECON", purpose="check",
        )
        after_execute(state, semantic_key=key, outcome_class="success")
        diag = state.semantic_task_ledger.diagnostics()
        assert diag["semantic_tasks_generated"] == 1


# ─── End-to-end observation → asset graph ──────────────────────────────────


class TestEndToEndObservation:
    """Representation validation -> asset-graph classification."""

    def test_html_response_to_swagger_url_does_not_become_api_spec(self):
        from app.nexus.aegis_integration import after_observation
        from app.nexus.asset_graph import AssetKind
        from app.nexus.representation_validator import validate_response

        class FakeState:
            pass

        state = FakeState()
        result = validate_response(
            url="http://example.com/api-docs/swagger.json",
            http_status=200, content_type="text/html",
            body="<html><body>Swagger UI</body></html>",
        )
        node = after_observation(
            state, target="http://example.com/api-docs/swagger.json",
            representation_result=result,
            evidence_refs=["step-1"],
        )
        assert node is not None
        assert node.kind != AssetKind.API_SPEC
        # The body is HTML — must be FRONTEND_ROUTE.
        assert node.kind == AssetKind.FRONTEND_ROUTE

    def test_valid_openapi_becomes_api_spec(self):
        from app.nexus.aegis_integration import after_observation
        from app.nexus.asset_graph import AssetKind
        from app.nexus.representation_validator import validate_response

        class FakeState:
            pass

        state = FakeState()
        body = json.dumps({"openapi": "3.0.0", "info": {"title": "x"}})
        result = validate_response(
            url="http://example.com/openapi.json",
            http_status=200, content_type="application/json", body=body,
        )
        node = after_observation(
            state, target="http://example.com/openapi.json",
            representation_result=result,
            evidence_refs=["step-1"],
        )
        assert node is not None
        assert node.kind == AssetKind.API_SPEC

    def test_content_type_mismatch_recorded(self):
        from app.nexus.aegis_integration import after_observation
        from app.nexus.representation_validator import validate_response

        class FakeState:
            pass

        state = FakeState()
        result = validate_response(
            url="http://example.com/swagger.json",
            http_status=200, content_type="text/html",
            body="<html></html>",
        )
        # Wrap in a content-type mismatch — feed directly as expected OPENAPI.
        from app.nexus.representation_validator import (
            RepresentationMismatchReason, REPRESENTATION_TO_ASSET,
            Representation, safe_promote_facts,
        )
        assert result.mismatch == RepresentationMismatchReason.CONTENT_TYPE_MISMATCH
        facts = safe_promote_facts(result=result, target_url="http://example.com/swagger.json")
        assert any("mismatch" in f.lower() for f in facts)


# ─── End-to-end ranking ─────────────────────────────────────────────────────


class TestEndToEndRanking:
    """capability_ranker -> telemetry."""

    def test_validation_beats_scanner_under_low_budget(self):
        from app.nexus.aegis_integration import rank_candidates

        class FakeState:
            max_duration = 600.0
            start_time = time.time() - 580.0  # 20s remaining
            task_records = {}
            hypotheses = []
            hypotheses_v2 = []
            potential_findings = []

        state = FakeState()
        ranking = rank_candidates(
            state, ["ROUTE_ENUMERATION", "INPUT_INJECTION",
                     "AUTHENTICATION_DISCOVERY"],
            top_k=5,
        )
        scores = [(r.capability_id, r.score) for r in ranking]
        # The validation-class capabilities (INPUT_INJECTION) must rank
        # ahead of scanners under low budget.
        validation_pos = next(i for i, (cid, _) in enumerate(scores)
                                if cid == "INPUT_INJECTION")
        scanner_pos = next(i for i, (cid, _) in enumerate(scores)
                              if cid == "ROUTE_ENUMERATION")
        assert validation_pos < scanner_pos


# ─── End-to-end telemetry ──────────────────────────────────────────────────


class TestEndToEndTelemetry:
    """Aggregation across all modules."""

    def test_full_telemetry_shape(self):
        from app.nexus.aegis_integration import (
            before_enqueue, after_execute, after_observation,
            create_hypothesis, finalize,
        )
        from app.nexus.models import EvidenceItem, Finding
        from app.nexus.representation_validator import validate_response

        class FakeState:
            max_duration = 600.0
            start_time = time.time() - 60.0
            execution_outcomes = []
            task_records = {}
            hypotheses = []
            hypotheses_v2 = []
            potential_findings = []

        state = FakeState()
        # Trigger ledger + asset graph + hypothesis engine.
        _, _, key = before_enqueue(
            state, tool="curl", argv=["curl", "http://x/robots.txt"],
            target="http://x", capability_id="WEB_RECON",
        )
        after_execute(state, semantic_key=key, outcome_class="success")
        result = validate_response(
            url="http://x/", http_status=200, content_type="text/html",
            body="<html></html>",
        )
        after_observation(state, target="http://x/",
                           representation_result=result)
        create_hypothesis(state, category="web_authentication",
                           target_url="http://x/login")
        # Telemetry snapshot.
        diag = finalize(state)
        assert "evidence_fact_count" in diag
        assert "finding_count" in diag
        assert diag["semantic_tasks_generated"] >= 1
        assert diag["asset_types_discovered"]
        assert diag["hypotheses_created"] >= 1


# ─── Acceptance invariants ──────────────────────────────────────────────────


class TestAcceptanceInvariants:
    """The acceptance criteria from Section 20."""

    def test_no_evidence_inflates_findings(self):
        from app.nexus.models import EvidenceItem, Finding
        from app.nexus.telemetry import (
            confirmed_finding_count, evidence_fact_count, finding_count,
        )

        class FakeState:
            evidence_items = []
            evidence = []
            findings = []

        for i in range(20):
            FakeState.evidence_items.append(EvidenceItem(
                id=f"e{i}", source_tool="x", target="http://x",
                observation=f"o{i}", normalized_fact=f"f{i}",
            ))
        # No findings — fact count must remain != 0 while finding count is 0.
        assert evidence_fact_count(FakeState) == 20
        assert finding_count(FakeState) == 0
        assert confirmed_finding_count(FakeState) == 0

    def test_negative_evidence_does_not_create_finding(self):
        from app.nexus.evidence import classify_polarity
        for f in ("no cves detected", "not exploitable", "no vulnerabilities found"):
            assert classify_polarity(f) == "negative"

    def test_service_observation_does_not_confirm_vulnerability(self):
        from app.nexus.evidence import EvidenceStore
        store = EvidenceStore()
        for tool in ("nmap", "whatweb", "curl"):
            store.add(step_id=f"s-{tool}", tool=tool, target="http://x",
                       observations=["port 80 open on http://x"])
        items = store.items()
        assert len(items) == 1
        # Multiple tools corroborated a service-port observation; the
        # fact is still NEUTRAL — never POSITIVE / proof-grade.
        assert items[0].polarity == "neutral"

    def test_validation_candidate_has_required_evidence(self):
        from app.nexus.hypothesis_engine import template_for_category
        for cat in ("sql_injection", "xss", "ssrf", "web_authentication",
                     "web_authorization", "web_file_access",
                     "web_configuration"):
            tpl = template_for_category(cat)
            assert tpl["required_validation_evidence"]
            assert tpl["rejection_evidence"]
            assert tpl["candidate_capabilities"]

    def test_retry_budget_for_policy_denied_is_zero(self):
        from app.nexus.outcome_taxonomy import (
            OutcomeClass, retry_budget_for,
        )
        budget = retry_budget_for(OutcomeClass.TOOL_POLICY_DENIED.value)
        assert budget["retry"] is False

    def test_unknown_outcome_is_not_retryable(self):
        from app.nexus.outcome_taxonomy import retry_budget_for
        # Unknown class — must NOT be retryable.
        budget = retry_budget_for("totally_made_up_class")
        assert budget["retry"] is False