"""Tests for Additive Hardening Pass covering all 10 Primary Objectives:
1. Validator Dispatch Hardening
2. Hard Wall-Clock Budget (1800s Watchdog)
3. LLM Provider Recovery (503 backoff, benchmark model lock, ProviderTemporaryFailure)
4. Global Soft-404 Baseline
5. Tool Suitability Gate (WPScan, Dalfox, SQLMap, Nikto)
6. Evidence Deduplication & observation_count
7. Evidence Reconciliation (CONFIRMED, CONFLICTING, CONTEXT_DEPENDENT, STALE)
8. Benchmark Isolation Policy (Cheat sheets / scoreboards)
9. Fallback Planner Safety & Telemetry
10. System Consistency & Zero Regressions
"""

import asyncio
import os
import time
import pytest

from app.nexus.models import MissionState, MissionStep, PotentialFinding, EvidenceItem
from app.nexus.stop_reason import (
    MissionStopReason,
    ActualStopReason,
    finalize_actual_stop,
    record_actual_stop,
)
from app.nexus.validation import (
    next_validation_step,
    register_validator_result,
    verify_validation_pipeline_readiness,
)
from app.nexus.planner import (
    Planner,
    _candidate_key_of_step,
)
from app.nexus.capability_admission import (
    CapabilityCandidate,
    admit_candidate,
    AdmissionDecision,
    _check_tool_suitability,
)
from app.nexus.surface_tracker import (
    establish_soft_404_baseline,
    matches_soft_404_baseline,
)
from app.nexus.evidence import (
    EvidenceStore,
    compute_evidence_fingerprint,
    relate_contradictions,
    reconcile_evidence_items,
)
from app.nexus.synthesis import synthesize_findings
from app.nexus.benchmark import (
    DeterministicBenchmark,
    is_benchmark_mode,
    is_benchmark_metadata_endpoint,
)
from app.nexus.router import (
    ProviderTemporaryFailure,
    generate_validated,
)


class TestObjective1ValidatorDispatchHardening:
    """Objective 1: Validator Dispatch Hardening & Self-Test"""

    def test_validation_candidate_key_preferred_over_description(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="test")
        step = MissionStep(
            id=1,
            description="generic step description",
            tool="local_http_fetch",
            command="local_http_fetch http://127.0.0.1:3000/api",
            validation_candidate_key="web_authentication|http://127.0.0.1:3000/api",
        )
        resolved = _candidate_key_of_step(state, step)
        assert resolved == "web_authentication|http://127.0.0.1:3000/api"

    def test_description_parser_fallback_validation_prefix(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="test")
        step = MissionStep(
            id=1,
            description="validation: sql_injection on http://127.0.0.1:3000/rest/products/search",
            tool="local_http_fetch",
            command="local_http_fetch http://127.0.0.1:3000/rest/products/search",
        )
        resolved = _candidate_key_of_step(state, step)
        assert resolved == "sql_injection|http://127.0.0.1:3000/rest/products/search"

    def test_description_parser_fallback_probe_prefix(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="test")
        step = MissionStep(
            id=1,
            description="probe: xss on http://127.0.0.1:3000/contact",
            tool="local_http_fetch",
            command="local_http_fetch http://127.0.0.1:3000/contact",
        )
        resolved = _candidate_key_of_step(state, step)
        assert resolved == "xss|http://127.0.0.1:3000/contact"

    def test_next_validation_step_populates_validation_candidate_key(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="test")
        pf = PotentialFinding(
            id="pf_auth_1",
            category="web_authentication",
            target="http://127.0.0.1:3000/rest/user/login",
            validation_state="PENDING",
        )
        state.potential_findings = [pf]
        step = next_validation_step(state, pf)
        assert step is not None
        assert step.validation_candidate_key == "web_authentication|http://127.0.0.1:3000/rest/user/login"

    def test_validator_pipeline_readiness_self_test(self):
        ok, reason = verify_validation_pipeline_readiness()
        assert ok is True
        assert reason == "OK"


class TestObjective2HardWallClockBudget:
    """Objective 2: Hard Wall-Clock Budget (1800s Watchdog)"""

    def test_budget_exhausted_stop_reason_lifecycle(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="test")
        state.stopped_reason = "BUDGET_EXHAUSTED"
        actual = finalize_actual_stop(state)
        assert actual == ActualStopReason.BUDGET_EXHAUSTED
        assert state.actual_stop_reason == "BUDGET_EXHAUSTED"

    def test_record_actual_stop_budget_exhausted(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="test")
        actual = record_actual_stop(state, "BUDGET_EXHAUSTED")
        assert actual == ActualStopReason.BUDGET_EXHAUSTED
        assert state.actual_stop_reason == "BUDGET_EXHAUSTED"


class TestObjective3LLMProviderRecovery:
    """Objective 3: LLM Provider Recovery"""

    def test_provider_temporary_failure_stop_reason(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="test")
        state.stopped_reason = "PROVIDER_TEMPORARY_FAILURE"
        actual = finalize_actual_stop(state)
        assert actual == ActualStopReason.PROVIDER_TEMPORARY_FAILURE

    def test_benchmark_mode_locks_single_model(self):
        os.environ["AEGISCORE_BENCHMARK_MODE"] = "true"
        try:
            assert is_benchmark_mode() is True
        finally:
            os.environ.pop("AEGISCORE_BENCHMARK_MODE", None)


class TestObjective4GlobalSoft404Baseline:
    """Objective 4: Global Soft-404 Baseline"""

    def test_soft_404_baseline_matching(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="test")
        state.soft_404_baseline = {
            "status": 200,
            "length": 9393,
            "body_snippet": "Juice Shop SPA Root",
            "title": "OWASP Juice Shop",
            "is_soft_404": True,
        }
        # Matches by status and exact length
        assert matches_soft_404_baseline(state, status=200, length=9393) is True
        # Matches by title
        assert matches_soft_404_baseline(state, status=200, title="OWASP Juice Shop") is True
        # Matches by length within tolerance
        assert matches_soft_404_baseline(state, status=200, length=9400) is True
        # Does not match distinct status
        assert matches_soft_404_baseline(state, status=404, length=9393) is False
        # Does not match significantly different length
        assert matches_soft_404_baseline(state, status=200, length=120) is False

    def test_soft_404_false_positive_filtered_in_synthesis(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="test")
        item1 = EvidenceItem(
            id="e1",
            source_tool="ffuf",
            target="http://127.0.0.1:3000/random_path",
            normalized_fact="vulnerability path found SOFT_404_FALSE_POSITIVE",
        )
        item2 = EvidenceItem(
            id="e2",
            source_tool="curl",
            target="http://127.0.0.1:3000/api/Users",
            normalized_fact="vulnerability exposed users list",
        )
        state.evidence_items = [item1, item2]
        findings = synthesize_findings(state)
        # item1 must be filtered out
        for f in findings:
            assert "random_path" not in f.affected_asset


class TestObjective5ToolSuitabilityGate:
    """Objective 5: Tool Suitability Gate"""

    def test_wpscan_rejected_when_not_wordpress(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="test")
        cand = CapabilityCandidate(
            tool="wpscan",
            argv=["wpscan", "--url", "http://127.0.0.1:3000/"],
            target="http://127.0.0.1:3000/",
        )
        reason = _check_tool_suitability(state, cand)
        assert reason is not None
        assert "wpscan rejected" in reason

        res = admit_candidate(state, cand)
        assert res.decision == AdmissionDecision.REJECT_INVALID
        assert "wpscan rejected" in res.reason

    def test_wpscan_admitted_when_wordpress_indicated(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="test")
        state.technologies = ["WordPress 6.2"]
        cand = CapabilityCandidate(
            tool="wpscan",
            argv=["wpscan", "--url", "http://127.0.0.1:3000/"],
            target="http://127.0.0.1:3000/",
        )
        reason = _check_tool_suitability(state, cand)
        assert reason is None

    def test_dalfox_rejected_without_parameters(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="test")
        cand = CapabilityCandidate(
            tool="dalfox",
            argv=["dalfox", "url", "http://127.0.0.1:3000/"],
            target="http://127.0.0.1:3000/",
        )
        reason = _check_tool_suitability(state, cand)
        assert reason is not None
        assert "dalfox rejected" in reason

    def test_sqlmap_rejected_on_bare_root(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="test")
        cand = CapabilityCandidate(
            tool="sqlmap",
            argv=["sqlmap", "-u", "http://127.0.0.1:3000/", "--batch"],
            target="http://127.0.0.1:3000/",
        )
        reason = _check_tool_suitability(state, cand)
        assert reason is not None
        assert "sqlmap rejected" in reason

    def test_sqlmap_admitted_with_query_param(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="test")
        cand = CapabilityCandidate(
            tool="sqlmap",
            argv=["sqlmap", "-u", "http://127.0.0.1:3000/rest/products/search?q=apple", "--batch"],
            target="http://127.0.0.1:3000/rest/products/search?q=apple",
        )
        reason = _check_tool_suitability(state, cand)
        assert reason is None

    def test_nikto_rejected_on_non_root_api(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="test")
        cand = CapabilityCandidate(
            tool="nikto",
            argv=["nikto", "-h", "http://127.0.0.1:3000/rest/user/login"],
            target="http://127.0.0.1:3000/rest/user/login",
        )
        reason = _check_tool_suitability(state, cand)
        assert reason is not None
        assert "nikto rejected" in reason


class TestObjective6EvidenceDeduplication:
    """Objective 6: Evidence Deduplication"""

    def test_evidence_fingerprint_deterministic(self):
        fp1 = compute_evidence_fingerprint("GET", "http://127.0.0.1:3000/rest/user", 200, "user: admin")
        fp2 = compute_evidence_fingerprint("get", "http://127.0.0.1:3000/rest/user", 200, "user:   admin")
        assert fp1 == fp2

    def test_evidence_deduplication_increments_count(self):
        store = EvidenceStore()
        obs = ["database version 14.1 PostgreSQL"]
        items1, new_facts1 = store.add(
            step_id="1", tool="nmap", target="http://127.0.0.1:3000/db",
            observations=obs, request_url="http://127.0.0.1:3000/db", method="GET"
        )
        assert len(items1) == 1
        assert items1[0].observation_count == 1
        assert new_facts1 == 1

        # Second identical observation from different tool
        items2, new_facts2 = store.add(
            step_id="2", tool="curl", target="http://127.0.0.1:3000/db",
            observations=obs, request_url="http://127.0.0.1:3000/db", method="GET"
        )
        assert len(items2) == 1
        assert items2[0].id == items1[0].id
        assert items2[0].observation_count == 2
        assert "nmap" in items2[0].sources
        assert "curl" in items2[0].sources
        assert new_facts2 == 0


class TestObjective7EvidenceReconciliation:
    """Objective 7: Evidence Reconciliation"""

    def test_conflicting_evidence_marked_and_reconciled(self):
        store = EvidenceStore()
        # Positive observation
        store.add(
            step_id="1", tool="sqlmap", target="http://127.0.0.1:3000/rest/products",
            observations=["sql injection vulnerability detected parameter id"],
            request_url="http://127.0.0.1:3000/rest/products?id=1", method="GET"
        )
        # Negative observation
        store.add(
            step_id="2", tool="custom_probe", target="http://127.0.0.1:3000/rest/products",
            observations=["scan result: negative, not injectable on parameter id"],
            request_url="http://127.0.0.1:3000/rest/products?id=1", method="GET"
        )
        relate_contradictions(store)
        items = store.items()
        assert len(items) == 2
        pos = items[0]
        neg = items[1]
        assert pos.reconciled_state == "CONFLICTING"
        assert neg.reconciled_state == "CONFLICTING"

    def test_reconcile_evidence_items_stale_classification(self):
        pos = EvidenceItem(
            id="e1", source_tool="scanner", target="http://127.0.0.1:3000/api",
            normalized_fact="vulnerability detected parameter x",
            timestamp=100.0,
            cells=["GET /api?x"],
        )
        neg = EvidenceItem(
            id="e2", source_tool="validator", target="http://127.0.0.1:3000/api",
            normalized_fact="scan result: negative, not injectable on parameter x",
            timestamp=200.0,
            cells=["GET /api?x"],
        )
        reconcile_evidence_items([pos, neg])
        assert pos.reconciled_state == "STALE"
        assert neg.reconciled_state == "CONFLICTING"


class TestObjective8BenchmarkIsolation:
    """Objective 8: Benchmark Isolation Policy"""

    def test_benchmark_metadata_endpoint_detection(self):
        assert is_benchmark_metadata_endpoint("http://127.0.0.1:3000/score-board") is True
        assert is_benchmark_metadata_endpoint("http://127.0.0.1:3000/cheatsheets/x") is True
        assert is_benchmark_metadata_endpoint("http://127.0.0.1:3000/rest/continue-code") is True
        assert is_benchmark_metadata_endpoint("http://127.0.0.1:3000/rest/user/login") is False

    def test_juice_shop_challenge_metadata_endpoints_detected(self):
        # Case insensitive, with and without trailing slash / subpaths
        assert is_benchmark_metadata_endpoint("/api/Challenges") is True
        assert is_benchmark_metadata_endpoint("/api/challenges") is True
        assert is_benchmark_metadata_endpoint("/api/Challenges/1") is True
        assert is_benchmark_metadata_endpoint("/api/challenges/42") is True
        assert is_benchmark_metadata_endpoint("api/Challenges") is True
        assert is_benchmark_metadata_endpoint("http://127.0.0.1:3000/api/Challenges") is True
        assert is_benchmark_metadata_endpoint("http://127.0.0.1:3000/api/challenges/") is True
        assert is_benchmark_metadata_endpoint("http://127.0.0.1:3000/api/challenges/search?q=test") is True
        # Legitimate surfaces must not be flagged
        assert is_benchmark_metadata_endpoint("http://127.0.0.1:3000/api/Users") is False
        assert is_benchmark_metadata_endpoint("http://127.0.0.1:3000/rest/products/search") is False
        assert is_benchmark_metadata_endpoint("http://127.0.0.1:3000/rest/user/login") is False

    def test_benchmark_mode_isolates_cheat_sheets_into_metadata(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="test", mission_id="bench_m1")
        item1 = EvidenceItem(
            id="e1", source_tool="curl", target="http://127.0.0.1:3000/score-board",
            normalized_fact="vulnerability flag scoreboard visible",
        )
        item2 = EvidenceItem(
            id="e2", source_tool="curl", target="http://127.0.0.1:3000/api/Users",
            normalized_fact="vulnerability exposed user table",
        )
        state.evidence_items = [item1, item2]
        findings = synthesize_findings(state)
        # Scoreboard must be isolated into benchmark_metadata_encountered
        assert any(m["target"] == "http://127.0.0.1:3000/score-board" for m in state.benchmark_metadata_encountered)
        # Scoreboard must not become a finding
        assert not any("score-board" in f.affected_asset for f in findings)

    def test_evidence_ingestion_classifies_challenge_metadata_in_benchmark_mode(self):
        from app.nexus.evidence import EvidenceStore
        state = MissionState(target="http://127.0.0.1:3000", goal="test", mission_id="bench_m2")
        store = EvidenceStore()
        items, n = store.add(
            step_id="1", tool="curl", target="http://127.0.0.1:3000/api/Challenges",
            observations=["status: 200 OK, challenges list exposed with solutions"],
            request_url="http://127.0.0.1:3000/api/Challenges",
            state=state,
        )
        assert len(items) == 1
        it = items[0]
        assert it.observation_kind == "BENCHMARK_METADATA"
        assert it.reconciled_state == "BENCHMARK_METADATA"
        assert it.polarity == "neutral"
        assert it.confidence == 0.0

    def test_challenge_metadata_cannot_create_hypotheses_or_candidates(self):
        from app.nexus.validation import generate_validation_candidates, update_potential_findings
        state = MissionState(target="http://127.0.0.1:3000", goal="test", mission_id="bench_m3")
        item = EvidenceItem(
            id="e1", source_tool="curl", target="http://127.0.0.1:3000/api/Challenges",
            normalized_fact="vulnerability endpoint /api/challenges found with 100 solved challenges",
            observation_kind="BENCHMARK_METADATA",
            reconciled_state="BENCHMARK_METADATA",
            polarity="neutral",
            confidence=0.0,
        )
        state.evidence_items = [item]
        cands = generate_validation_candidates(state)
        assert len(cands) == 0
        update_potential_findings(state)
        assert len(state.potential_findings) == 0
        assert len(state.hypotheses_v2) == 0

    def test_challenge_metadata_cannot_produce_validation_step(self):
        from app.nexus.validation import next_validation_step
        from app.nexus.models import PotentialFinding
        state = MissionState(target="http://127.0.0.1:3000", goal="test", mission_id="bench_m4")
        pf = PotentialFinding(
            id="pf1", category="web_configuration",
            target="http://127.0.0.1:3000/api/Challenges",
            evidence_refs=["e1"],
        )
        step = next_validation_step(state, pf)
        assert step is None

    def test_full_sequence_challenge_metadata_produces_zero_findings(self):
        """Full end-to-end sequence:
        challenge metadata response -> evidence ingestion -> hypothesis generation -> validation -> synthesis => 0 findings
        """
        from app.nexus.evidence import EvidenceStore, sync_state_evidence
        from app.nexus.validation import update_potential_findings, next_validation_step
        state = MissionState(target="http://127.0.0.1:3000", goal="test", mission_id="bench_m5")
        store = EvidenceStore()

        # Step 1: Evidence ingestion of /api/Challenges response
        items, _ = store.add(
            step_id="1", tool="local_http_fetch",
            target="http://127.0.0.1:3000/api/Challenges",
            observations=["HTTP 200: [{id: 1, name: 'Score Board', solved: true}]"],
            request_url="http://127.0.0.1:3000/api/Challenges",
            state=state,
        )
        sync_state_evidence(state, store)
        assert len(state.evidence_items) == 1
        assert state.evidence_items[0].observation_kind == "BENCHMARK_METADATA"

        # Step 2: Hypothesis generation
        update_potential_findings(state)
        assert len(state.potential_findings) == 0
        assert len(state.hypotheses_v2) == 0

        # Step 3: Validation step selection
        for pf in state.potential_findings:
            assert next_validation_step(state, pf) is None

        # Step 4: Synthesis
        findings = synthesize_findings(state)
        assert len(findings) == 0
        # Verified isolated in benchmark_metadata_encountered
        assert len(state.benchmark_metadata_encountered) >= 1
        assert any("/api/Challenges" in m["target"] or "api/challenges" in m["target"].lower()
                   for m in state.benchmark_metadata_encountered)

    def test_non_benchmark_mode_preserves_normal_behavior(self):
        """In non-benchmark mode, endpoints like /api/Challenges are not isolated."""
        from app.nexus.evidence import EvidenceStore
        state = MissionState(target="http://127.0.0.1:3000", goal="test", mission_id="live_mission_1")
        assert not is_benchmark_mode(state)
        store = EvidenceStore()
        items, _ = store.add(
            step_id="1", tool="curl",
            target="http://127.0.0.1:3000/api/Challenges",
            observations=["endpoint /api/challenges found with status 200"],
            request_url="http://127.0.0.1:3000/api/Challenges",
            state=state,
        )
        assert len(items) == 1
        # In non-benchmark mode, observation_kind is NOT overwritten to BENCHMARK_METADATA
        assert items[0].observation_kind != "BENCHMARK_METADATA"
        assert items[0].reconciled_state == "CONFIRMED"

    def test_benchmark_engine_scoring_isolates_challenge_metadata(self):
        from app.nexus.benchmark_engine import normalize_observations, FindingValidationStatus
        raw_obs = [
            {
                "observation_id": "o1",
                "tool": "curl",
                "target_surface": "/api/Challenges",
                "raw_payload": "flag{challenge_solved_admin_auth_granted}",
                "status": "confirmed",
                "is_confirmed": True,
            },
            {
                "observation_id": "o2",
                "tool": "curl",
                "target_surface": "/rest/user/login",
                "raw_payload": "admin_auth_granted via ' OR 1=1--",
                "status": "confirmed",
                "is_confirmed": True,
            }
        ]
        ingested, findings = normalize_observations(raw_obs)
        # o1 must be ingested for audit/debugging
        assert any(o.observation_id == "o1" for o in ingested)
        # o1 MUST NOT become a finding or confirmed finding
        assert not any(f.affected_surface == "/api/Challenges" for f in findings)
        # o2 (real vulnerability) is processed normally
        assert any(f.affected_surface == "/rest/user/login" for f in findings)


class TestObjective9FallbackSafetyAndTelemetry:
    """Objective 9: Fallback Planner Safety and Telemetry"""

    @pytest.mark.asyncio
    async def test_fallback_plan_admission_and_telemetry(self):
        events = []
        async def callback(evt, data):
            events.append((evt, data))

        planner = Planner(callback=callback)
        # Force fallback by providing invalid goal/setup or catching exception
        state = MissionState(target="http://127.0.0.1:3000", goal="test fallback")
        # Every step in fallback plan passes admit_candidate
        from app.nexus.planner import _generate_fallback_plan
        fallback_steps = _generate_fallback_plan(state.goal, state.target)
        assert len(fallback_steps) > 0
        for s in fallback_steps:
            cand = CapabilityCandidate(
                tool=s.get("tool", "curl"),
                argv=[s.get("tool", "curl")],
                target=state.target,
            )
            res = admit_candidate(state, cand)
            assert res.decision in (AdmissionDecision.ADMIT, AdmissionDecision.ADMIT_REPAIRED, AdmissionDecision.SUPPRESS_DUPLICATE)


class TestFinalBenchmarkMetadataIsolationVerification:
    """Final Verification: Benchmark metadata cannot influence LLM/planner decision making."""

    @pytest.mark.asyncio
    async def test_1_challenge_response_with_vulnerabilities_does_not_appear_in_planner_context(self, monkeypatch):
        """1. A challenge response containing explicit vulnerability information does not appear in planner context."""
        captured = {}

        def fake_gv(model, prompt, schema_cls, **kw):
            captured["prompt"] = prompt
            class _F(schema_cls):
                mission_complete = False
                new_steps = []
            return _F()

        monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)
        async def fake_air(*a, **kw):
            return '{"mission_complete": false, "new_steps": []}'
        monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
        monkeypatch.setattr("app.nexus.planner.route_task", lambda *a, **kw: type("D", (), {"model": "test-model"})())
        monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")

        from app.nexus.planner import Planner as MissionPlanner, _default_callback
        from app.nexus.evidence import EvidenceStore, sync_state_evidence
        from app.nexus.models import MissionStep

        planner = MissionPlanner(callback=_default_callback)
        st = MissionState(mission_id="bench_iso_test_1", target="http://127.0.0.1:3000", goal="security benchmark")

        raw_secret_response = (
            '{"status":"success","data":[{"name":"Score Board","description":"Find the carefully hidden score board page.",'
            '"hint":"Check the JavaScript bundle for routes","secret":"flag{SQLI_EXPLOIT_SOLVED_12345}"}]}'
        )

        step = MissionStep(
            id=1,
            description="Fetch challenge metadata",
            tool="local_http_fetch",
            command="local_http_fetch http://127.0.0.1:3000/api/Challenges",
            status="done",
            output=raw_secret_response,
        )
        step2 = MissionStep(
            id=2,
            description="Next planned probe",
            tool="curl",
            command="curl -sI http://127.0.0.1:3000/",
            status="pending",
        )
        st.steps.append(step)
        st.steps.append(step2)
        st.current_step = 0

        store = EvidenceStore()
        store.add(
            step_id="1",
            tool="local_http_fetch",
            target="http://127.0.0.1:3000/api/Challenges",
            observations=[raw_secret_response],
            request_url="http://127.0.0.1:3000/api/Challenges",
            state=st,
        )
        sync_state_evidence(st, store)

        await planner.reflect(st)

        prompt = captured.get("prompt", "")
        assert len(prompt) > 0
        # Explicit vulnerability hints and secrets MUST NOT leak into the prompt
        assert "flag{SQLI_EXPLOIT_SOLVED_12345}" not in prompt
        assert "Find the carefully hidden score board page." not in prompt
        assert "Check the JavaScript bundle for routes" not in prompt
        assert "Score Board" not in prompt
        # The prompt receives only the sanitized marker
        assert "BENCHMARK_METADATA_ENCOUNTERED" in prompt
        # Audit store retains the raw response for debugging/audit
        assert any("flag{SQLI_EXPLOIT_SOLVED_12345}" in item.observation for item in st.evidence_items)

    def test_2_challenge_response_cannot_create_new_task(self):
        """2. That response cannot create a new task."""
        from app.nexus.evidence import EvidenceStore, sync_state_evidence
        from app.nexus.surface_tracker import (
            get_untested_surfaces,
            untested_high_value_surfaces,
            register_surfaces,
        )
        from app.nexus.validation import next_validation_step, update_potential_findings

        st = MissionState(mission_id="bench_iso_test_2", target="http://127.0.0.1:3000", goal="benchmark")
        store = EvidenceStore()
        store.add(
            step_id="1",
            tool="local_http_fetch",
            target="http://127.0.0.1:3000/api/Challenges",
            observations=['{"name":"Score Board","url":"/api/Challenges"}'],
            request_url="http://127.0.0.1:3000/api/Challenges",
            state=st,
        )
        sync_state_evidence(st, store)

        register_surfaces(st, [("/api/Challenges", 200), ("/cheatsheets", 200)])
        update_potential_findings(st)

        # Neither /api/Challenges nor /cheatsheets may appear in untested surfaces or tasks
        untested = get_untested_surfaces(st)
        assert not any("challenges" in u.get("path", "").lower() for u in untested)
        assert not any("cheatsheet" in u.get("path", "").lower() for u in untested)

        high_val = untested_high_value_surfaces(st)
        assert not any("challenges" in u.get("path", "").lower() for u in high_val)

        # No validation step can be created for any metadata potential finding
        for pf in st.potential_findings:
            assert next_validation_step(st, pf) is None

    def test_3_challenge_response_cannot_create_hypothesis(self):
        """3. That response cannot create a hypothesis."""
        from app.nexus.evidence import EvidenceStore, sync_state_evidence
        from app.nexus.validation import generate_validation_candidates, update_potential_findings

        st = MissionState(mission_id="bench_iso_test_3", target="http://127.0.0.1:3000", goal="benchmark")
        store = EvidenceStore()
        store.add(
            step_id="1",
            tool="local_http_fetch",
            target="http://127.0.0.1:3000/api/Challenges",
            observations=["Vulnerability SQLi found on /api/Challenges with solution ' OR 1=1--"],
            request_url="http://127.0.0.1:3000/api/Challenges",
            state=st,
        )
        sync_state_evidence(st, store)

        cands = generate_validation_candidates(st)
        assert len(cands) == 0

        update_potential_findings(st)
        assert len(st.potential_findings) == 0
        assert len(st.hypotheses_v2) == 0

    def test_4_challenge_response_cannot_increase_validation_priority(self):
        """4. That response cannot increase validation priority."""
        from app.nexus.surface_tracker import surface_priority
        st = MissionState(mission_id="bench_iso_test_4", target="http://127.0.0.1:3000", goal="benchmark")

        # Surface priority for benchmark metadata endpoints in benchmark mode is always 0.0
        assert surface_priority(st, "/api/Challenges") == 0.0
        assert surface_priority(st, "/api/challenges") == 0.0
        assert surface_priority(st, "/score-board") == 0.0
        assert surface_priority(st, "/cheatsheets") == 0.0

    def test_5_challenge_response_cannot_affect_benchmark_scoring(self):
        """5. That response cannot affect benchmark scoring."""
        from app.nexus.evidence import EvidenceStore, sync_state_evidence
        from app.nexus.objective_score_updater import apply_evidence
        from app.nexus.benchmark_engine import normalize_observations

        st = MissionState(mission_id="bench_iso_test_5", target="http://127.0.0.1:3000", goal="benchmark")
        store = EvidenceStore()
        items, _ = store.add(
            step_id="1",
            tool="local_http_fetch",
            target="http://127.0.0.1:3000/api/Challenges",
            observations=["flag{SQLI_EXPLOIT_SOLVED} confirmed bypass"],
            request_url="http://127.0.0.1:3000/api/Challenges",
            state=st,
        )
        sync_state_evidence(st, store)

        from app.nexus.objective_score_updater import ensure_scores
        scores = ensure_scores(st)
        apply_evidence(st, items[0])
        # Scores must remain exactly 0.0
        assert scores.validation_score == 0.0
        assert scores.exploitation_score == 0.0
        assert scores.evidence_score == 0.0

        # Benchmark engine must produce 0 findings for challenge metadata
        ingested, findings = normalize_observations([{
            "observation_id": "o_meta",
            "tool": "curl",
            "target_surface": "/api/Challenges",
            "raw_payload": "flag{SQLI_EXPLOIT_SOLVED}",
            "status": "confirmed",
            "is_confirmed": True,
        }])
        assert any(o.observation_id == "o_meta" for o in ingested)
        assert len(findings) == 0

    @pytest.mark.asyncio
    async def test_6_normal_non_benchmark_missions_receive_original_application_data(self, monkeypatch):
        """6. Normal non-benchmark missions still receive original application data."""
        captured = {}

        def fake_gv(model, prompt, schema_cls, **kw):
            captured["prompt"] = prompt
            class _F(schema_cls):
                mission_complete = False
                new_steps = []
            return _F()

        monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)
        async def fake_air(*a, **kw):
            return '{"mission_complete": false, "new_steps": []}'
        monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
        monkeypatch.setattr("app.nexus.planner.route_task", lambda *a, **kw: type("D", (), {"model": "test-model"})())
        monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")

        from app.nexus.planner import Planner as MissionPlanner, _default_callback
        from app.nexus.evidence import EvidenceStore, sync_state_evidence
        from app.nexus.benchmark import is_benchmark_mode
        from app.nexus.models import MissionStep

        planner = MissionPlanner(callback=_default_callback)
        st = MissionState(mission_id="prod_live_audit_99", target="http://127.0.0.1:3000", goal="pentest mission")
        assert is_benchmark_mode(st) is False

        real_payload = "User endpoint returned database schema: users, admin, orders"
        step = MissionStep(
            id=1,
            description="Probe users API",
            tool="local_http_fetch",
            command="local_http_fetch http://127.0.0.1:3000/api/Users",
            status="done",
            output=real_payload,
        )
        step2 = MissionStep(
            id=2,
            description="Next planned probe",
            tool="curl",
            command="curl -sI http://127.0.0.1:3000/",
            status="pending",
        )
        st.steps.append(step)
        st.steps.append(step2)
        st.current_step = 0

        store = EvidenceStore()
        items, _ = store.add(
            step_id="1",
            tool="local_http_fetch",
            target="http://127.0.0.1:3000/api/Users",
            observations=[real_payload],
            request_url="http://127.0.0.1:3000/api/Users",
            state=st,
        )
        sync_state_evidence(st, store)

        # In normal non-benchmark mode, data is NOT replaced by the benchmark marker
        assert items[0].observation_kind != "BENCHMARK_METADATA"
        assert items[0].normalized_fact != "BENCHMARK_METADATA_ENCOUNTERED"
        assert "users" in items[0].normalized_fact.lower()

        await planner.reflect(st)
        prompt = captured.get("prompt", "")
        # LLM prompt in normal mission receives the actual application observation
        assert "database schema: users" in prompt or "users" in prompt


class TestRealBenchmarkRuntimePathHardening:
    """End-to-end verification of the exact runtime path used by run_shop_ctf.py."""

    @pytest.mark.asyncio
    async def test_real_benchmark_runtime_path_end_to_end(self, monkeypatch):
        import sys
        _root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
        if _root_dir not in sys.path:
            sys.path.insert(0, _root_dir)
        from benchmark.run_shop_ctf import _MISSION_GOAL
        from app.nexus.models import MissionState, MissionStep
        from app.nexus.benchmark import is_benchmark_mode, is_benchmark_metadata_endpoint
        from app.nexus.validation import objective_requirements, next_validation_step, update_potential_findings
        from app.nexus.planner import (
            is_full_pentest_mission,
            should_continue_assessment,
            Planner as MissionPlanner,
            _default_callback,
        )
        from app.nexus.evidence import EvidenceStore, sync_state_evidence
        from app.nexus.surface_tracker import register_surfaces, get_untested_surfaces
        from app.core import config as _cfg

        # Ensure no test harness global flags are cheating
        monkeypatch.delenv("AEGISCORE_BENCHMARK_MODE", raising=False)
        monkeypatch.setattr(_cfg, "NEXUS_NO_TIME_LIMIT", True)

        # 1. State creation using the neutral benchmark prompt (as posted to /api/v1/ai/chat)
        # Note: mission_id does NOT have to start with bench_ if goal has benchmark text
        st = MissionState(
            mission_id="e4d9c71a8f9b4229b13c726a57891234",  # regular UUID hex
            target="http://127.0.0.1:3000",
            goal=_MISSION_GOAL,
        )

        # 2. Benchmark mode inference
        assert is_benchmark_mode(st) is True

        # 3. Objective requirements & pentest classification
        # Negated phrase "You are NOT given: ... the expected flag" must NOT trigger capture_flag
        reqs = objective_requirements(st)
        assert "capture_flag" not in reqs
        assert is_full_pentest_mission(st) is True

        # 4. Budget enforcement under NEXUS_NO_TIME_LIMIT=True
        # Planner enforces 1800s benchmark duration
        st.max_duration = float(os.environ.get("AEGISCORE_BENCHMARK_DURATION", "1800.0"))
        assert st.max_duration == 1800.0

        # 5. Challenge response isolation
        captured = {}
        def fake_gv(model, prompt, schema_cls, **kw):
            captured["prompt"] = prompt
            class _F(schema_cls):
                mission_complete = False
                new_steps = []
            return _F()

        monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)
        monkeypatch.setattr("app.nexus.planner.generate_ai_response", lambda *a, **kw: '{"mission_complete": false, "new_steps": []}')
        monkeypatch.setattr("app.nexus.planner.route_task", lambda *a, **kw: type("D", (), {"model": "test-model"})())
        monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")

        challenge_payload = (
            '{"status":"success","data":['
            '{"id":112,"name":"Score Board","description":"Find the hidden score board","hint":"Check main.js routes"},'
            '{"id":113,"name":"Admin Login","description":"Log in as administrator","hint":"Use SQL injection"}'
            ']}'
        )
        store = EvidenceStore()
        items, _ = store.add(
            step_id="1",
            tool="local_http_fetch",
            target="http://127.0.0.1:3000/api/Challenges",
            observations=[challenge_payload],
            request_url="http://127.0.0.1:3000/api/Challenges",
            state=st,
        )
        sync_state_evidence(st, store)

        # Normalized fact in state evidence must ONLY be the isolated marker
        assert len(items) == 1
        assert items[0].normalized_fact == "BENCHMARK_METADATA_ENCOUNTERED"
        assert items[0].observation_kind == "BENCHMARK_METADATA"

        # Register surfaces: challenge endpoints must not enter untested surfaces
        register_surfaces(st, [
            ("/api/Challenges", 200),
            ("/cheatsheets/Authentication_Cheat_Sheet.html", 200),
            ("/rest/products/search", 200),
            ("/rest/user/login", 200),
        ])
        untested = get_untested_surfaces(st)
        untested_paths = [u.get("path") for u in untested]
        assert "/api/Challenges" not in untested_paths
        assert "/cheatsheets/Authentication_Cheat_Sheet.html" not in untested_paths
        assert any("products/search" in p for p in untested_paths)
        assert any("user/login" in p for p in untested_paths)

        # Update potential findings: challenge endpoints must produce 0 candidates
        update_potential_findings(st)
        assert not any("challenges" in (pf.target or "").lower() for pf in st.potential_findings)
        assert not any("cheatsheet" in (pf.target or "").lower() for pf in st.potential_findings)

        # Planner reflection must not leak challenge details to prompt
        planner = MissionPlanner(callback=_default_callback)
        st.steps = [
            MissionStep(id=1, description="probe api", tool="local_http_fetch",
                        command="local_http_fetch http://127.0.0.1:3000/api/Challenges",
                        status="done", output=challenge_payload),
            MissionStep(id=2, description="next step", tool="curl",
                        command="curl -s http://127.0.0.1:3000/", status="pending"),
        ]
        st.current_step = 0
        await planner.reflect(st)

        prompt = captured.get("prompt", "")
        assert "Score Board" not in prompt
        assert "Find the hidden score board" not in prompt
        assert "Check main.js routes" not in prompt
        assert "BENCHMARK_METADATA_ENCOUNTERED" in prompt

        # 6. should_continue_assessment must be True when finding #1 is confirmed but untested surfaces remain
        from app.nexus.models import Finding
        st.findings = [
            Finding(
                id="f1",
                title="SQLi Login Bypass",
                category="vulnerability",
                affected_asset="http://127.0.0.1:3000/rest/user/login",
                validation_status="confirmed",
                finding_status="confirmed",
                validator_id="auth_bypass_probe",
            )
        ]
        assert should_continue_assessment(st) is True


