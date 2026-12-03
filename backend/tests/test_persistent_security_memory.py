"""P49 — Persistent Security Memory, Target Profiling & Multi-Finding Deduplication Tests.

Comprehensive regression suite verifying the 14 requirements for persistent security memory:
1. Confirmed login SQLi loaded at start of next mission.
2. Identical test skipped on same unchanged target.
3. Exploring different vulnerability classes on same endpoint.
4. Different endpoint & class remain eligible.
5. Multi-signal deduplication merges equivalent candidate IDs.
6. Distinct validated flaws on same route not merged.
7. Untrusted scanner/model claim rejected from confirmed memory.
8. Unfinished/timed-out validator cannot create confirmation.
9. Cross-target & cross-mission isolation.
10. Memory persistence across independent sessions and restart.
11. Target version change triggers reassessment policy without data loss.
12. Interrupted write transactional rollback.
13. Secret redaction from shareable memory & summaries.
14. Deadline & 45s finalization reserve enforcement.
"""

import datetime
import time
import uuid
import pytest
from unittest.mock import MagicMock

from app.db.models import FindingMemory, TargetProfile, TestLedger
from app.db.session import SessionLocal
from app.nexus.models import (
    EvidenceItem,
    Finding,
    MissionState,
    MissionStep,
    PotentialFinding,
)
from app.nexus.planner import (
    is_step_skipped_by_memory,
    pentest_min_findings_quota,
    pentest_target_findings_met,
    should_continue_assessment,
)
from app.nexus.synthesis import synthesize_findings
from app.nexus.validation import (
    VALIDATOR_REGISTRY,
    cheap_validation_probe,
    next_validation_step,
    pending_validation_candidates,
    sign_validator_record,
    verify_record_signature,
    resolve_verified_execution,
    VerifiedExecutionRecord,
)
from app.nexus.validation_control import (
    candidate_key_of,
    is_candidate_skipped_by_memory,
)
from app.services.security_memory import (
    canonical_origin,
    compute_finding_fingerprint,
    compute_target_fingerprint,
    compute_test_signature,
    get_or_create_target_profile,
    load_target_memory,
    normalize_endpoint_path,
    record_test_attempt,
    save_confirmed_finding,
    sync_mission_to_persistent_memory,
)


def _create_signed_vr(
    state: MissionState,
    validator_id: str,
    target: str,
    candidate_id: str,
    fact: str,
    outcome: str = "CONFIRMED",
    evidence_ids: list = None,
) -> dict:
    """Helper to create a cryptographically signed validator record bound to an execution."""
    ev_ids = evidence_ids or ["ev-test-1"]
    step_id = len(state.steps) + 1
    # Create matching step in state for execution provenance
    step = MissionStep(
        id=step_id,
        tool=validator_id,
        command=f"{validator_id} {target}",
        status="done",
        output=f"Execution successful: {fact}",
        description=f"Validate {candidate_id}",
    )
    state.steps.append(step)

    for eid in ev_ids:
        if not any(e.id == eid for e in state.evidence_items):
            state.evidence_items.append(EvidenceItem(
                id=eid,
                target=target,
                source_tool="http_client",
                observation=f"Raw transaction for {eid}",
                normalized_fact=f"Raw transaction for {eid}",
                confidence=0.5,
            ))

    exec_proof = resolve_verified_execution(
        state,
        validator_id=validator_id,
        target=target,
        candidate_id=candidate_id,
        tool=validator_id,
        fact=fact,
        evidence_refs=ev_ids,
        result_class=outcome,
    )

    vr = {
        "candidate_id": candidate_id,
        "validator_id": validator_id,
        "target": target,
        "fact": fact,
        "outcome": outcome,
        "result_class": outcome,
        "evidence_ids": ev_ids,
        "evidence_refs": ev_ids,
        "execution_id": exec_proof.execution_id,
        "mission_id": exec_proof.mission_id,
        "run_id": exec_proof.run_id,
        "tool": validator_id,
        "is_trusted": True,
        "timestamp": time.time(),
    }
    sign_validator_record(vr, execution=exec_proof, state=state)
    return vr


class TestPersistentSecurityMemoryCore:

    def test_canonical_origin_and_endpoint_normalization(self):
        assert canonical_origin("http://127.0.0.1:3000/rest/user/login") == "http://127.0.0.1:3000"
        assert canonical_origin("127.0.0.1:3000") == "http://127.0.0.1:3000"
        assert canonical_origin("https://example.com:443/api/v1") == "https://example.com"
        assert canonical_origin("http://example.com:80/") == "http://example.com"

        assert normalize_endpoint_path("/rest/user/login") == "/rest/user/login"
        assert normalize_endpoint_path("http://127.0.0.1:3000/rest/user/login?q=1#frag") == "/rest/user/login"
        assert normalize_endpoint_path("api/Challenges") == "/api/Challenges"
        assert normalize_endpoint_path("//ftp///package.json") == "/ftp/package.json"

    def test_target_fingerprint_generation_and_version_drift(self):
        fp1 = compute_target_fingerprint(
            "http://127.0.0.1:3000",
            headers={"ETag": 'W/"123"', "Server": "Express"},
            body_sample='{"version":"6.2.0"}',
        )
        # Same properties -> same fingerprint
        fp2 = compute_target_fingerprint(
            "http://127.0.0.1:3000",
            headers={"ETag": 'W/"123"', "Server": "Express"},
            body_sample='{"version":"6.2.0"}',
        )
        assert fp1 == fp2

        # Version drift -> different fingerprint
        fp_new = compute_target_fingerprint(
            "http://127.0.0.1:3000",
            headers={"ETag": 'W/"456"', "Server": "Express"},
            body_sample='{"version":"6.3.0"}',
        )
        assert fp1 != fp_new

    def test_confirmed_login_sqli_persistence_and_reload(self):
        """Req 1: A confirmed login SQL injection is loaded from memory at the start of the next mission."""
        db = SessionLocal()
        try:
            origin = "http://127.0.0.1:3000"
            profile, _ = get_or_create_target_profile(db, origin, fingerprint="fp-v1")

            state = MissionState(goal="Pentest", target=origin, mission_id="mission-001")
            vr = _create_signed_vr(
                state,
                validator_id="auth_bypass_probe",
                target=f"{origin}/rest/user/login",
                candidate_id="pf10",
                fact="authentication bypass confirmed on login",
            )

            finding_data = {
                "title": "SQL Injection on POST /rest/user/login",
                "category": "web_authentication",
                "cwe_id": "CWE-89",
                "normalized_endpoint": "/rest/user/login",
                "http_method": "POST",
                "affected_parameter": "email",
                "root_cause_signature": "auth_bypass_probe",
                "severity": "critical",
                "impact": "Authentication bypass as administrator",
                "evidence_refs": ["e11", "e15"],
            }
            saved = save_confirmed_finding(
                db, profile.id, origin, finding_data, vr, mission_id="mission-001"
            )
            assert saved is not None
            db.commit()

            # Start of next mission: load memory
            loaded = load_target_memory(origin, db=db)
            assert loaded["target_origin"] == origin
            assert len(loaded["confirmed_findings"]) == 1
            cf = loaded["confirmed_findings"][0]
            assert cf["normalized_endpoint"] == "/rest/user/login"
            assert cf["http_method"] == "POST"
            assert cf["category"] == "web_authentication"
            assert cf["status"] == "confirmed"

            # Check skipped test signatures
            sig = compute_test_signature("POST", "/rest/user/login", "web_authentication", "auth_bypass_probe")
            assert sig in loaded["skipped_test_signatures"]
            assert "=== TARGET SECURITY MEMORY [http://127.0.0.1:3000] ===" in loaded["startup_summary"]
        finally:
            db.close()

    def test_skipping_identical_test_on_unchanged_target(self):
        """Req 2: The identical test is skipped on the same unchanged target."""
        origin = "http://127.0.0.1:3000"
        sig = compute_test_signature("POST", "/rest/user/login", "web_authentication", "auth_bypass_probe")
        state = MissionState(goal="Pentest", target=origin, mission_id="mission-002")
        state.security_memory = {
            "target_origin": origin,
            "target_fingerprint": "fp-v1",
            "is_fingerprint_changed": False,
            "skipped_test_signatures": {sig},
        }

        # Candidate test check
        cand_login_auth = PotentialFinding(
            id="pf_auth",
            category="web_authentication",
            target=f"{origin}/rest/user/login",
            confidence=0.8,
        )
        is_sk, reason = is_candidate_skipped_by_memory(state, cand_login_auth)
        assert is_sk is True
        assert "previously confirmed" in reason

        # Step check
        step_login = MissionStep(
            id=1,
            tool="local_http_fetch",
            command=f"local_http_fetch -m POST --data '{{\"email\":\"\' OR 1=1--\"}}' {origin}/rest/user/login",
            description="auth bypass test",
        )
        step_sk, step_reason = is_step_skipped_by_memory(state, step_login)
        assert step_sk is True
        assert "duplicate test skipped" in step_reason

        # Candidate is excluded from pending validation queue
        state.potential_findings = [cand_login_auth]
        pending = pending_validation_candidates(state)
        assert len(pending) == 0

        # cheap_validation_probe skips it
        probe = cheap_validation_probe(state)
        assert probe is None or "/rest/user/login" not in probe.command

        # next_validation_step skips it
        next_step = next_validation_step(state, cand_login_auth)
        assert next_step is None

    def test_exploring_different_vulnerability_class_on_same_endpoint(self):
        """Req 3: The agent still explores a different vulnerability class on the same endpoint."""
        origin = "http://127.0.0.1:3000"
        sig = compute_test_signature("POST", "/rest/user/login", "web_authentication", "auth_bypass_probe")
        state = MissionState(goal="Pentest", target=origin, mission_id="mission-002")
        state.security_memory = {
            "target_origin": origin,
            "target_fingerprint": "fp-v1",
            "is_fingerprint_changed": False,
            "skipped_test_signatures": {sig},
        }

        # Candidate on same endpoint, but different vulnerability category: web_configuration
        cand_login_config = PotentialFinding(
            id="pf_config",
            category="web_configuration",
            target=f"{origin}/rest/user/login",
            confidence=0.8,
        )
        is_sk, _ = is_candidate_skipped_by_memory(state, cand_login_config)
        assert is_sk is False  # NOT skipped!

        state.potential_findings = [cand_login_config]
        pending = pending_validation_candidates(state)
        assert len(pending) == 1
        assert pending[0].id == "pf_config"

    def test_different_endpoint_remains_eligible(self):
        """Req 4: A different endpoint and vulnerability class remain eligible."""
        origin = "http://127.0.0.1:3000"
        sig = compute_test_signature("POST", "/rest/user/login", "web_authentication", "auth_bypass_probe")
        state = MissionState(goal="Pentest", target=origin, mission_id="mission-002")
        state.security_memory = {
            "target_origin": origin,
            "target_fingerprint": "fp-v1",
            "is_fingerprint_changed": False,
            "skipped_test_signatures": {sig},
        }

        # Candidate on different endpoint: /rest/products/search with sql_injection
        cand_search_sqli = PotentialFinding(
            id="pf_search",
            category="sql_injection",
            target=f"{origin}/rest/products/search?q=",
            confidence=0.85,
        )
        is_sk, _ = is_candidate_skipped_by_memory(state, cand_search_sqli)
        assert is_sk is False  # NOT skipped!

        state.potential_findings = [cand_search_sqli]
        pending = pending_validation_candidates(state)
        assert len(pending) == 1
        assert pending[0].id == "pf_search"

    def test_candidate_deduplication_by_finding_fingerprint(self):
        """Req 5: Different candidate IDs with equivalent finding fingerprints do not create duplicate findings."""
        origin = "http://127.0.0.1:3000"
        state = MissionState(goal="Pentest", target=origin, mission_id="mission-003")

        vr1 = _create_signed_vr(
            state,
            validator_id="auth_bypass_probe",
            target=f"{origin}/rest/user/login",
            candidate_id="pf10",
            fact="authentication bypass confirmed on login",
            evidence_ids=["e11", "e12"],
        )
        vr2 = _create_signed_vr(
            state,
            validator_id="auth_bypass_probe",
            target=f"{origin}/rest/user/login",
            candidate_id="pf22",
            fact="authentication bypass confirmed on login",
            evidence_ids=["e15"],
        )
        state.validator_results = [vr1, vr2]

        # Create two findings from two different candidate IDs (pf10 and pf22)
        # pointing to the exact same flaw
        f1 = Finding(
            id="f_pf10",
            candidate_id="pf10",
            title="SQL Injection on Login",
            category="web_authentication",
            affected_asset=f"{origin}/rest/user/login",
            severity="high",
            confidence=0.95,
            evidence_refs=["e11", "e12"],
            validation_status="confirmed",
            validator_id="auth_bypass_probe",
            validation_evidence_refs=["e12"],
        )
        f2 = Finding(
            id="f_pf22",
            candidate_id="pf22",
            title="SQL Injection on Login",
            category="web_authentication",
            affected_asset=f"{origin}/rest/user/login",
            severity="high",
            confidence=0.95,
            evidence_refs=["e15"],
            validation_status="confirmed",
            validator_id="auth_bypass_probe",
            validation_evidence_refs=["e15"],
        )

        state.findings = [f1, f2]
        # Run synthesis deduplication
        synthesize_findings(state)

        # After synthesis deduplication, only 1 finding exists
        confirmed_vulns = [f for f in state.findings if f.validation_status == "confirmed"]
        assert len(confirmed_vulns) == 1
        merged_f = confirmed_vulns[0]
        # Evidence refs from both candidates are merged!
        assert "e11" in merged_f.evidence_refs
        assert "e15" in merged_f.evidence_refs

    def test_distinct_validated_flaws_on_shared_route_not_merged(self):
        """Req 6: Distinct validated flaws are not incorrectly merged because they share a route."""
        origin = "http://127.0.0.1:3000"
        state = MissionState(goal="Pentest", target=origin, mission_id="mission-003")

        vr_sqli = _create_signed_vr(
            state,
            validator_id="auth_bypass_probe",
            target=f"{origin}/rest/user/login",
            candidate_id="pf_sqli",
            fact="authentication bypass confirmed on login",
            evidence_ids=["e1"],
        )
        vr_info = _create_signed_vr(
            state,
            validator_id="misconfig_probe",
            target=f"{origin}/rest/user/login",
            candidate_id="pf_info",
            fact="directory listing security misconfiguration confirmed on login",
            evidence_ids=["e2"],
        )
        state.validator_results = [vr_sqli, vr_info]

        # Two distinct validated flaws on the same route:
        # 1. SQL Injection / Auth Bypass
        # 2. Information Disclosure / Sensitive Error
        f_sqli = Finding(
            id="f_sqli",
            candidate_id="pf_sqli",
            title="SQL Injection on Login",
            category="web_authentication",
            affected_asset=f"{origin}/rest/user/login",
            severity="critical",
            confidence=0.95,
            evidence_refs=["e1"],
            validation_status="confirmed",
            validator_id="auth_bypass_probe",
            validation_evidence_refs=["e1"],
        )
        f_info = Finding(
            id="f_info",
            candidate_id="pf_info",
            title="Security Misconfiguration on Login",
            category="security_misconfiguration",
            affected_asset=f"{origin}/rest/user/login",
            severity="medium",
            confidence=0.90,
            evidence_refs=["e2"],
            validation_status="confirmed",
            validator_id="misconfig_probe",
            validation_evidence_refs=["e2"],
        )

        state.findings = [f_sqli, f_info]
        synthesize_findings(state)

        confirmed_vulns = [f for f in state.findings if f.validation_status == "confirmed"]
        assert len(confirmed_vulns) == 2
        categories = {f.category for f in confirmed_vulns}
        assert "web_authentication" in categories
        assert "security_misconfiguration" in categories

    def test_untrusted_scanner_or_model_claim_rejected_from_confirmed_memory(self):
        """Req 7: Untrusted scanner output or a model-generated claim cannot enter confirmed memory."""
        db = SessionLocal()
        try:
            origin = "http://127.0.0.1:3000"
            profile, _ = get_or_create_target_profile(db, origin)

            # 1. Fake/unsigned validator record
            fake_vr = {
                "validator_id": "unregistered_tool",
                "target": f"{origin}/login",
                "fact": "model claims vuln is confirmed",
                "signature": "fake_signature",
                "outcome": "CONFIRMED",
            }
            f_data = {
                "title": "Model claim",
                "category": "web_authentication",
                "normalized_endpoint": "/login",
            }
            res = save_confirmed_finding(db, profile.id, origin, f_data, fake_vr, "m1")
            assert res is None  # Rejected!

            # 2. Scanner tool (e.g. nuclei or nmap) attempting to confirm
            scanner_vr = {
                "validator_id": "nuclei",
                "target": f"{origin}/login",
                "fact": "scanner found finding",
                "outcome": "CONFIRMED",
            }
            res2 = save_confirmed_finding(db, profile.id, origin, f_data, scanner_vr, "m1")
            assert res2 is None  # Rejected!
        finally:
            db.close()

    def test_unfinished_or_timed_out_validator_cannot_create_confirmation(self):
        """Req 8: An unfinished or timed-out validator cannot create a completed confirmation."""
        origin = "http://127.0.0.1:3000"
        state = MissionState(goal="Pentest", target=origin, mission_id="mission-004")

        # Step that timed out
        timeout_step = MissionStep(
            id=1,
            tool="auth_bypass_probe",
            command=f"auth_bypass_probe {origin}/rest/user/login",
            status="failed",
            terminal_reason="timeout",
            output="Execution timed out after 5.0 seconds",
            description="Timeout validation probe",
        )
        state.steps.append(timeout_step)

        with pytest.raises(ValueError) as excinfo:
            resolve_verified_execution(
                state,
                validator_id="auth_bypass_probe",
                target=f"{origin}/rest/user/login",
                candidate_id="pf10",
                tool="auth_bypass_probe",
                fact="authentication bypass confirmed",
                result_class="CONFIRMED",
            )
        assert "execution" in str(excinfo.value).lower()

    def test_cross_target_and_cross_mission_isolation(self):
        """Req 9: Cross-target and cross-mission evidence cannot satisfy a finding without valid provenance."""
        origin = "http://127.0.0.1:3000"
        state = MissionState(goal="Pentest", target=origin, mission_id="mission-005")

        # Step executed against different target: http://192.168.1.50:8080
        foreign_step = MissionStep(
            id=1,
            tool="auth_bypass_probe",
            command="auth_bypass_probe http://192.168.1.50:8080/login",
            status="done",
            output="authentication bypass confirmed",
            description="Foreign target probe",
        )
        state.steps.append(foreign_step)

        # Attempting to resolve execution for origin: http://127.0.0.1:3000
        with pytest.raises(ValueError):
            resolve_verified_execution(
                state,
                validator_id="auth_bypass_probe",
                target=f"{origin}/rest/user/login",
                candidate_id="pf10",
                tool="auth_bypass_probe",
                fact="authentication bypass confirmed",
                result_class="CONFIRMED",
            )

    def test_memory_persists_across_independent_sessions_and_restart(self):
        """Req 10: Memory remains correct after application restart and between independent mission processes."""
        origin = "http://127.0.0.1:3000"
        db1 = SessionLocal()
        try:
            profile, _ = get_or_create_target_profile(db1, origin, fingerprint="fp-rev1")
            sig = compute_test_signature("GET", "/api/Challenges", "sensitive_data_exposure", "sensitive_exposure_probe")
            record_test_attempt(
                db1,
                profile.id,
                origin,
                sig,
                "/api/Challenges",
                "GET",
                "sensitive_data_exposure",
                "sensitive_exposure_probe",
                "CONFIRMED",
                mission_id="m-first",
                terminal_outcome="CONFIRMED",
            )
            db1.commit()
        finally:
            db1.close()

        # Simulate independent process: new DB session
        db2 = SessionLocal()
        try:
            mem = load_target_memory(origin, db=db2)
            assert mem["target_origin"] == origin
            assert sig in mem["skipped_test_signatures"]
            assert "/api/Challenges" in mem["tested_surfaces"]
        finally:
            db2.close()

    def test_target_version_change_triggers_reassessment_policy(self):
        """Req 11: A target-version change triggers a reassessment policy without deleting historical findings."""
        db = SessionLocal()
        try:
            origin = "http://127.0.0.1:3000"
            profile, _ = get_or_create_target_profile(db, origin, fingerprint="version-1.0")

            state = MissionState(goal="Pentest", target=origin, mission_id="mission-v1")
            vr = _create_signed_vr(
                state,
                validator_id="auth_bypass_probe",
                target=f"{origin}/rest/user/login",
                candidate_id="pf10",
                fact="authentication bypass confirmed",
            )
            f_data = {
                "title": "Auth Bypass",
                "category": "web_authentication",
                "normalized_endpoint": "/rest/user/login",
                "http_method": "POST",
                "root_cause_signature": "auth_bypass_probe",
            }
            save_confirmed_finding(db, profile.id, origin, f_data, vr, "mission-v1", target_fingerprint="version-1.0")
            db.commit()

            # Target changes to version-2.0
            mem_updated = load_target_memory(origin, db=db, fingerprint="version-2.0")
            assert mem_updated["is_fingerprint_changed"] is True
            # Historical findings are NOT deleted!
            assert len(mem_updated["confirmed_findings"]) == 1
            # Instead of skipping, the test signature is moved to retest!
            sig = compute_test_signature("POST", "/rest/user/login", "web_authentication", "auth_bypass_probe")
            assert sig in mem_updated["retest_test_signatures"]
            assert sig not in mem_updated["skipped_test_signatures"]
        finally:
            db.close()

    def test_interrupted_write_transactional_rollback(self):
        """Req 12: An interrupted write cannot leave the memory ledger in a contradictory state."""
        db = SessionLocal()
        try:
            origin = "http://127.0.0.1:3000"
            profile, _ = get_or_create_target_profile(db, origin)
            db.commit()

            # Simulate exception during multi-step write
            try:
                profile_row = db.query(TargetProfile).filter(TargetProfile.id == profile.id).first()
                profile_row.version_fingerprint = "mutated_state"
                # Introduce an intentional integrity error (e.g. duplicate primary key or null constraint)
                bad_row = TargetProfile(id=profile.id, target_origin="http://other.com")
                db.add(bad_row)
                db.commit()
            except Exception:
                db.rollback()

            # Verify rollback preserved clean state
            clean_row = db.query(TargetProfile).filter(TargetProfile.id == profile.id).first()
            assert clean_row.version_fingerprint != "mutated_state"
        finally:
            db.close()

    def test_secret_redaction_in_memory_and_reports(self):
        """Req 13: Raw JWTs, credentials, hashes and signing secrets are excluded from shareable memory and reports."""
        db = SessionLocal()
        try:
            origin = "http://127.0.0.1:3000"
            profile, _ = get_or_create_target_profile(db, origin)

            raw_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiYWRtaW4ifQ.sflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
            raw_hash = "21232f297a57a5a743894a0e4a801fc3"
            raw_pass = "SuperSecretAdminPassword123!"

            state = MissionState(goal="Pentest", target=origin, mission_id="mission-redact")
            vr = _create_signed_vr(
                state,
                validator_id="auth_bypass_probe",
                target=f"{origin}/rest/user/login",
                candidate_id="pf10",
                fact=f"authentication bypass confirmed with token {raw_jwt}",
            )
            f_data = {
                "title": f"Auth Bypass revealing hash {raw_hash} and admin password: {raw_pass}",
                "category": "web_authentication",
                "normalized_endpoint": "/rest/user/login",
                "http_method": "POST",
                "impact": f"Retrieved password {raw_pass} and token {raw_jwt}",
                "root_cause_signature": "auth_bypass_probe",
            }

            saved = save_confirmed_finding(db, profile.id, origin, f_data, vr, "mission-redact")
            assert saved is not None
            db.commit()

            # Check DB row contents
            assert raw_jwt not in saved.title
            assert raw_hash not in saved.title
            assert raw_pass not in saved.title
            assert raw_pass not in saved.impact
            assert raw_jwt not in saved.impact

            # Check startup summary
            loaded = load_target_memory(origin, db=db)
            summary = loaded["startup_summary"]
            assert raw_jwt not in summary
            assert raw_hash not in summary
            assert raw_pass not in summary
        finally:
            db.close()

    def test_timing_budget_deadline_and_finalization_reserve(self):
        """Req 14: A mission pursuing multi-finding objectives respects deadlines and 45s finalization reserve."""
        state = MissionState(goal="Full pentest", target="http://127.0.0.1:3000", max_duration=240.0)
        state.start_time = time.time() - 200.0  # 40s remaining (< 45s reserve)

        from app.nexus.validation import remaining_mission_time
        # Remaining time is ~40s
        assert remaining_mission_time(state) <= 45.0
        # should_continue_assessment stops active execution
        assert not should_continue_assessment(state)


class TestPentestQuotaAndMultiVulnerabilityProgression:

    def test_quota_defaults_to_configured_target(self, monkeypatch):
        from app.core import config as _c
        monkeypatch.setattr(_c, "PENTEST_MIN_CONFIRMED_FINDINGS", 10)
        state = MissionState(goal="Perform complete pentest", target="http://127.0.0.1:3000")
        assert pentest_min_findings_quota(state) == 10

    def test_continuation_until_quota_or_exhaustion(self, monkeypatch):
        from app.core import config as _c
        monkeypatch.setattr(_c, "PENTEST_MIN_CONFIRMED_FINDINGS", 5)
        state = MissionState(goal="Complete security audit", target="http://127.0.0.1:3000", max_duration=600.0)
        state.start_time = time.time()

        # Add 3 confirmed findings
        for i in range(1, 4):
            state.findings.append(Finding(
                id=f"f{i}",
                title=f"Vulnerability {i}",
                category="vulnerability",
                affected_asset=f"http://127.0.0.1:3000/path{i}",
                validation_status="confirmed",
                finding_status="confirmed",
            ))
        state.hypotheses_confirmed_count = 3
        # Quota of 5 is NOT met
        assert not pentest_target_findings_met(state)

        # Add candidate: should_continue_assessment returns True
        state.potential_findings = [PotentialFinding(
            id="pf_new",
            category="sql_injection",
            target="http://127.0.0.1:3000/rest/products/search",
            confidence=0.8,
        )]
        assert should_continue_assessment(state) is True

        # Now meet the quota (add 2 more)
        for i in range(4, 6):
            state.findings.append(Finding(
                id=f"f{i}",
                title=f"Vulnerability {i}",
                category="vulnerability",
                affected_asset=f"http://127.0.0.1:3000/path{i}",
                validation_status="confirmed",
                finding_status="confirmed",
            ))
        state.hypotheses_confirmed_count = 5
        assert pentest_target_findings_met(state) is True


class TestTargetCoverageMatrixAndPrioritization:
    """Tests for TargetCoverageMatrix, stable fingerprinting across restarts, and coverage bonus."""

    def test_coverage_matrix_lifecycle_and_serialization(self):
        from app.services.security_memory import TargetCoverageMatrix

        matrix = TargetCoverageMatrix(target_origin="http://127.0.0.1:3000")
        # Surface registration
        matrix.record_surface("/rest/user/login", method="POST", parameters=["email", "password"], auth_boundary="anonymous")
        matrix.record_surface("/rest/basket/1", method="GET", auth_boundary="authenticated_user")

        assert "/rest/user/login" in matrix.surfaces
        assert "POST" in matrix.surfaces["/rest/user/login"]["methods"]
        assert "email" in matrix.surfaces["/rest/user/login"]["parameters"]

        # Candidate and test outcome tracking
        matrix.record_candidate("/rest/user/login", "sql_injection", status="UNTESTED")
        assert matrix.surfaces["/rest/user/login"]["tested_categories"]["sql_injection"] == "UNTESTED"

        matrix.record_test_outcome("/rest/user/login", "sql_injection", outcome="CONFIRMED")
        assert matrix.surfaces["/rest/user/login"]["tested_categories"]["sql_injection"] == "CONFIRMED"
        assert matrix.vulnerability_classes["sql_injection"]["confirmed"] == 1

        matrix.record_test_outcome("/rest/user/login", "xss", outcome="REJECTED")
        assert matrix.vulnerability_classes["xss"]["rejected"] == 1

        # Query uncovered surfaces
        uncovered = matrix.get_uncovered_surfaces()
        assert any(u["endpoint"] == "/rest/basket/1" for u in uncovered)
        assert not any(u["endpoint"] == "/rest/user/login" for u in uncovered)

        # Query untested vulnerability classes
        untested_fams = matrix.get_untested_vulnerability_classes()
        assert "web_file_access" in untested_fams
        assert "sql_injection" not in untested_fams

        # Serialization round-trip
        data = matrix.to_dict()
        restored = TargetCoverageMatrix.from_dict(data)
        assert restored.target_origin == "http://127.0.0.1:3000"
        assert restored.vulnerability_classes["sql_injection"]["confirmed"] == 1
        assert "/rest/user/login" in restored.surfaces

        # Summary rendering
        summary = matrix.render_matrix_summary()
        assert "TARGET COVERAGE MATRIX" in summary
        assert "sql_injection" in summary

    def test_target_fingerprint_stable_across_container_restart(self):
        """Ordinary container restarts that preserve version/digest do not alter fingerprint."""
        from app.services.security_memory import compute_target_fingerprint

        # Headers before restart
        headers_run1 = {
            "server": "express",
            "x-powered-by": "Express",
            "last-modified": "Mon, 12 Oct 2026 10:00:00 GMT",
            "date": "Mon, 12 Oct 2026 10:00:00 GMT",
        }
        # Headers after restart (timestamps change)
        headers_run2 = {
            "server": "express",
            "x-powered-by": "Express",
            "last-modified": "Mon, 12 Oct 2026 12:00:00 GMT",
            "date": "Mon, 12 Oct 2026 12:00:00 GMT",
        }
        body_with_version = '{"version": "14.5.1", "status": "success"}'

        fp1 = compute_target_fingerprint(
            origin="http://127.0.0.1:3000",
            headers=headers_run1,
            body_sample=body_with_version,
            container_image_digest="sha256:abc12345",
        )
        fp2 = compute_target_fingerprint(
            origin="http://127.0.0.1:3000",
            headers=headers_run2,
            body_sample=body_with_version,
            container_image_digest="sha256:abc12345",
        )
        assert fp1 == fp2, "Fingerprint must remain stable across container restarts"

        # Version change must alter fingerprint
        body_new_version = '{"version": "15.0.0", "status": "success"}'
        fp_updated = compute_target_fingerprint(
            origin="http://127.0.0.1:3000",
            headers=headers_run2,
            body_sample=body_new_version,
            container_image_digest="sha256:abc12345",
        )
        assert fp_updated != fp1, "Fingerprint must change when application version changes"

    def test_coverage_gain_bonus_prioritization(self):
        """Bonus prioritizes novel vulnerability classes, uncovered endpoints, and multi-flaw progression."""
        from app.nexus.validation import _coverage_gain_bonus

        state = MissionState(goal="Coverage test", target="http://127.0.0.1:3000")
        state.security_memory = {
            "untested_families": ["web_file_access", "idor"],
            "confirmed_findings": [
                {
                    "category": "sql_injection",
                    "normalized_endpoint": "/rest/user/login",
                }
            ],
        }

        # 1. Candidate testing novel category on an uncovered endpoint
        pf_novel = PotentialFinding(
            id="pf-1",
            category="web_file_access",
            target="http://127.0.0.1:3000/ftp",
        )
        # Novel family (+0.35) + Uncovered endpoint (+0.25) = 0.60
        bonus_novel = _coverage_gain_bonus(state, pf_novel)
        assert bonus_novel == pytest.approx(0.60, abs=0.01)

        # 2. Candidate testing multi-vulnerability progression on route with known SQLi
        pf_multi = PotentialFinding(
            id="pf-2",
            category="web_authentication",  # different category on /rest/user/login
            target="http://127.0.0.1:3000/rest/user/login",
        )
        # Not untested family (+0.0) + covered endpoint but different category (+0.20)
        bonus_multi = _coverage_gain_bonus(state, pf_multi)
        assert bonus_multi == pytest.approx(0.20, abs=0.01)

        # 3. Candidate repeating identical category on endpoint with known finding
        pf_dup = PotentialFinding(
            id="pf-3",
            category="sql_injection",
            target="http://127.0.0.1:3000/rest/user/login",
        )
        # Not novel, already confirmed category on that endpoint -> 0.0 bonus
        bonus_dup = _coverage_gain_bonus(state, pf_dup)
        assert bonus_dup == 0.0

