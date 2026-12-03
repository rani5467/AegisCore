"""Tests for AegisCore Validator Execution Authenticity and Signing Authority Audit.

Covers all 4 audit investigations:
1. Investigation 1 — Execution Provenance:
   - Dispatched but never executed rejected
   - Started and timed out rejected
   - Failed or non-zero exit rejected
   - Reconnaissance tool (nmap/whois) step rejected
   - Step output lacking proof (generic HTML 200) rejected
   - Caller created evidence directly without validator rejected

2. Investigation 2 — Signing Authority and Secret Management:
   - Dynamic CSPRNG secret initialization (no static fallback)
   - Public signing with untrusted tools or invalid records rejected with ValueError
   - Cryptographic canonical JSON binding across all critical fields
   - Replay protection across candidates, targets, missions, and runs

3. Investigation 3 — End-to-End Confirmation Path:
   - Strict rejection of all 7 negative confirmation routes
   - Genuine validation execution confirms cleanly

4. Investigation 4 — Sandboxed Testing Compatibility:
   - sandbox_python execution produces unverified observations
   - Independent validator dispatch confirms findings legitimately
"""
import ast
import hashlib
import hmac
import os
import pathlib
import pytest
from app.nexus.models import MissionState, MissionStep, PotentialFinding, EvidenceItem, Finding
from app.nexus.validation_controller import (
    STATE_VALIDATION_READY,
    STATE_VALIDATING,
    STATE_CONFIRMED,
    STATE_REFUTED,
    transition_validation_state,
    validate_transition,
)
from app.nexus.validation import (
    VALIDATOR_REGISTRY,
    register_validator_result,
    sign_validator_record,
    verify_record_signature,
    emit_validator_lifecycle_event,
    _canonical_record_payload,
    _RECORD_SECRET,
    resolve_verified_execution,
    VerifiedExecutionRecord,
    get_signing_secrets,
    _EXECUTION_AUTH_TOKEN,
)
from app.nexus.synthesis import synthesize_findings
from app.nexus.observer import observe


@pytest.fixture
def audit_mission_state():
    return MissionState(
        mission_id="mission-authenticity-audit-2026",
        run_id="run-authenticity-audit-001",
        goal="Audit validator execution authenticity and signing authority",
        target="http://127.0.0.1:3000",
    )


# ===========================================================================
# Investigation 1 — Execution Provenance
# ===========================================================================

def test_1a_dispatched_without_execution_rejected(audit_mission_state):
    """A validator was dispatched/started but never executed -> rejected."""
    cand_id = "cand-auth-disp"
    target = "http://127.0.0.1:3000/rest/user/login"
    pf = PotentialFinding(
        id=cand_id,
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    audit_mission_state.potential_findings.append(pf)

    emit_validator_lifecycle_event(
        audit_mission_state, "DISPATCHED",
        validator_id="auth_bypass_probe",
        candidate_id=cand_id,
        target=target,
    )
    emit_validator_lifecycle_event(
        audit_mission_state, "STARTED",
        validator_id="auth_bypass_probe",
        candidate_id=cand_id,
        target=target,
    )

    # State has no completed step and no evidence item
    res = register_validator_result(
        audit_mission_state,
        validator_id="auth_bypass_probe",
        target=target,
        fact="FLAG{dispatched_only_flag}",
        result_class="CONFIRMED",
        candidate_id=cand_id,
    )
    assert res.get("accepted") is False, "Dispatched-only validator must be rejected"
    assert "No execution provenance found" in res.get("reason", "")
    assert pf.validation_state != STATE_CONFIRMED


def test_1b_started_and_timed_out_rejected(audit_mission_state):
    """Validator execution started and timed out -> rejected."""
    cand_id = "cand-timeout"
    target = "http://127.0.0.1:3000/rest/user/login"
    pf = PotentialFinding(
        id=cand_id,
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    audit_mission_state.potential_findings.append(pf)

    timed_out_step = MissionStep(
        id=1,
        tool="validator",
        description="Validator probe execution",
        status="done",
        outcome={"timed_out": True, "returncode": -9, "output": "Execution timed out after 30s"},
        terminal_reason="timeout",
    )
    audit_mission_state.steps.append(timed_out_step)

    res = register_validator_result(
        audit_mission_state,
        validator_id="auth_bypass_probe",
        target=target,
        fact="FLAG{timeout_flag}",
        result_class="CONFIRMED",
        candidate_id=cand_id,
        evidence_refs=["step-1"],
    )
    assert res.get("accepted") is False, "Timed-out execution must be rejected"
    assert "No execution provenance found" in res.get("reason", "")
    assert pf.validation_state != STATE_CONFIRMED


def test_1c_failed_or_nonzero_exit_rejected(audit_mission_state):
    """Validator execution failed or exited with non-zero code -> rejected."""
    cand_id = "cand-failed"
    target = "http://127.0.0.1:3000/rest/user/login"
    pf = PotentialFinding(
        id=cand_id,
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    audit_mission_state.potential_findings.append(pf)

    failed_step = MissionStep(
        id=2,
        tool="validator",
        description="Validator probe",
        status="done",
        outcome={"returncode": 1, "exit_code": 1, "error": "Connection refused to target port"},
    )
    audit_mission_state.steps.append(failed_step)

    res = register_validator_result(
        audit_mission_state,
        validator_id="auth_bypass_probe",
        target=target,
        fact="FLAG{failed_step_flag}",
        result_class="CONFIRMED",
        candidate_id=cand_id,
        evidence_refs=["step-2"],
    )
    assert res.get("accepted") is False, "Failed execution must be rejected"
    assert "No execution provenance found" in res.get("reason", "")


def test_1d_reconnaissance_tool_step_rejected(audit_mission_state):
    """Step was completed, but by a reconnaissance tool (nmap) -> rejected."""
    cand_id = "cand-recon"
    target = "http://127.0.0.1:3000/rest/user/login"
    pf = PotentialFinding(
        id=cand_id,
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    audit_mission_state.potential_findings.append(pf)

    recon_step = MissionStep(
        id=3,
        tool="nmap",
        description="Port scan reconnaissance",
        status="done",
        output="80/tcp open http\n3000/tcp open ppp",
        outcome={"returncode": 0},
    )
    audit_mission_state.steps.append(recon_step)

    res = register_validator_result(
        audit_mission_state,
        validator_id="auth_bypass_probe",
        target=target,
        fact="FLAG{recon_flag}",
        result_class="CONFIRMED",
        candidate_id=cand_id,
        evidence_refs=["step-3"],
    )
    assert res.get("accepted") is False, "Reconnaissance tool step must not prove validator execution"
    assert "No execution provenance found" in res.get("reason", "")


def test_1e_step_output_lacks_proof_rejected(audit_mission_state):
    """Step execution completed with exit 0, but output lacks vulnerability proof -> rejected."""
    cand_id = "cand-no-proof"
    target = "http://127.0.0.1:3000/rest/user/login"
    pf = PotentialFinding(
        id=cand_id,
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    audit_mission_state.potential_findings.append(pf)

    normal_page_step = MissionStep(
        id=4,
        tool="local_http_fetch",
        description="HTTP fetch login page",
        status="done",
        output="<html><head><title>Login</title></head><body><h1>Please Sign In</h1></body></html>",
        outcome={"returncode": 0, "status_code": 200},
    )
    audit_mission_state.steps.append(normal_page_step)

    # Caller passes fabricated flag text in argument, but the underlying step output was normal HTML
    res = register_validator_result(
        audit_mission_state,
        validator_id="auth_bypass_probe",
        target=target,
        fact="FLAG{fabricated_claim_not_in_step_output}",
        result_class="CONFIRMED",
        candidate_id=cand_id,
        tool="local_http_fetch",
        evidence_refs=["step-4"],
    )
    assert res.get("accepted") is False, "Step without vulnerability proof in execution output must be rejected"


def test_1f_caller_created_evidence_without_validator_rejected(audit_mission_state):
    """Caller created evidence item directly from an unapproved or untrusted tool -> rejected."""
    cand_id = "cand-untrusted-ev"
    target = "http://127.0.0.1:3000/rest/user/login"
    pf = PotentialFinding(
        id=cand_id,
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    audit_mission_state.potential_findings.append(pf)

    fake_ev = EvidenceItem(
        id="ev-fake-1",
        source_tool="untrusted_source",
        target=target,
        observation="FLAG{fabricated_evidence_item}",
        candidate_id=cand_id,
    )
    audit_mission_state.evidence_items.append(fake_ev)

    res = register_validator_result(
        audit_mission_state,
        validator_id="auth_bypass_probe",
        target=target,
        fact="FLAG{fabricated_evidence_item}",
        result_class="CONFIRMED",
        candidate_id=cand_id,
        evidence_refs=["ev-fake-1"],
    )
    assert res.get("accepted") is False, "Evidence from untrusted tool source must be rejected"


# ===========================================================================
# Investigation 2 — Signing Authority and Secret Management
# ===========================================================================

def test_2a_secret_management_and_dynamic_csprng():
    """Verify that the signing secret is not a static guessable default string."""
    assert isinstance(_RECORD_SECRET, str)
    assert len(_RECORD_SECRET) >= 32
    # Ensure it is not the insecure static hardcoded key
    assert _RECORD_SECRET != "aegiscore-internal-validator-signing-key-2026"


def test_2b_public_signing_guard_rejects_untrusted_records():
    """sign_validator_record() enforces structural prerequisites and rejects untrusted tools."""
    # Untrusted tool
    with pytest.raises(ValueError) as exc_tool:
        sign_validator_record({
            "validator_result_id": "vr-test",
            "candidate_id": "c1",
            "validator_id": "auth_bypass_probe",
            "target": "http://127.0.0.1:3000",
            "tool": "sandbox_python",
            "outcome": "CONFIRMED",
        })
    assert "untrusted execution primitive" in str(exc_tool.value)

    # Unregistered validator
    with pytest.raises(ValueError) as exc_val:
        sign_validator_record({
            "validator_result_id": "vr-test",
            "candidate_id": "c1",
            "validator_id": "malicious_probe",
            "target": "http://127.0.0.1:3000",
            "tool": "validator",
            "outcome": "CONFIRMED",
        })
    assert "unregistered validator_id" in str(exc_val.value)

    # Missing candidate_id
    with pytest.raises(ValueError) as exc_cand:
        sign_validator_record({
            "validator_result_id": "vr-test",
            "candidate_id": "",
            "validator_id": "auth_bypass_probe",
            "target": "http://127.0.0.1:3000",
            "tool": "validator",
            "outcome": "CONFIRMED",
        })
    assert "missing candidate_id or target" in str(exc_cand.value)


def test_2c_canonical_json_payload_binding(audit_mission_state):
    """Payload uses canonical sorted JSON formatting preventing delimiter injection."""
    step = MissionStep(
        id=1,
        tool="validator",
        description="Verify auth bypass",
        status="done",
        output="Authentication bypass confirmed: JWT captured. FLAG{canonical_payload_valid}",
        outcome={"returncode": 0},
    )
    audit_mission_state.steps.append(step)

    rec = {
        "validator_result_id": "vr-001",
        "mission_id": audit_mission_state.mission_id,
        "run_id": audit_mission_state.run_id,
        "candidate_id": "cand-001",
        "validator_id": "auth_bypass_probe",
        "target": "http://127.0.0.1:3000/rest/user/login",
        "tool": "validator",
        "outcome": "CONFIRMED",
    }
    payload_bytes = _canonical_record_payload(rec)
    payload_str = payload_bytes.decode("utf-8")
    assert '"candidate_id":"cand-001"' in payload_str
    assert '"validator_id":"auth_bypass_probe"' in payload_str
    assert '"target":"http://127.0.0.1:3000/rest/user/login"' in payload_str
    assert '"fact":"' in payload_str
    assert '"evidence_ids":' in payload_str

    sig = sign_validator_record(rec, state=audit_mission_state)
    assert verify_record_signature(rec, candidate_id="cand-001", target=rec["target"], mission_id=audit_mission_state.mission_id)

    # Tampering with outcome invalidates signature
    tampered_outcome = dict(rec, outcome="REFUTED")
    assert not verify_record_signature(tampered_outcome)

    # Tampering with run_id invalidates signature
    tampered_run = dict(rec, run_id="run-different-999")
    assert not verify_record_signature(tampered_run)

    # Critical: Tampering with fact invalidates signature
    tampered_fact = dict(rec, fact="Fabricated altered vulnerability claim not proven")
    assert not verify_record_signature(tampered_fact)

    # Critical: Tampering with evidence_ids invalidates signature
    tampered_ev = dict(rec, evidence_ids=["step-fabricated-999"])
    assert not verify_record_signature(tampered_ev)


def test_audit_critical_hmac_covers_fact_and_evidence_ids(audit_mission_state):
    """Critical audit verification: The HMAC signature covers all security-relevant fields,
    specifically binding fact and evidence_ids / evidence_refs into _canonical_record_payload().
    Any modification to the vulnerability fact or evidence references MUST invalidate the signature.
    """
    target = "http://127.0.0.1:3000/rest/user/login"
    cand_id = "cand-hmac-critical"
    pf = PotentialFinding(
        id=cand_id,
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    audit_mission_state.potential_findings.append(pf)

    proven_fact = "Authentication bypass confirmed: JWT captured. FLAG{hmac_canonical_fact_proven}"
    step = MissionStep(
        id=888,
        tool="validator",
        description="Authentic auth probe",
        status="done",
        output=proven_fact,
        outcome={"returncode": 0},
    )
    audit_mission_state.steps.append(step)

    rec = {
        "validator_result_id": "vr-hmac-crit-001",
        "mission_id": audit_mission_state.mission_id,
        "run_id": audit_mission_state.run_id,
        "candidate_id": cand_id,
        "validator_id": "auth_bypass_probe",
        "target": target,
        "tool": "validator",
        "outcome": "CONFIRMED",
        "fact": proven_fact,
        "evidence_ids": ["step-888"],
    }

    # 1. Verify payload explicitly contains fact and evidence_ids
    payload = _canonical_record_payload(rec)
    payload_str = payload.decode("utf-8")
    assert f'"fact":"{proven_fact}"' in payload_str, "Canonical payload must bind fact"
    assert '"evidence_ids":["step-888"]' in payload_str, "Canonical payload must bind evidence_ids"

    # 2. Sign record with verified execution
    sig = sign_validator_record(rec, state=audit_mission_state)
    assert verify_record_signature(rec, candidate_id=cand_id, target=target, mission_id=audit_mission_state.mission_id)
    assert verify_record_signature(rec, fact=proven_fact, evidence_ids=["step-888"])

    # 3. Tampering with fact (even a single character) invalidates signature
    rec_tampered_fact = dict(rec, fact=proven_fact + "!")
    assert not verify_record_signature(rec_tampered_fact), "Modified fact must fail HMAC signature verification"

    rec_spoofed_fact = dict(rec, fact="Different vulnerability claimed entirely")
    assert not verify_record_signature(rec_spoofed_fact), "Spoofed fact must fail HMAC signature verification"

    # 4. Tampering with evidence_ids (adding, removing, or replacing) invalidates signature
    rec_tampered_ev_add = dict(rec, evidence_ids=["step-888", "step-injected-999"])
    assert not verify_record_signature(rec_tampered_ev_add), "Added evidence ID must fail HMAC verification"

    rec_tampered_ev_replace = dict(rec, evidence_ids=["step-unrelated-111"])
    assert not verify_record_signature(rec_tampered_ev_replace), "Replaced evidence ID must fail HMAC verification"

    rec_tampered_ev_clear = dict(rec, evidence_ids=[])
    assert not verify_record_signature(rec_tampered_ev_clear), "Cleared evidence IDs must fail HMAC verification"


def test_2d_replay_protection_across_runs_and_missions(audit_mission_state):
    """Signed records cannot be replayed across different runs or missions."""
    cand_id = "cand-replay-test"
    target = "http://127.0.0.1:3000/rest/user/login"
    pf = PotentialFinding(
        id=cand_id,
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    audit_mission_state.potential_findings.append(pf)

    old_state = MissionState(
        mission_id="mission-old-111",
        run_id="run-old-222",
        goal="Audit replay",
        target=target,
    )
    old_step = MissionStep(
        id=99,
        tool="validator",
        description="Old auth probe",
        status="done",
        output="Authentication bypass confirmed: JWT captured. FLAG{old_probe_valid}",
        outcome={"returncode": 0},
    )
    old_state.steps.append(old_step)

    rec = {
        "validator_result_id": "vr-replay-001",
        "mission_id": "mission-old-111",
        "run_id": "run-old-222",
        "candidate_id": cand_id,
        "validator_id": "auth_bypass_probe",
        "target": target,
        "tool": "validator",
        "outcome": "CONFIRMED",
        "is_trusted": True,
        "server_generated": True,
    }
    sign_validator_record(rec, state=old_state)

    # Replay against different mission state must raise ValueError
    with pytest.raises(ValueError) as exc_replay:
        transition_validation_state(
            pf, STATE_CONFIRMED, reason="Replayed record", state=audit_mission_state, validator_record=rec
        )
    assert "Confirmation denied" in str(exc_replay.value)
    assert pf.validation_state != STATE_CONFIRMED


# ===========================================================================
# Investigation 3 — End-to-End Candidate Confirmation Path
# ===========================================================================

def test_3_end_to_end_confirmation_path(audit_mission_state):
    """Trace candidate confirmation: verify all 7 negative routes fail, genuine execution succeeds."""
    cand_id = "cand-e2e-target"
    target = "http://127.0.0.1:3000/rest/user/login"
    pf = PotentialFinding(
        id=cand_id,
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    audit_mission_state.potential_findings.append(pf)

    # Negative 1: Record signed for a different candidate
    diff_cand_state = MissionState(
        mission_id=audit_mission_state.mission_id,
        run_id=audit_mission_state.run_id,
        goal="Audit diff cand",
        target=target,
    )
    diff_cand_step = MissionStep(
        id=10,
        tool="validator",
        description="Diff cand step",
        status="done",
        output="Authentication bypass confirmed: JWT captured. FLAG{dc_valid}",
        outcome={"returncode": 0},
    )
    diff_cand_state.steps.append(diff_cand_step)
    rec_diff_cand = {
        "validator_result_id": "vr-diff-cand",
        "mission_id": audit_mission_state.mission_id,
        "run_id": audit_mission_state.run_id,
        "candidate_id": "other-cand-999",
        "validator_id": "auth_bypass_probe",
        "target": target,
        "tool": "validator",
        "outcome": "CONFIRMED",
        "is_trusted": True,
    }
    sign_validator_record(rec_diff_cand, state=diff_cand_state)
    with pytest.raises(ValueError):
        transition_validation_state(pf, STATE_CONFIRMED, state=audit_mission_state, validator_record=rec_diff_cand)
    assert pf.validation_state != STATE_CONFIRMED

    # Negative 2: Record with modified target
    diff_tgt_state = MissionState(
        mission_id=audit_mission_state.mission_id,
        run_id=audit_mission_state.run_id,
        goal="Audit diff target",
        target="http://127.0.0.1:3000/different/endpoint",
    )
    diff_tgt_step = MissionStep(
        id=11,
        tool="validator",
        description="Diff tgt step",
        status="done",
        output="Authentication bypass confirmed: JWT captured. FLAG{dt_valid}",
        outcome={"returncode": 0},
    )
    diff_tgt_state.steps.append(diff_tgt_step)
    rec_diff_tgt = {
        "validator_result_id": "vr-diff-tgt",
        "mission_id": audit_mission_state.mission_id,
        "run_id": audit_mission_state.run_id,
        "candidate_id": cand_id,
        "validator_id": "auth_bypass_probe",
        "target": "http://127.0.0.1:3000/different/endpoint",
        "tool": "validator",
        "outcome": "CONFIRMED",
        "is_trusted": True,
    }
    sign_validator_record(rec_diff_tgt, state=diff_tgt_state)
    with pytest.raises(ValueError):
        transition_validation_state(pf, STATE_CONFIRMED, state=audit_mission_state, validator_record=rec_diff_tgt)
    assert pf.validation_state != STATE_CONFIRMED

    # Negative 3: Record from previous run/mission
    old_state = MissionState(
        mission_id=audit_mission_state.mission_id,
        run_id="run-prior-phase",
        goal="Audit old run",
        target=target,
    )
    old_step = MissionStep(
        id=12,
        tool="validator",
        description="Old run step",
        status="done",
        output="Authentication bypass confirmed: JWT captured. FLAG{or_valid}",
        outcome={"returncode": 0},
    )
    old_state.steps.append(old_step)
    rec_old_run = {
        "validator_result_id": "vr-old-run",
        "mission_id": audit_mission_state.mission_id,
        "run_id": "run-prior-phase",
        "candidate_id": cand_id,
        "validator_id": "auth_bypass_probe",
        "target": target,
        "tool": "validator",
        "outcome": "CONFIRMED",
        "is_trusted": True,
    }
    sign_validator_record(rec_old_run, state=old_state)
    with pytest.raises(ValueError):
        transition_validation_state(pf, STATE_CONFIRMED, state=audit_mission_state, validator_record=rec_old_run)
    assert pf.validation_state != STATE_CONFIRMED

    # Negative 4: STARTED or DISPATCHED event with no completion
    emit_validator_lifecycle_event(audit_mission_state, "DISPATCHED", validator_id="auth_bypass_probe", candidate_id=cand_id, target=target)
    emit_validator_lifecycle_event(audit_mission_state, "STARTED", validator_id="auth_bypass_probe", candidate_id=cand_id, target=target)
    r_disp = register_validator_result(audit_mission_state, validator_id="auth_bypass_probe", target=target, fact="FLAG{disp_only}", candidate_id=cand_id)
    assert r_disp.get("accepted") is False
    assert pf.validation_state != STATE_CONFIRMED

    # Negative 5: Failed or timed-out execution
    timed_step = MissionStep(id=101, tool="validator", description="Timeout probe", status="done", outcome={"timed_out": True})
    audit_mission_state.steps.append(timed_step)
    r_timeout = register_validator_result(audit_mission_state, validator_id="auth_bypass_probe", target=target, fact="FLAG{timeout}", candidate_id=cand_id, evidence_refs=["step-101"])
    assert r_timeout.get("accepted") is False
    assert pf.validation_state != STATE_CONFIRMED

    # Negative 6: Untrusted script execution (sandbox_python) claiming success
    r_sandbox = register_validator_result(audit_mission_state, validator_id="auth_bypass_probe", target=target, fact="FLAG{sandbox_claim}", tool="sandbox_python", candidate_id=cand_id)
    assert r_sandbox.get("accepted") is False
    assert pf.validation_state != STATE_CONFIRMED

    # Negative 7: Direct invocation of register_validator_result() with fabricated evidence
    r_direct = register_validator_result(audit_mission_state, validator_id="auth_bypass_probe", target=target, fact="FLAG{fabricated_fact}", candidate_id=cand_id)
    assert r_direct.get("accepted") is False
    assert pf.validation_state != STATE_CONFIRMED

    # Genuine Positive: Real validator execution completes successfully with proof
    genuine_step = MissionStep(
        id=200,
        tool="validator",
        description="Legitimate authentication bypass verification",
        status="done",
        output="Authentication bypass confirmed: JWT captured. FLAG{genuine_auth_bypass_proven}",
        outcome={"returncode": 0, "exit_code": 0},
    )
    audit_mission_state.steps.append(genuine_step)

    fact = "Authentication bypass confirmed: JWT captured. FLAG{genuine_auth_bypass_proven}"
    r_legit = register_validator_result(
        audit_mission_state,
        validator_id="auth_bypass_probe",
        target=target,
        fact=fact,
        evidence_refs=["step-200"],
        result_class="CONFIRMED",
        candidate_id=cand_id,
        tool="validator",
    )
    assert r_legit.get("accepted") is True
    assert r_legit.get("promoted") is True
    assert pf.validation_state == STATE_CONFIRMED
    assert pf.trusted_validator_record is not None

    findings = synthesize_findings(audit_mission_state)
    confirmed_findings = [f for f in findings if f.validation_status == "confirmed"]
    assert len(confirmed_findings) >= 1
    assert confirmed_findings[0].candidate_id == cand_id
    assert confirmed_findings[0].validator_id == "auth_bypass_probe"


# ===========================================================================
# Investigation 4 — Sandboxed Testing Compatibility
# ===========================================================================

async def test_4_sandboxed_testing_compatibility(audit_mission_state):
    """Verify sandbox_python outputs unverified observations, which feed into genuine validator dispatch."""
    # 1. Custom test script executes inside sandbox container
    script_stdout = (
        '[*] Running custom fuzzing test\n'
        '{"vulnerability": "SQL Injection", "target": "http://127.0.0.1:3000/rest/products/search?q=1", "evidence": "syntax error near quote"}\n'
        '[+] Script completed\n'
    )
    obs = await observe(
        step_id=301,
        tool="sandbox_python",
        command="sandbox_python /tmp/sqli_test.py",
        output=script_stdout,
        mission_id=audit_mission_state.mission_id,
    )
    assert any("Sandboxed script observation" in o for o in obs)
    assert any("SQL Injection" in o for o in obs)

    # 2. Hypothesis candidate created from observation
    pf_sqli = PotentialFinding(
        id="cand-sandbox-sqli",
        category="sql_injection",
        target="http://127.0.0.1:3000/rest/products/search",
        parameter="q",
        confidence=0.85,
        priority="high",
        validation_state=STATE_VALIDATION_READY,
    )
    audit_mission_state.potential_findings.append(pf_sqli)

    # 3. Transition to VALIDATING for independent validator dispatch
    transition_validation_state(pf_sqli, STATE_VALIDATING, reason="Dispatched to sqli_error_oracle", state=audit_mission_state)
    assert pf_sqli.validation_state == STATE_VALIDATING

    # 4. Independent registered validator executes and verifies
    val_step = MissionStep(
        id=302,
        tool="local_http_fetch",
        description="Verify SQL injection error oracle",
        status="done",
        output="SQLITE_ERROR: unrecognized token in /rest/products/search. FLAG{sqli_verified}",
        outcome={"returncode": 0},
    )
    audit_mission_state.steps.append(val_step)

    val_fact = "SQL injection confirmed via SQLite error differential: FLAG{sqli_verified}"
    res = register_validator_result(
        audit_mission_state,
        validator_id="sqli_error_oracle",
        target=pf_sqli.target,
        fact=val_fact,
        evidence_refs=["step-302"],
        result_class="CONFIRMED",
        candidate_id=pf_sqli.id,
        tool="local_http_fetch",
    )
    assert res.get("accepted") is True
    assert pf_sqli.validation_state == STATE_CONFIRMED

    # 5. Synthesis includes confirmed finding
    findings = synthesize_findings(audit_mission_state)
    f = next((f for f in findings if f.candidate_id == pf_sqli.id), None)
    assert f is not None
    assert f.validation_status == "confirmed"
    assert f.validator_id == "sqli_error_oracle"


# ===========================================================================
# Final Audit Tests 1 through 5
# ===========================================================================

# ---------------------------------------------------------------------------
# Test 1 — Direct signing of a fabricated record
# ---------------------------------------------------------------------------
def test_audit_test1_direct_signing_of_fabricated_record_rejected():
    """Construct a syntactically valid record with registered validator ID, authorized target,
    plausible candidate/mission/run IDs, allowed tool, outcome="CONFIRMED", fabricated proof,
    and no actual validator execution.

    Expected result: Direct signing must be refused with ValueError because valid-looking
    caller-supplied fields do not grant signing authority without verified execution provenance.
    """
    fab_record = {
        "validator_result_id": "vr-fabricated-001",
        "validator_id": "auth_bypass_probe",
        "target": "http://127.0.0.1:3000/rest/user/login",
        "candidate_id": "cand-fabricated-001",
        "mission_id": "mission-audit-2026",
        "run_id": "run-audit-001",
        "tool": "validator",
        "outcome": "CONFIRMED",
        "fact": "Authentication bypass confirmed: JWT captured. FLAG{fabricated_fact_direct_signing}",
        "evidence_refs": ["step-999"],
        "is_trusted": True,
        "server_generated": True,
    }

    # Direct call with no state or execution proof
    with pytest.raises(ValueError) as exc_direct:
        sign_validator_record(fab_record)
    assert "cannot independently verify execution record" in str(exc_direct.value)
    assert "Valid-looking caller-supplied fields do not grant signing authority" in str(exc_direct.value)

    # Direct call with an empty state (no execution steps or evidence items)
    empty_state = MissionState(
        mission_id="mission-audit-2026",
        run_id="run-audit-001",
        goal="Audit direct signing",
        target="http://127.0.0.1:3000",
    )
    with pytest.raises(ValueError) as exc_empty_state:
        sign_validator_record(fab_record, state=empty_state)
    assert "Signing refused" in str(exc_empty_state.value)


# ---------------------------------------------------------------------------
# Test 2 — Provenance binding
# ---------------------------------------------------------------------------
def test_audit_test2_provenance_binding(audit_mission_state):
    """Verify that successful signing requires an actual, completed, successful execution
    from the registered validator. The execution record must be bound to the signed record.
    """
    target = "http://127.0.0.1:3000/rest/user/login"
    cand_id = "cand-prov-001"
    pf = PotentialFinding(
        id=cand_id,
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    audit_mission_state.potential_findings.append(pf)

    # Subtest 2.1: A valid execution ID that does not exist in state
    with pytest.raises(ValueError) as exc_no_exec:
        resolve_verified_execution(
            audit_mission_state,
            validator_id="auth_bypass_probe",
            target=target,
            candidate_id=cand_id,
            tool="validator",
            execution_id="step-9999",
        )
    assert "could not be independently verified" in str(exc_no_exec.value)

    # Subtest 2.2: A valid execution ID associated with a different candidate or target
    cand_diff_target = PotentialFinding(
        id="cand-diff-tgt",
        category="web_authentication",
        target="http://127.0.0.1:3000/different/api",
        validation_state=STATE_VALIDATING,
    )
    audit_mission_state.potential_findings.append(cand_diff_target)
    with pytest.raises(ValueError) as exc_tgt_mismatch:
        resolve_verified_execution(
            audit_mission_state,
            validator_id="auth_bypass_probe",
            target=target,  # execution target is /rest/user/login
            candidate_id="cand-diff-tgt",  # candidate target is /different/api
            tool="validator",
        )
    assert "does not match execution target" in str(exc_tgt_mismatch.value)

    # Subtest 2.3: An execution record that timed out, failed, or was not produced by registered validator
    timed_out_step = MissionStep(
        id=501,
        tool="validator",
        description="Timed out validator execution",
        status="done",
        outcome={"timed_out": True, "returncode": -9},
    )
    audit_mission_state.steps.append(timed_out_step)
    with pytest.raises(ValueError) as exc_timeout:
        resolve_verified_execution(
            audit_mission_state,
            validator_id="auth_bypass_probe",
            target=target,
            candidate_id=cand_id,
            tool="validator",
            evidence_refs=["step-501"],
        )
    assert "could not be independently verified" in str(exc_timeout.value)

    failed_step = MissionStep(
        id=502,
        tool="validator",
        description="Failed validator execution",
        status="done",
        outcome={"returncode": 1, "error": "AssertionError"},
    )
    audit_mission_state.steps.append(failed_step)
    with pytest.raises(ValueError) as exc_failed:
        resolve_verified_execution(
            audit_mission_state,
            validator_id="auth_bypass_probe",
            target=target,
            candidate_id=cand_id,
            tool="validator",
            evidence_refs=["step-502"],
        )
    assert "could not be independently verified" in str(exc_failed.value)

    # Untrusted execution tool (sandbox_python)
    with pytest.raises(ValueError) as exc_untrusted:
        resolve_verified_execution(
            audit_mission_state,
            validator_id="auth_bypass_probe",
            target=target,
            candidate_id=cand_id,
            tool="sandbox_python",
        )
    assert "untrusted execution primitive" in str(exc_untrusted.value)

    # Subtest 2.4: An execution record with fabricated evidence references that do not resolve
    legit_step = MissionStep(
        id=503,
        tool="validator",
        description="Authentic step",
        status="done",
        output="Authentication bypass confirmed: JWT captured. FLAG{legit_step_prov}",
        outcome={"returncode": 0},
    )
    audit_mission_state.steps.append(legit_step)

    with pytest.raises(ValueError) as exc_fab_ref:
        resolve_verified_execution(
            audit_mission_state,
            validator_id="auth_bypass_probe",
            target=target,
            candidate_id=cand_id,
            tool="validator",
            evidence_refs=["step-503", "step-fabricated-ref-888"],
        )
    assert "fabricated or non-existent evidence reference" in str(exc_fab_ref.value)


# ---------------------------------------------------------------------------
# Test 3 — All signing call sites
# ---------------------------------------------------------------------------
def test_audit_test3_all_signing_call_sites():
    """Enumerate every call site in AegisCore that calls sign_validator_record().
    Verify that every site passes an independently verified execution record, and that no path
    exists where caller-controlled or model-generated inputs can trigger signing directly.
    """
    backend_app_dir = pathlib.Path(__file__).parent.parent / "app"
    signing_call_sites = []

    for py_file in backend_app_dir.rglob("*.py"):
        try:
            code = py_file.read_text(encoding="utf-8")
            tree = ast.parse(code, filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    func_name = ""
                    if isinstance(node.func, ast.Name):
                        func_name = node.func.id
                    elif isinstance(node.func, ast.Attribute):
                        func_name = node.func.attr
                    if func_name == "sign_validator_record":
                        kw_names = [kw.arg for kw in node.keywords if kw.arg]
                        signing_call_sites.append({
                            "file": py_file.name,
                            "line": node.lineno,
                            "keywords": kw_names,
                        })
        except Exception as exc:
            pytest.fail(f"Failed to parse {py_file}: {exc}")

    # Verify that the ONLY call site in the application is in validation.py
    assert len(signing_call_sites) == 1, f"Expected exactly 1 production call site, found: {signing_call_sites}"
    cs = signing_call_sites[0]
    assert cs["file"] == "validation.py"
    assert "execution" in cs["keywords"], "Call site must pass verified execution record"

    # Verify VerifiedExecutionRecord cannot be constructed by external callers directly
    with pytest.raises(PermissionError) as exc_token:
        VerifiedExecutionRecord(
            execution_id="fake-id",
            validator_id="auth_bypass_probe",
            candidate_id="fake-cand",
            target="http://127.0.0.1:3000",
            mission_id="fake-mission",
            run_id="fake-run",
            tool="validator",
            outcome="CONFIRMED",
            evidence_ids=[],
            _auth_token="unauthorized-token",
        )
    assert "Direct instantiation of VerifiedExecutionRecord is unauthorized" in str(exc_token.value)


# ---------------------------------------------------------------------------
# Test 4 — Secret lifecycle and production readiness
# ---------------------------------------------------------------------------
def test_audit_test4_secret_lifecycle_and_production_readiness(monkeypatch):
    """Verify:
    1. Unset AEGISCORE_RECORD_SECRET in production fails safely with RuntimeError.
    2. Short AEGISCORE_RECORD_SECRET (< 32 chars) in production raises ValueError.
    3. Shared key across worker restarts or multi-worker simulation verifies consistently.
    4. Zero-downtime key rotation: previous keys verify without accepting forged keys.
    5. Secret is not leaked in error messages.
    """
    # 4.1 Production unset secret fails safely
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.delenv("AEGISCORE_RECORD_SECRET", raising=False)
    with pytest.raises(RuntimeError) as exc_unset:
        get_signing_secrets()
    assert "AEGISCORE_RECORD_SECRET must be explicitly configured in production" in str(exc_unset.value)

    # 4.2 Production short secret (< 32 chars) fails safely
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("AEGISCORE_RECORD_SECRET", "short_insecure_secret_12345")
    with pytest.raises(ValueError) as exc_short:
        get_signing_secrets()
    assert "must be at least 32 characters" in str(exc_short.value)

    # 4.3 Multi-worker / restart simulation with shared 32+ char secret
    shared_key = "aegiscore-production-shared-secret-key-32-chars-long-001"
    monkeypatch.setenv("AEGISCORE_RECORD_SECRET", shared_key)
    active_key_w1, _ = get_signing_secrets()
    assert active_key_w1 == shared_key

    rec_worker1 = {
        "validator_result_id": "vr-worker-001",
        "mission_id": "mission-worker-test",
        "run_id": "run-worker-test",
        "candidate_id": "cand-worker-001",
        "validator_id": "auth_bypass_probe",
        "target": "http://127.0.0.1:3000/rest/user/login",
        "tool": "validator",
        "outcome": "CONFIRMED",
    }
    worker1_state = MissionState(
        mission_id="mission-worker-test",
        run_id="run-worker-test",
        goal="Multi-worker audit",
        target="http://127.0.0.1:3000",
    )
    w1_step = MissionStep(
        id=601,
        tool="validator",
        description="Auth verification on worker 1",
        status="done",
        output="Authentication bypass confirmed: JWT captured. FLAG{worker1_proven}",
        outcome={"returncode": 0},
    )
    worker1_state.steps.append(w1_step)
    sig1 = sign_validator_record(rec_worker1, state=worker1_state)
    assert sig1 is not None

    # Simulated worker 2 reads the same secret and verifies the signature
    active_key_w2, _ = get_signing_secrets()
    assert active_key_w2 == shared_key
    assert verify_record_signature(
        rec_worker1,
        candidate_id="cand-worker-001",
        target=rec_worker1["target"],
        mission_id="mission-worker-test",
    )

    # 4.4 Zero-downtime key rotation with grace period
    old_key = shared_key
    new_key = "aegiscore-rotated-new-secret-key-32-chars-long-002"
    monkeypatch.setenv("AEGISCORE_RECORD_SECRET", new_key)
    monkeypatch.setenv("AEGISCORE_PREVIOUS_RECORD_SECRETS", old_key)

    # Record signed under old_key still verifies under rotated configuration
    assert verify_record_signature(
        rec_worker1,
        candidate_id="cand-worker-001",
        target=rec_worker1["target"],
        mission_id="mission-worker-test",
    )

    # Record signed with an untrusted attacker secret is rejected
    attacker_key = b"attacker-fabricated-signing-secret-000000000"
    payload = _canonical_record_payload(rec_worker1)
    forged_sig = hmac.new(attacker_key, payload, hashlib.sha256).hexdigest()
    rec_forged = dict(rec_worker1, signature=forged_sig)
    assert not verify_record_signature(
        rec_forged,
        candidate_id="cand-worker-001",
        target=rec_forged["target"],
        mission_id="mission-worker-test",
    )

    # 4.5 Secret leakage prevention: secret must not appear in exception strings
    try:
        with pytest.raises(ValueError) as exc_leak_test:
            resolve_verified_execution(
                None,
                validator_id="auth_bypass_probe",
                target="http://127.0.0.1:3000",
            )
        assert new_key not in str(exc_leak_test.value)
        assert old_key not in str(exc_leak_test.value)
    finally:
        monkeypatch.undo()


# ---------------------------------------------------------------------------
# Test 5 — End-to-end regression test suite (6 scenarios)
# ---------------------------------------------------------------------------
def test_audit_test5_end_to_end_regressions(audit_mission_state, monkeypatch):
    """Comprehensive test suite covering 6 end-to-end regression scenarios:
    1. Attempted confirmation with directly fabricated validator record (must fail).
    2. Attempted confirmation using valid record from another candidate or target (must fail).
    3. Attempted confirmation by tampering with a signed record (must fail).
    4. Attempted confirmation where validator execution started but did not complete successfully (must fail).
    5. Legitimate validation workflow:
       hypothesis generated -> sandbox_python test -> potential finding -> registered validator
       dispatched -> execution succeeds -> record signed with verified execution -> finding confirmed (must succeed).
    6. Multi-worker / restart simulation and key rotation grace period (must succeed).
    """
    target = "http://127.0.0.1:3000/rest/user/login"

    # --- Scenario 1: Attempted confirmation with directly fabricated validator record ---
    cand_1 = PotentialFinding(
        id="cand-reg-1",
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    audit_mission_state.potential_findings.append(cand_1)

    fabricated_record = {
        "validator_result_id": "vr-fab-reg1",
        "validator_id": "auth_bypass_probe",
        "target": target,
        "candidate_id": "cand-reg-1",
        "mission_id": audit_mission_state.mission_id,
        "run_id": audit_mission_state.run_id,
        "tool": "validator",
        "outcome": "CONFIRMED",
        "is_trusted": True,
        "server_generated": True,
        "signature": "fabricated_hex_signature_0123456789abcdef",
    }
    with pytest.raises(ValueError) as exc_s1:
        transition_validation_state(
            cand_1,
            STATE_CONFIRMED,
            reason="Fabricated record attempt",
            state=audit_mission_state,
            validator_record=fabricated_record,
        )
    assert "Confirmation denied" in str(exc_s1.value)
    assert cand_1.validation_state != STATE_CONFIRMED

    # --- Scenario 2: Attempted confirmation using valid record from another candidate or target ---
    cand_2a = PotentialFinding(
        id="cand-reg-2a",
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    cand_2b = PotentialFinding(
        id="cand-reg-2b",
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    audit_mission_state.potential_findings.extend([cand_2a, cand_2b])

    step_2a = MissionStep(
        id=702,
        tool="validator",
        description="Auth verification for 2a",
        status="done",
        output="Authentication bypass confirmed: JWT captured. FLAG{cand_2a_proven}",
        outcome={"returncode": 0},
    )
    audit_mission_state.steps.append(step_2a)
    r_2a = register_validator_result(
        audit_mission_state,
        validator_id="auth_bypass_probe",
        target=target,
        fact="Authentication bypass confirmed: JWT captured. FLAG{cand_2a_proven}",
        result_class="CONFIRMED",
        candidate_id="cand-reg-2a",
        evidence_refs=["step-702"],
    )
    assert r_2a.get("accepted") is True
    assert cand_2a.validation_state == STATE_CONFIRMED
    valid_record_2a = cand_2a.trusted_validator_record

    # Attempt cross-candidate reuse on cand_2b
    with pytest.raises(ValueError) as exc_s2:
        transition_validation_state(
            cand_2b,
            STATE_CONFIRMED,
            reason="Reusing 2a record on 2b",
            state=audit_mission_state,
            validator_record=valid_record_2a,
        )
    assert "Confirmation denied" in str(exc_s2.value)
    assert cand_2b.validation_state != STATE_CONFIRMED

    # --- Scenario 3: Attempted confirmation by tampering with a signed record ---
    cand_3 = PotentialFinding(
        id="cand-reg-3",
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    audit_mission_state.potential_findings.append(cand_3)
    tampered_record = dict(valid_record_2a, candidate_id="cand-reg-3", target="http://127.0.0.1:3000/tampered")
    assert not verify_record_signature(tampered_record, candidate_id="cand-reg-3", target="http://127.0.0.1:3000/tampered")
    with pytest.raises(ValueError) as exc_s3:
        transition_validation_state(
            cand_3,
            STATE_CONFIRMED,
            reason="Tampered target attempt",
            state=audit_mission_state,
            validator_record=tampered_record,
        )
    assert "Confirmation denied" in str(exc_s3.value)
    assert cand_3.validation_state != STATE_CONFIRMED

    # --- Scenario 4: Attempted confirmation where validator execution started but did not complete successfully ---
    cand_4 = PotentialFinding(
        id="cand-reg-4",
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    audit_mission_state.potential_findings.append(cand_4)
    emit_validator_lifecycle_event(
        audit_mission_state,
        "STARTED",
        validator_id="auth_bypass_probe",
        candidate_id="cand-reg-4",
        target=target,
    )

    timed_out_val_step = MissionStep(
        id=704,
        tool="validator",
        description="Started validator execution that timed out",
        status="done",
        outcome={"timed_out": True, "returncode": -9},
    )
    audit_mission_state.steps.append(timed_out_val_step)
    res_4 = register_validator_result(
        audit_mission_state,
        validator_id="auth_bypass_probe",
        target=target,
        fact="Timed out fact",
        result_class="CONFIRMED",
        candidate_id="cand-reg-4",
        evidence_refs=["step-704"],
    )
    assert res_4.get("accepted") is False
    assert cand_4.validation_state != STATE_CONFIRMED

    # --- Scenario 5: Legitimate validation workflow ---
    # 5a: Hypothesis from custom test script
    cand_5 = PotentialFinding(
        id="cand-reg-5",
        category="sql_injection",
        target="http://127.0.0.1:3000/rest/products/search",
        parameter="q",
        validation_state=STATE_VALIDATION_READY,
    )
    audit_mission_state.potential_findings.append(cand_5)

    # 5b: Transition to VALIDATING
    transition_validation_state(
        cand_5,
        STATE_VALIDATING,
        reason="Dispatching sqli_error_oracle",
        state=audit_mission_state,
    )
    assert cand_5.validation_state == STATE_VALIDATING

    # 5c: Registered validator executes successfully and produces proof
    step_5 = MissionStep(
        id=705,
        tool="local_http_fetch",
        description="SQL error oracle probe",
        status="done",
        output="SQLITE_ERROR: unrecognized token in /rest/products/search. FLAG{sqli_e2e_proven}",
        outcome={"returncode": 0},
    )
    audit_mission_state.steps.append(step_5)
    res_5 = register_validator_result(
        audit_mission_state,
        validator_id="sqli_error_oracle",
        target=cand_5.target,
        fact="SQL injection confirmed via SQLite error differential: FLAG{sqli_e2e_proven}",
        result_class="CONFIRMED",
        candidate_id=cand_5.id,
        evidence_refs=["step-705"],
        tool="local_http_fetch",
    )
    assert res_5.get("accepted") is True
    assert res_5.get("promoted") is True
    assert cand_5.validation_state == STATE_CONFIRMED
    assert cand_5.trusted_validator_record is not None
    findings_5 = synthesize_findings(audit_mission_state)
    assert any(f.candidate_id == cand_5.id and f.validation_status == "confirmed" for f in findings_5)

    # --- Scenario 6: Multi-worker / restart simulation and key rotation grace period ---
    shared_key_v1 = "aegiscore-multi-worker-secret-key-version-1-32chars"
    shared_key_v2 = "aegiscore-multi-worker-secret-key-version-2-32chars"

    # Worker 1 signs under key v1
    monkeypatch.setenv("AEGISCORE_RECORD_SECRET", shared_key_v1)
    cand_6 = PotentialFinding(
        id="cand-reg-6",
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    audit_mission_state.potential_findings.append(cand_6)
    step_6 = MissionStep(
        id=706,
        tool="validator",
        description="Auth verification on worker 1",
        status="done",
        output="Authentication bypass confirmed: JWT captured. FLAG{worker1_key1_proven}",
        outcome={"returncode": 0},
    )
    audit_mission_state.steps.append(step_6)
    r_6 = register_validator_result(
        audit_mission_state,
        validator_id="auth_bypass_probe",
        target=target,
        fact="Authentication bypass confirmed: JWT captured. FLAG{worker1_key1_proven}",
        result_class="CONFIRMED",
        candidate_id="cand-reg-6",
        evidence_refs=["step-706"],
    )
    assert r_6.get("accepted") is True
    record_v1 = cand_6.trusted_validator_record

    # Worker 2 / restarted process with rotated key v2 and previous key v1 in grace period
    monkeypatch.setenv("AEGISCORE_RECORD_SECRET", shared_key_v2)
    monkeypatch.setenv("AEGISCORE_PREVIOUS_RECORD_SECRETS", shared_key_v1)

    cand_6_reloaded = PotentialFinding(
        id="cand-reg-6",
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    transition_validation_state(
        cand_6_reloaded,
        STATE_CONFIRMED,
        reason="Confirmed via record signed before rotation",
        state=audit_mission_state,
        validator_record=record_v1,
    )
    assert cand_6_reloaded.validation_state == STATE_CONFIRMED
    assert cand_6_reloaded.trusted_validator_record == record_v1


# ===========================================================================
# HMAC Evidence-Binding Consistency Regression Tests (Tests A through E)
# ===========================================================================

def test_hmac_consistency_test_a_evidence_alias_mutation(audit_mission_state):
    """Test A: Evidence alias mutation
    1. Generate a legitimate signed validator record containing both evidence_ids and evidence_refs.
    2. Change only evidence_refs, leaving evidence_ids and the signature untouched.
    3. Verify that signature validation or the record-consumption boundary rejects the inconsistent record.
    Repeat with the reference list cleared and with an unrelated evidence ID substituted.
    """
    cand_id = "cand-alias-mut-a"
    target = "http://127.0.0.1:3000/rest/user/login"
    pf = PotentialFinding(
        id=cand_id,
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    audit_mission_state.potential_findings.append(pf)

    step = MissionStep(
        id=801,
        tool="validator",
        description="Auth token extraction",
        status="done",
        output="Authentication bypass confirmed: JWT captured. FLAG{alias_mut_proof}",
        outcome={"returncode": 0},
    )
    audit_mission_state.steps.append(step)

    # 1. Generate legitimate signed record containing both evidence_ids and evidence_refs
    res = register_validator_result(
        audit_mission_state,
        validator_id="auth_bypass_probe",
        target=target,
        fact="Authentication bypass confirmed: JWT captured. FLAG{alias_mut_proof}",
        result_class="CONFIRMED",
        candidate_id=cand_id,
        evidence_refs=["step-801"],
    )
    assert res.get("accepted") is True
    assert pf.validation_state == STATE_CONFIRMED
    rec = pf.trusted_validator_record
    assert rec is not None
    assert rec.get("evidence_ids") == ["step-801"]
    assert rec.get("evidence_refs") == ["step-801"]
    assert verify_record_signature(rec, candidate_id=cand_id, target=target) is True

    # 2. Change only evidence_refs, substituting an unrelated evidence ID
    rec_mut1 = dict(rec)
    rec_mut1["evidence_refs"] = ["step-999"]
    # evidence_ids and signature remain untouched
    assert rec_mut1["evidence_ids"] == ["step-801"]
    assert rec_mut1["signature"] == rec["signature"]

    # 3. Verify signature validation rejects the inconsistent record
    assert verify_record_signature(rec_mut1, candidate_id=cand_id, target=target) is False

    # 4. Verify record-consumption boundary (validate_transition) rejects it
    cand_mut1 = PotentialFinding(
        id=cand_id,
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    object.__setattr__(cand_mut1, "trusted_validator_record", rec_mut1)
    with pytest.raises(ValueError, match="contradictory evidence aliases|invalid signature"):
        validate_transition(STATE_VALIDATING, STATE_CONFIRMED, candidate=cand_mut1)

    # And transition_validation_state rejects it
    cand_mut1_fresh = PotentialFinding(
        id=cand_id,
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    with pytest.raises(ValueError, match="contradictory evidence aliases|invalid signature"):
        transition_validation_state(
            cand_mut1_fresh,
            STATE_CONFIRMED,
            state=audit_mission_state,
            validator_record=rec_mut1,
        )

    # Repeat with reference list cleared
    rec_mut2 = dict(rec)
    rec_mut2["evidence_refs"] = []
    assert rec_mut2["evidence_ids"] == ["step-801"]
    assert rec_mut2["signature"] == rec["signature"]

    assert verify_record_signature(rec_mut2, candidate_id=cand_id, target=target) is False
    cand_mut2 = PotentialFinding(
        id=cand_id,
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    object.__setattr__(cand_mut2, "trusted_validator_record", rec_mut2)
    with pytest.raises(ValueError, match="contradictory evidence aliases|invalid signature"):
        validate_transition(STATE_VALIDATING, STATE_CONFIRMED, candidate=cand_mut2)

    # Repeat with reference list set to None
    rec_mut3 = dict(rec)
    rec_mut3["evidence_refs"] = None
    assert verify_record_signature(rec_mut3, candidate_id=cand_id, target=target) is False


def test_hmac_consistency_test_b_differing_aliases_before_signing(audit_mission_state):
    """Test B: Evidence aliases differ before signing
    Construct a record with different evidence_ids and evidence_refs.
    Signing must reject it rather than silently selecting one field.
    """
    cand_id = "cand-diff-alias-b"
    target = "http://127.0.0.1:3000/rest/user/login"
    pf = PotentialFinding(
        id=cand_id,
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    audit_mission_state.potential_findings.append(pf)

    step1 = MissionStep(
        id=802,
        tool="validator",
        description="Auth step 1",
        status="done",
        output="Authentication bypass confirmed: JWT captured. FLAG{alias_b_1}",
        outcome={"returncode": 0},
    )
    step2 = MissionStep(
        id=803,
        tool="validator",
        description="Auth step 2",
        status="done",
        output="Authentication bypass confirmed: JWT captured. FLAG{alias_b_2}",
        outcome={"returncode": 0},
    )
    audit_mission_state.steps.extend([step1, step2])

    rec_differing = {
        "candidate_id": cand_id,
        "validator_id": "auth_bypass_probe",
        "target": target,
        "mission_id": audit_mission_state.mission_id,
        "run_id": audit_mission_state.run_id,
        "tool": "validator",
        "outcome": "CONFIRMED",
        "fact": "Authentication bypass confirmed: JWT captured. FLAG{alias_b_1}",
        "evidence_ids": ["step-802"],
        "evidence_refs": ["step-803"],
        "validator_result_id": "vr-diff-test",
    }

    # Signing must reject it with ValueError rather than silently selecting one field
    with pytest.raises(ValueError, match="contradictory evidence references"):
        sign_validator_record(rec_differing, state=audit_mission_state)

    # Even if an execution record is supplied directly, differing aliases must be refused
    exec_proof = resolve_verified_execution(
        audit_mission_state,
        validator_id="auth_bypass_probe",
        target=target,
        candidate_id=cand_id,
        fact="Authentication bypass confirmed: JWT captured. FLAG{alias_b_1}",
        evidence_refs=["step-802"],
    )
    with pytest.raises(ValueError, match="contradictory evidence references"):
        sign_validator_record(rec_differing, execution=exec_proof)


def test_hmac_consistency_test_c_execution_derived_references_sync(audit_mission_state):
    """Test C: Execution-derived references
    Verify that when sign_validator_record() obtains evidence IDs from
    VerifiedExecutionRecord, every compatibility alias is synchronized or removed.
    A freshly signed record must never contain an authoritative evidence-reference
    field that differs from the signed one.
    """
    cand_id = "cand-sync-c"
    target = "http://127.0.0.1:3000/rest/user/login"
    pf = PotentialFinding(
        id=cand_id,
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    audit_mission_state.potential_findings.append(pf)

    step = MissionStep(
        id=804,
        tool="validator",
        description="Auth verification step",
        status="done",
        output="Authentication bypass confirmed: JWT captured. FLAG{sync_proof_c}",
        outcome={"returncode": 0},
    )
    audit_mission_state.steps.append(step)

    exec_proof = resolve_verified_execution(
        audit_mission_state,
        validator_id="auth_bypass_probe",
        target=target,
        candidate_id=cand_id,
        fact="Authentication bypass confirmed: JWT captured. FLAG{sync_proof_c}",
        evidence_refs=["step-804"],
    )
    assert "step-804" in exec_proof.evidence_ids

    # Case 1: Sign from VerifiedExecutionRecord directly
    sig_1 = sign_validator_record(exec_proof)
    assert isinstance(sig_1, str) and len(sig_1) == 64

    # Case 2: Sign from a dict where aliases were not pre-populated
    rec_sparse = {
        "candidate_id": cand_id,
        "validator_id": "auth_bypass_probe",
        "target": target,
        "mission_id": audit_mission_state.mission_id,
        "run_id": audit_mission_state.run_id,
        "tool": "validator",
        "outcome": "CONFIRMED",
        "validator_result_id": "vr-sparse-c",
    }
    sig_2 = sign_validator_record(rec_sparse, execution=exec_proof)
    assert isinstance(sig_2, str) and len(sig_2) == 64

    # Both compatibility aliases must be synchronized to the exact execution evidence IDs
    assert rec_sparse.get("evidence_ids") == list(exec_proof.evidence_ids)
    assert rec_sparse.get("evidence_refs") == list(exec_proof.evidence_ids)
    assert rec_sparse["evidence_ids"] == rec_sparse["evidence_refs"]

    # Verify cryptographic binding accepts the synchronized record
    assert verify_record_signature(rec_sparse, candidate_id=cand_id, target=target) is True

    # Mutating either alias after synchronization breaks verification
    rec_sparse_mut = dict(rec_sparse)
    rec_sparse_mut["evidence_refs"] = ["step-804", "step-999"]
    assert verify_record_signature(rec_sparse_mut, candidate_id=cand_id, target=target) is False


def test_hmac_consistency_test_d_outcome_aliases_mismatch(audit_mission_state):
    """Test D: Outcome aliases
    Modify result_class without modifying the signed outcome, and test the reverse.
    Reject inconsistent records wherever both fields are supported.
    """
    cand_id = "cand-outcome-d"
    target = "http://127.0.0.1:3000/rest/user/login"
    pf = PotentialFinding(
        id=cand_id,
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    audit_mission_state.potential_findings.append(pf)

    step = MissionStep(
        id=805,
        tool="validator",
        description="Auth validation for outcome alias testing",
        status="done",
        output="Authentication bypass confirmed: JWT captured. FLAG{outcome_alias_proof}",
        outcome={"returncode": 0},
    )
    audit_mission_state.steps.append(step)

    res = register_validator_result(
        audit_mission_state,
        validator_id="auth_bypass_probe",
        target=target,
        fact="Authentication bypass confirmed: JWT captured. FLAG{outcome_alias_proof}",
        result_class="CONFIRMED",
        candidate_id=cand_id,
        evidence_refs=["step-805"],
    )
    assert res.get("accepted") is True
    rec_legit = pf.trusted_validator_record
    assert rec_legit is not None
    assert rec_legit["outcome"] == "CONFIRMED"
    assert rec_legit["result_class"] == "CONFIRMED"
    assert verify_record_signature(rec_legit, candidate_id=cand_id, target=target) is True

    # D1: Modify result_class to REFUTED, leaving signed outcome="CONFIRMED" untouched
    rec_d1 = dict(rec_legit)
    rec_d1["result_class"] = "REFUTED"
    assert rec_d1["outcome"] == "CONFIRMED"
    assert verify_record_signature(rec_d1, candidate_id=cand_id, target=target) is False

    cand_d1 = PotentialFinding(
        id=cand_id,
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    object.__setattr__(cand_d1, "trusted_validator_record", rec_d1)
    with pytest.raises(ValueError, match="contradictory outcome aliases|invalid signature"):
        validate_transition(STATE_VALIDATING, STATE_CONFIRMED, candidate=cand_d1)

    cand_d1_fresh = PotentialFinding(
        id=cand_id,
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    with pytest.raises(ValueError, match="contradictory outcome aliases|invalid signature"):
        transition_validation_state(
            cand_d1_fresh,
            STATE_CONFIRMED,
            state=audit_mission_state,
            validator_record=rec_d1,
        )

    # D2: Modify outcome to REFUTED, leaving result_class="CONFIRMED" untouched
    rec_d2 = dict(rec_legit)
    rec_d2["outcome"] = "REFUTED"
    assert rec_d2["result_class"] == "CONFIRMED"
    assert verify_record_signature(rec_d2, candidate_id=cand_id, target=target) is False

    cand_d2 = PotentialFinding(
        id=cand_id,
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    object.__setattr__(cand_d2, "trusted_validator_record", rec_d2)
    with pytest.raises(ValueError, match="contradictory outcome aliases|invalid signature"):
        validate_transition(STATE_VALIDATING, STATE_CONFIRMED, candidate=cand_d2)

    # D3: Reject differing outcome aliases before signing
    rec_d3 = {
        "candidate_id": cand_id,
        "validator_id": "auth_bypass_probe",
        "target": target,
        "mission_id": audit_mission_state.mission_id,
        "run_id": audit_mission_state.run_id,
        "tool": "validator",
        "outcome": "CONFIRMED",
        "result_class": "REFUTED",
        "validator_result_id": "vr-d3",
    }
    with pytest.raises(ValueError, match="contradictory outcome aliases"):
        sign_validator_record(rec_d3, state=audit_mission_state)


def test_hmac_consistency_test_e_case_sensitive_target_paths(audit_mission_state):
    """Test E: Case-sensitive target paths
    Verify that target binding does not treat different case-sensitive paths as equivalent.
    """
    target_lower = "http://127.0.0.1:3000/rest/user/login"
    target_upper = "http://127.0.0.1:3000/rest/User/Login"
    target_allcaps = "http://127.0.0.1:3000/REST/USER/LOGIN"

    cand_lower = PotentialFinding(
        id="cand-case-lower",
        category="web_authentication",
        target=target_lower,
        validation_state=STATE_VALIDATING,
    )
    audit_mission_state.potential_findings.append(cand_lower)

    step = MissionStep(
        id=806,
        tool="validator",
        description="Auth path case sensitivity test",
        status="done",
        output="Authentication bypass confirmed on /rest/user/login. FLAG{case_path_proof}",
        outcome={"returncode": 0},
    )
    audit_mission_state.steps.append(step)

    res = register_validator_result(
        audit_mission_state,
        validator_id="auth_bypass_probe",
        target=target_lower,
        fact="Authentication bypass confirmed on /rest/user/login. FLAG{case_path_proof}",
        result_class="CONFIRMED",
        candidate_id="cand-case-lower",
        evidence_refs=["step-806"],
    )
    assert res.get("accepted") is True
    rec = cand_lower.trusted_validator_record
    assert rec is not None

    # Exact matching path succeeds
    assert verify_record_signature(rec, candidate_id="cand-case-lower", target=target_lower) is True

    # E1: Different case-sensitive paths fail signature verification
    assert verify_record_signature(rec, candidate_id="cand-case-lower", target=target_upper) is False
    assert verify_record_signature(rec, candidate_id="cand-case-lower", target=target_allcaps) is False

    # E2: Transitioning a candidate with different case-sensitive path target fails
    cand_upper = PotentialFinding(
        id="cand-case-upper",
        category="web_authentication",
        target=target_upper,
        validation_state=STATE_VALIDATING,
    )
    audit_mission_state.potential_findings.append(cand_upper)

    with pytest.raises(ValueError, match="target.*mismatch|does not match|invalid signature"):
        transition_validation_state(
            cand_upper,
            STATE_CONFIRMED,
            state=audit_mission_state,
            validator_record=rec,
        )

    # E3: Modifying record's target path invalidates HMAC signature
    rec_tampered = dict(rec)
    rec_tampered["target"] = target_upper
    assert verify_record_signature(rec_tampered, candidate_id="cand-case-upper", target=target_upper) is False

    # E4: Scheme and host remain case-insensitive as per RFC 3986
    target_scheme_host_upper = "HTTP://127.0.0.1:3000/rest/user/login"
    assert verify_record_signature(rec, candidate_id="cand-case-lower", target=target_scheme_host_upper) is True


# ===========================================================================
# Post-HMAC Remediation Verification Tests (Points 1 - 5)
# ===========================================================================

def test_post_remediation_point1_url_distinct_paths_and_trailing_slash(audit_mission_state):
    """Point 1: URL normalization preserves distinct paths, including /login vs /login/,
    and signatures and target-scope checks use consistent semantics.
    """
    from app.core.exec_gate import TargetScope
    from app.nexus.validation import _normalize_target_url

    # 1. Distinct paths preservation
    norm_login = _normalize_target_url("http://127.0.0.1:3000/login")
    norm_login_slash = _normalize_target_url("http://127.0.0.1:3000/login/")
    assert norm_login == "http://127.0.0.1:3000/login"
    assert norm_login_slash == "http://127.0.0.1:3000/login/"
    assert norm_login != norm_login_slash

    # 2. Bare authority root normalization consistency
    norm_root = _normalize_target_url("http://127.0.0.1:3000")
    norm_root_slash = _normalize_target_url("http://127.0.0.1:3000/")
    assert norm_root == "http://127.0.0.1:3000"
    assert norm_root_slash == "http://127.0.0.1:3000"
    assert norm_root == norm_root_slash

    # 3. Signature verification across distinct paths
    cand = PotentialFinding(
        id="cand-url-slash-1",
        category="web_authentication",
        target="http://127.0.0.1:3000/login",
        validation_state=STATE_VALIDATING,
    )
    audit_mission_state.potential_findings.append(cand)
    step = MissionStep(
        id=901,
        tool="validator",
        description="Auth trailing slash test",
        status="done",
        output="Authentication bypass confirmed. FLAG{trailing_slash_distinction}",
        outcome={"returncode": 0},
        target="http://127.0.0.1:3000/login",
        candidate_id="cand-url-slash-1",
    )
    audit_mission_state.steps.append(step)

    res = register_validator_result(
        audit_mission_state,
        validator_id="auth_bypass_probe",
        target="http://127.0.0.1:3000/login",
        fact="Authentication bypass confirmed. FLAG{trailing_slash_distinction}",
        result_class="CONFIRMED",
        candidate_id="cand-url-slash-1",
        evidence_refs=["step-901"],
    )
    assert res.get("accepted") is True
    rec = cand.trusted_validator_record
    assert rec is not None

    # Matches /login exactly
    assert verify_record_signature(rec, candidate_id="cand-url-slash-1", target="http://127.0.0.1:3000/login") is True
    # Rejects /login/ (distinct path)
    assert verify_record_signature(rec, candidate_id="cand-url-slash-1", target="http://127.0.0.1:3000/login/") is False

    # 4. Target scope check semantic consistency with TargetScope
    audit_mission_state.target_scope = TargetScope.from_target("http://127.0.0.1:3000")
    # Scope covers 127.0.0.1:3000
    assert audit_mission_state.target_scope.contains("127.0.0.1") is True
    # Scope does not cover external unauthorized domain
    assert audit_mission_state.target_scope.contains("unauthorized-external.com") is False


def test_post_remediation_point2_no_self_test_or_mission_field_bypass(audit_mission_state):
    """Point 2: resolve_verified_execution() cannot issue a trusted execution record
    through self-test identifiers or mission-controlled fields without a real completed execution.
    """
    for bad_goal, bad_mid in [
        ("Synthetic validator self-test", "mission-normal"),
        ("Normal Pentest", "test-m"),
        ("Normal Pentest", "self-test"),
        ("Synthetic validator self-test", "test-m"),
    ]:
        state = MissionState(
            mission_id=bad_mid,
            run_id="run-123",
            goal=bad_goal,
            target="http://127.0.0.1:3000",
        )
        cand = PotentialFinding(
            id="cand-self-test-bypass",
            category="web_authentication",
            target="http://127.0.0.1:3000/rest/user/login",
            validation_state=STATE_VALIDATING,
        )
        state.potential_findings = [cand]

        # No completed step, no evidence items in state
        with pytest.raises(ValueError, match="real execution record could not be independently verified"):
            resolve_verified_execution(
                state,
                validator_id="auth_bypass_probe",
                target="http://127.0.0.1:3000/rest/user/login",
                candidate_id="cand-self-test-bypass",
                fact="Authentication bypass confirmed. FLAG{fake_flag}",
                result_class="CONFIRMED",
            )

        # register_validator_result must also refuse confirmation
        res = register_validator_result(
            state,
            validator_id="auth_bypass_probe",
            target="http://127.0.0.1:3000/rest/user/login",
            fact="Authentication bypass confirmed. FLAG{fake_flag}",
            result_class="CONFIRMED",
            candidate_id="cand-self-test-bypass",
        )
        assert res.get("accepted") is False
        assert "No execution provenance found" in res.get("reason", "")
        assert cand.validation_state != STATE_CONFIRMED


def test_post_remediation_point3_empty_or_unproven_execution_output_rejected(audit_mission_state):
    """Point 3: Empty execution output, whitespace, or generic unproven output cannot
    satisfy confirmation without independent, validator-specific proof.
    """
    cand_id = "cand-empty-out"
    target = "http://127.0.0.1:3000/rest/user/login"
    cand = PotentialFinding(
        id=cand_id,
        category="web_authentication",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    audit_mission_state.potential_findings.append(cand)

    # Test cases: empty, whitespace, generic HTML 200, None output
    unproven_outputs = [
        "",
        "   \n\t  ",
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body>Welcome</body></html>",
        "Connection successful to server",
        None,
    ]

    for idx, out in enumerate(unproven_outputs):
        step_id = 910 + idx
        step = MissionStep(
            id=step_id,
            tool="validator",
            description=f"Unproven step {step_id}",
            status="done",
            output=out,
            outcome={"returncode": 0},
            target=target,
            candidate_id=cand_id,
        )
        audit_mission_state.steps = [step]

        # 1. Direct resolve_verified_execution must reject
        with pytest.raises(ValueError, match="real execution record could not be independently verified"):
            resolve_verified_execution(
                audit_mission_state,
                validator_id="auth_bypass_probe",
                target=target,
                candidate_id=cand_id,
                fact="Authentication bypass probe completed",
                result_class="CONFIRMED",
            )

        # 2. register_validator_result must reject
        res = register_validator_result(
            audit_mission_state,
            validator_id="auth_bypass_probe",
            target=target,
            fact=out or "Empty output",
            result_class="CONFIRMED",
            candidate_id=cand_id,
            evidence_refs=[f"step-{step_id}"],
        )
        assert res.get("accepted") is False
        assert cand.validation_state != STATE_CONFIRMED


def test_post_remediation_point4_evidence_refs_cannot_override_mismatches(audit_mission_state):
    """Point 4: Evidence references can never override candidate, target, mission,
    or execution mismatches.
    """
    legit_target = "http://127.0.0.1:3000/rest/user/login"
    legit_cand_id = "cand-legit-001"

    # Step for legit target and legit candidate
    step = MissionStep(
        id=920,
        tool="validator",
        description="Legit auth step",
        status="done",
        output="Authentication bypass confirmed on /rest/user/login. FLAG{legit_proof_123}",
        outcome={"returncode": 0},
        target=legit_target,
        candidate_id=legit_cand_id,
    )
    audit_mission_state.steps = [step]

    cand_mismatch_target = PotentialFinding(
        id="cand-mismatch-target",
        category="web_authentication",
        target="http://127.0.0.1:3000/rest/admin/settings",
        validation_state=STATE_VALIDATING,
    )
    cand_mismatch_id = PotentialFinding(
        id="cand-mismatch-id-999",
        category="web_authentication",
        target=legit_target,
        validation_state=STATE_VALIDATING,
    )
    audit_mission_state.potential_findings.extend([cand_mismatch_target, cand_mismatch_id])

    # 4A. Target Mismatch: evidence_refs points to step-920, but target requested is different
    with pytest.raises(ValueError, match="real execution record could not be independently verified|does not match"):
        resolve_verified_execution(
            audit_mission_state,
            validator_id="auth_bypass_probe",
            target="http://127.0.0.1:3000/rest/admin/settings",
            candidate_id="cand-mismatch-target",
            fact="Authentication bypass confirmed. FLAG{legit_proof_123}",
            result_class="CONFIRMED",
            evidence_refs=["step-920"],
        )

    # 4B. Candidate Mismatch: evidence_refs points to step-920, but candidate_id is different
    with pytest.raises(ValueError, match="real execution record could not be independently verified"):
        resolve_verified_execution(
            audit_mission_state,
            validator_id="auth_bypass_probe",
            target=legit_target,
            candidate_id="cand-mismatch-id-999",
            fact="Authentication bypass confirmed. FLAG{legit_proof_123}",
            result_class="CONFIRMED",
            evidence_refs=["step-920"],
        )

    # 4C. Execution ID Mismatch: requested execution_id does not match step
    with pytest.raises(ValueError, match="real execution record could not be independently verified|execution ID mismatch"):
        resolve_verified_execution(
            audit_mission_state,
            validator_id="auth_bypass_probe",
            target=legit_target,
            candidate_id=legit_cand_id,
            fact="Authentication bypass confirmed. FLAG{legit_proof_123}",
            result_class="CONFIRMED",
            evidence_refs=["step-920"],
            execution_id="step-9999",
        )

    # 4D. Mission Mismatch with EvidenceItem
    evidence_diff_mission = EvidenceItem(
        id="ev-diff-mission-1",
        source_tool="validator",
        validator_id="auth_bypass_probe",
        target=legit_target,
        observation="Authentication bypass confirmed. FLAG{legit_proof_123}",
        normalized_fact="Authentication bypass confirmed. FLAG{legit_proof_123}",
        request_url=legit_target,
        candidate_id=legit_cand_id,
        mission_id="other-mission-uuid",
    )
    audit_mission_state.evidence_items = [evidence_diff_mission]
    audit_mission_state.steps = []  # Clear steps so it relies on evidence_items

    with pytest.raises(ValueError, match="real execution record could not be independently verified"):
        resolve_verified_execution(
            audit_mission_state,
            validator_id="auth_bypass_probe",
            target=legit_target,
            candidate_id=legit_cand_id,
            fact="Authentication bypass confirmed. FLAG{legit_proof_123}",
            result_class="CONFIRMED",
            evidence_refs=["ev-diff-mission-1"],
        )


def test_post_remediation_point5_genuine_validator_confirms_successfully(audit_mission_state):
    """Point 5: Genuine registered validators can still confirm genuine findings cleanly,
    while preserving autonomous pentesting (sandbox_python).
    """
    cand_id = "cand-genuine-sqli-01"
    target = "http://127.0.0.1:3000/rest/products/search"
    pf = PotentialFinding(
        id=cand_id,
        category="sql_injection",
        target=target,
        validation_state=STATE_VALIDATING,
    )
    audit_mission_state.potential_findings.append(pf)

    # 1. Authentic pentesting step with genuine validator execution
    exec_step = MissionStep(
        id=930,
        tool="validator",
        description="Genuine SQLi step",
        status="done",
        output="SQL error oracle confirmed SQL injection on /rest/products/search. FLAG{sqli_genuine_flag_999}",
        outcome={"returncode": 0},
        target=target,
        candidate_id=cand_id,
    )
    audit_mission_state.steps.append(exec_step)

    # 2. Register validator result with proof-grade evidence
    res = register_validator_result(
        audit_mission_state,
        validator_id="sqli_error_oracle",
        target=target,
        fact="SQL error oracle confirmed SQL injection on /rest/products/search. FLAG{sqli_genuine_flag_999}",
        evidence_refs=["step-930"],
        result_class="CONFIRMED",
        candidate_id=cand_id,
    )
    assert res.get("accepted") is True
    assert pf.validation_state == STATE_CONFIRMED
    assert pf.trusted_validator_record is not None
    assert verify_record_signature(pf.trusted_validator_record, candidate_id=cand_id, target=target) is True

    # 3. Finding synthesis verifies genuine confirmed finding
    findings = synthesize_findings(audit_mission_state)
    confirmed = [f for f in findings if f.validation_status == "confirmed"]
    assert len(confirmed) == 1
    assert confirmed[0].candidate_id == cand_id
    assert confirmed[0].validator_id == "sqli_error_oracle"

    # 4. Sandboxed python execution is preserved as autonomous tool but cannot sign directly
    with pytest.raises(ValueError, match="untrusted execution primitive"):
        resolve_verified_execution(
            audit_mission_state,
            validator_id="sqli_error_oracle",
            target=target,
            candidate_id=cand_id,
            tool="sandbox_python",
            fact="SQL error oracle confirmed SQL injection. FLAG{sqli_genuine_flag_999}",
            result_class="CONFIRMED",
            evidence_refs=["step-930"],
        )


