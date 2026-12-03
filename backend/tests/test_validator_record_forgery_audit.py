"""Tests for AegisCore Trusted Validator Record Forgery Audit.

Verifies all 6 investigation areas required by the security audit:
1. Forged record dict with is_trusted=True cannot confirm without validator execution.
2. Direct invocation of register_validator_result() without execution provenance is rejected.
3. Record binding mismatches (candidate_id, target, mission_id) are strictly rejected.
4. Record mutation and in-place tampering invalidate HMAC signature and are rejected.
5. Alternative confirmation routes (constructor, setter, synthesis fallback) cannot forge confirmed findings.
6. Genuine validation through registered validators with real execution evidence confirms cleanly.
"""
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
)
from app.nexus.synthesis import synthesize_findings


@pytest.fixture
def audit_state():
    return MissionState(
        mission_id="mission-audit-2026",
        run_id="run-audit-001",
        goal="Audit trusted validator record forgery",
        target="http://127.0.0.1:3000",
    )


# ---------------------------------------------------------------------------
# Investigation 1: Forge a trusted record dictionary
# ---------------------------------------------------------------------------
def test_investigation_1_forged_record_dict_rejected():
    """A caller constructing a dict with is_trusted=True and a registered validator_id
    cannot transition a candidate to CONFIRMED without genuine execution/signature."""
    pf = PotentialFinding(
        id="cand-forged-01",
        category="web_authentication",
        target="http://127.0.0.1:3000/rest/user/login",
        validation_state=STATE_VALIDATING,
    )
    forged_dict = {
        "candidate_id": pf.id,
        "validator_id": "auth_bypass_probe",
        "outcome": "CONFIRMED",
        "is_trusted": True,
        "tool": "validator",
    }
    # Direct transition with forged record must raise ValueError
    with pytest.raises(ValueError) as excinfo:
        transition_validation_state(
            pf, STATE_CONFIRMED, reason="Caller forged claim", validator_record=forged_dict
        )
    assert "Confirmation denied" in str(excinfo.value)
    assert "invalid signature" in str(excinfo.value) or "authentic" in str(excinfo.value)
    assert pf.validation_state != STATE_CONFIRMED

    # Direct attachment to trusted_validator_record must also fail signature validation
    with pytest.raises(ValueError) as excinfo2:
        pf.trusted_validator_record = forged_dict
    assert "Cannot attach invalid, unsigned, or mismatched validator record" in str(excinfo2.value)


# ---------------------------------------------------------------------------
# Investigation 2: Call registration function directly without execution provenance
# ---------------------------------------------------------------------------
def test_investigation_2_direct_registration_without_provenance_rejected(audit_state):
    """Attempt to invoke register_validator_result() directly with a registered validator
    but fabricated evidence and no corresponding execution record is rejected."""
    # State has no steps, no evidence items, no lifecycle events
    assert len(audit_state.steps) == 0
    assert len(audit_state.evidence_items) == 0

    res = register_validator_result(
        audit_state,
        validator_id="auth_bypass_probe",
        target="http://127.0.0.1:3000/rest/user/login",
        fact="authentication bypass confirmed by differential response",
        result_class="CONFIRMED",
        tool="validator",
    )
    assert res.get("accepted") is False, "Direct registration without execution provenance must be rejected"
    assert "No execution provenance found" in res.get("reason", "")
    assert len(audit_state.validator_results or []) == 0


# ---------------------------------------------------------------------------
# Investigation 3: Record binding mismatches (candidate, target, mission)
# ---------------------------------------------------------------------------
def test_investigation_3_record_binding_mismatches_rejected(audit_state):
    """A validly signed record for Candidate A cannot be reused on Candidate B or wrong target/mission."""
    # Create legitimate record for candidate A
    cand_a_id = "cand-auth-a"
    cand_a_target = "http://127.0.0.1:3000/rest/user/login"
    rec_a = {
        "candidate_id": cand_a_id,
        "validator_id": "auth_bypass_probe",
        "validator_result_id": "vr-auth-001",
        "mission_id": audit_state.mission_id,
        "run_id": audit_state.run_id,
        "outcome": "CONFIRMED",
        "target": cand_a_target,
        "tool": "validator",
        "is_trusted": True,
    }
    step_a = MissionStep(
        id=100,
        tool="validator",
        description="Candidate A validation probe",
        status="done",
        output="Authentication bypass confirmed: JWT captured. FLAG{auth_a}",
        outcome={"returncode": 0},
    )
    audit_state.steps.append(step_a)
    sign_validator_record(rec_a, state=audit_state)
    assert verify_record_signature(rec_a, candidate_id=cand_a_id, target=cand_a_target, mission_id=audit_state.mission_id)

    # 3a. Candidate ID mismatch: attach record A to Candidate B
    pf_b = PotentialFinding(
        id="cand-sqli-b",
        category="sql_injection",
        target="http://127.0.0.1:3000/rest/products/search",
        validation_state=STATE_VALIDATING,
    )
    with pytest.raises(ValueError) as exc_cand:
        transition_validation_state(
            pf_b, STATE_CONFIRMED, reason="Cross-candidate substitution", state=audit_state, validator_record=rec_a
        )
    assert "mismatched candidate" in str(exc_cand.value) or "invalid signature" in str(exc_cand.value)
    assert pf_b.validation_state != STATE_CONFIRMED

    # 3b. Target URL mismatch: same candidate ID, different target
    pf_a_wrong_target = PotentialFinding(
        id=cand_a_id,
        category="web_authentication",
        target="http://127.0.0.1:3000/admin/settings",
        validation_state=STATE_VALIDATING,
    )
    with pytest.raises(ValueError) as exc_target:
        transition_validation_state(
            pf_a_wrong_target, STATE_CONFIRMED, reason="Target mismatch", state=audit_state, validator_record=rec_a
        )
    assert "mismatched candidate/target" in str(exc_target.value) or "invalid signature" in str(exc_target.value)

    # 3c. Mission ID mismatch: replayed record from another mission
    foreign_state = MissionState(
        mission_id="mission-foreign-999",
        target="http://127.0.0.1:3000",
        goal="Different mission",
    )
    pf_foreign = PotentialFinding(
        id=cand_a_id,
        category="web_authentication",
        target=cand_a_target,
        validation_state=STATE_VALIDATING,
    )
    with pytest.raises(ValueError) as exc_mission:
        transition_validation_state(
            pf_foreign, STATE_CONFIRMED, reason="Cross-mission replay", state=foreign_state, validator_record=rec_a
        )
    assert "mismatched candidate/target/mission binding" in str(exc_mission.value) or "invalid signature" in str(exc_mission.value)


# ---------------------------------------------------------------------------
# Investigation 4: Record mutation and in-place tampering
# ---------------------------------------------------------------------------
def test_investigation_4_record_mutation_and_tampering_rejected(audit_state):
    """Mutating any field in a signed record invalidates its signature."""
    rec = {
        "candidate_id": "cand-tamper-01",
        "validator_id": "auth_bypass_probe",
        "validator_result_id": "vr-tamper-001",
        "mission_id": audit_state.mission_id,
        "run_id": audit_state.run_id,
        "outcome": "CONFIRMED",
        "target": "http://127.0.0.1:3000/rest/user/login",
        "tool": "validator",
        "is_trusted": True,
        "server_generated": True,
    }
    step_tamper = MissionStep(
        id=200,
        tool="validator",
        description="Tamper probe execution",
        status="done",
        output="Authentication bypass confirmed: JWT captured. FLAG{tamper_proof}",
        outcome={"returncode": 0},
    )
    audit_state.steps.append(step_tamper)
    sign_validator_record(rec, state=audit_state)
    assert verify_record_signature(rec, candidate_id=rec["candidate_id"], target=rec["target"])

    # 4a: Tamper with outcome
    rec_tampered_outcome = dict(rec)
    rec_tampered_outcome["outcome"] = "REFUTED"
    assert not verify_record_signature(rec_tampered_outcome)

    # 4b: Tamper with target
    rec_tampered_target = dict(rec)
    rec_tampered_target["target"] = "http://127.0.0.1:3000/admin"
    assert not verify_record_signature(rec_tampered_target)

    # 4c: Tamper with validator_id
    rec_tampered_val = dict(rec)
    rec_tampered_val["validator_id"] = "sqli_error_oracle"
    assert not verify_record_signature(rec_tampered_val)


# ---------------------------------------------------------------------------
# Investigation 5: Alternative confirmation routes (constructor & synthesis fallback)
# ---------------------------------------------------------------------------
def test_investigation_5_alternative_confirmation_routes_rejected(audit_state):
    """Constructors, direct Finding objects, and synthesis fallback demote unverified findings."""
    # 5a: PotentialFinding initialized with CONFIRMED without valid record is demoted to UNTESTED
    pf_ctor = PotentialFinding(
        id="cand-ctor-unbacked",
        category="web_authentication",
        target="http://127.0.0.1:3000/login",
        validation_state=STATE_CONFIRMED,
    )
    assert pf_ctor.validation_state == "UNTESTED", "Unbacked CONFIRMED in constructor must be demoted to UNTESTED"

    # 5b: Synthesis fallback with empty validator_results demotes findings claiming confirmed
    fake_finding = Finding(
        id="f-fake-confirmed",
        candidate_id="cand-fake",
        title="Fabricated finding",
        category="vulnerability",
        affected_asset="http://127.0.0.1:3000/login",
        severity="high",
        validation_status="confirmed",
        finding_status="confirmed",
        validator_id="auth_bypass_probe",
    )
    audit_state.findings = [fake_finding]
    audit_state.validator_results = []
    audit_state.evidence_items = []

    synthesized = synthesize_findings(audit_state)
    assert len(synthesized) >= 1
    f_res = synthesized[0]
    assert f_res.validation_status == "suspected", "Synthesis must demote finding without verified validator result"
    assert f_res.validator_id == ""


# ---------------------------------------------------------------------------
# Investigation 6: Genuine validation confirms cleanly
# ---------------------------------------------------------------------------
def test_investigation_6_genuine_validation_confirms_cleanly(audit_state):
    """A legitimate registered validator with real execution step and proof evidence
    successfully registers a signed record and confirms finding."""
    cand_id = "cand-genuine-auth"
    cand_target = "http://127.0.0.1:3000/rest/user/login"
    pf = PotentialFinding(
        id=cand_id,
        category="web_authentication",
        target=cand_target,
        validation_state=STATE_VALIDATING,
    )
    audit_state.potential_findings.append(pf)

    # Real execution step in state
    step = MissionStep(
        id=10,
        tool="validator",
        command="auth_bypass_probe --check",
        description="validation probe",
        status="done",
    )
    audit_state.steps.append(step)

    fact = "authentication bypass confirmed by differential response via local_http_fetch"
    audit_state.evidence_items = [
        EvidenceItem(
            id="e-auth-10",
            source_tool="validator",
            target="http://127.0.0.1:3000",
            observation=fact,
            normalized_fact=fact,
            references=["step-10"],
            sources=["validator"],
            request_url=cand_target,
            candidate_id=cand_id,
        )
    ]

    # Register genuine result
    reg_res = register_validator_result(
        audit_state,
        validator_id="auth_bypass_probe",
        target=cand_target,
        fact=fact,
        evidence_refs=["step-10"],
        result_class="CONFIRMED",
        candidate_id=cand_id,
        tool="validator",
    )
    assert reg_res.get("accepted") is True
    assert reg_res.get("promoted") is True
    record = reg_res["record"]
    assert record.get("signature") is not None
    assert verify_record_signature(record, candidate_id=cand_id, target=cand_target, mission_id=audit_state.mission_id)

    # Candidate successfully transitioned
    assert pf.validation_state == STATE_CONFIRMED
    assert pf.trusted_validator_record is not None
    assert pf.validator_result_id == record["validator_result_id"]

    # Synthesis produces confirmed finding with validator provenance
    findings = synthesize_findings(audit_state)
    f_conf = next((f for f in findings if f.candidate_id == cand_id), None)
    assert f_conf is not None
    assert f_conf.validation_status == "confirmed"
    assert f_conf.finding_status == "confirmed"
    assert f_conf.validator_id == "auth_bypass_probe"
