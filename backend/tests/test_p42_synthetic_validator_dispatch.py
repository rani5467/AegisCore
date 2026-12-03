"""
P42 Synthetic Validator Dispatch Integration Test.

Proves:
hypothesis created
→ validator invoked
→ result recorded
→ state transitions correctly
→ confirmed or rejected finding produced.

This test fails if validator dispatch or candidate key tracking is disconnected.
"""
import pytest
from app.nexus.models import MissionState, EvidenceItem
from app.nexus.validation import (
    update_potential_findings,
    pending_validation_candidates,
    confirmed_vulnerability,
)
from app.nexus.synthesis import synthesize_findings
from app.nexus.planner import (
    Planner,
    _pending_validation,
    _candidate_key_of_step,
    _apply_chain_control,
)


@pytest.mark.asyncio
async def test_synthetic_validator_dispatch_confirmed_finding():
    # 1. Construct MissionState
    state = MissionState(
        mission_id="test-synthetic-dispatch-001",
        target="http://127.0.0.1:3000",
        goal="Assess authentication vulnerability",
    )

    # 2. Add supporting evidence item with observation and normalized_fact
    ev_item = EvidenceItem(
        id="e1",
        source_tool="local_http_fetch",
        target="http://127.0.0.1:3000/rest/user/login",
        endpoint="/rest/user/login",
        observation="authentication bypass confirmed on /rest/user/login discovered",
        normalized_fact="authentication bypass confirmed on /rest/user/login discovered",
        confidence=0.8,
    )
    state.evidence_items.append(ev_item)

    state.surfaces["auth|127.0.0.1:3000/rest/user/login"] = {
        "value_class": "auth",
        "path": "rest/user/login",
        "host": "127.0.0.1:3000",
        "evidence_refs": ["e1"],
    }
    state.application_facts["e1"] = {"endpoints": [{"path": "/rest/user/login"}]}

    # 3. Hypothesis created
    update_potential_findings(state)
    assert len(state.potential_findings) >= 1, "Hypothesis must be generated"
    pf = next(c for c in state.potential_findings if c.category == "web_authentication")
    assert pf.validation_state in ("OPEN", "VALIDATION_READY", "UNTESTED", "CANDIDATE")


    # 4. Queue insertion / Pending candidate validation step generated
    pending = pending_validation_candidates(state)
    assert len(pending) >= 1, "Pending candidate must be present in validation queue"

    pv = _pending_validation(state)
    assert pv is not None, "Pending validation step must be generated"

    # 5. Candidate key of step resolution
    pf_key = _candidate_key_of_step(state, pv)
    assert pf_key is not None, f"Candidate key must resolve from step description '{pv.description}'"
    assert pf_key == f"{pf.category}|{pf.target}"

    # 6. Simulate step execution with proof-grade validator output
    pv.output = "authentication bypass confirmed - JWT token issued"
    pv.outcome = {"success": True, "status_code": 200}

    planner = Planner()
    n_before = len(state.evidence_items)
    vc_event = _apply_chain_control(planner, state, pf_key, pv, n_before, 0.1)

    # 7. Assertions proving complete validator dispatch pipeline
    assert vc_event is not None, "Chain control must process the candidate step"
    assert state.validator_invocations_count >= 1, "state.validator_invocations_count must be incremented"
    assert len(state.validator_results) >= 1, "Validator result must be recorded in state.validator_results"
    
    registered_res = state.validator_results[0]
    assert registered_res["validator_id"] == "auth_bypass_probe"
    assert registered_res["result_class"] == "CONFIRMED"

    # 8. Run synthesis to reconcile registered validator results with findings
    synthesize_findings(state)

    # 9. State transition verification
    assert pf.validation_state == "CONFIRMED"
    assert state.hypotheses_confirmed_count >= 1
    
    # 10. Verify finding was produced and promoted to confirmed
    confirmed_f = confirmed_vulnerability(state)
    assert confirmed_f is not None, f"A confirmed vulnerability finding must be produced. Findings: {state.findings}"
    assert confirmed_f.validator_id == "auth_bypass_probe"
    assert confirmed_f.validation_status == "confirmed"


@pytest.mark.asyncio
async def test_synthetic_validator_dispatch_rejected_finding():
    # 1. Construct MissionState
    state = MissionState(
        mission_id="test-synthetic-dispatch-002",
        target="http://127.0.0.1:3000",
        goal="Assess file access vulnerability",
    )

    # 2. Add supporting evidence item
    ev_item = EvidenceItem(
        id="e2",
        source_tool="local_http_fetch",
        target="http://127.0.0.1:3000/ftp/quarantine.txt",
        endpoint="/ftp/quarantine.txt",
        observation="endpoint /ftp/quarantine.txt discovered",
        normalized_fact="endpoint /ftp/quarantine.txt discovered",
        confidence=0.8,
    )
    state.evidence_items.append(ev_item)

    state.surfaces["file|127.0.0.1:3000/ftp/quarantine.txt"] = {
        "value_class": "file",
        "path": "ftp/quarantine.txt",
        "host": "127.0.0.1:3000",
        "evidence_refs": ["e2"],
    }
    state.application_facts["e2"] = {"endpoints": [{"path": "/ftp/quarantine.txt"}]}

    # 3. Hypothesis created
    update_potential_findings(state)
    assert len(state.potential_findings) >= 1
    pf = next(c for c in state.potential_findings if c.category == "web_file_access")
    assert pf.validation_state in ("OPEN", "VALIDATION_READY", "UNTESTED", "CANDIDATE")


    # 4. Pending validation step generated
    pv = _pending_validation(state)
    assert pv is not None

    pf_key = _candidate_key_of_step(state, pv)
    assert pf_key is not None

    # 5. Simulate step execution with 404 Not Found (refuted file access)
    pv.output = "HTTP/1.1 404 Not Found"
    pv.outcome = {"success": False, "status_code": 404, "http_status": 404}

    planner = Planner()
    n_before = len(state.evidence_items)
    vc_event = _apply_chain_control(planner, state, pf_key, pv, n_before, 0.1)

    assert vc_event is not None
    assert state.validator_invocations_count >= 1
    assert pf.validation_state in ("REFUTED", "REJECTED", "FAILED")

    assert confirmed_vulnerability(state) is None
