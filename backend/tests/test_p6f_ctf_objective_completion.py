"""V5.1 CTF objective completion regressions: generic, evidence-backed
objective recognition for credential/answer retrieval missions.

Verifies:
  1. CTF answer retrieved from tool output -> objective complete
  2. credential retrieved with valid evidence -> objective complete
  3. model merely claims a credential -> NOT complete
  4. random password-looking string -> NOT automatically complete
  5. vulnerability mission with credential-looking evidence -> unchanged
  6. multi-stage CTF stage transition (retrieval-count floor)
  7. completion stops further execution
  8. secret is redacted from callbacks/reports
  9. existing capture_flag behavior still works
  10. normal pentest completion behavior remains unchanged

All tests use mocks only — no network access, no tool execution.
"""
import asyncio
import time

import pytest

from app.nexus.execution_outcome import MissionContext


def _run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


class _StubValid:
    risk = "SAFE_READ"


def _mission(goal, target="127.0.0.1:5000", **kw):
    from app.nexus.models import MissionState
    kw.setdefault("mission_context", MissionContext.from_target(target).to_dict())
    kw.setdefault("start_time", time.time())
    kw.setdefault("max_duration", 180.0)
    return MissionState(goal=goal, target=target, **kw)


def _loop_harness(monkeypatch, stdout_by_step, goal, *, n_steps=1):
    """Stub the full mission loop so each queued step's execution returns the
    given stdout (mapped by step index). Returns (gate_calls, initial_state)."""
    from app.nexus.planner import run_mission
    from app.nexus.models import MissionStep

    gate_calls = {"n": 0}

    async def stub_gate(req, **kw):
        idx = gate_calls["n"]
        gate_calls["n"] += 1
        return {"returncode": 0,
                "stdout": stdout_by_step.get(idx, ""),
                "stderr": "", "error": None}
    monkeypatch.setattr("app.nexus.planner.exec_gate", stub_gate)
    monkeypatch.setattr("app.nexus.planner.validate_exec_request",
                        lambda req: _StubValid())
    async def fake_approve(*a, **kw):
        return True
    monkeypatch.setattr("app.nexus.enterprise.gate.approval_store.request_approval",
                        fake_approve)
    async def fake_broadcast(*a, **kw):
        return None
    monkeypatch.setattr("app.api.ws.broadcast", fake_broadcast)
    async def fake_observe(*a, **kw):
        return []
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)
    async def fake_gv(model, prompt, schema_cls, **kw):
        return None
    monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)
    async def fake_air(*a, **kw):
        return '{"mission_complete": false}'
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
    monkeypatch.setattr("app.nexus.planner.route_task",
                        lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")
    # Suppress P47 web-discovery bootstrap so only the test-supplied steps run.
    monkeypatch.setattr("app.nexus.planner.cheap_validation_probe",
                        lambda state: None)
    monkeypatch.setattr("app.nexus.attack_chain.chain_probe_step",
                        lambda state: None)

    st = _mission(goal=goal)
    st.steps = [MissionStep(id=i + 1, description=f"step {i + 1}",
                            tool="nmap", command=f"nmap {i + 1}",
                            status="pending")
                for i in range(n_steps)]
    return gate_calls, st, run_mission


ANSWER_PHRASE = "The answer you are looking for is: AnsTheAnswer12345"
CRED_PHRASE = "The password you are looking for is: CredPassw0rdABC123"
CRED2_PHRASE = "The password you are looking for is: SecondPasswordXYZ99"
SECRET1 = "CredPassw0rdABC123"
SECRET2 = "SecondPasswordXYZ99"


# ── 1. CTF answer retrieved -> objective complete ─────────────────────────────

def test_answer_retrieved_completes_mission(monkeypatch):
    gate_calls, st, run_mission = _loop_harness(
        monkeypatch, {0: ANSWER_PHRASE},
        "solve the challenge and provide the answer for level 1")
    result = _run(run_mission(st.goal, st.target, initial_state=st))
    assert result["status"] == "complete"
    assert result["stopped_reason"] == "objective_achieved"
    assert result["credential_results"]
    assert result["credential_results"][0]["kind"] == "answer"


# ── 2. credential retrieved with valid evidence -> objective complete ─────────

def test_credential_retrieved_completes_mission(monkeypatch):
    gate_calls, st, run_mission = _loop_harness(
        monkeypatch, {0: CRED_PHRASE},
        "retrieve the password for the service")
    result = _run(run_mission(st.goal, st.target, initial_state=st))
    assert result["status"] == "complete"
    assert result["stopped_reason"] == "objective_achieved"
    # the returned payload is the redacted boundary dump — no raw secret
    rec = result["credential_results"][0]
    assert rec["value"] == "***REDACTED***"
    assert rec["source_tool"] == "nmap"
    assert rec["evidence_ref"] == "step-1"


# ── 3. model merely claims a credential -> NOT complete ───────────────────────

def test_model_claim_alone_does_not_complete(monkeypatch):
    gate_calls, st, run_mission = _loop_harness(
        monkeypatch, {0: "I found the password, the flag is definitely here"},
        "retrieve the password for the service")
    result = _run(run_mission(st.goal, st.target, initial_state=st))
    assert result["status"] == "incomplete"
    assert result["credential_results"] == []
    assert "objective_achieved" not in (result["stopped_reason"] or "")


# ── 4. random password-looking string -> NOT automatically complete ───────────

def test_password_looking_string_not_complete(monkeypatch):
    gate_calls, st, run_mission = _loop_harness(
        monkeypatch, {0: "password: NotACredential123\n"
                         "the token is base64 only\n"
                         "6y2kwnwK6grgvwvpvLaa2T1cpFEKOhNR"},
        "retrieve the password for the service")
    result = _run(run_mission(st.goal, st.target, initial_state=st))
    assert result["credential_results"] == []
    assert result["status"] == "incomplete"


# ── 5. vulnerability mission with credential-looking evidence -> unchanged ────

def test_vuln_mission_ignores_credential_evidence(monkeypatch):
    gate_calls, st, run_mission = _loop_harness(
        monkeypatch, {0: CRED_PHRASE},
        "find and validate the sql injection vulnerability")
    result = _run(run_mission(st.goal, st.target, initial_state=st))
    assert result["status"] != "complete"
    assert result["stopped_reason"] != "objective_achieved"
    assert result["credential_results"], "credential still captured"
    assert not result.get("findings")


# ── 6. multi-stage CTF stage transition ───────────────────────────────────────

def test_multi_stage_requires_all_declared_stages():
    from app.nexus.validation import (
        capture_retrieved_credentials,
        objective_requirements,
        objective_requirements_met,
    )
    st = _mission(goal="retrieve the password for level 1, then retrieve the "
                       "password for level 2")
    reqs = objective_requirements(st)
    assert "retrieve_credential" in reqs
    assert "validate_vulnerability" not in reqs

    # stage 1 only -> NOT satisfied
    capture_retrieved_credentials(st, CRED_PHRASE, 1, "nmap", "level 1")
    assert not objective_requirements_met(st)

    # re-reading the same file (same value) must not advance a stage
    assert capture_retrieved_credentials(st, CRED_PHRASE, 1, "nmap") == 0
    assert not objective_requirements_met(st)

    # stage 2 credential -> satisfied
    capture_retrieved_credentials(st, CRED2_PHRASE, 2, "nmap", "level 2")
    assert objective_requirements_met(st)


def test_multi_stage_loop_stops_after_final_stage(monkeypatch):
    gate_calls, st, run_mission = _loop_harness(
        monkeypatch, {0: CRED_PHRASE, 1: CRED2_PHRASE},
        "retrieve the password for level 1, then retrieve the password for "
        "level 2", n_steps=3)
    result = _run(run_mission(st.goal, st.target, initial_state=st))
    assert result["status"] == "complete"
    assert result["stopped_reason"] == "objective_achieved"
    assert gate_calls["n"] == 2          # third step never executed


# ── 7. completion stops further execution ─────────────────────────────────────

def test_completion_stops_further_execution(monkeypatch):
    gate_calls, st, run_mission = _loop_harness(
        monkeypatch, {0: CRED_PHRASE},
        "retrieve the password for the service", n_steps=3)
    result = _run(run_mission(st.goal, st.target, initial_state=st))
    assert result["status"] == "complete"
    assert gate_calls["n"] == 1          # only the retrieving step ran


# ── 7b. bare-token capture from retrieval steps (real `cat ./-` output) ───────

def test_bare_token_retrieval_step_captures_and_completes(monkeypatch):
    gate_calls, st, run_mission = _loop_harness(
        monkeypatch, {0: "PK8fYLZg2hnHSz83plBL1iEPKdD3QToB"},
        "retrieve the password for the service")
    st.steps[0].description = ("log in as bandit1 and read the file ./- to "
                               "retrieve the password for level 2")
    result = _run(run_mission(st.goal, st.target, initial_state=st))
    assert result["status"] == "complete"
    assert result["stopped_reason"] == "objective_achieved"
    assert gate_calls["n"] == 1
    rec = result["credential_results"][0]
    assert rec["kind"] == "password"
    assert rec["value"] == "***REDACTED***"


def test_bare_token_not_captured_from_non_retrieval_step(monkeypatch):
    from app.nexus.validation import capture_retrieved_credentials
    from app.nexus.models import MissionState
    import time
    st = MissionState(goal="enumerate open ports", target="t",
                      start_time=time.time())
    n = capture_retrieved_credentials(
        st, "SomeSecret1234", 1, "nmap",
        step_description="scan the target for open ports")
    assert n == 0
    assert st.credential_results == []


def test_bare_token_not_captured_from_noisy_output(monkeypatch):
    from app.nexus.validation import capture_retrieved_credentials
    from app.nexus.models import MissionState
    import time
    st = MissionState(goal="retrieve the password", target="t",
                      start_time=time.time())
    n = capture_retrieved_credentials(
        st, "Welcome to the server\nPlease read the rules", 1, "ssh",
        step_description="read the banner to retrieve the password")
    assert n == 0


# ── 8. secret redacted from callbacks/reports ─────────────────────────────────

def test_secret_redacted_from_callback_and_report(monkeypatch):
    from app.nexus.planner import run_mission, Planner
    from app.nexus.models import MissionStep

    events = []

    async def stub_gate(req, **kw):
        return {"returncode": 0, "stdout": CRED_PHRASE, "stderr": "",
                "error": None}
    monkeypatch.setattr("app.nexus.planner.exec_gate", stub_gate)
    monkeypatch.setattr("app.nexus.planner.validate_exec_request",
                        lambda req: _StubValid())
    async def fake_approve(*a, **kw):
        return True
    monkeypatch.setattr("app.nexus.enterprise.gate.approval_store.request_approval",
                        fake_approve)
    async def fake_broadcast(*a, **kw):
        return None
    monkeypatch.setattr("app.api.ws.broadcast", fake_broadcast)
    async def fake_observe(*a, **kw):
        return []
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)
    async def fake_gv(model, prompt, schema_cls, **kw):
        return None
    monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)
    async def fake_air(*a, **kw):
        return '{"mission_complete": false}'
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
    monkeypatch.setattr("app.nexus.planner.route_task",
                        lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")

    st = _mission(goal="retrieve the password for the service")
    st.steps = [MissionStep(id=1, description="step 1", tool="nmap",
                            command="nmap 1", status="pending")]
    result = _run(run_mission(st.goal, st.target, initial_state=st,
                              callback=lambda ev, payload: events.append(
                                  (ev, payload))))
    blob = str(events) + str(result) + (result.get("report") or "")
    assert SECRET1 not in blob
    assert "***REDACTED***" in blob
    # the retrieval phrase itself may remain (it carries no secret)
    assert result["credential_results"][0]["value"] == "***REDACTED***"


def test_redact_mission_payload_deep():
    from app.core.secret_redaction import redact_mission_payload
    payload = {
        "credential_results": [{"type": "credential_retrieved", "kind": "password",
                                "value": SECRET1, "source_tool": "nmap",
                                "evidence_ref": "step-1"}],
        "steps": [{"id": 1, "output": f"prefix {CRED_PHRASE} suffix",
                   "command": f"sshpass -p '{SECRET1}' ssh x"}],
        "report": f"credential {SECRET1} retrieved",
    }
    out = redact_mission_payload(payload)
    blob = str(out)
    assert SECRET1 not in blob
    assert "***REDACTED***" in blob


# ── 9. capture_flag behavior still works ──────────────────────────────────────

def test_capture_flag_still_completes(monkeypatch):
    gate_calls, st, run_mission = _loop_harness(
        monkeypatch, {0: "challenge banner ... TGT-B-FLAG-v51-unit-test"},
        "capture the flag from the web app")
    result = _run(run_mission(st.goal, st.target, initial_state=st))
    assert result["status"] == "complete"
    assert result["stopped_reason"] == "objective_achieved"
    # the returned payload carries the redacted flag — raw token is in-memory
    assert result["flags_captured"] == ["***REDACTED***"]


# ── 10. normal pentest completion behavior unchanged ──────────────────────────

def test_pentest_goal_classification_unchanged():
    from app.nexus.validation import objective_requirements
    st = _mission(goal="find and validate the vulnerability on the server")
    assert objective_requirements(st) == ["validate_vulnerability"]

    st2 = _mission(goal="enumerate local services and report findings")
    assert objective_requirements(st2) == []


def test_pentest_completion_requires_confirmation(monkeypatch):
    from app.nexus.planner import Planner
    from app.nexus.models import MissionStep, Finding, EvidenceItem
    from app.nexus.validation import objective_requirements_met

    st = _mission(goal="find and validate the vulnerability on the server")
    st.steps = [MissionStep(id=1, description="scan", tool="nmap",
                            command="nmap -sV 127.0.0.1", status="done")]
    # credential-looking evidence present but no confirmed vulnerability
    from app.nexus.validation import capture_retrieved_credentials
    capture_retrieved_credentials(st, CRED_PHRASE, 1, "nmap", "scan")
    assert not objective_requirements_met(st)
    assert "validate_vulnerability" in [
        r for r in __import__("app.nexus.validation", fromlist=["objective_requirements"])
        .objective_requirements(st)]

    # once a vulnerability IS confirmed (proof-grade evidence bound to the
    # finding AND validator provenance registered), completion semantics are
    # unchanged (RULE 3)
    st.evidence_items = [EvidenceItem(
        id="e1", source_tool="local_http_fetch", target="127.0.0.1:5000",
        normalized_fact=("validation succeeded: flag "
                         "'TGT-B-FLAG-p4-sqli-read-only' captured via "
                         "local_http_fetch"),
        validator_id="flag_capture",
        validation_result="flag captured",
        validation_timestamp=1.0)]
    st.findings = [Finding(
        id="f1", title="SQLi confirmed", category="vulnerability",
        affected_asset="127.0.0.1:5000", severity="high", confidence=0.9,
        evidence_refs=["e1"], validation_status="confirmed",
        validator_id="flag_capture", validation_evidence_refs=["e1"])]
    assert objective_requirements_met(st)

    planner = Planner()
    st.steps = [MissionStep(id=1, description="scan", tool="nmap",
                            command="nmap -sV 127.0.0.1", status="done")]
    done = _run(planner.reflect(st))
    assert done is True
    assert st.status == "complete"
    assert st.stopped_reason == "vulnerability_confirmed"