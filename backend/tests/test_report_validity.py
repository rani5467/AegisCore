"""P42 F-09 / F-22 — report integrity regression.

The P42 forensic audit found that ``build_mission_report`` did not
distinguish between findings that went through a registered validator
(``validator_id != ""``) and findings produced by the synthesis layer
purely on text matching.

The fix splits the report into two sections:

* "Validator-Backed Findings" — only findings with ``validator_id``.
* "Synthesised / Unvalidated Findings" — everything else. These may
  carry a ``validation_status`` of ``"confirmed"`` in the underlying
  state, but the report renders them as hypothesis-only.

A finding is NOT considered validated merely because it carries
``evidence_refs``. Validator provenance requires an actual
``validator_id``. A finding with::

    validation_status = "confirmed"
    AND
    validator_id = ""

must never appear in the validator-backed section.
"""

from __future__ import annotations

from app.nexus.models import Finding, MissionState
from app.nexus.report_mission import build_mission_report
from app.nexus.validation import (
    sign_validator_record,
    VerifiedExecutionRecord,
    _EXECUTION_AUTH_TOKEN,
)


def _make_state(findings):
    state = MissionState(goal="probe target", target="http://127.0.0.1:3000", mission_id="m-test")
    state.findings = list(findings)
    state.iteration = 5
    state.max_duration = 600.0
    state.status = "incomplete"
    state.stopped_reason = "time_budget"
    state.validator_results = []
    return state


def _mk_finding(fid, title, *, validator_id="", validation_status="suspected",
                severity="info", category="vulnerability", asset="http://x",
                candidate_id=None):
    return Finding(
        id=fid,
        candidate_id=candidate_id or fid,
        title=title,
        affected_asset=asset,
        validator_id=validator_id,
        validation_status=validation_status,
        finding_status=validation_status,
        severity=severity,
        category=category,
        confidence=0.6,
        evidence_refs=["e1", "e2"],
    )


def _add_signed_validator_record(state: MissionState, finding: Finding, *, tamper_signature: bool = False) -> dict:
    """Helper to attach an authentic (or tampered) signed validator record to state."""
    exec_rec = VerifiedExecutionRecord(
        execution_id=f"step-{finding.id}",
        validator_id=finding.validator_id,
        candidate_id=getattr(finding, "candidate_id", None) or finding.id,
        target=finding.affected_asset or state.target,
        mission_id=state.mission_id or "m-test",
        run_id="run-1",
        tool=finding.validator_id,
        outcome="CONFIRMED",
        evidence_ids=list(finding.evidence_refs or ["e1"]),
        fact=finding.title,
        _auth_token=_EXECUTION_AUTH_TOKEN,
    )
    rec = {
        "candidate_id": exec_rec.candidate_id,
        "validator_id": exec_rec.validator_id,
        "target": exec_rec.target,
        "mission_id": exec_rec.mission_id,
        "run_id": exec_rec.run_id,
        "tool": exec_rec.tool,
        "outcome": "CONFIRMED",
        "result_class": "CONFIRMED",
        "execution_id": exec_rec.execution_id,
        "evidence_ids": list(exec_rec.evidence_ids),
        "evidence_refs": list(exec_rec.evidence_ids),
        "fact": exec_rec.fact,
        "is_trusted": True,
    }
    sign_validator_record(rec, execution=exec_rec)
    if tamper_signature:
        rec["signature"] = "deadbeef" * 8
    if not hasattr(state, "validator_results") or state.validator_results is None:
        state.validator_results = []
    state.validator_results.append(rec)
    return rec


def test_report_separates_validator_backed_from_synthesised():
    f_validated = _mk_finding(
        "f1", "SQL injection in /rest/products",
        validator_id="sqli_error_oracle",
        validation_status="confirmed",
        severity="high",
    )
    f_suspected_only = _mk_finding(
        "f2", "Missing CSP header", validator_id="", validation_status="suspected"
    )
    f_false_confirmed = _mk_finding(
        "f3", "Service identified: port 3000",
        validator_id="",
        validation_status="confirmed",  # the F-05 bug
        category="service_exposure",
    )

    state = _make_state([f_validated, f_suspected_only, f_false_confirmed])
    _add_signed_validator_record(state, f_validated)
    report = build_mission_report(state)

    # The validator-backed subsection (inside the legacy ## Findings
    # anchor) must list the validated finding.
    assert "## Findings" in report
    assert "### Validator-Backed Findings" in report
    vb_idx = report.index("### Validator-Backed Findings")
    su_idx = report.index("### Synthesised / Unvalidated Findings")
    assert vb_idx < su_idx

    vb_section = report[vb_idx:su_idx]
    assert "SQL injection in /rest/products" in vb_section
    assert "validator_id: `sqli_error_oracle`" in vb_section
    assert "Missing CSP header" not in vb_section, (
        "synthesis-only finding leaked into validator-backed section"
    )
    assert "Service identified: port 3000" not in vb_section, (
        "F-05 bug: unvalidated finding showed up as validator-backed"
    )

    # The synthesised subsection must contain the others.
    su_section = report[su_idx:]
    assert "Missing CSP header" in su_section
    assert "Service identified: port 3000" in su_section
    assert "[unvalidated]" in su_section or "synthesis-only" in su_section


def test_report_demotes_unvalidated_confirmed_to_suspected_visually():
    """The 'confirmed' string with no validator_id is rendered as
    'suspected (unvalidated)' — never as a confirmed finding."""
    f = _mk_finding(
        "f1", "Service identified: port 3000",
        validator_id="",
        validation_status="confirmed",
        category="service_exposure",
    )
    state = _make_state([f])
    report = build_mission_report(state)

    # The synthesised-only section must mark it as unvalidated, not confirmed.
    su_idx = report.index("### Synthesised / Unvalidated Findings")
    su_section = report[su_idx:]
    assert "Service identified: port 3000" in su_section
    # The string "confirmed" must not appear on the finding's status line.
    assert "[CONFIRMED]" not in su_section
    # The finding must NOT appear in the validator-backed section.
    vb_idx = report.index("### Validator-Backed Findings")
    vb_section = report[vb_idx:su_idx]
    assert "Service identified: port 3000" not in vb_section


def test_report_executive_summary_reports_validator_backed_counts():
    f1 = _mk_finding(
        "f1", "validated 1",
        validator_id="flag_capture", validation_status="confirmed"
    )
    f2 = _mk_finding(
        "f2", "validated 2",
        validator_id="xss_reflection",
        validation_status="suspected"
    )
    f3 = _mk_finding(
        "f3", "hyp only",
        validator_id="",
        validation_status="suspected"
    )
    state = _make_state([f1, f2, f3])
    _add_signed_validator_record(state, f1)
    report = build_mission_report(state)

    # Summary counts are by validator provenance, not by the literal string.
    assert "Validator-backed findings: 2" in report
    assert "Synthesised / unvalidated findings (no validator provenance): 1" in report


def test_report_demotes_confirmed_finding_with_missing_or_invalid_signature():
    """Negative test: a finding claiming 'confirmed' status with a valid validator_id
    is strictly demoted to 'suspected' if its cryptographic provenance signature
    is missing or tampered."""
    # Case 1: Missing validator record entirely
    f_missing = _mk_finding(
        "f_miss", "Unsigned SQLi",
        validator_id="sqli_error_oracle",
        validation_status="confirmed",
        severity="high",
    )
    state1 = _make_state([f_missing])
    report1 = build_mission_report(state1)
    su_idx = report1.index("### Synthesised / Unvalidated Findings")
    assert "Unsigned SQLi" in report1[su_idx:]
    assert "No findings went through a validator" in report1

    # Case 2: Tampered signature on validator record
    f_tampered = _mk_finding(
        "f_tamp", "Tampered SQLi",
        validator_id="sqli_error_oracle",
        validation_status="confirmed",
        severity="high",
    )
    state2 = _make_state([f_tampered])
    _add_signed_validator_record(state2, f_tampered, tamper_signature=True)
    report2 = build_mission_report(state2)
    su_idx2 = report2.index("### Synthesised / Unvalidated Findings")
    assert "Tampered SQLi" in report2[su_idx2:]
    assert "No findings went through a validator" in report2


def test_report_empty_state_is_well_formed():
    state = _make_state([])
    report = build_mission_report(state)
    # No findings → "No findings synthesized" line is shown
    # (the subsections only appear when there ARE findings to split).
    assert "No findings synthesized" in report
    # The executive summary still mentions the validator-backed split.
    assert "Validator-backed findings" in report
    assert "Synthesised / unvalidated findings" in report
    assert "## Findings" in report