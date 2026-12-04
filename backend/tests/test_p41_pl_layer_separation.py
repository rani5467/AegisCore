"""P41-PL regression tests — Juice Shop benchmark investigation.

Reproduces the exact regressions called out in the P41 audit:

    TEST 1:  ncat blocked by gate -> planner selects HTTP alternative
    TEST 2:  ffuf invalid invocation -> TOOL_USAGE_ERROR -> no target
             observation -> command corrected or alternative selected
    TEST 3:  missing wordlist -> preflight catches missing file -> tool
             never executed
    TEST 4:  HTTP root returns Angular HTML -> application-shell
             observation, no port/CVE inference
    TEST 5:  scanner returns "no CVEs" -> negative scan result -> zero
             findings
    TEST 6:  "Angular detected" -> technology observation -> zero
             findings
    TEST 7:  HTTP 200 service detected -> service observation -> zero
             findings
    TEST 8:  root page retrieved -> exploitation_score remains 0
    TEST 9:  initial plan has 5 tasks, task 1 fails -> tasks 2-5
             remain READY
    TEST 10: ready_tasks > 0 -> plateau termination rejected
    TEST 11: tool runtime error -> only the failed task is affected
    TEST 12: new hypothesis generated -> existing high-value tasks
             remain in queue
"""
from __future__ import annotations

import json
import os
import sys
import time

import pytest

# Ensure the planner does not block on HITL approval during the
# regression tests.
os.environ.setdefault("HITL_APPROVAL_REQUIRED", "false")
os.environ.setdefault("AEGISCORE_EXECUTION_POLICY", "benchmark")
os.environ.setdefault("TOOL_MAX_EXECUTION_SECONDS", "5.0")


def _silence_loggers():
    import logging
    for name in ("app.nexus", "app.core"):
        logging.getLogger(name).setLevel(logging.CRITICAL)


# ── Imports ─────────────────────────────────────────────────────────────────

from app.nexus.execution_outcome import (
    ExecutionOutcome, FailureType,
    classify_result, may_update_target_intelligence, outcome_from_result,
    outcome_from_denial,
)
from app.nexus.layer_separation import (
    Layer, can_transition, is_retryable, severity_of,
    can_create_target_observation, assert_transition,
    observation_can_become_finding_directly,
)
from app.nexus.invariants import (
    enforce_strict_invariants, disable_strict_invariants,
    assert_usage_error_no_target_intel,
    assert_tool_missing_no_vuln_evidence,
    assert_observation_layer_transition,
    assert_exploitation_score_justified,
    assert_plateau_allowed,
    assert_failed_task_did_not_drop,
    assert_no_unjustified_duplicate,
    assert_no_missing_prerequisite,
    all_invariants_pass,
)
from app.nexus.preflight import preflight_check
from app.nexus.objective_scoring import (
    ObjectiveScores, exploit_progress,
    observation_increments_exploitation,
    observation_increments_recon,
)
from app.nexus.plateau_guard import (
    ready_count_for, running_count_for,
    original_plan_unexecuted_for,
    active_hypotheses_with_actions_for,
    can_plateau_terminate,
)
from app.nexus.benchmark_diagnostics import benchmark_diagnostics
from app.nexus.models import MissionState, MissionStep, Hypothesis
from app.nexus.mission_queue import MissionQueue, MissionTask, TaskStatus


_silence_loggers()
disable_strict_invariants()


# ── TEST 1: ncat blocked by gate -> planner selects HTTP alternative ─────────

def test_test1_ncat_blocked_selects_http_alternative(monkeypatch):
    """When the planner produces a bare ncat probe, the preflight must
    reject it with a SHAPE_REJECTED reason pointing the planner at
    `local_http_fetch`."""
    monkeypatch.setattr("shutil.which", lambda name, *a, **kw: f"/usr/bin/{name}")
    v = preflight_check(
        "nc", ["nc", "-zv", "127.0.0.1", "3000"],
        target="http://127.0.0.1:3000",
    )
    assert v.allowed is False
    assert v.reason == "SHAPE_REJECTED"
    assert "local_http_fetch" in (v.alternative or "")
    # Invariant INV-8 fires when this still reaches the executor.
    assert_no_missing_prerequisite(v.reason, "nc")


# ── TEST 2: ffuf invalid invocation -> TOOL_USAGE_ERROR ────────────────────

def test_test2_ffuf_invalid_invocation_classified_as_usage_error():
    """A real ffuf tool invocation against an HTTP target should be
    classified as TOOL_USAGE_ERROR (help output). The legacy code set
    retryable=True on this and the planner kept re-proposing the same
    command."""
    # ffuf help / usage output
    res = {
        "returncode": 1,
        "stdout": ("Fuzz Faster U Fool v2.1.0\nHTTP options:\n"
                  "  -u, --url URL            Target URL\n"
                  "  -w, --wordlist FILE      Wordlist file"),
        "stderr": "",
    }
    ftype, rule, retryable_hint = classify_result(res)
    assert ftype == FailureType.TOOL_USAGE_ERROR
    # The canonical retryability is FALSE regardless of the legacy hint.
    assert is_retryable(ftype) is False
    # And the outcome reflects this.
    outcome = outcome_from_result(res, argv=["ffuf", "-u", "http://target"])
    assert outcome.retryable is False
    # The intelligence boundary is intact.
    assert may_update_target_intelligence(outcome) is False
    assert can_create_target_observation(ftype) is False
    # And the layer-separation invariants hold.
    assert_usage_error_no_target_intel(ftype, "ffuf error output")
    assert is_retryable(FailureType.TOOL_USAGE_ERROR) is False


# ── TEST 3: missing wordlist -> preflight catches missing file ──────────────

def test_test3_missing_wordlist_caught_before_executor():
    v = preflight_check(
        "ffuf",
        ["ffuf", "-u", "http://127.0.0.1:3000/login",
         "-w", "/tmp/hexstrike-benchmark/wordlists/common.txt"],
        target="http://127.0.0.1:3000",
    )
    assert v.allowed is False
    assert v.reason == "ARG_FILE_MISSING"
    assert v.alternative is not None
    assert "non-wordlist" in v.alternative.lower() or "discovery" in v.alternative.lower()


def test_test3b_dirsearch_missing_wordlist_caught(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name, *a, **kw: f"/usr/bin/{name}")
    v = preflight_check(
        "dirsearch",
        ["dirsearch", "-u", "http://127.0.0.1:3000/login",
         "-w", "/tmp/does-not-exist.txt"],
        target="http://127.0.0.1:3000",
    )
    assert v.allowed is False
    assert v.reason == "ARG_FILE_MISSING"


# ── TEST 4: HTTP root returns Angular HTML -> no port/CVE inference ─────────

def test_test4_angular_html_no_port_inference():
    """An HTTP root-page fetch returning an Angular shell must NOT be
    classified as a port/service vulnerability. The synthesis pipeline
    must produce ZERO vulnerability findings."""
    body = """<!doctype html>
<html lang="en" data-beasties-container>
<head><title>OWASP Juice Shop</title></head>
<body><app-root></app-root></body></html>"""
    # Negative scan / probe statements that previously leaked into findings:
    bad_facts = [
        "no actionable CVEs or exploit vectors detected in the provided source code.",
        "no open ports, services, or software versions identified.",
        "no ports identified on target.",
    ]
    from app.nexus.synthesis import synthesize_findings
    state = MissionState(goal="audit", target="http://127.0.0.1:3000")
    from app.nexus.evidence import EvidenceItem
    for i, fact in enumerate(bad_facts, 1):
        state.evidence_items.append(EvidenceItem(
            id=f"e{i}", source_tool="local_http_fetch",
            target="http://127.0.0.1:3000", observation=fact,
            normalized_fact=fact,
        ))
    findings = synthesize_findings(state, force=True)
    vuln_findings = [f for f in findings if f.category == "vulnerability"]
    assert vuln_findings == [], (
        f"Angular root fetch must NOT produce vulnerability findings; got "
        f"{[(f.id, f.title) for f in vuln_findings]}"
    )


# ── TEST 5: scanner returns "no CVEs" -> zero findings ──────────────────────

def test_test5_negative_scan_yields_zero_vuln_findings():
    from app.nexus.synthesis import synthesize_findings
    state = MissionState(goal="audit", target="http://127.0.0.1:3000")
    from app.nexus.evidence import EvidenceItem
    state.evidence_items.append(EvidenceItem(
        id="e1", source_tool="nuclei",
        target="http://127.0.0.1:3000",
        observation="scan result: negative - no vulnerabilities found",
        normalized_fact="scan result: negative - no vulnerabilities found",
    ))
    state.evidence_items.append(EvidenceItem(
        id="e2", source_tool="nuclei",
        target="http://127.0.0.1:3000",
        observation="no matching vulnerabilities identified by any template",
        normalized_fact="no matching vulnerabilities identified by any template",
    ))
    findings = synthesize_findings(state, force=True)
    vuln_findings = [f for f in findings if f.category == "vulnerability"]
    assert vuln_findings == [], (
        f"Negative scan results must NOT become vulnerability findings; got "
        f"{[(f.id, f.title) for f in vuln_findings]}"
    )


# ── TEST 6: "Angular detected" -> zero findings ─────────────────────────────

def test_test6_technology_observation_yields_zero_vuln_findings():
    from app.nexus.synthesis import synthesize_findings
    state = MissionState(goal="audit", target="http://127.0.0.1:3000")
    from app.nexus.evidence import EvidenceItem
    state.evidence_items.append(EvidenceItem(
        id="e1", source_tool="local_http_fetch",
        target="http://127.0.0.1:3000",
        observation="application shell detected: Angular SPA with <app-root>",
        normalized_fact="application shell detected: Angular SPA with <app-root>",
    ))
    findings = synthesize_findings(state, force=True)
    vuln_findings = [f for f in findings if f.category == "vulnerability"]
    assert vuln_findings == [], (
        f"Technology observation must NOT become a vulnerability; got "
        f"{[(f.id, f.title) for f in vuln_findings]}"
    )


# ── TEST 7: HTTP 200 service detected -> zero findings ──────────────────────

def test_test7_http_200_service_yields_zero_vuln_findings():
    from app.nexus.synthesis import synthesize_findings
    state = MissionState(goal="audit", target="http://127.0.0.1:3000")
    from app.nexus.evidence import EvidenceItem
    state.evidence_items.append(EvidenceItem(
        id="e1", source_tool="local_http_fetch",
        target="http://127.0.0.1:3000",
        observation="HTTP 200 OK returned from server",
        normalized_fact="HTTP 200 OK returned from server",
    ))
    findings = synthesize_findings(state, force=True)
    vuln_findings = [f for f in findings if f.category == "vulnerability"]
    assert vuln_findings == [], (
        f"HTTP 200 must NOT become a vulnerability; got "
        f"{[(f.id, f.title) for f in vuln_findings]}"
    )


# ── TEST 8: root page retrieved -> exploitation_score remains 0 ────────────

def test_test8_root_page_retrieved_exploitation_stays_zero():
    """The legacy code inflated ``proof_of_exploit`` to 60% on a
    successful root-page retrieval. The canonical score must stay 0."""
    scores = ObjectiveScores()
    # Recon observation (banner detection) -> recon_score, NOT exploitation
    assert observation_increments_recon(
        "Server: werkzeug/3.1.5 (python/3.13.12)") is True
    assert observation_increments_exploitation(
        "Server: werkzeug/3.1.5 (python/3.13.12)") is False
    scores.bump_recon(0.1)
    assert scores.exploitation_score == 0.0
    assert scores.recon_score > 0.0

    # Application detection -> recon, NOT exploitation
    assert observation_increments_recon(
        "application detected as OWASP Juice Shop") is True
    scores.bump_recon(0.1)
    assert scores.exploitation_score == 0.0

    # Negative CVE scan -> MUST NOT touch exploitation
    assert observation_increments_exploitation(
        "no actionable CVEs found") is False
    assert scores.exploitation_score == 0.0

    # Service / "detected" language -> NOT proof
    assert observation_increments_exploitation(
        "service detected on port 3000") is False

    # Only proof-grade text bumps exploitation_score
    assert observation_increments_exploitation(
        "captured flag: TGT-XXX") is True
    scores.bump_exploitation(0.25)
    assert scores.exploitation_score > 0.0

    # exploitation_score is monotonic — it never decreases.
    prev = scores.exploitation_score
    scores.bump_recon(10.0)  # recon can move freely
    assert scores.exploitation_score == prev or scores.exploitation_score >= prev
    # INV-4: without proof, the score is 0.
    scores2 = ObjectiveScores()
    assert_exploitation_score_justified(scores2.exploitation_score, [], [])
    assert scores2.exploitation_score == 0.0


# ── TEST 9: 5-task plan, task 1 fails -> tasks 2-5 remain READY ────────────

def test_test9_original_plan_preserved_across_failure():
    """Build a 5-task plan. Fail task 1. Verify tasks 2-5 are still
    PENDING in the mission queue."""
    state = MissionState(goal="audit", target="http://127.0.0.1:3000")
    q = MissionQueue()
    object.__setattr__(state, "mission_queue", q)
    argv_tmpl = ["local_http_fetch", "http://127.0.0.1:3000"]
    plans = [
        ("connectivity", "/"),
        ("enumeration", "/admin"),
        ("robots.txt", "/robots.txt"),
        ("vuln_scan", "/api/Challenges"),
        ("content_analysis", "/assets"),
    ]
    for i, (tech, path) in enumerate(plans, 1):
        argv = list(argv_tmpl + [f"http://127.0.0.1:3000{path}"])
        q.enqueue(tool="local_http_fetch", argv=argv,
                  target=f"http://127.0.0.1:3000{path}",
                  method="GET", technique=tech,
                  normalized_input=path)
    state.steps = [
        MissionStep(id=i, description=tech, tool="local_http_fetch",
                    command=" ".join(argv_tmpl + [f"http://127.0.0.1:3000{path}"]),
                    status="pending")
        for i, (tech, path) in enumerate(plans, 1)
    ]
    object.__setattr__(state, "original_plan_size", 5)

    # Mark task 1 as FAILED.
    pending = q.pending()
    assert len(pending) == 5
    q.complete_task(pending[0].task_id, success=False, failure_reason="TIMEOUT")
    state.steps[0].status = "failed"

    # Tasks 2-5 must remain PENDING.
    pending = q.pending()
    assert len(pending) == 4
    assert original_plan_unexecuted_for(state) == 4
    # And the queue invariant must hold.
    assert can_plateau_terminate(state) is False


# ── TEST 10: ready_tasks > 0 -> plateau termination rejected ────────────────

def test_test10_plateau_blocked_while_ready_tasks_remain():
    state = MissionState(goal="audit", target="http://127.0.0.1:3000")
    q = MissionQueue()
    object.__setattr__(state, "mission_queue", q)
    for i in range(3):
        q.enqueue(tool="local_http_fetch",
                  argv=["local_http_fetch", "http://127.0.0.1:3000/"],
                  target="http://127.0.0.1:3000",
                  method="GET", technique="plan", normalized_input=f"step{i}")
    state.steps = [MissionStep(id=i+1, description=f"step {i+1}",
                              tool="local_http_fetch",
                              command="local_http_fetch http://127.0.0.1:3000/",
                              status="pending") for i in range(3)]
    object.__setattr__(state, "original_plan_size", 3)
    object.__setattr__(state, "plateau_streak", 5)
    state.iteration = 5
    # Even with plateau_streak=5, we MUST NOT terminate while work remains.
    assert can_plateau_terminate(state) is False
    assert ready_count_for(state) == 3

    # Drain the queue and the plateau may now fire.
    for t in q.all_tasks():
        q.complete_task(t.task_id, success=False, failure_reason="done")
    state.steps = [MissionStep(id=i+1, description=f"step {i+1}",
                              tool="local_http_fetch",
                              command="local_http_fetch http://127.0.0.1:3000/",
                              status="failed") for i in range(3)]
    assert ready_count_for(state) == 0


# ── TEST 11: tool runtime error -> only the failed task is affected ─────────

def test_test11_failed_task_does_not_drop_unrelated_ready():
    state = MissionState(goal="audit", target="http://127.0.0.1:3000")
    q = MissionQueue()
    object.__setattr__(state, "mission_queue", q)
    q.enqueue(tool="local_http_fetch", argv=["local_http_fetch", "http://x/y"],
              target="http://x/y", method="GET", technique="task1",
              normalized_input="t1")
    t2 = q.enqueue(tool="local_http_fetch", argv=["local_http_fetch", "http://x/z"],
                   target="http://x/z", method="GET", technique="task2",
                   normalized_input="t2")
    t3 = q.enqueue(tool="local_http_fetch", argv=["local_http_fetch", "http://x/w"],
                   target="http://x/w", method="GET", technique="task3",
                   normalized_input="t3")
    ready_before = [t.task_id for t in q.pending()]
    q.complete_task(ready_before[0], success=False, failure_reason="TIMEOUT")
    ready_after = [t.task_id for t in q.pending()]
    # Only the failed task should disappear from READY. t2 + t3 survive.
    assert t2.task_id in ready_after
    assert t3.task_id in ready_after
    assert_failed_task_did_not_drop(ready_before[0], ready_before, ready_after,
                                    unrelated_dropped=[])


# ── TEST 12: new hypothesis -> existing high-value tasks remain ────────────

def test_test12_hypothesis_creation_preserves_existing_queue():
    state = MissionState(goal="audit", target="http://127.0.0.1:3000")
    q = MissionQueue()
    object.__setattr__(state, "mission_queue", q)
    object.__setattr__(state, "original_plan_size", 0)
    state.steps = []
    tasks_before = []
    for i, path in enumerate(["/login", "/admin", "/api"]):
        t = q.enqueue(tool="local_http_fetch",
                      argv=["local_http_fetch", f"http://127.0.0.1:3000{path}"],
                      target=f"http://127.0.0.1:3000{path}",
                      method="GET", technique="baseline",
                      normalized_input=path)
        tasks_before.append(t.task_id)
    # Add a hypothesis -> the queue MUST NOT lose tasks.
    state.hypotheses.append(Hypothesis(
        id="h1", target="http://127.0.0.1:3000/login",
        attack_class="sqli", evidence_refs=["e1"],
        status="active", result="untested",
    ))
    tasks_after = [t.task_id for t in q.pending()]
    assert tasks_after == tasks_before
    # And the hypothesis counts as work-to-do.
    assert active_hypotheses_with_actions_for(state) == 1


# ── Layer separation / invariants ──────────────────────────────────────────

def test_layer_separation_transition_table():
    """The transition graph must refuse observation -> finding directly."""
    assert can_transition(Layer.OBSERVATION, Layer.HYPOTHESIS) is True
    assert can_transition(Layer.HYPOTHESIS, Layer.VALIDATION_RESULT) is True
    assert can_transition(Layer.VALIDATION_RESULT, Layer.FINDING) is True
    # The forbidden path that produced the regression:
    assert can_transition(Layer.OBSERVATION, Layer.FINDING) is False
    assert can_transition(Layer.RAW_RESULT, Layer.FINDING) is False
    assert can_transition(Layer.EXECUTION_RESULT, Layer.FINDING) is False


def test_layer_separation_observation_to_finding_only_when_proof_grade():
    assert observation_can_become_finding_directly("HTTP 200 from server") is False
    assert observation_can_become_finding_directly("Angular detected") is False
    assert observation_can_become_finding_directly(
        "captured flag: TGT-AUTH-FLAG-P6-...") is True
    assert observation_can_become_finding_directly(
        "validation succeeded: flag 'X' captured") is True


# ── Failure-class taxonomy ─────────────────────────────────────────────────

def test_canonical_retryable_table_is_locked():
    """The canonical retryable table MUST mark every non-retryable
    failure class as False. A regression that flips one back to True
    is exactly the bug we are fixing."""
    non_retryable = [
        FailureType.TOOL_USAGE_ERROR,
        FailureType.TOOL_NOT_INSTALLED,
        FailureType.TOOL_POLICY_DENIED,
        FailureType.TOOL_COMPATIBILITY_REJECTED,
        FailureType.TOOL_RUNTIME_ERROR,
        FailureType.TOOL_FAILURE,
        FailureType.TOOL_ERROR,
        FailureType.INVALID_ARGUMENT,
        FailureType.POLICY_DENIED,
        FailureType.INVALID_COMMAND,
        FailureType.HITL_TIMEOUT,
        FailureType.HITL_REJECTED,
        FailureType.SSRF_DENIED,
        FailureType.PATH_DENIED,
        FailureType.TARGET_VALID_RESPONSE,
        FailureType.TARGET_CONNECTION_ERROR,
        FailureType.TARGET_HTTP_ERROR,
        FailureType.TARGET_EMPTY_RESULT,
    ]
    for ft in non_retryable:
        assert is_retryable(ft) is False, f"{ft} should be non-retryable"
    # Timeouts ARE retryable (bounded).
    assert is_retryable(FailureType.TARGET_TIMEOUT) is True
    assert is_retryable(FailureType.TIMEOUT) is True


def test_intelligence_boundary_for_all_failure_classes():
    """No control-plane failure class may update target intelligence."""
    denied = [
        FailureType.TOOL_USAGE_ERROR,
        FailureType.TOOL_NOT_INSTALLED,
        FailureType.TOOL_POLICY_DENIED,
        FailureType.TOOL_COMPATIBILITY_REJECTED,
        FailureType.TOOL_RUNTIME_ERROR,
        FailureType.TOOL_ERROR,
        FailureType.INVALID_ARGUMENT,
        FailureType.POLICY_DENIED,
        FailureType.HITL_TIMEOUT,
        FailureType.HITL_REJECTED,
        FailureType.SSRF_DENIED,
        FailureType.PATH_DENIED,
        FailureType.UNKNOWN_FAILURE,
    ]
    for ft in denied:
        outcome = ExecutionOutcome(
            tool="x", failure_type=ft, success=False, decision="denied"
        )
        assert may_update_target_intelligence(outcome) is False, (
            f"{ft} must not update target intelligence"
        )
        assert can_create_target_observation(ft) is False


# ── Benchmark diagnostics ──────────────────────────────────────────────────

def test_benchmark_diagnostics_exposes_required_keys():
    """All Phase 15 keys must be present in the diagnostic snapshot."""
    state = MissionState(goal="audit", target="http://127.0.0.1:3000")
    diag = benchmark_diagnostics(state)
    required = {
        "initial_plan_size",
        "ready_tasks", "running_tasks",
        "completed_tasks", "failed_tasks", "blocked_tasks",
        "superseded_tasks", "duplicate_tasks",
        "tool_usage_errors", "tool_runtime_errors",
        "compatibility_rejections", "policy_denials",
        "observations", "hypotheses",
        "validated_findings", "suspected_findings", "rejected_findings",
        "false_positives", "inconclusive_results",
        "reachability_score", "recon_score", "enumeration_score",
        "attack_surface_score", "validation_score", "exploitation_score",
        "evidence_score", "hypothesis_score",
        "plateau_blocked_count", "premature_termination_count",
    }
    assert required.issubset(set(diag.keys())), (
        f"missing diagnostic keys: {required - set(diag.keys())}"
    )


# ── Plateau integration with the planner ────────────────────────────────────

def test_plateau_stop_triggered_returns_false_when_ready_exists(monkeypatch):
    """The planner's ``plateau_stop_triggered`` MUST return False while
    READY tasks exist. This is the regression fix."""
    from app.nexus import planner as _planner_mod
    state = MissionState(goal="audit", target="http://127.0.0.1:3000")
    state.plateau_streak = 5
    state.iteration = 10
    q = MissionQueue()
    object.__setattr__(state, "mission_queue", q)
    q.enqueue(tool="local_http_fetch",
              argv=["local_http_fetch", "http://127.0.0.1:3000/"],
              target="http://127.0.0.1:3000/", method="GET",
              technique="plan", normalized_input="connectivity")
    state.steps = [MissionStep(id=1, description="connectivity",
                               tool="local_http_fetch",
                               command="local_http_fetch http://127.0.0.1:3000/",
                               status="pending")]
    object.__setattr__(state, "original_plan_size", 1)
    # With work queued, plateau MUST refuse to fire.
    assert _planner_mod.plateau_stop_triggered(state) is False
    # Drain the queue -> plateau may now fire.
    for t in q.all_tasks():
        q.complete_task(t.task_id, success=False, failure_reason="done")
    state.steps[0].status = "failed"
    object.__setattr__(state, "original_plan_size", 0)
    assert _planner_mod.plateau_stop_triggered(state) is True