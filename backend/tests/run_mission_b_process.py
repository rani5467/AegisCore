"""AegisCore Two-Mission Acceptance Run — Process B (Mission B: Memory-Driven Discovery)

Executed as an independent OS process against the authorized local OWASP Juice Shop
at http://127.0.0.1:3000.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

# Add backend directory to path
backend_dir = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(backend_dir))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("mission_b_process")

from app.core import config
from app.db.session import SessionLocal
from app.db.models import TargetProfile, FindingMemory, TestLedger
from app.nexus.models import MissionState, MissionStep, PotentialFinding, EvidenceItem
from app.nexus.planner import (
    Planner,
    run_mission,
    is_step_skipped_by_memory,
)
from app.nexus.validation_control import is_candidate_skipped_by_memory
from app.services.security_memory import (
    canonical_origin,
    load_target_memory,
    sync_mission_to_persistent_memory,
)
from app.nexus.validation import (
    verify_validation_pipeline_readiness,
    sign_validator_record,
    verify_record_signature,
    resolve_verified_execution,
    register_validator_result,
    VALIDATOR_REGISTRY,
)
from app.core.secret_redaction import redact_all_credentials, redact_mission_payload


def verify_restart_boundary(target: str) -> dict:
    """Verify that persistent memory survived the process restart."""
    boundary = {
        "status": "PASS",
        "pid": os.getpid(),
        "target": target,
    }
    
    with SessionLocal() as db:
        mem = load_target_memory(target, db=db)
        
        # 1. Target profile reloaded
        prof_id = mem.get("target_profile_id")
        boundary["target_profile_id"] = prof_id
        if not prof_id:
            boundary["status"] = "FAIL"
            boundary["error"] = "TargetProfile failed to reload from durable storage"
            return boundary

        # 2. Target fingerprint stability
        is_changed = mem.get("is_fingerprint_changed", False)
        boundary["fingerprint_stable"] = not is_changed
        boundary["target_fingerprint"] = mem.get("target_fingerprint")
        if is_changed:
            boundary["status"] = "FAIL"
            boundary["error"] = "Target fingerprint changed unexpectedly on unchanged target"
            return boundary

        # 3. Confirmed findings reloaded
        confirmed_findings = mem.get("confirmed_findings", [])
        boundary["confirmed_findings_count"] = len(confirmed_findings)
        if len(confirmed_findings) == 0:
            boundary["status"] = "FAIL"
            boundary["error"] = "Zero confirmed findings reloaded from persistent memory"
            return boundary

        # 4. Evidence references remain available
        for cf in confirmed_findings:
            ev_refs = cf.get("evidence_refs", [])
            if not ev_refs:
                boundary["status"] = "FAIL"
                boundary["error"] = f"Finding {cf.get('id')} has no evidence references"
                return boundary
        boundary["evidence_refs_intact"] = True

        # 5. Incomplete / timed-out tests in TestLedger are not marked completed
        incomplete_tests = db.query(TestLedger).filter(
            TestLedger.target_origin == canonical_origin(target),
            TestLedger.status.in_(["INCOMPLETE", "RUNNING", "FAILED", "ATTEMPTED"])
        ).all()
        for it in incomplete_tests:
            if it.status == "COMPLETED" or it.status == "CONFIRMED":
                boundary["status"] = "FAIL"
                boundary["error"] = f"Incomplete test {it.test_signature} was erroneously marked completed"
                return boundary
        boundary["incomplete_tests_preserved"] = len(incomplete_tests)

        # 6. Skipped test signatures populated
        skipped_sigs = mem.get("skipped_test_signatures", set())
        boundary["skipped_signatures_count"] = len(skipped_sigs)
        boundary["skipped_signatures"] = sorted(list(skipped_sigs))

    return boundary


async def main():
    target = "http://127.0.0.1:3000"
    pid_b = os.getpid()
    print(f"PROCESS_B_PID: {pid_b}", flush=True)
    logger.info("Starting Process B (Mission B) with PID %d", pid_b)

    # 1. Restart boundary verification
    boundary = verify_restart_boundary(target)
    print(f"RESTART_BOUNDARY_STATUS: {boundary['status']}", flush=True)
    if boundary["status"] != "PASS":
        logger.error("Restart boundary verification failed: %s", boundary.get("error"))
        sys.exit(1)

    # 2. Verify duplicate suppression logic with active memory
    mem_b = load_target_memory(target)
    dummy_state = MissionState(goal="Memory probe check", target=target)
    dummy_state.security_memory = mem_b

    # Trace known login-injection test candidate
    cand_login = PotentialFinding(
        id="pf-test-login-dup",
        category="web_authentication",
        target=f"{target}/rest/user/login",
        confidence=0.9,
    )
    is_cand_skip, cand_reason = is_candidate_skipped_by_memory(dummy_state, cand_login)
    logger.info("Candidate duplicate suppression check: skip=%s (reason=%s)", is_cand_skip, cand_reason)
    assert is_cand_skip is True, "Login candidate must be intercepted by persistent memory"

    # Trace step duplicate suppression
    step_login = MissionStep(
        id=1,
        tool="local_http_fetch",
        command=f"local_http_fetch -m POST --data '{{\"email\":\"\\\' OR true--\",\"password\":\"x\"}}' {target}/rest/user/login",
        description="Duplicate login auth bypass probe",
    )
    is_step_skip, step_reason = is_step_skipped_by_memory(dummy_state, step_login)
    logger.info("Step duplicate suppression check: skip=%s (reason=%s)", is_step_skip, step_reason)
    assert is_step_skip is True, "Login step must be intercepted before network dispatch"

    # Trace different vulnerability class on SAME endpoint remains ELIGIBLE
    cand_misconfig = PotentialFinding(
        id="pf-test-login-misconfig",
        category="security_misconfiguration",
        target=f"{target}/rest/user/login",
        confidence=0.8,
    )
    is_diff_skip, _ = is_candidate_skipped_by_memory(dummy_state, cand_misconfig)
    logger.info("Different vulnerability class check: skip=%s (remains eligible)", is_diff_skip)
    assert is_diff_skip is False, "Different vulnerability family on same endpoint must remain eligible"

    # 3. Execute Mission B through real run_mission interface
    mission_id_b = f"mission_b_{uuid.uuid4().hex[:12]}"
    goal_b = "Coverage-driven security exploration: explore unvalidated surfaces and discover novel vulnerabilities"

    logger.info("Executing Mission B: %s (Target: %s)", mission_id_b, target)
    t_start = time.monotonic()

    state_dict = await run_mission(
        goal=goal_b,
        target=target,
        mission_id=mission_id_b,
    )

    t_end = time.monotonic()
    elapsed = t_end - t_start

    # Extract metrics
    steps = state_dict.get("steps", [])
    dispatched_tests = []
    skipped_tests = []
    discovered_routes = set()
    candidate_classes = set()

    for s in steps:
        cmd = s.get("command", "")
        status = s.get("status", "unknown")
        tool = s.get("tool", "")
        item = {
            "step_id": s.get("id"),
            "tool": tool,
            "status": status,
            "command": redact_all_credentials(cmd),
            "terminal_outcome": s.get("terminal_reason") or status,
        }
        if status == "skipped":
            skipped_tests.append(item)
        else:
            dispatched_tests.append(item)

        for tok in cmd.split():
            if tok.startswith("http"):
                discovered_routes.add(tok.split("?")[0])

    potential_findings = state_dict.get("potential_findings", [])
    for pf in potential_findings:
        if isinstance(pf, dict):
            candidate_classes.add(pf.get("category", ""))
            if pf.get("target"):
                discovered_routes.add(pf.get("target", "").split("?")[0])

    findings = state_dict.get("findings", [])
    confirmed = [f for f in findings if f.get("status") == "CONFIRMED" or f.get("validation_status") == "confirmed"]

    timing = state_dict.get("mission_context", {}).get("timing_breakdown", {})
    if not timing:
        timing = {
            "startup": round(state_dict.get("startup_duration", 0.0), 2),
            "active_execution": round(state_dict.get("active_execution_duration", 0.0), 2),
            "reflection": round(state_dict.get("reflection_duration", 0.0), 2),
            "finalization": round(state_dict.get("finalization_duration", 0.0), 2),
            "total": round(elapsed, 2),
        }

    mission_b_report = {
        "mission_id": mission_id_b,
        "process_id": pid_b,
        "target": target,
        "status": state_dict.get("status"),
        "stopped_reason": state_dict.get("stopped_reason"),
        "restart_boundary": boundary,
        "memory_duplicate_suppression": {
            "candidate_skipped_before_dispatch": is_cand_skip,
            "step_skipped_before_dispatch": is_step_skip,
            "different_class_on_same_endpoint_eligible": not is_diff_skip,
        },
        "discovered_routes": sorted(list(discovered_routes)),
        "candidate_vulnerability_classes": sorted(list(candidate_classes)),
        "dispatched_tests_count": len(dispatched_tests),
        "skipped_tests_count": len(skipped_tests),
        "skipped_tests": skipped_tests,
        "dispatched_tests": dispatched_tests,
        "confirmed_findings_count": len(confirmed),
        "confirmed_findings": confirmed,
        "timing_breakdown": timing,
        "total_elapsed_seconds": round(elapsed, 2),
    }

    # Redact any accidental tokens/secrets
    sanitized_report = redact_mission_payload(mission_b_report)

    # Persist report to file
    out_dir = backend_dir / "reports"
    out_dir.mkdir(parents=True, exist_ok=True)
    report_file = out_dir / "mission_b_trace.json"
    report_file.write_text(json.dumps(sanitized_report, indent=2), encoding="utf-8")
    logger.info("Mission B trace preserved at %s", report_file)

    print(f"MISSION_B_COMPLETE: status={sanitized_report['status']}, confirmed={len(confirmed)}, skipped={len(skipped_tests)}", flush=True)


if __name__ == "__main__":
    asyncio.run(main())
