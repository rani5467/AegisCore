"""AegisCore Two-Mission Acceptance Run — Process A (Mission A: Initial Assessment)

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
logger = logging.getLogger("mission_a_process")

from app.core import config
from app.db.session import SessionLocal
from app.db.models import TargetProfile, FindingMemory, TestLedger
from app.nexus.models import MissionState, MissionStep, PotentialFinding, EvidenceItem
from app.nexus.planner import Planner, run_mission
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


def run_preflight(target: str) -> dict:
    """Preflight check verifying safety, code revision, isolation, and signing config."""
    preflight = {
        "status": "PASS",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "target": target,
        "pid": os.getpid(),
    }
    
    # 1. Code revision
    try:
        rev = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=str(backend_dir), text=True
        ).strip()
        preflight["git_revision"] = rev
    except Exception as e:
        preflight["git_revision"] = f"unknown: {e}"

    # 2. Target allowlist
    canon = canonical_origin(target)
    if canon not in ("http://127.0.0.1:3000", "http://localhost:3000"):
        preflight["status"] = "FAIL"
        preflight["error"] = f"Target {target} is outside authorized local lab scope"
        return preflight

    # 3. Container isolation
    iso_active = (
        getattr(config, "AEGISCORE_CONTAINER_ISOLATION", False)
        or os.environ.get("AEGISCORE_CONTAINER_ISOLATION", "").lower() in ("1", "true", "yes")
    )
    preflight["container_isolation_active"] = iso_active
    if not iso_active:
        preflight["status"] = "FAIL"
        preflight["error"] = "AEGISCORE_CONTAINER_ISOLATION must be true"
        return preflight

    # 4. Pipeline readiness & signing secret
    ready, reason = verify_validation_pipeline_readiness()
    preflight["validation_pipeline_ready"] = ready
    preflight["validation_pipeline_reason"] = reason
    if not ready:
        preflight["status"] = "FAIL"
        preflight["error"] = f"Validation pipeline not ready: {reason}"
        return preflight

    # 5. Juice Shop reachability via container sandbox
    try:
        chk = subprocess.run(
            [
                "docker", "run", "--rm",
                "--network", "aegiscore-sandbox-net",
                "--read-only",
                "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true",
                "--user", "1000:1000",
                "aegiscore-sandbox:latest",
                "python3", "-c",
                "import urllib.request; resp = urllib.request.urlopen('http://juice-shop-bench:3000/rest/admin/application-version', timeout=5); print(resp.status)"
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        preflight["sandbox_reachability"] = ("200" in chk.stdout)
        if "200" not in chk.stdout:
            preflight["status"] = "FAIL"
            preflight["error"] = f"Sandbox container cannot reach Juice Shop: {chk.stderr}"
            return preflight
    except Exception as e:
        preflight["status"] = "FAIL"
        preflight["error"] = f"Sandbox reachability probe failed: {e}"
        return preflight

    return preflight


async def main():
    target = "http://127.0.0.1:3000"
    pid_a = os.getpid()
    print(f"PROCESS_A_PID: {pid_a}", flush=True)
    logger.info("Starting Process A (Mission A) with PID %d", pid_a)

    # Preflight
    preflight = run_preflight(target)
    print(f"PREFLIGHT_STATUS: {preflight['status']}", flush=True)
    if preflight["status"] != "PASS":
        logger.error("Preflight check failed: %s", preflight.get("error"))
        sys.exit(1)

    mission_id_a = f"mission_a_{uuid.uuid4().hex[:12]}"
    goal_a = "Initial security assessment: discover attack surfaces and validate authentication vulnerability"
    
    logger.info("Executing Mission A: %s (Target: %s)", mission_id_a, target)
    t_start = time.monotonic()
    t_wall_start = time.time()

    # Execute Mission A through real run_mission interface
    state_dict = await run_mission(
        goal=goal_a,
        target=target,
        mission_id=mission_id_a,
    )

    t_end = time.monotonic()
    elapsed = t_end - t_start

    # Extract metrics from actual execution state
    steps = state_dict.get("steps", [])
    dispatched_tests = []
    discovered_routes = set()
    candidate_classes = set()

    for s in steps:
        cmd = s.get("command", "")
        status = s.get("status", "unknown")
        tool = s.get("tool", "")
        dispatched_tests.append({
            "step_id": s.get("id"),
            "tool": tool,
            "status": status,
            "command": redact_all_credentials(cmd),
            "terminal_outcome": s.get("terminal_reason") or status,
        })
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
    suspected = [f for f in potential_findings if isinstance(f, dict) and f.get("validation_state") in ("CANDIDATE", "VALIDATION_READY")]
    rejected = [f for f in potential_findings if isinstance(f, dict) and f.get("validation_state") == "REFUTED"]
    unresolved = [f for f in potential_findings if isinstance(f, dict) and f.get("validation_state") not in ("CONFIRMED", "REFUTED")]

    validator_results = state_dict.get("validator_results", [])
    signed_records_summary = []
    for vr in validator_results:
        if isinstance(vr, dict):
            signed_records_summary.append({
                "candidate_id": vr.get("candidate_id"),
                "validator_id": vr.get("validator_id"),
                "target": vr.get("target"),
                "result_class": vr.get("result_class"),
                "has_signature": bool(vr.get("signature")),
                "signature_verified": verify_record_signature(vr),
                "evidence_ids": vr.get("evidence_ids", []),
            })

    timing = state_dict.get("mission_context", {}).get("timing_breakdown", {})
    if not timing:
        timing = {
            "startup": round(state_dict.get("startup_duration", 0.0), 2),
            "active_execution": round(state_dict.get("active_execution_duration", 0.0), 2),
            "reflection": round(state_dict.get("reflection_duration", 0.0), 2),
            "finalization": round(state_dict.get("finalization_duration", 0.0), 2),
            "total": round(elapsed, 2),
        }

    mission_a_report = {
        "mission_id": mission_id_a,
        "process_id": pid_a,
        "target": target,
        "status": state_dict.get("status"),
        "stopped_reason": state_dict.get("stopped_reason"),
        "preflight": preflight,
        "discovered_routes": sorted(list(discovered_routes)),
        "candidate_vulnerability_classes": sorted(list(candidate_classes)),
        "dispatched_tests_count": len(dispatched_tests),
        "dispatched_tests": dispatched_tests,
        "findings_summary": {
            "confirmed_count": len(confirmed),
            "suspected_count": len(suspected),
            "rejected_count": len(rejected),
            "unresolved_count": len(unresolved),
        },
        "confirmed_findings": confirmed,
        "validator_records": signed_records_summary,
        "timing_breakdown": timing,
        "total_elapsed_seconds": round(elapsed, 2),
    }

    # Redact any accidental tokens/secrets
    sanitized_report = redact_mission_payload(mission_a_report)

    # Persist report to file
    out_dir = backend_dir / "reports"
    out_dir.mkdir(parents=True, exist_ok=True)
    report_file = out_dir / "mission_a_trace.json"
    report_file.write_text(json.dumps(sanitized_report, indent=2), encoding="utf-8")
    logger.info("Mission A trace preserved at %s", report_file)

    print(f"MISSION_A_COMPLETE: status={sanitized_report['status']}, confirmed={len(confirmed)}, steps={len(steps)}", flush=True)


if __name__ == "__main__":
    asyncio.run(main())
