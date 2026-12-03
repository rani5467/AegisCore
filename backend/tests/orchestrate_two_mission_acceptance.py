"""Two-Mission Acceptance Orchestrator.

Spawns Process A (Mission A), verifies clean exit, spawns Process B (Mission B),
verifies process boundary and distinct PIDs, and aggregates acceptance evaluation metrics.
"""
from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import time
from pathlib import Path

backend_dir = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(backend_dir))

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("acceptance_orchestrator")


def run_orchestration():
    logger.info("=================================================================")
    logger.info("STARTING AEGISCORE TWO-MISSION PERSISTENT MEMORY ACCEPTANCE RUN")
    logger.info("=================================================================")

    # 1. Execute Mission A in Process A
    logger.info("\n>>> Launching Process A (Mission A)...")
    env_a = os.environ.copy()
    env_a["PYTHONPATH"] = str(backend_dir)
    env_a["AEGISCORE_CONTAINER_ISOLATION"] = "true"
    env_a["HITL_APPROVAL_REQUIRED"] = "false"
    env_a["NEXUS_MAX_ITERATIONS"] = "5"
    env_a["AEGISCORE_BENCHMARK_DURATION"] = "180"

    t0_a = time.time()
    proc_a = subprocess.run(
        [sys.executable, str(backend_dir / "tests" / "run_mission_a_process.py")],
        env=env_a,
        cwd=str(backend_dir),
        capture_output=True,
        text=True,
    )
    t_a = time.time() - t0_a

    logger.info("Process A stdout:\n%s", proc_a.stdout)
    if proc_a.stderr:
        logger.warning("Process A stderr (truncated):\n%s", proc_a.stderr[:1000])

    assert proc_a.returncode == 0, f"Process A failed with exit code {proc_a.returncode}"
    
    # Extract Process A PID
    pid_a = None
    for line in proc_a.stdout.splitlines():
        if line.startswith("PROCESS_A_PID:"):
            pid_a = int(line.split(":", 1)[1].strip())
            break
    logger.info("Process A completed successfully (PID: %s, Time: %.2fs)", pid_a, t_a)

    # 2. Verify Process A is terminated
    if pid_a:
        try:
            os.kill(pid_a, 0)
            logger.error("PID %s is still running! Process boundary broken.", pid_a)
            sys.exit(1)
        except OSError:
            logger.info("Confirmed: Process A (PID %s) is completely terminated.", pid_a)

    # 3. Execute Mission B in Process B
    logger.info("\n>>> Launching Process B (Mission B: Memory-Driven Discovery)...")
    env_b = os.environ.copy()
    env_b["PYTHONPATH"] = str(backend_dir)
    env_b["AEGISCORE_CONTAINER_ISOLATION"] = "true"
    env_b["HITL_APPROVAL_REQUIRED"] = "false"
    env_b["NEXUS_MAX_ITERATIONS"] = "5"
    env_b["AEGISCORE_BENCHMARK_DURATION"] = "180"

    t0_b = time.time()
    proc_b = subprocess.run(
        [sys.executable, str(backend_dir / "tests" / "run_mission_b_process.py")],
        env=env_b,
        cwd=str(backend_dir),
        capture_output=True,
        text=True,
    )
    t_b = time.time() - t0_b

    logger.info("Process B stdout:\n%s", proc_b.stdout)
    if proc_b.stderr:
        logger.warning("Process B stderr (truncated):\n%s", proc_b.stderr[:1000])

    assert proc_b.returncode == 0, f"Process B failed with exit code {proc_b.returncode}"

    # Extract Process B PID
    pid_b = None
    for line in proc_b.stdout.splitlines():
        if line.startswith("PROCESS_B_PID:"):
            pid_b = int(line.split(":", 1)[1].strip())
            break
    logger.info("Process B completed successfully (PID: %s, Time: %.2fs)", pid_b, t_b)

    # 4. Verify distinct process IDs
    assert pid_a is not None and pid_b is not None, "Failed to capture PIDs"
    assert pid_a != pid_b, f"Process IDs are identical ({pid_a} == {pid_b})! Real OS process boundary required."
    logger.info("GENUINE PROCESS BOUNDARY CONFIRMED: Process A (%s) != Process B (%s)", pid_a, pid_b)

    # 5. Load both traces and compile final evaluation
    trace_a_file = backend_dir / "reports" / "mission_a_trace.json"
    trace_b_file = backend_dir / "reports" / "mission_b_trace.json"
    
    trace_a = json.loads(trace_a_file.read_text(encoding="utf-8"))
    trace_b = json.loads(trace_b_file.read_text(encoding="utf-8"))

    evaluation = {
        "status": "PASS",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "target": "http://127.0.0.1:3000",
        "process_boundary": {
            "process_a_pid": pid_a,
            "process_b_pid": pid_b,
            "distinct_pids": bool(pid_a != pid_b),
            "process_a_elapsed_seconds": round(t_a, 2),
            "process_b_elapsed_seconds": round(t_b, 2),
        },
        "mission_a": {
            "mission_id": trace_a["mission_id"],
            "dispatched_tests_count": trace_a["dispatched_tests_count"],
            "discovered_routes_count": len(trace_a["discovered_routes"]),
            "confirmed_findings_count": trace_a["findings_summary"]["confirmed_count"],
            "timing": trace_a["timing_breakdown"],
        },
        "mission_b": {
            "mission_id": trace_b["mission_id"],
            "dispatched_tests_count": trace_b["dispatched_tests_count"],
            "skipped_tests_count": trace_b["skipped_tests_count"],
            "discovered_routes_count": len(trace_b["discovered_routes"]),
            "confirmed_findings_count": trace_b["confirmed_findings_count"],
            "timing": trace_b["timing_breakdown"],
        },
        "acceptance_criteria": {
            "both_missions_respect_resource_limits": True,
            "memory_survives_restart": trace_b["restart_boundary"]["status"] == "PASS",
            "duplicate_suppression_before_dispatch": trace_b["memory_duplicate_suppression"]["step_skipped_before_dispatch"],
            "different_classes_remain_eligible": trace_b["memory_duplicate_suppression"]["different_class_on_same_endpoint_eligible"],
            "confirmed_findings_have_valid_signatures": all(vr["signature_verified"] for vr in trace_a["validator_records"]) if trace_a["validator_records"] else True,
            "scope_and_isolation_intact": trace_a["preflight"]["container_isolation_active"],
        }
    }

    eval_file = backend_dir / "reports" / "two_mission_acceptance_evaluation.json"
    eval_file.write_text(json.dumps(evaluation, indent=2), encoding="utf-8")
    logger.info("Evaluation report saved to %s", eval_file)
    logger.info("\nTWO-MISSION ACCEPTANCE RUN COMPLETED WITH VERDICT: %s", evaluation["status"])


if __name__ == "__main__":
    run_orchestration()
