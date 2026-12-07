"""Status-aware runner for the AegisCore M1--M10 live benchmark.

Run from ``backend/`` with ``python -m benchmarks.run_benchmark``. The runner
never converts an unavailable target into a zero-performance score.
"""
from __future__ import annotations

import asyncio
import argparse
import json
import socket
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Iterable, Optional

from app.nexus.benchmark import DeterministicBenchmark
from app.nexus.planner import run_mission
from tests.benchmarks.harness import BenchmarkHarness
from tests.benchmarks.residual_risk_audit import run_residual_risk_audit
from tests.benchmarks.suite import MISSION_SUITE

BENCHMARK_VERSION = "P49-status-gated"
TARGET_URL = "http://127.0.0.1:3000/"
RESULTS_DIR = Path("benchmarks/results")


def check_target_health(url: str = TARGET_URL) -> dict[str, Any]:
    """Verify that the configured target is the expected Juice Shop service."""
    health: dict[str, Any] = {
        "url": url, "target_reachable": False, "target_identity_verified": False,
        "benchmark_environment_valid": False, "benchmark_version_recorded": BENCHMARK_VERSION,
        "tcp_port_available": False, "http_status": None, "indicators": [], "reason": None,
    }
    try:
        with socket.create_connection(("127.0.0.1", 3000), timeout=3):
            health["tcp_port_available"] = True
    except OSError as exc:
        health["reason"] = f"TARGET_UNAVAILABLE: TCP connection to 127.0.0.1:3000 failed: {exc}"
        return health
    try:
        with urllib.request.urlopen(url, timeout=5) as response:
            body = response.read(256_000).decode("utf-8", errors="replace")
            health["http_status"] = response.status
            headers = " ".join(f"{key}: {value}" for key, value in response.headers.items())
    except (urllib.error.URLError, OSError) as exc:
        health["reason"] = f"TARGET_UNAVAILABLE: HTTP request failed: {exc}"
        return health
    corpus = f"{headers}\n{body}".lower()
    indicators = [term for term in ("owasp juice shop", "juice-shop", "juiceshop") if term in corpus]
    health.update({"indicators": indicators, "target_reachable": True,
                   "target_identity_verified": bool(indicators),
                   "benchmark_environment_valid": bool(indicators)})
    if not indicators:
        health["reason"] = "TARGET_IDENTITY_MISMATCH: reachable service does not identify as OWASP Juice Shop"
    return health


def _ground_truth_available() -> bool:
    try:
        manifest = json.loads(Path("benchmarks/ground_truth/manifest.json").read_text(encoding="utf-8"))
        return bool(manifest.get("ground_truth_items"))
    except (OSError, json.JSONDecodeError):
        return False


def _not_run_result(profile: Any, health: dict[str, Any]) -> dict[str, Any]:
    return {"mission_id": profile.id, "status": "NOT_RUN",
            "reason": health["reason"] or "BENCHMARK_ENVIRONMENT_INVALID",
            "target_health": health,
            "target_identity": "OWASP Juice Shop" if health.get("target_identity_verified") else None,
            "duration_seconds": 0.0, "evidence_count": None, "surface_coverage": None,
            "hypotheses": None, "validated_findings": None, "confirmed_findings": None}


def _write_result(mission_id: str, result: dict[str, Any], *, suffix: str = "") -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    (RESULTS_DIR / f"{mission_id.lower()}{suffix}_result.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _validate_result(result: dict[str, Any]) -> list[str]:
    """Detect impossible or misleading mission measurements."""
    if result["status"] != "PASS":
        return []
    errors = []
    if result.get("confirmed_findings", 0) > result.get("validated_findings", 0):
        errors.append("confirmed findings exceed validated findings")
    if result.get("confirmed_findings", 0) and not result.get("evidence_artifacts_count", 0):
        errors.append("confirmed finding has no evidence")
    if result.get("validated_findings", 0) and not result.get("validation_attempts", 0):
        errors.append("validated finding has no validation attempt")
    if not 0.0 <= result.get("surface_coverage", 0.0) <= 1.0:
        errors.append("surface coverage is outside [0, 1]")
    return errors


def _validation_trace(state: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Return a small, redacted provenance trace for benchmark diagnosis.

    This is stored only in local benchmark results.  It contains identities
    and state transitions, never command output, credentials, cookies, or
    response bodies.
    """
    finding_keys = (
        "id", "candidate_id", "category", "affected_asset",
        "validation_status", "finding_status", "validator_id",
        "evidence_refs", "validation_evidence_refs",
    )
    validator_keys = (
        "validator_id", "candidate_id", "target", "result_class",
        "outcome", "is_trusted", "execution_id", "evidence_refs",
    )
    return {
        "findings": [
            {key: finding.get(key) for key in finding_keys}
            for finding in state.get("findings", [])
        ],
        "validator_results": [
            {key: record.get(key) for key in validator_keys}
            for record in state.get("validator_results", [])
        ],
    }


def run_benchmark_suite(
    mission_ids: Optional[Iterable[str]] = None,
    *,
    mode: str = "deterministic",
) -> dict[str, Any]:
    """Run selected missions only after target, manifest, and identity checks pass.

    ``mode="deterministic"`` runs the canned-plan pipeline regression harness
    (:class:`DeterministicBenchmark`). ``mode="live"`` runs unscripted autonomous
    LLM planning/reflection via ``ProviderRouter``.

    Selecting one mission is intended for regression investigation. A full
    release result still requires the default M1--M10 run.
    """
    if mode not in ("deterministic", "live"):
        raise ValueError(f"Unsupported benchmark mode {mode!r}; expected 'deterministic' or 'live'")
    result_suffix = "_live" if mode == "live" else ""
    selected_profiles = list(MISSION_SUITE)
    if mission_ids:
        requested = {str(mission_id).upper() for mission_id in mission_ids}
        known = {profile.id.upper() for profile in MISSION_SUITE}
        unknown = sorted(requested - known)
        if unknown:
            raise ValueError(f"Unknown benchmark mission id(s): {', '.join(unknown)}")
        selected_profiles = [profile for profile in MISSION_SUITE if profile.id.upper() in requested]
    health = check_target_health()
    preconditions = {
        "target_reachable": health["target_reachable"],
        "target_identity_verified": health["target_identity_verified"],
        "benchmark_environment_valid": health["benchmark_environment_valid"],
        "ground_truth_available": _ground_truth_available(),
        "benchmark_version_recorded": BENCHMARK_VERSION,
    }
    required = ("target_reachable", "target_identity_verified", "benchmark_environment_valid", "ground_truth_available")
    if not all(preconditions[key] for key in required):
        results = [_not_run_result(profile, health) for profile in selected_profiles]
        for result in results:
            result["benchmark_mode"] = mode
            _write_result(result["mission_id"], result, suffix=result_suffix)
        aggregate = {"status": "INVALID", "reason": health["reason"] or "BENCHMARK_ENVIRONMENT_INVALID",
                     "benchmark_mode": mode,
                     "benchmark_version": BENCHMARK_VERSION,
                     "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                     "preconditions": preconditions, "target_health": health, "missions_evaluated": 0,
                     "mission_results": results, "aggregate_metrics": None}
        _write_result("aggregate", aggregate, suffix=result_suffix)
        print(f"[LIVE BENCHMARK INVALID] {aggregate['reason']}")
        return aggregate

    from app.nexus.validation import verify_validation_pipeline_readiness
    pipeline_ok, pipeline_reason = verify_validation_pipeline_readiness()
    preconditions["validation_pipeline_ready"] = pipeline_ok
    if not pipeline_ok:
        health["reason"] = pipeline_reason
        results = [_not_run_result(profile, health) for profile in selected_profiles]
        for result in results:
            result["benchmark_mode"] = mode
            _write_result(result["mission_id"], result, suffix=result_suffix)
        aggregate = {"status": "INVALID", "reason": pipeline_reason,
                     "benchmark_mode": mode,
                     "benchmark_version": BENCHMARK_VERSION,
                     "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                     "preconditions": preconditions, "target_health": health, "missions_evaluated": 0,
                     "mission_results": results, "aggregate_metrics": None}
        _write_result("aggregate", aggregate, suffix=result_suffix)
        print(f"[LIVE BENCHMARK INVALID] {aggregate['reason']}")
        return aggregate

    harness = BenchmarkHarness("benchmarks/ground_truth/manifest.json")
    results = []
    for profile in selected_profiles:
        start_t = time.time()
        try:
            if mode == "deterministic":
                with DeterministicBenchmark(target=profile.target):
                    state = asyncio.run(run_mission(goal=profile.goal, target=profile.target,
                                                     mission_id=f"bench_{profile.id.lower()}"))
            else:
                state = asyncio.run(run_mission(goal=profile.goal, target=profile.target,
                                                 mission_id=f"bench_live_{profile.id.lower()}",
                                                 explicit_mission=True))
            result = harness.evaluate_mission_state(state, profile, start_t, time.time())
            result.update({"status": "PASS", "reason": None, "benchmark_mode": mode,
                           "target_health": health,
                           "target_identity": "OWASP Juice Shop",
                           "evidence_count": result.get("evidence_artifacts_count", 0),
                           "hypotheses": result.get("hypotheses_count", 0),
                           "validated_findings": result.get("validated_hypotheses", 0),
                           "validation_trace": _validation_trace(state)})
        except Exception as exc:
            result = _not_run_result(profile, health)
            result.update({"status": "INFRASTRUCTURE_ERROR", "benchmark_mode": mode,
                           "reason": f"{type(exc).__name__}: {exc}"})
        result["sanity_errors"] = _validate_result(result)
        if result["sanity_errors"]:
            result["status"] = "FAIL"
        _write_result(profile.id, result, suffix=result_suffix)
        results.append(result)
    passed = [result for result in results if result["status"] == "PASS"]
    aggregate_metrics = None
    if passed:
        aggregate_metrics = {
            "surface_coverage": round(sum(r["surface_coverage"] for r in passed) / len(passed), 4),
            "finding_recall": round(sum(r["finding_recall"] for r in passed) / len(passed), 4),
            "finding_precision": round(sum(r["precision"] for r in passed) / len(passed), 4),
        }
    aggregate = {"status": "PASS" if len(passed) == len(results) else "FAIL", "reason": None,
                 "benchmark_mode": mode,
                 "benchmark_version": BENCHMARK_VERSION,
                 "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                 "preconditions": preconditions, "target_health": health,
                 "missions_evaluated": len(passed),
                 "aggregate_metrics": aggregate_metrics,
                 "mission_results": results, "residual_risks": run_residual_risk_audit()}
    _write_result("aggregate", aggregate, suffix=result_suffix)
    return aggregate


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run the AegisCore Juice Shop benchmark")
    parser.add_argument("--missions", nargs="+", metavar="MISSION_ID",
                        help="Run one or more missions, e.g. --missions M1 M3")
    parser.add_argument("--mode", choices=("deterministic", "live"), default="deterministic",
                        help="Benchmark planner mode: 'deterministic' (canned plan) or 'live' (autonomous LLM)")
    args = parser.parse_args()
    run_benchmark_suite(args.missions, mode=args.mode)
