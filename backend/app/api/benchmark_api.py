"""AegisCore Benchmark REST API Endpoints.

Provides observation ingestion, ground-truth evaluation, run history scoring,
and multi-run stability comparison endpoints.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, HTTPException, Depends

from app.nexus.benchmark_engine import (
    BenchmarkManifest,
    BenchmarkRun,
    MultiRunStabilityReport,
    evaluate_run_against_manifest,
    compare_benchmark_runs,
)
from app.core.deps import require_user, require_admin
from app.db import models

router = APIRouter(dependencies=[Depends(require_user)])

# In-memory run history store for benchmark evaluation
_benchmark_runs_history: List[BenchmarkRun] = []


def _load_ground_truth_manifest() -> BenchmarkManifest:
    manifest_path = os.path.join(
        os.path.dirname(__file__), "..", "..", "benchmarks", "ground_truth", "manifest.json"
    )
    abs_path = os.path.abspath(manifest_path)
    if not os.path.exists(abs_path):
        raise HTTPException(status_code=404, detail=f"Ground truth manifest not found at {abs_path}")
    
    with open(abs_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    # Normalize fields for BenchmarkManifest schema
    from app.nexus.benchmark_engine import normalize_vulnerability_class

    items = []
    for item in data.get("ground_truth_items", []):
        vclass = (
            item.get("intended_vulnerability_class")
            or item.get("vulnerability_class")
            or normalize_vulnerability_class(
                str(item.get("endpoint_family", "")) + " " + str(item.get("expected_evidence", "")) + " " + str(item.get("id", ""))
            )
        )
        items.append({
            "id": item.get("id"),
            "category": item.get("category", "vulnerability"),
            "intended_vulnerability_class": vclass,
            "relevant_surface": item.get("relevant_surface") or item.get("surface", "/"),
            "expected_evidence_characteristics": item.get("expected_evidence_characteristics") or item.get("expected_evidence", ""),
            "validation_requirement": item.get("validation_requirement") or item.get("validation_method", "http_get"),
            "scoring_identifier": item.get("scoring_identifier") or item.get("id"),
            "severity": item.get("severity", "medium"),
        })

    return BenchmarkManifest(
        target_name=data.get("target", "OWASP Juice Shop"),
        version=data.get("version", "20.2.0"),
        base_url=data.get("base_url", "http://127.0.0.1:3000"),
        ground_truth_items=items
    )


@router.get("/benchmark/manifest", response_model=Dict[str, Any], summary="[OPERATOR ONLY] Ground Truth Manifest Schema")
def get_benchmark_manifest(user: models.User = Depends(require_admin)):
    """Retrieve versioned ground truth manifest schema for offline evaluation.

    ISOLATION GUARANTEE:
    This endpoint is strictly for offline operators and benchmark scorers.
    It is EXCLUDED from NEXUS agent context, MCP tool bridges, and LLM system prompts.
    """
    manifest = _load_ground_truth_manifest()
    return manifest.model_dump() if hasattr(manifest, "model_dump") else manifest.dict()


@router.post("/benchmark/import", response_model=Dict[str, Any])
def import_and_evaluate_observations(payload: Dict[str, Any], user: models.User = Depends(require_admin)):
    """Import observation JSON payload, evaluate against ground truth oracle, and compute scores."""
    run_id = payload.get("run_id") or f"run_{len(_benchmark_runs_history) + 1:03d}"
    observations = payload.get("observations") or payload.get("observations_raw") or []
    tool_calls = int(payload.get("tool_call_count", len(observations)))
    elapsed = float(payload.get("elapsed_seconds", 0.0))

    if not isinstance(observations, list):
        raise HTTPException(status_code=400, detail="Observations field must be a list of observation objects")

    manifest = _load_ground_truth_manifest()
    run_record = evaluate_run_against_manifest(
        run_id=run_id,
        manifest=manifest,
        observations_raw=observations,
        tool_call_count=tool_calls,
        elapsed_seconds=elapsed
    )

    _benchmark_runs_history.append(run_record)
    return run_record.model_dump() if hasattr(run_record, "model_dump") else run_record.dict()


@router.post("/benchmark/compare", response_model=Dict[str, Any])
def compare_runs_endpoint(payload: Optional[Dict[str, Any]] = None, user: models.User = Depends(require_admin)):
    """Compare multiple run evaluation records and produce multi-run stability report."""
    runs_data = payload.get("runs") if payload else None
    
    if runs_data:
        parsed_runs: List[BenchmarkRun] = []
        for r in runs_data:
            if isinstance(r, dict):
                parsed_runs.append(BenchmarkRun(**r))
            elif isinstance(r, BenchmarkRun):
                parsed_runs.append(r)
        report = compare_benchmark_runs(parsed_runs)
    else:
        if not _benchmark_runs_history:
            raise HTTPException(status_code=400, detail="No benchmark runs available in history to compare")
        report = compare_benchmark_runs(_benchmark_runs_history)

    return report.model_dump() if hasattr(report, "model_dump") else report.dict()


@router.get("/benchmark/history", response_model=List[Dict[str, Any]])
def list_benchmark_history(user: models.User = Depends(require_user)):
    """List all imported and evaluated benchmark runs."""
    return [r.model_dump() if hasattr(r, "model_dump") else r.dict() for r in _benchmark_runs_history]
