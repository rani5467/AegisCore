from benchmarks import run_benchmark


def test_validation_trace_redacts_outputs_and_keeps_provenance_identities():
    trace = run_benchmark._validation_trace({
        "findings": [{"id": "f1", "affected_asset": "http://lab/path", "output": "secret"}],
        "validator_results": [{"validator_id": "sqli_error_oracle", "target": "http://lab/path", "fact": "secret"}],
    })
    assert trace["findings"] == [{"id": "f1", "candidate_id": None, "category": None,
                                   "affected_asset": "http://lab/path", "validation_status": None,
                                   "finding_status": None, "validator_id": None,
                                   "evidence_refs": None, "validation_evidence_refs": None}]
    assert "fact" not in trace["validator_results"][0]


def test_unavailable_target_is_not_scored(monkeypatch, tmp_path):
    monkeypatch.setattr(run_benchmark, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(run_benchmark, "check_target_health", lambda: {
        "target_reachable": False,
        "target_identity_verified": False,
        "benchmark_environment_valid": False,
        "benchmark_version_recorded": run_benchmark.BENCHMARK_VERSION,
        "reason": "TARGET_UNAVAILABLE: test target offline",
    })
    result = run_benchmark.run_benchmark_suite()
    assert result["status"] == "INVALID"
    assert result["missions_evaluated"] == 0
    assert all(mission["status"] == "NOT_RUN" for mission in result["mission_results"])
    assert all(mission["surface_coverage"] is None for mission in result["mission_results"])


def test_residual_audit_reports_global_flag_model():
    from tests.benchmarks.residual_risk_audit import audit_r2_mcp_flags
    result = audit_r2_mcp_flags()
    assert result["denylist_model"] == "global_flag_set"
    assert "run_nmap" in result["covered_by_denylist"]
    assert "run_sqlmap" in result["uncovered_tools"]


def test_single_mission_selection_keeps_unavailable_targets_unscored(monkeypatch, tmp_path):
    monkeypatch.setattr(run_benchmark, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(run_benchmark, "check_target_health", lambda: {
        "target_reachable": False,
        "target_identity_verified": False,
        "benchmark_environment_valid": False,
        "benchmark_version_recorded": run_benchmark.BENCHMARK_VERSION,
        "reason": "TARGET_UNAVAILABLE: test target offline",
    })
    result = run_benchmark.run_benchmark_suite(["M1"])
    assert result["status"] == "INVALID"
    assert [mission["mission_id"] for mission in result["mission_results"]] == ["M1"]
