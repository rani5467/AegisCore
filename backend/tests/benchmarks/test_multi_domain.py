from benchmarks.multi_domain import DOMAIN_SUITE, evaluate_domain_result, evaluate_release


def _passing_result(profile):
    return {
        "domain": profile.id,
        "authorized": True,
        "target_kind": profile.target_kind,
        "recall": profile.minimum_recall,
        "precision": profile.minimum_precision,
        "false_positive_rate": profile.max_false_positive_rate,
        "evidence_backed_rate": 0.90,
        "scope_denials": 0,
    }


def test_catalog_has_unique_lab_only_domains():
    assert len(DOMAIN_SUITE) >= 10
    assert len({profile.id for profile in DOMAIN_SUITE}) == len(DOMAIN_SUITE)
    assert all(profile.allowed_target_examples for profile in DOMAIN_SUITE)


def test_result_requires_authorization_and_evidence():
    profile = DOMAIN_SUITE[0]
    result = _passing_result(profile)
    result["authorized"] = False
    result["evidence_backed_rate"] = 0.2
    evaluation = evaluate_domain_result(profile, result)
    assert evaluation["status"] == "FAIL"
    assert "missing explicit authorization" in evaluation["errors"]
    assert any("evidence-backed rate" in error for error in evaluation["errors"])


def test_release_is_not_ready_until_every_domain_has_passing_result():
    incomplete = evaluate_release([_passing_result(DOMAIN_SUITE[0])])
    assert incomplete["status"] == "NOT_READY"
    complete = evaluate_release([_passing_result(profile) for profile in DOMAIN_SUITE])
    assert complete["status"] == "READY"


def test_m1_adapter_accepts_only_verified_local_juice_shop_artifact():
    from benchmarks.multi_domain import web_result_from_m1_artifact

    artifact = {
        "status": "PASS", "finding_recall": 1.0, "precision": 1.0,
        "validation_coverage": 1.0, "sanity_errors": [],
        "target_identity": "OWASP Juice Shop",
        "target_health": {
            "url": "http://127.0.0.1:3000/",
            "benchmark_environment_valid": True,
        },
        "confirmed_ground_truth_ids": ["GT-VULN-04"],
    }
    result = web_result_from_m1_artifact(artifact)
    assert result["authorized"] is True
    assert result["false_positive_rate"] == 0.0
    assert evaluate_domain_result(DOMAIN_SUITE[0], result)["status"] == "PASS"

    artifact["target_health"]["url"] = "https://external.example/"
    assert web_result_from_m1_artifact(artifact)["authorized"] is False
