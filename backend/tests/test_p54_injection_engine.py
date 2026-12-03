"""P54: Injection & Query Defense Engine Tests.

Verifies:
1. SQLi schema and credential probe generation (dbSchema, unionSqlInjection).
2. Targeted account authentication injection (admin, jim, bender, ephemeral accountant).
3. NoSQL operator and JavaScript where-clause probe generation.
4. Deterministic evaluator logic for all injection categories.
5. Strict validator registration and fact signing.
6. Integration with BugBountyScheduler pipeline.
"""
import json
import pytest

from app.nexus.injection_engine import (
    InjectionProbe,
    InjectionResult,
    generate_all_injection_probes,
    generate_nosql_operator_probes,
    generate_nosql_where_probes,
    generate_sqli_auth_bypass_probes,
    generate_sqli_credential_probes,
    generate_sqli_schema_probes,
    evaluate_injection_result,
)
from app.nexus.validation import VALIDATOR_REGISTRY, CATEGORY_TO_VALIDATOR_MAP


# ── Test 1: SQLi Schema Probes ───────────────────────────────────────────────

def test_generate_sqli_schema_probes():
    """Verify SQLite and ANSI schema probes targeting products search."""
    probes = generate_sqli_schema_probes("http://127.0.0.1:3000")
    assert len(probes) >= 2
    for p in probes:
        assert p.category == "sql_injection"
        assert p.challenge_name == "dbSchemaChallenge"
        assert "/rest/products/search" in p.endpoint
        assert "UNION" in p.endpoint or "UNION" in p.probe_id
        assert p.validator_id == "sqli_error_oracle"
        assert p.remediation_guide


# ── Test 2: SQLi Credential Probes ───────────────────────────────────────────

def test_generate_sqli_credential_probes():
    """Verify credential exfiltration probes targeting Users table."""
    probes = generate_sqli_credential_probes("http://127.0.0.1:3000")
    assert len(probes) >= 1
    p = probes[0]
    assert p.challenge_name == "unionSqlInjectionChallenge"
    assert "Users" in p.endpoint
    assert p.category == "sql_injection"


# ── Test 3: SQLi Auth Bypass Probes ──────────────────────────────────────────

def test_generate_sqli_auth_bypass_probes():
    """Verify auth probes for admin, jim, bender, and ephemeral accountant."""
    probes = generate_sqli_auth_bypass_probes("http://127.0.0.1:3000")
    assert len(probes) == 4
    probe_ids = {p.probe_id for p in probes}
    assert "sqli_auth_bypass_admin" in probe_ids
    assert "sqli_auth_bypass_jim" in probe_ids
    assert "sqli_auth_bypass_bender" in probe_ids
    assert "sqli_auth_ephemeral_accountant" in probe_ids

    for p in probes:
        assert p.method == "POST"
        assert "/rest/user/login" in p.endpoint
        assert p.payload is not None
        assert "email" in p.payload
        assert p.validator_id == "auth_bypass_probe"


# ── Test 4: NoSQL Operator Probes ────────────────────────────────────────────

def test_generate_nosql_operator_probes():
    """Verify NoSQL operator injection probes targeting reviews endpoint."""
    probes = generate_nosql_operator_probes("http://127.0.0.1:3000")
    assert len(probes) >= 2
    for p in probes:
        assert p.category == "nosql_injection"
        assert p.challenge_name == "noSqlReviewsChallenge"
        assert p.method == "PATCH"
        assert "/rest/products/reviews" in p.endpoint
        assert isinstance(p.payload, dict)
        assert p.validator_id == "nosql_probe"


# ── Test 5: NoSQL Where-Clause Probes ────────────────────────────────────────

def test_generate_nosql_where_probes():
    """Verify NoSQL where-clause predicate probes targeting order tracking."""
    probes = generate_nosql_where_probes("http://127.0.0.1:3000")
    assert len(probes) >= 1
    p = probes[0]
    assert p.challenge_name == "noSqlOrdersChallenge"
    assert "/rest/track-order" in p.endpoint
    assert p.validator_id == "nosql_probe"


# ── Test 6: Combined Probe Generator ─────────────────────────────────────────

def test_generate_all_injection_probes():
    """Verify all injection categories are included in combined generator."""
    probes = generate_all_injection_probes("http://127.0.0.1:3000")
    assert len(probes) >= 9
    categories = {p.category for p in probes}
    assert "sql_injection" in categories
    assert "nosql_injection" in categories
    assert "web_authentication" in categories


# ── Test 7: Evaluation — Schema Exfiltration ─────────────────────────────────

def test_evaluate_sqli_schema_confirmed():
    """Evaluator confirms dbSchemaChallenge when CREATE TABLE is present."""
    probe = generate_sqli_schema_probes("http://127.0.0.1:3000")[0]
    resp = json.dumps({"status": "success", "data": [{"id": None, "name": "CREATE TABLE `Products` (`id` INTEGER...)"}]})
    res = evaluate_injection_result(probe, resp, 200)
    assert res.confirmed is True
    assert "CREATE TABLE" in res.evidence
    assert res.remediation_patch


def test_evaluate_sqli_schema_rejected():
    """Evaluator rejects when response does not contain schema definitions."""
    probe = generate_sqli_schema_probes("http://127.0.0.1:3000")[0]
    resp = json.dumps({"status": "success", "data": []})
    res = evaluate_injection_result(probe, resp, 200)
    assert res.confirmed is False


# ── Test 8: Evaluation — Credential Exfiltration ─────────────────────────────

def test_evaluate_sqli_credentials_confirmed():
    """Evaluator confirms unionSqlInjectionChallenge when emails and MD5 hashes exist."""
    probe = generate_sqli_credential_probes("http://127.0.0.1:3000")[0]
    resp = json.dumps({"status": "success", "data": [{"id": 1, "name": "admin@juice-sh.op", "description": "0192023a7bbd73250516f069df18b500"}]})
    res = evaluate_injection_result(probe, resp, 200)
    assert res.confirmed is True
    assert "credentials" in res.evidence.lower()


# ── Test 9: Evaluation — Authentication Bypass ───────────────────────────────

def test_evaluate_sqli_auth_bypass_confirmed():
    """Evaluator confirms auth bypass when token is issued for target account."""
    probes = generate_sqli_auth_bypass_probes("http://127.0.0.1:3000")
    p_admin = next(p for p in probes if p.probe_id == "sqli_auth_bypass_admin")
    resp = json.dumps({"authentication": {"token": "eyJhbGci...", "umail": "admin@juice-sh.op"}})
    res = evaluate_injection_result(p_admin, resp, 200)
    assert res.confirmed is True
    assert "token" in res.evidence.lower()


def test_evaluate_sqli_auth_bypass_rejected_on_401():
    """Evaluator rejects auth bypass on invalid credentials."""
    probes = generate_sqli_auth_bypass_probes("http://127.0.0.1:3000")
    p_admin = next(p for p in probes if p.probe_id == "sqli_auth_bypass_admin")
    res = evaluate_injection_result(p_admin, "Invalid credentials", 401)
    assert res.confirmed is False


# ── Test 10: Evaluation — NoSQL Operator Injection ───────────────────────────

def test_evaluate_nosql_operator_confirmed():
    """Evaluator confirms NoSQL operator injection when modified count > 1."""
    probe = generate_nosql_operator_probes("http://127.0.0.1:3000")[0]
    resp = json.dumps({"modified": 31, "original": []})
    res = evaluate_injection_result(probe, resp, 200)
    assert res.confirmed is True
    assert "31" in res.evidence


def test_evaluate_nosql_operator_rejected():
    """Evaluator rejects when modified count is 0 or 1."""
    probe = generate_nosql_operator_probes("http://127.0.0.1:3000")[0]
    resp = json.dumps({"modified": 0, "original": []})
    res = evaluate_injection_result(probe, resp, 200)
    assert res.confirmed is False


# ── Test 11: Evaluation — NoSQL Where-Clause ─────────────────────────────────

def test_evaluate_nosql_where_confirmed():
    """Evaluator confirms where-clause injection when multiple orders return."""
    probe = generate_nosql_where_probes("http://127.0.0.1:3000")[0]
    resp = json.dumps({"status": "success", "data": [{"orderId": "1"}, {"orderId": "2"}]})
    res = evaluate_injection_result(probe, resp, 200)
    assert res.confirmed is True
    assert "2 orders" in res.evidence


# ── Test 12: Validator Registry Verification ─────────────────────────────────

def test_validator_registry_nosql_probe():
    """Verify nosql_probe is registered in VALIDATOR_REGISTRY and category map."""
    assert "nosql_probe" in VALIDATOR_REGISTRY
    assert VALIDATOR_REGISTRY["nosql_probe"]["kind"] == "validation"
    assert CATEGORY_TO_VALIDATOR_MAP.get("nosql") == "nosql_probe"
    assert CATEGORY_TO_VALIDATOR_MAP.get("nosql_injection") == "nosql_probe"


# ── Test 13: Recon Scheduler Integration ─────────────────────────────────────

def test_recon_scheduler_injection_pipeline_steps():
    """Verify BugBountyScheduler emits schema and credential union probes."""
    from app.nexus.models import MissionState, MissionStep
    from app.nexus.recon_scheduler import BugBountyScheduler

    state = MissionState(goal="Full pentest", target="127.0.0.1:3000", full_pentest_mode=True)
    test_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJkYXRhIjp7ImlkIjoxfX0.sig"
    state.token_vault = {"127.0.0.1:3000": {"Authorization": f"Bearer {test_jwt}"}}

    # Collect scheduled steps
    commands = []
    for _ in range(30):
        step = BugBountyScheduler.schedule_next_step(state)
        if step is None:
            break
        commands.append(step.command)
        state.steps.append(step)

    # Check that schema, users, and NoSQL probes are generated
    assert any("sqlite_master" in c for c in commands), "Expected sqlite_master schema probe in scheduler"
    assert any("Users" in c for c in commands), "Expected Users credential probe in scheduler"
    assert any("reviews" in c for c in commands), "Expected NoSQL reviews probe in scheduler"
    assert any("track-order" in c for c in commands), "Expected NoSQL track-order probe in scheduler"
