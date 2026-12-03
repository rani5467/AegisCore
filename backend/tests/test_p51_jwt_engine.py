"""P51: JWT & Cryptographic Authentication Engine Tests.

Verifies:
1. inspect_jwt structural parsing, algorithm defects, and sensitive claim leakage detection.
2. crack_jwt_secret offline dictionary cracking against weak HMAC-SHA256 secrets.
3. generate_jwt_probes matrix generation (alg none variants, weak secret forgery, kid traversal).
4. evaluate_jwt_probe_differential differential oracle evaluations (401/403 secure, soft-200 secure, 200 bypass confirmed).
5. create_jwt_validation_fact canonical fact formatting.
6. validation_result_facts integration with jwt_probe.
"""
import base64
import hashlib
import hmac
import json
import pytest

from app.nexus.jwt_engine import (
    b64url_decode,
    b64url_encode,
    crack_jwt_secret,
    create_jwt_validation_fact,
    evaluate_jwt_probe_differential,
    generate_jwt_probes,
    inspect_jwt,
    parse_jwt,
    JwtProbe,
)
from app.nexus.validation import VALIDATOR_REGISTRY, validation_result_facts


def _create_test_token(header: dict, payload: dict, secret: str = "secret", alg: str = "HS256") -> str:
    """Helper to create a signed test JWT."""
    h_str = b64url_encode(json.dumps(header, separators=(",", ":")))
    p_str = b64url_encode(json.dumps(payload, separators=(",", ":")))
    sig_input = f"{h_str}.{p_str}".encode("ascii")
    if alg == "HS256" and secret is not None:
        sig = b64url_encode(hmac.new(secret.encode("utf-8"), sig_input, hashlib.sha256).digest())
        return f"{h_str}.{p_str}.{sig}"
    elif alg.lower() == "none" or secret is None:
        return f"{h_str}.{p_str}."
    return f"{h_str}.{p_str}."


def test_inspect_jwt_valid_and_defects():
    """Verify structural analysis and algorithm flaw detection."""
    # 1. Normal token
    tok_normal = _create_test_token({"alg": "HS256", "typ": "JWT"}, {"sub": "alice", "exp": 2000000000})
    ins_normal = inspect_jwt(tok_normal)
    assert ins_normal is not None
    assert ins_normal.algorithm == "HS256"
    assert ins_normal.has_signature is True
    assert ins_normal.is_expired is False

    # 2. Unsigned none token
    tok_none = _create_test_token({"alg": "none", "typ": "JWT"}, {"sub": "alice"}, secret=None, alg="none")
    ins_none = inspect_jwt(tok_none)
    assert ins_none is not None
    assert any("none" in issue.lower() for issue in ins_none.issues)

    # 3. Key ID traversal
    tok_kid = _create_test_token({"alg": "HS256", "kid": "../../dev/null"}, {"sub": "alice"})
    ins_kid = inspect_jwt(tok_kid)
    assert any("traversal" in issue.lower() for issue in ins_kid.issues)


def test_inspect_jwt_sensitive_credential_leakage():
    """Verify detection of exposed passwords or hashes inside token payloads (Juice Shop pattern)."""
    # Juice Shop style payload leaking password hash
    payload = {
        "data": {
            "id": 1,
            "email": "admin@juice-sh.op",
            "password": "0192023a7bbd73250516f069df18b500",
            "role": "admin",
        },
        "bid": 1,
    }
    token = _create_test_token({"alg": "RS256", "typ": "JWT"}, payload, secret="any")
    ins = inspect_jwt(token)
    assert ins is not None
    assert ins.has_sensitive_data is True
    assert any("password" in d.lower() for d in ins.sensitive_data_details)


def test_crack_jwt_secret_dictionary():
    """Verify offline HMAC secret cracking against common dictionary passwords."""
    # Token signed with 'secret'
    tok_secret = _create_test_token({"alg": "HS256", "typ": "JWT"}, {"user": "bob"}, secret="secret")
    assert crack_jwt_secret(tok_secret) == "secret"

    # Token signed with 'OWASP Juice Shop'
    tok_juice = _create_test_token({"alg": "HS256", "typ": "JWT"}, {"user": "bob"}, secret="OWASP Juice Shop")
    assert crack_jwt_secret(tok_juice) == "OWASP Juice Shop"

    # Token signed with complex unknown key
    tok_strong = _create_test_token({"alg": "HS256", "typ": "JWT"}, {"user": "bob"}, secret="x9!kL#88Zq1v")
    assert crack_jwt_secret(tok_strong) is None


def test_generate_jwt_probes_none_and_weak_secret():
    """Verify probe matrix generation for alg none, weak secret forgery, and kid traversal."""
    base_tok = _create_test_token(
        {"alg": "HS256", "typ": "JWT"},
        {"sub": "user1", "data": {"id": 10, "role": "user", "email": "user1@test.local"}},
        secret="secret",
    )
    probes = generate_jwt_probes(base_tok)
    probe_types = [p.probe_type for p in probes]

    # Verify alg none variations
    assert "alg_none" in probe_types
    none_probes = [p for p in probes if p.probe_type == "alg_none"]
    assert len(none_probes) >= 4  # none, None, NONE, nOnE

    # Verify weak secret forgery (since 'secret' is cracked)
    assert "weak_secret" in probe_types
    ws_probe = next(p for p in probes if p.probe_type == "weak_secret")
    # Verify forged token payload elevated role to admin
    _, pay_forged, _ = parse_jwt(ws_probe.token)
    assert pay_forged["data"]["role"] == "admin"
    assert pay_forged["data"]["id"] == 1

    # Verify kid traversal probe
    assert "kid_injection" in probe_types
    kid_probe = next(p for p in probes if p.probe_type == "kid_injection")
    hdr_kid, _, _ = parse_jwt(kid_probe.token)
    assert hdr_kid["kid"] == "../../../../../../dev/null"


def test_evaluate_jwt_probe_differential():
    """Verify differential oracle verdicts on secure vs vulnerable responses."""
    probe = JwtProbe(
        probe_type="alg_none",
        token="eyJh...None...payload.",
        description="Unsigned token with alg='None'",
    )

    # 1. Server rejects with HTTP 401 -> SECURE
    v_secure = evaluate_jwt_probe_differential(
        baseline_res={"status_code": 401},
        probe_res={"status_code": 401, "body": '{"error":"Unauthorized"}'},
        probe=probe,
        target_url="http://127.0.0.1:3000/rest/admin/application-version",
    )
    assert v_secure.verdict == "SECURE"
    assert v_secure.confidence >= 0.85

    # 2. Server accepts unsigned token with HTTP 200 -> CONFIRMED
    v_vuln = evaluate_jwt_probe_differential(
        baseline_res={"status_code": 401},
        probe_res={"status_code": 200, "body": '{"version":"14.1.0","environment":"prod"}'},
        probe=probe,
        target_url="http://127.0.0.1:3000/rest/admin/application-version",
    )
    assert v_vuln.verdict == "CONFIRMED"
    assert v_vuln.vuln_type == "jwt_none_algorithm"
    assert v_vuln.confidence >= 0.95

    # 3. Soft 200 error response -> SECURE
    v_soft = evaluate_jwt_probe_differential(
        baseline_res={"status_code": 401},
        probe_res={"status_code": 200, "body": '{"status":"error","message":"Invalid token signature"}'},
        probe=probe,
        target_url="http://127.0.0.1:3000/rest/admin/application-version",
    )
    assert v_soft.verdict == "SECURE"


def test_jwt_validator_registration_and_fact_signing():
    """Verify jwt_probe registration and validation fact generation."""
    assert "jwt_probe" in VALIDATOR_REGISTRY
    assert VALIDATOR_REGISTRY["jwt_probe"]["kind"] == "validation"

    # Fact generation from differential command replay
    tok = _create_test_token({"alg": "none", "typ": "JWT"}, {"sub": "admin"}, secret=None, alg="none")
    hdr_json = json.dumps({"Authorization": f"Bearer {tok}"})
    cmd = f"local_http_fetch -m GET --headers '{hdr_json}' http://127.0.0.1:3000/rest/admin/application-version"
    output = '{"status":"success","data":{"version":"14.1.0"}}'
    facts = validation_result_facts(
        output=output,
        http_status=200,
        baseline_status=401,
        target_url="http://127.0.0.1:3000/rest/admin/application-version",
        command=cmd,
        tool="local_http_fetch",
        evidence_ref="ev_jwt_1",
    )
    assert len(facts) >= 1
    jwt_fact = next(f for f in facts if f["type"] == "jwt_confirmed")
    assert jwt_fact["validator_id"] == "jwt_probe"
    assert jwt_fact["result_class"] == "CONFIRMED"
