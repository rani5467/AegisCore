"""P58: Cryptographic Storage & Key Exchange Engine Tests.

Verifies:
1. Hashids continue code derivation for imaginary challenge 999.
2. Z85-encoded coupon code generation and formatting.
3. Expired timestamped campaign payload encoding.
4. Easter egg Level 1 (file traversal) and Level 2 (nested route) probe generation.
5. Premium paywall bypass and continuation code probe generation.
6. REST API credential leak (password hash, JSONP) probe generation.
7. Deterministic evaluation logic for credential leaks, paywall bypasses, and coupons.
8. Registration of crypto_storage_probe in validation registry and category map.
9. Validation fact extraction for all cryptographic storage finding types.
10. BugBountyScheduler Priority 9 integration for autonomous cryptographic audits.
"""
import json
import pytest

from app.nexus.crypto_storage_engine import (
    HASHIDS_SALT,
    HASHIDS_ALPHABET,
    CSAF_HASH,
    CryptoVulnerabilityType,
    CryptoAuditFinding,
    CryptoAuditProbe,
    CryptoAuditResult,
    encode_continue_code,
    generate_coupon_z85,
    generate_expired_coupon_payload,
    generate_easter_egg_probes,
    generate_paywall_and_continue_probes,
    generate_credential_leak_probes,
    generate_coupon_probes,
    generate_csaf_disclosure_probes,
    generate_all_crypto_storage_probes,
    evaluate_crypto_storage_result,
)
from app.nexus.validation import (
    VALIDATOR_REGISTRY,
    CATEGORY_TO_VALIDATOR_MAP,
    validation_result_facts,
)
from app.nexus.models import MissionState, MissionStep
from app.nexus.recon_scheduler import BugBountyScheduler


# ── Test 1: Cryptographic Derivation Schemes ─────────────────────────────────

def test_encode_continue_code_999():
    """Verify continue code derivation matches Juice Shop Hashids specification."""
    code = encode_continue_code(999)
    assert code == "69OxrZ8aJEgxONZyWoz1Dw4BvXmRGkM6Ae9M7k2rK63YpqQLPjnlb5V5LvDj"


def test_generate_coupon_z85():
    """Verify coupon code generation uses Z85 encoding."""
    coupon = generate_coupon_z85(99)
    assert len(coupon) > 0
    assert isinstance(coupon, str)


def test_generate_expired_coupon_payload():
    """Verify expired coupon payload encodes valid campaign structure in base64."""
    payload_b64 = generate_expired_coupon_payload()
    import base64
    decoded = base64.b64decode(payload_b64).decode("utf-8")
    assert decoded.startswith("WMNSDY2019-")
    assert "1552003200000" in decoded


# ── Test 2: Probe Generators ─────────────────────────────────────────────────

def test_generate_easter_egg_probes():
    """Verify easter egg probes target Level 1 (file) and Level 2 (nested route)."""
    probes = generate_easter_egg_probes("http://127.0.0.1:3000")
    assert len(probes) == 2
    ch_names = {p.challenge_name for p in probes}
    assert "easterEggLevelOneChallenge" in ch_names
    assert "easterEggLevelTwoChallenge" in ch_names

    p1 = next(p for p in probes if p.challenge_name == "easterEggLevelOneChallenge")
    assert "/ftp/eastere.gg%2500.md" in p1.endpoint

    p2 = next(p for p in probes if p.challenge_name == "easterEggLevelTwoChallenge")
    assert "/the/devs/are/so/funny" in p2.endpoint


def test_generate_paywall_and_continue_probes():
    """Verify paywall and continue code probes are properly configured."""
    probes = generate_paywall_and_continue_probes("http://127.0.0.1:3000")
    assert len(probes) == 2
    ch_names = {p.challenge_name for p in probes}
    assert "premiumPaywallChallenge" in ch_names
    assert "continueCodeChallenge" in ch_names

    cont_probe = next(p for p in probes if p.challenge_name == "continueCodeChallenge")
    assert cont_probe.method == "PUT"
    assert "/rest/continue-code/apply/" in cont_probe.endpoint


def test_generate_credential_leak_probes():
    """Verify credential leak probes target whoami with password and JSONP callback."""
    probes = generate_credential_leak_probes("http://127.0.0.1:3000", auth_token="tok_123")
    assert len(probes) == 2
    ch_names = {p.challenge_name for p in probes}
    assert "passwordHashLeakChallenge" in ch_names
    assert "emailLeakChallenge" in ch_names

    for p in probes:
        assert p.headers.get("Authorization") == "Bearer tok_123"
        assert "/rest/user/whoami" in p.endpoint


def test_generate_coupon_probes():
    """Verify coupon probes test forged Z85 discounts and expired timestamp replays."""
    probes = generate_coupon_probes("http://127.0.0.1:3000", auth_token="tok_123")
    assert len(probes) == 2
    ch_names = {p.challenge_name for p in probes}
    assert "forgedCouponChallenge" in ch_names
    assert "manipulateClockChallenge" in ch_names


def test_generate_csaf_disclosure_probes():
    """Verify CSAF probe targets feedback endpoint with advisory fingerprint."""
    probes = generate_csaf_disclosure_probes("http://127.0.0.1:3000")
    assert len(probes) == 1
    p = probes[0]
    assert p.challenge_name == "csafChallenge"
    assert "/api/Feedbacks" in p.endpoint
    assert CSAF_HASH in p.payload["comment"]


def test_generate_all_crypto_storage_probes():
    """Verify combined generator returns complete cryptographic probe matrix."""
    probes = generate_all_crypto_storage_probes("http://127.0.0.1:3000", auth_token="tok")
    assert len(probes) >= 9


# ── Test 3: Deterministic Evaluator Logic ────────────────────────────────────

def test_evaluate_crypto_storage_result_credential_leak():
    """Verify exposed password hash confirms credential leak finding."""
    probe = CryptoAuditProbe(
        probe_id="cred_test",
        challenge_name="passwordHashLeakChallenge",
        probe_type=CryptoVulnerabilityType.CREDENTIAL_LEAK,
        endpoint="http://127.0.0.1:3000/rest/user/whoami?fields=password",
    )
    body = '{"user":{"password":"0192023a7bbd73250516f069df18b500"}}'
    res = evaluate_crypto_storage_result(probe, body, 200)
    assert res.confirmed is True
    assert len(res.findings) == 1
    assert res.findings[0].vulnerability_type == CryptoVulnerabilityType.CREDENTIAL_LEAK


def test_evaluate_crypto_storage_result_easter_egg():
    """Verify successful response for obfuscated path confirms easter egg finding."""
    probe = CryptoAuditProbe(
        probe_id="egg_test",
        challenge_name="easterEggLevelTwoChallenge",
        probe_type=CryptoVulnerabilityType.EASTER_EGG,
        endpoint="http://127.0.0.1:3000/the/devs/are/so/funny",
    )
    res = evaluate_crypto_storage_result(probe, "<html>threejs demo</html>", 200)
    assert res.confirmed is True
    assert "easterEggLevelTwoChallenge retrieved" in res.evidence


def test_evaluate_crypto_storage_result_continue_code():
    """Verify HTTP 200/204 response confirms continue code replay."""
    probe = CryptoAuditProbe(
        probe_id="cont_test",
        challenge_name="continueCodeChallenge",
        probe_type=CryptoVulnerabilityType.CONTINUE_CODE,
        endpoint="http://127.0.0.1:3000/rest/continue-code/apply/69OxrZ8a...",
    )
    res = evaluate_crypto_storage_result(probe, "", 200)
    assert res.confirmed is True
    assert "Continue code accepted" in res.evidence


def test_evaluate_crypto_storage_result_coupon():
    """Verify discount or order confirmation confirms coupon vulnerability."""
    probe = CryptoAuditProbe(
        probe_id="coup_test",
        challenge_name="forgedCouponChallenge",
        probe_type=CryptoVulnerabilityType.COUPON_FORGERY,
        endpoint="http://127.0.0.1:3000/rest/basket/1/coupon/pes[Chz3{H",
    )
    res = evaluate_crypto_storage_result(probe, '{"discount":99}', 200)
    assert res.confirmed is True
    assert len(res.findings) == 1


def test_evaluate_crypto_storage_result_failure():
    """Verify 404 or rejected request returns confirmed=False."""
    probe = CryptoAuditProbe(
        probe_id="fail_test",
        challenge_name="continueCodeChallenge",
        probe_type=CryptoVulnerabilityType.CONTINUE_CODE,
        endpoint="http://127.0.0.1:3000/rest/continue-code/apply/invalid",
    )
    res = evaluate_crypto_storage_result(probe, "Invalid continue code.", 404)
    assert res.confirmed is False


# ── Test 4: Validation Registry & Fact Extraction ────────────────────────────

def test_validation_registry_crypto_storage_probe():
    """Verify crypto_storage_probe is registered in VALIDATOR_REGISTRY and map."""
    assert "crypto_storage_probe" in VALIDATOR_REGISTRY
    assert VALIDATOR_REGISTRY["crypto_storage_probe"]["kind"] == "validation"
    assert CATEGORY_TO_VALIDATOR_MAP.get("cryptographic_issues") == "crypto_storage_probe"
    assert CATEGORY_TO_VALIDATOR_MAP.get("crypto") == "crypto_storage_probe"


def test_validation_result_facts_crypto_easter_egg():
    """Verify validation_result_facts extracts crypto_easter_egg_confirmed."""
    facts = validation_result_facts(
        output="Congratulations!",
        tool="local_http_fetch",
        evidence_ref="step-20",
        command="local_http_fetch http://127.0.0.1:3000/ftp/eastere.gg%2500.md",
        target_url="http://127.0.0.1:3000/ftp/eastere.gg%2500.md",
        http_status=200,
    )
    egg_facts = [f for f in facts if f.get("type") == "crypto_easter_egg_confirmed"]
    assert len(egg_facts) == 1
    assert egg_facts[0]["validator_id"] == "crypto_storage_probe"
    assert egg_facts[0]["result_class"] == "CONFIRMED"


def test_validation_result_facts_crypto_credential_leak():
    """Verify validation_result_facts extracts crypto_credential_leak_confirmed."""
    facts = validation_result_facts(
        output='{"user":{"password":"0192023a7bbd73250516f069df18b500"}}',
        tool="local_http_fetch",
        evidence_ref="step-21",
        command="local_http_fetch http://127.0.0.1:3000/rest/user/whoami?fields=password",
        target_url="http://127.0.0.1:3000/rest/user/whoami?fields=password",
        http_status=200,
    )
    cred_facts = [f for f in facts if f.get("type") == "crypto_credential_leak_confirmed"]
    assert len(cred_facts) == 1
    assert cred_facts[0]["validator_id"] == "crypto_storage_probe"


# ── Test 5: BugBountyScheduler Priority 9 Integration ────────────────────────

def test_recon_scheduler_priority_9_crypto_audit():
    """Verify BugBountyScheduler emits Priority 9 cryptographic storage audit steps."""
    state = MissionState(goal="Full pentest", target="127.0.0.1:3000", full_pentest_mode=True)
    test_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJkYXRhIjp7ImlkIjoxfX0.sig"
    state.token_vault = {"127.0.0.1:3000": {"Authorization": f"Bearer {test_jwt}"}}

    commands = []
    found_priority_9 = False
    for _ in range(150):
        step = BugBountyScheduler.schedule_next_step(state)
        if step is None:
            break
        commands.append(step.command)
        state.steps.append(step)

        if "Autonomous Crypto Audit" in step.description or "eastere.gg" in step.command:
            found_priority_9 = True
            break

    assert found_priority_9 is True, "Expected Priority 9 Crypto audit step in scheduler"
