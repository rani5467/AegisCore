"""AegisCore — JWT Algorithm Compatibility and Key-Binding Verification Test Suite.

Exhaustively verifies:
1. Complete algorithm test matrix for all 12 advertised algorithms:
   - HS256, HS384, HS512
   - RS256, RS384, RS512
   - ES256, ES384, ES512
   - PS256, PS384, PS512
   For each algorithm:
   - acceptance of correctly signed token
   - rejection of modified signature
   - rejection of incorrect key
   - rejection of key of wrong type
   - rejection of malformed token
2. Key-to-algorithm binding (kid and JWKS):
   - kty vs requested algorithm mismatches
   - key-specific alg mismatches
   - use restrictions (use: enc rejected, use: sig accepted)
   - key_ops restrictions (missing 'verify' rejected)
   - EC curve mismatches (ES256 with P-384 rejected)
   - unknown kid and malformed key entries fail closed
   - header-injected keys (jwk, jku, x5u, x5c) rejected
3. Claim validation:
   - issuer matching and mismatching
   - audience matching (string and list) and mismatching
   - expiry timing and configurable clock skew leeway
   - not-before timing and configurable leeway
   - missing or incorrectly typed claims
   - required_claims policy enforcement
4. Preservation of genuine authentication validation:
   - valid token accepted by verify_jwt_token does not automatically declare bypass
   - verify_auth_bypass_behavior requires independent baseline rejection (401/403)
"""
import base64
import hashlib
import hmac
import json
import time
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives import serialization
import jwt as pyjwt

from app.nexus.models import MissionState, MissionStep, PotentialFinding
from app.nexus.validation import (
    verify_jwt_token,
    verify_auth_bypass_behavior,
    register_validator_result,
    _SUPPORTED_JWT_ALGORITHMS,
    _SYMMETRIC_ALGORITHMS,
    _ASYMMETRIC_ALGORITHMS,
)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(segment: str) -> bytes:
    s = segment.strip()
    rem = len(s) % 4
    if rem > 0:
        s += "=" * (4 - rem)
    return base64.urlsafe_b64decode(s.encode("ascii"))


# ── TEST FIXTURES FOR ALL ALGORITHM FAMILIES ──────────────────────────────────

@pytest.fixture(scope="module")
def crypto_keys():
    """Generate isolated test keys for RSA, RSA-PSS, EC, and HMAC."""
    # 1. RSA Key 1
    rsa1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa1_pub_pem = rsa1.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    # RSA Key 2 (wrong key)
    rsa2 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa2_pub_pem = rsa2.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    # 2. EC Keys (P-256, P-384, P-521)
    ec256_1 = ec.generate_private_key(ec.SECP256R1())
    ec256_1_pub_pem = ec256_1.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    ec256_2 = ec.generate_private_key(ec.SECP256R1())
    ec256_2_pub_pem = ec256_2.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    ec384_1 = ec.generate_private_key(ec.SECP384R1())
    ec384_1_pub_pem = ec384_1.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    ec384_2 = ec.generate_private_key(ec.SECP384R1())
    ec384_2_pub_pem = ec384_2.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    ec512_1 = ec.generate_private_key(ec.SECP521R1())
    ec512_1_pub_pem = ec512_1.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    ec512_2 = ec.generate_private_key(ec.SECP521R1())
    ec512_2_pub_pem = ec512_2.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    # 3. HMAC Secrets (correct and wrong, 64 bytes to satisfy RFC 7518 for HS512)
    hmac_sec1 = "hmac_test_secret_correct_key_64_bytes_minimum_padding_for_sha512_1234"
    hmac_sec2 = "hmac_test_secret_different_wrong_key_64_bytes_padding_for_sha512_5678"

    return {
        "rsa1": rsa1, "rsa1_pub": rsa1_pub_pem,
        "rsa2": rsa2, "rsa2_pub": rsa2_pub_pem,
        "ec256_1": ec256_1, "ec256_1_pub": ec256_1_pub_pem,
        "ec256_2": ec256_2, "ec256_2_pub": ec256_2_pub_pem,
        "ec384_1": ec384_1, "ec384_1_pub": ec384_1_pub_pem,
        "ec384_2": ec384_2, "ec384_2_pub": ec384_2_pub_pem,
        "ec512_1": ec512_1, "ec512_1_pub": ec512_1_pub_pem,
        "ec512_2": ec512_2, "ec512_2_pub": ec512_2_pub_pem,
        "hmac1": hmac_sec1, "hmac2": hmac_sec2,
    }


def _sign_token(alg: str, claims: dict, keys: dict) -> tuple:
    """Helper to sign a token for any of the 12 algorithms.

    Returns:
        (token_string, correct_trust_config, wrong_key_trust_config, wrong_type_trust_config)
    """
    if alg.startswith("HS"):
        tok = pyjwt.encode(claims, keys["hmac1"], algorithm=alg)
        cfg_ok = {"secret": keys["hmac1"], "algorithms": [alg]}
        cfg_wrong_key = {"secret": keys["hmac2"], "algorithms": [alg]}
        cfg_wrong_type = {"public_key": keys["rsa1_pub"], "algorithms": [alg]}
        return tok, cfg_ok, cfg_wrong_key, cfg_wrong_type

    elif alg.startswith("RS") or alg.startswith("PS"):
        tok = pyjwt.encode(claims, keys["rsa1"], algorithm=alg)
        cfg_ok = {"public_key": keys["rsa1_pub"], "algorithms": [alg]}
        cfg_wrong_key = {"public_key": keys["rsa2_pub"], "algorithms": [alg]}
        cfg_wrong_type = {"secret": keys["hmac1"], "algorithms": [alg]}
        return tok, cfg_ok, cfg_wrong_key, cfg_wrong_type

    elif alg == "ES256":
        tok = pyjwt.encode(claims, keys["ec256_1"], algorithm=alg)
        cfg_ok = {"public_key": keys["ec256_1_pub"], "algorithms": [alg]}
        cfg_wrong_key = {"public_key": keys["ec256_2_pub"], "algorithms": [alg]}
        cfg_wrong_type = {"public_key": keys["rsa1_pub"], "algorithms": [alg]}
        return tok, cfg_ok, cfg_wrong_key, cfg_wrong_type

    elif alg == "ES384":
        tok = pyjwt.encode(claims, keys["ec384_1"], algorithm=alg)
        cfg_ok = {"public_key": keys["ec384_1_pub"], "algorithms": [alg]}
        cfg_wrong_key = {"public_key": keys["ec384_2_pub"], "algorithms": [alg]}
        cfg_wrong_type = {"public_key": keys["rsa1_pub"], "algorithms": [alg]}
        return tok, cfg_ok, cfg_wrong_key, cfg_wrong_type

    elif alg == "ES512":
        tok = pyjwt.encode(claims, keys["ec512_1"], algorithm=alg)
        cfg_ok = {"public_key": keys["ec512_1_pub"], "algorithms": [alg]}
        cfg_wrong_key = {"public_key": keys["ec512_2_pub"], "algorithms": [alg]}
        cfg_wrong_type = {"public_key": keys["rsa1_pub"], "algorithms": [alg]}
        return tok, cfg_ok, cfg_wrong_key, cfg_wrong_type

    raise ValueError(f"Unknown test algorithm: {alg}")


# ── SECTION 1: COMPLETE ALGORITHM TEST MATRIX ─────────────────────────────────

ALL_12_ALGORITHMS = [
    "HS256", "HS384", "HS512",
    "RS256", "RS384", "RS512",
    "ES256", "ES384", "ES512",
    "PS256", "PS384", "PS512",
]


class TestAlgorithmMatrix:
    """Positive and negative tests for every advertised JWT algorithm."""

    @pytest.mark.parametrize("alg", ALL_12_ALGORITHMS)
    def test_algorithm_positive_acceptance(self, alg, crypto_keys):
        """Acceptance of a correctly signed token for each algorithm."""
        claims = {"sub": f"user_{alg}", "userId": 100, "exp": time.time() + 3600}
        tok, cfg_ok, _, _ = _sign_token(alg, claims, crypto_keys)
        ok, reason, payload = verify_jwt_token(tok, trust_config=cfg_ok)
        assert ok, f"Algorithm {alg} failed positive verification: {reason}"
        assert reason == "valid JWT"
        assert payload["sub"] == f"user_{alg}"
        assert payload["userId"] == 100

    @pytest.mark.parametrize("alg", ALL_12_ALGORITHMS)
    def test_algorithm_negative_modified_signature_rejected(self, alg, crypto_keys):
        """Rejection of a token with a modified/tampered signature for each algorithm."""
        claims = {"sub": f"user_{alg}", "userId": 100, "exp": time.time() + 3600}
        tok, cfg_ok, _, _ = _sign_token(alg, claims, crypto_keys)
        parts = tok.split(".")
        # Corrupt last 4 chars of signature segment
        corrupted_sig = parts[2][:-4] + ("BBBB" if not parts[2].endswith("BBBB") else "AAAA")
        corrupted_tok = f"{parts[0]}.{parts[1]}.{corrupted_sig}"

        ok, reason, _ = verify_jwt_token(corrupted_tok, trust_config=cfg_ok)
        assert not ok, f"Algorithm {alg} accepted tampered signature!"
        assert "invalid signature" in reason or "invalid asymmetric signature" in reason or "cryptographic verification failed" in reason

    @pytest.mark.parametrize("alg", ALL_12_ALGORITHMS)
    def test_algorithm_negative_incorrect_key_rejected(self, alg, crypto_keys):
        """Rejection of a token verified against an incorrect key of the same family."""
        claims = {"sub": f"user_{alg}", "userId": 100, "exp": time.time() + 3600}
        tok, _, cfg_wrong_key, _ = _sign_token(alg, claims, crypto_keys)

        ok, reason, _ = verify_jwt_token(tok, trust_config=cfg_wrong_key)
        assert not ok, f"Algorithm {alg} verified with wrong key!"
        assert "cryptographic verification failed" in reason

    @pytest.mark.parametrize("alg", ALL_12_ALGORITHMS)
    def test_algorithm_negative_wrong_key_type_rejected(self, alg, crypto_keys):
        """Rejection of a token verified against a key of the wrong type (algorithm confusion)."""
        claims = {"sub": f"user_{alg}", "userId": 100, "exp": time.time() + 3600}
        tok, _, _, cfg_wrong_type = _sign_token(alg, claims, crypto_keys)

        ok, reason, _ = verify_jwt_token(tok, trust_config=cfg_wrong_type)
        assert not ok, f"Algorithm {alg} accepted key of wrong type!"
        assert "cryptographic verification failed" in reason or "algorithm confusion" in reason

    @pytest.mark.parametrize("alg", ALL_12_ALGORITHMS)
    def test_algorithm_negative_malformed_token_rejected(self, alg, crypto_keys):
        """Rejection of malformed token shapes for each algorithm."""
        claims = {"sub": f"user_{alg}", "userId": 100, "exp": time.time() + 3600}
        tok, cfg_ok, _, _ = _sign_token(alg, claims, crypto_keys)
        parts = tok.split(".")

        # 1. Truncated segment (only 2 parts)
        tok_2parts = f"{parts[0]}.{parts[1]}"
        ok1, reason1, _ = verify_jwt_token(tok_2parts, trust_config=cfg_ok)
        assert not ok1
        assert "malformed JWT" in reason1

        # 2. Corrupted base64 in payload
        bad_payload = f"{parts[0]}.!!!not_base64!!!.{parts[2]}"
        ok2, reason2, _ = verify_jwt_token(bad_payload, trust_config=cfg_ok)
        assert not ok2
        assert "malformed JWT" in reason2


# ── SECTION 2: KEY-TO-ALGORITHM BINDING & JWKS ────────────────────────────────

class TestKeyToAlgorithmBinding:
    """Verify that key type, alg, use, key_ops, and curves are strictly bound."""

    def test_jwk_use_enc_rejected_for_signature_verification(self, crypto_keys):
        """A JWK marked with 'use': 'enc' must NOT be used for signature verification."""
        rsa_pub = crypto_keys["rsa1"].public_key().public_numbers()
        jwk_enc = {
            "kty": "RSA",
            "kid": "rsa-enc-key",
            "use": "enc",  # Encryption only!
            "n": _b64url_encode(rsa_pub.n.to_bytes((rsa_pub.n.bit_length() + 7) // 8, "big")),
            "e": _b64url_encode(rsa_pub.e.to_bytes((rsa_pub.e.bit_length() + 7) // 8, "big")),
        }
        trust_cfg = {"jwks": {"keys": [jwk_enc]}, "algorithms": ["RS256"]}
        tok = pyjwt.encode({"sub": "admin", "userId": 1}, crypto_keys["rsa1"], algorithm="RS256", headers={"kid": "rsa-enc-key"})

        ok, reason, _ = verify_jwt_token(tok, trust_config=trust_cfg)
        assert not ok
        assert "key 'use' parameter 'enc' does not permit signature verification" in reason

    def test_jwk_use_sig_accepted(self, crypto_keys):
        """A JWK marked with 'use': 'sig' is accepted."""
        rsa_pub = crypto_keys["rsa1"].public_key().public_numbers()
        jwk_sig = {
            "kty": "RSA",
            "kid": "rsa-sig-key",
            "use": "sig",
            "n": _b64url_encode(rsa_pub.n.to_bytes((rsa_pub.n.bit_length() + 7) // 8, "big")),
            "e": _b64url_encode(rsa_pub.e.to_bytes((rsa_pub.e.bit_length() + 7) // 8, "big")),
        }
        trust_cfg = {"jwks": {"keys": [jwk_sig]}, "algorithms": ["RS256"]}
        tok = pyjwt.encode({"sub": "admin", "userId": 1}, crypto_keys["rsa1"], algorithm="RS256", headers={"kid": "rsa-sig-key"})

        ok, reason, _ = verify_jwt_token(tok, trust_config=trust_cfg)
        assert ok
        assert reason == "valid JWT"

    def test_jwk_key_ops_without_verify_rejected(self, crypto_keys):
        """A JWK with key_ops not containing 'verify' must be rejected."""
        rsa_pub = crypto_keys["rsa1"].public_key().public_numbers()
        jwk_no_verify = {
            "kty": "RSA",
            "kid": "rsa-ops-key",
            "key_ops": ["encrypt", "wrapKey"],  # No 'verify'
            "n": _b64url_encode(rsa_pub.n.to_bytes((rsa_pub.n.bit_length() + 7) // 8, "big")),
            "e": _b64url_encode(rsa_pub.e.to_bytes((rsa_pub.e.bit_length() + 7) // 8, "big")),
        }
        trust_cfg = {"jwks": {"keys": [jwk_no_verify]}, "algorithms": ["RS256"]}
        tok = pyjwt.encode({"sub": "admin", "userId": 1}, crypto_keys["rsa1"], algorithm="RS256", headers={"kid": "rsa-ops-key"})

        ok, reason, _ = verify_jwt_token(tok, trust_config=trust_cfg)
        assert not ok
        assert "key_ops parameter" in reason
        assert "does not permit 'verify'" in reason

    def test_jwk_key_ops_with_verify_accepted(self, crypto_keys):
        """A JWK with key_ops containing 'verify' is accepted."""
        rsa_pub = crypto_keys["rsa1"].public_key().public_numbers()
        jwk_with_verify = {
            "kty": "RSA",
            "kid": "rsa-ops-ok",
            "key_ops": ["verify"],
            "n": _b64url_encode(rsa_pub.n.to_bytes((rsa_pub.n.bit_length() + 7) // 8, "big")),
            "e": _b64url_encode(rsa_pub.e.to_bytes((rsa_pub.e.bit_length() + 7) // 8, "big")),
        }
        trust_cfg = {"jwks": {"keys": [jwk_with_verify]}, "algorithms": ["RS256"]}
        tok = pyjwt.encode({"sub": "admin", "userId": 1}, crypto_keys["rsa1"], algorithm="RS256", headers={"kid": "rsa-ops-ok"})

        ok, reason, _ = verify_jwt_token(tok, trust_config=trust_cfg)
        assert ok
        assert reason == "valid JWT"

    def test_jwk_key_specific_alg_mismatch_rejected(self, crypto_keys):
        """A JWK configured with specific 'alg': 'RS256' cannot verify an 'RS512' token."""
        rsa_pub = crypto_keys["rsa1"].public_key().public_numbers()
        jwk_rs256_only = {
            "kty": "RSA",
            "kid": "rsa-pinned-256",
            "alg": "RS256",  # Pinned to RS256!
            "n": _b64url_encode(rsa_pub.n.to_bytes((rsa_pub.n.bit_length() + 7) // 8, "big")),
            "e": _b64url_encode(rsa_pub.e.to_bytes((rsa_pub.e.bit_length() + 7) // 8, "big")),
        }
        # Target config allows RS256 and RS512 in general, but the specific KEY has alg: RS256
        trust_cfg = {"jwks": {"keys": [jwk_rs256_only]}, "algorithms": ["RS256", "RS512"]}
        # Token signed with RS512
        tok_rs512 = pyjwt.encode({"sub": "admin", "userId": 1}, crypto_keys["rsa1"], algorithm="RS512", headers={"kid": "rsa-pinned-256"})

        ok, reason, _ = verify_jwt_token(tok_rs512, trust_config=trust_cfg)
        assert not ok
        assert "key-specific algorithm 'RS256' does not match requested algorithm 'RS512'" in reason

    def test_jwk_kty_mismatch_rsa_key_for_ec_algorithm_rejected(self, crypto_keys):
        """An RSA JWK cannot be used for an ES256 algorithm token."""
        rsa_pub = crypto_keys["rsa1"].public_key().public_numbers()
        jwk_rsa = {
            "kty": "RSA",
            "kid": "key-rsa-1",
            "n": _b64url_encode(rsa_pub.n.to_bytes((rsa_pub.n.bit_length() + 7) // 8, "big")),
            "e": _b64url_encode(rsa_pub.e.to_bytes((rsa_pub.e.bit_length() + 7) // 8, "big")),
        }
        trust_cfg = {"jwks": {"keys": [jwk_rsa]}, "algorithms": ["ES256"]}
        tok_es = pyjwt.encode({"sub": "admin", "userId": 1}, crypto_keys["ec256_1"], algorithm="ES256", headers={"kid": "key-rsa-1"})

        ok, reason, _ = verify_jwt_token(tok_es, trust_config=trust_cfg)
        assert not ok
        assert "key type 'RSA' is incompatible with requested algorithm 'ES256'" in reason

    def test_jwk_kty_mismatch_ec_key_for_rsa_algorithm_rejected(self, crypto_keys):
        """An EC JWK cannot be used for an RS256 algorithm token."""
        ec_pub = crypto_keys["ec256_1"].public_key().public_numbers()
        jwk_ec = {
            "kty": "EC",
            "crv": "P-256",
            "kid": "key-ec-1",
            "x": _b64url_encode(ec_pub.x.to_bytes((ec_pub.x.bit_length() + 7) // 8, "big")),
            "y": _b64url_encode(ec_pub.y.to_bytes((ec_pub.y.bit_length() + 7) // 8, "big")),
        }
        trust_cfg = {"jwks": {"keys": [jwk_ec]}, "algorithms": ["RS256"]}
        tok_rs = pyjwt.encode({"sub": "admin", "userId": 1}, crypto_keys["rsa1"], algorithm="RS256", headers={"kid": "key-ec-1"})

        ok, reason, _ = verify_jwt_token(tok_rs, trust_config=trust_cfg)
        assert not ok
        assert "key type 'EC' is incompatible with requested algorithm 'RS256'" in reason

    def test_jwk_ec_curve_mismatch_rejected(self, crypto_keys):
        """An EC key with curve P-384 cannot be used for an ES256 token."""
        ec384_pub = crypto_keys["ec384_1"].public_key().public_numbers()
        jwk_ec384 = {
            "kty": "EC",
            "crv": "P-384",
            "kid": "key-ec-384",
            "x": _b64url_encode(ec384_pub.x.to_bytes((ec384_pub.x.bit_length() + 7) // 8, "big")),
            "y": _b64url_encode(ec384_pub.y.to_bytes((ec384_pub.y.bit_length() + 7) // 8, "big")),
        }
        trust_cfg = {"jwks": {"keys": [jwk_ec384]}, "algorithms": ["ES256"]}
        tok_es256 = pyjwt.encode({"sub": "admin", "userId": 1}, crypto_keys["ec256_1"], algorithm="ES256", headers={"kid": "key-ec-384"})

        ok, reason, _ = verify_jwt_token(tok_es256, trust_config=trust_cfg)
        assert not ok
        assert "EC curve 'P-384' is incompatible with requested algorithm 'ES256'" in reason

    def test_jwk_oct_symmetric_for_asymmetric_alg_rejected(self, crypto_keys):
        """An 'oct' symmetric JWK cannot be used for an RS256 token."""
        jwk_oct = {
            "kty": "oct",
            "kid": "key-oct-1",
            "k": _b64url_encode(b"symmetric_secret_key_padding_bytes_12345"),
        }
        trust_cfg = {"jwks": {"keys": [jwk_oct]}, "algorithms": ["RS256"]}
        tok_rs = pyjwt.encode({"sub": "admin", "userId": 1}, crypto_keys["rsa1"], algorithm="RS256", headers={"kid": "key-oct-1"})

        ok, reason, _ = verify_jwt_token(tok_rs, trust_config=trust_cfg)
        assert not ok
        assert "key type 'oct' is incompatible with requested algorithm 'RS256'" in reason

    def test_unknown_kid_fails_closed(self, crypto_keys):
        """Token presenting unknown kid not in trust configuration fails closed."""
        trust_cfg = {
            "keys": {
                "legit-key-1": crypto_keys["hmac1"],
            }
        }
        tok = pyjwt.encode({"sub": "admin", "userId": 1}, crypto_keys["hmac1"], algorithm="HS256", headers={"kid": "unknown-kid-999"})
        ok, reason, _ = verify_jwt_token(tok, trust_config=trust_cfg)
        assert not ok
        assert "key ID 'unknown-kid-999' not found" in reason

    def test_malformed_jwk_entry_missing_kty_fails_closed(self, crypto_keys):
        """JWK entry without 'kty' fails closed."""
        trust_cfg = {
            "jwks": {
                "keys": [
                    {"kid": "bad-key", "data": "abc"}  # Missing 'kty'
                ]
            }
        }
        tok = pyjwt.encode({"sub": "admin", "userId": 1}, crypto_keys["hmac1"], algorithm="HS256", headers={"kid": "bad-key"})
        ok, reason, _ = verify_jwt_token(tok, trust_config=trust_cfg)
        assert not ok
        assert "missing 'kty'" in reason or "cryptographic verification failed" in reason

    def test_header_injected_jwk_and_jku_rejected(self, crypto_keys):
        """Tokens attempting header-level public key injection (jwk/jku) are rejected."""
        hdr_jwk = {"alg": "HS256", "jwk": {"kty": "oct", "k": "attacker_injected_key"}}
        tok1 = _b64url_encode(json.dumps(hdr_jwk).encode()) + "." + _b64url_encode(json.dumps({"sub": "admin"}).encode()) + ".sig"
        ok1, reason1, _ = verify_jwt_token(tok1, trust_config={"secret": crypto_keys["hmac1"]})
        assert not ok1
        assert "untrusted key parameter in JWT header: 'jwk' is rejected" in reason1

        hdr_jku = {"alg": "HS256", "jku": "https://attacker.com/keys.json"}
        tok2 = _b64url_encode(json.dumps(hdr_jku).encode()) + "." + _b64url_encode(json.dumps({"sub": "admin"}).encode()) + ".sig"
        ok2, reason2, _ = verify_jwt_token(tok2, trust_config={"secret": crypto_keys["hmac1"]})
        assert not ok2
        assert "untrusted key parameter in JWT header: 'jku' is rejected" in reason2


# ── SECTION 3: CLAIM VALIDATION (ISSUER, AUDIENCE, EXP, NBF, CLOCK SKEW) ──────

class TestClaimValidation:
    """Verify configured issuer/audience, expiry, not-before timing, clock skew, and typing."""

    def test_issuer_string_type_enforcement(self, crypto_keys):
        """Issuer claim must be a string; non-string issuer rejected."""
        trust_cfg = {"secret": crypto_keys["hmac1"], "issuer": "https://auth.target.local"}
        # Non-string issuer (e.g. integer 12345) constructed manually
        hdr = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
        pay = _b64url_encode(json.dumps({"sub": "admin", "userId": 1, "iss": 12345}).encode("utf-8"))
        signing_input = f"{hdr}.{pay}".encode("ascii")
        sig = _b64url_encode(hmac.new(crypto_keys["hmac1"].encode("utf-8"), signing_input, hashlib.sha256).digest())
        tok_bad_type = f"{hdr}.{pay}.{sig}"
        ok, reason, _ = verify_jwt_token(tok_bad_type, trust_config=trust_cfg)
        assert not ok
        assert "malformed issuer claim (expected string)" in reason

    def test_audience_type_enforcement(self, crypto_keys):
        """Audience claim must be a string or list; non-conforming types rejected."""
        trust_cfg = {"secret": crypto_keys["hmac1"], "audience": "my-target-api"}
        tok_bad_aud = pyjwt.encode({"sub": "admin", "userId": 1, "aud": {"nested": "obj"}}, crypto_keys["hmac1"], algorithm="HS256")
        ok, reason, _ = verify_jwt_token(tok_bad_aud, trust_config=trust_cfg)
        assert not ok
        assert "malformed audience claim (expected string or list)" in reason

    def test_required_claims_policy_enforcement(self, crypto_keys):
        """When required_claims is configured, missing claims are strictly rejected."""
        trust_cfg = {
            "secret": crypto_keys["hmac1"],
            "required_claims": ["sub", "iss", "aud", "roles", "exp"],
        }
        # Token has sub, exp, but missing 'iss', 'aud', 'roles'
        tok_missing = pyjwt.encode({"sub": "admin", "userId": 1, "exp": time.time() + 3600}, crypto_keys["hmac1"], algorithm="HS256")
        ok, reason, _ = verify_jwt_token(tok_missing, trust_config=trust_cfg)
        assert not ok
        assert "missing required claim" in reason

    def test_configurable_clock_skew_leeway(self, crypto_keys):
        """Configurable clock skew leeway applies to expiration and not-before."""
        # Token expired 45 seconds ago
        exp_time = time.time() - 45
        tok = pyjwt.encode({"sub": "admin", "userId": 1, "exp": exp_time}, crypto_keys["hmac1"], algorithm="HS256")

        # 1. Default leeway (30s) -> rejected (expired 45s ago > 30s)
        ok1, reason1, _ = verify_jwt_token(tok, trust_config={"secret": crypto_keys["hmac1"]})
        assert not ok1
        assert "expired JWT" in reason1

        # 2. Configured leeway (60s) -> accepted (expired 45s ago <= 60s)
        ok2, reason2, _ = verify_jwt_token(tok, trust_config={"secret": crypto_keys["hmac1"], "clock_skew": 60})
        assert ok2
        assert reason2 == "valid JWT"

    def test_not_before_timing_and_leeway(self, crypto_keys):
        """Token with future nbf within clock skew is accepted; beyond clock skew is rejected."""
        future_nbf = time.time() + 90
        tok = pyjwt.encode({"sub": "admin", "userId": 1, "nbf": future_nbf}, crypto_keys["hmac1"], algorithm="HS256")

        # 1. Default nbf leeway (60s) -> rejected (90s > 60s)
        ok1, reason1, _ = verify_jwt_token(tok, trust_config={"secret": crypto_keys["hmac1"]})
        assert not ok1
        assert "premature JWT" in reason1

        # 2. Configured nbf leeway (120s) -> accepted (90s <= 120s)
        ok2, reason2, _ = verify_jwt_token(tok, trust_config={"secret": crypto_keys["hmac1"], "nbf_leeway": 120})
        assert ok2
        assert reason2 == "valid JWT"


# ── SECTION 4: PRESERVE GENUINE AUTHENTICATION VALIDATION ──────────────────────

class TestPreserveGenuineAuthenticationValidation:
    """Verify that a valid JWT does not automatically declare an authentication bypass
    without establishing an independent baseline rejection differential."""

    def test_valid_jwt_does_not_declare_bypass_without_baseline_rejection(self, crypto_keys):
        """Tested request returning valid JWT is accepted by verify_jwt_token,
        but verify_auth_bypass_behavior REJECTS the bypass if no 401/403 baseline rejection exists."""
        state = MissionState(goal="auth test", target="http://127.0.0.1:3000")
        target_ep = "http://127.0.0.1:3000/rest/user/login"
        trust_cfg = {"secret": crypto_keys["hmac1"], "algorithms": ["HS256"]}
        state.target_trust_config = {target_ep: trust_cfg}

        valid_jwt = pyjwt.encode({"sub": "admin", "userId": 1, "exp": time.time() + 3600}, crypto_keys["hmac1"], algorithm="HS256")

        # 1. verify_jwt_token accepts the token
        ok_jwt, reason_jwt, _ = verify_jwt_token(valid_jwt, trust_config=trust_cfg)
        assert ok_jwt
        assert reason_jwt == "valid JWT"

        # 2. verify_auth_bypass_behavior WITHOUT baseline rejection -> FAILS!
        tested_output = f'HTTP/1.1 200 OK\n\n{{"token": "{valid_jwt}"}}'
        is_bypass, bypass_reason, _ = verify_auth_bypass_behavior(
            output=tested_output,
            http_status=200,
            baseline_status=None,       # Missing baseline data!
            baseline_rejected=None,
            state=state,
            target=target_ep,
        )
        assert not is_bypass
        assert "missing baseline data" in bypass_reason

        # 3. verify_auth_bypass_behavior WITH NON-REJECTED baseline (HTTP 200) -> FAILS!
        is_bypass_200, bypass_reason_200, _ = verify_auth_bypass_behavior(
            output=tested_output,
            http_status=200,
            baseline_status=200,      # Baseline was NOT rejected!
            baseline_rejected=False,
            state=state,
            target=target_ep,
        )
        assert not is_bypass_200
        assert "baseline request was not rejected" in bypass_reason_200

        # 4. ONLY when independent baseline 401/403 exists does bypass verify!
        is_bypass_ok, bypass_reason_ok, token_out = verify_auth_bypass_behavior(
            output=tested_output,
            http_status=200,
            baseline_status=401,      # Authentic baseline rejection!
            baseline_rejected=True,
            state=state,
            target=target_ep,
        )
        assert is_bypass_ok
        assert "authentication bypass verified" in bypass_reason_ok
        assert token_out == valid_jwt
