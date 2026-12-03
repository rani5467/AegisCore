"""AegisCore — JWT Standards Interoperability and RFC 7518 Conformance Suite.

Verifies:
1. RFC 7518 Section 3.2: HS256, HS384, and HS512 reject undersized keys.
2. RFC 7518 Section 3.3: RSA signature algorithms reject keys smaller than 2048 bits.
3. RFC 7518 Section 3.4 & RFC 7515: ES256, ES384, ES512 accept/reject signatures
   according to standard JOSE ECDSA encoding (IEEE P1363 R||S), including malformed lengths.
4. RFC 7518 Section 3.5: PS256, PS384, PS512 enforce required hash, MGF1 hash and salt-length.
5. Cross-implementation interoperability with independent standards-compliant libraries (Authlib and JWCrypto).
6. Fail-closed security guarantees across invalid signatures, wrong keys, and invalid claims.
"""
import base64
import hashlib
import hmac
import json
import time
import pytest

import jwt as pyjwt
import authlib.jose
from jwcrypto import jwt as jwcrypto_jwt, jwk as jwcrypto_jwk

from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding, utils
from cryptography.hazmat.primitives import hashes, serialization

from app.nexus.validation import verify_jwt_token, verify_auth_bypass_behavior
from app.nexus.models import MissionState


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(segment: str) -> bytes:
    s = segment.strip()
    rem = len(s) % 4
    if rem > 0:
        s += "=" * (4 - rem)
    return base64.urlsafe_b64decode(s.encode("ascii"))


@pytest.fixture(scope="module")
def interoperability_keys():
    """Generates standard-compliant keys for testing."""
    # 2048-bit RSA key
    rsa_2048 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_2048_pub_pem = rsa_2048.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    rsa_2048_priv_pem = rsa_2048.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

    # 1024-bit RSA key (undersized)
    rsa_1024 = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    rsa_1024_pub_pem = rsa_1024.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    # EC keys (NIST curves P-256, P-384, P-521)
    ec256 = ec.generate_private_key(ec.SECP256R1())
    ec256_pub_pem = ec256.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    ec256_priv_pem = ec256.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

    ec384 = ec.generate_private_key(ec.SECP384R1())
    ec384_pub_pem = ec384.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    ec384_priv_pem = ec384.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

    ec512 = ec.generate_private_key(ec.SECP521R1())
    ec512_pub_pem = ec512.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    ec512_priv_pem = ec512.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

    # Standard HMAC keys (32 bytes, 48 bytes, 64 bytes)
    hmac_32 = "standard_hmac_key_exact_32_bytes"
    hmac_48 = "standard_hmac_key_exact_48_bytes_padding_1234567"
    hmac_64 = "standard_hmac_key_exact_64_bytes_padding_12345678901234567890123"

    return {
        "rsa_2048": rsa_2048,
        "rsa_2048_pub": rsa_2048_pub_pem,
        "rsa_2048_priv": rsa_2048_priv_pem,
        "rsa_1024": rsa_1024,
        "rsa_1024_pub": rsa_1024_pub_pem,
        "ec256": ec256,
        "ec256_pub": ec256_pub_pem,
        "ec256_priv": ec256_priv_pem,
        "ec384": ec384,
        "ec384_pub": ec384_pub_pem,
        "ec384_priv": ec384_priv_pem,
        "ec512": ec512,
        "ec512_pub": ec512_pub_pem,
        "ec512_priv": ec512_priv_pem,
        "hmac_32": hmac_32,
        "hmac_48": hmac_48,
        "hmac_64": hmac_64,
    }


# ── 1. RFC 7518 SECTION 3.2: HMAC KEY SIZE CHECKS ──────────────────────────────

class TestRFC7518HMACKeySize:
    """Verifies HS256, HS384, and HS512 reject undersized keys per RFC 7518 Section 3.2."""

    def test_hs256_undersized_key_rejected(self):
        """HS256 requires at least 256 bits (32 bytes); smaller keys must be rejected."""
        short_key = "short_key_only_24_bytes!"  # 24 bytes < 32
        hdr = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
        pay = _b64url_encode(json.dumps({"sub": "user1", "userId": 1}).encode("utf-8"))
        sig = _b64url_encode(hmac.new(short_key.encode("utf-8"), f"{hdr}.{pay}".encode("ascii"), hashlib.sha256).digest())
        token = f"{hdr}.{pay}.{sig}"

        ok, reason, _ = verify_jwt_token(token, trust_config={"secret": short_key, "algorithms": ["HS256"]})
        assert not ok
        assert "below RFC 7518 minimum required key size (256 bits) for HS256" in reason

    def test_hs256_compliant_key_accepted(self, interoperability_keys):
        """HS256 with 32-byte key is accepted."""
        key = interoperability_keys["hmac_32"]
        hdr = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
        pay = _b64url_encode(json.dumps({"sub": "user1", "userId": 1}).encode("utf-8"))
        sig = _b64url_encode(hmac.new(key.encode("utf-8"), f"{hdr}.{pay}".encode("ascii"), hashlib.sha256).digest())
        token = f"{hdr}.{pay}.{sig}"

        ok, reason, pay_out = verify_jwt_token(token, trust_config={"secret": key, "algorithms": ["HS256"]})
        assert ok
        assert reason == "valid JWT"
        assert pay_out["sub"] == "user1"

    def test_hs384_undersized_key_rejected(self):
        """HS384 requires at least 384 bits (48 bytes); smaller keys (e.g. 32 bytes) must be rejected."""
        key_32 = "key_that_is_32_bytes_long_12345"  # 32 bytes < 48
        hdr = _b64url_encode(json.dumps({"alg": "HS384", "typ": "JWT"}).encode("utf-8"))
        pay = _b64url_encode(json.dumps({"sub": "user1", "userId": 1}).encode("utf-8"))
        sig = _b64url_encode(hmac.new(key_32.encode("utf-8"), f"{hdr}.{pay}".encode("ascii"), hashlib.sha384).digest())
        token = f"{hdr}.{pay}.{sig}"

        ok, reason, _ = verify_jwt_token(token, trust_config={"secret": key_32, "algorithms": ["HS384"]})
        assert not ok
        assert "below RFC 7518 minimum required key size (384 bits) for HS384" in reason

    def test_hs384_compliant_key_accepted(self, interoperability_keys):
        """HS384 with 48-byte key is accepted."""
        key = interoperability_keys["hmac_48"]
        hdr = _b64url_encode(json.dumps({"alg": "HS384", "typ": "JWT"}).encode("utf-8"))
        pay = _b64url_encode(json.dumps({"sub": "user1", "userId": 1}).encode("utf-8"))
        sig = _b64url_encode(hmac.new(key.encode("utf-8"), f"{hdr}.{pay}".encode("ascii"), hashlib.sha384).digest())
        token = f"{hdr}.{pay}.{sig}"

        ok, reason, pay_out = verify_jwt_token(token, trust_config={"secret": key, "algorithms": ["HS384"]})
        assert ok
        assert reason == "valid JWT"
        assert pay_out["sub"] == "user1"

    def test_hs512_undersized_key_rejected(self):
        """HS512 requires at least 512 bits (64 bytes); smaller keys (e.g. 48 bytes) must be rejected."""
        key_48 = "key_that_is_48_bytes_long_for_testing_1234567890"  # 48 bytes < 64
        hdr = _b64url_encode(json.dumps({"alg": "HS512", "typ": "JWT"}).encode("utf-8"))
        pay = _b64url_encode(json.dumps({"sub": "user1", "userId": 1}).encode("utf-8"))
        sig = _b64url_encode(hmac.new(key_48.encode("utf-8"), f"{hdr}.{pay}".encode("ascii"), hashlib.sha512).digest())
        token = f"{hdr}.{pay}.{sig}"

        ok, reason, _ = verify_jwt_token(token, trust_config={"secret": key_48, "algorithms": ["HS512"]})
        assert not ok
        assert "below RFC 7518 minimum required key size (512 bits) for HS512" in reason

    def test_hs512_compliant_key_accepted(self, interoperability_keys):
        """HS512 with 64-byte key is accepted."""
        key = interoperability_keys["hmac_64"]
        hdr = _b64url_encode(json.dumps({"alg": "HS512", "typ": "JWT"}).encode("utf-8"))
        pay = _b64url_encode(json.dumps({"sub": "user1", "userId": 1}).encode("utf-8"))
        sig = _b64url_encode(hmac.new(key.encode("utf-8"), f"{hdr}.{pay}".encode("ascii"), hashlib.sha512).digest())
        token = f"{hdr}.{pay}.{sig}"

        ok, reason, pay_out = verify_jwt_token(token, trust_config={"secret": key, "algorithms": ["HS512"]})
        assert ok
        assert reason == "valid JWT"
        assert pay_out["sub"] == "user1"

    def test_oct_jwk_undersized_rejected(self):
        """JWK oct key with undersized 'k' parameter is rejected."""
        short_k = _b64url_encode(b"short_16_bytes!!")
        jwk_entry = {"kty": "oct", "kid": "short-oct", "k": short_k}
        token = pyjwt.encode({"sub": "user1", "userId": 1}, b"short_16_bytes!!", algorithm="HS256", headers={"kid": "short-oct"})
        ok, reason, _ = verify_jwt_token(token, trust_config={"jwks": {"keys": [jwk_entry]}, "algorithms": ["HS256"]})
        assert not ok
        assert "below RFC 7518 minimum required key size (256 bits)" in reason


# ── 2. RFC 7518 SECTION 3.3: RSA KEY SIZE CHECKS ──────────────────────────────

class TestRFC7518RSAKeySize:
    """Verifies RSA signature algorithms reject keys smaller than 2048 bits."""

    @pytest.mark.parametrize("alg", ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"])
    def test_rsa_1024_bit_key_rejected(self, alg, interoperability_keys):
        rsa_1024 = interoperability_keys["rsa_1024"]
        try:
            tok = pyjwt.encode({"sub": "admin", "userId": 1}, rsa_1024, algorithm=alg)
        except ValueError:
            # 1024-bit RSA key cannot physically fit PS512 digest + salt (128 bytes modulus < 64+64+2)
            # Use 2048-bit signed token to verify that verifier rejects the 1024-bit trust configuration
            tok = pyjwt.encode({"sub": "admin", "userId": 1}, interoperability_keys["rsa_2048"], algorithm=alg)
        trust_cfg = {"public_key": interoperability_keys["rsa_1024_pub"], "algorithms": [alg]}

        ok, reason, _ = verify_jwt_token(tok, trust_config=trust_cfg)
        assert not ok
        assert "below RFC 7518 minimum required key size (2048 bits)" in reason

    @pytest.mark.parametrize("alg", ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"])
    def test_rsa_2048_bit_key_accepted(self, alg, interoperability_keys):
        """RSA keys >= 2048 bits are accepted."""
        rsa_2048 = interoperability_keys["rsa_2048"]
        tok = pyjwt.encode({"sub": "admin", "userId": 1}, rsa_2048, algorithm=alg)
        trust_cfg = {"public_key": interoperability_keys["rsa_2048_pub"], "algorithms": [alg]}

        ok, reason, pay = verify_jwt_token(tok, trust_config=trust_cfg)
        assert ok
        assert reason == "valid JWT"
        assert pay["sub"] == "admin"

    def test_rsa_jwk_1024_bit_rejected(self, interoperability_keys):
        """An RSA JWK key entry with 1024 bits is rejected."""
        rsa_1024_pub = interoperability_keys["rsa_1024"].public_key().public_numbers()
        jwk_1024 = {
            "kty": "RSA",
            "kid": "rsa-1024-jwk",
            "n": _b64url_encode(rsa_1024_pub.n.to_bytes((rsa_1024_pub.n.bit_length() + 7) // 8, "big")),
            "e": _b64url_encode(rsa_1024_pub.e.to_bytes((rsa_1024_pub.e.bit_length() + 7) // 8, "big")),
        }
        tok = pyjwt.encode({"sub": "admin", "userId": 1}, interoperability_keys["rsa_1024"], algorithm="RS256", headers={"kid": "rsa-1024-jwk"})
        ok, reason, _ = verify_jwt_token(tok, trust_config={"jwks": {"keys": [jwk_1024]}, "algorithms": ["RS256"]})
        assert not ok
        assert "below RFC 7518 minimum required key size (2048 bits)" in reason


# ── 3. RFC 7518 SECTION 3.4 & RFC 7515: JOSE ECDSA ENCODING & LENGTH CHECKS ───

class TestJOSEECDSAEncodingAndLengths:
    """Verifies ES256, ES384, ES512 enforce IEEE P1363 (R||S) format and reject malformed signature lengths."""

    def test_es256_exact_64_bytes_accepted(self, interoperability_keys):
        """ES256 standard IEEE P1363 signature is exactly 64 bytes (32 bytes R || 32 bytes S)."""
        tok = pyjwt.encode({"sub": "ec_user", "userId": 1}, interoperability_keys["ec256"], algorithm="ES256")
        sig_bytes = _b64url_decode(tok.split(".")[2])
        assert len(sig_bytes) == 64

        ok, reason, _ = verify_jwt_token(tok, trust_config={"public_key": interoperability_keys["ec256_pub"], "algorithms": ["ES256"]})
        assert ok
        assert reason == "valid JWT"

    def test_es256_truncated_63_bytes_rejected(self, interoperability_keys):
        """ES256 signature truncated to 63 bytes must be rejected."""
        tok = pyjwt.encode({"sub": "ec_user", "userId": 1}, interoperability_keys["ec256"], algorithm="ES256")
        parts = tok.split(".")
        sig_63 = _b64url_encode(_b64url_decode(parts[2])[:63])
        bad_tok = f"{parts[0]}.{parts[1]}.{sig_63}"

        ok, reason, _ = verify_jwt_token(bad_tok, trust_config={"public_key": interoperability_keys["ec256_pub"], "algorithms": ["ES256"]})
        assert not ok
        assert "invalid ECDSA signature length (63 bytes, expected 64 bytes" in reason

    def test_es256_padded_65_bytes_rejected(self, interoperability_keys):
        """ES256 signature padded to 65 bytes must be rejected."""
        tok = pyjwt.encode({"sub": "ec_user", "userId": 1}, interoperability_keys["ec256"], algorithm="ES256")
        parts = tok.split(".")
        sig_65 = _b64url_encode(_b64url_decode(parts[2]) + b"\x00")
        bad_tok = f"{parts[0]}.{parts[1]}.{sig_65}"

        ok, reason, _ = verify_jwt_token(bad_tok, trust_config={"public_key": interoperability_keys["ec256_pub"], "algorithms": ["ES256"]})
        assert not ok
        assert "invalid ECDSA signature length (65 bytes, expected 64 bytes" in reason

    def test_es256_der_asn1_signature_rejected(self, interoperability_keys):
        """ECDSA DER/ASN.1 encoded signature (~70-72 bytes) is rejected in favor of JOSE IEEE P1363."""
        ec_priv = interoperability_keys["ec256"]
        hdr = _b64url_encode(json.dumps({"alg": "ES256", "typ": "JWT"}).encode("utf-8"))
        pay = _b64url_encode(json.dumps({"sub": "ec_user", "userId": 1}).encode("utf-8"))
        signing_input = f"{hdr}.{pay}".encode("ascii")

        # DER encoded signature
        der_sig = ec_priv.sign(signing_input, ec.ECDSA(hashes.SHA256()))
        assert len(der_sig) != 64  # DER format includes ASN.1 tags and lengths

        der_tok = f"{hdr}.{pay}.{_b64url_encode(der_sig)}"
        ok, reason, _ = verify_jwt_token(der_tok, trust_config={"public_key": interoperability_keys["ec256_pub"], "algorithms": ["ES256"]})
        assert not ok
        assert "invalid ECDSA signature length" in reason

    def test_es384_exact_96_bytes_accepted_and_malformed_rejected(self, interoperability_keys):
        """ES384 standard signature is exactly 96 bytes (48 R || 48 S)."""
        tok = pyjwt.encode({"sub": "ec_user", "userId": 1}, interoperability_keys["ec384"], algorithm="ES384")
        sig_bytes = _b64url_decode(tok.split(".")[2])
        assert len(sig_bytes) == 96

        ok, reason, _ = verify_jwt_token(tok, trust_config={"public_key": interoperability_keys["ec384_pub"], "algorithms": ["ES384"]})
        assert ok

        # Truncated 95 bytes
        parts = tok.split(".")
        bad_sig = _b64url_encode(sig_bytes[:95])
        ok_bad, reason_bad, _ = verify_jwt_token(f"{parts[0]}.{parts[1]}.{bad_sig}", trust_config={"public_key": interoperability_keys["ec384_pub"], "algorithms": ["ES384"]})
        assert not ok_bad
        assert "invalid ECDSA signature length (95 bytes, expected 96 bytes" in reason_bad

    def test_es512_exact_132_bytes_accepted_and_malformed_rejected(self, interoperability_keys):
        """ES512 standard signature is exactly 132 bytes (66 R || 66 S)."""
        tok = pyjwt.encode({"sub": "ec_user", "userId": 1}, interoperability_keys["ec512"], algorithm="ES512")
        sig_bytes = _b64url_decode(tok.split(".")[2])
        assert len(sig_bytes) == 132

        ok, reason, _ = verify_jwt_token(tok, trust_config={"public_key": interoperability_keys["ec512_pub"], "algorithms": ["ES512"]})
        assert ok

        # Truncated 131 bytes
        parts = tok.split(".")
        bad_sig = _b64url_encode(sig_bytes[:131])
        ok_bad, reason_bad, _ = verify_jwt_token(f"{parts[0]}.{parts[1]}.{bad_sig}", trust_config={"public_key": interoperability_keys["ec512_pub"], "algorithms": ["ES512"]})
        assert not ok_bad
        assert "invalid ECDSA signature length (131 bytes, expected 132 bytes" in reason_bad


# ── 4. RFC 7518 SECTION 3.5: RSASSA-PSS PARAMETER ENFORCEMENT ─────────────────

class TestRSASSAPSSParameters:
    """Verifies PS256, PS384, PS512 enforce required hash, MGF1 hash and salt-length parameters."""

    def test_ps256_standard_salt_length_accepted(self, interoperability_keys):
        """Standard PS256 signature with salt_length=32 is accepted."""
        tok = pyjwt.encode({"sub": "ps_user", "userId": 1}, interoperability_keys["rsa_2048"], algorithm="PS256")
        ok, reason, pay = verify_jwt_token(tok, trust_config={"public_key": interoperability_keys["rsa_2048_pub"], "algorithms": ["PS256"]})
        assert ok
        assert reason == "valid JWT"
        assert pay["sub"] == "ps_user"

    def test_ps256_wrong_salt_length_rejected(self, interoperability_keys):
        """PS256 signature generated with salt_length=0 (or MAX_LENGTH) must be rejected."""
        rsa_priv = interoperability_keys["rsa_2048"]
        hdr = _b64url_encode(json.dumps({"alg": "PS256", "typ": "JWT"}).encode("utf-8"))
        pay = _b64url_encode(json.dumps({"sub": "ps_user", "userId": 1}).encode("utf-8"))
        signing_input = f"{hdr}.{pay}".encode("ascii")

        # Sign with salt_length = 0 (incompatible with RFC 7518 requirement: salt_length = digest_length = 32)
        sig_wrong_salt = rsa_priv.sign(
            signing_input,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=0),
            hashes.SHA256(),
        )
        bad_tok = f"{hdr}.{pay}.{_b64url_encode(sig_wrong_salt)}"

        ok, reason, _ = verify_jwt_token(bad_tok, trust_config={"public_key": interoperability_keys["rsa_2048_pub"], "algorithms": ["PS256"]})
        assert not ok
        assert "invalid asymmetric signature" in reason or "verification failed" in reason

    def test_ps256_wrong_mgf1_hash_rejected(self, interoperability_keys):
        """PS256 signature generated with MGF1(SHA-1) instead of MGF1(SHA-256) is rejected."""
        rsa_priv = interoperability_keys["rsa_2048"]
        hdr = _b64url_encode(json.dumps({"alg": "PS256", "typ": "JWT"}).encode("utf-8"))
        pay = _b64url_encode(json.dumps({"sub": "ps_user", "userId": 1}).encode("utf-8"))
        signing_input = f"{hdr}.{pay}".encode("ascii")

        # Sign with MGF1(SHA1) instead of MGF1(SHA256)
        sig_wrong_mgf = rsa_priv.sign(
            signing_input,
            padding.PSS(mgf=padding.MGF1(hashes.SHA1()), salt_length=32),
            hashes.SHA256(),
        )
        bad_tok = f"{hdr}.{pay}.{_b64url_encode(sig_wrong_mgf)}"

        ok, reason, _ = verify_jwt_token(bad_tok, trust_config={"public_key": interoperability_keys["rsa_2048_pub"], "algorithms": ["PS256"]})
        assert not ok
        assert "invalid asymmetric signature" in reason or "verification failed" in reason


# ── 5. CROSS-IMPLEMENTATION INTEROPERABILITY (AUTHLIB & JWCRYPTO) ─────────────

class TestCrossImplementationInteroperability:
    """Verifies tokens generated by independent standards-compliant implementations
    (Authlib and JWCrypto) verify cleanly in AegisCore, and vice-versa."""

    @pytest.mark.parametrize("alg", ["HS256", "HS384", "HS512"])
    def test_authlib_generated_hmac_tokens_verify_in_aegiscore(self, alg, interoperability_keys):
        """Tokens generated by Authlib for HMAC verify in AegisCore."""
        key = {
            "HS256": interoperability_keys["hmac_32"],
            "HS384": interoperability_keys["hmac_48"],
            "HS512": interoperability_keys["hmac_64"],
        }[alg]

        claims = {"sub": f"authlib_{alg}", "userId": 10, "exp": int(time.time() + 3600)}
        tok_authlib = authlib.jose.jwt.encode({"alg": alg, "typ": "JWT"}, claims, key.encode("utf-8")).decode("utf-8")

        ok, reason, payload = verify_jwt_token(tok_authlib, trust_config={"secret": key, "algorithms": [alg]})
        assert ok
        assert reason == "valid JWT"
        assert payload["sub"] == f"authlib_{alg}"

    @pytest.mark.parametrize("alg", ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"])
    def test_authlib_generated_rsa_tokens_verify_in_aegiscore(self, alg, interoperability_keys):
        """Tokens generated by Authlib for RSA/PSS verify in AegisCore."""
        claims = {"sub": f"authlib_{alg}", "userId": 20, "exp": int(time.time() + 3600)}
        tok_authlib = authlib.jose.jwt.encode(
            {"alg": alg, "typ": "JWT"},
            claims,
            interoperability_keys["rsa_2048_priv"].encode("utf-8"),
        ).decode("utf-8")

        ok, reason, payload = verify_jwt_token(
            tok_authlib,
            trust_config={"public_key": interoperability_keys["rsa_2048_pub"], "algorithms": [alg]},
        )
        assert ok
        assert reason == "valid JWT"
        assert payload["sub"] == f"authlib_{alg}"

    @pytest.mark.parametrize("alg,key_name", [("ES256", "ec256"), ("ES384", "ec384"), ("ES512", "ec512")])
    def test_authlib_generated_ecdsa_tokens_verify_in_aegiscore(self, alg, key_name, interoperability_keys):
        """Tokens generated by Authlib for ECDSA verify in AegisCore."""
        claims = {"sub": f"authlib_{alg}", "userId": 30, "exp": int(time.time() + 3600)}
        tok_authlib = authlib.jose.jwt.encode(
            {"alg": alg, "typ": "JWT"},
            claims,
            interoperability_keys[f"{key_name}_priv"].encode("utf-8"),
        ).decode("utf-8")

        ok, reason, payload = verify_jwt_token(
            tok_authlib,
            trust_config={"public_key": interoperability_keys[f"{key_name}_pub"], "algorithms": [alg]},
        )
        assert ok
        assert reason == "valid JWT"
        assert payload["sub"] == f"authlib_{alg}"

    def test_jwcrypto_generated_tokens_verify_in_aegiscore(self, interoperability_keys):
        """Tokens generated by JWCrypto verify in AegisCore."""
        raw_secret = interoperability_keys["hmac_32"].encode("utf-8")
        b64_k = base64.urlsafe_b64encode(raw_secret).decode("utf-8").rstrip("=")
        key = jwcrypto_jwk.JWK(kty="oct", k=b64_k)
        claims = {"sub": "jwcrypto_user", "userId": 40, "exp": int(time.time() + 3600)}
        token = jwcrypto_jwt.JWT(header={"alg": "HS256"}, claims=claims)
        token.make_signed_token(key)
        serialized = token.serialize()

        ok, reason, payload = verify_jwt_token(
            serialized,
            trust_config={"secret": interoperability_keys["hmac_32"], "algorithms": ["HS256"]},
        )
        assert ok
        assert reason == "valid JWT"
        assert payload["sub"] == "jwcrypto_user"

    def test_aegiscore_tokens_verify_independently_in_authlib_and_jwcrypto(self, interoperability_keys):
        """Tokens signed in AegisCore verify independently in Authlib and JWCrypto."""
        claims = {"sub": "aegis_export_user", "userId": 50, "exp": int(time.time() + 3600)}
        tok_hs = pyjwt.encode(claims, interoperability_keys["hmac_32"], algorithm="HS256")

        # 1. Verify in Authlib
        decoded_authlib = authlib.jose.jwt.decode(tok_hs, interoperability_keys["hmac_32"].encode("utf-8"))
        decoded_authlib.validate()
        assert decoded_authlib["sub"] == "aegis_export_user"

        # 2. Verify in JWCrypto
        raw_secret = interoperability_keys["hmac_32"].encode("utf-8")
        b64_k = base64.urlsafe_b64encode(raw_secret).decode("utf-8").rstrip("=")
        key = jwcrypto_jwk.JWK(kty="oct", k=b64_k)
        verified_jwcrypto = jwcrypto_jwt.JWT(key=key, jwt=tok_hs)
        claims_jwcrypto = json.loads(verified_jwcrypto.claims)
        assert claims_jwcrypto["sub"] == "aegis_export_user"


# ── 6. FAIL-CLOSED SECURITY GUARANTEES ────────────────────────────────────────

class TestFailClosedGuarantees:
    """Verifies that invalid signatures, wrong keys, algorithm mismatches and invalid claims still fail closed."""

    def test_invalid_signature_fails_closed(self, interoperability_keys):
        """Modified signature segment fails closed."""
        tok = pyjwt.encode({"sub": "admin", "userId": 1}, interoperability_keys["hmac_32"], algorithm="HS256")
        parts = tok.split(".")
        bad_sig = "A" + parts[2][1:]
        bad_tok = f"{parts[0]}.{parts[1]}.{bad_sig}"

        ok, reason, _ = verify_jwt_token(bad_tok, trust_config={"secret": interoperability_keys["hmac_32"], "algorithms": ["HS256"]})
        assert not ok
        assert "cryptographic verification failed: invalid signature" in reason

    def test_wrong_key_fails_closed(self, interoperability_keys):
        """Correct algorithm but different secret fails closed."""
        tok = pyjwt.encode({"sub": "admin", "userId": 1}, interoperability_keys["hmac_32"], algorithm="HS256")
        wrong_sec = "wrong_secret_at_least_32_bytes_long_123"

        ok, reason, _ = verify_jwt_token(tok, trust_config={"secret": wrong_sec, "algorithms": ["HS256"]})
        assert not ok
        assert "cryptographic verification failed: invalid signature" in reason

    def test_algorithm_mismatch_fails_closed(self, interoperability_keys):
        """Token with HS256 presented to target configured for HS384 fails closed."""
        tok = pyjwt.encode({"sub": "admin", "userId": 1}, interoperability_keys["hmac_32"], algorithm="HS256")
        ok, reason, _ = verify_jwt_token(tok, trust_config={"secret": interoperability_keys["hmac_48"], "algorithms": ["HS384"]})
        assert not ok
        assert "algorithm 'HS256' not allowed by trusted target configuration" in reason

    def test_expired_token_fails_closed(self, interoperability_keys):
        """Expired token past leeway fails closed."""
        tok = pyjwt.encode({"sub": "admin", "userId": 1, "exp": time.time() - 100}, interoperability_keys["hmac_32"], algorithm="HS256")
        ok, reason, _ = verify_jwt_token(tok, trust_config={"secret": interoperability_keys["hmac_32"], "algorithms": ["HS256"]})
        assert not ok
        assert "expired JWT" in reason

    def test_premature_token_fails_closed(self, interoperability_keys):
        """Token before nbf past leeway fails closed."""
        tok = pyjwt.encode({"sub": "admin", "userId": 1, "nbf": time.time() + 100}, interoperability_keys["hmac_32"], algorithm="HS256")
        ok, reason, _ = verify_jwt_token(tok, trust_config={"secret": interoperability_keys["hmac_32"], "algorithms": ["HS256"]})
        assert not ok
        assert "premature JWT" in reason

    def test_issuer_mismatch_fails_closed(self, interoperability_keys):
        """Mismatched issuer fails closed."""
        tok = pyjwt.encode({"sub": "admin", "userId": 1, "iss": "https://evil.corp"}, interoperability_keys["hmac_32"], algorithm="HS256")
        ok, reason, _ = verify_jwt_token(tok, trust_config={"secret": interoperability_keys["hmac_32"], "issuer": "https://good.corp"})
        assert not ok
        assert "issuer mismatch" in reason

    def test_audience_mismatch_fails_closed(self, interoperability_keys):
        """Mismatched audience fails closed."""
        tok = pyjwt.encode({"sub": "admin", "userId": 1, "aud": "wrong-audience"}, interoperability_keys["hmac_32"], algorithm="HS256")
        ok, reason, _ = verify_jwt_token(tok, trust_config={"secret": interoperability_keys["hmac_32"], "audience": "expected-audience"})
        assert not ok
        assert "audience mismatch" in reason
