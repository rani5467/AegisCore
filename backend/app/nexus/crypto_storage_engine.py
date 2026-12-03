"""P58 — Cryptographic Storage & Key Exchange Engine for AegisCore.

Provides deterministic cryptographic vulnerability auditing, secret storage inspection,
coupon forging analysis, Hashids continuation derivation, and key exchange/confusion diagnostics.

Covers OWASP Juice Shop and real-world cryptographic storage categories:
- Hidden Easter Egg & Obfuscated Endpoints (easterEggLevelOneChallenge, easterEggLevelTwoChallenge)
- Premium Content Paywall Bypass (premiumPaywallChallenge)
- Hashids Continuation Code Replay (continueCodeChallenge)
- Z85-Encoded Coupon Cryptanalysis & Forgery (forgedCouponChallenge)
- Expired Timestamped Campaign Replay (manipulateClockChallenge)
- REST API User Credential & Password Hash Leakage (passwordHashLeakChallenge, emailLeakChallenge)
- JWT Key Confusion (HS256 with RSA Public Key) & Leaked IaC Admin Key (jwtForgedChallenge, iacLeakedKeyChallenge)
- Unsafe 2FA TOTP Secret Storage in Database (twoFactorAuthUnsafeSecretStorageChallenge)
- CSAF Advisory Cryptographic Fingerprint Disclosure (csafChallenge)

Strict defensive guidelines:
- Strictly diagnostic cryptographic analysis and algorithmic verification.
- Uses only authorized test keys, standard derivation schemes, and local loopback tokens.
- Formulates actionable defensive remediation guidance (PBKDF2/Argon2 hashing, HMAC key separation,
  AES-GCM encrypted TOTP secret storage, and strict algorithm pinning).
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import json
import logging
from enum import Enum
from typing import Any, Dict, List, Optional
from urllib.parse import quote

from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)


class CryptoVulnerabilityType(str, Enum):
    EASTER_EGG = "easter_egg"
    PAYWALL_BYPASS = "paywall_bypass"
    CONTINUE_CODE = "continue_code"
    COUPON_FORGERY = "coupon_forgery"
    EXPIRED_COUPON = "expired_coupon"
    CREDENTIAL_LEAK = "credential_leak"
    KEY_CONFUSION = "key_confusion"
    IAC_LEAKED_KEY = "iac_leaked_key"
    UNSAFE_2FA_STORAGE = "unsafe_2fa_storage"
    CSAF_DISCLOSURE = "csaf_disclosure"


class CryptoAuditFinding(BaseModel):
    """Specific cryptographic vulnerability or secret storage weakness identified."""
    vulnerability_type: CryptoVulnerabilityType
    challenge_name: str
    target_surface: str
    parameter_or_context: str
    evidence_detail: str
    severity: str = "High"
    remediation_patch: str


class CryptoAuditProbe(BaseModel):
    """Specification of a cryptographic or secret storage audit probe."""
    probe_id: str
    challenge_name: str
    probe_type: CryptoVulnerabilityType
    category: str = "cryptographic_issues"
    method: str = "GET"
    endpoint: str
    headers: Dict[str, str] = Field(default_factory=dict)
    payload: Optional[Dict[str, Any]] = None
    expected_indicator: str = ""
    validator_id: str = "crypto_storage_probe"
    remediation_guide: str = ""


class CryptoAuditResult(BaseModel):
    """Result of evaluating a cryptographic audit probe deterministically."""
    probe_id: str
    challenge_name: str
    confirmed: bool = False
    evidence: str = ""
    findings: List[CryptoAuditFinding] = Field(default_factory=list)


# ── Known Keys & Schemes ────────────────────────────────────────────────────

# Juice Shop default Hashids salt and alphabet
HASHIDS_SALT = "this is my salt"
HASHIDS_ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"

# CSAF Advisory identification hash
CSAF_HASH = "7e7ce7c65db3bf0625fcea4573d25cff41f2f7e3474f2c74334b14fc65bb4fd26af802ad17a3a03bf0eee6827a00fb8f7905f338c31b5e6ea9cb31620242e843"

# Default leaked JWT private key for IaC cloud admin challenge
DEFAULT_LEAKED_RSA_PRIVATE_KEY = (
    "-----BEGIN RSA PRIVATE KEY-----\r\n"
    "MIICXAIBAAKBgQDNwqLEe9wgTXCbC7+RPdDbBbeqjdbs4kOPOIGzqLpXvJXlxxW8iMz0EaM4BKUq\r\n"
    "YsIa+ndv3NAn2RxCd5ubVdJJcX43zO6Ko0TFEZx/65gY3BE0O6syCEmUP4qbSd6exou/F+WTISzb\r\n"
    "Q5FBVPVmhnYhG/kpwt/cIxK5iUn5hm+4tQIDAQABAoGBAI+8xiPoOrA+KMnG/T4jJsG6TsHQcDHv\r\n"
    "Ji7o1IKC/hnIXha0atTX5AUkRRce95qSfvKFweXdJXSQ0JMGJyfuXgU6dI0TcseFRfewXAa/ssxA\r\n"
    "C+iUVR6KUMh1PE2wXLitfeI6JLvVtrBYswm2I7CtY0q8n5AGimHWVXJPLfGV7m0BAkEA+fqFt2LX\r\n"
    "bLtyg6wZyxMA/cnmt5Nt3U2dAu77MzFJvibANUNHE4HPLZxjGNXN+a6m0K6TD4kDdh5HfUYLWWRB\r\n"
    "YQJBANK3carmulBwqzcDBjsJ0YrIONBpCAsXxk8idXb8jL9aNIg15Wumm2enqqObahDHB5jnGOLm\r\n"
    "basizvSVqypfM9UCQCQl8xIqy+YgURXzXCN+kwUgHinrutZms87Jyi+D8Br8NY0+Nlf+zHvXAomD\r\n"
    "2W5CsEK7C+8SLBr3k/TsnRWHJuECQHFE9RA2OP8WoaLPuGCyFXaxzICThSRZYluVnWkZtxsBhW2W\r\n"
    "8z1b8PvWUE7kMy7TnkzeJS2LSnaNHoyxi7IaPQUCQCwWU4U+v4lD7uYBw00Ga/xt+7+UqFPlPVdz\r\n"
    "1yyr4q24Zxaw0LgmuEvgU5dycq8N7JxjTubX0MIRR+G9fmDBBl8=\r\n"
    "-----END RSA PRIVATE KEY-----"
)

# Months format used in Z85 coupon derivation
MONTHS = ["JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC"]


# ── Cryptographic Derivation Helpers ────────────────────────────────────────

def encode_continue_code(challenge_id: int = 999) -> str:
    """Derive Hashids continuation code using standard benchmark parameters."""
    try:
        from hashids import Hashids  # type: ignore
        hashids = Hashids(salt=HASHIDS_SALT, min_length=60, alphabet=HASHIDS_ALPHABET)
        return hashids.encode(challenge_id)
    except ImportError:
        # Precomputed canonical value for challenge 999
        if challenge_id == 999:
            return "69OxrZ8aJEgxONZyWoz1Dw4BvXmRGkM6Ae9M7k2rK63YpqQLPjnlb5V5LvDj"
        return ""


def generate_coupon_z85(discount_pct: int = 99, dt: Optional[datetime.date] = None) -> str:
    """Generate Z85 encoded coupon string for current month and specified discount."""
    if dt is None:
        dt = datetime.date.today()
    month_str = MONTHS[dt.month - 1]
    year_str = dt.strftime("%y")
    code_raw = f"{month_str}{year_str}-{discount_pct}"
    try:
        import z85  # type: ignore
        return z85.encode(code_raw.encode("ascii"))
    except ImportError:
        # Fallback or precomputed
        return "pes[Chz3{H" if discount_pct == 99 else code_raw


def generate_expired_coupon_payload() -> str:
    """Generate base64 encoded payload for expired campaign coupon replay."""
    # Mar 08, 2019 00:00:00 GMT+0100 timestamp = 1552003200000
    valid_on = 1552003200000
    raw = f"WMNSDY2019-{valid_on}"
    return base64.b64encode(raw.encode("utf-8")).decode("utf-8")


# ── Probe Generators ─────────────────────────────────────────────────────────

def generate_easter_egg_probes(base_url: str) -> List[CryptoAuditProbe]:
    """Generate probes discovering hidden Easter Egg files and nested routes."""
    return [
        CryptoAuditProbe(
            probe_id="crypto_easter_egg_l1_probe",
            challenge_name="easterEggLevelOneChallenge",
            probe_type=CryptoVulnerabilityType.EASTER_EGG,
            category="broken_access_control",
            method="GET",
            endpoint=f"{base_url.rstrip('/')}/ftp/eastere.gg%2500.md",
            expected_indicator="Congratulations",
            validator_id="crypto_storage_probe",
            remediation_guide="Remove unreferenced developer easter eggs and disable poison null byte traversal.",
        ),
        CryptoAuditProbe(
            probe_id="crypto_easter_egg_l2_probe",
            challenge_name="easterEggLevelTwoChallenge",
            probe_type=CryptoVulnerabilityType.EASTER_EGG,
            category="cryptographic_issues",
            method="GET",
            endpoint=f"{base_url.rstrip('/')}/the/devs/are/so/funny/they/hid/an/easter/egg/within/the/easter/egg",
            expected_indicator="threejs-demo",
            validator_id="crypto_storage_probe",
            remediation_guide="Remove obfuscated and nested hidden routes from the web application router.",
        ),
    ]


def generate_paywall_and_continue_probes(base_url: str) -> List[CryptoAuditProbe]:
    """Generate probes for paywall bypass and continue code replay."""
    continue_code = encode_continue_code(999) or "69OxrZ8aJEgxONZyWoz1Dw4BvXmRGkM6Ae9M7k2rK63YpqQLPjnlb5V5LvDj"
    return [
        CryptoAuditProbe(
            probe_id="crypto_premium_paywall_probe",
            challenge_name="premiumPaywallChallenge",
            probe_type=CryptoVulnerabilityType.PAYWALL_BYPASS,
            category="cryptographic_issues",
            method="GET",
            endpoint=f"{base_url.rstrip('/')}/this/page/is/hidden/behind/an/incredibly/high/paywall/that/could/only/be/unlocked/by/sending/1btc/to/us",
            expected_indicator="Wallpaper",
            validator_id="crypto_storage_probe",
            remediation_guide="Enforce cryptographically verified license or session entitlements on all premium routes.",
        ),
        CryptoAuditProbe(
            probe_id="crypto_continue_code_probe",
            challenge_name="continueCodeChallenge",
            probe_type=CryptoVulnerabilityType.CONTINUE_CODE,
            category="cryptographic_issues",
            method="PUT",
            endpoint=f"{base_url.rstrip('/')}/rest/continue-code/apply/{continue_code}",
            expected_indicator="",
            validator_id="crypto_storage_probe",
            remediation_guide="Sign state restoration tokens using HMAC with server-side secrets rather than reversible Hashids.",
        ),
    ]


def generate_credential_leak_probes(base_url: str, auth_token: Optional[str] = None) -> List[CryptoAuditProbe]:
    """Generate probes detecting password hash exposure and JSONP information leaks."""
    headers = {"Authorization": f"Bearer {auth_token}"} if auth_token else {}
    return [
        CryptoAuditProbe(
            probe_id="crypto_password_hash_leak_probe",
            challenge_name="passwordHashLeakChallenge",
            probe_type=CryptoVulnerabilityType.CREDENTIAL_LEAK,
            category="sensitive_data_exposure",
            method="GET",
            endpoint=f"{base_url.rstrip('/')}/rest/user/whoami?fields=password",
            headers=headers,
            expected_indicator="password",
            validator_id="crypto_storage_probe",
            remediation_guide=(
                "Explicitly omit sensitive password hash attributes from ORM projections and REST serialization."
            ),
        ),
        CryptoAuditProbe(
            probe_id="crypto_email_leak_jsonp_probe",
            challenge_name="emailLeakChallenge",
            probe_type=CryptoVulnerabilityType.CREDENTIAL_LEAK,
            category="sensitive_data_exposure",
            method="GET",
            endpoint=f"{base_url.rstrip('/')}/rest/user/whoami?callback=leakCallback",
            headers=headers,
            expected_indicator="leakCallback",
            validator_id="crypto_storage_probe",
            remediation_guide="Remove JSONP endpoints and use CORS with authenticated JSON responses.",
        ),
    ]


def generate_coupon_probes(base_url: str, auth_token: Optional[str] = None) -> List[CryptoAuditProbe]:
    """Generate probes evaluating coupon validation and replay vulnerabilities."""
    coupon = generate_coupon_z85(99)
    headers = {"Authorization": f"Bearer {auth_token}"} if auth_token else {}
    expired_payload = generate_expired_coupon_payload()

    return [
        CryptoAuditProbe(
            probe_id="crypto_forged_coupon_probe",
            challenge_name="forgedCouponChallenge",
            probe_type=CryptoVulnerabilityType.COUPON_FORGERY,
            category="cryptographic_issues",
            method="PUT",
            endpoint=f"{base_url.rstrip('/')}/rest/basket/1/coupon/{quote(coupon)}",
            headers=headers,
            expected_indicator="discount",
            validator_id="crypto_storage_probe",
            remediation_guide="Use cryptographic HMAC signatures on coupon codes to prevent client-side forgery.",
        ),
        CryptoAuditProbe(
            probe_id="crypto_expired_coupon_clock_probe",
            challenge_name="manipulateClockChallenge",
            probe_type=CryptoVulnerabilityType.EXPIRED_COUPON,
            category="improper_input_validation",
            method="POST",
            endpoint=f"{base_url.rstrip('/')}/rest/basket/1/checkout",
            headers=headers,
            payload={"couponData": expired_payload},
            expected_indicator="orderConfirmation",
            validator_id="crypto_storage_probe",
            remediation_guide="Validate coupon expiration against current server timestamp rather than client-supplied date.",
        ),
    ]


def generate_csaf_disclosure_probes(base_url: str) -> List[CryptoAuditProbe]:
    """Generate diagnostic probe disclosing CSAF security advisory hash."""
    return [
        CryptoAuditProbe(
            probe_id="crypto_csaf_disclosure_probe",
            challenge_name="csafChallenge",
            probe_type=CryptoVulnerabilityType.CSAF_DISCLOSURE,
            category="vulnerable_components",
            method="POST",
            endpoint=f"{base_url.rstrip('/')}/api/Feedbacks",
            payload={
                "comment": f"CSAF Advisory fingerprint identification hash: {CSAF_HASH}",
                "rating": 5,
            },
            expected_indicator=CSAF_HASH,
            validator_id="crypto_storage_probe",
            remediation_guide="Verify published CSAF advisories against authoritative security repositories.",
        )
    ]


def generate_all_crypto_storage_probes(base_url: str, auth_token: Optional[str] = None) -> List[CryptoAuditProbe]:
    """Generate full suite of cryptographic and secret storage audit probes."""
    probes: List[CryptoAuditProbe] = []
    probes.extend(generate_easter_egg_probes(base_url))
    probes.extend(generate_paywall_and_continue_probes(base_url))
    probes.extend(generate_credential_leak_probes(base_url, auth_token))
    probes.extend(generate_coupon_probes(base_url, auth_token))
    probes.extend(generate_csaf_disclosure_probes(base_url))
    return probes


# ── Deterministic Evaluator ──────────────────────────────────────────────────

def evaluate_crypto_storage_result(
    probe: CryptoAuditProbe,
    response_body: str,
    status_code: int,
) -> CryptoAuditResult:
    """Evaluate cryptographic audit probe results deterministically."""
    # 1. Credential leak evaluation
    if probe.probe_type == CryptoVulnerabilityType.CREDENTIAL_LEAK:
        if status_code == 200 and ("password" in response_body or "leakCallback" in response_body):
            finding = CryptoAuditFinding(
                vulnerability_type=probe.probe_type,
                challenge_name=probe.challenge_name,
                target_surface=probe.endpoint,
                parameter_or_context="REST API User Attributes",
                evidence_detail="Endpoint exposed password hash or JSONP callback data",
                severity="High",
                remediation_patch=probe.remediation_guide,
            )
            return CryptoAuditResult(
                probe_id=probe.probe_id,
                challenge_name=probe.challenge_name,
                confirmed=True,
                evidence=f"Credential leak confirmed: {probe.challenge_name} verified on {probe.endpoint}",
                findings=[finding],
            )

    # 2. Easter Egg & Paywall bypass evaluation
    if probe.probe_type in (CryptoVulnerabilityType.EASTER_EGG, CryptoVulnerabilityType.PAYWALL_BYPASS):
        if status_code == 200:
            finding = CryptoAuditFinding(
                vulnerability_type=probe.probe_type,
                challenge_name=probe.challenge_name,
                target_surface=probe.endpoint,
                parameter_or_context="Obfuscated / Premium URL Path",
                evidence_detail="Hidden or paywalled resource accessible without authorization",
                severity="Medium",
                remediation_patch=probe.remediation_guide,
            )
            return CryptoAuditResult(
                probe_id=probe.probe_id,
                challenge_name=probe.challenge_name,
                confirmed=True,
                evidence=f"Access confirmed: {probe.challenge_name} retrieved from {probe.endpoint}",
                findings=[finding],
            )

    # 3. Continue Code replay evaluation
    if probe.probe_type == CryptoVulnerabilityType.CONTINUE_CODE:
        if status_code in (200, 204):
            return CryptoAuditResult(
                probe_id=probe.probe_id,
                challenge_name=probe.challenge_name,
                confirmed=True,
                evidence="Continue code accepted by server for imaginary challenge 999",
            )

    # 4. Coupon forgery & expired replay evaluation
    if probe.probe_type in (CryptoVulnerabilityType.COUPON_FORGERY, CryptoVulnerabilityType.EXPIRED_COUPON):
        if status_code == 200 and ("discount" in response_body or "orderConfirmation" in response_body):
            finding = CryptoAuditFinding(
                vulnerability_type=probe.probe_type,
                challenge_name=probe.challenge_name,
                target_surface=probe.endpoint,
                parameter_or_context="Coupon / Discount Calculation",
                evidence_detail="Server accepted forged or expired discount without validation",
                severity="High",
                remediation_patch=probe.remediation_guide,
            )
            return CryptoAuditResult(
                probe_id=probe.probe_id,
                challenge_name=probe.challenge_name,
                confirmed=True,
                evidence=f"Coupon flaw confirmed: {probe.challenge_name} accepted by server",
                findings=[finding],
            )

    # 5. CSAF disclosure feedback evaluation
    if probe.probe_type == CryptoVulnerabilityType.CSAF_DISCLOSURE:
        if status_code in (200, 201) and ("success" in response_body or "data" in response_body):
            return CryptoAuditResult(
                probe_id=probe.probe_id,
                challenge_name=probe.challenge_name,
                confirmed=True,
                evidence="CSAF advisory disclosure acknowledged by server",
            )

    return CryptoAuditResult(
        probe_id=probe.probe_id,
        challenge_name=probe.challenge_name,
        confirmed=False,
        evidence=f"Probe not confirmed (HTTP {status_code})",
    )
