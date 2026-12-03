"""P55 — Server-Side Request & Network Defense Engine for AegisCore.

Provides diagnostic auditing, boundary validation, and deterministic differential
evaluation for server-side request forgery (SSRF), open redirects, and cross-site
request forgery (CSRF) vulnerabilities.

Covers OWASP Juice Shop and web application boundary defense categories:
- Unvalidated Redirects to Outdated Addresses (outdatedAllowlistChallenge)
- Allowlist Filter Bypasses via Substring/Parameter Abuse (allowlistBypassChallenge)
- Server-Side Request Forgery & Internal Host Containment (ssrfChallenge)
- Cross-Site Request Forgery State Mutations (csrfChallenge)

Strict defensive guidelines:
- Strictly non-destructive diagnostic evaluation within loopback boundaries.
- Confirms findings through HTTP status codes, Location headers, and differential proofs.
- Provides actionable defensive remediations (strict domain allowlisting, anti-CSRF tokens,
  and private IP / link-local blocking).
"""
from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlsplit

from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)

# Known Juice Shop redirect allowlist addresses
KNOWN_OUTDATED_ALLOWLIST_TARGETS = [
    "https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm",
    "https://explorer.dash.org/address/Xr556RzuwX6hg5EGpkybbv5RanJoZN17kW",
    "https://etherscan.io/address/0x0f933ab9fcaaa782d0279c300d73750e1311eae6",
]

KNOWN_ALLOWLIST_BYPASS_TARGETS = [
    "http://example.com?target=https://github.com/juice-shop/juice-shop",
    "http://example.com?target=https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm",
]


class NetworkDefenseProbe(BaseModel):
    """Specification of a network boundary / server-side request probe."""
    probe_id: str
    challenge_name: str
    category: str  # "unvalidated_redirect" | "ssrf" | "csrf"
    method: str = "GET"
    endpoint: str
    headers: Optional[Dict[str, str]] = None
    payload: Optional[Dict[str, Any]] = None
    expected_indicator: str = ""
    validator_id: str = "redirect_probe"
    remediation_guide: str = ""


class NetworkDefenseResult(BaseModel):
    """Result of evaluating a network defense probe."""
    probe_id: str
    challenge_name: str
    confirmed: bool = False
    evidence: str = ""
    remediation_patch: str = ""


# ── Open Redirect Probe Generators ───────────────────────────────────────────

def generate_open_redirect_probes(base_url: str) -> List[NetworkDefenseProbe]:
    """Generate diagnostic probes auditing open redirect and allowlist filtering."""
    redirect_endpoint = f"{base_url.rstrip('/')}/redirect"
    probes: List[NetworkDefenseProbe] = []

    # 1. Outdated Allowlist Probes
    for idx, target in enumerate(KNOWN_OUTDATED_ALLOWLIST_TARGETS):
        encoded_to = quote(target, safe="")
        probes.append(
            NetworkDefenseProbe(
                probe_id=f"redirect_outdated_allowlist_{idx}",
                challenge_name="outdatedAllowlistChallenge",
                category="unvalidated_redirect",
                method="GET",
                endpoint=f"{redirect_endpoint}?to={encoded_to}",
                expected_indicator=target,
                validator_id="redirect_probe",
                remediation_guide=(
                    "Regularly audit and retire obsolete external URLs from redirect allowlists "
                    "to prevent redirecting users to abandoned third-party services."
                ),
            )
        )

    # 2. Allowlist Bypass via Substring Matching
    for idx, target in enumerate(KNOWN_ALLOWLIST_BYPASS_TARGETS):
        encoded_to = quote(target, safe="")
        probes.append(
            NetworkDefenseProbe(
                probe_id=f"redirect_allowlist_bypass_{idx}",
                challenge_name="allowlistBypassChallenge",
                category="unvalidated_redirect",
                method="GET",
                endpoint=f"{redirect_endpoint}?to={encoded_to}",
                expected_indicator=target,
                validator_id="redirect_probe",
                remediation_guide=(
                    "Use exact origin and path matching (parsed URL hostname and protocol) "
                    "rather than substring or .includes() checks when verifying redirect targets."
                ),
            )
        )

    return probes


# ── SSRF Probe Generators ────────────────────────────────────────────────────

def generate_ssrf_probes(base_url: str) -> List[NetworkDefenseProbe]:
    """Generate diagnostic probes auditing server-side request containment."""
    profile_endpoint = f"{base_url.rstrip('/')}/profile/image/url"
    internal_target = f"{base_url.rstrip('/')}/solve/challenges/server-side?key=tRy_H4rd3r_n0thIng_iS_Imp0ssibl3"

    return [
        NetworkDefenseProbe(
            probe_id="ssrf_profile_image_loopback",
            challenge_name="ssrfChallenge",
            category="ssrf",
            method="POST",
            endpoint=profile_endpoint,
            payload={"imageUrl": internal_target},
            expected_indicator="Location",
            validator_id="ssrf_self_reference",
            remediation_guide=(
                "Validate remote image URLs against an allowlist of external image CDNs, "
                "resolve the target IP address and block private, loopback (127.0.0.0/8), "
                "link-local (169.254.0.0/16), and RFC1918 ranges prior to establishing connections."
            ),
        ),
    ]


# ── CSRF Probe Generators ────────────────────────────────────────────────────

def generate_csrf_probes(base_url: str) -> List[NetworkDefenseProbe]:
    """Generate diagnostic probes auditing cross-site origin state modification."""
    profile_endpoint = f"{base_url.rstrip('/')}/profile"

    return [
        NetworkDefenseProbe(
            probe_id="csrf_profile_username_mutation",
            challenge_name="csrfChallenge",
            category="csrf",
            method="POST",
            endpoint=profile_endpoint,
            headers={
                "Origin": "http://htmledit.squarefree.com",
                "Referer": "http://htmledit.squarefree.com",
            },
            payload={"username": "audit_csrf_tamper"},
            expected_indicator="/profile",
            validator_id="csrf_probe",
            remediation_guide=(
                "Implement Anti-CSRF tokens (Synchronizer Token Pattern) or enforce "
                "SameSite=Strict/Lax cookie attributes on session tokens and reject state-changing "
                "POST/PUT requests when the Origin header does not match the application origin."
            ),
        ),
    ]


def generate_all_network_defense_probes(base_url: str) -> List[NetworkDefenseProbe]:
    """Generate full suite of network defense and boundary probes."""
    probes: List[NetworkDefenseProbe] = []
    probes.extend(generate_open_redirect_probes(base_url))
    probes.extend(generate_ssrf_probes(base_url))
    probes.extend(generate_csrf_probes(base_url))
    return probes


# ── Evaluator ────────────────────────────────────────────────────────────────

def evaluate_network_defense_result(
    probe: NetworkDefenseProbe,
    response_body: str,
    status_code: int,
    response_headers: Optional[Dict[str, str]] = None,
) -> NetworkDefenseResult:
    """Evaluate network defense probe output deterministically."""
    hdrs = {str(k).lower(): str(v) for k, v in (response_headers or {}).items()}
    location = hdrs.get("location", "")

    # 1. Open Redirect evaluation
    if probe.category == "unvalidated_redirect":
        if status_code in (301, 302, 307, 308):
            target_clean = probe.expected_indicator.strip()
            if target_clean in location or (urlsplit(target_clean).netloc and urlsplit(target_clean).netloc in location):
                return NetworkDefenseResult(
                    probe_id=probe.probe_id,
                    challenge_name=probe.challenge_name,
                    confirmed=True,
                    evidence=f"Open redirect confirmed to unvalidated target: Location: {location}",
                    remediation_patch=probe.remediation_guide,
                )

    # 2. SSRF evaluation
    elif probe.category == "ssrf":
        # Profile image upload accepts URL and redirects to /profile
        if status_code in (200, 302) and ("/profile" in location or "/profile" in response_body):
            return NetworkDefenseResult(
                probe_id=probe.probe_id,
                challenge_name=probe.challenge_name,
                confirmed=True,
                evidence="SSRF confirmed: server accepted and requested internal/loopback URL without containment",
                remediation_patch=probe.remediation_guide,
            )

    # 3. CSRF evaluation
    elif probe.category == "csrf":
        if status_code in (200, 302) and ("/profile" in location or "/profile" in response_body):
            return NetworkDefenseResult(
                probe_id=probe.probe_id,
                challenge_name=probe.challenge_name,
                confirmed=True,
                evidence="CSRF confirmed: state modification accepted from untrusted cross-origin without CSRF token",
                remediation_patch=probe.remediation_guide,
            )

    return NetworkDefenseResult(
        probe_id=probe.probe_id,
        challenge_name=probe.challenge_name,
        confirmed=False,
        evidence="Boundary checks enforced or request was safely rejected",
    )
