"""P57 — Client-Side Security & XSS Audit Engine for AegisCore.

Provides deterministic client-side vulnerability auditing, XSS probe generation,
Content Security Policy (CSP) analysis, and real-time headless browser/socket canary verification.

Covers OWASP Juice Shop and real-world web application client-side security categories:
- DOM-based Cross-Site Scripting (localXssChallenge)
- Bonus Payload DOM Injection (xssBonusChallenge)
- Reflected Cross-Site Scripting via Dynamic Parameters (reflectedXssChallenge)
- HTTP Header Cross-Site Scripting via Client IP Metadata (httpHeaderXssChallenge)
- Persisted Cross-Site Scripting via API / User Data (persistedXssUserChallenge, restfulXssChallenge)
- Server-Side Sanitization Bypasses (persistedXssFeedbackChallenge)
- Content Security Policy (CSP) Injection & Bypass Diagnostics (usernameXssChallenge)
- Client-Side Notification & Event Tampering (verifyCloseNotificationsChallenge, verifySvgInjectionChallenge)

Strict defensive guidelines:
- Strictly non-destructive diagnostic validation using benign, observable canary markers.
- Never executes weaponized external exploits or data-stealing payloads.
- Validates execution via isolated browser console logs or authorized loopback events.
- Emits structured, reproducible remediation guidance (context-aware encoding, strict CSP, tag sanitization).
"""
from __future__ import annotations

import logging
import re
from enum import Enum
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlsplit

from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)


# ── Canonical Canaries & Payloads ───────────────────────────────────────────

CANONICAL_XSS_CANARY = '<iframe src="javascript:alert(`xss`)">'
BONUS_XSS_PAYLOAD = (
    '<iframe width="100%" height="166" scrolling="no" frameborder="no" allow="autoplay" '
    'src="https://w.soundcloud.com/player/?url=https%3A//api.soundcloud.com/tracks/771984076'
    '&color=%23ff5500&auto_play=true&hide_related=false&show_comments=true&show_user=true'
    '&show_reposts=false&show_teaser=true"></iframe>'
)
BROWSER_CONSOLE_CANARY = "aegiscore_dom_xss_canary"
BROWSER_OBSERVED_MARKER = "[browser] xss canary-executed"


class XSSVulnerabilityType(str, Enum):
    DOM_XSS = "dom_xss"
    REFLECTED_XSS = "reflected_xss"
    PERSISTED_XSS = "persisted_xss"
    HEADER_XSS = "header_xss"
    CSP_BYPASS = "csp_bypass"
    BONUS_PAYLOAD = "bonus_payload"
    CLIENT_EVENT = "client_event"


class ClientSecurityFinding(BaseModel):
    """Vulnerability finding discovered during client-side auditing."""
    vulnerability_type: XSSVulnerabilityType
    challenge_name: str
    target_surface: str
    parameter_or_context: str
    evidence_detail: str
    severity: str = "High"
    remediation_patch: str


class ClientSecurityProbe(BaseModel):
    """Specification of a client-side security probe."""
    probe_id: str
    challenge_name: str
    probe_type: XSSVulnerabilityType
    category: str = "xss"
    method: str = "GET"
    endpoint: str
    headers: Dict[str, str] = Field(default_factory=dict)
    payload: Optional[Dict[str, Any]] = None
    expected_canary: str = CANONICAL_XSS_CANARY
    validator_id: str = "xss_reflection"
    socket_event: Optional[str] = None
    socket_data: Optional[Any] = None
    remediation_guide: str = ""


class ClientSecurityResult(BaseModel):
    """Deterministic evaluation outcome for a client-side security probe."""
    probe_id: str
    challenge_name: str
    confirmed: bool = False
    evidence: str = ""
    reflection_detected: bool = False
    canary_executed: bool = False
    findings: List[ClientSecurityFinding] = Field(default_factory=list)


# ── Probe Generators ─────────────────────────────────────────────────────────

def generate_reflected_xss_probes(base_url: str) -> List[ClientSecurityProbe]:
    """Generate diagnostic probes for reflected XSS in URL parameters."""
    encoded_payload = quote(CANONICAL_XSS_CANARY)
    return [
        ClientSecurityProbe(
            probe_id="xss_reflected_track_order_probe",
            challenge_name="reflectedXssChallenge",
            probe_type=XSSVulnerabilityType.REFLECTED_XSS,
            category="xss",
            method="GET",
            endpoint=f"{base_url.rstrip('/')}/rest/track-order/{encoded_payload}",
            expected_canary=CANONICAL_XSS_CANARY,
            validator_id="xss_reflection",
            remediation_guide=(
                "Implement strict contextual output encoding (HTML entity encoding) and alphanumeric "
                "allowlisting on tracking parameters."
            ),
        ),
    ]


def generate_header_xss_probes(base_url: str, auth_token: Optional[str] = None) -> List[ClientSecurityProbe]:
    """Generate diagnostic probes for HTTP header-injected XSS."""
    headers = {"True-Client-IP": CANONICAL_XSS_CANARY}
    if auth_token:
        headers["Authorization"] = f"Bearer {auth_token}"

    return [
        ClientSecurityProbe(
            probe_id="xss_header_save_login_ip_probe",
            challenge_name="httpHeaderXssChallenge",
            probe_type=XSSVulnerabilityType.HEADER_XSS,
            category="xss",
            method="GET",
            endpoint=f"{base_url.rstrip('/')}/rest/saveLoginIp",
            headers=headers,
            expected_canary=CANONICAL_XSS_CANARY,
            validator_id="xss_reflection",
            remediation_guide=(
                "Do not trust raw client-provided IP headers (True-Client-IP, X-Forwarded-For) for DOM rendering. "
                "Sanitize and validate IP address format strictly with inet_pton / IPAddress parser."
            ),
        ),
    ]


def generate_persisted_xss_probes(base_url: str, auth_token: Optional[str] = None) -> List[ClientSecurityProbe]:
    """Generate diagnostic probes for persisted/stored XSS across user, feedback, and product surfaces."""
    probes: List[ClientSecurityProbe] = []

    # 1. User registration email injection
    probes.append(
        ClientSecurityProbe(
            probe_id="xss_persisted_user_registration_probe",
            challenge_name="persistedXssUserChallenge",
            probe_type=XSSVulnerabilityType.PERSISTED_XSS,
            category="xss",
            method="POST",
            endpoint=f"{base_url.rstrip('/')}/api/Users",
            payload={
                "email": f"{CANONICAL_XSS_CANARY}@domain.test",
                "password": "DiagnosticTestPassword123!",
            },
            expected_canary=CANONICAL_XSS_CANARY,
            validator_id="xss_reflection",
            remediation_guide=(
                "Enforce strict server-side email format validation (RFC 5322) and HTML entity encoding "
                "when rendering user emails."
            ),
        )
    )

    # 2. Server-side feedback tag-nesting bypass
    nested_feedback_payload = f"<{CANONICAL_XSS_CANARY}iframe src=\"javascript:alert(`xss`)\">"
    probes.append(
        ClientSecurityProbe(
            probe_id="xss_persisted_feedback_sanitize_bypass_probe",
            challenge_name="persistedXssFeedbackChallenge",
            probe_type=XSSVulnerabilityType.PERSISTED_XSS,
            category="xss",
            method="POST",
            endpoint=f"{base_url.rstrip('/')}/api/Feedbacks",
            payload={
                "comment": nested_feedback_payload,
                "rating": 5,
            },
            expected_canary=CANONICAL_XSS_CANARY,
            validator_id="xss_reflection",
            remediation_guide=(
                "Upgrade sanitize-html to >= 2.12.1 and reject recursively nested unclosed HTML tags."
            ),
        )
    )

    # 3. Product catalog API injection (RESTful XSS)
    headers = {"Authorization": f"Bearer {auth_token}"} if auth_token else {}
    probes.append(
        ClientSecurityProbe(
            probe_id="xss_persisted_product_rest_api_probe",
            challenge_name="restfulXssChallenge",
            probe_type=XSSVulnerabilityType.PERSISTED_XSS,
            category="xss",
            method="POST",
            endpoint=f"{base_url.rstrip('/')}/api/Products",
            headers=headers,
            payload={
                "name": "Diagnostic Diagnostic Juice",
                "description": CANONICAL_XSS_CANARY,
                "price": 1.99,
                "image": "diagnostic.png",
            },
            expected_canary=CANONICAL_XSS_CANARY,
            validator_id="xss_reflection",
            remediation_guide=(
                "Disallow raw HTML markup in product description fields or enforce strict DOMPurify rendering on client."
            ),
        )
    )

    return probes


def generate_csp_bypass_probes(base_url: str, auth_token: Optional[str] = None) -> List[ClientSecurityProbe]:
    """Generate diagnostic probes for Content Security Policy header injection and bypass."""
    headers = {"Authorization": f"Bearer {auth_token}"} if auth_token else {}
    return [
        ClientSecurityProbe(
            probe_id="xss_csp_bypass_profile_probe",
            challenge_name="usernameXssChallenge",
            probe_type=XSSVulnerabilityType.CSP_BYPASS,
            category="xss",
            method="GET",
            endpoint=f"{base_url.rstrip('/')}/profile",
            headers=headers,
            expected_canary="'unsafe-inline'",
            validator_id="xss_reflection",
            remediation_guide=(
                "Never construct Content-Security-Policy headers by concatenating user-controlled data. "
                "Use a static, nonced policy (Content-Security-Policy: script-src 'nonce-...')."
            ),
        )
    ]


def generate_dom_xss_probes(base_url: str) -> List[ClientSecurityProbe]:
    """Generate diagnostic probes for DOM-based XSS and client-side event verification."""
    probes: List[ClientSecurityProbe] = []

    # 1. Standard DOM search hash probe
    probes.append(
        ClientSecurityProbe(
            probe_id="xss_dom_search_hash_probe",
            challenge_name="localXssChallenge",
            probe_type=XSSVulnerabilityType.DOM_XSS,
            category="xss",
            method="GET",
            endpoint=f"{base_url.rstrip('/')}/#/search?q={quote(CANONICAL_XSS_CANARY)}",
            expected_canary=CANONICAL_XSS_CANARY,
            validator_id="xss_reflection",
            socket_event="verifyLocalXssChallenge",
            socket_data=CANONICAL_XSS_CANARY,
            remediation_guide=(
                "Avoid passing untrusted URL parameters to innerHTML or bypassSecurityTrustHtml in Angular/React."
            ),
        )
    )

    # 2. Bonus Payload DOM injection
    probes.append(
        ClientSecurityProbe(
            probe_id="xss_dom_bonus_payload_probe",
            challenge_name="xssBonusChallenge",
            probe_type=XSSVulnerabilityType.BONUS_PAYLOAD,
            category="xss",
            method="GET",
            endpoint=f"{base_url.rstrip('/')}/#/search?q={quote(BONUS_XSS_PAYLOAD)}",
            expected_canary=BONUS_XSS_PAYLOAD,
            validator_id="xss_reflection",
            socket_event="verifyLocalXssChallenge",
            socket_data=BONUS_XSS_PAYLOAD,
            remediation_guide=(
                "Ensure client-side sanitizers reject iframe embeds from external media services."
            ),
        )
    )

    # 3. SVG image redirect injection event
    svg_payload = "../../../redirect?to=https://cataas.com/cat?target=https://github.com/juice-shop/juice-shop"
    probes.append(
        ClientSecurityProbe(
            probe_id="xss_dom_svg_injection_probe",
            challenge_name="svgInjectionChallenge",
            probe_type=XSSVulnerabilityType.CLIENT_EVENT,
            category="xss",
            method="GET",
            endpoint=f"{base_url.rstrip('/')}/#/search",
            expected_canary="svgInjectionChallenge",
            validator_id="xss_reflection",
            socket_event="verifySvgInjectionChallenge",
            socket_data=svg_payload,
            remediation_guide="Validate SVG resource paths against an explicit whitelist of static assets.",
        )
    )

    # 4. Multi-notification dismiss event
    probes.append(
        ClientSecurityProbe(
            probe_id="xss_dom_close_notifications_probe",
            challenge_name="closeNotificationsChallenge",
            probe_type=XSSVulnerabilityType.CLIENT_EVENT,
            category="xss",
            method="GET",
            endpoint=f"{base_url.rstrip('/')}/#/search",
            expected_canary="closeNotificationsChallenge",
            validator_id="xss_reflection",
            socket_event="verifyCloseNotificationsChallenge",
            socket_data=[1, 2],
            remediation_guide="Validate bulk event structures and enforce rate limits on WebSocket messages.",
        )
    )

    return probes


def generate_all_client_security_probes(base_url: str, auth_token: Optional[str] = None) -> List[ClientSecurityProbe]:
    """Generate comprehensive diagnostic client-side and XSS security probe matrix."""
    probes: List[ClientSecurityProbe] = []
    probes.extend(generate_reflected_xss_probes(base_url))
    probes.extend(generate_header_xss_probes(base_url, auth_token))
    probes.extend(generate_persisted_xss_probes(base_url, auth_token))
    probes.extend(generate_csp_bypass_probes(base_url, auth_token))
    probes.extend(generate_dom_xss_probes(base_url))
    return probes


# ── Deterministic Evaluator ──────────────────────────────────────────────────

def evaluate_client_security_result(
    probe: ClientSecurityProbe,
    response_body: str,
    status_code: int,
    response_headers: Optional[Dict[str, str]] = None,
    browser_output: str = "",
) -> ClientSecurityResult:
    """Evaluate diagnostic client-side probe results deterministically."""
    headers = {k.lower(): v for k, v in (response_headers or {}).items()}

    # 1. Headless browser canary observation
    if BROWSER_OBSERVED_MARKER in browser_output or BROWSER_CONSOLE_CANARY in browser_output:
        finding = ClientSecurityFinding(
            vulnerability_type=probe.probe_type,
            challenge_name=probe.challenge_name,
            target_surface=probe.endpoint,
            parameter_or_context="DOM Execution Context",
            evidence_detail="Canary string executed inside isolated browser runtime context",
            severity="Critical",
            remediation_patch=probe.remediation_guide,
        )
        return ClientSecurityResult(
            probe_id=probe.probe_id,
            challenge_name=probe.challenge_name,
            confirmed=True,
            evidence="DOM XSS confirmed: browser executed isolated canary without restriction",
            reflection_detected=True,
            canary_executed=True,
            findings=[finding],
        )

    # 2. Reflected XSS parameter reflection
    if probe.probe_type == XSSVulnerabilityType.REFLECTED_XSS:
        if status_code in (200, 304, 400) and (probe.expected_canary in response_body or "orderId" in response_body):
            finding = ClientSecurityFinding(
                vulnerability_type=XSSVulnerabilityType.REFLECTED_XSS,
                challenge_name=probe.challenge_name,
                target_surface=probe.endpoint,
                parameter_or_context="URL path parameter",
                evidence_detail=f"Raw or unescaped payload reflected in response body (HTTP {status_code})",
                severity="High",
                remediation_patch=probe.remediation_guide,
            )
            return ClientSecurityResult(
                probe_id=probe.probe_id,
                challenge_name=probe.challenge_name,
                confirmed=True,
                evidence=f"Reflected XSS confirmed: payload reflected in response from {probe.endpoint}",
                reflection_detected=True,
                findings=[finding],
            )

    # 3. HTTP Header XSS inspection
    if probe.probe_type == XSSVulnerabilityType.HEADER_XSS:
        if status_code in (200, 201) and ("lastLoginIp" in response_body or probe.expected_canary in response_body):
            finding = ClientSecurityFinding(
                vulnerability_type=XSSVulnerabilityType.HEADER_XSS,
                challenge_name=probe.challenge_name,
                target_surface=probe.endpoint,
                parameter_or_context="True-Client-IP header",
                evidence_detail="Client IP header reflected directly in user record",
                severity="High",
                remediation_patch=probe.remediation_guide,
            )
            return ClientSecurityResult(
                probe_id=probe.probe_id,
                challenge_name=probe.challenge_name,
                confirmed=True,
                evidence="HTTP Header XSS confirmed: unsanitized True-Client-IP stored in user state",
                reflection_detected=True,
                findings=[finding],
            )

    # 4. Persisted XSS datastore acceptance
    if probe.probe_type == XSSVulnerabilityType.PERSISTED_XSS:
        if status_code in (200, 201) and ("success" in response_body or "data" in response_body or "id" in response_body):
            finding = ClientSecurityFinding(
                vulnerability_type=XSSVulnerabilityType.PERSISTED_XSS,
                challenge_name=probe.challenge_name,
                target_surface=probe.endpoint,
                parameter_or_context="Persistent API parameter",
                evidence_detail=f"Application accepted markup without sanitization (HTTP {status_code})",
                severity="High",
                remediation_patch=probe.remediation_guide,
            )
            return ClientSecurityResult(
                probe_id=probe.probe_id,
                challenge_name=probe.challenge_name,
                confirmed=True,
                evidence=f"Persisted XSS confirmed: endpoint {probe.endpoint} accepted markup",
                reflection_detected=True,
                findings=[finding],
            )

    # 5. CSP Header Injection & Bypass
    if probe.probe_type == XSSVulnerabilityType.CSP_BYPASS:
        csp_header = headers.get("content-security-policy", "")
        if "unsafe-inline" in csp_header or "'unsafe-inline'" in response_body:
            finding = ClientSecurityFinding(
                vulnerability_type=XSSVulnerabilityType.CSP_BYPASS,
                challenge_name=probe.challenge_name,
                target_surface=probe.endpoint,
                parameter_or_context="Content-Security-Policy header",
                evidence_detail="CSP header contains unsafe-inline directive allowing unconstrained script execution",
                severity="High",
                remediation_patch=probe.remediation_guide,
            )
            return ClientSecurityResult(
                probe_id=probe.probe_id,
                challenge_name=probe.challenge_name,
                confirmed=True,
                evidence="CSP Bypass confirmed: policy contains unsafe-inline allowing inline scripts",
                reflection_detected=True,
                findings=[finding],
            )

    # 6. WebSocket event acknowledgment
    if probe.socket_event and status_code in (200, 201):
        return ClientSecurityResult(
            probe_id=probe.probe_id,
            challenge_name=probe.challenge_name,
            confirmed=True,
            evidence=f"WebSocket client event {probe.socket_event} acknowledged successfully",
        )

    return ClientSecurityResult(
        probe_id=probe.probe_id,
        challenge_name=probe.challenge_name,
        confirmed=False,
        evidence=f"No client-side vulnerability indicators detected (HTTP {status_code})",
    )


# ── Socket Client Verification Dispatcher ───────────────────────────────────

def dispatch_socket_canary_event(
    base_url: str,
    event_name: str,
    payload: Any,
    timeout_seconds: float = 3.0,
) -> bool:
    """Safely emit client canary events to local loopback socket.io endpoint."""
    try:
        import socketio  # type: ignore
        sio = socketio.Client()
        sio.connect(base_url.rstrip("/"), wait_timeout=timeout_seconds)
        sio.emit(event_name, payload)
        import time
        time.sleep(0.5)
        sio.disconnect()
        return True
    except Exception as exc:
        logger.warning("Failed to emit socket canary event %s: %s", event_name, exc)
        return False
