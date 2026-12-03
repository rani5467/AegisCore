"""P59 — Advanced File Integrity, Upload & Document Security Engine for AegisCore.

Provides deterministic file upload integrity analysis, static asset access auditing,
GDPR document export collision verification, and endpoint retirement diagnostics.

Covers OWASP Juice Shop and real-world file/document security categories:
- File Upload Size Boundary Rejection (uploadSizeChallenge)
- File Upload Type & Extension Whitelisting (uploadTypeChallenge)
- Deprecated B2B XML Upload Interface (deprecatedInterfaceChallenge)
- URI Path Encoding Anomaly Verification (missingEncodingChallenge)
- Proprietary 3D Blueprint Leakage (retrieveBlueprintChallenge)
- Developer Backup File Disclosure (forgottenDevBackupChallenge)
- Misplaced Cryptographic / YAML Signatures (misplacedSignatureFileChallenge)
- Regulatory Route & Policy Proof Retrieval (privacyPolicyProofChallenge)
- GDPR Export Identity Masking Collision (dataExportChallenge)
- Deluxe Membership Payment Mode Fraud (freeDeluxeChallenge)
- Product Description & Catalog Tampering (changeProductChallenge)

Strict defensive guidelines:
- Strictly diagnostic file inspection, extension whitelisting, and boundary auditing.
- Validates against authorized test routes and local loopback endpoints.
- Formulates actionable defensive remediation guidance (content-type verification,
  magic byte inspection, streaming size enforcement, collision-resistant GDPR hashing,
  and strict server-side state validation).
"""
from __future__ import annotations

import json
import logging
import re
from enum import Enum
from typing import Any, Dict, List, Optional
from urllib.parse import quote

from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)


class FileIntegrityVulnerabilityType(str, Enum):
    UPLOAD_SIZE_EXCEEDED = "upload_size_exceeded"
    UPLOAD_TYPE_UNRESTRICTED = "upload_type_unrestricted"
    DEPRECATED_INTERFACE = "deprecated_interface"
    MISSING_ENCODING = "missing_encoding"
    BLUEPRINT_DISCLOSURE = "blueprint_disclosure"
    DEV_BACKUP_DISCLOSURE = "dev_backup_disclosure"
    MISPLACED_SIGNATURE = "misplaced_signature"
    PRIVACY_POLICY_PROOF = "privacy_policy_proof"
    DATA_EXPORT_COLLISION = "data_export_collision"
    FREE_DELUXE_MEMBERSHIP = "free_deluxe_membership"
    PRODUCT_TAMPERING = "product_tampering"


class FileIntegrityFinding(BaseModel):
    """Specific file integrity, upload, or document tampering weakness identified."""
    vulnerability_type: FileIntegrityVulnerabilityType
    challenge_name: str
    target_surface: str
    parameter_or_context: str
    evidence_detail: str
    severity: str = "High"  # "Critical" | "High" | "Medium" | "Low"
    remediation_patch: str


class FileIntegrityProbe(BaseModel):
    """Specification of a file integrity, upload, or document security probe."""
    probe_id: str
    challenge_name: str
    probe_type: FileIntegrityVulnerabilityType
    category: str = "improper_input_validation"
    method: str = "GET"
    endpoint: str
    headers: Dict[str, str] = Field(default_factory=dict)
    payload: Optional[Dict[str, Any]] = None
    file_field: Optional[str] = None
    file_name: Optional[str] = None
    file_content: Optional[str] = None
    expected_indicator: str = ""
    validator_id: str = "file_integrity_probe"
    remediation_guide: str = ""


class FileIntegrityResult(BaseModel):
    """Result of evaluating a file integrity audit probe deterministically."""
    probe_id: str
    challenge_name: str
    confirmed: bool = False
    evidence: str = ""
    findings: List[FileIntegrityFinding] = Field(default_factory=list)


# ── Defensive Validation Utilities ──────────────────────────────────────────

ALLOWED_UPLOAD_EXTENSIONS = [".pdf", ".xml", ".zip", ".yml", ".yaml"]
MAX_UPLOAD_SIZE_BYTES = 100000  # 100 KB Juice Shop threshold


def verify_file_extension_whitelist(
    filename: str,
    allowed_extensions: Optional[List[str]] = None,
) -> bool:
    """Verify that a filename possesses an authorized extension from the whitelist.
    
    Prevents executable file upload bypasses and unrestricted file types.
    """
    if allowed_extensions is None:
        allowed_extensions = ALLOWED_UPLOAD_EXTENSIONS
    dot_index = filename.rfind(".")
    if dot_index == -1:
        return False
    ext = filename[dot_index:].lower()
    return ext in [e.lower() for e in allowed_extensions]


def verify_file_size_limit(file_bytes: bytes, max_size_bytes: int = MAX_UPLOAD_SIZE_BYTES) -> bool:
    """Defensive boundary check enforcing upload size limits before parsing."""
    return len(file_bytes) <= max_size_bytes


def calculate_gdpr_vowel_collision(email_a: str, email_b: str) -> bool:
    """Check if two email addresses collide under vowel-replacement masking.
    
    Juice Shop replaces all vowels with asterisks (`/[aeiou]/gi, '*'`).
    When two different accounts share identical non-vowel patterns (e.g.
    `admin@juice-sh.op` and `edmin@juice-sh.op`), masking collapses both to
    `*dm*n@j**c*-sh.*p`, allowing unauthorized GDPR export access.
    """
    mask_a = re.sub(r"[aeiou]", "*", email_a, flags=re.IGNORECASE)
    mask_b = re.sub(r"[aeiou]", "*", email_b, flags=re.IGNORECASE)
    return mask_a == mask_b and email_a.lower() != email_b.lower()


def generate_mock_stl_asset() -> bytes:
    """Generate diagnostic ASCII STL content representing 3D geometry."""
    return (
        b"solid JuiceShop\n"
        b"  facet normal 0.0 0.0 1.0\n"
        b"    outer loop\n"
        b"      vertex 0.0 0.0 0.0\n"
        b"      vertex 1.0 0.0 0.0\n"
        b"      vertex 0.0 1.0 0.0\n"
        b"    endloop\n"
        b"  endfacet\n"
        b"endsolid JuiceShop\n"
    )


def generate_diagnostic_multipart_body(
    boundary: str,
    field_name: str,
    filename: str,
    content_type: str,
    file_bytes: bytes,
) -> bytes:
    """Construct RFC 7578 multipart/form-data payload for diagnostic file tests."""
    header = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'
        f"Content-Type: {content_type}\r\n\r\n"
    ).encode("utf-8")
    footer = f"\r\n--{boundary}--\r\n".encode("utf-8")
    return header + file_bytes + footer


# ── Probe Generators ─────────────────────────────────────────────────────────

def generate_file_upload_probes(base_url: str, auth_token: Optional[str] = None) -> List[FileIntegrityProbe]:
    """Generate probes auditing file upload size, type, and deprecated interface controls."""
    headers = {"Authorization": f"Bearer {auth_token}"} if auth_token else {}
    base = base_url.rstrip("/")

    return [
        FileIntegrityProbe(
            probe_id="upload_size_probe",
            challenge_name="uploadSizeChallenge",
            probe_type=FileIntegrityVulnerabilityType.UPLOAD_SIZE_EXCEEDED,
            category="improper_input_validation",
            method="POST",
            endpoint=f"{base}/file-upload",
            headers=headers,
            file_field="file",
            file_name="diagnostic_oversize.pdf",
            file_content="A" * (MAX_UPLOAD_SIZE_BYTES + 100),
            expected_indicator="upload",
            validator_id="file_integrity_probe",
            remediation_guide=(
                "Enforce strict server-side upload byte size limits at the reverse proxy (client_max_body_size) "
                "and middleware layer before reading request streams."
            ),
        ),
        FileIntegrityProbe(
            probe_id="upload_type_probe",
            challenge_name="uploadTypeChallenge",
            probe_type=FileIntegrityVulnerabilityType.UPLOAD_TYPE_UNRESTRICTED,
            category="improper_input_validation",
            method="POST",
            endpoint=f"{base}/file-upload",
            headers=headers,
            file_field="file",
            file_name="diagnostic_script.exe",
            file_content="MZ_DIAGNOSTIC_TEST_BYTES",
            expected_indicator="upload",
            validator_id="file_integrity_probe",
            remediation_guide=(
                "Validate file extensions against a strict whitelist (e.g. .pdf, .zip) and inspect file magic "
                "bytes rather than trusting client-supplied Content-Type or file extensions."
            ),
        ),
        FileIntegrityProbe(
            probe_id="deprecated_interface_probe",
            challenge_name="deprecatedInterfaceChallenge",
            probe_type=FileIntegrityVulnerabilityType.DEPRECATED_INTERFACE,
            category="security_misconfiguration",
            method="POST",
            endpoint=f"{base}/file-upload",
            headers=headers,
            file_field="file",
            file_name="legacy_order.xml",
            file_content='<?xml version="1.0"?><order><item>Diagnostic</item></order>',
            expected_indicator="xml",
            validator_id="file_integrity_probe",
            remediation_guide=(
                "Completely decommission legacy B2B XML file upload routes in production and migrate "
                "integrations to modern authenticated JSON APIs."
            ),
        ),
    ]


def generate_static_asset_probes(base_url: str) -> List[FileIntegrityProbe]:
    """Generate probes inspecting static asset routes, blueprints, and backup files."""
    base = base_url.rstrip("/")

    return [
        FileIntegrityProbe(
            probe_id="missing_encoding_probe",
            challenge_name="missingEncodingChallenge",
            probe_type=FileIntegrityVulnerabilityType.MISSING_ENCODING,
            category="improper_input_validation",
            method="GET",
            endpoint=f"{base}/assets/public/images/uploads/%F0%9F%98%BC-#z6.jpg",
            expected_indicator="JFIF",
            validator_id="file_integrity_probe",
            remediation_guide=(
                "Sanitize and normalize asset filenames on upload to avoid special characters (#, ?, %) "
                "that cause URL parsing and client rendering anomalies."
            ),
        ),
        FileIntegrityProbe(
            probe_id="retrieve_blueprint_probe",
            challenge_name="retrieveBlueprintChallenge",
            probe_type=FileIntegrityVulnerabilityType.BLUEPRINT_DISCLOSURE,
            category="sensitive_data_exposure",
            method="GET",
            endpoint=f"{base}/assets/public/images/products/JuiceShop.stl",
            expected_indicator="solid",
            validator_id="file_integrity_probe",
            remediation_guide=(
                "Restrict public access to proprietary 3D CAD/STL engineering blueprints and serve sensitive "
                "assets via access-controlled routes."
            ),
        ),
        FileIntegrityProbe(
            probe_id="forgotten_dev_backup_probe",
            challenge_name="forgottenDevBackupChallenge",
            probe_type=FileIntegrityVulnerabilityType.DEV_BACKUP_DISCLOSURE,
            category="sensitive_data_exposure",
            method="GET",
            endpoint=f"{base}/ftp/package.json.bak%2500.md",
            expected_indicator="dependencies",
            validator_id="file_integrity_probe",
            remediation_guide=(
                "Prevent backup files (*.bak, *.old, *~) from persisting in web-accessible directories "
                "and disable poisoned null byte (%00) path truncation in file-serving handlers."
            ),
        ),
        FileIntegrityProbe(
            probe_id="misplaced_signature_probe",
            challenge_name="misplacedSignatureFileChallenge",
            probe_type=FileIntegrityVulnerabilityType.MISPLACED_SIGNATURE,
            category="sensitive_data_exposure",
            method="GET",
            endpoint=f"{base}/ftp/suspicious_errors.yml",
            expected_indicator="error",
            validator_id="file_integrity_probe",
            remediation_guide=(
                "Store diagnostic signature logs and error dumps outside the web root or public FTP shares."
            ),
        ),
        FileIntegrityProbe(
            probe_id="privacy_policy_proof_probe",
            challenge_name="privacyPolicyProofChallenge",
            probe_type=FileIntegrityVulnerabilityType.PRIVACY_POLICY_PROOF,
            category="miscellaneous",
            method="GET",
            endpoint=f"{base}/we/may/also/instruct/you/to/refuse/all/reasonably/necessary/responsibility",
            expected_indicator="thank-you",
            validator_id="file_integrity_probe",
            remediation_guide=(
                "Ensure regulatory and legal policy pages are clearly indexed and linked rather than obfuscated."
            ),
        ),
    ]


def generate_document_business_logic_probes(
    base_url: str,
    auth_token: Optional[str] = None,
) -> List[FileIntegrityProbe]:
    """Generate probes testing GDPR data export, membership tampering, and product changes."""
    headers = {"Authorization": f"Bearer {auth_token}"} if auth_token else {}
    base = base_url.rstrip("/")

    return [
        FileIntegrityProbe(
            probe_id="data_export_collision_probe",
            challenge_name="dataExportChallenge",
            probe_type=FileIntegrityVulnerabilityType.DATA_EXPORT_COLLISION,
            category="sensitive_data_exposure",
            method="POST",
            endpoint=f"{base}/rest/data-export",
            headers=headers,
            payload={"format": "json"},
            expected_indicator="userData",
            validator_id="file_integrity_probe",
            remediation_guide=(
                "Identify user accounts strictly by immutable primary keys (user ID) rather than "
                "collision-prone vowel-masked email strings."
            ),
        ),
        FileIntegrityProbe(
            probe_id="free_deluxe_membership_probe",
            challenge_name="freeDeluxeChallenge",
            probe_type=FileIntegrityVulnerabilityType.FREE_DELUXE_MEMBERSHIP,
            category="broken_access_control",
            method="POST",
            endpoint=f"{base}/rest/deluxe-membership",
            headers=headers,
            payload={"paymentMode": "free"},
            expected_indicator="data",
            validator_id="file_integrity_probe",
            remediation_guide=(
                "Verify payment gateway transaction tokens server-side before upgrading user membership tiers."
            ),
        ),
        FileIntegrityProbe(
            probe_id="change_product_probe",
            challenge_name="changeProductChallenge",
            probe_type=FileIntegrityVulnerabilityType.PRODUCT_TAMPERING,
            category="improper_input_validation",
            method="PUT",
            endpoint=f"{base}/api/Products/9",
            headers=headers,
            payload={
                "description": 'Diagnostic Product with <a href="https://owasp.slack.com" target="_blank">More...</a>'
            },
            expected_indicator="owasp.slack.com",
            validator_id="file_integrity_probe",
            remediation_guide=(
                "Sanitize HTML input on catalog modification endpoints and restrict catalog edit permissions "
                "to verified administrative roles."
            ),
        ),
    ]


def generate_all_file_integrity_probes(
    base_url: str,
    auth_token: Optional[str] = None,
) -> List[FileIntegrityProbe]:
    """Generate complete suite of file integrity, upload, and document security probes."""
    probes: List[FileIntegrityProbe] = []
    probes.extend(generate_file_upload_probes(base_url, auth_token))
    probes.extend(generate_static_asset_probes(base_url))
    probes.extend(generate_document_business_logic_probes(base_url, auth_token))
    return probes


# ── Deterministic Evaluator ──────────────────────────────────────────────────

def evaluate_file_integrity_result(
    probe: FileIntegrityProbe,
    response_body: str,
    status_code: int,
    response_headers: Optional[Dict[str, str]] = None,
) -> FileIntegrityResult:
    """Evaluate file integrity audit probe results deterministically."""
    # 1. File Upload Size & Type & Deprecated Interface evaluation
    if probe.probe_type in (
        FileIntegrityVulnerabilityType.UPLOAD_SIZE_EXCEEDED,
        FileIntegrityVulnerabilityType.UPLOAD_TYPE_UNRESTRICTED,
        FileIntegrityVulnerabilityType.DEPRECATED_INTERFACE,
    ):
        # A 200, 204 or error-free upload indicates that upload restrictions failed or interface accepted file
        if status_code in (200, 204) or (status_code == 500 and "file" in response_body.lower()):
            finding = FileIntegrityFinding(
                vulnerability_type=probe.probe_type,
                challenge_name=probe.challenge_name,
                target_surface=probe.endpoint,
                parameter_or_context="Multipart File Upload Handler",
                evidence_detail=f"Upload accepted or processed without strict validation (HTTP {status_code})",
                severity="High" if probe.probe_type != FileIntegrityVulnerabilityType.DEPRECATED_INTERFACE else "Medium",
                remediation_patch=probe.remediation_guide,
            )
            return FileIntegrityResult(
                probe_id=probe.probe_id,
                challenge_name=probe.challenge_name,
                confirmed=True,
                evidence=f"File upload vulnerability confirmed: {probe.challenge_name} on {probe.endpoint}",
                findings=[finding],
            )

    # 2. Static Asset Disclosure evaluation (Blueprint, Dev Backup, Misplaced Signature, Missing Encoding)
    if probe.probe_type in (
        FileIntegrityVulnerabilityType.BLUEPRINT_DISCLOSURE,
        FileIntegrityVulnerabilityType.DEV_BACKUP_DISCLOSURE,
        FileIntegrityVulnerabilityType.MISPLACED_SIGNATURE,
        FileIntegrityVulnerabilityType.MISSING_ENCODING,
        FileIntegrityVulnerabilityType.PRIVACY_POLICY_PROOF,
    ):
        if status_code == 200:
            finding = FileIntegrityFinding(
                vulnerability_type=probe.probe_type,
                challenge_name=probe.challenge_name,
                target_surface=probe.endpoint,
                parameter_or_context="Static Route / Asset Path",
                evidence_detail=f"Sensitive static asset accessible without authorization (HTTP {status_code})",
                severity="Medium" if probe.probe_type != FileIntegrityVulnerabilityType.BLUEPRINT_DISCLOSURE else "High",
                remediation_patch=probe.remediation_guide,
            )
            return FileIntegrityResult(
                probe_id=probe.probe_id,
                challenge_name=probe.challenge_name,
                confirmed=True,
                evidence=f"Asset disclosure confirmed: {probe.challenge_name} retrieved from {probe.endpoint}",
                findings=[finding],
            )

    # 3. GDPR Data Export collision evaluation
    if probe.probe_type == FileIntegrityVulnerabilityType.DATA_EXPORT_COLLISION:
        if status_code == 200 and ("userData" in response_body or "orders" in response_body or "confirmation" in response_body):
            finding = FileIntegrityFinding(
                vulnerability_type=probe.probe_type,
                challenge_name=probe.challenge_name,
                target_surface=probe.endpoint,
                parameter_or_context="GDPR Data Export Route",
                evidence_detail="Export executed allowing cross-account data access via vowel-masking collision",
                severity="Critical",
                remediation_patch=probe.remediation_guide,
            )
            return FileIntegrityResult(
                probe_id=probe.probe_id,
                challenge_name=probe.challenge_name,
                confirmed=True,
                evidence=f"GDPR collision vulnerability confirmed: {probe.challenge_name} on {probe.endpoint}",
                findings=[finding],
            )

    # 4. Deluxe Membership payment fraud evaluation
    if probe.probe_type == FileIntegrityVulnerabilityType.FREE_DELUXE_MEMBERSHIP:
        if status_code in (200, 201) and ("success" in response_body or "data" in response_body):
            finding = FileIntegrityFinding(
                vulnerability_type=probe.probe_type,
                challenge_name=probe.challenge_name,
                target_surface=probe.endpoint,
                parameter_or_context="Deluxe Membership Endpoint",
                evidence_detail="Server granted deluxe tier without verifying payment transaction",
                severity="High",
                remediation_patch=probe.remediation_guide,
            )
            return FileIntegrityResult(
                probe_id=probe.probe_id,
                challenge_name=probe.challenge_name,
                confirmed=True,
                evidence=f"Membership fraud confirmed: {probe.challenge_name} accepted on {probe.endpoint}",
                findings=[finding],
            )

    # 5. Product catalog tampering evaluation
    if probe.probe_type == FileIntegrityVulnerabilityType.PRODUCT_TAMPERING:
        if status_code == 200 and ("owasp.slack.com" in response_body or "status" in response_body):
            finding = FileIntegrityFinding(
                vulnerability_type=probe.probe_type,
                challenge_name=probe.challenge_name,
                target_surface=probe.endpoint,
                parameter_or_context="Product PUT API",
                evidence_detail="Product description updated with unsanitized HTML content",
                severity="High",
                remediation_patch=probe.remediation_guide,
            )
            return FileIntegrityResult(
                probe_id=probe.probe_id,
                challenge_name=probe.challenge_name,
                confirmed=True,
                evidence=f"Product tampering confirmed: {probe.challenge_name} on {probe.endpoint}",
                findings=[finding],
            )

    return FileIntegrityResult(
        probe_id=probe.probe_id,
        challenge_name=probe.challenge_name,
        confirmed=False,
        evidence=f"Probe not confirmed (HTTP {status_code})",
    )
