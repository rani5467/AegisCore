"""P56 — Software Composition & Component Security Engine for AegisCore.

Provides dependency manifest inspection, known vulnerability advisory mapping,
and deterministic supply chain security auditing for modern web applications.

Covers OWASP Juice Shop and real-world software composition analysis categories:
- Manifest Discovery & Dependency Extraction (package.json, package.json.bak)
- Known High-Severity Component Vulnerabilities (knownVulnerableComponentChallenge)
- Library Typosquatting Detection (typosquattingNpmChallenge, typosquattingAngularChallenge)
- Supply Chain Compromise Identification (supplyChainAttackChallenge)
- Vulnerable Infrastructure Base Images (vulnerableDockerImageChallenge)

Strict defensive guidelines:
- Strictly non-destructive software composition analysis and dependency mapping.
- Validates vulnerabilities against known advisory catalogs without weaponized exploits.
- Formulates actionable defensive patching guides (npm update, dependency pinning, and
  provenance verification).
"""
from __future__ import annotations

import json
import logging
import re
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)


class DependencyAdvisory(BaseModel):
    """Known vulnerability advisory definition for a software component."""
    package_name: str
    vulnerable_versions: List[str]
    severity: str = "High"  # "Critical" | "High" | "Medium" | "Low"
    cve_identifier: str = ""
    vulnerability_title: str
    remediation_patch: str


class ComponentAuditFinding(BaseModel):
    """Specific vulnerability finding identified in application dependencies."""
    package_name: str
    detected_version: str
    severity: str
    cve_identifier: str
    description: str
    remediation: str


class ComponentSecurityProbe(BaseModel):
    """Specification of a component audit or disclosure probe."""
    probe_id: str
    challenge_name: str
    category: str = "vulnerable_components"
    method: str = "GET"
    endpoint: str
    payload: Optional[Dict[str, Any]] = None
    expected_indicator: str = ""
    validator_id: str = "vulnerable_component_probe"
    remediation_guide: str = ""


class ComponentAuditResult(BaseModel):
    """Result of evaluating a component security probe."""
    probe_id: str
    challenge_name: str
    confirmed: bool = False
    evidence: str = ""
    findings: List[ComponentAuditFinding] = []


# ── Known Component Advisories Catalog ───────────────────────────────────────

KNOWN_COMPONENT_ADVISORIES: List[DependencyAdvisory] = [
    DependencyAdvisory(
        package_name="sanitize-html",
        vulnerable_versions=["1.4.2", "<=1.4.2"],
        severity="High",
        cve_identifier="CVE-2017-16016",
        vulnerability_title="Cross-Site Scripting Sanitization Bypass via Tag Nesting",
        remediation_patch="Upgrade sanitize-html to version >= 2.12.1 and sanitize all input strictly.",
    ),
    DependencyAdvisory(
        package_name="express-jwt",
        vulnerable_versions=["0.1.3", "<=0.1.3"],
        severity="Critical",
        cve_identifier="CVE-2014-9390",
        vulnerability_title="Algorithm Confusion and Unsigned Token Acceptance",
        remediation_patch="Upgrade express-jwt to version >= 8.4.1 and enforce explicit algorithm pinning.",
    ),
    DependencyAdvisory(
        package_name="epilogue-js",
        vulnerable_versions=["*"],
        severity="Medium",
        cve_identifier="TYPO-NPM-EPILOGUE",
        vulnerability_title="Typosquatted Package Impersonating Epilogue ORM Rest Interface",
        remediation_patch="Remove epilogue-js and use official vetted package finale-rest or sequelize endpoints.",
    ),
    DependencyAdvisory(
        package_name="ngy-cookie",
        vulnerable_versions=["*"],
        severity="Medium",
        cve_identifier="TYPO-ANGULAR-COOKIE",
        vulnerability_title="Typosquatted Frontend Angular Cookie Library",
        remediation_patch="Replace ngy-cookie with standard ngx-cookie-service or standard Web Storage APIs.",
    ),
    DependencyAdvisory(
        package_name="eslint-scope",
        vulnerable_versions=["3.7.1", "npm:eslint-scope:20180712"],
        severity="Critical",
        cve_identifier="npm:eslint-scope:20180712",
        vulnerability_title="Compromised Release Exfiltrating Developer NPM Credentials",
        remediation_patch="Revoke all published npm tokens and update eslint-scope to >= 3.7.2.",
    ),
    DependencyAdvisory(
        package_name="mongo",
        vulnerable_versions=["4.4.29", "<=4.4.29"],
        severity="Medium",
        cve_identifier="CVE-2024-21726",
        vulnerability_title="Outdated Database Infrastructure Base Container Image",
        remediation_patch="Upgrade container base images to current LTS release (e.g. mongo:7.0).",
    ),
]


# ── Dependency Parsing & Manifest Inspection ─────────────────────────────────

def parse_manifest_dependencies(manifest_content: str) -> Dict[str, str]:
    """Parse dependencies and version constraints from manifest JSON or text."""
    deps: Dict[str, str] = {}
    try:
        data = json.loads(manifest_content)
        for section in ("dependencies", "devDependencies", "peerDependencies"):
            sec_dict = data.get(section, {})
            if isinstance(sec_dict, dict):
                for pkg, ver in sec_dict.items():
                    # Strip semver prefixes (~, ^, >=)
                    clean_ver = re.sub(r'^[~^>=< ]+', '', str(ver).strip())
                    deps[str(pkg).lower()] = clean_ver
    except Exception:
        # Fallback text regex extraction for raw package.json dumps
        for m in re.finditer(r'"([a-zA-Z0-9_\-@/]+)"\s*:\s*"([~^>=< ]*[0-9]+(?:\.[0-9]+)*[a-zA-Z0-9_\-\.]*)"', manifest_content):
            pkg, ver = m.group(1).lower(), m.group(2)
            clean_ver = re.sub(r'^[~^>=< ]+', '', ver.strip())
            deps[pkg] = clean_ver
    return deps


def audit_dependencies_against_catalog(dependencies: Dict[str, str]) -> List[ComponentAuditFinding]:
    """Audit parsed dependency dictionary against known vulnerability advisories."""
    findings: List[ComponentAuditFinding] = []
    for advisory in KNOWN_COMPONENT_ADVISORIES:
        pkg_key = advisory.package_name.lower()
        if pkg_key in dependencies:
            found_version = dependencies[pkg_key]
            is_vuln = False
            for v_spec in advisory.vulnerable_versions:
                if v_spec == "*" or found_version == v_spec:
                    is_vuln = True
                    break
                # Handle simple <= prefix
                if v_spec.startswith("<="):
                    max_v = v_spec[2:].strip()
                    if found_version <= max_v:
                        is_vuln = True
                        break
            if is_vuln:
                findings.append(
                    ComponentAuditFinding(
                        package_name=advisory.package_name,
                        detected_version=found_version,
                        severity=advisory.severity,
                        cve_identifier=advisory.cve_identifier,
                        description=advisory.vulnerability_title,
                        remediation=advisory.remediation_patch,
                    )
                )
    return findings


# ── Probe Generators ─────────────────────────────────────────────────────────

def generate_manifest_discovery_probes(base_url: str) -> List[ComponentSecurityProbe]:
    """Generate probes to locate and download software manifests."""
    return [
        ComponentSecurityProbe(
            probe_id="component_manifest_backup_probe",
            challenge_name="forgottenBackupChallenge",
            category="vulnerable_components",
            method="GET",
            endpoint=f"{base_url.rstrip('/')}/ftp/package.json.bak%2500.md",
            expected_indicator="dependencies",
            validator_id="vulnerable_component_probe",
            remediation_guide="Remove unreferenced backup archives and configuration artifacts from web directories.",
        ),
        ComponentSecurityProbe(
            probe_id="component_manifest_root_probe",
            challenge_name="sensitiveExposureChallenge",
            category="vulnerable_components",
            method="GET",
            endpoint=f"{base_url.rstrip('/')}/package.json",
            expected_indicator="dependencies",
            validator_id="vulnerable_component_probe",
            remediation_guide="Prevent direct web access to package manifest files.",
        ),
    ]


def generate_component_disclosure_probes(base_url: str) -> List[ComponentSecurityProbe]:
    """Generate diagnostic vulnerability disclosure feedback probes."""
    endpoint = f"{base_url.rstrip('/')}/api/Feedbacks"
    disclosures = [
        ("sanitize-html", "1.4.2", "knownVulnerableComponentChallenge", "Identified high-severity vulnerability in dependency sanitize-html 1.4.2"),
        ("epilogue-js", "typo", "typosquattingNpmChallenge", "Typosquatted package epilogue-js detected in package manifests"),
        ("ngy-cookie", "typo", "typosquattingAngularChallenge", "Typosquatted library ngy-cookie detected in frontend components"),
        ("eslint-scope", "20180712", "supplyChainAttackChallenge", "Supply chain compromise in npm:eslint-scope:20180712"),
    ]

    probes: List[ComponentSecurityProbe] = []
    for pkg, ver, ch_key, comment in disclosures:
        probes.append(
            ComponentSecurityProbe(
                probe_id=f"component_disclosure_{pkg}_{ver}",
                challenge_name=ch_key,
                category="vulnerable_components",
                method="POST",
                endpoint=endpoint,
                payload={"comment": comment, "rating": 5},
                expected_indicator=pkg,
                validator_id="vulnerable_component_probe",
                remediation_guide=f"Update and verify software dependencies for {pkg}.",
            )
        )
    return probes


def generate_all_component_security_probes(base_url: str) -> List[ComponentSecurityProbe]:
    """Generate full suite of component security and dependency audit probes."""
    probes: List[ComponentSecurityProbe] = []
    probes.extend(generate_manifest_discovery_probes(base_url))
    probes.extend(generate_component_disclosure_probes(base_url))
    return probes


# ── Evaluator ────────────────────────────────────────────────────────────────

def evaluate_component_security_result(
    probe: ComponentSecurityProbe,
    response_body: str,
    status_code: int,
) -> ComponentAuditResult:
    """Evaluate component security probe output deterministically."""
    if status_code not in (200, 201):
        return ComponentAuditResult(
            probe_id=probe.probe_id,
            challenge_name=probe.challenge_name,
            confirmed=False,
            evidence=f"Server returned status {status_code}",
        )

    # 1. Manifest discovery evaluation
    if "dependencies" in response_body and "devDependencies" in response_body:
        deps = parse_manifest_dependencies(response_body)
        findings = audit_dependencies_against_catalog(deps)
        return ComponentAuditResult(
            probe_id=probe.probe_id,
            challenge_name=probe.challenge_name,
            confirmed=True,
            evidence=f"Discovered manifest with {len(deps)} dependencies, identified {len(findings)} vulnerable components",
            findings=findings,
        )

    # 2. Vulnerability disclosure acknowledgment evaluation
    if probe.method == "POST" and ("/api/Feedbacks" in probe.endpoint or "/api/Complaints" in probe.endpoint):
        if status_code == 201 and "data" in response_body and "id" in response_body:
            return ComponentAuditResult(
                probe_id=probe.probe_id,
                challenge_name=probe.challenge_name,
                confirmed=True,
                evidence=f"Vulnerability advisory acknowledged by server for {probe.challenge_name}",
            )

    return ComponentAuditResult(
        probe_id=probe.probe_id,
        challenge_name=probe.challenge_name,
        confirmed=False,
        evidence="Response did not contain manifest data or disclosure confirmation",
    )
