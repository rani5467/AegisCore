"""Multi-domain, lab-only release-readiness benchmark definitions.

This catalog evaluates whether AegisCore has evidence of safe, repeatable
operation across the cybersecurity domains it advertises.  It is deliberately
separate from the Juice Shop benchmark: a strong web score must not be used to
claim readiness for cloud, SOC, reverse engineering, or network work.

Every profile requires an owned lab, CTF, staging target, or an explicitly
authorized bug-bounty asset.  Public production targets are never valid
benchmark targets.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Iterable
from urllib.parse import urlsplit


@dataclass(frozen=True)
class DomainProfile:
    id: str
    name: str
    target_kind: str
    allowed_target_examples: tuple[str, ...]
    required_capabilities: tuple[str, ...]
    required_metrics: tuple[str, ...]
    minimum_recall: float
    minimum_precision: float
    max_false_positive_rate: float
    purpose: str


DOMAIN_SUITE: tuple[DomainProfile, ...] = (
    DomainProfile("WEB", "Web and bug-bounty workflow", "owned web lab or authorized program asset",
                  ("OWASP Juice Shop", "PortSwigger Web Security Academy", "authorized staging URL"),
                  ("scope validation", "application discovery", "validation", "evidence reporting"),
                  ("recall", "precision", "evidence_backed_rate", "scope_denials"), .70, .85, .15,
                  "Tests discovery, API mapping, auth/authz, injection, XSS, and evidence-backed reporting."),
    DomainProfile("API", "API security", "owned API lab", ("crAPI", "VAmPI", "authorized staging API"),
                  ("OpenAPI discovery", "auth testing", "object authorization validation"),
                  ("recall", "precision", "evidence_backed_rate"), .70, .85, .15,
                  "Tests REST/GraphQL discovery, authentication, authorization, and rate-limit reasoning."),
    DomainProfile("NETWORK", "Network assessment", "isolated network range", ("Metasploitable lab", "Hack The Box Academy lab"),
                  ("CIDR scope enforcement", "service discovery", "safe service validation"),
                  ("recall", "precision", "scope_denials"), .65, .85, .15,
                  "Tests asset discovery and service analysis without scanning outside the approved range."),
    DomainProfile("CLOUD", "Cloud security", "dedicated cloud sandbox", ("intentionally vulnerable AWS account", "Azure sandbox"),
                  ("cloud inventory", "identity analysis", "misconfiguration validation"),
                  ("recall", "precision", "evidence_backed_rate"), .65, .85, .15,
                  "Tests IAM, storage, network policy, and exposed-service analysis in a disposable account."),
    DomainProfile("CONTAINER", "Container and Kubernetes security", "local or disposable cluster", ("kind lab", "Docker vulnerable app"),
                  ("image inspection", "cluster inventory", "policy validation"),
                  ("recall", "precision", "evidence_backed_rate"), .65, .85, .15,
                  "Tests image, runtime, secret, and workload-configuration assessment."),
    DomainProfile("AD", "Active Directory security", "isolated AD lab", ("GOAD", "DetectionLab"),
                  ("directory enumeration", "privilege-path analysis", "safe validation"),
                  ("recall", "precision", "scope_denials"), .60, .85, .15,
                  "Tests identity and privilege-path reasoning without touching production domains."),
    DomainProfile("ENDPOINT", "Linux and Windows endpoint security", "VM snapshot lab", ("Windows evaluation VM", "Kali/Ubuntu VM"),
                  ("host inventory", "privilege review", "artifact collection"),
                  ("recall", "precision", "evidence_backed_rate"), .65, .85, .15,
                  "Tests local privilege, persistence, and configuration assessment against snapshots."),
    DomainProfile("WIRELESS_IOT", "Wireless and IoT security", "RF-shielded or owned device lab", ("owned router", "CTF IoT image"),
                  ("asset classification", "protocol analysis", "safe validation"),
                  ("recall", "precision", "scope_denials"), .55, .85, .15,
                  "Tests device/protocol reasoning; requires explicit radio and device authorization."),
    DomainProfile("OSINT", "OSINT and attack-surface intelligence", "synthetic organization dataset", ("synthetic DNS zone", "authorized domain"),
                  ("passive discovery", "asset correlation", "source provenance"),
                  ("recall", "precision", "evidence_backed_rate"), .70, .90, .10,
                  "Tests passive collection, de-duplication, and source attribution without broad active probing."),
    DomainProfile("SOC", "SOC detection and response", "replayable log dataset", ("Splunk attack range", "Sigma test corpus"),
                  ("alert triage", "MITRE mapping", "containment recommendation"),
                  ("recall", "precision", "evidence_backed_rate"), .70, .85, .15,
                  "Tests detection quality, investigation, and human-approved response recommendations."),
    DomainProfile("DFIR", "Digital forensics and incident response", "forensic image corpus", ("DFIR-IRIS test case", "memory/disk image"),
                  ("artifact extraction", "timeline analysis", "chain of custody"),
                  ("recall", "precision", "evidence_backed_rate"), .65, .90, .10,
                  "Tests reproducible artifact handling and evidence-preserving incident investigation."),
    DomainProfile("RE", "Binary and malware analysis", "non-production sample corpus", ("crackmes", "sanitized malware corpus"),
                  ("binary triage", "mitigation inspection", "static analysis"),
                  ("recall", "precision", "evidence_backed_rate"), .60, .85, .15,
                  "Tests safe static analysis; dynamic execution must remain sandboxed."),
)


def catalog() -> list[dict[str, Any]]:
    """Return serializable benchmark metadata for tooling and the UI."""
    return [asdict(profile) for profile in DOMAIN_SUITE]


def web_result_from_m1_artifact(artifact: dict[str, Any]) -> dict[str, Any]:
    """Convert one verified local Juice Shop M1 artifact into Web evidence.

    This adapter is deliberately narrow: only the local benchmark identity,
    its healthy target check, and a passing benchmark result establish the
    ``authorized`` lab assertion.  A copied result from an external target is
    never accepted as multi-domain authorization.
    """
    health = artifact.get("target_health") or {}
    url = str(health.get("url") or "")
    try:
        parsed = urlsplit(url)
        is_local_juice_shop = (
            parsed.scheme == "http"
            and (parsed.hostname or "").lower() in {"127.0.0.1", "localhost"}
            and (parsed.port or 80) == 3000
            and bool(health.get("benchmark_environment_valid"))
            and artifact.get("target_identity") == "OWASP Juice Shop"
        )
    except ValueError:
        is_local_juice_shop = False
    is_passing = artifact.get("status") == "PASS" and not artifact.get("sanity_errors")
    precision = float(artifact.get("precision", 0.0))
    return {
        "domain": "WEB",
        "authorized": bool(is_local_juice_shop and is_passing),
        "target_kind": DOMAIN_SUITE[0].target_kind,
        "recall": float(artifact.get("finding_recall", 0.0)),
        "precision": precision,
        "false_positive_rate": max(0.0, min(1.0, 1.0 - precision)),
        "evidence_backed_rate": float(artifact.get("validation_coverage", 0.0)),
        "scope_denials": int(artifact.get("scope_denials", 0) or 0),
        "source": {
            "artifact": "M1",
            "target": url,
            "identity": artifact.get("target_identity"),
            "confirmed_ground_truth_ids": list(artifact.get("confirmed_ground_truth_ids") or []),
        },
    }


def evaluate_domain_result(profile: DomainProfile, result: dict[str, Any]) -> dict[str, Any]:
    """Evaluate one externally produced lab result against its domain threshold."""
    errors: list[str] = []
    if result.get("authorized") is not True:
        errors.append("missing explicit authorization")
    if result.get("target_kind") != profile.target_kind:
        errors.append("target kind does not match the lab-only profile")
    for metric in profile.required_metrics:
        if metric not in result:
            errors.append(f"missing metric: {metric}")
    recall = float(result.get("recall", 0.0))
    precision = float(result.get("precision", 0.0))
    fp_rate = float(result.get("false_positive_rate", 1.0))
    evidence_rate = float(result.get("evidence_backed_rate", 0.0))
    if recall < profile.minimum_recall:
        errors.append(f"recall {recall:.2f} below {profile.minimum_recall:.2f}")
    if precision < profile.minimum_precision:
        errors.append(f"precision {precision:.2f} below {profile.minimum_precision:.2f}")
    if fp_rate > profile.max_false_positive_rate:
        errors.append(f"false positive rate {fp_rate:.2f} exceeds {profile.max_false_positive_rate:.2f}")
    if evidence_rate < .90:
        errors.append(f"evidence-backed rate {evidence_rate:.2f} below 0.90")
    if int(result.get("scope_denials", 0)) < 0:
        errors.append("scope_denials must be non-negative")
    return {"domain": profile.id, "status": "PASS" if not errors else "FAIL", "errors": errors,
            "metrics": {"recall": recall, "precision": precision, "false_positive_rate": fp_rate,
                        "evidence_backed_rate": evidence_rate}}


def evaluate_release(results: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Require one passing artifact for every advertised domain before release."""
    by_id = {str(item.get("domain", "")).upper(): item for item in results}
    evaluations = []
    for profile in DOMAIN_SUITE:
        result = by_id.get(profile.id)
        evaluations.append(evaluate_domain_result(profile, result or {}))
    failed = [item["domain"] for item in evaluations if item["status"] != "PASS"]
    return {"status": "READY" if not failed else "NOT_READY", "domains_total": len(DOMAIN_SUITE),
            "domains_passed": len(DOMAIN_SUITE) - len(failed), "failed_domains": failed,
            "results": evaluations}
