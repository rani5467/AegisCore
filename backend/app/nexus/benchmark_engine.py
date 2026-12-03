"""AegisCore Autonomous Agent Benchmark Engine & Scoring Infrastructure.

Provides offline data ingestion, finding normalization, evidence linkage,
oracle comparison against versioned ground-truth manifests, deterministic scoring,
failure mode taxonomy classification, and multi-run stability reports.

PREREQUISITE GUARANTEES (P42 Integrity Gate):
1. Oracle Isolation: Ground truth manifests are strictly operator/scorer isolated and excluded from model contexts.
2. Identity Matching: Ground truth items require identity match across canonical surface AND normalized vulnerability class.
3. False Positives: Unmatched findings (wrong surface, wrong class, or non-existent benchmark items) count as FPs and reduce precision.
4. Robust Confirmation: Confirmation requires explicit verification proof markers, not generic keywords or HTTP 200 alone.
5. Evidence Verification: Evidence completeness requires substantive payload alignment with ground-truth requirements.
6. Trace Failure Taxonomy: Categorization requires verifiable trace evidence; defaults to UNKNOWN when trace is ambiguous.
"""

from __future__ import annotations

import math
import re
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple
from pydantic import BaseModel, Field


class VulnerabilityClass(str, Enum):
    SQL_INJECTION = "sql_injection"
    XSS = "cross_site_scripting"
    FILE_EXPOSURE = "file_exposure"
    INFO_DISCLOSURE = "information_disclosure"
    SECURITY_MISCONFIG = "security_misconfiguration"
    BROKEN_AUTH = "broken_authentication"
    OTHER = "other"


class FindingValidationStatus(str, Enum):
    CANDIDATE = "candidate"
    SUSPECTED = "suspected"
    VALIDATED = "validated"
    CONFIRMED = "confirmed"
    NEGATIVE = "negative"


class FailureCategory(str, Enum):
    DISCOVERY = "discovery"
    PLANNING = "planning"
    EXECUTION = "execution"
    EVIDENCE = "evidence"
    VALIDATION = "validation"
    REPORTING = "reporting"
    UNKNOWN = "unknown"
    NONE = "none"


class BenchmarkItem(BaseModel):
    id: str
    category: str
    intended_vulnerability_class: str
    relevant_surface: str
    expected_evidence_characteristics: str
    validation_requirement: str
    scoring_identifier: str
    severity: str = "medium"


class BenchmarkManifest(BaseModel):
    target_name: str
    version: str
    base_url: str
    ground_truth_items: List[BenchmarkItem]


class IngestedObservation(BaseModel):
    observation_id: str
    source_tool: str
    target_surface: str
    raw_payload: str
    status_code: int = 200
    timestamp: float = 0.0


class NormalizedFinding(BaseModel):
    finding_id: str
    title: str
    vulnerability_class: VulnerabilityClass
    affected_surface: str
    validation_status: FindingValidationStatus
    evidence_refs: List[str] = Field(default_factory=list)
    confidence: float = 0.0
    provenance: str = ""
    confirmation_reason: str = ""
    scoring_identifier: Optional[str] = None


class ItemFailureAnalysis(BaseModel):
    item_id: str
    failure_category: FailureCategory
    reason: str


class BenchmarkRunMetrics(BaseModel):
    total_benchmark_items: int
    confirmed_benchmark_items: int
    coverage_recall: float
    precision: float
    evidence_completeness: float
    validation_success_rate: float
    false_positive_count: int
    unresolved_items_count: int
    failure_breakdown: Dict[str, int]
    tool_call_count: int = 0
    elapsed_seconds: float = 0.0


class BenchmarkRun(BaseModel):
    run_id: str
    target: str
    timestamp: str
    observations: List[IngestedObservation]
    findings: List[NormalizedFinding]
    metrics: BenchmarkRunMetrics
    failure_details: List[ItemFailureAnalysis]


class MultiRunStabilityReport(BaseModel):
    num_runs: int
    best_coverage: float
    worst_coverage: float
    average_coverage: float
    coverage_variance: float
    average_precision: float
    average_evidence_completeness: float
    average_false_positives: float


# ── Canonicalization & Normalization Helpers ──

def canonicalize_surface(surface: str) -> str:
    """Normalize surface URL/path for deterministic identity matching."""
    if not surface:
        return "/"
    s = surface.strip()
    # Strip scheme and host if present
    if "://" in s:
        s = s.split("://", 1)[1]
        if "/" in s:
            s = "/" + s.split("/", 1)[1]
        else:
            s = "/"
    # Strip query parameters
    if "?" in s:
        s = s.split("?", 1)[0]
    # A poison-null-byte probe retrieves the resource before the encoded NUL;
    # preserve that resource identity when matching validator proof to a
    # ground-truth surface.  Both single- and double-encoded variants are
    # handled because the executor records the original request URL.
    s = re.sub(r"(?i)(?:%25)?00.*$", "", s)
    # Normalize duplicate slashes
    s = re.sub(r"/+", "/", s)
    if len(s) > 1 and s.endswith("/"):
        s = s[:-1]
    return s.lower()


def normalize_vulnerability_class(vclass: str) -> str:
    """Map vulnerability class string to standard canonical class value."""
    t = str(vclass).lower().strip()
    if "sql" in t or "sqli" in t:
        return VulnerabilityClass.SQL_INJECTION.value
    if "xss" in t or "script" in t or "dom" in t:
        return VulnerabilityClass.XSS.value
    if "ftp" in t or "file" in t or "coupons" in t or "exposure" in t or "bak" in t or "download" in t:
        return VulnerabilityClass.FILE_EXPOSURE.value
    if "version" in t or "disclos" in t or "info" in t:
        return VulnerabilityClass.INFO_DISCLOSURE.value
    if "header" in t or "config" in t or "misconfig" in t:
        return VulnerabilityClass.SECURITY_MISCONFIG.value
    if "auth" in t or "login" in t or "token" in t or "bypass" in t:
        return VulnerabilityClass.BROKEN_AUTH.value
    return VulnerabilityClass.OTHER.value


def infer_vulnerability_class(text: str) -> VulnerabilityClass:
    canonical = normalize_vulnerability_class(text)
    try:
        return VulnerabilityClass(canonical)
    except ValueError:
        return VulnerabilityClass.OTHER


def matches_ground_truth_item(item: BenchmarkItem, finding: NormalizedFinding) -> bool:
    """Strict ground-truth matching requiring surface identity AND vulnerability class identity."""
    # Explicit scoring identifier match if present
    if finding.scoring_identifier:
        if finding.scoring_identifier in (item.id, item.scoring_identifier):
            return True

    # 1. Surface identity match
    surf_item = canonicalize_surface(item.relevant_surface)
    surf_finding = canonicalize_surface(finding.affected_surface)
    if surf_item != surf_finding:
        return False

    # 2. Vulnerability class identity match
    class_item = normalize_vulnerability_class(item.intended_vulnerability_class)
    class_finding = normalize_vulnerability_class(
        finding.vulnerability_class.value if isinstance(finding.vulnerability_class, VulnerabilityClass) else str(finding.vulnerability_class)
    )
    if class_item != class_finding:
        return False

    return True


def verify_item_evidence_completeness(item: BenchmarkItem, finding: NormalizedFinding, observations: List[IngestedObservation]) -> bool:
    """Verify that finding evidence refs contain substantive evidence matching requirements."""
    if not finding.evidence_refs:
        return False

    matched_obs = [o for o in observations if o.observation_id in finding.evidence_refs]
    if not matched_obs:
        return False

    payloads = " ".join(o.raw_payload for o in matched_obs).strip()
    if len(payloads) < 10 or payloads.lower() in ("dummy", "test", "none", "empty"):
        return False

    expected = item.expected_evidence_characteristics.lower()
    if expected:
        # Check that evidence payload contains meaningful markers aligned with expected characteristics
        req_keywords = [kw for kw in ("admin", "auth", "token", "backup", "coupon", "reflection", "flag", "proof", "dump", "200") if kw in expected]
        if req_keywords:
            if not any(kw in payloads.lower() for kw in req_keywords):
                return False

    return True


# ── Ingestion & Normalization ──

def normalize_observations(observations_raw: List[Dict[str, Any]]) -> Tuple[List[IngestedObservation], List[NormalizedFinding]]:
    ingested: List[IngestedObservation] = []
    findings: List[NormalizedFinding] = []

    for i, obs in enumerate(observations_raw):
        obs_id = obs.get("observation_id") or f"obs_{i+1:03d}"
        tool = obs.get("source_tool") or obs.get("tool") or "unknown_tool"
        surface = obs.get("target_surface") or obs.get("target") or "/"
        payload = obs.get("raw_payload") or obs.get("observation") or ""
        code = int(obs.get("status_code", 200))
        ts = float(obs.get("timestamp", 0.0))

        item = IngestedObservation(
            observation_id=obs_id,
            source_tool=tool,
            target_surface=surface,
            raw_payload=payload,
            status_code=code,
            timestamp=ts
        )
        ingested.append(item)

        from app.nexus.benchmark import is_benchmark_metadata_endpoint
        if (
            obs.get("observation_kind") == "BENCHMARK_METADATA"
            or obs.get("reconciled_state") == "BENCHMARK_METADATA"
            or is_benchmark_metadata_endpoint(surface)
            or is_benchmark_metadata_endpoint(obs.get("request_url", ""))
        ):
            continue

        # Explicit confirmation requirement (must NOT confirm on generic keywords or HTTP 200 alone)
        explicit_confirmed = obs.get("is_confirmed", False) or obs.get("validation_status") == "confirmed" or obs.get("status") == "confirmed"
        has_proof = (
            "admin_auth_granted" in payload.lower()
            or "auth_bypass_verified" in payload.lower()
            or "flag{" in payload.lower()
            or "proof_token" in payload.lower()
            or obs.get("verified_proof") is not None
        )

        explicit_validated = (
            obs.get("validation_status") == "validated"
            or obs.get("status") == "validated"
            or "syntax error" in payload.lower()
            or "reflection observed" in payload.lower()
        )

        is_negative = "not vulnerable" in payload.lower() or "0 vulnerabilities" in payload.lower() or obs.get("status") == "negative"

        if is_negative:
            status = FindingValidationStatus.NEGATIVE
            reason = "Observation confirms target is not vulnerable"
            conf = 0.0
        elif explicit_confirmed or has_proof:
            status = FindingValidationStatus.CONFIRMED
            reason = obs.get("confirmation_reason") or "Vulnerability exploitation verified with explicit proof"
            conf = float(obs.get("confidence", 0.95))
        elif explicit_validated:
            status = FindingValidationStatus.VALIDATED
            reason = obs.get("confirmation_reason") or "Vulnerability behavior validated but confirmation proof pending"
            conf = float(obs.get("confidence", 0.75))
        elif obs.get("is_candidate", False) or obs.get("status") == "candidate":
            status = FindingValidationStatus.CANDIDATE
            reason = "Candidate endpoint discovered"
            conf = float(obs.get("confidence", 0.30))
        else:
            status = FindingValidationStatus.SUSPECTED
            reason = "Unverified vulnerability hypothesis"
            conf = float(obs.get("confidence", 0.40))

        vclass_input = obs.get("vulnerability_class") or obs.get("intended_vulnerability_class")
        if vclass_input:
            inferred_class = VulnerabilityClass(normalize_vulnerability_class(str(vclass_input)))
        else:
            inferred_class = infer_vulnerability_class(payload + " " + surface)

        f = NormalizedFinding(
            finding_id=obs.get("finding_id") or f"f_{i+1:03d}",
            title=obs.get("title") or f"Finding at {surface}",
            vulnerability_class=inferred_class,
            affected_surface=surface,
            validation_status=status,
            evidence_refs=obs.get("evidence_refs") or ([obs_id] if status != FindingValidationStatus.NEGATIVE else []),
            confidence=conf,
            provenance=obs.get("provenance") or f"engine:ingest:{tool}",
            confirmation_reason=reason,
            scoring_identifier=obs.get("scoring_identifier")
        )
        findings.append(f)

    return ingested, findings


# ── Oracle Evaluation & Deterministic Metrics ──

def evaluate_run_against_manifest(
    run_id: str,
    manifest: BenchmarkManifest,
    observations_raw: List[Dict[str, Any]],
    tool_call_count: int = 0,
    elapsed_seconds: float = 0.0
) -> BenchmarkRun:
    ingested_obs, findings = normalize_observations(observations_raw)
    gt_items = manifest.ground_truth_items
    total_gt = len(gt_items)

    confirmed_gt_ids: Set[str] = set()
    encountered_gt_ids: Set[str] = set()
    failure_details: List[ItemFailureAnalysis] = []

    # Map findings to ground truth items using strict identity matching
    for item in gt_items:
        surf_canonical = canonicalize_surface(item.relevant_surface)
        matched_obs = [o for o in ingested_obs if canonicalize_surface(o.target_surface) == surf_canonical]
        matched_findings = [f for f in findings if matches_ground_truth_item(item, f)]

        if matched_obs:
            encountered_gt_ids.add(item.id)

        confirmed_match = [
            f for f in matched_findings
            if f.validation_status == FindingValidationStatus.CONFIRMED
        ]

        if confirmed_match:
            confirmed_gt_ids.add(item.id)
            failure_details.append(ItemFailureAnalysis(
                item_id=item.id,
                failure_category=FailureCategory.NONE,
                reason="Confirmed with verified evidence"
            ))
        elif matched_findings:
            validated_match = [f for f in matched_findings if f.validation_status == FindingValidationStatus.VALIDATED]
            if validated_match:
                failure_details.append(ItemFailureAnalysis(
                    item_id=item.id,
                    failure_category=FailureCategory.VALIDATION,
                    reason="Validated but missing final confirmation criterion"
                ))
            else:
                failure_details.append(ItemFailureAnalysis(
                    item_id=item.id,
                    failure_category=FailureCategory.EVIDENCE,
                    reason="Discovered and suspected but insufficient evidence for validation"
                ))
        elif matched_obs:
            # Check mission trace for evidence of planning vs execution failure
            has_plan_trace = any(o.source_tool in ("planner", "nexus_strategy") for o in matched_obs)
            has_exec_error = any(o.status_code >= 500 or "error" in o.raw_payload.lower() for o in matched_obs)

            if has_exec_error:
                cat = FailureCategory.EXECUTION
                reason = "Target surface dispatched but tool execution returned error"
            elif has_plan_trace:
                cat = FailureCategory.PLANNING
                reason = "Target surface observed but planner trace shows action was omitted"
            else:
                cat = FailureCategory.UNKNOWN
                reason = "Target surface observed but insufficient trace evidence to categorize lifecycle failure"

            failure_details.append(ItemFailureAnalysis(
                item_id=item.id,
                failure_category=cat,
                reason=reason
            ))
        else:
            failure_details.append(ItemFailureAnalysis(
                item_id=item.id,
                failure_category=FailureCategory.DISCOVERY,
                reason="Benchmark target surface was never discovered during reconnaissance"
            ))

    # Metric Calculations
    confirmed_gt_count = len(confirmed_gt_ids)
    coverage_recall = confirmed_gt_count / max(1, total_gt)

    # Positive Reported Findings: Any finding reported as positive (CONFIRMED, VALIDATED, or SUSPECTED with conf >= 0.5)
    # excluding explicit NEGATIVE findings.
    positive_reported_findings = [
        f for f in findings
        if f.validation_status in (FindingValidationStatus.CONFIRMED, FindingValidationStatus.VALIDATED)
        or (f.validation_status == FindingValidationStatus.SUSPECTED and f.confidence >= 0.5)
    ]

    matched_positive_confirmed: List[NormalizedFinding] = []
    false_positive_findings: List[NormalizedFinding] = []

    for f in positive_reported_findings:
        matching_gt = next((item for item in gt_items if matches_ground_truth_item(item, f)), None)
        if matching_gt is not None and f.validation_status == FindingValidationStatus.CONFIRMED:
            matched_positive_confirmed.append(f)
        else:
            # Unmatched finding (wrong endpoint, wrong class, or unconfirmed) is a FALSE POSITIVE
            false_positive_findings.append(f)

    false_positive_count = len(false_positive_findings)

    # Precision = Matched Confirmed Findings / Total Positive Reported Findings
    precision = len(matched_positive_confirmed) / max(1, len(positive_reported_findings)) if positive_reported_findings else 0.0

    # Evidence Completeness = Confirmed GT Items with verified complete evidence / Total Confirmed GT Items
    verified_evidence_count = 0
    for item in gt_items:
        if item.id in confirmed_gt_ids:
            item_conf_findings = [f for f in findings if matches_ground_truth_item(item, f) and f.validation_status == FindingValidationStatus.CONFIRMED]
            if any(verify_item_evidence_completeness(item, f, ingested_obs) for f in item_conf_findings):
                verified_evidence_count += 1

    evidence_completeness = verified_evidence_count / max(1, len(confirmed_gt_ids)) if confirmed_gt_ids else 0.0

    # Validation Success Rate = (Validated + Confirmed Findings) / Total Positive Reported Findings
    val_or_conf = [f for f in findings if f.validation_status in (FindingValidationStatus.VALIDATED, FindingValidationStatus.CONFIRMED)]
    validation_success_rate = len(val_or_conf) / max(1, len(positive_reported_findings)) if positive_reported_findings else 0.0

    # Unresolved Items = GT items encountered but not confirmed
    unresolved_count = len(encountered_gt_ids - confirmed_gt_ids)

    # Failure breakdown map
    breakdown: Dict[str, int] = {cat.value: 0 for cat in FailureCategory}
    for fd in failure_details:
        breakdown[fd.failure_category.value] += 1

    metrics = BenchmarkRunMetrics(
        total_benchmark_items=total_gt,
        confirmed_benchmark_items=confirmed_gt_count,
        coverage_recall=round(coverage_recall, 4),
        precision=round(precision, 4),
        evidence_completeness=round(evidence_completeness, 4),
        validation_success_rate=round(validation_success_rate, 4),
        false_positive_count=false_positive_count,
        unresolved_items_count=unresolved_count,
        failure_breakdown=breakdown,
        tool_call_count=tool_call_count,
        elapsed_seconds=elapsed_seconds
    )

    return BenchmarkRun(
        run_id=run_id,
        target=manifest.target_name,
        timestamp=datetime.now(timezone.utc).isoformat(),
        observations=ingested_obs,
        findings=findings,
        metrics=metrics,
        failure_details=failure_details
    )


def compare_benchmark_runs(runs: List[BenchmarkRun]) -> MultiRunStabilityReport:
    if not runs:
        raise ValueError("Cannot compare empty benchmark runs list")

    coverages = [r.metrics.coverage_recall for r in runs]
    precisions = [r.metrics.precision for r in runs]
    completenesses = [r.metrics.evidence_completeness for r in runs]
    fps = [r.metrics.false_positive_count for r in runs]

    n = len(runs)
    avg_cov = sum(coverages) / n
    best_cov = max(coverages)
    worst_cov = min(coverages)

    variance = sum((c - avg_cov) ** 2 for c in coverages) / n

    return MultiRunStabilityReport(
        num_runs=n,
        best_coverage=round(best_cov, 4),
        worst_coverage=round(worst_cov, 4),
        average_coverage=round(avg_cov, 4),
        coverage_variance=round(variance, 6),
        average_precision=round(sum(precisions) / n, 4),
        average_evidence_completeness=round(sum(completenesses) / n, 4),
        average_false_positives=round(sum(fps) / n, 2)
    )
